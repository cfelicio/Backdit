//! Durable repair hysteresis. Only a complete, fresh placement assessment can
//! advance degradation; unknown/local pressure is not evidence of remote loss.
use serde::{Deserialize, Serialize};
use uuid::Uuid;

const TOTAL: u8 = 14;
const REQUIRED: u8 = 8;
const MAX_SECONDS: u64 = 30 * 24 * 60 * 60;

/// Physical storage identity; logical members of a pack share this key.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct RepairKey {
    pub file: Uuid,
    pub version: Uuid,
    pub stripe: u32,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) enum RepairCondition {
    Healthy,
    Watch,
    Urgent,
    Critical,
}
impl RepairCondition {
    pub(crate) fn priority(self) -> u8 {
        match self {
            Self::Critical => 0,
            Self::Urgent => 1,
            Self::Watch => 2,
            Self::Healthy => 3,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RepairPolicy {
    pub healthy_min: u8,
    pub watch_min: u8,
    pub healthy_grace_secs: u64,
    pub watch_grace_secs: u64,
    pub urgent_grace_secs: u64,
    pub critical_grace_secs: u64,
    pub confirmation_spacing_secs: u64,
    pub required_confirmations: u16,
    pub evidence_fresh_secs: u64,
    pub cooldown_secs: u64,
    pub retry_base_secs: u64,
    pub retry_max_secs: u64,
    pub flap_exponent_max: u8,
}
impl Default for RepairPolicy {
    fn default() -> Self {
        Self {
            healthy_min: 12,
            watch_min: 10,
            healthy_grace_secs: 24 * 60 * 60,
            watch_grace_secs: 30 * 60,
            urgent_grace_secs: 5 * 60,
            critical_grace_secs: 60,
            confirmation_spacing_secs: 30,
            required_confirmations: 2,
            evidence_fresh_secs: 30 * 60,
            cooldown_secs: 30 * 60,
            retry_base_secs: 30,
            retry_max_secs: 6 * 60 * 60,
            flap_exponent_max: 4,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum PolicyError {
    Configuration,
    Evidence,
    Record,
    ClockRegression,
    RevisionExhausted,
}
impl RepairPolicy {
    pub(crate) fn validate(&self) -> Result<(), PolicyError> {
        let intervals = [
            self.healthy_grace_secs,
            self.watch_grace_secs,
            self.urgent_grace_secs,
            self.critical_grace_secs,
            self.confirmation_spacing_secs,
            self.evidence_fresh_secs,
            self.cooldown_secs,
            self.retry_base_secs,
            self.retry_max_secs,
        ];
        if self.healthy_min > TOTAL
            || self.healthy_min <= self.watch_min
            || self.watch_min < REQUIRED
            || self.required_confirmations < 2
            || self.required_confirmations > 100
            || self.flap_exponent_max > 8
            || intervals
                .iter()
                .any(|value| *value == 0 || *value > MAX_SECONDS)
            || self.retry_base_secs > self.retry_max_secs
            || self.confirmation_spacing_secs >= self.evidence_fresh_secs
            || self.healthy_grace_secs < self.watch_grace_secs
            || self.watch_grace_secs < self.urgent_grace_secs
            || self.urgent_grace_secs < self.critical_grace_secs
        {
            return Err(PolicyError::Configuration);
        }
        Ok(())
    }
    fn condition(&self, count: u8) -> RepairCondition {
        if count >= self.healthy_min {
            RepairCondition::Healthy
        } else if count >= self.watch_min {
            RepairCondition::Watch
        } else if count >= REQUIRED {
            RepairCondition::Urgent
        } else {
            RepairCondition::Critical
        }
    }
    fn grace(&self, condition: RepairCondition) -> u64 {
        match condition {
            RepairCondition::Healthy => self.healthy_grace_secs,
            RepairCondition::Watch => self.watch_grace_secs,
            RepairCondition::Urgent => self.urgent_grace_secs,
            RepairCondition::Critical => self.critical_grace_secs,
        }
    }
}

/// Counts come from actual receipt-bound observations, not stored receipts or
/// cache presence. If any relevant probe is unknown, the assessment is unknown.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct RepairEvidence {
    pub verified_pieces: u8,
    pub independent_accounts: u8,
    pub require_independent: bool,
}
impl RepairEvidence {
    fn validate(self) -> Result<(), PolicyError> {
        if self.verified_pieces > TOTAL || self.independent_accounts > self.verified_pieces {
            return Err(PolicyError::Evidence);
        }
        Ok(())
    }
    pub(crate) fn count(self) -> u8 {
        if self.require_independent {
            self.independent_accounts
        } else {
            self.verified_pieces
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct StripeRepairState {
    pub key: RepairKey,
    pub revision: u64,
    pub updated_at: u64,
    pub condition: Option<RepairCondition>,
    pub evidence: Option<RepairEvidence>,
    pub confirmed_at: Option<u64>,
    pub deficit_since: Option<u64>,
    pub severity_since: Option<u64>,
    pub confirmations: u16,
    pub counted_at: Option<u64>,
    pub stable_since: Option<u64>,
    pub cooldown_until: u64,
    pub retry_at: u64,
    pub failed_attempts: u8,
    pub flaps: u8,
}
impl StripeRepairState {
    pub(crate) fn new(key: RepairKey, now: u64) -> Self {
        Self {
            key,
            revision: 0,
            updated_at: now,
            condition: None,
            evidence: None,
            confirmed_at: None,
            deficit_since: None,
            severity_since: None,
            confirmations: 0,
            counted_at: None,
            stable_since: None,
            cooldown_until: 0,
            retry_at: 0,
            failed_attempts: 0,
            flaps: 0,
        }
    }
    pub(crate) fn validate(&self) -> Result<(), PolicyError> {
        if self.key.file.is_nil()
            || self.key.version.is_nil()
            || self.condition.is_some() != self.evidence.is_some()
            || self.evidence.is_some() != self.confirmed_at.is_some()
            || [
                self.confirmed_at,
                self.deficit_since,
                self.severity_since,
                self.counted_at,
                self.stable_since,
            ]
            .into_iter()
            .flatten()
            .any(|at| at > self.updated_at)
            || self.deficit_since.is_some() != self.counted_at.is_some()
            || self.deficit_since.is_some() != (self.confirmations > 0)
            || (self.deficit_since.is_some() && self.stable_since.is_some())
            || self
                .deficit_since
                .is_some_and(|at| self.confirmed_at.is_none_or(|last| at > last))
            || self
                .counted_at
                .is_some_and(|at| self.confirmed_at.is_none_or(|last| at > last))
        {
            return Err(PolicyError::Record);
        }
        if let Some(evidence) = self.evidence {
            evidence.validate()?;
            let count = evidence.count();
            if (count < TOTAL) != self.deficit_since.is_some()
                || (count < TOTAL) != self.severity_since.is_some()
                || (count == TOTAL) != self.stable_since.is_some()
                || (count < REQUIRED) != (self.condition == Some(RepairCondition::Critical))
                || (count == TOTAL && self.condition != Some(RepairCondition::Healthy))
                || self.severity_since.is_some_and(|at| {
                    self.deficit_since.is_none_or(|first| at < first)
                        || self.counted_at.is_none_or(|last| at > last)
                })
                || self
                    .stable_since
                    .is_some_and(|at| self.confirmed_at.is_none_or(|last| at > last))
            {
                return Err(PolicyError::Record);
            }
        } else if self.stable_since.is_some() || self.severity_since.is_some() {
            return Err(PolicyError::Record);
        }
        Ok(())
    }
    fn next_revision(&self, now: u64) -> Result<u64, PolicyError> {
        self.validate()?;
        if now < self.updated_at {
            return Err(PolicyError::ClockRegression);
        }
        self.revision
            .checked_add(1)
            .ok_or(PolicyError::RevisionExhausted)
    }

    /// Unknown observations do not refresh evidence or accumulate confirmations.
    /// Errors leave the entire record unchanged, ready for transaction rollback.
    pub(crate) fn observe(
        &mut self,
        evidence: Option<RepairEvidence>,
        now: u64,
        policy: &RepairPolicy,
    ) -> Result<bool, PolicyError> {
        self.observe_with_preserve_backoff(evidence, now, policy, false)
    }

    /// Variant of [`Self::observe`] that can preserve `failed_attempts` and `retry_at` across
    /// `Healthy` (14/14) observations during active open-alpha diversity rebalance jobs so
    /// exponential `InsufficientCredit` backoff escalates (`10m -> 30m -> 1h -> 4h -> 6h`).
    pub(crate) fn observe_with_preserve_backoff(
        &mut self,
        evidence: Option<RepairEvidence>,
        now: u64,
        policy: &RepairPolicy,
        preserve_backoff: bool,
    ) -> Result<bool, PolicyError> {
        policy.validate()?;
        let Some(evidence) = evidence else {
            return Ok(false);
        };
        evidence.validate()?;
        let revision = self.next_revision(now)?;
        let count = evidence.count();
        let condition = policy.condition(count);
        if self
            .confirmed_at
            .is_some_and(|last| now.saturating_sub(last) >= policy.evidence_fresh_secs)
        {
            // Historical deficit/flap/backoff facts remain useful, but an
            // unobserved interval cannot prove sustained loss or recovery.
            self.deficit_since = None;
            self.severity_since = None;
            self.confirmations = 0;
            self.counted_at = None;
            self.stable_since = None;
        }
        if count < TOTAL {
            self.stable_since = None;
            self.deficit_since.get_or_insert(now);
            if self.severity_since.is_none() || self.condition != Some(condition) {
                self.severity_since = Some(now);
                self.confirmations = 1;
                self.counted_at = Some(now);
            } else if let Some(counted_at) = self.counted_at
                && now.saturating_sub(counted_at) >= policy.confirmation_spacing_secs
            {
                self.confirmations = self.confirmations.saturating_add(1);
                self.counted_at = Some(now);
            }
        } else {
            if self.deficit_since.take().is_some() {
                self.flaps = self.flaps.saturating_add(1);
                let delay = policy
                    .cooldown_secs
                    .saturating_mul(1u64 << self.flaps.min(policy.flap_exponent_max));
                self.cooldown_until = self.cooldown_until.max(now.saturating_add(delay));
            }
            self.severity_since = None;
            self.confirmations = 0;
            self.counted_at = None;
            let since = *self.stable_since.get_or_insert(now);
            if now.saturating_sub(since) >= policy.cooldown_secs {
                self.flaps = 0;
                if !preserve_backoff {
                    self.failed_attempts = 0;
                    self.retry_at = 0;
                }
            }
        }
        self.condition = Some(condition);
        self.evidence = Some(evidence);
        self.confirmed_at = Some(now);
        self.updated_at = now;
        self.revision = revision;
        Ok(true)
    }

    /// Scheduling permission only; a repair must still reconstruct and verify
    /// its source. Critical means current observations lack eight remote pieces,
    /// never that permanent loss is established or old receipts can be discarded.
    pub(crate) fn automatic_due(
        &self,
        now: u64,
        policy: &RepairPolicy,
    ) -> Result<Option<u64>, PolicyError> {
        policy.validate()?;
        self.validate()?;
        if now < self.updated_at {
            return Ok(None);
        }
        let (Some(condition), Some(confirmed), Some(since)) =
            (self.condition, self.confirmed_at, self.severity_since)
        else {
            return Ok(None);
        };
        if self.confirmations < policy.required_confirmations
            || self
                .evidence
                .is_none_or(|evidence| policy.condition(evidence.count()) != condition)
            || now.saturating_sub(confirmed) >= policy.evidence_fresh_secs
        {
            return Ok(None);
        }
        Ok(Some(
            since
                .saturating_add(policy.grace(condition))
                .max(self.cooldown_until)
                .max(self.retry_at),
        ))
    }

    pub(crate) fn attempt_finished(
        &mut self,
        now: u64,
        success: bool,
        policy: &RepairPolicy,
    ) -> Result<(), PolicyError> {
        policy.validate()?;
        let revision = self.next_revision(now)?;
        if success {
            self.failed_attempts = 0;
            self.retry_at = 0;
            self.cooldown_until = self
                .cooldown_until
                .max(now.saturating_add(policy.cooldown_secs));
        } else {
            self.failed_attempts = self.failed_attempts.saturating_add(1);
            let delay = policy
                .retry_base_secs
                .saturating_mul(1u64 << self.failed_attempts.saturating_sub(1).min(32))
                .min(policy.retry_max_secs);
            self.retry_at = now.saturating_add(delay);
        }
        self.updated_at = now;
        self.revision = revision;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn state() -> StripeRepairState {
        StripeRepairState::new(
            RepairKey {
                file: Uuid::from_u128(1),
                version: Uuid::from_u128(2),
                stripe: 0,
            },
            0,
        )
    }
    fn evidence(pieces: u8) -> RepairEvidence {
        RepairEvidence {
            verified_pieces: pieces,
            independent_accounts: pieces,
            require_independent: true,
        }
    }
    #[test]
    fn sleeping_host_recovers_without_a_job_and_flapping_extends_cooldown() {
        let policy = RepairPolicy::default();
        let mut state = state();
        state.observe(Some(evidence(14)), 0, &policy).unwrap();
        state.observe(Some(evidence(11)), 100, &policy).unwrap();
        assert_eq!(state.automatic_due(100, &policy).unwrap(), None);
        state.observe(Some(evidence(14)), 120, &policy).unwrap();
        assert_eq!(state.automatic_due(120, &policy).unwrap(), None);
        assert_eq!(state.flaps, 1);
        let cooldown = state.cooldown_until;
        state.observe(Some(evidence(8)), 130, &policy).unwrap();
        state.observe(Some(evidence(8)), 160, &policy).unwrap();
        assert_eq!(state.automatic_due(160, &policy).unwrap(), Some(cooldown));
        state.observe(Some(evidence(14)), 170, &policy).unwrap();
        assert_eq!(state.flaps, 2);
        assert!(state.cooldown_until > cooldown);
    }
    #[test]
    fn sustained_loss_requires_spaced_confirmations_and_unknown_does_not_refresh() {
        let policy = RepairPolicy {
            evidence_fresh_secs: 600,
            ..RepairPolicy::default()
        };
        let mut state = state();
        state.observe(Some(evidence(8)), 10, &policy).unwrap();
        for at in 11..40 {
            state.observe(Some(evidence(8)), at, &policy).unwrap();
        }
        assert_eq!(state.confirmations, 1);
        state.observe(Some(evidence(8)), 40, &policy).unwrap();
        assert_eq!(state.automatic_due(40, &policy).unwrap(), Some(310));
        let before = state.clone();
        assert!(!state.observe(None, 1000, &policy).unwrap());
        assert_eq!(state, before);
        assert_eq!(state.automatic_due(640, &policy).unwrap(), None);
        state.observe(Some(evidence(8)), 1000, &policy).unwrap();
        assert_eq!(state.automatic_due(1000, &policy).unwrap(), None);
        assert_eq!(state.deficit_since, Some(1000));
        state.observe(Some(evidence(8)), 1030, &policy).unwrap();
        assert_eq!(state.automatic_due(1030, &policy).unwrap(), Some(1300));
    }
    #[test]
    fn rollback_and_bad_evidence_leave_state_unchanged_and_cannot_schedule() {
        let policy = RepairPolicy::default();
        let mut state = state();
        state.observe(Some(evidence(9)), 100, &policy).unwrap();
        state.observe(Some(evidence(9)), 130, &policy).unwrap();
        let before = state.clone();
        assert_eq!(
            state.observe(Some(evidence(9)), 129, &policy),
            Err(PolicyError::ClockRegression)
        );
        assert_eq!(state.automatic_due(129, &policy).unwrap(), None);
        assert_eq!(
            state.observe(Some(evidence(15)), 150, &policy),
            Err(PolicyError::Evidence)
        );
        assert_eq!(state, before);
        state.revision = u64::MAX;
        let before = state.clone();
        assert_eq!(
            state.attempt_finished(150, false, &policy),
            Err(PolicyError::RevisionExhausted)
        );
        assert_eq!(state, before);
    }
    #[test]
    fn retries_cap_and_success_does_not_fabricate_healthy_observations() {
        let policy = RepairPolicy::default();
        let mut state = state();
        state.observe(Some(evidence(7)), 10, &policy).unwrap();
        state.observe(Some(evidence(7)), 40, &policy).unwrap();
        assert_eq!(state.condition, Some(RepairCondition::Critical));
        assert_eq!(state.automatic_due(40, &policy).unwrap(), Some(70));
        for at in 40..80 {
            state.attempt_finished(at, false, &policy).unwrap();
        }
        assert_eq!(state.retry_at, 79 + policy.retry_max_secs);
        state.attempt_finished(80, true, &policy).unwrap();
        assert_eq!(state.condition, Some(RepairCondition::Critical));
        assert_eq!(state.confirmed_at, Some(40));
        assert_eq!(
            state.automatic_due(80, &policy).unwrap(),
            Some(80 + policy.cooldown_secs)
        );
        assert_eq!(state.failed_attempts, 0);
    }
    #[test]
    fn private_counts_do_not_claim_public_diversity_and_priority_is_explicit() {
        let policy = RepairPolicy::default();
        let mut public = state();
        let mut private = state();
        let evidence = RepairEvidence {
            verified_pieces: 14,
            independent_accounts: 1,
            require_independent: true,
        };
        public.observe(Some(evidence), 1, &policy).unwrap();
        private
            .observe(
                Some(RepairEvidence {
                    require_independent: false,
                    ..evidence
                }),
                1,
                &policy,
            )
            .unwrap();
        assert_eq!(public.condition, Some(RepairCondition::Critical));
        assert_eq!(private.condition, Some(RepairCondition::Healthy));
        assert!(private.deficit_since.is_none());
        assert!(RepairCondition::Critical.priority() < RepairCondition::Urgent.priority());
        assert!(RepairCondition::Urgent.priority() < RepairCondition::Watch.priority());
    }
    #[test]
    fn a_new_critical_band_requires_its_own_grace_and_confirmations() {
        let policy = RepairPolicy::default();
        let mut state = state();
        state.observe(Some(evidence(13)), 0, &policy).unwrap();
        state.observe(Some(evidence(13)), 30, &policy).unwrap();
        state.observe(Some(evidence(7)), 60, &policy).unwrap();
        assert_eq!(state.deficit_since, Some(0));
        assert_eq!(state.severity_since, Some(60));
        assert_eq!(state.automatic_due(60, &policy).unwrap(), None);
        state.observe(Some(evidence(7)), 90, &policy).unwrap();
        assert_eq!(state.automatic_due(90, &policy).unwrap(), Some(120));
        state.observe(Some(evidence(9)), 100, &policy).unwrap();
        assert_eq!(state.automatic_due(100, &policy).unwrap(), None);
    }
    #[test]
    fn an_unknown_recovery_gap_does_not_clear_flaps_or_retry_history() {
        let policy = RepairPolicy::default();
        let mut state = state();
        state.observe(Some(evidence(8)), 10, &policy).unwrap();
        state.observe(Some(evidence(14)), 20, &policy).unwrap();
        state.attempt_finished(21, false, &policy).unwrap();
        let before = state.clone();
        state.observe(None, 10000, &policy).unwrap();
        assert_eq!(state, before);
        state.observe(Some(evidence(14)), 10000, &policy).unwrap();
        assert_eq!(state.stable_since, Some(10000));
        assert_eq!(state.flaps, before.flaps);
        assert_eq!(state.failed_attempts, before.failed_attempts);
        assert_eq!(state.retry_at, before.retry_at);
    }
    #[test]
    fn contradictory_persisted_health_cannot_authorize_a_job() {
        let policy = RepairPolicy::default();
        let mut full = state();
        full.observe(Some(evidence(14)), 100, &policy).unwrap();
        full.deficit_since = Some(90);
        full.severity_since = Some(90);
        full.counted_at = Some(100);
        full.confirmations = 2;
        full.stable_since = None;
        full.condition = Some(RepairCondition::Critical);
        assert_eq!(full.automatic_due(100, &policy), Err(PolicyError::Record));
        let mut empty = state();
        empty.stable_since = Some(0);
        assert_eq!(empty.validate(), Err(PolicyError::Record));
        let mut critical = state();
        critical.observe(Some(evidence(7)), 100, &policy).unwrap();
        critical.condition = Some(RepairCondition::Healthy);
        assert_eq!(critical.validate(), Err(PolicyError::Record));
    }
    #[test]
    fn changed_thresholds_require_a_fresh_band_assessment() {
        let policy = RepairPolicy::default();
        let mut state = state();
        state.observe(Some(evidence(12)), 0, &policy).unwrap();
        state.observe(Some(evidence(12)), 30, &policy).unwrap();
        let updated = RepairPolicy {
            healthy_min: 13,
            ..policy
        };
        assert_eq!(state.automatic_due(30, &updated).unwrap(), None);
        state.observe(Some(evidence(12)), 40, &updated).unwrap();
        assert_eq!(state.condition, Some(RepairCondition::Watch));
        assert_eq!(state.automatic_due(40, &updated).unwrap(), None);
    }

    #[test]
    fn persisted_roundtrip_preserves_backoff_and_record_validation() {
        let policy = RepairPolicy::default();
        let mut state = state();
        state.observe(Some(evidence(8)), 10, &policy).unwrap();
        state.observe(Some(evidence(8)), 40, &policy).unwrap();
        state.attempt_finished(45, false, &policy).unwrap();
        let bytes = postcard::to_allocvec(&state).unwrap();
        let restored: StripeRepairState = postcard::from_bytes(&bytes).unwrap();
        restored.validate().unwrap();
        assert_eq!(restored, state);
        assert_eq!(
            restored.automatic_due(50, &policy),
            state.automatic_due(50, &policy)
        );
        let mut invalid = restored;
        invalid.counted_at = Some(1000);
        assert_eq!(invalid.validate(), Err(PolicyError::Record));
        let mut invalid = policy;
        invalid.required_confirmations = 1;
        assert_eq!(invalid.validate(), Err(PolicyError::Configuration));
    }

    #[test]
    fn test_flapping_peer_does_not_trigger_repair_storm() {
        let policy = RepairPolicy::default();
        let mut state = state();

        // Simulate a peer flapping online/offline 10 times in 60 seconds (every 3 seconds)
        // 13 pieces (1 offline) -> 14 pieces (recovered) -> 13 -> 14 ...
        let mut current_time = 1000u64;
        for cycle in 0..10 {
            // Drop: 13 shards available (degraded)
            current_time += 3;
            state
                .observe(Some(evidence(13)), current_time, &policy)
                .unwrap();
            // Must NOT be scheduled for repair because required confirmations (2 spaced by 30s) and grace period are not met
            assert_eq!(
                state.automatic_due(current_time, &policy).unwrap(),
                None,
                "Cycle {}: Dropping peer must not trigger premature repair",
                cycle
            );

            // Recovery: 14 shards available (healthy again)
            current_time += 3;
            state
                .observe(Some(evidence(14)), current_time, &policy)
                .unwrap();
            assert_eq!(
                state.automatic_due(current_time, &policy).unwrap(),
                None,
                "Cycle {}: Recovered peer must not trigger repair",
                cycle
            );
            // Flap count must increment
            assert_eq!(state.flaps, (cycle + 1) as u8);
            // Cooldown must be extended into the future
            assert!(state.cooldown_until > current_time);
            // Confirmations must be reset to 0
            assert_eq!(state.confirmations, 0);
        }

        // Verify that after 10 flaps in 60s, state has 10 flaps and repair was NEVER scheduled
        assert_eq!(state.flaps, 10);
        assert_eq!(state.automatic_due(current_time, &policy).unwrap(), None);
    }

    #[test]
    fn healthy_grace_is_24h_while_urgent_stays_5m() {
        let policy = RepairPolicy::default();
        assert_eq!(policy.healthy_grace_secs, 24 * 60 * 60);
        assert_eq!(policy.watch_grace_secs, 30 * 60);
        assert_eq!(policy.urgent_grace_secs, 5 * 60);
        assert_eq!(policy.critical_grace_secs, 60);

        // Healthy (12..13) waits full 24h (86400s) before scheduling repair
        let mut healthy = state();
        healthy.observe(Some(evidence(12)), 100, &policy).unwrap();
        healthy.observe(Some(evidence(12)), 130, &policy).unwrap();
        assert_eq!(
            healthy.automatic_due(130, &policy).unwrap(),
            Some(100 + 24 * 60 * 60)
        );

        // Urgent (8..9) schedules after 5m (300s)
        let mut urgent = state();
        urgent.observe(Some(evidence(8)), 100, &policy).unwrap();
        urgent.observe(Some(evidence(8)), 130, &policy).unwrap();
        assert_eq!(
            urgent.automatic_due(130, &policy).unwrap(),
            Some(100 + 5 * 60)
        );
    }

    #[test]
    fn open_alpha_rebalance_preserves_failed_attempts_across_healthy_cooldown() {
        let policy = RepairPolicy::default();
        let mut st = state();
        let mut now = 1_000u64;
        // Initial healthy observation seeds stable_since.
        st.observe_with_preserve_backoff(Some(evidence(14)), now, &policy, true)
            .unwrap();

        // Simulate 5 consecutive InsufficientCredit failures spaced across cooldown boundaries:
        // failed_attempts must escalate 1 -> 2 -> 3 -> 4 -> 5 without resetting to 0.
        const CREDIT_STEPS: [u64; 5] = [600, 1800, 3600, 14400, 21600];
        for (i, expected_delay) in CREDIT_STEPS.iter().enumerate() {
            st.attempt_finished(now, false, &policy).unwrap();
            assert_eq!(st.failed_attempts, (i + 1) as u8);
            let step_idx =
                (st.failed_attempts.saturating_sub(1) as usize).min(CREDIT_STEPS.len() - 1);
            assert_eq!(CREDIT_STEPS[step_idx], *expected_delay);

            // Advance past cooldown_secs and re-observe Healthy (14/14) with preserve_backoff=true.
            now += (*expected_delay).max(policy.cooldown_secs);
            st.observe_with_preserve_backoff(Some(evidence(14)), now, &policy, true)
                .unwrap();
            assert_eq!(
                st.failed_attempts,
                (i + 1) as u8,
                "open-alpha rebalance must preserve failed_attempts across cooldown"
            );
        }

        // Normal healthy observations (`preserve_backoff = false`) still clear failed_attempts
        // once a fresh continuous stable window spans `cooldown_secs`.
        st.observe(Some(evidence(14)), now, &policy).unwrap();
        st.observe(Some(evidence(14)), now + policy.cooldown_secs / 2, &policy)
            .unwrap();
        st.observe(Some(evidence(14)), now + policy.cooldown_secs, &policy)
            .unwrap();
        assert_eq!(st.failed_attempts, 0);
        assert_eq!(st.retry_at, 0);
    }
}
