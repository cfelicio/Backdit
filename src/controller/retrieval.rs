//! Bounded retrieval decisions. Authentication and byte verification belong to
//! OwnerTransfers; these hints never authorize a host or prove durability.
use std::{
    collections::{HashMap, HashSet},
    hash::Hash,
    time::{Duration, Instant},
};

pub(crate) const MAX_REQUESTS: usize = 9;
const HEDGE: usize = 1;
const MAX_CANDIDATES: usize = 4096;
const PIECES: usize = 14;
const MAX_QUALITY_HOSTS: usize = 128;
const FRESH_FOR: Duration = Duration::from_secs(600);
const DEFAULT_DURATION_MS: u64 = 500;
const MIN_STALL: Duration = Duration::from_millis(3000);
const MAX_STALL: Duration = Duration::from_secs(120);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Observation {
    Verified(Duration),
    Unavailable,
    InvalidData,
    // Local pressure, cancellation and shutdown cannot downgrade a host.
    Unknown,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) struct Rank {
    failures: u8,
    duration_ms: u64,
}
impl Default for Rank {
    fn default() -> Self {
        Self {
            failures: 0,
            duration_ms: DEFAULT_DURATION_MS,
        }
    }
}
struct Measured {
    rank: Rank,
    measured_duration: Option<(u64, Instant)>,
    at: Instant,
}

/// Key by the authenticated account and actual device route. Measured duration
/// includes routing, transfer and owner verification; it is not network RTT.
pub(crate) struct RetrievalQuality<K> {
    hosts: HashMap<K, Measured>,
}
impl<K> Default for RetrievalQuality<K> {
    fn default() -> Self {
        Self {
            hosts: HashMap::new(),
        }
    }
}
impl<K: Eq + Hash + Clone> RetrievalQuality<K> {
    pub(crate) fn rank(&self, host: &K, now: Instant) -> Rank {
        self.hosts
            .get(host)
            .filter(|entry| now.saturating_duration_since(entry.at) < FRESH_FOR)
            .map(|entry| Rank {
                failures: entry.rank.failures,
                duration_ms: entry
                    .measured_duration
                    .filter(|(_, at)| now.saturating_duration_since(*at) < FRESH_FOR)
                    .map(|(duration, _)| duration)
                    .unwrap_or(DEFAULT_DURATION_MS),
            })
            .unwrap_or_default()
    }

    pub(crate) fn observe(&mut self, host: K, observation: Observation, now: Instant) {
        if observation == Observation::Unknown {
            return;
        }
        self.hosts
            .retain(|_, entry| now.saturating_duration_since(entry.at) < FRESH_FOR);
        if !self.hosts.contains_key(&host)
            && self.hosts.len() == MAX_QUALITY_HOSTS
            && let Some(oldest) = self
                .hosts
                .iter()
                .min_by_key(|(_, entry)| entry.at)
                .map(|(host, _)| host.clone())
        {
            self.hosts.remove(&oldest);
        }
        let entry = self.hosts.entry(host).or_insert(Measured {
            rank: Rank::default(),
            measured_duration: None,
            at: now,
        });
        match observation {
            Observation::Verified(duration) => {
                let sample = duration.as_millis().clamp(1, MAX_STALL.as_millis()) as u64;
                let estimate = entry
                    .measured_duration
                    .filter(|(_, at)| now.saturating_duration_since(*at) < FRESH_FOR)
                    .map(|(old, _)| (old * 3 + sample) / 4)
                    .unwrap_or(sample);
                entry.measured_duration = Some((estimate, now));
                entry.rank = Rank {
                    failures: 0,
                    duration_ms: estimate,
                };
            }
            Observation::Unavailable | Observation::InvalidData => {
                entry.rank.failures = entry.rank.failures.saturating_add(1);
            }
            Observation::Unknown => unreachable!(),
        }
        entry.at = now;
    }

    fn stall_after(&self, host: &K, now: Instant) -> Duration {
        Duration::from_millis(self.rank(host, now).duration_ms.saturating_mul(6))
            .clamp(MIN_STALL, MAX_STALL)
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Candidate<K> {
    /// Index in the caller's immutable, receipt-bound candidate list.
    pub(crate) token: usize,
    pub(crate) piece: usize,
    pub(crate) host: K,
    pub(crate) account: [u8; 32],
}
struct Active<K> {
    candidate: Candidate<K>,
    started: Option<Instant>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum PlannerError {
    Demand,
    Candidates,
    Start,
}

/// Demand tracks verified distinct pieces, never receipts, starts or duplicates.
/// One extra piece is allowed subject to the shared eight-operation ceiling.
/// A stalled request can be canceled to make room; cancellation is not host blame.
pub(crate) struct RetrievalPlanner<K> {
    pending: Vec<Candidate<K>>,
    active: HashMap<usize, Active<K>>,
    complete: HashSet<usize>,
    remaining: usize,
}
impl<K: Eq + Hash + Clone> RetrievalPlanner<K> {
    pub(crate) fn new(candidates: Vec<Candidate<K>>, needed: usize) -> Result<Self, PlannerError> {
        if needed == 0 || needed > 8 {
            return Err(PlannerError::Demand);
        }
        let mut tokens = HashSet::new();
        if candidates.len() > MAX_CANDIDATES
            || candidates
                .iter()
                .any(|candidate| candidate.piece >= PIECES || !tokens.insert(candidate.token))
        {
            return Err(PlannerError::Candidates);
        }
        Ok(Self {
            pending: candidates,
            active: HashMap::new(),
            complete: HashSet::new(),
            remaining: needed,
        })
    }

    pub(crate) fn remaining(&self) -> usize {
        self.remaining
    }

    pub(crate) fn next(&self, quality: &RetrievalQuality<K>, now: Instant) -> Option<usize> {
        if self.remaining == 0 || self.active.len() >= (self.remaining + HEDGE).min(MAX_REQUESTS) {
            return None;
        }
        self.pending
            .iter()
            .filter(|candidate| self.eligible(candidate))
            .min_by_key(|candidate| {
                (
                    self.active
                        .values()
                        .any(|active| active.candidate.account == candidate.account),
                    quality.rank(&candidate.host, now),
                    candidate.piece,
                    candidate.token,
                )
            })
            .map(|candidate| candidate.token)
    }

    fn eligible(&self, candidate: &Candidate<K>) -> bool {
        !self.complete.contains(&candidate.piece)
            && !self.active.values().any(|active| {
                active.candidate.piece == candidate.piece || active.candidate.host == candidate.host
            })
    }

    #[cfg(test)]
    pub(crate) fn start(
        &mut self,
        token: usize,
        now: Instant,
    ) -> Result<Candidate<K>, PlannerError> {
        let candidate = self.queue(token)?;
        self.admitted(token, now);
        Ok(candidate)
    }

    pub(crate) fn admitted(&mut self, token: usize, now: Instant) {
        if let Some(active) = self.active.get_mut(&token) {
            active.started.get_or_insert(now);
        }
    }

    pub(crate) fn queue(&mut self, token: usize) -> Result<Candidate<K>, PlannerError> {
        if self.remaining == 0 || self.active.len() >= (self.remaining + HEDGE).min(MAX_REQUESTS) {
            return Err(PlannerError::Start);
        }
        let index = self
            .pending
            .iter()
            .position(|candidate| candidate.token == token)
            .ok_or(PlannerError::Start)?;
        if !self.eligible(&self.pending[index]) {
            return Err(PlannerError::Start);
        }
        let candidate = self.pending.swap_remove(index);
        self.active.insert(
            token,
            Active {
                candidate: candidate.clone(),
                started: None,
            },
        );
        Ok(candidate)
    }

    pub(crate) fn finish(&mut self, token: usize, verified: bool) -> Option<Candidate<K>> {
        let active = self.active.remove(&token)?;
        if verified && self.complete.insert(active.candidate.piece) {
            self.remaining = self.remaining.saturating_sub(1);
            self.pending
                .retain(|candidate| candidate.piece != active.candidate.piece);
        }
        Some(active.candidate)
    }

    pub(crate) fn next_stall(
        &self,
        quality: &RetrievalQuality<K>,
        now: Instant,
    ) -> Option<(usize, Instant)> {
        self.active
            .iter()
            .filter_map(|(token, active)| {
                active.started.map(|started| {
                    (
                        *token,
                        started + quality.stall_after(&active.candidate.host, now),
                    )
                })
            })
            .min_by_key(|(token, deadline)| (*deadline, *token))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn candidate(piece: usize, host: u16, account: u8) -> Candidate<u16> {
        Candidate {
            token: host as usize,
            piece,
            host,
            account: [account; 32],
        }
    }
    fn fourteen() -> Vec<Candidate<u16>> {
        (0..14)
            .map(|piece| candidate(piece, piece as u16, piece as u8))
            .collect()
    }

    #[test]
    fn local_admission_wait_has_no_host_stall_deadline() {
        let now = Instant::now();
        let quality = RetrievalQuality::default();
        let mut planner = RetrievalPlanner::new(fourteen(), 8).unwrap();
        for token in 0..9 {
            planner.queue(token).unwrap();
        }
        assert!(
            planner
                .next_stall(&quality, now + Duration::from_secs(3600))
                .is_none()
        );
        assert!(planner.next(&quality, now).is_none());
        let admitted = now + Duration::from_secs(3600);
        planner.admitted(0, admitted);
        assert_eq!(
            planner.next_stall(&quality, admitted),
            Some((0, admitted + MIN_STALL))
        );
        planner.finish(0, false);
        planner.admitted(0, admitted + Duration::from_secs(1));
        assert!(planner.next_stall(&quality, admitted).is_none());
        assert!(planner.next(&quality, admitted).is_some());
    }

    #[test]
    fn demand_one_starts_only_two_distinct_pieces_and_stops_at_success() {
        let now = Instant::now();
        let quality = RetrievalQuality::default();
        let mut planner = RetrievalPlanner::new(fourteen(), 1).unwrap();
        for token in [0, 1] {
            assert_eq!(planner.next(&quality, now), Some(token));
            planner.start(token, now).unwrap();
        }
        assert_eq!(planner.next(&quality, now), None);
        assert!(planner.start(2, now).is_err());
        planner.finish(1, true).unwrap();
        assert_eq!(planner.remaining(), 0);
        assert_eq!(planner.next(&quality, now), None);
        assert!(planner.finish(1, true).is_none());
        assert_eq!(planner.remaining(), 0);
        // A late, independently valid hedge must not reopen satisfied demand.
        planner.finish(0, true).unwrap();
        assert_eq!(planner.remaining(), 0);
        assert_eq!(planner.next(&quality, now), None);
        assert!(planner.start(2, now).is_err());
    }

    #[test]
    fn eight_piece_restore_respects_capacity_and_has_only_one_success_path_hedge() {
        let now = Instant::now();
        let quality = RetrievalQuality::default();
        let mut planner = RetrievalPlanner::new(fourteen(), 8).unwrap();
        // Start 8 primary requests + 1 initial hedge = 9 requests total (strictly <= MAX_REQUESTS = 9)
        for token in 0..9 {
            let next_token = planner.next(&quality, now).unwrap();
            assert_eq!(next_token, token);
            planner.start(next_token, now).unwrap();
            assert!(planner.active.contains_key(&token));
        }
        // Candidate 10 must NOT be dispatched
        assert_eq!(planner.next(&quality, now), None);
        // Complete 8 requests
        for token in 1..9 {
            planner.finish(token, true).unwrap();
        }
        assert_eq!(planner.remaining(), 0);
        assert_eq!(planner.next(&quality, now), None);
        // The original slow request 0 is still active
        assert_eq!(planner.active.len(), 1);
        assert_eq!(planner.active[&0].candidate.piece, 0);
    }

    #[test]
    fn test_hedged_retrieval_does_not_overdial_on_high_rtt() {
        let now = Instant::now();
        let mut quality = RetrievalQuality::default();

        // Simulate high WAN latency (e.g. 250ms RTT) across all 14 hosts
        for host_id in 0..14 {
            quality.observe(
                host_id,
                Observation::Verified(Duration::from_millis(250)),
                now,
            );
        }

        // Initialize planner for 8-piece Reed-Solomon reconstruction with 14 candidates
        let mut planner = RetrievalPlanner::new(fourteen(), 8).unwrap();

        // Initial burst must dispatch strictly K + Hedge = 8 + 1 = 9 requests
        let mut started_tokens = Vec::new();
        while let Some(token) = planner.next(&quality, now) {
            planner.start(token, now).unwrap();
            started_tokens.push(token);
        }

        assert_eq!(
            started_tokens.len(),
            9,
            "Initial burst must strictly equal 9 requests (8 primary + 1 hedge)"
        );
        assert_eq!(
            planner.active.len(),
            9,
            "In-flight requests must never exceed 9"
        );

        // Even as high RTT elapses without replies (e.g. 300ms later), next() must remain None
        // (no secondary hedges dispatched while 9 requests are outstanding)
        let later = now + Duration::from_millis(300);
        assert_eq!(
            planner.next(&quality, later),
            None,
            "Must NOT over-dial remaining hosts while 9 requests are in-flight"
        );

        // One request fails (e.g. host 0 drops)
        planner.finish(0, false);
        // Now that in-flight dropped to 8, one secondary hedge can be launched
        let hedge_token = planner.next(&quality, later);
        assert_eq!(hedge_token, Some(9));
        planner.start(9, later).unwrap();
        assert_eq!(planner.active.len(), 9);

        // Complete 8 successful requests (tokens 1..=8)
        for token in 1..=8 {
            planner.finish(token, true).unwrap();
        }

        // Demand satisfied (remaining = 0)
        assert_eq!(planner.remaining(), 0);
        assert_eq!(planner.next(&quality, later), None);
    }

    #[test]
    fn same_piece_and_same_serialized_host_never_run_concurrently() {
        let now = Instant::now();
        let quality = RetrievalQuality::default();
        let mut candidates = vec![candidate(0, 1, 1), candidate(0, 2, 2), candidate(1, 1, 1)];
        candidates[2].token = 3;
        let mut planner = RetrievalPlanner::new(candidates, 2).unwrap();
        planner.start(1, now).unwrap();
        assert_eq!(planner.next(&quality, now), None);
        assert!(planner.start(2, now).is_err());
        assert!(planner.start(3, now).is_err());
        planner.finish(1, false).unwrap();
        assert_eq!(planner.next(&quality, now), Some(2));
        planner.start(2, now).unwrap();
        planner.finish(2, true).unwrap();
        assert_eq!(planner.remaining(), 1);
        assert_eq!(planner.next(&quality, now), Some(3));
    }

    #[test]
    fn measured_results_rank_routes_but_local_unknown_does_not_change_hints() {
        let now = Instant::now();
        let mut quality = RetrievalQuality::default();
        quality.observe(0, Observation::Verified(Duration::from_millis(10)), now);
        quality.observe(1, Observation::Verified(Duration::from_millis(30)), now);
        let planner = RetrievalPlanner::new(fourteen(), 1).unwrap();
        assert_eq!(planner.next(&quality, now), Some(0));
        let rank = quality.rank(&0, now);
        quality.observe(0, Observation::Unknown, now + Duration::from_secs(1));
        assert_eq!(quality.rank(&0, now), rank);
        quality.observe(0, Observation::InvalidData, now);
        assert_eq!(planner.next(&quality, now), Some(1));
        quality.observe(1, Observation::Unavailable, now);
        assert_eq!(planner.next(&quality, now), Some(2));
        quality.observe(0, Observation::Verified(Duration::from_millis(10)), now);
        assert_eq!(planner.next(&quality, now), Some(0));
        assert_eq!(quality.rank(&0, now + FRESH_FOR), Rank::default());
    }

    #[test]
    fn active_account_diversity_precedes_latency_without_forbidding_private_hosts() {
        let now = Instant::now();
        let mut quality = RetrievalQuality::default();
        quality.observe(2, Observation::Verified(Duration::from_millis(1)), now);
        quality.observe(3, Observation::Verified(Duration::from_millis(900)), now);
        let mut planner = RetrievalPlanner::new(
            vec![candidate(0, 1, 1), candidate(1, 2, 1), candidate(2, 3, 2)],
            2,
        )
        .unwrap();
        planner.start(1, now).unwrap();
        assert_eq!(planner.next(&quality, now), Some(3));
        planner.start(3, now).unwrap();
        assert_eq!(planner.next(&quality, now), Some(2));
    }

    #[test]
    fn stall_deadlines_are_bounded_and_failure_never_satisfies_demand() {
        let now = Instant::now();
        let mut quality = RetrievalQuality::default();
        let mut planner = RetrievalPlanner::new(fourteen(), 1).unwrap();
        planner.start(0, now).unwrap();
        assert_eq!(
            planner.next_stall(&quality, now),
            Some((0, now + MIN_STALL))
        );
        quality.observe(0, Observation::Verified(Duration::from_secs(30)), now);
        assert_eq!(
            planner.next_stall(&quality, now),
            Some((0, now + MAX_STALL))
        );
        planner.finish(0, false).unwrap();
        assert_eq!(planner.remaining(), 1);
        assert_eq!(planner.next(&quality, now), Some(1));
    }

    #[test]
    fn quality_cache_is_bounded_and_old_failures_expire() {
        let now = Instant::now();
        let mut quality = RetrievalQuality::default();
        for host in 0..129u16 {
            quality.observe(
                host,
                Observation::Unavailable,
                now + Duration::from_millis(host as u64),
            );
        }
        assert_eq!(quality.hosts.len(), MAX_QUALITY_HOSTS);
        assert_eq!(quality.rank(&0, now), Rank::default());
        assert_eq!(quality.rank(&128, now + Duration::from_secs(1)).failures, 1);
        quality.observe(
            130,
            Observation::Verified(Duration::from_secs(1)),
            now + FRESH_FOR + Duration::from_secs(1),
        );
        assert_eq!(quality.hosts.len(), 1);
    }

    #[test]
    fn repeated_failures_do_not_keep_an_old_duration_alive() {
        let now = Instant::now();
        let mut quality = RetrievalQuality::default();
        quality.observe(1, Observation::Verified(MAX_STALL), now);
        for cycle in 1..=6 {
            quality.observe(
                1,
                Observation::Unavailable,
                now + Duration::from_secs(cycle * 590),
            );
        }
        let recovered = now + Duration::from_secs(3541);
        assert_eq!(quality.rank(&1, recovered).failures, 6);
        assert_eq!(quality.rank(&1, recovered).duration_ms, DEFAULT_DURATION_MS);
        quality.observe(
            1,
            Observation::Verified(Duration::from_millis(20)),
            recovered,
        );
        assert_eq!(
            quality.rank(&1, recovered),
            Rank {
                failures: 0,
                duration_ms: 20
            }
        );
        assert_eq!(quality.stall_after(&1, recovered), MIN_STALL);
    }

    #[test]
    fn invalid_demand_indices_duplicate_tokens_and_oversized_lists_are_rejected() {
        for needed in [0, 9, usize::MAX] {
            assert!(matches!(
                RetrievalPlanner::new(fourteen(), needed),
                Err(PlannerError::Demand)
            ));
        }
        assert!(matches!(
            RetrievalPlanner::new(vec![candidate(14, 1, 1)], 1),
            Err(PlannerError::Candidates)
        ));
        assert!(matches!(
            RetrievalPlanner::new(vec![candidate(0, 1, 1), candidate(1, 1, 2)], 1),
            Err(PlannerError::Candidates)
        ));
        let too_many = (0..=MAX_CANDIDATES)
            .map(|i| candidate(i % 14, i as u16, 1))
            .collect();
        assert!(matches!(
            RetrievalPlanner::new(too_many, 1),
            Err(PlannerError::Candidates)
        ));
    }
}
