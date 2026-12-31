//! Storage headroom, reserve capacity accounting, and bootstrap debt admission.
//!
//! Enforces:
//! - 20% free reserve capacity headroom (integer basis-point math)
//! - 5% aggregate host bootstrap pool
//! - 512 MiB per-account unbacked bootstrap debt cap
//! - Special admission rule for Recovery Capsules (Constraint 4)

use thiserror::Error;

use crate::config::{EconomyConfig, NetworkProfile, StorageConfig};
use crate::metadata::BilateralAccountLedger;

/// Per-account object count ceiling while relying on unbacked bootstrap debt (and floor for dust ratio).
pub const MAX_UNBACKED_OBJECTS_PER_ACCOUNT: u64 = 256;
/// Effective average object size floor (64 KiB) enforced once an account exceeds 256 objects.
pub const DUST_AVERAGE_OBJECT_FLOOR_BYTES: u64 = 65_536;
/// Minimum host-wide unbacked capsule budget (32 MiB).
pub const MIN_UNBACKED_CAPSULE_BUDGET_BYTES: u64 = 32 * 1024 * 1024;
/// Maximum host-wide unbacked capsule budget (512 MiB).
pub const MAX_UNBACKED_CAPSULE_BUDGET_BYTES: u64 = 512 * 1024 * 1024;

#[derive(Error, Debug, PartialEq, Eq)]
pub enum HeadroomError {
    #[error("Physical usable capacity exceeded: {committed} + {incoming} > {usable}")]
    PhysicalCapacityExceeded {
        committed: u64,
        incoming: u64,
        usable: u64,
    },
    #[error("Trusted account quota exceeded: hosted {hosted} > cap {cap}")]
    TrustedQuotaExceeded { hosted: u64, cap: u64 },
    #[error("Per-account bootstrap debt cap exceeded: unbacked {unbacked} > cap {cap}")]
    AccountDebtCapExceeded { unbacked: u64, cap: u64 },
    #[error("Aggregate bootstrap pool limit exceeded: {current} + {incoming} > {limit}")]
    BootstrapPoolExceeded {
        current: u64,
        incoming: u64,
        limit: u64,
    },
    #[error(
        "Per-subnet bootstrap debt limit exceeded ({subnet}): {current} + {incoming} > {limit}"
    )]
    SubnetBootstrapDebtExceeded {
        subnet: String,
        current: u64,
        incoming: u64,
        limit: u64,
    },
    #[error("Unbacked capsule budget exceeded: {current} + {incoming} > {limit}")]
    UnbackedCapsuleBudgetExceeded {
        current: u64,
        incoming: u64,
        limit: u64,
    },
    #[error("Per-account object count quota exceeded: {objects} > {cap}")]
    DustObjectQuotaExceeded { objects: u64, cap: u64 },
    #[error("Peer is cryptographically banned and cannot store shards")]
    PeerCryptographicallyBanned,
    #[error("Unbacked starter loan denied: {reason}")]
    StarterLoanIneligible { reason: &'static str },
}

/// Per-partner admission context computed from local `PeerStats` and reachability state.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct PartnerAdmissionContext {
    /// Uptime- and disk-tapered elastic surplus multiplier (`>= 1.0`).
    pub elastic_multiplier: f64,
    /// True when the peer has verified inbound reachability (`9010`) and offers non-zero storage.
    pub starter_loan_eligible: bool,
    /// True when the peer is under a local cryptographic `SoftBan` or `HardBan`.
    pub cryptographically_banned: bool,
}

impl Default for PartnerAdmissionContext {
    fn default() -> Self {
        Self {
            elastic_multiplier: 1.0,
            starter_loan_eligible: true,
            cryptographically_banned: false,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StorageHeadroomSnapshot {
    pub total_capacity_bytes: u64,
    pub usable_capacity_bytes: u64,
    pub committed_hosted_bytes: u64,
    pub available_capacity_bytes: u64,
    pub bootstrap_pool_limit_bytes: u64,
    pub total_bootstrap_debt_bytes: u64,
    pub remaining_bootstrap_pool_bytes: u64,
}

impl StorageHeadroomSnapshot {
    pub fn compute(
        config: &StorageConfig,
        committed_hosted_bytes: u64,
        total_bootstrap_debt_bytes: u64,
    ) -> Self {
        Self::compute_for_profile(
            config,
            NetworkProfile::Desktop,
            committed_hosted_bytes,
            total_bootstrap_debt_bytes,
        )
    }

    pub fn compute_for_profile(
        config: &StorageConfig,
        profile: NetworkProfile,
        committed_hosted_bytes: u64,
        total_bootstrap_debt_bytes: u64,
    ) -> Self {
        let total_capacity_bytes =
            if config.offered_storage_gb.is_some() || profile == NetworkProfile::Bootstrap {
                config.total_capacity_bytes_for(profile)
            } else {
                config.total_capacity_bytes()
            };
        let usable_capacity_bytes =
            if config.offered_storage_gb.is_some() || profile == NetworkProfile::Bootstrap {
                config.usable_capacity_bytes_for(profile)
            } else {
                config.usable_capacity_bytes()
            };
        let available_capacity_bytes = usable_capacity_bytes.saturating_sub(committed_hosted_bytes);
        let bootstrap_pool_limit_bytes =
            if config.offered_storage_gb.is_some() || profile == NetworkProfile::Bootstrap {
                config.bootstrap_pool_limit_bytes_for(profile)
            } else {
                config.bootstrap_pool_limit_bytes()
            };
        let remaining_bootstrap_pool_bytes =
            bootstrap_pool_limit_bytes.saturating_sub(total_bootstrap_debt_bytes);

        Self {
            total_capacity_bytes,
            usable_capacity_bytes,
            committed_hosted_bytes,
            available_capacity_bytes,
            bootstrap_pool_limit_bytes,
            total_bootstrap_debt_bytes,
            remaining_bootstrap_pool_bytes,
        }
    }

    /// Evaluates admission for an incoming shard upload.
    pub fn admit_shard_store(
        &self,
        config: &StorageConfig,
        ledger: &BilateralAccountLedger,
        incoming_bytes: u64,
    ) -> Result<(), HeadroomError> {
        self.admit_shard_store_with_economy(config, None, ledger, incoming_bytes)
    }

    /// Evaluates admission for an incoming shard upload, applying any explicit
    /// `[[economy.trusted_accounts]]` quota for `ledger.remote_account`.
    pub fn admit_shard_store_with_economy(
        &self,
        config: &StorageConfig,
        economy: Option<&EconomyConfig>,
        ledger: &BilateralAccountLedger,
        incoming_bytes: u64,
    ) -> Result<(), HeadroomError> {
        self.admit_shard_store_with_context(
            config,
            economy,
            ledger,
            incoming_bytes,
            PartnerAdmissionContext::default(),
        )
    }

    /// Evaluates admission for an incoming shard upload with full bilateral context:
    /// - Rejects cryptographically banned peers (`SoftBan` / `HardBan`)
    /// - Applies uptime- and disk-tapered `elastic_multiplier` on `bytes_stored_by_peer`
    /// - Smooth starter headroom **Floor** (`max(total_backed_bytes, max_bootstrap_debt_bytes)`):
    ///   small reciprocation monotonically reduces starter-pool consumption with zero `cap: 0`
    ///   cliff, while partners with `total_backed_bytes >= max_bootstrap_debt_bytes` graduate
    ///   completely out of the 5% starter pool
    /// - Gates starter loans on reachability, non-zero offered storage, and `!evicted_for_non_recip`
    pub fn admit_shard_store_with_context(
        &self,
        config: &StorageConfig,
        economy: Option<&EconomyConfig>,
        ledger: &BilateralAccountLedger,
        incoming_bytes: u64,
        ctx: PartnerAdmissionContext,
    ) -> Result<(), HeadroomError> {
        // 0. Cryptographic ban rejection (never triggered solely by transient offline status)
        if ctx.cryptographically_banned {
            return Err(HeadroomError::PeerCryptographicallyBanned);
        }

        // 1. Physical usable capacity check (always enforced, even for trusted accounts)
        if self.committed_hosted_bytes.saturating_add(incoming_bytes) > self.usable_capacity_bytes {
            return Err(HeadroomError::PhysicalCapacityExceeded {
                committed: self.committed_hosted_bytes,
                incoming: incoming_bytes,
                usable: self.usable_capacity_bytes,
            });
        }

        // 2. Explicit trusted account quota replaces bilateral credit cap & 5% pool
        if let Some(trusted) = economy.and_then(|cfg| cfg.trusted_quota(&ledger.remote_account)) {
            let new_hosted = ledger.bytes_hosted_for_peer.saturating_add(incoming_bytes);
            if new_hosted > trusted.max_hosted_bytes() {
                return Err(HeadroomError::TrustedQuotaExceeded {
                    hosted: new_hosted,
                    cap: trusted.max_hosted_bytes(),
                });
            }
            return Ok(());
        }

        // 3. Economic prepaid credit and elastic reciprocal backing calculation
        // Converts prepaid byte-seconds into credit-backed bytes over a 30-day spend horizon.
        let credit_backed_bytes: u64 = if ledger.balance_byte_seconds < 0 {
            (ledger.balance_byte_seconds.unsigned_abs()
                / crate::metadata::bilateral::SPEND_HORIZON_SECS)
                .min(u64::MAX as u128) as u64
        } else {
            0
        };
        let mult = if ctx.elastic_multiplier.is_finite() {
            ctx.elastic_multiplier.max(1.0)
        } else {
            1.0
        };
        let elastic_stored_bytes = ((ledger.bytes_stored_by_peer as f64) * mult)
            .floor()
            .min(u64::MAX as f64) as u64;
        let total_backed_bytes = elastic_stored_bytes.saturating_add(credit_backed_bytes);
        let new_hosted = ledger.bytes_hosted_for_peer.saturating_add(incoming_bytes);
        let new_unbacked_bytes = new_hosted.saturating_sub(total_backed_bytes);

        // Completely backed by reciprocity (with elastic multiplier) or prepaid credit
        if new_unbacked_bytes == 0 {
            return Ok(());
        }

        // 4. Starter-pool graduation (Floor formula: `max(total_backed_bytes, starter_floor)`):
        // Partners whose backing already meets or exceeds `max_bootstrap_debt_bytes` (64 MiB)
        // have graduated completely out of the 5% starter pool — any excess above their elastic
        // + prepaid backing is rejected with `cap: 0`, preserving isolation on elastic taper.
        if total_backed_bytes >= config.max_bootstrap_debt_bytes {
            return Err(HeadroomError::AccountDebtCapExceeded {
                unbacked: new_unbacked_bytes,
                cap: 0,
            });
        }

        // 5. Reachability, non-zero storage, and post-eviction cooldown gate on unbacked starter loans
        if ledger.evicted_for_non_recip {
            return Err(HeadroomError::StarterLoanIneligible {
                reason: "account previously evicted for non-reciprocity or cryptographic ban",
            });
        }
        if !ctx.starter_loan_eligible {
            return Err(HeadroomError::StarterLoanIneligible {
                reason: "peer lacks verified inbound reachability or non-zero offered storage",
            });
        }

        // 6. Smooth starter-floor cap (`max(total_backed_bytes, max_bootstrap_debt_bytes)`) &
        // 5% aggregate starter pool.
        let allowed_unbacked_cap = config
            .max_bootstrap_debt_bytes
            .saturating_sub(total_backed_bytes);
        if new_hosted > total_backed_bytes.max(config.max_bootstrap_debt_bytes) {
            return Err(HeadroomError::AccountDebtCapExceeded {
                unbacked: new_unbacked_bytes,
                cap: allowed_unbacked_cap,
            });
        }

        let new_pool_contribution = new_hosted
            .min(config.max_bootstrap_debt_bytes)
            .saturating_sub(total_backed_bytes);
        let prev_pool_contribution = ledger
            .bootstrap_debt_bytes
            .min(config.max_bootstrap_debt_bytes);
        let unbacked_delta = new_pool_contribution.saturating_sub(prev_pool_contribution);
        if self
            .total_bootstrap_debt_bytes
            .saturating_add(unbacked_delta)
            > self.bootstrap_pool_limit_bytes
        {
            return Err(HeadroomError::BootstrapPoolExceeded {
                current: self.total_bootstrap_debt_bytes,
                incoming: unbacked_delta,
                limit: self.bootstrap_pool_limit_bytes,
            });
        }

        Ok(())
    }

    /// Evaluates admission for an incoming Recovery Capsule store/update.
    ///
    /// Implements Constraint 4:
    /// Recovery capsules (<= 16 MiB) are admitted as long as physical usable capacity permits,
    /// even if the account's shard bootstrap debt cap is full.
    pub fn admit_capsule_store(&self, net_incoming_bytes: u64) -> Result<(), HeadroomError> {
        if self
            .committed_hosted_bytes
            .saturating_add(net_incoming_bytes)
            > self.usable_capacity_bytes
        {
            return Err(HeadroomError::PhysicalCapacityExceeded {
                committed: self.committed_hosted_bytes,
                incoming: net_incoming_bytes,
                usable: self.usable_capacity_bytes,
            });
        }
        Ok(())
    }

    /// Host-wide unbacked capsule budget (`1%` of `usable_capacity_bytes`, clamped to `32 MiB ..= 512 MiB`).
    pub fn unbacked_capsule_budget_bytes(&self) -> u64 {
        (self.usable_capacity_bytes / 100).clamp(
            MIN_UNBACKED_CAPSULE_BUDGET_BYTES,
            MAX_UNBACKED_CAPSULE_BUDGET_BYTES,
        )
    }

    /// Relayed unbacked starter-pool cap (`25%` of the 5% bootstrap pool, floored at `max_bootstrap_debt_bytes`).
    pub fn relayed_bootstrap_pool_limit(&self, config: &StorageConfig) -> u64 {
        (self.bootstrap_pool_limit_bytes / 4).max(config.max_bootstrap_debt_bytes)
    }

    /// Enforce per-subnet starter-pool debt cap against committed + in-flight debt on that subnet.
    pub fn admit_subnet_bootstrap_debt(
        &self,
        subnet_label: &str,
        current_subnet_debt: u64,
        unbacked_delta: u64,
        subnet_cap: u64,
    ) -> Result<(), HeadroomError> {
        if unbacked_delta > 0 && current_subnet_debt.saturating_add(unbacked_delta) > subnet_cap {
            return Err(HeadroomError::SubnetBootstrapDebtExceeded {
                subnet: subnet_label.to_string(),
                current: current_subnet_debt,
                incoming: unbacked_delta,
                limit: subnet_cap,
            });
        }
        Ok(())
    }

    /// Evaluates capsule store/update admission with the host-wide unbacked capsule budget.
    ///
    /// Reciprocating partners and trusted accounts bypass the unbacked capsule budget and are
    /// admitted up to physical usable capacity.
    pub fn admit_capsule_store_with_budget(
        &self,
        net_incoming_bytes: u64,
        is_reciprocating_or_trusted: bool,
        current_unbacked_without_target: u64,
        incoming_capsule_bytes: u64,
    ) -> Result<(), HeadroomError> {
        self.admit_capsule_store(net_incoming_bytes)?;
        if is_reciprocating_or_trusted {
            return Ok(());
        }
        let budget = self.unbacked_capsule_budget_bytes();
        if current_unbacked_without_target.saturating_add(incoming_capsule_bytes) > budget {
            return Err(HeadroomError::UnbackedCapsuleBudgetExceeded {
                current: current_unbacked_without_target,
                incoming: incoming_capsule_bytes,
                limit: budget,
            });
        }
        Ok(())
    }

    /// Enforce per-account object-count and 64 KiB average object size floor ("dust" protection).
    pub fn admit_dust_object_quota(
        next_object_count: u64,
        new_hosted_bytes: u64,
        relies_on_unbacked_debt: bool,
    ) -> Result<(), HeadroomError> {
        if relies_on_unbacked_debt && next_object_count > MAX_UNBACKED_OBJECTS_PER_ACCOUNT {
            return Err(HeadroomError::DustObjectQuotaExceeded {
                objects: next_object_count,
                cap: MAX_UNBACKED_OBJECTS_PER_ACCOUNT,
            });
        }
        let ratio_cap = MAX_UNBACKED_OBJECTS_PER_ACCOUNT
            .max(new_hosted_bytes / DUST_AVERAGE_OBJECT_FLOOR_BYTES);
        if next_object_count > ratio_cap {
            return Err(HeadroomError::DustObjectQuotaExceeded {
                objects: next_object_count,
                cap: ratio_cap,
            });
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::account::AccountId;
    use std::path::PathBuf;

    fn test_account(seed_byte: u8) -> AccountId {
        let mut seed = [0u8; 32];
        seed[0] = seed_byte.max(1);
        let secret = libp2p::identity::ed25519::SecretKey::try_from_bytes(&mut seed).unwrap();
        let kp = libp2p::identity::ed25519::Keypair::from(secret);
        AccountId::from_public_key(kp.public().to_bytes()).unwrap()
    }

    fn test_config(quota_gb: u64) -> StorageConfig {
        StorageConfig {
            data_dir: PathBuf::from("/data"),
            chunks_dir: PathBuf::from("/data/chunks"),
            max_capacity_gb: quota_gb,
            offered_storage_gb: None,
            host_store_encryption: true,
            host_store_key_path: None,
            reserve_basis_points: 2000,                  // 20%
            bootstrap_pool_basis_points: 500,            // 5%
            max_bootstrap_debt_bytes: 512 * 1024 * 1024, // 512 MiB
            default_stripe_mib: 64,
            bootstrap_reclaim_threshold_bps: 8500,
            bootstrap_reclaim_target_bps: 7000,
            bootstrap_reclaim_idle_days: 14,
        }
    }

    #[test]
    fn test_headroom_and_integer_basis_points() {
        let config = test_config(100); // 100 GB
        let total = config.total_capacity_bytes();
        assert_eq!(total, 100 * 1024 * 1024 * 1024);

        let usable = config.usable_capacity_bytes();
        // 100 * 8000 / 10000 = 80 GB
        assert_eq!(usable, 80 * 1024 * 1024 * 1024);

        let pool = config.bootstrap_pool_limit_bytes();
        // 80 * 500 / 10000 = 4 GB
        assert_eq!(pool, 4 * 1024 * 1024 * 1024);
    }

    #[test]
    fn test_t0_bootstrap_debt_admission_constraint_1() {
        let config = test_config(100);
        let snapshot = StorageHeadroomSnapshot::compute(&config, 0, 0);

        let account = test_account(1);
        // Brand-new peer at t=0: balance == 0
        let ledger = BilateralAccountLedger::new(account, 1000);

        // Upload 64 MiB shard: within 512 MiB cap and 4 GB pool -> admitted
        let shard_size = 64 * 1024 * 1024;
        assert!(
            snapshot
                .admit_shard_store(&config, &ledger, shard_size)
                .is_ok()
        );

        // Upload exceeding 512 MiB cap -> rejected with AccountDebtCapExceeded
        let excessive_size = 513 * 1024 * 1024;
        assert!(matches!(
            snapshot.admit_shard_store(&config, &ledger, excessive_size),
            Err(HeadroomError::AccountDebtCapExceeded { .. })
        ));
    }

    #[test]
    fn test_prepaid_credit_bypasses_bootstrap_cap_constraint_1() {
        let config = test_config(100);
        let snapshot = StorageHeadroomSnapshot::compute(&config, 0, 0);

        let account = test_account(2);
        let mut ledger = BilateralAccountLedger::new(account, 1000);
        // Our host owes them 700 MiB * 30 days of prepaid credit (balance < 0)
        ledger.balance_byte_seconds =
            -(700i128 * 1024 * 1024 * crate::metadata::bilateral::SPEND_HORIZON_SECS as i128);

        // Upload larger than bootstrap debt cap (600 MiB <= 700 MiB) -> admitted!
        let large_size = 600 * 1024 * 1024;
        assert!(
            snapshot
                .admit_shard_store(&config, &ledger, large_size)
                .is_ok()
        );
    }

    #[test]
    fn test_trusted_account_quota_and_established_partner_pool_clamp() {
        let config = test_config(10); // 8 GiB usable, 5% pool = ~409 MiB
        let trusted_acct = test_account(8);
        let newcomer_acct = test_account(9);
        let partner_acct = test_account(10);

        let economy = EconomyConfig {
            trusted_accounts: vec![crate::config::TrustedAccountQuota {
                account_id: trusted_acct.to_string(),
                label: "Family NAS".to_string(),
                max_hosted_gb: 2,
                gc_exempt: true,
            }],
        };
        economy.validate().unwrap();

        // Trusted account bypasses 512 MiB cap & 5% pool up to 2 GiB, still respects 8 GiB physical usable cap
        let trusted_ledger = BilateralAccountLedger::new(trusted_acct, 1000);
        let snapshot = StorageHeadroomSnapshot::compute(&config, 0, 0);
        assert!(
            snapshot
                .admit_shard_store_with_economy(
                    &config,
                    Some(&economy),
                    &trusted_ledger,
                    1024 * 1024 * 1024
                )
                .is_ok()
        );
        assert!(matches!(
            snapshot.admit_shard_store_with_economy(
                &config,
                Some(&economy),
                &trusted_ledger,
                3 * 1024 * 1024 * 1024
            ),
            Err(HeadroomError::TrustedQuotaExceeded { .. })
        ));
        let full_snapshot = StorageHeadroomSnapshot::compute(
            &config,
            7 * 1024 * 1024 * 1024 + 512 * 1024 * 1024,
            0,
        );
        assert!(matches!(
            full_snapshot.admit_shard_store_with_economy(
                &config,
                Some(&economy),
                &trusted_ledger,
                1024 * 1024 * 1024
            ),
            Err(HeadroomError::PhysicalCapacityExceeded { .. })
        ));

        // Account holding 10 GiB with clamped bootstrap_debt_bytes = 64 MiB does NOT
        // multiply-jam the pool when a newcomer stores a 64 MiB trial shard on an otherwise empty pool.
        let mut partner_ledger = BilateralAccountLedger::new(partner_acct, 1000);
        partner_ledger.bytes_hosted_for_peer = 10 * 1024 * 1024 * 1024;
        partner_ledger.recompute_bootstrap_debt();
        assert_eq!(partner_ledger.bootstrap_debt_bytes, 64 * 1024 * 1024);

        let newcomer_ledger = BilateralAccountLedger::new(newcomer_acct, 1000);
        let high_pool_config = test_config(100); // 5% pool = 4 GiB
        let snap_after_partner = StorageHeadroomSnapshot::compute(
            &high_pool_config,
            10 * 1024 * 1024 * 1024,
            partner_ledger.bootstrap_debt_bytes,
        );
        assert!(
            snap_after_partner
                .admit_shard_store(&high_pool_config, &newcomer_ledger, 64 * 1024 * 1024)
                .is_ok()
        );
    }

    #[test]
    fn test_dt0_prepaid_credit_burst_loophole_closed() {
        let config = test_config(100);
        let snapshot = StorageHeadroomSnapshot::compute(&config, 0, 0);

        let account = test_account(6);
        let mut ledger = BilateralAccountLedger::new(account, 1000);
        // Peer has only -1,024 byte-seconds (1 KiB-second of credit)
        ledger.balance_byte_seconds = -1024;

        // Attempts to upload 600 MiB (exceeding 512 MiB debt cap) at dt=0
        let large_size = 600 * 1024 * 1024;
        let result = snapshot.admit_shard_store(&config, &ledger, large_size);
        assert!(matches!(
            result,
            Err(HeadroomError::AccountDebtCapExceeded { unbacked, cap })
                if unbacked == large_size && cap == config.max_bootstrap_debt_bytes
        ));
    }

    #[test]
    fn test_unbacked_delta_aggregate_pool_check() {
        // 10 GB offered -> 8 GB usable -> 5% bootstrap pool = 429_496_729 bytes limit
        let config = test_config(10);
        let pool_limit = config.bootstrap_pool_limit_bytes();
        assert_eq!(pool_limit, 429_496_729);

        // Existing host bootstrap debt across all peers is 400 MiB (419_430_400 bytes)
        let existing_debt = 400 * 1024 * 1024;
        let snapshot = StorageHeadroomSnapshot::compute(&config, 0, existing_debt);

        let account = test_account(7);
        let ledger = BilateralAccountLedger::new(account, 1000);

        // Newcomer (bytes_stored_by_peer == 0) requests 5 MiB unbacked:
        // total_debt + 5 MiB = 405 MiB (424_673_280) <= 429_496_729 -> Admitted!
        let incoming_admitted = 5 * 1024 * 1024;
        assert!(
            snapshot
                .admit_shard_store(&config, &ledger, incoming_admitted)
                .is_ok()
        );

        // Newcomer requests 20 MiB unbacked:
        // total_debt + 20 MiB = 420 MiB (440_401_920) > 429_496_729 -> Rejected!
        let incoming_rejected = 20 * 1024 * 1024;
        let err = snapshot
            .admit_shard_store(&config, &ledger, incoming_rejected)
            .unwrap_err();
        assert!(matches!(
            err,
            HeadroomError::BootstrapPoolExceeded { current, incoming, limit }
                if current == existing_debt && incoming == 20 * 1024 * 1024 && limit == pool_limit
        ));
    }

    #[test]
    fn test_capsule_admission_bypasses_debt_cap_constraint_4() {
        let config = test_config(100);
        let snapshot = StorageHeadroomSnapshot::compute(&config, 0, 0);

        // Capsule of 10 MiB is admitted via admit_capsule_store
        assert!(snapshot.admit_capsule_store(10 * 1024 * 1024).is_ok());

        // If physical usable capacity is nearly full, capsule that exceeds usable capacity is rejected
        let near_full_snapshot = StorageHeadroomSnapshot::compute(
            &config,
            config.usable_capacity_bytes() - (5 * 1024 * 1024),
            0,
        );
        assert!(matches!(
            near_full_snapshot.admit_capsule_store(10 * 1024 * 1024),
            Err(HeadroomError::PhysicalCapacityExceeded { .. })
        ));
    }

    #[test]
    fn test_smooth_starter_floor_removes_small_reciprocation_cliff_and_graduates_at_64_mib() {
        let mut config = test_config(100);
        config.max_bootstrap_debt_bytes = 64 * 1024 * 1024;
        let snapshot = StorageHeadroomSnapshot::compute(&config, 0, 0);
        let mib = 1024 * 1024u64;

        // 1 MiB reciprocation: still gets smooth 64 MiB floor (no `cap: 0` cliff).
        let mut small = BilateralAccountLedger::new(test_account(41), 1000);
        small.bytes_stored_by_peer = mib;
        small.bytes_hosted_for_peer = 0;
        small.recompute_bootstrap_debt();
        assert_eq!(small.bootstrap_debt_bytes, 0);
        assert!(snapshot.admit_shard_store(&config, &small, 7 * mib).is_ok());

        // 10 MiB reciprocation + 50 MiB already hosted:
        // Floor = max(10, 64) = 64 MiB -> +14 MiB admitted, +15 MiB rejected (Floor, NOT Additive 74 MiB).
        let mut mid = BilateralAccountLedger::new(test_account(42), 1000);
        mid.bytes_stored_by_peer = 10 * mib;
        mid.bytes_hosted_for_peer = 50 * mib;
        mid.recompute_bootstrap_debt();
        assert_eq!(mid.bootstrap_debt_bytes, 40 * mib);
        assert!(snapshot.admit_shard_store(&config, &mid, 14 * mib).is_ok());
        assert!(matches!(
            snapshot.admit_shard_store(&config, &mid, 15 * mib),
            Err(HeadroomError::AccountDebtCapExceeded { unbacked, cap })
                if unbacked == 55 * mib && cap == 54 * mib
        ));

        // 64 MiB reciprocation: graduated completely out of starter pool (bootstrap_debt == 0,
        // excess above 64 MiB rejected with `cap: 0`).
        let mut grad = BilateralAccountLedger::new(test_account(43), 1000);
        grad.bytes_stored_by_peer = 64 * mib;
        grad.bytes_hosted_for_peer = 64 * mib;
        grad.recompute_bootstrap_debt();
        assert_eq!(grad.bootstrap_debt_bytes, 0);
        assert!(matches!(
            snapshot.admit_shard_store(&config, &grad, mib),
            Err(HeadroomError::AccountDebtCapExceeded { cap: 0, .. })
        ));
    }
}
