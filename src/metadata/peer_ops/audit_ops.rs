use super::*;

fn composite_time_key(ts: u64, peer_id: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(8 + peer_id.len());
    out.extend_from_slice(&ts.to_be_bytes());
    out.extend_from_slice(peer_id);
    out
}

fn ts_from_be_bytes(bytes: &[u8]) -> Option<u64> {
    if bytes.len() != 8 {
        return None;
    }
    let mut b = [0u8; 8];
    b.copy_from_slice(bytes);
    Some(u64::from_be_bytes(b))
}

fn compute_next_audit_due(stats: &PeerStats) -> u64 {
    if stats.last_audit_timestamp == 0 {
        return 0;
    }
    stats
        .last_audit_timestamp
        .saturating_add(stats.audit_interval_secs())
}

fn compute_next_offline_check_due(stats: &PeerStats, now: u64) -> u64 {
    // Score-banned peers don't need offline repair checks.
    if stats.score < BAN_THRESHOLD {
        return u64::MAX;
    }

    // If we have never successfully contacted them, offline-bans are suppressed.
    if stats.last_successful_audit == 0 {
        return u64::MAX;
    }

    // If we've already queued repairs for the offline event, we don't need to keep
    // re-checking until a successful audit pass resets the flag.
    if stats.offline_repairs_queued {
        return u64::MAX;
    }

    let threshold_hours = if stats.is_mature() {
        MATURE_SOFT_BAN_HOURS
    } else {
        FRESH_SOFT_BAN_HOURS
    };
    let due = stats
        .last_successful_audit
        .saturating_add(threshold_hours.saturating_mul(3600));

    // If already due (peer is offline), retry at a small cadence so queue-overflow
    // repairs can be re-attempted.
    if now >= due {
        now.saturating_add(OFFLINE_RETRY_INTERVAL_SECS)
    } else {
        due
    }
}

/// Placement cooldown applied to a host actively advertising draining notices (24h).
pub const DRAINING_PLACEMENT_COOLDOWN_SECS: u64 = 24 * 60 * 60;

/// Minimum client-side draining migrations a single host may trigger per UTC day.
/// Scales dynamically above this floor via [`draining_migration_daily_cap`] (`ceil(3% * active_shards)`).
pub const MAX_DRAINING_MIGRATIONS_PER_HOST_PER_DAY: u32 = 32;

/// Computes the dynamic per-host daily draining migration cap:
/// `max(32, ceil(0.03 * active_shards_on_host))`.
///
/// Always stays ahead of a legitimate host's `2%/day` forced-trim rate on large backups
/// while still capping small-shard churn at `32/day`.
pub fn draining_migration_daily_cap(active_shards_on_host: u64) -> u32 {
    let pct_cap = active_shards_on_host.saturating_mul(3).div_ceil(100);
    u32::try_from(pct_cap)
        .unwrap_or(u32::MAX)
        .max(MAX_DRAINING_MIGRATIONS_PER_HOST_PER_DAY)
}

/// Minimum allowed draining deadline offset relative to `now` (-5 minutes).
pub const DRAINING_DEADLINE_PAST_SLACK_SECS: u64 = 5 * 60;

/// Maximum allowed draining deadline horizon relative to `now` (+8 days).
pub const DRAINING_DEADLINE_MAX_FUTURE_SECS: u64 = 8 * 24 * 60 * 60;

/// Classification of a host-advertised `draining_deadline` timestamp.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DrainingDeadlineStatus {
    /// Within `[now - 5m, now + 8d]` — valid graceful draining notice.
    Valid(u64),
    /// Strictly older than `now - 5m` — treat as ungraceful eviction notice.
    Expired,
    /// Strictly beyond `now + 8d` — bogus/out-of-bounds value; ignore migration trigger.
    OutOfBounds,
}

/// Validates a host-advertised `draining_deadline` against `[now - 5m, now + 8d]`.
pub fn classify_draining_deadline(deadline: u64, now: u64) -> DrainingDeadlineStatus {
    if deadline < now.saturating_sub(DRAINING_DEADLINE_PAST_SLACK_SECS) {
        DrainingDeadlineStatus::Expired
    } else if deadline > now.saturating_add(DRAINING_DEADLINE_MAX_FUTURE_SECS) {
        DrainingDeadlineStatus::OutOfBounds
    } else {
        DrainingDeadlineStatus::Valid(deadline)
    }
}

/// Outcome of an active outbound placement audit against a remote peer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OutboundAuditOutcome {
    MerklePass,
    MerkleFail,
    FullFetchPass,
    FullFetchFail,
    Unreachable,
}

fn apply_outbound_audit_to_stats(
    stats: &mut PeerStats,
    merkle_pass: u64,
    merkle_fail: u64,
    full_fetch_pass: u64,
    full_fetch_fail: u64,
    unreachable: u64,
    now: u64,
) {
    let total_pass = merkle_pass.saturating_add(full_fetch_pass);
    let total_fail = merkle_fail.saturating_add(full_fetch_fail);

    if total_pass > 0 {
        let bonus = i32::try_from(total_pass).unwrap_or(i32::MAX);
        stats.score = stats
            .score
            .saturating_add(bonus)
            .clamp(HARD_BAN_THRESHOLD, MAX_SCORE);
        stats.successful_audits = stats
            .successful_audits
            .saturating_add(u32::try_from(total_pass).unwrap_or(u32::MAX));
        stats.merkle_audits_pass = stats.merkle_audits_pass.saturating_add(merkle_pass);
        stats.full_fetch_audits_pass = stats.full_fetch_audits_pass.saturating_add(full_fetch_pass);
        stats.last_seen = stats.last_seen.max(now);
        stats.record_online_hour(now);
        for _ in 0..total_pass.min(u8::MAX as u64) {
            stats.record_audit_pass(now);
        }
    }

    if total_fail > 0 {
        // Intern (< 20 successful audits) cryptographic failure applies -25 (immediate SoftBan).
        // Tenured (20+ successful audits) keeps -10 per failure.
        let per_fail_penalty: i32 = if stats.successful_audits < MATURITY_BASELINE as u32 {
            -25
        } else {
            -10
        };
        let penalty = i32::try_from(total_fail)
            .unwrap_or(i32::MAX)
            .saturating_mul(per_fail_penalty);
        stats.score = stats
            .score
            .saturating_add(penalty)
            .clamp(HARD_BAN_THRESHOLD, MAX_SCORE);
        if stats.score <= HARD_BAN_THRESHOLD {
            stats.apply_hard_ban(now);
        }
        stats.merkle_audits_fail = stats.merkle_audits_fail.saturating_add(merkle_fail);
        stats.full_fetch_audits_fail = stats.full_fetch_audits_fail.saturating_add(full_fetch_fail);
        stats.record_audit_failure(now);
    }

    // Update rolling 30-attempt audit availability window.
    // Any cryptographic pass/fail means the host was reachable; unreachable timeouts lower
    // rolling availability and flag `is_currently_unreachable` without applying -10/-25 score penalties.
    if total_pass > 0 || total_fail > 0 {
        stats.record_availability_sample(true);
    } else if unreachable > 0 {
        // Transient PeerUnreachable timeout: advance audit schedule timestamp without
        // applying cryptographic proof penalties (-10/-25) or updating last_successful_audit.
        stats.last_audit_timestamp = stats.last_audit_timestamp.max(now);
        stats.consecutive_timeouts = stats
            .consecutive_timeouts
            .saturating_add(u8::try_from(unreachable).unwrap_or(u8::MAX));
        stats.record_availability_sample(false);
    }
}

impl MetadataDb {
    /// Ensure every peer in `peer_ids` has a `PeerStats` row in `TABLE_PEERS` and
    /// is indexed in `TABLE_PEER_AUDIT_QUEUE` / `TABLE_PEER_OFFLINE_QUEUE`.
    /// Existing peer records are left untouched.
    pub fn ensure_peers_registered_for_audit(
        &self,
        peer_ids: &[Vec<u8>],
        now: u64,
    ) -> Result<usize, MetadataError> {
        if peer_ids.is_empty() {
            return Ok(0);
        }
        let missing: Vec<Vec<u8>> = {
            let read_txn = self.db.begin_read()?;
            let table = read_txn.open_table(TABLE_PEERS)?;
            let sched = read_txn.open_table(TABLE_PEER_AUDIT_SCHEDULE)?;
            let mut out = Vec::new();
            let mut seen = std::collections::HashSet::new();
            for peer_id in peer_ids {
                if seen.insert(peer_id.as_slice())
                    && (table.get(peer_id.as_slice())?.is_none()
                        || sched.get(peer_id.as_slice())?.is_none())
                {
                    out.push(peer_id.clone());
                }
            }
            out
        };
        if missing.is_empty() {
            return Ok(0);
        }
        let write_txn = self.begin_write_critical()?;
        let mut inserted = 0usize;
        {
            let mut table = write_txn.open_table(TABLE_PEERS)?;
            for peer_id in &missing {
                let existing_stats = table
                    .get(peer_id.as_slice())?
                    .map(|existing| {
                        crate::metadata::envelope::deserialize::<PeerStats>(existing.value())
                    })
                    .transpose()?;
                let stats = match existing_stats {
                    Some(existing) => existing,
                    None => {
                        let stats = PeerStats {
                            first_seen: now,
                            last_seen: now,
                            last_audit_timestamp: 0,
                            ..PeerStats::default()
                        };
                        let value = crate::metadata::envelope::serialize(&stats)?;
                        table.insert(peer_id.as_slice(), value.as_slice())?;
                        stats
                    }
                };
                self.update_peer_schedules_in_txn(&write_txn, peer_id, &stats)?;
                inserted += 1;
            }
        }
        write_txn.commit()?;
        if inserted > 0 {
            self.bump_summary_epoch();
        }
        Ok(inserted)
    }

    /// Record a single outbound placement audit outcome directly into `TABLE_PEERS`.
    pub fn record_outbound_audit(
        &self,
        peer_id: &[u8],
        outcome: OutboundAuditOutcome,
        now: u64,
    ) -> Result<(), MetadataError> {
        let (mp, mf, fp, ff, unreach) = match outcome {
            OutboundAuditOutcome::MerklePass => (1, 0, 0, 0, 0),
            OutboundAuditOutcome::MerkleFail => (0, 1, 0, 0, 0),
            OutboundAuditOutcome::FullFetchPass => (0, 0, 1, 0, 0),
            OutboundAuditOutcome::FullFetchFail => (0, 0, 0, 1, 0),
            OutboundAuditOutcome::Unreachable => (0, 0, 0, 0, 1),
        };
        self.record_outbound_audit_batch(peer_id, mp, mf, fp, ff, unreach, now)
    }

    /// Records a host's draining notice without awarding any reputation score (`+0`),
    /// places the host on a 24h upload/repair placement cooldown, and enforces the
    /// dynamic per-host daily draining migration cap (`draining_migration_daily_cap`).
    ///
    /// Returns `Ok(true)` if the client should queue a draining migration for this notice,
    /// or `Ok(false)` if this host has already exhausted its daily draining migration budget.
    pub fn record_draining_notice(
        &self,
        peer_id: &[u8],
        now: u64,
        count_migration: bool,
        active_shards_on_host: u64,
    ) -> Result<bool, MetadataError> {
        let daily_cap = draining_migration_daily_cap(active_shards_on_host);
        let write_txn = self.begin_write_critical()?;
        let allowed = {
            let mut table = write_txn.open_table(TABLE_PEERS)?;
            let mut stats = match table.get(peer_id)? {
                Some(value) => crate::metadata::envelope::deserialize(value.value())?,
                None => PeerStats {
                    first_seen: now,
                    last_seen: now,
                    ..PeerStats::default()
                },
            };
            let today = now / 86_400;
            if stats.last_draining_migration_day != today {
                stats.last_draining_migration_day = today;
                stats.draining_migrations_today = 0;
            }
            stats.draining_cooldown_until = stats
                .draining_cooldown_until
                .max(now.saturating_add(DRAINING_PLACEMENT_COOLDOWN_SECS));
            stats.last_seen = stats.last_seen.max(now);
            stats.record_availability_sample(true);
            let allowed = if !count_migration {
                false
            } else if stats.draining_migrations_today < daily_cap {
                stats.draining_migrations_today = stats.draining_migrations_today.saturating_add(1);
                true
            } else {
                false
            };
            let value = crate::metadata::envelope::serialize(&stats)?;
            table.insert(peer_id, value.as_slice())?;
            self.update_peer_schedules_in_txn(&write_txn, peer_id, &stats)?;
            allowed
        };
        write_txn.commit()?;
        self.bump_summary_epoch();
        Ok(allowed)
    }

    /// Credits an upload-time full HPKE unseal + `source_hash` verification (`get_verified`)
    /// toward the partner's `full_fetch_audits_pass` count without inflating reputation score
    /// or pushing Sentinel's periodic audit schedule forward.
    pub fn record_upload_full_verify_pass(
        &self,
        peer_id: &[u8],
        now: u64,
    ) -> Result<(), MetadataError> {
        let write_txn = self.begin_write_critical()?;
        {
            let mut table = write_txn.open_table(TABLE_PEERS)?;
            let mut stats = match table.get(peer_id)? {
                Some(value) => crate::metadata::envelope::deserialize(value.value())?,
                None => PeerStats {
                    first_seen: now,
                    last_seen: now,
                    ..PeerStats::default()
                },
            };
            stats.full_fetch_audits_pass = stats.full_fetch_audits_pass.saturating_add(1);
            stats.last_seen = stats.last_seen.max(now);
            let value = crate::metadata::envelope::serialize(&stats)?;
            table.insert(peer_id, value.as_slice())?;
        }
        write_txn.commit()?;
        self.bump_summary_epoch();
        Ok(())
    }

    /// Atomically apply outbound audit results for a peer to `PeerStats` (`TABLE_PEERS`)
    /// and refresh Sentinel audit & offline-ban schedules.
    #[allow(clippy::too_many_arguments)]
    pub fn record_outbound_audit_batch(
        &self,
        peer_id: &[u8],
        merkle_pass: u64,
        merkle_fail: u64,
        full_fetch_pass: u64,
        full_fetch_fail: u64,
        unreachable: u64,
        now: u64,
    ) -> Result<(), MetadataError> {
        if merkle_pass == 0
            && merkle_fail == 0
            && full_fetch_pass == 0
            && full_fetch_fail == 0
            && unreachable == 0
        {
            return Ok(());
        }
        let write_txn = self.begin_write_critical()?;
        {
            let mut table = write_txn.open_table(TABLE_PEERS)?;
            let mut stats = match table.get(peer_id)? {
                Some(value) => crate::metadata::envelope::deserialize(value.value())?,
                None => PeerStats {
                    first_seen: now,
                    last_seen: now,
                    ..PeerStats::default()
                },
            };
            apply_outbound_audit_to_stats(
                &mut stats,
                merkle_pass,
                merkle_fail,
                full_fetch_pass,
                full_fetch_fail,
                unreachable,
                now,
            );
            let value = crate::metadata::envelope::serialize(&stats)?;
            table.insert(peer_id, value.as_slice())?;
            self.update_peer_schedules_in_txn(&write_txn, peer_id, &stats)?;
        }
        write_txn.commit()?;
        self.bump_summary_epoch();
        Ok(())
    }

    pub(super) fn update_peer_schedules_in_txn(
        &self,
        write_txn: &redb::WriteTransaction,
        peer_id: &[u8],
        stats: &PeerStats,
    ) -> Result<(), MetadataError> {
        let now = crate::common::time::unix_timestamp().unwrap_or(0);
        let empty: &[u8] = &[];

        // ------------------------------
        // Audit schedule + queue
        // ------------------------------
        {
            let mut sched = write_txn.open_table(TABLE_PEER_AUDIT_SCHEDULE)?;
            let mut queue = write_txn.open_table(TABLE_PEER_AUDIT_QUEUE)?;

            if let Some(old) = sched.get(peer_id)?
                && let Some(old_ts) = ts_from_be_bytes(old.value())
            {
                let old_key = composite_time_key(old_ts, peer_id);
                let _ = queue.remove(old_key.as_slice());
            }

            let next_ts = compute_next_audit_due(stats);
            let next_ts_bytes = next_ts.to_be_bytes();
            sched.insert(peer_id, next_ts_bytes.as_ref())?;
            if next_ts != u64::MAX {
                let new_key = composite_time_key(next_ts, peer_id);
                queue.insert(new_key.as_slice(), empty)?;
            }
        }

        // ------------------------------
        // Offline schedule + queue
        // ------------------------------
        {
            let mut sched = write_txn.open_table(TABLE_PEER_OFFLINE_SCHEDULE)?;
            let mut queue = write_txn.open_table(TABLE_PEER_OFFLINE_QUEUE)?;

            if let Some(old) = sched.get(peer_id)?
                && let Some(old_ts) = ts_from_be_bytes(old.value())
                && old_ts != u64::MAX
            {
                let old_key = composite_time_key(old_ts, peer_id);
                let _ = queue.remove(old_key.as_slice());
            }

            let next_ts = compute_next_offline_check_due(stats, now);
            let next_ts_bytes = next_ts.to_be_bytes();
            sched.insert(peer_id, next_ts_bytes.as_ref())?;
            if next_ts != u64::MAX {
                let new_key = composite_time_key(next_ts, peer_id);
                queue.insert(new_key.as_slice(), empty)?;
            }
        }

        Ok(())
    }

    /// Pop up to `max` peers whose next audit timestamp is <= `now`.
    ///
    /// This is the primary API used by Sentinel to avoid a full `TABLE_PEERS` scan.
    pub fn take_due_audit_peers(
        &self,
        now: u64,
        max: usize,
    ) -> Result<Vec<Vec<u8>>, MetadataError> {
        if max == 0 {
            return Ok(Vec::new());
        }

        let write_txn = self.begin_write_critical()?;
        let mut out: Vec<Vec<u8>> = Vec::new();
        {
            let mut queue = write_txn.open_table(TABLE_PEER_AUDIT_QUEUE)?;
            let end_key = composite_time_key(now, &[0xFFu8; 128]);
            // Collect keys first to avoid mutating while iterating.
            let mut keys: Vec<Vec<u8>> = Vec::new();
            for entry in queue.range(..=end_key.as_slice())? {
                let (k, _) = entry?;
                keys.push(k.value().to_vec());
                if keys.len() >= max {
                    break;
                }
            }

            for k in keys {
                if k.len() < 8 {
                    continue;
                }
                let peer_id = k[8..].to_vec();
                out.push(peer_id);
                let _ = queue.remove(k.as_slice());
            }
        }
        write_txn.commit()?;
        Ok(out)
    }

    /// Pop up to `max` peers whose next offline-check timestamp is <= `now`.
    pub fn take_due_offline_check_peers(
        &self,
        now: u64,
        max: usize,
    ) -> Result<Vec<Vec<u8>>, MetadataError> {
        if max == 0 {
            return Ok(Vec::new());
        }

        let write_txn = self.begin_write_critical()?;
        let mut out: Vec<Vec<u8>> = Vec::new();
        {
            let mut queue = write_txn.open_table(TABLE_PEER_OFFLINE_QUEUE)?;
            let end_key = composite_time_key(now, &[0xFFu8; 128]);
            let mut keys: Vec<Vec<u8>> = Vec::new();
            for entry in queue.range(..=end_key.as_slice())? {
                let (k, _) = entry?;
                keys.push(k.value().to_vec());
                if keys.len() >= max {
                    break;
                }
            }

            for k in keys {
                if k.len() < 8 {
                    continue;
                }
                let peer_id = k[8..].to_vec();
                out.push(peer_id);
                let _ = queue.remove(k.as_slice());
            }
        }
        write_txn.commit()?;
        Ok(out)
    }

    /// Update the audit due queue for a peer without rewriting the full PeerStats record.
    pub fn set_peer_next_audit_due(
        &self,
        peer_id: &[u8],
        next_ts: u64,
    ) -> Result<(), MetadataError> {
        let write_txn = self.begin_write_critical()?;
        {
            let empty: &[u8] = &[];
            let mut sched = write_txn.open_table(TABLE_PEER_AUDIT_SCHEDULE)?;
            let mut queue = write_txn.open_table(TABLE_PEER_AUDIT_QUEUE)?;

            if let Some(old) = sched.get(peer_id)?
                && let Some(old_ts) = ts_from_be_bytes(old.value())
            {
                let old_key = composite_time_key(old_ts, peer_id);
                let _ = queue.remove(old_key.as_slice());
            }

            let next_ts_bytes = next_ts.to_be_bytes();
            sched.insert(peer_id, next_ts_bytes.as_ref())?;
            if next_ts != u64::MAX {
                let new_key = composite_time_key(next_ts, peer_id);
                queue.insert(new_key.as_slice(), empty)?;
            }
        }
        write_txn.commit()?;
        Ok(())
    }

    /// Update the offline-check due queue for a peer without rewriting the full PeerStats record.
    pub fn set_peer_next_offline_check_due(
        &self,
        peer_id: &[u8],
        next_ts: u64,
    ) -> Result<(), MetadataError> {
        let write_txn = self.begin_write_critical()?;
        {
            let empty: &[u8] = &[];
            let mut sched = write_txn.open_table(TABLE_PEER_OFFLINE_SCHEDULE)?;
            let mut queue = write_txn.open_table(TABLE_PEER_OFFLINE_QUEUE)?;

            if let Some(old) = sched.get(peer_id)?
                && let Some(old_ts) = ts_from_be_bytes(old.value())
                && old_ts != u64::MAX
            {
                let old_key = composite_time_key(old_ts, peer_id);
                let _ = queue.remove(old_key.as_slice());
            }

            let next_ts_bytes = next_ts.to_be_bytes();
            sched.insert(peer_id, next_ts_bytes.as_ref())?;
            if next_ts != u64::MAX {
                let new_key = composite_time_key(next_ts, peer_id);
                queue.insert(new_key.as_slice(), empty)?;
            }
        }
        write_txn.commit()?;
        Ok(())
    }

    // ========================================================================
}
