//! Live in-memory sub-stripe upload progress tracking.
//!
//! `metadata.redb` checkpoints remain strictly per 64 MB stripe so DB write amplification and
//! resumability semantics stay unchanged. This tracker scales concurrent RS(8+6) shard wire
//! progress back to monotonic plaintext source-file bytes in `[committed_bytes,
//! min(committed_bytes + stripe_plaintext_bytes, file_size)]`.

use std::sync::{
    Arc, Mutex,
    atomic::{AtomicU64, Ordering},
};

/// Tracks live sub-stripe shard upload progress across concurrent shard uploads and retries.
pub(crate) struct StripeProgressTracker {
    committed_bytes: u64,
    stripe_plaintext_bytes: u64,
    file_size: u64,
    shard_sizes: Vec<u64>,
    total_shard_bytes: u64,
    shard_sent: Mutex<Vec<u64>>,
    live_bytes: Arc<AtomicU64>,
}

impl StripeProgressTracker {
    pub(crate) fn new(
        committed_bytes: u64,
        stripe_plaintext_bytes: u64,
        file_size: u64,
        shard_sizes: Vec<u64>,
        live_bytes: Arc<AtomicU64>,
    ) -> Arc<Self> {
        let total_shard_bytes: u64 = shard_sizes.iter().copied().sum();
        let shard_count = shard_sizes.len();
        live_bytes.fetch_max(committed_bytes.min(file_size), Ordering::Release);
        Arc::new(Self {
            committed_bytes,
            stripe_plaintext_bytes,
            file_size,
            shard_sizes,
            total_shard_bytes,
            shard_sent: Mutex::new(vec![0u64; shard_count]),
            live_bytes,
        })
    }

    /// Record cumulative wire bytes written for `shard_index` within the current attempt.
    ///
    /// Scales total wire bytes across all shards back to plaintext source bytes and applies a
    /// monotonic `fetch_max` update so retries never move reported progress backwards or exceed
    /// `min(committed_bytes + stripe_plaintext_bytes, file_size)`.
    pub(crate) fn report_shard_wire_bytes(&self, shard_index: usize, sent_bytes: u64) {
        let Some(&shard_len) = self.shard_sizes.get(shard_index) else {
            return;
        };
        let clamped = sent_bytes.min(shard_len);
        let sum_wire: u64 = {
            let mut slots = self.shard_sent.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(slot) = slots.get_mut(shard_index) {
                *slot = clamped;
            }
            slots.iter().copied().sum()
        };
        let scaled_in_stripe = if self.total_shard_bytes == 0 {
            self.stripe_plaintext_bytes
        } else {
            ((u128::from(sum_wire) * u128::from(self.stripe_plaintext_bytes))
                / u128::from(self.total_shard_bytes)) as u64
        };
        let stripe_ceiling = self
            .committed_bytes
            .saturating_add(self.stripe_plaintext_bytes)
            .min(self.file_size);
        let target = self
            .committed_bytes
            .saturating_add(scaled_in_stripe)
            .min(stripe_ceiling);
        self.live_bytes.fetch_max(target, Ordering::Release);
    }

    /// Reset a shard's wire-byte slot before a per-peer failover retry so the retry cannot
    /// double-count wire bytes, while keeping `live_bytes` strictly monotonic.
    pub(crate) fn on_shard_retry(&self, shard_index: usize) {
        let mut slots = self.shard_sent.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(slot) = slots.get_mut(shard_index) {
            *slot = 0;
        }
    }

    /// Mark `shard_index` as fully uploaded for this stripe.
    pub(crate) fn on_shard_complete(&self, shard_index: usize) {
        if let Some(&shard_len) = self.shard_sizes.get(shard_index) {
            self.report_shard_wire_bytes(shard_index, shard_len);
        }
    }

    /// Advance the monotonic watermark to the persisted stripe checkpoint.
    pub(crate) fn on_stripe_committed(&self) {
        let committed = self
            .committed_bytes
            .saturating_add(self.stripe_plaintext_bytes)
            .min(self.file_size);
        self.live_bytes.fetch_max(committed, Ordering::Release);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sub_stripe_progress_scales_rs_wire_bytes_monotonically_for_small_file() {
        // 10 MB file (< 64 MB single stripe), RS(8+6) -> 14 shards of ~1.25 MB each (1.75x wire).
        let file_size = 10_000_000u64;
        let shard_size = 1_250_000u64;
        let live = Arc::new(AtomicU64::new(0));
        let tracker =
            StripeProgressTracker::new(0, file_size, file_size, vec![shard_size; 14], live.clone());

        // Halfway through wave 1 (4 shards at 50% each): 2/14 of total wire = ~14.28% of 10 MB.
        let mut prev = 0u64;
        for idx in 0..4 {
            tracker.report_shard_wire_bytes(idx, shard_size / 2);
            let cur = live.load(Ordering::Acquire);
            assert!(cur >= prev && cur < file_size);
            prev = cur;
        }
        let expected_after_half_wave1 = (4 * (shard_size / 2) * file_size) / (14 * shard_size);
        assert_eq!(live.load(Ordering::Acquire), expected_after_half_wave1);

        // Complete all 14 shards -> reaches exact file_size, never exceeds it.
        for idx in 0..14 {
            tracker.report_shard_wire_bytes(idx, shard_size * 2); // over-report clamped
            tracker.on_shard_complete(idx);
            let cur = live.load(Ordering::Acquire);
            assert!(cur >= prev && cur <= file_size);
            prev = cur;
        }
        assert_eq!(live.load(Ordering::Acquire), file_size);
    }

    #[test]
    fn sub_stripe_progress_handles_shard_failover_retries_without_regression_or_inflation() {
        let stripe_bytes = 64 * 1024 * 1024u64;
        let file_size = 75_350_000u64;
        let shard_size = 8 * 1024 * 1024u64;
        let live = Arc::new(AtomicU64::new(0));
        let tracker = StripeProgressTracker::new(
            0,
            stripe_bytes,
            file_size,
            vec![shard_size; 14],
            live.clone(),
        );

        // Shards 0..3 complete, shard 3 fails halfway and retries twice.
        for idx in 0..3 {
            tracker.on_shard_complete(idx);
        }
        tracker.report_shard_wire_bytes(3, shard_size / 2);
        let peak_before_retry = live.load(Ordering::Acquire);
        assert!(peak_before_retry > 0);

        tracker.on_shard_retry(3);
        // Live progress must NEVER jump backwards on retry.
        assert_eq!(live.load(Ordering::Acquire), peak_before_retry);

        // Partial retry progress below previous peak stays monotonic.
        tracker.report_shard_wire_bytes(3, shard_size / 4);
        assert_eq!(live.load(Ordering::Acquire), peak_before_retry);

        // Completing shard 3 and remaining shards advances cleanly to stripe_bytes (not file_size).
        for idx in 3..14 {
            tracker.on_shard_complete(idx);
        }
        assert_eq!(live.load(Ordering::Acquire), stripe_bytes);
        assert!(live.load(Ordering::Acquire) < file_size);
    }

    #[test]
    fn sub_stripe_progress_advances_smoothly_across_multi_stripe_files() {
        let stripe0 = 64 * 1024 * 1024u64;
        let stripe1 = 11_350_000u64;
        let file_size = stripe0 + stripe1;
        let live = Arc::new(AtomicU64::new(0));

        // Stripe 0
        let t0 =
            StripeProgressTracker::new(0, stripe0, file_size, vec![8_000_000; 14], live.clone());
        for idx in 0..14 {
            t0.on_shard_complete(idx);
        }
        t0.on_stripe_committed();
        assert_eq!(live.load(Ordering::Acquire), stripe0);

        // Stripe 1 starts at stripe0 and advances smoothly to file_size.
        let t1 = StripeProgressTracker::new(
            stripe0,
            stripe1,
            file_size,
            vec![1_420_000; 14],
            live.clone(),
        );
        t1.on_shard_complete(0);
        let mid = live.load(Ordering::Acquire);
        assert!(mid > stripe0 && mid < file_size);

        for idx in 1..14 {
            t1.on_shard_complete(idx);
        }
        t1.on_stripe_committed();
        assert_eq!(live.load(Ordering::Acquire), file_size);
    }
}
