//! Token-bucket rate limiter with sub-chunked acquisition (Phase 12).
//!
//! Implements Guardrail 1:
//! - Slices large acquisitions (8-64 MiB shards) into bounded internal chunks (<= 64 KiB per step).
//! - Never deadlocks when requested bytes exceed the bucket burst capacity.
//! - Paces transfers smoothly in sub-chunk intervals rather than long multi-second sleep spikes.

use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};
use tokio::sync::Mutex;

/// Maximum size of an internal acquisition step (64 KiB).
pub const MAX_CHUNK_SIZE_BYTES: usize = 64 * 1024;

/// Minimum burst capacity floor (64 KiB).
pub const MIN_BURST_CAPACITY_BYTES: f64 = 64.0 * 1024.0;

/// Maximum burst capacity ceiling (4 MiB).
pub const MAX_BURST_CAPACITY_BYTES: f64 = 4.0 * 1024.0 * 1024.0;

/// Asynchronous token-bucket rate limiter.
pub struct TokenBucketRateLimiter {
    /// Configured rate in bytes per second. 0 = unlimited.
    rate_bytes_per_sec: AtomicU64,
    state: Mutex<TokenBucketState>,
}

struct TokenBucketState {
    tokens: f64,
    burst_capacity: f64,
    last_refill: Instant,
}

impl TokenBucketRateLimiter {
    /// Creates a new rate limiter with an optional bytes/sec limit (None = unlimited).
    pub fn new(bytes_per_sec: Option<u64>) -> Self {
        let rate = bytes_per_sec.unwrap_or(0);
        let burst = if rate > 0 {
            (rate as f64).clamp(MIN_BURST_CAPACITY_BYTES, MAX_BURST_CAPACITY_BYTES)
        } else {
            0.0
        };

        Self {
            rate_bytes_per_sec: AtomicU64::new(rate),
            state: Mutex::new(TokenBucketState {
                tokens: burst,
                burst_capacity: burst,
                last_refill: Instant::now(),
            }),
        }
    }

    /// Current rate limit in bytes per second, or None if unlimited.
    pub fn rate_bytes_per_sec(&self) -> Option<u64> {
        let rate = self.rate_bytes_per_sec.load(Ordering::Relaxed);
        if rate == 0 { None } else { Some(rate) }
    }

    /// Dynamically updates the rate limit without requiring node restart.
    pub async fn update_rate(&self, bytes_per_sec: Option<u64>) {
        let rate = bytes_per_sec.unwrap_or(0);
        let mut state = self.state.lock().await;
        let prev_rate = self.rate_bytes_per_sec.swap(rate, Ordering::AcqRel);
        let now = Instant::now();
        if prev_rate > 0 {
            let elapsed = now.duration_since(state.last_refill).as_secs_f64();
            state.tokens = (state.tokens + elapsed * (prev_rate as f64)).min(state.burst_capacity);
        }
        state.last_refill = now;
        let burst = if rate > 0 {
            (rate as f64).clamp(MIN_BURST_CAPACITY_BYTES, MAX_BURST_CAPACITY_BYTES)
        } else {
            0.0
        };
        state.burst_capacity = burst;
        state.tokens = if rate > 0 {
            state.tokens.min(burst)
        } else {
            0.0
        };
    }

    /// Acquires tokens for `total_bytes` adhering to Guardrail 1:
    /// - Slices large acquisitions into sub-chunks of at most 64 KiB.
    /// - Paces transfer smoothly without deadlock even if total_bytes > burst_capacity.
    /// - Reserves token debt across concurrent callers so aggregate throughput stays <= 1x rate.
    pub async fn acquire(&self, total_bytes: usize) {
        if total_bytes == 0 {
            return;
        }

        let mut remaining = total_bytes;
        while remaining > 0 {
            if self.rate_bytes_per_sec.load(Ordering::Acquire) == 0 {
                return; // Unlimited fast path
            }
            let chunk = remaining.min(MAX_CHUNK_SIZE_BYTES);

            let sleep_duration = {
                let mut state = self.state.lock().await;
                let rate = self.rate_bytes_per_sec.load(Ordering::Acquire);
                if rate == 0 {
                    return;
                }
                let rate_f64 = rate as f64;
                let now = Instant::now();
                let elapsed = now.duration_since(state.last_refill).as_secs_f64();
                state.tokens = (state.tokens + elapsed * rate_f64).min(state.burst_capacity);
                state.last_refill = now;

                state.tokens -= chunk as f64;
                if state.tokens >= 0.0 {
                    Duration::ZERO
                } else {
                    Duration::from_secs_f64((-state.tokens) / rate_f64)
                }
            };

            if !sleep_duration.is_zero() {
                tokio::time::sleep(sleep_duration).await;
            }
            remaining -= chunk;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn test_unlimited_limiter_does_not_sleep() {
        let limiter = TokenBucketRateLimiter::new(None);
        let start = Instant::now();
        limiter.acquire(10 * 1024 * 1024).await;
        assert!(start.elapsed() < Duration::from_millis(50));
    }

    #[tokio::test]
    async fn test_large_frame_acquisition_does_not_deadlock_guardrail_1() {
        // Configure 10 MiB/s rate limiter with a small burst capacity
        let limiter = TokenBucketRateLimiter::new(Some(10 * 1024 * 1024));

        // Request 1 MiB (which is sliced into sixteen 64 KiB chunks)
        let start = Instant::now();
        limiter.acquire(1024 * 1024).await;
        // Total time should be around 100ms (1 MiB at 10 MiB/s)
        let elapsed = start.elapsed();
        assert!(elapsed < Duration::from_millis(500));
    }

    #[tokio::test]
    async fn test_dynamic_rate_update() {
        let limiter = TokenBucketRateLimiter::new(Some(1024 * 1024));
        assert_eq!(limiter.rate_bytes_per_sec(), Some(1024 * 1024));

        limiter.update_rate(None).await;
        assert_eq!(limiter.rate_bytes_per_sec(), None);

        limiter.update_rate(Some(2 * 1024 * 1024)).await;
        assert_eq!(limiter.rate_bytes_per_sec(), Some(2 * 1024 * 1024));
    }

    #[tokio::test]
    async fn concurrent_acquires_respect_aggregate_rate_and_update_rate_preserves_idle_tokens() {
        // 256 KiB/s rate limiter: drain initial burst first, then run 4 concurrent 64 KiB
        // acquires (256 KiB total). Aggregate duration must be >= ~700ms (not ~250ms).
        let limiter = std::sync::Arc::new(TokenBucketRateLimiter::new(Some(256 * 1024)));
        limiter.acquire(256 * 1024).await; // drain initial burst

        let start = Instant::now();
        let mut handles = Vec::new();
        for _ in 0..4 {
            let l = limiter.clone();
            handles.push(tokio::spawn(async move {
                l.acquire(64 * 1024).await;
            }));
        }
        for h in handles {
            h.await.unwrap();
        }
        assert!(
            start.elapsed() >= Duration::from_millis(700),
            "4 concurrent 64 KiB acquires at 256 KiB/s finished too fast: {:?}",
            start.elapsed()
        );

        // Idle accrual must survive an update_rate() call with the same rate.
        tokio::time::sleep(Duration::from_millis(300)).await;
        limiter.update_rate(Some(256 * 1024)).await;
        let burst_start = Instant::now();
        limiter.acquire(64 * 1024).await;
        assert!(
            burst_start.elapsed() < Duration::from_millis(120),
            "update_rate discarded idle tokens; acquire slept {:?}",
            burst_start.elapsed()
        );
    }

    #[tokio::test]
    async fn concurrent_update_rate_keeps_rate_and_burst_capacity_synchronized() {
        let limiter = std::sync::Arc::new(TokenBucketRateLimiter::new(Some(256 * 1024)));
        let mut handles = Vec::new();
        for i in 0..16 {
            let l = limiter.clone();
            handles.push(tokio::spawn(async move {
                for j in 0..20 {
                    if (i + j) % 2 == 0 {
                        l.update_rate(None).await;
                    } else {
                        l.update_rate(Some(512 * 1024)).await;
                    }
                }
            }));
        }
        for h in handles {
            h.await.unwrap();
        }
        limiter.update_rate(Some(512 * 1024)).await;
        let state = limiter.state.lock().await;
        assert_eq!(limiter.rate_bytes_per_sec(), Some(512 * 1024));
        assert!(
            state.burst_capacity >= MIN_BURST_CAPACITY_BYTES,
            "burst_capacity desynced to {}",
            state.burst_capacity
        );
    }
}
