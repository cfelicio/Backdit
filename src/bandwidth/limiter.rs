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
        self.rate_bytes_per_sec.store(rate, Ordering::Relaxed);

        let mut state = self.state.lock().await;
        let burst = if rate > 0 {
            (rate as f64).clamp(MIN_BURST_CAPACITY_BYTES, MAX_BURST_CAPACITY_BYTES)
        } else {
            0.0
        };
        state.burst_capacity = burst;
        state.tokens = state.tokens.min(burst);
        state.last_refill = Instant::now();
    }

    /// Acquires tokens for `total_bytes` adhering to Guardrail 1:
    /// - Slices large acquisitions into sub-chunks of at most 64 KiB.
    /// - Paces transfer smoothly without deadlock even if total_bytes > burst_capacity.
    pub async fn acquire(&self, total_bytes: usize) {
        if total_bytes == 0 {
            return;
        }

        let rate = self.rate_bytes_per_sec.load(Ordering::Relaxed);
        if rate == 0 {
            return; // Unlimited
        }
        let rate_f64 = rate as f64;

        let mut remaining = total_bytes;
        while remaining > 0 {
            let chunk = remaining.min(MAX_CHUNK_SIZE_BYTES);

            let sleep_duration = {
                let mut state = self.state.lock().await;
                let now = Instant::now();
                let elapsed = now.duration_since(state.last_refill).as_secs_f64();
                state.tokens = (state.tokens + elapsed * rate_f64).min(state.burst_capacity);
                state.last_refill = now;

                if state.tokens >= chunk as f64 {
                    state.tokens -= chunk as f64;
                    Duration::ZERO
                } else {
                    let needed = chunk as f64 - state.tokens;
                    state.tokens = 0.0;
                    Duration::from_secs_f64(needed / rate_f64)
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
}
