// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Bekir <195922150+Bekir5959@users.noreply.github.com>
//! Global token-bucket rate limiter (THREAT_MODEL T-37: event floods must not starve the
//! machine). Pure: the caller supplies the time.

use std::num::NonZeroU32;
use std::time::{Duration, Instant};

#[derive(Debug)]
pub(crate) struct RateLimiter {
    /// Time to earn one token.
    interval: Duration,
    burst: u32,
    tokens: u32,
    /// Start of the interval currently being earned.
    last: Instant,
}

impl RateLimiter {
    pub(crate) fn new(per_sec: NonZeroU32, burst: Option<NonZeroU32>, now: Instant) -> Self {
        let interval = Duration::from_secs(1)
            .checked_div(per_sec.get())
            .unwrap_or(Duration::from_nanos(1))
            .max(Duration::from_nanos(1));
        let burst = burst.unwrap_or(per_sec).get();
        Self {
            interval,
            burst,
            tokens: burst,
            last: now,
        }
    }

    fn refill(&mut self, now: Instant) {
        let elapsed = now.saturating_duration_since(self.last);
        let earned = elapsed
            .as_nanos()
            .checked_div(self.interval.as_nanos())
            .unwrap_or(0);
        if earned == 0 {
            return;
        }
        let earned = u32::try_from(earned).unwrap_or(u32::MAX);
        let tokens = self.tokens.saturating_add(earned);
        if tokens >= self.burst {
            self.tokens = self.burst;
            self.last = now;
        } else {
            self.tokens = tokens;
            self.last = self
                .interval
                .checked_mul(earned)
                .and_then(|d| self.last.checked_add(d))
                .unwrap_or(now);
        }
    }

    /// Takes one token, or returns how long to wait for the next one.
    pub(crate) fn try_acquire(&mut self, now: Instant) -> Result<(), Duration> {
        self.refill(now);
        if self.tokens > 0 {
            self.tokens = self.tokens.saturating_sub(1);
            Ok(())
        } else {
            let waited = now.saturating_duration_since(self.last);
            Err(self
                .interval
                .saturating_sub(waited)
                .max(Duration::from_micros(100)))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn burst_then_steady_rate() {
        let t0 = Instant::now();
        let mut l = RateLimiter::new(NonZeroU32::new(10).unwrap(), NonZeroU32::new(3), t0);
        for _ in 0..3 {
            assert!(l.try_acquire(t0).is_ok());
        }
        let wait = l.try_acquire(t0).unwrap_err();
        assert!(wait <= Duration::from_millis(100) && wait >= Duration::from_millis(90));
        // 99 ms later: still nothing; 100 ms later: exactly one token.
        assert!(l.try_acquire(t0 + Duration::from_millis(99)).is_err());
        assert!(l.try_acquire(t0 + Duration::from_millis(100)).is_ok());
        assert!(l.try_acquire(t0 + Duration::from_millis(100)).is_err());
        // A long idle period refills only up to the burst.
        let later = t0 + Duration::from_secs(60);
        for _ in 0..3 {
            assert!(l.try_acquire(later).is_ok());
        }
        assert!(l.try_acquire(later).is_err());
    }

    #[test]
    fn long_run_never_exceeds_rate() {
        let t0 = Instant::now();
        let mut l = RateLimiter::new(NonZeroU32::new(50).unwrap(), None, t0);
        let mut granted = 0u32;
        // Ask every millisecond for 2 seconds: burst (50) + 2 s * 50/s = 150.
        for ms in 0..=2000u64 {
            if l.try_acquire(t0 + Duration::from_millis(ms)).is_ok() {
                granted += 1;
            }
        }
        assert_eq!(granted, 150);
    }
}
