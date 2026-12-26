//! Share one controller across the MRS requests subject to one Exchange limit.
//! Pass milliseconds from one monotonic clock, including for blocked polls.
//! The caller decodes protocol hints, schedules retries and finishes every
//! permit. No mailbox, endpoint, header or fault text enters the controller.
//!
//! A full window of fast successes adds one slot. Pressure halves the limit
//! and pauses admission while outstanding requests drain. Concurrent replies
//! can extend a pause but cause only one decrease per cooldown.
#![forbid(unsafe_code)]

use std::sync::Arc;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Policy {
    pub min_concurrency: u16,
    pub initial_concurrency: u16,
    pub max_concurrency: u16,
    /// A successful request taking at least this long signals pressure.
    pub latency_spike_ms: u64,
    /// Three consecutive transient errors within this interval form a burst.
    pub error_window_ms: u64,
    pub min_backoff_ms: u64,
    pub max_backoff_ms: u64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Outcome {
    Success,
    TransientError,
    Cancelled,
    /// Retry-After in seconds. Resolve HTTP dates at the transport boundary.
    Http429 {
        retry_after_seconds: Option<u64>,
    },
    /// Exchange ServerBusyException or ErrorServerBusy.
    ServerBusy {
        back_off_milliseconds: Option<u64>,
    },
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Pressure {
    Http429,
    ServerBusy,
    LatencySpike,
    ErrorBurst,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ThrottleError {
    InvalidPolicy,
    ClockRegression,
    InvalidPermit,
}

/// Loggable aggregate state. In-flight work may exceed a newly reduced limit.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Telemetry {
    pub limit: u16,
    pub in_flight: u16,
    pub retry_after_ms: u64,
    pub last_pressure: Option<Pressure>,
    /// Most recent success used for a latency decision.
    pub last_latency_ms: Option<u64>,
    pub healthy_streak: u16,
}

/// Single use. Dropping a permit without finishing keeps its slot occupied.
#[must_use = "return the permit to Controller::finish"]
pub struct Permit {
    owner: Arc<()>,
    started_ms: u64,
}

pub struct Controller {
    policy: Policy,
    owner: Arc<()>,
    clock_ms: u64,
    state: Telemetry,
    pressure_ms: Option<u64>,
    backoff_ms: u64,
    previous_errors: [Option<u64>; 2],
}

impl Controller {
    pub fn new(policy: Policy) -> Result<Self, ThrottleError> {
        if policy.min_concurrency == 0
            || policy.initial_concurrency < policy.min_concurrency
            || policy.initial_concurrency > policy.max_concurrency
            || policy.latency_spike_ms == 0
            || policy.error_window_ms == 0
            || policy.min_backoff_ms == 0
            || policy.max_backoff_ms < policy.min_backoff_ms
        {
            return Err(ThrottleError::InvalidPolicy);
        }
        Ok(Self {
            policy,
            owner: Arc::new(()),
            clock_ms: 0,
            state: Telemetry {
                limit: policy.initial_concurrency,
                in_flight: 0,
                retry_after_ms: 0,
                last_pressure: None,
                last_latency_ms: None,
                healthy_streak: 0,
            },
            pressure_ms: None,
            backoff_ms: 0,
            previous_errors: [None; 2],
        })
    }

    /// Equal ticks are valid. Count down instead of adding to a timestamp
    /// so a wait beyond the clock range never expires early.
    pub fn telemetry(&mut self, now_ms: u64) -> Result<Telemetry, ThrottleError> {
        let elapsed = now_ms
            .checked_sub(self.clock_ms)
            .ok_or(ThrottleError::ClockRegression)?;
        self.clock_ms = now_ms;
        self.state.retry_after_ms = self.state.retry_after_ms.saturating_sub(elapsed);
        Ok(self.state)
    }

    /// None means cooldown or no free capacity. Recheck before each dispatch.
    pub fn try_acquire(&mut self, now_ms: u64) -> Result<Option<Permit>, ThrottleError> {
        let state = self.telemetry(now_ms)?;
        if state.retry_after_ms > 0 || state.in_flight >= state.limit {
            return Ok(None);
        }
        self.state.in_flight = state.in_flight.saturating_add(1);
        Ok(Some(Permit {
            owner: Arc::clone(&self.owner),
            started_ms: now_ms,
        }))
    }

    /// A rejected completion leaves state unchanged and returns its permit
    /// for resubmission to the issuing controller with a valid timestamp.
    pub fn finish(
        &mut self,
        permit: Permit,
        outcome: Outcome,
        now_ms: u64,
    ) -> Result<Telemetry, (ThrottleError, Permit)> {
        if !Arc::ptr_eq(&permit.owner, &self.owner) || self.state.in_flight == 0 {
            return Err((ThrottleError::InvalidPermit, permit));
        }
        if let Err(error) = self.telemetry(now_ms) {
            return Err((error, permit));
        }
        self.state.in_flight = self.state.in_flight.saturating_sub(1);
        // Admission and completion both advanced the same clock.
        let latency_ms = now_ms.saturating_sub(permit.started_ms);
        let stale = self.pressure_ms.is_some_and(|at| permit.started_ms <= at);
        match outcome {
            Outcome::Http429 {
                retry_after_seconds,
            } => self.decrease(
                Pressure::Http429,
                retry_after_seconds.map(|seconds| seconds.saturating_mul(1_000)),
            ),
            Outcome::ServerBusy {
                back_off_milliseconds,
            } => {
                self.decrease(Pressure::ServerBusy, back_off_milliseconds);
            }
            // Only explicit provider signals remain authoritative for work
            // already in flight when the previous decrease occurred.
            _ if stale => {}
            Outcome::Success => {
                self.state.last_latency_ms = Some(latency_ms);
                if latency_ms >= self.policy.latency_spike_ms {
                    self.decrease(Pressure::LatencySpike, None);
                } else {
                    self.success();
                }
            }
            Outcome::TransientError => {
                self.state.healthy_streak = 0;
                let [first, second] = self.previous_errors;
                self.previous_errors = [second, Some(now_ms)];
                if first.is_some_and(|at| now_ms.saturating_sub(at) <= self.policy.error_window_ms)
                {
                    self.decrease(Pressure::ErrorBurst, None);
                }
            }
            Outcome::Cancelled => {}
        }
        Ok(self.state)
    }

    fn success(&mut self) {
        self.previous_errors = [None; 2];
        self.state.healthy_streak = self.state.healthy_streak.saturating_add(1);
        if self.state.healthy_streak >= self.state.limit {
            self.state.limit = self
                .state
                .limit
                .saturating_add(1)
                .min(self.policy.max_concurrency);
            self.state.healthy_streak = 0;
            self.backoff_ms = 0;
        }
    }

    fn decrease(&mut self, reason: Pressure, hint_ms: Option<u64>) {
        let remaining = self.state.retry_after_ms;
        if remaining == 0 {
            self.state.limit = (self.state.limit / 2).max(self.policy.min_concurrency);
            self.backoff_ms = self
                .backoff_ms
                .saturating_mul(2)
                .max(self.policy.min_backoff_ms)
                .min(self.policy.max_backoff_ms);
        }
        // Retry hints are lower bounds within policy. Keep the exponential
        // fallback independent of unusually long provider delays.
        let delay = hint_ms.unwrap_or_default().min(self.policy.max_backoff_ms);
        self.state.retry_after_ms = remaining.max(self.backoff_ms).max(delay);
        self.state.last_pressure = Some(reason);
        self.pressure_ms = Some(self.clock_ms);
        self.state.healthy_streak = 0;
        self.previous_errors = [None; 2];
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const POLICY: Policy = Policy {
        min_concurrency: 2,
        initial_concurrency: 5,
        max_concurrency: 6,
        latency_spike_ms: 50,
        error_window_ms: 20,
        min_backoff_ms: 100,
        max_backoff_ms: 3_000,
    };
    const BUSY: Outcome = Outcome::ServerBusy {
        back_off_milliseconds: None,
    };

    fn acquire(controller: &mut Controller, now: u64) -> Permit {
        controller
            .try_acquire(now)
            .expect("clock")
            .expect("free slot")
    }

    fn complete(
        controller: &mut Controller,
        permit: Permit,
        outcome: Outcome,
        now: u64,
    ) -> Telemetry {
        controller
            .finish(permit, outcome, now)
            .map_err(|(error, _)| error)
            .expect("valid completion")
    }

    fn sample(controller: &mut Controller, outcome: Outcome, now: u64) -> Telemetry {
        let permit = acquire(controller, now);
        complete(controller, permit, outcome, now)
    }

    #[test]
    fn rejects_invalid_limits_and_windows() {
        for policy in [
            Policy {
                min_concurrency: 0,
                ..POLICY
            },
            Policy {
                initial_concurrency: 1,
                ..POLICY
            },
            Policy {
                max_concurrency: 4,
                ..POLICY
            },
            Policy {
                latency_spike_ms: 0,
                ..POLICY
            },
            Policy {
                error_window_ms: 0,
                ..POLICY
            },
            Policy {
                min_backoff_ms: 0,
                ..POLICY
            },
            Policy {
                max_backoff_ms: 99,
                ..POLICY
            },
        ] {
            assert_eq!(
                Controller::new(policy).err(),
                Some(ThrottleError::InvalidPolicy)
            );
        }
    }

    #[test]
    fn full_healthy_windows_add_one_until_the_ceiling() -> Result<(), ThrottleError> {
        let mut controller = Controller::new(POLICY)?;
        for streak in 1..5 {
            let state = sample(&mut controller, Outcome::Success, 0);
            assert_eq!((state.healthy_streak, state.limit), (streak, 5));
        }
        assert_eq!(sample(&mut controller, Outcome::Success, 0).limit, 6);
        for _ in 0..12 {
            assert_eq!(sample(&mut controller, Outcome::Success, 1).limit, 6);
        }
        Ok(())
    }

    #[test]
    fn concurrent_faults_halve_once_per_cooldown() -> Result<(), ThrottleError> {
        let mut controller = Controller::new(Policy {
            initial_concurrency: 17,
            max_concurrency: 17,
            ..POLICY
        })?;
        let late = acquire(&mut controller, 0);
        let peer = acquire(&mut controller, 0);
        let http = Outcome::Http429 {
            retry_after_seconds: None,
        };
        assert_eq!(sample(&mut controller, http, 0).limit, 8);
        assert_eq!(complete(&mut controller, peer, BUSY, 0).limit, 8);
        let state = complete(&mut controller, late, Outcome::Success, 1);
        assert_eq!((state.healthy_streak, state.retry_after_ms), (0, 99));
        let state = sample(&mut controller, BUSY, 100);
        assert_eq!((state.limit, state.retry_after_ms), (4, 200));
        Ok(())
    }

    #[test]
    fn retry_after_seconds_and_busy_milliseconds_share_a_wait() -> Result<(), ThrottleError> {
        let mut controller = Controller::new(POLICY)?;
        let short = acquire(&mut controller, 10);
        let long = acquire(&mut controller, 10);
        let http = Outcome::Http429 {
            retry_after_seconds: Some(2),
        };
        let state = sample(&mut controller, http, 10);
        assert_eq!(state.last_pressure, Some(Pressure::Http429));
        assert_eq!((state.limit, state.retry_after_ms), (2, 2_000));
        let busy = |ms| Outcome::ServerBusy {
            back_off_milliseconds: Some(ms),
        };
        let state = complete(&mut controller, short, busy(1), 11);
        assert_eq!(state.retry_after_ms, 1_999);
        let state = complete(&mut controller, long, busy(2_500), 12);
        assert_eq!(state.last_pressure, Some(Pressure::ServerBusy));
        assert_eq!((state.limit, state.retry_after_ms), (2, 2_500));
        assert!(controller.try_acquire(2_511)?.is_none());
        let state = sample(&mut controller, BUSY, 2_512);
        assert_eq!((state.limit, state.retry_after_ms), (2, 200));
        Ok(())
    }

    #[test]
    fn missing_or_zero_hints_double_to_cap_until_recovery() -> Result<(), ThrottleError> {
        let mut controller = Controller::new(Policy {
            max_backoff_ms: 350,
            ..POLICY
        })?;
        let zero = Outcome::Http429 {
            retry_after_seconds: Some(0),
        };
        for (now, outcome, wait) in [
            (0, BUSY, 100),
            (100, zero, 200),
            (300, BUSY, 350),
            (650, BUSY, 350),
        ] {
            let state = sample(&mut controller, outcome, now);
            assert_eq!((state.limit, state.retry_after_ms), (2, wait));
        }
        assert_eq!(sample(&mut controller, Outcome::Success, 1_000).limit, 2);
        assert_eq!(sample(&mut controller, Outcome::Success, 1_000).limit, 3);
        assert_eq!(sample(&mut controller, BUSY, 1_000).retry_after_ms, 100);
        Ok(())
    }

    #[test]
    fn spike_blocks_admission_until_cooldown_and_drain() -> Result<(), ThrottleError> {
        let mut controller = Controller::new(POLICY)?;
        let fast = acquire(&mut controller, 0);
        let spike = acquire(&mut controller, 0);
        let a = acquire(&mut controller, 1);
        let b = acquire(&mut controller, 1);
        let c = acquire(&mut controller, 1);
        assert!(controller.try_acquire(2)?.is_none());
        assert_eq!(
            complete(&mut controller, fast, Outcome::Success, 49).healthy_streak,
            1
        );
        let state = complete(&mut controller, spike, Outcome::Success, 50);
        assert_eq!(state.last_pressure, Some(Pressure::LatencySpike));
        assert_eq!(state.last_latency_ms, Some(50));
        assert_eq!(
            (state.limit, state.in_flight, state.retry_after_ms),
            (2, 3, 100)
        );
        assert!(controller.try_acquire(150)?.is_none());
        complete(&mut controller, a, Outcome::Cancelled, 150);
        assert!(controller.try_acquire(150)?.is_none());
        let state = complete(&mut controller, b, Outcome::Success, 150);
        assert_eq!((state.healthy_streak, state.retry_after_ms), (0, 0));
        assert_eq!(
            sample(&mut controller, Outcome::Success, 150).healthy_streak,
            1
        );
        assert_eq!(complete(&mut controller, c, Outcome::Success, 150).limit, 2);
        assert_eq!(sample(&mut controller, Outcome::Success, 150).limit, 3);
        Ok(())
    }

    #[test]
    fn success_breaks_the_sliding_error_window() -> Result<(), ThrottleError> {
        let mut controller = Controller::new(POLICY)?;
        for now in [0, 1, 21] {
            assert_eq!(
                sample(&mut controller, Outcome::TransientError, now).limit,
                5
            );
        }
        sample(&mut controller, Outcome::Success, 21);
        for now in [21, 22, 42] {
            let state = sample(&mut controller, Outcome::TransientError, now);
            assert_eq!((state.limit, state.healthy_streak), (5, 0));
        }
        let state = sample(&mut controller, Outcome::TransientError, 42);
        assert_eq!(state.last_pressure, Some(Pressure::ErrorBurst));
        assert_eq!((state.limit, state.retry_after_ms), (2, 100));
        Ok(())
    }

    #[test]
    fn foreign_permits_and_clock_regressions_leave_state_unchanged() -> Result<(), ThrottleError> {
        let mut controller = Controller::new(POLICY)?;
        let mut other = Controller::new(POLICY)?;
        let other_permit = acquire(&mut other, 0);
        let permit = acquire(&mut controller, 7);
        let before = controller.telemetry(10)?;
        let (error, permit) = other.finish(permit, BUSY, 100).expect_err("foreign");
        assert_eq!(error, ThrottleError::InvalidPermit);
        assert_eq!(other.telemetry(0)?.in_flight, 1);
        complete(&mut other, other_permit, Outcome::Cancelled, 0);
        let (error, permit) = controller.finish(permit, BUSY, 9).expect_err("rollback");
        assert_eq!(error, ThrottleError::ClockRegression);
        assert_eq!(
            controller.try_acquire(9).err(),
            Some(ThrottleError::ClockRegression)
        );
        assert_eq!(controller.telemetry(10)?, before);
        complete(&mut controller, permit, BUSY, 10);
        assert!(controller.try_acquire(50)?.is_none());
        assert_eq!(
            controller.telemetry(49),
            Err(ThrottleError::ClockRegression)
        );
        assert_eq!(controller.telemetry(50)?.retry_after_ms, 60);
        Ok(())
    }

    #[test]
    fn extreme_hints_and_unrepresentable_deadlines_never_wrap() -> Result<(), ThrottleError> {
        for outcome in [
            Outcome::Http429 {
                retry_after_seconds: Some(u64::MAX),
            },
            Outcome::ServerBusy {
                back_off_milliseconds: Some(u64::MAX),
            },
        ] {
            let mut controller = Controller::new(POLICY)?;
            let state = sample(&mut controller, outcome, u64::MAX - 1);
            assert_eq!(state.retry_after_ms, POLICY.max_backoff_ms);
            assert!(controller.try_acquire(u64::MAX)?.is_none());
            assert_eq!(controller.telemetry(u64::MAX)?.retry_after_ms, 2_999);
        }
        Ok(())
    }
}
