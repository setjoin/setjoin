//! RFC 4978 inbound DEFLATE guard. Keep one guard per connection, including
//! across mailbox changes. Only supply tenant and session facts from the host.
//! Flush the successful COMPRESS reply uncompressed before switching codecs.
//!
//! The decoder budget checks recent input and individual commands. A rolling
//! window also bounds expansion and total output across pipelined commands.
//! Inflate into bounded scratch space, charge before using any output, and
//! discard the output and close the connection on any charge error.
#![forbid(unsafe_code)]

use crate::compress_deflate_budget::{self as deflate, DeflateBudget};
pub use deflate::{Error as DeflateError, SessionState};

pub const MAX_WINDOW_SECONDS: i64 = 60;
/// Allow one maximum-size APPEND, including its framing, in a full window.
pub const MAX_WINDOW_BYTES: u64 = deflate::MAX_COMMAND_BYTES;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Policy {
    /// The same expansion limit applies to recent decoder steps and elapsed time.
    pub deflate: deflate::Policy,
    pub window_seconds: i64,
    pub max_window_bytes: u64,
}

impl Default for Policy {
    fn default() -> Self {
        Self {
            deflate: deflate::Policy::default(),
            window_seconds: MAX_WINDOW_SECONDS,
            max_window_bytes: MAX_WINDOW_BYTES,
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    InvalidPolicy,
    InvalidScope,
    InvalidTime,
    ClockRegressed,
    Overflow,
    WindowLimit,
    Deflate(DeflateError),
}

#[derive(Clone, Copy, Default)]
struct Bytes {
    compressed: u64,
    inflated: u64,
}

impl Bytes {
    fn checked_add(self, other: Self) -> Result<Self, Error> {
        Ok(Self {
            compressed: self
                .compressed
                .checked_add(other.compressed)
                .ok_or(Error::Overflow)?,
            inflated: self
                .inflated
                .checked_add(other.inflated)
                .ok_or(Error::Overflow)?,
        })
    }
}

#[derive(Clone, Copy, Default)]
struct Bucket {
    expires_at: i64,
    bytes: Bytes,
}

/// Fixed storage private to the connection. A window violation permanently
/// drops the decoder budget, so even a later window cannot reopen the stream.
pub struct Guard {
    policy: Policy,
    budget: Option<DeflateBudget>,
    tenant_id: Option<i64>,
    last_now: i64,
    window_bytes: Bytes,
    buckets: [Bucket; MAX_WINDOW_SECONDS as usize],
}

impl Guard {
    pub fn new(policy: Policy) -> Result<Self, Error> {
        if !(1..=MAX_WINDOW_SECONDS).contains(&policy.window_seconds)
            || !(1..=MAX_WINDOW_BYTES).contains(&policy.max_window_bytes)
        {
            return Err(Error::InvalidPolicy);
        }
        let budget = DeflateBudget::new(policy.deflate).map_err(|_| Error::InvalidPolicy)?;
        Ok(Self {
            policy,
            budget: Some(budget),
            tenant_id: None,
            last_now: 0,
            window_bytes: Bytes::default(),
            buckets: [Bucket::default(); MAX_WINDOW_SECONDS as usize],
        })
    }

    /// Only advertise COMPRESS=DEFLATE after TLS and authentication.
    pub fn can_advertise(&self, tenant_id: i64, session: SessionState) -> bool {
        tenant_id > 0
            && self
                .budget
                .as_ref()
                .is_some_and(|budget| budget.can_advertise(session))
    }

    /// Recheck the live session and the complete algorithm argument at dispatch.
    pub fn enable(
        &mut self,
        tenant_id: i64,
        session: SessionState,
        algorithm: &str,
    ) -> Result<(), Error> {
        if tenant_id <= 0 {
            return Err(Error::InvalidScope);
        }
        self.budget
            .as_mut()
            .ok_or(Error::Deflate(DeflateError::Aborted))?
            .enable(session, algorithm)
            .map_err(Error::Deflate)?;
        self.tenant_id = Some(tenant_id);
        Ok(())
    }

    fn active(&mut self, tenant_id: i64) -> Result<&mut DeflateBudget, Error> {
        let budget = self
            .budget
            .as_mut()
            .ok_or(Error::Deflate(DeflateError::Aborted))?;
        match self.tenant_id {
            None => Err(Error::Deflate(DeflateError::NotActive)),
            Some(id) if id != tenant_id => Err(Error::InvalidScope),
            Some(_) => Ok(budget),
        }
    }

    /// Reset only the command counters at a parser-confirmed command boundary.
    pub fn finish_command(&mut self, tenant_id: i64) -> Result<(), Error> {
        self.active(tenant_id)?
            .finish_command()
            .map_err(Error::Deflate)
    }

    /// Charge actual decoder deltas once, using nondecreasing whole seconds.
    /// Buffered output spends prior input credit only while it remains live.
    pub fn charge(
        &mut self,
        tenant_id: i64,
        compressed: u64,
        inflated: u64,
        now: i64,
    ) -> Result<(), Error> {
        self.active(tenant_id)?;
        if now < 0 {
            return Err(Error::InvalidTime);
        }
        if now < self.last_now {
            return Err(Error::ClockRegressed);
        }
        let expires_at = now
            .checked_add(self.policy.window_seconds)
            .ok_or(Error::Overflow)?;
        let step = Bytes {
            compressed,
            inflated,
        };
        let result = self.account(step, now, expires_at);
        if result.is_err() {
            self.budget = None;
        }
        result
    }

    fn account(&mut self, step: Bytes, now: i64, expires_at: i64) -> Result<(), Error> {
        // Only rescan on a clock tick, even for adversarial one-byte reads.
        let total = if now == self.last_now {
            self.window_bytes.checked_add(step)?
        } else {
            self.buckets
                .iter()
                .filter(|bucket| bucket.expires_at > now)
                .try_fold(step, |sum, bucket| sum.checked_add(bucket.bytes))?
        };
        if total.inflated > self.policy.max_window_bytes {
            return Err(Error::WindowLimit);
        }
        let allowed = total
            .compressed
            .checked_mul(self.policy.deflate.max_expansion_ratio)
            .ok_or(Error::Overflow)?;
        if total.inflated > allowed {
            return Err(Error::Deflate(DeflateError::ExpansionLimit));
        }

        // A live slot at this index can only belong to the current second.
        let index = now
            .checked_rem(self.policy.window_seconds)
            .and_then(|n| usize::try_from(n).ok())
            .ok_or(Error::Overflow)?;
        let slot = self.buckets.get_mut(index).ok_or(Error::Overflow)?;
        let bytes = if slot.expires_at == expires_at {
            slot.bytes.checked_add(step)?
        } else {
            step
        };
        self.budget
            .as_mut()
            .ok_or(Error::Deflate(DeflateError::Aborted))?
            .charge(step.compressed, step.inflated)
            .map_err(Error::Deflate)?;
        *slot = Bucket { expires_at, bytes };
        self.last_now = now;
        self.window_bytes = total;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const TENANT: i64 = 7;
    const READY: SessionState = SessionState {
        tls_active: true,
        authenticated: true,
        compression_active: false,
    };
    const POLICY: Policy = Policy {
        deflate: deflate::Policy {
            max_expansion_ratio: 3,
            max_command_bytes: 20,
        },
        window_seconds: 3,
        max_window_bytes: 10,
    };

    fn active() -> Result<Guard, Error> {
        let mut guard = Guard::new(POLICY)?;
        guard.enable(TENANT, READY, "dEfLaTe")?;
        Ok(guard)
    }

    fn assert_aborted(guard: &mut Guard) {
        let aborted = Err(Error::Deflate(DeflateError::Aborted));
        assert!(!guard.can_advertise(TENANT, READY));
        assert_eq!(guard.charge(TENANT, 1, 1, 100), aborted);
        assert_eq!(guard.finish_command(TENANT), aborted);
        assert_eq!(guard.enable(TENANT, READY, "DEFLATE"), aborted);
    }

    #[test]
    fn rejects_invalid_time_byte_and_decoder_limits() -> Result<(), Error> {
        Guard::new(Policy::default())?;
        for policy in [
            Policy {
                window_seconds: 0,
                ..POLICY
            },
            Policy {
                window_seconds: MAX_WINDOW_SECONDS + 1,
                ..POLICY
            },
            Policy {
                max_window_bytes: 0,
                ..POLICY
            },
            Policy {
                max_window_bytes: MAX_WINDOW_BYTES + 1,
                ..POLICY
            },
            Policy {
                deflate: deflate::Policy {
                    max_expansion_ratio: 0,
                    ..POLICY.deflate
                },
                ..POLICY
            },
        ] {
            assert!(matches!(Guard::new(policy), Err(Error::InvalidPolicy)));
        }
        Ok(())
    }

    #[test]
    fn advertisement_and_dispatch_require_live_tls_and_auth() -> Result<(), Error> {
        let mut guard = Guard::new(POLICY)?;
        assert!(!guard.can_advertise(0, READY));
        assert_eq!(guard.enable(0, READY, "DEFLATE"), Err(Error::InvalidScope));
        for (session, reason) in [
            (
                SessionState {
                    tls_active: false,
                    ..READY
                },
                DeflateError::TlsRequired,
            ),
            (
                SessionState {
                    authenticated: false,
                    ..READY
                },
                DeflateError::AuthenticationRequired,
            ),
            (
                SessionState {
                    compression_active: true,
                    ..READY
                },
                DeflateError::CompressionActive,
            ),
        ] {
            assert!(!guard.can_advertise(TENANT, session));
            assert_eq!(
                guard.enable(TENANT, session, "DEFLATE"),
                Err(Error::Deflate(reason))
            );
        }
        assert_eq!(
            guard.enable(TENANT, READY, "DEFLATE\r\n"),
            Err(Error::Deflate(DeflateError::UnsupportedAlgorithm))
        );
        assert_eq!(
            guard.charge(TENANT, 1, 1, 0),
            Err(Error::Deflate(DeflateError::NotActive))
        );
        assert!(guard.can_advertise(TENANT, READY));
        guard.enable(TENANT, READY, "DEFLATE")
    }

    #[test]
    fn repeated_compress_and_command_boundaries_preserve_output_charges() -> Result<(), Error> {
        let mut guard = active()?;
        guard.charge(TENANT, 2, 6, 0)?;
        assert!(!guard.can_advertise(TENANT, READY));
        assert_eq!(
            guard.enable(TENANT, READY, "DEFLATE"),
            Err(Error::Deflate(DeflateError::CompressionActive))
        );
        guard.finish_command(TENANT)?;
        guard.charge(TENANT, 2, 4, 0)?;
        assert_eq!(guard.charge(TENANT, 1, 1, 2), Err(Error::WindowLimit));
        assert_aborted(&mut guard);
        Ok(())
    }

    #[test]
    fn only_expired_seconds_leave_the_rolling_total() -> Result<(), Error> {
        let mut guard = active()?;
        guard.charge(TENANT, 2, 4, 0)?;
        guard.charge(TENANT, 2, 6, 2)?;
        guard.charge(TENANT, 1, 2, 3)?;
        guard.charge(TENANT, 1, 2, 3)?;
        assert_eq!(guard.charge(TENANT, 1, 1, 4), Err(Error::WindowLimit));
        Ok(())
    }

    #[test]
    fn buffered_output_spends_exact_unexpired_input_credit() -> Result<(), Error> {
        let mut guard = active()?;
        guard.charge(TENANT, 2, 0, 0)?;
        guard.charge(TENANT, 0, 6, 1)?;
        assert_eq!(
            guard.charge(TENANT, 0, 1, 1),
            Err(Error::Deflate(DeflateError::ExpansionLimit))
        );
        assert_aborted(&mut guard);

        // The recent decoder steps still include the first two bytes.
        let mut guard = active()?;
        guard.charge(TENANT, 2, 0, 0)?;
        guard.charge(TENANT, 1, 3, 3)?;
        assert_eq!(
            guard.charge(TENANT, 0, 1, 3),
            Err(Error::Deflate(DeflateError::ExpansionLimit))
        );
        assert_aborted(&mut guard);
        Ok(())
    }

    #[test]
    fn early_padding_cannot_mask_a_burst_in_recent_decoder_steps() -> Result<(), Error> {
        let mut guard = Guard::new(Policy::default())?;
        guard.enable(TENANT, READY, "DEFLATE")?;
        guard.charge(TENANT, 2, 0, 1)?;
        let ratio = deflate::MAX_EXPANSION_RATIO;
        for _ in 0..15 {
            guard.charge(TENANT, 1, ratio, 1)?;
        }
        // The initial padding still counts in this second but has aged
        // out of the decoder's last 16 input-consuming steps.
        assert_eq!(
            guard.charge(TENANT, 1, ratio + 1, 1),
            Err(Error::Deflate(DeflateError::ExpansionLimit))
        );
        assert_aborted(&mut guard);
        Ok(())
    }

    #[test]
    fn invalid_scope_and_time_cannot_evict_or_debit_live_buckets() -> Result<(), Error> {
        let mut guard = active()?;
        guard.charge(TENANT, 3, 9, 5)?;
        assert_eq!(guard.charge(8, 1, 1, 100), Err(Error::InvalidScope));
        assert_eq!(guard.finish_command(8), Err(Error::InvalidScope));
        for (now, error) in [
            (-1, Error::InvalidTime),
            (4, Error::ClockRegressed),
            (i64::MAX, Error::Overflow),
        ] {
            assert_eq!(guard.charge(TENANT, 1, 1, now), Err(error));
        }
        guard.charge(TENANT, 1, 1, 5)?;
        assert_eq!(guard.charge(TENANT, 1, 1, 5), Err(Error::WindowLimit));
        Ok(())
    }

    #[test]
    fn malformed_steps_and_command_breaches_are_terminal() -> Result<(), Error> {
        for (compressed, inflated, error) in [
            (0, 0, Error::Deflate(DeflateError::InvalidStep)),
            (0, 1, Error::Deflate(DeflateError::ExpansionLimit)),
            (21, 0, Error::Deflate(DeflateError::CommandLimit)),
            (
                deflate::MAX_INPUT_BYTES + 1,
                0,
                Error::Deflate(DeflateError::InvalidStep),
            ),
            (u64::MAX, 0, Error::Overflow),
            (1, u64::MAX, Error::WindowLimit),
        ] {
            let mut guard = active()?;
            assert_eq!(guard.charge(TENANT, compressed, inflated, 0), Err(error));
            assert_aborted(&mut guard);
        }
        Ok(())
    }
}
