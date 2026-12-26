//! RFC 4978 admission and inbound raw DEFLATE accounting for one IMAP session.
//! Keep one budget for the connection. Only offer compression after the TLS
//! handshake and authentication so the login exchange stays outside DEFLATE.
//! This does not prevent all length leaks in later, compressed responses.
//!
//! Flush the successful COMPRESS reply uncompressed before switching codecs.
//! Inflate into bounded scratch space and charge before buffering or parsing
//! any output. On a charge error discard the output and close the transport.
#![forbid(unsafe_code)]

/// Match the read size in conn.rs. A window covers at most 64 KiB of input.
pub const MAX_INPUT_BYTES: u64 = 4096;
pub const MAX_OUTPUT_BYTES: u64 = crate::conn::MAX_LINE as u64;
const WINDOW_STEPS: usize = 16;
pub const MAX_EXPANSION_RATIO: u64 = 100;
/// One APPEND command line, synchronizing literal and final CRLF. The parser
/// must still enforce its individual line and literal limits.
pub const MAX_COMMAND_BYTES: u64 =
    crate::conn::MAX_LINE as u64 + crate::connection_budget::MAX_LITERAL_BYTES + 2;

/// Local limits may tighten the hard ceilings. Both must be positive.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Policy {
    pub max_expansion_ratio: u64,
    /// Caps compressed input and inflated output independently per command.
    pub max_command_bytes: u64,
}

impl Default for Policy {
    fn default() -> Self {
        Self {
            max_expansion_ratio: MAX_EXPANSION_RATIO,
            max_command_bytes: MAX_COMMAND_BYTES,
        }
    }
}

/// Trusted facts at the point of advertisement or negotiation. Only an
/// established TLS stream qualifies, including on development listeners.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct SessionState {
    pub tls_active: bool,
    pub authenticated: bool,
    /// Compression already provided by another layer, e.g. TLS or SASL.
    pub compression_active: bool,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    InvalidPolicy,
    TlsRequired,
    AuthenticationRequired,
    CompressionActive,
    UnsupportedAlgorithm,
    NotActive,
    InvalidStep,
    ExpansionLimit,
    CommandLimit,
    Overflow,
    Aborted,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum State {
    Disabled,
    Active,
    Aborted,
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

/// Fixed storage, independent of session length, literal size and peer input.
pub struct DeflateBudget {
    policy: Policy,
    state: State,
    window: [Bytes; WINDOW_STEPS],
    command_bytes: Bytes,
}

impl DeflateBudget {
    pub fn new(policy: Policy) -> Result<Self, Error> {
        if !(1..=MAX_EXPANSION_RATIO).contains(&policy.max_expansion_ratio)
            || !(1..=MAX_COMMAND_BYTES).contains(&policy.max_command_bytes)
        {
            return Err(Error::InvalidPolicy);
        }
        Ok(Self {
            policy,
            state: State::Disabled,
            window: [Bytes::default(); WINDOW_STEPS],
            command_bytes: Bytes::default(),
        })
    }

    fn admission(&self, session: SessionState) -> Result<(), Error> {
        match self.state {
            State::Aborted => Err(Error::Aborted),
            State::Active => Err(Error::CompressionActive),
            State::Disabled if !session.tls_active => Err(Error::TlsRequired),
            State::Disabled if !session.authenticated => Err(Error::AuthenticationRequired),
            State::Disabled if session.compression_active => Err(Error::CompressionActive),
            State::Disabled => Ok(()),
        }
    }

    /// Whether CAPABILITY may include COMPRESS=DEFLATE.
    pub fn can_advertise(&self, session: SessionState) -> bool {
        self.admission(session).is_ok()
    }

    /// Check the entire COMPRESS argument again at dispatch. A rejected
    /// negotiation leaves the existing transport and its accounting intact.
    pub fn enable(&mut self, session: SessionState, algorithm: &str) -> Result<(), Error> {
        self.admission(session)?;
        if !algorithm.eq_ignore_ascii_case("DEFLATE") {
            return Err(Error::UnsupportedAlgorithm);
        }
        self.state = State::Active;
        Ok(())
    }

    fn require_active(&self) -> Result<(), Error> {
        match self.state {
            State::Disabled => Err(Error::NotActive),
            State::Active => Ok(()),
            State::Aborted => Err(Error::Aborted),
        }
    }

    /// Charge deltas actually consumed and produced by the inflater. Never
    /// count unread socket bytes, TLS framing or a declared literal size.
    /// Every breach permanently aborts this budget, including invalid deltas.
    pub fn charge(&mut self, compressed: u64, inflated: u64) -> Result<(), Error> {
        self.require_active()?;
        let result = self.account(Bytes {
            compressed,
            inflated,
        });
        if result.is_err() {
            self.state = State::Aborted;
        }
        result
    }

    fn account(&mut self, step: Bytes) -> Result<(), Error> {
        if step.compressed > MAX_INPUT_BYTES
            || step.inflated > MAX_OUTPUT_BYTES
            || (step.compressed == 0 && step.inflated == 0)
        {
            return Err(Error::InvalidStep);
        }
        // Empty DEFLATE blocks consume input without producing command bytes.
        let command_bytes = self.command_bytes.checked_add(step)?;
        if command_bytes.compressed > self.policy.max_command_bytes
            || command_bytes.inflated > self.policy.max_command_bytes
        {
            return Err(Error::CommandLimit);
        }

        // Keep the last 16 input-consuming steps across command boundaries.
        // Draining buffered output spends the same allowance without aging
        // out earlier output or manufacturing fresh input credit.
        if step.compressed == 0 {
            self.window[0] = self.window[0].checked_add(step)?;
        } else {
            self.window.rotate_right(1);
            self.window[0] = step;
        }
        let total = self
            .window
            .iter()
            .copied()
            .try_fold(Bytes::default(), Bytes::checked_add)?;
        let allowed = total
            .compressed
            .checked_mul(self.policy.max_expansion_ratio)
            .ok_or(Error::Overflow)?;
        if total.inflated > allowed {
            return Err(Error::ExpansionLimit);
        }
        self.command_bytes = command_bytes;
        Ok(())
    }

    /// Call only at a parser-confirmed command boundary, after all literals
    /// and continuations. Split pipelined output there and charge input once.
    pub fn finish_command(&mut self) -> Result<(), Error> {
        self.require_active()?;
        self.command_bytes = Bytes::default();
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const READY: SessionState = SessionState {
        tls_active: true,
        authenticated: true,
        compression_active: false,
    };

    fn active(policy: Policy) -> Result<DeflateBudget, Error> {
        let mut budget = DeflateBudget::new(policy)?;
        budget.enable(READY, "DEFLATE")?;
        Ok(budget)
    }

    fn assert_aborted(budget: &mut DeflateBudget) {
        assert!(!budget.can_advertise(READY));
        assert_eq!(budget.charge(1, 1), Err(Error::Aborted));
        assert_eq!(budget.finish_command(), Err(Error::Aborted));
        assert_eq!(budget.enable(READY, "DEFLATE"), Err(Error::Aborted));
    }

    #[test]
    fn rejects_zero_and_excessive_limits() {
        for (ratio, bytes) in [
            (0, 1),
            (MAX_EXPANSION_RATIO + 1, 1),
            (1, 0),
            (1, MAX_COMMAND_BYTES + 1),
        ] {
            let policy = Policy {
                max_expansion_ratio: ratio,
                max_command_bytes: bytes,
            };
            assert!(matches!(
                DeflateBudget::new(policy),
                Err(Error::InvalidPolicy)
            ));
        }
    }

    #[test]
    fn offer_and_dispatch_require_tls_then_auth_and_no_other_compressor() -> Result<(), Error> {
        let mut budget = DeflateBudget::new(Policy::default())?;
        for (session, error) in [
            (SessionState::default(), Error::TlsRequired),
            (
                SessionState {
                    tls_active: false,
                    ..READY
                },
                Error::TlsRequired,
            ),
            (
                SessionState {
                    authenticated: false,
                    ..READY
                },
                Error::AuthenticationRequired,
            ),
            (
                SessionState {
                    compression_active: true,
                    ..READY
                },
                Error::CompressionActive,
            ),
        ] {
            assert!(!budget.can_advertise(session));
            assert_eq!(budget.enable(session, "DEFLATE"), Err(error));
            assert_eq!(budget.charge(1, 1), Err(Error::NotActive));
            assert_eq!(budget.finish_command(), Err(Error::NotActive));
        }
        assert!(budget.can_advertise(READY));
        budget.enable(READY, "dEfLaTe")?;
        assert!(!budget.can_advertise(READY));
        Ok(())
    }

    #[test]
    fn only_accepts_the_single_deflate_atom() -> Result<(), Error> {
        let mut budget = DeflateBudget::new(Policy::default())?;
        for arg in [
            "",
            "GZIP",
            "COMPRESS=DEFLATE",
            "DEFLATE X",
            "DEFLATE\r\n",
            "DEFLATE\0",
        ] {
            assert_eq!(budget.enable(READY, arg), Err(Error::UnsupportedAlgorithm));
        }
        budget.enable(READY, "DEFLATE")
    }

    #[test]
    fn repeated_compress_does_not_reset_command_accounting() -> Result<(), Error> {
        let mut budget = active(Policy {
            max_command_bytes: 10,
            ..Policy::default()
        })?;
        budget.charge(1, 6)?;
        assert_eq!(
            budget.enable(READY, "DEFLATE"),
            Err(Error::CompressionActive)
        );
        budget.charge(1, 4)?;
        assert_eq!(budget.charge(1, 1), Err(Error::CommandLimit));
        assert_aborted(&mut budget);
        Ok(())
    }

    #[test]
    fn repeated_zero_output_input_aborts_at_command_limit() -> Result<(), Error> {
        let mut budget = active(Policy {
            max_command_bytes: 8192,
            ..Policy::default()
        })?;
        budget.charge(4096, 0)?;
        budget.charge(4096, 0)?;
        assert_eq!(budget.charge(4096, 0), Err(Error::CommandLimit));
        assert_aborted(&mut budget);
        Ok(())
    }

    #[test]
    fn finish_command_resets_compressed_and_inflated_totals() -> Result<(), Error> {
        let mut budget = active(Policy {
            max_command_bytes: 10,
            ..Policy::default()
        })?;
        budget.charge(10, 10)?;
        budget.finish_command()?;
        budget.charge(10, 10)?;
        assert_eq!(budget.charge(1, 0), Err(Error::CommandLimit));
        assert_aborted(&mut budget);
        Ok(())
    }

    #[test]
    fn command_boundary_restores_only_the_command_allowance() -> Result<(), Error> {
        let mut budget = active(Policy {
            max_expansion_ratio: 3,
            max_command_bytes: 6,
        })?;
        budget.charge(2, 6)?;
        budget.finish_command()?;
        budget.charge(3, 6)?;
        budget.finish_command()?;
        budget.charge(0, 3)?;
        assert_eq!(budget.charge(0, 1), Err(Error::ExpansionLimit));
        assert_aborted(&mut budget);
        Ok(())
    }

    #[test]
    fn checks_the_first_output_without_rounding_or_grace() -> Result<(), Error> {
        for (input, output) in [(0, 1), (3, 3 * MAX_EXPANSION_RATIO + 1)] {
            let mut budget = active(Policy::default())?;
            assert_eq!(budget.charge(input, output), Err(Error::ExpansionLimit));
            assert_aborted(&mut budget);
        }
        Ok(())
    }

    #[test]
    fn old_input_expires_even_across_commands() -> Result<(), Error> {
        let mut budget = active(Policy::default())?;
        budget.charge(2, 0)?;
        for _ in 2..WINDOW_STEPS {
            budget.charge(1, MAX_EXPANSION_RATIO)?;
            budget.finish_command()?;
        }
        // Spend all the initial credit at the end of the first window.
        budget.charge(1, 3 * MAX_EXPANSION_RATIO)?;
        budget.finish_command()?;
        // The first two input bytes expire while the burst remains. Both
        // lifetime accounting and a periodic reset would allow this step.
        assert_eq!(
            budget.charge(1, MAX_EXPANSION_RATIO),
            Err(Error::ExpansionLimit)
        );
        assert_aborted(&mut budget);
        Ok(())
    }

    #[test]
    fn buffered_output_cannot_age_out_previous_charges() -> Result<(), Error> {
        let mut budget = active(Policy::default())?;
        budget.charge(1, 0)?;
        for _ in 0..MAX_EXPANSION_RATIO {
            budget.charge(0, 1)?;
        }
        assert_eq!(budget.charge(0, 1), Err(Error::ExpansionLimit));
        assert_aborted(&mut budget);
        Ok(())
    }

    #[test]
    fn oversized_or_stalled_decoder_steps_abort_immediately() -> Result<(), Error> {
        for (input, output) in [
            (0, 0),
            (MAX_INPUT_BYTES + 1, 1),
            (MAX_INPUT_BYTES, MAX_OUTPUT_BYTES + 1),
            (u64::MAX, u64::MAX),
        ] {
            let mut budget = active(Policy::default())?;
            assert_eq!(budget.charge(input, output), Err(Error::InvalidStep));
            assert_aborted(&mut budget);
        }
        Ok(())
    }

    #[test]
    fn full_append_fits_but_the_next_byte_aborts() -> Result<(), Error> {
        let mut budget = active(Policy::default())?;
        budget.charge(MAX_INPUT_BYTES, crate::conn::MAX_LINE as u64)?;
        let mut literal = crate::connection_budget::MAX_LITERAL_BYTES;
        while literal > 0 {
            let chunk = literal.min(MAX_OUTPUT_BYTES);
            budget.charge(MAX_INPUT_BYTES, chunk)?;
            literal -= chunk;
        }
        budget.charge(1, 2)?;
        assert_eq!(budget.charge(1, 1), Err(Error::CommandLimit));
        assert_aborted(&mut budget);
        Ok(())
    }
}
