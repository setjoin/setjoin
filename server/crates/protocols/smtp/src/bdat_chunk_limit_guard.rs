//! RFC 3030 limits for one admitted envelope. Feed complete DATA or BDAT
//! lines to [BdatChunkLimitGuard::command] and raw payload buffers to
//! [BdatChunkLimitGuard::consume]. Stage bytes until [State::Complete].
//! [State::Data] hands off to the separate dot reader. On error discard
//! staged bytes and close the connection. RSET belongs to the session and
//! a new envelope requires a fresh guard.
//!
//! Supply nonnegative seconds from one monotonic clock. While waiting for
//! input, schedule [BdatChunkLimitGuard::check_idle] at the time returned
//! by [BdatChunkLimitGuard::idle_deadline].
#![forbid(unsafe_code)]

use crate::bdat_chunking_guard::{BdatChunkingGuard, Error as FramingError, State};
use crate::framing::MAX_MESSAGE;

/// Local work bound, enough for a full 150 MiB message in 4 KiB chunks.
pub const MAX_CHUNKS: usize = 65_536;
/// Match the listener's five-minute read timeout.
pub const MAX_IDLE_SECS: i64 = 300;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Limits {
    pub max_chunk_bytes: usize,
    pub max_message_bytes: usize,
    /// Includes LAST even when it declares zero bytes.
    pub max_chunks: usize,
    pub idle_timeout_secs: i64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    InvalidLimits,
    InvalidClock,
    IdleTimeout,
    TooManyChunks,
    ChunkTooLarge,
    TrailingInput,
    Protocol(FramingError),
}

pub struct BdatChunkLimitGuard {
    framing: BdatChunkingGuard,
    limits: Limits,
    chunks: usize,
    observed: i64,
    deadline: i64,
}

impl BdatChunkLimitGuard {
    /// MAIL FROM's SIZE can lower the message limit, including to zero.
    pub fn new(
        limits: Limits,
        declared_size: Option<usize>,
        binary_mime: bool,
        now: i64,
    ) -> Result<Self, Error> {
        if !(1..=MAX_MESSAGE).contains(&limits.max_message_bytes)
            || !(1..=limits.max_message_bytes).contains(&limits.max_chunk_bytes)
            || !(1..=MAX_CHUNKS).contains(&limits.max_chunks)
            || !(1..=MAX_IDLE_SECS).contains(&limits.idle_timeout_secs)
        {
            return Err(Error::InvalidLimits);
        }
        if now < 0 {
            return Err(Error::InvalidClock);
        }
        let deadline = now
            .checked_add(limits.idle_timeout_secs)
            .ok_or(Error::InvalidClock)?;
        let cap = limits
            .max_message_bytes
            .min(declared_size.unwrap_or(MAX_MESSAGE));
        Ok(Self {
            framing: BdatChunkingGuard::new(Some(cap), binary_mime),
            limits,
            chunks: 0,
            observed: now,
            deadline,
        })
    }

    pub fn state(&self) -> State {
        self.framing.state()
    }

    /// Number of admitted BDAT commands, including an outstanding payload.
    pub fn chunks(&self) -> usize {
        self.chunks
    }

    /// Payload bytes actually consumed, excluding command lines.
    pub fn received(&self) -> usize {
        self.framing.received()
    }

    /// Stop polling once the message completes, DATA takes over or the guard closes.
    pub fn idle_deadline(&self) -> Option<i64> {
        match self.state() {
            State::Ready | State::Reading { .. } | State::BetweenChunks => Some(self.deadline),
            State::Complete | State::Data | State::Closed => None,
        }
    }

    /// Check before reading any payload. The framer checks the cumulative
    /// size with checked addition and rejects zero-length non-LAST chunks.
    pub fn command(&mut self, wire: &[u8], now: i64) -> Result<State, Error> {
        self.activity(now, |guard| {
            // Never reset the framer independently of the envelope's limits.
            if wire.eq_ignore_ascii_case(b"RSET\r\n") {
                return Err(Error::Protocol(FramingError::BadSequence));
            }
            let next = guard
                .chunks
                .checked_add(1)
                .filter(|&n| n <= guard.limits.max_chunks)
                .ok_or(Error::TooManyChunks)?;
            let state = guard.framing.command(wire).map_err(Error::Protocol)?;
            match state {
                State::Data => return Ok(state),
                State::Reading { remaining, .. } if remaining > guard.limits.max_chunk_bytes => {
                    return Err(Error::ChunkTooLarge);
                }
                State::Reading { .. } | State::Complete => {}
                _ => return Err(Error::Protocol(FramingError::BadSequence)),
            }
            guard.chunks = next;
            Ok(state)
        })
    }

    /// Leave subsequent commands buffered between chunks. LAST must end
    /// the pipeline group, so reject any suffix before consuming its bytes.
    pub fn consume<'a>(&mut self, input: &mut &'a [u8], now: i64) -> Result<&'a [u8], Error> {
        self.activity(now, |guard| {
            if matches!(guard.state(), State::Reading { remaining, last: true } if input.len() > remaining)
            {
                return Err(Error::TrailingInput);
            }
            guard.framing.consume(input).map_err(Error::Protocol)
        })
    }

    /// Polling advances the clock observation but never extends the deadline.
    pub fn check_idle(&mut self, now: i64) -> Result<(), Error> {
        self.validate_time(now)?;
        self.observed = now;
        Ok(())
    }

    /// EOF cannot complete a short chunk or substitute for LAST.
    pub fn eof(&mut self) -> Result<(), Error> {
        if self.state() == State::Ready {
            return self.reject(Error::Protocol(FramingError::Truncated));
        }
        self.framing.eof().map_err(Error::Protocol)
    }

    fn validate_time(&mut self, now: i64) -> Result<(), Error> {
        match self.state() {
            State::Closed => return Err(Error::Protocol(FramingError::Closed)),
            State::Complete | State::Data => {
                return self.reject(Error::Protocol(FramingError::BadSequence));
            }
            _ => {}
        }
        if now < 0 || now < self.observed {
            return self.reject(Error::InvalidClock);
        }
        if now >= self.deadline {
            return self.reject(Error::IdleTimeout);
        }
        Ok(())
    }

    fn activity<T>(
        &mut self,
        now: i64,
        apply: impl FnOnce(&mut Self) -> Result<T, Error>,
    ) -> Result<T, Error> {
        self.validate_time(now)?;
        let Some(deadline) = now.checked_add(self.limits.idle_timeout_secs) else {
            return self.reject(Error::InvalidClock);
        };
        match apply(self) {
            Ok(value) => {
                self.observed = now;
                self.deadline = deadline;
                Ok(value)
            }
            Err(error) => self.reject(error),
        }
    }

    fn reject<T>(&mut self, error: Error) -> Result<T, Error> {
        let _ = self.framing.eof();
        Err(error)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const LIMITS: Limits = Limits {
        max_chunk_bytes: 4,
        max_message_bytes: 6,
        max_chunks: 3,
        idle_timeout_secs: 5,
    };
    const LAST: &[u8] = b"BDAT 0 LAST\r\n";
    const DATA: &[u8] = b"DATA\r\n";
    const SEQUENCE: Error = Error::Protocol(FramingError::BadSequence);

    fn ready() -> Result<BdatChunkLimitGuard, Error> {
        BdatChunkLimitGuard::new(LIMITS, None, false, 0)
    }

    fn assert_closed(guard: &mut BdatChunkLimitGuard, chunks: usize, received: usize) {
        assert_eq!(guard.state(), State::Closed);
        assert_eq!(guard.idle_deadline(), None);
        assert_eq!((guard.chunks(), guard.received()), (chunks, received));
        assert_eq!(
            guard.command(LAST, 0),
            Err(Error::Protocol(FramingError::Closed))
        );
    }

    #[test]
    fn policy_is_bounded_even_for_an_empty_envelope() {
        for limits in [
            Limits {
                max_chunk_bytes: 0,
                ..LIMITS
            },
            Limits {
                max_chunk_bytes: 7,
                ..LIMITS
            },
            Limits {
                max_message_bytes: 0,
                ..LIMITS
            },
            Limits {
                max_message_bytes: MAX_MESSAGE + 1,
                ..LIMITS
            },
            Limits {
                max_chunks: 0,
                ..LIMITS
            },
            Limits {
                max_chunks: MAX_CHUNKS + 1,
                ..LIMITS
            },
            Limits {
                idle_timeout_secs: -1,
                ..LIMITS
            },
            Limits {
                idle_timeout_secs: 0,
                ..LIMITS
            },
            Limits {
                idle_timeout_secs: MAX_IDLE_SECS + 1,
                ..LIMITS
            },
        ] {
            assert!(matches!(
                BdatChunkLimitGuard::new(limits, Some(0), false, 0),
                Err(Error::InvalidLimits)
            ));
        }
    }

    #[test]
    fn split_reads_at_exact_limits_count_commands_not_buffers() -> Result<(), Error> {
        let mut guard = ready()?;
        guard.command(b"bDaT 4\r\n", 0)?;
        assert_eq!(guard.consume(&mut b"ab".as_slice(), 4)?, b"ab");
        let mut rest = b"cdBDAT 2\r\n".as_slice();
        assert_eq!(guard.consume(&mut rest, 8)?, b"cd");
        assert_eq!(rest, b"BDAT 2\r\n");
        guard.command(rest, 12)?;
        guard.consume(&mut b"ef".as_slice(), 16)?;
        assert_eq!(guard.state(), State::BetweenChunks);
        assert_eq!(guard.command(LAST, 20), Ok(State::Complete));
        assert_eq!(guard.idle_deadline(), None);
        assert_eq!((guard.chunks(), guard.received()), (3, 6));
        guard.eof()
    }

    #[test]
    fn limits_reject_declarations_before_payload_or_counter_changes() -> Result<(), Error> {
        let mut guard = ready()?;
        assert_eq!(
            guard.command(b"BDAT 5 LAST\r\n", 0),
            Err(Error::ChunkTooLarge)
        );
        assert_closed(&mut guard, 0, 0);

        let overflow = format!("BDAT {} LAST\r\n", usize::MAX);
        for (size, wire) in [
            (None, "BDAT 4\r\n"),
            (Some(4), "BDAT 2 LAST\r\n"),
            (Some(usize::MAX), overflow.as_str()),
        ] {
            let mut guard = BdatChunkLimitGuard::new(LIMITS, size, false, 0)?;
            guard.command(b"BDAT 3\r\n", 0)?;
            guard.consume(&mut b"abc".as_slice(), 0)?;
            assert_eq!(
                guard.command(wire.as_bytes(), 0),
                Err(Error::Protocol(FramingError::TooLarge))
            );
            assert_closed(&mut guard, 1, 3);
        }
        Ok(())
    }

    #[test]
    fn chunk_count_includes_empty_last_and_cannot_be_bypassed() -> Result<(), Error> {
        for extra in [LAST, b"BDAT 1\r\n", b"BDAT 1 LAST\r\n"] {
            let mut guard = ready()?;
            for _ in 0..LIMITS.max_chunks {
                guard.command(b"BDAT 1\r\n", 0)?;
                guard.consume(&mut b"x".as_slice(), 0)?;
            }
            assert_eq!(guard.command(extra, 0), Err(Error::TooManyChunks));
            assert_closed(&mut guard, 3, 3);
        }
        Ok(())
    }

    #[test]
    fn zero_requires_last_and_last_is_terminal() -> Result<(), Error> {
        let mut guard = ready()?;
        assert_eq!(
            guard.command(b"BDAT 00\r\n", 0),
            Err(Error::Protocol(FramingError::Syntax))
        );
        assert_closed(&mut guard, 0, 0);
        for extra in [LAST, DATA, b"BDAT 1\r\n"] {
            let mut guard = BdatChunkLimitGuard::new(LIMITS, Some(0), false, 0)?;
            assert_eq!(guard.command(LAST, 0), Ok(State::Complete));
            assert_eq!(guard.command(extra, 0), Err(SEQUENCE));
            assert_closed(&mut guard, 1, 0);
        }
        let mut guard = ready()?;
        guard.command(b"BDAT 1 LAST\r\n", 0)?;
        guard.consume(&mut b"x".as_slice(), 0)?;
        assert_eq!(guard.state(), State::Complete);
        assert_eq!(guard.consume(&mut b"y".as_slice(), 0), Err(SEQUENCE));
        assert_closed(&mut guard, 1, 1);
        Ok(())
    }

    #[test]
    fn data_handoff_is_exclusive_in_both_directions() -> Result<(), Error> {
        let mut guard = ready()?;
        assert_eq!(guard.command(DATA, 0), Ok(State::Data));
        assert_eq!(guard.idle_deadline(), None);
        assert_eq!(guard.command(LAST, 0), Err(SEQUENCE));
        assert_closed(&mut guard, 0, 0);
        for extra in [DATA, b"rSeT\r\n"] {
            let mut guard = ready()?;
            guard.command(b"BDAT 1\r\n", 0)?;
            guard.consume(&mut b"x".as_slice(), 0)?;
            assert_eq!(guard.command(extra, 0), Err(SEQUENCE));
            assert_closed(&mut guard, 1, 1);
        }
        let mut binary = BdatChunkLimitGuard::new(LIMITS, None, true, 0)?;
        assert_eq!(binary.command(DATA, 0), Err(SEQUENCE));
        assert_closed(&mut binary, 0, 0);
        Ok(())
    }

    #[test]
    fn last_requires_exact_payload_and_eof_cannot_finish_a_message() -> Result<(), Error> {
        let mut guard = ready()?;
        guard.command(b"BDAT 2 LAST\r\n", 0)?;
        guard.consume(&mut b"x".as_slice(), 0)?;
        assert_eq!(guard.command(LAST, 0), Err(SEQUENCE));
        assert_closed(&mut guard, 1, 1);

        let mut guard = ready()?;
        guard.command(b"BDAT 1 LAST\r\n", 0)?;
        let mut input = b"xy".as_slice();
        assert_eq!(guard.consume(&mut input, 0), Err(Error::TrailingInput));
        assert_eq!(input, b"xy");
        assert_closed(&mut guard, 1, 0);
        for line in [b"BDAT 1\r\n".as_slice(), b"BDAT 2 LAST\r\n"] {
            let mut guard = ready()?;
            guard.command(line, 0)?;
            guard.consume(&mut b"x".as_slice(), 0)?;
            assert_eq!(guard.eof(), Err(Error::Protocol(FramingError::Truncated)));
            assert_closed(&mut guard, 1, 1);
        }
        Ok(())
    }

    #[test]
    fn polls_never_renew_idle_timeout_and_expiry_precedes_progress() -> Result<(), Error> {
        let mut guard = ready()?;
        guard.check_idle(4)?;
        assert_eq!(guard.idle_deadline(), Some(5));
        assert_eq!(guard.check_idle(5), Err(Error::IdleTimeout));
        assert_closed(&mut guard, 0, 0);

        let mut guard = ready()?;
        guard.command(b"BDAT 2 LAST\r\n", 4)?;
        guard.consume(&mut b"x".as_slice(), 8)?;
        assert_eq!(guard.idle_deadline(), Some(13));
        let mut input = b"y".as_slice();
        assert_eq!(guard.consume(&mut input, 13), Err(Error::IdleTimeout));
        assert_eq!(input, b"y");
        assert_closed(&mut guard, 1, 1);

        let mut guard = ready()?;
        guard.command(b"BDAT 1\r\n", 0)?;
        guard.consume(&mut b"x".as_slice(), 1)?;
        assert_eq!(guard.command(LAST, 6), Err(Error::IdleTimeout));
        assert_closed(&mut guard, 1, 1);
        Ok(())
    }

    #[test]
    fn negative_regressed_and_overflowing_clocks_are_terminal() -> Result<(), Error> {
        for now in [-1, i64::MAX] {
            assert!(matches!(
                BdatChunkLimitGuard::new(LIMITS, None, false, now),
                Err(Error::InvalidClock)
            ));
        }
        for now in [-1, 2] {
            let mut guard = ready()?;
            guard.check_idle(3)?;
            assert_eq!(guard.command(LAST, now), Err(Error::InvalidClock));
            assert_closed(&mut guard, 0, 0);
        }
        let start = i64::MAX - LIMITS.idle_timeout_secs;
        let mut guard = BdatChunkLimitGuard::new(LIMITS, None, false, start)?;
        guard.command(b"BDAT 1 LAST\r\n", start)?;
        let mut input = b"x".as_slice();
        assert_eq!(
            guard.consume(&mut input, start + 1),
            Err(Error::InvalidClock)
        );
        assert_eq!(input, b"x");
        assert_closed(&mut guard, 1, 0);
        Ok(())
    }
}
