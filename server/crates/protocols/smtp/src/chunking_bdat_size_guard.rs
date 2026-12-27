//! Strict RFC 3030 framing for one admitted envelope after CHUNKING negotiation.
//! Pass the entire unread buffer to [ChunkingBdatSizeGuard::advance], including
//! any bytes buffered beyond LAST. Stage payload until [State::Complete].
//! On error discard all staged bytes and close the connection. A fresh envelope
//! needs a new guard. The session owns RSET and the dot reader owns DATA.
#![forbid(unsafe_code)]

use crate::bdat_chunk_limit_guard::BdatChunkLimitGuard;
pub use crate::bdat_chunk_limit_guard::{Error, Limits, MAX_CHUNKS, MAX_IDLE_SECS};
pub use crate::bdat_chunking_guard::{Error as FramingError, State};

// Even a 64-bit count fits in 20 decimal digits. Bound incomplete lines too.
const MAX_WIRE_LINE: usize = b"BDAT ".len() + 20 + b" LAST\r\n".len();

/// Only framing metadata leaves the guard. No addresses or message bytes.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Event {
    /// Retain the entire unread prefix and append more input.
    NeedMore,
    /// Hand off to the DATA reader after sending 354.
    Data,
    Bdat {
        size: usize,
        last: bool,
    },
    /// Stage this many bytes from the beginning of the supplied buffer.
    Payload(usize),
}

pub struct ChunkingBdatSizeGuard {
    transfer: BdatChunkLimitGuard,
}

impl ChunkingBdatSizeGuard {
    /// Supply monotonic seconds and MAIL FROM's optional SIZE. An explicit
    /// SIZE=0 permits only an empty message. Reject an excessive declaration
    /// before the shared framer can reduce it to the configured limit.
    pub fn new(
        limits: Limits,
        declared_size: Option<usize>,
        binary_mime: bool,
        now: i64,
    ) -> Result<Self, Error> {
        let transfer = BdatChunkLimitGuard::new(limits, declared_size, binary_mime, now)?;
        if declared_size.is_some_and(|size| size > limits.max_message_bytes) {
            return Err(Error::Protocol(FramingError::TooLarge));
        }
        Ok(Self { transfer })
    }

    pub fn state(&self) -> State {
        self.transfer.state()
    }

    /// Admitted BDAT commands, including an empty LAST.
    pub fn chunks(&self) -> usize {
        self.transfer.chunks()
    }

    /// Actual payload octets, excluding command lines.
    pub fn received(&self) -> usize {
        self.transfer.received()
    }

    /// Poll with the unread buffer at this deadline even if no bytes arrive.
    pub fn idle_deadline(&self) -> Option<i64> {
        self.transfer.idle_deadline()
    }

    /// Advance one command or one payload span. Keep calling with the remaining
    /// input until NeedMore, Data or Complete. Only non-final chunks may leave
    /// a following command buffered. Never retry a rejected suffix.
    pub fn advance(&mut self, input: &mut &[u8], now: i64) -> Result<Event, Error> {
        self.step(input, now).inspect_err(|_| {
            *input = &[];
            let _ = self.transfer.eof();
        })
    }

    fn step(&mut self, input: &mut &[u8], now: i64) -> Result<Event, Error> {
        match self.state() {
            State::Closed => return Err(Error::Protocol(FramingError::Closed)),
            State::Complete | State::Data => return Err(Error::TrailingInput),
            State::Reading { .. } if !input.is_empty() => {
                // The shared reader checks the remaining LAST length before
                // consuming even a prefix of a buffer with trailing bytes.
                return Ok(Event::Payload(self.transfer.consume(input, now)?.len()));
            }
            State::Reading { .. } | State::Ready | State::BetweenChunks => {}
        }

        let Some(lf) = input.iter().take(MAX_WIRE_LINE).position(|&b| b == b'\n') else {
            if input.len() >= MAX_WIRE_LINE {
                return Err(Error::Protocol(FramingError::Syntax));
            }
            self.transfer.check_idle(now)?;
            return Ok(Event::NeedMore);
        };
        let (wire, tail) = lf
            .checked_add(1)
            .and_then(|len| input.split_at_checked(len))
            .ok_or(Error::Protocol(FramingError::Syntax))?;

        // The shared parser enforces ASCII digits, checked usize parsing,
        // exact spaces and a single optional LAST, but accepts zero padding.
        if matches!(wire.get(b"BDAT ".len()..), Some([b'0', b'0'..=b'9', ..])) {
            return Err(Error::Protocol(FramingError::Syntax));
        }
        // An empty LAST has no subsequent payload read at which to catch
        // a pipelined suffix. Check the original read for every final command.
        let event = match self.transfer.command(wire, now)? {
            State::Data | State::Complete if !tail.is_empty() => return Err(Error::TrailingInput),
            State::Reading {
                remaining,
                last: true,
            } if tail.len() > remaining => {
                return Err(Error::TrailingInput);
            }
            State::Data => Event::Data,
            State::Complete => Event::Bdat {
                size: 0,
                last: true,
            },
            State::Reading { remaining, last } => Event::Bdat {
                size: remaining,
                last,
            },
            _ => return Err(Error::Protocol(FramingError::BadSequence)),
        };
        *input = tail;
        Ok(event)
    }

    /// EOF closes the guard. Only a fully consumed LAST can succeed.
    pub fn eof(&mut self) -> Result<(), Error> {
        self.transfer.eof()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::framing::MAX_MESSAGE;

    type Guard = ChunkingBdatSizeGuard;
    const LIMITS: Limits = Limits {
        max_chunk_bytes: 4,
        max_message_bytes: 6,
        max_chunks: 3,
        idle_timeout_secs: 5,
    };
    const LAST: &[u8] = b"BDAT 0 LAST\r\n";
    const SYNTAX: Error = Error::Protocol(FramingError::Syntax);
    const TOO_LARGE: Error = Error::Protocol(FramingError::TooLarge);
    const TRUNCATED: Error = Error::Protocol(FramingError::Truncated);

    fn ready() -> Result<Guard, Error> {
        Guard::new(LIMITS, None, false, 0)
    }

    fn drain(guard: &mut Guard, mut input: &[u8]) -> Result<(), Error> {
        while !input.is_empty() {
            let before = input.len();
            if guard.advance(&mut input, 0)? == Event::NeedMore {
                assert_eq!(input.len(), before);
                break;
            }
            assert!(input.len() < before);
        }
        Ok(())
    }

    fn reject(guard: &mut Guard, mut input: &[u8], error: Error) {
        assert_eq!(guard.advance(&mut input, 0), Err(error));
        assert!(input.is_empty());
        assert_eq!(guard.state(), State::Closed);
        let mut retry = LAST;
        assert_eq!(
            guard.advance(&mut retry, 0),
            Err(Error::Protocol(FramingError::Closed))
        );
        assert!(retry.is_empty());
        assert!(guard.eof().is_err());
    }

    #[test]
    fn invalid_limits_and_oversized_size_are_never_reduced() {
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
                idle_timeout_secs: MAX_IDLE_SECS + 1,
                ..LIMITS
            },
        ] {
            assert_eq!(
                Guard::new(limits, None, false, 0).err(),
                Some(Error::InvalidLimits)
            );
        }
        for size in [7, usize::MAX] {
            assert_eq!(
                Guard::new(LIMITS, Some(size), false, 0).err(),
                Some(TOO_LARGE)
            );
        }
    }

    #[test]
    fn canonical_decimal_and_single_last_only() -> Result<(), Error> {
        for wire in [
            b"BDAT 0\r\n".as_slice(),
            b"BDAT 00 LAST\r\n",
            b"bDaT 01 lAsT\r\n",
            b"BDAT 004\r\n",
            b"BDAT +1 LAST\r\n",
            b"BDAT -0 LAST\r\n",
            b"BDAT -1\r\n",
            b"BDAT  1\r\n",
            b"BDAT 1\tLAST\r\n",
            b"BDAT 1\0\r\n",
            b"BDAT \xff\r\n",
            b"BDAT LAST\r\n",
            b"BDAT 1 LAST LAST\r\n",
            b"BDAT 0 LAST \r\n",
            b"BDAT 1 LAST\rX\r\n",
            &[b'1'; MAX_WIRE_LINE],
        ] {
            let mut guard = ready()?;
            reject(&mut guard, wire, SYNTAX);
            assert_eq!((guard.chunks(), guard.received()), (0, 0));
        }
        reject(
            &mut ready()?,
            b"BDAT 1 LAST\n",
            Error::Protocol(FramingError::BareLf),
        );
        reject(
            &mut ready()?,
            b"BDAT 18446744073709551616 LAST\r\n",
            TOO_LARGE,
        );
        Ok(())
    }

    #[test]
    fn exact_limits_allow_empty_last_and_count_only_payload() -> Result<(), Error> {
        let mut guard = ready()?;
        let mut input = b"bDaT 4\r\nab".as_slice();
        assert_eq!(
            guard.advance(&mut input, 0)?,
            Event::Bdat {
                size: 4,
                last: false
            }
        );
        assert_eq!(guard.advance(&mut input, 0)?, Event::Payload(2));
        assert_eq!(guard.advance(&mut input, 0)?, Event::NeedMore);
        let mut input = b"cdBDAT 2\r\nefBDAT 0 laSt\r\n".as_slice();
        assert_eq!(guard.advance(&mut input, 0)?, Event::Payload(2));
        assert_eq!(input, b"BDAT 2\r\nefBDAT 0 laSt\r\n");
        guard.advance(&mut input, 0)?;
        assert_eq!(guard.advance(&mut input, 0)?, Event::Payload(2));
        assert_eq!(guard.state(), State::BetweenChunks);
        assert_eq!(
            guard.advance(&mut input, 0)?,
            Event::Bdat {
                size: 0,
                last: true
            }
        );
        assert!(input.is_empty());
        assert_eq!((guard.chunks(), guard.received()), (3, 6));
        assert_eq!(guard.state(), State::Complete);
        guard.eof()
    }

    #[test]
    fn declarations_fail_before_payload_or_counter_changes() -> Result<(), Error> {
        let mut guard = ready()?;
        reject(&mut guard, b"BDAT 5 LAST\r\nabcde", Error::ChunkTooLarge);
        assert_eq!((guard.chunks(), guard.received()), (0, 0));
        for (declared, next) in [
            (None, b"BDAT 4 LAST\r\n".as_slice()),
            (Some(4), b"BDAT 2\r\n"),
            (None, b"BDAT 18446744073709551615 LAST\r\n"),
        ] {
            let mut guard = Guard::new(LIMITS, declared, false, 0)?;
            drain(&mut guard, b"BDAT 3\r\nabc")?;
            reject(&mut guard, next, TOO_LARGE);
            assert_eq!((guard.chunks(), guard.received()), (1, 3));
        }
        let mut guard = Guard::new(LIMITS, Some(0), false, 0)?;
        reject(&mut guard, b"BDAT 1 LAST\r\n", TOO_LARGE);
        Ok(())
    }

    #[test]
    fn even_an_empty_last_needs_a_chunk_slot() -> Result<(), Error> {
        for extra in [LAST, b"BDAT 1 LAST\r\n", b"BDAT 1\r\n"] {
            let mut guard = ready()?;
            for _ in 0..LIMITS.max_chunks {
                drain(&mut guard, b"BDAT 1\r\nx")?;
            }
            reject(&mut guard, extra, Error::TooManyChunks);
            assert_eq!((guard.chunks(), guard.received()), (3, 3));
        }
        Ok(())
    }

    #[test]
    fn eof_requires_last_and_all_of_its_octets() -> Result<(), Error> {
        for input in [
            b"".as_slice(),
            b"BDAT 0 LAST\r",
            b"BDAT 1\r\nx",
            b"BDAT 2 LAST\r\nx",
            b"BDAT 1\r\nxBDAT 0 LA",
        ] {
            let mut guard = ready()?;
            drain(&mut guard, input)?;
            assert_eq!(guard.eof(), Err(TRUNCATED));
            assert_eq!(guard.state(), State::Closed);
        }
        Ok(())
    }

    #[test]
    fn data_and_bdat_are_mutually_exclusive() -> Result<(), Error> {
        let mut guard = ready()?;
        assert_eq!(guard.advance(&mut b"dAtA\r\n".as_slice(), 0)?, Event::Data);
        reject(&mut guard, LAST, Error::TrailingInput);
        reject(
            &mut ready()?,
            b"DATA\r\nBDAT 0 LAST\r\n",
            Error::TrailingInput,
        );
        let sequence = Error::Protocol(FramingError::BadSequence);
        let mut guard = Guard::new(LIMITS, None, true, 0)?;
        reject(&mut guard, b"DATA\r\n", sequence);
        for extra in [b"DATA\r\n".as_slice(), b"RSET\r\n"] {
            let mut guard = ready()?;
            drain(&mut guard, b"BDAT 1\r\nx")?;
            reject(&mut guard, extra, sequence);
        }
        Ok(())
    }

    #[test]
    fn no_suffix_after_last_in_the_same_or_later_read() -> Result<(), Error> {
        for suffix in [LAST, b"Q", b"\0", b"\r\n", b"MAIL FROM:<>\r\n", b"DATA\r\n"] {
            for wire in [LAST, b"BDAT 2 LAST\r\nxy"] {
                reject(
                    &mut ready()?,
                    &[wire, suffix].concat(),
                    Error::TrailingInput,
                );
                let mut guard = ready()?;
                drain(&mut guard, wire)?;
                assert_eq!(guard.state(), State::Complete);
                reject(&mut guard, suffix, Error::TrailingInput);
            }
            let mut guard = ready()?;
            drain(&mut guard, b"BDAT 2 LAST\r\nx")?;
            reject(
                &mut guard,
                &[b"y".as_slice(), suffix].concat(),
                Error::TrailingInput,
            );
            assert_eq!(guard.received(), 1);
        }
        Ok(())
    }

    #[test]
    fn diagnostics_expose_only_lengths_and_fixed_errors() -> Result<(), Error> {
        let mut guard = ready()?;
        let mut input = b"BDAT 4\r\nbodyMAIL FROM:<a@example.test>\r\n".as_slice();
        guard.advance(&mut input, 0)?;
        let payload = guard.advance(&mut input, 0)?;
        assert_eq!(format!("{payload:?}"), "Payload(4)");
        let refusal = guard.advance(&mut input, 0);
        assert_eq!(format!("{refusal:?}"), "Err(Protocol(Syntax))");
        assert!(input.is_empty());
        Ok(())
    }

    #[test]
    fn command_like_binary_payload_is_opaque_at_every_split() -> Result<(), Error> {
        let payload = b"\r\nDATA\r\n.\r\nBDAT 0 LAST\r\n\0\xff\n";
        let limits = Limits {
            max_chunk_bytes: payload.len(),
            max_message_bytes: payload.len(),
            ..LIMITS
        };
        let head = format!("BDAT {} LAST\r\n", payload.len());
        let wire = [head.as_bytes(), payload].concat();
        for split in 0..=wire.len() {
            let mut guard = Guard::new(limits, Some(payload.len()), true, 0)?;
            let mut staged = Vec::new();
            let mut retained = Vec::new();
            let (first, second) = wire.split_at(split);
            for part in [first, second] {
                retained.extend_from_slice(part);
                let mut input = retained.as_slice();
                while !input.is_empty() {
                    let before = input;
                    match guard.advance(&mut input, 0)? {
                        Event::NeedMore => {
                            assert_eq!(input, before);
                            break;
                        }
                        Event::Payload(n) => staged.extend_from_slice(&before[..n]),
                        Event::Bdat { size, last: true } => assert_eq!(size, payload.len()),
                        _ => return Err(SYNTAX),
                    }
                    assert!(input.len() < before.len());
                }
                retained = input.to_vec();
            }
            assert_eq!(staged, payload);
            assert_eq!(guard.chunks(), 1);
            guard.eof()?;
        }
        Ok(())
    }

    #[test]
    fn incomplete_commands_never_extend_the_idle_deadline() -> Result<(), Error> {
        let mut guard = ready()?;
        let mut input = b"BDAT 0 LAST\r".as_slice();
        assert_eq!(guard.advance(&mut input, 4)?, Event::NeedMore);
        assert_eq!(guard.idle_deadline(), Some(5));
        assert_eq!(guard.advance(&mut input, 5), Err(Error::IdleTimeout));
        assert_eq!(guard.state(), State::Closed);
        Ok(())
    }
}
