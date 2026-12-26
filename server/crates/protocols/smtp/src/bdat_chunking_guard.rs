//! RFC 3030 framing for one admitted SMTP envelope. Feed complete command
//! lines (including CRLF) to [BdatChunkingGuard::command]. While reading,
//! pass raw buffers to [BdatChunkingGuard::consume] without looking for
//! commands, dot terminators or UTF-8 boundaries. Stage the returned bytes
//! until [State::Complete]. Discard staged bytes on RSET or connection close.
#![forbid(unsafe_code)]

use crate::framing::MAX_MESSAGE;

// Same content limit as framing::command, plus the wire CRLF.
const MAX_WIRE_LINE: usize = 4096 + 2;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum State {
    Ready,
    Reading {
        remaining: usize,
        last: bool,
    },
    BetweenChunks,
    Complete,
    /// Hand off to the SMTP DATA reader. It owns the rest of this transfer.
    Data,
    /// Close the connection. Unread input may still be payload.
    Closed,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    Syntax,
    TooLarge,
    BareCr,
    BareLf,
    BadSequence,
    Truncated,
    Closed,
}

#[derive(Clone, Copy)]
enum Line {
    Start,
    Content,
    Cr { empty: bool },
    BinaryBody,
}

pub struct BdatChunkingGuard {
    limit: usize,
    binary_mime: bool,
    state: State,
    received: usize,
    line: Line,
}

impl BdatChunkingGuard {
    /// Use the smaller of MAIL FROM's SIZE and the listener's hard cap.
    /// Only an envelope with BODY=BINARYMIME may have an opaque binary body.
    pub fn new(declared_size: Option<usize>, binary_mime: bool) -> Self {
        Self {
            limit: declared_size.unwrap_or(MAX_MESSAGE).min(MAX_MESSAGE),
            binary_mime,
            state: State::Ready,
            received: 0,
            line: Line::Start,
        }
    }

    pub fn state(&self) -> State {
        self.state
    }

    /// Counts payload octets actually consumed, excluding command lines.
    pub fn received(&self) -> usize {
        self.received
    }

    /// Accept one BDAT, DATA or RSET line. RSET at a command boundary
    /// clears the transfer. Construct a fresh guard for new MAIL parameters.
    /// A refused DATA at a command boundary leaves the transfer intact.
    pub fn command(&mut self, wire: &[u8]) -> Result<State, Error> {
        match self.state {
            State::Closed => return Err(Error::Closed),
            State::Reading { .. } | State::Data => return self.close(Error::BadSequence),
            _ => {}
        }
        if wire.len() > MAX_WIRE_LINE {
            return self.close(Error::Syntax);
        }
        let Some(line) = wire.strip_suffix(b"\r\n") else {
            return self.close(if wire.ends_with(b"\n") {
                Error::BareLf
            } else {
                Error::Syntax
            });
        };
        if line.eq_ignore_ascii_case(b"RSET") {
            self.received = 0;
            self.line = Line::Start;
            self.state = State::Ready;
        } else if line.eq_ignore_ascii_case(b"DATA") {
            if self.state != State::Ready || self.binary_mime {
                return Err(Error::BadSequence);
            }
            self.state = State::Data;
        } else {
            if self.state == State::Complete {
                return self.close(Error::BadSequence);
            }
            let (size, last) = match parse_bdat(line) {
                Ok(chunk) => chunk,
                Err(error) => return self.close(error),
            };
            if self
                .received
                .checked_add(size)
                .is_none_or(|n| n > self.limit)
            {
                return self.close(Error::TooLarge);
            }
            self.state = if size == 0 {
                // A zero-length LAST cannot complete a split CRLF.
                if matches!(self.line, Line::Cr { .. }) {
                    return self.close(Error::BareCr);
                }
                State::Complete
            } else {
                State::Reading {
                    remaining: size,
                    last,
                }
            };
        }
        Ok(self.state)
    }

    /// Return exactly the available payload prefix and leave any pipelined
    /// suffix in the caller's buffer. An empty read means EOF.
    pub fn consume<'a>(&mut self, input: &mut &'a [u8]) -> Result<&'a [u8], Error> {
        let (remaining, last) = match self.state {
            State::Reading { remaining, last } => (remaining, last),
            State::Closed => return Err(Error::Closed),
            _ => return self.close(Error::BadSequence),
        };
        if input.is_empty() {
            return self.close(Error::Truncated);
        }
        let count = remaining.min(input.len());
        let Some((payload, tail)) = input.split_at_checked(count) else {
            return self.close(Error::Truncated);
        };
        let Some(left) = remaining.checked_sub(count) else {
            return self.close(Error::BadSequence);
        };
        let Some(total) = self.received.checked_add(count) else {
            return self.close(Error::TooLarge);
        };
        if let Err(error) = self.check_lines(payload) {
            return self.close(error);
        }
        if last && left == 0 && matches!(self.line, Line::Cr { .. }) {
            return self.close(Error::BareCr);
        }
        *input = tail;
        self.received = total;
        self.state = match (left, last) {
            (0, true) => State::Complete,
            (0, false) => State::BetweenChunks,
            _ => State::Reading {
                remaining: left,
                last,
            },
        };
        Ok(payload)
    }

    /// EOF between chunks cannot substitute for LAST.
    pub fn eof(&mut self) -> Result<(), Error> {
        match std::mem::replace(&mut self.state, State::Closed) {
            State::Ready | State::Complete => Ok(()),
            State::Closed => Err(Error::Closed),
            _ => Err(Error::Truncated),
        }
    }

    fn close<T>(&mut self, error: Error) -> Result<T, Error> {
        self.state = State::Closed;
        Err(error)
    }

    // CR and LF may arrive in separate buffers or even separate chunks.
    // Only a strict empty CRLF line ends the headers for BINARYMIME.
    fn check_lines(&mut self, payload: &[u8]) -> Result<(), Error> {
        for &byte in payload {
            self.line = match (self.line, byte) {
                (Line::BinaryBody, _) => break,
                (Line::Cr { empty: true }, b'\n') if self.binary_mime => Line::BinaryBody,
                (Line::Cr { .. }, b'\n') => Line::Start,
                (Line::Cr { .. }, _) => return Err(Error::BareCr),
                (_, b'\n') => return Err(Error::BareLf),
                (line, b'\r') => Line::Cr {
                    empty: matches!(line, Line::Start),
                },
                _ => Line::Content,
            };
        }
        Ok(())
    }
}

fn parse_bdat(line: &[u8]) -> Result<(usize, bool), Error> {
    let line = std::str::from_utf8(line).map_err(|_| Error::Syntax)?;
    let (verb, args) = line.split_once(' ').ok_or(Error::Syntax)?;
    if !verb.eq_ignore_ascii_case("BDAT") {
        return Err(Error::Syntax);
    }
    let (digits, last) = match args.split_once(' ') {
        None => (args, false),
        Some((size, word)) if word.eq_ignore_ascii_case("LAST") => (size, true),
        _ => return Err(Error::Syntax),
    };
    if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return Err(Error::Syntax);
    }
    let size = digits.parse::<usize>().map_err(|_| Error::TooLarge)?;
    if size == 0 && !last {
        return Err(Error::Syntax);
    }
    Ok((size, last))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn strict_command_grammar_and_line_bound() {
        for wire in [
            b"BDAT\r\n".as_slice(),
            b"BDAT \r\n",
            b"BDAT 0\r\n",
            b"BDAT 00\r\n",
            b"BDAT +1\r\n",
            b"BDAT -1\r\n",
            b"BDAT 1x\r\n",
            b"BDAT\t1\r\n",
            b"BDAT  1\r\n",
            b"BDAT 1  LAST\r\n",
            b"BDAT 1 LAST LAST\r\n",
            b"BDAT 1 LAST \r\n",
            b"BDAT 1 MORE\r\n",
            b"BDAT 1\0\r\n",
            b"BDAT \xff\r\n",
            b"BDAT 1\r",
            b"BDAT 1\nRSET\r\n",
            b"BDAT 1\r\nx",
        ] {
            let mut guard = BdatChunkingGuard::new(None, false);
            assert_eq!(guard.command(wire), Err(Error::Syntax), "{wire:?}");
            assert_eq!(guard.command(b"RSET\r\n"), Err(Error::Closed));
        }
        let mut guard = BdatChunkingGuard::new(None, false);
        let long = format!("BDAT {}1\r\n", "0".repeat(MAX_WIRE_LINE));
        assert_eq!(guard.command(long.as_bytes()), Err(Error::Syntax));
        let mut guard = BdatChunkingGuard::new(None, false);
        assert_eq!(guard.command(b"BDAT 1 LAST\n"), Err(Error::BareLf));
        assert_eq!(guard.state(), State::Closed);
    }

    #[test]
    fn payload_is_literal_and_stops_before_the_next_command_at_every_read_split() {
        let body = b"\0\xff\r\n.\r\nRSET\r\n";
        let wire = format!("bDaT 00{} LaSt\r\n", body.len());
        for split in 0..body.len() {
            let mut guard = BdatChunkingGuard::new(Some(body.len()), false);
            guard.command(wire.as_bytes()).unwrap();
            let (mut first, rest) = body.split_at(split);
            if split > 0 {
                assert_eq!(guard.consume(&mut first).unwrap(), &body[..split]);
                assert!(first.is_empty());
            }
            assert_eq!(guard.received(), split);
            assert_eq!(
                guard.state(),
                State::Reading {
                    remaining: rest.len(),
                    last: true,
                }
            );
            let buffer = [rest, b"QUIT\r\n"].concat();
            let mut input = buffer.as_slice();
            assert_eq!(guard.consume(&mut input).unwrap(), rest);
            assert_eq!(input, b"QUIT\r\n");
            assert_eq!(guard.state(), State::Complete);
            assert_eq!(guard.received(), body.len());
            assert_eq!(guard.consume(&mut input), Err(Error::BadSequence));
            assert_eq!(input, b"QUIT\r\n");
        }
    }

    #[test]
    fn split_crlf_and_pipelined_reset_at_the_exact_limit() {
        let mut guard = BdatChunkingGuard::new(Some(4), false);
        guard.command(b"BDAT 2\r\n").unwrap();
        guard.consume(&mut b"x\r".as_slice()).unwrap();
        assert_eq!(guard.command(b"DATA\r\n"), Err(Error::BadSequence));
        guard.command(b"BDAT 2 LAST\r\n").unwrap();
        let mut input = b"\nyRSET\r\n".as_slice();
        assert_eq!(guard.consume(&mut input).unwrap(), b"\ny");
        assert_eq!(guard.state(), State::Complete);
        assert_eq!(guard.received(), 4);
        assert_eq!(guard.command(input), Ok(State::Ready));
        assert_eq!(guard.received(), 0);
    }

    #[test]
    fn zero_last_finishes_empty_or_exact_limit_once() {
        for extra in [
            b"BDAT 0 LAST\r\n".as_slice(),
            b"BDAT 1 LAST\r\n",
            b"BDAT 1\r\n",
        ] {
            let mut guard = BdatChunkingGuard::new(Some(3), false);
            guard.command(b"BDAT 3\r\n").unwrap();
            let mut input = b"abcBDAT 0 LAST\r\n".as_slice();
            assert_eq!(guard.consume(&mut input).unwrap(), b"abc");
            assert_eq!(guard.state(), State::BetweenChunks);
            assert_eq!(input, b"BDAT 0 LAST\r\n");
            assert_eq!(guard.command(input), Ok(State::Complete));
            assert_eq!(guard.received(), 3);
            assert_eq!(guard.command(extra), Err(Error::BadSequence));
            assert_eq!(guard.state(), State::Closed);
        }
        let mut guard = BdatChunkingGuard::new(Some(0), false);
        assert_eq!(guard.command(b"BDAT 0 last\r\n"), Ok(State::Complete));
        assert_eq!(guard.received(), 0);
        assert_eq!(guard.eof(), Ok(()));
    }

    #[test]
    fn limits_and_overflow_are_checked_before_any_payload_read() {
        for size in [String::from("2"), usize::MAX.to_string(), "9".repeat(80)] {
            let mut guard = BdatChunkingGuard::new(Some(4), false);
            guard.command(b"BDAT 3\r\n").unwrap();
            guard.consume(&mut b"abc".as_slice()).unwrap();
            let wire = format!("BDAT {size} LAST\r\n");
            assert_eq!(guard.command(wire.as_bytes()), Err(Error::TooLarge));
            assert_eq!(guard.received(), 3);
            assert_eq!(guard.command(b"RSET\r\n"), Err(Error::Closed));
        }
        let mut guard = BdatChunkingGuard::new(Some(usize::MAX), false);
        let wire = format!("BDAT {}\r\n", MAX_MESSAGE + 1);
        assert_eq!(guard.command(wire.as_bytes()), Err(Error::TooLarge));
    }

    #[test]
    fn data_and_bdat_are_exclusive_and_reset_discards_partial_state() {
        let mut guard = BdatChunkingGuard::new(Some(2), false);
        guard.command(b"BDAT 2\r\n").unwrap();
        guard.consume(&mut b"a\r".as_slice()).unwrap();
        assert_eq!(guard.command(b"DATA\r\n"), Err(Error::BadSequence));
        assert_eq!(guard.state(), State::BetweenChunks);
        assert_eq!(guard.command(b"rSeT\r\n"), Ok(State::Ready));
        assert_eq!(guard.received(), 0);
        guard.command(b"BDAT 2 LAST\r\n").unwrap();
        assert_eq!(guard.consume(&mut b"\nx".as_slice()), Err(Error::BareLf));

        let mut guard = BdatChunkingGuard::new(None, false);
        assert_eq!(guard.command(b"data\r\n"), Ok(State::Data));
        assert_eq!(guard.command(b"BDAT 0 LAST\r\n"), Err(Error::BadSequence));
    }

    #[test]
    fn commands_cannot_interrupt_an_outstanding_payload() {
        for line in [b"BDAT 0 LAST\r\n".as_slice(), b"DATA\r\n", b"RSET\r\n"] {
            let mut guard = BdatChunkingGuard::new(None, false);
            guard.command(b"BDAT 4 LAST\r\n").unwrap();
            guard.consume(&mut b"ab".as_slice()).unwrap();
            assert_eq!(guard.command(line), Err(Error::BadSequence));
            assert_eq!(guard.state(), State::Closed);
        }
    }

    #[test]
    fn eof_rejects_short_reads_and_missing_last() {
        for wire in [b"BDAT 3 LAST\r\n".as_slice(), b"BDAT 3\r\n", b"BDAT 2\r\n"] {
            let mut guard = BdatChunkingGuard::new(None, false);
            guard.command(wire).unwrap();
            guard.consume(&mut b"ab".as_slice()).unwrap();
            assert_eq!(guard.eof(), Err(Error::Truncated));
            assert_eq!(guard.command(b"BDAT 0 LAST\r\n"), Err(Error::Closed));
        }
        let mut guard = BdatChunkingGuard::new(None, false);
        guard.command(b"BDAT 1 LAST\r\n").unwrap();
        assert_eq!(guard.consume(&mut b"".as_slice()), Err(Error::Truncated));
    }

    #[test]
    fn bare_cr_closes_before_completion_even_across_chunk_boundaries() -> Result<(), Error> {
        for binary in [false, true] {
            for payload in [b"x\ry".as_slice(), b"\r\r\n", b"ab\r"] {
                let mut guard = BdatChunkingGuard::new(None, binary);
                guard.command(b"BDAT 3 LAST\r\n")?;
                let mut input = payload;
                assert_eq!(guard.consume(&mut input), Err(Error::BareCr));
                assert_eq!(input, payload);
                assert_eq!(guard.received(), 0);
                assert_eq!(guard.state(), State::Closed);
            }
            for size in [0, 1] {
                let mut guard = BdatChunkingGuard::new(None, binary);
                guard.command(b"BDAT 2\r\n")?;
                guard.consume(&mut b"x\r".as_slice())?;
                if size == 0 {
                    assert_eq!(guard.command(b"BDAT 0 LAST\r\n"), Err(Error::BareCr));
                } else {
                    guard.command(b"BDAT 1 LAST\r\n")?;
                    assert_eq!(guard.consume(&mut b"y".as_slice()), Err(Error::BareCr));
                }
                assert_eq!(guard.state(), State::Closed);
            }
        }
        Ok(())
    }

    #[test]
    fn only_a_binary_body_can_contain_or_end_in_bare_cr() -> Result<(), Error> {
        for binary in [false, true] {
            let mut guard = BdatChunkingGuard::new(None, binary);
            guard.command(b"BDAT 5 LAST\r\n")?;
            let mut input = b"\r\n\rx\r".as_slice();
            if binary {
                assert_eq!(guard.consume(&mut input)?, b"\r\n\rx\r");
                assert_eq!(guard.state(), State::Complete);
            } else {
                assert_eq!(guard.consume(&mut input), Err(Error::BareCr));
            }
        }
        Ok(())
    }

    #[test]
    fn crlf_validation_spans_chunks_and_only_binary_body_is_opaque() {
        for binary in [false, true] {
            let mut guard = BdatChunkingGuard::new(None, binary);
            guard.command(b"BDAT 2\r\n").unwrap();
            guard.consume(&mut b"x\r".as_slice()).unwrap();
            guard.command(b"BDAT 5 LAST\r\n").unwrap();
            assert_eq!(
                guard.consume(&mut b"\ny\n.\n".as_slice()),
                Err(Error::BareLf)
            );
            assert_eq!(guard.state(), State::Closed);

            let mut guard = BdatChunkingGuard::new(None, binary);
            if binary {
                assert_eq!(guard.command(b"DATA\r\n"), Err(Error::BadSequence));
            }
            guard.command(b"BDAT 4\r\n").unwrap();
            guard.consume(&mut b"x\r\n\r".as_slice()).unwrap();
            guard.command(b"BDAT 5 LAST\r\n").unwrap();
            let mut tail = b"\n\0\n.\n".as_slice();
            let result = guard.consume(&mut tail);
            if binary {
                assert_eq!(result.unwrap(), b"\n\0\n.\n");
                assert_eq!(guard.state(), State::Complete);
            } else {
                assert_eq!(result, Err(Error::BareLf));
            }
        }
    }
}
