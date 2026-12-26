//! RFC 3030/2920 transaction framing after EHLO with CHUNKING and PIPELINING.
//! Feed the entire unread buffer to [ChunkingPipelineGuard::advance]. Apply
//! sender and recipient admission before advancing again. On refusal, timeout
//! or I/O failure, abort and close the connection. Never retry a suffix.
//!
//! Stage payload until [State::Complete]. Discard it on reset or error. DATA
//! hands off to the dot reader after 354. Both DATA and BDAT LAST end the
//! pipeline group. Start a new guard only after the transaction is settled.
#![forbid(unsafe_code)]

use crate::bdat_chunking_guard::{BdatChunkingGuard, Error as FramingError, State};
use crate::envelope::{self, Envelope};

const MAX_WIRE_LINE: usize = 4096 + 2;
const MAX_RECIPIENTS: usize = 1000;
/// Local ceiling on commands awaiting replies, including an open BDAT.
pub const MAX_QUEUE_DEPTH: usize = 1024;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    InvalidQueueDepth,
    QueueFull,
    TooManyRecipients,
    TrailingInput,
    Protocol(FramingError),
}

impl From<FramingError> for Error {
    fn from(error: FramingError) -> Self {
        Self::Protocol(error)
    }
}

impl From<envelope::Error> for Error {
    fn from(error: envelope::Error) -> Self {
        match error {
            envelope::Error::Syntax => FramingError::Syntax.into(),
            envelope::Error::TooLarge => FramingError::TooLarge.into(),
        }
    }
}

/// One command or one borrowed span of message octets. MAIL and RCPT carry
/// the original arguments for the caller's admission checks.
#[derive(Eq, PartialEq)]
pub enum Event<'a> {
    /// Retain the unconsumed prefix and append more bytes, or report EOF.
    NeedMore,
    Mail(&'a str),
    Rcpt(&'a str),
    Reset,
    Data,
    Bdat {
        size: usize,
        last: bool,
    },
    Payload(&'a [u8]),
}

pub struct ChunkingPipelineGuard {
    max_depth: usize,
    pending: usize,
    mail: Option<Envelope>,
    recipients: usize,
    chunks: BdatChunkingGuard,
}

impl ChunkingPipelineGuard {
    pub fn new(max_depth: usize) -> Result<Self, Error> {
        if !(1..=MAX_QUEUE_DEPTH).contains(&max_depth) {
            return Err(Error::InvalidQueueDepth);
        }
        Ok(Self {
            max_depth,
            pending: 0,
            mail: None,
            recipients: 0,
            chunks: BdatChunkingGuard::new(None, false),
        })
    }

    /// Ready covers the envelope phase. Complete requires every LAST octet.
    pub fn state(&self) -> State {
        self.chunks.state()
    }

    pub fn received(&self) -> usize {
        self.chunks.received()
    }

    pub fn pending(&self) -> usize {
        self.pending
    }

    /// Retire the oldest command after writing its reply. Only the newest
    /// command can still be waiting for payload, so a count suffices for FIFO.
    pub fn reply_sent(&mut self) -> Result<(), Error> {
        if self.state() == State::Closed {
            return Err(FramingError::Closed.into());
        }
        let unfinished = usize::from(matches!(self.state(), State::Reading { .. }));
        match self.pending.checked_sub(1) {
            Some(left) if left >= unfinished => {
                self.pending = left;
                Ok(())
            }
            _ => {
                self.abort();
                Err(FramingError::BadSequence.into())
            }
        }
    }

    /// Consume at most one event. Any error invalidates the whole unread
    /// buffer and permanently closes the guard, including for RSET.
    pub fn advance<'a>(&mut self, input: &mut &'a [u8]) -> Result<Event<'a>, Error> {
        let result = self.step(input).and_then(|event| {
            if matches!(self.state(), State::Data | State::Complete) && !input.is_empty() {
                return Err(Error::TrailingInput);
            }
            Ok(event)
        });
        if result.is_err() {
            *input = &[];
            self.abort();
        }
        result
    }

    fn step<'a>(&mut self, input: &mut &'a [u8]) -> Result<Event<'a>, Error> {
        match self.state() {
            State::Closed => return Err(FramingError::Closed.into()),
            State::Complete | State::Data => return Err(FramingError::BadSequence.into()),
            State::Reading { .. } if input.is_empty() => return Ok(Event::NeedMore),
            State::Reading { .. } => return Ok(Event::Payload(self.chunks.consume(input)?)),
            State::Ready | State::BetweenChunks => {}
        }

        let Some(lf) = input.iter().take(MAX_WIRE_LINE).position(|&b| b == b'\n') else {
            if input.len() >= MAX_WIRE_LINE {
                return Err(FramingError::Syntax.into());
            }
            return Ok(Event::NeedMore);
        };
        let depth = self.pending.checked_add(1).ok_or(Error::QueueFull)?;
        if depth > self.max_depth {
            return Err(Error::QueueFull);
        }
        let len = lf.checked_add(1).ok_or(FramingError::Syntax)?;
        let (wire, tail) = input.split_at_checked(len).ok_or(FramingError::Syntax)?;
        let event = self.command(wire)?;
        self.pending = depth;
        *input = tail;
        Ok(event)
    }

    fn command<'a>(&mut self, wire: &'a [u8]) -> Result<Event<'a>, Error> {
        let line = wire.strip_suffix(b"\r\n").ok_or(FramingError::BareLf)?;
        let line = std::str::from_utf8(line).map_err(|_| FramingError::Syntax)?;
        if line.chars().any(|c| {
            c.is_control()
                || matches!(
                    c,
                    '\u{061c}' | '\u{200e}' | '\u{200f}' | '\u{2028}'..='\u{202e}'
                        | '\u{2066}'..='\u{2069}' | '\u{feff}'
                )
        }) {
            return Err(FramingError::Syntax.into());
        }
        if line.eq_ignore_ascii_case("RSET") {
            self.mail = None;
            self.recipients = 0;
            self.chunks = BdatChunkingGuard::new(None, false);
            return Ok(Event::Reset);
        }
        let (verb, args) = line.split_once(' ').unwrap_or((line, ""));
        if verb.eq_ignore_ascii_case("MAIL") {
            if self.mail.is_some() {
                return Err(FramingError::BadSequence.into());
            }
            let mail = Envelope::mail(args)?;
            self.chunks = BdatChunkingGuard::new(mail.size, mail.binary());
            self.mail = Some(mail);
            return Ok(Event::Mail(args));
        }
        let mail = self.mail.as_ref().ok_or(FramingError::BadSequence)?;
        if verb.eq_ignore_ascii_case("RCPT") {
            if self.state() != State::Ready {
                return Err(FramingError::BadSequence.into());
            }
            mail.rcpt(args)?;
            self.recipients = self
                .recipients
                .checked_add(1)
                .filter(|&n| n <= MAX_RECIPIENTS)
                .ok_or(Error::TooManyRecipients)?;
            return Ok(Event::Rcpt(args));
        }
        if self.recipients == 0 {
            return Err(FramingError::BadSequence.into());
        }
        match self.chunks.command(wire)? {
            State::Data => Ok(Event::Data),
            State::Reading { remaining, last } => Ok(Event::Bdat {
                size: remaining,
                last,
            }),
            State::Complete => Ok(Event::Bdat {
                size: 0,
                last: true,
            }),
            _ => Err(FramingError::BadSequence.into()),
        }
    }

    /// Drop outstanding work on any external refusal. The framing guard's
    /// EOF transition is irreversible even at a clean command boundary.
    pub fn abort(&mut self) {
        self.pending = 0;
        self.mail = None;
        self.recipients = 0;
        let _ = self.chunks.eof();
    }

    /// End of input cannot stand in for a missing LAST or a short chunk.
    pub fn eof(&mut self) -> Result<(), Error> {
        let state = self.state();
        self.abort();
        match state {
            State::Closed => Err(FramingError::Closed.into()),
            State::Complete => Ok(()),
            _ => Err(FramingError::Truncated.into()),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const MAIL: &[u8] = b"MAIL FROM:<>\r\n";
    const RCPT: &[u8] = b"RCPT TO:<r@example.test>\r\n";
    const LAST: &[u8] = b"BDAT 0 LAST\r\n";

    impl ChunkingPipelineGuard {
        fn one<'a>(&mut self, mut wire: &'a [u8]) -> Result<Event<'a>, Error> {
            let event = self.advance(&mut wire)?;
            assert!(wire.is_empty());
            Ok(event)
        }
    }

    fn ready(depth: usize) -> Result<ChunkingPipelineGuard, Error> {
        let mut guard = ChunkingPipelineGuard::new(depth)?;
        assert!(matches!(guard.one(MAIL)?, Event::Mail("FROM:<>")));
        assert!(matches!(
            guard.one(RCPT)?,
            Event::Rcpt("TO:<r@example.test>")
        ));
        Ok(guard)
    }

    fn refuses(guard: &mut ChunkingPipelineGuard, mut input: &[u8], error: impl Into<Error>) {
        assert_eq!(guard.advance(&mut input).err(), Some(error.into()));
        assert!(input.is_empty());
        assert_eq!(guard.pending(), 0);
        assert_eq!(guard.state(), State::Closed);
        let mut retry = b"RSET\r\nMAIL FROM:<>\r\n".as_slice();
        assert_eq!(
            guard.advance(&mut retry).err(),
            Some(FramingError::Closed.into())
        );
        assert!(retry.is_empty());
        assert_eq!(guard.reply_sent(), Err(FramingError::Closed.into()));
    }

    #[test]
    fn every_read_split_preserves_literal_payload_and_command_boundaries() -> Result<(), Error> {
        let tail = b"\nRSET\r\nBDAT 0 LAST\r\n\0\xff\n";
        let body = [b"\r".as_slice(), tail].concat();
        let wire = [
            b"mAiL FROM:<> BODY=BINARYMIME\r\n".as_slice(),
            RCPT,
            RCPT,
            b"BDAT 1\r\n\r",
            format!("bDaT {} LaSt\r\n", tail.len()).as_bytes(),
            tail,
        ]
        .concat();
        for split in 0..=wire.len() {
            let mut guard = ChunkingPipelineGuard::new(5)?;
            let mut staged = Vec::new();
            let mut retained = Vec::new();
            let (first, second) = wire.split_at(split);
            for part in [first, second] {
                retained.extend_from_slice(part);
                let mut input = retained.as_slice();
                while !input.is_empty() {
                    let before = input;
                    match guard.advance(&mut input)? {
                        Event::NeedMore => {
                            assert_eq!(input, before);
                            break;
                        }
                        Event::Payload(bytes) => staged.extend_from_slice(bytes),
                        Event::Mail(_) | Event::Rcpt(_) | Event::Bdat { .. } => {}
                        Event::Reset | Event::Data => return Err(FramingError::BadSequence.into()),
                    }
                    assert!(input.len() < before.len());
                }
                retained = input.to_vec();
            }
            assert!(retained.is_empty());
            assert_eq!(staged, body);
            assert_eq!(guard.received(), body.len());
            assert_eq!(guard.pending(), 5);
            assert_eq!(guard.state(), State::Complete);
            guard.eof()?;
        }
        Ok(())
    }

    #[test]
    fn enforces_mail_then_recipients_then_chunks() -> Result<(), Error> {
        for wire in [RCPT, LAST, b"DATA\r\n"] {
            let mut guard = ChunkingPipelineGuard::new(4)?;
            refuses(&mut guard, wire, FramingError::BadSequence);
        }
        for wire in [MAIL, LAST, b"DATA\r\n"] {
            let mut guard = ChunkingPipelineGuard::new(4)?;
            guard.one(MAIL)?;
            refuses(&mut guard, wire, FramingError::BadSequence);
        }
        for wire in [MAIL, RCPT, b"DATA\r\n"] {
            let mut guard = ready(4)?;
            guard.one(b"BDAT 1\r\n")?;
            guard.one(b"x")?;
            refuses(&mut guard, wire, FramingError::BadSequence);
        }
        let mut guard = ready(4)?;
        assert!(matches!(guard.one(b"DATA\r\n")?, Event::Data));
        refuses(&mut guard, LAST, FramingError::BadSequence);
        let mut guard = ChunkingPipelineGuard::new(3)?;
        guard.one(b"MAIL FROM:<> BODY=BINARYMIME\r\n")?;
        guard.one(RCPT)?;
        refuses(&mut guard, b"DATA\r\n", FramingError::BadSequence);
        Ok(())
    }

    #[test]
    fn queue_counts_commands_until_replied_even_across_reset() -> Result<(), Error> {
        for depth in [0, MAX_QUEUE_DEPTH + 1, usize::MAX] {
            assert_eq!(
                ChunkingPipelineGuard::new(depth).err(),
                Some(Error::InvalidQueueDepth)
            );
        }
        let mut guard = ready(2)?;
        refuses(&mut guard, b"BDAT 1 LAST\r\nxRSET\r\n", Error::QueueFull);

        let mut guard = ready(3)?;
        guard.one(b"BDAT 2\r\n")?;
        guard.one(b"a")?;
        guard.reply_sent()?;
        guard.reply_sent()?;
        assert_eq!(guard.pending(), 1);
        guard.one(b"b")?;
        assert!(matches!(guard.one(b"rSeT\r\n")?, Event::Reset));
        assert_eq!(guard.received(), 0);
        assert_eq!(guard.pending(), 2);
        guard.one(MAIL)?;
        refuses(&mut guard, RCPT, Error::QueueFull);

        let mut guard = ready(4)?;
        guard.one(b"RSET\r\n")?;
        refuses(&mut guard, LAST, FramingError::BadSequence);
        Ok(())
    }

    #[test]
    fn draining_replies_does_not_bypass_recipient_limit() -> Result<(), Error> {
        let mut guard = ChunkingPipelineGuard::new(1)?;
        guard.one(MAIL)?;
        guard.reply_sent()?;
        for _ in 0..MAX_RECIPIENTS {
            guard.one(RCPT)?;
            guard.reply_sent()?;
        }
        refuses(&mut guard, RCPT, Error::TooManyRecipients);
        Ok(())
    }

    #[test]
    fn reset_drops_size_binary_mode_and_partial_line() -> Result<(), Error> {
        let mut guard = ChunkingPipelineGuard::new(MAX_QUEUE_DEPTH)?;
        guard.one(b"MAIL FROM:<> SIZE=1 BODY=BINARYMIME\r\n")?;
        guard.one(RCPT)?;
        guard.one(b"BDAT 1\r\n")?;
        guard.one(b"\r")?;
        guard.one(b"RSET\r\n")?;
        guard.one(MAIL)?;
        guard.one(RCPT)?;
        guard.one(b"BDAT 3\r\n")?;
        guard.one(b"x\r\n")?;
        guard.one(b"BDAT 3 LAST\r\n")?;
        refuses(&mut guard, b"\r\n\n", FramingError::BareLf);
        Ok(())
    }

    #[test]
    fn premature_or_unmatched_reply_aborts() -> Result<(), Error> {
        for open in [false, true] {
            let mut guard = ready(3)?;
            if open {
                guard.one(b"BDAT 1 LAST\r\n")?;
            }
            guard.reply_sent()?;
            guard.reply_sent()?;
            assert_eq!(guard.reply_sent(), Err(FramingError::BadSequence.into()));
            refuses(&mut guard, b"xRSET\r\n", FramingError::Closed);
        }
        Ok(())
    }

    #[test]
    fn cumulative_size_and_integer_overflow_checked_before_payload() -> Result<(), Error> {
        for size in [
            "0".to_owned(),
            "1".to_owned(),
            usize::MAX.to_string(),
            "9".repeat(80),
        ] {
            let mut guard = ChunkingPipelineGuard::new(4)?;
            guard.one(b"MAIL FROM:<> SIZE=2\r\n")?;
            guard.one(RCPT)?;
            guard.one(b"BDAT 2\r\n")?;
            guard.one(b"ab")?;
            if size == "0" {
                guard.one(LAST)?;
                assert_eq!(guard.state(), State::Complete);
                refuses(&mut guard, LAST, FramingError::BadSequence);
            } else {
                let wire = format!("BDAT {size} LAST\r\nxRSET\r\n");
                refuses(&mut guard, wire.as_bytes(), FramingError::TooLarge);
            }
            assert_eq!(guard.received(), 2);
        }
        let mut guard = ready(3)?;
        let wire = format!("BDAT {} LAST\r\n", crate::framing::MAX_MESSAGE + 1);
        refuses(&mut guard, wire.as_bytes(), FramingError::TooLarge);
        Ok(())
    }

    #[test]
    fn refuses_suffixes_and_never_resynchronizes_on_command_text() -> Result<(), Error> {
        for wire in [
            b"DATA\r\nBDAT 0 LAST\r\n".as_slice(),
            b"BDAT 0 LAST\r\nRSET\r\n",
        ] {
            let mut guard = ready(4)?;
            refuses(&mut guard, wire, Error::TrailingInput);
        }
        let mut guard = ready(4)?;
        guard.one(b"BDAT 1 LAST\r\n")?;
        refuses(&mut guard, b"xMAIL FROM:<>\r\n", Error::TrailingInput);
        let mut guard = ready(4)?;
        guard.one(b"BDAT 3\r\n")?;
        refuses(&mut guard, b"x\nyRSET\r\n", FramingError::BareLf);
        let mut guard = ready(4)?;
        guard.abort();
        refuses(&mut guard, LAST, FramingError::Closed);
        Ok(())
    }

    #[test]
    fn eof_never_substitutes_for_last_or_missing_payload() -> Result<(), Error> {
        for wire in [b"BDAT 2 LAST\r\n".as_slice(), b"BDAT 1\r\n"] {
            let mut guard = ready(4)?;
            guard.one(wire)?;
            guard.one(b"a")?;
            assert_eq!(guard.eof(), Err(FramingError::Truncated.into()));
            refuses(&mut guard, LAST, FramingError::Closed);
        }
        Ok(())
    }

    #[test]
    fn malformed_commands_drop_the_entire_buffer() -> Result<(), Error> {
        for c in [
            '\0', '\r', '\u{85}', '\u{061c}', '\u{200f}', '\u{2028}', '\u{2029}', '\u{202e}',
            '\u{2066}',
        ] {
            let mut guard = ChunkingPipelineGuard::new(4)?;
            let wire = format!("MAIL FROM:<a{c}@example.test> SMTPUTF8\r\nRSET\r\n");
            refuses(&mut guard, wire.as_bytes(), FramingError::Syntax);
        }
        for wire in [
            b"BDAT 0\r\nRSET\r\n".as_slice(),
            b"BDAT +1 LAST\r\nx",
            b"BDAT 1 LAST LAST\r\n",
            b"BDAT \xff\r\n",
            b"RCPT TO:<>\r\n",
            b"RSET extra\r\n",
            b"QUIT\r\n",
            &[b'x'; MAX_WIRE_LINE],
        ] {
            let mut guard = ready(4)?;
            refuses(&mut guard, wire, FramingError::Syntax);
        }
        let mut guard = ready(4)?;
        refuses(&mut guard, b"BDAT 3\nabcRSET\r\n", FramingError::BareLf);
        Ok(())
    }
}
