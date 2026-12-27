//! RFC 3030 transfer guard for one admitted envelope after CHUNKING negotiation.
//! Serialize events in wire order. Stage payload only on success and submit
//! only on the transition to [State::Complete]. [State::Data] hands off to the
//! dot reader. Neither outcome permits another transfer on the same guard.
//!
//! Report EOF before LAST, I/O failures and external refusals as an abort
//! through [SmtpChunkingBdatCapGuard::observe]. Discard staged and unread bytes
//! and close on refusal. A new envelope needs a fresh guard.
#![forbid(unsafe_code)]

pub use crate::bdat_chunk_limit_guard::MAX_CHUNKS;
pub use crate::bdat_chunking_guard::State;
use crate::bdat_chunking_guard::{BdatChunkingGuard, Error as FramingError};
use crate::framing::MAX_MESSAGE;
pub use crate::starttls_strip_detect_guard::Binding;
use setjoin_contracts::ids::Generation;

// Longest possible command with a decimal u64 size.
const MAX_LINE: usize = b"BDAT ".len() + 20 + b" LAST\r\n".len();

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Policy {
    pub max_chunk_bytes: u64,
    pub max_message_bytes: u64,
    /// Includes the final command, even BDAT 0 LAST.
    pub max_chunks: usize,
}

impl Policy {
    fn validate(self, ceiling: Self) -> Result<(), Error> {
        if !(1..=ceiling.max_message_bytes).contains(&self.max_message_bytes)
            || !(1..=ceiling.max_chunk_bytes).contains(&self.max_chunk_bytes)
            || self.max_chunk_bytes > self.max_message_bytes
            || !(1..=ceiling.max_chunks).contains(&self.max_chunks)
        {
            return Err(Error::InvalidPolicy);
        }
        Ok(())
    }

    fn check(self, chunks: usize, size: u64, total: u64) -> Result<(), Error> {
        if chunks > self.max_chunks {
            return Err(Error::TooManyChunks);
        }
        if size > self.max_chunk_bytes {
            return Err(Error::ChunkTooLarge);
        }
        if total > self.max_message_bytes {
            return Err(Error::MessageTooLarge);
        }
        Ok(())
    }
}

#[derive(Clone, Copy)]
pub struct Live {
    pub binding: Binding,
    pub aborted: bool,
    pub revoked: bool,
    pub policy: Policy,
}

pub enum Event<'a> {
    /// Optional incomplete line segment. No command has been admitted yet.
    /// The transfer state stays Ready or BetweenChunks.
    CommandPrefix(&'a [u8]),
    Command {
        /// One complete line (or its remaining suffix), including CRLF.
        wire: &'a [u8],
        /// All bytes already buffered after CRLF. Submit these first with
        /// the next Payload event. Each BDAT ends a local pipeline group.
        buffered_bytes: usize,
    },
    /// Entire unread buffer while Reading. Never tokenize these octets.
    Payload(&'a [u8]),
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    InvalidBinding,
    InvalidPolicy,
    InvalidClock,
    Aborted,
    Revoked,
    BadSequence,
    TrailingInput,
    ChunkTooLarge,
    MessageTooLarge,
    TooManyChunks,
    Capacity,
    Protocol(FramingError),
}

pub struct SmtpChunkingBdatCapGuard {
    binding: Binding,
    ceiling: Policy,
    terminal: Option<Error>,
    last_now: i64,
    framing: BdatChunkingGuard,
    prefix: Vec<u8>,
    buffered: usize,
    chunks: usize,
    declared: u64,
    largest: u64,
}

impl SmtpChunkingBdatCapGuard {
    /// Bind trusted listener limits and MAIL parameters. SIZE=0 permits
    /// an empty LAST only. A larger SIZE cannot raise the message ceiling.
    pub fn new(
        binding: Binding,
        ceiling: Policy,
        declared_size: Option<usize>,
        binary_mime: bool,
    ) -> Result<Self, Error> {
        if binding.tenant_id <= 0 || binding.conn_id == 0 || binding.generation == Generation(0) {
            return Err(Error::InvalidBinding);
        }
        ceiling.validate(Policy {
            max_chunk_bytes: MAX_MESSAGE as u64,
            max_message_bytes: MAX_MESSAGE as u64,
            max_chunks: MAX_CHUNKS,
        })?;
        if declared_size.is_some_and(|n| n as u64 > ceiling.max_message_bytes) {
            return Err(Error::MessageTooLarge);
        }
        Ok(Self {
            binding,
            ceiling,
            terminal: None,
            last_now: 0,
            framing: BdatChunkingGuard::new(declared_size, binary_mime),
            prefix: Vec::new(),
            buffered: 0,
            chunks: 0,
            declared: 0,
            largest: 0,
        })
    }

    /// First matching terminal observation wins, even without a usable
    /// clock or policy. Revocation takes precedence over simultaneous abort.
    pub fn observe(&mut self, live: Live) -> Result<(), Error> {
        if live.binding != self.binding {
            return Err(Error::InvalidBinding);
        }
        if let Some(reason) = self.terminal {
            return Err(reason);
        }
        let reason = if live.revoked {
            Error::Revoked
        } else if live.aborted {
            Error::Aborted
        } else {
            return Ok(());
        };
        self.close(reason);
        Err(reason)
    }

    fn close(&mut self, reason: Error) {
        self.terminal = Some(reason);
        self.prefix.clear();
        let _ = self.framing.eof();
    }

    /// Supply nondecreasing seconds. A rejected binding, clock or policy
    /// cannot consume input or advance time. Protocol failures are terminal.
    pub fn apply(&mut self, live: Live, event: Event<'_>, now: i64) -> Result<State, Error> {
        self.observe(live)?;
        if now < 0 || now == i64::MAX || now < self.last_now {
            return Err(Error::InvalidClock);
        }
        live.policy.validate(self.ceiling)?;
        let state = self
            .step(live.policy, event)
            .inspect_err(|_| self.close(Error::Aborted))?;
        self.last_now = now;
        Ok(state)
    }

    fn step(&mut self, policy: Policy, event: Event<'_>) -> Result<State, Error> {
        // A tighter live limit applies to the whole message, including
        // outstanding octets already promised by the current declaration.
        policy.check(self.chunks, self.largest, self.declared)?;
        match (self.framing.state(), event) {
            (State::Complete | State::Data, _) => Err(Error::TrailingInput),
            (State::Reading { remaining, .. }, Event::Payload(mut bytes)) => {
                if bytes.len() > remaining {
                    return Err(Error::TrailingInput);
                }
                if bytes.len() < self.buffered {
                    return Err(Error::BadSequence);
                }
                self.framing.consume(&mut bytes).map_err(Error::Protocol)?;
                self.buffered = 0;
                Ok(self.framing.state())
            }
            (state @ (State::Ready | State::BetweenChunks), Event::CommandPrefix(part)) => {
                // Leave room for the terminator, including a split CRLF.
                let (content, limit) = match part.strip_suffix(b"\r") {
                    Some(content) => (content, MAX_LINE - 1),
                    None => (part, MAX_LINE - 2),
                };
                if part.is_empty()
                    || part.len() > limit
                    || self.prefix.ends_with(b"\r")
                    || !content.iter().all(|b| matches!(b, b' '..=b'~'))
                {
                    return Err(Error::Protocol(FramingError::Syntax));
                }
                self.append(part, limit)?;
                Ok(state)
            }
            (
                State::Ready | State::BetweenChunks,
                Event::Command {
                    wire,
                    buffered_bytes,
                },
            ) => self.command(policy, wire, buffered_bytes),
            _ => Err(Error::BadSequence),
        }
    }

    // Only split command lines need storage. Never allocate for a chunk.
    fn append(&mut self, part: &[u8], limit: usize) -> Result<(), Error> {
        if self
            .prefix
            .len()
            .checked_add(part.len())
            .is_none_or(|n| n > limit)
        {
            return Err(Error::Protocol(FramingError::Syntax));
        }
        self.prefix
            .try_reserve(part.len())
            .map_err(|_| Error::Capacity)?;
        self.prefix.extend_from_slice(part);
        Ok(())
    }

    fn command(&mut self, policy: Policy, wire: &[u8], buffered: usize) -> Result<State, Error> {
        let wire = if self.prefix.is_empty() {
            wire
        } else {
            self.append(wire, MAX_LINE)?;
            &self.prefix
        };
        // The shared framer accepts padded decimal and RSET. Neither may
        // bypass this envelope's accounting. It checks digits, overflow,
        // exact SP, LAST, CRLF, SIZE and DATA/BINARYMIME sequencing.
        if wire.len() > MAX_LINE
            || matches!(wire.get(b"BDAT ".len()..), Some([b'0', b'0'..=b'9', ..]))
        {
            return Err(Error::Protocol(FramingError::Syntax));
        }
        if wire.eq_ignore_ascii_case(b"RSET\r\n") {
            return Err(Error::BadSequence);
        }
        let state = self.framing.command(wire).map_err(Error::Protocol)?;
        self.prefix.clear();
        let size = match state {
            State::Reading { remaining, .. } => remaining,
            State::Complete => 0,
            State::Data if buffered == 0 => return Ok(state),
            State::Data => return Err(Error::TrailingInput),
            _ => return Err(Error::BadSequence),
        };
        if buffered > size {
            return Err(Error::TrailingInput);
        }
        let chunks = self.chunks.checked_add(1).ok_or(Error::TooManyChunks)?;
        let total = self
            .declared
            .checked_add(size as u64)
            .ok_or(Error::MessageTooLarge)?;
        policy.check(chunks, size as u64, total)?;
        self.chunks = chunks;
        self.declared = total;
        self.largest = self.largest.max(size as u64);
        self.buffered = buffered;
        Ok(state)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;
    use proptest::test_runner::RngSeed;
    use Event::{CommandPrefix, Payload};

    type Guard = SmtpChunkingBdatCapGuard;
    const BINDING: Binding = Binding {
        tenant_id: 7,
        conn_id: 987654321,
        generation: Generation(3),
    };
    const POLICY: Policy = Policy {
        max_chunk_bytes: 4,
        max_message_bytes: 6,
        max_chunks: 3,
    };
    const LIVE: Live = Live {
        binding: BINDING,
        aborted: false,
        revoked: false,
        policy: POLICY,
    };
    const LAST: &[u8] = b"BDAT 0 LAST\r\n";
    const DATA: &[u8] = b"DATA\r\n";

    fn ready() -> Result<Guard, Error> {
        Guard::new(BINDING, POLICY, None, false)
    }

    fn command(wire: &[u8]) -> Event<'_> {
        Event::Command {
            wire,
            buffered_bytes: 0,
        }
    }

    fn send(guard: &mut Guard, event: Event<'_>) -> Result<State, Error> {
        guard.apply(LIVE, event, 10)
    }

    fn reject(guard: &mut Guard, event: Event<'_>, error: Error) {
        assert_eq!(send(guard, event), Err(error));
        assert_eq!(guard.observe(LIVE), Err(Error::Aborted));
        assert_eq!(send(guard, command(LAST)), Err(Error::Aborted));
    }

    #[test]
    fn identity_is_checked_before_terminal_evidence_and_latches() -> Result<(), Error> {
        let mut guard = ready()?;
        for binding in [
            Binding {
                tenant_id: -1,
                ..BINDING
            },
            Binding {
                tenant_id: 0,
                ..BINDING
            },
            Binding {
                conn_id: 0,
                ..BINDING
            },
            Binding {
                generation: Generation(0),
                ..BINDING
            },
        ] {
            assert_eq!(
                Guard::new(binding, POLICY, None, false).err(),
                Some(Error::InvalidBinding)
            );
        }
        let foreign = [
            Binding {
                tenant_id: 8,
                ..BINDING
            },
            Binding {
                conn_id: 1,
                ..BINDING
            },
            Binding {
                generation: Generation(4),
                ..BINDING
            },
            Binding {
                generation: Generation(0),
                ..BINDING
            },
        ];
        for binding in foreign {
            let live = Live {
                binding,
                revoked: true,
                ..LIVE
            };
            assert_eq!(
                guard.apply(live, command(DATA), -1),
                Err(Error::InvalidBinding)
            );
        }
        assert_eq!(send(&mut guard, command(LAST))?, State::Complete);
        assert_eq!(
            guard.observe(Live {
                aborted: true,
                ..LIVE
            }),
            Err(Error::Aborted)
        );
        for binding in foreign {
            assert_eq!(
                guard.observe(Live { binding, ..LIVE }),
                Err(Error::InvalidBinding)
            );
        }
        Ok(())
    }

    #[test]
    fn terminal_evidence_survives_bad_time_policy_and_later_active_state() -> Result<(), Error> {
        for (aborted, revoked, reason) in [
            (true, false, Error::Aborted),
            (false, true, Error::Revoked),
            (true, true, Error::Revoked),
        ] {
            let live = Live {
                aborted,
                revoked,
                policy: Policy {
                    max_chunks: 0,
                    ..POLICY
                },
                ..LIVE
            };
            let mut guard = ready()?;
            send(&mut guard, command(b"BDAT 2 LAST\r\n"))?;
            send(&mut guard, Payload(b"a"))?;
            assert_eq!(guard.apply(live, Payload(b"b"), i64::MAX), Err(reason));
            assert_eq!(guard.apply(LIVE, Payload(b"b"), -1), Err(reason));
            assert_eq!(
                guard.observe(Live {
                    revoked: true,
                    ..LIVE
                }),
                Err(reason)
            );
            assert_eq!(send(&mut guard, Payload(b"b")), Err(reason));
            assert_eq!(guard.framing.received(), 1);
            let mut idle = ready()?;
            assert_eq!(idle.observe(live), Err(reason));
            assert_eq!(idle.observe(LIVE), Err(reason));
        }
        Ok(())
    }

    #[test]
    fn invalid_inputs_do_not_advance_time_or_consume_a_partial_command() -> Result<(), Error> {
        let mut guard = ready()?;
        guard.apply(LIVE, CommandPrefix(b"BDAT "), 0)?;
        guard.apply(LIVE, CommandPrefix(b"0"), 10)?;
        for policy in [
            Policy {
                max_chunk_bytes: 0,
                ..POLICY
            },
            Policy {
                max_chunk_bytes: 5,
                ..POLICY
            },
            Policy {
                max_message_bytes: 3,
                ..POLICY
            },
            Policy {
                max_message_bytes: 7,
                ..POLICY
            },
            Policy {
                max_chunks: 0,
                ..POLICY
            },
            Policy {
                max_chunks: 4,
                ..POLICY
            },
        ] {
            assert_eq!(
                guard.apply(Live { policy, ..LIVE }, command(b" LAST\r\n"), i64::MAX - 1),
                Err(Error::InvalidPolicy)
            );
        }
        for now in [-1, 9, i64::MAX] {
            assert_eq!(
                guard.apply(LIVE, command(b" LAST\r\n"), now),
                Err(Error::InvalidClock)
            );
        }
        assert_eq!(guard.last_now, 10);
        assert_eq!(send(&mut guard, command(b" LAST\r\n"))?, State::Complete);
        Ok(())
    }

    #[test]
    fn constructor_rejects_out_of_range_limits_instead_of_clamping() -> Result<(), Error> {
        for policy in [
            Policy {
                max_message_bytes: 0,
                ..POLICY
            },
            Policy {
                max_message_bytes: MAX_MESSAGE as u64 + 1,
                ..POLICY
            },
            Policy {
                max_chunk_bytes: 0,
                ..POLICY
            },
            Policy {
                max_chunk_bytes: 7,
                ..POLICY
            },
            Policy {
                max_chunks: 0,
                ..POLICY
            },
            Policy {
                max_chunks: MAX_CHUNKS + 1,
                ..POLICY
            },
        ] {
            assert_eq!(
                Guard::new(BINDING, policy, None, false).err(),
                Some(Error::InvalidPolicy)
            );
        }
        assert_eq!(
            Guard::new(BINDING, POLICY, Some(7), false).err(),
            Some(Error::MessageTooLarge)
        );
        let mut empty = Guard::new(BINDING, POLICY, Some(0), false)?;
        assert_eq!(send(&mut empty, command(LAST))?, State::Complete);
        Ok(())
    }

    #[test]
    fn exact_caps_count_an_empty_last_once_and_exclude_command_octets() -> Result<(), Error> {
        let mut guard = ready()?;
        for part in [b"bD".as_slice(), b"aT 4", b"\r"] {
            assert_eq!(send(&mut guard, CommandPrefix(part))?, State::Ready);
        }
        assert_eq!(
            send(
                &mut guard,
                Event::Command {
                    wire: b"\n",
                    buffered_bytes: 2
                }
            )?,
            State::Reading {
                remaining: 4,
                last: false
            }
        );
        send(&mut guard, Payload(b"ab"))?;
        assert_eq!(send(&mut guard, Payload(b"cd"))?, State::BetweenChunks);
        send(&mut guard, command(b"BDAT 2\r\n"))?;
        assert_eq!(send(&mut guard, Payload(b"ef"))?, State::BetweenChunks);
        assert_eq!(
            send(&mut guard, command(b"bDaT 0 lAsT\r\n"))?,
            State::Complete
        );
        assert_eq!(
            (guard.chunks, guard.declared, guard.framing.received()),
            (3, 6, 6)
        );
        reject(&mut guard, command(LAST), Error::TrailingInput);
        Ok(())
    }

    #[test]
    fn limits_are_charged_at_declaration_before_payload() -> Result<(), Error> {
        let mut guard = ready()?;
        reject(
            &mut guard,
            command(b"BDAT 5 LAST\r\n"),
            Error::ChunkTooLarge,
        );
        assert_eq!((guard.chunks, guard.declared), (0, 0));

        let mut guard = ready()?;
        send(&mut guard, command(b"BDAT 4\r\n"))?;
        send(&mut guard, Payload(b"abcd"))?;
        reject(
            &mut guard,
            command(b"BDAT 3 LAST\r\n"),
            Error::MessageTooLarge,
        );
        assert_eq!((guard.chunks, guard.declared), (1, 4));

        let mut guard = Guard::new(BINDING, POLICY, Some(2), false)?;
        send(&mut guard, command(b"BDAT 2\r\n"))?;
        send(&mut guard, Payload(b"ab"))?;
        reject(
            &mut guard,
            command(b"BDAT 1\r\n"),
            Error::Protocol(FramingError::TooLarge),
        );

        let mut guard = ready()?;
        for _ in 0..POLICY.max_chunks {
            send(&mut guard, command(b"BDAT 1\r\n"))?;
            send(&mut guard, Payload(b"x"))?;
        }
        reject(&mut guard, command(LAST), Error::TooManyChunks);
        Ok(())
    }

    #[test]
    fn tighter_policy_rechecks_prior_and_outstanding_declarations() -> Result<(), Error> {
        for (policy, reason) in [
            (
                Policy {
                    max_chunk_bytes: 3,
                    ..POLICY
                },
                Error::ChunkTooLarge,
            ),
            (
                Policy {
                    max_message_bytes: 5,
                    ..POLICY
                },
                Error::MessageTooLarge,
            ),
            (
                Policy {
                    max_chunks: 1,
                    ..POLICY
                },
                Error::TooManyChunks,
            ),
        ] {
            let mut guard = ready()?;
            send(&mut guard, command(b"BDAT 4\r\n"))?;
            send(&mut guard, Payload(b"abcd"))?;
            send(&mut guard, command(b"BDAT 2 LAST\r\n"))?;
            assert_eq!(
                guard.apply(Live { policy, ..LIVE }, Payload(b"ef"), 11),
                Err(reason)
            );
            assert_eq!(guard.framing.received(), 4);
            assert_eq!(guard.observe(LIVE), Err(Error::Aborted));
        }
        Ok(())
    }

    #[test]
    fn command_grammar_is_canonical_even_across_fragments() -> Result<(), Error> {
        for wire in [
            b"BDAT 0\r\n".as_slice(),
            b"bdat 00 LAST\r\n",
            b"BDAT 01\r\n",
            b"BDAT -0 LAST\r\n",
            b"BDAT +1\r\n",
            b"BDAT -1\r\n",
            b"BDAT  1\r\n",
            b"BDAT 1 \r\n",
            b"BDAT 1 LAST LAST\r\n",
            b"BDAT 1\tLAST\r\n",
            b"BDAT 1\0\r\n",
            b"BDAT \xff\r\n",
            b"BDAT 1 LAST\r\nRSET\r\n",
            b"BDAT 1 LAST",
            b"BDAT 1 LAST\r\nX",
            &[b'1'; MAX_LINE + 1],
        ] {
            reject(
                &mut ready()?,
                command(wire),
                Error::Protocol(FramingError::Syntax),
            );
        }
        for wire in [
            b"BDAT 18446744073709551616 LAST\r\n".as_slice(),
            b"BDAT 18446744073709551615\r\n",
        ] {
            reject(
                &mut ready()?,
                command(wire),
                Error::Protocol(FramingError::TooLarge),
            );
        }
        reject(
            &mut ready()?,
            command(b"BDAT 1\n"),
            Error::Protocol(FramingError::BareLf),
        );
        let mut guard = ready()?;
        send(&mut guard, CommandPrefix(b"BDAT 0"))?;
        reject(
            &mut guard,
            command(b"1 LAST\r\n"),
            Error::Protocol(FramingError::Syntax),
        );
        for part in [
            [b'9'; MAX_LINE - 5].as_slice(),
            &[b'9'; MAX_LINE - 6],
            b"1\r\nRSET",
            b"1\rX",
            b"1\x0c",
            b"1\xff",
        ] {
            let mut guard = ready()?;
            send(&mut guard, CommandPrefix(b"BDAT "))?;
            reject(
                &mut guard,
                CommandPrefix(part),
                Error::Protocol(FramingError::Syntax),
            );
        }
        Ok(())
    }

    #[test]
    fn last_requires_all_octets_and_eof_cannot_replace_it() -> Result<(), Error> {
        for last in [false, true] {
            let wire = if last {
                b"BDAT 4 LAST\r\n".as_slice()
            } else {
                b"BDAT 4\r\n"
            };
            for (part, remaining) in [(b"a".as_slice(), 3), (b"ab", 2), (b"abc", 1), (b"abcd", 0)] {
                let mut guard = ready()?;
                send(&mut guard, command(wire))?;
                let state = send(&mut guard, Payload(part))?;
                if remaining != 0 {
                    assert_eq!(state, State::Reading { remaining, last });
                } else if last {
                    assert_eq!(state, State::Complete);
                    reject(&mut guard, Payload(b"x"), Error::TrailingInput);
                    continue;
                } else {
                    assert_eq!(state, State::BetweenChunks);
                }
                assert_eq!(
                    guard.observe(Live {
                        aborted: true,
                        ..LIVE
                    }),
                    Err(Error::Aborted)
                );
                assert_eq!(send(&mut guard, command(LAST)), Err(Error::Aborted));
            }
        }
        Ok(())
    }

    #[test]
    fn no_interleaved_commands_or_data_handoff_in_either_direction() -> Result<(), Error> {
        for wire in [
            DATA,
            LAST,
            b"EHLO example.test\r\n",
            b"rSeT\r\n",
            b"StArTtLs\r\n",
        ] {
            let mut guard = ready()?;
            send(&mut guard, command(b"BDAT 2\r\n"))?;
            send(&mut guard, Payload(b"x"))?;
            reject(&mut guard, command(wire), Error::BadSequence);
        }
        let mut guard = ready()?;
        send(&mut guard, command(b"BDAT 1\r\n"))?;
        send(&mut guard, Payload(b"x"))?;
        reject(
            &mut guard,
            command(DATA),
            Error::Protocol(FramingError::BadSequence),
        );
        let mut guard = ready()?;
        assert_eq!(send(&mut guard, command(DATA))?, State::Data);
        reject(&mut guard, command(LAST), Error::TrailingInput);
        let mut guard = Guard::new(BINDING, POLICY, None, true)?;
        reject(
            &mut guard,
            command(DATA),
            Error::Protocol(FramingError::BadSequence),
        );
        Ok(())
    }

    #[test]
    fn refuse_every_suffix_short_read_and_missing_buffered_octet() -> Result<(), Error> {
        for (wire, buffered_bytes) in [
            (DATA, 1),
            (LAST, 1),
            (b"BDAT 1 LAST\r\n", 2),
            (b"BDAT 2\r\n", usize::MAX),
        ] {
            reject(
                &mut ready()?,
                Event::Command {
                    wire,
                    buffered_bytes,
                },
                Error::TrailingInput,
            );
        }
        for wire in [b"BDAT 2 LAST\r\n".as_slice(), b"BDAT 2\r\n"] {
            let mut guard = ready()?;
            send(&mut guard, command(wire))?;
            send(&mut guard, Payload(b"x"))?;
            reject(&mut guard, Payload(b"yRSET\r\n"), Error::TrailingInput);
            assert_eq!(guard.framing.received(), 1);
            let mut guard = ready()?;
            send(&mut guard, command(wire))?;
            reject(
                &mut guard,
                Payload(b""),
                Error::Protocol(FramingError::Truncated),
            );
            let mut guard = ready()?;
            send(
                &mut guard,
                Event::Command {
                    wire,
                    buffered_bytes: 2,
                },
            )?;
            reject(&mut guard, Payload(b"x"), Error::BadSequence);
        }
        Ok(())
    }

    #[test]
    fn literal_payload_is_never_dispatched_or_echoed() -> Result<(), Error> {
        let policy = Policy {
            max_chunk_bytes: 64,
            max_message_bytes: 64,
            ..POLICY
        };
        let live = Live { policy, ..LIVE };
        let mut guard = Guard::new(BINDING, policy, None, true)?;
        let body = b"\r\n\xff\0private\r\nRSET\r\nEHLO example.test\r\nSTARTTLS\r\n";
        let line = format!("BDAT {} LAST\r\n", body.len());
        guard.apply(live, command(line.as_bytes()), 0)?;
        let done = guard.apply(live, Payload(body), 0)?;
        assert_eq!(done, State::Complete);
        let failure = guard.apply(live, Payload(b"private"), 0);
        assert_eq!(failure, Err(Error::TrailingInput));
        let debug = format!("{done:?} {failure:?}");
        for private in ["private", "example.test", "RSET", "STARTTLS", "987654321"] {
            assert!(!debug.contains(private));
        }
        Ok(())
    }

    proptest! {
        #![proptest_config(ProptestConfig {
            cases: 256,
            max_shrink_iters: 1024,
            failure_persistence: None,
            rng_seed: RngSeed::Fixed(0x5E71_3030_0000_0001),
            ..ProptestConfig::default()
        })]

        #[test]
        fn only_canonical_sizes_pass_in_a_split_last(
            digits in prop_oneof![
                "[0-9]{1,21}".prop_map(String::into_bytes),
                proptest::collection::vec(any::<u8>(), 0..24),
                (0u8..=6).prop_map(|n| n.to_string().into_bytes()),
            ],
            split in 1usize..=10,
        ) {
            let line = [b"BDAT ".as_slice(), &digits, b" LAST\r\n"].concat();
            let (prefix, rest) = line.split_at(split);
            let mut guard = ready().unwrap();
            let result = send(&mut guard, CommandPrefix(prefix))
                .and_then(|_| send(&mut guard, command(rest)));
            let valid = matches!(digits.as_slice(), [b'0'..=b'4']);
            prop_assert_eq!(result.is_ok(), valid);
            if !valid {
                prop_assert_eq!(guard.observe(LIVE), Err(Error::Aborted));
            }
        }
    }
}
