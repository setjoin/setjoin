//! Strict RFC 2920 admission for one accepted socket generation.
//!
//! Submit complete, unmodified lines in receive order, including CRLF. Report
//! all read-ahead, even a single octet, before flushing replies. Never defer
//! a buffered suffix across a reply. Only MAIL and RCPT may have successors.
//! Set max_burst to one unless the listener offers PIPELINING on EHLO.
//!
//! Dispatch only on success. The listener owns authorization, SASL exchanges,
//! TLS verification and message storage. Observe an abort on refusal, EOF,
//! incomplete lines or I/O failure. Close and discard staged work on any wire
//! error. Never create a replacement guard to retry input on the same socket.
#![forbid(unsafe_code)]

use crate::framing::MAX_MESSAGE;
use crate::pipelining_sync_guard::MAX_GROUP_BYTES;
use crate::smtp_pipelining_order_guard::{self as order, SmtpPipeliningOrderGuard};
pub use order::{Binding, SessionPolicy, Transport, Verb};

#[derive(Clone, Copy)]
pub struct Live {
    pub binding: Binding,
    pub aborted: bool,
    pub revoked: bool,
}

#[derive(Clone, Copy)]
pub struct Policy {
    /// Charged through the last final reply, including the group terminator.
    pub max_queued_commands: usize,
    /// Wire octets including CRLF. DATA also has the RFC 5321 content limit.
    pub max_line_bytes: usize,
}

pub enum Event<'a> {
    /// Initial 220 only. Report any input already present before the banner.
    BannerSent { buffered_bytes: usize },
    Command {
        wire: &'a [u8],
        buffered_bytes: usize,
    },
    /// After sending 354. No body byte may have arrived before this reply.
    DataReady { buffered_bytes: usize },
    /// One dot-transparent line as received, before unstuffing.
    DataLine {
        wire: &'a [u8],
        buffered_bytes: usize,
    },
    /// All available chunk octets. Never split off a suffix to retry later.
    BdatPayload(&'a [u8]),
    /// FIFO final reply only. Neither 334 nor 354 retires a command.
    FinalReply(Verb),
    /// Replaces FinalReply for STARTTLS after 220 and a verified handshake.
    VerifiedTls,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Outcome {
    Acknowledged,
    Command(Verb),
    Payload,
    EndOfData,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    InvalidBinding,
    InvalidClock,
    InvalidPolicy,
    EarlyTalker,
    SyncRequired,
    InvalidLine,
    LineTooLong,
    MessageTooLarge,
    Order(order::Error),
    Aborted,
    Revoked,
    Closed,
}

#[derive(Clone, Copy)]
enum Phase {
    BeforeBanner,
    NeedEhlo,
    Ready,
    Await354,
    ReadingData { bytes: usize, unread: usize },
    AwaitDataReply,
}

// DATA events bypass the command FIFO. Keep its charges until the group
// drains so a tighter live limit applies during the 354 exchange as well.
#[derive(Default)]
struct Group {
    commands: usize,
    pending: usize,
    longest_line: usize,
}

impl Group {
    fn with_command(&self, len: usize, policy: Policy) -> Result<Self, Error> {
        if len > policy.max_line_bytes {
            return Err(Error::LineTooLong);
        }
        let commands = self
            .commands
            .checked_add(1)
            .filter(|&n| n <= policy.max_queued_commands)
            .ok_or(Error::Order(order::Error::CommandLimit))?;
        let pending = self.pending.checked_add(1).ok_or(Error::SyncRequired)?;
        Ok(Self {
            commands,
            pending,
            longest_line: self.longest_line.max(len),
        })
    }

    fn retire(&mut self) -> Result<(), Error> {
        self.pending = self.pending.checked_sub(1).ok_or(Error::SyncRequired)?;
        if self.pending == 0 {
            *self = Self::default();
        }
        Ok(())
    }
}

pub struct SmtpPipeliningSyncBanGuard {
    binding: Binding,
    ceiling: Policy,
    // The order guard owns the fallible (try_reserve) FIFO, group byte cap,
    // command validation, TLS state and exact-length BDAT reader.
    order: SmtpPipeliningOrderGuard,
    phase: Phase,
    group: Group,
    last_now: i64,
    terminal: Option<Error>,
}

impl SmtpPipeliningSyncBanGuard {
    /// Bind the trusted route and transport before writing the banner.
    pub fn new(
        binding: Binding,
        transport: Transport,
        session: SessionPolicy,
    ) -> Result<Self, Error> {
        // Validates the tenant, connection and nonzero generation before policy.
        let order = SmtpPipeliningOrderGuard::new(binding, transport, session, MAX_GROUP_BYTES)
            .map_err(|error| match error {
                order::Error::InvalidBinding => Error::InvalidBinding,
                _ => Error::InvalidPolicy,
            })?;
        Ok(Self {
            binding,
            ceiling: Policy {
                max_queued_commands: session.max_burst,
                max_line_bytes: session.max_wire_line,
            },
            order,
            phase: Phase::BeforeBanner,
            group: Group::default(),
            last_now: 0,
            terminal: None,
        })
    }

    /// Observe even when no clock or policy is available. First reason wins,
    /// with revocation taking precedence over a simultaneous abort.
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

    pub fn apply(
        &mut self,
        live: Live,
        policy: Policy,
        event: Event<'_>,
        now: i64,
    ) -> Result<Outcome, Error> {
        self.observe(live)?;
        if now < 0 || now < self.last_now || now == i64::MAX {
            return Err(Error::InvalidClock);
        }
        if !(1..=self.ceiling.max_queued_commands).contains(&policy.max_queued_commands)
            || !(6..=self.ceiling.max_line_bytes).contains(&policy.max_line_bytes)
        {
            return Err(Error::InvalidPolicy);
        }
        let outcome = self
            .step(policy, event, now)
            .inspect_err(|_| self.close(Error::Aborted))?;
        self.last_now = now;
        Ok(outcome)
    }

    fn step(&mut self, policy: Policy, event: Event<'_>, now: i64) -> Result<Outcome, Error> {
        if self.group.longest_line > policy.max_line_bytes {
            return Err(Error::LineTooLong);
        }
        if self.group.commands > policy.max_queued_commands {
            return Err(Error::Order(order::Error::CommandLimit));
        }
        match (self.phase, event) {
            (Phase::BeforeBanner, Event::BannerSent { buffered_bytes: 0 }) => {
                self.phase = Phase::NeedEhlo;
            }
            (Phase::BeforeBanner, _) => return Err(Error::EarlyTalker),
            (
                Phase::NeedEhlo | Phase::Ready,
                Event::Command {
                    wire,
                    buffered_bytes,
                },
            ) => {
                let group = self.group.with_command(wire.len(), policy)?;
                if matches!(self.phase, Phase::NeedEhlo)
                    && !wire
                        .get(..5)
                        .is_some_and(|v| v.eq_ignore_ascii_case(b"EHLO "))
                {
                    return Err(Error::EarlyTalker);
                }
                let verb = self.advance(
                    policy,
                    order::Event::Command {
                        wire,
                        buffered_bytes,
                    },
                    now,
                )?;
                match verb {
                    Verb::Helo => return Err(Error::SyncRequired),
                    Verb::Data => self.phase = Phase::Await354,
                    _ => {}
                }
                self.group = group;
                return Ok(Outcome::Command(verb));
            }
            (Phase::Await354, Event::DataReady { buffered_bytes: 0 })
                if self.group.pending == 1 =>
            {
                self.phase = Phase::ReadingData {
                    bytes: 0,
                    unread: 0,
                };
            }
            (
                Phase::ReadingData { bytes, unread },
                Event::DataLine {
                    wire,
                    buffered_bytes,
                },
            ) => {
                return self.data_line(policy, wire, buffered_bytes, bytes, unread);
            }
            (Phase::Ready, Event::BdatPayload(input)) => {
                self.advance(policy, order::Event::BdatPayload(input), now)?;
                return Ok(Outcome::Payload);
            }
            (_, Event::FinalReply(Verb::Data)) if !matches!(self.phase, Phase::AwaitDataReply) => {
                return Err(Error::SyncRequired);
            }
            (_, Event::FinalReply(verb)) => {
                self.advance(policy, order::Event::FinalReply(verb), now)?;
                self.group.retire()?;
                match verb {
                    Verb::Ehlo | Verb::Data => self.phase = Phase::Ready,
                    Verb::Quit => self.close(Error::Closed),
                    _ => {}
                }
            }
            (Phase::Ready, Event::VerifiedTls) => {
                self.advance(policy, order::Event::VerifiedTls, now)?;
                self.group.retire()?;
                self.phase = Phase::NeedEhlo;
            }
            _ => return Err(Error::SyncRequired),
        }
        Ok(Outcome::Acknowledged)
    }

    fn advance(
        &mut self,
        policy: Policy,
        event: order::Event<'_>,
        now: i64,
    ) -> Result<Verb, Error> {
        self.order
            .apply(
                order::Live {
                    binding: self.binding,
                    aborted: false,
                    downgraded: false,
                },
                order::Policy {
                    max_commands: policy.max_queued_commands,
                    max_buffered_bytes: MAX_GROUP_BYTES,
                },
                event,
                now,
            )
            .map_err(Error::Order)
    }

    fn data_line(
        &mut self,
        policy: Policy,
        wire: &[u8],
        buffered: usize,
        bytes: usize,
        unread: usize,
    ) -> Result<Outcome, Error> {
        if wire.len() > policy.max_line_bytes {
            return Err(Error::LineTooLong);
        }
        let available = wire
            .len()
            .checked_add(buffered)
            .ok_or(Error::SyncRequired)?;
        if !(unread..=MAX_GROUP_BYTES).contains(&available) {
            return Err(Error::SyncRequired);
        }
        let line = wire.strip_suffix(b"\r\n").ok_or(Error::InvalidLine)?;
        if line.contains(&b'\r') || line.contains(&b'\n') {
            return Err(Error::InvalidLine);
        }
        if line == b"." {
            if buffered != 0 {
                return Err(Error::SyncRequired);
            }
            self.phase = Phase::AwaitDataReply;
            return Ok(Outcome::EndOfData);
        }
        // RFC 5321 excludes the transparency dot from both size limits.
        let content = line.strip_prefix(b".").unwrap_or(line);
        if content.len() > 998 {
            return Err(Error::LineTooLong);
        }
        let bytes = bytes
            .checked_add(content.len())
            .and_then(|n| n.checked_add(2))
            .filter(|&n| n <= MAX_MESSAGE)
            .ok_or(Error::MessageTooLarge)?;
        self.phase = Phase::ReadingData {
            bytes,
            unread: buffered,
        };
        Ok(Outcome::Payload)
    }

    fn close(&mut self, reason: Error) {
        self.terminal = Some(reason);
        let _ = self.order.observe(order::Live {
            binding: self.binding,
            aborted: true,
            downgraded: false,
        });
        self.phase = Phase::BeforeBanner;
        self.group = Group::default();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use setjoin_contracts::ids::Generation;
    use Event::{BdatPayload, FinalReply, VerifiedTls};
    use Transport::{StartTlsAvailable, Tls};

    type Guard = SmtpPipeliningSyncBanGuard;
    const BINDING: Binding = Binding {
        tenant_id: 17,
        conn_id: 897654321,
        generation: Generation(3),
    };
    const LIVE: Live = Live {
        binding: BINDING,
        aborted: false,
        revoked: false,
    };
    const SESSION: SessionPolicy = SessionPolicy {
        require_tls: false,
        allow_auth: true,
        max_burst: 4,
        max_wire_line: 1024,
    };
    const POLICY: Policy = Policy {
        max_queued_commands: SESSION.max_burst,
        max_line_bytes: SESSION.max_wire_line,
    };
    const INVALID: Policy = Policy {
        max_line_bytes: 0,
        ..POLICY
    };
    const BANNER: Event<'static> = Event::BannerSent { buffered_bytes: 0 };
    const READY: Event<'static> = Event::DataReady { buffered_bytes: 0 };
    const EHLO: &[u8] = b"eHlO mx.example.test\r\n";
    const MAIL: &[u8] = b"MAIL FROM:<>\r\n";
    const RCPT: &[u8] = b"RCPT TO:<recipient@example.test>\r\n";
    const DATA: &[u8] = b"DaTa\r\n";
    const DOT: &[u8] = b".\r\n";
    const AUTH: &[u8] = b"aUtH PLAIN private-marker\r\n";
    const STARTTLS: &[u8] = b"sTaRtTlS\r\n";
    const LAST: &[u8] = b"bDaT 0 LAST\r\n";

    fn command(wire: &[u8], buffered_bytes: usize) -> Event<'_> {
        Event::Command {
            wire,
            buffered_bytes,
        }
    }

    fn line(wire: &[u8], buffered_bytes: usize) -> Event<'_> {
        Event::DataLine {
            wire,
            buffered_bytes,
        }
    }

    fn send(guard: &mut Guard, event: Event<'_>) -> Result<Outcome, Error> {
        guard.apply(LIVE, POLICY, event, 10)
    }

    fn greeted(transport: Transport) -> Result<Guard, Error> {
        let mut guard = Guard::new(BINDING, transport, SESSION)?;
        send(&mut guard, BANNER)?;
        assert_eq!(
            send(&mut guard, command(EHLO, 0))?,
            Outcome::Command(Verb::Ehlo)
        );
        send(&mut guard, FinalReply(Verb::Ehlo))?;
        Ok(guard)
    }

    fn envelope() -> Result<Guard, Error> {
        let mut guard = greeted(Tls)?;
        send(&mut guard, command(MAIL, RCPT.len()))?;
        send(&mut guard, command(RCPT, 0))?;
        Ok(guard)
    }

    fn drain_envelope(guard: &mut Guard) -> Result<(), Error> {
        send(guard, FinalReply(Verb::Mail))?;
        send(guard, FinalReply(Verb::Rcpt))?;
        Ok(())
    }

    fn data() -> Result<Guard, Error> {
        let mut guard = envelope()?;
        send(&mut guard, command(DATA, 0))?;
        drain_envelope(&mut guard)?;
        send(&mut guard, READY)?;
        Ok(guard)
    }

    fn aborted(guard: &mut Guard) {
        assert_eq!(guard.observe(LIVE), Err(Error::Aborted));
        assert_eq!(guard.group.commands, 0);
        assert_eq!(guard.group.pending, 0);
        assert_eq!(guard.group.longest_line, 0);
        assert_eq!(send(guard, command(EHLO, 0)), Err(Error::Aborted));
    }

    #[test]
    fn binding_precedes_terminal_evidence_and_terminal_precedes_clock_and_policy(
    ) -> Result<(), Error> {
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
            let invalid = SessionPolicy {
                max_burst: 0,
                ..SESSION
            };
            assert_eq!(
                Guard::new(binding, Tls, invalid).err(),
                Some(Error::InvalidBinding)
            );
        }

        for binding in [
            Binding {
                tenant_id: 2,
                ..BINDING
            },
            Binding {
                conn_id: 2,
                ..BINDING
            },
            Binding {
                generation: Generation(2),
                ..BINDING
            },
        ] {
            let foreign = Live {
                binding,
                revoked: true,
                aborted: true,
            };
            let mut guard = envelope()?;
            assert_eq!(
                guard.apply(foreign, INVALID, BANNER, -1),
                Err(Error::InvalidBinding)
            );
            drain_envelope(&mut guard)?;
            assert_eq!(
                guard.observe(Live {
                    revoked: true,
                    ..LIVE
                }),
                Err(Error::Revoked)
            );
            assert_eq!(guard.observe(foreign), Err(Error::InvalidBinding));
        }

        for (aborted, revoked, reason) in [
            (true, false, Error::Aborted),
            (false, true, Error::Revoked),
            (true, true, Error::Revoked),
        ] {
            let live = Live {
                aborted,
                revoked,
                ..LIVE
            };
            let mut guard = data()?;
            assert_eq!(guard.apply(live, INVALID, line(DOT, 0), -1), Err(reason));
            assert_eq!(guard.apply(LIVE, INVALID, BANNER, i64::MAX), Err(reason));
            assert_eq!(guard.group.pending, 0);
            assert_eq!(guard.observe(LIVE), Err(reason));
            let mut guard = envelope()?;
            assert_eq!(guard.observe(live), Err(reason));
            assert_eq!(send(&mut guard, FinalReply(Verb::Mail)), Err(reason));
        }
        Ok(())
    }

    #[test]
    fn invalid_ceilings_and_live_limits_never_clamp_or_advance_time() -> Result<(), Error> {
        use crate::ehlo_verb_allowlist_guard::{MAX_BURST, MAX_WIRE_LINE};
        for session in [
            SessionPolicy {
                max_burst: 0,
                ..SESSION
            },
            SessionPolicy {
                max_burst: MAX_BURST + 1,
                ..SESSION
            },
            SessionPolicy {
                max_wire_line: 5,
                ..SESSION
            },
            SessionPolicy {
                max_wire_line: MAX_WIRE_LINE + 1,
                ..SESSION
            },
        ] {
            assert_eq!(
                Guard::new(BINDING, Tls, session).err(),
                Some(Error::InvalidPolicy)
            );
        }
        let mut guard = Guard::new(BINDING, Tls, SESSION)?;
        guard.apply(LIVE, POLICY, BANNER, 0)?;
        send(&mut guard, command(EHLO, 0))?;
        for policy in [
            INVALID,
            Policy {
                max_line_bytes: 5,
                ..POLICY
            },
            Policy {
                max_line_bytes: SESSION.max_wire_line + 1,
                ..POLICY
            },
            Policy {
                max_queued_commands: 0,
                ..POLICY
            },
            Policy {
                max_queued_commands: SESSION.max_burst + 1,
                ..POLICY
            },
            Policy {
                max_queued_commands: usize::MAX,
                ..POLICY
            },
        ] {
            assert_eq!(
                guard.apply(LIVE, policy, FinalReply(Verb::Ehlo), i64::MAX - 1),
                Err(Error::InvalidPolicy)
            );
        }
        for now in [-1, 9, i64::MAX] {
            assert_eq!(
                guard.apply(LIVE, POLICY, FinalReply(Verb::Ehlo), now),
                Err(Error::InvalidClock)
            );
        }
        assert_eq!(guard.last_now, 10);
        send(&mut guard, FinalReply(Verb::Ehlo))?;
        Ok(())
    }

    #[test]
    fn no_input_before_banner_or_completed_ehlo() -> Result<(), Error> {
        for event in [
            command(EHLO, 0),
            command(b"E", 0),
            Event::BannerSent { buffered_bytes: 1 },
        ] {
            let mut guard = Guard::new(BINDING, Tls, SESSION)?;
            assert_eq!(send(&mut guard, event), Err(Error::EarlyTalker));
            aborted(&mut guard);
        }
        for event in [
            command(MAIL, 0),
            command(b"NOOP\r\n", 0),
            command(b"HELO mx.example.test\r\n", 0),
            command(EHLO, 1),
        ] {
            let mut guard = Guard::new(BINDING, Tls, SESSION)?;
            send(&mut guard, BANNER)?;
            assert!(send(&mut guard, event).is_err());
            aborted(&mut guard);
        }
        let mut guard = Guard::new(BINDING, Tls, SESSION)?;
        send(&mut guard, BANNER)?;
        send(&mut guard, command(EHLO, 0))?;
        assert!(send(&mut guard, command(MAIL, 0)).is_err());
        aborted(&mut guard);
        Ok(())
    }

    #[test]
    fn boundaries_ban_read_ahead_and_commands_until_the_final_reply() -> Result<(), Error> {
        for (transport, wire) in [
            (Tls, AUTH),
            (StartTlsAvailable, STARTTLS),
            (Tls, DATA),
            (Tls, LAST),
        ] {
            for suffix in [0, 1, usize::MAX] {
                let mut guard = if wire == DATA || wire == LAST {
                    envelope()?
                } else {
                    greeted(transport)?
                };
                let result = send(&mut guard, command(wire, suffix));
                if suffix == 0 {
                    result?;
                    assert!(send(&mut guard, command(MAIL, 0)).is_err());
                } else {
                    assert!(result.is_err());
                }
                aborted(&mut guard);
            }
        }
        let mut guard = greeted(StartTlsAvailable)?;
        send(&mut guard, command(STARTTLS, 0))?;
        assert!(send(&mut guard, FinalReply(Verb::StartTls)).is_err());
        aborted(&mut guard);
        Ok(())
    }

    #[test]
    fn verified_tls_resets_greeting_and_auth_drains_before_mail() -> Result<(), Error> {
        for regreet in [false, true] {
            let mut guard = greeted(StartTlsAvailable)?;
            send(&mut guard, command(STARTTLS, 0))?;
            send(&mut guard, VerifiedTls)?;
            if !regreet {
                assert_eq!(send(&mut guard, command(AUTH, 0)), Err(Error::EarlyTalker));
                aborted(&mut guard);
                continue;
            }
            send(&mut guard, command(EHLO, 0))?;
            send(&mut guard, FinalReply(Verb::Ehlo))?;
            send(&mut guard, command(AUTH, 0))?;
            send(&mut guard, FinalReply(Verb::Auth))?;
            send(&mut guard, command(MAIL, 0))?;
        }
        Ok(())
    }

    #[test]
    fn only_a_single_crlf_dot_line_after_354_ends_data() -> Result<(), Error> {
        for event in [
            line(b"body\n", 0),
            line(b"body\r", 0),
            line(b"x\n.\r\n", 0),
            line(b"x\r.\r\n", 0),
            line(b".\n", 0),
            line(b".\r", 0),
            line(b".\r\nQ", 0),
            line(DOT, 1),
            line(DOT, usize::MAX),
            FinalReply(Verb::Data),
            command(MAIL, 0),
        ] {
            let mut guard = data()?;
            assert!(send(&mut guard, event).is_err());
            aborted(&mut guard);
        }
        let mut guard = data()?;
        for wire in [b"..\r\n".as_slice(), b"\r\n", b"QUIT\r\n", b"body.\r\n"] {
            assert_eq!(send(&mut guard, line(wire, DOT.len()))?, Outcome::Payload);
        }
        assert_eq!(send(&mut guard, line(DOT, 0))?, Outcome::EndOfData);
        send(&mut guard, FinalReply(Verb::Data))?;
        send(&mut guard, command(MAIL, 0))?;

        let mut guard = data()?;
        send(&mut guard, line(DOT, 0))?;
        assert_eq!(send(&mut guard, command(MAIL, 0)), Err(Error::SyncRequired));
        aborted(&mut guard);
        Ok(())
    }

    #[test]
    fn data_cannot_skip_fifo_or_354_or_hide_a_suffix() -> Result<(), Error> {
        let mut guard = envelope()?;
        send(&mut guard, command(DATA, 0))?;
        assert_eq!(send(&mut guard, READY), Err(Error::SyncRequired));
        for event in [
            line(DOT, 0),
            Event::DataReady { buffered_bytes: 1 },
            FinalReply(Verb::Data),
        ] {
            let mut guard = envelope()?;
            send(&mut guard, command(DATA, 0))?;
            drain_envelope(&mut guard)?;
            assert_eq!(send(&mut guard, event), Err(Error::SyncRequired));
            aborted(&mut guard);
        }
        let mut guard = data()?;
        send(&mut guard, line(b"body\r\n", DOT.len() + 1))?;
        assert_eq!(send(&mut guard, line(DOT, 0)), Err(Error::SyncRequired));
        aborted(&mut guard);
        Ok(())
    }

    #[test]
    fn bdat_counts_exact_octets_and_every_chunk_requires_a_reply() -> Result<(), Error> {
        const CHUNK: &[u8] = b"BDAT 6\r\n";
        for event in [
            BdatPayload(b"QUIT\r\nx"),
            BdatPayload(b"abc\nxy"),
            BdatPayload(b"abc\rxy"),
            FinalReply(Verb::Bdat),
        ] {
            let mut guard = envelope()?;
            drain_envelope(&mut guard)?;
            send(&mut guard, command(CHUNK, 0))?;
            assert!(send(&mut guard, event).is_err());
            aborted(&mut guard);
        }
        for drain in [false, true] {
            let mut guard = envelope()?;
            send(&mut guard, command(CHUNK, 5))?;
            send(&mut guard, BdatPayload(b"QUIT\r"))?;
            send(&mut guard, BdatPayload(b"\n"))?;
            drain_envelope(&mut guard)?;
            if drain {
                send(&mut guard, FinalReply(Verb::Bdat))?;
                send(&mut guard, command(LAST, 0))?;
                send(&mut guard, FinalReply(Verb::Bdat))?;
                send(&mut guard, command(MAIL, 0))?;
            } else {
                assert!(send(&mut guard, command(LAST, 0)).is_err());
                aborted(&mut guard);
            }
        }
        Ok(())
    }

    #[test]
    fn data_retains_the_entire_group_charge_until_its_final_reply() -> Result<(), Error> {
        let mut guard = data()?;
        let two = Policy {
            max_queued_commands: 2,
            ..POLICY
        };
        assert_eq!(
            guard.apply(LIVE, two, line(DOT, 0), 10),
            Err(Error::Order(order::Error::CommandLimit))
        );
        aborted(&mut guard);
        Ok(())
    }

    #[test]
    fn live_limits_charge_octets_and_keep_retired_commands_until_full_drain() -> Result<(), Error> {
        let mut guard = envelope()?;
        send(&mut guard, FinalReply(Verb::Mail))?;
        let two = Policy {
            max_queued_commands: 2,
            ..POLICY
        };
        assert_eq!(
            guard.apply(LIVE, two, command(RCPT, 0), 10),
            Err(Error::Order(order::Error::CommandLimit))
        );
        aborted(&mut guard);

        let mut guard = envelope()?;
        drain_envelope(&mut guard)?;
        let exact = Policy {
            max_line_bytes: 6,
            max_queued_commands: 1,
        };
        guard.apply(LIVE, exact, command(DATA, 0), 10)?;
        guard.apply(LIVE, exact, READY, 10)?;
        guard.apply(LIVE, exact, line(b"1234\r\n", 0), 10)?;
        assert_eq!(
            guard.apply(LIVE, exact, line(b"12345\r\n", 0), 10),
            Err(Error::LineTooLong)
        );

        let mut guard = greeted(Tls)?;
        let wire = "NOOP é\r\n".as_bytes();
        let limit = Policy {
            max_line_bytes: wire.len() - 1,
            ..POLICY
        };
        assert_eq!(
            guard.apply(LIVE, limit, command(wire, 0), 10),
            Err(Error::LineTooLong)
        );
        aborted(&mut guard);
        Ok(())
    }

    #[test]
    fn data_size_excludes_the_transparency_dot_but_includes_crlf() -> Result<(), Error> {
        let mut guard = data()?;
        let exact = format!("..{}\r\n", "x".repeat(997));
        send(&mut guard, line(exact.as_bytes(), 0))?;
        let long = format!("{}\r\n", "x".repeat(999));
        assert_eq!(
            send(&mut guard, line(long.as_bytes(), 0)),
            Err(Error::LineTooLong)
        );

        let mut guard = data()?;
        guard.phase = Phase::ReadingData {
            bytes: MAX_MESSAGE - 1000,
            unread: 0,
        };
        send(&mut guard, line(exact.as_bytes(), 0))?;
        assert_eq!(
            send(&mut guard, line(b"\r\n", 0)),
            Err(Error::MessageTooLarge)
        );
        aborted(&mut guard);
        Ok(())
    }

    #[test]
    fn hidden_controls_and_command_line_breaks_are_terminal() -> Result<(), Error> {
        for &byte in b"\r\n" {
            for i in 0..=MAIL.len() {
                let mut wire = MAIL.to_vec();
                wire.insert(i, byte);
                let mut guard = greeted(Tls)?;
                assert!(send(&mut guard, command(&wire, 0)).is_err());
                aborted(&mut guard);
            }
        }
        for ch in [
            '\u{c}',
            '\u{85}',
            '\u{a0}',
            '\u{34f}',
            '\u{115f}',
            '\u{1160}',
            '\u{202e}',
            '\u{3164}',
            '\u{ffa0}',
            '\u{fe00}',
            '\u{fe0f}',
            '\u{e0100}',
            '\u{e01ef}',
        ] {
            let mut guard = greeted(Tls)?;
            let wire = format!("NOOP a{ch}b\r\n");
            assert_eq!(
                send(&mut guard, command(wire.as_bytes(), 0)),
                Err(Error::Order(order::Error::InvalidLine))
            );
            aborted(&mut guard);
        }
        Ok(())
    }

    #[test]
    fn diagnostics_have_no_arguments_payload_or_identity() -> Result<(), Error> {
        let accepted = send(&mut greeted(Tls)?, command(AUTH, 0));
        let denied = send(&mut greeted(Tls)?, command(AUTH, 1));
        let body = send(&mut data()?, line(b"body-marker\n", 0));
        assert!(accepted.is_ok() && denied.is_err() && body.is_err());
        let text = format!("{accepted:?} {denied:?} {body:?}");
        for private in [
            "aUtH",
            "PLAIN",
            "private-marker",
            "body-marker",
            "897654321",
        ] {
            assert!(!text.contains(private));
        }
        Ok(())
    }
}
