//! RFC 2920 receive and final-reply order for one socket generation.
//!
//! Submit complete command lines in receive order before retiring replies.
//! Report the entire unread suffix, even a partial line. Only MAIL and RCPT
//! can have a successor under the listener's strict group policy. Use a
//! one-command limit when PIPELINING was not advertised.
//!
//! Dispatch only on success. The listener still owns authorization, SASL,
//! dot-framed DATA and TLS verification. On external refusal, EOF or failed
//! I/O observe an abort. Close and discard unread input on protocol failure.
#![forbid(unsafe_code)]

use crate::ehlo_verb_allowlist_guard::MAX_WIRE_LINE;
pub use crate::ehlo_verb_allowlist_guard::{Policy as SessionPolicy, Transport, Verb};
use crate::pipelining_sync_guard::{PipeliningSyncGuard, State};
pub use crate::starttls_strip_detect_guard::Binding;
use setjoin_contracts::ids::Generation;

#[derive(Clone, Copy)]
pub struct Live {
    pub binding: Binding,
    pub aborted: bool,
    /// Trusted evidence of lost transport security or a stripped capability.
    pub downgraded: bool,
}

#[derive(Clone, Copy)]
pub struct Policy {
    /// Includes the command that ends the group.
    pub max_commands: usize,
    /// Includes CRLF and any unread suffix. Stream BDAT in bounded reads.
    pub max_buffered_bytes: usize,
}

pub enum Event<'a> {
    Command {
        /// Exactly one unmodified command, including CRLF.
        wire: &'a [u8],
        /// All octets already read beyond this line, including BDAT payload.
        buffered_bytes: usize,
    },
    /// All available unread octets. Stage only after successful admission.
    BdatPayload(&'a [u8]),
    /// Oldest outstanding command. Never report an intermediate 334 or 354.
    FinalReply(Verb),
    /// Replaces FinalReply for STARTTLS after 220 and verified handshake.
    VerifiedTls,
}

/// Fixed diagnostics only. Neither wire input nor socket identity is printable.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    InvalidBinding,
    InvalidPolicy,
    InvalidClock,
    InvalidLine,
    CommandLimit,
    ByteLimit,
    Capacity,
    BadSequence,
    SyncRequired,
    Protocol(crate::pipelining_sync_guard::Error),
    Aborted,
    Downgraded,
    Closed,
}

pub struct SmtpPipeliningOrderGuard {
    binding: Binding,
    ceiling: Policy,
    session: PipeliningSyncGuard,
    terminal: Option<Error>,
    last_now: i64,
    // Reject read-ahead before the session parser sees a second command.
    ehlo_complete: bool,
    // Keep even retired verbs until the last reply. A partial drain cannot
    // replenish either budget or turn buffered input into a new group.
    verbs: Vec<Verb>,
    retired: usize,
    command_bytes: usize,
    unread: usize,
}

impl SmtpPipeliningOrderGuard {
    /// Bind trusted routing, transport and listener ceilings at accept time.
    pub fn new(
        binding: Binding,
        transport: Transport,
        session: SessionPolicy,
        max_buffered_bytes: usize,
    ) -> Result<Self, Error> {
        if binding.tenant_id <= 0 || binding.conn_id == 0 || binding.generation == Generation(0) {
            return Err(Error::InvalidBinding);
        }
        let ceiling = Policy {
            max_commands: session.max_burst,
            max_buffered_bytes,
        };
        let session = PipeliningSyncGuard::new(session, transport, max_buffered_bytes)
            .map_err(|_| Error::InvalidPolicy)?;
        Ok(Self {
            binding,
            ceiling,
            session,
            terminal: None,
            last_now: 0,
            ehlo_complete: false,
            verbs: Vec::new(),
            retired: 0,
            command_bytes: 0,
            unread: 0,
        })
    }

    /// Call even between commands and without a usable clock or policy.
    /// First terminal evidence wins. A simultaneous downgrade explains an abort.
    pub fn observe(&mut self, live: Live) -> Result<(), Error> {
        if live.binding != self.binding {
            return Err(Error::InvalidBinding);
        }
        if let Some(reason) = self.terminal {
            return Err(reason);
        }
        let reason = if live.downgraded {
            Error::Downgraded
        } else if live.aborted {
            Error::Aborted
        } else {
            return Ok(());
        };
        self.close(reason);
        Err(reason)
    }

    /// Returns only the admitted or completed verb. Time may repeat.
    pub fn apply(
        &mut self,
        live: Live,
        policy: Policy,
        event: Event<'_>,
        now: i64,
    ) -> Result<Verb, Error> {
        self.observe(live)?;
        if let Event::Command {
            wire,
            buffered_bytes,
        } = &event
        {
            // Read-ahead across a security boundary is itself abort evidence,
            // even if the accompanying policy or timestamp is unusable.
            if self
                .verbs
                .last()
                .is_some_and(|v| !matches!(v, Verb::Mail | Verb::Rcpt))
                || security_read_ahead(wire, *buffered_bytes)
            {
                self.close(Error::Aborted);
                return Err(Error::SyncRequired);
            }
        }
        if now < 0 || now < self.last_now || now == i64::MAX {
            return Err(Error::InvalidClock);
        }
        if !(1..=self.ceiling.max_commands).contains(&policy.max_commands)
            || !(6..=self.ceiling.max_buffered_bytes).contains(&policy.max_buffered_bytes)
        {
            return Err(Error::InvalidPolicy);
        }
        let verb = self
            .step(policy, event)
            .inspect_err(|_| self.close(Error::Aborted))?;
        self.last_now = now;
        Ok(verb)
    }

    fn step(&mut self, policy: Policy, event: Event<'_>) -> Result<Verb, Error> {
        if self.verbs.len() > policy.max_commands {
            return Err(Error::CommandLimit);
        }
        check_bytes(self.command_bytes, self.unread, policy.max_buffered_bytes)?;
        match event {
            Event::Command {
                wire,
                buffered_bytes,
            } => self.command(policy, wire, buffered_bytes),
            Event::BdatPayload(input) => {
                if input.len() < self.unread {
                    return Err(Error::BadSequence);
                }
                if input.len() > policy.max_buffered_bytes {
                    return Err(Error::ByteLimit);
                }
                self.session.consume_bdat(input).map_err(Error::Protocol)?;
                self.unread = 0;
                Ok(Verb::Bdat)
            }
            Event::FinalReply(verb) => self.retire(verb, false),
            Event::VerifiedTls => self.retire(Verb::StartTls, true),
        }
    }

    fn command(
        &mut self,
        policy: Policy,
        wire: &[u8],
        buffered_bytes: usize,
    ) -> Result<Verb, Error> {
        let count = self
            .verbs
            .len()
            .checked_add(1)
            .filter(|&n| n <= policy.max_commands)
            .ok_or(Error::CommandLimit)?;
        let bytes = check_bytes(self.command_bytes, wire.len(), policy.max_buffered_bytes)?;
        check_bytes(bytes, buffered_bytes, policy.max_buffered_bytes)?;
        // An earlier suffix must still be accounted for in this read.
        if self
            .unread
            .checked_sub(wire.len())
            .is_some_and(|left| left > buffered_bytes)
        {
            return Err(Error::BadSequence);
        }
        validate_line(wire)?;
        self.verbs.try_reserve(1).map_err(|_| Error::Capacity)?;
        let verb = self.session.admit(wire).map_err(Error::Protocol)?;
        if buffered_bytes != 0 {
            match verb {
                Verb::Mail | Verb::Rcpt if self.ehlo_complete => {
                    if count == policy.max_commands {
                        return Err(Error::CommandLimit);
                    }
                }
                Verb::Bdat => {
                    let State::Reading { remaining, .. } = self.session.transfer_state() else {
                        return Err(Error::SyncRequired);
                    };
                    if buffered_bytes > remaining {
                        return Err(Error::SyncRequired);
                    }
                }
                _ => return Err(Error::SyncRequired),
            }
        }
        self.verbs.push(verb);
        self.command_bytes = bytes;
        self.unread = buffered_bytes;
        Ok(verb)
    }

    fn retire(&mut self, verb: Verb, verified_tls: bool) -> Result<Verb, Error> {
        if self.verbs.get(self.retired) != Some(&verb) {
            return Err(Error::BadSequence);
        }
        let retired = self.retired.checked_add(1).ok_or(Error::BadSequence)?;
        if retired == self.verbs.len() && self.unread != 0 {
            return Err(Error::SyncRequired);
        }
        if verified_tls {
            self.session.tls_established().map_err(Error::Protocol)?;
        } else {
            self.session.reply_sent().map_err(Error::Protocol)?;
        }
        match verb {
            Verb::Ehlo => self.ehlo_complete = true,
            Verb::Helo | Verb::StartTls => self.ehlo_complete = false,
            Verb::Quit => {
                self.close(Error::Closed);
                return Ok(verb);
            }
            _ => {}
        }
        if retired == self.verbs.len() {
            self.clear_group();
        } else {
            self.retired = retired;
        }
        Ok(verb)
    }

    fn close(&mut self, reason: Error) {
        self.terminal = Some(reason);
        self.session.abort();
        self.clear_group();
    }

    fn clear_group(&mut self) {
        self.verbs.clear();
        self.retired = 0;
        self.command_bytes = 0;
        self.unread = 0;
    }
}

fn check_bytes(used: usize, added: usize, limit: usize) -> Result<usize, Error> {
    used.checked_add(added)
        .filter(|&n| n <= limit)
        .ok_or(Error::ByteLimit)
}

fn security_read_ahead(wire: &[u8], buffered_bytes: usize) -> bool {
    let Some(token) = wire
        .iter()
        .take(b"STARTTLS\r".len())
        .position(|b| matches!(b, b' ' | b'\r'))
        .and_then(|end| wire.get(..end))
    else {
        return false;
    };
    if !token.eq_ignore_ascii_case(b"STARTTLS") && !token.eq_ignore_ascii_case(b"AUTH") {
        return false;
    }
    buffered_bytes != 0
        || wire
            .iter()
            .take(MAX_WIRE_LINE)
            .position(|&b| b == b'\n')
            .is_some_and(|lf| lf.checked_add(1) != Some(wire.len()))
}

// Supplement the session parser's framing and control checks for SMTPUTF8.
fn validate_line(wire: &[u8]) -> Result<(), Error> {
    if wire.len() > MAX_WIRE_LINE {
        return Err(Error::InvalidLine);
    }
    let line = wire.strip_suffix(b"\r\n").ok_or(Error::InvalidLine)?;
    let line = std::str::from_utf8(line).map_err(|_| Error::InvalidLine)?;
    if line.chars().any(|c| {
        c.is_control()
            || (c.is_whitespace() && c != ' ')
            || matches!(c,
                '\u{ad}' | '\u{34f}' | '\u{0600}'..='\u{0605}' | '\u{61c}' | '\u{06dd}'
                | '\u{070f}' | '\u{0890}'..='\u{0891}' | '\u{08e2}' | '\u{115f}' | '\u{1160}'
                | '\u{17b4}'..='\u{17b5}' | '\u{180b}'..='\u{180f}' | '\u{200b}'..='\u{200f}'
                | '\u{202a}'..='\u{202e}' | '\u{2060}'..='\u{206f}' | '\u{3164}'
                | '\u{fe00}'..='\u{fe0f}' | '\u{feff}' | '\u{ffa0}' | '\u{fff0}'..='\u{fffb}'
                | '\u{110bd}' | '\u{110cd}' | '\u{13430}'..='\u{1343f}' | '\u{1bca0}'..='\u{1bca3}'
                | '\u{1d173}'..='\u{1d17a}' | '\u{e0000}'..='\u{e0fff}'
            )
    }) {
        return Err(Error::InvalidLine);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use Event::{BdatPayload, FinalReply, VerifiedTls};
    use Transport::{StartTlsAvailable, Tls};

    type Guard = SmtpPipeliningOrderGuard;
    const BINDING: Binding = Binding {
        tenant_id: 42,
        conn_id: 87654321,
        generation: Generation(3),
    };
    const LIVE: Live = Live {
        binding: BINDING,
        aborted: false,
        downgraded: false,
    };
    const SESSION: SessionPolicy = SessionPolicy {
        require_tls: false,
        allow_auth: true,
        max_wire_line: MAX_WIRE_LINE,
        max_burst: 4,
    };
    const POLICY: Policy = Policy {
        max_commands: 4,
        max_buffered_bytes: 256,
    };
    const INVALID: Policy = Policy {
        max_commands: 0,
        ..POLICY
    };
    const EHLO: &[u8] = b"eHLo mx.example.test\r\n";
    const STARTTLS: &[u8] = b"sTaRtTlS\r\n";
    const AUTH: &[u8] = b"aUtH PLAIN private-argument\r\n";
    const MAIL: &[u8] = b"MAIL FROM:<>\r\n";
    const RCPT: &[u8] = b"RCPT TO:<private@example.test>\r\n";
    const DATA: &[u8] = b"DATA\r\n";
    const LAST: &[u8] = b"BDAT 0 LAST\r\n";
    const QUIT: &[u8] = b"QUIT\r\n";

    fn command(wire: &[u8], buffered_bytes: usize) -> Event<'_> {
        Event::Command {
            wire,
            buffered_bytes,
        }
    }

    fn send(guard: &mut Guard, event: Event<'_>) -> Result<Verb, Error> {
        guard.apply(LIVE, POLICY, event, 10)
    }

    fn new(transport: Transport) -> Result<Guard, Error> {
        Guard::new(BINDING, transport, SESSION, POLICY.max_buffered_bytes)
    }

    fn greeted(transport: Transport) -> Result<Guard, Error> {
        let mut guard = new(transport)?;
        assert_eq!(send(&mut guard, command(EHLO, 0))?, Verb::Ehlo);
        send(&mut guard, FinalReply(Verb::Ehlo))?;
        Ok(guard)
    }

    fn envelope() -> Result<Guard, Error> {
        let mut guard = greeted(Tls)?;
        assert_eq!(send(&mut guard, command(MAIL, RCPT.len()))?, Verb::Mail);
        assert_eq!(send(&mut guard, command(RCPT, 0))?, Verb::Rcpt);
        Ok(guard)
    }

    #[test]
    fn binding_precedes_terminal_state_and_cannot_cross_connections() -> Result<(), Error> {
        let mut guard = new(Tls)?;
        for binding in [
            Binding {
                tenant_id: 0,
                ..BINDING
            },
            Binding {
                tenant_id: -1,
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
                Guard::new(binding, Tls, SESSION, 0).err(),
                Some(Error::InvalidBinding)
            );
        }
        for binding in [
            Binding {
                tenant_id: 9,
                ..BINDING
            },
            Binding {
                conn_id: 9,
                ..BINDING
            },
            Binding {
                generation: Generation(9),
                ..BINDING
            },
        ] {
            let foreign = Live {
                binding,
                aborted: true,
                ..LIVE
            };
            assert_eq!(
                guard.apply(foreign, INVALID, command(AUTH, 1), -1),
                Err(Error::InvalidBinding)
            );
            guard.observe(LIVE)?;
        }
        for (aborted, downgraded, reason) in [
            (true, false, Error::Aborted),
            (false, true, Error::Downgraded),
            (true, true, Error::Downgraded),
        ] {
            let live = Live {
                aborted,
                downgraded,
                ..LIVE
            };
            let mut guard = new(Tls)?;
            assert_eq!(guard.observe(live), Err(reason));
            assert_eq!(guard.observe(LIVE), Err(reason));

            let mut guard = envelope()?;
            assert_eq!(guard.apply(live, INVALID, VerifiedTls, -1), Err(reason));
            assert_eq!(
                guard.apply(LIVE, INVALID, command(QUIT, 0), i64::MAX),
                Err(reason)
            );
            assert_eq!(
                guard.observe(Live {
                    binding: Binding {
                        conn_id: 9,
                        ..BINDING
                    },
                    ..LIVE
                }),
                Err(Error::InvalidBinding)
            );
            assert_eq!(send(&mut guard, FinalReply(Verb::Mail)), Err(reason));
        }
        Ok(())
    }

    #[test]
    fn invalid_limits_and_clocks_leave_group_and_time_untouched() -> Result<(), Error> {
        for bytes in [
            0,
            5,
            crate::pipelining_sync_guard::MAX_GROUP_BYTES + 1,
            usize::MAX,
        ] {
            assert_eq!(
                Guard::new(BINDING, Tls, SESSION, bytes).err(),
                Some(Error::InvalidPolicy)
            );
        }
        for max_burst in [
            0,
            crate::ehlo_verb_allowlist_guard::MAX_BURST + 1,
            usize::MAX,
        ] {
            let session = SessionPolicy {
                max_burst,
                ..SESSION
            };
            assert_eq!(
                Guard::new(BINDING, Tls, session, 256).err(),
                Some(Error::InvalidPolicy)
            );
        }
        let mut guard = new(Tls)?;
        guard.apply(LIVE, POLICY, command(EHLO, 0), 0)?;
        for policy in [
            INVALID,
            Policy {
                max_commands: 5,
                ..POLICY
            },
            Policy {
                max_commands: usize::MAX,
                ..POLICY
            },
            Policy {
                max_buffered_bytes: 5,
                ..POLICY
            },
            Policy {
                max_buffered_bytes: 257,
                ..POLICY
            },
            Policy {
                max_buffered_bytes: usize::MAX,
                ..POLICY
            },
        ] {
            assert_eq!(
                guard.apply(LIVE, policy, FinalReply(Verb::Ehlo), i64::MAX - 1),
                Err(Error::InvalidPolicy)
            );
        }
        send(&mut guard, FinalReply(Verb::Ehlo))?;
        for now in [-1, 9, i64::MAX] {
            assert_eq!(
                guard.apply(LIVE, POLICY, command(MAIL, 0), now),
                Err(Error::InvalidClock)
            );
        }
        send(&mut guard, command(MAIL, 0))?;
        Ok(())
    }

    #[test]
    fn security_barriers_reject_even_one_unframed_byte_before_policy_or_time() -> Result<(), Error>
    {
        for (transport, line) in [(StartTlsAvailable, STARTTLS), (Tls, AUTH)] {
            let mut joined = line.to_vec();
            joined.push(b'x');
            for (wire, extra) in [(line, 1), (line, usize::MAX), (joined.as_slice(), 0)] {
                let mut guard = greeted(transport)?;
                assert_eq!(
                    guard.apply(LIVE, INVALID, command(wire, extra), -1),
                    Err(Error::SyncRequired)
                );
                assert_eq!(guard.observe(LIVE), Err(Error::Aborted));
            }
        }
        Ok(())
    }

    #[test]
    fn every_barrier_stops_the_group_until_its_own_final_reply() -> Result<(), Error> {
        for (line, transport) in [
            (EHLO, Tls),
            (STARTTLS, StartTlsAvailable),
            (AUTH, Tls),
            (DATA, Tls),
            (LAST, Tls),
            (QUIT, Tls),
        ] {
            for extra in [0, 1] {
                let mut guard = greeted(transport)?;
                let transfer = line == DATA || line == LAST;
                if transfer {
                    send(&mut guard, command(MAIL, 0))?;
                    send(&mut guard, command(RCPT, 0))?;
                }
                let result = send(&mut guard, command(line, extra));
                if extra == 0 {
                    result?;
                    if transfer {
                        send(&mut guard, FinalReply(Verb::Mail))?;
                        send(&mut guard, FinalReply(Verb::Rcpt))?;
                    }
                    assert_eq!(send(&mut guard, command(QUIT, 0)), Err(Error::SyncRequired));
                } else {
                    assert_eq!(result, Err(Error::SyncRequired));
                }
                assert_eq!(guard.observe(LIVE), Err(Error::Aborted));
            }
        }
        let mut guard = greeted(Tls)?;
        send(&mut guard, command(QUIT, 0))?;
        send(&mut guard, FinalReply(Verb::Quit))?;
        assert_eq!(send(&mut guard, command(EHLO, 0)), Err(Error::Closed));
        Ok(())
    }

    #[test]
    fn starttls_demands_verification_and_a_fresh_greeting() -> Result<(), Error> {
        let upgrading = || {
            let mut guard = greeted(StartTlsAvailable)?;
            send(&mut guard, command(STARTTLS, 0))?;
            Ok::<_, Error>(guard)
        };
        assert!(send(&mut upgrading()?, FinalReply(Verb::StartTls)).is_err());
        assert!(send(&mut greeted(StartTlsAvailable)?, command(AUTH, 0)).is_err());
        let mut guard = upgrading()?;
        send(&mut guard, VerifiedTls)?;
        assert!(send(&mut guard, command(AUTH, 0)).is_err());
        let mut guard = upgrading()?;
        send(&mut guard, VerifiedTls)?;
        send(&mut guard, command(EHLO, 0))?;
        send(&mut guard, FinalReply(Verb::Ehlo))?;
        assert_eq!(send(&mut guard, command(AUTH, 0))?, Verb::Auth);
        send(&mut guard, FinalReply(Verb::Auth))?;
        send(&mut guard, command(MAIL, 0))?;
        Ok(())
    }

    #[test]
    fn helo_cancels_pipelining_even_for_a_partial_successor() -> Result<(), Error> {
        let mut guard = greeted(Tls)?;
        send(&mut guard, command(b"HELO mx.example.test\r\n", 0))?;
        send(&mut guard, FinalReply(Verb::Helo))?;
        assert_eq!(send(&mut guard, command(MAIL, 1)), Err(Error::SyncRequired));
        assert_eq!(guard.observe(LIVE), Err(Error::Aborted));
        Ok(())
    }

    #[test]
    fn fifo_replies_and_envelope_order_are_mandatory() -> Result<(), Error> {
        for line in [RCPT, DATA, LAST] {
            assert!(send(&mut greeted(Tls)?, command(line, 0)).is_err());
        }
        for line in [MAIL, AUTH, EHLO] {
            assert!(send(&mut envelope()?, command(line, 0)).is_err());
        }
        let mut guard = envelope()?;
        assert_eq!(
            send(&mut guard, FinalReply(Verb::Rcpt)),
            Err(Error::BadSequence)
        );
        assert_eq!(guard.observe(LIVE), Err(Error::Aborted));
        assert_eq!(
            send(&mut greeted(Tls)?, VerifiedTls),
            Err(Error::BadSequence)
        );
        let mut guard = envelope()?;
        send(&mut guard, command(RCPT, DATA.len()))?;
        send(&mut guard, command(DATA, 0))?;
        for verb in [Verb::Mail, Verb::Rcpt, Verb::Rcpt, Verb::Data] {
            assert_eq!(send(&mut guard, FinalReply(verb))?, verb);
        }
        send(&mut guard, command(MAIL, 0))?;
        Ok(())
    }

    #[test]
    fn partial_drains_preserve_count_and_octet_charges() -> Result<(), Error> {
        let exact = MAIL.len() + RCPT.len() + DATA.len();
        let policy = Policy {
            max_commands: 3,
            max_buffered_bytes: exact,
        };
        let mut guard = envelope()?;
        send(&mut guard, FinalReply(Verb::Mail))?;
        guard.apply(LIVE, policy, command(DATA, 0), 10)?;
        send(&mut guard, FinalReply(Verb::Rcpt))?;
        send(&mut guard, FinalReply(Verb::Data))?;
        guard.apply(LIVE, policy, command(MAIL, 0), 10)?;

        for (cap, reason) in [
            (
                Policy {
                    max_commands: 2,
                    ..policy
                },
                Error::CommandLimit,
            ),
            (
                Policy {
                    max_buffered_bytes: exact - 1,
                    ..policy
                },
                Error::ByteLimit,
            ),
        ] {
            let mut guard = envelope()?;
            send(&mut guard, FinalReply(Verb::Mail))?;
            assert_eq!(guard.apply(LIVE, cap, command(DATA, 0), 10), Err(reason));
            assert_eq!(guard.observe(LIVE), Err(Error::Aborted));
        }
        Ok(())
    }

    #[test]
    fn unread_suffix_cannot_overflow_disappear_or_start_a_new_group() -> Result<(), Error> {
        for suffix in [POLICY.max_buffered_bytes - MAIL.len() + 1, usize::MAX] {
            assert_eq!(
                send(&mut greeted(Tls)?, command(MAIL, suffix)),
                Err(Error::ByteLimit)
            );
        }
        let mut guard = greeted(Tls)?;
        send(&mut guard, command(MAIL, RCPT.len() + 1))?;
        assert_eq!(send(&mut guard, command(RCPT, 0)), Err(Error::BadSequence));
        let mut guard = greeted(Tls)?;
        send(&mut guard, command(MAIL, 1))?;
        assert_eq!(
            send(&mut guard, FinalReply(Verb::Mail)),
            Err(Error::SyncRequired)
        );
        let serial = Policy {
            max_commands: 1,
            ..POLICY
        };
        assert_eq!(
            greeted(Tls)?.apply(LIVE, serial, command(MAIL, 1), 10),
            Err(Error::CommandLimit)
        );
        Ok(())
    }

    #[test]
    fn bdat_accepts_only_declared_octets_and_requires_a_reply_per_chunk() -> Result<(), Error> {
        let chunk = b"BDAT 6\r\n";
        assert_eq!(
            send(&mut envelope()?, command(chunk, 7)),
            Err(Error::SyncRequired)
        );
        let mut guard = envelope()?;
        send(&mut guard, command(chunk, 6))?;
        assert!(send(&mut guard, BdatPayload(b"QUIT\r\nX")).is_err());
        assert_eq!(guard.observe(LIVE), Err(Error::Aborted));
        let mut guard = envelope()?;
        send(&mut guard, command(chunk, 2))?;
        send(&mut guard, BdatPayload(b"QU"))?;
        send(&mut guard, BdatPayload(b"IT\r\n"))?;
        for verb in [Verb::Mail, Verb::Rcpt, Verb::Bdat] {
            send(&mut guard, FinalReply(verb))?;
        }
        send(&mut guard, command(LAST, 0))?;
        send(&mut guard, FinalReply(Verb::Bdat))?;
        send(&mut guard, command(MAIL, 0))?;
        Ok(())
    }

    #[test]
    fn invalid_framing_and_hidden_characters_fail_closed() -> Result<(), Error> {
        for wire in [
            b"MAIL FROM:<>\n".as_slice(),
            b"NOOP\r\nQUIT\r\n",
            b"NOOP \xff\r\n",
        ] {
            assert_eq!(
                send(&mut greeted(Tls)?, command(wire, 0)),
                Err(Error::InvalidLine)
            );
        }
        for c in [
            '\u{000c}',
            '\u{0085}',
            '\u{00a0}',
            '\u{034f}',
            '\u{115f}',
            '\u{1160}',
            '\u{200b}',
            '\u{202e}',
            '\u{3000}',
            '\u{3164}',
            '\u{ffa0}',
            '\u{fe00}',
            '\u{fe0f}',
            '\u{e0100}',
            '\u{e01ef}',
        ] {
            let line = format!("NOOP x{c}y\r\n");
            assert_eq!(
                send(&mut greeted(Tls)?, command(line.as_bytes(), 0)),
                Err(Error::InvalidLine)
            );
        }
        Ok(())
    }

    #[test]
    fn diagnostics_never_echo_commands_or_connection_identity() -> Result<(), Error> {
        let accepted = send(&mut greeted(Tls)?, command(AUTH, 0));
        let refused = send(&mut greeted(Tls)?, command(RCPT, 0));
        assert_eq!(accepted, Ok(Verb::Auth));
        assert!(refused.is_err());
        let text = format!("{accepted:?} {refused:?}");
        for private in ["private", "PLAIN", "@", "example.test", "87654321"] {
            assert!(!text.contains(private));
        }
        Ok(())
    }
}
