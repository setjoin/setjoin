//! STARTTLS admission for one SMTP connection. Serialize observations and
//! dispatch. Supply the actual reader transport, including for queued input.
//! Close on StripDetected or Aborted and discard all buffered plaintext.
//! Never reuse a guard across sockets or recreate it to retry a refusal.
//!
//! The caller owns SMTP syntax, envelope sequencing, SASL mechanism policy
//! and TLS verification. This guard retains no wire text or peer identities.
#![forbid(unsafe_code)]

use crate::ehlo_verb_allowlist_guard::MAX_WIRE_LINE;
use setjoin_contracts::ids::Generation;

pub const MAX_EXTENSIONS: usize = 64;
// RFC 5321 reply line limit less the status code, separator and CRLF.
const MAX_EXTENSION_BYTES: usize = 512 - 6;

/// Trusted routing and socket identity, independent of EHLO and MAIL.
#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Binding {
    pub tenant_id: i64,
    pub conn_id: u64,
    pub generation: Generation,
}

#[derive(Clone, Copy)]
pub struct Live {
    pub binding: Binding,
    /// Independent evidence, e.g. a discrepancy with a pinned offer.
    pub strip_detected: bool,
    /// Includes a refused upgrade, failed verification, EOF or I/O failure.
    pub aborted: bool,
}

#[derive(Clone, Copy)]
pub struct Policy {
    /// Include any destination pin. Even opportunistic MAIL requires TLS
    /// once STARTTLS has been advertised. AUTH always requires verified TLS.
    pub require_tls: bool,
    pub max_extensions: usize,
}

#[derive(Clone, Copy, Eq, PartialEq)]
pub enum Transport {
    Plaintext,
    Tls,
}

pub enum Event<'a> {
    /// Complete successful EHLO. Pass all extension lines in order, excluding
    /// the greeting, 250 separators and framing CRLF. Do not trim arguments.
    Ehlo {
        transport: Transport,
        extensions: &'a [&'a str],
    },
    /// One STARTTLS, MAIL FROM or AUTH line including CRLF. Report every
    /// unread byte after STARTTLS, even an incomplete following command.
    Command {
        transport: Transport,
        wire: &'a [u8],
        buffered_bytes: usize,
    },
    /// Only after 220 and a completed, policy-verified TLS handshake on
    /// this socket. On failure submit Live::aborted instead.
    VerifiedTls,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    InvalidBinding,
    InvalidClock,
    InvalidPolicy,
    EhloRequired,
    TlsRequired,
    AuthUnavailable,
    StripDetected,
    Aborted,
}

#[derive(Clone, Copy)]
enum Phase {
    AwaitEhlo(Transport),
    Plain { starttls: bool },
    Upgrading,
    Secure { auth: u8 },
    Closed(Error),
}

pub struct StartTlsStripDetectGuard {
    binding: Binding,
    phase: Phase,
    last_now: i64,
}

impl StartTlsStripDetectGuard {
    pub fn new(binding: Binding) -> Result<Self, Error> {
        if binding.tenant_id <= 0 || binding.conn_id == 0 || binding.generation == Generation(0) {
            return Err(Error::InvalidBinding);
        }
        Ok(Self {
            binding,
            phase: Phase::AwaitEhlo(Transport::Plaintext),
            last_now: 0,
        })
    }

    /// Process notifications even without a command, clock or usable policy.
    /// The first terminal reason wins. A simultaneous strip explains an abort.
    pub fn observe(&mut self, live: Live) -> Result<(), Error> {
        if live.binding != self.binding {
            return Err(Error::InvalidBinding);
        }
        if let Phase::Closed(error) = self.phase {
            return Err(error);
        }
        if live.strip_detected {
            return self.close(Error::StripDetected);
        }
        if live.aborted {
            return self.close(Error::Aborted);
        }
        Ok(())
    }

    fn close(&mut self, reason: Error) -> Result<(), Error> {
        self.phase = Phase::Closed(reason);
        Err(reason)
    }

    /// Admit before dispatch. Unix seconds may repeat. Only terminal evidence
    /// can change state on a failed clock or policy check.
    pub fn apply(
        &mut self,
        live: Live,
        policy: Policy,
        event: Event<'_>,
        now: i64,
    ) -> Result<(), Error> {
        self.observe(live)?;
        // Project on a copy under hard input bounds. Losing an offer or
        // crossing the STARTTLS barrier must survive even a stale timestamp.
        let extension_count = match &event {
            Event::Ehlo { extensions, .. } => extensions.len(),
            _ => 0,
        };
        let next = self.phase.transition(policy.require_tls, event);
        if let Err(reason @ (Error::StripDetected | Error::Aborted)) = next {
            return self.close(reason);
        }
        if now < 0 || now < self.last_now || now == i64::MAX {
            return Err(Error::InvalidClock);
        }
        if !(1..=MAX_EXTENSIONS).contains(&policy.max_extensions) {
            return Err(Error::InvalidPolicy);
        }
        if extension_count > policy.max_extensions {
            return self.close(Error::Aborted);
        }
        self.last_now = now;
        self.phase = next?;
        Ok(())
    }
}

impl Phase {
    fn transition(self, require_tls: bool, event: Event<'_>) -> Result<Self, Error> {
        let transport = match self {
            Self::Upgrading => {
                // RFC 3207 §4.2: destroy the entire pre-TLS capability set.
                return match event {
                    Event::VerifiedTls => Ok(Self::AwaitEhlo(Transport::Tls)),
                    _ => Err(Error::Aborted),
                };
            }
            Self::AwaitEhlo(transport) => transport,
            Self::Plain { .. } => Transport::Plaintext,
            Self::Secure { .. } => Transport::Tls,
            Self::Closed(reason) => return Err(reason),
        };
        match event {
            Event::Ehlo {
                transport: source,
                extensions,
            } if source == transport => {
                let (starttls, auth) = capabilities(extensions)?;
                if transport == Transport::Plaintext
                    && !starttls
                    && (require_tls || matches!(self, Self::Plain { starttls: true }))
                {
                    return Err(Error::StripDetected);
                }
                match transport {
                    Transport::Plaintext => Ok(Self::Plain { starttls }),
                    Transport::Tls if starttls => Err(Error::Aborted),
                    Transport::Tls => Ok(Self::Secure { auth }),
                }
            }
            Event::Command {
                transport: source,
                wire,
                buffered_bytes,
            } if source == transport => match (self, command(wire)?) {
                (Self::Plain { starttls: true }, Command::StartTls) if buffered_bytes == 0 => {
                    Ok(Self::Upgrading)
                }
                (_, Command::StartTls) => Err(Error::Aborted),
                (Self::AwaitEhlo(_), _) => Err(Error::EhloRequired),
                (Self::Plain { starttls: false }, Command::Mail) if !require_tls => Ok(self),
                (Self::Plain { .. }, _) => Err(Error::TlsRequired),
                (Self::Secure { .. }, Command::Mail) => Ok(self),
                (Self::Secure { auth }, Command::Auth(mechanism)) => (auth & mechanism != 0)
                    .then_some(self)
                    .ok_or(Error::AuthUnavailable),
                _ => Err(Error::Aborted),
            },
            // Includes stale plaintext after verification and unsolicited TLS.
            _ => Err(Error::Aborted),
        }
    }
}

// Keep only the mechanisms supported by submission. An unknown mechanism
// cannot match, even if the same unknown name occurs on both sides.
fn mechanism_bit(name: &str) -> u8 {
    if name.eq_ignore_ascii_case("PLAIN") {
        1
    } else if name.eq_ignore_ascii_case("LOGIN") {
        2
    } else if name.eq_ignore_ascii_case("XOAUTH2") {
        4
    } else if name.eq_ignore_ascii_case("OAUTHBEARER") {
        8
    } else {
        0
    }
}

fn capabilities(extensions: &[&str]) -> Result<(bool, u8), Error> {
    if extensions.len() > MAX_EXTENSIONS {
        return Err(Error::Aborted);
    }
    let mut starttls = false;
    let mut auth = None;
    for &line in extensions {
        if line.len() > MAX_EXTENSION_BYTES {
            return Err(Error::Aborted);
        }
        let mut words = line.split(' ');
        let name = words.next().ok_or(Error::Aborted)?;
        if !name.starts_with(|c: char| c.is_ascii_alphanumeric())
            || !name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
            || words
                .clone()
                .any(|word| word.is_empty() || !word.bytes().all(|b| b.is_ascii_graphic()))
        {
            return Err(Error::Aborted);
        }
        if name.eq_ignore_ascii_case("STARTTLS") {
            if starttls || line != name {
                return Err(Error::Aborted);
            }
            starttls = true;
        } else if name.eq_ignore_ascii_case("AUTH") {
            if auth.is_some() || line == name {
                return Err(Error::Aborted);
            }
            auth = Some(words.fold(0, |bits, word| bits | mechanism_bit(word)));
        }
    }
    Ok((starttls, auth.unwrap_or_default()))
}

enum Command {
    StartTls,
    Mail,
    Auth(u8),
}

fn command(wire: &[u8]) -> Result<Command, Error> {
    if wire.len() > MAX_WIRE_LINE {
        return Err(Error::Aborted);
    }
    let line = wire.strip_suffix(b"\r\n").ok_or(Error::Aborted)?;
    let line = std::str::from_utf8(line).map_err(|_| Error::Aborted)?;
    if line.eq_ignore_ascii_case("STARTTLS") {
        return Ok(Command::StartTls);
    }
    let (verb, args) = line.split_once(' ').ok_or(Error::Aborted)?;
    if args.is_empty() || args.starts_with(' ') || args.chars().any(forbidden) {
        return Err(Error::Aborted);
    }
    if verb.eq_ignore_ascii_case("AUTH") && args.is_ascii() {
        let mechanism = args.split_once(' ').map_or(args, |(name, _)| name);
        return Ok(Command::Auth(mechanism_bit(mechanism)));
    }
    if verb.eq_ignore_ascii_case("MAIL")
        && args
            .split_once(':')
            .is_some_and(|(key, path)| key.eq_ignore_ascii_case("FROM") && !path.is_empty())
    {
        return Ok(Command::Mail);
    }
    Err(Error::Aborted)
}

fn forbidden(c: char) -> bool {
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
}

#[cfg(test)]
mod tests {
    use super::*;
    use Transport::{Plaintext, Tls};

    type Guard = StartTlsStripDetectGuard;
    const BINDING: Binding = Binding {
        tenant_id: 3,
        conn_id: 17,
        generation: Generation(2),
    };
    const LIVE: Live = Live {
        binding: BINDING,
        strip_detected: false,
        aborted: false,
    };
    const REQUIRED: Policy = Policy {
        require_tls: true,
        max_extensions: MAX_EXTENSIONS,
    };
    const OPTIONAL: Policy = Policy {
        require_tls: false,
        ..REQUIRED
    };
    const INVALID: Policy = Policy {
        max_extensions: 0,
        ..REQUIRED
    };
    const OFFER: Event<'_> = Event::Ehlo {
        transport: Plaintext,
        extensions: &["SIZE 123", "AUTH LOGIN", "sTaRtTlS"],
    };
    const ABSENT: Event<'_> = Event::Ehlo {
        transport: Plaintext,
        extensions: &["XSTARTTLS", "STARTTLS2", "X STARTTLS"],
    };
    const START: &[u8] = b"StArTtLs\r\n";
    const AUTH: &[u8] = b"aUtH LOGIN\r\n";
    const MAIL: &[u8] = b"mAiL fRoM:<>\r\n";

    fn line(transport: Transport, wire: &[u8]) -> Event<'_> {
        Event::Command {
            transport,
            wire,
            buffered_bytes: 0,
        }
    }

    fn upgrading() -> Result<Guard, Error> {
        let mut guard = Guard::new(BINDING)?;
        guard.apply(LIVE, REQUIRED, OFFER, 0)?;
        guard.apply(LIVE, REQUIRED, line(Plaintext, START), 1)?;
        Ok(guard)
    }

    fn closed(guard: &mut Guard, reason: Error) {
        assert_eq!(guard.observe(LIVE), Err(reason));
        assert_eq!(guard.apply(LIVE, INVALID, OFFER, -1), Err(reason));
        assert_eq!(
            guard.apply(LIVE, OPTIONAL, Event::VerifiedTls, 4),
            Err(reason)
        );
        assert_eq!(guard.apply(LIVE, OPTIONAL, line(Tls, MAIL), 5), Err(reason));
    }

    #[test]
    fn binding_precedes_both_latch_access_and_clock() -> Result<(), Error> {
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
            assert_eq!(Guard::new(binding).err(), Some(Error::InvalidBinding));
        }
        let mut guard = Guard::new(BINDING)?;
        for binding in [
            Binding {
                tenant_id: 4,
                ..BINDING
            },
            Binding {
                conn_id: 18,
                ..BINDING
            },
            Binding {
                generation: Generation(0),
                ..BINDING
            },
            Binding {
                generation: Generation(3),
                ..BINDING
            },
        ] {
            let foreign = Live {
                binding,
                strip_detected: true,
                aborted: true,
            };
            assert_eq!(
                guard.apply(foreign, INVALID, ABSENT, -1),
                Err(Error::InvalidBinding)
            );
            guard.observe(LIVE)?;
            let mut ended = upgrading()?;
            assert_eq!(
                ended.observe(Live {
                    aborted: true,
                    ..LIVE
                }),
                Err(Error::Aborted)
            );
            assert_eq!(ended.observe(foreign), Err(Error::InvalidBinding));
            closed(&mut ended, Error::Aborted);
        }
        guard.apply(LIVE, REQUIRED, OFFER, 0)
    }

    #[test]
    fn independent_terminal_evidence_needs_no_valid_policy_or_time() -> Result<(), Error> {
        for (strip_detected, aborted, reason) in [
            (false, true, Error::Aborted),
            (true, false, Error::StripDetected),
            (true, true, Error::StripDetected),
        ] {
            let live = Live {
                strip_detected,
                aborted,
                ..LIVE
            };
            let mut guard = upgrading()?;
            assert_eq!(guard.observe(live), Err(reason));
            closed(&mut guard, reason);
            for now in [-1, 0, i64::MAX] {
                let mut guard = upgrading()?;
                assert_eq!(
                    guard.apply(live, INVALID, Event::VerifiedTls, now),
                    Err(reason)
                );
                closed(&mut guard, reason);
            }
        }
        Ok(())
    }

    #[test]
    fn missing_required_or_disappearing_offer_is_terminal() -> Result<(), Error> {
        let mut guard = Guard::new(BINDING)?;
        assert_eq!(
            guard.apply(LIVE, REQUIRED, ABSENT, 0),
            Err(Error::StripDetected)
        );
        closed(&mut guard, Error::StripDetected);

        let mut guard = Guard::new(BINDING)?;
        guard.apply(LIVE, OPTIONAL, OFFER, 1)?;
        let invalid = Policy {
            require_tls: false,
            ..INVALID
        };
        assert_eq!(
            guard.apply(LIVE, invalid, ABSENT, 0),
            Err(Error::StripDetected)
        );
        closed(&mut guard, Error::StripDetected);
        Ok(())
    }

    #[test]
    fn plaintext_mail_only_without_a_requirement_or_offer_and_never_auth() -> Result<(), Error> {
        let mut guard = Guard::new(BINDING)?;
        guard.apply(LIVE, OPTIONAL, ABSENT, 0)?;
        guard.apply(LIVE, OPTIONAL, line(Plaintext, MAIL), 0)?;
        assert_eq!(
            guard.apply(LIVE, OPTIONAL, line(Plaintext, AUTH), 0),
            Err(Error::TlsRequired)
        );
        assert_eq!(
            guard.apply(LIVE, REQUIRED, line(Plaintext, MAIL), 0),
            Err(Error::TlsRequired)
        );
        guard.apply(LIVE, REQUIRED, OFFER, 1)?;
        for policy in [REQUIRED, OPTIONAL] {
            for wire in [MAIL, AUTH] {
                assert_eq!(
                    guard.apply(LIVE, policy, line(Plaintext, wire), 1),
                    Err(Error::TlsRequired)
                );
            }
        }
        Ok(())
    }

    #[test]
    fn verification_discards_greeting_and_auth_capability() -> Result<(), Error> {
        let mut guard = upgrading()?;
        guard.apply(LIVE, REQUIRED, Event::VerifiedTls, 2)?;
        for wire in [MAIL, AUTH] {
            assert_eq!(
                guard.apply(LIVE, REQUIRED, line(Tls, wire), 2),
                Err(Error::EhloRequired)
            );
        }
        guard.apply(
            LIVE,
            REQUIRED,
            Event::Ehlo {
                transport: Tls,
                extensions: &[],
            },
            2,
        )?;
        guard.apply(LIVE, REQUIRED, line(Tls, MAIL), 2)?;
        assert_eq!(
            guard.apply(LIVE, REQUIRED, line(Tls, AUTH), 2),
            Err(Error::AuthUnavailable)
        );
        guard.apply(
            LIVE,
            REQUIRED,
            Event::Ehlo {
                transport: Tls,
                extensions: &["aUtH LOGIN"],
            },
            3,
        )?;
        guard.apply(LIVE, REQUIRED, line(Tls, AUTH), 3)?;
        assert_eq!(
            guard.apply(LIVE, REQUIRED, line(Tls, START), 3),
            Err(Error::Aborted)
        );
        closed(&mut guard, Error::Aborted);
        Ok(())
    }

    #[test]
    fn only_mechanisms_in_the_latest_secure_ehlo_are_eligible() -> Result<(), Error> {
        let mut guard = upgrading()?;
        guard.apply(LIVE, REQUIRED, Event::VerifiedTls, 2)?;
        guard.apply(
            LIVE,
            REQUIRED,
            Event::Ehlo {
                transport: Tls,
                extensions: &["AUTH plain XOAUTH2 OAUTHBEARER X-OTHER"],
            },
            2,
        )?;
        for wire in [AUTH, b"AUTH X-OTHER\r\n", b"AUTH PLAIN2\r\n"] {
            assert_eq!(
                guard.apply(LIVE, REQUIRED, line(Tls, wire), 2),
                Err(Error::AuthUnavailable)
            );
        }
        for wire in [
            &b"AUTH PLAIN\r\n"[..],
            b"AUTH xoauth2\r\n",
            b"AUTH oauthbearer\r\n",
        ] {
            guard.apply(LIVE, REQUIRED, line(Tls, wire), 2)?;
        }
        guard.apply(
            LIVE,
            REQUIRED,
            Event::Ehlo {
                transport: Tls,
                extensions: &["AUTH LOGIN"],
            },
            3,
        )?;
        assert_eq!(
            guard.apply(LIVE, REQUIRED, line(Tls, b"AUTH PLAIN\r\n"), 3),
            Err(Error::AuthUnavailable)
        );
        Ok(())
    }

    #[test]
    fn starttls_is_a_barrier_even_for_partial_input_or_stale_events() -> Result<(), Error> {
        for event in [
            line(Plaintext, b"STARTTLS\r\nNOOP\r\n"),
            line(Plaintext, b"STARTTLS\r\nM"),
            line(Plaintext, b"STARTTLS extra\r\n"),
            line(Plaintext, b"STARTTLS\n"),
            Event::Command {
                transport: Plaintext,
                wire: START,
                buffered_bytes: 1,
            },
            Event::Command {
                transport: Plaintext,
                wire: START,
                buffered_bytes: usize::MAX,
            },
        ] {
            let mut guard = Guard::new(BINDING)?;
            guard.apply(LIVE, REQUIRED, OFFER, 1)?;
            assert_eq!(guard.apply(LIVE, INVALID, event, -1), Err(Error::Aborted));
            closed(&mut guard, Error::Aborted);
        }
        for event in [
            OFFER,
            line(Plaintext, b"NOOP\r\n"),
            line(Plaintext, AUTH),
            line(Tls, MAIL),
        ] {
            let mut guard = upgrading()?;
            assert_eq!(
                guard.apply(LIVE, INVALID, event, i64::MAX),
                Err(Error::Aborted)
            );
            closed(&mut guard, Error::Aborted);
        }
        Ok(())
    }

    #[test]
    fn cannot_skip_verification_replay_plaintext_or_renegotiate() -> Result<(), Error> {
        for event in [Event::VerifiedTls, line(Tls, AUTH), line(Plaintext, START)] {
            let mut guard = Guard::new(BINDING)?;
            guard.apply(LIVE, OPTIONAL, ABSENT, 0)?;
            assert_eq!(guard.apply(LIVE, OPTIONAL, event, 1), Err(Error::Aborted));
            closed(&mut guard, Error::Aborted);
        }
        for event in [
            OFFER,
            line(Plaintext, MAIL),
            Event::VerifiedTls,
            Event::Ehlo {
                transport: Tls,
                extensions: &["STARTTLS"],
            },
        ] {
            let mut guard = upgrading()?;
            guard.apply(LIVE, REQUIRED, Event::VerifiedTls, 2)?;
            assert_eq!(guard.apply(LIVE, REQUIRED, event, 2), Err(Error::Aborted));
            closed(&mut guard, Error::Aborted);
        }
        Ok(())
    }

    #[test]
    fn invalid_clock_and_policy_cannot_advance_or_grant() -> Result<(), Error> {
        let mut guard = Guard::new(BINDING)?;
        for max_extensions in [0, MAX_EXTENSIONS + 1, usize::MAX] {
            let invalid = Policy {
                max_extensions,
                ..REQUIRED
            };
            assert_eq!(
                guard.apply(LIVE, invalid, OFFER, 99),
                Err(Error::InvalidPolicy)
            );
        }
        assert_eq!(
            guard.apply(LIVE, OPTIONAL, line(Plaintext, MAIL), 0),
            Err(Error::EhloRequired)
        );
        guard.apply(LIVE, REQUIRED, OFFER, 2)?;
        for now in [-1, 1, i64::MAX] {
            assert_eq!(
                guard.apply(LIVE, REQUIRED, line(Plaintext, START), now),
                Err(Error::InvalidClock)
            );
        }
        guard.apply(LIVE, REQUIRED, line(Plaintext, START), 2)?;
        assert_eq!(
            guard.apply(LIVE, INVALID, Event::VerifiedTls, 88),
            Err(Error::InvalidPolicy)
        );
        guard.apply(LIVE, REQUIRED, Event::VerifiedTls, 2)
    }

    #[test]
    fn malformed_and_oversized_extensions_fail_closed() -> Result<(), Error> {
        let overlong = "X".repeat(MAX_EXTENSION_BYTES + 1);
        for extensions in [
            &["STARTTLS", "starttls"][..],
            &["STARTTLS extra"],
            &[" STARTTLS"],
            &["AUTH"],
            &["AUTH LOGIN", "auth plain"],
            &["SIZE 1\r\nSTARTTLS"],
            &[overlong.as_str()],
            &["X"; MAX_EXTENSIONS + 1],
        ] {
            let mut guard = Guard::new(BINDING)?;
            let event = Event::Ehlo {
                transport: Plaintext,
                extensions,
            };
            assert_eq!(guard.apply(LIVE, OPTIONAL, event, 0), Err(Error::Aborted));
            closed(&mut guard, Error::Aborted);
        }
        let mut guard = Guard::new(BINDING)?;
        let small = Policy {
            max_extensions: 2,
            ..REQUIRED
        };
        assert_eq!(guard.apply(LIVE, small, OFFER, 0), Err(Error::Aborted));
        closed(&mut guard, Error::Aborted);
        Ok(())
    }

    #[test]
    fn controls_invisibles_and_unframed_or_oversized_commands_are_rejected() {
        for c in [
            '\0',
            '\t',
            '\u{c}',
            '\r',
            '\n',
            '\u{7f}',
            '\u{85}',
            '\u{9f}',
            '\u{a0}',
            '\u{34f}',
            '\u{61c}',
            '\u{115f}',
            '\u{1160}',
            '\u{200b}',
            '\u{202e}',
            '\u{2066}',
            '\u{3000}',
            '\u{3164}',
            '\u{fe00}',
            '\u{fe0f}',
            '\u{feff}',
            '\u{ffa0}',
            '\u{e0100}',
            '\u{e01ef}',
        ] {
            let line = format!("MAIL FROM:<a{c}b@example.test>\r\n");
            assert_eq!(command(line.as_bytes()).err(), Some(Error::Aborted));
            assert_eq!(
                capabilities(&[&format!("STARTTLS{c}")]),
                Err(Error::Aborted)
            );
        }
        let oversized = format!("AUTH {}\r\n", "A".repeat(MAX_WIRE_LINE));
        for wire in [
            oversized.as_bytes(),
            b"AUTH \xff\r\n",
            b"AUTH LOGIN",
            b"MAIL FROM:<>\n",
        ] {
            assert_eq!(command(wire).err(), Some(Error::Aborted));
        }
    }

    #[test]
    fn diagnostics_are_fixed_and_contain_no_peer_or_command_text() -> Result<(), Error> {
        for wire in [
            &b"MAIL FROM:<private@mx.example.test>\r\n"[..],
            b"MAIL FROM:<private@[192.0.2.1]>\r\n",
            b"AUTH PLAIN private-argument\r\n",
        ] {
            let mut guard = Guard::new(BINDING)?;
            guard.apply(LIVE, REQUIRED, OFFER, 0)?;
            let result = guard.apply(LIVE, REQUIRED, line(Plaintext, wire), 0);
            assert_eq!(format!("{result:?}"), "Err(TlsRequired)");
        }
        Ok(())
    }
}
