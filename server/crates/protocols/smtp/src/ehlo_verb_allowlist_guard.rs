//! Per-connection SMTP command admission. Pass one complete wire line at a time,
//! before dispatch, including CRLF. Check sender/recipient authorization before
//! advancing. SASL challenges and dot-framed DATA belong to their own readers.
//! Discard buffered plaintext at STARTTLS. Abort on external refusal or I/O
//! failure and close on any guard error, since unread bytes may be payload.
#![forbid(unsafe_code)]

use crate::bdat_chunking_guard::State;
use crate::chunking_pipeline_guard::{self as pipeline, ChunkingPipelineGuard, Event};
use std::net::{Ipv4Addr, Ipv6Addr};

/// Same content bound as framing::command, plus CRLF.
pub const MAX_WIRE_LINE: usize = 4096 + 2;
pub const MAX_BURST: usize = pipeline::MAX_QUEUE_DEPTH;

#[derive(Clone, Copy, Debug)]
pub struct Policy {
    /// Require encryption for envelope and transfer commands. AUTH always needs TLS.
    pub require_tls: bool,
    /// Enable only on a listener offering AUTH after EHLO over TLS.
    pub allow_auth: bool,
    /// Inclusive octet limit, including CRLF.
    pub max_wire_line: usize,
    /// Commands in one group, ending when all replies have been written.
    pub max_burst: usize,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Transport {
    Plaintext,
    StartTlsAvailable,
    Tls,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Verb {
    Ehlo,
    Helo,
    StartTls,
    Auth,
    Mail,
    Rcpt,
    Data,
    Bdat,
    Rset,
    Noop,
    Quit,
}

/// Neither diagnostics nor successful admissions carry command arguments.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    InvalidPolicy,
    LineTooLong,
    InvalidLine,
    VerbNotAllowed,
    TlsRequired,
    BadSequence,
    BurstExceeded,
    Transaction(pipeline::Error),
    Closed,
}

#[derive(Clone, Copy, Eq, PartialEq)]
enum Greeting {
    None,
    Helo,
    Ehlo,
}

pub struct EhloVerbAllowlistGuard {
    policy: Policy,
    transport: Transport,
    greeting: Greeting,
    transaction: ChunkingPipelineGuard,
    mail_open: bool,
    burst: usize,
    // A session command can only be the last command in a group.
    barrier: Option<Verb>,
}

impl EhloVerbAllowlistGuard {
    /// Supply the socket's actual transport, including implicit TLS.
    pub fn new(policy: Policy, transport: Transport) -> Result<Self, Error> {
        if !(6..=MAX_WIRE_LINE).contains(&policy.max_wire_line)
            || !(1..=MAX_BURST).contains(&policy.max_burst)
        {
            return Err(Error::InvalidPolicy);
        }
        Ok(Self {
            policy,
            transport,
            greeting: Greeting::None,
            transaction: ChunkingPipelineGuard::new(policy.max_burst)
                .map_err(|_| Error::InvalidPolicy)?,
            mail_open: false,
            burst: 0,
            barrier: None,
        })
    }

    /// Count every command, including RSET, until the entire group drains.
    pub fn admit(&mut self, wire: &[u8]) -> Result<Verb, Error> {
        self.command(wire).inspect_err(|_| self.abort())
    }

    fn command(&mut self, wire: &[u8]) -> Result<Verb, Error> {
        match self.transaction.state() {
            State::Closed => return Err(Error::Closed),
            State::Ready | State::BetweenChunks if self.barrier.is_none() => {}
            _ => return Err(Error::BadSequence),
        }
        if wire.len() > self.policy.max_wire_line {
            return Err(Error::LineTooLong);
        }
        let burst = self
            .burst
            .checked_add(1)
            .filter(|&n| n <= self.policy.max_burst)
            .ok_or(Error::BurstExceeded)?;
        let (verb, args) = parse_line(wire)?;
        if self.transport != Transport::Tls
            && (verb == Verb::Auth
                || (self.policy.require_tls
                    && matches!(verb, Verb::Mail | Verb::Rcpt | Verb::Data | Verb::Bdat)))
        {
            return Err(Error::TlsRequired);
        }
        if self.burst != 0
            && (self.greeting != Greeting::Ehlo
                || matches!(verb, Verb::Ehlo | Verb::Helo | Verb::StartTls | Verb::Auth))
        {
            return Err(Error::BadSequence);
        }
        match verb {
            Verb::Ehlo | Verb::Helo => {
                if !valid_greeting(verb, args) {
                    return Err(Error::InvalidLine);
                }
                self.barrier = Some(verb);
            }
            Verb::Auth | Verb::StartTls => {
                if self.greeting != Greeting::Ehlo || self.mail_open {
                    return Err(Error::BadSequence);
                }
                if (verb == Verb::StartTls && self.transport != Transport::StartTlsAvailable)
                    || (verb == Verb::Auth && !self.policy.allow_auth)
                {
                    return Err(Error::VerbNotAllowed);
                }
                self.barrier = Some(verb);
            }
            Verb::Noop | Verb::Quit => self.barrier = Some(verb),
            Verb::Mail | Verb::Rcpt | Verb::Data | Verb::Bdat | Verb::Rset => {
                if (verb != Verb::Rset && self.greeting == Greeting::None)
                    || (verb == Verb::Bdat && self.greeting != Greeting::Ehlo)
                {
                    return Err(Error::BadSequence);
                }
                if self.greeting == Greeting::Helo
                    && matches!(verb, Verb::Mail | Verb::Rcpt)
                    && !basic_path(args)
                {
                    return Err(Error::InvalidLine);
                }
                let mut input = wire;
                match self
                    .transaction
                    .advance(&mut input)
                    .map_err(Error::Transaction)?
                {
                    Event::Mail(_) => self.mail_open = true,
                    Event::Reset => self.mail_open = false,
                    Event::Rcpt(_) | Event::Data | Event::Bdat { .. } => {}
                    Event::NeedMore | Event::Payload(_) => return Err(Error::BadSequence),
                }
            }
        }
        self.burst = burst;
        Ok(verb)
    }

    /// For a nonempty BDAT only. Feed all unread bytes and stage just the
    /// returned prefix. Leave a pipelined suffix for the next command.
    pub fn consume_bdat<'a>(&mut self, input: &mut &'a [u8]) -> Result<&'a [u8], Error> {
        if !matches!(self.transaction.state(), State::Reading { .. }) {
            self.abort();
            return Err(Error::BadSequence);
        }
        match self
            .transaction
            .advance(input)
            .map_err(Error::Transaction)?
        {
            Event::Payload(bytes) => Ok(bytes),
            _ => {
                self.abort();
                Err(Error::BadSequence)
            }
        }
    }

    pub fn transfer_state(&self) -> State {
        self.transaction.state()
    }

    /// Retire one FIFO reply. For AUTH and DATA this means the final reply,
    /// never a 334 or 354. For STARTTLS use `tls_established` instead.
    pub fn reply_sent(&mut self) -> Result<(), Error> {
        self.retire().inspect_err(|_| self.abort())
    }

    fn retire(&mut self) -> Result<(), Error> {
        if self.transaction.state() == State::Closed {
            return Err(Error::Closed);
        }
        if self.transaction.pending() != 0 {
            self.transaction.reply_sent().map_err(Error::Transaction)?;
            if self.transaction.pending() != 0 || self.barrier.is_some() {
                return Ok(());
            }
            if matches!(self.transaction.state(), State::Data | State::Complete) {
                self.reset_transaction()?;
            }
        } else {
            match self.barrier.take() {
                Some(verb @ (Verb::Ehlo | Verb::Helo)) => {
                    self.reset_transaction()?;
                    self.greeting = if verb == Verb::Ehlo {
                        Greeting::Ehlo
                    } else {
                        Greeting::Helo
                    };
                }
                Some(Verb::Noop | Verb::Auth) => {}
                Some(Verb::Quit) => self.abort(),
                _ => return Err(Error::BadSequence),
            }
        }
        self.burst = 0;
        Ok(())
    }

    /// Call only after 220 and a successful handshake. RFC 3207 requires a
    /// fresh greeting even if the client issued EHLO before STARTTLS.
    pub fn tls_established(&mut self) -> Result<(), Error> {
        if self.barrier != Some(Verb::StartTls) {
            self.abort();
            return Err(Error::BadSequence);
        }
        *self = Self::new(self.policy, Transport::Tls)?;
        Ok(())
    }

    fn reset_transaction(&mut self) -> Result<(), Error> {
        self.transaction =
            ChunkingPipelineGuard::new(self.policy.max_burst).map_err(|_| Error::InvalidPolicy)?;
        self.mail_open = false;
        Ok(())
    }

    pub fn abort(&mut self) {
        self.barrier = None;
        self.transaction.abort();
    }
}

fn parse_line(wire: &[u8]) -> Result<(Verb, &str), Error> {
    let line = wire.strip_suffix(b"\r\n").ok_or(Error::InvalidLine)?;
    let line = std::str::from_utf8(line).map_err(|_| Error::InvalidLine)?;
    if line.is_empty() || line.chars().any(forbidden) {
        return Err(Error::InvalidLine);
    }
    let (token, args) = match line.split_once(' ') {
        Some((_, "")) => return Err(Error::InvalidLine),
        Some((_, args)) if args.starts_with(' ') => return Err(Error::InvalidLine),
        Some(parts) => parts,
        None => (line, ""),
    };
    let verb = [
        ("EHLO", Verb::Ehlo),
        ("HELO", Verb::Helo),
        ("STARTTLS", Verb::StartTls),
        ("AUTH", Verb::Auth),
        ("MAIL", Verb::Mail),
        ("RCPT", Verb::Rcpt),
        ("DATA", Verb::Data),
        ("BDAT", Verb::Bdat),
        ("RSET", Verb::Rset),
        ("NOOP", Verb::Noop),
        ("QUIT", Verb::Quit),
    ]
    .into_iter()
    .find_map(|(name, verb)| token.eq_ignore_ascii_case(name).then_some(verb))
    .ok_or(Error::VerbNotAllowed)?;
    match verb {
        Verb::StartTls | Verb::Data | Verb::Rset | Verb::Quit if !args.is_empty() => {
            Err(Error::InvalidLine)
        }
        Verb::Auth if args.is_empty() || !args.is_ascii() => Err(Error::InvalidLine),
        _ => Ok((verb, args)),
    }
}

fn forbidden(c: char) -> bool {
    c.is_control()
        || matches!(c,
            '\u{00ad}' | '\u{034f}' | '\u{061c}' | '\u{180e}'
                | '\u{200b}'..='\u{200f}' | '\u{2028}'..='\u{202e}'
                | '\u{2060}'..='\u{206f}' | '\u{feff}' | '\u{e0000}'..='\u{e007f}'
        )
}

// HELO offers neither SMTPUTF8 nor envelope parameters. Allow spaces inside
// a bracketed path. The transaction parser still validates FROM/TO and path syntax.
pub(super) fn basic_path(args: &str) -> bool {
    let Some((_, path)) = args.split_once(':') else {
        return false;
    };
    let path = path.trim_start_matches(' ');
    path.is_ascii()
        && match path.strip_prefix('<') {
            Some(rest) => rest
                .split_once('>')
                .is_some_and(|(_, tail)| tail.is_empty()),
            None => !path.contains(' '),
        }
}

fn valid_greeting(verb: Verb, name: &str) -> bool {
    if let Some(ip) = name.strip_prefix('[').and_then(|s| s.strip_suffix(']')) {
        // RFC 5321 §4.1.1.1 permits an address-literal only with EHLO.
        if verb != Verb::Ehlo {
            return false;
        }
        return ip.parse::<Ipv4Addr>().is_ok()
            || ip.split_once(':').is_some_and(|(tag, addr)| {
                tag.eq_ignore_ascii_case("IPv6") && addr.parse::<Ipv6Addr>().is_ok()
            });
    }
    name.len() <= 253
        && name.split('.').all(|label| {
            (1..=63).contains(&label.len())
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
        })
        // reqwest re-exports url::Url. HTTPS uses url::Host parsing, so
        // invalid A-labels and noncanonical IP spellings cannot pass as DNS.
        && reqwest::Url::parse(&format!("https://{name}")).is_ok_and(|url| url.domain().is_some())
}

#[cfg(test)]
mod tests {
    use super::*;

    const POLICY: Policy = Policy {
        require_tls: true,
        allow_auth: true,
        max_wire_line: MAX_WIRE_LINE,
        max_burst: 4,
    };
    const EHLO: &[u8] = b"eHlO mx.example.test\r\n";
    const HELO: &[u8] = b"HELO mx.example.test\r\n";
    const AUTH: &[u8] = b"AuTh PLAIN\r\n";
    const MAIL: &[u8] = b"mAiL FROM:<>\r\n";
    const RCPT: &[u8] = b"RCPT TO:<r@example.test>\r\n";
    const DATA: &[u8] = b"DATA\r\n";
    const LAST: &[u8] = b"BDAT 0 LAST\r\n";
    const STARTTLS: &[u8] = b"STARTTLS\r\n";
    const RESET: &[u8] = b"RSET\r\n";
    type Guard = EhloVerbAllowlistGuard;

    fn greeted(policy: Policy, transport: Transport) -> Result<Guard, Error> {
        let mut guard = Guard::new(policy, transport)?;
        assert_eq!(guard.admit(EHLO)?, Verb::Ehlo);
        guard.reply_sent()?;
        Ok(guard)
    }

    fn ready() -> Result<Guard, Error> {
        greeted(POLICY, Transport::Tls)
    }

    #[test]
    fn validates_limits_before_admission() {
        for max_wire_line in [0, 5, MAX_WIRE_LINE + 1, usize::MAX] {
            let policy = Policy {
                max_wire_line,
                ..POLICY
            };
            assert_eq!(
                Guard::new(policy, Transport::Tls).err(),
                Some(Error::InvalidPolicy)
            );
        }
        for max_burst in [0, MAX_BURST + 1, usize::MAX] {
            let policy = Policy {
                max_burst,
                ..POLICY
            };
            assert_eq!(
                Guard::new(policy, Transport::Tls).err(),
                Some(Error::InvalidPolicy)
            );
        }
    }

    #[test]
    fn pre_tls_policy_applies_to_each_verb_and_auth_always_needs_tls() -> Result<(), Error> {
        for wire in [AUTH, MAIL, RCPT, DATA, LAST] {
            let mut guard = greeted(POLICY, Transport::StartTlsAvailable)?;
            assert_eq!(guard.admit(wire), Err(Error::TlsRequired));
            assert_eq!(guard.admit(RESET), Err(Error::Closed));
        }
        let optional = Policy {
            require_tls: false,
            ..POLICY
        };
        let mut guard = greeted(optional, Transport::Plaintext)?;
        for wire in [MAIL, RCPT, DATA] {
            guard.admit(wire)?;
        }
        for _ in 0..3 {
            guard.reply_sent()?;
        }
        assert_eq!(guard.admit(AUTH), Err(Error::TlsRequired));
        let mut guard = greeted(optional, Transport::Plaintext)?;
        assert_eq!(guard.admit(STARTTLS), Err(Error::VerbNotAllowed));
        Ok(())
    }

    #[test]
    fn handshake_requires_an_offered_upgrade_and_discards_greeting() -> Result<(), Error> {
        let upgrading = || {
            let mut guard = greeted(POLICY, Transport::StartTlsAvailable)?;
            assert_eq!(guard.admit(STARTTLS)?, Verb::StartTls);
            Ok::<_, Error>(guard)
        };
        assert_eq!(ready()?.tls_established(), Err(Error::BadSequence));
        assert_eq!(upgrading()?.reply_sent(), Err(Error::BadSequence));
        assert_eq!(upgrading()?.admit(EHLO), Err(Error::BadSequence));
        for wire in [AUTH, MAIL] {
            let mut guard = upgrading()?;
            guard.tls_established()?;
            assert_eq!(guard.admit(wire), Err(Error::BadSequence));
        }
        let mut guard = upgrading()?;
        guard.tls_established()?;
        guard.admit(EHLO)?;
        guard.reply_sent()?;
        assert_eq!(guard.admit(AUTH)?, Verb::Auth);
        guard.reply_sent()?;
        assert_eq!(guard.admit(STARTTLS), Err(Error::VerbNotAllowed));
        let no_auth = Policy {
            allow_auth: false,
            ..POLICY
        };
        assert_eq!(
            greeted(no_auth, Transport::Tls)?.admit(AUTH),
            Err(Error::VerbNotAllowed)
        );
        Ok(())
    }

    #[test]
    fn helo_and_reset_cannot_grant_extensions_or_pipeline_privileges() -> Result<(), Error> {
        for wire in [MAIL, AUTH, STARTTLS] {
            let mut guard = Guard::new(POLICY, Transport::Tls)?;
            guard.admit(RESET)?;
            guard.reply_sent()?;
            assert_eq!(guard.admit(wire), Err(Error::BadSequence));
        }
        for wire in [AUTH, STARTTLS, LAST] {
            let mut guard = ready()?;
            assert_eq!(guard.admit(HELO)?, Verb::Helo);
            guard.reply_sent()?;
            assert_eq!(guard.admit(wire), Err(Error::BadSequence));
        }
        let mut guard = ready()?;
        guard.admit(HELO)?;
        guard.reply_sent()?;
        guard.admit(MAIL)?;
        assert_eq!(guard.admit(RCPT), Err(Error::BadSequence));
        Ok(())
    }

    #[test]
    fn helo_allows_serial_mail_without_esmtp_parameters() -> Result<(), Error> {
        let mut guard = Guard::new(POLICY, Transport::Tls)?;
        for wire in [HELO, MAIL, RCPT, DATA, MAIL] {
            guard.admit(wire)?;
            guard.reply_sent()?;
        }
        assert_eq!(
            guard.admit(b"RCPT TO:<r@example.test> NOTIFY=NEVER\r\n"),
            Err(Error::InvalidLine)
        );
        let mut guard = Guard::new(POLICY, Transport::Tls)?;
        guard.admit(HELO)?;
        guard.reply_sent()?;
        assert_eq!(
            guard.admit(b"MAIL FROM:<> SMTPUTF8\r\n"),
            Err(Error::InvalidLine)
        );
        Ok(())
    }

    #[test]
    fn transaction_sequence_and_final_replies_gate_new_mail() -> Result<(), Error> {
        for wire in [RCPT, DATA, LAST] {
            assert!(ready()?.admit(wire).is_err());
        }
        for wire in [MAIL, AUTH, DATA, LAST] {
            let mut guard = ready()?;
            guard.admit(MAIL)?;
            guard.reply_sent()?;
            assert!(guard.admit(wire).is_err());
        }
        let mut guard = ready()?;
        for end in [DATA, LAST] {
            for wire in [MAIL, RCPT, end] {
                guard.admit(wire)?;
            }
            for _ in 0..3 {
                guard.reply_sent()?;
            }
        }
        guard.admit(MAIL)?;
        guard.admit(RCPT)?;
        guard.admit(RESET)?;
        assert!(guard.admit(DATA).is_err());
        Ok(())
    }

    #[test]
    fn bdat_payload_is_never_dispatched_as_commands() -> Result<(), Error> {
        let mut guard = ready()?;
        guard.admit(MAIL)?;
        guard.admit(RCPT)?;
        assert_eq!(guard.admit(b"BDAT 6\r\n")?, Verb::Bdat);
        let mut input = b"QUIT\r\nBDAT 0 LAST\r\n".as_slice();
        assert_eq!(guard.consume_bdat(&mut input)?, b"QUIT\r\n");
        assert_eq!(input, LAST);
        assert_eq!(guard.admit(input)?, Verb::Bdat);
        assert_eq!(guard.transfer_state(), State::Complete);
        assert_eq!(guard.admit(RESET), Err(Error::BadSequence));

        let mut guard = ready()?;
        guard.admit(MAIL)?;
        guard.admit(RCPT)?;
        guard.admit(b"BDAT 1 LAST\r\n")?;
        assert_eq!(guard.admit(RESET), Err(Error::BadSequence));
        Ok(())
    }

    #[test]
    fn burst_ends_only_after_last_reply() -> Result<(), Error> {
        let mut guard = ready()?;
        for wire in [MAIL, RCPT, RESET, MAIL] {
            guard.admit(wire)?;
        }
        for _ in 0..3 {
            guard.reply_sent()?;
        }
        assert_eq!(guard.admit(RCPT), Err(Error::BurstExceeded));
        let mut guard = ready()?;
        for _ in 0..2 {
            for _ in 0..POLICY.max_burst {
                guard.admit(RESET)?;
            }
            for _ in 0..POLICY.max_burst {
                guard.reply_sent()?;
            }
        }
        assert_eq!(guard.reply_sent(), Err(Error::BadSequence));
        assert_eq!(guard.admit(EHLO), Err(Error::Closed));
        Ok(())
    }

    #[test]
    fn barriers_cannot_be_crossed_and_quit_is_terminal() -> Result<(), Error> {
        for wire in [EHLO, HELO, AUTH, b"NOOP\r\n", b"QUIT\r\n"] {
            let mut guard = ready()?;
            guard.admit(wire)?;
            assert_eq!(guard.admit(MAIL), Err(Error::BadSequence));
        }
        for wire in [EHLO, HELO, AUTH, STARTTLS] {
            let mut guard = ready()?;
            guard.admit(RESET)?;
            assert_eq!(guard.admit(wire), Err(Error::BadSequence));
        }
        let mut guard = ready()?;
        guard.admit(RESET)?;
        guard.admit(b"qUiT\r\n")?;
        guard.reply_sent()?;
        guard.reply_sent()?;
        assert_eq!(guard.admit(EHLO), Err(Error::Closed));
        Ok(())
    }

    #[test]
    fn exact_allowlist_and_argument_free_errors() -> Result<(), Error> {
        for token in [
            "vRfY",
            "EXPN",
            "ETRN",
            "DEBUG",
            "TURN",
            "XCLIENT",
            "MAILX",
            "AUTH=PLAIN",
        ] {
            let line = format!("{token} private-argument\r\n");
            assert_eq!(ready()?.admit(line.as_bytes()), Err(Error::VerbNotAllowed));
        }
        for wire in [
            "AUTH private-argument\n",
            "MAIL private-argument\r\n",
            "EHLO /private-argument\r\n",
        ] {
            let error = ready()?.admit(wire.as_bytes()).unwrap_err();
            assert!(!format!("{error:?}").contains("private-argument"));
        }
        Ok(())
    }

    #[test]
    fn reject_ambiguous_framing_and_invisible_text_even_in_arguments() -> Result<(), Error> {
        for wire in [
            b"".as_slice(),
            b"\r\n",
            b"NOOP",
            b"NOOP\n",
            b"NOOP\r",
            b"NOOP\r\r\n",
            b"NOOP\r\nQUIT\r\n",
            b"NOOP\tx\r\n",
            b" NOOP\r\n",
            b"NOOP \xff\r\n",
            b"EHLO  test\r\n",
            b"AUTH\r\n",
            b"DATA x\r\n",
            b"RSET x\r\n",
            b"QUIT \r\n",
            b"STARTTLS x\r\n",
        ] {
            assert!(ready()?.admit(wire).is_err());
        }
        for c in [
            '\0',
            '\r',
            '\n',
            '\t',
            '\u{7f}',
            '\u{85}',
            '\u{ad}',
            '\u{34f}',
            '\u{61c}',
            '\u{180e}',
            '\u{200b}',
            '\u{200f}',
            '\u{2028}',
            '\u{2029}',
            '\u{202e}',
            '\u{2066}',
            '\u{2069}',
            '\u{feff}',
            '\u{e0001}',
            '\u{e007f}',
        ] {
            let wire = format!("NOOP a{c}b\r\n");
            assert_eq!(ready()?.admit(wire.as_bytes()), Err(Error::InvalidLine));
        }
        Ok(())
    }

    #[test]
    fn greetings_reject_disguised_hosts_and_accept_domains() -> Result<(), Error> {
        for name in [
            "0x7f000001",
            "xn--a.test",
            "a..test",
            "a@test",
            "a/b",
            "a b",
            "[::1]",
        ] {
            for verb in ["EHLO", "HELO"] {
                let wire = format!("{verb} {name}\r\n");
                assert_eq!(ready()?.admit(wire.as_bytes()), Err(Error::InvalidLine));
            }
        }
        for (verb, expected) in [("EHLO", Verb::Ehlo), ("HELO", Verb::Helo)] {
            let wire = format!("{verb} xn--bcher-kva.test\r\n");
            assert_eq!(ready()?.admit(wire.as_bytes())?, expected);
        }
        Ok(())
    }

    #[test]
    fn only_ehlo_accepts_address_literals() -> Result<(), Error> {
        for name in ["[192.0.2.1]", "[IPv6:2001:db8::1]"] {
            let wire = format!("EHLO {name}\r\n");
            assert_eq!(ready()?.admit(wire.as_bytes())?, Verb::Ehlo);
            let mut guard = ready()?;
            let wire = format!("hElO {name}\r\n");
            assert_eq!(guard.admit(wire.as_bytes()), Err(Error::InvalidLine));
            assert_eq!(guard.admit(EHLO), Err(Error::Closed));
        }
        Ok(())
    }

    #[test]
    fn wire_limit_counts_octets_and_crlf() -> Result<(), Error> {
        let policy = Policy {
            max_wire_line: 9,
            ..POLICY
        };
        let mut guard = Guard::new(policy, Transport::Tls)?;
        assert_eq!(guard.admit("NOOP é\r\n".as_bytes())?, Verb::Noop);
        guard.reply_sent()?;
        assert_eq!(
            guard.admit("NOOP éa\r\n".as_bytes()),
            Err(Error::LineTooLong)
        );
        let wire = format!("NOOP {}\r\n", "a".repeat(MAX_WIRE_LINE - 7));
        assert_eq!(ready()?.admit(wire.as_bytes())?, Verb::Noop);
        assert_eq!(
            ready()?.admit(&[b'x'; MAX_WIRE_LINE + 1]),
            Err(Error::LineTooLong)
        );
        Ok(())
    }
}
