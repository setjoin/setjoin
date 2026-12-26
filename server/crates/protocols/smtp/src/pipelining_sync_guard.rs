//! Per-connection RFC 2920 command groups. Only MAIL and RCPT may have a
//! successor before replies drain. Local policy also ends the group on RSET
//! and on every BDAT, including non-LAST chunks.
//!
//! Admit complete wire lines in receive order before retiring replies. Never
//! normalize line endings or defer a buffered command across a sync point.
//! SASL continuations and DATA after 354 have their own readers. Discard any
//! buffered plaintext at STARTTLS. Abort on EOF, external refusal or I/O error,
//! and close on every guard error without retrying any suffix.
#![forbid(unsafe_code)]

pub use crate::bdat_chunking_guard::State;
use crate::chunking_pipeline_guard::Error as PipelineError;
use crate::ehlo_verb_allowlist_guard::{self as session, EhloVerbAllowlistGuard};
pub use session::{Policy, Transport, Verb};

/// Local ceiling on command octets per group, including each CRLF.
pub const MAX_GROUP_BYTES: usize = 64 * 1024;

/// Protocol errors carry only the SMTP guard's fixed reason codes.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    Protocol(session::Error),
    GroupTooLarge,
    SyncRequired,
}

impl From<session::Error> for Error {
    fn from(error: session::Error) -> Self {
        Self::Protocol(error)
    }
}

#[derive(Default)]
struct Group {
    pending: usize,
    bytes: usize,
    sealed: bool,
}

pub struct PipeliningSyncGuard {
    session: EhloVerbAllowlistGuard,
    max_group_bytes: usize,
    group: Group,
}

impl PipeliningSyncGuard {
    /// Use the socket's actual transport. Policy::max_burst limits the total
    /// command count, including the command that ends the group.
    pub fn new(
        policy: Policy,
        transport: Transport,
        max_group_bytes: usize,
    ) -> Result<Self, Error> {
        // Six octets is the shortest supported command with CRLF.
        if !(6..=MAX_GROUP_BYTES).contains(&max_group_bytes) {
            return Err(session::Error::InvalidPolicy.into());
        }
        Ok(Self {
            session: EhloVerbAllowlistGuard::new(policy, transport)?,
            max_group_bytes,
            group: Group::default(),
        })
    }

    /// Admit exactly one unmodified command including CRLF. The session
    /// guard owns strict framing, EHLO negotiation, TLS and envelope order.
    pub fn admit(&mut self, wire: &[u8]) -> Result<Verb, Error> {
        self.command(wire).inspect_err(|_| self.abort())
    }

    fn command(&mut self, wire: &[u8]) -> Result<Verb, Error> {
        self.ensure_open()?;
        if self.group.sealed {
            return Err(Error::SyncRequired);
        }
        let bytes = self
            .group
            .bytes
            .checked_add(wire.len())
            .filter(|&n| n <= self.max_group_bytes)
            .ok_or(Error::GroupTooLarge)?;
        let pending = self
            .group
            .pending
            .checked_add(1)
            .ok_or(session::Error::BurstExceeded)?;
        let verb = self.session.admit(wire)?;
        self.group = Group {
            pending,
            bytes,
            sealed: !matches!(verb, Verb::Mail | Verb::Rcpt),
        };
        Ok(verb)
    }

    pub fn transfer_state(&self) -> State {
        self.session.transfer_state()
    }

    fn ensure_open(&self) -> Result<(), Error> {
        if self.transfer_state() == State::Closed {
            return Err(session::Error::Closed.into());
        }
        Ok(())
    }

    /// Pass all unread octets while reading BDAT. Stage them only on success.
    /// Payload has its own cumulative message bound. Even a partial command
    /// after the declared payload crosses the BDAT sync point.
    pub fn consume_bdat(&mut self, mut input: &[u8]) -> Result<(), Error> {
        self.ensure_open()?;
        if matches!(self.transfer_state(), State::Reading { remaining, .. } if input.len() > remaining)
        {
            self.abort();
            return Err(session::Error::Transaction(PipelineError::TrailingInput).into());
        }
        self.session
            .consume_bdat(&mut input)
            .inspect_err(|_| self.abort())?;
        Ok(())
    }

    /// Retire one final reply in FIFO order. Neither 334 nor 354 is final.
    /// Partial drains release no command or byte budget.
    pub fn reply_sent(&mut self) -> Result<(), Error> {
        self.retire().inspect_err(|_| self.abort())
    }

    fn retire(&mut self) -> Result<(), Error> {
        self.ensure_open()?;
        let pending = self
            .group
            .pending
            .checked_sub(1)
            .ok_or(session::Error::BadSequence)?;
        self.session.reply_sent()?;
        if pending == 0 {
            self.group = Group::default();
        } else {
            self.group.pending = pending;
        }
        Ok(())
    }

    /// Instead of reply_sent for STARTTLS, after 220 and a successful
    /// handshake. A new EHLO is required before AUTH or pipelining.
    pub fn tls_established(&mut self) -> Result<(), Error> {
        self.ensure_open()?;
        self.session
            .tls_established()
            .inspect_err(|_| self.abort())?;
        self.group = Group::default();
        Ok(())
    }

    pub fn abort(&mut self) {
        self.session.abort();
        self.group = Group::default();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use session::Error as Protocol;

    const POLICY: Policy = Policy {
        allow_auth: true,
        require_tls: false,
        max_wire_line: session::MAX_WIRE_LINE,
        max_burst: 4,
    };
    const EHLO: &[u8] = b"eHlO mx.example.test\r\n";
    const MAIL: &[u8] = b"MAIL FROM:<>\r\n";
    const RCPT: &[u8] = b"rCpT TO:<r@example.test>\r\n";
    const DATA: &[u8] = b"DaTa\r\n";
    const RESET: &[u8] = b"rSeT\r\n";
    const AUTH: &[u8] = b"aUtH PLAIN\r\n";
    const UPGRADE: &[u8] = b"StArTtLs\r\n";
    const LAST: &[u8] = b"BDAT 0 LAST\r\n";
    type Guard = PipeliningSyncGuard;

    fn greeted(transport: Transport, bytes: usize) -> Result<Guard, Error> {
        let mut guard = Guard::new(POLICY, transport, bytes)?;
        assert_eq!(guard.admit(EHLO)?, Verb::Ehlo);
        guard.reply_sent()?;
        Ok(guard)
    }

    fn envelope() -> Result<Guard, Error> {
        let mut guard = greeted(Transport::Tls, MAX_GROUP_BYTES)?;
        assert_eq!(guard.admit(MAIL)?, Verb::Mail);
        assert_eq!(guard.admit(RCPT)?, Verb::Rcpt);
        Ok(guard)
    }

    fn closed(guard: &mut Guard) {
        assert_eq!(guard.transfer_state(), State::Closed);
        assert_eq!(guard.admit(RESET), Err(Protocol::Closed.into()));
        assert_eq!(guard.reply_sent(), Err(Protocol::Closed.into()));
        assert_eq!(guard.tls_established(), Err(Protocol::Closed.into()));
    }

    #[test]
    fn only_mail_and_rcpt_can_have_successors() -> Result<(), Error> {
        for end in [DATA, LAST, RESET, b"NOOP\r\n", b"QUIT\r\n"] {
            let mut guard = envelope()?;
            guard.admit(RCPT)?;
            guard.admit(end)?;
            for _ in 0..3 {
                guard.reply_sent()?;
            }
            assert_eq!(guard.admit(MAIL), Err(Error::SyncRequired));
            closed(&mut guard);
        }
        for end in [DATA, LAST, RESET] {
            let mut guard = envelope()?;
            guard.admit(end)?;
            for _ in 0..3 {
                guard.reply_sent()?;
            }
            assert_eq!(guard.admit(MAIL)?, Verb::Mail);
        }
        let mut guard = envelope()?;
        guard.admit(b"QUIT\r\n")?;
        for _ in 0..3 {
            guard.reply_sent()?;
        }
        closed(&mut guard);
        Ok(())
    }

    #[test]
    fn greeting_and_authentication_require_exclusive_groups() -> Result<(), Error> {
        for command in [EHLO, b"HELO mx.example.test\r\n", AUTH, UPGRADE] {
            let transport = if command == UPGRADE {
                Transport::StartTlsAvailable
            } else {
                Transport::Tls
            };
            let mut guard = greeted(transport, MAX_GROUP_BYTES)?;
            guard.admit(MAIL)?;
            assert_eq!(guard.admit(command), Err(Protocol::BadSequence.into()));
            closed(&mut guard);

            let mut guard = greeted(transport, MAX_GROUP_BYTES)?;
            guard.admit(command)?;
            assert_eq!(guard.admit(MAIL), Err(Error::SyncRequired));
            closed(&mut guard);
        }
        let mut guard = Guard::new(POLICY, Transport::Tls, MAX_GROUP_BYTES)?;
        guard.admit(b"HELO mx.example.test\r\n")?;
        guard.reply_sent()?;
        guard.admit(MAIL)?;
        assert_eq!(guard.admit(RCPT), Err(Protocol::BadSequence.into()));
        Ok(())
    }

    #[test]
    fn starttls_never_grants_auth_by_itself() -> Result<(), Error> {
        for transport in [Transport::Plaintext, Transport::StartTlsAvailable] {
            let mut guard = greeted(transport, MAX_GROUP_BYTES)?;
            let result = guard.admit(b"aUtH PLAIN private-argument\r\n");
            assert_eq!(result, Err(Protocol::TlsRequired.into()));
            assert!(!format!("{result:?}").contains("private-argument"));
            closed(&mut guard);
        }
        let upgrading = || {
            let mut guard = greeted(Transport::StartTlsAvailable, EHLO.len())?;
            assert_eq!(guard.admit(UPGRADE)?, Verb::StartTls);
            Ok::<_, Error>(guard)
        };
        let mut guard = upgrading()?;
        assert_eq!(guard.reply_sent(), Err(Protocol::BadSequence.into()));
        closed(&mut guard);

        let mut guard = upgrading()?;
        guard.tls_established()?;
        assert_eq!(guard.admit(AUTH), Err(Protocol::BadSequence.into()));
        let mut guard = upgrading()?;
        guard.tls_established()?;
        guard.admit(EHLO)?;
        guard.reply_sent()?;
        assert_eq!(guard.admit(AUTH)?, Verb::Auth);
        guard.reply_sent()?;
        assert_eq!(guard.admit(UPGRADE), Err(Protocol::VerbNotAllowed.into()));
        Ok(())
    }

    #[test]
    fn rejects_bare_cr_or_lf_at_every_position_and_never_replays_a_suffix() -> Result<(), Error> {
        for line in [MAIL, AUTH, b"NOOP argument\r\n"] {
            for offset in 0..=line.len() {
                for &byte in b"\r\n" {
                    let mut wire = line.to_vec();
                    wire.insert(offset, byte);
                    let mut guard = greeted(Transport::Tls, MAX_GROUP_BYTES)?;
                    assert_eq!(guard.admit(&wire), Err(Protocol::InvalidLine.into()));
                    closed(&mut guard);
                }
            }
        }
        for wire in [
            b"NOOP\n".as_slice(),
            b"NOOP\r",
            b"NOOP\r\nAUTH PLAIN\r\n",
            b"NOOP x\nRSET\r\n",
            b"NOOP x\rRSET\r\n",
            b"NOOP \xff\r\n",
            b"AUTH\tPLAIN\r\n",
            "NOOP x\u{2028}RSET\r\n".as_bytes(),
            "NOOP x\u{e0001}\r\n".as_bytes(),
        ] {
            let mut guard = greeted(Transport::Tls, MAX_GROUP_BYTES)?;
            assert_eq!(guard.admit(wire), Err(Protocol::InvalidLine.into()));
            closed(&mut guard);
        }
        Ok(())
    }

    #[test]
    fn bdat_payload_is_opaque_and_each_chunk_ends_a_group() -> Result<(), Error> {
        let mut guard = envelope()?;
        assert_eq!(guard.admit(b"bDaT 6\r\n")?, Verb::Bdat);
        guard.consume_bdat(b"QUIT\r")?;
        guard.consume_bdat(b"\n")?;
        assert_eq!(guard.transfer_state(), State::BetweenChunks);
        assert_eq!(guard.admit(LAST), Err(Error::SyncRequired));
        closed(&mut guard);

        let mut guard = envelope()?;
        guard.admit(b"BDAT 6\r\n")?;
        guard.consume_bdat(b"QUIT\r\n")?;
        for _ in 0..3 {
            guard.reply_sent()?;
        }
        guard.admit(LAST)?;
        guard.reply_sent()?;
        assert_eq!(guard.admit(MAIL)?, Verb::Mail);
        Ok(())
    }

    #[test]
    fn bdat_refuses_short_reads_and_buffered_suffixes() -> Result<(), Error> {
        for chunk in [b"BDAT 1\r\n".as_slice(), b"BDAT 1 LAST\r\n"] {
            let mut guard = envelope()?;
            guard.admit(chunk)?;
            assert_eq!(
                guard.consume_bdat(b"xR"),
                Err(Protocol::Transaction(PipelineError::TrailingInput).into())
            );
            closed(&mut guard);

            let mut guard = envelope()?;
            guard.admit(chunk)?;
            guard.reply_sent()?;
            guard.reply_sent()?;
            assert!(guard.reply_sent().is_err());
            closed(&mut guard);
        }
        Ok(())
    }

    #[test]
    fn command_budget_survives_partial_drains() -> Result<(), Error> {
        let mut guard = envelope()?;
        guard.admit(RCPT)?;
        guard.admit(RCPT)?;
        for _ in 0..3 {
            guard.reply_sent()?;
        }
        assert_eq!(guard.admit(DATA), Err(Protocol::BurstExceeded.into()));
        closed(&mut guard);

        let mut guard = envelope()?;
        guard.admit(RCPT)?;
        guard.admit(RCPT)?;
        for _ in 0..4 {
            guard.reply_sent()?;
        }
        guard.admit(DATA)?;
        guard.reply_sent()?;
        assert_eq!(guard.reply_sent(), Err(Protocol::BadSequence.into()));
        closed(&mut guard);
        Ok(())
    }

    #[test]
    fn byte_budget_includes_crlf_and_counts_octets_until_drained() -> Result<(), Error> {
        let end = "NOOP é\r\n".as_bytes();
        let exact = MAIL.len() + RCPT.len() + end.len();
        let mut guard = greeted(Transport::Tls, exact - 1)?;
        guard.admit(MAIL)?;
        guard.admit(RCPT)?;
        guard.reply_sent()?;
        assert_eq!(guard.admit(end), Err(Error::GroupTooLarge));
        closed(&mut guard);

        let mut guard = greeted(Transport::Tls, exact)?;
        guard.admit(MAIL)?;
        guard.admit(RCPT)?;
        assert_eq!(guard.admit(end)?, Verb::Noop);
        for _ in 0..3 {
            guard.reply_sent()?;
        }
        assert_eq!(guard.admit(DATA)?, Verb::Data);
        Ok(())
    }

    #[test]
    fn invalid_limits_are_rejected_without_clamping() {
        for bytes in [0, 5, MAX_GROUP_BYTES + 1, usize::MAX] {
            assert_eq!(
                Guard::new(POLICY, Transport::Tls, bytes).err(),
                Some(Protocol::InvalidPolicy.into())
            );
        }
        for max_burst in [0, session::MAX_BURST + 1, usize::MAX] {
            let policy = Policy {
                max_burst,
                ..POLICY
            };
            assert_eq!(
                Guard::new(policy, Transport::Tls, MAX_GROUP_BYTES).err(),
                Some(Protocol::InvalidPolicy.into())
            );
        }
    }
}
