//! Inbound RCPT TO only. Share one guard per trusted listener generation.
//! Keep one Session per socket through EHLO, MAIL, RSET and STARTTLS. Dropping
//! a session never refunds IP charges. Process restart loses the window.
//!
//! Serialize guard calls and sample monotonic milliseconds under the lock.
//! Release the lock for directory I/O and delays. Append a recipient only
//! after Pending::finish succeeds. Refuse errors during RCPT and close the
//! socket on must_disconnect(). Never enqueue a rejected recipient for
//! delivery or generate a bounce, even with a null reverse path.
//! Keep relay authorization, SMTP sequencing and DSN options in the listener.
#![forbid(unsafe_code)]

use crate::command_verb_rate_guard::MAX_WINDOW_MS;
use crate::envelope_sender_size_guard::MAX_MAILBOX_BYTES;
use crate::greeting_rate_shield_guard::MAX_DELAY_MS;
use crate::inbound::loop_breaker::LoopBreaker;
use crate::rcpt_limit_window_guard::{MAX_EVENTS, MAX_RECIPIENTS};
pub use crate::smtp_rcpt_tarpit_cap_guard::Lookup;
use setjoin_contracts::ids::Generation;
use std::collections::{HashMap, VecDeque};
use std::net::IpAddr;

#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Binding {
    pub tenant_id: i64,
    pub listener_id: u64,
    pub generation: Generation,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Policy {
    /// Accepted slots per envelope, including duplicate RCPT commands.
    pub max_recipients: usize,
    /// Invalid attempts in (now - window_ms, now], including malformed paths.
    pub max_invalid_per_session: usize,
    pub max_invalid_per_ip: usize,
    pub window_ms: i64,
    pub tarpit_ms: i64,
}

impl Policy {
    fn validate(self) -> Result<(), Rejection> {
        // Even a peer rotating sessions cannot fill the entire event ledger.
        if !(1..=MAX_RECIPIENTS).contains(&self.max_recipients)
            || !(1..MAX_EVENTS).contains(&self.max_invalid_per_ip)
            || !(1..=self.max_invalid_per_ip).contains(&self.max_invalid_per_session)
            || !(1..=MAX_WINDOW_MS).contains(&self.window_ms)
            || !(1..=self.window_ms.min(MAX_DELAY_MS)).contains(&self.tarpit_ms)
        {
            return Err(Rejection::InvalidPolicy);
        }
        Ok(())
    }

    fn tighten(self, live: Self) -> Self {
        Self {
            max_recipients: self.max_recipients.min(live.max_recipients),
            max_invalid_per_session: self
                .max_invalid_per_session
                .min(live.max_invalid_per_session),
            max_invalid_per_ip: self.max_invalid_per_ip.min(live.max_invalid_per_ip),
            window_ms: self.window_ms.max(live.window_ms),
            tarpit_ms: self.tarpit_ms.max(live.tarpit_ms),
        }
    }
}

/// Trusted listener evidence. Aborted and revoked refer to the entire
/// listener generation. For a socket close, simply drop its Session.
#[derive(Clone, Copy)]
pub struct Live {
    pub binding: Binding,
    pub aborted: bool,
    pub revoked: bool,
    /// Current connector authorization for local inbound mail on this socket.
    pub inbound_allowed: bool,
    /// Listener-wide limits. Relaxation requires a new generation.
    pub policy: Policy,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Rejection {
    InvalidBinding,
    InvalidPeer,
    Revoked,
    Aborted,
    Unauthorized,
    InvalidPolicy,
    InvalidTime,
    ClockRegression,
    TooManyRecipients,
    RecipientUnavailable { retry_at_ms: i64 },
    Tarpitted { retry_at_ms: i64 },
    Limit,
    LookupFailed,
    Capacity,
}

impl Rejection {
    /// Use only these fixed replies. For RecipientUnavailable and Tarpitted,
    /// delay the reply and further reads until retry_at_ms.
    pub fn reply(self) -> &'static str {
        match self {
            Self::RecipientUnavailable { .. } => "550 5.7.1 Recipient unavailable\r\n",
            Self::TooManyRecipients => "452 4.5.3 Too many recipients\r\n",
            Self::Tarpitted { .. } | Self::LookupFailed | Self::Capacity => {
                "451 4.3.0 Temporary failure\r\n"
            }
            _ => "421 4.3.2 Service unavailable\r\n",
        }
    }

    pub fn must_disconnect(self) -> bool {
        !matches!(
            self,
            Self::RecipientUnavailable { .. }
                | Self::TooManyRecipients
                | Self::Tarpitted { .. }
                | Self::LookupFailed
                | Self::Capacity
        )
    }
}

/// Exclusive socket state replaces a user-supplied session identifier.
/// No recipient addresses are retained in either history.
pub struct Session {
    binding: Binding,
    peer: IpAddr,
    accepted: usize,
    misses: VecDeque<i64>,
}

impl Session {
    /// Call when discarding the envelope. Preserve delays and both budgets.
    pub fn reset_transaction(&mut self) {
        self.accepted = 0;
    }
}

pub struct SmtpMaxRcptTarpitGuard {
    binding: Binding,
    terminal: Option<Rejection>,
    held_floor: Policy,
    last_now: i64,
    expired_through: i64,
    // Every indexed peer has at least one entry in this bounded FIFO.
    events: VecDeque<(i64, IpAddr)>,
    peers: HashMap<IpAddr, usize>,
}

impl SmtpMaxRcptTarpitGuard {
    pub fn new(binding: Binding, policy: Policy) -> Result<Self, Rejection> {
        if binding.tenant_id <= 0 || binding.listener_id == 0 || binding.generation == Generation(0)
        {
            return Err(Rejection::InvalidBinding);
        }
        policy.validate()?;
        Ok(Self {
            binding,
            terminal: None,
            held_floor: policy,
            last_now: 0,
            expired_through: -1,
            events: VecDeque::new(),
            peers: HashMap::new(),
        })
    }

    /// Supply listener evidence even when the clock and policy are unavailable.
    /// Revocation also supersedes a previously observed abort.
    pub fn observe(&mut self, live: Live) -> Result<(), Rejection> {
        if live.binding != self.binding {
            return Err(Rejection::InvalidBinding);
        }
        if live.revoked {
            self.terminal = Some(Rejection::Revoked);
        } else if live.aborted && self.terminal.is_none() {
            self.terminal = Some(Rejection::Aborted);
        }
        self.terminal.map_or(Ok(()), Err)
    }

    fn authorize(&mut self, live: Live, peer: IpAddr) -> Result<(), Rejection> {
        self.observe(live)?;
        if !live.inbound_allowed {
            return Err(Rejection::Unauthorized);
        }
        if peer.is_unspecified()
            || peer.is_multicast()
            || matches!(peer, IpAddr::V4(ip) if ip.is_broadcast())
        {
            return Err(Rejection::InvalidPeer);
        }
        Ok(())
    }

    /// At the first RCPT, supply the trusted socket peer, never an SMTP argument.
    pub fn open_session(
        &mut self,
        live: Live,
        peer: IpAddr,
        now_ms: i64,
    ) -> Result<Session, Rejection> {
        let mut session = Session {
            binding: live.binding,
            peer: peer.to_canonical(),
            accepted: 0,
            misses: VecDeque::new(),
        };
        self.check(live, &mut session, now_ms)?;
        Ok(session)
    }

    fn expire(&mut self, cutoff: i64) -> Result<(), Rejection> {
        while let Some(&(at, peer)) = self.events.front() {
            if at > cutoff {
                break;
            }
            let count = self.peers.get_mut(&peer).ok_or(Rejection::Capacity)?;
            *count = count.checked_sub(1).ok_or(Rejection::Capacity)?;
            if *count == 0 {
                self.peers.remove(&peer);
            }
            self.events.pop_front();
        }
        Ok(())
    }

    fn check(&mut self, live: Live, session: &mut Session, now_ms: i64) -> Result<i64, Rejection> {
        if session.binding != self.binding {
            return Err(Rejection::InvalidBinding);
        }
        self.authorize(live, session.peer)?;
        live.policy.validate()?;
        let floor = self.held_floor.tighten(live.policy);
        if now_ms < 0 || now_ms.checked_add(floor.window_ms).is_none() {
            return Err(Rejection::InvalidTime);
        }
        if now_ms < self.last_now {
            return Err(Rejection::ClockRegression);
        }
        let deadline = now_ms
            .checked_add(floor.tarpit_ms)
            .ok_or(Rejection::InvalidTime)?;
        // A longer window can retain live charges, but must not resurrect
        // charges on idle sockets after the shared FIFO has discarded them.
        let cutoff = now_ms
            .checked_sub(floor.window_ms)
            .ok_or(Rejection::InvalidTime)?
            .max(self.expired_through);

        // Tighten even on a quota refusal. Bad evidence cannot advance time,
        // age out a charge or make a partial change to the held policy.
        self.last_now = now_ms;
        self.held_floor = floor;
        self.expired_through = cutoff;
        self.expire(cutoff)?;
        while session.misses.front().is_some_and(|&at| at <= cutoff) {
            session.misses.pop_front();
        }
        if let Some(at) = session.misses.back() {
            let retry_at_ms = at
                .checked_add(floor.tarpit_ms)
                .ok_or(Rejection::InvalidTime)?;
            if now_ms < retry_at_ms {
                return Err(Rejection::Tarpitted { retry_at_ms });
            }
        }
        if session.misses.len() >= floor.max_invalid_per_session
            || self
                .peers
                .get(&session.peer)
                .is_some_and(|&n| n >= floor.max_invalid_per_ip)
        {
            return Err(Rejection::Limit);
        }
        if session.accepted >= floor.max_recipients {
            return Err(Rejection::TooManyRecipients);
        }
        if self.events.len() >= MAX_EVENTS {
            return Err(Rejection::Capacity);
        }
        Ok(deadline)
    }

    /// Pass the original bare mailbox without trimming or decoding. Only a
    /// successful prepare permits a lookup. Malformed paths count as misses.
    pub fn prepare<'a>(
        &mut self,
        live: Live,
        session: &'a mut Session,
        address: &str,
        now_ms: i64,
    ) -> Result<Pending<'a>, Rejection> {
        let deadline = self.check(live, session, now_ms)?;
        let Some(mailbox) = mailbox(address)? else {
            return Err(self.reject(session, now_ms, deadline));
        };
        Ok(Pending { session, mailbox })
    }

    fn reject(&mut self, session: &mut Session, now_ms: i64, retry_at_ms: i64) -> Rejection {
        let peer = session.peer;
        let Some(next) = self.peers.get(&peer).copied().unwrap_or(0).checked_add(1) else {
            return Rejection::Capacity;
        };
        // Reserve every fallible allocation before publishing either charge.
        if self.events.try_reserve(1).is_err()
            || (next == 1 && self.peers.try_reserve(1).is_err())
            || session.misses.try_reserve(1).is_err()
        {
            return Rejection::Capacity;
        }
        self.events.push_back((now_ms, peer));
        self.peers.insert(peer, next);
        session.misses.push_back(now_ms);
        Rejection::RecipientUnavailable { retry_at_ms }
    }
}

/// A single-use lookup holds the socket exclusively, leaving the listener
/// available for other sessions. Dropping it grants no admission.
#[must_use]
pub struct Pending<'a> {
    session: &'a mut Session,
    mailbox: String,
}

impl Pending<'_> {
    /// Directory input only. Never log or echo the lookup key.
    pub fn lookup_key(&self) -> (i64, &str) {
        (self.session.binding.tenant_id, &self.mailbox)
    }

    /// Recheck fresh evidence after I/O. Found must prove local delivery
    /// for this exact tenant and mailbox. Outages are retryable, never misses.
    pub fn finish(
        self,
        guard: &mut SmtpMaxRcptTarpitGuard,
        live: Live,
        lookup: Lookup,
        now_ms: i64,
    ) -> Result<(), Rejection> {
        let deadline = guard.check(live, self.session, now_ms)?;
        match lookup {
            Lookup::Unknown | Lookup::Denied => Err(guard.reject(self.session, now_ms, deadline)),
            Lookup::Failed => Err(Rejection::LookupFailed),
            Lookup::Found => {
                self.session.accepted = self
                    .session
                    .accepted
                    .checked_add(1)
                    .ok_or(Rejection::Capacity)?;
                Ok(())
            }
        }
    }
}

fn mailbox(address: &str) -> Result<Option<String>, Rejection> {
    // LoopBreaker validates dot-atoms and DNS labels but allows header
    // wrappers. Require bare printable ASCII and exclude legacy routes.
    if address.len() > MAX_MAILBOX_BYTES
        || !address.bytes().all(|b| b.is_ascii_graphic())
        || address.contains(['<', '>', ':', '%', '!'])
        || LoopBreaker::default().check(&[], address).is_err()
    {
        return Ok(None);
    }
    let Some((_, domain)) = address.split_once('@') else {
        return Ok(None);
    };
    if !domain.contains('.') {
        return Ok(None);
    }
    // reqwest re-exports url::Url. HTTPS uses url::Host::parse semantics
    // after the label check. Reject numeric hosts and non-case rewrites.
    const PREFIX: &str = "https://";
    let mut buffer = String::new();
    buffer
        .try_reserve_exact(PREFIX.len() + MAX_MAILBOX_BYTES)
        .map_err(|_| Rejection::Capacity)?;
    buffer.push_str(PREFIX);
    buffer.push_str(domain);
    if !reqwest::Url::parse(&buffer).is_ok_and(|url| {
        url.domain()
            .is_some_and(|host| host.eq_ignore_ascii_case(domain))
    }) {
        return Ok(None);
    }
    buffer.clear();
    buffer.push_str(address);
    buffer.make_ascii_lowercase();
    Ok(Some(buffer))
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::{prelude::*, test_runner::RngSeed};
    use std::net::Ipv4Addr;
    use Rejection::*;

    const BINDING: Binding = Binding {
        tenant_id: 7,
        listener_id: 987_654_321,
        generation: Generation(2),
    };
    const POLICY: Policy = Policy {
        max_recipients: 2,
        max_invalid_per_session: 2,
        max_invalid_per_ip: 3,
        window_ms: 100,
        tarpit_ms: 10,
    };
    const LIVE: Live = Live {
        binding: BINDING,
        aborted: false,
        revoked: false,
        inbound_allowed: true,
        policy: POLICY,
    };
    const ADDRESS: &str = "First.Last+tag@Example.TEST";
    const IP: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 9);
    const PEER: IpAddr = IpAddr::V4(IP);
    const OTHER: IpAddr = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 10));

    fn setup() -> (SmtpMaxRcptTarpitGuard, Session) {
        let mut guard = SmtpMaxRcptTarpitGuard::new(BINDING, POLICY).unwrap();
        let session = guard.open_session(LIVE, PEER, 0).unwrap();
        (guard, session)
    }

    fn rcpt(
        guard: &mut SmtpMaxRcptTarpitGuard,
        session: &mut Session,
        now: i64,
        lookup: Lookup,
    ) -> Result<(), Rejection> {
        guard
            .prepare(LIVE, session, ADDRESS, now)?
            .finish(guard, LIVE, lookup, now)
    }

    #[test]
    fn refuses_invalid_bindings_and_unusable_socket_peers() {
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
                listener_id: 0,
                ..BINDING
            },
            Binding {
                generation: Generation(0),
                ..BINDING
            },
        ] {
            assert!(matches!(
                SmtpMaxRcptTarpitGuard::new(binding, POLICY),
                Err(InvalidBinding)
            ));
        }
        let (mut guard, _) = setup();
        for value in [
            "0.0.0.0",
            "::",
            "ff02::1",
            "224.0.0.1",
            "::ffff:255.255.255.255",
        ] {
            assert_eq!(
                guard
                    .open_session(LIVE, value.parse().unwrap(), 100)
                    .map(drop),
                Err(InvalidPeer)
            );
        }
        assert_eq!(guard.last_now, 0);
    }

    #[test]
    fn foreign_evidence_cannot_set_or_read_latches_even_during_io() {
        for binding in [
            Binding {
                tenant_id: 8,
                ..BINDING
            },
            Binding {
                listener_id: 42,
                ..BINDING
            },
            Binding {
                generation: Generation(3),
                ..BINDING
            },
        ] {
            let (mut guard, mut session) = setup();
            let foreign = Live {
                binding,
                revoked: true,
                ..LIVE
            };
            assert_eq!(guard.observe(foreign), Err(InvalidBinding));
            let pending = guard.prepare(LIVE, &mut session, ADDRESS, 0).unwrap();
            assert_eq!(
                pending.finish(&mut guard, foreign, Lookup::Found, -1),
                Err(InvalidBinding)
            );
            let mut other = SmtpMaxRcptTarpitGuard::new(binding, POLICY).unwrap();
            let pending = guard.prepare(LIVE, &mut session, ADDRESS, 0).unwrap();
            assert_eq!(
                pending.finish(&mut other, foreign, Lookup::Unknown, 0),
                Err(InvalidBinding)
            );
            assert_eq!(other.observe(Live { binding, ..LIVE }), Ok(()));
            assert_eq!(session.accepted, 0);
            assert_eq!(
                guard.observe(Live {
                    aborted: true,
                    ..LIVE
                }),
                Err(Aborted)
            );
            assert_eq!(guard.observe(foreign), Err(InvalidBinding));
            assert_eq!(
                guard.prepare(foreign, &mut session, "", -1).map(drop),
                Err(InvalidBinding)
            );
            assert_eq!(guard.observe(LIVE), Err(Aborted));
        }
    }

    #[test]
    fn matching_terminal_evidence_wins_without_policy_or_clock() {
        let invalid = Live {
            aborted: true,
            inbound_allowed: false,
            policy: Policy {
                tarpit_ms: 0,
                ..POLICY
            },
            ..LIVE
        };
        let revoked = Live {
            revoked: true,
            ..invalid
        };
        let (mut guard, mut session) = setup();
        let pending = guard.prepare(LIVE, &mut session, ADDRESS, 0).unwrap();
        assert_eq!(
            pending.finish(&mut guard, invalid, Lookup::Found, i64::MAX),
            Err(Aborted)
        );
        assert_eq!(guard.observe(LIVE), Err(Aborted));
        assert_eq!(guard.observe(revoked), Err(Revoked));
        assert_eq!(guard.observe(invalid), Err(Revoked));
        assert_eq!(
            rcpt(&mut guard, &mut session, 1, Lookup::Found),
            Err(Revoked)
        );
        assert_eq!(session.accepted, 0);
        let (mut fresh, _) = setup();
        assert_eq!(
            fresh.open_session(revoked, PEER, -1).map(drop),
            Err(Revoked)
        );
        assert_eq!(fresh.observe(LIVE), Err(Revoked));
    }

    #[test]
    fn unauthorized_or_invalid_samples_cannot_tighten_or_age_out_history() {
        let (mut guard, mut session) = setup();
        assert_eq!(
            rcpt(&mut guard, &mut session, 2, Lookup::Denied),
            Err(RecipientUnavailable { retry_at_ms: 12 })
        );
        let tight = Policy {
            max_recipients: 1,
            ..POLICY
        };
        for policy in [
            Policy {
                max_recipients: 0,
                ..POLICY
            },
            Policy {
                max_recipients: MAX_RECIPIENTS + 1,
                ..POLICY
            },
            Policy {
                max_invalid_per_session: 0,
                ..tight
            },
            Policy {
                max_invalid_per_session: 4,
                ..tight
            },
            Policy {
                max_invalid_per_ip: 0,
                ..tight
            },
            Policy {
                max_invalid_per_ip: MAX_EVENTS,
                ..tight
            },
            Policy {
                window_ms: 0,
                ..tight
            },
            Policy {
                window_ms: MAX_WINDOW_MS + 1,
                ..tight
            },
            Policy {
                tarpit_ms: 0,
                ..tight
            },
            Policy {
                tarpit_ms: 101,
                ..tight
            },
            Policy {
                tarpit_ms: MAX_DELAY_MS + 1,
                window_ms: MAX_WINDOW_MS,
                ..tight
            },
        ] {
            let bad = Live { policy, ..LIVE };
            assert_eq!(
                guard.prepare(bad, &mut session, "", 1_000).map(drop),
                Err(InvalidPolicy)
            );
            let denied = Live {
                inbound_allowed: false,
                ..bad
            };
            assert_eq!(
                guard.prepare(denied, &mut session, "", -1).map(drop),
                Err(Unauthorized)
            );
        }
        let live = Live {
            policy: tight,
            ..LIVE
        };
        for now in [-1, i64::MIN, i64::MAX, i64::MAX - 99] {
            assert_eq!(
                guard.prepare(live, &mut session, "", now).map(drop),
                Err(InvalidTime)
            );
        }
        assert_eq!(
            guard.prepare(live, &mut session, "", 1).map(drop),
            Err(ClockRegression)
        );
        assert_eq!(guard.last_now, 2);
        assert_eq!(guard.held_floor, POLICY);
        assert_eq!(guard.events.len(), 1);
        assert_eq!(
            rcpt(&mut guard, &mut session, 11, Lookup::Found),
            Err(Tarpitted { retry_at_ms: 12 })
        );
    }

    #[test]
    fn completion_rechecks_authority_and_clock_before_accepting_or_charging() {
        let (mut guard, mut session) = setup();
        let tighter = Live {
            policy: Policy {
                max_recipients: 1,
                ..POLICY
            },
            ..LIVE
        };
        let denied = Live {
            inbound_allowed: false,
            ..tighter
        };
        for (live, now, reason) in [
            (denied, i64::MAX, Unauthorized),
            (tighter, i64::MAX, InvalidTime),
            (tighter, 4, ClockRegression),
        ] {
            for lookup in [Lookup::Unknown, Lookup::Found] {
                let pending = guard.prepare(LIVE, &mut session, ADDRESS, 5).unwrap();
                assert_eq!(pending.finish(&mut guard, live, lookup, now), Err(reason));
            }
        }
        assert_eq!(guard.held_floor, POLICY);
        assert_eq!(guard.last_now, 5);
        assert_eq!(session.accepted, 0);
        assert!(guard.events.is_empty() && session.misses.is_empty());
        let pending = guard.prepare(LIVE, &mut session, ADDRESS, 5).unwrap();
        assert_eq!(
            pending.finish(&mut guard, LIVE, Lookup::Unknown, 11),
            Err(RecipientUnavailable { retry_at_ms: 21 })
        );
    }

    #[test]
    fn uniform_synchronous_refusals_and_retryable_lookup_outages() {
        let miss = RecipientUnavailable { retry_at_ms: 15 };
        for lookup in [Lookup::Unknown, Lookup::Denied] {
            let (mut guard, mut session) = setup();
            let pending = guard.prepare(LIVE, &mut session, ADDRESS, 5).unwrap();
            assert_eq!(pending.lookup_key(), (7, "first.last+tag@example.test"));
            assert_eq!(pending.finish(&mut guard, LIVE, lookup, 5), Err(miss));
            assert_eq!(session.accepted, 0);
        }
        let (mut guard, mut session) = setup();
        assert_eq!(
            rcpt(&mut guard, &mut session, 0, Lookup::Failed),
            Err(LookupFailed)
        );
        assert_eq!(LookupFailed.reply(), "451 4.3.0 Temporary failure\r\n");
        assert!(guard.events.is_empty() && guard.peers.is_empty() && session.misses.is_empty());
        assert_eq!(
            guard
                .prepare(LIVE, &mut session, "@route.test:a@example.test", 5)
                .map(drop),
            Err(miss)
        );
        assert_eq!(session.accepted, 0);
        assert_eq!(session.misses.len(), 1);
        assert_eq!(guard.peers.get(&PEER), Some(&1));
        assert_eq!(miss.reply(), "550 5.7.1 Recipient unavailable\r\n");
        assert_eq!(
            format!("{miss:?}"),
            "RecipientUnavailable { retry_at_ms: 15 }"
        );
    }

    #[test]
    fn reset_and_success_never_refund_session_misses_or_shorten_delays() {
        let (mut guard, mut session) = setup();
        assert_eq!(
            rcpt(&mut guard, &mut session, 0, Lookup::Unknown),
            Err(RecipientUnavailable { retry_at_ms: 10 })
        );
        session.reset_transaction();
        assert_eq!(
            rcpt(&mut guard, &mut session, 9, Lookup::Found),
            Err(Tarpitted { retry_at_ms: 10 })
        );
        rcpt(&mut guard, &mut session, 10, Lookup::Found).unwrap();
        assert_eq!(
            rcpt(&mut guard, &mut session, 12, Lookup::Denied),
            Err(RecipientUnavailable { retry_at_ms: 22 })
        );
        session.reset_transaction();
        assert_eq!(
            guard.prepare(LIVE, &mut session, ADDRESS, 22).map(drop),
            Err(Limit)
        );
        assert!(Limit.must_disconnect());
        assert_eq!(guard.events.len(), 2);
        let mut fresh = guard.open_session(LIVE, PEER, 22).unwrap();
        rcpt(&mut guard, &mut fresh, 22, Lookup::Found).unwrap();
        rcpt(&mut guard, &mut session, 100, Lookup::Found).unwrap();
        assert_eq!(session.misses.len(), 1);
        assert_eq!(guard.peers.get(&PEER), Some(&1));
    }

    #[test]
    fn reconnects_share_the_canonical_ip_but_never_lock_out_other_peers() {
        let (mut guard, mut session) = setup();
        let mapped = IpAddr::V6(IP.to_ipv6_mapped());
        for at in [0, 30, 60] {
            assert_eq!(
                rcpt(&mut guard, &mut session, at, Lookup::Unknown),
                Err(RecipientUnavailable {
                    retry_at_ms: at + 10
                })
            );
            if at < 60 {
                session = guard.open_session(LIVE, mapped, at).unwrap();
            }
        }
        assert_eq!(guard.peers.len(), 1);
        assert_eq!(guard.open_session(LIVE, PEER, 70).map(drop), Err(Limit));
        let mut other = guard.open_session(LIVE, OTHER, 70).unwrap();
        rcpt(&mut guard, &mut other, 70, Lookup::Found).unwrap();
        assert_eq!(guard.open_session(LIVE, mapped, 99).map(drop), Err(Limit));
        guard.open_session(LIVE, mapped, 100).unwrap();
        assert_eq!(guard.peers.get(&PEER), Some(&2));
        guard.open_session(LIVE, PEER, 160).unwrap();
        assert!(guard.events.is_empty() && guard.peers.is_empty());
    }

    #[test]
    fn fresh_checks_after_lookup_prevent_ip_and_envelope_overruns() {
        let (mut guard, mut first) = setup();
        let mut second = guard.open_session(LIVE, PEER, 0).unwrap();
        let pending = guard.prepare(LIVE, &mut first, ADDRESS, 0).unwrap();
        let tight = Live {
            policy: Policy {
                max_invalid_per_ip: 1,
                max_invalid_per_session: 1,
                ..POLICY
            },
            ..LIVE
        };
        assert_eq!(
            guard.prepare(tight, &mut second, "", 1).map(drop),
            Err(RecipientUnavailable { retry_at_ms: 11 })
        );
        assert_eq!(
            pending.finish(&mut guard, LIVE, Lookup::Found, 2),
            Err(Limit)
        );
        assert_eq!(first.accepted, 0);
        assert_eq!(guard.events.len(), 1);

        rcpt(&mut guard, &mut first, 101, Lookup::Found).unwrap();
        let pending = guard.prepare(LIVE, &mut first, ADDRESS, 101).unwrap();
        let one = Live {
            policy: Policy {
                max_recipients: 1,
                ..POLICY
            },
            ..LIVE
        };
        assert_eq!(
            pending.finish(&mut guard, one, Lookup::Found, 102),
            Err(TooManyRecipients)
        );
        assert_eq!(
            guard.prepare(LIVE, &mut first, "", 103).map(drop),
            Err(TooManyRecipients)
        );
        assert_eq!(guard.held_floor.max_invalid_per_ip, 1);
        assert_eq!(guard.held_floor.max_recipients, 1);
        first.reset_transaction();
        rcpt(&mut guard, &mut first, 104, Lookup::Found).unwrap();
        assert_eq!(
            rcpt(&mut guard, &mut first, 104, Lookup::Found),
            Err(TooManyRecipients)
        );
    }

    #[test]
    fn tightening_retains_live_charges_without_resurrecting_expired_ones() {
        let (mut guard, mut session) = setup();
        assert_eq!(
            guard.prepare(LIVE, &mut session, "", 0).map(drop),
            Err(RecipientUnavailable { retry_at_ms: 10 })
        );
        assert_eq!(
            guard.prepare(LIVE, &mut session, "", 90).map(drop),
            Err(RecipientUnavailable { retry_at_ms: 100 })
        );
        let mut other = guard.open_session(LIVE, OTHER, 100).unwrap();
        let tighter = Live {
            policy: Policy {
                window_ms: 200,
                tarpit_ms: 30,
                ..POLICY
            },
            ..LIVE
        };
        guard
            .prepare(tighter, &mut other, ADDRESS, 100)
            .map(drop)
            .unwrap();
        assert_eq!(
            rcpt(&mut guard, &mut session, 119, Lookup::Found),
            Err(Tarpitted { retry_at_ms: 120 })
        );
        assert_eq!(session.misses.len(), 1);
        rcpt(&mut guard, &mut session, 190, Lookup::Found).unwrap();
        assert_eq!(guard.peers.get(&PEER), Some(&1));
        rcpt(&mut guard, &mut session, 290, Lookup::Found).unwrap();
        assert!(session.misses.is_empty() && guard.peers.is_empty());
    }

    #[test]
    fn full_ledger_fails_closed_then_reclaims_all_idle_peers() {
        let (mut guard, mut session) = setup();
        for n in 0..MAX_EVENTS {
            let peer = IpAddr::V6((0x2001_0db8_u128 << 96 | u128::try_from(n).unwrap()).into());
            let mut socket = guard.open_session(LIVE, peer, 0).unwrap();
            assert_eq!(
                guard.prepare(LIVE, &mut socket, "", 0).map(drop),
                Err(RecipientUnavailable { retry_at_ms: 10 })
            );
        }
        assert_eq!(guard.peers.len(), MAX_EVENTS);
        assert_eq!(
            guard.prepare(LIVE, &mut session, ADDRESS, 99).map(drop),
            Err(Capacity)
        );
        assert!(session.misses.is_empty());
        rcpt(&mut guard, &mut session, 100, Lookup::Found).unwrap();
        assert!(guard.events.is_empty() && guard.peers.is_empty());
        assert_eq!(
            rcpt(&mut guard, &mut session, 100, Lookup::Unknown),
            Err(RecipientUnavailable { retry_at_ms: 110 })
        );
    }

    #[test]
    fn rejects_wrappers_routes_overlong_and_ambiguous_mailboxes() {
        for path in [
            "",
            "<>",
            "<a@example.test>",
            "a@b@c.test",
            "@a.test,@b.test:u@c.test",
            "a%b.test@example.test",
            "host!user@example.test",
            "a..b@example.test",
            "a@bad..test",
            "a@xn--a.test",
            "a@localhost",
            "a@192.0.2.1",
            "a@0xc0000201",
            "a@0xc0.0.2.1",
            "u@[IPv6:::1]",
            "u@example.test:25",
            "u@example.test.",
            "u@example.test\r\nDATA",
            &format!("{}@example.test", "x".repeat(65)),
            &format!("a@{}.test", "x".repeat(64)),
        ] {
            assert_eq!(mailbox(path), Ok(None));
        }
        let label = "x".repeat(63);
        let longest = format!("{}@{label}.{label}.{}", "b".repeat(64), "c".repeat(61));
        assert_eq!(longest.len(), MAX_MAILBOX_BYTES);
        assert_eq!(
            mailbox(&longest).unwrap().as_deref(),
            Some(longest.as_str())
        );
        assert_eq!(mailbox(&format!("{longest}x")), Ok(None));
    }

    #[test]
    fn controls_bidi_whitespace_and_invisibles_are_never_normalized_away() {
        for c in ('\0'..='\u{1f}')
            .chain('\u{7f}'..='\u{9f}')
            .chain([
                ' ', '\u{a0}', '\u{034f}', '\u{061c}', '\u{115f}', '\u{1160}', '\u{200b}',
                '\u{2028}', '\u{3000}', '\u{3164}', '\u{ffa0}', '\u{feff}',
            ])
            .chain('\u{202a}'..='\u{202e}')
            .chain('\u{2066}'..='\u{2069}')
            .chain('\u{fe00}'..='\u{fe0f}')
            .chain('\u{e0100}'..='\u{e01ef}')
        {
            for path in [
                format!("a{c}b@example.test"),
                format!("u@a{c}b.test"),
                format!("{ADDRESS}{c}"),
            ] {
                assert_eq!(mailbox(&path), Ok(None));
            }
        }
    }

    proptest! {
        #![proptest_config(ProptestConfig {
            cases: 256,
            max_shrink_iters: 1024,
            failure_persistence: None,
            rng_seed: RngSeed::Fixed(0x5321_91b0),
            ..ProptestConfig::default()
        })]

        #[test]
        fn arbitrary_paths_cannot_escape_the_lookup_profile(
            address in prop_oneof![".{0,300}", "[A-Za-z0-9+._-]{1,70}@[A-Za-z0-9-]{1,65}\\.test"]
        ) {
            let (mut guard, mut session) = setup();
            match guard.prepare(LIVE, &mut session, &address, 0) {
                Ok(pending) => {
                    let (tenant, key) = pending.lookup_key();
                    prop_assert_eq!(tenant, BINDING.tenant_id);
                    prop_assert!(key.len() <= MAX_MAILBOX_BYTES);
                    prop_assert!(key.bytes().all(|b| b.is_ascii_graphic()));
                    prop_assert_eq!(key, address.to_ascii_lowercase());
                    prop_assert_eq!(key.matches('@').count(), 1);
                    prop_assert!(guard.events.is_empty());
                }
                Err(reason) => {
                    prop_assert_eq!(reason, RecipientUnavailable {retry_at_ms: 10});
                    prop_assert_eq!(guard.events.len(), 1);
                }
            }
            prop_assert_eq!(session.accepted, 0);
        }
    }
}
