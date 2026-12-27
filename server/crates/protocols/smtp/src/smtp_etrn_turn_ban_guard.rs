//! RFC 1985 / RFC 2645 admission only. Keep one guard per trusted listener
//! generation across sessions and share one process-local budget per tenant.
//! Restart loses rate history. Keep the normal command limits for all probes.
//!
//! TURN is obsolete. Only an explicit single-domain ETRN or an independently
//! granted ATRN on an on-demand relay listener may pass. The caller owns SMTP
//! sequencing, dispatch and role reversal. Never consult queue contents to
//! decide admission or reveal them in a reply.
#![forbid(unsafe_code)]

pub use crate::auth_plain_tls_gate_guard::Transport;
pub use crate::command_verb_rate_guard::MAX_TENANT_BUCKETS;
pub use crate::etrn_queue_acl_guard::{QueueGrant, MAX_KICKS, MAX_WINDOW_SECS};
use setjoin_authz::principals::UserPrincipal;
use setjoin_contracts::ids::Generation;
use sha2::{Digest, Sha256};
use std::collections::{HashMap, VecDeque};
use std::net::IpAddr;
use std::sync::Mutex;

const MAX_DOMAIN_BYTES: usize = 253;

#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Binding {
    pub tenant_id: i64,
    pub listener_id: u64,
    pub generation: Generation,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Policy {
    pub allow_etrn: bool,
    /// Enable only on an RFC 2645 on-demand relay listener.
    pub allow_atrn: bool,
    /// Fixed for the lifetime of the tenant budget.
    pub window_secs: i64,
    pub per_ip: usize,
    pub per_domain: usize,
}

impl Policy {
    fn validate(self) -> Result<(), Rejection> {
        if !(1..=MAX_WINDOW_SECS).contains(&self.window_secs)
            || !(1..=MAX_KICKS).contains(&self.per_ip)
            || !(1..=MAX_KICKS).contains(&self.per_domain)
        {
            return Err(Rejection::InvalidPolicy);
        }
        Ok(())
    }

    fn validate_live(self, ceiling: Self) -> Result<(), Rejection> {
        self.validate()?;
        if self.window_secs != ceiling.window_secs
            || self.per_ip > ceiling.per_ip
            || self.per_domain > ceiling.per_domain
            || (self.allow_etrn && !ceiling.allow_etrn)
            || (self.allow_atrn && !ceiling.allow_atrn)
        {
            return Err(Rejection::InvalidPolicy);
        }
        Ok(())
    }

    fn tighten(&mut self, live: Self) {
        self.allow_etrn &= live.allow_etrn;
        self.allow_atrn &= live.allow_atrn;
        self.per_ip = self.per_ip.min(live.per_ip);
        self.per_domain = self.per_domain.min(live.per_domain);
    }
}

/// Only listener-wide terminal signals belong here. A socket closing or
/// losing AUTH must never revoke the entire listener.
#[derive(Clone, Copy)]
pub struct Live {
    pub binding: Binding,
    pub revoked: bool,
    pub aborted: bool,
    pub policy: Policy,
}

/// The only two dispatchable operations. A grant for one cannot authorize
/// the other, even when both would target the same domain.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Command {
    Etrn,
    Atrn,
}

impl Command {
    // Check the original line. A normalized argument can lose trailing
    // parameters. TURN has no grant and no dispatchable representation.
    fn matches(self, line: &str, domain: &str) -> bool {
        let verb = match self {
            Self::Etrn => "ETRN",
            Self::Atrn => "ATRN",
        };
        line.len() <= "ETRN ".len() + MAX_DOMAIN_BYTES
            && line.split_once(' ').is_some_and(|(token, node)| {
                verb.eq_ignore_ascii_case(token) && node.eq_ignore_ascii_case(domain)
            })
    }
}

#[derive(Clone, Copy)]
pub struct Authenticated<'a> {
    listener_id: u64,
    conn_id: u64,
    tenant_id: Option<i64>,
    generation: Generation,
    user_id: i64,
    direct: bool,
    domain: &'a str,
}

impl<'a> Authenticated<'a> {
    /// Capture the actual AUTH socket and verified directory domain. Neither
    /// the SMTP argument nor a login string can supply the domain.
    pub fn from_user(
        listener_id: u64,
        conn_id: u64,
        user: &'a UserPrincipal,
        domain: &'a str,
    ) -> Self {
        Self {
            listener_id,
            conn_id,
            tenant_id: user.domain_id(),
            generation: user.generation(),
            user_id: user.user().get(),
            direct: !user.is_guest()
                && user.impersonator().is_none()
                && user.agent_grant_id().is_none(),
            domain,
        }
    }

    fn require_direct_user(
        self,
        binding: Binding,
        conn_id: u64,
        grant: QueueGrant<'_>,
    ) -> Result<(), Rejection> {
        if !self.direct
            || self.listener_id != binding.listener_id
            || conn_id == 0
            || self.conn_id != conn_id
            || self.tenant_id != Some(binding.tenant_id)
            || self.generation != binding.generation
            || self.user_id <= 0
            || grant.grantee.tenant_id != binding.tenant_id
            || grant.grantee.user_id != self.user_id
            || self.domain.len() > MAX_DOMAIN_BYTES
            || !self.domain.eq_ignore_ascii_case(grant.domain)
        {
            return Err(Rejection::Denied);
        }
        Ok(())
    }
}

#[derive(Clone, Copy)]
pub struct Session<'a> {
    pub conn_id: u64,
    pub peer: IpAddr,
    pub transport: Transport,
    /// Supply None before AUTH, on auth loss or failed reauthentication.
    pub authenticated: Option<Authenticated<'a>>,
    /// Current trusted ACL for the operation, independent of the wire input.
    pub grant: Option<(Command, QueueGrant<'a>)>,
}

/// Internal diagnostics only. No request, grant or key appears in a reply.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Rejection {
    InvalidBinding,
    Revoked,
    Aborted,
    InvalidPolicy,
    InvalidTime,
    ClockRegression,
    Denied,
    RateLimit,
    Capacity,
}

pub fn smtp_reply(decision: Result<Command, Rejection>) -> &'static str {
    match decision {
        Ok(_) => "250 2.0.0 Request accepted\r\n",
        Err(_) => "550 5.7.1 Request denied\r\n",
    }
}

// Private rate keys only. Never retain the plaintext domain or peer address.
#[derive(Clone, Copy, Eq, PartialEq, Hash)]
enum Key {
    Ip([u8; 32]),
    Domain([u8; 32]),
}

impl Key {
    fn digest(bytes: &[u8]) -> Result<[u8; 32], Rejection> {
        let hash: [u8; 32] = Sha256::digest(bytes).into();
        if hash == [0; 32] {
            return Err(Rejection::Denied);
        }
        Ok(hash)
    }

    fn ip(peer: IpAddr) -> Result<Self, Rejection> {
        let peer = peer.to_canonical();
        if peer.is_unspecified()
            || peer.is_multicast()
            || matches!(peer, IpAddr::V4(ip) if ip.is_broadcast())
        {
            return Err(Rejection::Denied);
        }
        let hash = match peer {
            IpAddr::V4(ip) => Self::digest(&ip.octets())?,
            IpAddr::V6(ip) => Self::digest(&ip.octets())?,
        };
        Ok(Self::Ip(hash))
    }

    fn domain(name: &str) -> Result<Self, Rejection> {
        // ASCII LDH excludes controls, invisibles, URL syntax, suffix and
        // queue selectors, domain lists and all whitespace.
        if name.len() > MAX_DOMAIN_BYTES
            || !name.contains('.')
            || !name.split('.').all(|label| {
                (1..=63).contains(&label.len())
                    && !label.starts_with('-')
                    && !label.ends_with('-')
                    && label
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b == b'-')
            })
        {
            return Err(Rejection::Denied);
        }
        // reqwest re-exports url::Url. HTTPS uses url::Host::parse semantics,
        // including detection of noncanonical IPv4 and invalid A-labels.
        const PREFIX: &str = "https://";
        let mut input = String::new();
        input
            .try_reserve(PREFIX.len() + MAX_DOMAIN_BYTES)
            .map_err(|_| Rejection::Capacity)?;
        input.push_str(PREFIX);
        input.push_str(name);
        let url = reqwest::Url::parse(&input).map_err(|_| Rejection::Denied)?;
        let host = url
            .domain()
            .filter(|d| d.eq_ignore_ascii_case(name))
            .ok_or(Rejection::Denied)?;
        Ok(Self::Domain(Self::digest(host.as_bytes())?))
    }
}

/// Each charge holds exactly two keys until expiry. The tenant cap bounds
/// both the FIFO and its index even when every admission uses a new pair.
#[derive(Default)]
struct Ledger {
    last_now: i64,
    expiries: VecDeque<(i64, [Key; 2])>,
    counts: HashMap<Key, usize>,
}

impl Ledger {
    fn expire(&mut self, now: i64) -> Result<(), Rejection> {
        while let Some(&(end, keys)) = self.expiries.front() {
            if end > now {
                break;
            }
            for key in keys {
                let count = self.counts.get_mut(&key).ok_or(Rejection::Capacity)?;
                *count = count.checked_sub(1).ok_or(Rejection::Capacity)?;
                if *count == 0 {
                    self.counts.remove(&key);
                }
            }
            self.expiries.pop_front();
        }
        Ok(())
    }

    fn charge(
        &mut self,
        ip: Key,
        domain: Key,
        expires: i64,
        policy: Policy,
        capacity: usize,
    ) -> Result<(), Rejection> {
        let ips = self.counts.get(&ip).copied().unwrap_or(0);
        let domains = self.counts.get(&domain).copied().unwrap_or(0);
        if ips >= policy.per_ip || domains >= policy.per_domain {
            return Err(Rejection::RateLimit);
        }
        if self.expiries.len() >= capacity {
            return Err(Rejection::Capacity);
        }
        let next_ip = ips.checked_add(1).ok_or(Rejection::Capacity)?;
        let next_domain = domains.checked_add(1).ok_or(Rejection::Capacity)?;
        self.expiries
            .try_reserve(1)
            .and_then(|()| self.counts.try_reserve(2))
            .map_err(|_| Rejection::Capacity)?;
        self.expiries.push_back((expires, [ip, domain]));
        self.counts.insert(ip, next_ip);
        self.counts.insert(domain, next_domain);
        Ok(())
    }
}

pub struct TenantBudget {
    tenant_id: i64,
    ceiling: Policy,
    capacity: usize,
    ledger: Mutex<Ledger>,
}

impl TenantBudget {
    /// Reserve headroom for an unrelated pair even if a single peer rotates
    /// domains or a single domain rotates peers. Allocate only on admission.
    pub fn new(tenant_id: i64, ceiling: Policy, capacity: usize) -> Result<Self, Rejection> {
        if tenant_id <= 0 {
            return Err(Rejection::InvalidBinding);
        }
        ceiling.validate()?;
        if capacity > MAX_TENANT_BUCKETS / 2 || capacity <= ceiling.per_ip.max(ceiling.per_domain) {
            return Err(Rejection::InvalidPolicy);
        }
        Ok(Self {
            tenant_id,
            ceiling,
            capacity,
            ledger: Mutex::default(),
        })
    }
}

pub struct SmtpEtrnTurnBanGuard<'a> {
    tenant: &'a TenantBudget,
    binding: Binding,
    terminal: Option<Rejection>,
    held_floor: Policy,
}

impl<'a> SmtpEtrnTurnBanGuard<'a> {
    pub fn new(binding: Binding, tenant: &'a TenantBudget) -> Result<Self, Rejection> {
        if binding.tenant_id != tenant.tenant_id
            || binding.listener_id == 0
            || binding.generation == Generation(0)
        {
            return Err(Rejection::InvalidBinding);
        }
        Ok(Self {
            tenant,
            binding,
            terminal: None,
            held_floor: tenant.ceiling,
        })
    }

    /// Feed matching terminal evidence even between commands or without a
    /// usable clock or policy. Revocation takes precedence over abort.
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

    /// Pass the complete untrimmed command without CRLF and nondecreasing
    /// tenant-wide seconds. Only success charges both rolling limits. Dispatch
    /// once for the exact trusted grant, even if the client sent mixed case.
    pub fn admit(
        &mut self,
        live: Live,
        session: Session<'_>,
        line: &str,
        now: i64,
    ) -> Result<Command, Rejection> {
        self.observe(live)?;
        live.policy.validate_live(self.tenant.ceiling)?;
        if now < 0 {
            return Err(Rejection::InvalidTime);
        }
        let expires = now
            .checked_add(live.policy.window_secs)
            .ok_or(Rejection::InvalidTime)?;
        if !matches!(session.transport, Transport::Verified(0x0303 | 0x0304)) {
            return Err(Rejection::Denied);
        }
        let user = session.authenticated.ok_or(Rejection::Denied)?;
        let (command, grant) = session.grant.ok_or(Rejection::Denied)?;
        user.require_direct_user(self.binding, session.conn_id, grant)?;
        if !command.matches(line, grant.domain) {
            return Err(Rejection::Denied);
        }
        let ip = Key::ip(session.peer)?;
        let domain = Key::domain(grant.domain)?;

        let mut ledger = self.tenant.ledger.lock().map_err(|_| Rejection::Capacity)?;
        if now < ledger.last_now {
            return Err(Rejection::ClockRegression);
        }
        self.held_floor.tighten(live.policy);
        ledger.last_now = now;
        ledger.expire(now)?;

        let enabled = match command {
            Command::Etrn => self.held_floor.allow_etrn,
            Command::Atrn => self.held_floor.allow_atrn,
        };
        if !enabled {
            return Err(Rejection::Denied);
        }
        ledger.charge(ip, domain, expires, self.held_floor, self.tenant.capacity)?;
        Ok(command)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::etrn_queue_acl_guard::AuthenticatedUser;
    use proptest::{prelude::*, test_runner::RngSeed};
    use std::net::{Ipv4Addr, Ipv6Addr};
    use Command::*;
    use Rejection::*;

    const BINDING: Binding = Binding {
        tenant_id: 7,
        listener_id: 3,
        generation: Generation(4),
    };
    const POLICY: Policy = Policy {
        allow_etrn: true,
        allow_atrn: true,
        window_secs: 60,
        per_ip: 2,
        per_domain: 2,
    };
    const LIVE: Live = Live {
        binding: BINDING,
        revoked: false,
        aborted: false,
        policy: POLICY,
    };
    const PEER: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 1);
    // Production callers can obtain this projection only from a sealed user.
    const USER: Authenticated<'static> = Authenticated {
        listener_id: 3,
        conn_id: 11,
        tenant_id: Some(7),
        generation: Generation(4),
        user_id: 9,
        direct: true,
        domain: "Example.test",
    };
    const GRANT: QueueGrant<'static> = QueueGrant {
        grantee: AuthenticatedUser {
            tenant_id: 7,
            user_id: 9,
        },
        domain: "EXAMPLE.test",
    };
    const SESSION: Session<'static> = Session {
        conn_id: 11,
        peer: IpAddr::V4(PEER),
        transport: Transport::Verified(0x0304),
        authenticated: Some(USER),
        grant: Some((Etrn, GRANT)),
    };
    const ATRN: Session<'static> = Session {
        grant: Some((Atrn, GRANT)),
        ..SESSION
    };
    const LINE: &str = "eTrN example.TEST";
    const RELAY: &str = "aTrN example.test";

    fn session(peer: u8, domain: &str) -> Session<'_> {
        Session {
            peer: IpAddr::V4(Ipv4Addr::new(192, 0, 2, peer)),
            authenticated: Some(Authenticated { domain, ..USER }),
            grant: Some((Etrn, QueueGrant { domain, ..GRANT })),
            ..SESSION
        }
    }

    #[test]
    fn binding_precedes_clockless_terminal_evidence() -> Result<(), Rejection> {
        let budget = TenantBudget::new(7, POLICY, 4)?;
        let mut guard = SmtpEtrnTurnBanGuard::new(BINDING, &budget)?;
        let foreign = [
            Binding {
                tenant_id: 8,
                ..BINDING
            },
            Binding {
                listener_id: 2,
                ..BINDING
            },
            Binding {
                generation: Generation(5),
                ..BINDING
            },
        ];
        for binding in foreign {
            assert_eq!(
                guard.observe(Live {
                    binding,
                    revoked: true,
                    ..LIVE
                }),
                Err(InvalidBinding)
            );
        }
        guard.observe(LIVE)?;
        guard.admit(LIVE, SESSION, LINE, 0)?;
        assert_eq!(
            guard.observe(Live {
                aborted: true,
                ..LIVE
            }),
            Err(Aborted)
        );
        assert_eq!(guard.admit(LIVE, SESSION, LINE, -1), Err(Aborted));
        for binding in foreign {
            assert_eq!(guard.observe(Live { binding, ..LIVE }), Err(InvalidBinding));
        }
        for binding in [
            Binding {
                tenant_id: 0,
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
                SmtpEtrnTurnBanGuard::new(binding, &budget),
                Err(InvalidBinding)
            ));
        }
        Ok(())
    }

    #[test]
    fn terminal_evidence_beats_invalid_policy_clock_and_missing_auth() -> Result<(), Rejection> {
        let budget = TenantBudget::new(7, POLICY, 4)?;
        for (revoked, aborted, reason) in [
            (true, true, Revoked),
            (true, false, Revoked),
            (false, true, Aborted),
        ] {
            let mut guard = SmtpEtrnTurnBanGuard::new(BINDING, &budget)?;
            let live = Live {
                revoked,
                aborted,
                policy: Policy {
                    per_domain: 0,
                    ..POLICY
                },
                ..LIVE
            };
            let anon = Session {
                authenticated: None,
                ..SESSION
            };
            assert_eq!(guard.admit(live, anon, "TURN", i64::MAX), Err(reason));
            assert_eq!(guard.observe(LIVE), Err(reason));
            assert_eq!(guard.admit(LIVE, SESSION, LINE, 0), Err(reason));
        }
        Ok(())
    }

    #[test]
    fn auth_is_direct_current_and_bound_to_socket_listener_and_grant() -> Result<(), Rejection> {
        let budget = TenantBudget::new(7, POLICY, 4)?;
        let mut guard = SmtpEtrnTurnBanGuard::new(BINDING, &budget)?;
        let anon = Session {
            authenticated: None,
            ..SESSION
        };
        for line in ["TURN", LINE, RELAY] {
            assert_eq!(guard.admit(LIVE, anon, line, 500), Err(Denied));
        }
        for user in [
            Authenticated {
                direct: false,
                ..USER
            },
            Authenticated {
                listener_id: 5,
                ..USER
            },
            Authenticated {
                conn_id: 12,
                ..USER
            },
            Authenticated {
                generation: Generation(0),
                ..USER
            },
            Authenticated {
                generation: Generation(3),
                ..USER
            },
            Authenticated {
                tenant_id: None,
                ..USER
            },
            Authenticated {
                tenant_id: Some(8),
                ..USER
            },
            Authenticated {
                user_id: 10,
                ..USER
            },
            Authenticated {
                domain: "other.test",
                ..USER
            },
        ] {
            let bad = Session {
                authenticated: Some(user),
                ..SESSION
            };
            assert_eq!(guard.admit(LIVE, bad, LINE, 500), Err(Denied));
        }
        let foreign = AuthenticatedUser {
            tenant_id: 8,
            ..GRANT.grantee
        };
        for bad in [
            Session {
                grant: None,
                ..SESSION
            },
            Session {
                grant: Some((
                    Etrn,
                    QueueGrant {
                        grantee: foreign,
                        ..GRANT
                    },
                )),
                ..SESSION
            },
            Session {
                transport: Transport::Cleartext,
                ..SESSION
            },
            Session {
                transport: Transport::Unverified,
                ..SESSION
            },
            Session {
                transport: Transport::Verified(0x0302),
                ..SESSION
            },
            Session {
                peer: IpAddr::V6(Ipv6Addr::UNSPECIFIED),
                ..SESSION
            },
            Session {
                peer: IpAddr::V4(Ipv4Addr::BROADCAST),
                ..SESSION
            },
        ] {
            assert_eq!(guard.admit(LIVE, bad, LINE, 500), Err(Denied));
        }
        assert_eq!(guard.admit(LIVE, SESSION, RELAY, 500), Err(Denied));
        assert_eq!(guard.admit(LIVE, ATRN, LINE, 500), Err(Denied));
        assert_eq!(
            guard.admit(LIVE, SESSION, "ETRN other.test", 500),
            Err(Denied)
        );
        assert_eq!(guard.admit(LIVE, SESSION, LINE, 0), Ok(Etrn));
        let tls12 = Session {
            transport: Transport::Verified(0x0303),
            ..ATRN
        };
        assert_eq!(guard.admit(LIVE, tls12, RELAY, 0), Ok(Atrn));
        Ok(())
    }

    #[test]
    fn only_exact_single_dns_names_even_if_misconfigured() -> Result<(), Rejection> {
        let budget = TenantBudget::new(7, POLICY, 4)?;
        let mut guard = SmtpEtrnTurnBanGuard::new(BINDING, &budget)?;
        for line in [
            "TURN",
            "TuRn example.test",
            "ETRN",
            "ATRN",
            "ETRN  example.test",
            "ETRN example.test ",
            "ETRN example.test\r\n",
            "ETRN other.test",
            "ETRN @example.test",
            "ETRN #queue",
            "ETRN example.test extra",
            "ETRN\texample.test",
            " ETRN example.test",
            "ETRN \"example.test\"",
        ] {
            assert_eq!(guard.admit(LIVE, SESSION, line, 0), Err(Denied));
        }
        for name in [
            "",
            "local",
            "a..test",
            "a.test.",
            "-a.test",
            "a-.test",
            "a_b.test",
            "192.0.2.1",
            "192.001",
            "0x7f.1",
            "0177.0.0.1",
            "[::1]",
            "xn--a.test",
            "a.test:25",
            "a.test/b",
            "a.test,b.test",
            "a.test%20",
            "@example.test",
            "#a.test",
            &format!("{}.test", "a".repeat(64)),
            &"a.".repeat(128),
        ] {
            assert_eq!(
                guard.admit(LIVE, session(1, name), &format!("ETRN {name}"), 0),
                Err(Denied)
            );
        }
        for c in [
            '\0',
            '\t',
            '\n',
            '\u{c}',
            '\r',
            '\u{7f}',
            '\u{85}',
            '\u{a0}',
            '\u{34f}',
            '\u{115f}',
            '\u{1160}',
            '\u{200b}',
            '\u{202e}',
            '\u{2066}',
            '\u{3164}',
            '\u{fe00}',
            '\u{fe0f}',
            '\u{feff}',
            '\u{ffa0}',
            '\u{e0100}',
            '\u{e01ef}',
        ] {
            let name = format!("a{c}.test");
            assert_eq!(
                guard.admit(LIVE, session(1, &name), &format!("ETRN {name}"), 0),
                Err(Denied)
            );
        }
        assert_eq!(
            guard.admit(LIVE, ATRN, "ATRN example.test,other.test", 0),
            Err(Denied)
        );
        assert_eq!(guard.admit(LIVE, SESSION, LINE, 0), Ok(Etrn));
        Ok(())
    }

    #[test]
    fn bad_policy_or_time_cannot_disable_or_advance_the_listener() -> Result<(), Rejection> {
        for capacity in [0, 2, MAX_TENANT_BUCKETS / 2 + 1, usize::MAX] {
            assert!(matches!(
                TenantBudget::new(7, POLICY, capacity),
                Err(InvalidPolicy)
            ));
        }
        assert!(matches!(
            TenantBudget::new(0, POLICY, 4),
            Err(InvalidBinding)
        ));
        let budget = TenantBudget::new(7, POLICY, 4)?;
        let mut guard = SmtpEtrnTurnBanGuard::new(BINDING, &budget)?;
        guard.admit(LIVE, SESSION, LINE, 5)?;
        let off = Policy {
            allow_etrn: false,
            per_ip: 1,
            ..POLICY
        };
        for policy in [
            Policy {
                window_secs: 0,
                ..off
            },
            Policy {
                window_secs: 61,
                ..off
            },
            Policy {
                window_secs: MAX_WINDOW_SECS + 1,
                ..off
            },
            Policy {
                per_domain: 0,
                ..off
            },
            Policy {
                per_domain: 3,
                ..off
            },
            Policy { per_ip: 3, ..off },
            Policy {
                per_ip: usize::MAX,
                ..off
            },
        ] {
            assert_eq!(
                guard.admit(Live { policy, ..LIVE }, SESSION, LINE, 500),
                Err(InvalidPolicy)
            );
        }
        let disable = Live {
            policy: off,
            ..LIVE
        };
        for now in [-1, i64::MIN, i64::MAX - 59, i64::MAX] {
            assert_eq!(guard.admit(disable, SESSION, LINE, now), Err(InvalidTime));
        }
        assert_eq!(guard.admit(disable, SESSION, LINE, 4), Err(ClockRegression));
        assert_eq!(guard.held_floor, POLICY);
        guard.admit(LIVE, SESSION, LINE, 5)?;
        assert_eq!(guard.admit(LIVE, SESSION, LINE, 5), Err(RateLimit));
        let off = Policy {
            allow_etrn: false,
            ..POLICY
        };
        let budget = TenantBudget::new(7, off, 4)?;
        let mut guard = SmtpEtrnTurnBanGuard::new(BINDING, &budget)?;
        assert_eq!(guard.admit(LIVE, SESSION, LINE, 500), Err(InvalidPolicy));
        assert_eq!(guard.admit(disable, SESSION, LINE, 0), Err(Denied));
        Ok(())
    }

    #[test]
    fn tightening_survives_later_permissive_snapshots() -> Result<(), Rejection> {
        let budget = TenantBudget::new(7, POLICY, 4)?;
        let mut guard = SmtpEtrnTurnBanGuard::new(BINDING, &budget)?;
        let strict = Policy {
            allow_etrn: false,
            per_domain: 1,
            per_ip: 1,
            ..POLICY
        };
        guard.admit(LIVE, SESSION, LINE, 0)?;
        assert_eq!(
            guard.admit(
                Live {
                    policy: strict,
                    ..LIVE
                },
                SESSION,
                LINE,
                1
            ),
            Err(Denied)
        );
        assert_eq!(guard.admit(LIVE, ATRN, RELAY, 2), Err(RateLimit));
        assert_eq!(guard.admit(LIVE, SESSION, LINE, 60), Err(Denied));
        guard.admit(LIVE, ATRN, RELAY, 60)?;
        let off = Policy {
            allow_atrn: false,
            ..POLICY
        };
        assert_eq!(
            guard.admit(
                Live {
                    policy: off,
                    ..LIVE
                },
                ATRN,
                RELAY,
                61
            ),
            Err(Denied)
        );
        assert_eq!(guard.admit(LIVE, ATRN, RELAY, 120), Err(Denied));
        assert_eq!(guard.admit(LIVE, SESSION, LINE, 120), Err(Denied));
        assert_eq!(
            guard.held_floor,
            Policy {
                allow_atrn: false,
                ..strict
            }
        );
        Ok(())
    }

    #[test]
    fn rolling_limits_share_across_commands_listeners_and_mapped_peers() -> Result<(), Rejection> {
        let budget = TenantBudget::new(7, POLICY, 5)?;
        let mut first = SmtpEtrnTurnBanGuard::new(BINDING, &budget)?;
        first.admit(LIVE, SESSION, LINE, 0)?;
        let mapped = Session {
            peer: IpAddr::V6(PEER.to_ipv6_mapped()),
            ..ATRN
        };
        first.admit(LIVE, mapped, RELAY, 10)?;
        let binding = Binding {
            listener_id: 4,
            ..BINDING
        };
        let mut second = SmtpEtrnTurnBanGuard::new(binding, &budget)?;
        let live = Live { binding, ..LIVE };
        let mut attempt = |peer, domain: &'static str, now| {
            let session = Session {
                authenticated: Some(Authenticated {
                    listener_id: 4,
                    domain,
                    ..USER
                }),
                ..session(peer, domain)
            };
            second.admit(live, session, &format!("ETRN {domain}"), now)
        };
        assert_eq!(attempt(1, "other.test", 10), Err(RateLimit));
        assert_eq!(attempt(2, "example.test", 10), Err(RateLimit));
        // Neither refusal charged the other dimension.
        attempt(2, "other.test", 10)?;
        attempt(2, "OTHER.test", 10)?;
        assert_eq!(attempt(1, "example.test", 59), Err(RateLimit));
        attempt(1, "example.test", 60)?;
        assert_eq!(attempt(1, "example.test", 60), Err(RateLimit));
        assert_eq!(first.admit(LIVE, SESSION, LINE, 59), Err(ClockRegression));
        first.admit(LIVE, SESSION, LINE, 70)?;
        Ok(())
    }

    #[test]
    fn reclaim_only_expired_charges_before_capacity_checks() -> Result<(), Rejection> {
        let budget = TenantBudget::new(7, POLICY, 3)?;
        let mut guard = SmtpEtrnTurnBanGuard::new(BINDING, &budget)?;
        for (peer, name) in [(1, "a.test"), (2, "b.test"), (3, "c.test")] {
            guard.admit(LIVE, session(peer, name), &format!("ETRN {name}"), 0)?;
        }
        assert_eq!(
            guard.admit(LIVE, session(4, "example.test"), LINE, 59),
            Err(Capacity)
        );
        guard.admit(LIVE, session(4, "example.test"), LINE, 60)?;
        let ledger = budget.ledger.lock().map_err(|_| Capacity)?;
        assert_eq!(ledger.counts.len(), 2);
        assert_eq!(ledger.expiries.len(), 1);
        Ok(())
    }

    #[test]
    fn independent_tenants_do_not_share_clock_limits_or_fences() -> Result<(), Rejection> {
        let budget = TenantBudget::new(7, POLICY, 3)?;
        let mut guard = SmtpEtrnTurnBanGuard::new(BINDING, &budget)?;
        guard.admit(LIVE, SESSION, LINE, 90)?;
        guard.admit(LIVE, SESSION, LINE, 90)?;
        assert_eq!(guard.admit(LIVE, SESSION, LINE, 90), Err(RateLimit));
        assert_eq!(
            guard.observe(Live {
                revoked: true,
                ..LIVE
            }),
            Err(Revoked)
        );

        let other = TenantBudget::new(8, POLICY, 3)?;
        let binding = Binding {
            tenant_id: 8,
            ..BINDING
        };
        let mut guard = SmtpEtrnTurnBanGuard::new(binding, &other)?;
        let live = Live { binding, ..LIVE };
        assert_eq!(guard.admit(live, SESSION, LINE, 0), Err(Denied));
        let grantee = AuthenticatedUser {
            tenant_id: 8,
            ..GRANT.grantee
        };
        let authorized = Session {
            authenticated: Some(Authenticated {
                tenant_id: Some(8),
                ..USER
            }),
            grant: Some((Etrn, QueueGrant { grantee, ..GRANT })),
            ..SESSION
        };
        assert_eq!(guard.admit(live, authorized, LINE, 0), Ok(Etrn));
        Ok(())
    }

    #[test]
    fn replies_do_not_identify_a_verb_queue_or_reason() {
        for reason in [
            InvalidBinding,
            Revoked,
            Aborted,
            InvalidPolicy,
            InvalidTime,
            ClockRegression,
            Denied,
            RateLimit,
            Capacity,
        ] {
            assert_eq!(smtp_reply(Err(reason)), "550 5.7.1 Request denied\r\n");
        }
        for command in [Etrn, Atrn] {
            assert_eq!(smtp_reply(Ok(command)), "250 2.0.0 Request accepted\r\n");
        }
    }

    proptest! {
        #![proptest_config(ProptestConfig {
            cases: 256,
            max_shrink_iters: 1024,
            failure_persistence: None,
            rng_seed: RngSeed::Fixed(0x1985_2645),
            ..ProptestConfig::default()
        })]

        #[test]
        fn inserting_a_character_never_extends_authority(extra in any::<char>(), at in 0..=LINE.len()) {
            let budget = TenantBudget::new(7, POLICY, 4).unwrap();
            let mut guard = SmtpEtrnTurnBanGuard::new(BINDING, &budget).unwrap();
            let mut line = LINE.to_owned();
            line.insert(at, extra);
            prop_assert_eq!(guard.admit(LIVE, SESSION, &line, 0), Err(Denied));
            prop_assert!(budget.ledger.lock().unwrap().counts.is_empty());
        }
    }
}
