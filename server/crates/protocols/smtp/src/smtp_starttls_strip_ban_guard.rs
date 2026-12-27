//! RFC 3207 admission for one tenant and listener generation. Serialize all
//! socket events and policy observations. Restore authoritative pins, floors
//! and lifecycle fences before serving after restart. Never retry a refused
//! upgrade in plaintext. The caller owns route discovery, TLS verification,
//! SASL, envelope validation and cross-process replay protection.
//!
//! Supply the actual socket transport independently of the reader that
//! produced each event. Discard all queued plaintext at the STARTTLS barrier.
//! Only dispatch on success. Never send internal denial reasons to peers.
//! An offer or explicit pin requires TLS for that MX and recipient domain
//! until the generation changes. If pin storage is exhausted, the entire
//! generation requires TLS so an unrecorded offer cannot be downgraded.
#![forbid(unsafe_code)]

pub use crate::auth_plain_tls_gate_guard::Transport;
pub use crate::smtp_auth_mech_floor_guard::{Binding, Evidence};
use crate::starttls_strip_detect_guard as strip;
use rustls_pki_types::DnsName;
use setjoin_authz::principals::{AdminPrincipal, UserPrincipal};
use setjoin_contracts::ids::{ActorId, Generation};
use sha2::{digest::CtOutput, Digest, Sha256};
use std::collections::{BTreeSet, HashMap, HashSet};
use std::net::IpAddr;
pub use strip::{Event, Transport as Source, MAX_EXTENSIONS};

pub const TLS12: u8 = 1;
pub const TLS13: u8 = 2;
pub const MAX_SESSIONS: usize = 4096;
pub const MAX_SESSION_SECS: i64 = 86_400;
const MAX_PINS: usize = 8192;
const MAX_UNIX_SECONDS: i64 = 253_402_300_799;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Policy {
    pub require_tls: bool,
    /// Nonempty mask of TLS12 and TLS13.
    pub versions: u8,
    pub max_extensions: usize,
    pub max_sessions: usize,
    /// Absolute lifetime from socket creation, including replay retention.
    pub max_session_secs: i64,
}

impl Policy {
    fn validate(self) -> Result<Self, Denial> {
        if self.versions == 0
            || self.versions & !(TLS12 | TLS13) != 0
            || !(1..=MAX_EXTENSIONS).contains(&self.max_extensions)
            || !(1..=MAX_SESSIONS).contains(&self.max_sessions)
            || !(1..=MAX_SESSION_SECS).contains(&self.max_session_secs)
        {
            return Err(Denial::InvalidPolicy);
        }
        Ok(self)
    }

    fn tighten(self, live: Self) -> Result<Self, Denial> {
        live.validate()?;
        Self {
            require_tls: self.require_tls || live.require_tls,
            versions: self.versions & live.versions,
            max_extensions: self.max_extensions.min(live.max_extensions),
            max_sessions: self.max_sessions.min(live.max_sessions),
            max_session_secs: self.max_session_secs.min(live.max_session_secs),
        }
        .validate()
    }

    fn permits(self, version: u16) -> bool {
        match version {
            0x0303 => self.versions & TLS12 != 0,
            0x0304 => self.versions & TLS13 != 0,
            _ => false,
        }
    }
}

#[derive(Clone, Copy)]
pub struct Live {
    pub binding: Binding,
    /// Listener-wide only. A failed handshake affects just its socket.
    pub evidence: Evidence,
    pub policy: Policy,
}

#[derive(Clone, Copy)]
pub struct Peer<'a> {
    pub recipient_domain: &'a str,
    pub mx: &'a str,
    pub ip: IpAddr,
    /// Independent trusted requirement, including DANE or MTA-STS.
    pub pinned: bool,
}

pub struct Request<'a> {
    pub binding: Binding,
    /// Server-issued socket identity and immutable opening time in Unix seconds.
    pub conn_id: u64,
    pub opened_at: i64,
    /// Start at zero. Advance once per wire event, including refused commands.
    /// Close the socket on any error except EhloRequired, TlsRequired or
    /// AuthUnavailable. Never renumber or resubmit cached input.
    pub sequence: u64,
    pub peer: Peer<'a>,
    /// Verified carries the negotiated IANA version for this exact peer.
    /// Report failed or refused handshakes as Unverified.
    pub transport: Transport,
    /// EHLO and command source must identify the original reader, even
    /// when a queued event is processed after verification.
    pub event: Event<'a>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    InvalidBinding,
    LegalHold,
    Immutable,
    Locked,
    Compromised,
    Revoked,
    Disabled,
    Aborted,
    Forbidden,
    Quarantined,
    InvalidPolicy,
    InvalidClock,
    InvalidPeer,
    Expired,
    Replay,
    Capacity,
    TlsRequired,
    UnsupportedVersion,
    StripDetected,
    EhloRequired,
    AuthUnavailable,
}

// Security column of admin-identity's PERM_CLASSES, including shared reads.
const WRITE: &str = "mail.security";
const SECURITY_PERMISSIONS: &[&str] = &[
    "users.read",
    "users.suspend",
    "users.password_reset",
    "roles.manage",
    "security.write",
    WRITE,
    "identity.write",
    "mam.write",
    "compliance.write",
    "compliance.read",
    "scope_sets.manage",
    "approvals.view",
    "approvals.manage",
    "sharing.read",
    "sharing.manage",
    "access.policy_read",
    "access.policy_write",
    "exchange.assessment.read",
    "exchange.assessment.decide",
    "exchange.assessment.publish",
];

#[derive(Clone, Copy)]
struct Access<'a> {
    user: (ActorId, Generation),
    admin: (ActorId, Generation),
    direct: bool,
    domain: Option<i64>,
    admin_scope: Option<i64>,
    roles: usize,
    unconfined: bool,
    global: bool,
    classes: Option<&'a BTreeSet<String>>,
    permissions: &'a BTreeSet<String>,
}

impl<'a> Access<'a> {
    fn from_principals(user: &UserPrincipal, admin: &'a AdminPrincipal) -> Self {
        Self {
            user: (user.user(), user.generation()),
            admin: (admin.actor(), admin.generation()),
            direct: !user.is_guest()
                && user.impersonator().is_none()
                && user.agent_grant_id().is_none(),
            domain: user.domain_id(),
            admin_scope: admin.enforced_domain_scope(),
            roles: admin.role_group_ids().len(),
            unconfined: admin.is_unconfined(),
            global: admin.global_any(SECURITY_PERMISSIONS),
            classes: admin.sod_enforced().then(|| admin.active_sod_classes()),
            permissions: admin.permissions(),
        }
    }

    fn require_direct_user(self, tenant: i64) -> Result<(), Denial> {
        if !self.direct
            || self.user.1 == Generation(0)
            || self.user != self.admin
            || self.domain != Some(tenant)
        {
            return Err(Denial::Forbidden);
        }
        Ok(())
    }

    fn authorize(self, tenant: i64) -> Result<(), Denial> {
        self.require_direct_user(tenant)?;
        // A union of grants cannot prove unconfined reach for this write.
        if self.admin_scope != Some(tenant)
            || self.roles != 1
            || !self.unconfined
            || self.global
            || self
                .classes
                .is_none_or(|c| c.len() != 1 || !c.contains("security"))
            || self.permissions.len() > SECURITY_PERMISSIONS.len()
            || !self.permissions.contains(WRITE)
            || self.permissions.contains("users.impersonate")
            || self
                .permissions
                .iter()
                .any(|p| !SECURITY_PERMISSIONS.contains(&p.as_str()))
        {
            return Err(Denial::Forbidden);
        }
        Ok(())
    }
}

type Key = CtOutput<Sha256>;

fn nonzero(bytes: [u8; 32]) -> Result<Key, Denial> {
    let key = Key::new(bytes.into());
    if key == Key::new([0; 32].into()) {
        return Err(Denial::InvalidPeer);
    }
    Ok(key)
}

fn hostname(raw: &str) -> Result<Key, Denial> {
    let name = raw.strip_suffix('.').unwrap_or(raw);
    if name.len() > 253
        || !name.contains('.')
        || name.ends_with('.')
        || name.contains('_')
        || !name.is_ascii()
        || DnsName::try_from(name).is_err()
    {
        return Err(Denial::InvalidPeer);
    }
    // reqwest re-exports Url. HTTPS invokes url::Host::parse and domain()
    // excludes disguised IPv4. Reject any repair beyond ASCII case folding.
    const PREFIX: &str = "https://";
    let capacity = PREFIX
        .len()
        .checked_add(name.len())
        .ok_or(Denial::Capacity)?;
    let mut input = String::new();
    input.try_reserve(capacity).map_err(|_| Denial::Capacity)?;
    input.push_str(PREFIX);
    input.push_str(name);
    let url = reqwest::Url::parse(&input).map_err(|_| Denial::InvalidPeer)?;
    let host = url
        .domain()
        .filter(|h| h.eq_ignore_ascii_case(name))
        .ok_or(Denial::InvalidPeer)?;
    nonzero(Sha256::digest(host.as_bytes()).into())
}

#[derive(Eq, PartialEq)]
struct Route {
    domain: Key,
    mx: Key,
    ip: Key,
}

impl Route {
    fn new(peer: Peer<'_>) -> Result<Self, Denial> {
        let ip = peer.ip.to_canonical();
        if setjoin_authz::ssrf::blocked(ip) {
            return Err(Denial::InvalidPeer);
        }
        let address = match ip {
            IpAddr::V4(v4) => Sha256::digest(v4.octets()),
            IpAddr::V6(v6) => Sha256::digest(v6.octets()),
        };
        Ok(Self {
            domain: hostname(peer.recipient_domain)?,
            mx: hostname(peer.mx)?,
            ip: nonzero(address.into())?,
        })
    }
}

// Pins follow an MX across address changes and the destination across MX
// failover. They outlive every socket and are never evicted for capacity.
#[derive(Eq, Hash, PartialEq)]
enum Pin {
    Domain([u8; 32]),
    Mx([u8; 32]),
}

struct Session {
    route: Route,
    opened_at: i64,
    next: u64,
    version: Option<u16>,
    live: strip::Live,
    wire: strip::StartTlsStripDetectGuard,
}

impl Session {
    fn apply(&mut self, request: Request<'_>, policy: Policy, now: i64) -> Result<(), Denial> {
        if self.live.aborted {
            return Err(Denial::Aborted);
        }
        self.next = self.next.checked_add(1).ok_or(Denial::Replay)?;
        match request.transport {
            Transport::Cleartext
                if self.version.is_none() && !matches!(request.event, Event::VerifiedTls) => {}
            Transport::Verified(version) if policy.permits(version) => {
                if matches!(request.event, Event::VerifiedTls) {
                    self.version = Some(version);
                } else if self.version != Some(version) {
                    self.live.aborted = true;
                    return Err(Denial::Aborted);
                }
            }
            transport => {
                self.live.aborted = true;
                return Err(match transport {
                    Transport::Verified(_) => Denial::UnsupportedVersion,
                    _ => Denial::Aborted,
                });
            }
        }

        // The connection guard owns RFC 3207 sequencing, unread bytes,
        // extension syntax, EHLO reset and the fresh AUTH mechanism mask.
        let policy = strip::Policy {
            require_tls: policy.require_tls,
            max_extensions: policy.max_extensions,
        };
        self.wire
            .apply(self.live, policy, request.event, now)
            .map_err(|reason| match reason {
                strip::Error::InvalidBinding => Denial::InvalidBinding,
                strip::Error::InvalidClock => Denial::InvalidClock,
                strip::Error::InvalidPolicy => Denial::InvalidPolicy,
                strip::Error::EhloRequired => Denial::EhloRequired,
                strip::Error::TlsRequired => Denial::TlsRequired,
                strip::Error::AuthUnavailable => Denial::AuthUnavailable,
                strip::Error::StripDetected => Denial::StripDetected,
                strip::Error::Aborted => Denial::Aborted,
            })
    }
}

pub struct SmtpStartTlsStripBanGuard {
    binding: Binding,
    terminal: Option<Denial>,
    held_floor: Policy,
    last_now: i64,
    sessions: HashMap<u64, Session>,
    pins: HashSet<Pin>,
}

impl SmtpStartTlsStripBanGuard {
    pub fn new(binding: Binding, policy: Policy) -> Result<Self, Denial> {
        if binding.tenant_id <= 0 || binding.listener_id == 0 || binding.generation == Generation(0)
        {
            return Err(Denial::InvalidBinding);
        }
        Ok(Self {
            binding,
            terminal: None,
            held_floor: policy.validate()?,
            last_now: 0,
            sessions: HashMap::new(),
            pins: HashSet::new(),
        })
    }

    /// Clockless matching evidence only. Quarantine is reversible and is
    /// evaluated on the authorized request path.
    pub fn observe(&mut self, binding: Binding, evidence: Evidence) -> Result<(), Denial> {
        if binding != self.binding {
            return Err(Denial::InvalidBinding);
        }
        for (present, reason) in [
            (evidence.legal_hold, Denial::LegalHold),
            (evidence.immutable, Denial::Immutable),
            (evidence.locked, Denial::Locked),
            (evidence.compromised, Denial::Compromised),
            (evidence.revoked, Denial::Revoked),
            (evidence.disabled, Denial::Disabled),
            (evidence.aborted, Denial::Aborted),
        ] {
            if present || self.terminal == Some(reason) {
                self.terminal = Some(reason);
                return Err(reason);
            }
        }
        Ok(())
    }

    /// Use fresh sealed principals from the same admission and nondecreasing
    /// Unix seconds. This permission governs policy, never SMTP login.
    pub fn admit(
        &mut self,
        user: &UserPrincipal,
        admin: &AdminPrincipal,
        live: Live,
        request: Request<'_>,
        now: i64,
    ) -> Result<(), Denial> {
        self.evaluate(live, request, now, |tenant| {
            Access::from_principals(user, admin).authorize(tenant)
        })
    }

    fn evaluate(
        &mut self,
        live: Live,
        request: Request<'_>,
        now: i64,
        authorize: impl FnOnce(i64) -> Result<(), Denial>,
    ) -> Result<(), Denial> {
        if request.binding != self.binding {
            return Err(Denial::InvalidBinding);
        }
        self.observe(live.binding, live.evidence)?;
        authorize(self.binding.tenant_id)?;
        if live.evidence.quarantined {
            return Err(Denial::Quarantined);
        }

        let floor = self.held_floor.tighten(live.policy)?;
        if !(0..=MAX_UNIX_SECONDS).contains(&now) || now < self.last_now {
            return Err(Denial::InvalidClock);
        }
        if request.conn_id == 0 || !(0..=now).contains(&request.opened_at) {
            return Err(Denial::InvalidBinding);
        }
        let cutoff = now
            .checked_sub(floor.max_session_secs)
            .ok_or(Denial::InvalidClock)?;
        if now != self.last_now || floor.max_session_secs != self.held_floor.max_session_secs {
            self.sessions
                .retain(|_, session| session.opened_at > cutoff);
        }
        self.held_floor = floor;
        self.last_now = now;

        if request.opened_at <= cutoff {
            return Err(Denial::Expired);
        }
        let route = Route::new(request.peer)?;
        // A replay or substituted route must not install a pin for any peer.
        let existing = self.sessions.get(&request.conn_id);
        if existing.is_some_and(|s| s.opened_at != request.opened_at || s.route != route)
            || request.sequence != existing.map_or(0, |s| s.next)
        {
            return Err(Denial::Replay);
        }
        let new_session = existing.is_none();
        let offered = match &request.event {
            Event::Ehlo {
                transport: Source::Plaintext,
                extensions,
            } => {
                // An oversized inventory cannot establish absence. Fail closed
                // on retries without scanning past the parser's hard bound.
                extensions.len() > MAX_EXTENSIONS
                    || extensions
                        .iter()
                        .any(|s| s.eq_ignore_ascii_case("STARTTLS"))
            }
            _ => false,
        };
        let require_tls =
            floor.require_tls || self.check_pins(&route, request.peer.pinned || offered)?;
        if new_session {
            self.open(&request, route)?;
        }
        let session = self
            .sessions
            .get_mut(&request.conn_id)
            .ok_or(Denial::Replay)?;
        session.apply(
            request,
            Policy {
                require_tls,
                ..floor
            },
            now,
        )
    }

    fn check_pins(&mut self, route: &Route, remember: bool) -> Result<bool, Denial> {
        let domain = Pin::Domain(route.domain.clone().into_bytes().into());
        let mx = Pin::Mx(route.mx.clone().into_bytes().into());
        let known_domain = self.pins.contains(&domain);
        let known_mx = self.pins.contains(&mx);
        if remember && !(known_domain && known_mx) {
            let needed = if known_domain || known_mx { 1 } else { 2 };
            if self
                .pins
                .len()
                .checked_add(needed)
                .is_none_or(|len| len > MAX_PINS)
                || self.pins.try_reserve(needed).is_err()
            {
                // If we cannot retain a requirement, never permit a later
                // plaintext retry on an untracked route in this generation.
                self.held_floor.require_tls = true;
                return Err(Denial::Capacity);
            }
            self.pins.insert(domain);
            self.pins.insert(mx);
            return Ok(true);
        }
        Ok(known_domain || known_mx)
    }

    fn open(&mut self, request: &Request<'_>, route: Route) -> Result<(), Denial> {
        let id = request.conn_id;
        if self.sessions.len() >= self.held_floor.max_sessions {
            return Err(Denial::Capacity);
        }
        let binding = strip::Binding {
            tenant_id: self.binding.tenant_id,
            conn_id: id,
            generation: self.binding.generation,
        };
        let wire =
            strip::StartTlsStripDetectGuard::new(binding).map_err(|_| Denial::InvalidBinding)?;
        self.sessions.try_reserve(1).map_err(|_| Denial::Capacity)?;
        self.sessions.insert(
            id,
            Session {
                route,
                opened_at: request.opened_at,
                next: 0,
                version: None,
                live: strip::Live {
                    binding,
                    strip_detected: false,
                    aborted: false,
                },
                wire,
            },
        );
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;
    use Denial::*;

    type Guard = SmtpStartTlsStripBanGuard;
    const BINDING: Binding = Binding {
        tenant_id: 7,
        listener_id: 8,
        generation: Generation(9),
    };
    const POLICY: Policy = Policy {
        require_tls: false,
        versions: TLS12 | TLS13,
        max_extensions: 4,
        max_sessions: 4,
        max_session_secs: 20,
    };
    const IP: Ipv4Addr = Ipv4Addr::new(8, 8, 8, 8);
    const PEER: Peer<'static> = Peer {
        recipient_domain: "recipient.test",
        mx: "mx.example.test",
        ip: IpAddr::V4(IP),
        pinned: false,
    };
    const OFFER: Event<'_> = Event::Ehlo {
        transport: Source::Plaintext,
        extensions: &["AUTH LOGIN", "sTaRtTlS"],
    };
    const ABSENT: Event<'_> = Event::Ehlo {
        transport: Source::Plaintext,
        extensions: &["XSTARTTLS", "SIZE 512"],
    };
    const SECURE: Event<'_> = Event::Ehlo {
        transport: Source::Tls,
        extensions: &["AUTH PLAIN"],
    };
    const START: &[u8] = b"STARTTLS\r\n";
    const MAIL: &[u8] = b"MAIL FROM:<>\r\n";
    const AUTH: &[u8] = b"AUTH LOGIN\r\n";
    const VERIFIED: Transport = Transport::Verified(0x0304);

    fn live() -> Live {
        Live {
            binding: BINDING,
            evidence: Evidence::default(),
            policy: POLICY,
        }
    }

    fn guard() -> Guard {
        Guard::new(BINDING, POLICY).unwrap()
    }

    fn allow(tenant: i64) -> Result<(), Denial> {
        assert_eq!(tenant, BINDING.tenant_id);
        Ok(())
    }

    fn event(sequence: u64, event: Event<'_>) -> Request<'_> {
        let transport = match event {
            Event::VerifiedTls
            | Event::Ehlo {
                transport: Source::Tls,
                ..
            }
            | Event::Command {
                transport: Source::Tls,
                ..
            } => VERIFIED,
            _ => Transport::Cleartext,
        };
        Request {
            binding: BINDING,
            conn_id: 1,
            opened_at: 0,
            sequence,
            peer: PEER,
            transport,
            event,
        }
    }

    fn command(source: Source, wire: &[u8]) -> Event<'_> {
        Event::Command {
            transport: source,
            wire,
            buffered_bytes: 0,
        }
    }

    fn step(g: &mut Guard, sequence: u64, input: Event<'_>) -> Result<(), Denial> {
        g.evaluate(live(), event(sequence, input), 0, allow)
    }

    fn upgrading() -> Guard {
        let mut g = guard();
        step(&mut g, 0, OFFER).unwrap();
        step(&mut g, 1, command(Source::Plaintext, START)).unwrap();
        g
    }

    #[test]
    fn foreign_requests_neither_read_nor_install_latches() {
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
            assert_eq!(Guard::new(binding, POLICY).err(), Some(InvalidBinding));
        }
        for binding in [
            Binding {
                tenant_id: 1,
                ..BINDING
            },
            Binding {
                listener_id: 1,
                ..BINDING
            },
            Binding {
                generation: Generation(1),
                ..BINDING
            },
        ] {
            let mut g = guard();
            let mut l = live();
            l.evidence.quarantined = true;
            l.evidence.revoked = true;
            let foreign = || Request {
                binding,
                ..event(0, OFFER)
            };
            assert_eq!(
                g.evaluate(l, foreign(), -1, |_| unreachable!()),
                Err(InvalidBinding)
            );
            assert_eq!(
                g.evaluate(
                    Live { binding, ..l },
                    event(0, OFFER),
                    -1,
                    |_| unreachable!()
                ),
                Err(InvalidBinding)
            );
            assert_eq!(step(&mut g, 0, OFFER), Ok(()));
            assert_eq!(
                g.evaluate(l, event(1, OFFER), -1, |_| unreachable!()),
                Err(Revoked)
            );
            assert_eq!(g.evaluate(live(), foreign(), 0, allow), Err(InvalidBinding));
            assert_eq!(g.observe(binding, Evidence::default()), Err(InvalidBinding));
            assert_eq!(step(&mut g, 1, OFFER), Err(Revoked));
        }
    }

    #[test]
    fn clockless_observations_only_strengthen_terminal_evidence() {
        let mut g = guard();
        let empty = Evidence::default();
        for (evidence, expected) in [
            (
                Evidence {
                    aborted: true,
                    ..empty
                },
                Aborted,
            ),
            (
                Evidence {
                    disabled: true,
                    ..empty
                },
                Disabled,
            ),
            (
                Evidence {
                    revoked: true,
                    aborted: true,
                    ..empty
                },
                Revoked,
            ),
            (
                Evidence {
                    compromised: true,
                    ..empty
                },
                Compromised,
            ),
            (
                Evidence {
                    locked: true,
                    ..empty
                },
                Locked,
            ),
            (
                Evidence {
                    immutable: true,
                    ..empty
                },
                Immutable,
            ),
            (
                Evidence {
                    legal_hold: true,
                    ..empty
                },
                LegalHold,
            ),
        ] {
            assert_eq!(g.observe(BINDING, evidence), Err(expected));
            assert_eq!(g.observe(BINDING, empty), Err(expected));
            assert_eq!(
                g.evaluate(live(), event(0, OFFER), i64::MAX, |_| unreachable!()),
                Err(expected)
            );
        }
    }

    #[test]
    fn authorization_precedes_transient_evidence_policy_clock_and_peer_checks() {
        let mut g = guard();
        let mut l = live();
        l.policy.versions = 0;
        l.evidence.quarantined = true;
        let invalid = || Request {
            conn_id: 0,
            ..event(0, OFFER)
        };
        assert_eq!(
            g.evaluate(l, invalid(), -1, |_| Err(Forbidden)),
            Err(Forbidden)
        );
        assert_eq!(g.evaluate(l, invalid(), -1, allow), Err(Quarantined));
        l.evidence.quarantined = false;
        assert_eq!(
            g.evaluate(l, invalid(), -1, |_| Err(Forbidden)),
            Err(Forbidden)
        );
        assert_eq!(
            g.evaluate(live(), invalid(), -1, |_| Err(Forbidden)),
            Err(Forbidden)
        );
        assert_eq!(
            g.evaluate(live(), event(0, OFFER), 10, |_| Err(Forbidden)),
            Err(Forbidden)
        );
        assert!(g.sessions.is_empty() && g.pins.is_empty());
        assert_eq!(step(&mut g, 0, ABSENT), Ok(()));
    }

    fn set(values: &[&str]) -> BTreeSet<String> {
        values.iter().map(|s| (*s).to_owned()).collect()
    }

    #[test]
    fn security_subset_matches_the_complete_role_catalog() {
        let (_, source) = include_str!("../../../domains/admin-identity/src/roles.rs")
            .split_once("const PERM_CLASSES:")
            .unwrap();
        let (table, _) = source.split_once("];").unwrap();
        let expected: BTreeSet<_> = table
            .lines()
            .filter_map(|row| row.split_once(", &["))
            .filter(|(_, classes)| classes.contains("\"security\""))
            .map(|(name, _)| name.split('"').nth(1).unwrap())
            .collect();
        assert_eq!(expected, SECURITY_PERMISSIONS.iter().copied().collect());
    }

    #[test]
    fn tenant_admin_cannot_splice_scope_classes_or_other_grants() {
        let actor = (ActorId::new(1).unwrap(), Generation(3));
        let zero = (actor.0, Generation(0));
        let a = Access {
            user: actor,
            admin: actor,
            domain: Some(7),
            direct: true,
            admin_scope: Some(7),
            roles: 1,
            unconfined: true,
            global: false,
            classes: Some(&set(&["security"])),
            permissions: &set(SECURITY_PERMISSIONS),
        };
        assert_eq!(a.authorize(7), Ok(()));
        assert_eq!(
            Access {
                permissions: &set(&[WRITE]),
                ..a
            }
            .authorize(7),
            Ok(())
        );
        for denied in [
            Access { direct: false, ..a },
            Access {
                user: zero,
                admin: zero,
                ..a
            },
            Access {
                admin: (actor.0, Generation(4)),
                ..a
            },
            Access {
                admin: (ActorId::new(2).unwrap(), actor.1),
                ..a
            },
            Access { domain: None, ..a },
            Access {
                domain: Some(6),
                ..a
            },
            Access {
                admin_scope: None,
                ..a
            },
            Access {
                admin_scope: Some(6),
                ..a
            },
            Access { roles: 0, ..a },
            Access { roles: 2, ..a },
            Access {
                unconfined: false,
                ..a
            },
            Access { global: true, ..a },
            Access { classes: None, ..a },
            Access {
                classes: Some(&set(&["system"])),
                ..a
            },
            Access {
                classes: Some(&set(&["security", "audit"])),
                ..a
            },
            Access {
                permissions: &set(&["security.write"]),
                ..a
            },
            Access {
                permissions: &set(&[WRITE, "users.impersonate"]),
                ..a
            },
            Access {
                permissions: &set(&[WRITE, "mail.pipeline"]),
                ..a
            },
            Access {
                permissions: &set(&[WRITE, "mail.*"]),
                ..a
            },
        ] {
            assert_eq!(denied.authorize(7), Err(Forbidden));
        }
    }

    #[test]
    fn plaintext_mail_only_when_optional_and_never_plaintext_auth() {
        let mut g = guard();
        assert_eq!(step(&mut g, 0, ABSENT), Ok(()));
        assert_eq!(step(&mut g, 1, command(Source::Plaintext, MAIL)), Ok(()));
        assert_eq!(
            step(&mut g, 2, command(Source::Plaintext, AUTH)),
            Err(TlsRequired)
        );
        assert_eq!(step(&mut g, 3, OFFER), Ok(()));
        for (seq, wire) in [(4, AUTH), (5, MAIL)] {
            assert_eq!(
                step(&mut g, seq, command(Source::Plaintext, wire)),
                Err(TlsRequired)
            );
        }
        assert_eq!(step(&mut g, 6, ABSENT), Err(StripDetected));
        assert_eq!(step(&mut g, 7, OFFER), Err(StripDetected));
    }

    #[test]
    fn required_peer_and_failed_upgrade_never_fall_back_even_after_expiry() {
        for pinned in [true, false] {
            let mut g = guard();
            let mut first = event(0, if pinned { ABSENT } else { OFFER });
            first.peer.pinned = pinned;
            if pinned {
                assert_eq!(g.evaluate(live(), first, 0, allow), Err(StripDetected));
            } else {
                assert_eq!(g.evaluate(live(), first, 0, allow), Ok(()));
                assert_eq!(step(&mut g, 1, command(Source::Plaintext, START)), Ok(()));
                let failed = Request {
                    transport: Transport::Unverified,
                    ..event(2, Event::VerifiedTls)
                };
                assert_eq!(g.evaluate(live(), failed, 0, allow), Err(Aborted));
                assert_eq!(step(&mut g, 3, Event::VerifiedTls), Err(Aborted));
            }
            for (id, domain, mx, expected) in [
                (2, "other.test", "MX.EXAMPLE.TEST.", Err(StripDetected)),
                (3, "Recipient.Test.", "other.test", Err(StripDetected)),
                (4, "other.test", "other.test", Ok(())),
            ] {
                let peer = Peer {
                    recipient_domain: domain,
                    mx,
                    ip: IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)),
                    pinned: false,
                };
                let retry = Request {
                    conn_id: id,
                    opened_at: 20,
                    peer,
                    ..event(0, ABSENT)
                };
                assert_eq!(g.evaluate(live(), retry, 20, allow), expected);
            }
        }
    }

    #[test]
    fn verified_upgrade_requires_new_ehlo_and_discards_old_auth_capabilities() {
        let mut g = upgrading();
        assert_eq!(step(&mut g, 2, Event::VerifiedTls), Ok(()));
        for (seq, wire) in [(3, AUTH), (4, MAIL)] {
            assert_eq!(
                step(&mut g, seq, command(Source::Tls, wire)),
                Err(EhloRequired)
            );
        }
        assert_eq!(step(&mut g, 5, SECURE), Ok(()));
        assert_eq!(
            step(&mut g, 6, command(Source::Tls, AUTH)),
            Err(AuthUnavailable)
        );
        assert_eq!(
            step(&mut g, 7, command(Source::Tls, b"AUTH PLAIN\r\n")),
            Ok(())
        );
        assert_eq!(step(&mut g, 8, command(Source::Tls, MAIL)), Ok(()));
        assert_eq!(step(&mut g, 9, command(Source::Tls, START)), Err(Aborted));
    }

    #[test]
    fn no_cached_plaintext_ehlo_nested_offers_or_read_ahead_across_tls() {
        for stale in [
            OFFER,
            ABSENT,
            command(Source::Plaintext, MAIL),
            Event::Ehlo {
                transport: Source::Tls,
                extensions: &["STARTTLS"],
            },
        ] {
            let mut g = upgrading();
            assert_eq!(step(&mut g, 2, Event::VerifiedTls), Ok(()));
            let queued = Request {
                transport: VERIFIED,
                ..event(3, stale)
            };
            assert_eq!(g.evaluate(live(), queued, 0, allow), Err(Aborted));
            assert_eq!(step(&mut g, 4, SECURE), Err(Aborted));
        }
        let mut g = guard();
        assert_eq!(step(&mut g, 0, OFFER), Ok(()));
        let pipelined = Event::Command {
            transport: Source::Plaintext,
            wire: START,
            buffered_bytes: 1,
        };
        assert_eq!(step(&mut g, 1, pipelined), Err(Aborted));
        assert_eq!(step(&mut g, 2, Event::VerifiedTls), Err(Aborted));
    }

    #[test]
    fn only_verified_allowed_versions_can_cross_the_barrier_or_stay_active() {
        for version in [0, 0x0302, 0x0305, u16::MAX] {
            let mut g = upgrading();
            let req = Request {
                transport: Transport::Verified(version),
                ..event(2, Event::VerifiedTls)
            };
            assert_eq!(g.evaluate(live(), req, 0, allow), Err(UnsupportedVersion));
            assert_eq!(step(&mut g, 3, Event::VerifiedTls), Err(Aborted));
        }
        let mut g = upgrading();
        let tls12 = Transport::Verified(0x0303);
        let req = Request {
            transport: tls12,
            ..event(2, Event::VerifiedTls)
        };
        assert_eq!(g.evaluate(live(), req, 0, allow), Ok(()));
        let mut stricter = live();
        stricter.policy.versions = TLS13;
        let next = Request {
            transport: tls12,
            ..event(3, SECURE)
        };
        assert_eq!(
            g.evaluate(stricter, next, 0, allow),
            Err(UnsupportedVersion)
        );
        assert_eq!(step(&mut g, 4, SECURE), Err(Aborted));
        let mut g = upgrading();
        assert_eq!(step(&mut g, 2, Event::VerifiedTls), Ok(()));
        assert_eq!(
            step(&mut g, 3, command(Source::Plaintext, MAIL)),
            Err(Aborted)
        );
    }

    #[test]
    fn stale_looser_policy_cannot_restore_any_limit_even_after_a_denial() {
        let mut g = guard();
        assert_eq!(step(&mut g, 0, ABSENT), Ok(()));
        let strict = Policy {
            require_tls: true,
            versions: TLS13,
            max_extensions: 1,
            max_sessions: 1,
            max_session_secs: 3,
        };
        let request = event(1, command(Source::Plaintext, AUTH));
        assert_eq!(
            g.evaluate(
                Live {
                    policy: strict,
                    ..live()
                },
                request,
                0,
                allow
            ),
            Err(TlsRequired)
        );
        assert_eq!(
            step(&mut g, 2, command(Source::Plaintext, MAIL)),
            Err(TlsRequired)
        );
        let other = Request {
            conn_id: 2,
            ..event(0, ABSENT)
        };
        assert_eq!(g.evaluate(live(), other, 1, allow), Err(Capacity));
        assert_eq!(g.evaluate(live(), event(3, OFFER), 2, allow), Err(Aborted));
        assert_eq!(g.evaluate(live(), event(4, OFFER), 3, allow), Err(Expired));
        assert_eq!(g.held_floor, strict);
        assert!(g.sessions.is_empty());
        let mut g = upgrading();
        let mut l = live();
        l.policy.versions = TLS13;
        assert_eq!(g.evaluate(l, event(0, OFFER), 0, allow), Err(Replay));
        let older = Request {
            transport: Transport::Verified(0x0303),
            ..event(2, Event::VerifiedTls)
        };
        assert_eq!(g.evaluate(live(), older, 0, allow), Err(UnsupportedVersion));
    }

    #[test]
    fn disjoint_or_invalid_policy_cannot_advance_clock_expire_replays_or_latch_pins() {
        let held = Policy {
            versions: TLS13,
            ..POLICY
        };
        let mut g = Guard::new(BINDING, held).unwrap();
        assert_eq!(g.evaluate(live(), event(0, ABSENT), 1, allow), Ok(()));
        for policy in [
            Policy {
                versions: TLS12,
                require_tls: true,
                max_sessions: 1,
                max_session_secs: 1,
                ..POLICY
            },
            Policy {
                versions: 0,
                ..POLICY
            },
            Policy {
                versions: TLS13 | 4,
                ..POLICY
            },
            Policy {
                max_sessions: 0,
                ..POLICY
            },
            Policy {
                max_sessions: usize::MAX,
                ..POLICY
            },
            Policy {
                max_extensions: 0,
                ..POLICY
            },
            Policy {
                max_extensions: MAX_EXTENSIONS + 1,
                ..POLICY
            },
            Policy {
                max_session_secs: -1,
                ..POLICY
            },
            Policy {
                max_session_secs: i64::MAX,
                ..POLICY
            },
        ] {
            let l = Live { policy, ..live() };
            assert_eq!(
                g.evaluate(l, event(1, OFFER), 100, allow),
                Err(InvalidPolicy)
            );
        }
        for now in [-1, 0, MAX_UNIX_SECONDS + 1, i64::MAX] {
            let mut l = live();
            l.policy.require_tls = true;
            assert_eq!(
                g.evaluate(l, event(1, OFFER), now, allow),
                Err(InvalidClock)
            );
        }
        assert_eq!(g.last_now, 1);
        assert_eq!(g.held_floor, held);
        assert!(g.pins.is_empty());
        assert_eq!(g.evaluate(live(), event(0, ABSENT), 1, allow), Err(Replay));
        let mail = event(1, command(Source::Plaintext, MAIL));
        assert_eq!(g.evaluate(live(), mail, 1, allow), Ok(()));
    }

    #[test]
    fn replay_is_socket_local_and_expiry_frees_capacity_without_reopening_old_events() {
        let mut g = Guard::new(
            BINDING,
            Policy {
                max_sessions: 2,
                ..POLICY
            },
        )
        .unwrap();
        assert_eq!(step(&mut g, 0, ABSENT), Ok(()));
        let second = || Request {
            conn_id: 2,
            opened_at: 1,
            ..event(0, ABSENT)
        };
        assert_eq!(g.evaluate(live(), second(), 1, allow), Ok(()));
        assert_eq!(g.evaluate(live(), second(), 1, allow), Err(Replay));
        let changed = Peer {
            mx: "elsewhere.test",
            ..PEER
        };
        for replay in [
            event(0, ABSENT),
            event(2, ABSENT),
            Request {
                peer: changed,
                ..event(1, OFFER)
            },
            Request {
                opened_at: 1,
                ..event(1, ABSENT)
            },
        ] {
            assert_eq!(g.evaluate(live(), replay, 1, allow), Err(Replay));
        }
        let mail = || event(1, command(Source::Plaintext, MAIL));
        assert_eq!(g.evaluate(live(), mail(), 1, allow), Ok(()));
        let third = || Request {
            conn_id: 3,
            opened_at: 19,
            ..event(0, ABSENT)
        };
        assert_eq!(g.evaluate(live(), third(), 19, allow), Err(Capacity));
        assert_eq!(g.evaluate(live(), third(), 20, allow), Ok(()));
        assert_eq!(
            g.evaluate(live(), event(0, ABSENT), 20, allow),
            Err(Expired)
        );
        assert_eq!(g.evaluate(live(), second(), 20, allow), Err(Replay));
        let ready = Request {
            conn_id: 2,
            opened_at: 1,
            ..mail()
        };
        assert_eq!(g.evaluate(live(), ready, 20, allow), Ok(()));
    }

    #[test]
    fn peer_identity_is_canonical_and_diagnostics_are_opaque() {
        assert_eq!(nonzero([0; 32]).err(), Some(InvalidPeer));
        let mut g = guard();
        assert_eq!(step(&mut g, 0, OFFER), Ok(()));
        let mut start = event(1, command(Source::Plaintext, START));
        start.peer.mx = "Mx.Example.Test.";
        start.peer.ip = IpAddr::V6(IP.to_ipv6_mapped());
        assert_eq!(g.evaluate(live(), start, 0, allow), Ok(()));
        for ip in [
            IpAddr::V4(Ipv4Addr::UNSPECIFIED),
            IpAddr::V6(Ipv4Addr::LOCALHOST.to_ipv6_mapped()),
        ] {
            assert_eq!(Route::new(Peer { ip, ..PEER }).err(), Some(InvalidPeer));
        }
        let oversized = "a".repeat(255);
        for name in [
            "",
            "localhost",
            "-0.0",
            "0x7f.1",
            "127.0.0.1",
            "[::1]",
            "a.test..",
            "xn--.test",
            "bad_name.test",
            "a.test:25",
            "a.test/path",
            "a@test.test",
            "a.test\r\n",
            "a\u{c}.test",
            "a\u{a0}.test",
            "a\u{2007}.test",
            "a\u{115f}.test",
            "a\u{1160}.test",
            "a\u{3164}.test",
            "a\u{ffa0}.test",
            "a\u{fe00}.test",
            "a\u{fe0f}.test",
            "a\u{e0100}.test",
            "a\u{e01ef}.test",
            &oversized,
        ] {
            for peer in [
                Peer { mx: name, ..PEER },
                Peer {
                    recipient_domain: name,
                    ..PEER
                },
            ] {
                let req = Request {
                    peer,
                    ..event(0, OFFER)
                };
                let result = guard().evaluate(live(), req, 0, allow);
                assert_eq!(result, Err(InvalidPeer));
                assert_eq!(format!("{result:?}"), "Err(InvalidPeer)");
            }
        }
    }

    #[test]
    fn new_pin_also_blocks_an_already_greeted_plaintext_socket() {
        let mut g = guard();
        assert_eq!(step(&mut g, 0, ABSENT), Ok(()));
        let other = Request {
            conn_id: 2,
            ..event(0, OFFER)
        };
        assert_eq!(g.evaluate(live(), other, 0, allow), Ok(()));
        assert_eq!(
            step(&mut g, 1, command(Source::Plaintext, MAIL)),
            Err(TlsRequired)
        );
    }

    #[test]
    fn unrecordable_offer_cannot_be_retried_in_plaintext() {
        let mut g = guard();
        for i in 0..MAX_PINS {
            let key = Sha256::digest(i.to_be_bytes());
            g.pins.insert(Pin::Mx(key.into()));
        }
        assert_eq!(step(&mut g, 0, OFFER), Err(Capacity));
        assert_eq!(g.pins.len(), MAX_PINS);
        let retry = Request {
            conn_id: 2,
            ..event(0, ABSENT)
        };
        assert_eq!(g.evaluate(live(), retry, 0, allow), Err(StripDetected));
        assert!(g.held_floor.require_tls);
        let secure_retry = Request {
            conn_id: 3,
            ..event(0, OFFER)
        };
        assert_eq!(g.evaluate(live(), secure_retry, 0, allow), Ok(()));
    }

    #[test]
    fn invalid_socket_timestamps_cannot_expire_another_session() {
        let mut g = guard();
        assert_eq!(step(&mut g, 0, ABSENT), Ok(()));
        let mut l = live();
        l.policy.require_tls = true;
        for opened_at in [-1, 101, i64::MAX] {
            let invalid = Request {
                conn_id: 2,
                opened_at,
                ..event(0, OFFER)
            };
            assert_eq!(g.evaluate(l, invalid, 100, allow), Err(InvalidBinding));
        }
        assert_eq!(step(&mut g, 1, command(Source::Plaintext, MAIL)), Ok(()));
        assert_eq!(g.held_floor, POLICY);
    }
}
