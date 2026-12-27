//! Supervised HTTPS egress for one server-owned run. Serialize observations
//! and dispatch, and retire the run on state loss. The supervisor supplies
//! live authority, policy, time, unique attempts and complete DNS answers.
//! Keep all diagnostics internal and expose only a uniform refusal.
//!
//! Bodies are complete UTF-8 tool messages. The guard installs no routes or
//! transport. Grant, tool, payload review and human approval remain independent
//! requirements. Never log the URL, DNS evidence, payload or transport errors.
#![forbid(unsafe_code)]

pub use crate::agent_egress_allow_pin_guard::MAX_REQUESTS;
pub use crate::agent_egress_header_strip_guard::{
    Binding, Evidence, Resolution, Stop, ATTEMPT_SECONDS, MAX_ATTEMPTS, MAX_DNS_ANSWERS,
    MAX_URL_BYTES,
};
pub use crate::framing::MAX_RESPONSE_BYTES;
use setjoin_authz::{
    principals::{AdminPrincipal, UserPrincipal},
    ssrf,
};
use setjoin_contracts::ids::{ActorId, Generation};
use sha2::{digest::CtOutput, Sha256};
use std::collections::BTreeSet;
use std::io::Read;
use std::net::{IpAddr, SocketAddr};
use url::{Host, Url};

pub const MAX_DOMAINS: usize = crate::agent_egress_allow_pin_guard::MAX_ORIGINS;
pub const MAX_REQUEST_BYTES: usize = crate::agent_webhook_egress_guard::MAX_PAYLOAD_BYTES;
const HTTPS_PORT: u16 = 443;

#[derive(Clone, Copy)]
pub struct Policy<'a> {
    /// Exact lowercase DNS names. No literals, wildcards or suffix matching.
    pub allowed_domains: &'a [&'a str],
    pub max_request_bytes: usize,
    pub max_response_bytes: usize,
    /// Lifetime dispatch budget, independent of nonce expiration.
    pub max_requests: u32,
    pub allow_query: bool,
}

#[derive(Clone, Copy)]
pub struct Live<'a> {
    pub binding: Binding,
    pub evidence: Evidence,
    /// Current grant, tool and run approval.
    pub eligible: bool,
    pub policy: Policy<'a>,
}

#[derive(Clone, Copy)]
pub struct Request<'a> {
    pub binding: Binding,
    /// Original absolute URL before any parsing or normalization.
    pub raw_url: &'a str,
    pub body: &'a [u8],
    /// Server-generated nonce digest and its immutable Unix issuance time.
    pub attempt_sha256: [u8; 32],
    pub issued_at: i64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    WrongBinding,
    Terminal(Stop),
    Forbidden,
    Quarantined,
    InvalidPolicy,
    InvalidTime,
    InvalidDigest,
    Replay,
    Capacity,
    RequestLimit,
    RequestTooLarge,
    ResponseTooLarge,
    InvalidBody,
    Destination,
    Transport,
}

// Exact security column of admin-identity's private PERM_CLASSES, including
// shared reads. A parity test checks this projection without a crate dependency.
const SECURITY_PERMISSIONS: &[&str] = &[
    "users.read",
    "users.suspend",
    "users.password_reset",
    "roles.manage",
    "security.write",
    "mail.security",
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
struct Caller<'a> {
    user: (ActorId, Generation),
    domain: Option<i64>,
    direct: bool,
    admin: (ActorId, Generation),
    admin_scope: Option<i64>,
    roles: usize,
    unconfined: bool,
    global: bool,
    classes: Option<&'a BTreeSet<String>>,
    permissions: &'a BTreeSet<String>,
}

impl Caller<'_> {
    fn require_direct_user(self, binding: Binding) -> Result<(), Denial> {
        // The run has its own generation. The two sealed principals must
        // describe the same nonzero administrative session of the run owner.
        if !self.direct
            || self.domain != Some(binding.tenant_id)
            || self.user.0 != binding.user_id
            || self.user.1 == Generation(0)
            || self.user != self.admin
        {
            return Err(Denial::Forbidden);
        }
        Ok(())
    }

    fn authorize(self, live: Live<'_>) -> Result<(), Denial> {
        self.require_direct_user(live.binding)?;
        if !live.eligible
            || self.admin_scope != Some(live.binding.tenant_id)
            || self.roles != 1
            || !self.unconfined
            || self.global
            || self
                .classes
                .is_none_or(|c| c.len() != 1 || !c.contains("security"))
            || self.permissions.len() > SECURITY_PERMISSIONS.len()
            || !self.permissions.contains("access.policy_write")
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

struct Spent {
    key: Key,
    expires_at: i64,
}

struct Domain<'a> {
    name: &'a str,
    peer: Option<IpAddr>,
}

struct Floor<'a> {
    domains: Vec<Domain<'a>>,
    max_request_bytes: usize,
    max_response_bytes: usize,
    max_requests: u32,
    allow_query: bool,
}

impl Policy<'_> {
    fn validate(self, ceiling: Option<Self>) -> Result<(), Denial> {
        if !(1..=MAX_DOMAINS).contains(&self.allowed_domains.len())
            || !(1..=MAX_REQUEST_BYTES).contains(&self.max_request_bytes)
            || !(1..=MAX_RESPONSE_BYTES).contains(&self.max_response_bytes)
            || !(1..=MAX_REQUESTS).contains(&self.max_requests)
            || ceiling.is_some_and(|cap| {
                self.allowed_domains.len() > cap.allowed_domains.len()
                    || self.max_request_bytes > cap.max_request_bytes
                    || self.max_response_bytes > cap.max_response_bytes
                    || self.max_requests > cap.max_requests
                    || (self.allow_query && !cap.allow_query)
            })
        {
            return Err(Denial::InvalidPolicy);
        }
        let mut rest = self.allowed_domains;
        while let Some((name, others)) = rest.split_first() {
            // Membership in the validated ceiling proves canonical spelling.
            let valid = match ceiling {
                Some(cap) => cap.allowed_domains.contains(name),
                None => valid_domain(name),
            };
            if !valid || others.contains(name) {
                return Err(Denial::InvalidPolicy);
            }
            rest = others;
        }
        Ok(())
    }
}

impl Floor<'_> {
    fn tighten(&mut self, policy: Policy<'_>) {
        self.domains
            .retain(|d| policy.allowed_domains.contains(&d.name));
        self.max_request_bytes = self.max_request_bytes.min(policy.max_request_bytes);
        self.max_response_bytes = self.max_response_bytes.min(policy.max_response_bytes);
        self.max_requests = self.max_requests.min(policy.max_requests);
        self.allow_query &= policy.allow_query;
    }
}

pub struct AgentEgressDomainAllowGuard<'a> {
    binding: Binding,
    ceiling: Policy<'a>,
    held_floor: Floor<'a>,
    terminal: Option<Stop>,
    last_now: i64,
    spent: Vec<Spent>,
    requests: u32,
}

/// A single dispatch under the exclusive run borrow.
pub struct Admission<'g, 'r> {
    url: Url,
    body: &'r [u8],
    response_limit: usize,
    peer: &'g mut Option<IpAddr>,
    requests: &'g mut u32,
    spent: &'g mut Vec<Spent>,
    attempt: Spent,
}

impl<'a> AgentEgressDomainAllowGuard<'a> {
    pub fn new(binding: Binding, ceiling: Policy<'a>) -> Result<Self, Denial> {
        if binding.tenant_id <= 0 || binding.run_id == 0 || binding.generation == Generation(0) {
            return Err(Denial::WrongBinding);
        }
        ceiling.validate(None)?;
        let mut domains = Vec::new();
        domains
            .try_reserve(ceiling.allowed_domains.len())
            .map_err(|_| Denial::Capacity)?;
        for &name in ceiling.allowed_domains {
            domains.push(Domain { name, peer: None });
        }
        Ok(Self {
            binding,
            ceiling,
            held_floor: Floor {
                domains,
                max_request_bytes: ceiling.max_request_bytes,
                max_response_bytes: ceiling.max_response_bytes,
                max_requests: ceiling.max_requests,
                allow_query: ceiling.allow_query,
            },
            terminal: None,
            last_now: 0,
            spent: Vec::new(),
            requests: 0,
        })
    }

    /// Clockless trusted notifications only strengthen the terminal stop.
    /// Quarantine is reversible and is evaluated only for authorized callers.
    pub fn observe(&mut self, live: Live<'_>) -> Result<(), Denial> {
        if live.binding != self.binding {
            return Err(Denial::WrongBinding);
        }
        let e = live.evidence;
        let stop = [
            (e.legal_hold, Stop::LegalHold),
            (e.immutable, Stop::Immutable),
            (e.locked, Stop::Locked),
            (e.compromised, Stop::Compromised),
            (e.revoked, Stop::Revoked),
            (e.disabled, Stop::Disabled),
        ]
        .into_iter()
        .find_map(|(active, reason)| active.then_some(reason));
        self.terminal = self.terminal.max(stop);
        self.terminal
            .map_or(Ok(()), |stop| Err(Denial::Terminal(stop)))
    }

    /// Reacquire both principals and the current server snapshot for each call.
    pub fn authorize<'g, 'r>(
        &'g mut self,
        user: &UserPrincipal,
        admin: &AdminPrincipal,
        live: Live<'_>,
        request: Request<'r>,
        now: i64,
    ) -> Result<Admission<'g, 'r>, Denial> {
        self.check(live, request, now, || Caller {
            user: (user.user(), user.generation()),
            domain: user.domain_id(),
            direct: !user.is_guest()
                && user.impersonator().is_none()
                && user.agent_grant_id().is_none(),
            admin: (admin.actor(), admin.generation()),
            admin_scope: admin.enforced_domain_scope(),
            roles: admin.role_group_ids().len(),
            unconfined: admin.is_unconfined(),
            global: !admin.global_permissions().is_empty(),
            classes: admin.sod_enforced().then(|| admin.active_sod_classes()),
            permissions: admin.permissions(),
        })
    }

    fn check<'g, 'r, 'c>(
        &'g mut self,
        live: Live<'_>,
        request: Request<'r>,
        now: i64,
        caller: impl FnOnce() -> Caller<'c>,
    ) -> Result<Admission<'g, 'r>, Denial> {
        if request.binding != self.binding {
            return Err(Denial::WrongBinding);
        }
        self.observe(live)?;
        caller().authorize(live)?;
        if live.evidence.quarantined {
            return Err(Denial::Quarantined);
        }
        live.policy.validate(Some(self.ceiling))?;
        if !self
            .held_floor
            .domains
            .iter()
            .any(|d| live.policy.allowed_domains.contains(&d.name))
        {
            return Err(Denial::InvalidPolicy);
        }
        if !(0..=253_402_300_799).contains(&now) || now < self.last_now {
            return Err(Denial::InvalidTime);
        }
        let expires_at = request
            .issued_at
            .checked_add(ATTEMPT_SECONDS)
            .ok_or(Denial::InvalidTime)?;
        if request.issued_at < 0 || request.issued_at > now || now >= expires_at {
            return Err(Denial::InvalidTime);
        }

        // A valid tightening survives even a rejected target or replay.
        self.held_floor.tighten(live.policy);
        self.last_now = now;
        self.spent.retain(|s| now < s.expires_at);
        let key = Key::new(request.attempt_sha256.into());
        if key == Key::new([0; 32].into()) {
            return Err(Denial::InvalidDigest);
        }
        if self.spent.iter().any(|s| s.key == key) {
            return Err(Denial::Replay);
        }
        if self.requests >= self.held_floor.max_requests {
            return Err(Denial::RequestLimit);
        }
        if self.spent.len() >= MAX_ATTEMPTS {
            return Err(Denial::Capacity);
        }
        if request.body.len() > self.held_floor.max_request_bytes {
            return Err(Denial::RequestTooLarge);
        }
        check_body(request.body)?;
        let url = destination(request.raw_url, self.held_floor.allow_query)?;
        let host = url.host_str().ok_or(Denial::Destination)?;
        let domain = self
            .held_floor
            .domains
            .iter_mut()
            .find(|d| d.name == host)
            .ok_or(Denial::Destination)?;
        Ok(Admission {
            url,
            body: request.body,
            response_limit: self.held_floor.max_response_bytes,
            peer: &mut domain.peer,
            requests: &mut self.requests,
            spent: &mut self.spent,
            attempt: Spent { key, expires_at },
        })
    }
}

fn valid_domain(name: &str) -> bool {
    (1..=253).contains(&name.len())
        && name.contains('.')
        && ![
            ".internal",
            ".localhost",
            ".local",
            ".localdomain",
            ".lan",
            ".arpa",
        ]
        .iter()
        .any(|suffix| name.ends_with(suffix))
        && name.split('.').all(|label| {
            (1..=63).contains(&label.len())
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        })
        && matches!(Host::parse(name), Ok(Host::Domain(parsed)) if parsed == name)
}

fn public(ip: IpAddr) -> bool {
    let canonical = ip.to_canonical();
    if ip != canonical || ssrf::blocked(canonical) {
        return false;
    }
    match canonical {
        // Azure platform services outside the usual metadata ranges.
        IpAddr::V4(ip) => ip.octets() != [168, 63, 129, 16],
        IpAddr::V6(ip) => {
            // Native global unicast excluding protocol assignments, 6to4,
            // retired 6bone, AS112 and additional documentation space.
            let [first, second, third, ..] = ip.segments();
            (0x2000..=0x3fff).contains(&first)
                && !matches!(
                    (first, second, third),
                    (0x2001, 0..=0x1ff, _)
                        | (0x2002 | 0x3ffe, _, _)
                        | (0x2620, 0x4f, 0x8000)
                        | (0x3fff, 0..=0xfff, _)
                )
        }
    }
}

fn negative_zero(bytes: &[u8]) -> bool {
    bytes
        .split(|b| !b.is_ascii_alphanumeric() && !matches!(b, b'.' | b'-' | b'_'))
        .any(|token| token == b"-0.0")
}

// This guard admits textual tool payloads. Check complete UTF-8 bodies so
// a transport chunk boundary cannot hide an invisible character.
fn check_body(bytes: &[u8]) -> Result<(), Denial> {
    let text = std::str::from_utf8(bytes).map_err(|_| Denial::InvalidBody)?;
    if negative_zero(bytes)
        || text.chars().any(|c| {
            (c.is_control() && !matches!(c, '\t' | '\r' | '\n'))
                || (!c.is_ascii() && c.is_whitespace())
                || matches!(c,
                '\u{034f}' | '\u{115f}' | '\u{1160}' | '\u{3164}' | '\u{ffa0}'
                | '\u{200b}'..='\u{200f}' | '\u{202a}'..='\u{202e}' | '\u{2060}'..='\u{206f}'
                | '\u{fe00}'..='\u{fe0f}' | '\u{feff}' | '\u{e0100}'..='\u{e01ef}')
        })
    {
        return Err(Denial::InvalidBody);
    }
    Ok(())
}

fn destination(raw: &str, allow_query: bool) -> Result<Url, Denial> {
    use Denial::Destination;
    if raw.len() > MAX_URL_BYTES
        || !raw.bytes().all(|b| b.is_ascii_graphic())
        || raw.contains(['\\', '#', '"', '<', '>', '^', '`', '{', '|', '}'])
    {
        return Err(Destination);
    }
    let (scheme, rest) = raw.split_once("://").ok_or(Destination)?;
    let authority = rest.split(['/', '?']).next().ok_or(Destination)?;
    if !scheme.eq_ignore_ascii_case("https")
        || authority.is_empty()
        || authority.contains(['@', '%'])
    {
        return Err(Destination);
    }

    // Inspect escapes once without ever dispatching the decoded text.
    let mut decoded = Vec::new();
    decoded
        .try_reserve(rest.len())
        .map_err(|_| Denial::Capacity)?;
    let mut parts = rest.split('%');
    decoded.extend_from_slice(parts.next().ok_or(Destination)?.as_bytes());
    for part in parts {
        let (hex, tail) = part.split_at_checked(2).ok_or(Destination)?;
        if !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(Destination);
        }
        let byte = u8::from_str_radix(hex, 16).map_err(|_| Destination)?;
        if !(0x20..=0x7e).contains(&byte) || matches!(byte, b'%' | b'\\') {
            return Err(Destination);
        }
        decoded.push(byte);
        decoded.extend_from_slice(tail.as_bytes());
    }
    if negative_zero(&decoded) {
        return Err(Destination);
    }

    let url = Url::parse(raw).map_err(|_| Destination)?;
    let Some(Host::Domain(host)) = url.host() else {
        return Err(Destination);
    };
    // Compare the wire authority too. The parser normalizes empty and
    // zero-padded ports, even when they would change the caller's intent.
    if !authority
        .strip_suffix(":443")
        .unwrap_or(authority)
        .eq_ignore_ascii_case(host)
        || url.scheme() != "https"
        || url.port_or_known_default() != Some(HTTPS_PORT)
        || !url.username().is_empty()
        || url.password().is_some()
        || url.fragment().is_some()
        || (!allow_query && url.query().is_some())
        || url.as_str().len() > MAX_URL_BYTES
    {
        return Err(Destination);
    }
    Ok(url)
}

impl Admission<'_, '_> {
    /// After admission, resolve the original URL's canonical DNS name without
    /// search suffixes. Dial the supplied socket once with TLS and Host
    /// bound to the URL. Disable redirects, proxies, reuse, retries and DNS
    /// fallback. Supply a time-bounded decoded reader. Deliver the response
    /// to the supervisor only after EOF and validation of the complete body.
    pub fn dispatch<R: Read>(
        self,
        dns: Resolution<'_>,
        send: impl FnOnce(&Url, SocketAddr, &[u8]) -> Result<R, Denial>,
        receive: impl FnOnce(&[u8]),
    ) -> Result<(), Denial> {
        let pin = dns.pinned.to_canonical();
        if self.url.host_str() != Some(dns.host)
            || !(1..=MAX_DNS_ANSWERS).contains(&dns.answers.len())
            || !dns.answers.iter().copied().all(public)
            || !dns.answers.contains(&dns.pinned)
            || self.peer.is_some_and(|prior| prior != pin)
            || !matches!(Host::parse(dns.host), Ok(Host::Domain(name)) if name == dns.host)
        {
            return Err(Denial::Destination);
        }

        let limit = self.response_limit.checked_add(1).ok_or(Denial::Capacity)?;
        let mut response = Vec::new();
        response
            .try_reserve_exact(limit)
            .map_err(|_| Denial::Capacity)?;
        response.resize(limit, 0);
        self.spent.try_reserve(1).map_err(|_| Denial::Capacity)?;

        // An ambiguous transport failure may already have sent the request.
        *self.requests = self.requests.checked_add(1).ok_or(Denial::RequestLimit)?;
        self.spent.push(self.attempt);
        *self.peer = Some(pin);
        let mut reader = send(&self.url, SocketAddr::new(pin, HTTPS_PORT), self.body)
            .map_err(|_| Denial::Transport)?;
        // One extra byte distinguishes exact EOF from a truncated response.
        // Fail on any read error and never deliver a prefix to the consumer.
        let mut used = 0usize;
        loop {
            let remaining = response.get_mut(used..).ok_or(Denial::ResponseTooLarge)?;
            let read = reader.read(remaining).map_err(|_| Denial::Transport)?;
            if read == 0 {
                break;
            }
            used = used.checked_add(read).ok_or(Denial::ResponseTooLarge)?;
            if used > self.response_limit {
                return Err(Denial::ResponseTooLarge);
            }
        }
        response.truncate(used);
        check_body(&response)?;
        receive(&response);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;
    use Denial::*;

    type Guard = AgentEgressDomainAllowGuard<'static>;
    const API: &str = "api.example.test";
    const ALT: &str = "alt.example.test";
    const URL: &str = "https://api.example.test/check";
    const POLICY: Policy<'static> = Policy {
        allowed_domains: &[API, ALT],
        max_request_bytes: 16,
        max_response_bytes: 32,
        max_requests: 4,
        allow_query: true,
    };
    const IP: IpAddr = IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1));
    const OTHER: IpAddr = IpAddr::V4(Ipv4Addr::new(9, 9, 9, 9));
    const DNS: Resolution<'static> = Resolution {
        host: API,
        pinned: IP,
        answers: &[IP],
    };

    fn binding() -> Binding {
        Binding {
            tenant_id: 7,
            run_id: 11,
            user_id: ActorId::new(17).unwrap(),
            generation: Generation(3),
        }
    }

    fn guard() -> Guard {
        Guard::new(binding(), POLICY).unwrap()
    }

    fn live() -> Live<'static> {
        Live {
            binding: binding(),
            eligible: true,
            evidence: Evidence::default(),
            policy: POLICY,
        }
    }

    fn request(n: u8) -> Request<'static> {
        Request {
            binding: binding(),
            raw_url: URL,
            body: b"ok",
            attempt_sha256: [n; 32],
            issued_at: 0,
        }
    }

    fn caller<'a>(permissions: &'a BTreeSet<String>, classes: &'a BTreeSet<String>) -> Caller<'a> {
        let b = binding();
        let session = (b.user_id, Generation(8));
        Caller {
            user: session,
            domain: Some(b.tenant_id),
            direct: true,
            admin: session,
            admin_scope: Some(b.tenant_id),
            roles: 1,
            unconfined: true,
            global: false,
            classes: Some(classes),
            permissions,
        }
    }

    fn admit<'g, 'r>(
        g: &'g mut Guard,
        state: Live<'_>,
        req: Request<'r>,
        now: i64,
    ) -> Result<Admission<'g, 'r>, Denial> {
        let permissions = BTreeSet::from(["access.policy_write".into()]);
        let classes = BTreeSet::from(["security".into()]);
        g.check(state, req, now, || caller(&permissions, &classes))
    }

    fn run(g: &mut Guard, state: Live<'_>, req: Request<'_>, now: i64) -> Result<(), Denial> {
        admit(g, state, req, now)?.dispatch(DNS, |_, _, _| Ok(&b"ok"[..]), |_| {})
    }

    #[test]
    fn foreign_request_or_evidence_can_neither_install_nor_observe_a_stop() {
        let b = binding();
        for bad in [
            Binding { tenant_id: 0, ..b },
            Binding { run_id: 0, ..b },
            Binding {
                generation: Generation(0),
                ..b
            },
        ] {
            assert_eq!(Guard::new(bad, POLICY).err(), Some(WrongBinding));
        }
        let mut stopped = live();
        stopped.evidence.revoked = true;
        stopped.evidence.quarantined = true;
        for foreign in [
            Binding { tenant_id: 8, ..b },
            Binding { run_id: 9, ..b },
            Binding {
                user_id: ActorId::new(4).unwrap(),
                ..b
            },
            Binding {
                generation: Generation(4),
                ..b
            },
        ] {
            let mut g = guard();
            let req = Request {
                binding: foreign,
                ..request(1)
            };
            let other = Live {
                binding: foreign,
                ..stopped
            };
            assert_eq!(run(&mut g, stopped, req, 0), Err(WrongBinding));
            assert_eq!(run(&mut g, other, request(1), 0), Err(WrongBinding));
            assert_eq!(g.observe(live()), Ok(()));
            let mut quarantined = live();
            quarantined.evidence.quarantined = true;
            assert_eq!(run(&mut g, quarantined, req, 0), Err(WrongBinding));
            assert_eq!(g.observe(stopped), Err(Terminal(Stop::Revoked)));
            assert_eq!(run(&mut g, live(), req, 0), Err(WrongBinding));
            assert_eq!(g.observe(other), Err(WrongBinding));
        }
    }

    #[test]
    fn clockless_stops_upgrade_even_when_admission_would_be_forbidden() {
        let mut g = guard();
        let mut state = live();
        state.eligible = false;
        state.policy.max_requests = 0;
        state.evidence.disabled = true;
        assert_eq!(g.observe(state), Err(Terminal(Stop::Disabled)));
        state.evidence.revoked = true;
        assert_eq!(g.observe(state), Err(Terminal(Stop::Revoked)));
        state.evidence.compromised = true;
        assert_eq!(
            run(&mut g, state, request(0), -1),
            Err(Terminal(Stop::Compromised))
        );
        assert_eq!(g.observe(live()), Err(Terminal(Stop::Compromised)));
        state.evidence.locked = true;
        assert_eq!(g.observe(state), Err(Terminal(Stop::Locked)));
        state.evidence.immutable = true;
        assert_eq!(g.observe(state), Err(Terminal(Stop::Immutable)));
        state.evidence.legal_hold = true;
        assert_eq!(g.observe(state), Err(Terminal(Stop::LegalHold)));
        assert_eq!(
            run(&mut g, live(), request(1), 0),
            Err(Terminal(Stop::LegalHold))
        );
    }

    #[test]
    fn security_permissions_match_the_complete_sod_column() {
        let (_, source) = include_str!("../../admin-identity/src/roles.rs")
            .split_once("const PERM_CLASSES:")
            .unwrap();
        let (rows, _) = source.split_once("];").unwrap();
        let expected: BTreeSet<_> = rows
            .lines()
            .filter_map(|row| row.split_once(", &["))
            .filter(|(_, classes)| classes.contains("\"security\""))
            .map(|(key, _)| key.split('"').nth(1).unwrap().to_owned())
            .collect();
        assert_eq!(expected.len(), SECURITY_PERMISSIONS.len());
        let classes = BTreeSet::from(["security".into()]);
        assert_eq!(caller(&expected, &classes).authorize(live()), Ok(()));
    }

    #[test]
    fn require_single_scoped_direct_session_before_quarantine_policy_clock_and_size() {
        let permissions = BTreeSet::from(["access.policy_write".into()]);
        let classes = BTreeSet::from(["security".into()]);
        let c = caller(&permissions, &classes);
        let other = ActorId::new(2).unwrap();
        let zero = (binding().user_id, Generation(0));
        let mixed = BTreeSet::from(["security".into(), "audit".into()]);
        let mut g = guard();
        let mut state = live();
        state.evidence.quarantined = true;
        state.policy.max_request_bytes = 0;
        let mut req = request(1);
        req.attempt_sha256 = [0; 32];
        for bad in [
            Caller { direct: false, ..c },
            Caller { domain: None, ..c },
            Caller {
                domain: Some(4),
                ..c
            },
            Caller {
                user: zero,
                admin: zero,
                ..c
            },
            Caller {
                admin: (other, c.user.1),
                ..c
            },
            Caller {
                user: (other, c.user.1),
                admin: (other, c.user.1),
                ..c
            },
            Caller {
                admin: (c.user.0, Generation(9)),
                ..c
            },
            Caller {
                admin_scope: None,
                ..c
            },
            Caller {
                admin_scope: Some(8),
                ..c
            },
            Caller { roles: 0, ..c },
            Caller { roles: 2, ..c },
            Caller {
                unconfined: false,
                ..c
            },
            Caller { global: true, ..c },
            Caller { classes: None, ..c },
            Caller {
                classes: Some(&mixed),
                ..c
            },
        ] {
            assert_eq!(g.check(state, req, -1, || bad).err(), Some(Forbidden));
            assert_eq!(
                g.check(live(), request(1), 0, || bad).err(),
                Some(Forbidden)
            );
        }
        for invalid in [
            BTreeSet::from(["access.policy_read".into()]),
            BTreeSet::from(["access.policy_write".into(), "users.impersonate".into()]),
            BTreeSet::from(["access.policy_write".into(), "system.config".into()]),
            BTreeSet::from(["access.policy_write".into(), "unknown".into()]),
        ] {
            assert_eq!(caller(&invalid, &classes).authorize(live()), Err(Forbidden));
        }
        assert_eq!(
            run(
                &mut g,
                Live {
                    eligible: false,
                    ..state
                },
                req,
                -1
            ),
            Err(Forbidden)
        );
        assert_eq!(g.observe(state), Ok(()));
        assert_eq!(run(&mut g, state, req, -1), Err(Quarantined));
        state.evidence.quarantined = false;
        assert_eq!(run(&mut g, state, req, -1), Err(InvalidPolicy));
        assert_ne!(c.user.1, binding().generation);
        assert_eq!(run(&mut g, live(), request(1), 0), Ok(()));
    }

    #[test]
    fn stale_snapshots_cannot_restore_domains_queries_or_any_cap() {
        let mut g = guard();
        let mut tight = live();
        tight.policy = Policy {
            allowed_domains: &[API],
            max_request_bytes: 2,
            max_response_bytes: 2,
            max_requests: 2,
            allow_query: false,
        };
        let mut req = request(1);
        req.raw_url = "https://alt.example.test/";
        // A refused request still carries an authorized policy update.
        assert_eq!(admit(&mut g, tight, req, 0).err(), Some(Destination));
        assert_eq!(admit(&mut g, live(), req, 0).err(), Some(Destination));
        req.raw_url = "https://api.example.test/?a=b";
        assert_eq!(admit(&mut g, live(), req, 0).err(), Some(Destination));
        req.raw_url = URL;
        req.body = b"abc";
        assert_eq!(run(&mut g, live(), req, 0), Err(RequestTooLarge));
        assert_eq!(run(&mut g, live(), request(1), 0), Ok(()));
        let result = admit(&mut g, live(), request(2), 0).unwrap().dispatch(
            DNS,
            |_, _, _| Ok(&b"abc"[..]),
            |_| unreachable!(),
        );
        assert_eq!(result, Err(ResponseTooLarge));
        assert_eq!(run(&mut g, live(), request(3), 0), Err(RequestLimit));
    }

    #[test]
    fn disjoint_live_subset_cannot_tighten_caps_advance_time_or_evict_replays() {
        let mut g = guard();
        let mut state = live();
        state.policy.allowed_domains = &[API];
        assert_eq!(run(&mut g, state, request(1), 1), Ok(()));
        state.policy = Policy {
            allowed_domains: &[ALT],
            max_request_bytes: 1,
            max_response_bytes: 1,
            max_requests: 1,
            allow_query: false,
        };
        let later = Request {
            issued_at: ATTEMPT_SECONDS,
            ..request(2)
        };
        assert_eq!(
            run(&mut g, state, later, ATTEMPT_SECONDS),
            Err(InvalidPolicy)
        );
        assert_eq!(g.last_now, 1);
        assert_eq!(g.requests, 1);
        assert_eq!(g.spent.len(), 1);
        assert_eq!(run(&mut g, live(), request(1), 1), Err(Replay));
        let query = Request {
            raw_url: "https://api.example.test/?page=2",
            ..request(2)
        };
        assert_eq!(run(&mut g, live(), query, 1), Ok(()));
    }

    #[test]
    fn invalid_clocks_and_invalid_policies_are_atomic() {
        let mut g = guard();
        assert_eq!(run(&mut g, live(), request(1), 1), Ok(()));
        let mut state = live();
        state.policy.allowed_domains = &[ALT];
        state.policy.max_requests = 1;
        for (now, issued_at) in [
            (-1, 0),
            (0, 0),
            (1, -1),
            (1, 2),
            (ATTEMPT_SECONDS, 0),
            (1, i64::MAX),
            (i64::MAX, i64::MAX - 1),
        ] {
            let req = Request {
                issued_at,
                ..request(2)
            };
            assert_eq!(run(&mut g, state, req, now), Err(InvalidTime));
        }
        let later = Request {
            issued_at: ATTEMPT_SECONDS,
            ..request(2)
        };
        for policy in [
            Policy {
                allowed_domains: &[],
                ..POLICY
            },
            Policy {
                allowed_domains: &[API, API],
                ..POLICY
            },
            Policy {
                allowed_domains: &["other.example.test"],
                ..POLICY
            },
            Policy {
                max_request_bytes: 0,
                ..state.policy
            },
            Policy {
                max_response_bytes: 0,
                ..state.policy
            },
            Policy {
                max_requests: 0,
                ..state.policy
            },
            Policy {
                max_request_bytes: 17,
                ..state.policy
            },
            Policy {
                max_response_bytes: 33,
                ..state.policy
            },
            Policy {
                max_requests: 5,
                ..state.policy
            },
        ] {
            let bad = Live { policy, ..live() };
            assert_eq!(run(&mut g, bad, later, ATTEMPT_SECONDS), Err(InvalidPolicy));
        }
        assert_eq!(g.last_now, 1);
        assert_eq!(run(&mut g, live(), request(1), 1), Err(Replay));
        assert_eq!(run(&mut g, live(), request(2), 1), Ok(()));
    }

    #[test]
    fn issuance_caps_and_query_prohibition_are_absolute() {
        let maximum = Policy {
            max_request_bytes: MAX_REQUEST_BYTES,
            max_response_bytes: MAX_RESPONSE_BYTES,
            max_requests: MAX_REQUESTS,
            allow_query: false,
            ..POLICY
        };
        for policy in [
            Policy {
                max_request_bytes: MAX_REQUEST_BYTES + 1,
                ..maximum
            },
            Policy {
                max_response_bytes: MAX_RESPONSE_BYTES + 1,
                ..maximum
            },
            Policy {
                max_requests: MAX_REQUESTS + 1,
                ..maximum
            },
            Policy {
                allowed_domains: &[API; MAX_DOMAINS + 1],
                ..maximum
            },
        ] {
            assert_eq!(Guard::new(binding(), policy).err(), Some(InvalidPolicy));
        }
        let mut g = Guard::new(binding(), maximum).unwrap();
        assert_eq!(run(&mut g, live(), request(1), 1), Err(InvalidPolicy));
        let state = Live {
            policy: maximum,
            ..live()
        };
        let bytes = vec![b'x'; MAX_REQUEST_BYTES];
        let req = Request {
            body: &bytes,
            ..request(1)
        };
        let ipv6 = "2606:4700:4700::1111".parse().unwrap();
        let dns = Resolution {
            answers: &[IP, ipv6],
            pinned: ipv6,
            ..DNS
        };
        let result = admit(&mut g, state, req, 0).unwrap().dispatch(
            dns,
            |_, peer, _| {
                assert_eq!(peer.ip(), ipv6);
                Ok(std::io::repeat(b'x').take(u64::try_from(MAX_RESPONSE_BYTES).unwrap()))
            },
            |body| assert_eq!(body.len(), MAX_RESPONSE_BYTES),
        );
        assert_eq!(result, Ok(()));
    }

    #[test]
    fn only_exact_canonical_dns_names_and_https_443() {
        for name in [
            "localhost",
            "a.local",
            "a.localhost",
            "a.internal",
            "a.lan",
            "a.arpa",
            "a.localdomain",
            "API.example.test",
            ".example.test",
            "*.example.test",
            "api..example.test",
            "api.example.test.",
            "-a.example",
            "a-.example",
            "a_b.example",
            "api.example.test:443",
            "https://api.example.test",
            "127.1",
            "0x7f.1",
            "2130706433",
            "1.1.1.1",
            "[::1]",
            "[::ffff:7f00:1]",
            &format!("{}.test", "a".repeat(64)),
        ] {
            let names = [name];
            let policy = Policy {
                allowed_domains: &names,
                ..POLICY
            };
            assert_eq!(
                AgentEgressDomainAllowGuard::new(binding(), policy).err(),
                Some(InvalidPolicy)
            );
        }

        let mut g = guard();
        for raw_url in [
            "http://api.example.test",
            "http://api.example.test:443",
            "//api.example.test/",
            "https:///api.example.test",
            "https://api.example.test:80",
            "https://api.example.test:8443",
            "https://api.example.test:0443",
            "https://api.example.test:",
            "https://@api.example.test",
            "https://a@api.example.test",
            "https://api.example.test@elsewhere.test",
            "https://api.example.test#",
            "https://sub.api.example.test",
            "https://api.example.test.invalid",
            "https://api.example.test.",
            "https://%61pi.example.test/",
            "https://api.example.test\\x",
            "https://api.example.test/%",
            "https://api.example.test/%5c",
            "https://api.example.test/%250c",
            "https://api.example.test/%0C",
            "https://api.example.test/%C2%A0",
            "https://api.example.test/%EF%B8%8F",
            "https://api.example.test/?n=%2D0.0",
            "https://127.1",
            "https://[::ffff:7f00:1]",
            "https://169.254.169.254",
            &format!("{URL}{}", "x".repeat(MAX_URL_BYTES)),
        ] {
            assert_eq!(
                admit(
                    &mut g,
                    live(),
                    Request {
                        raw_url,
                        ..request(1)
                    },
                    0
                )
                .err(),
                Some(Destination)
            );
        }
        let req = Request {
            raw_url: "HTTPS://API.EXAMPLE.TEST:443/a?x=a%20b",
            ..request(1)
        };
        assert_eq!(run(&mut g, live(), req, 0), Ok(()));
    }

    #[test]
    fn forbidden_text_is_refused_in_urls_and_complete_bodies() {
        for text in [
            "-0.0",
            "\u{c}",
            "\u{a0}",
            "\u{3000}",
            "\u{115f}",
            "\u{1160}",
            "\u{3164}",
            "\u{ffa0}",
            "\u{fe00}",
            "\u{fe0f}",
            "\u{e0100}",
            "\u{e01ef}",
        ] {
            let raw_url = format!("{URL}?n={text}");
            assert_eq!(destination(&raw_url, true).err(), Some(Destination));
            let req = Request {
                body: text.as_bytes(),
                ..request(1)
            };
            assert_eq!(run(&mut guard(), live(), req, 0), Err(InvalidBody));
        }
    }

    #[test]
    fn every_answer_must_be_native_public_and_the_pin_must_be_present() {
        let mut g = guard();
        let mut reject = |dns: Resolution<'_>| {
            let result = admit(&mut g, live(), request(1), 0)
                .unwrap()
                .dispatch::<&[u8]>(dns, |_, _, _| unreachable!(), |_| unreachable!());
            assert_eq!(result, Err(Destination));
        };
        for raw in [
            "0.0.0.0",
            "10.0.0.1",
            "100.100.100.200",
            "127.0.0.1",
            "169.254.169.254",
            "168.63.129.16",
            "172.16.0.1",
            "192.168.0.1",
            "192.31.196.1",
            "192.175.48.1",
            "198.18.0.1",
            "224.0.0.1",
            "240.0.0.1",
            "::1",
            "fe80::1",
            "fd00:ec2::254",
            "::ffff:127.0.0.1",
            "::ffff:169.254.169.254",
            "64:ff9b::1",
            "2001::1",
            "2001:db8::1",
            "2002::1",
            "3ffe:ffff::1",
            "2620:4f:8000::1",
            "3fff::1",
        ] {
            let bad = raw.parse().unwrap();
            reject(Resolution {
                answers: &[IP, bad],
                ..DNS
            });
            reject(Resolution {
                answers: &[bad],
                pinned: bad,
                ..DNS
            });
        }
        reject(Resolution {
            answers: &[],
            ..DNS
        });
        reject(Resolution {
            answers: &[IP; MAX_DNS_ANSWERS + 1],
            ..DNS
        });
        reject(Resolution {
            pinned: OTHER,
            ..DNS
        });
        reject(Resolution { host: ALT, ..DNS });
        assert!(g.spent.is_empty());
        assert_eq!(g.requests, 0);
        assert_eq!(run(&mut g, live(), request(1), 0), Ok(()));
    }

    #[test]
    fn failed_transport_spends_and_pins_only_its_own_domain() {
        let mut g = guard();
        let result = admit(&mut g, live(), request(1), 0)
            .unwrap()
            .dispatch::<&[u8]>(
                DNS,
                |url, peer, body| {
                    assert!(url.as_str() == URL);
                    assert_eq!(peer, SocketAddr::new(IP, 443));
                    assert!(body == b"ok");
                    Err(Forbidden)
                },
                |_| unreachable!(),
            );
        assert_eq!(result, Err(Transport));
        assert_eq!(run(&mut g, live(), request(1), 1), Err(Replay));
        let changed = Resolution {
            answers: &[OTHER],
            pinned: OTHER,
            ..DNS
        };
        let result = admit(&mut g, live(), request(2), 1)
            .unwrap()
            .dispatch::<&[u8]>(changed, |_, _, _| unreachable!(), |_| unreachable!());
        assert_eq!(result, Err(Destination));
        let req = Request {
            raw_url: "https://alt.example.test/",
            ..request(2)
        };
        let other = Resolution {
            host: ALT,
            ..changed
        };
        let result = admit(&mut g, live(), req, 1).unwrap().dispatch(
            other,
            |_, peer, _| {
                assert_eq!(peer.ip(), OTHER);
                Ok(&b"ok"[..])
            },
            |_| {},
        );
        assert_eq!(result, Ok(()));
        assert_eq!(g.requests, 2);
    }

    #[test]
    fn response_cap_reads_one_probe_byte_and_never_delivers_a_partial_body() {
        let mut g = guard();
        let mut received = false;
        let req = Request {
            body: &[b'x'; 16],
            ..request(1)
        };
        let result = admit(&mut g, live(), req, 0).unwrap().dispatch(
            DNS,
            |_, _, _| Ok(&[b'a'; 32][..]),
            |bytes| received = bytes.len() == 32,
        );
        assert_eq!(result, Ok(()));
        assert!(received);
        let mut stream = &[b'a'; 100][..];
        let result = admit(&mut g, live(), request(2), 0).unwrap().dispatch(
            DNS,
            |_, _, _| Ok(&mut stream),
            |_| unreachable!(),
        );
        assert_eq!(result, Err(ResponseTooLarge));
        assert_eq!(stream.len(), 67);
        assert_eq!(run(&mut g, live(), request(2), 0), Err(Replay));
        assert_eq!(g.requests, 2);
    }

    #[test]
    fn partial_read_errors_and_invalid_responses_are_never_delivered() {
        struct Broken;
        impl Read for Broken {
            fn read(&mut self, _: &mut [u8]) -> std::io::Result<usize> {
                Err(std::io::Error::other("private diagnostic"))
            }
        }
        let mut g = guard();
        let result = admit(&mut g, live(), request(1), 0).unwrap().dispatch(
            DNS,
            |_, _, _| Ok(b"prefix".as_slice().chain(Broken)),
            |_| unreachable!(),
        );
        assert_eq!(result, Err(Transport));
        assert_eq!(run(&mut g, live(), request(1), 0), Err(Replay));
        let result = admit(&mut g, live(), request(2), 0).unwrap().dispatch(
            DNS,
            |_, _, _| Ok(b"\xef\xb8".as_slice().chain(b"\x8f".as_slice())),
            |_| unreachable!(),
        );
        assert_eq!(result, Err(InvalidBody));
        assert_eq!(g.requests, 2);
    }

    #[test]
    fn replay_capacity_expires_per_key_without_refunding_dispatches() {
        let mut state = live();
        state.policy.max_requests = MAX_REQUESTS;
        let mut g = Guard::new(binding(), state.policy).unwrap();
        assert_eq!(run(&mut g, state, request(0), 0), Err(InvalidDigest));
        assert_eq!(run(&mut g, state, request(1), 0), Ok(()));
        for i in 1..MAX_ATTEMPTS {
            let mut req = Request {
                issued_at: 1,
                ..request(2)
            };
            req.attempt_sha256[0] = u8::try_from(i).unwrap();
            assert_eq!(run(&mut g, state, req, 1), Ok(()));
        }
        let next = Request {
            issued_at: 1,
            ..request(3)
        };
        assert_eq!(run(&mut g, state, next, 1), Err(Capacity));
        assert_eq!(run(&mut g, state, next, ATTEMPT_SECONDS), Ok(()));
        assert_eq!(g.spent.len(), MAX_ATTEMPTS);
        assert_eq!(
            run(
                &mut g,
                state,
                Request {
                    issued_at: 1,
                    ..request(2)
                },
                ATTEMPT_SECONDS
            ),
            Err(Replay)
        );
        assert_eq!(
            run(&mut g, state, request(1), ATTEMPT_SECONDS),
            Err(InvalidTime)
        );
        assert_eq!(g.requests, u32::try_from(MAX_ATTEMPTS).unwrap() + 1);
    }
}
