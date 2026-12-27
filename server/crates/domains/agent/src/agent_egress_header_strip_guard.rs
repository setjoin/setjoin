//! Process-local, server-side admission for one immutable run. Serialize events
//! and sends through one guard. Restore its state before resuming a run. Never
//! expose admin authority to the agent surface. No route or client is installed.
//!
//! The server supplies the source origin, policy, eligibility (including live
//! tool and grant approval), clock, attempt keys and complete DNS evidence.
//! Never log request, resolver or transport data. Return a uniform refusal.
#![forbid(unsafe_code)]

pub use crate::agent_egress_allow_pin_guard::{
    Origin, Resolution, MAX_DNS_ANSWERS, MAX_ORIGINS, MAX_REDIRECTS, MAX_URL_BYTES,
};
use reqwest::header::HeaderName;
use setjoin_authz::{
    principals::{AdminPrincipal, UserPrincipal},
    ssrf,
};
use setjoin_contracts::ids::{ActorId, Generation};
use sha2::{digest::CtOutput, Sha256};
use std::collections::{BTreeSet, HashMap};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use url::{Host, Url};

pub const MAX_HEADERS: usize = 64;
pub const MAX_HEADER_BYTES: usize = 32 * 1024;
pub const MAX_ATTEMPTS: usize = 256;
pub const ATTEMPT_SECONDS: i64 = 300;

#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Binding {
    pub tenant_id: i64,
    pub run_id: u64,
    pub user_id: ActorId,
    pub generation: Generation,
}

#[derive(Clone, Copy)]
pub struct Policy<'a> {
    pub origins: &'a [Origin<'a>],
    pub max_headers: usize,
    /// Zero disallows all redirects.
    pub max_redirects: u8,
}

impl Policy<'_> {
    fn validate(self, ceiling: Option<Self>) -> Result<(), Denial> {
        if !(1..=MAX_ORIGINS).contains(&self.origins.len())
            || !(1..=MAX_HEADERS).contains(&self.max_headers)
            || self.max_redirects > MAX_REDIRECTS
            || ceiling.is_some_and(|cap| {
                self.origins.len() > cap.origins.len()
                    || self.max_headers > cap.max_headers
                    || self.max_redirects > cap.max_redirects
            })
        {
            return Err(Denial::InvalidPolicy);
        }
        for (index, origin) in self.origins.iter().enumerate() {
            let allowed = match ceiling {
                Some(cap) => cap.origins.contains(origin),
                None => origin.port != 0 && valid_host(origin.host),
            };
            if !allowed || self.origins.iter().take(index).any(|prior| prior == origin) {
                return Err(Denial::InvalidPolicy);
            }
        }
        Ok(())
    }
}

#[derive(Clone, Copy, Default)]
pub struct Evidence {
    pub legal_hold: bool,
    pub immutable: bool,
    pub locked: bool,
    pub compromised: bool,
    pub revoked: bool,
    pub disabled: bool,
    pub quarantined: bool,
}

#[derive(Clone, Copy)]
pub struct Live<'a> {
    pub binding: Binding,
    pub evidence: Evidence,
    pub eligible: bool,
    pub policy: Policy<'a>,
}

// Ascending priority. A later observation can only strengthen the stop.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub enum Stop {
    Disabled,
    Revoked,
    Compromised,
    Locked,
    Immutable,
    LegalHold,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    WrongBinding,
    Terminal(Stop),
    Forbidden,
    Quarantined,
    InvalidPolicy,
    InvalidTime,
    Replay,
    Capacity,
    RedirectLimit,
    Destination,
    InvalidHeader,
    HeaderLimit,
    Transport,
}

#[derive(Clone, Copy)]
pub struct Header<'a> {
    pub name: &'a str,
    pub value: &'a str,
}

pub struct Request<'a> {
    pub binding: Binding,
    /// Original absolute URL or raw absolute Location, before normalization.
    pub raw_url: &'a str,
    pub headers: &'a [Header<'a>],
    pub hop: Hop,
}

pub enum Hop {
    /// Server-issued SHA-256 nonce digest with its immutable issuance time.
    /// Never accept a new start in place of a redirect.
    Start {
        digest: [u8; 32],
        issued_at: i64,
    },
    Follow(Redirect),
}

type Key = CtOutput<Sha256>;

/// Opaque, single-use continuation. A hop cannot refresh the attempt lifetime.
pub struct Redirect {
    binding: Binding,
    key: Key,
    expires_at: i64,
    hops: u8,
}

struct Spent {
    key: Key,
    expires_at: i64,
}

pub struct AgentEgressHeaderStripGuard<'a> {
    binding: Binding,
    source: Origin<'a>,
    ceiling: Policy<'a>,
    terminal: Option<Stop>,
    last_now: i64,
    max_headers: usize,
    max_redirects: u8,
    origins: Vec<Origin<'a>>,
    // DNS pins apply across ports, even after a live policy drops an origin.
    pins: HashMap<&'a str, Option<IpAddr>>,
    spent: Vec<Spent>,
}

/// Exclusive handoff. Only the trusted transport receives sanitized headers.
pub struct Admission<'g, 'r> {
    url: Url,
    headers: Vec<Header<'r>>,
    peer: &'g mut Option<IpAddr>,
    spent: &'g mut Vec<Spent>,
    chain: Redirect,
}

// Security column of admin-identity's private PERM_CLASSES, including shared
// reads. The parity test checks the complete set without a domain dependency.
const SECURITY: &[&str] = &[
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

// Private projection of the sealed direct owner and tenant policy authority.
#[derive(Clone, Copy)]
struct Caller<'a> {
    user: (ActorId, Generation),
    domain: Option<i64>,
    direct: bool,
    admin: (ActorId, Generation),
    admin_scope: Option<i64>,
    single_unconfined: bool,
    global: bool,
    classes: Option<&'a BTreeSet<String>>,
    permissions: &'a BTreeSet<String>,
}

impl Caller<'_> {
    fn require_direct_user(self, binding: Binding) -> Result<(), Denial> {
        if !self.direct
            || self.domain != Some(binding.tenant_id)
            || self.user != (binding.user_id, binding.generation)
        {
            return Err(Denial::Forbidden);
        }
        Ok(())
    }

    fn authorize(self, live: Live<'_>) -> Result<(), Denial> {
        self.require_direct_user(live.binding)?;
        let tenant = live.binding.tenant_id;
        if !live.eligible
            || self.admin != self.user
            || self.admin_scope.is_some_and(|id| id != tenant)
            || self.admin_scope.is_none()
            || !self.single_unconfined
            || self.global
            || self
                .classes
                .is_none_or(|set| set.len() != 1 || !set.contains("security"))
            || self.permissions.len() > SECURITY.len()
            || self.permissions.contains("users.impersonate")
            || !self.permissions.contains("access.policy_write")
            || self
                .permissions
                .iter()
                .any(|p| !SECURITY.contains(&p.as_str()))
        {
            return Err(Denial::Forbidden);
        }
        Ok(())
    }
}

impl<'a> AgentEgressHeaderStripGuard<'a> {
    pub fn new(binding: Binding, source: Origin<'a>, ceiling: Policy<'a>) -> Result<Self, Denial> {
        if binding.tenant_id <= 0 || binding.run_id == 0 || binding.generation == Generation(0) {
            return Err(Denial::WrongBinding);
        }
        ceiling.validate(None)?;
        if !ceiling.origins.contains(&source) {
            return Err(Denial::InvalidPolicy);
        }
        let mut origins = Vec::new();
        origins
            .try_reserve(ceiling.origins.len())
            .map_err(|_| Denial::Capacity)?;
        origins.extend_from_slice(ceiling.origins);
        let mut pins = HashMap::new();
        pins.try_reserve(ceiling.origins.len())
            .map_err(|_| Denial::Capacity)?;
        for origin in ceiling.origins {
            pins.insert(origin.host, None);
        }
        Ok(Self {
            binding,
            source,
            ceiling,
            terminal: None,
            last_now: 0,
            max_headers: ceiling.max_headers,
            max_redirects: ceiling.max_redirects,
            origins,
            pins,
            spent: Vec::new(),
        })
    }

    /// Clockless and allocation-free. Quarantine is live, never terminal.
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
        .find_map(|(active, stop)| active.then_some(stop));
        self.terminal = self.terminal.max(stop);
        match self.terminal {
            Some(reason) => Err(Denial::Terminal(reason)),
            None => Ok(()),
        }
    }

    /// Reacquire both sealed principals and server evidence on every hop.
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
            single_unconfined: admin.is_unconfined() && admin.role_group_ids().len() == 1,
            global: admin.global_any(SECURITY),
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
        if request.binding != self.binding
            || live.binding != self.binding
            || matches!(&request.hop, Hop::Follow(r) if r.binding != self.binding)
        {
            return Err(Denial::WrongBinding);
        }
        self.observe(live)?;
        caller().authorize(live)?;
        if live.evidence.quarantined {
            return Err(Denial::Quarantined);
        }
        live.policy.validate(Some(self.ceiling))?;
        if now < 0
            || now < self.last_now
            || now
                .checked_add(ATTEMPT_SECONDS)
                .is_none_or(|end| end == i64::MAX)
        {
            return Err(Denial::InvalidTime);
        }

        // Only a valid, authorized observation may advance the clock and
        // tighten the run. A refused candidate cannot undo a valid tightening.
        self.last_now = now;
        self.max_headers = self.max_headers.min(live.policy.max_headers);
        self.max_redirects = self.max_redirects.min(live.policy.max_redirects);
        self.origins
            .retain(|origin| live.policy.origins.contains(origin));
        self.spent.retain(|entry| now < entry.expires_at);

        let chain = self.continue_attempt(request.hop, now)?;
        let url = destination(request.raw_url)?;
        let origin = Origin {
            host: url.host_str().ok_or(Denial::Destination)?,
            port: url.port_or_known_default().ok_or(Denial::Destination)?,
        };
        if !self.origins.contains(&origin) {
            return Err(Denial::Destination);
        }
        let peer = self.pins.get_mut(origin.host).ok_or(Denial::Destination)?;
        let restricted = chain.hops != 0 || origin != self.source;
        let headers = sanitize(request.headers, self.max_headers, restricted)?;
        Ok(Admission {
            url,
            headers,
            peer,
            spent: &mut self.spent,
            chain,
        })
    }

    fn continue_attempt(&self, hop: Hop, now: i64) -> Result<Redirect, Denial> {
        match hop {
            Hop::Start { digest, issued_at } => {
                let key = Key::new(digest.into());
                if key == Key::new([0; 32].into()) || self.spent.iter().any(|s| s.key == key) {
                    return Err(Denial::Replay);
                }
                let expires_at = issued_at
                    .checked_add(ATTEMPT_SECONDS)
                    .ok_or(Denial::InvalidTime)?;
                if issued_at < 0 || issued_at > now || expires_at <= now {
                    return Err(Denial::InvalidTime);
                }
                if self.spent.len() >= MAX_ATTEMPTS {
                    return Err(Denial::Capacity);
                }
                Ok(Redirect {
                    binding: self.binding,
                    key,
                    expires_at,
                    hops: 0,
                })
            }
            Hop::Follow(mut chain) => {
                if !self
                    .spent
                    .iter()
                    .any(|s| s.key == chain.key && s.expires_at == chain.expires_at)
                {
                    return Err(Denial::Replay);
                }
                chain.hops = chain
                    .hops
                    .checked_add(1)
                    .filter(|&n| n <= self.max_redirects)
                    .ok_or(Denial::RedirectLimit)?;
                Ok(chain)
            }
        }
    }
}

fn sanitize<'r>(
    headers: &[Header<'r>],
    limit: usize,
    restricted: bool,
) -> Result<Vec<Header<'r>>, Denial> {
    if headers.len() > limit {
        return Err(Denial::HeaderLimit);
    }
    let mut clean = Vec::new();
    clean
        .try_reserve(headers.len())
        .map_err(|_| Denial::Capacity)?;
    let mut bytes = 0usize;
    for &header in headers {
        let Header { name, value } = header;
        // Charge the entire wire inventory before filtering, including ": " and CRLF.
        bytes = bytes
            .checked_add(name.len())
            .and_then(|n| n.checked_add(value.len()))
            .and_then(|n| n.checked_add(4))
            .filter(|&n| n <= MAX_HEADER_BYTES)
            .ok_or(Denial::HeaderLimit)?;
        if name.len() > 128
            || name.contains('_')
            || !value.bytes().all(|b| b == b' ' || b.is_ascii_graphic())
            || value.trim() == "-0.0"
        {
            return Err(Denial::InvalidHeader);
        }
        // HeaderName validates the token and folds ASCII case before matching.
        let field = HeaderName::from_bytes(name.as_bytes()).map_err(|_| Denial::InvalidHeader)?;
        let lower = field.as_str();
        if matches!(
            lower,
            "authorization"
                | "proxy-authorization"
                | "cookie"
                | "set-cookie"
                | "x-api-key"
                | "forwarded"
                | "referer"
                | "origin"
                | "x-real-ip"
        ) || lower.starts_with("x-setjoin-")
            || lower.starts_with("x-forwarded-")
        {
            continue;
        }
        if matches!(
            lower,
            "host"
                | "content-length"
                | "transfer-encoding"
                | "connection"
                | "proxy-connection"
                | "keep-alive"
                | "upgrade"
                | "trailer"
                | "te"
                | "expect"
        ) {
            return Err(Denial::InvalidHeader);
        }
        // Never relay an unknown extension (including custom credentials)
        // across origins or on any redirect, even a return to the source.
        if !restricted
            || matches!(
                lower,
                "accept" | "accept-encoding" | "content-type" | "cache-control"
            )
        {
            clean.push(header);
        }
    }
    Ok(clean)
}

fn public(ip: IpAddr) -> bool {
    let ip = ip.to_canonical();
    if ssrf::blocked(ip) {
        return false;
    }
    match ip {
        // Shared SSRF policy plus the platform virtual IP and non-native
        // IPv6 ranges excluded by the other agent egress guards.
        IpAddr::V4(ip) => ip.octets() != [168, 63, 129, 16],
        IpAddr::V6(ip) => {
            let [first, second, third, ..] = ip.segments();
            (0x2000..=0x3fff).contains(&first)
                && !matches!(
                    (first, second, third),
                    (0x2001, 0..=0x1ff, _)
                        | (0x2002, _, _)
                        | (0x2620, 0x4f, 0x8000)
                        | (0x3fff, 0..=0xfff, _)
                )
        }
    }
}

fn valid_host(raw: &str) -> bool {
    if raw.len() > 253 || !raw.is_ascii() || raw.contains('%') {
        return false;
    }
    match Host::parse(raw) {
        Ok(Host::Ipv4(ip)) => raw.parse::<Ipv4Addr>() == Ok(ip) && public(ip.into()),
        Ok(Host::Ipv6(ip)) => Host::<String>::Ipv6(ip).to_string() == raw && public(ip.into()),
        Ok(Host::Domain(name)) => {
            name == raw
                && name.contains('.')
                && ![
                    ".localhost",
                    ".local",
                    ".internal",
                    ".arpa",
                    ".lan",
                    ".localdomain",
                ]
                .iter()
                .any(|suffix| name.ends_with(suffix))
                && name.split('.').all(|label| {
                    (1..=63).contains(&label.len())
                        && !label.starts_with('-')
                        && !label.ends_with('-')
                        && label
                            .bytes()
                            .all(|b| b.is_ascii_alphanumeric() || b == b'-')
                })
        }
        Err(_) => false,
    }
}

fn destination(raw: &str) -> Result<Url, Denial> {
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
    // Admit only printable ASCII escapes. Exclude nested escapes and backslashes.
    for part in rest.split('%').skip(1) {
        let hex = part.get(..2).ok_or(Destination)?;
        if !hex.bytes().all(|b| b.is_ascii_hexdigit())
            || !matches!(
                u8::from_str_radix(hex, 16),
                Ok(0x20..=0x24 | 0x26..=0x5b | 0x5d..=0x7e)
            )
        {
            return Err(Destination);
        }
    }
    let url = Url::parse(raw).map_err(|_| Destination)?;
    let host = url.host_str().ok_or(Destination)?;
    // An exact authority comparison rejects alternate integer/octal IP
    // spellings, empty ports and userinfo before matching the origin roster.
    let port = url.port_or_known_default().ok_or(Destination)?;
    let exact = authority.eq_ignore_ascii_case(host) && port == 443
        || authority
            .rsplit_once(':')
            .is_some_and(|(h, p)| h.eq_ignore_ascii_case(host) && p == port.to_string());
    if !exact || url.scheme() != "https" || url.as_str().len() > MAX_URL_BYTES {
        return Err(Destination);
    }
    Ok(url)
}

impl Admission<'_, '_> {
    /// For the trusted resolver only. Resolve without search suffixes.
    pub fn host(&self) -> Result<&str, Denial> {
        self.url.host_str().ok_or(Denial::Destination)
    }

    /// Dial only this socket, using the URL for Host and TLS verification.
    /// Disable default credentials, cookies, referrers, proxies, DNS fallback,
    /// connection reuse, retries and automatic redirects. Send only these fields.
    pub fn dispatch(
        self,
        dns: Resolution<'_>,
        send: impl FnOnce(&Url, SocketAddr, &[Header<'_>]) -> Result<(), Denial>,
    ) -> Result<Redirect, Denial> {
        use Denial::Destination;
        let pin = dns.pinned.to_canonical();
        if self.host()? != dns.host
            || !(1..=MAX_DNS_ANSWERS).contains(&dns.answers.len())
            || !dns.answers.iter().copied().all(public)
            || !dns.answers.iter().any(|ip| ip.to_canonical() == pin)
            || self.peer.is_some_and(|prior| prior != pin)
        {
            return Err(Destination);
        }
        let literal = match Host::parse(dns.host).map_err(|_| Destination)? {
            Host::Ipv4(ip) => Some(IpAddr::V4(ip)),
            Host::Ipv6(ip) => Some(IpAddr::V6(ip).to_canonical()),
            Host::Domain(_) => None,
        };
        if literal.is_some_and(|ip| dns.answers.len() != 1 || ip != pin) {
            return Err(Destination);
        }
        let port = self.url.port_or_known_default().ok_or(Destination)?;
        // Commit before the transport can produce an ambiguous outcome.
        if self.chain.hops == 0 {
            self.spent.try_reserve(1).map_err(|_| Denial::Capacity)?;
            self.spent.push(Spent {
                key: self.chain.key.clone(),
                expires_at: self.chain.expires_at,
            });
        }
        *self.peer = Some(pin);
        send(&self.url, SocketAddr::new(pin, port), &self.headers)
            .map_err(|_| Denial::Transport)?;
        Ok(self.chain)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use Denial::*;

    const SOURCE: Origin<'static> = Origin {
        host: "api.example.test",
        port: 443,
    };
    const OTHER: Origin<'static> = Origin {
        host: "api.example.test",
        port: 8443,
    };
    const LITERAL: Origin<'static> = Origin {
        host: "8.8.8.8",
        port: 443,
    };
    const POLICY: Policy<'static> = Policy {
        origins: &[SOURCE, OTHER, LITERAL],
        max_headers: MAX_HEADERS,
        max_redirects: 2,
    };
    const URL: &str = "https://api.example.test/path";
    const CROSS: &str = "https://api.example.test:8443/path";
    const IP: IpAddr = IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8));
    const SECOND: IpAddr = IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1));
    const DNS: Resolution<'static> = Resolution {
        host: SOURCE.host,
        pinned: IP,
        answers: &[IP],
    };
    const ACCEPT: Header<'static> = Header {
        name: "Accept",
        value: "application/json",
    };
    type Guard = AgentEgressHeaderStripGuard<'static>;

    fn live() -> Live<'static> {
        Live {
            binding: Binding {
                tenant_id: 1,
                run_id: 2,
                user_id: ActorId::new(3).unwrap(),
                generation: Generation(4),
            },
            eligible: true,
            evidence: Evidence::default(),
            policy: POLICY,
        }
    }

    fn guard() -> Guard {
        Guard::new(live().binding, SOURCE, POLICY).unwrap()
    }

    fn caller<'a>(classes: &'a BTreeSet<String>, permissions: &'a BTreeSet<String>) -> Caller<'a> {
        let b = live().binding;
        Caller {
            user: (b.user_id, b.generation),
            domain: Some(b.tenant_id),
            direct: true,
            admin: (b.user_id, b.generation),
            admin_scope: Some(b.tenant_id),
            single_unconfined: true,
            global: false,
            classes: Some(classes),
            permissions,
        }
    }

    fn start(key: u8, issued_at: i64) -> Hop {
        Hop::Start {
            digest: [key; 32],
            issued_at,
        }
    }

    fn request(hop: Hop) -> Request<'static> {
        Request {
            binding: live().binding,
            raw_url: URL,
            headers: &[ACCEPT],
            hop,
        }
    }

    fn admit<'g, 'r>(
        g: &'g mut Guard,
        live: Live<'_>,
        request: Request<'r>,
        now: i64,
    ) -> Result<Admission<'g, 'r>, Denial> {
        let classes = BTreeSet::from(["security".to_owned()]);
        let permissions = BTreeSet::from(["access.policy_write".to_owned()]);
        g.check(live, request, now, || caller(&classes, &permissions))
    }

    fn send(g: &mut Guard, hop: Hop, now: i64) -> Result<Redirect, Denial> {
        admit(g, live(), request(hop), now)?.dispatch(DNS, |_, _, _| Ok(()))
    }

    #[test]
    fn binding_precedes_all_observations_and_disclosure() {
        let mut g = guard();
        let mut stop = live();
        stop.evidence.revoked = true;
        stop.evidence.quarantined = true;
        let key = stop.binding;
        for binding in [
            Binding {
                generation: Generation(0),
                ..key
            },
            Binding { run_id: 0, ..key },
            Binding {
                tenant_id: -1,
                ..key
            },
        ] {
            assert_eq!(
                Guard::new(binding, SOURCE, POLICY).err(),
                Some(WrongBinding)
            );
        }
        for binding in [
            Binding {
                tenant_id: 2,
                ..key
            },
            Binding { run_id: 3, ..key },
            Binding {
                user_id: ActorId::new(5).unwrap(),
                ..key
            },
            Binding {
                generation: Generation(5),
                ..key
            },
        ] {
            let foreign = Request {
                binding,
                ..request(start(1, 0))
            };
            assert_eq!(
                g.check(stop, foreign, -1, || unreachable!()).err(),
                Some(WrongBinding)
            );
            assert_eq!(g.observe(Live { binding, ..stop }), Err(WrongBinding));
            assert_eq!(g.observe(live()), Ok(()));
        }
        let mut redirect = send(&mut g, start(1, 0), 0).unwrap();
        redirect.binding.run_id = 7;
        assert_eq!(
            admit(&mut g, stop, request(Hop::Follow(redirect)), 0).err(),
            Some(WrongBinding)
        );
        assert_eq!(g.observe(live()), Ok(()));
        assert_eq!(g.observe(stop), Err(Terminal(Stop::Revoked)));
        let mut foreign = request(start(2, 0));
        foreign.binding.run_id = 7;
        assert_eq!(admit(&mut g, live(), foreign, 0).err(), Some(WrongBinding));
    }

    #[test]
    fn terminal_priority_is_clockless_and_monotone() {
        let mut g = guard();
        let mut l = live();
        l.eligible = false;
        l.policy.max_headers = 0;
        for reason in [
            Stop::Disabled,
            Stop::Revoked,
            Stop::Compromised,
            Stop::Locked,
            Stop::Immutable,
            Stop::LegalHold,
        ] {
            match reason {
                Stop::Disabled => l.evidence.disabled = true,
                Stop::Revoked => l.evidence.revoked = true,
                Stop::Compromised => l.evidence.compromised = true,
                Stop::Locked => l.evidence.locked = true,
                Stop::Immutable => l.evidence.immutable = true,
                Stop::LegalHold => l.evidence.legal_hold = true,
            }
            assert_eq!(
                g.check(l, request(start(0, 0)), i64::MAX, || unreachable!())
                    .err(),
                Some(Terminal(reason))
            );
            assert_eq!(g.observe(live()), Err(Terminal(reason)));
        }
        let mut lower = live();
        lower.evidence.revoked = true;
        assert_eq!(g.observe(lower), Err(Terminal(Stop::LegalHold)));
    }

    #[test]
    fn exact_security_column_includes_shared_reads() {
        let table = include_str!("../../admin-identity/src/roles.rs")
            .split_once("const PERM_CLASSES:")
            .unwrap()
            .1
            .split_once("];")
            .unwrap()
            .0;
        let canonical: BTreeSet<_> = table
            .lines()
            .filter_map(|row| row.split_once(", &["))
            .filter(|(_, classes)| classes.contains("\"security\""))
            .filter_map(|(name, _)| name.split('"').nth(1))
            .collect();
        assert_eq!(canonical, SECURITY.iter().copied().collect());
    }

    #[test]
    fn authority_precedes_quarantine_and_input_checks() {
        let mut g = guard();
        let classes = BTreeSet::from(["security".to_owned()]);
        let permissions =
            BTreeSet::from(["access.policy_write".to_owned(), "users.read".to_owned()]);
        let valid = caller(&classes, &permissions);
        let mut l = live();
        l.evidence.quarantined = true;
        l.policy.max_headers = 0;
        let wrong = BTreeSet::from(["system".to_owned()]);
        let mixed = BTreeSet::from(["security".to_owned(), "audit".to_owned()]);
        let impersonate = BTreeSet::from([
            "access.policy_write".to_owned(),
            "users.impersonate".to_owned(),
        ]);
        let unrelated =
            BTreeSet::from(["access.policy_write".to_owned(), "backup.read".to_owned()]);
        let missing = BTreeSet::from(["users.read".to_owned()]);
        for invalid in [
            Caller {
                domain: None,
                ..valid
            },
            Caller {
                domain: Some(2),
                ..valid
            },
            Caller {
                direct: false,
                ..valid
            },
            Caller {
                user: (valid.user.0, Generation(0)),
                ..valid
            },
            Caller {
                admin: (valid.user.0, Generation(5)),
                ..valid
            },
            Caller {
                admin_scope: None,
                ..valid
            },
            Caller {
                admin_scope: Some(2),
                ..valid
            },
            Caller {
                single_unconfined: false,
                ..valid
            },
            Caller {
                global: true,
                ..valid
            },
            Caller {
                classes: None,
                ..valid
            },
            Caller {
                classes: Some(&wrong),
                ..valid
            },
            Caller {
                classes: Some(&mixed),
                ..valid
            },
            Caller {
                permissions: &impersonate,
                ..valid
            },
            Caller {
                permissions: &unrelated,
                ..valid
            },
            Caller {
                permissions: &missing,
                ..valid
            },
        ] {
            assert_eq!(
                g.check(l, request(start(0, 0)), -1, || invalid).err(),
                Some(Forbidden)
            );
        }
        assert_eq!(
            admit(&mut g, l, request(start(0, 0)), -1).err(),
            Some(Quarantined)
        );
        assert!(send(&mut g, start(1, 0), 0).is_ok());
    }

    #[test]
    fn invalid_observations_do_not_change_clock_or_limits() {
        let mut g = guard();
        let mut l = live();
        for policy in [
            Policy {
                max_headers: 0,
                ..POLICY
            },
            Policy {
                max_headers: MAX_HEADERS + 1,
                ..POLICY
            },
            Policy {
                max_redirects: MAX_REDIRECTS + 1,
                ..POLICY
            },
            Policy {
                max_redirects: 3,
                ..POLICY
            },
            Policy {
                origins: &[SOURCE, SOURCE],
                ..POLICY
            },
            Policy {
                origins: &[],
                ..POLICY
            },
            Policy {
                origins: &[Origin {
                    host: "new.example.test",
                    port: 443,
                }],
                ..POLICY
            },
        ] {
            l.policy = policy;
            assert_eq!(
                admit(&mut g, l, request(start(1, 0)), 20).err(),
                Some(InvalidPolicy)
            );
        }
        l.policy = Policy {
            max_headers: 1,
            max_redirects: 0,
            origins: &[SOURCE],
        };
        for now in [-1, i64::MAX, i64::MAX - ATTEMPT_SECONDS] {
            assert_eq!(
                admit(&mut g, l, request(start(1, 0)), now).err(),
                Some(InvalidTime)
            );
        }
        let mut r = request(start(1, 0));
        r.headers = &[ACCEPT, ACCEPT];
        r.raw_url = CROSS;
        assert!(admit(&mut g, live(), r, 0).is_ok());
        let chain = send(&mut g, start(2, 0), 1).unwrap();
        assert_eq!(
            admit(&mut g, l, request(Hop::Follow(chain)), 2).err(),
            Some(RedirectLimit)
        );
        assert_eq!(send(&mut g, start(3, 0), 1).err(), Some(InvalidTime));
        let mut r = request(start(3, 0));
        r.headers = &[ACCEPT, ACCEPT];
        assert_eq!(admit(&mut g, live(), r, 2).err(), Some(HeaderLimit));
        let mut r = request(start(3, 0));
        r.raw_url = CROSS;
        assert_eq!(admit(&mut g, live(), r, 2).err(), Some(Destination));
        let chain = send(&mut g, start(3, 0), 2).unwrap();
        assert_eq!(
            send(&mut g, Hop::Follow(chain), 2).err(),
            Some(RedirectLimit)
        );
    }

    #[test]
    fn strips_duplicates_extensions_and_return_hops() {
        let mut g = guard();
        let mut fields = vec![ACCEPT];
        for name in [
            "AuTHorization",
            "authorization",
            "Proxy-Authorization",
            "Cookie",
            "set-COOKIE",
            "X-Api-Key",
            "x-SeTJoin-Test",
            "X-Forwarded-For",
            "X-FORWARDED-",
            "Forwarded",
            "Referer",
            "X-Custom",
        ] {
            fields.push(Header {
                name,
                value: "fixture",
            });
        }
        let mut dispatch = |hop, raw_url, expected| {
            let r = Request {
                raw_url,
                headers: &fields,
                ..request(hop)
            };
            admit(&mut g, live(), r, 0)?.dispatch(DNS, |_, peer, clean| {
                assert_eq!(peer.port(), if raw_url == CROSS { 8443 } else { 443 });
                assert_eq!(clean.len(), expected);
                assert!(clean
                    .iter()
                    .all(|h| h.name == "Accept" || (expected == 2 && h.name == "X-Custom")));
                assert!(clean
                    .iter()
                    .any(|h| h.name == ACCEPT.name && h.value == ACCEPT.value));
                Ok(())
            })
        };
        let first = dispatch(start(1, 0), URL, 2).unwrap();
        let second = dispatch(Hop::Follow(first), URL, 1).unwrap();
        let third = dispatch(Hop::Follow(second), CROSS, 1).unwrap();
        assert_eq!(
            dispatch(Hop::Follow(third), URL, 1).err(),
            Some(RedirectLimit)
        );
        let first = dispatch(start(2, 0), CROSS, 1).unwrap();
        dispatch(Hop::Follow(first), URL, 1).unwrap();
    }

    #[test]
    fn rejects_smuggling_controls_invisibles_and_oversize_before_stripping() {
        for name in [
            "",
            "Cookie ",
            "Coo:kie",
            "Cookie\r\n",
            "X_API_KEY",
            "Host",
            "Connection",
            "Transfer-Encoding",
            "Content-Length",
            ":authority",
            "Upgrade",
            "TE",
            "Proxy-Connection",
        ] {
            assert_eq!(
                sanitize(&[Header { name, value: "a" }], 1, true).err(),
                Some(InvalidHeader)
            );
        }
        for c in [
            '\0',
            '\r',
            '\n',
            '\t',
            '\u{c}',
            '\u{7f}',
            '\u{85}',
            '\u{a0}',
            '\u{34f}',
            '\u{115f}',
            '\u{1160}',
            '\u{3164}',
            '\u{ffa0}',
            '\u{202e}',
            '\u{2066}',
            '\u{3000}',
            '\u{fe00}',
            '\u{fe0f}',
            '\u{e0100}',
            '\u{e01ef}',
        ] {
            let value = format!("a{c}b");
            for h in [
                Header {
                    name: "Cookie",
                    value: &value,
                },
                Header {
                    name: &value,
                    value: "a",
                },
            ] {
                assert_eq!(sanitize(&[h], 1, true).err(), Some(InvalidHeader));
            }
            assert_eq!(
                destination(&format!("{URL}{value}")).err(),
                Some(Destination)
            );
        }
        assert_eq!(
            sanitize(
                &[Header {
                    name: "Accept",
                    value: "-0.0"
                }],
                1,
                false
            )
            .err(),
            Some(InvalidHeader)
        );
        let too_many = [Header {
            name: "Cookie",
            value: "a",
        }; MAX_HEADERS + 1];
        assert_eq!(
            sanitize(&too_many, MAX_HEADERS, true).err(),
            Some(HeaderLimit)
        );
        let value = "a".repeat(MAX_HEADER_BYTES);
        assert_eq!(
            sanitize(
                &[Header {
                    name: "Cookie",
                    value: &value
                }],
                1,
                true
            )
            .err(),
            Some(HeaderLimit)
        );
        assert!(sanitize(&[ACCEPT; MAX_HEADERS], MAX_HEADERS, true).is_ok());
    }

    #[test]
    fn raw_destinations_and_public_dns_are_both_required() {
        let mut g = guard();
        for raw_url in [
            "http://api.example.test/",
            "https://api.example.test:0/",
            "https://api.example.test:0443/",
            "https://@api.example.test/",
            "https://api.example.test/#",
            "https://api.example.test\\",
            "https://api.example.test/%0d%0A",
            "https://api.example.test/%250C",
            "https://api.example.test/%C2%A0",
            "https://api.example.test/%EF%B8%8F",
            "https://api.example.test/%",
            "https://api.example.test/%+1",
            "https://api.example.test.evil.test/",
            "https://134744072/",
            "https://010.010.010.010/",
            "https://[::ffff:7f00:1]/",
            "https://api.example.test:444/",
        ] {
            let r = Request {
                raw_url,
                ..request(start(1, 0))
            };
            assert_eq!(admit(&mut g, live(), r, 0).err(), Some(Destination));
        }
        for host in [
            "127.0.0.1",
            "[::1]",
            "[::ffff:7f00:1]",
            "127.1",
            "0x7f000001",
            "api.local",
            "api.example.test.",
            "foo..bar",
            "a\u{c}.test",
            "localhost",
        ] {
            assert!(!valid_host(host));
        }
        let mapped = IpAddr::V6(Ipv4Addr::LOCALHOST.to_ipv6_mapped());
        for dns in [
            Resolution {
                host: "wrong.example.test",
                ..DNS
            },
            Resolution {
                answers: &[],
                ..DNS
            },
            Resolution {
                answers: &[IP; MAX_DNS_ANSWERS + 1],
                ..DNS
            },
            Resolution {
                answers: &[IP, mapped],
                ..DNS
            },
            Resolution {
                pinned: SECOND,
                ..DNS
            },
        ] {
            assert_eq!(
                admit(&mut g, live(), request(start(1, 0)), 0)
                    .unwrap()
                    .dispatch(dns, |_, _, _| unreachable!())
                    .err(),
                Some(Destination)
            );
        }
        let literal = || Request {
            raw_url: "https://8.8.8.8/",
            ..request(start(1, 0))
        };
        let dns = Resolution {
            host: LITERAL.host,
            answers: &[SECOND],
            pinned: SECOND,
        };
        assert_eq!(
            admit(&mut g, live(), literal(), 0)
                .unwrap()
                .dispatch(dns, |_, _, _| unreachable!())
                .err(),
            Some(Destination)
        );
        let dns = Resolution {
            host: LITERAL.host,
            ..DNS
        };
        assert!(admit(&mut g, live(), literal(), 0)
            .unwrap()
            .dispatch(dns, |_, _, _| Ok(()))
            .is_ok());
    }

    #[test]
    fn changing_ports_cannot_reset_a_host_pin() {
        let mut g = guard();
        let first = send(&mut g, start(1, 0), 0).unwrap();
        let mut l = live();
        l.policy.origins = &[OTHER];
        let next = Request {
            raw_url: CROSS,
            ..request(Hop::Follow(first))
        };
        let changed = Resolution {
            pinned: SECOND,
            answers: &[SECOND],
            ..DNS
        };
        let follow = admit(&mut g, l, next, 1).unwrap();
        assert_eq!(
            follow.dispatch(changed, |_, _, _| unreachable!()).err(),
            Some(Destination)
        );
    }

    #[test]
    fn failed_handoffs_spend_only_their_key_and_pin_the_host() {
        let mut g = guard();
        assert_eq!(send(&mut g, start(0, 0), 0).err(), Some(Replay));
        let failure = admit(&mut g, live(), request(start(1, 0)), 0)
            .unwrap()
            .dispatch(DNS, |_, _, _| Err(InvalidPolicy));
        assert_eq!(failure.err(), Some(Transport));
        assert_eq!(send(&mut g, start(1, 1), 1).err(), Some(Replay));
        let chain = send(&mut g, start(2, 1), 1).unwrap();
        let changed = Resolution {
            pinned: SECOND,
            answers: &[SECOND],
            ..DNS
        };
        let follow = admit(&mut g, live(), request(Hop::Follow(chain)), 1).unwrap();
        assert_eq!(
            follow.dispatch(changed, |_, _, _| unreachable!()).err(),
            Some(Destination)
        );
        let mapped = IpAddr::V6(Ipv4Addr::new(8, 8, 8, 8).to_ipv6_mapped());
        assert!(admit(&mut g, live(), request(start(3, 1)), 1)
            .unwrap()
            .dispatch(
                Resolution {
                    pinned: mapped,
                    ..DNS
                },
                |_, peer, _| {
                    assert_eq!(peer.ip(), IP);
                    Ok(())
                }
            )
            .is_ok());
        let mut l = live();
        l.binding.run_id = 6;
        let mut other = Guard::new(l.binding, SOURCE, POLICY).unwrap();
        let r = Request {
            binding: l.binding,
            ..request(start(1, 0))
        };
        assert!(admit(&mut other, l, r, 0)
            .unwrap()
            .dispatch(changed, |_, _, _| Ok(()))
            .is_ok());
    }

    #[test]
    fn expired_attempts_release_capacity_without_resurrecting_old_proofs() {
        let mut g = guard();
        let first = send(&mut g, start(1, 0), 0).unwrap();
        for n in 1..MAX_ATTEMPTS {
            let mut digest = [2; 32];
            digest[..8].copy_from_slice(&(n as u64).to_be_bytes());
            send(
                &mut g,
                Hop::Start {
                    digest,
                    issued_at: 0,
                },
                0,
            )
            .unwrap();
        }
        assert_eq!(send(&mut g, start(3, 0), 0).err(), Some(Capacity));
        assert_eq!(
            send(&mut g, Hop::Follow(first), ATTEMPT_SECONDS).err(),
            Some(Replay)
        );
        assert_eq!(
            send(&mut g, start(1, 0), ATTEMPT_SECONDS).err(),
            Some(InvalidTime)
        );
        assert!(send(&mut g, start(3, ATTEMPT_SECONDS), ATTEMPT_SECONDS).is_ok());
        assert_eq!(g.spent.len(), 1);
    }
}
