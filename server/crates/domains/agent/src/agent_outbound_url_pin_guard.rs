//! One serialized, process-local guard per supervised run. Restore the run's
//! stops, policy floor, clock, pins and spent attempts before resuming it.
//! The supervisor supplies live tool/grant eligibility, policy, fresh sealed
//! principals and monotonic seconds for every hop. Keep admin authority off
//! the agent surface. No route, resolver or HTTP client is installed here.
//!
//! Give the agent a uniform refusal. Never log URL, DNS or transport data.
#![forbid(unsafe_code)]

pub use crate::agent_egress_header_strip_guard::{
    Binding, Evidence, Origin, Resolution, Stop, ATTEMPT_SECONDS, MAX_ATTEMPTS, MAX_DNS_ANSWERS,
    MAX_ORIGINS, MAX_REDIRECTS, MAX_URL_BYTES,
};
use setjoin_authz::{
    principals::{AdminPrincipal, UserPrincipal},
    ssrf,
};
use setjoin_contracts::ids::{ActorId, Generation};
use sha2::{digest::CtOutput, Digest as _, Sha256};
use std::collections::BTreeSet;
use std::net::{IpAddr, SocketAddr};
use url::{Host, Url};

#[derive(Clone, Copy)]
pub struct Policy<'a> {
    /// Exact canonical ASCII hosts paired with their effective HTTPS ports.
    pub origins: &'a [Origin<'a>],
    /// Zero permits only the initial request.
    pub max_redirects: u8,
}

#[derive(Clone, Copy)]
pub struct Live<'a> {
    pub binding: Binding,
    pub evidence: Evidence,
    pub eligible: bool,
    pub policy: Policy<'a>,
}

pub struct Request<'a> {
    pub binding: Binding,
    /// Original absolute URL or absolute Location, before any normalization.
    pub raw_url: &'a str,
    pub hop: Hop,
}

pub enum Hop {
    /// Only the supervisor may start an attempt. Bind a unique nonce digest
    /// to its immutable issuance time. Never restart a redirect as a new call.
    Start {
        digest: [u8; 32],
        issued_at: i64,
    },
    Follow(Redirect),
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
    RedirectLimit,
    Destination,
    Capacity,
    Transport,
}

// Security column of admin-identity's private PERM_CLASSES. The parity test
// covers shared reads without adding a cross-domain dependency.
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
        if !live.eligible
            || self.admin != self.user
            || self.admin_scope != Some(live.binding.tenant_id)
            || self.roles != 1
            || !self.unconfined
            || self.global
            || self
                .classes
                .is_none_or(|c| c.len() != 1 || !c.contains("security"))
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

type Key = CtOutput<Sha256>;

struct Spent {
    key: Key,
    expires_at: i64,
}

/// Single-use continuation held only by the transport. Keep fingerprints
/// instead of the URLs and count the initial destination in the history.
pub struct Redirect {
    binding: Binding,
    attempt: Spent,
    visited: Vec<Key>,
}

struct Allowed<'a> {
    origin: Origin<'a>,
    peer: Option<IpAddr>,
}

pub struct AgentOutboundUrlPinGuard<'a> {
    binding: Binding,
    ceiling: Policy<'a>,
    held_floor: Vec<Allowed<'a>>,
    max_redirects: u8,
    terminal: Option<Stop>,
    last_now: i64,
    spent: Vec<Spent>,
}

/// Exclusive handoff to the resolver and transport for exactly one hop.
pub struct Admission<'g, 'a> {
    guard: &'g mut AgentOutboundUrlPinGuard<'a>,
    url: Url,
    chain: Redirect,
}

impl Policy<'_> {
    fn validate(self, ceiling: Option<Self>) -> Result<(), Denial> {
        if !(1..=MAX_ORIGINS).contains(&self.origins.len())
            || self.max_redirects > MAX_REDIRECTS
            || ceiling.is_some_and(|cap| {
                self.origins.len() > cap.origins.len() || self.max_redirects > cap.max_redirects
            })
        {
            return Err(Denial::InvalidPolicy);
        }
        for (i, origin) in self.origins.iter().enumerate() {
            // Exact membership in the validated ceiling also proves syntax.
            let valid = match ceiling {
                Some(cap) => cap.origins.contains(origin),
                None => origin.port != 0 && valid_host(origin.host),
            };
            if !valid || self.origins.iter().take(i).any(|prior| prior == origin) {
                return Err(Denial::InvalidPolicy);
            }
        }
        Ok(())
    }
}

impl<'a> AgentOutboundUrlPinGuard<'a> {
    pub fn new(binding: Binding, ceiling: Policy<'a>) -> Result<Self, Denial> {
        if binding.tenant_id <= 0 || binding.run_id == 0 || binding.generation == Generation(0) {
            return Err(Denial::WrongBinding);
        }
        ceiling.validate(None)?;
        let mut held_floor = Vec::new();
        held_floor
            .try_reserve(ceiling.origins.len())
            .map_err(|_| Denial::Capacity)?;
        for &origin in ceiling.origins {
            held_floor.push(Allowed { origin, peer: None });
        }
        Ok(Self {
            binding,
            ceiling,
            held_floor,
            max_redirects: ceiling.max_redirects,
            terminal: None,
            last_now: 0,
            spent: Vec::new(),
        })
    }

    /// Apply trusted stops even without a usable clock or current principals.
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
        match self.terminal {
            Some(reason) => Err(Denial::Terminal(reason)),
            None => Ok(()),
        }
    }

    pub fn authorize(
        &mut self,
        user: &UserPrincipal,
        admin: &AdminPrincipal,
        live: Live<'_>,
        request: Request<'_>,
        now: i64,
    ) -> Result<Admission<'_, 'a>, Denial> {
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
            global: admin.global_any(SECURITY),
            classes: admin.sod_enforced().then(|| admin.active_sod_classes()),
            permissions: admin.permissions(),
        })
    }

    fn check<'c>(
        &mut self,
        live: Live<'_>,
        request: Request<'_>,
        now: i64,
        caller: impl FnOnce() -> Caller<'c>,
    ) -> Result<Admission<'_, 'a>, Denial> {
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
        let retained = |entry: &Allowed<'_>| live.policy.origins.contains(&entry.origin);
        if !self.held_floor.iter().any(retained) {
            return Err(Denial::InvalidPolicy);
        }
        if now < 0
            || now < self.last_now
            || now
                .checked_add(ATTEMPT_SECONDS)
                .is_none_or(|end| end == i64::MAX)
        {
            return Err(Denial::InvalidTime);
        }

        // A valid tightening holds even if the requested destination fails.
        self.held_floor.retain(retained);
        self.max_redirects = self.max_redirects.min(live.policy.max_redirects);
        self.last_now = now;
        self.spent.retain(|s| now < s.expires_at);

        let mut chain = self.attempt(request.hop, now)?;
        let url = destination(request.raw_url)?;
        let origin = Origin {
            host: url.host_str().ok_or(Denial::Destination)?,
            port: url.port_or_known_default().ok_or(Denial::Destination)?,
        };
        if !self.held_floor.iter().any(|entry| entry.origin == origin) {
            return Err(Denial::Destination);
        }
        let target = Key::new(Sha256::digest(url.as_str().as_bytes()));
        if target == Key::new([0; 32].into()) || chain.visited.contains(&target) {
            return Err(Denial::Replay);
        }
        chain.visited.try_reserve(1).map_err(|_| Denial::Capacity)?;
        chain.visited.push(target);
        Ok(Admission {
            guard: self,
            url,
            chain,
        })
    }

    fn attempt(&self, hop: Hop, now: i64) -> Result<Redirect, Denial> {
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
                    attempt: Spent { key, expires_at },
                    visited: Vec::new(),
                })
            }
            Hop::Follow(chain) => {
                if !self
                    .spent
                    .iter()
                    .any(|s| s.key == chain.attempt.key && s.expires_at == chain.attempt.expires_at)
                {
                    return Err(Denial::Replay);
                }
                // The prior destination count equals the next redirect number.
                if chain.visited.len() > usize::from(self.max_redirects) {
                    return Err(Denial::RedirectLimit);
                }
                Ok(chain)
            }
        }
    }
}

fn public(ip: IpAddr) -> bool {
    let canonical = ip.to_canonical();
    if ip != canonical || ssrf::blocked(canonical) {
        return false;
    }
    match canonical {
        // Azure's platform address falls outside the link-local metadata range.
        IpAddr::V4(v4) => v4.octets() != [168, 63, 129, 16],
        IpAddr::V6(v6) => {
            let [first, second, third, ..] = v6.segments();
            // Native global unicast only. Exclude special-use and tunnel ranges.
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
    let Ok(host) = Host::parse(raw) else {
        return false;
    };
    if host.to_string() != raw {
        return false;
    }
    match host {
        Host::Ipv4(ip) => public(ip.into()),
        Host::Ipv6(ip) => public(ip.into()),
        Host::Domain(name) => {
            name.contains('.')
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
    }
}

// Inspect one layer of printable ASCII only. Never reinterpret decoded
// delimiters as URL syntax or pass decoded text to the transport.
fn check_text(raw: &str) -> Result<(), Denial> {
    use Denial::Destination;
    let mut decoded = Vec::new();
    decoded
        .try_reserve(raw.len())
        .map_err(|_| Denial::Capacity)?;
    let mut parts = raw.split('%');
    decoded.extend_from_slice(parts.next().ok_or(Destination)?.as_bytes());
    for part in parts {
        let (hex, rest) = part.split_at_checked(2).ok_or(Destination)?;
        if !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(Destination);
        }
        let byte = u8::from_str_radix(hex, 16).map_err(|_| Destination)?;
        if !(0x20..=0x7e).contains(&byte) || matches!(byte, b'%' | b'\\') {
            return Err(Destination);
        }
        decoded.push(byte);
        decoded.extend_from_slice(rest.as_bytes());
    }
    if decoded
        .split(|b| matches!(b, b'/' | b'?' | b'&' | b'=' | b';' | b','))
        .any(|part| part.trim_ascii() == b"-0.0")
    {
        return Err(Destination);
    }
    Ok(())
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
    check_text(rest)?;
    let url = Url::parse(raw).map_err(|_| Destination)?;
    let host = url.host_str().ok_or(Destination)?;
    let port = url.port_or_known_default().ok_or(Destination)?;
    // Reject parser rewrites of integer, octal, hex and shortened IPv4,
    // empty or padded ports, and any ambiguous authority spelling.
    let exact = (authority.eq_ignore_ascii_case(host) && port == 443)
        || authority
            .rsplit_once(':')
            .is_some_and(|(h, p)| h.eq_ignore_ascii_case(host) && p == port.to_string());
    if !exact
        || url.scheme() != "https"
        || !url.username().is_empty()
        || url.password().is_some()
        || url.fragment().is_some()
        || url.as_str().len() > MAX_URL_BYTES
    {
        return Err(Destination);
    }
    Ok(url)
}

impl Admission<'_, '_> {
    /// Resolve only this canonical name without search suffixes. Supply a
    /// literal unchanged as the sole answer without performing a lookup.
    pub fn host(&self) -> Result<&str, Denial> {
        self.url.host_str().ok_or(Denial::Destination)
    }

    /// Dial only the supplied socket once. Preserve the URL for Host and TLS.
    /// Disable automatic redirects, retries, pooling, proxies and DNS fallback.
    /// Never forward credentials or payloads across origins. Submit each raw
    /// Location with the returned continuation and fresh authority.
    pub fn dispatch(
        self,
        dns: Resolution<'_>,
        send: impl FnOnce(&Url, SocketAddr) -> Result<(), Denial>,
    ) -> Result<Redirect, Denial> {
        use Denial::Destination;
        let pin = dns.pinned.to_canonical();
        if self.host()? != dns.host
            || !(1..=MAX_DNS_ANSWERS).contains(&dns.answers.len())
            || !dns.answers.iter().copied().all(public)
            || !dns.answers.contains(&dns.pinned)
            || self.guard.held_floor.iter().any(|entry| {
                entry.origin.host == dns.host && entry.peer.is_some_and(|prior| prior != pin)
            })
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

        // A transport failure may have sent bytes. Spend and pin before send.
        if self.chain.visited.len() == 1 {
            self.guard
                .spent
                .try_reserve(1)
                .map_err(|_| Denial::Capacity)?;
            self.guard.spent.push(Spent {
                key: self.chain.attempt.key.clone(),
                expires_at: self.chain.attempt.expires_at,
            });
        }
        for entry in &mut self.guard.held_floor {
            if entry.origin.host == dns.host {
                entry.peer = Some(pin);
            }
        }
        send(&self.url, SocketAddr::new(pin, port)).map_err(|_| Denial::Transport)?;
        Ok(self.chain)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;
    use Denial::*;

    const API: Origin<'static> = Origin {
        host: "api.example.test",
        port: 443,
    };
    const ALT: Origin<'static> = Origin { port: 8443, ..API };
    const CDN: Origin<'static> = Origin {
        host: "cdn.example.test",
        port: 443,
    };
    const POLICY: Policy<'static> = Policy {
        origins: &[API, ALT, CDN],
        max_redirects: 2,
    };
    const URL: &str = "https://api.example.test/start";
    const NEXT: &str = "https://api.example.test:8443/next";
    const END: &str = "https://cdn.example.test/end";
    const IP: IpAddr = IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8));
    const OTHER: IpAddr = IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1));
    const DNS: Resolution<'static> = Resolution {
        host: API.host,
        pinned: IP,
        answers: &[IP],
    };
    type Guard = AgentOutboundUrlPinGuard<'static>;

    fn binding() -> Binding {
        Binding {
            tenant_id: 7,
            run_id: 8,
            user_id: ActorId::new(9).unwrap(),
            generation: Generation(10),
        }
    }

    fn live() -> Live<'static> {
        Live {
            binding: binding(),
            evidence: Evidence::default(),
            eligible: true,
            policy: POLICY,
        }
    }

    fn guard() -> Guard {
        Guard::new(binding(), POLICY).unwrap()
    }

    fn caller<'a>(classes: &'a BTreeSet<String>, permissions: &'a BTreeSet<String>) -> Caller<'a> {
        let b = binding();
        Caller {
            user: (b.user_id, b.generation),
            domain: Some(b.tenant_id),
            direct: true,
            admin: (b.user_id, b.generation),
            admin_scope: Some(b.tenant_id),
            roles: 1,
            unconfined: true,
            global: false,
            classes: Some(classes),
            permissions,
        }
    }

    fn start(key: u8, issued_at: i64) -> Request<'static> {
        Request {
            binding: binding(),
            raw_url: URL,
            hop: Hop::Start {
                digest: [key; 32],
                issued_at,
            },
        }
    }

    fn follow(chain: Redirect, raw_url: &str) -> Request<'_> {
        Request {
            binding: binding(),
            raw_url,
            hop: Hop::Follow(chain),
        }
    }

    fn admit<'g>(
        g: &'g mut Guard,
        l: Live<'_>,
        request: Request<'_>,
        now: i64,
    ) -> Result<Admission<'g, 'static>, Denial> {
        let classes = BTreeSet::from(["security".to_owned()]);
        let permissions = BTreeSet::from(["access.policy_write".to_owned()]);
        g.check(l, request, now, || caller(&classes, &permissions))
    }

    fn send(g: &mut Guard, key: u8, now: i64) -> Result<Redirect, Denial> {
        admit(g, live(), start(key, now), now)?.dispatch(DNS, |_, _| Ok(()))
    }

    #[test]
    fn binding_precedes_observation_and_every_latch() {
        let b = binding();
        for invalid in [
            Binding { tenant_id: 0, ..b },
            Binding { run_id: 0, ..b },
            Binding {
                generation: Generation(0),
                ..b
            },
        ] {
            assert_eq!(Guard::new(invalid, POLICY).err(), Some(WrongBinding));
        }
        let mut stop = live();
        stop.evidence.revoked = true;
        stop.evidence.quarantined = true;
        for foreign in [
            Binding { tenant_id: 2, ..b },
            Binding {
                user_id: ActorId::new(3).unwrap(),
                ..b
            },
            Binding { run_id: 4, ..b },
            Binding {
                generation: Generation(5),
                ..b
            },
        ] {
            let mut g = guard();
            let request = || Request {
                binding: foreign,
                ..start(1, 0)
            };
            assert_eq!(admit(&mut g, stop, request(), 0).err(), Some(WrongBinding));
            assert_eq!(
                g.observe(Live {
                    binding: foreign,
                    ..stop
                }),
                Err(WrongBinding)
            );
            let mut chain = send(&mut g, 1, 0).unwrap();
            chain.binding = foreign;
            assert_eq!(
                admit(&mut g, stop, follow(chain, NEXT), 0).err(),
                Some(WrongBinding)
            );
            assert_eq!(g.observe(live()), Ok(()));
            assert_eq!(g.observe(stop), Err(Terminal(Stop::Revoked)));
            assert_eq!(
                admit(&mut g, live(), request(), 0).err(),
                Some(WrongBinding)
            );
            assert_eq!(
                g.observe(Live {
                    binding: foreign,
                    ..stop
                }),
                Err(WrongBinding)
            );
        }
    }

    #[test]
    fn terminal_priority_is_clockless_and_monotone() {
        let mut g = guard();
        let mut l = live();
        l.eligible = false;
        l.policy.origins = &[];
        l.evidence.quarantined = true;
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
                g.check(l, start(0, -1), -1, || unreachable!()).err(),
                Some(Terminal(reason))
            );
            assert_eq!(g.observe(live()), Err(Terminal(reason)));
        }
        assert_eq!(
            g.observe(Live {
                evidence: Evidence {
                    revoked: true,
                    ..Evidence::default()
                },
                ..live()
            }),
            Err(Terminal(Stop::LegalHold))
        );
    }

    #[test]
    fn security_permissions_match_perm_classes_including_shared_reads() {
        let table = include_str!("../../admin-identity/src/roles.rs")
            .split_once("const PERM_CLASSES:")
            .unwrap()
            .1
            .split_once("];")
            .unwrap()
            .0;
        let expected: BTreeSet<_> = table
            .lines()
            .filter_map(|row| row.split_once(", &["))
            .filter(|(_, classes)| classes.contains("\"security\""))
            .filter_map(|(name, _)| name.split('"').nth(1))
            .collect();
        assert_eq!(expected, SECURITY.iter().copied().collect());
        assert_eq!(expected.len(), SECURITY.len());
    }

    #[test]
    fn direct_tenant_role_and_exact_sod_precede_live_and_request_checks() {
        let mut g = guard();
        let classes = BTreeSet::from(["security".to_owned()]);
        let perms = SECURITY.iter().map(|s| s.to_string()).collect();
        let valid = caller(&classes, &perms);
        let mixed = BTreeSet::from(["security".to_owned(), "audit".to_owned()]);
        let wrong = BTreeSet::from(["system".to_owned()]);
        let impersonate = BTreeSet::from([
            "access.policy_write".to_owned(),
            "users.impersonate".to_owned(),
        ]);
        let unrelated =
            BTreeSet::from(["access.policy_write".to_owned(), "system.config".to_owned()]);
        let missing = BTreeSet::from(["users.read".to_owned()]);
        let mut l = live();
        l.evidence.quarantined = true;
        l.policy.origins = &[];
        for bad in [
            Caller {
                direct: false,
                ..valid
            },
            Caller {
                domain: None,
                ..valid
            },
            Caller {
                domain: Some(2),
                ..valid
            },
            Caller {
                user: (valid.user.0, Generation(0)),
                ..valid
            },
            Caller {
                admin: (valid.user.0, Generation(1)),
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
            Caller { roles: 0, ..valid },
            Caller { roles: 2, ..valid },
            Caller {
                unconfined: false,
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
                classes: Some(&mixed),
                ..valid
            },
            Caller {
                classes: Some(&wrong),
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
                g.check(l, start(0, 0), i64::MAX, || bad).err(),
                Some(Forbidden)
            );
        }
        assert_eq!(
            g.check(
                Live {
                    eligible: false,
                    ..l
                },
                start(0, 0),
                -1,
                || valid
            )
            .err(),
            Some(Forbidden)
        );
        assert_eq!(
            g.check(l, start(0, 0), -1, || valid).err(),
            Some(Quarantined)
        );
        assert!(g.check(live(), start(1, 0), 0, || valid).is_ok());
    }

    #[test]
    fn disjoint_floor_invalid_policy_and_bad_clocks_are_atomic() {
        let mut g = guard();
        let mut l = live();
        l.policy.origins = &[API, ALT];
        let chain = admit(&mut g, l, start(1, 2), 2)
            .unwrap()
            .dispatch(DNS, |_, _| Ok(()))
            .unwrap();
        for origins in [&[CDN][..], &[], &[API, API], &[Origin { port: 444, ..API }]] {
            let bad = Policy {
                origins,
                max_redirects: 0,
            };
            assert_eq!(
                admit(&mut g, Live { policy: bad, ..l }, start(2, 500), 500).err(),
                Some(InvalidPolicy)
            );
        }
        let mut narrow = l;
        narrow.policy.origins = &[API];
        narrow.policy.max_redirects = 0;
        for now in [-1, 1, i64::MAX, i64::MAX - ATTEMPT_SECONDS] {
            assert_eq!(
                admit(&mut g, narrow, start(2, 2), now).err(),
                Some(InvalidTime)
            );
        }
        assert_eq!(g.last_now, 2);
        assert_eq!(g.spent.len(), 1);
        assert_eq!(g.held_floor.len(), 2);
        assert_eq!(g.max_redirects, 2);
        assert_eq!(send(&mut g, 1, 3).err(), Some(Replay));
        assert!(admit(&mut g, live(), follow(chain, NEXT), 3).is_ok());
        assert_eq!(
            admit(
                &mut g,
                live(),
                Request {
                    raw_url: END,
                    ..start(2, 3)
                },
                3
            )
            .err(),
            Some(Destination)
        );
        assert_eq!(
            admit(
                &mut g,
                narrow,
                Request {
                    raw_url: NEXT,
                    ..start(2, 3)
                },
                3
            )
            .err(),
            Some(Destination)
        );
        assert_eq!(g.max_redirects, 0);
        assert_eq!(g.held_floor.len(), 1);
        assert!(send(&mut g, 2, 4).is_ok());
    }

    #[test]
    fn reject_noncanonical_hosts_and_special_addresses_at_issuance_and_dns() {
        for host in [
            "",
            "localhost",
            "a.local",
            "a.internal",
            "a.localhost",
            "api.example.test.",
            "API.example.test",
            ".example.test",
            "a..test",
            "-a.test",
            "a-.test",
            "*.example.test",
            "a%2etest",
            "a@test",
            "a.test:443",
            "0x08080808",
            "010.010.010.010",
            "134744072",
            "8.526344",
            "[::ffff:808:808]",
        ] {
            assert!(!valid_host(host));
        }
        for raw in [
            "0.0.0.0",
            "127.0.0.1",
            "10.0.0.1",
            "172.31.0.1",
            "192.168.0.1",
            "100.64.0.1",
            "100.100.100.200",
            "169.254.169.254",
            "168.63.129.16",
            "224.0.0.1",
            "::",
            "::1",
            "fe80::1",
            "fd00:ec2::254",
            "fc00::1",
            "::ffff:169.254.169.254",
            "::ffff:127.0.0.1",
            "::ffff:8.8.8.8",
            "64:ff9b::a9fe:a9fe",
            "2002:a9fe:a9fe::1",
            "2001:db8::1",
        ] {
            let ip = raw.parse::<IpAddr>().unwrap();
            let host = match ip {
                IpAddr::V4(v4) => v4.to_string(),
                IpAddr::V6(v6) => Host::<String>::Ipv6(v6).to_string(),
            };
            let origins = [Origin {
                host: &host,
                port: 443,
            }];
            assert_eq!(
                AgentOutboundUrlPinGuard::new(
                    binding(),
                    Policy {
                        origins: &origins,
                        ..POLICY
                    }
                )
                .err(),
                Some(InvalidPolicy)
            );
            let mut g = guard();
            let admission = admit(&mut g, live(), start(1, 0), 0).unwrap();
            let mixed = Resolution {
                answers: &[IP, ip],
                ..DNS
            };
            assert_eq!(
                admission.dispatch(mixed, |_, _| unreachable!()).err(),
                Some(Destination)
            );
            assert!(send(&mut g, 1, 0).is_ok());
        }
        for policy in [
            Policy {
                origins: &[],
                ..POLICY
            },
            Policy {
                origins: &[API, API],
                ..POLICY
            },
            Policy {
                origins: &[Origin { port: 0, ..API }],
                ..POLICY
            },
            Policy {
                origins: &[API; MAX_ORIGINS + 1],
                ..POLICY
            },
            Policy {
                max_redirects: MAX_REDIRECTS + 1,
                ..POLICY
            },
        ] {
            assert_eq!(Guard::new(binding(), policy).err(), Some(InvalidPolicy));
        }
    }

    #[test]
    fn https_only_exact_wire_authority_and_visible_text() {
        let mut g = guard();
        let oversized = format!("{URL}{}", "x".repeat(MAX_URL_BYTES));
        for raw_url in [
            oversized.as_str(),
            "http://api.example.test",
            "ftp://api.example.test",
            "//api.example.test",
            "https:////api.example.test",
            "https://@api.example.test",
            "https://x@api.example.test",
            "https://x:y@api.example.test",
            "https://api.example.test@cdn.example.test",
            "https://%61pi.example.test",
            "https://api.example.test:0",
            "https://api.example.test:",
            "https://api.example.test:0443",
            "https://api.example.test:444",
            "https://cdn.example.test:8443",
            "https://api.example.test.evil.test",
            "https://api.example.test.",
            "https://api.example.test\\path",
            "https://api.example.test/#",
            "https://api.example.test/%",
            "https://api.example.test/%0c",
            "https://api.example.test/%250a",
            "https://api.example.test/%5C",
            "https://api.example.test/%E3%85%A4",
            "https://api.example.test/%EF%B8%8F",
            "https://api.example.test/%C2%A0",
            "https://api.example.test/-0.0",
            "https://api.example.test/?v=%2D0.0",
        ] {
            assert_eq!(
                admit(
                    &mut g,
                    live(),
                    Request {
                        raw_url,
                        ..start(1, 0)
                    },
                    0
                )
                .err(),
                Some(Destination)
            );
        }
        for ch in [
            '\u{c}',
            '\u{a0}',
            '\u{2003}',
            '\u{115f}',
            '\u{1160}',
            '\u{3164}',
            '\u{ffa0}',
            '\u{fe00}',
            '\u{fe0f}',
            '\u{e0100}',
            '\u{e01ef}',
        ] {
            assert_eq!(destination(&format!("{URL}{ch}")).err(), Some(Destination));
        }
        let request = Request {
            raw_url: "HTTPS://API.EXAMPLE.TEST:443/a%20b",
            ..start(1, 0)
        };
        let admission = admit(&mut g, live(), request, 0).unwrap();
        assert!(admission.host().unwrap() == API.host);
        assert!(admission
            .dispatch(DNS, |url, addr| {
                assert!(url.path() == "/a%20b" && addr == SocketAddr::new(IP, 443));
                Ok(())
            })
            .is_ok());
    }

    #[test]
    fn literal_must_be_the_only_answer_and_match_the_wire_spelling() {
        let policy = Policy {
            origins: &[
                Origin {
                    host: "8.8.8.8",
                    port: 443,
                },
                Origin {
                    host: "[2606:4700:4700::1111]",
                    port: 443,
                },
            ],
            ..POLICY
        };
        let l = Live { policy, ..live() };
        let mut g = Guard::new(binding(), policy).unwrap();
        for raw_url in [
            "https://134744072",
            "https://010.010.010.010",
            "https://8.526344",
            "https://0x08080808",
            "https://8.8.8.8.",
        ] {
            assert_eq!(
                admit(
                    &mut g,
                    l,
                    Request {
                        raw_url,
                        ..start(1, 0)
                    },
                    0
                )
                .err(),
                Some(Destination)
            );
        }
        for (key, host, ip) in [
            (1, "8.8.8.8", IP),
            (
                2,
                "[2606:4700:4700::1111]",
                "2606:4700:4700::1111".parse().unwrap(),
            ),
        ] {
            let raw_url = format!("https://{host}/");
            let request = || Request {
                raw_url: &raw_url,
                ..start(key, 0)
            };
            for dns in [
                Resolution {
                    host,
                    answers: &[OTHER],
                    pinned: OTHER,
                },
                Resolution {
                    host,
                    answers: &[ip, OTHER],
                    pinned: ip,
                },
            ] {
                assert_eq!(
                    admit(&mut g, l, request(), 0)
                        .unwrap()
                        .dispatch(dns, |_, _| unreachable!())
                        .err(),
                    Some(Destination)
                );
            }
            let dns = Resolution {
                host,
                answers: &[ip],
                pinned: ip,
            };
            assert!(admit(&mut g, l, request(), 0)
                .unwrap()
                .dispatch(dns, |_, addr| {
                    assert!(addr.ip() == ip);
                    Ok(())
                })
                .is_ok());
        }
    }

    #[test]
    fn complete_dns_and_run_pin_survive_ambiguous_transport_failure() {
        let mut g = guard();
        for dns in [
            Resolution {
                host: CDN.host,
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
                pinned: OTHER,
                ..DNS
            },
        ] {
            let admission = admit(&mut g, live(), start(1, 0), 0).unwrap();
            assert_eq!(
                admission.dispatch(dns, |_, _| unreachable!()).err(),
                Some(Destination)
            );
        }
        let admission = admit(&mut g, live(), start(1, 0), 0).unwrap();
        assert_eq!(
            admission.dispatch(DNS, |_, _| Err(Forbidden)).err(),
            Some(Transport)
        );
        assert_eq!(send(&mut g, 1, 1).err(), Some(Replay));
        let request = Request {
            raw_url: NEXT,
            ..start(2, 1)
        };
        let changed = Resolution {
            answers: &[OTHER],
            pinned: OTHER,
            ..DNS
        };
        assert_eq!(
            admit(&mut g, live(), request, 1)
                .unwrap()
                .dispatch(changed, |_, _| unreachable!())
                .err(),
            Some(Destination)
        );
        assert!(send(&mut g, 2, 1).is_ok());
    }

    #[test]
    fn redirect_rechecks_authority_policy_destination_dns_and_limit() {
        let mut g = guard();
        let chain = send(&mut g, 1, 0).unwrap();
        assert_eq!(
            admit(
                &mut g,
                Live {
                    eligible: false,
                    ..live()
                },
                follow(chain, NEXT),
                0
            )
            .err(),
            Some(Forbidden)
        );
        let chain = send(&mut g, 2, 0).unwrap();
        assert_eq!(
            admit(&mut g, live(), follow(chain, "https://169.254.169.254/"), 0).err(),
            Some(Destination)
        );
        let chain = send(&mut g, 3, 0).unwrap();
        assert_eq!(
            admit(&mut g, live(), follow(chain, URL), 0).err(),
            Some(Replay)
        );
        let chain = send(&mut g, 4, 0).unwrap();
        let admission = admit(&mut g, live(), follow(chain, NEXT), 0).unwrap();
        let rebound = Resolution {
            answers: &[IP, IpAddr::V4(Ipv4Addr::LOCALHOST)],
            ..DNS
        };
        assert_eq!(
            admission.dispatch(rebound, |_, _| unreachable!()).err(),
            Some(Destination)
        );
        let chain = send(&mut g, 5, 0).unwrap();
        let chain = admit(&mut g, live(), follow(chain, NEXT), 1)
            .unwrap()
            .dispatch(DNS, |_, addr| {
                assert!(addr == SocketAddr::new(IP, 8443));
                Ok(())
            })
            .unwrap();
        let cdn = Resolution {
            host: CDN.host,
            answers: &[OTHER],
            pinned: OTHER,
        };
        let chain = admit(&mut g, live(), follow(chain, END), 2)
            .unwrap()
            .dispatch(cdn, |_, _| Ok(()))
            .unwrap();
        assert_eq!(
            admit(&mut g, live(), follow(chain, URL), 2).err(),
            Some(RedirectLimit)
        );
        let chain = send(&mut g, 6, 2).unwrap();
        let mut narrow = live();
        narrow.policy.origins = &[API, ALT];
        assert_eq!(
            admit(&mut g, narrow, follow(chain, END), 2).err(),
            Some(Destination)
        );
        let chain = send(&mut g, 7, 2).unwrap();
        narrow.policy.max_redirects = 0;
        assert_eq!(
            admit(&mut g, narrow, follow(chain, NEXT), 2).err(),
            Some(RedirectLimit)
        );
        let chain = send(&mut g, 8, 2).unwrap();
        assert_eq!(
            admit(&mut g, live(), follow(chain, NEXT), 2).err(),
            Some(RedirectLimit)
        );
    }

    #[test]
    fn replay_keys_expire_independently_and_hops_cannot_renew_them() {
        let mut g = guard();
        assert_eq!(send(&mut g, 0, 0).err(), Some(Replay));
        for issued in [-1, 1, i64::MAX] {
            assert_eq!(
                admit(&mut g, live(), start(1, issued), 0).err(),
                Some(InvalidTime)
            );
        }
        let chain = send(&mut g, 1, 0).unwrap();
        let second = send(&mut g, 2, 1).unwrap();
        for n in 2..MAX_ATTEMPTS {
            let mut digest = [0; 32];
            digest
                .get_mut(..8)
                .unwrap()
                .copy_from_slice(&(n as u64).to_be_bytes());
            let request = Request {
                hop: Hop::Start {
                    digest,
                    issued_at: 1,
                },
                ..start(1, 1)
            };
            admit(&mut g, live(), request, 1)
                .unwrap()
                .dispatch(DNS, |_, _| Ok(()))
                .unwrap();
        }
        assert_eq!(send(&mut g, 3, 1).err(), Some(Capacity));
        assert_eq!(
            admit(&mut g, live(), follow(chain, NEXT), ATTEMPT_SECONDS).err(),
            Some(Replay)
        );
        assert_eq!(
            admit(&mut g, live(), start(1, 0), ATTEMPT_SECONDS).err(),
            Some(InvalidTime)
        );
        assert_eq!(send(&mut g, 2, ATTEMPT_SECONDS).err(), Some(Replay));
        assert!(send(&mut g, 3, ATTEMPT_SECONDS).is_ok());
        assert!(admit(&mut g, live(), follow(second, NEXT), ATTEMPT_SECONDS).is_ok());
        assert_eq!(g.spent.len(), MAX_ATTEMPTS);
    }
}
