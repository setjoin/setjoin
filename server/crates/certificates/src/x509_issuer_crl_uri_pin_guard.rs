//! Offline admission for direct RFC 5280 CRL distribution points. Provision
//! one guard per certificate generation. Serialize observations and decisions,
//! restoring the terminal, policy and clock history before reuse after restart.
//! Supply the complete raw URI inventory from the authenticated certificate.
//! Reject unsupported distribution point forms and indirect CRLs at decoding.
//!
//! Resolve only after check or redirect. Call connect with fresh authority and
//! the entire answer set before dialing. Use the checked URL and one checked
//! answer on the default port, without search suffixes, proxies, re-resolution,
//! credentials, compression or automatic redirects. Verify HTTPS identity.
//! Charge all bodies before buffering. The verifier still owns CRL signatures,
//! issuer authority, scope, freshness and revocation. This module performs no I/O.
#![forbid(unsafe_code)]

use crate::crl_size_fetch_guard as crl;
use setjoin_authz::principals::{AdminPrincipal, UserPrincipal};
use sha2::{digest::CtOutput, Digest, Sha256};
use std::{collections::BTreeSet, fmt::Write, net::IpAddr};

pub use crate::crl_size_fetch_guard::{
    MAX_DNS_ANSWERS, MAX_DOWNLOAD_BYTES as MAX_FETCH_BYTES, MAX_REDIRECTS, MAX_URL_BYTES,
};
pub use crate::x509_eku_chain_intersect_guard::{Generation, Status};

pub const MAX_CDPS: usize = 32;
pub const MAX_ALLOWED_HOSTS: usize = 64;
const MAX_UNIX_SECS: i64 = 253_402_300_799;
const MAX_HOST_BYTES: usize = 253;
type Pin = CtOutput<Sha256>;
type Session = (i64, u64);

/// Only fixed denial codes implement Debug.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    InvalidBinding,
    BindingMismatch,
    LegalHold,
    Immutable,
    Locked,
    Compromised,
    Revoked,
    Disabled,
    Forbidden,
    Quarantined,
    Unknown,
    InvalidPolicy,
    InvalidClock,
    IssuerMismatch,
    CdpCount,
    InvalidUri,
    Scheme,
    HostMismatch,
    UnsafeDestination,
    RedirectLimit,
    FetchSize,
    Capacity,
}

#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Binding {
    tenant_id: i64,
    cert_id: i64,
    generation: Generation,
}

impl Binding {
    pub fn new(tenant_id: i64, cert_id: i64, generation: Generation) -> Result<Self, Denial> {
        if tenant_id <= 0 || cert_id <= 0 || generation == Generation(0) {
            return Err(Denial::InvalidBinding);
        }
        Ok(Self {
            tenant_id,
            cert_id,
            generation,
        })
    }
}

#[derive(Clone, Copy)]
pub struct Policy<'a> {
    /// Exact ASCII DNS names, dotted decimal IPv4 or bracketed IPv6, without ports.
    pub allowed_hosts: &'a [&'a str],
    pub max_cdps: usize,
    /// Inclusive across the entire redirect chain.
    pub max_fetch_bytes: u64,
    /// Zero disables all redirects.
    pub max_redirects: u8,
    /// HTTP requires explicit opt-in. HTTPS can never downgrade.
    pub allow_http: bool,
}

#[derive(Clone, Copy)]
pub struct Live<'a> {
    pub binding: &'a Binding,
    pub status: Status,
    pub policy: Policy<'a>,
}

#[derive(Clone, Copy)]
pub struct Request<'a> {
    pub binding: &'a Binding,
    /// SHA-256 of the authenticated issuer's complete DER SubjectPublicKeyInfo.
    pub issuer_spki_sha256: [u8; 32],
    pub cdps: &'a [&'a str],
    /// Zero-based index into the original inventory.
    pub selected: usize,
}

struct Floor {
    allowed_hosts: Vec<Host>,
    max_cdps: usize,
    max_fetch_bytes: u64,
    max_redirects: u8,
    allow_http: bool,
}

impl Floor {
    fn new(policy: Policy<'_>) -> Result<Self, Denial> {
        if !(1..=MAX_ALLOWED_HOSTS).contains(&policy.allowed_hosts.len())
            || !(1..=MAX_CDPS).contains(&policy.max_cdps)
            || !(1..=MAX_FETCH_BYTES).contains(&policy.max_fetch_bytes)
            || policy.max_redirects > MAX_REDIRECTS
        {
            return Err(Denial::InvalidPolicy);
        }
        let mut hosts = Vec::new();
        hosts
            .try_reserve(policy.allowed_hosts.len())
            .map_err(|_| Denial::Capacity)?;
        for raw in policy.allowed_hosts {
            let host = Host::parse(raw).map_err(|err| match err {
                Denial::Capacity => err,
                _ => Denial::InvalidPolicy,
            })?;
            if hosts.contains(&host) {
                return Err(Denial::InvalidPolicy);
            }
            hosts.push(host);
        }
        Ok(Self {
            allowed_hosts: hosts,
            max_cdps: policy.max_cdps,
            max_fetch_bytes: policy.max_fetch_bytes,
            max_redirects: policy.max_redirects,
            allow_http: policy.allow_http,
        })
    }

    fn intersect(&self, policy: Policy<'_>) -> Result<Self, Denial> {
        let mut next = Self::new(policy)?;
        next.allowed_hosts
            .retain(|host| self.allowed_hosts.contains(host));
        if next.allowed_hosts.is_empty() {
            return Err(Denial::InvalidPolicy);
        }
        next.max_cdps = self.max_cdps.min(next.max_cdps);
        next.max_fetch_bytes = self.max_fetch_bytes.min(next.max_fetch_bytes);
        next.max_redirects = self.max_redirects.min(next.max_redirects);
        next.allow_http &= self.allow_http;
        Ok(next)
    }
}

// Security column of admin-identity's private PERM_CLASSES, including shared
// reads. The catalog parity test detects drift.
const WRITE: &str = "security.write";
const SECURITY_PERMISSIONS: &[&str] = &[
    "users.read",
    "users.suspend",
    "users.password_reset",
    "roles.manage",
    WRITE,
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

struct Access<'a> {
    user: Session,
    admin: Session,
    domain: Option<i64>,
    direct: bool,
    admin_scope: Option<i64>,
    roles: usize,
    unconfined: bool,
    global: bool,
    classes: Option<&'a BTreeSet<String>>,
    permissions: &'a BTreeSet<String>,
}

impl<'a> Access<'a> {
    fn sealed(user: &UserPrincipal, admin: &'a AdminPrincipal) -> Self {
        Self {
            user: (user.user().get(), user.generation().0),
            admin: (admin.actor().get(), admin.generation().0),
            domain: user.domain_id(),
            direct: !user.is_guest()
                && user.impersonator().is_none()
                && user.agent_grant_id().is_none(),
            admin_scope: admin.enforced_domain_scope(),
            roles: admin.role_group_ids().len(),
            unconfined: admin.is_unconfined(),
            global: !admin.global_permissions().is_empty(),
            classes: admin.sod_enforced().then(|| admin.active_sod_classes()),
            permissions: admin.permissions(),
        }
    }

    fn require_direct_user(&self, tenant: i64) -> Result<(), Denial> {
        if !self.direct
            || self.domain != Some(tenant)
            || self.user.0 <= 0
            || self.user.1 == 0
            || self.user != self.admin
        {
            return Err(Denial::Forbidden);
        }
        Ok(())
    }

    fn authorize(self, tenant: i64, prior: Option<Session>) -> Result<Session, Denial> {
        self.require_direct_user(tenant)?;
        // One tenant assignment must itself be both unconfined and authorized.
        if prior.is_some_and(|session| session != self.user)
            || self.admin_scope != Some(tenant)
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
        Ok(self.user)
    }
}

pub struct X509IssuerCrlUriPinGuard {
    expected: Binding,
    issuer: Pin,
    terminal: Status,
    held_floor: Floor,
    last_now: i64,
}

impl X509IssuerCrlUriPinGuard {
    /// Provision the issuer pin independently of the certificate and fetched list.
    pub fn new(
        expected: Binding,
        issuer_spki_sha256: [u8; 32],
        policy: Policy<'_>,
    ) -> Result<Self, Denial> {
        let issuer = Pin::new(issuer_spki_sha256.into());
        if issuer == Pin::new([0; 32].into()) {
            return Err(Denial::InvalidBinding);
        }
        Ok(Self {
            expected,
            issuer,
            terminal: Status::Good,
            held_floor: Floor::new(policy)?,
            last_now: 0,
        })
    }

    /// Deliver trusted events without a clock or actor. Only terminal states latch.
    pub fn observe(&mut self, binding: &Binding, status: Status) -> Result<(), Denial> {
        if self.expected != *binding {
            return Err(Denial::BindingMismatch);
        }
        let effective = self.terminal.max(status);
        let denial = match effective {
            Status::LegalHold => Denial::LegalHold,
            Status::Immutable => Denial::Immutable,
            Status::Locked => Denial::Locked,
            Status::Compromised => Denial::Compromised,
            Status::Revoked => Denial::Revoked,
            Status::Disabled => Denial::Disabled,
            Status::Good | Status::Unknown | Status::Quarantined => return Ok(()),
        };
        self.terminal = effective;
        Err(denial)
    }

    /// Check every distribution point before resolving the selected one.
    pub fn check(
        &mut self,
        user: &UserPrincipal,
        admin: &AdminPrincipal,
        live: Live<'_>,
        request: Request<'_>,
        now: i64,
    ) -> Result<Destination, Denial> {
        self.begin(live, request, now, || Access::sealed(user, admin))
    }

    fn admit<'a>(
        &mut self,
        binding: &Binding,
        prior: Option<Session>,
        live: Live<'_>,
        now: i64,
        access: impl FnOnce() -> Access<'a>,
    ) -> Result<Session, Denial> {
        if self.expected != *binding {
            return Err(Denial::BindingMismatch);
        }
        self.observe(live.binding, live.status)?;
        let session = access().authorize(self.expected.tenant_id, prior)?;
        let next = self.held_floor.intersect(live.policy)?;
        if !(self.last_now..=MAX_UNIX_SECS).contains(&now) {
            return Err(Denial::InvalidClock);
        }
        // Even a rejected inventory cannot undo an authenticated tightening.
        self.held_floor = next;
        self.last_now = now;
        match live.status {
            Status::Quarantined => Err(Denial::Quarantined),
            Status::Unknown => Err(Denial::Unknown),
            _ => Ok(session),
        }
    }

    fn begin<'a>(
        &mut self,
        live: Live<'_>,
        request: Request<'_>,
        now: i64,
        access: impl FnOnce() -> Access<'a>,
    ) -> Result<Destination, Denial> {
        let session = self.admit(request.binding, None, live, now, access)?;
        let issuer = Pin::new(request.issuer_spki_sha256.into());
        if issuer != self.issuer {
            return Err(Denial::IssuerMismatch);
        }
        let floor = &self.held_floor;
        let count = request.cdps.len();
        if count > floor.max_cdps || request.selected >= count {
            return Err(Denial::CdpCount);
        }
        let mut hosts = Vec::new();
        hosts.try_reserve(count).map_err(|_| Denial::Capacity)?;
        let mut selected_https = false;
        let mut used_http = false;
        for (index, raw) in request.cdps.iter().enumerate() {
            let (host, https) = floor.target(raw)?;
            used_http |= !https;
            if index == request.selected {
                selected_https = https;
            }
            hosts.push(host);
        }
        let host = *hosts.get(request.selected).ok_or(Denial::CdpCount)?;
        Ok(Destination {
            host,
            fetch: Fetch {
                binding: self.expected,
                issuer,
                session,
                hosts,
                count,
                https: selected_https,
                used_http,
                limit: floor.max_fetch_bytes,
                total: 0,
                has_body: false,
            },
        })
    }

    /// Recheck authority after DNS, before opening the connection. Supply all
    /// fresh answers for this hop, or just the literal itself.
    pub fn connect(
        &mut self,
        user: &UserPrincipal,
        admin: &AdminPrincipal,
        live: Live<'_>,
        destination: Destination,
        addresses: &[IpAddr],
        now: i64,
    ) -> Result<Fetch, Denial> {
        self.resolved(live, destination, addresses, now, || {
            Access::sealed(user, admin)
        })
    }

    fn resolved<'a>(
        &mut self,
        live: Live<'_>,
        mut destination: Destination,
        addresses: &[IpAddr],
        now: i64,
        access: impl FnOnce() -> Access<'a>,
    ) -> Result<Fetch, Denial> {
        destination.fetch = self.resume(live, destination.fetch, now, access)?;
        destination.connect(addresses)
    }

    /// Charge actual bytes before buffering, including discarded redirect bodies.
    pub fn charge(
        &mut self,
        user: &UserPrincipal,
        admin: &AdminPrincipal,
        live: Live<'_>,
        fetch: Fetch,
        bytes: u64,
        now: i64,
    ) -> Result<Fetch, Denial> {
        self.resume(live, fetch, now, || Access::sealed(user, admin))?
            .charge(bytes)
    }

    /// Consume the preceding hop. Only absolute locations are eligible.
    pub fn redirect(
        &mut self,
        user: &UserPrincipal,
        admin: &AdminPrincipal,
        live: Live<'_>,
        fetch: Fetch,
        location: &str,
        now: i64,
    ) -> Result<Destination, Denial> {
        self.resume(live, fetch, now, || Access::sealed(user, admin))?
            .redirect(&self.held_floor, location)
    }

    /// Recheck live authority and the entire fetch before using the verified CRL.
    pub fn finish(
        &mut self,
        user: &UserPrincipal,
        admin: &AdminPrincipal,
        live: Live<'_>,
        fetch: Fetch,
        now: i64,
    ) -> Result<(), Denial> {
        self.resume(live, fetch, now, || Access::sealed(user, admin))?
            .finish()
    }

    fn resume<'a>(
        &mut self,
        live: Live<'_>,
        mut fetch: Fetch,
        now: i64,
        access: impl FnOnce() -> Access<'a>,
    ) -> Result<Fetch, Denial> {
        self.admit(&fetch.binding, Some(fetch.session), live, now, access)?;
        let floor = &self.held_floor;
        if fetch.issuer != self.issuer {
            return Err(Denial::IssuerMismatch);
        }
        if fetch.count > floor.max_cdps {
            return Err(Denial::CdpCount);
        }
        if fetch.used_http && !floor.allow_http {
            return Err(Denial::Scheme);
        }
        if fetch
            .hosts
            .iter()
            .any(|host| !floor.allowed_hosts.contains(host))
        {
            return Err(Denial::HostMismatch);
        }
        if fetch.redirects()? > usize::from(floor.max_redirects) {
            return Err(Denial::RedirectLimit);
        }
        fetch.limit = fetch.limit.min(floor.max_fetch_bytes);
        if fetch.total > fetch.limit {
            return Err(Denial::FetchSize);
        }
        Ok(fetch)
    }
}

/// One preflight, consumed by the answer check. No URL is retained.
#[must_use]
pub struct Destination {
    host: Host,
    fetch: Fetch,
}

impl Destination {
    fn connect(self, addresses: &[IpAddr]) -> Result<Fetch, Denial> {
        if !(1..=MAX_DNS_ANSWERS).contains(&addresses.len())
            || matches!(self.host, Host::Ip(ip) if !matches!(addresses, [one] if one.to_canonical() == ip))
        {
            return Err(Denial::UnsafeDestination);
        }
        for &address in addresses {
            Host::ip(address)?;
        }
        Ok(self.fetch)
    }
}

/// Linear state for one fetch. Failed charges and redirects consume it.
#[must_use]
pub struct Fetch {
    binding: Binding,
    issuer: Pin,
    session: Session,
    // Initial inventory followed by one pin per redirect.
    hosts: Vec<Host>,
    count: usize,
    https: bool,
    used_http: bool,
    limit: u64,
    total: u64,
    has_body: bool,
}

impl Fetch {
    fn finish(self) -> Result<(), Denial> {
        if !self.has_body {
            return Err(Denial::FetchSize);
        }
        Ok(())
    }

    fn charge(mut self, bytes: u64) -> Result<Self, Denial> {
        self.total = self
            .total
            .checked_add(bytes)
            .filter(|n| *n <= self.limit)
            .ok_or(Denial::FetchSize)?;
        self.has_body |= bytes != 0;
        Ok(self)
    }

    fn redirects(&self) -> Result<usize, Denial> {
        self.hosts
            .len()
            .checked_sub(self.count)
            .ok_or(Denial::RedirectLimit)
    }

    fn redirect(mut self, floor: &Floor, raw: &str) -> Result<Destination, Denial> {
        if self.redirects()? >= usize::from(floor.max_redirects) {
            return Err(Denial::RedirectLimit);
        }
        let (host, https) = floor.target(raw)?;
        if self.https && !https {
            return Err(Denial::Scheme);
        }
        self.hosts.try_reserve(1).map_err(|_| Denial::Capacity)?;
        self.hosts.push(host);
        self.https = https;
        self.has_body = false;
        Ok(Destination { host, fetch: self })
    }
}

#[derive(Clone, Copy, Eq, PartialEq)]
enum Host {
    Dns([u8; 32]),
    Ip(IpAddr),
}

impl Host {
    fn parse(raw: &str) -> Result<Self, Denial> {
        if raw.is_empty() || raw.len() > MAX_HOST_BYTES {
            return Err(Denial::InvalidUri);
        }
        if let Some(inner) = raw.strip_prefix('[').and_then(|s| s.strip_suffix(']')) {
            return Self::ip(IpAddr::V6(inner.parse().map_err(|_| Denial::InvalidUri)?));
        }
        if let Ok(v4) = raw.parse() {
            return Self::ip(IpAddr::V4(v4));
        }
        // Never pass authority delimiters, ports or escapes as DNS labels.
        if !raw
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.'))
        {
            return Err(Denial::InvalidUri);
        }
        let mut probe = Self::probe()?;
        probe.push_str(raw);
        probe.make_ascii_lowercase();
        Self::validate(&probe)?;
        Ok(Self::Dns(Sha256::digest(probe.as_bytes()).into()))
    }

    fn ip(address: IpAddr) -> Result<Self, Denial> {
        let ip = address.to_canonical();
        let mut probe = Self::probe()?;
        match ip {
            IpAddr::V4(v4) => write!(probe, "{v4}"),
            // Retired 6bone space lies inside the global unicast range.
            IpAddr::V6(v6) if v6.segments().first() == Some(&0x3ffe) => {
                return Err(Denial::UnsafeDestination);
            }
            IpAddr::V6(v6) => write!(probe, "[{v6}]"),
        }
        .map_err(|_| Denial::Capacity)?;
        Self::validate(&probe)?;
        Ok(Self::Ip(ip))
    }

    // Use the sibling's DNS profile, public-address exclusions and authz's
    // url::Host::parse path after IP canonicalization, for both schemes.
    fn probe() -> Result<String, Denial> {
        let mut probe = String::new();
        probe
            .try_reserve_exact("https://".len() + MAX_HOST_BYTES)
            .map_err(|_| Denial::Capacity)?;
        probe.push_str("https://");
        Ok(probe)
    }

    fn validate(probe: &str) -> Result<(), Denial> {
        crl::validate_url(probe).map_err(|err| match err {
            crl::Denial::Capacity => Denial::Capacity,
            crl::Denial::UnsafeDestination => Denial::UnsafeDestination,
            _ => Denial::InvalidUri,
        })
    }
}

impl Floor {
    fn target(&self, raw: &str) -> Result<(Host, bool), Denial> {
        if raw.len() > MAX_URL_BYTES
            || !raw.bytes().all(|b| b.is_ascii_graphic())
            || raw.contains(['\\', '#', '"', '<', '>', '^', '\x60', '{', '|', '}'])
        {
            return Err(Denial::InvalidUri);
        }
        let (scheme, rest) = raw.split_once("://").ok_or(Denial::InvalidUri)?;
        let https = scheme.eq_ignore_ascii_case("https");
        if !https && !(self.allow_http && scheme.eq_ignore_ascii_case("http")) {
            return Err(Denial::Scheme);
        }
        let authority = rest.split(['/', '?']).next().ok_or(Denial::InvalidUri)?;
        let port = if https { ":443" } else { ":80" };
        let host = Host::parse(authority.strip_suffix(port).unwrap_or(authority))?;
        if !self.allowed_hosts.contains(&host) {
            return Err(Denial::HostMismatch);
        }
        // No decoded controls, backslashes, non-ASCII octets or nested escapes.
        for escape in rest.split('%').skip(1) {
            let pair = escape.get(..2).ok_or(Denial::InvalidUri)?;
            if !pair.bytes().all(|b| b.is_ascii_hexdigit())
                || !matches!(
                    u8::from_str_radix(pair, 16),
                    Ok(0x20..=0x24 | 0x26..=0x5b | 0x5d..=0x7e)
                )
            {
                return Err(Denial::InvalidUri);
            }
        }
        Ok((host, https))
    }
}

#[cfg(test)]
mod tests {
    use super::{Denial::*, *};
    use proptest::{prelude::*, test_runner::RngSeed};
    use std::sync::LazyLock;

    const B: Binding = Binding {
        tenant_id: 7,
        cert_id: 2,
        generation: Generation(9),
    };
    const ISSUER: [u8; 32] = [42; 32];
    const URL: &str = "https://crl.example.org/root.crl";
    const HTTP: &str = "http://crl.example.org:80/leaf.crl";
    const OTHER: &str = "https://mirror.example.org/list";
    const POLICY: Policy<'static> = Policy {
        allowed_hosts: &["crl.example.org", "mirror.example.org"],
        max_cdps: 2,
        max_fetch_bytes: 8,
        max_redirects: 1,
        allow_http: true,
    };
    const STRICT: Policy<'static> = Policy {
        allowed_hosts: &["CRL.example.org"],
        max_cdps: 1,
        max_fetch_bytes: 4,
        max_redirects: 0,
        allow_http: false,
    };
    const LIVE: Live<'static> = Live {
        binding: &B,
        status: Status::Good,
        policy: POLICY,
    };
    const REQUEST: Request<'static> = Request {
        binding: &B,
        issuer_spki_sha256: ISSUER,
        cdps: &[URL],
        selected: 0,
    };
    const PUBLIC: IpAddr = IpAddr::V4(std::net::Ipv4Addr::new(8, 8, 8, 8));

    fn guard() -> X509IssuerCrlUriPinGuard {
        X509IssuerCrlUriPinGuard::new(B, ISSUER, POLICY).unwrap()
    }

    fn access() -> Access<'static> {
        static CLASSES: LazyLock<BTreeSet<String>> =
            LazyLock::new(|| BTreeSet::from(["security".into()]));
        static PERMS: LazyLock<BTreeSet<String>> = LazyLock::new(|| BTreeSet::from([WRITE.into()]));
        Access {
            user: (3, 4),
            admin: (3, 4),
            domain: Some(7),
            direct: true,
            admin_scope: Some(7),
            roles: 1,
            unconfined: true,
            global: false,
            classes: Some(&CLASSES),
            permissions: &PERMS,
        }
    }

    fn denied() -> Access<'static> {
        Access {
            roles: 2,
            ..access()
        }
    }

    fn fetch(g: &mut X509IssuerCrlUriPinGuard) -> Fetch {
        g.begin(LIVE, REQUEST, 1, access)
            .unwrap()
            .connect(&[PUBLIC])
            .unwrap()
    }

    #[test]
    fn resource_and_nonzero_issuer_pin_are_independent_of_session() {
        for (tenant, cert, generation) in [(0, 2, 9), (7, -1, 9), (7, 2, 0)] {
            assert_eq!(
                Binding::new(tenant, cert, Generation(generation)).err(),
                Some(InvalidBinding)
            );
        }
        assert_eq!(
            X509IssuerCrlUriPinGuard::new(B, [0; 32], POLICY).err(),
            Some(InvalidBinding)
        );
        let mut g = guard();
        for issuer_spki_sha256 in [[0; 32], [41; 32]] {
            let request = Request {
                issuer_spki_sha256,
                ..REQUEST
            };
            assert_eq!(
                g.begin(LIVE, request, 0, access).err(),
                Some(IssuerMismatch)
            );
        }
        assert!(g.begin(LIVE, REQUEST, 0, access).is_ok());
    }

    #[test]
    fn binding_before_observation_and_observation_before_authorization() {
        let mut g = guard();
        let hold = Live {
            status: Status::LegalHold,
            ..LIVE
        };
        for foreign in [
            Binding { tenant_id: 8, ..B },
            Binding { cert_id: 3, ..B },
            Binding {
                generation: Generation(10),
                ..B
            },
        ] {
            let request = Request {
                binding: &foreign,
                ..REQUEST
            };
            assert_eq!(
                g.begin(hold, request, -1, denied).err(),
                Some(BindingMismatch)
            );
            assert_eq!(
                g.begin(
                    Live {
                        binding: &foreign,
                        ..hold
                    },
                    REQUEST,
                    -1,
                    denied
                )
                .err(),
                Some(BindingMismatch)
            );
            assert_eq!(g.observe(&B, Status::Good), Ok(()));
        }
        for (status, reason) in [
            (Status::Disabled, Disabled),
            (Status::Revoked, Revoked),
            (Status::Compromised, Compromised),
            (Status::Locked, Locked),
            (Status::Immutable, Immutable),
            (Status::LegalHold, LegalHold),
        ] {
            assert_eq!(
                g.begin(Live { status, ..LIVE }, REQUEST, -1, denied).err(),
                Some(reason)
            );
            assert_eq!(g.observe(&B, Status::Good), Err(reason));
            assert_eq!(g.observe(&B, Status::Disabled), Err(reason));
        }
        let foreign = Binding { cert_id: 99, ..B };
        assert_eq!(g.observe(&foreign, Status::Good), Err(BindingMismatch));
        assert_eq!(
            g.begin(
                LIVE,
                Request {
                    binding: &foreign,
                    ..REQUEST
                },
                1,
                access
            )
            .err(),
            Some(BindingMismatch)
        );
    }

    #[test]
    fn transient_status_and_untrusted_inputs_never_precede_authority() {
        let mut g = guard();
        let invalid = Policy {
            allowed_hosts: &[],
            ..STRICT
        };
        let bad = Request {
            cdps: &[],
            ..REQUEST
        };
        for status in [Status::Good, Status::Unknown, Status::Quarantined] {
            let live = Live {
                status,
                policy: invalid,
                ..LIVE
            };
            assert_eq!(g.begin(live, bad, i64::MAX, denied).err(), Some(Forbidden));
            assert_eq!(
                g.begin(
                    Live {
                        status,
                        policy: STRICT,
                        ..LIVE
                    },
                    bad,
                    99,
                    denied
                )
                .err(),
                Some(Forbidden)
            );
        }
        for (status, reason) in [
            (Status::Quarantined, Quarantined),
            (Status::Unknown, Unknown),
        ] {
            let live = Live { status, ..LIVE };
            assert_eq!(g.begin(live, bad, 0, access).err(), Some(reason));
            assert_eq!(
                g.begin(
                    live,
                    Request {
                        binding: &Binding { cert_id: 3, ..B },
                        ..REQUEST
                    },
                    0,
                    access
                )
                .err(),
                Some(BindingMismatch)
            );
        }
        assert!(g
            .begin(
                LIVE,
                Request {
                    cdps: &[HTTP, OTHER],
                    ..REQUEST
                },
                0,
                access
            )
            .is_ok());
    }

    #[test]
    fn require_one_direct_unconfined_tenant_security_assignment() {
        let mixed = BTreeSet::from(["security".into(), "audit".into()]);
        let other = BTreeSet::from(["system".into()]);
        for bad in [
            Access {
                direct: false,
                ..access()
            },
            Access {
                domain: None,
                ..access()
            },
            Access {
                domain: Some(8),
                ..access()
            },
            Access {
                user: (0, 4),
                admin: (0, 4),
                ..access()
            },
            Access {
                user: (3, 0),
                admin: (3, 0),
                ..access()
            },
            Access {
                admin: (3, 5),
                ..access()
            },
            Access {
                admin: (4, 4),
                ..access()
            },
            Access {
                admin_scope: None,
                ..access()
            },
            Access {
                admin_scope: Some(8),
                ..access()
            },
            Access {
                roles: 0,
                ..access()
            },
            denied(),
            Access {
                unconfined: false,
                ..access()
            },
            Access {
                global: true,
                ..access()
            },
            Access {
                classes: None,
                ..access()
            },
            Access {
                classes: Some(&mixed),
                ..access()
            },
            Access {
                classes: Some(&other),
                ..access()
            },
        ] {
            assert_eq!(bad.authorize(7, None), Err(Forbidden));
        }
        assert_eq!(access().authorize(7, Some((3, 5))), Err(Forbidden));
        for permissions in [
            BTreeSet::from(["users.read".into()]),
            BTreeSet::from([WRITE.into(), "users.impersonate".into()]),
            BTreeSet::from([WRITE.into(), "system.config".into()]),
        ] {
            assert_eq!(
                Access {
                    permissions: &permissions,
                    ..access()
                }
                .authorize(7, None),
                Err(Forbidden)
            );
        }
        let mut all: BTreeSet<_> = SECURITY_PERMISSIONS.iter().map(|s| s.to_string()).collect();
        assert_eq!(
            Access {
                permissions: &all,
                ..access()
            }
            .authorize(7, None),
            Ok((3, 4))
        );
        all.insert("audit.read".into());
        assert_eq!(
            Access {
                permissions: &all,
                ..access()
            }
            .authorize(7, None),
            Err(Forbidden)
        );
    }

    #[test]
    fn security_permission_catalog_parity() {
        let (_, source) = include_str!("../../domains/admin-identity/src/roles.rs")
            .split_once("const PERM_CLASSES:")
            .unwrap();
        let (table, _) = source.split_once("];").unwrap();
        let security: BTreeSet<_> = table
            .lines()
            .filter_map(|line| line.split_once(", &["))
            .filter(|(_, classes)| classes.contains("\"security\""))
            .map(|(key, _)| key.split('"').nth(1).unwrap())
            .collect();
        assert_eq!(security, SECURITY_PERMISSIONS.iter().copied().collect());
        assert_eq!(security.len(), SECURITY_PERMISSIONS.len());
    }

    #[test]
    fn stale_policy_cannot_undo_any_tightening_even_after_rejection() {
        let mut g = guard();
        let strict = Live {
            policy: STRICT,
            ..LIVE
        };
        assert_eq!(
            g.begin(
                strict,
                Request {
                    cdps: &[OTHER],
                    ..REQUEST
                },
                1,
                access
            )
            .err(),
            Some(HostMismatch)
        );
        for (cdps, reason) in [
            (&[URL, OTHER][..], CdpCount),
            (&[OTHER][..], HostMismatch),
            (&[HTTP][..], Scheme),
        ] {
            assert_eq!(
                g.begin(LIVE, Request { cdps, ..REQUEST }, 1, access).err(),
                Some(reason)
            );
        }
        assert_eq!(fetch(&mut g).charge(5).err(), Some(FetchSize));
        assert_eq!(
            fetch(&mut g).redirect(&g.held_floor, URL).err(),
            Some(RedirectLimit)
        );
        assert!(fetch(&mut g).charge(4).is_ok());
        assert_eq!(g.begin(LIVE, REQUEST, 0, access).err(), Some(InvalidClock));
    }

    #[test]
    fn empty_intersection_is_atomic_against_the_held_set() {
        let mut g = guard();
        let policy = Policy {
            allowed_hosts: STRICT.allowed_hosts,
            ..POLICY
        };
        assert!(g.begin(Live { policy, ..LIVE }, REQUEST, 1, access).is_ok());
        let disjoint = Policy {
            allowed_hosts: &["mirror.example.org"],
            ..STRICT
        };
        assert!(Floor::new(disjoint).is_ok());
        assert_eq!(
            g.begin(
                Live {
                    policy: disjoint,
                    ..LIVE
                },
                REQUEST,
                99,
                access
            )
            .err(),
            Some(InvalidPolicy)
        );
        let req = Request {
            cdps: &[HTTP, URL],
            ..REQUEST
        };
        let f = g
            .begin(LIVE, req, 2, access)
            .unwrap()
            .connect(&[PUBLIC])
            .unwrap();
        assert!(f.charge(8).unwrap().redirect(&g.held_floor, URL).is_ok());
        assert_eq!(
            g.begin(
                LIVE,
                Request {
                    cdps: &[OTHER],
                    ..REQUEST
                },
                2,
                access
            )
            .err(),
            Some(HostMismatch)
        );
    }

    #[test]
    fn invalid_clocks_and_policies_are_atomic() {
        let mut g = guard();
        for now in [-1, MAX_UNIX_SECS + 1, i64::MAX] {
            assert_eq!(
                g.begin(
                    Live {
                        policy: STRICT,
                        ..LIVE
                    },
                    REQUEST,
                    now,
                    access
                )
                .err(),
                Some(InvalidClock)
            );
        }
        for policy in [
            Policy {
                max_cdps: 0,
                ..STRICT
            },
            Policy {
                max_cdps: MAX_CDPS + 1,
                ..STRICT
            },
            Policy {
                max_redirects: MAX_REDIRECTS + 1,
                ..STRICT
            },
            Policy {
                max_fetch_bytes: 0,
                ..STRICT
            },
            Policy {
                max_fetch_bytes: u64::MAX,
                ..STRICT
            },
            Policy {
                allowed_hosts: &[],
                ..STRICT
            },
            Policy {
                allowed_hosts: &["crl.example.org"; MAX_ALLOWED_HOSTS + 1],
                ..STRICT
            },
            Policy {
                allowed_hosts: &["crl.example.org", "CRL.example.org"],
                ..STRICT
            },
            Policy {
                allowed_hosts: &["crl.example.org", "*.example.org"],
                ..STRICT
            },
        ] {
            assert_eq!(
                g.begin(Live { policy, ..LIVE }, REQUEST, 99, access).err(),
                Some(InvalidPolicy)
            );
        }
        let req = Request {
            cdps: &[HTTP, OTHER],
            ..REQUEST
        };
        assert!(g.begin(LIVE, req, 0, access).is_ok());
        assert!(fetch(&mut g)
            .charge(8)
            .unwrap()
            .redirect(&g.held_floor, OTHER)
            .is_ok());
    }

    #[test]
    fn raw_ia5_syntax_and_all_inventory_entries_are_checked() {
        let mut g = guard();
        assert_eq!(
            g.begin(
                LIVE,
                Request {
                    cdps: &[],
                    ..REQUEST
                },
                0,
                access
            )
            .err(),
            Some(CdpCount)
        );
        assert_eq!(
            g.begin(
                LIVE,
                Request {
                    selected: usize::MAX,
                    ..REQUEST
                },
                0,
                access
            )
            .err(),
            Some(CdpCount)
        );
        for bad in [
            "ldap://crl.example.org/list",
            "file:///list",
            "//crl.example.org/a",
            "https:////crl.example.org/a",
            "https://crl.example.org:80/a",
            "http://crl.example.org:443/a",
            "https://@crl.example.org/",
            "https://crl.example.org@other.example.org/",
            "https://crl.example.org.evil.org/",
            "https://crl.example.org./",
            "https://%63rl.example.org/",
            "https://crl.example.org\\@other.example.org/",
            "https://crl.example.org/#fragment",
            "https://crl.example.org/%",
            "https://crl.example.org/a?x=%zz",
            "https://crl.example.org/%0c",
            "https://crl.example.org/%5C",
            "https://crl.example.org/%250d",
            "https://crl.example.org/%ef%b8%8f",
            "https://crl.example.org/a b",
        ] {
            let req = Request {
                cdps: &[URL, bad],
                ..REQUEST
            };
            assert!(g.begin(LIVE, req, 1, access).is_err());
        }
        for ch in [
            '\x0c',
            '\n',
            '\u{00a0}',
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
            assert_eq!(
                g.held_floor.target(&format!("{URL}{ch}")).err(),
                Some(InvalidUri)
            );
        }
        let mut max = format!("{URL}{}", "a".repeat(MAX_URL_BYTES - URL.len()));
        assert!(g.held_floor.target(&max).is_ok());
        max.push('a');
        assert_eq!(g.held_floor.target(&max).err(), Some(InvalidUri));
        assert!(g
            .held_floor
            .target("HTTPS://CRL.Example.Org:443/a%20b?x=1")
            .is_ok());
    }

    #[test]
    fn unsafe_literals_aliases_and_mixed_answers_fail_closed() {
        let mut g = guard();
        for host in [
            "localhost",
            "metadata.google.internal",
            "metadata.example.org",
            "instance-data.example.org",
            "127.1",
            "0177.0.0.1",
            "0x7f000001",
            "2130706433",
            "[fe80::1%25eth0]",
            "-0.0",
            "crl.example.org:443",
            "crl.example.org/path",
        ] {
            assert!(Host::parse(host).is_err());
        }
        for raw in [
            "127.0.0.1",
            "10.0.0.1",
            "172.16.0.1",
            "192.168.0.1",
            "169.254.169.254",
            "100.100.100.200",
            "168.63.129.16",
            "192.31.196.1",
            "192.175.48.1",
            "::",
            "::1",
            "::ffff:169.254.169.254",
            "fd00::1",
            "fe80::1",
            "3ffe:ffff::1",
            "2620:4f:8000::1",
            "2001:4:112::1",
            "2002:7f00:1::",
            "64:ff9b::7f00:1",
        ] {
            let address: IpAddr = raw.parse().unwrap();
            let host = if address.is_ipv6() {
                format!("[{raw}]")
            } else {
                raw.to_owned()
            };
            let policy = Policy {
                allowed_hosts: &[&host],
                ..POLICY
            };
            assert_eq!(Floor::new(policy).err(), Some(InvalidPolicy));
            assert_eq!(
                g.held_floor.target(&format!("https://{host}/")).err(),
                Some(UnsafeDestination)
            );
            let dest = g.begin(LIVE, REQUEST, 1, access).unwrap();
            assert_eq!(
                dest.connect(&[PUBLIC, address]).err(),
                Some(UnsafeDestination)
            );
        }
        for answers in [&[][..], &[PUBLIC; MAX_DNS_ANSWERS + 1][..]] {
            assert_eq!(
                g.begin(LIVE, REQUEST, 1, access)
                    .unwrap()
                    .connect(answers)
                    .err(),
                Some(UnsafeDestination)
            );
        }
    }

    #[test]
    fn literals_require_the_exact_single_answer_at_the_selected_index() {
        let policy = Policy {
            allowed_hosts: &["8.8.8.8", "[2606:4700:4700::1111]"],
            ..POLICY
        };
        let mut g = X509IssuerCrlUriPinGuard::new(B, ISSUER, policy).unwrap();
        let live = Live { policy, ..LIVE };
        let req = Request {
            cdps: &["https://[2606:4700:4700::1111]/a", "https://8.8.8.8/b"],
            selected: 1,
            ..REQUEST
        };
        let v6 = "2606:4700:4700::1111".parse().unwrap();
        assert!(g
            .begin(live, req, 0, access)
            .unwrap()
            .connect(&[PUBLIC])
            .is_ok());
        assert_eq!(
            g.begin(live, req, 0, access).unwrap().connect(&[v6]).err(),
            Some(UnsafeDestination)
        );
        assert_eq!(
            g.begin(live, req, 0, access)
                .unwrap()
                .connect(&[PUBLIC, PUBLIC])
                .err(),
            Some(UnsafeDestination)
        );
        assert!(g
            .begin(live, Request { selected: 0, ..req }, 0, access)
            .unwrap()
            .connect(&[v6])
            .is_ok());
    }

    #[test]
    fn each_hop_is_pinned_and_all_actual_bytes_are_charged() {
        let mut g = guard();
        for (location, reason) in [
            (HTTP, Scheme),
            ("ldap://crl.example.org", Scheme),
            ("https://other.example.org", HostMismatch),
            ("https://[::1]/", UnsafeDestination),
            ("/relative", InvalidUri),
        ] {
            assert_eq!(
                fetch(&mut g).redirect(&g.held_floor, location).err(),
                Some(reason)
            );
        }
        let hop = fetch(&mut g).redirect(&g.held_floor, OTHER).unwrap();
        assert_eq!(
            hop.connect(&["::1".parse().unwrap()]).err(),
            Some(UnsafeDestination)
        );
        let redirected = |g: &mut X509IssuerCrlUriPinGuard| {
            let first = fetch(g).charge(3).unwrap();
            let next = g
                .resume(LIVE, first, 1, access)
                .unwrap()
                .redirect(&g.held_floor, OTHER)
                .unwrap()
                .connect(&[PUBLIC])
                .unwrap();
            assert!(!next.has_body);
            next
        };
        assert_eq!(
            redirected(&mut g).redirect(&g.held_floor, URL).err(),
            Some(RedirectLimit)
        );
        assert_eq!(redirected(&mut g).charge(u64::MAX).err(), Some(FetchSize));
        assert_eq!(redirected(&mut g).charge(6).err(), Some(FetchSize));
        let done = redirected(&mut g).charge(5).unwrap();
        assert_eq!(g.resume(LIVE, done, 1, access).unwrap().finish(), Ok(()));
        assert_eq!(
            redirected(&mut g).charge(0).unwrap().finish(),
            Err(FetchSize)
        );
    }

    #[test]
    fn pending_dns_cannot_outlive_authority_or_host_pins() {
        let mut g = guard();
        let req = Request {
            cdps: &[OTHER],
            ..REQUEST
        };
        let removed = g.begin(LIVE, req, 1, access).unwrap();
        let pending = g.begin(LIVE, REQUEST, 1, access).unwrap();
        let unauthorized = g.begin(LIVE, REQUEST, 1, access).unwrap();
        assert_eq!(
            g.resolved(LIVE, unauthorized, &[], -1, denied).err(),
            Some(Forbidden)
        );
        let strict = Live {
            policy: STRICT,
            ..LIVE
        };
        assert_eq!(
            g.resolved(strict, removed, &[PUBLIC], 2, access).err(),
            Some(HostMismatch)
        );
        let smaller = g.resolved(LIVE, pending, &[PUBLIC], 2, access).unwrap();
        assert_eq!(smaller.charge(5).err(), Some(FetchSize));
        let revoked = g.begin(LIVE, REQUEST, 2, access).unwrap();
        assert_eq!(g.observe(&B, Status::Revoked), Err(Revoked));
        assert_eq!(
            g.resolved(LIVE, revoked, &[PUBLIC], 2, access).err(),
            Some(Revoked)
        );
    }

    #[test]
    fn recheck_pending_fetch_under_current_authority_status_and_policy() {
        let mut g = guard();
        let f = fetch(&mut g);
        assert_eq!(
            g.resume(LIVE, f, 1, || Access {
                user: (3, 5),
                admin: (3, 5),
                ..access()
            })
            .err(),
            Some(Forbidden)
        );
        let f = fetch(&mut g).charge(5).unwrap();
        let other = fetch(&mut g)
            .redirect(&g.held_floor, OTHER)
            .unwrap()
            .connect(&[PUBLIC])
            .unwrap();
        let pending = fetch(&mut g);
        assert_eq!(
            g.resume(
                Live {
                    policy: STRICT,
                    ..LIVE
                },
                f,
                1,
                access
            )
            .err(),
            Some(FetchSize)
        );
        assert_eq!(g.resume(LIVE, other, 1, access).err(), Some(HostMismatch));
        assert_eq!(g.observe(&B, Status::Revoked), Err(Revoked));
        assert_eq!(g.observe(&B, Status::Compromised), Err(Compromised));
        assert_eq!(g.resume(LIVE, pending, 1, denied).err(), Some(Compromised));
    }

    proptest! {
        #![proptest_config(ProptestConfig {
            cases: 256, max_shrink_iters: 1024, failure_persistence: None,
            rng_seed: RngSeed::Fixed(0x5280_c0de), ..ProptestConfig::default()
        })]
        #[test]
        fn raw_non_graphics_cannot_be_normalized_away(
            c in any::<char>().prop_filter("non-graphic",|c| !c.is_ascii_graphic()),
            at in 0..=URL.len()
        ) {
            let mut uri = URL.to_owned();
            uri.insert(at,c);
            prop_assert_eq!(guard().held_floor.target(&uri).err(),Some(InvalidUri));
        }
    }
}
