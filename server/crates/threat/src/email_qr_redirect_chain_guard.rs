//! Offline screening of every decoded QR destination in one message generation.
//! Supply complete, ordered traces from a trusted scanner, including duplicates,
//! absolute targets before normalization and all DNS answers for each target.
//! A pass does not authorize delivery or network access. Enforce limits during
//! expansion, disable automatic redirects and pin checked addresses on each fetch.
//!
//! Serialize observations and retries on one guard per immutable binding.
//! The caller owns durable stops, policy floors and cross-process replay checks.
#![forbid(unsafe_code)]

use crate::qr_phish_redirect_guard as qr;
pub use crate::url_detonation_quota_guard::{
    MAX_DNS_ANSWERS, MAX_REDIRECTS as MAX_HOPS, MAX_URL_BYTES,
};
pub use qr::MAX_QR_CODES;
use reqwest::Url;
use setjoin_authz::principals::{AdminPrincipal, UserPrincipal};
use setjoin_contracts::ids::{ActorId, Generation};
use sha2::{digest::CtOutput, Digest, Sha256};
use std::{collections::BTreeSet, net::IpAddr};

const MAX_UNIX_SECONDS: i64 = 253_402_300_799;
const MAX_RECEIPTS: usize = 256;
pub const HTTP: u8 = 1;
pub const HTTPS: u8 = 2;

type Fingerprint = CtOutput<Sha256>;

#[derive(Clone, Copy)]
pub struct Binding {
    pub tenant_id: i64,
    pub message_id: i64,
    pub generation: Generation,
    /// Server-computed over the complete immutable message.
    pub sha256: [u8; 32],
}

impl Binding {
    fn digest(self) -> Fingerprint {
        Fingerprint::new(self.sha256.into())
    }

    fn matches(self, other: Self) -> bool {
        self.tenant_id == other.tenant_id
            && self.message_id == other.message_id
            && self.generation == other.generation
            && self.digest() == other.digest()
    }
}

/// Declaration order determines which permanent stop wins.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub enum Terminal {
    Disabled,
    Revoked,
    Compromised,
    Locked,
    Immutable,
    LegalHold,
}

#[derive(Clone, Copy)]
pub enum State {
    Active,
    Quarantined,
    Stopped(Terminal),
}

#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Policy {
    pub tenant_id: i64,
    /// Inclusive redirect count per symbol. Zero permits only direct links.
    pub max_hops: usize,
    pub allow_shorteners: bool,
    /// Nonempty subset of HTTP | HTTPS from the tenant's link policy.
    /// QR screening additionally requires HTTPS, so HTTP alone denies all.
    pub allowed_schemes: u8,
}

impl Policy {
    fn validate(self, tenant: i64) -> Result<(), Denial> {
        if self.tenant_id != tenant
            || self.max_hops > MAX_HOPS
            || self.allowed_schemes == 0
            || self.allowed_schemes & !(HTTP | HTTPS) != 0
        {
            return Err(Denial::InvalidPolicy);
        }
        Ok(())
    }

    fn intersect(self, live: Self) -> Result<Self, Denial> {
        live.validate(self.tenant_id)?;
        let allowed_schemes = self.allowed_schemes & live.allowed_schemes;
        if allowed_schemes == 0 {
            return Err(Denial::InvalidPolicy);
        }
        Ok(Self {
            tenant_id: self.tenant_id,
            max_hops: self.max_hops.min(live.max_hops),
            allow_shorteners: self.allow_shorteners && live.allow_shorteners,
            allowed_schemes,
        })
    }
}

#[derive(Clone, Copy)]
pub struct Live {
    pub binding: Binding,
    pub state: State,
    pub policy: Option<Policy>,
}

#[derive(Clone, Copy)]
pub struct Hop<'a> {
    pub url: &'a str,
    pub addresses: &'a [IpAddr],
    /// Trusted scanner evidence for custom aliases. A negative result cannot
    /// override a known service or excuse an incomplete expansion.
    pub is_shortener: bool,
}

#[derive(Clone, Copy)]
pub struct Chain<'a> {
    pub original: Hop<'a>,
    pub redirects: &'a [Hop<'a>],
    /// Independently counted redirects. None for incomplete expansion.
    pub redirect_count: Option<usize>,
}

#[derive(Clone, Copy)]
pub struct Request<'a> {
    pub binding: Binding,
    /// Server-issued scan key with an immutable, exclusive UTC expiry.
    pub scan_id: i64,
    pub expires_at: i64,
    /// Count before filtering, across all MIME parts.
    pub qr_count: usize,
    pub chains: &'a [Chain<'a>],
}

/// Fixed internal codes. Never include input or parser diagnostics.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    InvalidBinding,
    Stopped(Terminal),
    Forbidden,
    Quarantined,
    InvalidPolicy,
    InvalidClock,
    InvalidScan,
    Replay,
    Capacity,
    TooManyHops,
    UnsafeDestination,
    Shortener,
    RedirectLoop,
}

pub struct EmailQrRedirectChainGuard {
    binding: Binding,
    terminal: Option<Terminal>,
    held_floor: Policy,
    last_now: Option<i64>,
    receipts: Vec<(i64, i64)>,
}

impl EmailQrRedirectChainGuard {
    pub fn new(binding: Binding, floor: Policy) -> Result<Self, Denial> {
        if binding.tenant_id <= 0
            || binding.message_id <= 0
            || binding.generation == Generation(0)
            || binding.digest() == Fingerprint::new([0; 32].into())
        {
            return Err(Denial::InvalidBinding);
        }
        floor.validate(binding.tenant_id)?;
        Ok(Self {
            binding,
            terminal: None,
            held_floor: floor,
            last_now: None,
            receipts: Vec::new(),
        })
    }

    /// Observe trusted permanent stops even during clock or policy outages.
    pub fn observe(&mut self, live: &Live) -> Result<(), Denial> {
        if !self.binding.matches(live.binding) {
            return Err(Denial::InvalidBinding);
        }
        if let State::Stopped(reason) = live.state {
            self.terminal = self.terminal.max(Some(reason));
        }
        match self.terminal {
            Some(reason) => Err(Denial::Stopped(reason)),
            None => Ok(()),
        }
    }

    /// Use fresh sealed principals from the same admission and trusted UTC seconds.
    pub fn inspect(
        &mut self,
        user: &UserPrincipal,
        admin: &AdminPrincipal,
        live: &Live,
        request: Request<'_>,
        now: i64,
    ) -> Result<(), Denial> {
        self.check(live, request, now, |tenant| {
            Access::from_principals(user, admin).authorize(tenant)
        })
    }

    fn check(
        &mut self,
        live: &Live,
        request: Request<'_>,
        now: i64,
        authorize: impl FnOnce(i64) -> Result<(), Denial>,
    ) -> Result<(), Denial> {
        if !self.binding.matches(request.binding) {
            return Err(Denial::InvalidBinding);
        }
        self.observe(live)?;
        authorize(self.binding.tenant_id)?;

        // Compute the complete intersection before changing any retry state.
        let floor = self
            .held_floor
            .intersect(live.policy.ok_or(Denial::InvalidPolicy)?)?;
        if !(0..=MAX_UNIX_SECONDS).contains(&now) || self.last_now.is_some_and(|last| now < last) {
            return Err(Denial::InvalidClock);
        }
        // Valid tightenings survive quarantine, replay and failed scans.
        self.held_floor = floor;
        self.last_now = Some(now);
        self.receipts.retain(|&(_, end)| now < end);
        if matches!(live.state, State::Quarantined) {
            return Err(Denial::Quarantined);
        }
        if request.scan_id <= 0
            || request.expires_at <= now
            || request.expires_at > MAX_UNIX_SECONDS
        {
            return Err(Denial::InvalidScan);
        }
        if self.receipts.iter().any(|&(id, _)| id == request.scan_id) {
            return Err(Denial::Replay);
        }
        if self.receipts.len() >= MAX_RECEIPTS {
            return Err(Denial::Capacity);
        }
        screen(floor, request)?;
        self.receipts.try_reserve(1).map_err(|_| Denial::Capacity)?;
        self.receipts.push((request.scan_id, request.expires_at));
        Ok(())
    }
}

fn screen(policy: Policy, request: Request<'_>) -> Result<(), Denial> {
    if !(1..=MAX_QR_CODES).contains(&request.qr_count) || request.qr_count != request.chains.len() {
        return Err(Denial::InvalidScan);
    }
    // Bound every trace before parsing or allocating for even the first.
    let mut deepest = 0;
    let mut remaining = qr::MAX_DECODED_BYTES;
    for chain in request.chains {
        let depth = chain.redirects.len();
        if depth > policy.max_hops {
            return Err(Denial::TooManyHops);
        }
        if chain.redirect_count != Some(depth) {
            return Err(Denial::InvalidScan);
        }
        remaining = remaining
            .checked_sub(chain.original.url.len())
            .ok_or(Denial::InvalidScan)?;
        deepest = deepest.max(depth);
    }

    let mut seen = Vec::new();
    seen.try_reserve(deepest.checked_add(1).ok_or(Denial::Capacity)?)
        .map_err(|_| Denial::Capacity)?;
    for chain in request.chains {
        seen.clear();
        for (depth, hop) in std::iter::once(&chain.original)
            .chain(chain.redirects)
            .enumerate()
        {
            let target = check_hop(hop, policy, depth == chain.redirects.len())?;
            if seen.contains(&target) {
                return Err(Denial::RedirectLoop);
            }
            seen.push(target);
        }
    }
    Ok(())
}

fn check_hop(hop: &Hop<'_>, policy: Policy, last: bool) -> Result<Fingerprint, Denial> {
    // The shared QR guard checks raw syntax before WHATWG normalization,
    // escaped Unicode, and every DNS answer after IpAddr::to_canonical().
    qr::check_egress(hop.url.as_bytes(), hop.addresses).map_err(|error| match error {
        qr::Denial::AtCapacity => Denial::Capacity,
        _ => Denial::UnsafeDestination,
    })?;
    // reqwest re-exports url::Url. HTTPS uses the same special-host parser
    // as url::Host::parse. domain() excludes even public and legacy IP literals.
    let url = Url::parse(hop.url).map_err(|_| Denial::UnsafeDestination)?;
    let host = url.domain().ok_or(Denial::UnsafeDestination)?;
    if policy.allowed_schemes & HTTPS == 0
        || url.scheme() != "https"
        || host.split('.').any(|label| label.starts_with("xn--"))
    {
        return Err(Denial::UnsafeDestination);
    }
    if (shortener(host)? || hop.is_shortener) && (!policy.allow_shorteners || last) {
        return Err(Denial::Shortener);
    }
    let digest = Fingerprint::new(Sha256::digest(url.as_str().as_bytes()));
    if digest == Fingerprint::new([0; 32].into()) {
        return Err(Denial::UnsafeDestination);
    }
    Ok(digest)
}

// Match DNS label boundaries on the canonical ASCII host. Even when expansion
// is allowed, a visual imitation of a known service is never trusted.
fn shortener(mut host: &str) -> Result<bool, Denial> {
    const SERVICES: &[&str] = &[
        "bit.ly",
        "t.co",
        "tinyurl.com",
        "tiny.cc",
        "t.ly",
        "bitly.com",
        "short.io",
        "goo.gl",
        "ow.ly",
        "is.gd",
        "buff.ly",
        "rebrand.ly",
        "cutt.ly",
        "shorturl.at",
        "rb.gy",
        "lnkd.in",
        "s.id",
        "v.gd",
        "short.link",
        "bl.ink",
        "clck.ru",
        "dub.sh",
        "bit.do",
        "qrco.de",
        "qrfy.com",
        "tiny.one",
        "surl.li",
    ];
    fn fold(b: u8) -> u8 {
        match b {
            b'1' | b'i' => b'l',
            b'0' => b'o',
            b'5' => b's',
            _ => b,
        }
    }
    while let Some((_, parent)) = host.split_once('.') {
        for &service in SERVICES {
            if host == service {
                return Ok(true);
            }
            if host.len() == service.len() && host.bytes().map(fold).eq(service.bytes().map(fold)) {
                return Err(Denial::UnsafeDestination);
            }
        }
        host = parent;
    }
    Ok(false)
}

// Security column of admin-identity's private PERM_CLASSES, checked for
// parity below. Shared permissions are valid only under the security class.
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

struct Access<'a> {
    user: (ActorId, Generation),
    admin: (ActorId, Generation),
    domain: Option<i64>,
    guest: bool,
    impersonated: bool,
    agent: bool,
    admin_scope: Option<i64>,
    roles: usize,
    unconfined: bool,
    classes: Option<&'a BTreeSet<String>>,
    permissions: &'a BTreeSet<String>,
    global: bool,
}

impl<'a> Access<'a> {
    fn from_principals(user: &UserPrincipal, admin: &'a AdminPrincipal) -> Self {
        Self {
            user: (user.user(), user.generation()),
            admin: (admin.actor(), admin.generation()),
            domain: user.domain_id(),
            guest: user.is_guest(),
            impersonated: user.impersonator().is_some(),
            agent: user.agent_grant_id().is_some(),
            admin_scope: admin.enforced_domain_scope(),
            roles: admin.role_group_ids().len(),
            unconfined: admin.is_unconfined(),
            classes: admin.sod_enforced().then(|| admin.active_sod_classes()),
            permissions: admin.permissions(),
            global: !admin.global_permissions().is_empty(),
        }
    }

    fn require_direct_user(&self, tenant: i64) -> Result<(), Denial> {
        if self.domain != Some(tenant)
            || self.user != self.admin
            || self.user.1 == Generation(0)
            || self.guest
            || self.impersonated
            || self.agent
        {
            return Err(Denial::Forbidden);
        }
        Ok(())
    }

    fn authorize(&self, tenant: i64) -> Result<(), Denial> {
        self.require_direct_user(tenant)?;
        if self.admin_scope != Some(tenant)
            || self.roles != 1
            || !self.unconfined
            || self.global
            || self
                .classes
                .is_none_or(|c| c.len() != 1 || !c.contains("security"))
            || self.permissions.len() > SECURITY_PERMISSIONS.len()
            || !self.permissions.contains("mail.security")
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

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;

    const KEY: Binding = Binding {
        tenant_id: 7,
        message_id: 9,
        generation: Generation(1),
        sha256: [3; 32],
    };
    const POLICY: Policy = Policy {
        tenant_id: KEY.tenant_id,
        max_hops: MAX_HOPS,
        allow_shorteners: true,
        allowed_schemes: HTTP | HTTPS,
    };
    const LIVE: Live = Live {
        binding: KEY,
        state: State::Active,
        policy: Some(POLICY),
    };
    const PUBLIC: IpAddr = IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1));
    const START: Hop<'static> = hop("https://example.com/start");
    const END: Hop<'static> = hop("https://example.com/end");
    const SHORT: Hop<'static> = hop("https://Sub.BiT.Ly:443/x");
    const DIRECT: Chain<'static> = chain(START, &[]);
    const REQUEST: Request<'static> = Request {
        binding: KEY,
        scan_id: 1,
        expires_at: 100,
        qr_count: 1,
        chains: &[DIRECT],
    };

    const fn hop(url: &str) -> Hop<'_> {
        Hop {
            url,
            addresses: &[PUBLIC],
            is_shortener: false,
        }
    }

    const fn chain<'a>(original: Hop<'a>, redirects: &'a [Hop<'a>]) -> Chain<'a> {
        Chain {
            original,
            redirects,
            redirect_count: Some(redirects.len()),
        }
    }

    fn allow(tenant: i64) -> Result<(), Denial> {
        assert_eq!(tenant, KEY.tenant_id);
        Ok(())
    }

    fn guard() -> EmailQrRedirectChainGuard {
        EmailQrRedirectChainGuard::new(KEY, POLICY).unwrap()
    }

    fn scan(policy: Policy, trace: Chain<'_>) -> Result<(), Denial> {
        guard().check(
            &Live {
                policy: Some(policy),
                ..LIVE
            },
            Request {
                chains: &[trace],
                ..REQUEST
            },
            0,
            allow,
        )
    }

    #[test]
    fn direct_and_complete_chains_obey_inclusive_limits_and_local_loop_checks() {
        let direct_only = Policy {
            max_hops: 0,
            ..POLICY
        };
        assert_eq!(scan(direct_only, DIRECT), Ok(()));
        assert_eq!(
            scan(direct_only, chain(START, &[END])),
            Err(Denial::TooManyHops)
        );
        let urls: Vec<_> = (0..MAX_HOPS)
            .map(|i| format!("https://example.com/{i}"))
            .collect();
        let redirects: Vec<_> = urls.iter().map(|s| hop(s)).collect();
        let full = chain(START, &redirects);
        assert_eq!(scan(POLICY, full), Ok(()));
        let repeated = Request {
            chains: &[full; MAX_QR_CODES],
            qr_count: MAX_QR_CODES,
            ..REQUEST
        };
        assert_eq!(guard().check(&LIVE, repeated, 0, allow), Ok(()));
        assert_eq!(
            scan(POLICY, chain(START, &[END; MAX_HOPS + 1])),
            Err(Denial::TooManyHops)
        );
        let alias = hop("HTTPS://EXAMPLE.COM:443/other/../start");
        assert_eq!(
            scan(POLICY, chain(START, &[END, alias])),
            Err(Denial::RedirectLoop)
        );
        assert_eq!(
            scan(POLICY, chain(START, &[END, END])),
            Err(Denial::RedirectLoop)
        );
    }

    #[test]
    fn rejects_incomplete_and_oversized_inventories() {
        for redirect_count in [None, Some(0), Some(usize::MAX)] {
            let trace = Chain {
                redirect_count,
                ..chain(START, &[END])
            };
            assert_eq!(scan(POLICY, trace), Err(Denial::InvalidScan));
        }
        for request in [
            Request {
                qr_count: 0,
                chains: &[],
                ..REQUEST
            },
            Request {
                qr_count: 2,
                ..REQUEST
            },
            Request {
                qr_count: MAX_QR_CODES + 1,
                chains: &[DIRECT; MAX_QR_CODES + 1],
                ..REQUEST
            },
            Request {
                qr_count: 2,
                chains: &[DIRECT, chain(START, &[hop("http://example.com")])],
                ..REQUEST
            },
        ] {
            assert!(guard().check(&LIVE, request, 0, allow).is_err());
        }
        let mut url = START.url.to_owned();
        url.push_str(&"a".repeat(MAX_URL_BYTES - url.len()));
        assert_eq!(scan(POLICY, chain(START, &[hop(&url)])), Ok(()));
        let many = [chain(hop(&url), &[]); qr::MAX_DECODED_BYTES / MAX_URL_BYTES + 1];
        let request = Request {
            qr_count: many.len(),
            chains: &many,
            ..REQUEST
        };
        assert_eq!(
            guard().check(&LIVE, request, 0, allow),
            Err(Denial::InvalidScan)
        );
        url.push('x');
        assert_eq!(
            scan(POLICY, chain(START, &[hop(&url)])),
            Err(Denial::UnsafeDestination)
        );
    }

    #[test]
    fn shorteners_require_authorized_expansion_and_label_boundaries() {
        let ban = Policy {
            allow_shorteners: false,
            ..POLICY
        };
        for link in [
            SHORT,
            hop("https://t.co/a"),
            hop("https://www.tinyurl.com/a"),
            hop("https://is.gd/a"),
            hop("https://qrco.de/a"),
            Hop {
                is_shortener: true,
                ..hop("https://custom.example.com/a")
            },
        ] {
            assert_eq!(scan(POLICY, chain(link, &[END])), Ok(()));
            assert_eq!(scan(ban, chain(link, &[END])), Err(Denial::Shortener));
            assert_eq!(
                scan(ban, chain(START, &[link, END])),
                Err(Denial::Shortener)
            );
            assert_eq!(scan(POLICY, chain(START, &[link])), Err(Denial::Shortener));
        }
        for url in [
            "https://notbit.ly/bit.ly",
            "HTTPS://BIT.LY.EXAMPLE.COM:443/@t.co?q=a%20b",
            "https://example.com/%E6%96%87?next=https://bit.ly/",
        ] {
            assert_eq!(scan(ban, chain(hop(url), &[])), Ok(()));
        }
    }

    #[test]
    fn unsafe_hosts_credentials_and_non_https_are_rejected_at_any_depth() {
        for raw in [
            "http://example.com/",
            "ftp://example.com/",
            "javascript:alert(1)",
            "//example.com",
            "https:///example.com",
            "https://@example.com",
            "https://a:b@example.com",
            "https://example.com%40other.com",
            "https://example.com\\@other.com",
            "https://example.com:8443",
            "https://example.com/#fragment",
            "https://example.com/%",
            "https://1.1.1.1",
            "https://[2606:4700:4700::1111]",
            "https://[::ffff:1.1.1.1]",
            "https://127.1",
            "https://2130706433",
            "https://0177.0.0.1",
            "https://0xa9fea9fe",
            "https://[::1]",
            "https://169.254.169.254",
            "https://metadata.google.internal",
            "https://metadata.example.com",
            "https://localhost",
            "https://bit.ly.",
            "https://p\u{430}ypal.com",
            "https://shop.XN--BCHER-KVA.com",
            "https://%78n--bcher-kva.com",
            "https://bit\u{3002}ly",
            "https://b1t.ly/",
            "https://tinyuri.com/",
        ] {
            let bad = hop(raw);
            for trace in [
                chain(bad, &[END]),
                chain(START, &[bad, END]),
                chain(START, &[bad]),
            ] {
                assert_eq!(scan(POLICY, trace), Err(Denial::UnsafeDestination));
            }
        }
        let http = Policy {
            allowed_schemes: HTTP,
            ..POLICY
        };
        assert_eq!(scan(http, DIRECT), Err(Denial::UnsafeDestination));
        assert_eq!(
            scan(http, chain(hop("http://example.com"), &[])),
            Err(Denial::UnsafeDestination)
        );
    }

    #[test]
    fn every_answer_must_be_public_even_after_ipv4_mapping() {
        for value in [
            "127.0.0.1",
            "10.0.0.1",
            "169.254.169.254",
            "168.63.129.16",
            "100.100.100.200",
            "::1",
            "fe80::1",
            "fd00:ec2::254",
            "::ffff:127.0.0.1",
            "::ffff:169.254.169.254",
            "::ffff:168.63.129.16",
        ] {
            let addresses = [PUBLIC, value.parse().unwrap()];
            let bad = Hop {
                addresses: &addresses,
                ..END
            };
            assert_eq!(
                scan(POLICY, chain(START, &[bad])),
                Err(Denial::UnsafeDestination)
            );
        }
        for addresses in [&[] as &[IpAddr], &[PUBLIC; MAX_DNS_ANSWERS + 1]] {
            let bad = Hop { addresses, ..START };
            assert_eq!(
                scan(POLICY, chain(bad, &[])),
                Err(Denial::UnsafeDestination)
            );
        }
    }

    #[test]
    fn raw_and_percent_encoded_invisibles_never_survive_normalization() {
        for ch in [
            '\0',
            '\t',
            '\n',
            '\u{c}',
            '\r',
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
            '\u{ffa0}',
            '\u{fe00}',
            '\u{fe0f}',
            '\u{e0100}',
            '\u{e01ef}',
        ] {
            let escaped: String = ch
                .to_string()
                .bytes()
                .map(|b| format!("%{b:02X}"))
                .collect();
            for value in [ch.to_string(), escaped] {
                let raw = format!("https://example.com/path?x={value}");
                assert_eq!(
                    scan(POLICY, chain(START, &[hop(&raw)])),
                    Err(Denial::UnsafeDestination)
                );
            }
        }
    }

    #[test]
    fn diagnostics_have_no_url_host_or_sender() {
        let raw = "https://author@example.com/private?body=private";
        let result = scan(POLICY, chain(hop(raw), &[]));
        assert_eq!(format!("{result:?}"), "Err(UnsafeDestination)");
    }

    #[test]
    fn foreign_bindings_cannot_set_or_disclose_stops() {
        for bad in [
            Binding {
                tenant_id: 0,
                ..KEY
            },
            Binding {
                message_id: -1,
                ..KEY
            },
            Binding {
                generation: Generation(0),
                ..KEY
            },
            Binding {
                sha256: [0; 32],
                ..KEY
            },
        ] {
            assert!(matches!(
                EmailQrRedirectChainGuard::new(bad, POLICY),
                Err(Denial::InvalidBinding)
            ));
        }
        let stop = Live {
            state: State::Stopped(Terminal::LegalHold),
            policy: None,
            ..LIVE
        };
        for binding in [
            Binding {
                tenant_id: 8,
                ..KEY
            },
            Binding {
                message_id: 10,
                ..KEY
            },
            Binding {
                generation: Generation(2),
                ..KEY
            },
            Binding {
                sha256: [4; 32],
                ..KEY
            },
        ] {
            let mut g = guard();
            let foreign = Live { binding, ..stop };
            let other = Request { binding, ..REQUEST };
            for stopped in [false, true] {
                if stopped {
                    assert_eq!(g.observe(&stop), Err(Denial::Stopped(Terminal::LegalHold)));
                }
                assert_eq!(g.observe(&foreign), Err(Denial::InvalidBinding));
                assert_eq!(
                    g.check(&foreign, REQUEST, 0, allow),
                    Err(Denial::InvalidBinding)
                );
                for live in [
                    stop,
                    Live {
                        state: State::Quarantined,
                        ..LIVE
                    },
                ] {
                    assert_eq!(g.check(&live, other, 0, allow), Err(Denial::InvalidBinding));
                }
                if !stopped {
                    assert_eq!(g.check(&LIVE, REQUEST, 0, allow), Ok(()));
                }
            }
        }
    }

    #[test]
    fn permanent_evidence_precedes_authorization_and_only_escalates() {
        let mut g = guard();
        for reason in [
            Terminal::Disabled,
            Terminal::Revoked,
            Terminal::Compromised,
            Terminal::Locked,
            Terminal::Immutable,
            Terminal::LegalHold,
        ] {
            let stop = Live {
                state: State::Stopped(reason),
                policy: None,
                ..LIVE
            };
            assert_eq!(
                g.check(&stop, REQUEST, i64::MAX, |_| Err(Denial::Forbidden)),
                Err(Denial::Stopped(reason))
            );
            assert_eq!(g.observe(&LIVE), Err(Denial::Stopped(reason)));
            assert_eq!(
                g.observe(&Live {
                    state: State::Stopped(Terminal::Disabled),
                    ..LIVE
                }),
                Err(Denial::Stopped(reason))
            );
        }
    }

    #[test]
    fn authorization_precedes_quarantine_policy_time_replay_and_inventory() {
        let mut g = guard();
        let quarantine = Live {
            state: State::Quarantined,
            policy: Some(Policy {
                max_hops: 0,
                ..POLICY
            }),
            ..LIVE
        };
        assert_eq!(g.observe(&quarantine), Ok(()));
        assert_eq!(g.check(&LIVE, REQUEST, 0, allow), Ok(()));
        for live in [
            quarantine,
            Live {
                policy: None,
                ..LIVE
            },
            LIVE,
        ] {
            for (request, now) in [
                (REQUEST, 1),
                (REQUEST, i64::MAX),
                (
                    Request {
                        qr_count: usize::MAX,
                        scan_id: 2,
                        ..REQUEST
                    },
                    1,
                ),
            ] {
                assert_eq!(
                    g.check(&live, request, now, |_| Err(Denial::Forbidden)),
                    Err(Denial::Forbidden)
                );
            }
        }
        assert!(g.held_floor == POLICY);
        assert_eq!(g.last_now, Some(0));
        assert_eq!(
            g.check(&quarantine, REQUEST, 1, allow),
            Err(Denial::Quarantined)
        );
        let next = Request {
            scan_id: 2,
            chains: &[chain(START, &[END])],
            ..REQUEST
        };
        assert_eq!(g.check(&LIVE, next, 2, allow), Err(Denial::TooManyHops));
        assert_eq!(
            g.check(
                &LIVE,
                Request {
                    scan_id: 2,
                    ..REQUEST
                },
                2,
                allow
            ),
            Ok(())
        );
    }

    #[test]
    fn rejected_scan_still_holds_every_tightening_across_looser_retries() {
        let mut g = guard();
        let tight = Policy {
            max_hops: 1,
            allow_shorteners: false,
            allowed_schemes: HTTPS,
            ..POLICY
        };
        let live = Live {
            policy: Some(tight),
            ..LIVE
        };
        let short = Request {
            chains: &[chain(SHORT, &[END])],
            ..REQUEST
        };
        assert_eq!(g.check(&live, short, 1, allow), Err(Denial::Shortener));
        assert_eq!(g.check(&LIVE, short, 2, allow), Err(Denial::Shortener));
        let long = Request {
            chains: &[chain(START, &[SHORT, END])],
            ..REQUEST
        };
        assert_eq!(g.check(&LIVE, long, 3, allow), Err(Denial::TooManyHops));
        assert_eq!(g.check(&LIVE, REQUEST, 4, allow), Ok(()));
        assert!(g.held_floor == tight);
    }

    #[test]
    fn disjoint_valid_scheme_sets_cannot_change_floor_clock_or_receipts() {
        let mut g = guard();
        let https = Policy {
            allowed_schemes: HTTPS,
            ..POLICY
        };
        let http = Policy {
            allowed_schemes: HTTP,
            max_hops: 0,
            allow_shorteners: false,
            ..POLICY
        };
        assert_eq!(http.validate(KEY.tenant_id), Ok(()));
        assert_eq!(
            g.check(
                &Live {
                    policy: Some(https),
                    ..LIVE
                },
                REQUEST,
                1,
                allow
            ),
            Ok(())
        );
        let disjoint = Live {
            policy: Some(http),
            ..LIVE
        };
        assert_eq!(
            g.check(&disjoint, REQUEST, 100, allow),
            Err(Denial::InvalidPolicy)
        );
        assert!(g.held_floor == https);
        assert_eq!(g.last_now, Some(1));
        assert_eq!(g.receipts, [(1, 100)]);
        assert_eq!(g.check(&LIVE, REQUEST, 2, allow), Err(Denial::Replay));
        let next = Request {
            scan_id: 2,
            chains: &[chain(SHORT, &[END])],
            ..REQUEST
        };
        assert_eq!(g.check(&LIVE, next, 2, allow), Ok(()));
    }

    #[test]
    fn invalid_policies_and_clocks_never_mutate_retry_state() {
        let mut g = guard();
        assert_eq!(g.check(&LIVE, REQUEST, 1, allow), Ok(()));
        let tight = Policy {
            max_hops: 0,
            allow_shorteners: false,
            ..POLICY
        };
        for policy in [
            Policy {
                tenant_id: 8,
                ..tight
            },
            Policy {
                max_hops: usize::MAX,
                ..tight
            },
            Policy {
                allowed_schemes: 0,
                ..tight
            },
            Policy {
                allowed_schemes: HTTPS | 4,
                ..tight
            },
        ] {
            assert!(matches!(
                EmailQrRedirectChainGuard::new(KEY, policy),
                Err(Denial::InvalidPolicy)
            ));
            assert_eq!(
                g.check(
                    &Live {
                        policy: Some(policy),
                        ..LIVE
                    },
                    REQUEST,
                    100,
                    allow
                ),
                Err(Denial::InvalidPolicy)
            );
        }
        assert_eq!(
            g.check(
                &Live {
                    policy: None,
                    ..LIVE
                },
                REQUEST,
                100,
                allow
            ),
            Err(Denial::InvalidPolicy)
        );
        for now in [i64::MIN, -1, 0, MAX_UNIX_SECONDS + 1, i64::MAX] {
            assert_eq!(
                g.check(
                    &Live {
                        policy: Some(tight),
                        ..LIVE
                    },
                    REQUEST,
                    now,
                    allow
                ),
                Err(Denial::InvalidClock)
            );
        }
        assert_eq!(g.last_now, Some(1));
        assert!(g.held_floor == POLICY);
        assert_eq!(g.receipts, [(1, 100)]);
    }

    #[test]
    fn successful_receipts_are_per_binding_bounded_and_expire_independently() {
        let mut g = guard();
        for bad in [
            Request {
                scan_id: 0,
                ..REQUEST
            },
            Request {
                expires_at: 0,
                ..REQUEST
            },
            Request {
                expires_at: i64::MAX,
                ..REQUEST
            },
        ] {
            assert_eq!(g.check(&LIVE, bad, 0, allow), Err(Denial::InvalidScan));
        }
        assert_eq!(g.check(&LIVE, REQUEST, 0, allow), Ok(()));
        for id in 2..=MAX_RECEIPTS {
            let next = Request {
                scan_id: i64::try_from(id).unwrap(),
                expires_at: 200,
                ..REQUEST
            };
            assert_eq!(g.check(&LIVE, next, 0, allow), Ok(()));
        }
        let binding = Binding {
            generation: Generation(2),
            ..KEY
        };
        let mut other = EmailQrRedirectChainGuard::new(binding, POLICY).unwrap();
        assert_eq!(
            other.check(
                &Live { binding, ..LIVE },
                Request { binding, ..REQUEST },
                0,
                allow
            ),
            Ok(())
        );
        let next = Request {
            scan_id: 1000,
            expires_at: 200,
            ..REQUEST
        };
        assert_eq!(g.check(&LIVE, REQUEST, 99, allow), Err(Denial::Replay));
        assert_eq!(g.check(&LIVE, next, 99, allow), Err(Denial::Capacity));
        assert_eq!(
            g.check(&LIVE, REQUEST, 100, allow),
            Err(Denial::InvalidScan)
        );
        assert_eq!(g.check(&LIVE, next, 100, allow), Ok(()));
        assert_eq!(
            g.check(&LIVE, Request { scan_id: 2, ..next }, 100, allow),
            Err(Denial::Replay)
        );
        assert_eq!(
            g.check(&LIVE, REQUEST, 99, allow),
            Err(Denial::InvalidClock)
        );
    }

    #[test]
    fn security_projection_matches_the_issuer_including_shared_permissions() {
        let source = include_str!("../../domains/admin-identity/src/roles.rs");
        let (_, rest) = source.split_once("const PERM_CLASSES:").unwrap();
        let (table, _) = rest.split_once("];").unwrap();
        let expected: Vec<_> = table
            .lines()
            .filter_map(|row| row.split_once(", &["))
            .filter(|(_, classes)| classes.contains("\"security\""))
            .map(|(name, _)| name.split('"').nth(1).unwrap())
            .collect();
        assert_eq!(expected, SECURITY_PERMISSIONS);
    }

    #[test]
    fn only_direct_same_tenant_single_role_security_admission_passes() {
        let actor = ActorId::new(4).unwrap();
        let classes = BTreeSet::from(["security".to_owned()]);
        let permissions = BTreeSet::from(["mail.security".to_owned()]);
        let base = Access {
            user: (actor, Generation(2)),
            admin: (actor, Generation(2)),
            domain: Some(7),
            guest: false,
            impersonated: false,
            agent: false,
            admin_scope: Some(7),
            roles: 1,
            unconfined: true,
            classes: Some(&classes),
            permissions: &permissions,
            global: false,
        };
        assert_eq!(base.authorize(7), Ok(()));
        let all = SECURITY_PERMISSIONS.iter().map(|s| s.to_string()).collect();
        assert_eq!(
            Access {
                permissions: &all,
                ..base
            }
            .authorize(7),
            Ok(())
        );
        for invalid in [
            Access {
                guest: true,
                ..base
            },
            Access {
                impersonated: true,
                ..base
            },
            Access {
                agent: true,
                ..base
            },
            Access {
                domain: None,
                ..base
            },
            Access {
                domain: Some(8),
                ..base
            },
            Access {
                admin_scope: None,
                ..base
            },
            Access {
                admin_scope: Some(8),
                ..base
            },
            Access { roles: 0, ..base },
            Access { roles: 2, ..base },
            Access {
                global: true,
                ..base
            },
            Access {
                unconfined: false,
                ..base
            },
            Access {
                classes: None,
                ..base
            },
            Access {
                admin: (actor, Generation(1)),
                ..base
            },
            Access {
                admin: (ActorId::new(5).unwrap(), Generation(2)),
                ..base
            },
            Access {
                user: (actor, Generation(0)),
                admin: (actor, Generation(0)),
                ..base
            },
        ] {
            assert_eq!(invalid.authorize(7), Err(Denial::Forbidden));
        }
        for class in [
            BTreeSet::new(),
            BTreeSet::from(["audit".into()]),
            BTreeSet::from(["security".into(), "audit".into()]),
        ] {
            assert_eq!(
                Access {
                    classes: Some(&class),
                    ..base
                }
                .authorize(7),
                Err(Denial::Forbidden)
            );
        }
        for extra in ["users.impersonate", "audit.read", "mail.*", "unknown"] {
            let mixed = BTreeSet::from(["mail.security".into(), extra.into()]);
            assert_eq!(
                Access {
                    permissions: &mixed,
                    ..base
                }
                .authorize(7),
                Err(Denial::Forbidden)
            );
        }
        let missing = BTreeSet::from(["security.write".into()]);
        assert_eq!(
            Access {
                permissions: &missing,
                ..base
            }
            .authorize(7),
            Err(Denial::Forbidden)
        );
    }
}
