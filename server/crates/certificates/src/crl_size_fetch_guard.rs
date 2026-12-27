//! Offline admission for a direct RFC 5280 CRL fetch. Keep one guard per
//! trusted tenant, issuer and certificate serial. Serialize events, fan issuer
//! compromises out to every affected binding and replay durable history after
//! restart. Only authenticated evidence may enter observe or Live.
//!
//! Use the certificate's authorized distribution point. Validate the raw URI
//! before DNS and supply all fresh answers at each hop. Pin the connection to
//! a checked answer on the indicated port, with no proxies, search suffixes,
//! re-resolution, automatic redirects, LDAP referrals or credentials. Check
//! HTTPS server identity. Use anonymous LDAP with a fixed CRL attribute query.
//! Charge every body chunk before buffering, disable compression, and verify
//! the complete CRL signature, issuer authority and coverage before finish.
//! This module performs no I/O and grants no certificate trust by itself.
#![forbid(unsafe_code)]

use setjoin_authz::{principals::UserPrincipal, ssrf};
use sha2::{digest::CtOutput, Digest, Sha256};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

pub const MAX_URL_BYTES: usize = 4096;
pub const MAX_DNS_ANSWERS: usize = 32;
pub const MAX_DOWNLOAD_BYTES: u64 = 16 * 1024 * 1024;
pub const MAX_REDIRECTS: u8 = 5;
pub const MAX_AGE_SECS: i64 = super::crl_delta_freshness_guard::MAX_AGE_SECS;
const MAX_UNIX_SECS: i64 = 253_402_300_799;

/// Only fixed codes leave the guard. Inputs and state deliberately omit Debug.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    InvalidBinding,
    WrongBinding,
    Revoked,
    CompromisedIssuer,
    Forbidden,
    InvalidPolicy,
    PolicyChanged,
    InvalidClock,
    InvalidUrl,
    UnsafeDestination,
    Capacity,
    RedirectLimit,
    DownloadSize,
    Unknown,
    InvalidWindow,
    Future,
    Expired,
    Stale,
    UpdateRollback,
}

#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Policy {
    /// Inclusive, across all response bodies in the chain.
    pub max_download_bytes: u64,
    /// Zero disables redirects.
    pub max_redirects: u8,
    /// Maximum signed interval from thisUpdate to nextUpdate.
    pub max_age_secs: i64,
}

impl Policy {
    fn validate(self) -> Result<(), Denial> {
        if !(1..=MAX_DOWNLOAD_BYTES).contains(&self.max_download_bytes)
            || self.max_redirects > MAX_REDIRECTS
            || !(1..=MAX_AGE_SECS).contains(&self.max_age_secs)
        {
            return Err(Denial::InvalidPolicy);
        }
        Ok(())
    }
}

type Pin = CtOutput<Sha256>;

#[derive(Clone)]
pub struct Binding {
    tenant_id: i64,
    issuer: Pin,
    serial: Pin,
}

impl Binding {
    /// Provision the expected pin independently. For a verified response use
    /// SHA-256 of the actual signer's complete SPKI DER and the covered leaf's
    /// minimal unsigned serial magnitude, without a DER sign octet.
    pub fn new(
        tenant_id: i64,
        issuer_spki_sha256: [u8; 32],
        serial: &[u8],
    ) -> Result<Self, Denial> {
        if tenant_id <= 0 || !(1..=20).contains(&serial.len()) || serial.first() == Some(&0) {
            return Err(Denial::InvalidBinding);
        }
        let issuer = Pin::new(issuer_spki_sha256.into());
        if issuer == Pin::new([0; 32].into()) {
            return Err(Denial::InvalidBinding);
        }
        Ok(Self {
            tenant_id,
            issuer,
            serial: Pin::new(Sha256::digest(serial)),
        })
    }

    fn matches(&self, other: &Self) -> bool {
        (self.tenant_id == other.tenant_id)
            & (self.issuer == other.issuer)
            & (self.serial == other.serial)
    }
}

#[derive(Clone, Copy, Eq, PartialEq)]
pub enum Status {
    /// May initiate a lookup but cannot satisfy one.
    Unknown,
    Good,
    Revoked,
    CompromisedIssuer,
}

/// Snapshot from the live sealed principal. No decision is made until the
/// guard has processed the independently authenticated binding and status.
pub struct Live<'a> {
    binding: &'a Binding,
    status: Status,
    policy: Policy,
    now: i64,
    actor: (i64, u64),
    domain: Option<i64>,
    direct: bool,
}

impl<'a> Live<'a> {
    pub fn new(
        user: &'a UserPrincipal,
        binding: &'a Binding,
        status: Status,
        policy: Policy,
        now: i64,
    ) -> Self {
        Self {
            binding,
            status,
            policy,
            now,
            actor: (user.user().get(), user.generation().0),
            domain: user.domain_id(),
            direct: !user.is_guest()
                && user.impersonator().is_none()
                && user.agent_grant_id().is_none(),
        }
    }

    fn require_direct_user(&self) -> Result<(), Denial> {
        if !self.direct
            || self.domain != Some(self.binding.tenant_id)
            || self.actor.0 <= 0
            || self.actor.1 == 0
        {
            return Err(Denial::Forbidden);
        }
        Ok(())
    }
}

/// The caller must use the same raw URL and answer set for the connection.
/// For a literal, supply just that address.
pub struct Target<'a> {
    pub url: &'a str,
    pub addresses: &'a [IpAddr],
}

#[derive(Eq, PartialEq)]
enum Scheme {
    Https,
    Ldap,
}

/// A single, non-clonable download. Failed charges and redirects consume it.
#[must_use]
pub struct Fetch {
    binding: Binding,
    actor: (i64, u64),
    policy: Policy,
    scheme: Scheme,
    redirects: u8,
    total: u64,
    has_body: bool,
}

impl Fetch {
    /// Count actual bytes, irrespective of any declared length. Never buffer
    /// a chunk until this succeeds. Discard redirect bodies.
    pub fn charge(mut self, bytes: u64) -> Result<Self, Denial> {
        self.total = self
            .total
            .checked_add(bytes)
            .filter(|total| *total <= self.policy.max_download_bytes)
            .ok_or(Denial::DownloadSize)?;
        self.has_body |= bytes != 0;
        Ok(self)
    }
}

pub struct Guard {
    expected: Binding,
    terminal: Option<Denial>,
    last_now: i64,
    last_update: i64,
}

impl Guard {
    pub fn new(expected: Binding) -> Self {
        Self {
            expected,
            terminal: None,
            last_now: 0,
            last_update: 0,
        }
    }

    /// Deliver matching terminal events even when no fetch can proceed.
    /// Success only means no terminal fence was encountered.
    pub fn observe(&mut self, binding: &Binding, status: Status) -> Result<(), Denial> {
        if !self.expected.matches(binding) {
            return Err(Denial::WrongBinding);
        }
        if let Some(reason) = self.terminal {
            return Err(reason);
        }
        let reason = match status {
            Status::Revoked => Denial::Revoked,
            Status::CompromisedIssuer => Denial::CompromisedIssuer,
            Status::Unknown | Status::Good => return Ok(()),
        };
        self.terminal = Some(reason);
        Err(reason)
    }

    fn admit(&mut self, live: &Live<'_>, fetch: Option<&Fetch>) -> Result<(), Denial> {
        self.observe(live.binding, live.status)?;
        live.require_direct_user()?;
        live.policy.validate()?;
        if let Some(fetch) = fetch {
            if !self.expected.matches(&fetch.binding) {
                return Err(Denial::WrongBinding);
            }
            if live.actor != fetch.actor {
                return Err(Denial::Forbidden);
            }
            if live.policy != fetch.policy {
                return Err(Denial::PolicyChanged);
            }
        }
        if !(self.last_now..=MAX_UNIX_SECS).contains(&live.now) {
            return Err(Denial::InvalidClock);
        }
        // A failed freshness check must still prevent rollback past expiry.
        self.last_now = live.now;
        Ok(())
    }

    pub fn begin(&mut self, live: Live<'_>, target: Target<'_>) -> Result<Fetch, Denial> {
        self.admit(&live, None)?;
        Ok(Fetch {
            binding: self.expected.clone(),
            actor: live.actor,
            policy: live.policy,
            scheme: target.check()?,
            redirects: 0,
            total: 0,
            has_body: false,
        })
    }

    /// Only absolute HTTPS to HTTPS redirects are permitted.
    pub fn redirect(
        &mut self,
        live: Live<'_>,
        mut fetch: Fetch,
        target: Target<'_>,
    ) -> Result<Fetch, Denial> {
        self.admit(&live, Some(&fetch))?;
        fetch.redirects = fetch
            .redirects
            .checked_add(1)
            .filter(|n| *n <= live.policy.max_redirects)
            .ok_or(Denial::RedirectLimit)?;
        if fetch.scheme != Scheme::Https || target.check()? != Scheme::Https {
            return Err(Denial::UnsafeDestination);
        }
        fetch.has_body = false;
        Ok(fetch)
    }

    /// Use the verified response binding and status here. Timestamps are Unix
    /// seconds. Missing nextUpdate, future thisUpdate and expiry fail closed.
    pub fn finish(
        &mut self,
        live: Live<'_>,
        fetch: Fetch,
        this_update: i64,
        next_update: Option<i64>,
    ) -> Result<(), Denial> {
        self.admit(&live, Some(&fetch))?;
        if live.status != Status::Good {
            return Err(Denial::Unknown);
        }
        if !fetch.has_body {
            return Err(Denial::DownloadSize);
        }
        let next = next_update.ok_or(Denial::InvalidWindow)?;
        if this_update < 0 || next <= this_update || next > MAX_UNIX_SECS {
            return Err(Denial::InvalidWindow);
        }
        if this_update > live.now {
            return Err(Denial::Future);
        }
        if live.now >= next {
            return Err(Denial::Expired);
        }
        if next.checked_sub(this_update).ok_or(Denial::InvalidWindow)? > live.policy.max_age_secs {
            return Err(Denial::Stale);
        }
        if this_update < self.last_update {
            return Err(Denial::UpdateRollback);
        }
        self.last_update = this_update;
        Ok(())
    }
}

fn public_address(ip: IpAddr) -> bool {
    let ip = ip.to_canonical();
    if ssrf::blocked(ip) {
        return false;
    }
    match ip {
        // Azure's platform virtual address is outside link-local space.
        IpAddr::V4(v4) => v4.octets() != [168, 63, 129, 16],
        IpAddr::V6(v6) => {
            // Native global unicast only. Exclude transition mechanisms,
            // special assignments and documentation networks.
            let [first, second, third, ..] = v6.segments();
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

fn dns_name(host: &str) -> bool {
    let Some((_, tld)) = host.rsplit_once('.') else {
        return false;
    };
    // Never let legacy integer, octal, hex or shortened IPv4 fall through
    // as DNS. Only std's strict dotted-decimal parser can admit IPv4.
    tld.len() >= 2
        && tld.bytes().all(|b| b.is_ascii_alphabetic())
        && ![
            "local",
            "localdomain",
            "internal",
            "lan",
            "home",
            "corp",
            "arpa",
            "onion",
            "svc",
        ]
        .iter()
        .any(|suffix| tld.eq_ignore_ascii_case(suffix))
        && host.split('.').all(|label| {
            (1..=63).contains(&label.len())
                && !label.starts_with('-')
                && !label.ends_with('-')
                && !["localhost", "metadata", "instance-data"]
                    .iter()
                    .any(|name| label.eq_ignore_ascii_case(name))
                && label
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        })
}

fn check_host(host: &str) -> Result<Option<IpAddr>, Denial> {
    if host.is_empty() || host.len() > 253 {
        return Err(Denial::InvalidUrl);
    }
    let literal = if let Some(inner) = host.strip_prefix('[').and_then(|s| s.strip_suffix(']')) {
        let ip = inner.parse::<Ipv6Addr>().map_err(|_| Denial::InvalidUrl)?;
        Some(IpAddr::V6(ip).to_canonical())
    } else if let Ok(ip) = host.parse::<Ipv4Addr>() {
        Some(IpAddr::V4(ip))
    } else if dns_name(host) {
        None
    } else {
        return Err(Denial::InvalidUrl);
    };
    if literal.is_some_and(|ip| !public_address(ip)) {
        return Err(Denial::UnsafeDestination);
    }

    // As in acme_challenge_token_guard, use authz's HTTPS parser to reach
    // the url::Host::parse implementation for both schemes. LDAP alone would
    // use the opaque host parser. Only the bounded raw host goes into it.
    let mut probe = String::new();
    probe
        .try_reserve_exact(253 + "https://".len())
        .map_err(|_| Denial::Capacity)?;
    probe.push_str("https://");
    probe.push_str(host);
    if !ssrf::valid_url(&probe) {
        return Err(Denial::InvalidUrl);
    }
    Ok(literal)
}

/// Inspect the unmodified IA5 URI before any lookup or URL normalization.
/// This syntax check alone never authorizes a connection.
pub fn validate_url(raw: &str) -> Result<(), Denial> {
    parse_url(raw).map(|_| ())
}

fn parse_url(raw: &str) -> Result<(Scheme, Option<IpAddr>), Denial> {
    if raw.len() > MAX_URL_BYTES
        || !raw.bytes().all(|b| b.is_ascii_graphic())
        || raw.contains(['\\', '#', '"', '<', '>', '^', '\x60', '{', '|', '}'])
    {
        return Err(Denial::InvalidUrl);
    }
    let (scheme, rest) = raw.split_once("://").ok_or(Denial::InvalidUrl)?;
    let (scheme, port) = if scheme.eq_ignore_ascii_case("https") {
        (Scheme::Https, ":443")
    } else if scheme.eq_ignore_ascii_case("ldap") {
        (Scheme::Ldap, ":389")
    } else {
        return Err(Denial::InvalidUrl);
    };
    // RFC 4516 requires the slash before LDAP query fields. Do not allow
    // an LDAP client and an HTTP parser to disagree on the end of the host.
    let authority = match scheme {
        Scheme::Https => rest.split(['/', '?']).next(),
        Scheme::Ldap => rest.split('/').next(),
    }
    .ok_or(Denial::InvalidUrl)?;
    if authority.contains(['@', '%']) {
        return Err(Denial::InvalidUrl);
    }
    // Constrain escaped path/query data to printable ASCII, including spaces
    // in LDAP DNs. Never reinterpret decoded bytes as authority syntax.
    for escape in rest.split('%').skip(1) {
        let pair = escape.get(..2).ok_or(Denial::InvalidUrl)?;
        if !pair.bytes().all(|b| b.is_ascii_hexdigit())
            || !matches!(u8::from_str_radix(pair, 16), Ok(0x20..=0x5b | 0x5d..=0x7e))
        {
            return Err(Denial::InvalidUrl);
        }
    }
    let host = authority.strip_suffix(port).unwrap_or(authority);
    Ok((scheme, check_host(host)?))
}

impl Target<'_> {
    fn check(self) -> Result<Scheme, Denial> {
        let (scheme, literal) = parse_url(self.url)?;
        if !(1..=MAX_DNS_ANSWERS).contains(&self.addresses.len())
            || !self.addresses.iter().copied().all(public_address)
            || literal
                .is_some_and(|ip| !matches!(self.addresses, [only] if only.to_canonical() == ip))
        {
            return Err(Denial::UnsafeDestination);
        }
        Ok(scheme)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use Denial::*;

    const POLICY: Policy = Policy {
        max_download_bytes: 8,
        max_redirects: 1,
        max_age_secs: 60,
    };
    const PUBLIC: IpAddr = IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8));
    const URL: &str = "https://crl.example.org/list.crl";
    const LDAP: &str = "ldap://ca.example.org:389/CN=Test%20CA?certificateRevocationList;binary";

    fn target() -> Target<'static> {
        Target {
            url: URL,
            addresses: &[PUBLIC],
        }
    }

    fn binding() -> Binding {
        Binding::new(7, [42; 32], &[1, 2]).unwrap()
    }

    fn live(binding: &Binding) -> Live<'_> {
        Live {
            binding,
            status: Status::Good,
            policy: POLICY,
            now: 100,
            actor: (4, 1),
            domain: Some(7),
            direct: true,
        }
    }

    fn started(guard: &mut Guard, binding: &Binding) -> Fetch {
        let unknown = Live {
            status: Status::Unknown,
            ..live(binding)
        };
        guard.begin(unknown, target()).unwrap().charge(1).unwrap()
    }

    #[test]
    fn strict_raw_authorities_and_printable_uris() {
        for url in [
            URL,
            LDAP,
            "HTTPS://CRL.example.org:443/",
            "ldap://8.8.8.8/",
            "https://[2606:4700:4700::1111]:443/crl",
        ] {
            assert_eq!(validate_url(url), Ok(()));
        }
        for url in [
            "",
            "http://ca.example.org",
            "ldaps://ca.example.org",
            "file:///a",
            "https:////ca.example.org",
            "https://@ca.example.org",
            "ldap://a@ca.example.org",
            "https://a:b@ca.example.org",
            "https://ca.example.org#",
            "ldap://ca.example.org/#x",
            "https://ca.example.org:389",
            "https://ca.example.org:0443",
            "https://ca.example.org:",
            "ldap://ca.example.org:443",
            "ldap://ca.example.org?@other.example.org/",
            "ldap://ca.example.org?attribute",
            "ldap://ca.example.org:0",
            "https://[::1]:443:443",
            "https://ca.example.org\\@a.example.org",
            "https://%38.8.8.8",
            "https://[8.8.8.8]",
            "https://ca..org",
            "https://-ca.example.org",
            "https://ca.example.org.",
            "https://localhost",
            "https://LOCALHOST.example.org",
            "ldap://foo.local",
            "https://metadata.google.internal",
            "https://instance-data.example.org",
            "https://xn--a.org",
            "https://ca.example.org/%",
            "ldap://ca.example.org/%0c",
            "https://ca.example.org/%+1",
            "https://ca.example.org/%E2%80%AE",
        ] {
            assert_eq!(validate_url(url), Err(InvalidUrl));
        }
        for c in [
            ' ',
            '\t',
            '\r',
            '\n',
            '\u{c}',
            '\u{85}',
            '\u{34f}',
            '\u{202e}',
            '\u{115f}',
            '\u{1160}',
            '\u{3164}',
            '\u{ffa0}',
            '\u{fe00}',
            '\u{fe0f}',
            '\u{e0100}',
            '\u{e0fff}',
        ] {
            assert_eq!(validate_url(&format!("{URL}{c}")), Err(InvalidUrl));
        }
        let full = format!("{URL}{}", "x".repeat(MAX_URL_BYTES - URL.len()));
        assert_eq!(validate_url(&full), Ok(()));
        assert_eq!(validate_url(&format!("{full}x")), Err(InvalidUrl));
    }

    #[test]
    fn rejects_noncanonical_even_for_public_ipv4_and_private_or_mapped_destinations() {
        for host in [
            "010.010.010.010",
            "0X08080808",
            "0x8.8.8.8",
            "134744072",
            "8.526344",
            "8.8.2056",
            "8.8.8.8.",
            "8.8.8.08",
            "0177.1",
            "127.1",
            "0xa9fea9fe",
            "127.0.0.1",
            "169.254.169.254",
            "100.100.100.200",
            "168.63.129.16",
            "10.0.0.1",
            "172.16.0.1",
            "192.168.0.1",
            "0.0.0.0",
            "[::1]",
            "[::]",
            "[fe80::1]",
            "[fd00:ec2::254]",
            "[::ffff:127.0.0.1]",
            "[::ffff:a9fe:a9fe]",
            "[::ffff:168.63.129.16]",
            "[64:ff9b::a9fe:a9fe]",
            "[2002:7f00:1::]",
            "[::127.0.0.1]",
        ] {
            for scheme in ["https", "ldap"] {
                assert!(validate_url(&format!("{scheme}://{host}/")).is_err());
            }
        }
    }

    #[test]
    fn checks_complete_dns_set_and_literal_identity_on_every_hop() {
        let bad = "::ffff:169.254.169.254".parse::<IpAddr>().unwrap();
        let mut g = Guard::new(binding());
        let b = binding();
        for addresses in [&[][..], &[PUBLIC, bad], &[PUBLIC; MAX_DNS_ANSWERS + 1]] {
            let dest = Target {
                addresses,
                ..target()
            };
            assert!(matches!(g.begin(live(&b), dest), Err(UnsafeDestination)));
            let f = started(&mut g, &b);
            assert!(matches!(
                g.redirect(
                    live(&b),
                    f,
                    Target {
                        addresses,
                        ..target()
                    }
                ),
                Err(UnsafeDestination)
            ));
        }
        let literal = "https://8.8.8.8/";
        for addresses in [&[PUBLIC, PUBLIC][..], &["1.1.1.1".parse().unwrap()]] {
            assert!(matches!(
                g.begin(
                    live(&b),
                    Target {
                        url: literal,
                        addresses
                    }
                ),
                Err(UnsafeDestination)
            ));
        }
        assert!(g
            .begin(
                live(&b),
                Target {
                    url: literal,
                    ..target()
                }
            )
            .is_ok());
        assert!(g
            .begin(
                live(&b),
                Target {
                    url: LDAP,
                    ..target()
                }
            )
            .is_ok());
    }

    #[test]
    fn redirect_budget_and_actual_body_size_span_the_chain() {
        let b = binding();
        let mut g = Guard::new(binding());
        let f = started(&mut g, &b);
        assert!(matches!(f.charge(u64::MAX), Err(DownloadSize)));
        let f = started(&mut g, &b);
        assert!(matches!(f.charge(8), Err(DownloadSize)));
        let f = started(&mut g, &b);
        let f = g.redirect(live(&b), f, target()).unwrap();
        assert_eq!(g.finish(live(&b), f, 100, Some(160)), Err(DownloadSize));
        let f = started(&mut g, &b);
        let f = g.redirect(live(&b), f, target()).unwrap();
        assert!(matches!(f.charge(8), Err(DownloadSize)));
        let f = started(&mut g, &b);
        let f = g
            .redirect(live(&b), f, target())
            .unwrap()
            .charge(7)
            .unwrap();
        assert_eq!(g.finish(live(&b), f, 100, Some(160)), Ok(()));
        let f = started(&mut g, &b);
        let f = g.redirect(live(&b), f, target()).unwrap();
        assert!(matches!(
            g.redirect(live(&b), f, target()),
            Err(RedirectLimit)
        ));
        let f = started(&mut g, &b);
        assert!(matches!(
            g.redirect(
                live(&b),
                f,
                Target {
                    url: LDAP,
                    ..target()
                }
            ),
            Err(UnsafeDestination)
        ));
        let disabled = || Live {
            policy: Policy {
                max_redirects: 0,
                ..POLICY
            },
            ..live(&b)
        };
        let f = g.begin(disabled(), target()).unwrap();
        assert!(matches!(
            g.redirect(disabled(), f, target()),
            Err(RedirectLimit)
        ));
    }

    #[test]
    fn binding_precedes_latch_and_wrong_issuer_cannot_poison_or_read_it() {
        for bad in [
            Binding::new(0, [42; 32], &[1]),
            Binding::new(7, [0; 32], &[1]),
            Binding::new(7, [42; 32], &[]),
            Binding::new(7, [42; 32], &[0, 1]),
            Binding::new(7, [42; 32], &[1; 21]),
        ] {
            assert!(matches!(bad, Err(InvalidBinding)));
        }
        let b = binding();
        let mut pin = [42; 32];
        pin[31] ^= 1;
        for other in [
            Binding::new(8, [42; 32], &[1, 2]).unwrap(),
            Binding::new(7, pin, &[1, 2]).unwrap(),
            Binding::new(7, [42; 32], &[1, 2, 0]).unwrap(),
        ] {
            let mut g = Guard::new(binding());
            let f = started(&mut g, &b);
            assert_eq!(
                g.finish(
                    Live {
                        status: Status::Revoked,
                        now: -1,
                        ..live(&other)
                    },
                    f,
                    100,
                    None
                ),
                Err(WrongBinding)
            );
            let f = started(&mut g, &b);
            assert_eq!(g.finish(live(&other), f, 100, Some(101)), Err(WrongBinding));
            assert_eq!(g.observe(&b, Status::Good), Ok(()));
            assert_eq!(
                g.observe(&b, Status::CompromisedIssuer),
                Err(CompromisedIssuer)
            );
            assert_eq!(g.observe(&other, Status::Good), Err(WrongBinding));
        }
    }

    #[test]
    fn terminal_evidence_wins_even_on_failed_requests_and_is_write_once() {
        let b = binding();
        for (status, reason, other) in [
            (Status::Revoked, Revoked, Status::CompromisedIssuer),
            (
                Status::CompromisedIssuer,
                CompromisedIssuer,
                Status::Revoked,
            ),
        ] {
            for now in [-1, 99, 100, i64::MAX] {
                let mut g = Guard::new(binding());
                let f = started(&mut g, &b);
                let invalid = Live {
                    status,
                    now,
                    direct: false,
                    policy: Policy {
                        max_age_secs: 0,
                        ..POLICY
                    },
                    ..live(&b)
                };
                assert_eq!(g.finish(invalid, f, -1, None), Err(reason));
                assert_eq!(g.observe(&b, other), Err(reason));
                assert_eq!(g.observe(&b, Status::Good), Err(reason));
                let replay = Live {
                    now: -1,
                    ..live(&b)
                };
                assert_eq!(g.begin(replay, target()).err(), Some(reason));
            }
        }
    }

    #[test]
    fn authority_and_policy_failures_leave_clock_and_update_floors_untouched() {
        let b = binding();
        let mut g = Guard::new(binding());
        for denied in [
            Live {
                domain: None,
                ..live(&b)
            },
            Live {
                domain: Some(8),
                ..live(&b)
            },
            Live {
                actor: (0, 1),
                ..live(&b)
            },
            Live {
                actor: (4, 0),
                ..live(&b)
            },
            Live {
                direct: false,
                ..live(&b)
            },
            Live {
                actor: (4, 2),
                ..live(&b)
            },
        ] {
            let f = started(&mut g, &b);
            assert_eq!(
                g.finish(Live { now: 200, ..denied }, f, 200, Some(201)),
                Err(Forbidden)
            );
        }
        for policy in [
            Policy {
                max_download_bytes: 0,
                ..POLICY
            },
            Policy {
                max_download_bytes: MAX_DOWNLOAD_BYTES + 1,
                ..POLICY
            },
            Policy {
                max_redirects: MAX_REDIRECTS + 1,
                ..POLICY
            },
            Policy {
                max_age_secs: 0,
                ..POLICY
            },
            Policy {
                max_age_secs: MAX_AGE_SECS + 1,
                ..POLICY
            },
        ] {
            let f = started(&mut g, &b);
            assert_eq!(
                g.finish(
                    Live {
                        policy,
                        now: 200,
                        ..live(&b)
                    },
                    f,
                    200,
                    Some(201)
                ),
                Err(InvalidPolicy)
            );
        }
        let f = started(&mut g, &b);
        let max = Policy {
            max_download_bytes: MAX_DOWNLOAD_BYTES,
            max_redirects: MAX_REDIRECTS,
            max_age_secs: MAX_AGE_SECS,
        };
        assert_eq!(
            g.finish(
                Live {
                    policy: max,
                    now: 200,
                    ..live(&b)
                },
                f,
                200,
                Some(201)
            ),
            Err(PolicyChanged)
        );
        let f = g
            .begin(
                Live {
                    policy: max,
                    ..live(&b)
                },
                target(),
            )
            .unwrap()
            .charge(MAX_DOWNLOAD_BYTES)
            .unwrap();
        assert_eq!(
            g.finish(
                Live {
                    policy: max,
                    ..live(&b)
                },
                f,
                100,
                Some(101)
            ),
            Ok(())
        );
    }

    #[test]
    fn signed_interval_is_bounded_and_expiry_cannot_be_undone() {
        let b = binding();
        let mut g = Guard::new(binding());
        for (this, next, reason) in [
            (-1, Some(120), InvalidWindow),
            (100, None, InvalidWindow),
            (100, Some(100), InvalidWindow),
            (100, Some(99), InvalidWindow),
            (101, Some(102), Future),
            (100, Some(i64::MAX), InvalidWindow),
            (100, Some(161), Stale),
            (90, Some(100), Expired),
        ] {
            let f = started(&mut g, &b);
            assert_eq!(g.finish(live(&b), f, this, next), Err(reason));
        }
        let f = started(&mut g, &b);
        assert_eq!(
            g.finish(
                Live {
                    status: Status::Unknown,
                    ..live(&b)
                },
                f,
                100,
                Some(160)
            ),
            Err(Unknown)
        );
        let f = started(&mut g, &b);
        assert_eq!(g.finish(live(&b), f, 100, Some(160)), Ok(()));
        let f = started(&mut g, &b);
        assert_eq!(g.finish(live(&b), f, 99, Some(159)), Err(UpdateRollback));
        let f = started(&mut g, &b);
        assert_eq!(
            g.finish(
                Live {
                    now: 160,
                    ..live(&b)
                },
                f,
                100,
                Some(160)
            ),
            Err(Expired)
        );
        for now in [-1, 159, i64::MAX] {
            assert!(matches!(
                g.begin(Live { now, ..live(&b) }, target()),
                Err(InvalidClock)
            ));
        }
        assert!(g
            .begin(
                Live {
                    now: 160,
                    ..live(&b)
                },
                target()
            )
            .is_ok());
    }

    #[test]
    fn in_flight_fetch_cannot_cross_bindings_or_outlive_a_revocation() {
        let b = binding();
        let mut g = Guard::new(binding());
        let first = started(&mut g, &b);
        let second = started(&mut g, &b);
        let other = Binding::new(7, [43; 32], &[1, 2]).unwrap();
        let mut other_guard = Guard::new(other.clone());
        assert_eq!(
            other_guard.finish(live(&other), first, 100, Some(101)),
            Err(WrongBinding)
        );
        assert_eq!(g.observe(&b, Status::Revoked), Err(Revoked));
        assert_eq!(g.finish(live(&b), second, 100, Some(101)), Err(Revoked));
    }

    #[test]
    fn epoch_is_valid_and_a_zero_length_chunk_never_supplies_a_crl() {
        let b = binding();
        let mut g = Guard::new(binding());
        let at_epoch = || Live { now: 0, ..live(&b) };
        for size in [0, 1] {
            let f = g.begin(at_epoch(), target()).unwrap().charge(size).unwrap();
            let result = g.finish(at_epoch(), f, 0, Some(1));
            assert_eq!(result, if size == 0 { Err(DownloadSize) } else { Ok(()) });
        }
    }

    #[test]
    fn errors_are_fixed_codes_only() {
        let error = validate_url("ldap://127.0.0.1/CN=private").unwrap_err();
        assert_eq!(format!("{error:?}"), "UnsafeDestination");
    }
}
