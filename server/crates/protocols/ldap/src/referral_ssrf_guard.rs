//! Transport admission for RFC 4511 referrals and SearchResultReference URIs.
//! Share one guard across the entire operation, including sibling references.
//! Disable automatic chasing. Never pass the raw URI to a connection library.
//! Search components confer no authority and are discarded. Independently
//! authorize any continuation search against the original request.
#![forbid(unsafe_code)]

use setjoin_authz::ssrf::{blocked, valid_url};
use std::net::{IpAddr, SocketAddr};

pub const MAX_URI_BYTES: usize = 4096;
pub const MAX_SUFFIXES: usize = 16;
pub const MAX_DNS_ANSWERS: usize = 32;
pub const MAX_HOPS: usize = 8;
const LDAPS_PORT: u16 = 636;

/// Refusals never include the URI, directory data or resolver output.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ReferralError {
    InvalidPolicy,
    InvalidUri,
    LdapsRequired,
    HostDenied,
    UnsafeDns,
    HopLimit,
    Cycle,
}

pub struct ReferralGuard {
    suffixes: Vec<String>,
    visited: Vec<(String, IpAddr)>,
    remaining: usize,
}

impl ReferralGuard {
    /// Seed cycle detection with the original server's DNS name and connected
    /// peer. Configure only DNS zones under trusted control, without wildcards
    /// or leading/trailing dots. The origin need not be a referral destination.
    pub fn new(
        origin_host: &str,
        origin_peer: IpAddr,
        allowed_suffixes: &[&str],
        max_hops: usize,
    ) -> Result<Self, ReferralError> {
        if !(1..=MAX_HOPS).contains(&max_hops)
            || !(1..=MAX_SUFFIXES).contains(&allowed_suffixes.len())
            || !valid_dns_name(origin_host)
            || !allowed_suffixes.iter().all(|name| valid_dns_name(name))
        {
            return Err(ReferralError::InvalidPolicy);
        }
        Ok(Self {
            suffixes: allowed_suffixes
                .iter()
                .map(|s| s.to_ascii_lowercase())
                .collect(),
            visited: vec![(origin_host.to_ascii_lowercase(), origin_peer.to_canonical())],
            remaining: max_hops,
        })
    }

    /// Check the authority before DNS. Reserve one hop per lookup, including
    /// failed or abandoned lookups, so alternate URIs share the same budget.
    pub fn prepare(&mut self, uri: &str) -> Result<PendingReferral<'_>, ReferralError> {
        let remaining = self
            .remaining
            .checked_sub(1)
            .ok_or(ReferralError::HopLimit)?;
        let host = referral_host(uri)?;
        if !self.suffixes.iter().any(|suffix| {
            host.strip_suffix(suffix)
                .is_some_and(|prefix| prefix.is_empty() || prefix.ends_with('.'))
        }) {
            return Err(ReferralError::HostDenied);
        }
        if self.visited.iter().any(|(name, _)| name == &host) {
            return Err(ReferralError::Cycle);
        }
        self.remaining = remaining;
        Ok(PendingReferral { guard: self, host })
    }
}

pub struct PendingReferral<'a> {
    guard: &'a mut ReferralGuard,
    host: String,
}

impl PendingReferral<'_> {
    /// Resolve this exact name once, without search domains or SRV discovery.
    pub fn dns_name(&self) -> &str {
        &self.host
    }

    /// Supply the complete, unfiltered A/AAAA answer set. Reject aliases
    /// back to any previously selected peer, even under another DNS name.
    pub fn pin(self, answers: &[IpAddr]) -> Result<AnonymousLdaps, ReferralError> {
        let &peer = answers.first().ok_or(ReferralError::UnsafeDns)?;
        if answers.len() > MAX_DNS_ANSWERS || !answers.iter().copied().all(public_address) {
            return Err(ReferralError::UnsafeDns);
        }
        if self
            .guard
            .visited
            .iter()
            .any(|(_, ip)| answers.contains(ip))
        {
            return Err(ReferralError::Cycle);
        }
        self.guard.visited.push((self.host.clone(), peer));
        Ok(AnonymousLdaps {
            tls_name: self.host,
            connect_to: SocketAddr::new(peer, LDAPS_PORT),
        })
    }
}

/// Open a fresh anonymous connection to this socket only. Verify implicit
/// TLS against tls_name. No second DNS lookup, proxies, client certificates,
/// inherited Bind, SASL credentials or authenticated connection reuse.
pub struct AnonymousLdaps {
    tls_name: String,
    connect_to: SocketAddr,
}

impl AnonymousLdaps {
    pub fn tls_name(&self) -> &str {
        &self.tls_name
    }

    pub fn connect_to(&self) -> SocketAddr {
        self.connect_to
    }
}

fn referral_host(uri: &str) -> Result<String, ReferralError> {
    if uri.len() > MAX_URI_BYTES || !uri.bytes().all(|b| b.is_ascii_graphic()) {
        return Err(ReferralError::InvalidUri);
    }
    let (scheme, rest) = uri.split_once("://").ok_or(ReferralError::InvalidUri)?;
    if !scheme.eq_ignore_ascii_case("ldaps") {
        return Err(ReferralError::LdapsRequired);
    }
    let (authority, search) = rest.split_once('/').unwrap_or((rest, ""));
    let host = authority.strip_suffix(":636").unwrap_or(authority);
    if !valid_dns_name(host) || !valid_search_components(search) {
        return Err(ReferralError::InvalidUri);
    }
    Ok(host.to_ascii_lowercase())
}

// Check ASCII DNS labels before using the shared URL parser for IDNA validation.
// The synthetic HTTPS scheme is only for parsing. Never resolve a rewritten name.
fn valid_dns_name(name: &str) -> bool {
    name.len() <= 253
        && name.split('.').all(|label| {
            (1..=63).contains(&label.len())
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        })
        && name.rsplit_once('.').is_some_and(|(_, tld)| {
            (tld.len() >= 2 && tld.bytes().all(|b| b.is_ascii_alphabetic()))
                || (tld.get(..4).is_some_and(|s| s.eq_ignore_ascii_case("xn--"))
                    && valid_url(&format!("https://{name}")))
        })
}

// Check URI framing only. Accept DN, attributes, scope and filter, never
// the RFC 4516 extensions field (including bindname and critical variants).
fn valid_search_components(search: &str) -> bool {
    if search.contains([
        '/', '\\', '#', '"', '<', '>', '[', ']', '^', '`', '{', '|', '}',
    ]) {
        return false;
    }
    let mut fields = search.split('?');
    let _dn = fields.next();
    let attributes = fields.next().unwrap_or_default();
    let scope = fields.next().unwrap_or_default();
    let filter = fields.next().unwrap_or_default();
    if fields.next().is_some()
        || !attributes
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"-,.;*+".contains(&b))
        || !matches!(scope, "" | "base" | "one" | "sub")
        || (!filter.is_empty() && !(filter.starts_with('(') && filter.ends_with(')')))
    {
        return false;
    }
    search.split('%').skip(1).all(|escape| {
        escape
            .get(..2)
            .filter(|pair| pair.bytes().all(|b| b.is_ascii_hexdigit()))
            .and_then(|pair| u8::from_str_radix(pair, 16).ok())
            .is_some_and(|b| !b.is_ascii_control() && b != b'\\')
    })
}

fn public_address(ip: IpAddr) -> bool {
    if blocked(ip) {
        return false;
    }
    match ip {
        // Azure's platform address can reach virtual network services.
        IpAddr::V4(v4) => v4.octets() != [168, 63, 129, 16],
        // Native global unicast only. Exclude protocol assignments, 6to4,
        // AS112, the retired 6bone prefix and additional documentation space.
        IpAddr::V6(v6) => {
            let [first, second, third, ..] = v6.segments();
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

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{Ipv4Addr, Ipv6Addr};

    const ORIGIN: IpAddr = IpAddr::V4(Ipv4Addr::new(9, 9, 9, 9));
    const PUBLIC: IpAddr = IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1));
    const PUBLIC_V6: IpAddr = IpAddr::V6(Ipv6Addr::new(0x2606, 0x4700, 0x4700, 0, 0, 0, 0, 0x1111));
    const URI: &str = "ldaps://dc.example.org";

    fn guard(hops: usize) -> Result<ReferralGuard, ReferralError> {
        ReferralGuard::new(
            "Root.Example.org",
            ORIGIN,
            &["EXAMPLE.org", "dir.example.net"],
            hops,
        )
    }

    #[test]
    fn anonymous_plan_contains_only_the_tls_name_and_pinned_socket() -> Result<(), ReferralError> {
        let mut chain = guard(2)?;
        let pending = chain
            .prepare("LDAPS://DC.Example.Org:636/ou=North%20West,dc=org?cn,mail?sub?(sn=*)")?;
        assert_eq!(pending.dns_name(), "dc.example.org");
        let plan = pending.pin(&[PUBLIC_V6, PUBLIC])?;
        assert_eq!(plan.tls_name(), "dc.example.org");
        assert_eq!(plan.connect_to(), SocketAddr::new(PUBLIC_V6, 636));
        let AnonymousLdaps {
            tls_name,
            connect_to,
        } = chain.prepare("ldaps://dir.example.net/")?.pin(&[PUBLIC])?;
        assert_eq!(tls_name, "dir.example.net");
        assert_eq!(connect_to, SocketAddr::new(PUBLIC, 636));
        Ok(())
    }

    #[test]
    fn punycode_suffixes_still_require_an_exact_dns_label_boundary() -> Result<(), ReferralError> {
        let mut chain =
            ReferralGuard::new("root.example.xn--p1ai", ORIGIN, &["example.XN--P1AI"], 1)?;
        assert_eq!(
            chain.prepare("ldaps://notexample.xn--p1ai").err(),
            Some(ReferralError::HostDenied)
        );
        let plan = chain
            .prepare("ldaps://DC.example.Xn--P1ai")?
            .pin(&[PUBLIC])?;
        assert_eq!(plan.tls_name(), "dc.example.xn--p1ai");
        assert!(valid_dns_name("dc.example.xn--fiqs8s"));
        Ok(())
    }

    #[test]
    fn rejects_invalid_or_unbounded_policy() {
        for suffix in [
            "",
            "org",
            ".example.org",
            "example.org.",
            "*.example.org",
            "example..org",
            "example.org:636",
            "1.1.1.1",
            "bad_name.org",
        ] {
            assert_eq!(
                ReferralGuard::new("origin.example.org", ORIGIN, &["example.org", suffix], 1).err(),
                Some(ReferralError::InvalidPolicy)
            );
        }
        assert!(ReferralGuard::new("", ORIGIN, &["example.org"], 1).is_err());
        assert!(ReferralGuard::new("root.example.org", ORIGIN, &[], 1).is_err());
        assert!(ReferralGuard::new(
            "root.example.org",
            ORIGIN,
            &["example.org"; MAX_SUFFIXES + 1],
            1
        )
        .is_err());
        for hops in [0, MAX_HOPS + 1, usize::MAX] {
            assert_eq!(guard(hops).err(), Some(ReferralError::InvalidPolicy));
        }
    }

    #[test]
    fn requires_implicit_tls_and_label_boundary_before_lookup() -> Result<(), ReferralError> {
        let mut chain = guard(1)?;
        for scheme in ["ldap", "LdAp", "ldapi", "https"] {
            assert_eq!(
                chain
                    .prepare(&format!("{scheme}://dc.example.org:636"))
                    .err(),
                Some(ReferralError::LdapsRequired)
            );
        }
        for host in [
            "badexample.org",
            "example.org.evil.net",
            "example.net",
            "other.example.net",
        ] {
            assert_eq!(
                chain.prepare(&format!("ldaps://{host}")).err(),
                Some(ReferralError::HostDenied)
            );
        }
        assert_eq!(
            chain.prepare("ldaps://example.org")?.dns_name(),
            "example.org"
        );
        Ok(())
    }

    #[test]
    fn rejects_literals_ambiguous_authorities_and_alternate_ports() -> Result<(), ReferralError> {
        let mut chain = guard(1)?;
        for host in [
            "",
            "localhost",
            "127.0.0.1",
            "1.1.1.1",
            "2130706433",
            "0x7f.0.0.1",
            "dc.123",
            "dc.0x7f",
            "dc.xn--",
            "dc.xn--a",
            "dc.xn--999999999999999",
            "dc.xn--p1ai-",
            "[::1]",
            "[2606:4700:4700::1111]",
            "dc.example.org.",
            "-dc.example.org",
            "dc-.example.org",
            "dc..example.org",
            "dc%2eexample.org",
            "dc.example.org:389",
            "dc.example.org:0636",
            "dc.example.org:636:636",
            "dc.example.org:",
            "dc.example.org\\@example.org",
            "dc.example.org?x",
            "dc.example.org#x",
            " dc.example.org",
            "dc.example.org\n",
            "d\u{200b}c.example.org",
        ] {
            assert_eq!(
                chain.prepare(&format!("ldaps://{host}/")).err(),
                Some(ReferralError::InvalidUri),
                "{host:?}"
            );
        }
        for name in [
            format!("{}.example.org", "a".repeat(64)),
            format!("{}example.org", "aaa.".repeat(61)),
        ] {
            assert!(chain.prepare(&format!("ldaps://{name}")).is_err());
        }
        Ok(())
    }

    #[test]
    fn rejects_userinfo_and_all_ldap_url_extensions() -> Result<(), ReferralError> {
        let mut chain = guard(1)?;
        for uri in [
            "ldaps://@dc.example.org",
            "ldaps://cn=user@dc.example.org",
            "ldaps://dc.example.org@other.example.org",
            "ldaps://user%40dc.example.org",
            "ldaps://dc.example.org/????bindname=cn%3Duser",
            "ldaps://dc.example.org/dc=org??sub?(cn=*)?!1.2.3",
            "ldaps://dc.example.org/????%62indname=cn",
        ] {
            assert_eq!(chain.prepare(uri).err(), Some(ReferralError::InvalidUri));
        }
        Ok(())
    }

    #[test]
    fn bounds_uri_and_checks_search_framing() -> Result<(), ReferralError> {
        let mut chain = guard(1)?;
        for path in [
            "/other.example.org",
            "dc=a#frag",
            "cn=x%00",
            "cn=%0D%0A",
            "cn=%5c",
            "cn=%",
            "cn=%1",
            "cn=%+f",
            "cn=%zz",
            "?cn?bad",
            "???bad",
            "dc=org\0",
        ] {
            assert_eq!(
                chain.prepare(&format!("{URI}/{path}")).err(),
                Some(ReferralError::InvalidUri)
            );
        }
        let prefix = format!("{URI}/cn=");
        let exact = format!("{prefix}{}", "a".repeat(MAX_URI_BYTES - prefix.len()));
        assert_eq!(
            chain.prepare(&format!("{exact}a")).err(),
            Some(ReferralError::InvalidUri)
        );
        assert!(chain.prepare(&exact).is_ok());
        Ok(())
    }

    #[test]
    fn refuses_empty_oversized_and_mixed_dns_results() -> Result<(), ReferralError> {
        let mut chain = guard(3)?;
        assert_eq!(
            chain.prepare(URI)?.pin(&[]).err(),
            Some(ReferralError::UnsafeDns)
        );
        assert_eq!(
            chain
                .prepare(URI)?
                .pin(&[PUBLIC; MAX_DNS_ANSWERS + 1])
                .err(),
            Some(ReferralError::UnsafeDns)
        );
        assert!(chain.prepare(URI)?.pin(&[PUBLIC; MAX_DNS_ANSWERS]).is_ok());
        for address in [
            "0.0.0.0",
            "127.0.0.1",
            "10.0.0.1",
            "172.16.0.1",
            "192.168.0.1",
            "100.64.0.1",
            "169.254.169.254",
            "168.63.129.16",
            "192.0.2.1",
            "198.18.0.1",
            "224.0.0.1",
            "255.255.255.255",
            "::",
            "::1",
            "fc00::1",
            "fe80::1",
            "ff02::1",
            "::ffff:127.0.0.1",
            "::ffff:1.1.1.1",
            "::7f00:1",
            "64:ff9b::7f00:1",
            "2001::1",
            "2001:db8::1",
            "2002:7f00:1::",
            "2620:4f:8000::1",
            "3ffe::1",
            "3fff::1",
        ] {
            let mut chain = guard(1)?;
            let answers = [PUBLIC, address.parse().unwrap(), PUBLIC_V6];
            assert_eq!(
                chain.prepare(URI)?.pin(&answers).err(),
                Some(ReferralError::UnsafeDns),
                "{address}"
            );
        }
        Ok(())
    }

    #[test]
    fn detects_origin_revisits_changed_searches_and_aliases() -> Result<(), ReferralError> {
        let mut chain = guard(MAX_HOPS)?;
        assert_eq!(
            chain.prepare("ldaps://root.example.org").err(),
            Some(ReferralError::Cycle)
        );
        chain.prepare(URI)?.pin(&[PUBLIC])?;
        assert_eq!(
            chain.prepare("ldaps://DC.EXAMPLE.ORG:636/dc=other").err(),
            Some(ReferralError::Cycle)
        );
        for ip in [ORIGIN, PUBLIC] {
            assert_eq!(
                chain
                    .prepare("ldaps://alias.example.org")?
                    .pin(&[PUBLIC_V6, ip])
                    .err(),
                Some(ReferralError::Cycle)
            );
        }
        Ok(())
    }

    #[test]
    fn dual_stack_origin_cannot_be_revisited_via_ipv4() -> Result<(), ReferralError> {
        let mapped = Ipv4Addr::new(1, 1, 1, 1).to_ipv6_mapped();
        let mut chain =
            ReferralGuard::new("origin.example.net", mapped.into(), &["example.org"], 1)?;
        assert_eq!(
            chain.prepare(URI)?.pin(&[PUBLIC]).err(),
            Some(ReferralError::Cycle)
        );
        Ok(())
    }

    #[test]
    fn failed_and_abandoned_lookups_consume_hops() -> Result<(), ReferralError> {
        let mut chain = guard(3)?;
        chain.prepare(URI)?.pin(&[PUBLIC])?;
        assert!(chain
            .prepare("ldaps://second.example.org")?
            .pin(&[])
            .is_err());
        let _ = chain.prepare("ldaps://third.example.org")?;
        assert_eq!(
            chain.prepare("ldaps://fourth.example.org").err(),
            Some(ReferralError::HopLimit)
        );
        Ok(())
    }
}
