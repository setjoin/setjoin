//! Admission for LDAPResult referrals and SearchResultReference continuations.
//! Disable library chasing and share one guard across every URL in the original
//! query, including siblings, pages and retries. Drop it on rebind or revocation.
//! This profile accepts ASCII DNS names and ASCII search components only,
//! including after percent decoding. Internationalized labels are refused.
//! Never pass the URL to a client. Independently authorize the search against
//! the original query and use only the pinned anonymous LDAPS transport.
#![forbid(unsafe_code)]

use crate::referral_ssrf_guard::{
    PendingReferral, ReferralError, ReferralGuard, MAX_HOPS, MAX_SUFFIXES, MAX_URI_BYTES,
};
use crate::search_timeout_guard::SearchPrincipal;
use setjoin_authz::ssrf::valid_url;
use std::net::IpAddr;

pub const MAX_REFERRALS_PER_QUERY: usize = 32;
pub const MAX_ALLOWED_HOSTS: usize = MAX_SUFFIXES;

/// Describe the requested connection without passing any credential material.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum BindIntent {
    Anonymous,
    ForwardCredentials,
}

/// Internal categories only. Send a generic refusal on the wire.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ChaseError {
    Disabled,
    InvalidScope,
    InvalidPolicy,
    ReferralLimit,
    CredentialsDenied,
    Transport(ReferralError),
}

/// Default construction denies every referral before parsing or DNS.
#[derive(Default)]
pub struct ReferralChaseBlockGuard<'a> {
    query: Option<Query<'a>>,
}

struct Query<'a> {
    principal: SearchPrincipal,
    allowed_hosts: &'a [&'a str],
    remaining: usize,
    transport: ReferralGuard,
}

impl<'a> ReferralChaseBlockGuard<'a> {
    /// Explicit opt-in for a live authenticated query. Supply its connected
    /// origin and the tenant's exact trusted DNS names from server policy.
    /// No wildcard, suffix delegation or plaintext transport is supported.
    pub fn anonymous_ldaps(
        principal: SearchPrincipal,
        origin_host: &str,
        origin_peer: IpAddr,
        allowed_hosts: &'a [&'a str],
        max_hops: usize,
        max_referrals: usize,
    ) -> Result<Self, ChaseError> {
        if principal.tenant_id <= 0 || principal.user_id <= 0 {
            return Err(ChaseError::InvalidScope);
        }
        if !(1..=MAX_HOPS).contains(&max_hops)
            || !(1..=MAX_REFERRALS_PER_QUERY).contains(&max_referrals)
            || !(1..=MAX_ALLOWED_HOSTS).contains(&allowed_hosts.len())
            || !public_name(origin_host)
            || !allowed_hosts.iter().all(|host| public_name(host))
        {
            return Err(ChaseError::InvalidPolicy);
        }
        let transport = ReferralGuard::new(origin_host, origin_peer, allowed_hosts, max_hops)
            .map_err(|_| ChaseError::InvalidPolicy)?;
        Ok(Self {
            query: Some(Query {
                principal,
                allowed_hosts,
                remaining: max_referrals,
                transport,
            }),
        })
    }

    /// Supply the current authenticated principal and the destination tenant
    /// from trusted directory configuration. Count every in-scope URL, even
    /// malformed or denied ones. Stop processing the query on budget exhaustion.
    ///
    /// Resolve only the returned name. Pass all A/AAAA answers to
    /// [PendingReferral::pin] and connect once to the pinned socket with
    /// verified implicit TLS, no inherited Bind, SASL or client certificate.
    pub fn prepare(
        &mut self,
        principal: SearchPrincipal,
        target_tenant_id: i64,
        intent: BindIntent,
        uri: &str,
    ) -> Result<PendingReferral<'_>, ChaseError> {
        let query = self.query.as_mut().ok_or(ChaseError::Disabled)?;
        if principal.tenant_id != query.principal.tenant_id
            || principal.user_id != query.principal.user_id
            || target_tenant_id != query.principal.tenant_id
        {
            return Err(ChaseError::InvalidScope);
        }
        query.remaining = query
            .remaining
            .checked_sub(1)
            .ok_or(ChaseError::ReferralLimit)?;
        if intent != BindIntent::Anonymous {
            return Err(ChaseError::CredentialsDenied);
        }
        if uri.len() > MAX_URI_BYTES || !safe_escapes(uri) {
            return Err(ChaseError::Transport(ReferralError::InvalidUri));
        }

        // Only short-circuit valid ASCII-graphic ldaps:// (case-insensitive)
        // subdomain hits that would otherwise pass suffix matching in
        // ReferralGuard::prepare and burn a hop, preserving InvalidUri on
        // malformed URIs.
        if uri.bytes().all(|b| b.is_ascii_graphic()) {
            if let Some((scheme, rest)) = uri.split_once("://") {
                if scheme.eq_ignore_ascii_case("ldaps") {
                    let (authority, _) = rest.split_once('/').unwrap_or((rest, ""));
                    let host = authority.strip_suffix(":636").unwrap_or(authority);
                    let exact = query
                        .allowed_hosts
                        .iter()
                        .any(|allowed| allowed.eq_ignore_ascii_case(host));
                    let subdomain = !exact
                        && host
                            .bytes()
                            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'.')
                        && query.allowed_hosts.iter().any(|allowed| {
                            host.len() > allowed.len()
                                && host.as_bytes().get(host.len() - allowed.len() - 1)
                                    == Some(&b'.')
                                && host
                                    .get(host.len() - allowed.len()..)
                                    .is_some_and(|tail| tail.eq_ignore_ascii_case(allowed))
                        });
                    if subdomain {
                        return Err(ChaseError::Transport(ReferralError::HostDenied));
                    }
                }
            }
        }

        // The transport reserves a hop before DNS, even for an abandoned
        // lookup. Narrow its suffix match to the exact parsed TLS identity.
        let pending = query
            .transport
            .prepare(uri)
            .map_err(ChaseError::Transport)?;
        if !query
            .allowed_hosts
            .iter()
            .any(|host| host.eq_ignore_ascii_case(pending.dns_name()))
        {
            return Err(ChaseError::Transport(ReferralError::HostDenied));
        }
        Ok(pending)
    }
}

// ReferralGuard checks DNS label syntax and excludes literals. Use the shared
// URL host parser on a bounded synthetic authority for every policy name.
// The synthetic URL is never used for transport or included in diagnostics.
fn public_name(name: &str) -> bool {
    const PREFIX: &str = "https://";
    if name.len() > 253 || !name.is_ascii() {
        return false;
    }
    let mut url = String::new();
    if url.try_reserve_exact(PREFIX.len() + 253).is_err() {
        return false;
    }
    url.push_str(PREFIX);
    url.push_str(name);
    url.make_ascii_lowercase();
    let Some(host) = url.strip_prefix(PREFIX) else {
        return false;
    };
    let Some((_, tld)) = host.rsplit_once('.') else {
        return false;
    };
    !matches!(
        tld,
        "alt"
            | "arpa"
            | "corp"
            | "example"
            | "home"
            | "internal"
            | "intranet"
            | "invalid"
            | "lan"
            | "local"
            | "localdomain"
            | "onion"
            | "private"
            | "test"
    ) && host.split('.').all(|label| {
        !label.starts_with("xn--")
            && !matches!(
                label,
                "localhost"
                    | "localhost4"
                    | "localhost6"
                    | "loopback"
                    | "ip6-localhost"
                    | "ip6-loopback"
                    | "metadata"
                    | "instance-data"
            )
    }) && valid_url(&url)
}

// The transport accepts only raw graphic ASCII. Apply the same conservative
// profile to escapes, allowing encoded spaces in DNs but no control, Unicode
// invisible, nested escape or hidden URL delimiter.
fn safe_escapes(uri: &str) -> bool {
    uri.split('%').skip(1).all(|tail| {
        tail.get(..2)
            .filter(|pair| pair.bytes().all(|b| b.is_ascii_hexdigit()))
            .and_then(|pair| u8::from_str_radix(pair, 16).ok())
            .is_some_and(|b| {
                matches!(b, b' '..=b'~') && !matches!(b, b'%' | b'/' | b'\\' | b'#' | b'?')
            })
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::referral_ssrf_guard::MAX_DNS_ANSWERS;
    use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};
    use BindIntent::{Anonymous, ForwardCredentials};
    use ChaseError::*;

    const ACTOR: SearchPrincipal = SearchPrincipal {
        tenant_id: 7,
        user_id: 12,
    };
    const ORIGIN: &str = "root.example.org";
    const PEER: IpAddr = IpAddr::V4(Ipv4Addr::new(9, 9, 9, 9));
    const PUBLIC: IpAddr = IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1));
    const HOSTS: &[&str] = &["DC.example.org", "second.example.org"];
    const URI: &str = "ldaps://dc.example.org";
    const SECOND: &str = "ldaps://second.example.org";

    fn query(
        hops: usize,
        referrals: usize,
    ) -> Result<ReferralChaseBlockGuard<'static>, ChaseError> {
        ReferralChaseBlockGuard::anonymous_ldaps(ACTOR, ORIGIN, PEER, HOSTS, hops, referrals)
    }

    #[test]
    fn default_does_not_parse_or_resolve() {
        let mut guard = ReferralChaseBlockGuard::default();
        for uri in [URI, "", "ldap://dc.example.org"] {
            assert_eq!(
                guard.prepare(ACTOR, 7, Anonymous, uri).err(),
                Some(Disabled)
            );
        }
    }

    #[test]
    fn limits_are_inclusive_and_never_clamped() {
        assert!(query(MAX_HOPS, MAX_REFERRALS_PER_QUERY).is_ok());
        for hops in [0, MAX_HOPS + 1, usize::MAX] {
            assert_eq!(query(hops, 1).err(), Some(InvalidPolicy));
        }
        for referrals in [0, MAX_REFERRALS_PER_QUERY + 1, usize::MAX] {
            assert_eq!(query(1, referrals).err(), Some(InvalidPolicy));
        }
        for hosts in [&[][..], &["dc.example.org"; MAX_ALLOWED_HOSTS + 1][..]] {
            assert_eq!(
                ReferralChaseBlockGuard::anonymous_ldaps(ACTOR, ORIGIN, PEER, hosts, 1, 1).err(),
                Some(InvalidPolicy)
            );
        }
    }

    #[test]
    fn binding_and_target_must_match_before_charging_the_query() -> Result<(), ChaseError> {
        let mut guard = query(1, 1)?;
        for (tenant_id, user_id) in [(0, 12), (7, -1), (8, 12), (7, 13)] {
            let other = SearchPrincipal { tenant_id, user_id };
            if tenant_id <= 0 || user_id <= 0 {
                assert_eq!(
                    ReferralChaseBlockGuard::anonymous_ldaps(other, ORIGIN, PEER, HOSTS, 1, 1)
                        .err(),
                    Some(InvalidScope)
                );
            }
            assert_eq!(
                guard.prepare(other, 7, Anonymous, URI).err(),
                Some(InvalidScope)
            );
        }
        for intent in [ForwardCredentials, Anonymous] {
            assert_eq!(
                guard.prepare(ACTOR, 8, intent, URI).err(),
                Some(InvalidScope)
            );
        }
        assert!(guard.prepare(ACTOR, 7, Anonymous, URI).is_ok());
        Ok(())
    }

    #[test]
    fn credentials_and_downgrades_are_never_forwarded() -> Result<(), ChaseError> {
        let mut guard = query(1, 8)?;
        for uri in [URI, "ldaps://root.example.org"] {
            assert_eq!(
                guard.prepare(ACTOR, 7, ForwardCredentials, uri).err(),
                Some(CredentialsDenied)
            );
        }
        for scheme in ["ldap", "LdAp", "ldapi", "https"] {
            let uri = format!("{scheme}://dc.example.org:636");
            assert_eq!(
                guard.prepare(ACTOR, 7, Anonymous, &uri).err(),
                Some(Transport(ReferralError::LdapsRequired))
            );
        }
        assert!(guard.prepare(ACTOR, 7, Anonymous, URI).is_ok());
        Ok(())
    }

    #[test]
    fn unsafe_targets_cannot_be_enrolled_even_explicitly() {
        for name in [
            "localhost",
            "a.LOCALHOST",
            "localhost.example.org",
            "loopback.example.org",
            "dc.local",
            "dc.lan",
            "dc.internal",
            "dc.home.arpa",
            "metadata.google.internal",
            "MeTaDaTa.example.org",
            "instance-data.example.org",
            "dc.xn--a.org",
            "dc..org",
            "*.example.org",
            "127.0.0.1",
            "169.254.169.254",
            "1.1.1.1",
            "0x7f000001",
            "0177.1",
            "2130706433",
            "[::1]",
            "[2606:4700:4700::1111]",
            "dc.example.org.",
            "dc.example.org:636",
            "a\u{3164}.example.org",
        ] {
            assert_eq!(
                ReferralChaseBlockGuard::anonymous_ldaps(ACTOR, ORIGIN, PEER, &[name], 1, 1).err(),
                Some(InvalidPolicy)
            );
        }
    }

    #[test]
    fn exact_authority_and_search_framing_are_required() -> Result<(), ChaseError> {
        let mut guard = query(MAX_HOPS, MAX_REFERRALS_PER_QUERY)?;
        for uri in [
            "ldaps://sub.dc.example.org",
            "ldaps://dc.example.org.evil.org",
            "ldaps://dc.example.org:389",
            "ldaps://dc.example.org:0636",
            "ldaps://dc.example.org:8443",
            "ldaps://dc.example.org:",
            "ldaps://127.0.0.1",
            "ldaps://[::1]",
            "ldaps://1.1.1.1",
            "ldaps://dc%2eexample.org",
            "ldaps://@dc.example.org",
            "ldaps://user@dc.example.org",
            "ldaps://dc.example.org\\@other.example.org",
            "ldaps://dc.example.org/????bindname=cn%3Dx",
            "ldaps://dc.example.org/#frag",
            "ldaps://dc.example.org//other.example.org",
        ] {
            assert!(guard.prepare(ACTOR, 7, Anonymous, uri).is_err());
        }
        let pending = guard.prepare(
            ACTOR,
            7,
            Anonymous,
            "LDAPS://Dc.Example.Org:636/ou=North%20West,dc=org?cn?sub?(cn=*)",
        )?;
        assert!(pending.dns_name() == "dc.example.org");
        let plan = pending.pin(&[PUBLIC]).map_err(Transport)?;
        assert!(plan.tls_name() == "dc.example.org");
        assert_eq!(plan.connect_to(), SocketAddr::new(PUBLIC, 636));
        Ok(())
    }

    #[test]
    fn rejects_raw_and_escaped_controls_fillers_and_selectors() -> Result<(), ChaseError> {
        let mut guard = query(1, MAX_REFERRALS_PER_QUERY)?;
        for ch in [
            '\0',
            '\n',
            '\u{85}',
            '\u{202e}',
            '\u{200b}',
            '\u{034f}',
            '\u{115f}',
            '\u{1160}',
            '\u{3164}',
            '\u{ffa0}',
            '\u{fe00}',
            '\u{fe0f}',
            '\u{e0100}',
            '\u{e0fff}',
        ] {
            use std::fmt::Write;
            let mut encoded = String::new();
            for byte in ch.to_string().bytes() {
                assert!(write!(encoded, "%{byte:02X}").is_ok());
            }
            for value in [ch.to_string(), encoded] {
                let uri = format!("{URI}/cn={value}");
                assert_eq!(
                    guard.prepare(ACTOR, 7, Anonymous, &uri).err(),
                    Some(Transport(ReferralError::InvalidUri))
                );
            }
        }
        Ok(())
    }

    #[test]
    fn bounded_urls_and_diagnostics_do_not_echo_directory_data() -> Result<(), ChaseError> {
        let mut guard = query(1, 8)?;
        for escape in ["%", "%0", "%zz", "%250a", "%3f", "%5c"] {
            let uri = format!("{URI}/cn=Sensitive{escape}");
            let denial = guard.prepare(ACTOR, 7, Anonymous, &uri).err();
            assert_eq!(format!("{denial:?}"), "Some(Transport(InvalidUri))");
        }
        let mut exact = format!("{URI}/cn=");
        exact.push_str(&"a".repeat(MAX_URI_BYTES - exact.len()));
        assert!(guard
            .prepare(ACTOR, 7, Anonymous, &format!("{exact}a"))
            .is_err());
        assert!(guard.prepare(ACTOR, 7, Anonymous, &exact).is_ok());
        Ok(())
    }

    #[test]
    fn mixed_private_or_oversized_dns_sets_fail_closed() -> Result<(), ChaseError> {
        let mut guard = query(MAX_HOPS, MAX_REFERRALS_PER_QUERY)?;
        for address in [
            IpAddr::V4(Ipv4Addr::LOCALHOST),
            IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)),
            IpAddr::V4(Ipv4Addr::new(169, 254, 169, 254)),
            IpAddr::V6(Ipv6Addr::LOCALHOST),
            IpAddr::V6(Ipv4Addr::LOCALHOST.to_ipv6_mapped()),
        ] {
            assert_eq!(
                guard
                    .prepare(ACTOR, 7, Anonymous, URI)?
                    .pin(&[PUBLIC, address])
                    .err(),
                Some(ReferralError::UnsafeDns)
            );
        }
        assert_eq!(
            guard
                .prepare(ACTOR, 7, Anonymous, URI)?
                .pin(&[PUBLIC; MAX_DNS_ANSWERS + 1])
                .err(),
            Some(ReferralError::UnsafeDns)
        );
        Ok(())
    }

    #[test]
    fn siblings_and_failed_lookups_share_the_hop_budget() -> Result<(), ChaseError> {
        let mut guard = query(3, 6)?;
        assert_eq!(
            guard.prepare(ACTOR, 7, Anonymous, URI)?.pin(&[PEER]).err(),
            Some(ReferralError::Cycle)
        );
        let _ = guard.prepare(ACTOR, 7, Anonymous, SECOND)?;
        guard
            .prepare(ACTOR, 7, Anonymous, URI)?
            .pin(&[PUBLIC])
            .map_err(Transport)?;
        for _ in 0..2 {
            assert_eq!(
                guard.prepare(ACTOR, 7, Anonymous, SECOND).err(),
                Some(Transport(ReferralError::HopLimit))
            );
        }
        Ok(())
    }

    #[test]
    fn malformed_and_successful_references_share_one_query_cap() -> Result<(), ChaseError> {
        let mut guard = query(MAX_HOPS, 3)?;
        assert!(guard.prepare(ACTOR, 7, Anonymous, "").is_err());
        assert!(guard.prepare(ACTOR, 7, ForwardCredentials, URI).is_err());
        guard
            .prepare(ACTOR, 7, Anonymous, URI)?
            .pin(&[PUBLIC])
            .map_err(Transport)?;
        for _ in 0..2 {
            assert_eq!(
                guard.prepare(ACTOR, 7, Anonymous, SECOND).err(),
                Some(ReferralLimit)
            );
        }
        Ok(())
    }

    #[test]
    fn denied_subdomain_does_not_burn_hop_and_preserves_invalid_uri() -> Result<(), ChaseError> {
        let mut guard = query(1, 4)?;
        for sub in [
            "ldaps://sub.dc.example.org",
            "Ldaps://sub.dc.example.org",
        ] {
            assert_eq!(
                guard.prepare(ACTOR, 7, Anonymous, sub).err(),
                Some(Transport(ReferralError::HostDenied))
            );
        }
        assert!(guard.prepare(ACTOR, 7, Anonymous, URI).is_ok());

        for bad in ["ldaps://127.0.0.1", "ldaps://dc.example.org\0"] {
            let mut g = query(1, 4)?;
            assert_eq!(
                g.prepare(ACTOR, 7, Anonymous, bad).err(),
                Some(Transport(ReferralError::InvalidUri))
            );
        }
        Ok(())
    }
}
