//! In-memory admission for one trusted tenant and HTTPS issuer. Keep one guard
//! across refreshes and replay durable revocations before use after restart.
//! Resolve the configured host once per request without search domains. Connect
//! only to the returned socket, verify TLS for that host and disable redirects
//! and proxies. Bound and strictly decode documents at the transport boundary.
//! This guard neither fetches documents nor verifies JWT signatures or claims.
#![forbid(unsafe_code)]

use hickory_resolver::proto::rr::rdata::caa::read_iodef;
use std::net::{IpAddr, SocketAddr};

pub const MAX_KEYS: usize = 32;
pub const MAX_OVERLAP_SECS: i64 = 3600;
const MAX_REVOKED: usize = 256;
const MAX_KID_BYTES: usize = 128;
const MAX_DNS_ANSWERS: usize = 32;
const MAX_URI_BYTES: usize = 2048;
const ALGORITHMS: [&str; 3] = ["RS256", "PS256", "ES256"];

/// No input values, parser errors or resolver diagnostics cross this boundary.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Rejection {
    InvalidPolicy,
    WrongBinding,
    UnsafeEndpoint,
    UnsafeDns,
    InvalidTime,
    InvalidKeySet,
    InvalidKid,
    DisallowedAlgorithm,
    KeyMismatch,
    Revoked,
    Capacity,
}

fn ct_eq_32(a: &[u8; 32], b: &[u8; 32]) -> bool {
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b) {
        diff |= x ^ y;
    }
    diff == 0
}

const ZERO_THUMBPRINT: [u8; 32] = [0u8; 32];

#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Binding<'a> {
    /// From authenticated tenant context.
    pub tenant_id: u64,
    /// Raw configured, discovered or token issuer, depending on the operation.
    pub issuer: &'a str,
}

/// Metadata for a validated public signing key. The caller checks key usage,
/// strength and curve (P-256 for ES256) and computes the RFC 7638 SHA-256
/// thumbprint from the actual key, never from a supplied identifier.
#[derive(Clone, Copy)]
pub struct SigningKey<'a> {
    pub kid: &'a str,
    pub alg: &'a str,
    pub kty: &'a str,
    pub thumbprint: [u8; 32],
}

pub struct JwksTarget<'a> {
    binding: Binding<'a>,
    socket: SocketAddr,
}

impl JwksTarget<'_> {
    pub fn connect_to(&self) -> SocketAddr {
        self.socket
    }
}

// NUL is excluded, so zero padding is unambiguous. Recording a revocation
// cannot require allocating storage for a string.
#[derive(Clone, Copy, PartialEq, Eq)]
struct Kid([u8; MAX_KID_BYTES]);

impl Kid {
    fn parse(raw: &str) -> Result<Self, Rejection> {
        if !(1..=MAX_KID_BYTES).contains(&raw.len()) || !raw.bytes().all(|b| b.is_ascii_graphic()) {
            return Err(Rejection::InvalidKid);
        }
        let mut bytes = [0; MAX_KID_BYTES];
        bytes
            .get_mut(..raw.len())
            .ok_or(Rejection::InvalidKid)?
            .copy_from_slice(raw.as_bytes());
        Ok(Self(bytes))
    }
}

#[derive(Clone, Copy)]
struct Pin {
    kid: Kid,
    alg: &'static str,
    thumbprint: [u8; 32],
    retired_until: Option<i64>,
}

pub struct OidcDiscoveryPinGuard<'a> {
    binding: Binding<'a>,
    allowed: &'a [&'a str],
    overlap_secs: i64,
    pins: Vec<Pin>,
    revoked: Vec<Kid>,
    sealed: bool,
    last_now: i64,
}

impl<'a> OidcDiscoveryPinGuard<'a> {
    /// Only canonical, lower-case HTTPS origins on the default port are
    /// supported. A zero overlap retires removed keys immediately.
    pub fn new(
        binding: Binding<'a>,
        allowed: &'a [&'a str],
        overlap_secs: i64,
    ) -> Result<Self, Rejection> {
        if binding.tenant_id == 0
            || !(0..=MAX_OVERLAP_SECS).contains(&overlap_secs)
            || !(1..=ALGORITHMS.len()).contains(&allowed.len())
            || allowed.iter().any(|alg| !ALGORITHMS.contains(alg))
            || allowed
                .iter()
                .enumerate()
                .any(|(i, alg)| allowed.iter().take(i).any(|prev| prev == alg))
        {
            return Err(Rejection::InvalidPolicy);
        }
        validate_origin(binding.issuer)?;
        let mut revoked = Vec::new();
        revoked
            .try_reserve_exact(MAX_REVOKED)
            .map_err(|_| Rejection::Capacity)?;
        Ok(Self {
            binding,
            allowed,
            overlap_secs,
            pins: Vec::new(),
            revoked,
            sealed: false,
            last_now: 0,
        })
    }

    fn require_binding(&self, binding: Binding<'_>) -> Result<(), Rejection> {
        if self.binding != binding {
            return Err(Rejection::WrongBinding);
        }
        if self.sealed {
            return Err(Rejection::Revoked);
        }
        Ok(())
    }

    /// Fetch only the configured origin's /.well-known/openid-configuration.
    pub fn pin_discovery(
        &self,
        configured: Binding<'_>,
        answers: &[IpAddr],
    ) -> Result<SocketAddr, Rejection> {
        self.require_binding(configured)?;
        public_socket(answers)
    }

    /// Require the exact discovery issuer before accepting its JWKS location.
    /// The raw suffix must be an absolute path of unreserved segments. This
    /// excludes alternate authorities, escaped separators and dot traversal.
    pub fn pin_jwks(
        &self,
        discovered: Binding<'_>,
        jwks_uri: &str,
        answers: &[IpAddr],
    ) -> Result<JwksTarget<'a>, Rejection> {
        self.require_binding(discovered)?;
        if jwks_uri.len() > MAX_URI_BYTES {
            return Err(Rejection::UnsafeEndpoint);
        }
        let path = jwks_uri
            .strip_prefix(self.binding.issuer)
            .and_then(|rest| rest.strip_prefix('/'))
            .ok_or(Rejection::UnsafeEndpoint)?;
        if path.split('/').any(|part| {
            matches!(part, "" | "." | "..")
                || !part
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"-._~".contains(&b))
        }) {
            return Err(Rejection::UnsafeEndpoint);
        }
        Ok(JwksTarget {
            binding: self.binding,
            socket: public_socket(answers)?,
        })
    }

    /// Submit authenticated revocations independently, before processing any
    /// accompanying refresh. Even unseen kids latch. Exhaustion permanently
    /// denies this binding rather than evicting any revocation.
    pub fn revoke(&mut self, binding: Binding<'_>, kid: &str) -> Result<(), Rejection> {
        self.require_binding(binding)?;
        let kid = Kid::parse(kid)?;
        if self.revoked.contains(&kid) {
            return Ok(());
        }
        if self.revoked.len() >= MAX_REVOKED {
            self.sealed = true;
            return Err(Rejection::Capacity);
        }
        self.revoked.push(kid);
        Ok(())
    }

    fn live_kid(&self, raw: &str) -> Result<Kid, Rejection> {
        let kid = Kid::parse(raw)?;
        if self.revoked.contains(&kid) {
            return Err(Rejection::Revoked);
        }
        Ok(kid)
    }

    /// Atomically install a fresh, complete response from the pinned target.
    /// Serialize fetches and enforce cache freshness in the caller. A stale
    /// response cannot promote a retained retiring pin back to current.
    /// At most MAX_KEYS current and MAX_KEYS retiring pins can coexist.
    pub fn refresh(
        &mut self,
        target: &JwksTarget<'_>,
        keys: &[SigningKey<'_>],
        now: i64,
    ) -> Result<(), Rejection> {
        self.require_binding(target.binding)?;
        if !(1..=MAX_KEYS).contains(&keys.len()) {
            return Err(Rejection::InvalidKeySet);
        }
        // Check the entire bounded batch for terminal evidence before
        // reporting unrelated malformed metadata or a bad clock.
        if keys
            .iter()
            .filter_map(|key| Kid::parse(key.kid).ok())
            .any(|kid| self.revoked.contains(&kid))
        {
            return Err(Rejection::Revoked);
        }
        if now < 0 || now < self.last_now {
            return Err(Rejection::InvalidTime);
        }
        let until = now
            .checked_add(self.overlap_secs)
            .ok_or(Rejection::InvalidTime)?;
        let mut next = Vec::<Pin>::new();
        let capacity = keys
            .len()
            .checked_add(MAX_KEYS)
            .ok_or(Rejection::Capacity)?;
        next.try_reserve_exact(capacity)
            .map_err(|_| Rejection::Capacity)?;
        for key in keys {
            let kid = Kid::parse(key.kid)?;
            if next.iter().any(|pin| pin.kid == kid) {
                return Err(Rejection::InvalidKeySet);
            }
            let alg = ALGORITHMS
                .into_iter()
                .find(|&a| a == key.alg && self.allowed.contains(&a))
                .ok_or(Rejection::DisallowedAlgorithm)?;
            if !matches!((alg, key.kty), ("RS256" | "PS256", "RSA") | ("ES256", "EC")) {
                return Err(Rejection::DisallowedAlgorithm);
            }
            if ct_eq_32(&key.thumbprint, &ZERO_THUMBPRINT) {
                return Err(Rejection::InvalidKeySet);
            }
            next.push(Pin {
                kid,
                alg,
                thumbprint: key.thumbprint,
                retired_until: None,
            });
        }
        for mut old in self.pins.iter().copied() {
            if self.revoked.contains(&old.kid) {
                continue;
            }
            if let Some(current) = next.iter().find(|pin| pin.kid == old.kid) {
                if old.retired_until.is_some()
                    || current.alg != old.alg
                    || !ct_eq_32(&current.thumbprint, &old.thumbprint)
                {
                    return Err(Rejection::KeyMismatch);
                }
                continue;
            }
            // Repeated refreshes must never extend an existing retirement.
            if *old.retired_until.get_or_insert(until) > now {
                if next.len() >= capacity {
                    return Err(Rejection::Capacity);
                }
                next.push(old);
            }
        }
        self.pins = next;
        self.last_now = now;
        Ok(())
    }

    /// Check the token's exact issuer, kid and alg against the key the
    /// verifier will actually use. Success alone never authenticates a token.
    pub fn check(
        &mut self,
        token: Binding<'_>,
        kid: &str,
        alg: &str,
        thumbprint: &[u8; 32],
        now: i64,
    ) -> Result<(), Rejection> {
        self.require_binding(token)?;
        let kid = self.live_kid(kid)?;
        if now < 0 || now < self.last_now {
            return Err(Rejection::InvalidTime);
        }
        if !self.allowed.contains(&alg) {
            return Err(Rejection::DisallowedAlgorithm);
        }
        self.last_now = now;
        let pin = self
            .pins
            .iter()
            .find(|pin| pin.kid == kid)
            .ok_or(Rejection::KeyMismatch)?;
        if pin.alg != alg
            || ct_eq_32(thumbprint, &ZERO_THUMBPRINT)
            || !ct_eq_32(&pin.thumbprint, thumbprint)
            || pin.retired_until.is_some_and(|end| now >= end)
        {
            return Err(Rejection::KeyMismatch);
        }
        Ok(())
    }
}

fn validate_origin(raw: &str) -> Result<(), Rejection> {
    let host = raw
        .strip_prefix("https://")
        .ok_or(Rejection::UnsafeEndpoint)?;
    if host.len() > 253
        || !host.contains('.')
        || host.split('.').any(|part| {
            !(1..=63).contains(&part.len())
                || part.starts_with('-')
                || part.ends_with('-')
                || !part
                    .bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        })
        || host.ends_with(".localhost")
        || host.ends_with(".local")
        || host.ends_with(".internal")
    {
        return Err(Rejection::UnsafeEndpoint);
    }
    // url is dev-only here. Hickory's public URI reader calls Url::parse,
    // using the same special-host parser as url::Host::parse for HTTPS.
    // Domain equality also rejects numeric and hexadecimal IPv4 spellings.
    let parsed = read_iodef(raw.as_bytes()).map_err(|_| Rejection::UnsafeEndpoint)?;
    if parsed.domain() != Some(host) {
        return Err(Rejection::UnsafeEndpoint);
    }
    Ok(())
}

fn public_socket(answers: &[IpAddr]) -> Result<SocketAddr, Rejection> {
    let &first = answers.first().ok_or(Rejection::UnsafeDns)?;
    if answers.len() > MAX_DNS_ANSWERS || !answers.iter().copied().all(public_address) {
        return Err(Rejection::UnsafeDns);
    }
    Ok(SocketAddr::new(first, 443))
}

// Require native public unicast. Exclude special-use, transition, documentation,
// benchmarking and cloud platform destinations even in mixed DNS responses.
fn public_address(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(ip) => {
            !ip.is_private()
                && !ip.is_link_local()
                && !ip.is_documentation()
                && !matches!(
                    ip.octets(),
                    [0 | 127 | 224..=255, ..]
                        | [100, 64..=127, ..]
                        | [168, 63, 129, 16]
                        | [192, 0, 0, _]
                        | [192, 31, 196, _]
                        | [192, 52, 193, _]
                        | [192, 88, 99, _]
                        | [192, 175, 48, _]
                        | [198, 18 | 19, ..]
                )
        }
        IpAddr::V6(ip) => {
            let [first, second, third, ..] = ip.segments();
            (0x2000..=0x3fff).contains(&first)
                && !matches!(
                    (first, second, third),
                    (0x2001, 0..=0x1ff | 0xdb8, _)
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

    const IDP: Binding<'static> = Binding {
        tenant_id: 7,
        issuer: "https://id.example.org",
    };
    const OTHER: Binding<'static> = Binding {
        tenant_id: 8,
        ..IDP
    };
    const URI: &str = "https://id.example.org/.well-known/jwks.json";
    const PUBLIC: IpAddr = IpAddr::V4(Ipv4Addr::new(9, 9, 9, 9));
    const OLD: SigningKey<'static> = SigningKey {
        kid: "old",
        alg: "RS256",
        kty: "RSA",
        thumbprint: [1; 32],
    };
    const NEW: SigningKey<'static> = SigningKey {
        kid: "new",
        alg: "ES256",
        kty: "EC",
        thumbprint: [2; 32],
    };

    fn fixture() -> Result<(OidcDiscoveryPinGuard<'static>, JwksTarget<'static>), Rejection> {
        let guard = OidcDiscoveryPinGuard::new(IDP, &["RS256", "ES256"], 10)?;
        let target = guard.pin_jwks(IDP, URI, &[PUBLIC])?;
        Ok((guard, target))
    }

    #[test]
    fn requires_raw_canonical_origin_and_exact_issuer() -> Result<(), Rejection> {
        for raw in [
            "http://id.example.org",
            "HTTPS://id.example.org",
            " https://id.example.org",
            "https://id.Example.org",
            "https://id.example.org/",
            "https://id.example.org:443",
            "https://id.example.org:8443",
            "https://id.example.org.",
            "https://id.example.org/a",
            "https://id.example.org?",
            "https://id.example.org#part",
            "https://@id.example.org",
            "https://id.example.org\\other",
            "https://id.exa\tmple.org",
            "https://id..org",
            "https://id.%65xample.org",
            "https://xn--a.org",
            "https://-id.org",
            "https://localhost",
            "https://id.localhost",
            "https://id.internal",
            "https://[::1]",
            "https://9.9.9.9",
            "https://0177.1",
            "https://0x7f.0x1",
            "https://2130706433",
            "https://id.example.org\u{3164}",
        ] {
            assert_eq!(validate_origin(raw), Err(Rejection::UnsafeEndpoint));
        }
        for host in [
            "id.example.org",
            "xn--bcher-kva.example",
            "127.1",
            "0x7f.1",
            "xn--a.org",
        ] {
            let canonical =
                matches!(url::Host::parse(host), Ok(url::Host::Domain(name)) if name == host);
            assert_eq!(
                validate_origin(&format!("https://{host}")).is_ok(),
                canonical
            );
        }
        let (mut guard, target) = fixture()?;
        guard.refresh(&target, &[OLD], 0)?;
        for issuer in [
            "https://id.example.org/",
            "https://other.example.org",
            "https://ID.example.org",
        ] {
            let wrong = Binding { issuer, ..IDP };
            assert!(matches!(
                guard.pin_jwks(wrong, URI, &[PUBLIC]),
                Err(Rejection::WrongBinding)
            ));
            assert_eq!(
                guard.check(wrong, OLD.kid, OLD.alg, &OLD.thumbprint, 0),
                Err(Rejection::WrongBinding)
            );
        }
        Ok(())
    }

    #[test]
    fn jwks_requires_same_origin_and_plain_path() -> Result<(), Rejection> {
        let (guard, target) = fixture()?;
        assert_eq!(target.connect_to(), SocketAddr::new(PUBLIC, 443));
        for uri in [
            "https://id.example.org.evil.org/keys",
            "https://id.example.org@other.org/keys",
            "https://id.example.org:443/keys",
            "https://id.example.org//other.org/keys",
            "https://id.example.org/../keys",
            "https://id.example.org/%2e%2e/keys",
            "https://id.example.org/keys?x",
            "https://id.example.org/keys#x",
            "https://id.example.org/keys\\x",
            "https://id.example.org/\u{e0100}",
            "http://id.example.org/keys",
            "https://[::1]/keys",
            "/keys",
            URI.trim_end_matches("jwks.json"),
        ] {
            assert!(matches!(
                guard.pin_jwks(IDP, uri, &[PUBLIC]),
                Err(Rejection::UnsafeEndpoint)
            ));
        }
        let too_long = format!("{URI}{}", "a".repeat(MAX_URI_BYTES));
        assert!(guard.pin_jwks(IDP, &too_long, &[PUBLIC]).is_err());
        Ok(())
    }

    #[test]
    fn both_fetches_reject_empty_mixed_or_oversized_dns() -> Result<(), Rejection> {
        let (guard, _) = fixture()?;
        for unsafe_ip in [
            IpAddr::V4(Ipv4Addr::LOCALHOST),
            IpAddr::V6(Ipv6Addr::LOCALHOST),
            IpAddr::V4(Ipv4Addr::new(169, 254, 169, 254)),
            IpAddr::V4(Ipv4Addr::new(100, 64, 0, 1)),
            IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)),
            IpAddr::V6(Ipv4Addr::LOCALHOST.to_ipv6_mapped()),
            IpAddr::V6(Ipv6Addr::new(0xfc00, 0, 0, 0, 0, 0, 0, 1)),
        ] {
            let mixed = [PUBLIC, unsafe_ip];
            assert_eq!(guard.pin_discovery(IDP, &mixed), Err(Rejection::UnsafeDns));
            assert!(matches!(
                guard.pin_jwks(IDP, URI, &mixed),
                Err(Rejection::UnsafeDns)
            ));
        }
        assert_eq!(guard.pin_discovery(IDP, &[]), Err(Rejection::UnsafeDns));
        assert_eq!(
            guard.pin_discovery(IDP, &[PUBLIC; MAX_DNS_ANSWERS + 1]),
            Err(Rejection::UnsafeDns)
        );
        assert_eq!(
            guard.pin_discovery(IDP, &[PUBLIC])?,
            SocketAddr::new(PUBLIC, 443)
        );
        Ok(())
    }

    #[test]
    fn algorithm_must_match_policy_key_family_and_token() -> Result<(), Rejection> {
        let (mut guard, target) = fixture()?;
        guard.refresh(&target, &[OLD], 0)?;
        for alg in [
            "",
            "none",
            "None",
            "HS256",
            "HS384",
            "HS512",
            "rs256",
            "RS256 ",
            "RS256\u{034f}",
        ] {
            assert!(OidcDiscoveryPinGuard::new(IDP, &[alg], 1).is_err());
            assert_eq!(
                guard.refresh(&target, &[SigningKey { alg, ..OLD }], 0),
                Err(Rejection::DisallowedAlgorithm)
            );
            assert_eq!(
                guard.check(IDP, OLD.kid, alg, &OLD.thumbprint, 0),
                Err(Rejection::DisallowedAlgorithm)
            );
        }
        for key in [
            SigningKey { kty: "oct", ..OLD },
            SigningKey { kty: "RSA", ..NEW },
            SigningKey {
                alg: "PS256",
                ..OLD
            },
        ] {
            assert_eq!(
                guard.refresh(&target, &[key], 0),
                Err(Rejection::DisallowedAlgorithm)
            );
        }
        assert_eq!(
            guard.check(IDP, OLD.kid, NEW.alg, &OLD.thumbprint, 0),
            Err(Rejection::KeyMismatch)
        );
        assert_eq!(
            guard.check(IDP, OLD.kid, OLD.alg, &NEW.thumbprint, 0),
            Err(Rejection::KeyMismatch)
        );
        guard.check(IDP, OLD.kid, OLD.alg, &OLD.thumbprint, 0)
    }

    #[test]
    fn failed_refresh_is_atomic_and_kid_is_case_sensitive() -> Result<(), Rejection> {
        let (mut guard, target) = fixture()?;
        guard.refresh(&target, &[OLD], 0)?;
        assert_eq!(
            guard.refresh(&target, &[], 1),
            Err(Rejection::InvalidKeySet)
        );
        assert_eq!(
            guard.refresh(&target, &[NEW; MAX_KEYS + 1], 1),
            Err(Rejection::InvalidKeySet)
        );
        assert_eq!(
            guard.refresh(&target, &[NEW, NEW], 1),
            Err(Rejection::InvalidKeySet)
        );
        let swapped = SigningKey {
            thumbprint: NEW.thumbprint,
            ..OLD
        };
        assert_eq!(
            guard.refresh(&target, &[NEW, swapped], 1),
            Err(Rejection::KeyMismatch)
        );
        assert_eq!(
            guard.check(IDP, NEW.kid, NEW.alg, &NEW.thumbprint, 0),
            Err(Rejection::KeyMismatch)
        );
        assert_eq!(
            guard.check(IDP, "Old", OLD.alg, &OLD.thumbprint, 0),
            Err(Rejection::KeyMismatch)
        );
        guard.check(IDP, OLD.kid, OLD.alg, &OLD.thumbprint, 0)
    }

    #[test]
    fn overlap_is_half_open_and_cannot_be_extended_by_refresh_or_rollback() -> Result<(), Rejection>
    {
        let (mut guard, target) = fixture()?;
        guard.refresh(&target, &[OLD, NEW], 0)?;
        guard.refresh(&target, &[NEW], 5)?;
        assert_eq!(
            guard.refresh(&target, &[OLD, NEW], 10),
            Err(Rejection::KeyMismatch)
        );
        guard.refresh(&target, &[NEW], 12)?;
        guard.check(IDP, OLD.kid, OLD.alg, &OLD.thumbprint, 14)?;
        assert_eq!(
            guard.check(IDP, OLD.kid, OLD.alg, &OLD.thumbprint, 15),
            Err(Rejection::KeyMismatch)
        );
        assert_eq!(
            guard.check(IDP, OLD.kid, OLD.alg, &OLD.thumbprint, 14),
            Err(Rejection::InvalidTime)
        );
        assert_eq!(
            guard.refresh(&target, &[OLD], 14),
            Err(Rejection::InvalidTime)
        );
        guard.check(IDP, NEW.kid, NEW.alg, &NEW.thumbprint, 15)
    }

    #[test]
    fn bad_policy_or_clock_never_installs_keys() -> Result<(), Rejection> {
        for ttl in [-1, MAX_OVERLAP_SECS + 1] {
            assert!(OidcDiscoveryPinGuard::new(IDP, &ALGORITHMS, ttl).is_err());
        }
        assert!(OidcDiscoveryPinGuard::new(IDP, &[], 1).is_err());
        assert!(OidcDiscoveryPinGuard::new(IDP, &["RS256", "RS256"], 1).is_err());
        assert!(OidcDiscoveryPinGuard::new(
            Binding {
                tenant_id: 0,
                ..IDP
            },
            &ALGORITHMS,
            1
        )
        .is_err());
        let (mut guard, target) = fixture()?;
        for now in [-1, i64::MAX] {
            assert_eq!(
                guard.refresh(&target, &[OLD], now),
                Err(Rejection::InvalidTime)
            );
        }
        assert_eq!(
            guard.check(IDP, OLD.kid, OLD.alg, &OLD.thumbprint, -1),
            Err(Rejection::InvalidTime)
        );
        assert_eq!(
            guard.check(IDP, OLD.kid, OLD.alg, &OLD.thumbprint, 0),
            Err(Rejection::KeyMismatch)
        );
        let mut immediate = OidcDiscoveryPinGuard::new(IDP, &ALGORITHMS, 0)?;
        immediate.refresh(&target, &[OLD], 0)?;
        immediate.refresh(&target, &[NEW], 0)?;
        assert_eq!(
            immediate.check(IDP, OLD.kid, OLD.alg, &OLD.thumbprint, 0),
            Err(Rejection::KeyMismatch)
        );
        Ok(())
    }

    #[test]
    fn revocation_precedes_time_and_survives_expiry_and_republication() -> Result<(), Rejection> {
        let (mut guard, target) = fixture()?;
        guard.refresh(&target, &[OLD], 0)?;
        guard.refresh(&target, &[NEW], 1)?;
        guard.revoke(IDP, OLD.kid)?;
        guard.revoke(IDP, OLD.kid)?;
        guard.revoke(IDP, "unseen")?;
        for now in [-1, 1, 11, i64::MAX] {
            assert_eq!(
                guard.check(IDP, OLD.kid, "none", &NEW.thumbprint, now),
                Err(Rejection::Revoked)
            );
            assert_eq!(
                guard.refresh(&target, &[NEW, OLD], now),
                Err(Rejection::Revoked)
            );
            let unseen = SigningKey {
                kid: "unseen",
                ..OLD
            };
            assert_eq!(
                guard.refresh(&target, &[unseen], now),
                Err(Rejection::Revoked)
            );
        }
        guard.refresh(&target, &[NEW], 12)?;
        assert_eq!(
            guard.check(IDP, OLD.kid, OLD.alg, &OLD.thumbprint, 12),
            Err(Rejection::Revoked)
        );
        guard.check(IDP, NEW.kid, NEW.alg, &NEW.thumbprint, 12)?;
        guard.revoke(IDP, NEW.kid)?;
        assert_eq!(
            guard.check(IDP, NEW.kid, NEW.alg, &NEW.thumbprint, -1),
            Err(Rejection::Revoked)
        );
        Ok(())
    }

    #[test]
    fn tenant_binding_and_revocation_capacity_fail_closed() -> Result<(), Rejection> {
        let (mut guard, target) = fixture()?;
        let mut other = OidcDiscoveryPinGuard::new(OTHER, &ALGORITHMS, 1)?;
        assert_eq!(
            other.refresh(&target, &[OLD], 0),
            Err(Rejection::WrongBinding)
        );
        assert_eq!(guard.revoke(OTHER, OLD.kid), Err(Rejection::WrongBinding));
        guard.refresh(&target, &[OLD], 0)?;
        for n in 0..MAX_REVOKED {
            guard.revoke(IDP, &n.to_string())?;
        }
        guard.check(IDP, OLD.kid, OLD.alg, &OLD.thumbprint, 0)?;
        assert_eq!(guard.revoke(IDP, OLD.kid), Err(Rejection::Capacity));
        assert_eq!(
            guard.check(IDP, OLD.kid, OLD.alg, &OLD.thumbprint, -1),
            Err(Rejection::Revoked)
        );
        assert_eq!(guard.refresh(&target, &[NEW], 1), Err(Rejection::Revoked));
        Ok(())
    }

    #[test]
    fn retiring_pins_are_bounded_across_rapid_rotations() -> Result<(), Rejection> {
        let (mut guard, target) = fixture()?;
        let ids: Vec<_> = (0..MAX_KEYS).map(|n| n.to_string()).collect();
        let keys: Vec<_> = ids.iter().map(|kid| SigningKey { kid, ..OLD }).collect();
        guard.refresh(&target, &keys, 0)?;
        guard.refresh(&target, &[OLD], 1)?;
        assert_eq!(guard.refresh(&target, &[NEW], 2), Err(Rejection::Capacity));
        guard.check(IDP, OLD.kid, OLD.alg, &OLD.thumbprint, 2)?;
        guard.refresh(&target, &[NEW], 11)
    }

    #[test]
    fn kid_is_bounded_and_rejects_controls_fillers_and_selectors() -> Result<(), Rejection> {
        let (mut guard, target) = fixture()?;
        for kid in [
            "",
            "a b",
            "a\0",
            "a\u{85}",
            "a\u{202e}",
            "a\u{200b}",
            "a\u{115f}",
            "a\u{1160}",
            "a\u{3164}",
            "a\u{ffa0}",
            "a\u{fe00}",
            "a\u{fe0f}",
            "a\u{e0100}",
            "a\u{e0fff}",
            &"a".repeat(MAX_KID_BYTES + 1),
        ] {
            assert_eq!(guard.revoke(IDP, kid), Err(Rejection::InvalidKid));
            assert_eq!(
                guard.refresh(&target, &[SigningKey { kid, ..OLD }], 0),
                Err(Rejection::InvalidKid)
            );
        }
        let maximum = "a".repeat(MAX_KID_BYTES);
        guard.refresh(
            &target,
            &[SigningKey {
                kid: &maximum,
                ..OLD
            }],
            0,
        )?;
        guard.check(IDP, &maximum, OLD.alg, &OLD.thumbprint, 0)
    }
}
