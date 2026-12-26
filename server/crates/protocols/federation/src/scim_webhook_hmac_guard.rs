//! SCIM webhook v1. Bind the enabled route, dedicated random key and target
//! from trusted configuration. Reject duplicate headers and bound the raw
//! body while reading. Pass UTC Unix seconds and a decoded full signature.
//! Return a single opaque denial on the wire. Never log inputs or posts.
//!
//! Serialize verification through one replay cache per tenant across all
//! hooks and key rotations. Sample now under that lock. Clock rollback
//! denies new events. An authenticated event stays spent even after
//! downstream failure. This in-memory cache fails closed when full. Multiple
//! receivers or restarts require shared durable atomic consumption or retiring
//! all keys whose replay history was lost.
#![forbid(unsafe_code)]

use std::collections::HashSet;
use std::fmt;
use std::net::{IpAddr, SocketAddr};

pub const MAX_PAYLOAD_BYTES: usize = 256 * 1024;
pub const MAX_SKEW_SECONDS: i64 = 300;
pub const MAX_EVENTS_PER_TENANT: usize = 4096;
pub const MAX_URL_BYTES: usize = 2048;
pub const MAX_DNS_ANSWERS: usize = 32;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    InvalidConfiguration,
    InvalidBinding,
    InvalidTarget,
    UnsafeDns,
    InvalidTime,
    InvalidPayload,
    InvalidSignature,
    Replay,
    Capacity,
}

#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Binding {
    pub tenant_id: i64,
    pub webhook_id: i64,
}

#[derive(Clone, Copy)]
pub struct Event<'a> {
    pub binding: Binding,
    /// Non-nil UUID in network byte order.
    pub event_id: [u8; 16],
    pub timestamp: i64,
    pub body: &'a [u8],
}

impl Event<'_> {
    fn check(&self, now: i64) -> Result<(), Denial> {
        let latest = now
            .checked_add(MAX_SKEW_SECONDS)
            .ok_or(Denial::InvalidTime)?;
        let valid_through = self
            .timestamp
            .checked_add(MAX_SKEW_SECONDS)
            .ok_or(Denial::InvalidTime)?;
        if now < 0 || self.timestamp < 0 || self.timestamp > latest || now > valid_through {
            return Err(Denial::InvalidTime);
        }
        if self.body.is_empty() || self.body.len() > MAX_PAYLOAD_BYTES {
            return Err(Denial::InvalidPayload);
        }
        Ok(())
    }

    /// Domain separator, big-endian i64 IDs, 16 UUID bytes, big-endian
    /// i64 Unix seconds and the complete, unmodified body.
    pub fn feed(&self, mut update: impl FnMut(&[u8])) {
        update(b"setjoin/scim/webhook/v1\0");
        update(&self.binding.tenant_id.to_be_bytes());
        update(&self.binding.webhook_id.to_be_bytes());
        update(&self.event_id);
        update(&self.timestamp.to_be_bytes());
        update(self.body);
    }
}

/// Host adapter for RustCrypto and the URL special-host parser. Use
/// `scim_webhook_provider!` below. Never accept a provider from the sender.
pub trait WebhookProvider: Sized {
    fn from_key(key: &[u8; 32]) -> Option<Self>;
    fn valid_domain(host: &str) -> bool;
    fn sign(&self, event: &Event<'_>) -> [u8; 32];
    fn verify_slice(&self, event: &Event<'_>, tag: &[u8; 32]) -> bool;
}

/// Invoke `setjoin_federation::scim_webhook_provider!(ScimKey);` in the host
/// with hmac 0.12, sha2 0.10 and url 2.5. Federation has no direct runtime
/// dependencies on these crates.
#[macro_export]
macro_rules! scim_webhook_provider {
    (@domain $host:expr) => {
        matches!(::url::Host::parse($host), Ok(::url::Host::Domain(name)) if name.eq_ignore_ascii_case($host))
    };
    ($vis:vis $name:ident) => {
        $vis struct $name(::hmac::Hmac<::sha2::Sha256>);

        impl $name {
            fn mac(&self, event: &$crate::scim_webhook_hmac_guard::Event<'_>) -> ::hmac::Hmac<::sha2::Sha256> {
                use ::hmac::Mac;
                let mut mac = self.0.clone();
                event.feed(|part| mac.update(part));
                mac
            }
        }

        impl $crate::scim_webhook_hmac_guard::WebhookProvider for $name {
            fn from_key(key: &[u8; 32]) -> Option<Self> {
                use ::hmac::{digest::CtOutput, Hmac, Mac};
                type Output = CtOutput<Hmac<::sha2::Sha256>>;
                if Output::new((*key).into()) == Output::new(Default::default()) {
                    return None;
                }
                Hmac::new_from_slice(key).ok().map(Self)
            }

            fn valid_domain(host: &str) -> bool {
                $crate::scim_webhook_provider!(@domain host)
            }

            fn sign(&self, event: &$crate::scim_webhook_hmac_guard::Event<'_>) -> [u8; 32] {
                use ::hmac::Mac;
                self.mac(event).finalize().into_bytes().into()
            }

            fn verify_slice(&self, event: &$crate::scim_webhook_hmac_guard::Event<'_>, tag: &[u8; 32]) -> bool {
                use ::hmac::Mac;
                self.mac(event).verify_slice(tag).is_ok()
            }
        }
    };
}

pub struct ReplayCache {
    tenant_id: i64,
    limit: usize,
    last_now: i64,
    spent: HashSet<(i64, [u8; 16])>,
}

impl ReplayCache {
    pub fn new(tenant_id: i64, limit: usize) -> Result<Self, Denial> {
        if tenant_id <= 0 || !(1..=MAX_EVENTS_PER_TENANT).contains(&limit) {
            return Err(Denial::InvalidConfiguration);
        }
        Ok(Self {
            tenant_id,
            limit,
            last_now: 0,
            spent: HashSet::new(),
        })
    }
}

pub struct ScimWebhookHmacGuard<'a, P> {
    binding: Binding,
    key: P,
    url: &'a str,
    host: &'a str,
}

/// POST only to this socket with TLS and Host for the original DNS name.
/// Disable proxies, redirects, retries and further DNS lookups.
pub struct SignedPost<'a> {
    url: &'a str,
    connect_to: SocketAddr,
    event: Event<'a>,
    signature: [u8; 32],
}

impl SignedPost<'_> {
    pub fn url(&self) -> &str {
        self.url
    }

    pub fn connect_to(&self) -> SocketAddr {
        self.connect_to
    }

    pub fn event(&self) -> Event<'_> {
        self.event
    }

    pub fn expose_signature(&self) -> &[u8; 32] {
        &self.signature
    }
}

impl fmt::Debug for SignedPost<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SignedPost([redacted])")
    }
}

impl<'a, P: WebhookProvider> ScimWebhookHmacGuard<'a, P> {
    pub fn new(binding: Binding, key: &[u8], url: &'a str) -> Result<Self, Denial> {
        if binding.tenant_id <= 0 || binding.webhook_id <= 0 {
            return Err(Denial::InvalidBinding);
        }
        let host = public_host::<P>(url)?;
        let key = P::from_key(key.try_into().map_err(|_| Denial::InvalidConfiguration)?)
            .ok_or(Denial::InvalidConfiguration)?;
        Ok(Self {
            binding,
            key,
            url,
            host,
        })
    }

    fn check_binding(&self, event: &Event<'_>) -> Result<(), Denial> {
        if self.binding != event.binding || event.event_id == [0; 16] {
            return Err(Denial::InvalidBinding);
        }
        Ok(())
    }

    /// Resolve this exact name afresh without search suffixes before signing.
    pub fn dns_name(&self) -> &str {
        self.host
    }

    /// Pass the complete unfiltered A/AAAA result for dns_name().
    pub fn sign<'b>(
        &'b self,
        event: Event<'b>,
        now: i64,
        answers: &[IpAddr],
    ) -> Result<SignedPost<'b>, Denial> {
        self.check_binding(&event)?;
        event.check(now)?;
        let peer = answers.first().ok_or(Denial::UnsafeDns)?;
        if answers.len() > MAX_DNS_ANSWERS || !answers.iter().copied().all(public_address) {
            return Err(Denial::UnsafeDns);
        }
        Ok(SignedPost {
            url: self.url,
            connect_to: SocketAddr::new(*peer, 443),
            event,
            signature: self.key.sign(&event),
        })
    }

    /// Success irrevocably consumes this event in the tenant cache.
    pub fn verify(
        &self,
        cache: &mut ReplayCache,
        event: Event<'_>,
        signature: &[u8],
        now: i64,
    ) -> Result<(), Denial> {
        self.check_binding(&event)?;
        if cache.tenant_id != self.binding.tenant_id {
            return Err(Denial::InvalidBinding);
        }
        let id = (self.binding.webhook_id, event.event_id);
        // A matching receipt is terminal, even with a broken clock or body.
        if cache.spent.contains(&id) {
            return Err(Denial::Replay);
        }
        if now < cache.last_now {
            return Err(Denial::InvalidTime);
        }
        event.check(now)?;
        let tag = signature.try_into().map_err(|_| Denial::InvalidSignature)?;
        if !self.key.verify_slice(&event, tag) {
            return Err(Denial::InvalidSignature);
        }
        if cache.spent.len() >= cache.limit {
            return Err(Denial::Capacity);
        }
        cache.spent.try_reserve(1).map_err(|_| Denial::Capacity)?;
        if !cache.spent.insert(id) {
            return Err(Denial::Replay);
        }
        cache.last_now = now;
        Ok(())
    }
}

fn public_host<P: WebhookProvider>(url: &str) -> Result<&str, Denial> {
    if url.len() > MAX_URL_BYTES
        || !url.bytes().all(|b| b.is_ascii_graphic())
        || url.contains(['\\', '#', '"', '<', '>', '[', ']', '^', '`', '{', '|', '}'])
    {
        return Err(Denial::InvalidTarget);
    }
    let (scheme, rest) = url.split_once("://").ok_or(Denial::InvalidTarget)?;
    let authority = rest.split(['/', '?']).next().ok_or(Denial::InvalidTarget)?;
    let host = authority.strip_suffix(":443").unwrap_or(authority);
    let (_, tld) = host.rsplit_once('.').ok_or(Denial::InvalidTarget)?;
    const PRIVATE: &[&str] = &[
        "local",
        "localdomain",
        "localnet",
        "internal",
        "intranet",
        "intra",
        "lan",
        "home",
        "corp",
        "private",
        "svc",
        "cluster",
        "arpa",
        "onion",
        "alt",
        "invalid",
        "test",
        "example",
    ];
    if !scheme.eq_ignore_ascii_case("https")
        || host.len() > 253
        || tld.len() < 2
        || !tld.bytes().all(|b| b.is_ascii_alphabetic())
        || PRIVATE.iter().any(|name| tld.eq_ignore_ascii_case(name))
        || !host.split('.').all(|label| {
            (1..=63).contains(&label.len())
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-')
                && !["localhost", "metadata", "instance-data"]
                    .iter()
                    .any(|name| label.eq_ignore_ascii_case(name))
        })
        || !P::valid_domain(host)
    {
        return Err(Denial::InvalidTarget);
    }
    for escape in rest.split('%').skip(1) {
        let pair = escape.get(..2).ok_or(Denial::InvalidTarget)?;
        if !pair.bytes().all(|b| b.is_ascii_hexdigit())
            || u8::from_str_radix(pair, 16).map_or(true, |b| b.is_ascii_control() || b == b'\\')
        {
            return Err(Denial::InvalidTarget);
        }
    }
    Ok(host)
}

// Exclude special-purpose ranges and the platform virtual IP. Accept only
// native global unicast IPv6, excluding transition and documentation space.
fn public_address(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => !matches!(
            v4.octets(),
            [0 | 10 | 127 | 224..=255, ..]
                | [100, 64..=127, ..]
                | [169, 254, ..]
                | [168, 63, 129, 16]
                | [172, 16..=31, ..]
                | [192, 168, ..]
                | [192, 0, 0 | 2, _]
                | [192, 31, 196, _]
                | [192, 52, 193, _]
                | [192, 88, 99, _]
                | [192, 175, 48, _]
                | [198, 18 | 19, ..]
                | [198, 51, 100, _]
                | [203, 0, 113, _]
        ),
        IpAddr::V6(v6) => {
            let [first, second, third, ..] = v6.segments();
            (0x2000..=0x3fff).contains(&first)
                && !matches!(
                    (first, second, third),
                    (0x2001, 0..=0x1ff | 0xdb8, _)
                        | (0x2002, _, _)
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
    use Denial::*;

    const URL: &str = "https://Hooks.example.com:443/scim?q=a%20b";
    const PUBLIC: IpAddr = IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1));
    const ROUTE: Binding = Binding {
        tenant_id: 1,
        webhook_id: 2,
    };
    const OTHER_HOOK: Binding = Binding {
        webhook_id: 3,
        ..ROUTE
    };
    const OTHER_TENANT: Binding = Binding {
        tenant_id: 2,
        ..ROUTE
    };
    const EVENT: Event<'static> = Event {
        binding: ROUTE,
        event_id: [3; 16],
        timestamp: 500,
        body: b"{}",
    };

    // Independent HMAC-SHA256 vectors for the three routes with key [7; 32].
    // Exercise the framing and cache without linking host crypto into federation.
    const TAG: &[u8; 32] = b"\x78\xd3\x87\x3c\xc7\x83\x89\x19\x51\x2a\xe3\x46\x50\xb9\x18\x17\
                             \x01\xac\xc7\x3f\x6c\x0e\xe3\x29\x7b\xbb\x3b\x49\x7b\xb9\x1d\xbf";
    const HOOK_TAG: &[u8; 32] = b"\x8b\xb6\x20\xbb\x52\xd7\x0e\x1b\x93\x4e\x72\x80\x75\xc8\x5f\xb1\
                                  \xac\x2d\xe6\x0a\x7e\xa0\x55\x84\x60\x65\x3d\x76\x50\xed\xd4\x05";
    const TENANT_TAG: &[u8; 32] = b"\xb9\xcd\xeb\x2f\xb4\x4a\xe1\xb1\x00\xde\x0a\x0a\xc0\x33\x29\x00\
                                    \x5a\xed\x25\x88\x63\xa2\xd7\x3e\xfc\x88\x75\x28\x66\x0f\x14\x41";

    struct Vectors;

    fn vector(event: &Event<'_>) -> Option<&'static [u8; 32]> {
        let mut actual = Vec::new();
        event.feed(|part| actual.extend_from_slice(part));
        for (binding, tag) in [
            (ROUTE, TAG),
            (OTHER_HOOK, HOOK_TAG),
            (OTHER_TENANT, TENANT_TAG),
        ] {
            let mut frame = b"setjoin/scim/webhook/v1\0".to_vec();
            frame.extend(binding.tenant_id.to_be_bytes());
            frame.extend(binding.webhook_id.to_be_bytes());
            frame.extend([3; 16]);
            frame.extend(500_i64.to_be_bytes());
            frame.extend(b"{}");
            if actual == frame {
                return Some(tag);
            }
        }
        None
    }

    impl WebhookProvider for Vectors {
        fn from_key(key: &[u8; 32]) -> Option<Self> {
            (*key == [7; 32]).then_some(Self)
        }

        fn valid_domain(host: &str) -> bool {
            scim_webhook_provider!(@domain host)
        }

        fn sign(&self, event: &Event<'_>) -> [u8; 32] {
            *vector(event).unwrap()
        }

        fn verify_slice(&self, event: &Event<'_>, tag: &[u8; 32]) -> bool {
            vector(event) == Some(tag)
        }
    }

    type Guard = ScimWebhookHmacGuard<'static, Vectors>;

    fn guard(binding: Binding) -> Guard {
        Guard::new(binding, &[7; 32], URL).unwrap()
    }

    #[test]
    fn rejects_invalid_configuration_and_nil_event() {
        for limit in [0, MAX_EVENTS_PER_TENANT + 1, usize::MAX] {
            assert!(matches!(
                ReplayCache::new(1, limit),
                Err(InvalidConfiguration)
            ));
        }
        assert!(ReplayCache::new(0, 1).is_err());
        for key in [&[0; 32][..], &[7; 31], &[7; 33]] {
            assert!(matches!(
                Guard::new(ROUTE, key, URL),
                Err(InvalidConfiguration)
            ));
        }
        for binding in [
            Binding {
                tenant_id: -1,
                ..ROUTE
            },
            Binding {
                webhook_id: 0,
                ..ROUTE
            },
        ] {
            assert!(matches!(
                Guard::new(binding, &[7; 32], URL),
                Err(InvalidBinding)
            ));
        }
        let nil = Event {
            event_id: [0; 16],
            ..EVENT
        };
        let mut cache = ReplayCache::new(1, 1).unwrap();
        assert_eq!(
            guard(ROUTE).verify(&mut cache, nil, TAG, 500),
            Err(InvalidBinding)
        );
    }

    #[test]
    fn sign_and_verify_exact_frame_without_exposing_post() {
        let g = guard(ROUTE);
        assert_eq!(g.dns_name(), "Hooks.example.com");
        let post = g.sign(EVENT, 500, &[PUBLIC]).unwrap();
        assert_eq!(post.connect_to(), SocketAddr::new(PUBLIC, 443));
        assert!(post.url() == URL && post.expose_signature() == TAG);
        assert_eq!(format!("{post:?}"), "SignedPost([redacted])");
        let mut cache = ReplayCache::new(1, 1).unwrap();
        for event in [
            Event {
                body: b"{} ",
                ..EVENT
            },
            Event {
                timestamp: 501,
                ..EVENT
            },
            Event {
                event_id: [4; 16],
                ..EVENT
            },
        ] {
            assert_eq!(g.verify(&mut cache, event, TAG, 500), Err(InvalidSignature));
        }
        let mut bad = *TAG;
        bad[31] ^= 1;
        for tag in [&bad[..], &[0; 32], &[1; 33], &TAG[..31], &[]] {
            assert_eq!(g.verify(&mut cache, EVENT, tag, 500), Err(InvalidSignature));
        }
        assert_eq!(
            g.verify(&mut cache, post.event(), post.expose_signature(), 500),
            Ok(())
        );
    }

    #[test]
    fn replay_precedes_clock_body_signature_and_capacity_even_after_reconfiguration() {
        let mut cache = ReplayCache::new(1, 1).unwrap();
        guard(ROUTE).verify(&mut cache, EVENT, TAG, 500).unwrap();
        let g = guard(ROUTE);
        let large = vec![0; MAX_PAYLOAD_BYTES + 1];
        for now in [-1, 500, 801, i64::MAX] {
            let event = Event {
                body: &large,
                timestamp: i64::MIN,
                ..EVENT
            };
            assert_eq!(g.verify(&mut cache, event, &[], now), Err(Replay));
        }
        let other = Event {
            binding: OTHER_HOOK,
            ..EVENT
        };
        let second = guard(OTHER_HOOK);
        assert_eq!(
            second.verify(&mut cache, other, HOOK_TAG, 499),
            Err(InvalidTime)
        );
        assert_eq!(
            second.verify(&mut cache, other, HOOK_TAG, 500),
            Err(Capacity)
        );
        assert_eq!(g.verify(&mut cache, EVENT, TAG, 500), Err(Replay));
    }

    #[test]
    fn scope_is_checked_before_replay_and_authenticated_even_with_a_shared_key() {
        let mut cache = ReplayCache::new(1, 2).unwrap();
        let g = guard(ROUTE);
        g.verify(&mut cache, EVENT, TAG, 500).unwrap();
        let mut other_cache = ReplayCache::new(2, 1).unwrap();
        assert_eq!(
            g.verify(&mut other_cache, EVENT, TAG, -1),
            Err(InvalidBinding)
        );
        for (binding, ledger, tag) in [
            (OTHER_HOOK, &mut cache, HOOK_TAG),
            (OTHER_TENANT, &mut other_cache, TENANT_TAG),
        ] {
            let event = Event { binding, ..EVENT };
            assert_eq!(g.verify(ledger, event, TAG, -1), Err(InvalidBinding));
            assert!(matches!(g.sign(event, 500, &[PUBLIC]), Err(InvalidBinding)));
            let other = guard(binding);
            assert_eq!(other.verify(ledger, event, TAG, 500), Err(InvalidSignature));
            assert_eq!(other.verify(ledger, event, tag, 500), Ok(()));
        }
    }

    #[test]
    fn skew_is_inclusive_and_overflow_fails_closed() {
        let g = guard(ROUTE);
        let mut cache = ReplayCache::new(1, 1).unwrap();
        for (now, timestamp) in [
            (-1, 0),
            (0, -1),
            (199, 500),
            (801, 500),
            (i64::MAX, i64::MAX - 300),
            (i64::MAX - 300, i64::MAX),
        ] {
            let event = Event { timestamp, ..EVENT };
            assert_eq!(g.verify(&mut cache, event, TAG, now), Err(InvalidTime));
            assert!(matches!(g.sign(event, now, &[PUBLIC]), Err(InvalidTime)));
        }
        assert!(cache.spent.is_empty());
        assert!(Event {
            timestamp: 0,
            ..EVENT
        }
        .check(0)
        .is_ok());
        for now in [200, 800] {
            let mut cache = ReplayCache::new(1, 1).unwrap();
            assert_eq!(g.verify(&mut cache, EVENT, TAG, now), Ok(()));
        }
    }

    #[test]
    fn body_bounds_apply_before_crypto_in_both_directions() {
        let g = guard(ROUTE);
        let mut cache = ReplayCache::new(1, 1).unwrap();
        let large = vec![0; MAX_PAYLOAD_BYTES + 1];
        for body in [&large[..], &[]] {
            let event = Event { body, ..EVENT };
            assert_eq!(g.verify(&mut cache, event, TAG, 500), Err(InvalidPayload));
            assert!(matches!(g.sign(event, 500, &[PUBLIC]), Err(InvalidPayload)));
        }
        assert!(Event {
            body: &large[..MAX_PAYLOAD_BYTES],
            ..EVENT
        }
        .check(500)
        .is_ok());
        assert!(cache.spent.is_empty());
    }

    #[test]
    fn only_dotted_https_dns_targets_are_admitted() {
        for url in [
            "http://hooks.example.com",
            "https://localhost",
            "https://printer",
            "https://a.localhost",
            "https://a.LOCAL",
            "https://metadata.google.internal",
            "https://a.lan",
            "https://a.home.arpa",
            "https://api.svc.cluster.local",
            "https://1.1.1.1",
            "https://[2606:4700:4700::1111]",
            "https://127.1",
            "https://2130706433",
            "https://0177.0.0.1",
            "https://0x7f000001",
            "https://example.com:80",
            "https://u@example.com",
            "https://@example.com",
            "https://example.com.",
            "https://.example.com",
            "https://a..com",
            "https://xn--a.example.com",
            "https://%65xample.com",
            "https://a-.com",
            "https://example.com#frag",
            "https://example.com\\@other.com",
            "https://example.com/%0d",
            "https://example.com/%",
            "https://example.com/\n",
            "https://example.com/\u{115f}",
            "https://example.com/\u{1160}",
            "https://example.com/\u{3164}",
            "https://example.com/\u{ffa0}",
            "https://example.com/\u{fe00}",
            "https://example.com/\u{e0100}",
            "https://example.com/\u{202e}",
            "https://example.com/\u{0085}",
        ] {
            assert!(matches!(
                Guard::new(ROUTE, &[7; 32], url),
                Err(InvalidTarget)
            ));
        }
        let large = format!("{URL}{}", "a".repeat(MAX_URL_BYTES));
        assert!(public_host::<Vectors>(&large).is_err());
    }

    #[test]
    fn rejects_empty_mixed_special_and_excess_dns_answers() {
        let g = guard(ROUTE);
        for answers in [&[][..], &[PUBLIC; MAX_DNS_ANSWERS + 1]] {
            assert!(matches!(g.sign(EVENT, 500, answers), Err(UnsafeDns)));
        }
        for private in [
            IpAddr::V4(Ipv4Addr::LOCALHOST),
            IpAddr::V6(Ipv6Addr::LOCALHOST),
            IpAddr::V6(Ipv4Addr::LOCALHOST.to_ipv6_mapped()),
            IpAddr::V6(Ipv6Addr::UNSPECIFIED),
            "10.0.0.1".parse().unwrap(),
            "169.254.169.254".parse().unwrap(),
            "100.64.0.1".parse().unwrap(),
            "192.0.2.1".parse().unwrap(),
            "fc00::1".parse().unwrap(),
            "fe80::1".parse().unwrap(),
            "2001:db8::1".parse().unwrap(),
            "2002::1".parse().unwrap(),
        ] {
            assert!(matches!(
                g.sign(EVENT, 500, &[PUBLIC, private]),
                Err(UnsafeDns)
            ));
        }
        let v6 = "2606:4700:4700::1111".parse().unwrap();
        assert_eq!(
            g.sign(EVENT, 500, &[v6, PUBLIC]).unwrap().connect_to().ip(),
            v6
        );
    }
}
