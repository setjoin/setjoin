//! SP-initiated SAML 2.0 bearer admission after pinned signature verification.
//! Use the host's saml_recipient_pin_provider! for SHA-256, CtOutput, canonical
//! HTTPS (including url::Host::parse) and sealed direct-user checks.
//!
//! Serialize observations and consumption per tenant with trusted Unix seconds.
//! Before issuing a session, atomically consume the request and assertion in
//! the shared authority. Restore fences, live spends and clock floors across
//! rotations, restarts and replicas. Never log the projection or return
//! internal denial reasons to the peer.
#![forbid(unsafe_code)]

use super::saml_assertion_window_guard::{
    SamlProvider, MAX_IDS_PER_TENANT, MAX_SKEW_SECONDS, MAX_WINDOW_SECONDS,
};
pub use super::saml_recipient_pin_guard::Binding;
use super::saml_recipient_pin_guard::RecipientProvider;
pub use super::saml_xml_sig_wrap_guard::Denial;
use setjoin_contracts::ids::{ActorId, Generation};
use std::net::IpAddr;

const MAX_REGISTRATIONS: usize = 128;
const MAX_UNIX_SECONDS: i64 = 253_402_300_799;
type Hash = [u8; 32];
const ZERO: Hash = [0; 32];

/// All three pins use canonical public HTTPS URLs in this profile.
#[derive(Clone, Copy)]
pub struct Registration<'a> {
    pub binding: Binding<'a>,
    pub acs_url: &'a str,
}

/// Committed consumption with the original signed Conditions window.
#[derive(Clone, Copy)]
pub struct ReplayEvidence {
    pub assertion_id_digest: Hash,
    pub not_before: i64,
    pub not_on_or_after: i64,
}

/// Trusted registration facts independent of the incoming response.
#[derive(Clone, Copy)]
pub struct Observation<'a> {
    pub binding: Binding<'a>,
    pub compromised: bool,
    pub revoked: bool,
    pub replay: Option<ReplayEvidence>,
}

/// Pin the request from the outstanding browser transaction. Resolve the
/// owner and SHA-256 of the exact XML ID from the verified assertion.
#[derive(Clone, Copy)]
pub struct Expected<'a> {
    pub live: Observation<'a>,
    pub owner: ActorId,
    pub owner_generation: Generation,
    pub request_id: &'a str,
    pub assertion_id_digest: Hash,
    pub skew_seconds: i64,
}

/// Supply every assertion, without first-match selection. Bind the response
/// to the registration used for verification. Reject ambiguous XML, failed
/// status, unsupported conditions and ambiguous bearer confirmations upstream.
#[derive(Clone, Copy)]
pub struct VerifiedResponse<'a> {
    pub binding: Binding<'a>,
    pub issuer: &'a str,
    pub destination: &'a str,
    pub in_response_to: Option<&'a str>,
    pub assertions: &'a [Assertion<'a>],
}

/// Project the exact signed element. Preserve each AudienceRestriction and
/// all its Audience children. Recipient, InResponseTo and the separate bearer
/// expiry come from SubjectConfirmationData. Never synthesize missing times.
#[derive(Clone, Copy)]
pub struct Assertion<'a> {
    pub issuer: &'a str,
    pub assertion_id: &'a str,
    pub audience_restrictions: &'a [&'a [&'a str]],
    pub recipient: &'a str,
    pub in_response_to: Option<&'a str>,
    pub not_before: Option<i64>,
    pub not_on_or_after: Option<i64>,
    pub bearer_not_on_or_after: Option<i64>,
}

// Restrict XML IDs to the same ASCII NCName subset as the assertion guard.
fn xml_id(value: &str) -> bool {
    let mut bytes = value.bytes();
    value.len() <= 512
        && bytes
            .next()
            .is_some_and(|b| b.is_ascii_alphabetic() || b == b'_')
        && bytes.all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.'))
}

// Mirror the discovery guard. Require native global unicast IPv6 and reject
// mapped addresses even when the embedded IPv4 address is public.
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

// The provider enforces a byte-exact URL round trip, including ports and
// canonical numeric hosts. This guard compares pins only and never dials DNS.
fn valid_pin(provider: &impl SamlProvider, raw: &str) -> bool {
    if raw.len() > 2048
        || !raw.bytes().all(|b| b.is_ascii_graphic())
        || raw.contains(['\\', '#', '"', '<', '>', '^', '\x60', '{', '|', '}'])
        || !provider.valid_acs(raw)
    {
        return false;
    }
    let Some((authority, _)) = raw.strip_prefix("https://").and_then(|s| s.split_once('/')) else {
        return false;
    };
    if authority.contains(['%', '@'])
        || raw.split('%').skip(1).any(|tail| {
            tail.get(..2)
                .filter(|pair| pair.bytes().all(|b| b.is_ascii_hexdigit()))
                .and_then(|pair| u8::from_str_radix(pair, 16).ok())
                .is_none_or(|byte| byte.is_ascii_control() || byte == b'\\')
        })
    {
        return false;
    }
    if let Some(rest) = authority.strip_prefix('[') {
        return rest
            .split_once(']')
            .is_some_and(|(host, _)| host.parse::<IpAddr>().is_ok_and(public_address));
    }
    let host = authority
        .split_once(':')
        .map_or(authority, |(host, _)| host);
    if let Ok(ip) = host.parse::<IpAddr>() {
        return public_address(ip);
    }
    host.len() <= 253
        && host.contains('.')
        && host.split('.').all(|label| {
            (1..=63).contains(&label.len())
                && !label.eq_ignore_ascii_case("localhost")
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        })
}

// Retain through the maximum permitted skew, even if live policy widens.
fn deadline(start: i64, end: i64) -> Result<i64, Denial> {
    if start < 0
        || end
            .checked_sub(start)
            .is_none_or(|n| !(1..=MAX_WINDOW_SECONDS).contains(&n))
    {
        return Err(Denial::InvalidTime);
    }
    end.checked_add(MAX_SKEW_SECONDS)
        .filter(|until| *until <= MAX_UNIX_SECONDS)
        .ok_or(Denial::InvalidTime)
}

impl Assertion<'_> {
    fn valid_until(&self, now: i64, skew: i64) -> Result<i64, Denial> {
        let start = self.not_before.ok_or(Denial::InvalidTime)?;
        let end = self.not_on_or_after.ok_or(Denial::InvalidTime)?;
        let bearer = self.bearer_not_on_or_after.ok_or(Denial::InvalidTime)?;
        let until = deadline(start, end)?;
        if bearer <= start
            || bearer > MAX_UNIX_SECONDS
            || now.checked_add(skew).is_none_or(|latest| latest < start)
            || end
                .min(bearer)
                .checked_add(skew)
                .is_none_or(|expiry| now >= expiry)
        {
            return Err(Denial::InvalidTime);
        }
        Ok(until)
    }
}

impl VerifiedResponse<'_> {
    fn verify(
        &self,
        provider: &impl SamlProvider,
        acs: &str,
        expected: &Expected<'_>,
        now: i64,
    ) -> Result<i64, Denial> {
        let [assertion] = self.assertions else {
            return Err(Denial::InvalidAssertion);
        };
        let [restriction] = assertion.audience_restrictions else {
            return Err(Denial::InvalidAssertion);
        };
        let (Some(response_id), Some(bearer_id)) = (self.in_response_to, assertion.in_response_to)
        else {
            return Err(Denial::InvalidAssertion);
        };
        if self.issuer != self.binding.idp_entity_id
            || assertion.issuer != self.binding.idp_entity_id
            || *restriction != [self.binding.sp_entity_id]
            || self.destination != acs
            || assertion.recipient != acs
            || !xml_id(assertion.assertion_id)
            || !xml_id(expected.request_id)
            || !xml_id(response_id)
            || !xml_id(bearer_id)
        {
            return Err(Denial::InvalidAssertion);
        }
        let digest = provider.sha256(assertion.assertion_id);
        let request = provider.sha256(expected.request_id);
        if provider.ct_eq(digest, ZERO)
            || !provider.ct_eq(digest, expected.assertion_id_digest)
            || provider.ct_eq(request, ZERO)
            || !provider.ct_eq(request, provider.sha256(response_id))
            || !provider.ct_eq(request, provider.sha256(bearer_id))
        {
            return Err(Denial::InvalidAssertion);
        }
        assertion.valid_until(now, expected.skew_seconds)
    }
}

struct Pin<'a> {
    registration: Registration<'a>,
    compromised: bool,
    revoked: bool,
}

struct Spent {
    digest: Hash,
    until: i64,
}

struct Bucket<'a> {
    issuer: &'a str,
    spent: Vec<Spent>,
    sealed_until: Option<i64>,
    last_now: i64,
}

impl Bucket<'_> {
    fn entry(&mut self, provider: &impl SamlProvider, digest: Hash) -> Option<&mut Spent> {
        let mut found = None;
        for entry in &mut self.spent {
            if provider.ct_eq(entry.digest, digest) {
                found = Some(entry);
            }
        }
        found
    }

    fn observe_replay(
        &mut self,
        provider: &impl SamlProvider,
        evidence: ReplayEvidence,
        limit: usize,
    ) -> Result<(), Denial> {
        let digest = evidence.assertion_id_digest;
        if provider.ct_eq(digest, ZERO) {
            return Err(Denial::InvalidAssertion);
        }
        let until = deadline(evidence.not_before, evidence.not_on_or_after)?;
        if until <= self.last_now {
            return Err(Denial::Replay);
        }
        if let Some(entry) = self.entry(provider, digest) {
            entry.until = entry.until.max(until);
        } else if self.spent.len() < limit {
            self.spent.push(Spent { digest, until });
        } else {
            // No clock here. Cover every unrecorded spend until its own
            // exclusive deadline, including out-of-order observations.
            self.sealed_until = Some(self.sealed_until.map_or(until, |end| end.max(until)));
            return Err(Denial::Capacity);
        }
        Err(Denial::Replay)
    }

    fn record(&mut self, entry: Spent, now: i64, limit: usize) -> Result<(), Denial> {
        if self.spent.iter().filter(|e| now < e.until).count() >= limit {
            return Err(Denial::Capacity);
        }
        self.spent.retain(|e| now < e.until);
        self.sealed_until = None;
        self.last_now = now;
        self.spent.push(entry);
        Ok(())
    }
}

/// Registration fences are independent. An issuer's replay namespace spans
/// SPs and generations so adding a registration cannot multiply its quota.
pub struct SamlAssertionAudiPinGuard<'a, P> {
    pins: Vec<Pin<'a>>,
    buckets: Vec<Bucket<'a>>,
    capacity_per_idp: usize,
    provider: P,
}

impl<'a, P: RecipientProvider> SamlAssertionAudiPinGuard<'a, P> {
    pub fn new(
        tenant_id: i64,
        registrations: &[Registration<'a>],
        capacity_per_idp: usize,
        provider: P,
    ) -> Result<Self, Denial> {
        if tenant_id <= 0 {
            return Err(Denial::InvalidBinding);
        }
        if !(1..=MAX_REGISTRATIONS).contains(&registrations.len())
            || !(1..=MAX_IDS_PER_TENANT).contains(&capacity_per_idp)
        {
            return Err(Denial::InvalidPolicy);
        }
        let mut pins = Vec::<Pin>::new();
        let mut buckets = Vec::<Bucket>::new();
        pins.try_reserve_exact(registrations.len())
            .map_err(|_| Denial::Capacity)?;
        buckets
            .try_reserve_exact(registrations.len())
            .map_err(|_| Denial::Capacity)?;
        for &registration in registrations {
            let binding = registration.binding;
            if binding.tenant_id != tenant_id
                || binding.generation == Generation(0)
                || !valid_pin(&provider, binding.sp_entity_id)
                || !valid_pin(&provider, binding.idp_entity_id)
                || !valid_pin(&provider, registration.acs_url)
                || pins.iter().any(|pin| pin.registration.binding == binding)
            {
                return Err(Denial::InvalidBinding);
            }
            pins.push(Pin {
                registration,
                compromised: false,
                revoked: false,
            });
            if buckets
                .iter()
                .any(|bucket| bucket.issuer == binding.idp_entity_id)
            {
                continue;
            }
            if buckets
                .len()
                .checked_add(1)
                .and_then(|n| n.checked_mul(capacity_per_idp))
                .is_none_or(|total| total > MAX_IDS_PER_TENANT)
            {
                return Err(Denial::InvalidPolicy);
            }
            let mut spent = Vec::new();
            spent
                .try_reserve_exact(capacity_per_idp)
                .map_err(|_| Denial::Capacity)?;
            buckets.push(Bucket {
                issuer: binding.idp_entity_id,
                spent,
                sealed_until: None,
                last_now: 0,
            });
        }
        Ok(Self {
            pins,
            buckets,
            capacity_per_idp,
            provider,
        })
    }

    /// Apply independent authenticated facts even without a response, user,
    /// policy or clock. Refusals can commit fences. Success grants no access.
    pub fn observe(&mut self, live: &Observation<'_>) -> Result<(), Denial> {
        self.apply_observation(live).map(|_| ())
    }

    fn apply_observation(
        &mut self,
        live: &Observation<'_>,
    ) -> Result<(&P, &mut Bucket<'a>, &'a str), Denial> {
        let pin = self
            .pins
            .iter_mut()
            .find(|pin| pin.registration.binding == live.binding)
            .ok_or(Denial::InvalidBinding)?;
        let bucket = self
            .buckets
            .iter_mut()
            .find(|bucket| bucket.issuer == live.binding.idp_entity_id)
            .ok_or(Denial::InvalidBinding)?;
        pin.compromised |= live.compromised;
        pin.revoked |= live.revoked;
        let replay = live
            .replay
            .map(|e| bucket.observe_replay(&self.provider, e, self.capacity_per_idp));
        if pin.compromised {
            return Err(Denial::Compromised);
        }
        if pin.revoked {
            return Err(Denial::Revoked);
        }
        if let Some(result) = replay {
            result?;
        }
        Ok((&self.provider, bucket, pin.registration.acs_url))
    }

    /// Pass None for failed verification or ambiguity.
    pub fn consume(
        &mut self,
        user: &P::User,
        expected: &Expected<'_>,
        signed: Option<&VerifiedResponse<'_>>,
        now: i64,
    ) -> Result<(), Denial> {
        let limit = self.capacity_per_idp;
        // Import trusted facts even on a misrouted response. Never disclose
        // the pinned registration's state for a different binding.
        let observation = self.apply_observation(&expected.live);
        if signed.is_some_and(|r| r.binding != expected.live.binding) {
            return Err(Denial::InvalidBinding);
        }
        let (provider, bucket, acs) = observation?;
        let response = signed.ok_or(Denial::InvalidAssertion)?;
        let digest = expected.assertion_id_digest;
        let valid_clock = (bucket.last_now..=MAX_UNIX_SECONDS).contains(&now);
        let active = |until| !valid_clock || now < until;
        if bucket.sealed_until.is_some_and(active)
            || bucket
                .entry(provider, digest)
                .is_some_and(|entry| active(entry.until))
        {
            return Err(Denial::Replay);
        }
        if expected.owner_generation == Generation(0)
            || !provider.require_direct_user(
                user,
                expected.live.binding.tenant_id,
                expected.owner,
                expected.owner_generation,
            )
        {
            return Err(Denial::Unauthorized);
        }
        if !(0..=MAX_SKEW_SECONDS).contains(&expected.skew_seconds) {
            return Err(Denial::InvalidPolicy);
        }
        if !valid_clock {
            return Err(Denial::InvalidTime);
        }
        if provider.ct_eq(digest, ZERO) {
            return Err(Denial::InvalidAssertion);
        }
        let until = response.verify(provider, acs, expected, now)?;
        bucket.record(Spent { digest, until }, now, limit)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use Denial::*;

    const ACS: &str = "https://sp.example/acs";
    const SP: &str = "https://sp.example/metadata";
    const FIRST: Binding<'static> = Binding {
        tenant_id: 1,
        sp_entity_id: SP,
        idp_entity_id: "https://first.example/idp",
        generation: Generation(2),
    };
    const SECOND: Binding<'static> = Binding {
        idp_entity_id: "https://second.example/idp",
        ..FIRST
    };
    const NEXT: Binding<'static> = Binding {
        generation: Generation(3),
        ..FIRST
    };
    const PIN: Registration<'static> = Registration {
        binding: FIRST,
        acs_url: ACS,
    };
    const PINS: [Registration<'static>; 3] = [
        PIN,
        Registration {
            binding: SECOND,
            ..PIN
        },
        Registration {
            binding: NEXT,
            ..PIN
        },
    ];
    const GOOD: Assertion<'static> = Assertion {
        issuer: FIRST.idp_entity_id,
        assertion_id: "_assertion",
        audience_restrictions: &[&[SP]],
        recipient: ACS,
        in_response_to: Some("_request"),
        not_before: Some(100),
        not_on_or_after: Some(200),
        bearer_not_on_or_after: Some(180),
    };
    const RESPONSE: VerifiedResponse<'static> = VerifiedResponse {
        binding: FIRST,
        issuer: FIRST.idp_entity_id,
        destination: ACS,
        in_response_to: Some("_request"),
        assertions: &[GOOD],
    };

    type User = (Option<i64>, i64, Generation);
    const USER: User = (Some(1), 7, Generation(4));
    struct Checks;

    impl SamlProvider for Checks {
        fn sha256(&self, value: &str) -> Hash {
            if value == "_zero" {
                return ZERO;
            }
            // The contracts helper hashes these ASCII NCNames verbatim.
            let hex = setjoin_contracts::command::request_digest_v1(value);
            setjoin_contracts::ids::Digest::from_hex(&hex).unwrap().0
        }

        fn ct_eq(&self, a: Hash, b: Hash) -> bool {
            a == b
        }

        fn valid_acs(&self, url: &str) -> bool {
            crate::saml_assertion_window_provider!(@acs url)
        }
    }

    impl RecipientProvider for Checks {
        type User = User;

        fn require_direct_user(
            &self,
            user: &User,
            tenant: i64,
            owner: ActorId,
            generation: Generation,
        ) -> bool {
            *user == (Some(tenant), owner.get(), generation)
        }
    }

    type Guard = SamlAssertionAudiPinGuard<'static, Checks>;

    fn guard(limit: usize) -> Guard {
        Guard::new(1, &PINS, limit, Checks).unwrap()
    }

    fn expected() -> Expected<'static> {
        Expected {
            live: Observation {
                binding: FIRST,
                compromised: false,
                revoked: false,
                replay: None,
            },
            owner: ActorId::new(7).unwrap(),
            owner_generation: USER.2,
            request_id: "_request",
            assertion_id_digest: Checks.sha256(GOOD.assertion_id),
            skew_seconds: 0,
        }
    }

    fn observed(id: &str, end: i64) -> Observation<'static> {
        Observation {
            replay: Some(ReplayEvidence {
                assertion_id_digest: Checks.sha256(id),
                not_before: 100,
                not_on_or_after: end,
            }),
            ..expected().live
        }
    }

    fn spend(guard: &mut Guard, binding: Binding<'_>, id: &str, now: i64) -> Result<(), Denial> {
        let mut exp = expected();
        exp.live.binding = binding;
        exp.assertion_id_digest = Checks.sha256(id);
        let issuer = binding.idp_entity_id;
        let end = now.checked_add(100).unwrap();
        let response = VerifiedResponse {
            binding,
            issuer,
            assertions: &[Assertion {
                issuer,
                assertion_id: id,
                not_before: Some(now),
                not_on_or_after: Some(end),
                bearer_not_on_or_after: Some(end),
                ..GOOD
            }],
            ..RESPONSE
        };
        guard.consume(&USER, &exp, Some(&response), now)
    }

    #[test]
    fn only_trusted_bounded_registrations() {
        assert!(Guard::new(0, &PINS, 1, Checks).is_err());
        assert!(Guard::new(1, &[], 1, Checks).is_err());
        assert!(Guard::new(1, &[PIN, PIN], 1, Checks).is_err());
        assert!(Guard::new(1, &[PIN; MAX_REGISTRATIONS + 1], 1, Checks).is_err());
        for binding in [
            Binding {
                tenant_id: 2,
                ..FIRST
            },
            Binding {
                generation: Generation(0),
                ..FIRST
            },
            Binding {
                sp_entity_id: "http://sp.example/metadata",
                ..FIRST
            },
            Binding {
                idp_entity_id: "",
                ..FIRST
            },
        ] {
            assert!(Guard::new(1, &[Registration { binding, ..PIN }], 1, Checks).is_err());
        }
        for limit in [0, MAX_IDS_PER_TENANT / 2 + 1, usize::MAX] {
            assert!(matches!(
                Guard::new(1, &PINS, limit, Checks),
                Err(InvalidPolicy)
            ));
        }
        assert!(Guard::new(1, &PINS, MAX_IDS_PER_TENANT / 2, Checks).is_ok());
    }

    #[test]
    fn canonical_https_excludes_local_special_and_mapped_hosts() {
        for host in [
            "localhost",
            "sub.localhost",
            "localhost.",
            "localhost.:8443",
            "bad_label.example",
            "127.1",
            "0177.0.0.1",
            "0x08080808",
            "134744072",
            "0.1.2.3",
            "127.0.0.1:8443",
            "100.64.0.1",
            "10.0.0.1",
            "172.16.0.1",
            "192.168.0.1",
            "169.254.1.1",
            "192.0.2.1",
            "198.18.0.1",
            "224.0.0.1",
            "[::1]",
            "[::]",
            "[fc00::1]",
            "[fe80::1]",
            "[2001:db8::1]",
            "[2002::1]",
            "[::ffff:808:808]",
            "[::ffff:8.8.8.8]",
            "[::ffff:7f00:1]:8443",
            "[64:ff9b::808:808]",
            "user@sp.example",
            "sp.example:0",
        ] {
            assert!(!valid_pin(&Checks, &format!("https://{host}/acs")));
        }
        for url in [
            "http://sp.example/acs",
            "https://sp.example/../acs",
            "https://sp.example/acs#",
            "https://sp.example/%0c",
            "https://sp.example/%xx",
            "https://sp.example/\u{3164}",
        ] {
            assert!(!valid_pin(&Checks, url));
        }
        assert!(!valid_pin(&Checks, &format!("{ACS}{}", "x".repeat(2048))));
        assert!(valid_pin(&Checks, "https://8.8.8.8/acs"));
        assert!(valid_pin(
            &Checks,
            "https://[2606:4700:4700::1111]:8443/acs"
        ));
    }

    #[test]
    fn require_one_assertion_and_exact_issuer_audience_acs_and_request() {
        let mut g = guard(1);
        let check = |g: &mut Guard, response: &VerifiedResponse<'_>| {
            assert_eq!(
                g.consume(&USER, &expected(), Some(response), 100),
                Err(InvalidAssertion)
            );
        };
        assert_eq!(
            g.consume(&USER, &expected(), None, 100),
            Err(InvalidAssertion)
        );
        let other = Assertion {
            issuer: SECOND.idp_entity_id,
            ..GOOD
        };
        for bad in [
            VerifiedResponse {
                assertions: &[],
                ..RESPONSE
            },
            VerifiedResponse {
                assertions: &[GOOD, GOOD],
                ..RESPONSE
            },
            VerifiedResponse {
                assertions: &[GOOD, other],
                ..RESPONSE
            },
            VerifiedResponse {
                issuer: SECOND.idp_entity_id,
                ..RESPONSE
            },
            VerifiedResponse {
                destination: "https://sp.example/acs/",
                ..RESPONSE
            },
            VerifiedResponse {
                in_response_to: None,
                ..RESPONSE
            },
            VerifiedResponse {
                in_response_to: Some("_Request"),
                ..RESPONSE
            },
        ] {
            check(&mut g, &bad);
        }
        for bad in [
            other,
            Assertion {
                audience_restrictions: &[],
                ..GOOD
            },
            Assertion {
                audience_restrictions: &[&[]],
                ..GOOD
            },
            Assertion {
                audience_restrictions: &[&[SP, ACS]],
                ..GOOD
            },
            Assertion {
                audience_restrictions: &[&[SP], &[ACS]],
                ..GOOD
            },
            Assertion {
                audience_restrictions: &[&["https://sp.example/Metadata"]],
                ..GOOD
            },
            Assertion {
                recipient: "https://sp.example/ACS",
                ..GOOD
            },
            Assertion {
                in_response_to: None,
                ..GOOD
            },
            Assertion {
                in_response_to: Some("_other"),
                ..GOOD
            },
            Assertion {
                assertion_id: "_other",
                ..GOOD
            },
            Assertion {
                assertion_id: "_zero",
                ..GOOD
            },
        ] {
            check(
                &mut g,
                &VerifiedResponse {
                    assertions: &[bad],
                    ..RESPONSE
                },
            );
        }
        assert_eq!(g.consume(&USER, &expected(), Some(&RESPONSE), 100), Ok(()));
    }

    #[test]
    fn identifiers_are_bounded_and_digests_nonzero() {
        let mut g = guard(1);
        for invalid in [
            "",
            "1a",
            "_a:b",
            "_a\x0c",
            "_a\u{200b}",
            "_a\u{fe0f}",
            "_a\u{e0100}",
            "_a\u{115f}",
            "_a\u{1160}",
            "_a\u{3164}",
            "_a\u{ffa0}",
            "_a\u{a0}",
            &"x".repeat(513),
        ] {
            assert!(!xml_id(invalid));
        }
        assert!(xml_id(&"x".repeat(512)));
        let zero_request = VerifiedResponse {
            in_response_to: Some("_zero"),
            assertions: &[Assertion {
                in_response_to: Some("_zero"),
                ..GOOD
            }],
            ..RESPONSE
        };
        let exp = Expected {
            request_id: "_zero",
            ..expected()
        };
        assert_eq!(
            g.consume(&USER, &exp, Some(&zero_request), 100),
            Err(InvalidAssertion)
        );
        assert_eq!(spend(&mut g, FIRST, "_zero", 100), Err(InvalidAssertion));
        assert_eq!(g.observe(&observed("_zero", 150)), Err(InvalidAssertion));
        assert_eq!(g.observe(&observed("_one", i64::MAX)), Err(InvalidTime));
        assert_eq!(spend(&mut g, FIRST, "_one", 100), Ok(()));
    }

    #[test]
    fn wrong_binding_or_ineligible_actor_never_spends() {
        let mut g = guard(1);
        for binding in [
            Binding {
                tenant_id: 2,
                ..FIRST
            },
            Binding {
                generation: Generation(0),
                ..FIRST
            },
            Binding {
                sp_entity_id: ACS,
                ..FIRST
            },
            Binding {
                idp_entity_id: ACS,
                ..FIRST
            },
        ] {
            assert_eq!(
                g.observe(&Observation {
                    binding,
                    revoked: true,
                    ..observed("_assertion", 200)
                }),
                Err(InvalidBinding)
            );
            assert_eq!(
                g.consume(
                    &USER,
                    &expected(),
                    Some(&VerifiedResponse {
                        binding,
                        ..RESPONSE
                    }),
                    100
                ),
                Err(InvalidBinding)
            );
        }
        for user in [
            (None, 7, USER.2),
            (Some(2), 7, USER.2),
            (Some(1), 8, USER.2),
            (Some(1), 7, Generation(1)),
        ] {
            assert_eq!(
                g.consume(&user, &expected(), Some(&RESPONSE), 150),
                Err(Unauthorized)
            );
        }
        let zero = Expected {
            owner_generation: Generation(0),
            ..expected()
        };
        assert_eq!(
            g.consume(&(Some(1), 7, Generation(0)), &zero, Some(&RESPONSE), 150),
            Err(Unauthorized)
        );
        assert_eq!(g.consume(&USER, &expected(), Some(&RESPONSE), 100), Ok(()));
    }

    #[test]
    fn foreign_response_cannot_read_or_prevent_a_matching_latch() {
        let mut g = guard(1);
        let mut exp = expected();
        exp.live.revoked = true;
        let foreign = VerifiedResponse {
            binding: SECOND,
            ..RESPONSE
        };
        assert_eq!(
            g.consume(&USER, &exp, Some(&foreign), -1),
            Err(InvalidBinding)
        );
        assert_eq!(g.observe(&expected().live), Err(Revoked));
        assert_eq!(
            g.consume(&USER, &expected(), Some(&foreign), 100),
            Err(InvalidBinding)
        );
        assert_eq!(spend(&mut g, SECOND, "_one", 100), Ok(()));
    }

    #[test]
    fn terminal_evidence_precedes_authentication_policy_and_clock() {
        let mut g = guard(2);
        let mut exp = expected();
        exp.live.revoked = true;
        exp.owner_generation = Generation(0);
        exp.skew_seconds = -1;
        assert_eq!(g.consume(&USER, &exp, None, i64::MAX), Err(Revoked));
        assert_eq!(g.observe(&expected().live), Err(Revoked));
        exp.live.compromised = true;
        exp.live.replay = observed("_one", 200).replay;
        assert_eq!(g.consume(&USER, &exp, None, -1), Err(Compromised));
        assert_eq!(
            g.consume(&USER, &expected(), Some(&RESPONSE), 100),
            Err(Compromised)
        );
        assert_eq!(
            g.observe(&Observation {
                binding: Binding {
                    tenant_id: 3,
                    ..FIRST
                },
                ..exp.live
            }),
            Err(InvalidBinding)
        );
        assert_eq!(spend(&mut g, NEXT, "_one", 100), Err(Replay));
        assert_eq!(spend(&mut g, NEXT, "_two", 100), Ok(()));
        assert_eq!(spend(&mut g, SECOND, "_one", 100), Ok(()));
    }

    #[test]
    fn require_complete_bounded_windows_and_earliest_exclusive_expiry() {
        let mut g = guard(1);
        for bad in [
            Assertion {
                not_before: None,
                ..GOOD
            },
            Assertion {
                not_on_or_after: None,
                ..GOOD
            },
            Assertion {
                bearer_not_on_or_after: None,
                ..GOOD
            },
            Assertion {
                not_before: Some(-1),
                ..GOOD
            },
            Assertion {
                not_on_or_after: Some(100),
                ..GOOD
            },
            Assertion {
                not_on_or_after: Some(99),
                ..GOOD
            },
            Assertion {
                not_on_or_after: Some(i64::MAX),
                ..GOOD
            },
            Assertion {
                not_on_or_after: Some(101 + MAX_WINDOW_SECONDS),
                ..GOOD
            },
            Assertion {
                bearer_not_on_or_after: Some(i64::MAX),
                ..GOOD
            },
            Assertion {
                bearer_not_on_or_after: Some(100),
                ..GOOD
            },
        ] {
            let response = VerifiedResponse {
                assertions: &[bad],
                ..RESPONSE
            };
            assert_eq!(
                g.consume(&USER, &expected(), Some(&response), 100),
                Err(InvalidTime)
            );
        }
        let early = Assertion {
            not_on_or_after: Some(140),
            ..GOOD
        };
        assert_eq!(early.valid_until(140, 0), Err(InvalidTime));
        let exp = Expected {
            skew_seconds: 10,
            ..expected()
        };
        for now in [89, 190] {
            assert_eq!(
                g.consume(&USER, &exp, Some(&RESPONSE), now),
                Err(InvalidTime)
            );
        }
        assert_eq!(g.consume(&USER, &exp, Some(&RESPONSE), 90), Ok(()));
        assert_eq!(guard(1).consume(&USER, &exp, Some(&RESPONSE), 189), Ok(()));
    }

    #[test]
    fn invalid_policy_and_clocks_cannot_advance_or_reclaim() {
        let mut g = guard(2);
        assert_eq!(spend(&mut g, FIRST, "_first", 100), Ok(()));
        for skew_seconds in [-1, MAX_SKEW_SECONDS + 1, i64::MAX] {
            let exp = Expected {
                skew_seconds,
                ..expected()
            };
            assert_eq!(
                g.consume(&USER, &exp, Some(&RESPONSE), 1000),
                Err(InvalidPolicy)
            );
        }
        for now in [-1, 99, MAX_UNIX_SECONDS + 1, i64::MAX] {
            assert_eq!(
                g.consume(&USER, &expected(), Some(&RESPONSE), now),
                Err(InvalidTime)
            );
        }
        assert_eq!(spend(&mut g, FIRST, "_first", 110), Err(Replay));
        assert_eq!(g.consume(&USER, &expected(), Some(&RESPONSE), 110), Ok(()));
        assert_eq!(
            g.consume(&USER, &expected(), Some(&RESPONSE), -1),
            Err(Replay)
        );
    }

    #[test]
    fn per_issuer_quota_reclaims_only_expired_spends_and_fences_rollback() {
        let mut g = guard(2);
        let until = 200 + MAX_SKEW_SECONDS;
        assert_eq!(spend(&mut g, FIRST, "_one", 100), Ok(()));
        assert_eq!(spend(&mut g, NEXT, "_one", 150), Err(Replay));
        assert_eq!(spend(&mut g, NEXT, "_two", 150), Ok(()));
        assert_eq!(spend(&mut g, FIRST, "_three", until - 1), Err(Capacity));
        assert_eq!(spend(&mut g, SECOND, "_one", 50), Ok(()));
        assert_eq!(spend(&mut g, FIRST, "_one", until - 1), Err(Replay));
        assert_eq!(spend(&mut g, FIRST, "_three", until), Ok(()));
        assert_eq!(spend(&mut g, NEXT, "_two", until), Err(Replay));
        assert_eq!(spend(&mut g, NEXT, "_one", until - 1), Err(InvalidTime));
        assert_eq!(spend(&mut g, FIRST, "_one", until + 50), Ok(()));
    }

    #[test]
    fn clockless_replay_survives_stale_evidence_and_overflow_only_seals_its_issuer() {
        let mut g = guard(1);
        let exp = Expected {
            live: observed("_one", 160),
            skew_seconds: -1,
            ..expected()
        };
        assert_eq!(g.consume(&USER, &exp, None, -1), Err(Replay));
        assert_eq!(g.observe(&observed("_one", 150)), Err(Replay));
        assert_eq!(
            spend(&mut g, FIRST, "_one", 155 + MAX_SKEW_SECONDS),
            Err(Replay)
        );
        assert_eq!(g.observe(&observed("_two", 240)), Err(Capacity));
        assert_eq!(g.observe(&observed("_three", 180)), Err(Capacity));
        assert_eq!(spend(&mut g, SECOND, "_two", 100), Ok(()));
        let until = 240 + MAX_SKEW_SECONDS;
        assert_eq!(spend(&mut g, FIRST, "_two", until - 1), Err(Replay));
        assert_eq!(spend(&mut g, FIRST, "_fresh", until), Ok(()));
        assert_eq!(g.observe(&observed("_two", 240)), Err(Replay));
        assert_eq!(spend(&mut g, FIRST, "_other", until), Err(Capacity));
    }
}
