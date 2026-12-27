//! Bearer SubjectConfirmationData after pinned XML signature verification.
//! Serialize all registrations through one replay cache per tenant. Keep each
//! pin for its full registration generation. Restore revocations and spent IDs
//! from the durable authority before use, including after restart. Multiple
//! workers need shared atomic consumption before issuing a session.
//!
//! The verifier must reject ambiguous elements, bind issuer and audience to
//! the signed assertion and enforce all other SAML conditions. Never log the
//! projection, XML, registration, or provider diagnostics.
#![forbid(unsafe_code)]

use super::saml_assertion_window_guard::SamlProvider;
pub use super::saml_assertion_window_guard::{
    MAX_IDS_PER_TENANT, MAX_SKEW_SECONDS, MAX_WINDOW_SECONDS,
};
use setjoin_contracts::ids::{ActorId, Generation};
use std::net::{IpAddr, SocketAddr};

const MAX_URI_BYTES: usize = 2048;
const MAX_ID_BYTES: usize = 512;
type Hash = [u8; 32];

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Denied;

/// Trusted host adapter. Use `saml_recipient_pin_provider!(RecipientChecks)`
/// with the sibling provider's RustCrypto/URL dependencies and setjoin-authz.
pub trait RecipientProvider: SamlProvider {
    type User;

    fn require_direct_user(
        &self,
        user: &Self::User,
        tenant_id: i64,
        owner: ActorId,
        owner_generation: Generation,
    ) -> bool;
}

/// Reuse SHA-256, CtOutput and canonical URL validation (including
/// url::Host::parse) from the assertion window provider.
#[macro_export]
macro_rules! saml_recipient_pin_provider {
    ($name:ident) => {
        $crate::saml_assertion_window_provider!($name);

        impl $crate::saml_recipient_pin_guard::RecipientProvider for $name {
            type User = ::setjoin_authz::principals::UserPrincipal;

            fn require_direct_user(
                &self,
                user: &Self::User,
                tenant_id: i64,
                owner: ::setjoin_contracts::ids::ActorId,
                owner_generation: ::setjoin_contracts::ids::Generation,
            ) -> bool {
                user.domain_id() == Some(tenant_id)
                    && owner_generation != ::setjoin_contracts::ids::Generation(0)
                    && user.user() == owner
                    && user.generation() == owner_generation
                    && !user.is_guest()
                    && user.impersonator().is_none()
                    && user.agent_grant_id().is_none()
            }
        }
    };
}

#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Binding<'a> {
    pub tenant_id: i64,
    pub sp_entity_id: &'a str,
    pub idp_entity_id: &'a str,
    pub generation: Generation,
}

/// Authoritative state for this registration and SHA-256 of the exact
/// assertion ID. Never derive terminal flags from the incoming message.
#[derive(Clone, Copy)]
pub struct Observation<'a> {
    pub binding: Binding<'a>,
    pub assertion_id_digest: Hash,
    pub replayed: bool,
    pub idp_revoked: bool,
}

/// Chosen by the server. Missing SP request state must never select IdP mode.
#[derive(Clone, Copy)]
pub enum Flow<'a> {
    SpInitiated { request_id: &'a str },
    IdpInitiated,
}

/// The user generation is independent of the registration generation.
#[derive(Clone, Copy)]
pub struct Expected<'a> {
    pub live: Observation<'a>,
    pub owner: ActorId,
    pub owner_generation: Generation,
    pub flow: Flow<'a>,
    pub skew_seconds: i64,
}

/// Exact signed bearer fields and assertion IssueInstant in Unix seconds.
/// Require a present SubjectConfirmationData NotOnOrAfter. Take tenant and
/// generation from the registration used for verification, never from XML.
#[derive(Clone, Copy)]
pub struct SubjectConfirmationData<'a> {
    pub binding: Binding<'a>,
    pub assertion_id: &'a str,
    pub recipient: &'a str,
    pub in_response_to: Option<&'a str>,
    pub issued_at: i64,
    pub not_on_or_after: i64,
}

fn visible_uri(value: &str) -> bool {
    (1..=MAX_URI_BYTES).contains(&value.len()) && value.bytes().all(|b| b.is_ascii_graphic())
}

// Restrict XML IDs to the same ASCII NCName subset as the assertion guard.
fn xml_id(value: &str) -> bool {
    let mut bytes = value.bytes();
    value.len() <= MAX_ID_BYTES
        && bytes
            .next()
            .is_some_and(|b| b.is_ascii_alphabetic() || b == b'_')
        && bytes.all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.'))
}

// The provider requires a byte-exact URL round trip. Apply additional DNS
// and loopback exclusions to the original authority, including IPv6 literals.
fn valid_acs(provider: &impl SamlProvider, raw: &str) -> bool {
    if !visible_uri(raw)
        || raw.contains(['#', '\\', '"', '<', '>', '^', '`', '{', '|', '}'])
        || !provider.valid_acs(raw)
    {
        return false;
    }
    let Some((authority, _)) = raw.strip_prefix("https://").and_then(|s| s.split_once('/')) else {
        return false;
    };
    if authority.contains(['@', '%'])
        || raw.split('%').skip(1).any(|tail| {
            tail.get(..2)
                .filter(|s| s.bytes().all(|b| b.is_ascii_hexdigit()))
                .and_then(|pair| u8::from_str_radix(pair, 16).ok())
                .is_none_or(|byte| byte.is_ascii_control() || byte == b'\\')
        })
    {
        return false;
    }
    let Some(host) = authority
        .parse::<SocketAddr>()
        .ok()
        .map(|a| a.ip())
        .or_else(|| authority.trim_matches(['[', ']']).parse::<IpAddr>().ok())
    else {
        let Some(name) = authority.split(':').next() else {
            return false;
        };
        return name.len() <= 253
            && name.split('.').all(|label| {
                (1..=63).contains(&label.len())
                    && !label.eq_ignore_ascii_case("localhost")
                    && !label.starts_with('-')
                    && !label.ends_with('-')
                    && label
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b == b'-')
            });
    };
    match host.to_canonical() {
        IpAddr::V4(v4) => {
            !v4.is_loopback()
                && !v4.is_unspecified()
                && v4.octets()[0] != 0
                && !v4.is_link_local()
                && !v4.is_multicast()
                && !v4.is_broadcast()
        }
        IpAddr::V6(v6) => {
            !v6.is_loopback()
                && !v6.is_unspecified()
                && !v6.is_unicast_link_local()
                && !v6.is_multicast()
        }
    }
}

impl SubjectConfirmationData<'_> {
    fn fresh(&self, now: i64, skew: i64) -> bool {
        (0..=MAX_SKEW_SECONDS).contains(&skew)
            && self.issued_at >= 0
            && self
                .not_on_or_after
                .checked_sub(self.issued_at)
                .is_some_and(|ttl| (1..=MAX_WINDOW_SECONDS).contains(&ttl))
            && now
                .checked_add(skew)
                .is_some_and(|latest| self.issued_at <= latest)
            && self
                .not_on_or_after
                .checked_add(skew)
                .is_some_and(|end| now < end)
    }

    fn correlated(&self, provider: &impl SamlProvider, flow: Flow<'_>) -> bool {
        match (flow, self.in_response_to) {
            (Flow::SpInitiated { request_id }, Some(actual)) => {
                if !xml_id(request_id) || !xml_id(actual) {
                    return false;
                }
                let expected = provider.sha256(request_id);
                let got = provider.sha256(actual);
                !provider.ct_eq(expected, [0; 32]) && provider.ct_eq(expected, got)
            }
            (Flow::IdpInitiated, None) => true,
            _ => false,
        }
    }
}

struct Spent {
    issuer: Hash,
    assertion: Hash,
    expires_at: Option<i64>,
}

/// Tenant-wide replay cache. Normal consumed assertions expire at
/// `not_on_or_after + skew` (reclaimed monotonically via `last_now`);
/// authoritative out-of-band replay tombstones persist (`expires_at: None`).
pub struct ReplayCache {
    tenant_id: i64,
    limit: usize,
    spent: Vec<Spent>,
    last_now: i64,
}

impl ReplayCache {
    pub fn new(tenant_id: i64, limit: usize) -> Result<Self, Denied> {
        if tenant_id <= 0 || !(1..=MAX_IDS_PER_TENANT).contains(&limit) {
            return Err(Denied);
        }
        // A terminal observation must never depend on a later allocation.
        let mut spent = Vec::new();
        spent.try_reserve_exact(limit).map_err(|_| Denied)?;
        Ok(Self {
            tenant_id,
            limit,
            spent,
            last_now: 0,
        })
    }

    fn reclaim(&mut self, now: i64) {
        self.spent
            .retain(|entry| entry.expires_at.is_none_or(|until| until > now));
    }

    fn record(
        &mut self,
        issuer: Hash,
        assertion: Hash,
        expires_at: Option<i64>,
    ) -> Result<(), Denied> {
        if self.spent.len() >= self.limit {
            return Err(Denied);
        }
        self.spent.push(Spent {
            issuer,
            assertion,
            expires_at,
        });
        Ok(())
    }
}

pub struct SamlRecipientPinGuard<'a, P> {
    binding: Binding<'a>,
    acs_url: &'a str,
    issuer: Hash,
    provider: P,
    revoked: bool,
}

impl<'a, P: RecipientProvider> SamlRecipientPinGuard<'a, P> {
    /// Pin only from the trusted registration. Never rebuild from a response.
    pub fn new(binding: Binding<'a>, acs_url: &'a str, provider: P) -> Result<Self, Denied> {
        if binding.tenant_id <= 0
            || binding.generation == Generation(0)
            || !visible_uri(binding.sp_entity_id)
            || !visible_uri(binding.idp_entity_id)
            || !valid_acs(&provider, acs_url)
        {
            return Err(Denied);
        }
        let issuer = provider.sha256(binding.idp_entity_id);
        if provider.ct_eq(issuer, [0; 32]) {
            return Err(Denied);
        }
        Ok(Self {
            binding,
            acs_url,
            issuer,
            provider,
            revoked: false,
        })
    }

    /// Apply trusted evidence even without a user, policy, clock or response.
    /// A refusal can commit both fences. A success grants no admission.
    pub fn observe(
        &mut self,
        cache: &mut ReplayCache,
        live: &Observation<'_>,
    ) -> Result<(), Denied> {
        if self.binding != live.binding || cache.tenant_id != self.binding.tenant_id {
            return Err(Denied);
        }
        self.revoked |= live.idp_revoked;
        let id = live.assertion_id_digest;
        if self.provider.ct_eq(id, [0; 32]) {
            return Err(Denied);
        }
        // Compare every entry at full width, independent of the hit position.
        let mut seen = false;
        for entry in &cache.spent {
            seen |= self.provider.ct_eq(entry.issuer, self.issuer)
                & self.provider.ct_eq(entry.assertion, id);
        }
        if live.replayed && !seen {
            cache.reclaim(cache.last_now);
            cache.record(self.issuer, id, None)?;
        }
        if self.revoked || seen || live.replayed {
            return Err(Denied);
        }
        Ok(())
    }

    /// Sample trusted Unix seconds and consume under the same tenant lock.
    /// Route unrelated authority updates directly through `observe`.
    pub fn consume(
        &mut self,
        cache: &mut ReplayCache,
        user: &P::User,
        expected: &Expected<'_>,
        data: &SubjectConfirmationData<'_>,
        now: i64,
    ) -> Result<(), Denied> {
        self.observe(cache, &expected.live)?;
        if data.binding != self.binding {
            return Err(Denied);
        }
        if now < 0
            || now < cache.last_now
            || !data.fresh(now, expected.skew_seconds)
            || expected.owner_generation == Generation(0)
            || !self.provider.require_direct_user(
                user,
                self.binding.tenant_id,
                expected.owner,
                expected.owner_generation,
            )
            || data.recipient != self.acs_url
            || !data.correlated(&self.provider, expected.flow)
            || !xml_id(data.assertion_id)
        {
            return Err(Denied);
        }
        let id = self.provider.sha256(data.assertion_id);
        if self.provider.ct_eq(id, [0; 32])
            || !self.provider.ct_eq(id, expected.live.assertion_id_digest)
        {
            return Err(Denied);
        }
        let expires_at = data
            .not_on_or_after
            .checked_add(expected.skew_seconds)
            .ok_or(Denied)?;
        cache.reclaim(now);
        cache.record(self.issuer, id, Some(expires_at))?;
        cache.last_now = now;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::Cell;

    const BINDING: Binding<'static> = Binding {
        tenant_id: 1,
        sp_entity_id: "urn:example:sp",
        idp_entity_id: "urn:example:idp",
        generation: Generation(3),
    };
    const ACS: &str = "https://sp.example/acs";
    const DATA: SubjectConfirmationData<'static> = SubjectConfirmationData {
        binding: BINDING,
        recipient: ACS,
        in_response_to: Some("_request"),
        assertion_id: "_assertion",
        issued_at: 100,
        not_on_or_after: 200,
    };
    type User = (Option<i64>, i64, Generation);
    const USER: User = (Some(1), 7, Generation(2));

    #[derive(Default)]
    struct Checks {
        comparisons: Cell<usize>,
        authorizations: Cell<usize>,
    }

    // As in the sibling assertion guard, the contracts digest gives SHA-256
    // for these ASCII fixtures. Exercise the host URL parser directly.
    impl SamlProvider for Checks {
        fn sha256(&self, value: &str) -> Hash {
            if value == "_zero" {
                return [0; 32];
            }
            let hex = setjoin_contracts::command::request_digest_v1(value);
            setjoin_contracts::ids::Digest::from_hex(&hex).unwrap().0
        }

        fn ct_eq(&self, left: Hash, right: Hash) -> bool {
            self.comparisons.set(self.comparisons.get() + 1);
            left == right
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
            self.authorizations.set(self.authorizations.get() + 1);
            *user == (Some(tenant), owner.get(), generation)
        }
    }

    fn pin() -> SamlRecipientPinGuard<'static, Checks> {
        SamlRecipientPinGuard::new(BINDING, ACS, Checks::default()).unwrap()
    }

    fn expected() -> Expected<'static> {
        Expected {
            live: Observation {
                binding: BINDING,
                assertion_id_digest: Checks::default().sha256(DATA.assertion_id),
                replayed: false,
                idp_revoked: false,
            },
            owner: ActorId::new(7).unwrap(),
            owner_generation: USER.2,
            flow: Flow::SpInitiated {
                request_id: "_request",
            },
            skew_seconds: 10,
        }
    }

    #[test]
    fn invalid_registrations_and_tenant_limits_fail_closed() {
        for binding in [
            Binding {
                tenant_id: 0,
                ..BINDING
            },
            Binding {
                tenant_id: -1,
                ..BINDING
            },
            Binding {
                generation: Generation(0),
                ..BINDING
            },
            Binding {
                idp_entity_id: "_zero",
                ..BINDING
            },
        ] {
            assert!(SamlRecipientPinGuard::new(binding, ACS, Checks::default()).is_err());
        }
        for (tenant, limit) in [
            (0, 1),
            (-1, 1),
            (1, 0),
            (1, MAX_IDS_PER_TENANT + 1),
            (1, usize::MAX),
        ] {
            assert!(ReplayCache::new(tenant, limit).is_err());
        }
        assert!(ReplayCache::new(1, MAX_IDS_PER_TENANT).is_ok());
    }

    #[test]
    fn pin_rejects_unsafe_urls_even_if_equal_to_recipient() {
        for url in [
            "",
            "http://sp.example/acs",
            "HTTPS://sp.example/acs",
            "https://@sp.example/acs",
            "https://user@sp.example/acs",
            "https://sp.example/acs#",
            "https://sp.example/acs#fragment",
            "https://sp.example./acs",
            "https://sp..example/acs",
            "https://xn--.example/acs",
            "https://localhost/acs",
            "https://a.localhost:8443/acs",
            "https://localhost./acs",
            "https://127.0.0.1/acs",
            "https://[::1]:8443/acs",
            "https://192.0.2/acs",
            "https://0xc0000201/acs",
            "https://192.0.002.1/acs",
            "https://3221225985/acs",
            "https://sp.example:0/acs",
            "https://sp.example:443/acs",
            "https://%73p.example/acs",
            "https://sp.example/../acs",
            "https://sp.example/%2e/acs",
            "https://sp.example/\\acs",
            "https://sp.example/\tacs",
            "https://sp.example/%0d",
            "https://sp.example/%",
            &format!("{ACS}{}", "x".repeat(MAX_URI_BYTES)),
        ] {
            assert!(SamlRecipientPinGuard::new(BINDING, url, Checks::default()).is_err());
        }
        for url in [
            ACS,
            "https://sp.example:8443/acs",
            "https://192.0.2.1/acs",
            "https://[2001:db8::1]/acs",
        ] {
            assert!(SamlRecipientPinGuard::new(BINDING, url, Checks::default()).is_ok());
        }
    }

    #[test]
    fn exact_recipient_and_explicit_flow_are_mandatory() {
        let mut guard = pin();
        let mut cache = ReplayCache::new(1, 2).unwrap();
        for recipient in [
            "https://sp.example/acs/",
            "https://sp.example/ACS",
            "https://SP.example/acs",
            "https://sp.example:443/acs",
            "https://sp.example/acs?x",
            "https://sp.example/%61cs",
        ] {
            let data = SubjectConfirmationData { recipient, ..DATA };
            assert_eq!(
                guard.consume(&mut cache, &USER, &expected(), &data, 100),
                Err(Denied)
            );
        }
        for in_response_to in [None, Some(""), Some("_Request"), Some("_request2")] {
            let data = SubjectConfirmationData {
                in_response_to,
                ..DATA
            };
            assert_eq!(
                guard.consume(&mut cache, &USER, &expected(), &data, 100),
                Err(Denied)
            );
        }
        let idp = Expected {
            flow: Flow::IdpInitiated,
            ..expected()
        };
        assert_eq!(
            guard.consume(&mut cache, &USER, &idp, &DATA, 100),
            Err(Denied)
        );
        let unsolicited = SubjectConfirmationData {
            in_response_to: None,
            ..DATA
        };
        assert_eq!(
            guard.consume(&mut cache, &USER, &idp, &unsolicited, 100),
            Ok(())
        );
    }

    #[test]
    fn bounded_visible_entities_and_xml_ids_only() {
        let mut guard = pin();
        let mut cache = ReplayCache::new(1, 1).unwrap();
        for bad in [
            "",
            "x y",
            "a\0",
            "a\u{85}",
            "a\u{202e}",
            "a\u{34f}",
            "a\u{200d}",
            "a\u{115f}",
            "a\u{1160}",
            "a\u{3164}",
            "a\u{ffa0}",
            "a\u{fe00}",
            "a\u{fe0f}",
            "a\u{e0100}",
            "a\u{e0fff}",
            &"a".repeat(MAX_URI_BYTES + 1),
        ] {
            let binding = Binding {
                sp_entity_id: bad,
                ..BINDING
            };
            assert!(SamlRecipientPinGuard::new(binding, ACS, Checks::default()).is_err());
            let data = SubjectConfirmationData {
                in_response_to: Some(bad),
                ..DATA
            };
            let request = Expected {
                flow: Flow::SpInitiated { request_id: bad },
                ..expected()
            };
            assert_eq!(
                guard.consume(&mut cache, &USER, &request, &data, 100),
                Err(Denied)
            );
        }
        for bad in [
            "",
            "9id",
            "a:b",
            "_\n",
            "x\u{3164}",
            &"x".repeat(MAX_ID_BYTES + 1),
        ] {
            let mut request = expected();
            request.live.assertion_id_digest = guard.provider.sha256(bad);
            let data = SubjectConfirmationData {
                assertion_id: bad,
                ..DATA
            };
            assert_eq!(
                guard.consume(&mut cache, &USER, &request, &data, 100),
                Err(Denied)
            );
        }
        assert!(cache.spent.is_empty());
    }

    #[test]
    fn checked_skew_and_exclusive_deadline_never_clamp() {
        for (skew, now, admitted) in [
            (0, 99, false),
            (0, 100, true),
            (0, 199, true),
            (0, 200, false),
            (10, 89, false),
            (10, 90, true),
            (10, 209, true),
            (10, 210, false),
            (MAX_SKEW_SECONDS, 0, true),
            (MAX_SKEW_SECONDS, -1, false),
        ] {
            let mut cache = ReplayCache::new(1, 1).unwrap();
            let request = Expected {
                skew_seconds: skew,
                ..expected()
            };
            assert_eq!(
                pin()
                    .consume(&mut cache, &USER, &request, &DATA, now)
                    .is_ok(),
                admitted
            );
        }
        let mut cache = ReplayCache::new(1, 1).unwrap();
        let mut guard = pin();
        for (issued_at, not_on_or_after, skew, now) in [
            (100, 200, -1, 150),
            (100, 200, MAX_SKEW_SECONDS + 1, 150),
            (100, 200, i64::MAX, 150),
            (-1, 200, 0, 150),
            (100, 100, 10, 100),
            (100, 99, 10, 100),
            (0, MAX_WINDOW_SECONDS + 1, 0, 150),
            (100, i64::MIN, 10, 150),
            (i64::MAX - 20, i64::MAX, 10, i64::MAX - 20),
            (i64::MAX - 20, i64::MAX - 10, 10, i64::MAX - 5),
        ] {
            let data = SubjectConfirmationData {
                issued_at,
                not_on_or_after,
                ..DATA
            };
            let request = Expected {
                skew_seconds: skew,
                ..expected()
            };
            assert_eq!(
                guard.consume(&mut cache, &USER, &request, &data, now),
                Err(Denied)
            );
        }
        assert_eq!(cache.last_now, 0);
        assert_eq!(
            guard.consume(&mut cache, &USER, &expected(), &DATA, 100),
            Ok(())
        );
    }

    #[test]
    fn only_matching_authority_can_read_or_set_fences() {
        let mut guard = pin();
        let mut cache = ReplayCache::new(1, 2).unwrap();
        let terminal = Observation {
            replayed: true,
            idp_revoked: true,
            ..expected().live
        };
        let mut foreign = ReplayCache::new(2, 1).unwrap();
        let before = guard.provider.comparisons.get();
        assert_eq!(guard.observe(&mut foreign, &terminal), Err(Denied));
        assert!(foreign.spent.is_empty());
        for binding in [
            Binding {
                tenant_id: 2,
                ..BINDING
            },
            Binding {
                sp_entity_id: "urn:example:SP",
                ..BINDING
            },
            Binding {
                idp_entity_id: "urn:example:Idp",
                ..BINDING
            },
            Binding {
                generation: Generation(0),
                ..BINDING
            },
            Binding {
                generation: Generation(4),
                ..BINDING
            },
        ] {
            let live = Observation {
                binding,
                ..terminal
            };
            assert_eq!(guard.observe(&mut cache, &live), Err(Denied));
            let data = SubjectConfirmationData { binding, ..DATA };
            let request = Expected { live, ..expected() };
            assert_eq!(
                guard.consume(&mut cache, &USER, &request, &data, 100),
                Err(Denied)
            );
        }
        assert_eq!(guard.provider.comparisons.get(), before);
        assert!(!guard.revoked);
        assert!(cache.spent.is_empty());
        // Matching authoritative evidence still latches even if assertion data binding mismatches.
        let mismatch_data = SubjectConfirmationData {
            binding: Binding {
                tenant_id: 2,
                ..BINDING
            },
            ..DATA
        };
        let matching_live = Expected {
            live: terminal,
            ..expected()
        };
        assert_eq!(
            guard.consume(&mut cache, &USER, &matching_live, &mismatch_data, 100),
            Err(Denied)
        );
        assert!(guard.revoked);
        assert_eq!(cache.spent.len(), 1);
        let before = guard.provider.comparisons.get();
        let wrong = Observation {
            binding: Binding {
                tenant_id: 2,
                ..BINDING
            },
            ..terminal
        };
        assert_eq!(guard.observe(&mut cache, &wrong), Err(Denied));
        assert_eq!(guard.provider.comparisons.get(), before);
    }

    #[test]
    fn terminal_facts_survive_bad_clock_policy_principal_and_stale_snapshots() {
        for (replayed, idp_revoked) in [(true, false), (false, true), (true, true)] {
            let mut guard = pin();
            let mut cache = ReplayCache::new(1, 3).unwrap();
            let mut bad = expected();
            bad.live.replayed = replayed;
            bad.live.idp_revoked = idp_revoked;
            bad.skew_seconds = MAX_SKEW_SECONDS + 1;
            bad.owner_generation = Generation(0);
            let invalid = SubjectConfirmationData {
                recipient: "",
                ..DATA
            };
            assert_eq!(
                guard.consume(&mut cache, &(None, 7, USER.2), &bad, &invalid, -1),
                Err(Denied)
            );
            assert_eq!(
                guard.consume(&mut cache, &USER, &expected(), &DATA, 100),
                Err(Denied)
            );
            assert_eq!(guard.provider.authorizations.get(), 0);
            assert_eq!(cache.last_now, 0);
            assert_eq!(guard.revoked, idp_revoked);
            assert_eq!(cache.spent.len(), usize::from(replayed));

            // A second independent observation must stick even behind a fence.
            let both = Observation {
                replayed: true,
                idp_revoked: true,
                ..expected().live
            };
            assert_eq!(guard.observe(&mut cache, &both), Err(Denied));
            assert_eq!(cache.spent.len(), 1);
            let next = Observation {
                assertion_id_digest: [9; 32],
                ..expected().live
            };
            assert_eq!(guard.observe(&mut cache, &next), Err(Denied));
        }
        let mut guard = pin();
        let mut cache = ReplayCache::new(1, 2).unwrap();
        let revoked = Observation {
            assertion_id_digest: [0; 32],
            idp_revoked: true,
            ..expected().live
        };
        assert_eq!(guard.observe(&mut cache, &revoked), Err(Denied));
        assert_eq!(guard.observe(&mut cache, &expected().live), Err(Denied));
    }

    #[test]
    fn refuses_zero_mismatch_and_ineligible_user_without_consuming() {
        let mut guard = pin();
        let mut cache = ReplayCache::new(1, 2).unwrap();
        for user in [
            (None, 7, USER.2),
            (Some(2), 7, USER.2),
            (Some(1), 8, USER.2),
            (Some(1), 7, Generation(1)),
        ] {
            assert_eq!(
                guard.consume(&mut cache, &user, &expected(), &DATA, 150),
                Err(Denied)
            );
        }
        let zero = Expected {
            owner_generation: Generation(0),
            ..expected()
        };
        assert_eq!(
            guard.consume(&mut cache, &(Some(1), 7, Generation(0)), &zero, &DATA, 150),
            Err(Denied)
        );
        for digest in [[0; 32], [1; 32]] {
            let mut request = expected();
            request.live.assertion_id_digest = digest;
            assert_eq!(
                guard.consume(&mut cache, &USER, &request, &DATA, 150),
                Err(Denied)
            );
        }
        let data = SubjectConfirmationData {
            assertion_id: "_zero",
            ..DATA
        };
        assert_eq!(
            guard.consume(&mut cache, &USER, &expected(), &data, 150),
            Err(Denied)
        );
        assert_eq!(cache.last_now, 0);
        assert!(cache.spent.is_empty());
        assert_eq!(
            guard.consume(&mut cache, &USER, &expected(), &DATA, 100),
            Ok(())
        );
        assert_eq!(format!("{Denied:?}"), "Denied");
    }

    #[test]
    fn tenant_cache_scans_all_entries_and_never_evicts_or_rewinds() {
        let mut guard = pin();
        let mut cache = ReplayCache::new(1, 3).unwrap();
        let mut request = expected();
        for (index, assertion_id) in ["_first", "_second", "_third"].into_iter().enumerate() {
            request.live.assertion_id_digest = guard.provider.sha256(assertion_id);
            let data = SubjectConfirmationData {
                assertion_id,
                ..DATA
            };
            if index > 0 {
                assert_eq!(
                    guard.consume(&mut cache, &USER, &request, &data, 99),
                    Err(Denied)
                );
            }
            assert_eq!(
                guard.consume(&mut cache, &USER, &request, &data, 100),
                Ok(())
            );
        }
        // While entries remain unexpired (now = 150 < 200), replay scans every
        // entry at full width and a full cache rejects a fourth live assertion.
        for assertion_id in ["_first", "_second", "_third"] {
            request.live.assertion_id_digest = guard.provider.sha256(assertion_id);
            let live_replay = SubjectConfirmationData {
                assertion_id,
                ..DATA
            };
            guard.provider.comparisons.set(0);
            assert_eq!(
                guard.consume(&mut cache, &USER, &request, &live_replay, 150),
                Err(Denied)
            );
            assert_eq!(guard.provider.comparisons.get(), 7);
        }
        request.live.assertion_id_digest = guard.provider.sha256("_fresh");
        let fresh_while_full = SubjectConfirmationData {
            assertion_id: "_fresh",
            ..DATA
        };
        assert_eq!(
            guard.consume(&mut cache, &USER, &request, &fresh_while_full, 150),
            Err(Denied)
        );
        assert_eq!(cache.spent.len(), 3);
        assert_eq!(cache.last_now, 100);
        // Once prior entries expire (now = 350 >= 200), consume reclaims them
        // instead of permanently locking out the tenant.
        let renewed = SubjectConfirmationData {
            assertion_id: "_fresh",
            issued_at: 300,
            not_on_or_after: 400,
            ..DATA
        };
        assert_eq!(
            guard.consume(&mut cache, &USER, &request, &renewed, 350),
            Ok(())
        );
        assert_eq!(cache.spent.len(), 1);
        assert_eq!(cache.last_now, 350);
    }

    #[test]
    fn issuer_replay_survives_rotation_and_shares_only_the_tenant_budget() {
        let mut cache = ReplayCache::new(1, 2).unwrap();
        assert_eq!(
            pin().consume(&mut cache, &USER, &expected(), &DATA, 100),
            Ok(())
        );
        for (binding, admitted) in [
            (
                Binding {
                    generation: Generation(4),
                    ..BINDING
                },
                false,
            ),
            (
                Binding {
                    sp_entity_id: "urn:example:other",
                    ..BINDING
                },
                false,
            ),
            (
                Binding {
                    idp_entity_id: "urn:example:other",
                    ..BINDING
                },
                true,
            ),
            (
                Binding {
                    idp_entity_id: "urn:example:third",
                    ..BINDING
                },
                false,
            ),
        ] {
            let mut guard = SamlRecipientPinGuard::new(binding, ACS, Checks::default()).unwrap();
            let mut request = expected();
            request.live.binding = binding;
            let data = SubjectConfirmationData { binding, ..DATA };
            assert_eq!(
                guard
                    .consume(&mut cache, &USER, &request, &data, 100)
                    .is_ok(),
                admitted
            );
        }
        assert_eq!(cache.spent.len(), 2);
    }
}
