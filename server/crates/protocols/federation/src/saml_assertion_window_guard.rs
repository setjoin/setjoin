//! SP-initiated SAML 2.0 admission after pinned XML signature verification.
//! Keep one guard per configured tenant across all IdPs and requests. Sample
//! trusted Unix seconds under the same lock as consumption. A process-local
//! cache cannot replace durable atomic consumption across replicas or restarts.
#![forbid(unsafe_code)]

use std::collections::HashMap;

pub const MAX_SKEW_SECONDS: i64 = 180;
pub const MAX_WINDOW_SECONDS: i64 = 24 * 60 * 60;
pub const MAX_IDS_PER_TENANT: usize = 4096;
const MAX_ID_BYTES: usize = 512;
const MAX_URI_BYTES: usize = 2048;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Denied;

/// Resolve from the live registration and the outstanding browser request.
#[derive(Clone, Copy)]
pub struct Expected<'a> {
    pub tenant_id: i64,
    pub idp_id: &'a str,
    pub expected_audience: &'a str,
    pub expected_acs_url: &'a str,
    pub request_id: &'a str,
}

/// Evidence from the verifier for the exact Assertion being consumed.
/// Use None for an unsigned assertion, a response-only signature or any
/// verification failure. Never derive this evidence from XML fields alone.
#[derive(Clone, Copy)]
pub struct VerifiedSignature<'a> {
    pub signature_method: &'a str,
    pub digest_method: &'a str,
}

impl VerifiedSignature<'_> {
    fn allowed(self) -> bool {
        matches!(
            self.signature_method,
            "http://www.w3.org/2001/04/xmldsig-more#rsa-sha256"
                | "http://www.w3.org/2001/04/xmldsig-more#rsa-sha384"
                | "http://www.w3.org/2001/04/xmldsig-more#rsa-sha512"
                | "http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha256"
                | "http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha384"
        ) && matches!(
            self.digest_method,
            "http://www.w3.org/2001/04/xmlenc#sha256"
                | "http://www.w3.org/2001/04/xmldsig-more#sha384"
                | "http://www.w3.org/2001/04/xmlenc#sha512"
        )
    }
}

/// Read only the canonical signed assertion. Bind its issuer to the tenant
/// registration used for verification. Supply the bearer Recipient and
/// InResponseTo, and the earliest exclusive expiry across all conditions.
/// Reject ambiguous claims and conflicting response fields before projection.
#[derive(Clone, Copy)]
pub struct Assertion<'a> {
    pub tenant_id: i64,
    pub idp_id: &'a str,
    pub audience: &'a str,
    pub acs_url: &'a str,
    pub in_response_to: &'a str,
    pub assertion_id: &'a str,
    pub not_before: i64,
    pub not_on_or_after: i64,
    pub signature: Option<VerifiedSignature<'a>>,
}

impl Assertion<'_> {
    fn valid_until(&self, now: i64, skew: i64) -> Result<i64, Denied> {
        let latest_start = now.checked_add(skew).ok_or(Denied)?;
        let expires = self.not_on_or_after.checked_add(skew).ok_or(Denied)?;
        let duration = self
            .not_on_or_after
            .checked_sub(self.not_before)
            .ok_or(Denied)?;
        if self.not_before < 0
            || !(1..=MAX_WINDOW_SECONDS).contains(&duration)
            || latest_start < self.not_before
            || now >= expires
        {
            return Err(Denied);
        }
        Ok(expires)
    }
}

/// Trusted host primitives. Use the RustCrypto and URL adapter below.
pub trait SamlProvider {
    fn sha256(&self, value: &str) -> [u8; 32];
    fn ct_eq(&self, left: [u8; 32], right: [u8; 32]) -> bool;
    fn valid_acs(&self, url: &str) -> bool;
}

/// Define a provider in a host with sha2 0.10 (digest's mac feature enabled
/// via hmac 0.12) and url 2. Federation lacks these runtime dependencies.
/// Invoke as `setjoin_federation::saml_assertion_window_provider!(SamlChecks);`
#[macro_export]
macro_rules! saml_assertion_window_provider {
    ($name:ident) => {
        pub struct $name;

        impl $crate::saml_assertion_window_guard::SamlProvider for $name {
            fn sha256(&self, value: &str) -> [u8; 32] {
                use ::sha2::{Digest, Sha256};
                Sha256::digest(value.as_bytes()).into()
            }

            fn ct_eq(&self, left: [u8; 32], right: [u8; 32]) -> bool {
                use ::sha2::{digest::CtOutput, Sha256};
                CtOutput::<Sha256>::new(left.into()) == CtOutput::new(right.into())
            }

            fn valid_acs(&self, url: &str) -> bool {
                $crate::saml_assertion_window_provider!(@acs url)
            }
        }
    };
    (@acs $raw:expr) => {{
        // Require canonical HTTPS so URL normalization cannot hide alternate
        // IPv4 spellings, escaped hosts, empty userinfo or path traversal.
        ::url::Url::parse($raw).is_ok_and(|url| {
            url.scheme() == "https"
                && url.as_str() == $raw
                && url.username().is_empty()
                && url.password().is_none()
                && url.fragment().is_none()
                && url.port() != Some(0)
                && url.host_str().is_some_and(|host| ::url::Host::parse(host).is_ok())
        })
    }};
}

// Entity IDs and audience URIs are opaque, case-sensitive ASCII strings.
fn visible_uri(value: &str) -> bool {
    (1..=MAX_URI_BYTES).contains(&value.len()) && value.bytes().all(|byte| byte.is_ascii_graphic())
}

// Request and assertion IDs use the ASCII subset of XML NCName.
fn xml_id(value: &str) -> bool {
    let mut bytes = value.bytes();
    value.len() <= MAX_ID_BYTES
        && bytes
            .next()
            .is_some_and(|b| b.is_ascii_alphabetic() || b == b'_')
        && bytes.all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.'))
}

pub struct SamlAssertionWindowGuard<P> {
    tenant_id: i64,
    skew_seconds: i64,
    capacity: usize,
    last_now: i64,
    provider: P,
    // Keyed by (sha256(idp_id), sha256(assertion_id)) to isolate independent IdPs.
    used_until: HashMap<([u8; 32], [u8; 32]), i64>,
}

impl<P: SamlProvider> SamlAssertionWindowGuard<P> {
    pub fn new(
        tenant_id: i64,
        skew_seconds: i64,
        capacity: usize,
        provider: P,
    ) -> Result<Self, Denied> {
        if tenant_id <= 0
            || !(0..=MAX_SKEW_SECONDS).contains(&skew_seconds)
            || !(1..=MAX_IDS_PER_TENANT).contains(&capacity)
        {
            return Err(Denied);
        }
        Ok(Self {
            tenant_id,
            skew_seconds,
            capacity,
            last_now: 0,
            provider,
            used_until: HashMap::new(),
        })
    }

    /// Check and consume in one critical section. A refusal reveals neither
    /// the failing field nor whether this assertion was seen before.
    pub fn consume(
        &mut self,
        expected: &Expected<'_>,
        assertion: &Assertion<'_>,
        now: i64,
    ) -> Result<(), Denied> {
        if expected.tenant_id != self.tenant_id
            || assertion.tenant_id != self.tenant_id
            || !visible_uri(expected.idp_id)
            || assertion.idp_id != expected.idp_id
            || !xml_id(assertion.assertion_id)
        {
            return Err(Denied);
        }
        // Check the replay cache unconditionally before clock, horizon, URL,
        // or InResponseTo work. Stored entries always have expires >= 1.
        let key = (
            self.provider.sha256(assertion.idp_id),
            self.provider.sha256(assertion.assertion_id),
        );
        if self.used_until.get(&key).is_some_and(|until| *until > now) {
            return Err(Denied);
        }
        if now < 0 || now < self.last_now {
            return Err(Denied);
        }
        let expires = assertion.valid_until(now, self.skew_seconds)?;
        if !assertion.signature.is_some_and(VerifiedSignature::allowed)
            || !visible_uri(expected.expected_audience)
            || !visible_uri(expected.expected_acs_url)
            || assertion.audience != expected.expected_audience
            || assertion.acs_url != expected.expected_acs_url
            || !xml_id(expected.request_id)
            || !xml_id(assertion.in_response_to)
            || !self.provider.valid_acs(expected.expected_acs_url)
            || !self.provider.ct_eq(
                self.provider.sha256(expected.request_id),
                self.provider.sha256(assertion.in_response_to),
            )
        {
            return Err(Denied);
        }

        // Fence clock rollback before any expiry removal, even if a later
        // allocation fails. Never evict a live entry to make room.
        self.last_now = now;
        if self.used_until.len() >= self.capacity {
            self.used_until.retain(|_, until| *until > now);
            if self.used_until.len() >= self.capacity {
                return Err(Denied);
            }
        }
        self.used_until.try_reserve(1).map_err(|_| Denied)?;
        self.used_until.insert(key, expires);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // Only the host can import RustCrypto directly. Use the contracts
    // digest for these ASCII fixtures and exercise the same URL adapter.
    struct TestProvider;

    impl SamlProvider for TestProvider {
        fn sha256(&self, value: &str) -> [u8; 32] {
            let hex = setjoin_contracts::command::request_digest_v1(value);
            setjoin_contracts::ids::Digest::from_hex(&hex).unwrap().0
        }

        fn ct_eq(&self, left: [u8; 32], right: [u8; 32]) -> bool {
            left == right
        }

        fn valid_acs(&self, url: &str) -> bool {
            saml_assertion_window_provider!(@acs url)
        }
    }

    fn guard(skew: i64, capacity: usize) -> SamlAssertionWindowGuard<TestProvider> {
        SamlAssertionWindowGuard::new(1, skew, capacity, TestProvider).unwrap()
    }

    const EXPECTED: Expected<'static> = Expected {
        tenant_id: 1,
        idp_id: "urn:example:idp",
        expected_audience: "urn:example:sp",
        expected_acs_url: "https://sp.example/acs",
        request_id: "_request",
    };
    const SIGNATURE: VerifiedSignature<'static> = VerifiedSignature {
        signature_method: "http://www.w3.org/2001/04/xmldsig-more#rsa-sha256",
        digest_method: "http://www.w3.org/2001/04/xmlenc#sha256",
    };
    const GOOD: Assertion<'static> = Assertion {
        tenant_id: 1,
        idp_id: EXPECTED.idp_id,
        audience: EXPECTED.expected_audience,
        acs_url: EXPECTED.expected_acs_url,
        in_response_to: EXPECTED.request_id,
        assertion_id: "_assertion",
        not_before: 100,
        not_on_or_after: 200,
        signature: Some(SIGNATURE),
    };

    #[test]
    fn rejects_out_of_range_policy_without_clamping() {
        for (tenant, skew, capacity) in [
            (0, 0, 1),
            (-1, 0, 1),
            (1, -1, 1),
            (1, MAX_SKEW_SECONDS + 1, 1),
            (1, 0, 0),
            (1, 0, MAX_IDS_PER_TENANT + 1),
        ] {
            assert!(SamlAssertionWindowGuard::new(tenant, skew, capacity, TestProvider).is_err());
        }
        assert!(guard(MAX_SKEW_SECONDS, MAX_IDS_PER_TENANT)
            .consume(&EXPECTED, &GOOD, 0)
            .is_ok());
    }

    #[test]
    fn start_is_inclusive_and_end_exclusive_even_with_skew() {
        for (skew, now, accepted) in [
            (0, 99, false),
            (0, 100, true),
            (0, 199, true),
            (0, 200, false),
            (10, 89, false),
            (10, 90, true),
            (10, 209, true),
            (10, 210, false),
        ] {
            assert_eq!(
                guard(skew, 1).consume(&EXPECTED, &GOOD, now).is_ok(),
                accepted
            );
        }
    }

    #[test]
    fn invalid_times_and_overflow_cannot_consume_or_advance_the_clock() {
        let mut cache = guard(10, 1);
        for (start, end, now) in [
            (0, 10, -1),
            (-1, 100, 10),
            (100, 100, 100),
            (101, 100, 100),
            (0, MAX_WINDOW_SECONDS + 1, 100),
            (i64::MIN, i64::MAX - 10, 0),
            (i64::MAX - 20, i64::MAX, i64::MAX - 20),
            (i64::MAX - 20, i64::MAX - 10, i64::MAX - 5),
        ] {
            let assertion = Assertion {
                not_before: start,
                not_on_or_after: end,
                ..GOOD
            };
            assert_eq!(cache.consume(&EXPECTED, &assertion, now), Err(Denied));
        }
        assert_eq!(cache.last_now, 0);
        assert!(cache.used_until.is_empty());
        assert!(cache.consume(&EXPECTED, &GOOD, 100).is_ok());
    }

    #[test]
    fn exact_scope_and_request_are_required_before_consumption() {
        let mut cache = guard(0, 2);
        for bad in [
            Assertion {
                tenant_id: 2,
                ..GOOD
            },
            Assertion {
                idp_id: "urn:example:IdP",
                ..GOOD
            },
            Assertion {
                audience: "urn:example:sp-extra",
                ..GOOD
            },
            Assertion {
                acs_url: "https://sp.example/acs/",
                ..GOOD
            },
            Assertion {
                in_response_to: "",
                ..GOOD
            },
            Assertion {
                in_response_to: "_requesT",
                ..GOOD
            },
            Assertion {
                in_response_to: "_request2",
                ..GOOD
            },
        ] {
            assert_eq!(cache.consume(&EXPECTED, &bad, 150), Err(Denied));
        }
        let foreign = Expected {
            tenant_id: 2,
            ..EXPECTED
        };
        assert_eq!(
            cache.consume(
                &foreign,
                &Assertion {
                    tenant_id: 2,
                    ..GOOD
                },
                150
            ),
            Err(Denied)
        );
        assert!(cache.consume(&EXPECTED, &GOOD, 100).is_ok());
        assert_eq!(cache.consume(&EXPECTED, &GOOD, 100), Err(Denied));
        let changed = Assertion {
            in_response_to: "_fresh",
            not_on_or_after: 300,
            ..GOOD
        };
        let fresh = Expected {
            request_id: "_fresh",
            ..EXPECTED
        };
        assert_eq!(cache.consume(&fresh, &changed, 101), Err(Denied));
    }

    #[test]
    fn unsigned_weak_and_unknown_algorithms_fail_closed() {
        let mut cache = guard(0, 1);
        for signature in [
            None,
            Some(VerifiedSignature {
                signature_method: "http://www.w3.org/2000/09/xmldsig#rsa-sha1",
                ..SIGNATURE
            }),
            Some(VerifiedSignature {
                digest_method: "http://www.w3.org/2000/09/xmldsig#sha1",
                ..SIGNATURE
            }),
            Some(VerifiedSignature {
                signature_method: "unknown#rsa-sha256",
                ..SIGNATURE
            }),
        ] {
            let bad = Assertion { signature, ..GOOD };
            assert_eq!(cache.consume(&EXPECTED, &bad, 100), Err(Denied));
        }
        assert!(cache.consume(&EXPECTED, &GOOD, 100).is_ok());
    }

    #[test]
    fn rejects_ambiguous_or_oversized_values_even_when_both_sides_agree() {
        let mut cache = guard(0, 1);
        for bad in [
            "",
            "a\tb",
            "a\rb",
            "a\nb",
            "a\0b",
            "a b",
            "a\u{ad}",
            "a\u{34f}",
            "a\u{180e}",
            "a\u{200b}",
            "a\u{2028}",
            "a\u{2029}",
            "a\u{202e}",
            "a\u{2066}",
            "a\u{feff}",
            "a\u{e0001}",
            &"a".repeat(MAX_URI_BYTES + 1),
        ] {
            let expected = Expected {
                expected_audience: bad,
                ..EXPECTED
            };
            assert!(cache
                .consume(
                    &expected,
                    &Assertion {
                        audience: bad,
                        ..GOOD
                    },
                    100
                )
                .is_err());
            assert!(cache
                .consume(
                    &EXPECTED,
                    &Assertion {
                        assertion_id: bad,
                        ..GOOD
                    },
                    100
                )
                .is_err());
        }
        let long_id = "a".repeat(MAX_ID_BYTES + 1);
        let expected = Expected {
            request_id: &long_id,
            ..EXPECTED
        };
        assert!(cache
            .consume(
                &expected,
                &Assertion {
                    in_response_to: &long_id,
                    ..GOOD
                },
                100
            )
            .is_err());
        for url in [
            "http://sp.example/acs",
            "https://xn--.example/acs",
            "https://0x7f000001/acs",
            "https://user@sp.example/acs",
            "https://sp.example/acs#fragment",
            "https://sp.example/\tacs",
        ] {
            let expected = Expected {
                expected_acs_url: url,
                ..EXPECTED
            };
            assert!(cache
                .consume(
                    &expected,
                    &Assertion {
                        acs_url: url,
                        ..GOOD
                    },
                    100
                )
                .is_err());
        }
        assert!(cache.used_until.is_empty());
    }

    #[test]
    fn full_bucket_only_reclaims_expired_ids_and_fences_rollback() {
        let mut cache = guard(10, 3);
        let longer = Assertion {
            assertion_id: "_longer",
            not_on_or_after: 300,
            ..GOOD
        };
        let next = Assertion {
            assertion_id: "_next",
            ..longer
        };
        let short = Assertion {
            assertion_id: "_short",
            ..GOOD
        };
        assert!(cache.consume(&EXPECTED, &GOOD, 100).is_ok());
        assert!(cache.consume(&EXPECTED, &short, 100).is_ok());
        assert!(cache.consume(&EXPECTED, &longer, 101).is_ok());
        assert_eq!(cache.consume(&EXPECTED, &next, 209), Err(Denied));
        assert_eq!(cache.consume(&EXPECTED, &GOOD, 209), Err(Denied));
        assert!(cache.consume(&EXPECTED, &next, 210).is_ok());
        assert_eq!(cache.consume(&EXPECTED, &longer, 210), Err(Denied));
        assert_eq!(cache.consume(&EXPECTED, &GOOD, 209), Err(Denied));
        assert_eq!(cache.used_until.len(), 2);
        let renewed = Assertion {
            not_before: 210,
            not_on_or_after: 250,
            ..GOOD
        };
        assert!(cache.consume(&EXPECTED, &renewed, 210).is_ok());
    }

    #[test]
    fn one_tenant_cannot_consume_another_tenants_capacity() {
        let mut first = guard(0, 1);
        let mut second = SamlAssertionWindowGuard::new(2, 0, 1, TestProvider).unwrap();
        assert!(first.consume(&EXPECTED, &GOOD, 100).is_ok());
        let another = Assertion {
            assertion_id: "_other",
            ..GOOD
        };
        assert_eq!(first.consume(&EXPECTED, &another, 101), Err(Denied));
        let expected = Expected {
            tenant_id: 2,
            ..EXPECTED
        };
        let assertion = Assertion {
            tenant_id: 2,
            ..GOOD
        };
        assert!(second.consume(&expected, &assertion, 101).is_ok());
        assert_eq!(second.consume(&expected, &assertion, 102), Err(Denied));
        assert_eq!(format!("{Denied:?}"), "Denied");
    }
}
