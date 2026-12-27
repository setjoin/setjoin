//! RFC 9449 resource access after strict JWT decoding and signature verification.
//! Reject duplicate fields, private JWK material and ambiguous encodings upstream.
//! Use one serialized guard per authenticated tenant across keys and endpoints.
//! Sample trusted Unix seconds under that lock. A host with replicas or restarts
//! also needs durable atomic replay protection and clock continuity.
//!
//! This profile requires uppercase ASCII method names, unescaped HTTPS targets
//! without query or fragment and visible ASCII IDs unique across the tenant.
//! A confirmed replay permanently occupies one slot for this guard's lifetime.
#![forbid(unsafe_code)]

use std::collections::{HashMap, HashSet};

pub const MAX_SKEW_SECONDS: i64 = 60;
pub const MAX_IDS_PER_TENANT: usize = 4096;
const MAX_REPLAYS_PER_KEY: usize = 16;
const MAX_URI_BYTES: usize = 2048;
const MAX_METHOD_BYTES: usize = 32;
const MAX_JTI_BYTES: usize = 512;

/// Uniform failure, including replay and storage exhaustion.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Denied;

/// Resolve the tenant from authenticated context and the request target from
/// trusted routing. Supply the decoded token cnf.jkt and SHA-256 of the exact
/// presented access token. Never populate these from the proof.
#[derive(Clone, Copy)]
pub struct Expected<'a> {
    pub tenant_id: i64,
    pub jwk_thumbprint: [u8; 32],
    pub access_token_hash: [u8; 32],
    pub method: &'a str,
    pub uri: &'a str,
}

/// Evidence for this exact JWS from the tenant's verifier. Report the actual
/// verification algorithm and RFC 7638 SHA-256 of the public key used.
#[derive(Clone, Copy)]
pub struct VerifiedSignature<'a> {
    pub tenant_id: i64,
    pub algorithm: &'a str,
    pub jwk_thumbprint: [u8; 32],
}

/// Protected header and signed claims. Use None on any verification failure.
/// Decode ath from canonical unpadded base64url before admission.
#[derive(Clone, Copy)]
pub struct Proof<'a> {
    pub signature: Option<VerifiedSignature<'a>>,
    pub typ: &'a str,
    pub alg: &'a str,
    pub htm: &'a str,
    pub htu: &'a str,
    pub ath: [u8; 32],
    pub iat: i64,
    pub jti: &'a str,
}

/// Trusted primitives supplied by the host using `oauth_dpop_proof_provider!`.
pub trait DpopProvider {
    fn sha256(&self, jti: &str) -> [u8; 32];
    fn ct_eq(&self, left: [u8; 32], right: [u8; 32]) -> bool;
    fn canonical_https(&self, uri: &str) -> bool;
}

/// Expand in the host with url 2 and sha2 0.10 (digest/mac via hmac 0.12).
/// Federation has neither runtime dependency.
/// Invoke as `setjoin_federation::oauth_dpop_proof_provider!(DpopChecks);`
#[macro_export]
macro_rules! oauth_dpop_proof_provider {
    ($name:ident) => {
        pub struct $name;

        impl $crate::oauth_dpop_proof_guard::DpopProvider for $name {
            fn sha256(&self, jti: &str) -> [u8; 32] {
                use ::sha2::{Digest, Sha256};
                Sha256::digest(jti.as_bytes()).into()
            }

            fn ct_eq(&self, left: [u8; 32], right: [u8; 32]) -> bool {
                use ::sha2::{digest::CtOutput, Sha256};
                CtOutput::<Sha256>::new(left.into()) == CtOutput::new(right.into())
            }

            fn canonical_https(&self, uri: &str) -> bool {
                $crate::oauth_dpop_proof_provider!(@uri uri)
            }
        }
    };
    (@uri $raw:expr) => {{
        let raw = $raw;
        ::url::Url::parse(raw).is_ok_and(|url| {
            url.scheme() == "https"
                && url.as_str() == raw
                && url.username().is_empty()
                && url.password().is_none()
                && url.port() != Some(0)
                && url.query().is_none()
                && url.fragment().is_none()
                && url.path().bytes().all(|b| {
                    b.is_ascii_alphanumeric() || b":/-._~!$&'()*+,;=@".contains(&b)
                })
                && url.host_str().is_some_and(|host| match ::url::Host::parse(host) {
                    Ok(::url::Host::Domain(domain)) => {
                        domain == host && host.len() <= 253 && host.split('.').all(|label| {
                            (1..=63).contains(&label.len())
                                && !label.starts_with('-')
                                && !label.ends_with('-')
                                && label.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
                        })
                    }
                    Ok(_) => true,
                    Err(_) => false,
                })
        })
    }};
}

enum ReplayState {
    ConsumedUntil(i64),
    Replayed,
}

pub struct OAuthDpopProofGuard<P> {
    tenant_id: i64,
    skew_seconds: i64,
    capacity: usize,
    provider: P,
    last_now: i64,
    seen: HashMap<[u8; 32], (Option<[u8; 32]>, ReplayState)>,
    per_key_replays: HashMap<[u8; 32], usize>,
    revoked_keys: HashSet<[u8; 32]>,
    closed: Option<Denied>,
}

impl<P: DpopProvider> OAuthDpopProofGuard<P> {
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
            provider,
            last_now: 0,
            seen: HashMap::new(),
            per_key_replays: HashMap::new(),
            revoked_keys: HashSet::new(),
            closed: None,
        })
    }

    /// Import authoritative replay evidence even without a request or clock.
    /// Supply SHA-256 of the exact jti. Never lose evidence on exhaustion.
    pub fn observe(&mut self, tenant_id: i64, jti_digest: [u8; 32]) -> Result<(), Denied> {
        if tenant_id != self.tenant_id || self.provider.ct_eq(jti_digest, [0; 32]) {
            return Err(Denied);
        }
        if let Some(error) = self.closed {
            return Err(error);
        }
        if !self.latch_existing(&jti_digest, None) {
            if self.seen.len() >= self.capacity {
                let watermark = self.last_now;
                self.seen.retain(|_, (_, entry)| {
                    !matches!(entry, ReplayState::ConsumedUntil(end) if *end <= watermark)
                });
            }
            if self.seen.len() >= self.capacity || self.seen.try_reserve(1).is_err() {
                return Err(*self.closed.get_or_insert(Denied));
            }
            self.seen.insert(jti_digest, (None, ReplayState::Replayed));
        }
        Ok(())
    }

    /// Check and consume once. A repeated digest is terminal even on clock
    /// failure or a later policy denial. No rejected first use claims an ID.
    pub fn consume(
        &mut self,
        expected: &Expected<'_>,
        proof: &Proof<'_>,
        now: i64,
    ) -> Result<(), Denied> {
        let signature = proof.signature.ok_or(Denied)?;
        if expected.tenant_id != self.tenant_id || signature.tenant_id != self.tenant_id {
            return Err(Denied);
        }
        let key_matches = self.bound(signature.jwk_thumbprint, expected.jwk_thumbprint);
        let token_matches = self.bound(proof.ath, expected.access_token_hash);
        if !(key_matches & token_matches) {
            return Err(Denied);
        }
        if let Some(error) = self.closed {
            return Err(error);
        }
        if self.revoked_keys.contains(&signature.jwk_thumbprint) {
            return Err(Denied);
        }
        if !(1..=MAX_JTI_BYTES).contains(&proof.jti.len())
            || !proof.jti.bytes().all(|b| b.is_ascii_graphic())
        {
            return Err(Denied);
        }
        let digest = self.provider.sha256(proof.jti);
        if self.provider.ct_eq(digest, [0; 32])
            || self.latch_existing(&digest, Some(signature.jwk_thumbprint))
        {
            return Err(Denied);
        }

        let expires = self.valid_until(proof.iat, now)?;
        if proof.typ != "dpop+jwt"
            || !matches!(proof.alg, "ES256" | "PS256")
            || proof.alg != signature.algorithm
            || !(1..=MAX_METHOD_BYTES).contains(&proof.htm.len())
            || !proof.htm.bytes().all(|b| b.is_ascii_uppercase())
            || proof.htm != expected.method
            || !(1..=MAX_URI_BYTES).contains(&proof.htu.len())
            || proof.htu != expected.uri
            || !proof.htu.bytes().all(|b| b.is_ascii_graphic())
            || !self.provider.canonical_https(proof.htu)
        {
            return Err(Denied);
        }

        // Advance the rollback fence before reclaiming expired first uses.
        // No clock can expire a replay latch or evict a live proof.
        self.last_now = now;
        if self.seen.len() >= self.capacity {
            self.seen.retain(
                |_, (_, entry)| !matches!(entry, ReplayState::ConsumedUntil(end) if *end <= now),
            );
            if self.seen.len() >= self.capacity {
                return Err(Denied);
            }
        }
        self.seen.try_reserve(1).map_err(|_| Denied)?;
        self.seen.insert(
            digest,
            (
                Some(signature.jwk_thumbprint),
                ReplayState::ConsumedUntil(expires),
            ),
        );
        Ok(())
    }

    fn latch_existing(&mut self, digest: &[u8; 32], key: Option<[u8; 32]>) -> bool {
        let Some((owner, state)) = self.seen.get_mut(digest) else {
            return false;
        };
        if matches!(*state, ReplayState::Replayed) {
            return true;
        }
        *state = ReplayState::Replayed;
        let culprit = key.or(*owner);
        if let Some(k) = culprit {
            let next = self
                .per_key_replays
                .get(&k)
                .copied()
                .unwrap_or(0)
                .saturating_add(1);
            if next > MAX_REPLAYS_PER_KEY {
                if self.revoked_keys.len() < MAX_IDS_PER_TENANT
                    && self.revoked_keys.try_reserve(1).is_ok()
                {
                    self.revoked_keys.insert(k);
                    self.per_key_replays.remove(&k);
                    self.seen
                        .retain(|_, (entry_owner, _)| *entry_owner != Some(k));
                }
            } else if self.per_key_replays.contains_key(&k)
                || (self.per_key_replays.len() < MAX_IDS_PER_TENANT
                    && self.per_key_replays.try_reserve(1).is_ok())
            {
                self.per_key_replays.insert(k, next);
            }
        }
        true
    }

    fn bound(&self, actual: [u8; 32], expected: [u8; 32]) -> bool {
        !self.provider.ct_eq(actual, [0; 32]) & self.provider.ct_eq(actual, expected)
    }

    fn valid_until(&self, iat: i64, now: i64) -> Result<i64, Denied> {
        if now < 0 || now < self.last_now || iat < 0 {
            return Err(Denied);
        }
        let latest = now.checked_add(self.skew_seconds).ok_or(Denied)?;
        let last_use = iat.checked_add(self.skew_seconds).ok_or(Denied)?;
        if iat > latest || now > last_use {
            return Err(Denied);
        }
        last_use.checked_add(1).ok_or(Denied)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // Federation can link url in tests. Use the contracts SHA-256 for these
    // simple ASCII fixture IDs, which need no JSON escaping.
    struct Checks;

    impl DpopProvider for Checks {
        fn sha256(&self, jti: &str) -> [u8; 32] {
            if jti == "zero-digest" {
                return [0; 32];
            }
            let hex = setjoin_contracts::command::request_digest_v1(jti);
            setjoin_contracts::ids::Digest::from_hex(&hex).unwrap().0
        }

        fn ct_eq(&self, left: [u8; 32], right: [u8; 32]) -> bool {
            left == right
        }

        fn canonical_https(&self, uri: &str) -> bool {
            oauth_dpop_proof_provider!(@uri uri)
        }
    }

    const REQUEST: Expected<'static> = Expected {
        tenant_id: 1,
        jwk_thumbprint: [1; 32],
        access_token_hash: [2; 32],
        method: "POST",
        uri: "https://api.example/resource",
    };
    const SIGNATURE: VerifiedSignature<'static> = VerifiedSignature {
        tenant_id: 1,
        algorithm: "ES256",
        jwk_thumbprint: REQUEST.jwk_thumbprint,
    };
    const GOOD: Proof<'static> = Proof {
        signature: Some(SIGNATURE),
        typ: "dpop+jwt",
        alg: "ES256",
        htm: REQUEST.method,
        htu: REQUEST.uri,
        ath: REQUEST.access_token_hash,
        iat: 100,
        jti: "unique-1",
    };

    fn guard(skew: i64, capacity: usize) -> OAuthDpopProofGuard<Checks> {
        OAuthDpopProofGuard::new(1, skew, capacity, Checks).unwrap()
    }

    #[test]
    fn policy_is_bounded_without_clamping() {
        for (tenant, skew, capacity) in [
            (0, 0, 1),
            (-1, 0, 1),
            (1, -1, 1),
            (1, MAX_SKEW_SECONDS + 1, 1),
            (1, 0, 0),
            (1, 0, MAX_IDS_PER_TENANT + 1),
        ] {
            assert!(OAuthDpopProofGuard::new(tenant, skew, capacity, Checks).is_err());
        }
        assert!(guard(MAX_SKEW_SECONDS, MAX_IDS_PER_TENANT)
            .consume(&REQUEST, &GOOD, GOOD.iat + MAX_SKEW_SECONDS)
            .is_ok());
    }

    #[test]
    fn exact_type_and_verified_asymmetric_algorithm_only() -> Result<(), Denied> {
        let mut cache = guard(0, 2);
        for typ in ["", "JWT", "DPoP+jwt", "dpop+jwt ", "dpop+jwt\0"] {
            assert_eq!(
                cache.consume(&REQUEST, &Proof { typ, ..GOOD }, 100),
                Err(Denied)
            );
        }
        for alg in [
            "", "none", "HS256", "HS384", "HS512", "RS256", "ES384", "ps256",
        ] {
            let signature = Some(VerifiedSignature {
                algorithm: alg,
                ..SIGNATURE
            });
            let proof = Proof {
                alg,
                signature,
                ..GOOD
            };
            assert_eq!(cache.consume(&REQUEST, &proof, 100), Err(Denied));
        }
        for proof in [
            Proof {
                signature: None,
                ..GOOD
            },
            Proof {
                alg: "PS256",
                ..GOOD
            },
        ] {
            assert_eq!(cache.consume(&REQUEST, &proof, 100), Err(Denied));
        }
        cache.consume(&REQUEST, &GOOD, 100)?;
        let signature = Some(VerifiedSignature {
            algorithm: "PS256",
            ..SIGNATURE
        });
        let ps = Proof {
            alg: "PS256",
            signature,
            jti: "unique-2",
            ..GOOD
        };
        cache.consume(&REQUEST, &ps, 100)
    }

    #[test]
    fn zero_and_mismatched_key_or_token_never_claim_an_id() -> Result<(), Denied> {
        let mut cache = guard(0, 1);
        for (actual, expected) in [
            ([0; 32], [0; 32]),
            ([0; 32], [1; 32]),
            ([1; 32], [0; 32]),
            ([1; 32], [2; 32]),
        ] {
            let signature = Some(VerifiedSignature {
                jwk_thumbprint: actual,
                ..SIGNATURE
            });
            let request = Expected {
                jwk_thumbprint: expected,
                ..REQUEST
            };
            assert_eq!(
                cache.consume(&request, &Proof { signature, ..GOOD }, 100),
                Err(Denied)
            );
            let request = Expected {
                access_token_hash: expected,
                ..REQUEST
            };
            assert_eq!(
                cache.consume(
                    &request,
                    &Proof {
                        ath: actual,
                        ..GOOD
                    },
                    100
                ),
                Err(Denied)
            );
        }
        cache.consume(&REQUEST, &GOOD, 100)
    }

    #[test]
    fn exact_method_and_target_even_when_both_sides_are_malformed() -> Result<(), Denied> {
        let mut cache = guard(0, 1);
        for method in [
            "",
            "post",
            "Post",
            "POST ",
            "GET\r\n",
            &"A".repeat(MAX_METHOD_BYTES + 1),
        ] {
            let request = Expected { method, ..REQUEST };
            let proof = Proof {
                htm: method,
                ..GOOD
            };
            assert_eq!(cache.consume(&request, &proof, 100), Err(Denied));
        }
        for uri in [
            "",
            "http://api.example/resource",
            "HTTPS://api.example/resource",
            "https://API.example/resource",
            "https://api.example:443/resource",
            "https://api.example:0/resource",
            "https://api..example/resource",
            "https://api.example./resource",
            "https://xn--.example/resource",
            "https://user@api.example/resource",
            "https://@api.example/resource",
            "https://api.example/resource?",
            "https://api.example/resource?x=1",
            "https://api.example/resource#",
            "https://api.example/resource#x",
            "https://api.example/a/../resource",
            "https://api.example/%2e%2e/resource",
            "https://api.example/a%2Fb",
            "https://api.example/a[b]",
            "https://api.example\\resource",
            "https://api.exa\tmple/resource",
            "https://api.example/\u{3164}",
            &format!("https://api.example/{}", "a".repeat(MAX_URI_BYTES)),
        ] {
            let request = Expected { uri, ..REQUEST };
            let proof = Proof { htu: uri, ..GOOD };
            assert_eq!(cache.consume(&request, &proof, 100), Err(Denied));
        }
        for proof in [
            Proof { htm: "GET", ..GOOD },
            Proof {
                htu: "https://api.example/Resource",
                ..GOOD
            },
            Proof {
                htu: "https://api.example/resource/",
                ..GOOD
            },
            Proof {
                htu: "https://other.example/resource",
                ..GOOD
            },
            Proof {
                htu: "https://api.example/resource?x",
                ..GOOD
            },
        ] {
            assert_eq!(cache.consume(&REQUEST, &proof, 100), Err(Denied));
        }
        cache.consume(&REQUEST, &GOOD, 100)
    }

    #[test]
    fn jti_must_be_bounded_visible_and_hash_to_nonzero() -> Result<(), Denied> {
        let mut cache = guard(0, 1);
        for jti in [
            "",
            "zero-digest",
            "a b",
            "a\t",
            "a\0",
            "a\u{85}",
            "a\u{34f}",
            "a\u{202e}",
            "a\u{115f}",
            "a\u{1160}",
            "a\u{3164}",
            "a\u{ffa0}",
            "a\u{fe00}",
            "a\u{fe0f}",
            "a\u{e0100}",
            "a\u{e0fff}",
            &"a".repeat(MAX_JTI_BYTES + 1),
        ] {
            assert_eq!(
                cache.consume(&REQUEST, &Proof { jti, ..GOOD }, 100),
                Err(Denied)
            );
        }
        let jti = "a".repeat(MAX_JTI_BYTES);
        cache.consume(&REQUEST, &Proof { jti: &jti, ..GOOD }, 100)
    }

    #[test]
    fn symmetric_inclusive_skew_and_checked_expiry() -> Result<(), Denied> {
        for now in [90, 110] {
            guard(10, 1).consume(&REQUEST, &GOOD, now)?;
        }
        guard(0, 1).consume(&REQUEST, &Proof { iat: 0, ..GOOD }, 0)?;
        let mut cache = guard(10, 1);
        for (iat, now) in [
            (100, 89),
            (100, 111),
            (-1, 0),
            (0, -1),
            (i64::MIN, 0),
            (i64::MAX, i64::MAX - 10),
            (i64::MAX - 10, i64::MAX),
            (i64::MAX - 10, i64::MAX - 10),
        ] {
            assert_eq!(
                cache.consume(&REQUEST, &Proof { iat, ..GOOD }, now),
                Err(Denied)
            );
        }
        assert!(cache.seen.is_empty());
        assert_eq!(cache.last_now, 0);
        cache.consume(&REQUEST, &GOOD, 100)
    }

    #[test]
    fn repeat_latches_before_clock_or_policy_and_survives_pressure() -> Result<(), Denied> {
        for (now, proof) in [
            (-1, GOOD),
            (i64::MAX, GOOD),
            (100, Proof { typ: "JWT", ..GOOD }),
            (
                100,
                Proof {
                    alg: "none",
                    ..GOOD
                },
            ),
            (100, Proof { htm: "GET", ..GOOD }),
            (100, Proof { iat: -1, ..GOOD }),
        ] {
            let mut cache = guard(0, 2);
            cache.consume(&REQUEST, &GOOD, 100)?;
            assert_eq!(cache.consume(&REQUEST, &proof, now), Err(Denied));
            assert_eq!(cache.last_now, 100);
            cache.consume(&REQUEST, &Proof { jti: "b", ..GOOD }, 100)?;
            cache.consume(
                &REQUEST,
                &Proof {
                    jti: "c",
                    iat: 101,
                    ..GOOD
                },
                101,
            )?;
            let renewed = Proof { iat: 102, ..GOOD };
            assert_eq!(cache.consume(&REQUEST, &renewed, 102), Err(Denied));
        }
        Ok(())
    }

    #[test]
    fn capacity_preserves_live_ids_and_reclamation_fences_rollback() -> Result<(), Denied> {
        let mut cache = guard(10, 1);
        cache.consume(&REQUEST, &GOOD, 90)?;
        let next = Proof {
            iat: 110,
            jti: "b",
            ..GOOD
        };
        assert_eq!(cache.consume(&REQUEST, &next, 110), Err(Denied));
        cache.consume(&REQUEST, &next, 111)?;
        assert_eq!(cache.consume(&REQUEST, &GOOD, 110), Err(Denied));
        assert_eq!(cache.consume(&REQUEST, &next, 111), Err(Denied));
        Ok(())
    }

    #[test]
    fn foreign_or_unbound_evidence_cannot_latch() -> Result<(), Denied> {
        let mut cache = guard(0, 1);
        cache.consume(&REQUEST, &GOOD, 100)?;
        let foreign = Expected {
            tenant_id: 2,
            ..REQUEST
        };
        let signature = Some(VerifiedSignature {
            tenant_id: 2,
            ..SIGNATURE
        });
        let other = Proof { signature, ..GOOD };
        assert_eq!(cache.consume(&foreign, &other, 100), Err(Denied));
        assert_eq!(cache.consume(&REQUEST, &other, 100), Err(Denied));
        assert_eq!(cache.consume(&foreign, &GOOD, 100), Err(Denied));
        let wrong = Expected {
            access_token_hash: [3; 32],
            ..REQUEST
        };
        assert_eq!(cache.consume(&wrong, &GOOD, 100), Err(Denied));
        assert_eq!(cache.observe(2, Checks.sha256(GOOD.jti)), Err(Denied));
        assert_eq!(cache.observe(1, [0; 32]), Err(Denied));
        cache.consume(
            &REQUEST,
            &Proof {
                iat: 101,
                jti: "b",
                ..GOOD
            },
            101,
        )?;
        OAuthDpopProofGuard::new(2, 0, 1, Checks)?.consume(&foreign, &other, 100)
    }

    #[test]
    fn authoritative_replays_are_idempotent_and_overflow_closes_tenant() -> Result<(), Denied> {
        let mut cache = guard(0, 2);
        let digest = Checks.sha256(GOOD.jti);
        cache.observe(1, digest)?;
        assert_eq!(cache.consume(&REQUEST, &GOOD, 100), Err(Denied));
        cache.consume(&REQUEST, &Proof { jti: "b", ..GOOD }, 100)?;
        cache.observe(1, digest)?;
        assert_eq!(cache.observe(1, Checks.sha256("c")), Err(Denied));
        let next = Proof {
            jti: "d",
            iat: 101,
            ..GOOD
        };
        assert_eq!(cache.consume(&REQUEST, &next, 101), Err(Denied));
        assert_eq!(format!("{Denied:?}"), "Denied");
        Ok(())
    }
}
