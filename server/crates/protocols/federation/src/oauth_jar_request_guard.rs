//! RFC 9101 by-value admission after strict decoding and JWS verification.
//! The host rejects duplicate JSON members, nested request/request_uri,
//! unsupported JOSE headers and ambiguous encodings. Project the exact signed
//! claims and all decoded query names before any merging. Authorize only the
//! signed parameters, subject to the host's other OAuth and consent checks.
//!
//! Serialize trusted observations and consumption per tenant. Sample Unix
//! seconds under that lock. Replicas and restarts require shared durable
//! consumption, revocations and clock continuity. Never log the inputs.
#![forbid(unsafe_code)]

use super::oauth_dpop_proof_guard::DpopProvider;
use setjoin_contracts::ids::Generation;

pub const MAX_SKEW_SECONDS: i64 = 60;
pub const MAX_LIFETIME_SECONDS: i64 = 300;
pub const MAX_CLIENTS_PER_TENANT: usize = 128;
pub const MAX_IDS_PER_TENANT: usize = 4096;
const MAX_UNIX_SECONDS: i64 = 253_402_300_799;
const MAX_URL_BYTES: usize = 2048;
const MAX_CLIENT_BYTES: usize = 256;
const MAX_JTI_BYTES: usize = 512;

/// Internal diagnostics only. Send the same generic refusal for every failure.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    InvalidBinding,
    InvalidPolicy,
    InvalidRequest,
    InvalidTime,
    Unauthorized,
    Revoked,
    Replay,
    Capacity,
}

#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Binding<'a> {
    pub tenant_id: i64,
    pub client_id: &'a str,
    pub generation: Generation,
}

/// Immutable server registration. Rotate the generation on pin changes.
#[derive(Clone, Copy)]
pub struct Registration<'a> {
    pub binding: Binding<'a>,
    pub algorithm: &'a str,
    pub redirect_uri: &'a str,
}

/// Authoritative spent ID, with the original verified request's timestamps.
#[derive(Clone, Copy)]
pub struct ReplayEvidence {
    pub jti_digest: [u8; 32],
    pub iat: i64,
    pub exp: i64,
}

/// From the authority alone, never from the incoming JWT or query.
#[derive(Clone, Copy)]
pub struct Observation<'a> {
    pub binding: Binding<'a>,
    pub revoked: bool,
    pub replay: Option<ReplayEvidence>,
}

/// Registration whose public key verified this exact JWS, and the actual
/// verification algorithm. Never select a key from untrusted JOSE headers.
#[derive(Clone, Copy)]
pub struct VerifiedSignature<'a> {
    pub binding: Binding<'a>,
    pub algorithm: &'a str,
}

#[derive(Clone, Copy)]
pub struct RequestObject<'a> {
    pub signature: Option<VerifiedSignature<'a>>,
    pub query_names: &'a [&'a str],
    pub query_client_id: &'a str,
    pub typ: &'a str,
    pub alg: &'a str,
    pub client_id: &'a str,
    pub iss: &'a str,
    pub aud: &'a str,
    pub redirect_uri: &'a str,
    pub jti: &'a str,
    pub iat: i64,
    pub exp: i64,
}

/// Trusted host adapter. Use the same SHA-256, CtOutput comparisons and
/// canonical HTTPS checks (including url::Host::parse) as DPoP.
pub trait JarProvider: DpopProvider {
    type User;

    fn require_direct_user(&self, user: &Self::User, tenant_id: i64) -> bool;
}

/// Expand in a host with setjoin-authz, url 2, sha2 0.10 and digest's mac
/// feature enabled via hmac 0.12.
#[macro_export]
macro_rules! oauth_jar_request_provider {
    ($name:ident) => {
        $crate::oauth_dpop_proof_provider!($name);

        impl $crate::oauth_jar_request_guard::JarProvider for $name {
            type User = ::setjoin_authz::principals::UserPrincipal;

            fn require_direct_user(&self, user: &Self::User, tenant_id: i64) -> bool {
                user.domain_id() == Some(tenant_id)
                    && user.generation().0 != 0
                    && !user.is_guest()
                    && user.impersonator().is_none()
                    && user.agent_grant_id().is_none()
            }
        }
    };
}

fn visible(value: &str, limit: usize) -> bool {
    (1..=limit).contains(&value.len()) && value.bytes().all(|b| b.is_ascii_graphic())
}

// Retain through the largest admissible skew even if current policy is tighter.
fn replay_deadline(iat: i64, exp: i64) -> Result<i64, Denial> {
    let lifetime = exp.checked_sub(iat).ok_or(Denial::InvalidTime)?;
    if iat < 0 || !(1..=MAX_LIFETIME_SECONDS).contains(&lifetime) {
        return Err(Denial::InvalidTime);
    }
    exp.checked_add(MAX_SKEW_SECONDS)
        .filter(|end| *end <= MAX_UNIX_SECONDS)
        .ok_or(Denial::InvalidTime)
}

struct Spent {
    digest: [u8; 32],
    until: i64,
}

struct Client<'a> {
    registration: Registration<'a>,
    revoked: bool,
    last_now: i64,
    sealed_until: Option<i64>,
    spent: Vec<Spent>,
}

impl Client<'_> {
    // Always compare full digests across this client's entire occupied bucket.
    fn spent_entry(&mut self, provider: &impl JarProvider, digest: [u8; 32]) -> Option<&mut Spent> {
        let mut found = None;
        for entry in &mut self.spent {
            if provider.ct_eq(entry.digest, digest) {
                found = Some(entry);
            }
        }
        found
    }

    fn observe(
        &mut self,
        live: &Observation<'_>,
        provider: &impl JarProvider,
        capacity: usize,
    ) -> Result<(), Denial> {
        self.revoked |= live.revoked;
        if self.revoked {
            return Err(Denial::Revoked);
        }
        let Some(evidence) = live.replay else {
            return Ok(());
        };
        let digest = evidence.jti_digest;
        if provider.ct_eq(digest, [0; 32]) {
            return Err(Denial::InvalidRequest);
        }
        let until = replay_deadline(evidence.iat, evidence.exp)?;
        if until <= self.last_now {
            return Err(Denial::Replay);
        }
        if let Some(entry) = self.spent_entry(provider, digest) {
            entry.until = entry.until.max(until);
        } else if self.spent.len() < capacity {
            self.spent.push(Spent { digest, until });
        } else {
            // No slot for authoritative evidence. Cover every missing ID
            // through its own deadline, even on out-of-order observations.
            self.sealed_until = Some(self.sealed_until.map_or(until, |end| end.max(until)));
            return Err(Denial::Capacity);
        }
        Err(Denial::Replay)
    }

    fn record(&mut self, entry: Spent, now: i64, capacity: usize) -> Result<(), Denial> {
        // Commit the rollback fence whenever we release any replay protection.
        self.last_now = now;
        self.sealed_until = None;
        self.spent.retain(|e| now < e.until);
        if self.spent.len() >= capacity {
            // A refused first use creates no replay evidence.
            return Err(Denial::Capacity);
        }
        self.spent.push(entry);
        Ok(())
    }
}

pub struct OAuthJarRequestGuard<'a, P> {
    tenant_id: i64,
    audience: &'a str,
    clients: Vec<Client<'a>>,
    capacity_per_client: usize,
    provider: P,
}

impl<'a, P: JarProvider> OAuthJarRequestGuard<'a, P> {
    /// Allocate disjoint quotas up front. Unknown clients never create buckets.
    pub fn new(
        tenant_id: i64,
        audience: &'a str,
        registrations: &[Registration<'a>],
        capacity_per_client: usize,
        provider: P,
    ) -> Result<Self, Denial> {
        if tenant_id <= 0
            || !(1..=MAX_CLIENTS_PER_TENANT).contains(&registrations.len())
            || capacity_per_client == 0
            || registrations
                .len()
                .checked_mul(capacity_per_client)
                .is_none_or(|total| total > MAX_IDS_PER_TENANT)
            || !visible(audience, MAX_URL_BYTES)
            || !provider.canonical_https(audience)
        {
            return Err(Denial::InvalidPolicy);
        }
        let mut clients = Vec::new();
        clients
            .try_reserve_exact(registrations.len())
            .map_err(|_| Denial::Capacity)?;
        for (i, &registration) in registrations.iter().enumerate() {
            let binding = registration.binding;
            if binding.tenant_id != tenant_id
                || binding.generation == Generation(0)
                || !visible(binding.client_id, MAX_CLIENT_BYTES)
                || registrations
                    .iter()
                    .take(i)
                    .any(|r| r.binding.client_id == binding.client_id)
                || !matches!(registration.algorithm, "ES256" | "PS256" | "RS256")
                || !visible(registration.redirect_uri, MAX_URL_BYTES)
                || !provider.canonical_https(registration.redirect_uri)
            {
                return Err(Denial::InvalidPolicy);
            }
            let mut spent = Vec::new();
            spent
                .try_reserve_exact(capacity_per_client)
                .map_err(|_| Denial::Capacity)?;
            clients.push(Client {
                registration,
                revoked: false,
                last_now: 0,
                sealed_until: None,
                spent,
            });
        }
        Ok(Self {
            tenant_id,
            audience,
            clients,
            capacity_per_client,
            provider,
        })
    }

    fn observe_client(&mut self, live: &Observation<'_>) -> Result<usize, Denial> {
        let binding = live.binding;
        if binding.tenant_id != self.tenant_id
            || binding.generation == Generation(0)
            || !visible(binding.client_id, MAX_CLIENT_BYTES)
        {
            return Err(Denial::InvalidBinding);
        }
        let (index, client) = self
            .clients
            .iter_mut()
            .enumerate()
            .find(|(_, c)| c.registration.binding == binding)
            .ok_or(Denial::InvalidBinding)?;
        client.observe(live, &self.provider, self.capacity_per_client)?;
        Ok(index)
    }

    /// Import trusted evidence without a user, request, policy or clock.
    /// A denial can commit a fence. Success alone never authorizes anything.
    pub fn observe(&mut self, live: &Observation<'_>) -> Result<(), Denial> {
        self.observe_client(live).map(|_| ())
    }

    /// Check and consume once before honoring any signed authorization fields.
    pub fn consume(
        &mut self,
        live: &Observation<'_>,
        user: &P::User,
        request: &RequestObject<'_>,
        skew_seconds: i64,
        now: i64,
    ) -> Result<(), Denial> {
        let index = self.observe_client(live)?;
        let signature = request.signature.ok_or(Denial::InvalidRequest)?;
        let binding = live.binding;
        if signature.binding != binding
            || request.query_client_id != binding.client_id
            || request.client_id != binding.client_id
            || request.iss != binding.client_id
        {
            return Err(Denial::InvalidBinding);
        }
        if !visible(request.jti, MAX_JTI_BYTES) {
            return Err(Denial::InvalidRequest);
        }
        let provider = &self.provider;
        let digest = provider.sha256(request.jti);
        if provider.ct_eq(digest, [0; 32]) {
            return Err(Denial::InvalidRequest);
        }
        let client = self.clients.get_mut(index).ok_or(Denial::InvalidBinding)?;
        // An unusable clock cannot lift an existing latch, even provisionally.
        let active = |until| now < until || now > MAX_UNIX_SECONDS;
        if client.sealed_until.is_some_and(active)
            || client
                .spent_entry(provider, digest)
                .is_some_and(|e| active(e.until))
        {
            return Err(Denial::Replay);
        }
        if !provider.require_direct_user(user, binding.tenant_id) {
            return Err(Denial::Unauthorized);
        }
        if !(0..=MAX_SKEW_SECONDS).contains(&skew_seconds) {
            return Err(Denial::InvalidPolicy);
        }
        if now < 0 || now < client.last_now || now > MAX_UNIX_SECONDS {
            return Err(Denial::InvalidTime);
        }
        let until = replay_deadline(request.iat, request.exp)?;
        if request.iat > now.checked_add(skew_seconds).ok_or(Denial::InvalidTime)?
            || now
                >= request
                    .exp
                    .checked_add(skew_seconds)
                    .ok_or(Denial::InvalidTime)?
        {
            return Err(Denial::InvalidTime);
        }
        // Only the required routing client_id may repeat a signed claim.
        // This also rejects duplicate request, request_uri and extensions.
        if !matches!(
            request.query_names,
            ["request", "client_id"] | ["client_id", "request"]
        ) || request.typ != "oauth-authz-req+jwt"
            || request.alg != client.registration.algorithm
            || signature.algorithm != client.registration.algorithm
            || request.aud != self.audience
            || request.redirect_uri != client.registration.redirect_uri
        {
            return Err(Denial::InvalidRequest);
        }
        client.record(Spent { digest, until }, now, self.capacity_per_client)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Checks;

    impl DpopProvider for Checks {
        fn sha256(&self, value: &str) -> [u8; 32] {
            if value == "zero-digest" {
                return [0; 32];
            }
            // Fixture IDs need no legacy JSON escaping.
            let hex = setjoin_contracts::command::request_digest_v1(value);
            setjoin_contracts::ids::Digest::from_hex(&hex).unwrap().0
        }

        fn ct_eq(&self, left: [u8; 32], right: [u8; 32]) -> bool {
            left == right
        }

        fn canonical_https(&self, raw: &str) -> bool {
            crate::oauth_dpop_proof_provider!(@uri raw)
        }
    }

    impl JarProvider for Checks {
        type User = i64;

        fn require_direct_user(&self, user: &i64, tenant_id: i64) -> bool {
            *user == tenant_id
        }
    }

    const CLIENT: Binding<'static> = Binding {
        tenant_id: 1,
        client_id: "client-a",
        generation: Generation(7),
    };
    const OTHER: Binding<'static> = Binding {
        client_id: "client-b",
        ..CLIENT
    };
    const PIN: Registration<'static> = Registration {
        binding: CLIENT,
        algorithm: "ES256",
        redirect_uri: "https://app.example/callback",
    };
    const AUD: &str = "https://issuer.example/";
    const LIVE: Observation<'static> = Observation {
        binding: CLIENT,
        revoked: false,
        replay: None,
    };
    const SIGNATURE: VerifiedSignature<'static> = VerifiedSignature {
        binding: CLIENT,
        algorithm: PIN.algorithm,
    };
    const GOOD: RequestObject<'static> = RequestObject {
        signature: Some(SIGNATURE),
        query_names: &["client_id", "request"],
        query_client_id: CLIENT.client_id,
        typ: "oauth-authz-req+jwt",
        alg: PIN.algorithm,
        client_id: CLIENT.client_id,
        iss: CLIENT.client_id,
        aud: AUD,
        redirect_uri: PIN.redirect_uri,
        jti: "first",
        iat: 100,
        exp: 120,
    };

    fn guard(capacity: usize) -> OAuthJarRequestGuard<'static, Checks> {
        let pins = [
            PIN,
            Registration {
                binding: OTHER,
                ..PIN
            },
        ];
        OAuthJarRequestGuard::new(1, AUD, &pins, capacity, Checks).unwrap()
    }

    fn replay(jti: &str, exp: i64) -> Observation<'static> {
        Observation {
            replay: Some(ReplayEvidence {
                jti_digest: Checks.sha256(jti),
                iat: 100,
                exp,
            }),
            ..LIVE
        }
    }

    fn fresh(jti: &'static str, now: i64) -> RequestObject<'static> {
        RequestObject {
            jti,
            iat: now,
            exp: now + 10,
            ..GOOD
        }
    }

    #[test]
    fn bounded_unique_registrations_and_exact_urls() {
        let new = |pins: &[Registration<'_>], capacity| {
            OAuthJarRequestGuard::new(1, AUD, pins, capacity, Checks).err()
        };
        for pins in [
            &[][..],
            &[PIN, PIN],
            &[
                PIN,
                Registration {
                    binding: Binding {
                        generation: Generation(8),
                        ..CLIENT
                    },
                    ..PIN
                },
            ],
            &[PIN; MAX_CLIENTS_PER_TENANT + 1],
        ] {
            assert_eq!(new(pins, 1), Some(Denial::InvalidPolicy));
        }
        for capacity in [0, MAX_IDS_PER_TENANT + 1, usize::MAX] {
            assert_eq!(
                new(
                    &[
                        PIN,
                        Registration {
                            binding: OTHER,
                            ..PIN
                        }
                    ],
                    capacity
                ),
                Some(Denial::InvalidPolicy)
            );
        }
        assert_eq!(new(&[PIN], MAX_IDS_PER_TENANT), None);
        for binding in [
            Binding {
                tenant_id: 0,
                ..CLIENT
            },
            Binding {
                tenant_id: 2,
                ..CLIENT
            },
            Binding {
                generation: Generation(0),
                ..CLIENT
            },
            Binding {
                client_id: "",
                ..CLIENT
            },
            Binding {
                client_id: "a\u{c}",
                ..CLIENT
            },
        ] {
            assert_eq!(
                new(&[Registration { binding, ..PIN }], 1),
                Some(Denial::InvalidPolicy)
            );
        }
        for redirect_uri in [
            "http://app.example/cb",
            "https://user@app.example/cb",
            "https://127.1/cb",
            "https://0177.0.0.1/cb",
            "https://app.example/cb#f",
            "https://app.example/\u{3164}",
            &"x".repeat(MAX_URL_BYTES + 1),
        ] {
            assert_eq!(
                new(
                    &[Registration {
                        redirect_uri,
                        ..PIN
                    }],
                    1
                ),
                Some(Denial::InvalidPolicy)
            );
        }
    }

    #[test]
    fn exact_asymmetric_pin_header_and_verified_algorithm() -> Result<(), Denial> {
        let mut g = guard(1);
        for algorithm in [
            "", "none", "None", "HS256", "HS384", "HS512", "es256", "ES256 ",
        ] {
            let pin = Registration { algorithm, ..PIN };
            assert!(OAuthJarRequestGuard::new(1, AUD, &[pin], 1, Checks).is_err());
            let signature = Some(VerifiedSignature {
                algorithm,
                ..SIGNATURE
            });
            let bad = RequestObject {
                signature,
                alg: algorithm,
                ..GOOD
            };
            assert_eq!(
                g.consume(&LIVE, &1, &bad, 0, 100),
                Err(Denial::InvalidRequest)
            );
        }
        let ps = Some(VerifiedSignature {
            algorithm: "PS256",
            ..SIGNATURE
        });
        for request in [
            RequestObject {
                signature: None,
                ..GOOD
            },
            RequestObject {
                signature: ps,
                ..GOOD
            },
            RequestObject {
                alg: "PS256",
                ..GOOD
            },
            RequestObject {
                alg: "PS256",
                signature: ps,
                ..GOOD
            },
            RequestObject { typ: "JWT", ..GOOD },
        ] {
            assert_eq!(
                g.consume(&LIVE, &1, &request, 0, 100),
                Err(Denial::InvalidRequest)
            );
        }
        for algorithm in ["PS256", "RS256"] {
            let pin = Registration { algorithm, ..PIN };
            let mut other = OAuthJarRequestGuard::new(1, AUD, &[pin], 1, Checks)?;
            let signature = Some(VerifiedSignature {
                algorithm,
                ..SIGNATURE
            });
            other.consume(
                &LIVE,
                &1,
                &RequestObject {
                    signature,
                    alg: algorithm,
                    ..GOOD
                },
                0,
                100,
            )?;
        }
        g.consume(&LIVE, &1, &GOOD, 0, 100)
    }

    #[test]
    fn no_unsigned_overrides_or_cross_client_claims() -> Result<(), Denial> {
        let mut g = guard(1);
        for name in [
            "client_id",
            "request",
            "request_uri",
            "scope",
            "redirect_uri",
            "state",
            "jti",
            "x",
        ] {
            let request = RequestObject {
                query_names: &["request", "client_id", name],
                ..GOOD
            };
            assert_eq!(
                g.consume(&LIVE, &1, &request, 0, 100),
                Err(Denial::InvalidRequest)
            );
        }
        for request in [
            RequestObject {
                query_names: &["request"],
                ..GOOD
            },
            RequestObject {
                query_client_id: OTHER.client_id,
                ..GOOD
            },
            RequestObject {
                client_id: OTHER.client_id,
                ..GOOD
            },
            RequestObject {
                iss: OTHER.client_id,
                ..GOOD
            },
            RequestObject {
                aud: "https://elsewhere.example/",
                ..GOOD
            },
            RequestObject {
                redirect_uri: "https://app.example/Callback",
                ..GOOD
            },
            RequestObject {
                signature: Some(VerifiedSignature {
                    binding: OTHER,
                    ..SIGNATURE
                }),
                ..GOOD
            },
        ] {
            assert!(g.consume(&LIVE, &1, &request, 0, 100).is_err());
        }
        assert_eq!(
            g.consume(&LIVE, &2, &GOOD, 0, 100),
            Err(Denial::Unauthorized)
        );
        g.consume(&LIVE, &1, &GOOD, 0, 100)
    }

    #[test]
    fn reject_zero_digest_and_invisible_or_unbounded_ids() -> Result<(), Denial> {
        let mut g = guard(1);
        for jti in [
            "",
            "zero-digest",
            "a b",
            "a\u{c}",
            "a\u{85}",
            "a\u{a0}",
            "a\u{34f}",
            "a\u{202e}",
            "a\u{115f}",
            "a\u{1160}",
            "a\u{3164}",
            "a\u{ffa0}",
            "a\u{fe00}",
            "a\u{fe0f}",
            "a\u{e0100}",
            "a\u{e01ef}",
            &"x".repeat(MAX_JTI_BYTES + 1),
        ] {
            assert_eq!(
                g.consume(&LIVE, &1, &RequestObject { jti, ..GOOD }, 0, 100),
                Err(Denial::InvalidRequest)
            );
        }
        assert_eq!(
            g.observe(&replay("zero-digest", 120)),
            Err(Denial::InvalidRequest)
        );
        let request = RequestObject {
            jti: &"x".repeat(MAX_JTI_BYTES),
            ..GOOD
        };
        g.consume(&LIVE, &1, &request, 0, 100)
    }

    #[test]
    fn checked_times_and_policy_never_poison_clock() -> Result<(), Denial> {
        let mut g = guard(1);
        for (iat, exp, now) in [
            (-1, 10, 0),
            (0, 1, -1),
            (0, 0, 0),
            (101, 100, 100),
            (111, 150, 100),
            (100, 120, 130),
            (0, MAX_LIFETIME_SECONDS + 1, 0),
            (i64::MIN, i64::MAX, 1),
            (i64::MAX - 10, i64::MAX, 100),
            (100, 120, i64::MAX),
            (i64::MAX - 10, i64::MAX, i64::MAX),
        ] {
            let request = RequestObject { iat, exp, ..GOOD };
            assert_eq!(
                g.consume(&LIVE, &1, &request, 10, now),
                Err(Denial::InvalidTime)
            );
        }
        for skew in [-1, MAX_SKEW_SECONDS + 1, i64::MAX] {
            assert_eq!(
                g.consume(&LIVE, &1, &fresh("later", 500), skew, 500),
                Err(Denial::InvalidPolicy)
            );
        }
        assert_eq!(g.clients[0].last_now, 0);
        assert!(g.clients[0].spent.is_empty());
        g.consume(&LIVE, &1, &GOOD, 10, 90)?;
        guard(1).consume(&LIVE, &1, &GOOD, 10, 129)?;
        let epoch = RequestObject {
            iat: 0,
            exp: MAX_LIFETIME_SECONDS,
            ..GOOD
        };
        guard(1).consume(&LIVE, &1, &epoch, 0, 0)
    }

    #[test]
    fn observation_checks_binding_before_revocation_and_latches_before_auth() -> Result<(), Denial>
    {
        let mut g = guard(1);
        let revoked = Observation {
            revoked: true,
            ..LIVE
        };
        let foreign = [
            Binding {
                tenant_id: 2,
                ..CLIENT
            },
            Binding {
                client_id: "unknown",
                ..CLIENT
            },
            Binding {
                generation: Generation(0),
                ..CLIENT
            },
            Binding {
                generation: Generation(8),
                ..CLIENT
            },
        ];
        for binding in foreign {
            assert_eq!(
                g.observe(&Observation { binding, ..revoked }),
                Err(Denial::InvalidBinding)
            );
        }
        g.observe(&LIVE)?;
        let bad = RequestObject {
            signature: None,
            ..GOOD
        };
        assert_eq!(g.consume(&revoked, &2, &bad, -1, -1), Err(Denial::Revoked));
        assert_eq!(g.consume(&LIVE, &1, &GOOD, 0, 100), Err(Denial::Revoked));
        for binding in foreign {
            assert_eq!(
                g.observe(&Observation { binding, ..LIVE }),
                Err(Denial::InvalidBinding)
            );
        }
        g.observe(&Observation {
            binding: OTHER,
            ..LIVE
        })
    }

    #[test]
    fn spent_until_max_skew_then_reclaim_even_for_same_id() -> Result<(), Denial> {
        let end = GOOD.exp + MAX_SKEW_SECONDS;
        for next in [GOOD.jti, "new"] {
            let mut g = guard(1);
            g.consume(&LIVE, &1, &GOOD, 0, 100)?;
            assert_eq!(g.consume(&LIVE, &2, &GOOD, -1, -1), Err(Denial::Replay));
            assert_eq!(
                g.consume(&LIVE, &2, &GOOD, -1, i64::MAX),
                Err(Denial::Replay)
            );
            assert_eq!(
                g.consume(&LIVE, &1, &GOOD, MAX_SKEW_SECONDS, end - 1),
                Err(Denial::Replay)
            );
            assert_eq!(
                g.consume(&LIVE, &1, &fresh("other", end - 1), 0, end - 1),
                Err(Denial::Capacity)
            );
            assert_eq!(
                g.consume(&LIVE, &1, &GOOD, MAX_SKEW_SECONDS, end),
                Err(Denial::InvalidTime)
            );
            g.consume(&LIVE, &1, &fresh(next, end), 0, end)?;
            assert_eq!(
                g.consume(&LIVE, &1, &fresh("rollback", 100), 0, 100),
                Err(Denial::InvalidTime)
            );
            assert_eq!(g.clients[0].spent.len(), 1);
        }
        Ok(())
    }

    #[test]
    fn trusted_replay_extends_without_shortening_or_permanent_latch() -> Result<(), Denial> {
        let mut g = guard(1);
        g.consume(&LIVE, &1, &GOOD, 0, 100)?;
        let evidence = replay(GOOD.jti, 155);
        assert_eq!(g.consume(&evidence, &2, &GOOD, -1, -1), Err(Denial::Replay));
        assert_eq!(g.observe(&replay(GOOD.jti, 110)), Err(Denial::Replay));
        assert_eq!(
            g.observe(&replay("invalid", i64::MAX)),
            Err(Denial::InvalidTime)
        );
        assert_eq!(g.clients[0].last_now, 100);
        let end = 155 + MAX_SKEW_SECONDS;
        assert_eq!(
            g.consume(&LIVE, &1, &fresh(GOOD.jti, end - 1), 0, end - 1),
            Err(Denial::Replay)
        );
        g.consume(&LIVE, &1, &fresh(GOOD.jti, end), 0, end)?;
        assert_eq!(g.observe(&replay("expired", 155)), Err(Denial::Replay));
        assert_eq!(g.clients[0].sealed_until, None);
        Ok(())
    }

    #[test]
    fn overflow_seal_is_local_and_requires_valid_time_and_policy() -> Result<(), Denial> {
        let mut g = guard(1);
        let first = replay(GOOD.jti, GOOD.exp);
        assert_eq!(
            g.consume(&first, &2, &GOOD, -1, i64::MAX),
            Err(Denial::Replay)
        );
        assert_eq!(g.consume(&LIVE, &1, &GOOD, 0, 100), Err(Denial::Replay));
        for (id, exp) in [("b", 140), ("c", 150), ("d", 130)] {
            assert_eq!(g.observe(&replay(id, exp)), Err(Denial::Capacity));
        }
        let end = 150 + MAX_SKEW_SECONDS;
        assert_eq!(
            g.consume(&LIVE, &1, &fresh("b", end - 1), 0, end - 1),
            Err(Denial::Replay)
        );
        let next = fresh("c", end);
        assert_eq!(
            g.consume(&LIVE, &1, &next, -1, end),
            Err(Denial::InvalidPolicy)
        );
        assert_eq!(
            g.consume(&LIVE, &1, &next, 0, i64::MAX),
            Err(Denial::Replay)
        );
        assert_eq!(g.clients[0].last_now, 0);
        assert_eq!(g.clients[0].sealed_until, Some(end));

        let other = Observation {
            binding: OTHER,
            ..LIVE
        };
        let request = RequestObject {
            signature: Some(VerifiedSignature {
                binding: OTHER,
                ..SIGNATURE
            }),
            query_client_id: OTHER.client_id,
            client_id: OTHER.client_id,
            iss: OTHER.client_id,
            ..GOOD
        };
        g.consume(&other, &1, &request, 0, 100)?;
        g.consume(&LIVE, &1, &next, 0, end)?;
        assert_eq!(g.clients[0].sealed_until, None);
        assert_eq!(g.consume(&other, &1, &request, 0, 100), Err(Denial::Replay));
        Ok(())
    }
}
