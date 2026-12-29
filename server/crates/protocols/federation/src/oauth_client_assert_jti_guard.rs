//! RFC 7523 private_key_jwt admission after strict decoding and JWS verification.
//! Require a single JWT bearer client assertion and no competing authentication.
//! Reject duplicate members, ambiguous encodings, unsupported JOSE headers and
//! additional audiences upstream. Enforce any other signed constraints (e.g. nbf).
//! Client authentication alone grants no user authority.
//!
//! Serialize observations and consumption per tenant, sampling trusted Unix
//! seconds under the lock. Persist replay records, terminal evidence, policy
//! and clock floors atomically across replicas and restarts before issuing
//! tokens. This guard is in memory only. Never log inputs or return diagnostics.
#![forbid(unsafe_code)]

use super::oauth_dpop_proof_guard::DpopProvider;
pub use super::oauth_jar_request_guard::Binding;
use setjoin_contracts::ids::Generation;
use std::net::IpAddr;

pub const MAX_LIFETIME_SECONDS: i64 = 300;
pub const MAX_CLIENTS_PER_TENANT: usize = 128;
pub const MAX_IDS_PER_TENANT: usize = 4096;
pub const MAX_IDS_PER_CLIENT: usize = 1024;
const MAX_UNIX_SECONDS: i64 = 253_402_300_799;
const MAX_CLIENT_BYTES: usize = 256;
const MAX_JTI_BYTES: usize = 512;
const MAX_ENDPOINT_BYTES: usize = 2048;
const ZERO: [u8; 32] = [0; 32];

/// Internal only. Give peers one uniform invalid_client response.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    InvalidBinding,
    InvalidPolicy,
    InvalidTime,
    InvalidAssertion,
    Compromised,
    Revoked,
    Quarantined,
    Replay,
    Capacity,
}

/// Trusted client registration. Rotate generation on key or endpoint changes.
#[derive(Clone, Copy)]
pub struct Registration<'a> {
    pub binding: Binding<'a>,
    pub algorithm: &'a str,
    pub key_thumbprint: [u8; 32],
    pub max_lifetime_seconds: i64,
}

/// Original signed window and SHA-256 of the exact decoded ID already spent.
#[derive(Clone, Copy)]
pub struct ReplayEvidence {
    pub jti_digest: [u8; 32],
    pub iat: i64,
    pub exp: i64,
}

/// Authoritative registration facts only. Never infer these from JWT fields.
#[derive(Clone, Copy)]
pub struct Observation<'a> {
    pub binding: Binding<'a>,
    pub compromised: bool,
    pub revoked: bool,
    pub quarantined: bool,
    pub replay: Option<ReplayEvidence>,
}

/// Registration, actual algorithm and RFC 7638 SHA-256 thumbprint of the
/// public key that verified this exact JWS. Never trust a JWT-supplied key.
#[derive(Clone, Copy)]
pub struct VerifiedSignature<'a> {
    pub binding: Binding<'a>,
    pub algorithm: &'a str,
    pub key_thumbprint: [u8; 32],
}

/// Exact protected header and signed claims. Use None on verification failure.
#[derive(Clone, Copy)]
pub struct ClientAssertion<'a> {
    pub signature: Option<VerifiedSignature<'a>>,
    pub alg: &'a str,
    pub iss: &'a str,
    pub sub: &'a str,
    pub aud: &'a str,
    pub jti: &'a str,
    pub iat: i64,
    pub exp: i64,
}

fn visible(value: &str, limit: usize) -> bool {
    (1..=limit).contains(&value.len()) && value.bytes().all(|b| b.is_ascii_graphic())
}

fn valid_binding(binding: Binding<'_>, tenant_id: i64) -> bool {
    binding.tenant_id == tenant_id
        && binding.generation != Generation(0)
        && visible(binding.client_id, MAX_CLIENT_BYTES)
}

// Same native public unicast profile as OIDC discovery. Do not canonicalize
// mapped v6 into v4, even when the embedded v4 is globally routable.
fn public_ip(ip: IpAddr) -> bool {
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

fn valid_endpoint(provider: &impl DpopProvider, endpoint: &str) -> bool {
    // DPoP's url::Host::parse and exact URL round trip reject IPv4 aliases,
    // userinfo, escapes, dot segments, queries and fragments before inspection.
    if !visible(endpoint, MAX_ENDPOINT_BYTES) || !provider.canonical_https(endpoint) {
        return false;
    }
    let Some((authority, _)) = endpoint
        .strip_prefix("https://")
        .and_then(|s| s.split_once('/'))
    else {
        return false;
    };
    if let Some(v6) = authority.strip_prefix('[') {
        return v6
            .split_once(']')
            .is_some_and(|(host, _)| host.parse().is_ok_and(|ip| public_ip(IpAddr::V6(ip))));
    }
    let host = authority
        .split_once(':')
        .map_or(authority, |(host, _)| host);
    match host.parse() {
        Ok(ip) => public_ip(IpAddr::V4(ip)),
        Err(_) => {
            host.contains('.')
                && !host.ends_with(".localhost")
                && !host.ends_with(".local")
                && !host.ends_with(".internal")
                && !host.ends_with(".home.arpa")
                && host != "home.arpa"
        }
    }
}

fn lifetime(iat: i64, exp: i64) -> Result<i64, Denial> {
    exp.checked_sub(iat)
        .filter(|seconds| {
            iat >= 0 && exp <= MAX_UNIX_SECONDS && (1..=MAX_LIFETIME_SECONDS).contains(seconds)
        })
        .ok_or(Denial::InvalidTime)
}

struct Spent {
    digest: [u8; 32],
    until: i64,
}

struct Client<'a> {
    pin: Registration<'a>,
    compromised: bool,
    revoked: bool,
    last_now: i64,
    held_floor: i64,
    spent: Vec<Spent>,
    sealed_until: Option<i64>,
}

impl Client<'_> {
    fn refresh_limit(
        &mut self,
        assertion: &ClientAssertion<'_>,
        endpoint: &str,
        max_lifetime_seconds: i64,
        now: i64,
    ) -> Result<i64, Denial> {
        if !(1..=self.held_floor).contains(&max_lifetime_seconds) {
            return Err(Denial::InvalidPolicy);
        }
        if !(self.last_now..=MAX_UNIX_SECONDS).contains(&now) {
            return Err(Denial::InvalidTime);
        }
        if assertion.aud != endpoint {
            return Err(Denial::InvalidAssertion);
        }
        let ttl = lifetime(assertion.iat, assertion.exp)?;
        if now < assertion.iat || now >= assertion.exp {
            return Err(Denial::InvalidTime);
        }
        // A tighter trusted limit survives even a refusal for excessive TTL.
        self.held_floor = max_lifetime_seconds;
        self.last_now = now;
        Ok(ttl)
    }

    // Visit every occupied slot and compare full digests with CtOutput.
    fn find(&mut self, provider: &impl DpopProvider, digest: [u8; 32]) -> Option<&mut Spent> {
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
        provider: &impl DpopProvider,
        evidence: ReplayEvidence,
        limit: usize,
    ) -> Denial {
        let digest = evidence.jti_digest;
        if provider.ct_eq(digest, ZERO) {
            return Denial::InvalidAssertion;
        }
        if let Err(reason) = lifetime(evidence.iat, evidence.exp) {
            return reason;
        }
        let until = evidence.exp;
        if until <= self.last_now {
            return Denial::Replay;
        }
        if let Some(entry) = self.find(provider, digest) {
            entry.until = entry.until.max(until);
        } else if self.spent.len() < limit {
            self.spent.push(Spent { digest, until });
        } else {
            // Cover every unrecorded authoritative spend without evicting an
            // active ID or closing any other client. Evidence may arrive late.
            self.sealed_until = Some(self.sealed_until.map_or(until, |end| end.max(until)));
            return Denial::Capacity;
        }
        Denial::Replay
    }
}

/// Use the host's `oauth_dpop_proof_provider!` for SHA-256, CtOutput equality
/// and canonical URL parsing. The audience is an identifier, never fetched.
pub struct OAuthClientAssertJtiGuard<'a, P> {
    tenant_id: i64,
    token_endpoint: &'a str,
    clients: Vec<Client<'a>>,
    capacity_per_client: usize,
    provider: P,
}

impl<'a, P: DpopProvider> OAuthClientAssertJtiGuard<'a, P> {
    /// Preallocate disjoint quotas. Only one current generation per client.
    pub fn new(
        tenant_id: i64,
        token_endpoint: &'a str,
        registrations: &[Registration<'a>],
        capacity_per_client: usize,
        provider: P,
    ) -> Result<Self, Denial> {
        if tenant_id <= 0
            || !(1..=MAX_CLIENTS_PER_TENANT).contains(&registrations.len())
            || !(1..=MAX_IDS_PER_CLIENT).contains(&capacity_per_client)
            || registrations
                .len()
                .checked_mul(capacity_per_client)
                .is_none_or(|total| total > MAX_IDS_PER_TENANT)
            || !valid_endpoint(&provider, token_endpoint)
        {
            return Err(Denial::InvalidPolicy);
        }
        let mut clients = Vec::<Client<'a>>::new();
        clients
            .try_reserve_exact(registrations.len())
            .map_err(|_| Denial::Capacity)?;
        for &pin in registrations {
            if !valid_binding(pin.binding, tenant_id)
                || !matches!(pin.algorithm, "RS256" | "ES256" | "EdDSA")
                || provider.ct_eq(pin.key_thumbprint, ZERO)
                || !(1..=MAX_LIFETIME_SECONDS).contains(&pin.max_lifetime_seconds)
                || clients
                    .iter()
                    .any(|c| c.pin.binding.client_id == pin.binding.client_id)
            {
                return Err(Denial::InvalidPolicy);
            }
            let mut spent = Vec::new();
            spent
                .try_reserve_exact(capacity_per_client)
                .map_err(|_| Denial::Capacity)?;
            clients.push(Client {
                pin,
                compromised: false,
                revoked: false,
                last_now: 0,
                held_floor: pin.max_lifetime_seconds,
                spent,
                sealed_until: None,
            });
        }
        Ok(Self {
            tenant_id,
            token_endpoint,
            clients,
            capacity_per_client,
            provider,
        })
    }

    /// Clockless import. A refusal may commit a fence. Success grants no access.
    pub fn observe(&mut self, live: &Observation<'_>) -> Result<(), Denial> {
        self.observe_client(live)?;
        if live.quarantined {
            return Err(Denial::Quarantined);
        }
        Ok(())
    }

    fn observe_client(&mut self, live: &Observation<'_>) -> Result<(&P, &mut Client<'a>), Denial> {
        if !valid_binding(live.binding, self.tenant_id) {
            return Err(Denial::InvalidBinding);
        }
        let client = self
            .clients
            .iter_mut()
            .find(|c| c.pin.binding == live.binding)
            .ok_or(Denial::InvalidBinding)?;
        client.compromised |= live.compromised;
        client.revoked |= live.revoked;
        let replay = live.replay.map(|evidence| {
            client.observe_replay(&self.provider, evidence, self.capacity_per_client)
        });
        if client.compromised {
            return Err(Denial::Compromised);
        }
        if client.revoked {
            return Err(Denial::Revoked);
        }
        if let Some(reason) = replay {
            return Err(reason);
        }
        Ok((&self.provider, client))
    }

    /// Apply trusted evidence first, then consume once in [iat, exp) without
    /// skew. A live lifetime limit may only tighten within this generation.
    pub fn consume(
        &mut self,
        live: &Observation<'_>,
        assertion: &ClientAssertion<'_>,
        max_lifetime_seconds: i64,
        now: i64,
    ) -> Result<(), Denial> {
        let endpoint = self.token_endpoint;
        let limit = self.capacity_per_client;
        let (provider, client) = self.observe_client(live)?;
        let signature = assertion.signature.ok_or(Denial::InvalidAssertion)?;
        if signature.binding != live.binding
            || assertion.iss != live.binding.client_id
            || assertion.sub != live.binding.client_id
        {
            return Err(Denial::InvalidBinding);
        }
        if signature.algorithm != client.pin.algorithm
            || assertion.alg != client.pin.algorithm
            || !provider.ct_eq(signature.key_thumbprint, client.pin.key_thumbprint)
        {
            return Err(Denial::InvalidAssertion);
        }
        if !visible(assertion.jti, MAX_JTI_BYTES) {
            return Err(Denial::InvalidAssertion);
        }
        let digest = provider.sha256(assertion.jti);
        if provider.ct_eq(digest, ZERO) {
            return Err(Denial::InvalidAssertion);
        }
        let active = |until| now < until || now > MAX_UNIX_SECONDS;
        if client.sealed_until.is_some_and(active)
            || client
                .find(provider, digest)
                .is_some_and(|entry| active(entry.until))
        {
            return Err(Denial::Replay);
        }
        let ttl = client.refresh_limit(assertion, endpoint, max_lifetime_seconds, now);
        if live.quarantined {
            return Err(Denial::Quarantined);
        }
        let ttl = ttl?;
        client.spent.retain(|entry| now < entry.until);
        client.sealed_until = None;
        if ttl > client.held_floor {
            return Err(Denial::InvalidTime);
        }
        if client.spent.len() >= limit {
            return Err(Denial::Capacity);
        }
        client.spent.push(Spent {
            digest,
            until: assertion.exp,
        });
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Checks;

    impl DpopProvider for Checks {
        fn sha256(&self, value: &str) -> [u8; 32] {
            if value == "zero-digest" {
                return ZERO;
            }
            // These ASCII fixtures need no legacy JSON escaping.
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

    const AUD: &str = "https://issuer.example/oauth/token";
    const CLIENT: Binding<'static> = Binding {
        tenant_id: 1,
        client_id: "app-a",
        generation: Generation(7),
    };
    const OTHER: Binding<'static> = Binding {
        client_id: "app-b",
        ..CLIENT
    };
    const PIN: Registration<'static> = Registration {
        binding: CLIENT,
        algorithm: "ES256",
        key_thumbprint: [1; 32],
        max_lifetime_seconds: 60,
    };
    const SECOND: Registration<'static> = Registration {
        binding: OTHER,
        key_thumbprint: [2; 32],
        ..PIN
    };
    const LIVE: Observation<'static> = Observation {
        binding: CLIENT,
        compromised: false,
        revoked: false,
        quarantined: false,
        replay: None,
    };
    const SIGNATURE: VerifiedSignature<'static> = VerifiedSignature {
        binding: CLIENT,
        algorithm: PIN.algorithm,
        key_thumbprint: PIN.key_thumbprint,
    };
    const GOOD: ClientAssertion<'static> = ClientAssertion {
        signature: Some(SIGNATURE),
        alg: PIN.algorithm,
        iss: CLIENT.client_id,
        sub: CLIENT.client_id,
        aud: AUD,
        jti: "first",
        iat: 100,
        exp: 120,
    };

    fn guard(limit: usize) -> OAuthClientAssertJtiGuard<'static, Checks> {
        OAuthClientAssertJtiGuard::new(1, AUD, &[PIN, SECOND], limit, Checks).unwrap()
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

    fn fresh(jti: &str, iat: i64) -> ClientAssertion<'_> {
        ClientAssertion {
            jti,
            iat,
            exp: iat + 10,
            ..GOOD
        }
    }

    #[test]
    fn bounded_unique_pins_and_disjoint_quotas() {
        let new = |tenant, pins: &[Registration<'_>], limit| {
            OAuthClientAssertJtiGuard::new(tenant, AUD, pins, limit, Checks).err()
        };
        let invalid = Some(Denial::InvalidPolicy);
        assert_eq!(new(0, &[PIN], 1), invalid);
        assert_eq!(new(1, &[], 1), invalid);
        assert_eq!(new(1, &[PIN; MAX_CLIENTS_PER_TENANT + 1], 1), invalid);
        let rotated = Registration {
            binding: Binding {
                generation: Generation(8),
                ..CLIENT
            },
            ..PIN
        };
        assert_eq!(new(1, &[PIN, rotated], 1), invalid);
        for limit in [0, MAX_IDS_PER_CLIENT + 1, usize::MAX] {
            assert_eq!(new(1, &[PIN], limit), invalid);
        }
        let names = ["a", "b", "c", "d", "e"];
        let pins = names.map(|client_id| Registration {
            binding: Binding {
                client_id,
                ..CLIENT
            },
            ..PIN
        });
        assert_eq!(new(1, &pins, MAX_IDS_PER_CLIENT), invalid);
        assert_eq!(new(1, &pins[..4], MAX_IDS_PER_CLIENT), None);
        for binding in [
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
            Binding {
                client_id: &"a".repeat(MAX_CLIENT_BYTES + 1),
                ..CLIENT
            },
        ] {
            assert_eq!(new(1, &[Registration { binding, ..PIN }], 1), invalid);
        }
        assert_eq!(
            new(
                1,
                &[Registration {
                    key_thumbprint: ZERO,
                    ..PIN
                }],
                1
            ),
            invalid
        );
        for max_lifetime_seconds in [-1, 0, MAX_LIFETIME_SECONDS + 1, i64::MAX] {
            assert_eq!(
                new(
                    1,
                    &[Registration {
                        max_lifetime_seconds,
                        ..PIN
                    }],
                    1
                ),
                invalid
            );
        }
    }

    #[test]
    fn audience_requires_canonical_https_and_native_public_literals() {
        let check =
            |endpoint: &str| OAuthClientAssertJtiGuard::new(1, endpoint, &[PIN], 1, Checks).err();
        for endpoint in [
            "http://issuer.example/token",
            "https://user@issuer.example/token",
            "https://issuer.example/token#f",
            "https://issuer.example/token?q",
            "https://issuer.example:0/token",
            "https://issuer.example/a/../token",
            "https://issuer.example./token",
            "https://issuer.example/\u{3164}",
            &format!("https://issuer.example/{}", "a".repeat(MAX_ENDPOINT_BYTES)),
        ] {
            assert_eq!(check(endpoint), Some(Denial::InvalidPolicy));
        }
        for host in [
            "localhost",
            "app.localhost",
            "app.localhost.",
            "app.internal",
            "app.local",
            "app.home.arpa",
            "localhost:8443",
            "127.1",
            "127.0.0.1:8443",
            "0.0.0.0",
            "8.8.2056",
            "010.010.010.010",
            "0x08080808",
            "134744072",
            "10.0.0.1",
            "100.64.0.1",
            "169.254.1.1",
            "172.16.0.1",
            "192.168.0.1",
            "192.0.2.9",
            "198.18.0.1",
            "224.0.0.1",
            "255.255.255.255",
            "[::]",
            "[::1]:8443",
            "[::ffff:8.8.8.8]",
            "[::ffff:808:808]",
            "[64:ff9b::808:808]",
            "[fc00::1]",
            "[fe80::1]",
            "[ff02::1]",
            "[2001:db8::1]",
            "[2002:808:808::1]",
            "[3fff::1]",
        ] {
            assert_eq!(
                check(&format!("https://{host}/token")),
                Some(Denial::InvalidPolicy)
            );
        }
        for endpoint in [
            AUD,
            "https://8.8.8.8/token",
            "https://[2606:4700:4700::1111]:8443/token",
        ] {
            assert_eq!(check(endpoint), None);
        }
    }

    #[test]
    fn exact_pinned_header_verification_algorithm_and_key() -> Result<(), Denial> {
        for algorithm in [
            "", "none", "None", "HS256", "HS384", "HS512", "PS256", "es256", "ES256 ",
        ] {
            let pin = Registration { algorithm, ..PIN };
            assert!(OAuthClientAssertJtiGuard::new(1, AUD, &[pin], 1, Checks).is_err());
        }
        let mut g = guard(1);
        for algorithm in ["none", "HS256", "RS256", "EdDSA", "ES256 "] {
            let signature = Some(VerifiedSignature {
                algorithm,
                ..SIGNATURE
            });
            for assertion in [
                ClientAssertion { signature, ..GOOD },
                ClientAssertion {
                    alg: algorithm,
                    ..GOOD
                },
                ClientAssertion {
                    alg: algorithm,
                    signature,
                    ..GOOD
                },
            ] {
                assert_eq!(
                    g.consume(&LIVE, &assertion, 60, 100),
                    Err(Denial::InvalidAssertion)
                );
            }
        }
        for signature in [
            None,
            Some(VerifiedSignature {
                key_thumbprint: ZERO,
                ..SIGNATURE
            }),
            Some(VerifiedSignature {
                key_thumbprint: SECOND.key_thumbprint,
                ..SIGNATURE
            }),
        ] {
            assert_eq!(
                g.consume(&LIVE, &ClientAssertion { signature, ..GOOD }, 60, 100),
                Err(Denial::InvalidAssertion)
            );
        }
        g.consume(&LIVE, &GOOD, 60, 100)?;
        for algorithm in ["RS256", "EdDSA"] {
            let pin = Registration { algorithm, ..PIN };
            let mut other = OAuthClientAssertJtiGuard::new(1, AUD, &[pin], 1, Checks)?;
            let signature = Some(VerifiedSignature {
                algorithm,
                ..SIGNATURE
            });
            other.consume(
                &LIVE,
                &ClientAssertion {
                    alg: algorithm,
                    signature,
                    ..GOOD
                },
                60,
                100,
            )?;
        }
        Ok(())
    }

    #[test]
    fn exact_issuer_subject_audience_and_bounded_ids() -> Result<(), Denial> {
        let mut g = guard(1);
        for assertion in [
            ClientAssertion {
                iss: OTHER.client_id,
                ..GOOD
            },
            ClientAssertion {
                sub: OTHER.client_id,
                ..GOOD
            },
            ClientAssertion {
                iss: "APP-A",
                sub: "APP-A",
                ..GOOD
            },
            ClientAssertion {
                signature: Some(VerifiedSignature {
                    binding: OTHER,
                    ..SIGNATURE
                }),
                ..GOOD
            },
        ] {
            assert_eq!(
                g.consume(&LIVE, &assertion, 60, 100),
                Err(Denial::InvalidBinding)
            );
        }
        for aud in [
            "",
            "https://issuer.example/",
            "https://issuer.example/oauth/token/",
            "https://issuer.example/oauth/Token",
            "https://issuer.example:443/oauth/token",
            "https://issuer.example/oauth/token?extra",
            "https://other.example/oauth/token",
        ] {
            assert_eq!(
                g.consume(&LIVE, &ClientAssertion { aud, ..GOOD }, 60, 100),
                Err(Denial::InvalidAssertion)
            );
        }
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
            &"a".repeat(MAX_JTI_BYTES + 1),
        ] {
            assert_eq!(
                g.consume(&LIVE, &ClientAssertion { jti, ..GOOD }, 60, 100),
                Err(Denial::InvalidAssertion)
            );
        }
        g.consume(
            &LIVE,
            &ClientAssertion {
                jti: &"a".repeat(MAX_JTI_BYTES),
                ..GOOD
            },
            60,
            100,
        )
    }

    #[test]
    fn terminal_fences_are_clockless_scoped_and_ordered() -> Result<(), Denial> {
        let mut g = guard(1);
        let foreign = [
            Binding {
                tenant_id: 2,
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
            Binding {
                client_id: "unknown",
                ..CLIENT
            },
        ];
        let both = Observation {
            compromised: true,
            revoked: true,
            quarantined: true,
            ..LIVE
        };
        for binding in foreign {
            assert_eq!(
                g.observe(&Observation { binding, ..both }),
                Err(Denial::InvalidBinding)
            );
        }
        let quarantine = Observation {
            quarantined: true,
            ..LIVE
        };
        assert_eq!(
            g.consume(&quarantine, &GOOD, 60, 100),
            Err(Denial::Quarantined)
        );
        g.consume(&LIVE, &GOOD, 60, 100)?;
        let revoked = Observation {
            revoked: true,
            ..quarantine
        };
        let bad = ClientAssertion {
            signature: None,
            ..GOOD
        };
        assert_eq!(g.consume(&revoked, &bad, 0, -1), Err(Denial::Revoked));
        assert_eq!(g.observe(&LIVE), Err(Denial::Revoked));
        assert_eq!(
            g.consume(&both, &bad, 0, i64::MAX),
            Err(Denial::Compromised)
        );
        assert_eq!(g.observe(&revoked), Err(Denial::Compromised));
        assert_eq!(g.consume(&LIVE, &GOOD, 60, 100), Err(Denial::Compromised));
        for binding in foreign {
            assert_eq!(
                g.observe(&Observation { binding, ..LIVE }),
                Err(Denial::InvalidBinding)
            );
        }
        g.observe(&Observation {
            binding: OTHER,
            ..LIVE
        })?;
        assert_eq!(guard(1).observe(&both), Err(Denial::Compromised));
        Ok(())
    }

    #[test]
    fn quarantine_preserves_assertion_lifetime_limit_without_spending_jti() {
        let mut g = guard(1);
        let paused = Observation {
            quarantined: true,
            ..LIVE
        };
        assert_eq!(g.consume(&paused, &GOOD, 10, 100), Err(Denial::Quarantined));
        assert_eq!(g.consume(&LIVE, &GOOD, 60, 101), Err(Denial::InvalidPolicy));
        assert_eq!(g.consume(&LIVE, &GOOD, 10, 101), Err(Denial::InvalidTime));
        assert_eq!(g.consume(&LIVE, &fresh(GOOD.jti, 101), 10, 101), Ok(()));
    }

    #[test]
    fn exclusive_expiry_full_lifetime_and_monotonic_tightening() -> Result<(), Denial> {
        let mut g = guard(1);
        for (iat, exp, now) in [
            (-1, 10, 0),
            (0, 1, -1),
            (0, 0, 0),
            (101, 100, 100),
            (101, 120, 100),
            (100, 120, 120),
            (i64::MIN, i64::MAX, 0),
            (i64::MAX - 1, i64::MAX, i64::MAX),
            (100, 120, i64::MAX),
            (MAX_UNIX_SECONDS, MAX_UNIX_SECONDS + 1, MAX_UNIX_SECONDS),
        ] {
            let assertion = ClientAssertion { iat, exp, ..GOOD };
            assert_eq!(
                g.consume(&LIVE, &assertion, 1, now),
                Err(Denial::InvalidTime)
            );
        }
        for limit in [0, -1, 61, MAX_LIFETIME_SECONDS + 1, i64::MAX] {
            assert_eq!(
                g.consume(&LIVE, &fresh("later", 500), limit, 500),
                Err(Denial::InvalidPolicy)
            );
        }
        let client = &g.clients[0];
        assert_eq!((client.held_floor, client.last_now), (60, 0));
        assert!(client.spent.is_empty());
        // One second remaining still exceeds a limit on exp - iat.
        assert_eq!(g.consume(&LIVE, &GOOD, 19, 119), Err(Denial::InvalidTime));
        assert_eq!(
            g.consume(&LIVE, &fresh("later", 500), 20, 500),
            Err(Denial::InvalidPolicy)
        );
        assert_eq!(g.consume(&LIVE, &GOOD, 1, 118), Err(Denial::InvalidTime));
        assert_eq!((g.clients[0].held_floor, g.clients[0].last_now), (19, 119));
        g.consume(&LIVE, &ClientAssertion { iat: 101, ..GOOD }, 19, 119)?;
        let pin = Registration {
            max_lifetime_seconds: MAX_LIFETIME_SECONDS,
            ..PIN
        };
        let epoch = ClientAssertion {
            iat: 0,
            exp: MAX_LIFETIME_SECONDS,
            ..GOOD
        };
        OAuthClientAssertJtiGuard::new(1, AUD, &[pin], 1, Checks)?.consume(
            &LIVE,
            &epoch,
            MAX_LIFETIME_SECONDS,
            0,
        )
    }

    #[test]
    fn replay_until_expiry_no_early_eviction_or_cross_client_denial() -> Result<(), Denial> {
        let mut g = guard(1);
        g.consume(&LIVE, &GOOD, 20, 100)?;
        for now in [-1, 100, 119, i64::MAX] {
            assert_eq!(g.consume(&LIVE, &GOOD, 0, now), Err(Denial::Replay));
        }
        assert_eq!(
            g.consume(&LIVE, &fresh("new", 119), 20, 119),
            Err(Denial::Capacity)
        );
        assert_eq!(
            g.consume(&LIVE, &fresh(GOOD.jti, 119), 20, 119),
            Err(Denial::Replay)
        );
        let other = Observation {
            binding: OTHER,
            ..LIVE
        };
        let assertion = ClientAssertion {
            signature: Some(VerifiedSignature {
                binding: OTHER,
                key_thumbprint: SECOND.key_thumbprint,
                ..SIGNATURE
            }),
            iss: OTHER.client_id,
            sub: OTHER.client_id,
            ..GOOD
        };
        g.consume(&other, &assertion, 60, 100)?;
        assert_eq!(g.consume(&LIVE, &GOOD, 20, 120), Err(Denial::InvalidTime));
        g.consume(&LIVE, &fresh(GOOD.jti, 120), 20, 120)?;
        assert_eq!(
            g.consume(&LIVE, &fresh("rollback", 119), 20, 119),
            Err(Denial::InvalidTime)
        );
        g.consume(&LIVE, &fresh("new", 130), 20, 130)?;
        assert_eq!(g.clients[0].spent.len(), 1);
        assert_eq!(g.consume(&other, &assertion, 60, 100), Err(Denial::Replay));
        Ok(())
    }

    #[test]
    fn reclaim_only_expired_ids_and_keep_live_replay_ahead_of_quarantine() -> Result<(), Denial> {
        let mut g = guard(2);
        let quarantine = Observation {
            quarantined: true,
            ..LIVE
        };
        assert_eq!(g.observe(&quarantine), Err(Denial::Quarantined));
        g.consume(&LIVE, &GOOD, 60, 100)?;
        g.consume(&LIVE, &fresh("short", 100), 60, 100)?;
        g.consume(&LIVE, &fresh("next", 110), 60, 110)?;
        for jti in [GOOD.jti, "next"] {
            assert_eq!(
                g.consume(&quarantine, &fresh(jti, 110), 0, -1),
                Err(Denial::Replay)
            );
        }
        assert_eq!(
            g.consume(&LIVE, &fresh("short", 110), 60, 110),
            Err(Denial::Capacity)
        );
        g.consume(&LIVE, &fresh("short", 120), 60, 120)?;
        assert_eq!(g.clients[0].spent.len(), 1);
        Ok(())
    }

    #[test]
    fn trusted_spends_extend_and_overflow_only_until_expiry() -> Result<(), Denial> {
        let mut g = guard(1);
        assert_eq!(
            g.observe(&replay("zero-digest", 120)),
            Err(Denial::InvalidAssertion)
        );
        assert_eq!(g.observe(&replay("a", i64::MAX)), Err(Denial::InvalidTime));
        assert_eq!(
            g.consume(&replay(GOOD.jti, 120), &GOOD, 0, -1),
            Err(Denial::Replay)
        );
        assert_eq!(g.observe(&replay(GOOD.jti, 150)), Err(Denial::Replay));
        assert_eq!(g.observe(&replay(GOOD.jti, 110)), Err(Denial::Replay));
        assert_eq!(
            g.consume(&LIVE, &fresh(GOOD.jti, 149), 60, 149),
            Err(Denial::Replay)
        );
        for (id, exp) in [("b", 155), ("c", 160), ("d", 140)] {
            assert_eq!(g.observe(&replay(id, exp)), Err(Denial::Capacity));
        }
        assert_eq!(
            g.consume(&LIVE, &fresh("other", 159), 60, 159),
            Err(Denial::Replay)
        );
        assert_eq!(
            g.consume(&LIVE, &fresh("c", 160), 0, 160),
            Err(Denial::InvalidPolicy)
        );
        assert_eq!(g.consume(&LIVE, &GOOD, 1, i64::MAX), Err(Denial::Replay));
        assert_eq!(g.clients[0].sealed_until, Some(160));
        assert_eq!(g.clients[1].sealed_until, None);
        g.consume(&LIVE, &fresh("c", 160), 60, 160)?;
        assert_eq!(g.observe(&replay("late", 160)), Err(Denial::Replay));
        assert_eq!(g.clients[0].sealed_until, None);
        Ok(())
    }

    #[test]
    fn wrong_key_or_alg_cannot_probe_spent_jti_or_quarantine() -> Result<(), Denial> {
        let mut g = guard(1);
        g.consume(&LIVE, &GOOD, 60, 100)?;
        let quarantined = Observation {
            quarantined: true,
            ..LIVE
        };
        let wrong_key = ClientAssertion {
            signature: Some(VerifiedSignature {
                key_thumbprint: [9; 32],
                ..SIGNATURE
            }),
            ..GOOD
        };
        let wrong_alg = ClientAssertion {
            signature: Some(VerifiedSignature {
                algorithm: "RS256",
                ..SIGNATURE
            }),
            ..GOOD
        };
        for bad in [wrong_key, wrong_alg] {
            assert_eq!(
                g.consume(&LIVE, &bad, 60, 100),
                Err(Denial::InvalidAssertion)
            );
            assert_eq!(
                g.consume(&quarantined, &bad, 60, 100),
                Err(Denial::InvalidAssertion)
            );
        }
        assert_eq!(g.consume(&LIVE, &GOOD, 60, 100), Err(Denial::Replay));
        Ok(())
    }
}
