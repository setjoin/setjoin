//! OIDC Core ID-token admission after pinned JWS verification. Serialize one
//! guard per tenant, sampling Unix seconds under the lock. The host must bind
//! the original request to the live client generation, issuer and local user,
//! and generate a fresh unpredictable nonce for every request. Persist replay
//! and terminal evidence atomically with admission across replicas/restarts.
//!
//! Use the sibling `oidc_backchannel_logout_provider!` adapter for SHA-256,
//! CtOutput comparisons, canonical issuer parsing and sealed user checks.
//! Never log inputs or return internal denial distinctions to the peer.
#![forbid(unsafe_code)]

use super::oidc_backchannel_logout_guard::{Hash, LiveSession, LogoutProvider};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use serde_json::value::RawValue;
use setjoin_contracts::ids::Generation;
use setjoin_contracts::json::parse_json;
use std::collections::BTreeMap;

pub const MAX_CLIENTS_PER_TENANT: usize = 64;
pub const MAX_NONCES_PER_TENANT: usize = 4096;
pub const MAX_SKEW_SECONDS: i64 = 180;
pub const MAX_LIFETIME_SECONDS: i64 = 300;
pub const MAX_AUTH_AGE_SECONDS: i64 = 86_400;
const MAX_NOW: i64 = i64::MAX - MAX_LIFETIME_SECONDS - 2 * MAX_SKEW_SECONDS;
const MAX_PAYLOAD_BYTES: usize = 16 * 1024;
const MAX_CLIENT_BYTES: usize = 256;
const MAX_ISSUER_BYTES: usize = "https://".len() + 253;
const ZERO: Hash = [0; 32];

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    InvalidBinding,
    InvalidPolicy,
    InvalidTime,
    InvalidToken,
    InsufficientAssurance,
    Ineligible,
    Revoked,
    Compromised,
    Replay,
    AtCapacity,
    Unavailable,
}

#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Binding<'a> {
    pub tenant_id: i64,
    pub client_id: &'a str,
    pub generation: Generation,
}

#[derive(Clone, Copy)]
pub enum State {
    Active,
    Quarantined,
    Revoked,
    Compromised,
}

#[derive(Clone, Copy)]
pub struct Policy {
    pub skew_seconds: i64,
    pub max_auth_age_seconds: i64,
    /// Require an issuer whose exact aal2/aal3, mfa and WebAuthn method
    /// values attest to a verified phishing-resistant ceremony.
    pub require_phishing_resistant_mfa: bool,
}

/// Authoritative registration status, independent of the presented token.
#[derive(Clone, Copy)]
pub struct LiveClient<'a> {
    pub binding: Binding<'a>,
    pub state: State,
    pub policy: Policy,
}

/// The saved authorization transaction. Session generation belongs to the
/// direct user, independently of the original client registration generation.
/// Require a pinned subject. Supply full SHA-256 of each exact ASCII artifact
/// delivered alongside the ID token. Absence requires the claim to be absent.
pub struct Expected<'a> {
    pub session: LiveSession<'a>,
    pub client_generation: Generation,
    pub nonce_sha256: Hash,
    pub access_token_sha256: Option<Hash>,
    pub code_sha256: Option<Hash>,
}

/// Exact signed payload, actual JWS algorithm and SHA-256 thumbprint of the
/// verified key. Supply None on verification failure or ambiguous evidence.
pub struct IdToken<'a> {
    pub payload: &'a [u8],
    pub algorithm: &'a str,
    pub verified_thumbprint: Option<Hash>,
}

struct Spent {
    nonce: Hash,
    until: i64,
}

struct Bucket<'a> {
    binding: Binding<'a>,
    terminal: Option<Denial>,
    last_now: i64,
    sealed_until: Option<i64>,
    spent: Vec<Spent>,
}

pub struct OidcNonceBindingGuard<'a, P> {
    tenant_id: i64,
    capacity: usize,
    provider: P,
    buckets: Vec<Bucket<'a>>,
}

fn visible(value: &str, limit: usize) -> bool {
    (1..=limit).contains(&value.len()) && value.bytes().all(|b| b.is_ascii_graphic())
}

impl Binding<'_> {
    fn valid_for(self, tenant_id: i64) -> bool {
        self.tenant_id == tenant_id
            && self.generation != Generation(0)
            && visible(self.client_id, MAX_CLIENT_BYTES)
    }
}

impl Policy {
    fn validate(self) -> Result<(), Denial> {
        if !(0..=MAX_SKEW_SECONDS).contains(&self.skew_seconds)
            || !(1..=MAX_AUTH_AGE_SECONDS).contains(&self.max_auth_age_seconds)
        {
            return Err(Denial::InvalidPolicy);
        }
        Ok(())
    }
}

type Claims<'a> = BTreeMap<String, &'a RawValue>;

fn field<'a>(claims: &Claims<'a>, name: &str) -> Result<&'a str, Denial> {
    claims
        .get(name)
        .map(|raw| raw.get())
        .ok_or(Denial::InvalidToken)
}

fn identifier(raw: &str, limit: usize) -> Result<String, Denial> {
    let value: String = serde_json::from_str(raw).map_err(|_| Denial::InvalidToken)?;
    visible(&value, limit)
        .then_some(value)
        .ok_or(Denial::InvalidToken)
}

fn check_audience(claims: &Claims<'_>, client: &str) -> Result<(), Denial> {
    let raw = field(claims, "aud")?;
    let audience = if raw.starts_with('[') {
        let [only]: [String; 1] = serde_json::from_str(raw).map_err(|_| Denial::InvalidToken)?;
        only
    } else {
        identifier(raw, MAX_CLIENT_BYTES)?
    };
    if audience != client {
        return Err(Denial::InvalidBinding);
    }
    for name in ["azp", "client_id"] {
        if let Some(raw) = claims.get(name) {
            if identifier(raw.get(), MAX_CLIENT_BYTES)? != client {
                return Err(Denial::InvalidBinding);
            }
        }
    }
    Ok(())
}

fn digest_matches(provider: &impl LogoutProvider, expected: Hash, actual: Hash) -> bool {
    provider.ct_eq(expected, actual)
        & !provider.ct_eq(expected, ZERO)
        & !provider.ct_eq(actual, ZERO)
}

// OIDC Core 3.3.2.11. The admitted algorithms all use SHA-256. Compare
// the left half in fixed-width, zero-extended CtOutput values.
fn half_hash(
    provider: &impl LogoutProvider,
    expected: Option<Hash>,
    claim: Option<&RawValue>,
) -> Result<bool, Denial> {
    match (expected, claim) {
        (None, None) => Ok(true),
        (Some(mut digest), Some(raw)) => {
            let encoded = identifier(raw.get(), 22)?;
            let mut actual = ZERO;
            if encoded.len() != 22 || URL_SAFE_NO_PAD.decode_slice(encoded, &mut actual) != Ok(16) {
                return Err(Denial::InvalidToken);
            }
            digest.get_mut(16..).ok_or(Denial::InvalidToken)?.fill(0);
            Ok(digest_matches(provider, digest, actual))
        }
        _ => Ok(false),
    }
}

fn check_bindings(
    provider: &impl LogoutProvider,
    expected: &Expected<'_>,
    claims: &Claims<'_>,
) -> Result<(), Denial> {
    let session = &expected.session;
    check_audience(claims, session.client_id)?;
    if identifier(field(claims, "iss")?, MAX_ISSUER_BYTES)? != session.key.issuer {
        return Err(Denial::InvalidBinding);
    }
    let subject = identifier(field(claims, "sub")?, 255)?;
    let nonce = identifier(field(claims, "nonce")?, 512)?;
    let subject_ok = digest_matches(
        provider,
        session.sub_sha256.ok_or(Denial::InvalidBinding)?,
        provider.sha256(&subject),
    );
    let nonce_ok = digest_matches(provider, expected.nonce_sha256, provider.sha256(&nonce));
    let access_ok = half_hash(
        provider,
        expected.access_token_sha256,
        claims.get("at_hash").copied(),
    )?;
    let code_ok = half_hash(
        provider,
        expected.code_sha256,
        claims.get("c_hash").copied(),
    )?;
    (subject_ok & nonce_ok & access_ok & code_ok)
        .then_some(())
        .ok_or(Denial::InvalidToken)
}

fn check_assurance(claims: &Claims<'_>, required: bool) -> Result<(), Denial> {
    let acr = claims
        .get("acr")
        .map(|raw| identifier(raw.get(), 64))
        .transpose()?;
    let Some(raw) = claims.get("amr") else {
        return if required {
            Err(Denial::InsufficientAssurance)
        } else {
            Ok(())
        };
    };
    let methods: Vec<String> = serde_json::from_str(raw.get()).map_err(|_| Denial::InvalidToken)?;
    if !(1..=8).contains(&methods.len()) {
        return Err(Denial::InvalidToken);
    }
    let mut mfa = false;
    let mut resistant = false;
    for (index, method) in methods.iter().enumerate() {
        if !visible(method, 32) || methods.iter().take(index).any(|prior| prior == method) {
            return Err(Denial::InvalidToken);
        }
        match method.as_str() {
            "mfa" => mfa = true,
            "fido2" | "webauthn" | "passkey" => resistant = true,
            // Hardware possession alone does not attest to origin binding.
            "user" | "hwk" => (),
            _ if required => return Err(Denial::InsufficientAssurance),
            _ => (),
        }
    }
    if required && !(matches!(acr.as_deref(), Some("aal2" | "aal3")) && mfa && resistant) {
        return Err(Denial::InsufficientAssurance);
    }
    Ok(())
}

fn replay_deadline(claims: &Claims<'_>, policy: Policy, now: i64) -> Result<i64, Denial> {
    let timestamp = |name| -> Result<i64, Denial> {
        serde_json::from_str(field(claims, name)?).map_err(|_| Denial::InvalidTime)
    };
    let iat = timestamp("iat")?;
    let auth = timestamp("auth_time")?;
    let exp = timestamp("exp")?;
    let skew = policy.skew_seconds;
    let lifetime = exp.checked_sub(iat).ok_or(Denial::InvalidTime)?;
    let latest = now.checked_add(skew).ok_or(Denial::InvalidTime)?;
    if claims.contains_key("nbf") {
        let nbf = timestamp("nbf")?;
        if nbf < 0 || nbf >= exp || nbf > latest {
            return Err(Denial::InvalidTime);
        }
    }
    let oldest_age = policy
        .max_auth_age_seconds
        .checked_add(skew)
        .ok_or(Denial::InvalidTime)?;
    if auth < 0
        || auth > iat
        || iat > latest
        || !(1..=MAX_LIFETIME_SECONDS).contains(&lifetime)
        || now.checked_sub(auth).ok_or(Denial::InvalidTime)? > oldest_age
        || now >= exp.checked_add(skew).ok_or(Denial::InvalidTime)?
    {
        return Err(Denial::InvalidTime);
    }
    // A later policy may allow more skew. Never shorten a spent nonce's life.
    exp.checked_add(MAX_SKEW_SECONDS).ok_or(Denial::InvalidTime)
}

impl<'a, P: LogoutProvider> OidcNonceBindingGuard<'a, P> {
    /// Pin one generation per client and reserve independent quotas up front.
    pub fn new(
        tenant_id: i64,
        clients: &[Binding<'a>],
        capacity_per_client: usize,
        provider: P,
    ) -> Result<Self, Denial> {
        if tenant_id <= 0
            || !(1..=MAX_CLIENTS_PER_TENANT).contains(&clients.len())
            || capacity_per_client == 0
            || clients
                .len()
                .checked_mul(capacity_per_client)
                .ok_or(Denial::InvalidPolicy)?
                > MAX_NONCES_PER_TENANT
        {
            return Err(Denial::InvalidPolicy);
        }
        let mut buckets = Vec::<Bucket>::new();
        buckets
            .try_reserve_exact(clients.len())
            .map_err(|_| Denial::Unavailable)?;
        for &binding in clients {
            if !binding.valid_for(tenant_id)
                || buckets
                    .iter()
                    .any(|b| b.binding.client_id == binding.client_id)
            {
                return Err(Denial::InvalidBinding);
            }
            let mut spent = Vec::new();
            spent
                .try_reserve_exact(capacity_per_client)
                .map_err(|_| Denial::Unavailable)?;
            buckets.push(Bucket {
                binding,
                terminal: None,
                last_now: 0,
                sealed_until: None,
                spent,
            });
        }
        Ok(Self {
            tenant_id,
            capacity: capacity_per_client,
            provider,
            buckets,
        })
    }

    /// Apply authoritative status even without a clock, policy or principal.
    /// A denial may commit the first irreversible fence for this registration.
    pub fn observe(&mut self, binding: Binding<'_>, state: State) -> Result<(), Denial> {
        if !binding.valid_for(self.tenant_id) {
            return Err(Denial::InvalidBinding);
        }
        let bucket = self
            .buckets
            .iter_mut()
            .find(|b| b.binding == binding)
            .ok_or(Denial::InvalidBinding)?;
        if let Some(denial) = bucket.terminal {
            return Err(denial);
        }
        let denial = match state {
            State::Active => return Ok(()),
            State::Quarantined => return Err(Denial::Ineligible),
            State::Revoked => Denial::Revoked,
            State::Compromised => Denial::Compromised,
        };
        bucket.terminal = Some(denial);
        Err(denial)
    }

    /// Check and spend once before releasing a session. A failed fresh
    /// presentation cannot advance the clock or displace a live nonce.
    pub fn consume(
        &mut self,
        user: &P::User,
        live: &LiveClient<'_>,
        expected: &Expected<'_>,
        token: &IdToken<'_>,
        now: i64,
    ) -> Result<(), Denial> {
        let session = &expected.session;
        if session.tenant_id != live.binding.tenant_id
            || session.client_id != live.binding.client_id
            || expected.client_generation != live.binding.generation
        {
            return Err(Denial::InvalidBinding);
        }
        self.observe(live.binding, live.state)?;
        if session.generation == Generation(0) {
            return Err(Denial::InvalidBinding);
        }
        let bucket = self
            .buckets
            .iter_mut()
            .find(|b| b.binding == live.binding)
            .ok_or(Denial::InvalidBinding)?;
        let provider = &self.provider;
        // Inspect the saved transaction's fence before any clock or policy
        // rejection. Scan every entry regardless of the matching position.
        let valid_clock = (bucket.last_now..=MAX_NOW).contains(&now);
        let mut replay = false;
        for entry in &bucket.spent {
            replay |= provider.ct_eq(entry.nonce, expected.nonce_sha256)
                & (!valid_clock || now < entry.until);
        }
        if replay {
            return Err(Denial::Replay);
        }
        if !valid_clock {
            return Err(Denial::InvalidTime);
        }
        live.policy.validate()?;
        if !provider.require_direct_user(user, session) {
            return Err(Denial::Ineligible);
        }
        if bucket.sealed_until.is_some_and(|until| now < until) {
            return Err(Denial::AtCapacity);
        }
        if token.payload.len() > MAX_PAYLOAD_BYTES
            || !matches!(token.algorithm, "RS256" | "PS256" | "ES256")
            || !visible(session.key.issuer, MAX_ISSUER_BYTES)
            || !provider.canonical_origin(session.key.issuer)
            || !digest_matches(
                provider,
                session.key.thumbprint,
                token.verified_thumbprint.ok_or(Denial::InvalidToken)?,
            )
        {
            return Err(Denial::InvalidToken);
        }
        let claims: Claims<'_> = parse_json(token.payload).map_err(|_| Denial::InvalidToken)?;
        check_bindings(provider, expected, &claims)?;
        check_assurance(&claims, live.policy.require_phishing_resistant_mfa)?;
        let until = replay_deadline(&claims, live.policy, now)?;

        bucket.last_now = now;
        bucket.spent.retain(|entry| now < entry.until);
        if bucket.spent.len() >= self.capacity {
            return Err(Denial::AtCapacity);
        }
        bucket.spent.push(Spent {
            nonce: expected.nonce_sha256,
            until,
        });
        // A full bucket reopens at its earliest exclusive deadline. Rejected
        // traffic can neither extend the seal nor consume another client's slot.
        bucket.sealed_until = if bucket.spent.len() == self.capacity {
            bucket.spent.iter().map(|entry| entry.until).min()
        } else {
            None
        };
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::oidc_backchannel_logout_guard::IssuerKey;
    use serde_json::{json, Value};
    use setjoin_contracts::ids::{ActorId, Digest};
    use std::cell::Cell;

    const CLIENT: Binding<'static> = Binding {
        tenant_id: 1,
        client_id: "client-a",
        generation: Generation(3),
    };
    const OTHER: Binding<'static> = Binding {
        client_id: "client-b",
        ..CLIENT
    };
    const LIVE: LiveClient<'static> = LiveClient {
        binding: CLIENT,
        state: State::Active,
        policy: Policy {
            skew_seconds: 10,
            max_auth_age_seconds: 120,
            require_phishing_resistant_mfa: true,
        },
    };
    const KEY: IssuerKey<'static> = IssuerKey {
        issuer: "https://op.example",
        thumbprint: [1; 32],
    };
    type User = (Option<i64>, i64, Generation);
    const USER: User = (Some(1), 7, Generation(2));

    #[derive(Default)]
    struct Checks {
        authorizations: Cell<usize>,
    }

    // These ASCII fixtures are unchanged by the command digest's escaping.
    fn hash(input: &str) -> Hash {
        let hex = setjoin_contracts::command::request_digest_v1(input);
        Digest::from_hex(&hex).unwrap().0
    }

    impl LogoutProvider for Checks {
        type User = User;

        fn sha256(&self, value: &str) -> Hash {
            if value == "zero-digest" {
                ZERO
            } else {
                hash(value)
            }
        }

        fn ct_eq(&self, left: Hash, right: Hash) -> bool {
            left == right
        }

        fn canonical_origin(&self, issuer: &str) -> bool {
            crate::oidc_backchannel_logout_provider!(@origin issuer)
        }

        fn require_direct_user(&self, user: &User, session: &LiveSession<'_>) -> bool {
            self.authorizations.set(self.authorizations.get() + 1);
            *user
                == (
                    Some(session.tenant_id),
                    session.owner.get(),
                    session.generation,
                )
        }
    }

    type Guard = OidcNonceBindingGuard<'static, Checks>;

    fn guard(capacity: usize) -> Guard {
        Guard::new(1, &[CLIENT, OTHER], capacity, Checks::default()).unwrap()
    }

    fn expected(binding: Binding<'static>, nonce: &str) -> Expected<'static> {
        Expected {
            session: LiveSession {
                tenant_id: binding.tenant_id,
                client_id: binding.client_id,
                generation: USER.2,
                owner: ActorId::new(USER.1).unwrap(),
                key: KEY,
                sub_sha256: Some(hash("subject")),
                sid_sha256: None,
            },
            client_generation: binding.generation,
            nonce_sha256: hash(nonce),
            access_token_sha256: Some(hash("access-fixture")),
            code_sha256: Some(hash("code-fixture")),
        }
    }

    fn claims(binding: Binding<'_>, nonce: &str, iat: i64) -> Value {
        json!({
            "iss": KEY.issuer, "sub": "subject", "aud": [binding.client_id],
            "azp": binding.client_id, "nonce": nonce,
            "at_hash": "zZkVbmV-t3ni_232V5LvNg",
            "c_hash": "CbTxYv_rch01zhKZxj9FWQ",
            "iat": iat, "auth_time": iat, "exp": iat + 100,
            "acr": "aal2", "amr": ["mfa", "webauthn"]
        })
    }

    fn token(payload: &[u8]) -> IdToken<'_> {
        IdToken {
            payload,
            algorithm: "ES256",
            verified_thumbprint: Some(KEY.thumbprint),
        }
    }

    fn submit(
        g: &mut Guard,
        live: LiveClient<'static>,
        nonce: &str,
        iat: i64,
        now: i64,
    ) -> Result<(), Denial> {
        let payload = serde_json::to_vec(&claims(live.binding, nonce, iat)).unwrap();
        g.consume(
            &USER,
            &live,
            &expected(live.binding, nonce),
            &token(&payload),
            now,
        )
    }

    fn check(g: &mut Guard, body: &Value, now: i64) -> Result<(), Denial> {
        let payload = serde_json::to_vec(body).unwrap();
        g.consume(
            &USER,
            &LIVE,
            &expected(CLIENT, "one"),
            &token(&payload),
            now,
        )
    }

    #[test]
    fn registration_rejects_ambiguous_bindings_and_invalid_quotas() {
        for clients in [
            vec![],
            vec![CLIENT; MAX_CLIENTS_PER_TENANT + 1],
            vec![
                CLIENT,
                Binding {
                    generation: Generation(4),
                    ..CLIENT
                },
            ],
            vec![Binding {
                generation: Generation(0),
                ..CLIENT
            }],
            vec![Binding {
                tenant_id: 2,
                ..CLIENT
            }],
            vec![Binding {
                client_id: "bad\u{000c}",
                ..CLIENT
            }],
            vec![Binding {
                client_id: "",
                ..CLIENT
            }],
        ] {
            assert!(Guard::new(1, &clients, 1, Checks::default()).is_err());
        }
        for cap in [0, MAX_NONCES_PER_TENANT / 2 + 1, usize::MAX] {
            assert!(Guard::new(1, &[CLIENT, OTHER], cap, Checks::default()).is_err());
        }
        assert!(Guard::new(0, &[CLIENT], 1, Checks::default()).is_err());
        assert!(Guard::new(1, &[CLIENT], MAX_NONCES_PER_TENANT, Checks::default()).is_ok());
    }

    #[test]
    fn matching_terminal_evidence_precedes_all_fallible_admission_checks() {
        for (state, reason) in [
            (State::Revoked, Denial::Revoked),
            (State::Compromised, Denial::Compromised),
        ] {
            let mut g = guard(1);
            let mut bad = LIVE;
            bad.state = state;
            bad.policy.skew_seconds = -1;
            let guest = (None, USER.1, USER.2);
            assert_eq!(
                g.consume(
                    &guest,
                    &bad,
                    &expected(CLIENT, "one"),
                    &token(b""),
                    i64::MAX
                ),
                Err(reason)
            );
            assert_eq!(g.observe(CLIENT, State::Quarantined), Err(reason));
            assert_eq!(
                g.consume(&guest, &bad, &expected(OTHER, "one"), &token(b""), -1),
                Err(Denial::InvalidBinding)
            );
            assert_eq!(submit(&mut g, LIVE, "one", 100, -1), Err(reason));
            assert_eq!(submit(&mut g, LIVE, "one", 100, 100), Err(reason));
            assert_eq!(g.provider.authorizations.get(), 0);
            for wrong in [
                Binding {
                    tenant_id: 2,
                    ..CLIENT
                },
                Binding {
                    generation: Generation(0),
                    ..CLIENT
                },
                Binding {
                    generation: Generation(4),
                    ..CLIENT
                },
                Binding {
                    client_id: "CLIENT-A",
                    ..CLIENT
                },
            ] {
                assert_eq!(g.observe(wrong, state), Err(Denial::InvalidBinding));
            }
            let other = LiveClient {
                binding: OTHER,
                ..LIVE
            };
            assert_eq!(
                g.observe(OTHER, State::Quarantined),
                Err(Denial::Ineligible)
            );
            assert_eq!(submit(&mut g, other, "one", 100, 100), Ok(()));
            assert_eq!(g.observe(OTHER, state), Err(reason));
            assert_eq!(submit(&mut g, other, "one", 100, 100), Err(reason));
        }
    }

    #[test]
    fn transaction_user_and_verified_signer_must_match() {
        let mut g = guard(1);
        let payload = serde_json::to_vec(&claims(CLIENT, "one", 100)).unwrap();
        let good = token(&payload);
        let exp = expected(CLIENT, "one");
        for user in [
            (None, 7, USER.2),
            (Some(2), 7, USER.2),
            (Some(1), 8, USER.2),
            (Some(1), 7, Generation(3)),
        ] {
            assert_eq!(
                g.consume(&user, &LIVE, &exp, &good, 100),
                Err(Denial::Ineligible)
            );
        }
        for invalid in [
            expected(OTHER, "one"),
            Expected {
                client_generation: Generation(0),
                ..exp
            },
            Expected {
                client_generation: Generation(4),
                ..exp
            },
            Expected {
                session: LiveSession {
                    generation: Generation(0),
                    ..exp.session
                },
                ..exp
            },
            Expected {
                session: LiveSession {
                    tenant_id: 2,
                    ..exp.session
                },
                ..exp
            },
            Expected {
                session: LiveSession {
                    sub_sha256: None,
                    ..exp.session
                },
                ..exp
            },
        ] {
            assert_eq!(
                g.consume(&USER, &LIVE, &invalid, &good, 100),
                Err(Denial::InvalidBinding)
            );
        }
        for bad in [
            IdToken {
                verified_thumbprint: None,
                ..good
            },
            IdToken {
                verified_thumbprint: Some(ZERO),
                ..good
            },
            IdToken {
                verified_thumbprint: Some([2; 32]),
                ..good
            },
            IdToken {
                algorithm: "none",
                ..good
            },
            IdToken {
                algorithm: "RS512",
                ..good
            },
        ] {
            assert_eq!(
                g.consume(&USER, &LIVE, &exp, &bad, 100),
                Err(Denial::InvalidToken)
            );
        }
        assert_eq!(g.consume(&USER, &LIVE, &exp, &good, 100), Ok(()));
    }

    #[test]
    fn require_exact_signed_object_and_unambiguous_claims() {
        let mut g = guard(1);
        let body = claims(CLIENT, "one", 100);
        let valid = body.to_string();
        for extra in [
            r#""nonce":"one""#,
            r#""\u006eonce":"one""#,
            r#""exp":200"#,
            r#""unknown":{"x":1,"x":2}"#,
        ] {
            let duplicate = valid.replacen('{', &format!("{{{extra},"), 1);
            assert_eq!(
                g.consume(
                    &USER,
                    &LIVE,
                    &expected(CLIENT, "one"),
                    &token(duplicate.as_bytes()),
                    100
                ),
                Err(Denial::InvalidToken)
            );
        }
        for name in [
            "iss",
            "sub",
            "aud",
            "nonce",
            "at_hash",
            "c_hash",
            "iat",
            "auth_time",
            "exp",
            "acr",
            "amr",
        ] {
            let mut invalid = body.clone();
            invalid.as_object_mut().unwrap().remove(name);
            assert!(check(&mut g, &invalid, 100).is_err());
        }
        for (name, value) in [
            ("nonce", json!("wrong")),
            ("nonce", json!("")),
            ("nonce", json!(null)),
            ("nonce", json!("zero-digest")),
            ("sub", json!("other")),
            ("iss", json!("https://other.example")),
            ("aud", json!(["client-a", "client-b"])),
            ("azp", json!("client-b")),
            ("client_id", json!("client-b")),
            ("iat", json!(100.0)),
            ("nbf", json!(111)),
            ("auth_time", json!("100")),
            ("exp", json!(u64::MAX)),
            ("nonce", json!("x".repeat(MAX_PAYLOAD_BYTES))),
        ] {
            let mut invalid = body.clone();
            invalid[name] = value;
            assert!(check(&mut g, &invalid, 100).is_err());
        }
        for hidden in [
            '\u{c}',
            '\u{85}',
            '\u{a0}',
            '\u{115f}',
            '\u{1160}',
            '\u{3164}',
            '\u{ffa0}',
            '\u{fe0f}',
            '\u{e0100}',
            '\u{202e}',
        ] {
            let bad = format!("one{hidden}");
            assert_eq!(
                submit(&mut g, LIVE, &bad, 100, 100),
                Err(Denial::InvalidToken)
            );
        }
        assert_eq!(check(&mut g, &body, 100), Ok(()));
    }

    #[test]
    fn matching_zero_digests_are_never_proof() {
        let mut g = guard(1);
        let mut body = claims(CLIENT, "zero-digest", 100);
        let mut exp = expected(CLIENT, "one");
        let nonce = exp.nonce_sha256;
        exp.nonce_sha256 = ZERO;
        let bytes = serde_json::to_vec(&body).unwrap();
        assert_eq!(
            g.consume(&USER, &LIVE, &exp, &token(&bytes), 100),
            Err(Denial::InvalidToken)
        );
        exp.nonce_sha256 = nonce;
        body["nonce"] = json!("one");
        body["c_hash"] = json!("AAAAAAAAAAAAAAAAAAAAAA");
        exp.code_sha256 = Some(ZERO);
        let bytes = serde_json::to_vec(&body).unwrap();
        assert_eq!(
            g.consume(&USER, &LIVE, &exp, &token(&bytes), 100),
            Err(Denial::InvalidToken)
        );
        assert_eq!(submit(&mut g, LIVE, "one", 100, 100), Ok(()));
    }

    #[test]
    fn hashes_are_strict_nonzero_left_halves_and_bound_to_the_response_type() {
        let mut g = guard(1);
        let mut body = claims(CLIENT, "one", 100);
        for name in ["at_hash", "c_hash"] {
            for bad in [
                "AAAAAAAAAAAAAAAAAAAAAA",
                "zZkVbmV-t3ni_232V5LvNg==",
                "zZkVbmV-t3ni_232V5LvNh",
                "zZkVbmV+t3ni/232V5LvNg",
                "zZkVbmV-t3ni_232V5Lv",
                "zZkVbmV-t3ni_232V5LvNA",
            ] {
                let mut invalid = body.clone();
                invalid[name] = json!(bad);
                assert_eq!(check(&mut g, &invalid, 100), Err(Denial::InvalidToken));
            }
        }
        let exp = expected(CLIENT, "one");
        let bytes = serde_json::to_vec(&body).unwrap();
        let mut half_zero = ZERO;
        half_zero[31] = 1;
        for invalid in [
            Expected {
                nonce_sha256: ZERO,
                ..exp
            },
            Expected {
                code_sha256: Some(ZERO),
                ..exp
            },
            Expected {
                access_token_sha256: Some(half_zero),
                ..exp
            },
            Expected {
                code_sha256: exp.access_token_sha256,
                ..exp
            },
            Expected {
                access_token_sha256: None,
                ..exp
            },
            Expected {
                code_sha256: None,
                ..exp
            },
        ] {
            assert_eq!(
                g.consume(&USER, &LIVE, &invalid, &token(&bytes), 100),
                Err(Denial::InvalidToken)
            );
        }
        body.as_object_mut().unwrap().remove("at_hash");
        body.as_object_mut().unwrap().remove("c_hash");
        body["aud"] = json!(CLIENT.client_id);
        let alone = Expected {
            access_token_sha256: None,
            code_sha256: None,
            ..exp
        };
        let bytes = serde_json::to_vec(&body).unwrap();
        assert_eq!(g.consume(&USER, &LIVE, &alone, &token(&bytes), 100), Ok(()));
    }

    #[test]
    fn phishing_resistant_floor_requires_both_claims_and_a_consistent_method_set() {
        let mut g = guard(1);
        let mut body = claims(CLIENT, "one", 100);
        for acr in ["aal1", "aal20", "AAL2"] {
            body["acr"] = json!(acr);
            assert_eq!(
                check(&mut g, &body, 100),
                Err(Denial::InsufficientAssurance)
            );
        }
        body["acr"] = json!("aal3");
        for amr in [
            json!(["mfa"]),
            json!(["mfa", "hwk"]),
            json!(["webauthn"]),
            json!(["pwd", "otp", "mfa"]),
            json!(["mfa", "hwk", "sms"]),
            json!(["mfa", "fido2", "pwd"]),
            json!(["mfa", "webauthn-extra"]),
            json!(["mfa", "mfa", "hwk"]),
            json!(["mfa", null]),
            json!("mfa"),
            json!([]),
        ] {
            body["amr"] = amr;
            assert!(check(&mut g, &body, 100).is_err());
        }
        body["amr"] = json!(["passkey", "mfa"]);
        assert_eq!(check(&mut g, &body, 100), Ok(()));
        let mut weak = LIVE;
        weak.policy.require_phishing_resistant_mfa = false;
        body.as_object_mut().unwrap().remove("acr");
        body.as_object_mut().unwrap().remove("amr");
        let bytes = serde_json::to_vec(&body).unwrap();
        assert_eq!(
            guard(1).consume(&USER, &weak, &expected(CLIENT, "one"), &token(&bytes), 100),
            Ok(())
        );
    }

    #[test]
    fn time_windows_are_checked_and_expiry_is_exclusive() {
        for (iat, auth, exp, now, valid) in [
            (0, 0, 1, 0, true),
            (100, 100, 200, 90, true),
            (100, 100, 200, 89, false),
            (100, 79, 200, 209, true),
            (100, 78, 200, 209, false),
            (100, 100, 200, 210, false),
            (100, 101, 200, 100, false),
            (100, -1, 200, 100, false),
            (-1, 0, 200, 100, false),
            (100, 100, 100, 100, false),
            (100, 100, 400, 100, true),
            (100, 100, 401, 100, false),
            (100, 100, i64::MAX, 100, false),
            (i64::MIN, 0, i64::MAX, 0, false),
        ] {
            let mut body = claims(CLIENT, "one", 100);
            body["iat"] = json!(iat);
            body["auth_time"] = json!(auth);
            body["exp"] = json!(exp);
            let result = check(&mut guard(1), &body, now);
            assert_eq!(
                result,
                if valid {
                    Ok(())
                } else {
                    Err(Denial::InvalidTime)
                }
            );
        }
    }

    #[test]
    fn bad_clock_or_policy_cannot_age_out_replay_evidence() {
        let mut g = guard(2);
        assert_eq!(submit(&mut g, LIVE, "one", 100, 100), Ok(()));
        for now in [-1, 99, i64::MAX] {
            assert_eq!(
                submit(&mut g, LIVE, "two", 100, now),
                Err(Denial::InvalidTime)
            );
            assert_eq!(submit(&mut g, LIVE, "one", 100, now), Err(Denial::Replay));
        }
        for (skew, age) in [
            (-1, 1),
            (MAX_SKEW_SECONDS + 1, 1),
            (0, 0),
            (0, MAX_AUTH_AGE_SECONDS + 1),
            (i64::MAX, i64::MAX),
        ] {
            let mut bad = LIVE;
            bad.policy.skew_seconds = skew;
            bad.policy.max_auth_age_seconds = age;
            assert_eq!(
                submit(&mut g, bad, "two", 500, 500),
                Err(Denial::InvalidPolicy)
            );
        }
        assert_eq!(g.buckets[0].last_now, 100);
        assert_eq!(submit(&mut g, LIVE, "one", 100, 100), Err(Denial::Replay));
        assert_eq!(submit(&mut g, LIVE, "two", 100, 100), Ok(()));
    }

    #[test]
    fn full_client_recovers_one_slot_at_a_time_without_rollback_or_cross_client_effects() {
        let mut g = guard(2);
        let mut live = LIVE;
        live.policy.skew_seconds = 0;
        assert_eq!(submit(&mut g, live, "one", 100, 100), Ok(()));
        assert_eq!(submit(&mut g, live, "two", 150, 150), Ok(()));
        let first = 200 + MAX_SKEW_SECONDS;
        assert_eq!(g.buckets[0].sealed_until, Some(first));
        live.policy.skew_seconds = MAX_SKEW_SECONDS;
        assert_eq!(
            submit(&mut g, live, "one", 100, first - 1),
            Err(Denial::Replay)
        );
        assert_eq!(
            submit(&mut g, live, "three", first, first - 1),
            Err(Denial::AtCapacity)
        );
        assert_eq!(submit(&mut g, live, "three", first, first), Ok(()));
        assert_eq!(g.buckets[0].sealed_until, Some(first + 50));
        assert_eq!(
            submit(&mut g, live, "one", 100, 100),
            Err(Denial::InvalidTime)
        );
        assert_eq!(submit(&mut g, live, "two", 150, first), Err(Denial::Replay));
        let other = LiveClient {
            binding: OTHER,
            ..LIVE
        };
        assert_eq!(submit(&mut g, other, "two", 100, 100), Ok(()));
        assert_eq!(submit(&mut g, live, "four", 900, 900), Ok(()));
        assert_eq!(g.buckets[0].sealed_until, None);
        assert_eq!(g.buckets[0].spent.len(), 1);
    }
}
