//! RFC 7636 S256 for one tenant. Bind fresh server-generated code IDs only
//! after authorizing the registered client, redirect, scopes and direct user.
//! Reject duplicate parameters before projecting exact decoded values here.
//! Serialize issuance and redemption, sampling trusted Unix seconds under lock.
//!
//! Terminal records count against capacity. Never replace a full guard to
//! reclaim space. Replicas and restarts require durable atomic consumption
//! and recovery of terminal evidence before issuing tokens.
#![forbid(unsafe_code)]

use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use setjoin_contracts::ids::{ActorId, Generation};

pub const MAX_TTL_SECS: i64 = 600;
pub const MAX_TENANT_CODES: usize = 1024;
const MAX_CLIENT_BYTES: usize = 256;
const MAX_CODE_BYTES: usize = 2048;

/// From the authenticated context and the exact client and code being checked.
#[derive(Clone, Copy)]
pub struct Binding<'a> {
    pub tenant_id: i64,
    pub owner: ActorId,
    pub client_id: &'a str,
    pub auth_code_id: &'a str,
    pub generation: Generation,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Terminal {
    Consumed,
    Replayed,
    Revoked,
    Expired,
}

/// Authoritative lookup for the presented binding. Only a confirmed pending
/// code may have no terminal evidence. Reject missing or uncertain reads.
#[derive(Clone, Copy)]
pub struct LiveCode<'a> {
    pub binding: Binding<'a>,
    pub terminal: Option<Terminal>,
}

/// Internal only. Return a uniform invalid grant to the peer and never log
/// inputs. On replay the host must revoke tokens derived from this code.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    InvalidBinding,
    InvalidPolicy,
    InvalidTime,
    InvalidProof,
    AtCapacity,
    Unavailable,
    Replay,
    Revoked,
    Expired,
}

impl Terminal {
    fn denial(self) -> Denial {
        match self {
            Self::Consumed | Self::Replayed => Denial::Replay,
            Self::Revoked => Denial::Revoked,
            Self::Expired => Denial::Expired,
        }
    }
}

/// Trusted host primitives. Output equality must be constant time.
pub trait PkceProvider {
    type User;
    type Output: Eq;

    fn require_direct_user(&self, user: &Self::User, binding: &Binding<'_>) -> bool;
    fn sha256(&self, value: &str) -> Self::Output;
    fn output(&self, digest: [u8; 32]) -> Self::Output;
}

/// Invoke `setjoin_federation::oidc_pkce_provider!(PkceChecks);` in the
/// host with setjoin-authz, sha2 0.10 and digest's mac feature via hmac.
#[macro_export]
macro_rules! oidc_pkce_provider {
    ($name:ident) => {
        pub struct $name;

        impl $crate::oidc_pkce_challenge_guard::PkceProvider for $name {
            type User = ::setjoin_authz::principals::UserPrincipal;
            type Output = ::sha2::digest::CtOutput<::sha2::Sha256>;

            fn require_direct_user(
                &self,
                user: &Self::User,
                binding: &$crate::oidc_pkce_challenge_guard::Binding<'_>,
            ) -> bool {
                user.domain_id() == Some(binding.tenant_id)
                    && user.user() == binding.owner
                    && user.generation() == binding.generation
                    && !user.is_guest()
                    && user.impersonator().is_none()
                    && user.agent_grant_id().is_none()
            }

            fn sha256(&self, value: &str) -> Self::Output {
                use ::sha2::{Digest, Sha256};
                Self::Output::new(Sha256::digest(value.as_bytes()))
            }

            fn output(&self, digest: [u8; 32]) -> Self::Output {
                Self::Output::new(digest.into())
            }
        }
    };
}

struct Key<D> {
    owner: ActorId,
    generation: Generation,
    client: D,
    code: D,
}

struct Grant<D> {
    key: Key<D>,
    issued_at: i64,
    expires_at: i64,
    challenge: D,
    terminal: Option<Terminal>,
}

impl<D: Eq> Grant<D> {
    // The code ID is unique across this tenant. Inspect the latch only
    // after checking the rest of the binding, including on reissuance.
    fn observe<'a>(
        grants: &'a mut [Self],
        key: &Key<D>,
        evidence: Option<Terminal>,
        now: i64,
    ) -> Result<Option<&'a mut Self>, Denial> {
        let Some(grant) = grants.iter_mut().find(|grant| grant.key.code == key.code) else {
            return Ok(None);
        };
        if grant.key.client != key.client
            || grant.key.owner != key.owner
            || grant.key.generation != key.generation
        {
            return Err(Denial::InvalidBinding);
        }
        // First terminal fact wins, even under clock failure or stale reads.
        if let Some(reason) = grant.terminal {
            return Err(reason.denial());
        }
        if let Some(reason) = evidence {
            grant.terminal = Some(reason);
            return Err(reason.denial());
        }
        if now < 0 || now < grant.issued_at {
            return Err(Denial::InvalidTime);
        }
        if now >= grant.expires_at {
            grant.terminal = Some(Terminal::Expired);
            return Err(Denial::Expired);
        }
        Ok(Some(grant))
    }
}

pub struct OidcPkceChallengeGuard<P: PkceProvider> {
    tenant_id: i64,
    capacity: usize,
    provider: P,
    grants: Vec<Grant<P::Output>>,
}

fn visible(raw: &str, max: usize) -> bool {
    (1..=max).contains(&raw.len()) && raw.bytes().all(|b| b.is_ascii_graphic())
}

fn valid_verifier(raw: &str) -> bool {
    (43..=128).contains(&raw.len())
        && raw
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~'))
}

impl<P: PkceProvider> OidcPkceChallengeGuard<P> {
    pub fn new(tenant_id: i64, capacity: usize, provider: P) -> Result<Self, Denial> {
        if tenant_id <= 0 || !(1..=MAX_TENANT_CODES).contains(&capacity) {
            return Err(Denial::InvalidPolicy);
        }
        let mut grants = Vec::new();
        grants
            .try_reserve_exact(capacity)
            .map_err(|_| Denial::Unavailable)?;
        Ok(Self {
            tenant_id,
            capacity,
            provider,
            grants,
        })
    }

    fn binding_key(&self, binding: &Binding<'_>) -> Result<Key<P::Output>, Denial> {
        if binding.tenant_id != self.tenant_id
            || binding.generation == Generation(0)
            || !visible(binding.client_id, MAX_CLIENT_BYTES)
            || !visible(binding.auth_code_id, MAX_CODE_BYTES)
        {
            return Err(Denial::InvalidBinding);
        }
        let client = self.provider.sha256(binding.client_id);
        let code = self.provider.sha256(binding.auth_code_id);
        let zero = self.provider.output([0; 32]);
        if (client == zero) | (code == zero) {
            return Err(Denial::InvalidBinding);
        }
        Ok(Key {
            owner: binding.owner,
            generation: binding.generation,
            client,
            code,
        })
    }

    fn key(&self, user: &P::User, binding: &Binding<'_>) -> Result<Key<P::Output>, Denial> {
        let key = self.binding_key(binding)?;
        if !self.provider.require_direct_user(user, binding) {
            return Err(Denial::InvalidBinding);
        }
        Ok(key)
    }

    /// Record authoritative revocation/consumption/replay evidence without a
    /// live principal or clock. Full binding is verified before latch access.
    pub fn observe(&mut self, live: &LiveCode<'_>) -> Result<(), Denial> {
        let key = self.binding_key(&live.binding)?;
        let Some(grant) = self
            .grants
            .iter_mut()
            .find(|grant| grant.key.code == key.code)
        else {
            return Err(Denial::InvalidBinding);
        };
        if grant.key.client != key.client
            || grant.key.owner != key.owner
            || grant.key.generation != key.generation
        {
            return Err(Denial::InvalidBinding);
        }
        if let Some(reason) = grant.terminal {
            return Err(reason.denial());
        }
        if let Some(reason) = live.terminal {
            grant.terminal = Some(reason);
            return Err(reason.denial());
        }
        Ok(())
    }

    pub fn bind(
        &mut self,
        user: &P::User,
        binding: &Binding<'_>,
        code_challenge_method: Option<&str>,
        code_challenge: Option<&str>,
        now: i64,
        ttl_secs: i64,
    ) -> Result<(), Denial> {
        let key = self.key(user, binding)?;
        if Grant::observe(&mut self.grants, &key, None, now)?.is_some() {
            return Err(Denial::InvalidBinding);
        }
        if !(1..=MAX_TTL_SECS).contains(&ttl_secs) {
            return Err(Denial::InvalidPolicy);
        }
        if now < 0 {
            return Err(Denial::InvalidTime);
        }
        let expires_at = now.checked_add(ttl_secs).ok_or(Denial::InvalidTime)?;
        let encoded = code_challenge.ok_or(Denial::InvalidProof)?;
        // Strict decoding also rejects padding and nonzero unused tail bits.
        let mut bytes = [0; 32];
        if code_challenge_method != Some("S256")
            || encoded.len() != 43
            || URL_SAFE_NO_PAD.decode_slice(encoded, &mut bytes) != Ok(bytes.len())
        {
            return Err(Denial::InvalidProof);
        }
        let challenge = self.provider.output(bytes);
        if challenge == self.provider.output([0; 32]) {
            return Err(Denial::InvalidProof);
        }
        if self.grants.len() >= self.capacity {
            return Err(Denial::AtCapacity);
        }
        self.grants.push(Grant {
            key,
            issued_at: now,
            expires_at,
            challenge,
            terminal: None,
        });
        Ok(())
    }

    /// Consume exactly once before releasing tokens. A later failure must
    /// never restore a pending code.
    pub fn redeem(
        &mut self,
        user: &P::User,
        live: &LiveCode<'_>,
        code_verifier: Option<&str>,
        now: i64,
    ) -> Result<(), Denial> {
        self.observe(live)?;
        let key = self.key(user, &live.binding)?;
        let grant =
            Grant::observe(&mut self.grants, &key, None, now)?.ok_or(Denial::InvalidBinding)?;
        let verifier = code_verifier
            .filter(|v| valid_verifier(v))
            .ok_or(Denial::InvalidProof)?;
        let digest = self.provider.sha256(verifier);
        if (digest == self.provider.output([0; 32])) | (digest != grant.challenge) {
            return Err(Denial::InvalidProof);
        }
        grant.terminal = Some(Terminal::Consumed);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // RFC 7636 Appendix B.
    const VERIFIER: &str = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
    const CHALLENGE: &str = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM";
    const USER: (Option<i64>, i64, Generation, bool) = (Some(7), 1, Generation(2), true);
    type Guard = OidcPkceChallengeGuard<Checks>;
    struct Checks;

    impl PkceProvider for Checks {
        type User = (Option<i64>, i64, Generation, bool);
        type Output = [u8; 32];

        fn require_direct_user(&self, user: &Self::User, binding: &Binding<'_>) -> bool {
            *user
                == (
                    Some(binding.tenant_id),
                    binding.owner.get(),
                    binding.generation,
                    true,
                )
        }

        fn sha256(&self, value: &str) -> Self::Output {
            // These fixtures contain no characters escaped by the contracts helper.
            if value == "zero" || value == "0".repeat(43) {
                return [0; 32];
            }
            let hex = setjoin_contracts::command::request_digest_v1(value);
            setjoin_contracts::ids::Digest::from_hex(&hex).unwrap().0
        }

        fn output(&self, digest: [u8; 32]) -> Self::Output {
            digest
        }
    }

    fn live() -> LiveCode<'static> {
        LiveCode {
            binding: Binding {
                tenant_id: 7,
                owner: ActorId::new(1).unwrap(),
                client_id: "example-client",
                auth_code_id: "example-code",
                generation: Generation(2),
            },
            terminal: None,
        }
    }

    fn bind(guard: &mut Guard, binding: &Binding<'_>, now: i64, ttl: i64) -> Result<(), Denial> {
        guard.bind(&USER, binding, Some("S256"), Some(CHALLENGE), now, ttl)
    }

    fn issued() -> Guard {
        let mut guard = Guard::new(7, 1, Checks).unwrap();
        bind(&mut guard, &live().binding, 10, 60).unwrap();
        guard
    }

    #[test]
    fn rfc_vector_is_single_use_even_on_bad_clock_and_rebind() {
        let mut guard = issued();
        let code = live();
        assert_eq!(guard.redeem(&USER, &code, Some(VERIFIER), 69), Ok(()));
        for now in [-1, 10, i64::MAX] {
            assert_eq!(guard.redeem(&USER, &code, None, now), Err(Denial::Replay));
            assert_eq!(bind(&mut guard, &code.binding, now, 0), Err(Denial::Replay));
        }
        assert_eq!(guard.grants[0].terminal, Some(Terminal::Consumed));
    }

    #[test]
    fn rejects_downgrades_padding_aliases_and_zero_digest_before_binding() {
        let mut guard = Guard::new(7, 1, Checks).unwrap();
        let binding = live().binding;
        for method in [None, Some(""), Some("plain"), Some("s256"), Some("S256 ")] {
            assert_eq!(
                guard.bind(&USER, &binding, method, Some(CHALLENGE), 0, 1),
                Err(Denial::InvalidProof)
            );
        }
        for value in [
            None,
            Some(""),
            Some(&"A".repeat(42)),
            Some(&"A".repeat(43)),
            Some(&format!("{CHALLENGE}=")),
            Some(&CHALLENGE.replace('-', "+")),
            Some(&CHALLENGE.replace('-', "/")),
            Some(&CHALLENGE.replace('-', ".")),
            Some(&CHALLENGE.replace('-', "=")),
            Some(&CHALLENGE.replace("cM", "cN")), // noncanonical tail bits
        ] {
            assert_eq!(
                guard.bind(&USER, &binding, Some("S256"), value, 0, 1),
                Err(Denial::InvalidProof)
            );
        }
        bind(&mut guard, &binding, 0, 1).unwrap();
    }

    #[test]
    fn wrong_or_malformed_verifiers_do_not_consume() {
        let mut guard = issued();
        let code = live();
        assert!(!valid_verifier(&"a".repeat(42)));
        assert!(!valid_verifier(&"a".repeat(129)));
        for value in [
            None,
            Some(""),
            Some(&"a".repeat(42)),
            Some(&"a".repeat(129)),
            Some(&"0".repeat(43)),
            Some(&VERIFIER.replace('d', "D")),
        ] {
            assert_eq!(
                guard.redeem(&USER, &code, value, 10),
                Err(Denial::InvalidProof)
            );
        }
        for bad in [
            "=", "+", "/", "%", " ", "\n", "\0", "é", "\u{3164}", "\u{fe00}",
        ] {
            let value = format!("{}{bad}", "v".repeat(42));
            assert!(!valid_verifier(&value));
        }
        assert_eq!(guard.redeem(&USER, &code, Some(VERIFIER), 10), Ok(()));
    }

    #[test]
    fn verifier_is_unreserved_text_including_dot_and_tilde_at_max_length() {
        let mut guard = Guard::new(7, 1, Checks).unwrap();
        let code = live();
        let verifier = ".~-_".repeat(32);
        let challenge = URL_SAFE_NO_PAD.encode(Checks.sha256(&verifier));
        guard
            .bind(&USER, &code.binding, Some("S256"), Some(&challenge), 0, 1)
            .unwrap();
        assert_eq!(guard.redeem(&USER, &code, Some(&verifier), 0), Ok(()));
    }

    #[test]
    fn each_terminal_fact_precedes_time_and_proof_and_is_write_once() {
        let cases = [
            (Terminal::Consumed, Denial::Replay),
            (Terminal::Replayed, Denial::Replay),
            (Terminal::Revoked, Denial::Revoked),
            (Terminal::Expired, Denial::Expired),
        ];
        for (first, denial) in cases {
            let mut guard = issued();
            let mut code = live();
            code.terminal = Some(first);
            assert_eq!(guard.redeem(&USER, &code, None, -1), Err(denial));
            for (later, _) in cases {
                code.terminal = Some(later);
                assert_eq!(guard.redeem(&USER, &code, None, i64::MAX), Err(denial));
                assert_eq!(guard.grants[0].terminal, Some(first));
            }
            assert_eq!(
                guard.redeem(&USER, &live(), Some(VERIFIER), 10),
                Err(denial)
            );
        }
    }

    #[test]
    fn checks_full_binding_before_reading_or_installing_a_latch() {
        let b = live().binding;
        for expected in [None, Some(Terminal::Consumed)] {
            let mut guard = issued();
            if expected == Some(Terminal::Consumed) {
                guard.redeem(&USER, &live(), Some(VERIFIER), 10).unwrap();
            }
            for (user, binding) in [
                (
                    USER,
                    Binding {
                        client_id: "Example-client",
                        ..b
                    },
                ),
                (
                    USER,
                    Binding {
                        auth_code_id: "Example-code",
                        ..b
                    },
                ),
                (
                    (Some(8), 1, Generation(2), true),
                    Binding { tenant_id: 8, ..b },
                ),
                (
                    (Some(7), 1, Generation(0), true),
                    Binding {
                        generation: Generation(0),
                        ..b
                    },
                ),
                (
                    (Some(7), 1, Generation(3), true),
                    Binding {
                        generation: Generation(3),
                        ..b
                    },
                ),
                (
                    (Some(7), 2, Generation(2), true),
                    Binding {
                        owner: ActorId::new(2).unwrap(),
                        ..b
                    },
                ),
                ((None, 1, Generation(2), true), b),
                ((Some(8), 1, Generation(2), true), b),
                ((Some(7), 1, Generation(2), false), b),
            ] {
                let wrong = LiveCode {
                    binding,
                    terminal: Some(Terminal::Revoked),
                };
                let expected_err = if binding.owner == b.owner
                    && binding.generation == b.generation
                    && binding.tenant_id == b.tenant_id
                    && binding.client_id == b.client_id
                    && binding.auth_code_id == b.auth_code_id
                {
                    expected.map_or(Denial::Revoked, Terminal::denial)
                } else {
                    Denial::InvalidBinding
                };
                assert_eq!(guard.redeem(&user, &wrong, None, -1), Err(expected_err));
            }
            if let Some(reason) = expected {
                assert_eq!(guard.grants[0].terminal, Some(reason));
            } else {
                assert_eq!(guard.grants[0].terminal, Some(Terminal::Revoked));
            }
        }
    }

    #[test]
    fn even_matching_zero_generation_cannot_issue_a_code() {
        let mut guard = Guard::new(7, 1, Checks).unwrap();
        let mut b = live().binding;
        b.generation = Generation(0);
        let user = (Some(7), 1, Generation(0), true);
        assert_eq!(
            guard.bind(&user, &b, Some("S256"), Some(CHALLENGE), 0, 1),
            Err(Denial::InvalidBinding)
        );
        assert!(guard.grants.is_empty());
    }

    #[test]
    fn invalid_or_oversized_identifiers_and_zero_hashes_cannot_bind() {
        let mut guard = Guard::new(7, 1, Checks).unwrap();
        let b = live().binding;
        for raw in [
            "",
            "zero",
            "a b",
            "\r",
            "\u{115f}",
            "\u{e0100}",
            &"x".repeat(MAX_CODE_BYTES + 1),
        ] {
            for bad in [
                Binding {
                    client_id: raw,
                    ..b
                },
                Binding {
                    auth_code_id: raw,
                    ..b
                },
            ] {
                assert_eq!(bind(&mut guard, &bad, 0, 1), Err(Denial::InvalidBinding));
            }
        }
        let bad = Binding {
            client_id: &"x".repeat(MAX_CLIENT_BYTES + 1),
            ..b
        };
        assert_eq!(bind(&mut guard, &bad, 0, 1), Err(Denial::InvalidBinding));
        assert!(guard.grants.is_empty());
    }

    #[test]
    fn checked_ttl_and_exclusive_expiry_survive_rollback() {
        let mut guard = Guard::new(7, 1, Checks).unwrap();
        let code = live();
        for ttl in [-1, 0, MAX_TTL_SECS + 1, i64::MAX] {
            assert_eq!(
                bind(&mut guard, &code.binding, 10, ttl),
                Err(Denial::InvalidPolicy)
            );
        }
        for now in [-1, i64::MAX] {
            assert_eq!(
                bind(&mut guard, &code.binding, now, 1),
                Err(Denial::InvalidTime)
            );
        }
        bind(&mut guard, &code.binding, 10, MAX_TTL_SECS).unwrap();
        for now in [-1, 9] {
            assert_eq!(
                guard.redeem(&USER, &code, None, now),
                Err(Denial::InvalidTime)
            );
        }
        assert_eq!(
            guard.redeem(&USER, &code, None, 10 + MAX_TTL_SECS),
            Err(Denial::Expired)
        );
        assert_eq!(
            guard.redeem(&USER, &code, Some(VERIFIER), 10),
            Err(Denial::Expired)
        );
    }

    #[test]
    fn duplicate_bind_observes_expiry_before_new_policy_and_cannot_resurrect() {
        let mut guard = issued();
        let code = live();
        assert_eq!(bind(&mut guard, &code.binding, 70, 0), Err(Denial::Expired));
        assert_eq!(
            guard.redeem(&USER, &code, Some(VERIFIER), 10),
            Err(Denial::Expired)
        );
    }

    #[test]
    fn capacity_includes_spent_codes_and_is_tenant_local() {
        for (tenant, capacity) in [(0, 1), (-1, 1), (7, 0), (7, MAX_TENANT_CODES + 1)] {
            assert!(matches!(
                Guard::new(tenant, capacity, Checks),
                Err(Denial::InvalidPolicy)
            ));
        }
        let mut guard = issued();
        let mut code = live();
        assert_eq!(
            bind(&mut guard, &code.binding, 10, 1),
            Err(Denial::InvalidBinding)
        );
        guard.redeem(&USER, &code, Some(VERIFIER), 10).unwrap();
        code.binding.auth_code_id = "second";
        assert_eq!(
            bind(&mut guard, &code.binding, 10, 1),
            Err(Denial::AtCapacity)
        );
        let mut other = Guard::new(8, 1, Checks).unwrap();
        let user = (Some(8), 1, Generation(2), true);
        let mut same_id = live();
        same_id.binding.tenant_id = 8;
        other
            .bind(
                &user,
                &same_id.binding,
                Some("S256"),
                Some(CHALLENGE),
                10,
                1,
            )
            .unwrap();
        assert_eq!(other.redeem(&user, &same_id, Some(VERIFIER), 10), Ok(()));
    }
}
