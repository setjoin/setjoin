//! RFC 7636 S256 for one OIDC client registration. Reject duplicate fields
//! upstream and pass exact once-decoded values. Bind a fresh server code after
//! client, redirect, scope and consent checks. Never bind from a token request.
//! Clients must generate a fresh verifier with 256 bits of randomness. Length
//! and alphabet checks cannot establish the entropy of a client's generator.
//!
//! Use `oidc_logout_uri_pin_provider!` for sealed principals, SHA-256 and
//! constant-time `CtOutput<Sha256>` comparisons. Serialize per registration,
//! sampling trusted Unix seconds under lock. Persist grants, burns, terminal
//! evidence, policy and clock atomically across workers and restarts. Never
//! log inputs or expose denial distinctions to the peer.
#![forbid(unsafe_code)]

use super::oidc_backchannel_logout_guard::Hash;
pub use super::oidc_logout_uri_pin_guard::{Binding, LogoutUriProvider as Provider, State};
pub use super::oidc_pkce_challenge_guard::MAX_TTL_SECS;
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use setjoin_contracts::ids::{ActorId, Generation};

const MAX_CLIENT_BYTES: usize = 256;
const MAX_CODE_BYTES: usize = 2048;
const MAX_NOW: i64 = 253_402_300_799;
const ZERO: Hash = [0; 32];
pub const MAX_GRANTS: usize = 256;
const WRITE: &str = "identity.write";

// The security column of admin-identity's PERM_CLASSES, including shared reads.
const SECURITY_PERMISSIONS: &[&str] = &[
    "users.read",
    "users.suspend",
    "users.password_reset",
    "roles.manage",
    "security.write",
    "mail.security",
    WRITE,
    "mam.write",
    "compliance.write",
    "compliance.read",
    "scope_sets.manage",
    "approvals.view",
    "approvals.manage",
    "sharing.read",
    "sharing.manage",
    "access.policy_read",
    "access.policy_write",
    "exchange.assessment.read",
    "exchange.assessment.decide",
    "exchange.assessment.publish",
];

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    InvalidBinding,
    Unauthorized,
    Quarantined,
    Disabled,
    Revoked,
    Compromised,
    Locked,
    Immutable,
    LegalHold,
    InvalidPolicy,
    InvalidTime,
    InvalidProof,
    Replay,
    Capacity,
}

/// S256 is mandatory for every policy. Length bounds are inclusive and
/// the TTL is exclusive. Widening any limit requires a new generation.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Policy {
    pub min_verifier_len: usize,
    pub max_verifier_len: usize,
    pub max_ttl_secs: i64,
}

impl Policy {
    fn validate(self) -> Result<Self, Denial> {
        if self.min_verifier_len < 43
            || self.max_verifier_len > 128
            || self.min_verifier_len > self.max_verifier_len
            || !(1..=MAX_TTL_SECS).contains(&self.max_ttl_secs)
        {
            return Err(Denial::InvalidPolicy);
        }
        Ok(self)
    }

    fn intersect(self, live: Self) -> Result<Self, Denial> {
        live.validate()?;
        Self {
            min_verifier_len: self.min_verifier_len.max(live.min_verifier_len),
            max_verifier_len: self.max_verifier_len.min(live.max_verifier_len),
            max_ttl_secs: self.max_ttl_secs.min(live.max_ttl_secs),
        }
        .validate()
    }
}

/// Trusted registration snapshot independent of all wire parameters.
#[derive(Clone, Copy)]
pub struct Live<'a> {
    pub binding: Binding<'a>,
    pub state: State,
    pub policy: Policy,
}

pub struct Authorization<'a> {
    pub binding: Binding<'a>,
    pub auth_code_id: &'a str,
    pub code_challenge_method: Option<&'a str>,
    pub code_challenge: Option<&'a str>,
}

pub struct Redemption<'a> {
    pub binding: Binding<'a>,
    pub auth_code_id: &'a str,
    pub code_verifier: Option<&'a str>,
}

type Owner = (ActorId, Generation);

struct Grant {
    code: Hash,
    owner: Owner,
    issued_at: i64,
    challenge: Hash,
    spent: bool,
}

pub struct OidcPkceMethodS256Guard<P> {
    tenant_id: i64,
    client: Hash,
    generation: Generation,
    provider: P,
    terminal: State,
    held_floor: Policy,
    last_now: i64,
    grants: Vec<Grant>,
}

fn visible(value: &str, limit: usize) -> bool {
    (1..=limit).contains(&value.len()) && value.bytes().all(|b| b.is_ascii_graphic())
}

fn client_digest(provider: &impl Provider, binding: Binding<'_>) -> Result<Hash, Denial> {
    if binding.tenant_id <= 0
        || binding.generation == Generation(0)
        || !visible(binding.client_id, MAX_CLIENT_BYTES)
    {
        return Err(Denial::InvalidBinding);
    }
    let digest = provider.sha256(binding.client_id);
    if provider.ct_eq(digest, ZERO) {
        return Err(Denial::InvalidBinding);
    }
    Ok(digest)
}

impl<P: Provider> OidcPkceMethodS256Guard<P> {
    pub fn new(binding: Binding<'_>, policy: Policy, provider: P) -> Result<Self, Denial> {
        Ok(Self {
            tenant_id: binding.tenant_id,
            client: client_digest(&provider, binding)?,
            generation: binding.generation,
            provider,
            terminal: State::Active,
            held_floor: policy.validate()?,
            last_now: 0,
            grants: Vec::new(),
        })
    }

    fn check_binding(&self, binding: Binding<'_>) -> Result<(), Denial> {
        if binding.tenant_id != self.tenant_id
            || binding.generation != self.generation
            || !self
                .provider
                .ct_eq(client_digest(&self.provider, binding)?, self.client)
        {
            return Err(Denial::InvalidBinding);
        }
        Ok(())
    }

    /// Apply authenticated lifecycle evidence even during a clock or user
    /// outage. Only terminal states latch, in ascending order of priority.
    pub fn observe(&mut self, binding: Binding<'_>, state: State) -> Result<(), Denial> {
        self.check_binding(binding)?;
        if state >= State::Disabled {
            self.terminal = self.terminal.max(state);
        }
        Err(match self.terminal {
            State::Active | State::Quarantined => return Ok(()),
            State::Disabled => Denial::Disabled,
            State::Revoked => Denial::Revoked,
            State::Compromised => Denial::Compromised,
            State::Locked => Denial::Locked,
            State::Immutable => Denial::Immutable,
            State::LegalHold => Denial::LegalHold,
        })
    }

    fn authorize(&self, user: &P::User, admin: &P::Admin) -> Result<Owner, Denial> {
        if !self.provider.require_direct_user(user, self.tenant_id) {
            return Err(Denial::Unauthorized);
        }
        // The sealed adapter supplies classes only when admin.sod_enforced().
        // A single unrestricted local assignment prevents scope splicing.
        let auth = self.provider.authority(user, admin);
        if auth.user != auth.admin
            || auth.user.1 == Generation(0)
            || auth.global_any
            || auth.admin_scope != Some(self.tenant_id)
            || auth.roles != 1
            || !auth.unconfined
            || auth
                .classes
                .is_none_or(|c| c.len() != 1 || !c.contains("security"))
            || auth.permissions.len() > SECURITY_PERMISSIONS.len()
            || !auth.permissions.contains(WRITE)
            || auth.permissions.contains("users.impersonate")
            || auth
                .permissions
                .iter()
                .any(|p| !SECURITY_PERMISSIONS.contains(&p.as_str()))
        {
            return Err(Denial::Unauthorized);
        }
        Ok(auth.user)
    }

    fn check(
        &mut self,
        user: &P::User,
        admin: &P::Admin,
        live: &Live<'_>,
        binding: Binding<'_>,
        auth_code_id: &str,
        now: i64,
    ) -> Result<(Owner, Hash), Denial> {
        self.check_binding(binding)?;
        self.observe(live.binding, live.state)?;
        let owner = self.authorize(user, admin)?;

        let floor = self.held_floor.intersect(live.policy)?;
        if !(self.last_now..=MAX_NOW).contains(&now) {
            return Err(Denial::InvalidTime);
        }
        let cutoff = now
            .checked_sub(floor.max_ttl_secs)
            .ok_or(Denial::InvalidTime)?;
        // Quarantine and bad proofs must not hide a valid policy tightening.
        // Advance the clock fence before reclaiming any grants.
        self.held_floor = floor;
        self.last_now = now;
        self.grants.retain(|grant| grant.issued_at > cutoff);

        if live.state == State::Quarantined {
            return Err(Denial::Quarantined);
        }
        if !visible(auth_code_id, MAX_CODE_BYTES) {
            return Err(Denial::InvalidProof);
        }
        let code = self.provider.sha256(auth_code_id);
        if self.provider.ct_eq(code, ZERO) {
            return Err(Denial::InvalidProof);
        }
        Ok((owner, code))
    }

    /// Record the challenge before releasing the code. Neither a pending nor
    /// a spent challenge can be rebound under a second code during its TTL.
    pub fn bind(
        &mut self,
        user: &P::User,
        admin: &P::Admin,
        live: &Live<'_>,
        request: &Authorization<'_>,
        now: i64,
    ) -> Result<(), Denial> {
        let (owner, code) = self.check(
            user,
            admin,
            live,
            request.binding,
            request.auth_code_id,
            now,
        )?;
        let encoded = request.code_challenge.ok_or(Denial::InvalidProof)?;
        let mut challenge = ZERO;
        // Strict decoding rejects padding, standard base64 and unused tail bits.
        if request.code_challenge_method != Some("S256")
            || encoded.len() != 43
            || URL_SAFE_NO_PAD.decode_slice(encoded, &mut challenge) != Ok(challenge.len())
            || self.provider.ct_eq(challenge, ZERO)
        {
            return Err(Denial::InvalidProof);
        }
        let mut duplicate = false;
        for grant in &self.grants {
            duplicate |= self.provider.ct_eq(grant.code, code)
                | self.provider.ct_eq(grant.challenge, challenge);
        }
        if duplicate {
            return Err(Denial::Replay);
        }
        if self.grants.len() >= MAX_GRANTS {
            return Err(Denial::Capacity);
        }
        self.grants.try_reserve(1).map_err(|_| Denial::Capacity)?;
        self.grants.push(Grant {
            code,
            owner,
            issued_at: now,
            challenge,
            spent: false,
        });
        Ok(())
    }

    /// Burn only the matching grant before releasing tokens. No caller-supplied
    /// challenge or method can replace the original authorization proof.
    pub fn redeem(
        &mut self,
        user: &P::User,
        admin: &P::Admin,
        live: &Live<'_>,
        request: &Redemption<'_>,
        now: i64,
    ) -> Result<(), Denial> {
        let (owner, code) = self.check(
            user,
            admin,
            live,
            request.binding,
            request.auth_code_id,
            now,
        )?;
        let verifier = request.code_verifier.ok_or(Denial::InvalidProof)?;
        if !(self.held_floor.min_verifier_len..=self.held_floor.max_verifier_len)
            .contains(&verifier.len())
            || !verifier
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~'))
        {
            return Err(Denial::InvalidProof);
        }
        let digest = self.provider.sha256(verifier);
        let mut found = None;
        for grant in &mut self.grants {
            if self.provider.ct_eq(grant.code, code) {
                found = Some(grant);
            }
        }
        let grant = found.ok_or(Denial::InvalidProof)?;
        if self.provider.ct_eq(digest, ZERO)
            | !self.provider.ct_eq(digest, grant.challenge)
            | (grant.owner != owner)
        {
            return Err(Denial::InvalidProof);
        }
        if grant.spent {
            return Err(Denial::Replay);
        }
        grant.spent = true;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::oauth_dpop_proof_guard::DpopProvider;
    use crate::oauth_jar_request_guard::JarProvider;
    use crate::oidc_logout_uri_pin_guard::Authority;
    use std::collections::BTreeSet;

    // RFC 7636 Appendix B.
    const VERIFIER: &str = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
    const CHALLENGE: &str = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM";
    const BINDING: Binding<'static> = Binding {
        tenant_id: 7,
        client_id: "example-client",
        generation: Generation(9),
    };
    const POLICY: Policy = Policy {
        min_verifier_len: 43,
        max_verifier_len: 128,
        max_ttl_secs: 60,
    };
    const LIVE: Live<'static> = Live {
        binding: BINDING,
        policy: POLICY,
        state: State::Active,
    };
    const AUTH: Authorization<'static> = Authorization {
        binding: BINDING,
        auth_code_id: "example-code",
        code_challenge_method: Some("S256"),
        code_challenge: Some(CHALLENGE),
    };
    const REDEEM: Redemption<'static> = Redemption {
        binding: BINDING,
        auth_code_id: AUTH.auth_code_id,
        code_verifier: Some(VERIFIER),
    };

    struct Checks;

    impl DpopProvider for Checks {
        fn sha256(&self, value: &str) -> Hash {
            if value == "zero" || value == "0".repeat(43) {
                return ZERO;
            }
            // These test fixtures contain no characters escaped by the helper.
            let hex = setjoin_contracts::command::request_digest_v1(value);
            setjoin_contracts::ids::Digest::from_hex(&hex).unwrap().0
        }

        fn ct_eq(&self, left: Hash, right: Hash) -> bool {
            left == right
        }

        fn canonical_https(&self, _: &str) -> bool {
            false
        }
    }

    struct User {
        tenant: Option<i64>,
        owner: Owner,
    }

    fn user() -> User {
        User {
            tenant: Some(7),
            owner: (ActorId::new(23).unwrap(), Generation(2)),
        }
    }

    impl JarProvider for Checks {
        type User = User;

        fn require_direct_user(&self, user: &User, tenant_id: i64) -> bool {
            user.tenant == Some(tenant_id)
        }
    }

    struct Admin {
        owner: Owner,
        scope: Option<i64>,
        roles: usize,
        unconfined: bool,
        classes: Option<BTreeSet<String>>,
        permissions: BTreeSet<String>,
        global: bool,
    }

    fn admin() -> Admin {
        Admin {
            owner: user().owner,
            scope: Some(7),
            roles: 1,
            unconfined: true,
            classes: Some(BTreeSet::from(["security".into()])),
            permissions: BTreeSet::from([WRITE.into()]),
            global: false,
        }
    }

    impl Provider for Checks {
        type Admin = Admin;

        fn authority<'a>(&self, user: &User, admin: &'a Admin) -> Authority<'a> {
            Authority {
                user: user.owner,
                admin: admin.owner,
                admin_scope: admin.scope,
                roles: admin.roles,
                unconfined: admin.unconfined,
                classes: admin.classes.as_ref(),
                permissions: &admin.permissions,
                global_any: admin.global,
            }
        }
    }

    type Guard = OidcPkceMethodS256Guard<Checks>;

    fn guard() -> Guard {
        Guard::new(BINDING, POLICY, Checks).unwrap()
    }

    fn issued() -> Guard {
        let mut g = guard();
        g.bind(&user(), &admin(), &LIVE, &AUTH, 0).unwrap();
        g
    }

    fn redeem(g: &mut Guard, live: Live<'_>, now: i64) -> Result<(), Denial> {
        g.redeem(&user(), &admin(), &live, &REDEEM, now)
    }

    #[test]
    fn registration_refuses_invalid_or_zero_keys() {
        for binding in [
            Binding {
                tenant_id: 0,
                ..BINDING
            },
            Binding {
                generation: Generation(0),
                ..BINDING
            },
            Binding {
                client_id: "",
                ..BINDING
            },
            Binding {
                client_id: "zero",
                ..BINDING
            },
            Binding {
                client_id: "x\u{c}",
                ..BINDING
            },
            Binding {
                client_id: "x\u{3000}",
                ..BINDING
            },
            Binding {
                client_id: &"a".repeat(257),
                ..BINDING
            },
        ] {
            assert!(matches!(
                Guard::new(binding, POLICY, Checks),
                Err(Denial::InvalidBinding)
            ));
        }
        for auth_code_id in ["", "zero", "a b", &"x".repeat(2049)] {
            let request = Authorization {
                auth_code_id,
                ..AUTH
            };
            assert_eq!(
                guard().bind(&user(), &admin(), &LIVE, &request, 0),
                Err(Denial::InvalidProof)
            );
        }
    }

    #[test]
    fn foreign_requests_neither_read_nor_change_latches() {
        for binding in [
            Binding {
                tenant_id: 8,
                ..BINDING
            },
            Binding {
                client_id: "Example-client",
                ..BINDING
            },
            Binding {
                generation: Generation(0),
                ..BINDING
            },
            Binding {
                generation: Generation(10),
                ..BINDING
            },
        ] {
            let mut g = issued();
            let foreign_auth = Authorization { binding, ..AUTH };
            let foreign_code = Redemption { binding, ..REDEEM };
            let terminal = Live {
                state: State::Compromised,
                ..LIVE
            };
            for state in [State::Quarantined, State::LegalHold] {
                let live = Live { state, ..LIVE };
                assert_eq!(
                    g.bind(&user(), &admin(), &live, &foreign_auth, 0),
                    Err(Denial::InvalidBinding)
                );
                assert_eq!(
                    g.redeem(&user(), &admin(), &live, &foreign_code, 0),
                    Err(Denial::InvalidBinding)
                );
                assert_eq!(
                    redeem(&mut g, Live { binding, ..live }, 0),
                    Err(Denial::InvalidBinding)
                );
            }
            assert_eq!(redeem(&mut g, LIVE, 0), Ok(()));
            assert_eq!(redeem(&mut g, terminal, 0), Err(Denial::Compromised));
            assert_eq!(
                g.observe(binding, State::LegalHold),
                Err(Denial::InvalidBinding)
            );
            assert_eq!(
                g.redeem(&user(), &admin(), &LIVE, &foreign_code, 0),
                Err(Denial::InvalidBinding)
            );
            assert_eq!(redeem(&mut g, LIVE, 0), Err(Denial::Compromised));
        }
    }

    #[test]
    fn clockless_evidence_upgrades_even_when_authorization_is_unavailable() {
        let mut g = guard();
        let bad = User {
            tenant: None,
            ..user()
        };
        assert_eq!(g.observe(BINDING, State::Quarantined), Ok(()));
        for (state, reason) in [
            (State::Disabled, Denial::Disabled),
            (State::Revoked, Denial::Revoked),
            (State::Compromised, Denial::Compromised),
            (State::Locked, Denial::Locked),
            (State::Immutable, Denial::Immutable),
            (State::LegalHold, Denial::LegalHold),
        ] {
            let live = Live {
                state,
                policy: Policy {
                    max_ttl_secs: 0,
                    ..POLICY
                },
                ..LIVE
            };
            assert_eq!(g.bind(&bad, &admin(), &live, &AUTH, -1), Err(reason));
            assert_eq!(g.observe(BINDING, State::Active), Err(reason));
            assert_eq!(g.observe(BINDING, State::Disabled), Err(reason));
        }
    }

    #[test]
    fn sealed_authorization_precedes_quarantine_policy_clock_and_replay() {
        let mut g = issued();
        assert_eq!(redeem(&mut g, LIVE, 1), Ok(()));
        let quarantine = Live {
            state: State::Quarantined,
            ..LIVE
        };
        let invalid = Live {
            policy: Policy {
                min_verifier_len: 0,
                ..POLICY
            },
            ..LIVE
        };
        for tenant in [None, Some(8)] {
            let bad = User { tenant, ..user() };
            assert_eq!(
                g.redeem(&bad, &admin(), &quarantine, &REDEEM, -1),
                Err(Denial::Unauthorized)
            );
        }
        for bad in [
            Admin {
                owner: (ActorId::new(24).unwrap(), Generation(2)),
                ..admin()
            },
            Admin {
                owner: (user().owner.0, Generation(3)),
                ..admin()
            },
            Admin {
                scope: None,
                ..admin()
            },
            Admin {
                scope: Some(8),
                ..admin()
            },
            Admin {
                roles: 0,
                ..admin()
            },
            Admin {
                roles: 2,
                ..admin()
            },
            Admin {
                unconfined: false,
                ..admin()
            },
            Admin {
                global: true,
                ..admin()
            },
            Admin {
                classes: None,
                ..admin()
            },
            Admin {
                classes: Some(BTreeSet::from(["system".into()])),
                ..admin()
            },
            Admin {
                classes: Some(BTreeSet::from(["security".into(), "audit".into()])),
                ..admin()
            },
            Admin {
                permissions: BTreeSet::new(),
                ..admin()
            },
            Admin {
                permissions: BTreeSet::from([WRITE.into(), "audit.read".into()]),
                ..admin()
            },
            Admin {
                permissions: BTreeSet::from([WRITE.into(), "users.impersonate".into()]),
                ..admin()
            },
        ] {
            for (live, now) in [(quarantine, 2), (invalid, 2), (LIVE, -1), (LIVE, 2)] {
                assert_eq!(
                    g.redeem(&user(), &bad, &live, &REDEEM, now),
                    Err(Denial::Unauthorized)
                );
            }
        }
        assert_eq!(redeem(&mut g, quarantine, 2), Err(Denial::Quarantined));
        assert_eq!(redeem(&mut g, LIVE, 2), Err(Denial::Replay));
    }

    #[test]
    fn exact_security_column_is_an_admissible_subset() {
        let (_, source) = include_str!("../../../domains/admin-identity/src/roles.rs")
            .split_once("const PERM_CLASSES:")
            .unwrap();
        let (table, _) = source.split_once("];").unwrap();
        let security: BTreeSet<_> = table
            .lines()
            .filter_map(|line| line.split_once(", &["))
            .filter(|(_, classes)| classes.contains("\"security\""))
            .map(|(key, _)| key.split('"').nth(1).unwrap())
            .collect();
        assert_eq!(security, SECURITY_PERMISSIONS.iter().copied().collect());
        let all = Admin {
            permissions: security.into_iter().map(String::from).collect(),
            ..admin()
        };
        assert_eq!(issued().redeem(&user(), &all, &LIVE, &REDEEM, 0), Ok(()));
    }

    #[test]
    fn method_and_canonical_nonzero_s256_are_mandatory() {
        let mut g = guard();
        for code_challenge_method in [None, Some(""), Some("plain"), Some("s256"), Some("S256 ")] {
            let auth = Authorization {
                code_challenge_method,
                ..AUTH
            };
            assert_eq!(
                g.bind(&user(), &admin(), &LIVE, &auth, 0),
                Err(Denial::InvalidProof)
            );
        }
        for code_challenge in [
            None,
            Some(""),
            Some("plain"),
            Some(&"A".repeat(43)),
            Some(&"A".repeat(42)),
            Some(&format!("{CHALLENGE}=")),
            Some(&CHALLENGE.replace('-', "+")),
            Some(&CHALLENGE.replace('-', "/")),
            Some(&CHALLENGE.replace("cM", "cN")),
        ] {
            let auth = Authorization {
                code_challenge,
                ..AUTH
            };
            assert_eq!(
                g.bind(&user(), &admin(), &LIVE, &auth, 0),
                Err(Denial::InvalidProof)
            );
        }
        assert!(g.grants.is_empty());
        assert_eq!(g.bind(&user(), &admin(), &LIVE, &AUTH, 0), Ok(()));
    }

    #[test]
    fn verifier_must_be_exact_unreserved_ascii_even_with_matching_digest() {
        for (verifier, result) in [
            ("x".repeat(42), Err(Denial::InvalidProof)),
            ("x".repeat(43), Ok(())),
            ("-._~".repeat(32), Ok(())),
            ("x".repeat(129), Err(Denial::InvalidProof)),
        ] {
            assert_eq!(round_trip(&verifier), result);
        }
        for bad in [
            ' ',
            '+',
            '=',
            '%',
            '/',
            '\u{c}',
            '\u{a0}',
            '\u{115f}',
            '\u{1160}',
            '\u{3164}',
            '\u{ffa0}',
            '\u{fe00}',
            '\u{fe0f}',
            '\u{e0100}',
            '\u{e01ef}',
        ] {
            assert_eq!(
                round_trip(&format!("{VERIFIER}{bad}")),
                Err(Denial::InvalidProof)
            );
        }
    }

    fn round_trip(value: &str) -> Result<(), Denial> {
        let mut g = guard();
        let encoded = URL_SAFE_NO_PAD.encode(Checks.sha256(value));
        let auth = Authorization {
            code_challenge: Some(&encoded),
            ..AUTH
        };
        g.bind(&user(), &admin(), &LIVE, &auth, 0).unwrap();
        let request = Redemption {
            code_verifier: Some(value),
            ..REDEEM
        };
        g.redeem(&user(), &admin(), &LIVE, &request, 0)
    }

    #[test]
    fn rfc_vector_burns_once_and_only_for_its_owner() {
        let mut g = issued();
        let other = User {
            owner: (user().owner.0, Generation(3)),
            ..user()
        };
        let other_admin = Admin {
            owner: other.owner,
            ..admin()
        };
        assert_eq!(
            g.redeem(&other, &other_admin, &LIVE, &REDEEM, 1),
            Err(Denial::InvalidProof)
        );
        for code_verifier in [None, Some(""), Some(&"0".repeat(43)), Some(&"z".repeat(43))] {
            let request = Redemption {
                code_verifier,
                ..REDEEM
            };
            assert_eq!(
                g.redeem(&user(), &admin(), &LIVE, &request, 1),
                Err(Denial::InvalidProof)
            );
        }
        assert_eq!(redeem(&mut g, LIVE, 1), Ok(()));
        assert_eq!(redeem(&mut g, LIVE, 1), Err(Denial::Replay));
        let duplicate = Authorization {
            auth_code_id: "second",
            ..AUTH
        };
        assert_eq!(
            g.bind(&user(), &admin(), &LIVE, &duplicate, 2),
            Err(Denial::Replay)
        );
        let second = "z".repeat(43);
        let encoded = URL_SAFE_NO_PAD.encode(Checks.sha256(&second));
        let auth = Authorization {
            code_challenge: Some(&encoded),
            ..AUTH
        };
        assert_eq!(
            g.bind(&user(), &admin(), &LIVE, &auth, 2),
            Err(Denial::Replay)
        );
        let auth = Authorization {
            auth_code_id: "second",
            ..auth
        };
        assert_eq!(g.bind(&user(), &admin(), &LIVE, &auth, 2), Ok(()));
        let mut request = Redemption {
            auth_code_id: "second",
            ..REDEEM
        };
        assert_eq!(
            g.redeem(&user(), &admin(), &LIVE, &request, 2),
            Err(Denial::InvalidProof)
        );
        request.code_verifier = Some(&second);
        assert_eq!(g.redeem(&user(), &admin(), &LIVE, &request, 2), Ok(()));
        assert_eq!(redeem(&mut g, LIVE, 2), Err(Denial::Replay));
    }

    #[test]
    fn stale_snapshots_cannot_roll_back_any_tightening_even_after_failed_proof() {
        let mut g = issued();
        let tight = Policy {
            min_verifier_len: 64,
            max_verifier_len: 96,
            max_ttl_secs: 10,
        };
        assert_eq!(
            redeem(
                &mut g,
                Live {
                    policy: tight,
                    ..LIVE
                },
                1
            ),
            Err(Denial::InvalidProof)
        );
        assert_eq!(redeem(&mut g, LIVE, 9), Err(Denial::InvalidProof));
        assert_eq!(g.held_floor, tight);
        assert_eq!(g.grants.len(), 1);
        assert_eq!(redeem(&mut g, LIVE, 10), Err(Denial::InvalidProof));
        assert!(g.grants.is_empty());
        assert_eq!(redeem(&mut g, LIVE, 9), Err(Denial::InvalidTime));
        let overlap = Policy {
            min_verifier_len: 96,
            ..POLICY
        };
        let live = Live {
            policy: overlap,
            ..LIVE
        };
        assert_eq!(g.bind(&user(), &admin(), &live, &AUTH, 10), Ok(()));
        assert_eq!(
            g.held_floor,
            Policy {
                min_verifier_len: 96,
                ..tight
            }
        );
    }

    #[test]
    fn quarantine_is_transient_but_its_authorized_ttl_tightening_survives() {
        let mut g = issued();
        let quarantine = Live {
            state: State::Quarantined,
            policy: Policy {
                max_ttl_secs: 2,
                ..POLICY
            },
            ..LIVE
        };
        assert_eq!(redeem(&mut g, quarantine, 1), Err(Denial::Quarantined));
        assert_eq!(redeem(&mut g, LIVE, 2), Err(Denial::InvalidProof));
        assert!(g.grants.is_empty());
        let fresh = Authorization {
            auth_code_id: "fresh",
            ..AUTH
        };
        assert_eq!(g.bind(&user(), &admin(), &LIVE, &fresh, 2), Ok(()));
    }

    #[test]
    fn disjoint_valid_ranges_do_not_advance_time_or_evict_a_burn() {
        let mut g = issued();
        let held = Policy {
            max_verifier_len: 64,
            ..POLICY
        };
        assert_eq!(
            redeem(
                &mut g,
                Live {
                    policy: held,
                    ..LIVE
                },
                1
            ),
            Ok(())
        );
        let disjoint = Policy {
            min_verifier_len: 65,
            max_ttl_secs: 1,
            ..POLICY
        };
        assert_eq!(disjoint.validate(), Ok(disjoint));
        assert_eq!(
            redeem(
                &mut g,
                Live {
                    policy: disjoint,
                    ..LIVE
                },
                100
            ),
            Err(Denial::InvalidPolicy)
        );
        assert_eq!((g.held_floor, g.last_now, g.grants.len()), (held, 1, 1));
        assert_eq!(redeem(&mut g, LIVE, 2), Err(Denial::Replay));
    }

    #[test]
    fn invalid_snapshots_and_clocks_cannot_poison_admission() {
        let mut g = issued();
        for policy in [
            Policy {
                min_verifier_len: 42,
                ..POLICY
            },
            Policy {
                max_verifier_len: usize::MAX,
                ..POLICY
            },
            Policy {
                min_verifier_len: 48,
                max_verifier_len: 47,
                ..POLICY
            },
            Policy {
                max_ttl_secs: 0,
                ..POLICY
            },
            Policy {
                max_ttl_secs: MAX_TTL_SECS + 1,
                ..POLICY
            },
        ] {
            assert!(matches!(
                Guard::new(BINDING, policy, Checks),
                Err(Denial::InvalidPolicy)
            ));
            assert_eq!(
                redeem(&mut g, Live { policy, ..LIVE }, 60),
                Err(Denial::InvalidPolicy)
            );
        }
        let tight = Live {
            policy: Policy {
                min_verifier_len: 128,
                max_ttl_secs: 1,
                ..POLICY
            },
            ..LIVE
        };
        for now in [i64::MIN, -1, MAX_NOW + 1, i64::MAX] {
            assert_eq!(redeem(&mut g, tight, now), Err(Denial::InvalidTime));
        }
        assert_eq!((g.held_floor, g.last_now, g.grants.len()), (POLICY, 0, 1));
        assert_eq!(redeem(&mut g, LIVE, 59), Ok(()));
    }

    #[test]
    fn full_cache_reclaims_only_expired_grants_and_never_rewinds() {
        let mut g = issued();
        assert_eq!(redeem(&mut g, LIVE, 0), Ok(()));
        for n in 1..MAX_GRANTS {
            let id = n.to_string();
            let encoded = URL_SAFE_NO_PAD.encode(Checks.sha256(&id));
            let auth = Authorization {
                auth_code_id: &id,
                code_challenge: Some(&encoded),
                ..AUTH
            };
            g.bind(&user(), &admin(), &LIVE, &auth, 1).unwrap();
        }
        let encoded = URL_SAFE_NO_PAD.encode([1; 32]);
        let fresh = Authorization {
            auth_code_id: "new",
            code_challenge: Some(&encoded),
            ..AUTH
        };
        assert_eq!(
            g.bind(&user(), &admin(), &LIVE, &fresh, 59),
            Err(Denial::Capacity)
        );
        assert_eq!(redeem(&mut g, LIVE, 59), Err(Denial::Replay));
        assert_eq!(g.bind(&user(), &admin(), &LIVE, &fresh, 60), Ok(()));
        assert_eq!(g.grants.len(), MAX_GRANTS);
        assert_eq!(redeem(&mut g, LIVE, 59), Err(Denial::InvalidTime));
        assert_eq!(redeem(&mut g, LIVE, 61), Err(Denial::InvalidProof));
        assert_eq!(g.grants.len(), 1);
    }
}
