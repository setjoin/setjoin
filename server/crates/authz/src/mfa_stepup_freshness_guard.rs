//! Single-use MFA for high-risk actions. Serialize checks and observations
//! for each binding and share one replay cache across the tenant's actions
//! and generations. Restore fences, clocks and consumption history from the
//! authority after state loss or invalidate all outstanding credentials.
//! Propagate session revocation to every affected action via `observe`.
//! The route still owns live permissions, separation of duties and target access.
#![forbid(unsafe_code)]

use crate::principals::UserPrincipal;
use crate::session_step_up_guard::SessionBinding;
pub use crate::session_step_up_guard::{SessionStatus, VerifiedFactor};
use crate::Authorized;
use setjoin_contracts::ids::{ActorId, Generation};
use sha2::{digest::CtOutput, Sha256};

pub const MAX_AGE_SECS: i64 = 15 * 60;
pub const MAX_USERS_PER_TENANT: usize = 1024;
pub const MAX_TOKENS_PER_USER: usize = 64;
pub const MAX_TOKENS_PER_TENANT: usize = 8192;
const MAX_AMR_METHODS: usize = 8;
const MAX_METHOD_BYTES: usize = 8;

/// Internal classifications only. Use a uniform refusal on the wire.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    InvalidBinding,
    WrongBinding,
    Revoked,
    Compromised,
    Ineligible,
    InvalidPolicy,
    InvalidTime,
    InvalidToken,
    InsufficientAssurance,
    Expired,
    Replay,
    Capacity,
}

/// The server assigns a positive ID to the exact operation and its target.
#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Binding {
    tenant_id: i64,
    user_id: ActorId,
    action_id: i64,
    generation: Generation,
}

impl Binding {
    pub fn new(
        tenant_id: i64,
        user_id: ActorId,
        action_id: i64,
        generation: Generation,
    ) -> Result<Self, Denial> {
        if tenant_id <= 0 || action_id <= 0 || generation == Generation(0) {
            return Err(Denial::InvalidBinding);
        }
        Ok(Self {
            tenant_id,
            user_id,
            action_id,
            generation,
        })
    }

    fn session(self, jti: &str) -> Result<SessionBinding, Denial> {
        SessionBinding::new(self.tenant_id, self.user_id.get(), jti, self.generation.0)
            .map_err(|_| Denial::InvalidBinding)
    }
}

#[derive(Clone, Copy, Eq, PartialEq)]
pub enum Floor {
    /// AAL2 or AAL3 with a verified WebAuthn ceremony.
    PasskeyOrHardwareKey,
    /// AAL3 with a verified hardware-bound credential.
    HardwareKey,
}

#[derive(Clone, Copy)]
pub struct Policy {
    pub floor: Floor,
    /// An integer from 1 through 900. The deadline excludes its final instant.
    pub max_age_secs: i64,
}

/// Trusted policy and status for the current operation, independent of proof.
#[derive(Clone, Copy)]
pub struct Live {
    pub binding: Binding,
    pub status: SessionStatus,
    pub policy: Policy,
}

/// Issuer record for a single verified ceremony. Bind the complete token's
/// SHA-256 digest to its signed JTI and actual factor at issuance.
pub struct Ceremony {
    binding: Binding,
    session: SessionBinding,
    factor: VerifiedFactor,
    token: CtOutput<Sha256>,
}

fn digest(bytes: [u8; 32]) -> Result<CtOutput<Sha256>, Denial> {
    let value = CtOutput::<Sha256>::new(bytes.into());
    if value == CtOutput::new([0; 32].into()) {
        return Err(Denial::InvalidToken);
    }
    Ok(value)
}

impl Ceremony {
    pub fn new(
        binding: Binding,
        jti: &str,
        factor: VerifiedFactor,
        token_sha256: [u8; 32],
    ) -> Result<Self, Denial> {
        Ok(Self {
            binding,
            session: binding.session(jti)?,
            factor,
            token: digest(token_sha256)?,
        })
    }
}

/// Mint both principals from the same admission. The verifier supplies the
/// digest of the exact credential it authenticated, never a client claim.
pub struct Proof<'a> {
    pub user: &'a UserPrincipal,
    pub authorized: &'a Authorized,
    pub issued: &'a Ceremony,
    pub presented_sha256: [u8; 32],
}

impl Proof<'_> {
    fn require_direct_user(&self, binding: Binding) -> Result<(), Denial> {
        let user = self.user;
        let context = self.authorized.context();
        if user.domain_id() != Some(binding.tenant_id)
            || user.user() != binding.user_id
            || user.generation() != binding.generation
            || user.is_guest()
            || user.impersonator().is_some()
            || user.agent_grant_id().is_some()
            || context.user_id() != binding.user_id.get()
            || context.is_guest()
            || context.actor_id().is_some()
            || context.mailbox_blocked()
        {
            return Err(Denial::Ineligible);
        }
        if self.issued.binding != binding
            || self.issued.session != binding.session(self.authorized.token_id())?
        {
            return Err(Denial::WrongBinding);
        }
        if digest(self.presented_sha256)? != self.issued.token {
            return Err(Denial::InvalidToken);
        }
        Ok(())
    }

    fn require_assurance(&self, floor: Floor) -> Result<(), Denial> {
        use VerifiedFactor::{HardwareKey, Passkey};

        let factor = self.issued.factor;
        let acr = self.authorized.acr();
        let allowed = match floor {
            Floor::PasskeyOrHardwareKey => {
                matches!(factor, Passkey | HardwareKey) && matches!(acr, "aal2" | "aal3")
            }
            Floor::HardwareKey => factor == HardwareKey && acr == "aal3",
        };
        let methods = self.authorized.amr();
        if !allowed || methods.len() > MAX_AMR_METHODS {
            return Err(Denial::InsufficientAssurance);
        }
        // Match the issuer's WebAuthn vocabulary. Reject even a single
        // contradictory method alongside otherwise valid evidence.
        let mut confirmed = false;
        for method in methods {
            if method.len() > MAX_METHOD_BYTES {
                return Err(Denial::InsufficientAssurance);
            }
            match method.as_str() {
                "user" | "mfa" => continue,
                "passkey" if factor == Passkey => confirmed = true,
                "hwk" | "fido2" | "webauthn" => confirmed = true,
                _ => return Err(Denial::InsufficientAssurance),
            }
        }
        confirmed.then_some(()).ok_or(Denial::InsufficientAssurance)
    }
}

struct Entry {
    token: CtOutput<Sha256>,
    until: i64,
}

struct Bucket {
    user_id: ActorId,
    entries: Vec<Entry>,
    sealed_until: Option<i64>,
    last_now: i64,
}

impl Bucket {
    fn consume(
        &mut self,
        token: &CtOutput<Sha256>,
        until: i64,
        capacity: usize,
    ) -> Result<(), Denial> {
        let now = self.last_now;
        if self
            .entries
            .iter()
            .any(|e| e.until > now && &e.token == token)
        {
            return Err(Denial::Replay);
        }
        if self.sealed_until.is_some_and(|end| now < end) {
            return Err(Denial::Capacity);
        }
        self.entries.retain(|e| e.until > now);
        if self.entries.len() >= capacity {
            // A full bucket reopens at the first expiry. Repeated attempts
            // cannot extend the seal or evict an unexpired digest.
            self.sealed_until = self.entries.iter().map(|e| e.until).min();
            return Err(Denial::Capacity);
        }
        self.sealed_until = None;
        self.entries.push(Entry {
            token: token.clone(),
            until,
        });
        Ok(())
    }
}

/// Preallocate disjoint quotas from a trusted roster. No request can create
/// a bucket or evict another user's history. Keep clocks even for empty users.
pub struct ReplayCache {
    tenant_id: i64,
    buckets: Vec<Bucket>,
    capacity_per_user: usize,
}

impl ReplayCache {
    pub fn new(
        tenant_id: i64,
        users: &[ActorId],
        capacity_per_user: usize,
    ) -> Result<Self, Denial> {
        if tenant_id <= 0 || !(1..=MAX_USERS_PER_TENANT).contains(&users.len()) {
            return Err(Denial::InvalidBinding);
        }
        if !(1..=MAX_TOKENS_PER_USER).contains(&capacity_per_user)
            || users
                .len()
                .checked_mul(capacity_per_user)
                .ok_or(Denial::Capacity)?
                > MAX_TOKENS_PER_TENANT
        {
            return Err(Denial::Capacity);
        }
        let mut buckets = Vec::<Bucket>::new();
        buckets
            .try_reserve_exact(users.len())
            .map_err(|_| Denial::Capacity)?;
        for &user_id in users {
            if buckets.iter().any(|b| b.user_id == user_id) {
                return Err(Denial::InvalidBinding);
            }
            let mut entries = Vec::new();
            entries
                .try_reserve_exact(capacity_per_user)
                .map_err(|_| Denial::Capacity)?;
            buckets.push(Bucket {
                user_id,
                entries,
                sealed_until: None,
                last_now: 0,
            });
        }
        Ok(Self {
            tenant_id,
            buckets,
            capacity_per_user,
        })
    }
}

pub struct MfaStepUpFreshnessGuard {
    binding: Binding,
    terminal: Option<Denial>,
    held_policy: Policy,
}

impl MfaStepUpFreshnessGuard {
    pub fn new(binding: Binding) -> Self {
        Self {
            binding,
            terminal: None,
            held_policy: Policy {
                floor: Floor::PasskeyOrHardwareKey,
                max_age_secs: MAX_AGE_SECS,
            },
        }
    }

    /// A matching terminal observation closes this binding even on error.
    pub fn observe(&mut self, binding: Binding, status: SessionStatus) -> Result<(), Denial> {
        if binding != self.binding {
            return Err(Denial::WrongBinding);
        }
        if let Some(reason) = self.terminal {
            return Err(reason);
        }
        let reason = match status {
            SessionStatus::ActiveDirectUser => return Ok(()),
            SessionStatus::Ineligible => return Err(Denial::Ineligible),
            SessionStatus::Revoked => Denial::Revoked,
            SessionStatus::Compromised => Denial::Compromised,
        };
        self.terminal = Some(reason);
        Err(reason)
    }

    /// Check and consume atomically under the caller's lock. Unix seconds,
    /// exclusive expiry. Relaxing either policy limit requires a new binding.
    pub fn check(
        &mut self,
        live: Live,
        proof: Proof<'_>,
        cache: &mut ReplayCache,
        now: i64,
    ) -> Result<(), Denial> {
        self.observe(live.binding, live.status)?;
        if cache.tenant_id != self.binding.tenant_id {
            return Err(Denial::WrongBinding);
        }
        proof.require_direct_user(self.binding)?;
        let policy = live.policy;
        if !(1..=self.held_policy.max_age_secs).contains(&policy.max_age_secs)
            || (self.held_policy.floor == Floor::HardwareKey && policy.floor != Floor::HardwareKey)
        {
            return Err(Denial::InvalidPolicy);
        }
        if now < 0 || now.checked_add(MAX_AGE_SECS).is_none() {
            return Err(Denial::InvalidTime);
        }
        let auth_time = proof
            .authorized
            .context()
            .auth_time()
            .ok_or(Denial::InvalidTime)?;
        if auth_time <= 0
            || auth_time > proof.authorized.issued_at()
            || proof.authorized.issued_at() > now
            || proof
                .user
                .audit_meta()
                .auth_time
                .is_some_and(|t| t != auth_time)
        {
            return Err(Denial::InvalidTime);
        }
        let expires = auth_time
            .checked_add(policy.max_age_secs)
            .ok_or(Denial::InvalidTime)?;
        // Other actions can have longer windows. Never recycle this token
        // while any permitted policy could still admit the original proof.
        let until = auth_time
            .checked_add(MAX_AGE_SECS)
            .ok_or(Denial::InvalidTime)?;
        let bucket = cache
            .buckets
            .iter_mut()
            .find(|b| b.user_id == self.binding.user_id)
            .ok_or(Denial::WrongBinding)?;
        if now < bucket.last_now {
            return Err(Denial::InvalidTime);
        }
        // Retain valid tightening even on insufficient assurance, and remember
        // expiry observations so a rollback cannot revive an unused proof.
        self.held_policy = policy;
        bucket.last_now = now;
        if now >= expires {
            return Err(Denial::Expired);
        }
        proof.require_assurance(policy.floor)?;
        bucket.consume(&proof.issued.token, until, cache.capacity_per_user)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{gates::SessionState, principals::AuditMeta, AuthContext};
    use Denial::*;
    use VerifiedFactor::{HardwareKey, Passkey, Totp, Unconfirmed};

    fn actor(id: i64) -> ActorId {
        ActorId::new(id).unwrap()
    }

    fn binding() -> Binding {
        Binding::new(7, actor(2), 19, Generation(4)).unwrap()
    }

    fn live(binding: Binding) -> Live {
        Live {
            binding,
            status: SessionStatus::ActiveDirectUser,
            policy: Policy {
                max_age_secs: MAX_AGE_SECS,
                floor: Floor::PasskeyOrHardwareKey,
            },
        }
    }

    fn cache(capacity: usize) -> ReplayCache {
        ReplayCache::new(7, &[actor(2), actor(3)], capacity).unwrap()
    }

    fn principal(
        b: Binding,
        domain: Option<i64>,
        guest: bool,
        impersonator: Option<ActorId>,
    ) -> UserPrincipal {
        UserPrincipal::new(
            b.user_id,
            guest,
            domain,
            Default::default(),
            Default::default(),
            b.generation,
            impersonator,
            AuditMeta::new("", ""),
        )
    }

    struct Fixture {
        user: UserPrincipal,
        auth: Authorized,
        issued: Ceremony,
        presented: [u8; 32],
    }

    impl Fixture {
        fn new(b: Binding, time: i64, token: u8) -> Self {
            let jti = format!("ceremony-{token}");
            let issued = Ceremony::new(b, &jti, Passkey, [token; 32]).unwrap();
            let auth = Authorized::from_gate(
                AuthContext {
                    guest: false,
                    user_id: b.user_id.get(),
                    email: String::new(),
                    mailbox_id: 5,
                    domain_scope: None,
                    admin: false,
                    permissions: Vec::new(),
                    roles: Vec::new(),
                    auth_time: Some(time),
                    actor_id: None,
                    mailbox_blocked: false,
                },
                SessionState::default(),
                time,
                jti,
                String::new(),
                "aal2".into(),
                vec!["hwk".into()],
                String::new(),
            );
            Self {
                user: principal(b, Some(b.tenant_id), false, None),
                auth,
                issued,
                presented: [token; 32],
            }
        }

        fn proof(&self) -> Proof<'_> {
            Proof {
                user: &self.user,
                authorized: &self.auth,
                issued: &self.issued,
                presented_sha256: self.presented,
            }
        }
    }

    #[test]
    fn invalid_identifiers_and_zero_digests_are_refused() {
        for (tenant, action, generation) in
            [(0, 19, 4), (-1, 19, 4), (7, 0, 4), (7, -1, 4), (7, 19, 0)]
        {
            assert!(matches!(
                Binding::new(tenant, actor(2), action, Generation(generation)),
                Err(InvalidBinding)
            ));
        }
        let b = binding();
        assert!(matches!(
            Ceremony::new(b, "jti", Passkey, [0; 32]),
            Err(InvalidToken)
        ));
        for jti in [
            "",
            "jti\u{c}",
            "jti\u{115f}",
            "jti\u{fe0f}",
            &"a".repeat(129),
        ] {
            assert!(matches!(
                Ceremony::new(b, jti, Passkey, [1; 32]),
                Err(InvalidBinding)
            ));
        }
        let mut guard = MfaStepUpFreshnessGuard::new(b);
        let mut cache = cache(1);
        let mut f = Fixture::new(b, 100, 1);
        for presented in [[0; 32], [2; 32]] {
            f.presented = presented;
            assert_eq!(
                guard.check(live(b), f.proof(), &mut cache, 101),
                Err(InvalidToken)
            );
        }
        f.presented = [1; 32];
        f.auth.token_id = "other".into();
        assert_eq!(
            guard.check(live(b), f.proof(), &mut cache, 101),
            Err(WrongBinding)
        );
        assert_eq!(
            guard.check(live(b), Fixture::new(b, 100, 1).proof(), &mut cache, 100),
            Ok(())
        );
    }

    #[test]
    fn binding_precedes_fences_and_must_match_the_issuer() {
        let b = binding();
        let mut guard = MfaStepUpFreshnessGuard::new(b);
        let others = [
            Binding { tenant_id: 8, ..b },
            Binding {
                user_id: actor(3),
                ..b
            },
            Binding { action_id: 20, ..b },
            Binding {
                generation: Generation(5),
                ..b
            },
        ];
        let mut cache = cache(1);
        for other in others {
            assert_eq!(
                guard.observe(other, SessionStatus::Revoked),
                Err(WrongBinding)
            );
            let mut f = Fixture::new(b, 100, 1);
            f.issued = Fixture::new(other, 100, 1).issued;
            assert_eq!(
                guard.check(live(b), f.proof(), &mut cache, 100),
                Err(WrongBinding)
            );
        }
        assert_eq!(guard.observe(b, SessionStatus::Ineligible), Err(Ineligible));
        assert_eq!(
            guard.check(live(b), Fixture::new(b, 100, 1).proof(), &mut cache, 100),
            Ok(())
        );
        assert_eq!(
            guard.observe(b, SessionStatus::Compromised),
            Err(Compromised)
        );
        for other in others {
            assert_eq!(
                guard.observe(other, SessionStatus::ActiveDirectUser),
                Err(WrongBinding)
            );
        }
    }

    #[test]
    fn terminal_observations_survive_bad_actor_clock_policy_and_stale_status() {
        let b = binding();
        let mut cache = cache(1);
        let f = Fixture::new(b, 100, 1);
        for (status, reason) in [
            (SessionStatus::Revoked, Revoked),
            (SessionStatus::Compromised, Compromised),
        ] {
            for now in [-1, 100, i64::MAX] {
                let mut guard = MfaStepUpFreshnessGuard::new(b);
                let mut invalid = live(b);
                invalid.status = status;
                invalid.policy.max_age_secs = 0;
                let mut bad = Fixture::new(b, 100, 1);
                bad.auth.context.guest = true;
                assert_eq!(
                    guard.check(invalid, bad.proof(), &mut cache, now),
                    Err(reason)
                );
                assert_eq!(guard.observe(b, SessionStatus::Ineligible), Err(reason));
                assert_eq!(
                    guard.check(live(b), f.proof(), &mut cache, 100),
                    Err(reason)
                );
            }
        }
    }

    #[test]
    fn direct_sealed_principal_and_admission_must_agree() {
        let b = binding();
        let mut guard = MfaStepUpFreshnessGuard::new(b);
        let mut cache = cache(1);
        let f = Fixture::new(b, 100, 1);
        for user in [
            principal(b, None, false, None),
            principal(b, Some(8), false, None),
            principal(b, Some(7), true, None),
            principal(b, Some(7), false, Some(actor(3))),
            f.user.clone().with_agent_grant_id(Some(String::new())),
            principal(
                Binding {
                    user_id: actor(3),
                    ..b
                },
                Some(7),
                false,
                None,
            ),
            principal(
                Binding {
                    generation: Generation(0),
                    ..b
                },
                Some(7),
                false,
                None,
            ),
            principal(
                Binding {
                    generation: Generation(5),
                    ..b
                },
                Some(7),
                false,
                None,
            ),
        ] {
            let proof = Proof {
                user: &user,
                ..f.proof()
            };
            assert_eq!(
                guard.check(live(b), proof, &mut cache, 101),
                Err(Ineligible)
            );
        }
        for change in [
            |c: &mut AuthContext| c.actor_id = Some(3),
            |c: &mut AuthContext| c.guest = true,
            |c: &mut AuthContext| c.user_id = 3,
            |c: &mut AuthContext| c.mailbox_blocked = true,
        ] {
            let mut other = Fixture::new(b, 100, 1);
            change(&mut other.auth.context);
            assert_eq!(
                guard.check(live(b), other.proof(), &mut cache, 101),
                Err(Ineligible)
            );
        }
        assert_eq!(guard.check(live(b), f.proof(), &mut cache, 100), Ok(()));
    }

    #[test]
    fn strong_amr_cannot_mask_downgrade_or_missing_evidence() {
        let b = binding();
        let mut guard = MfaStepUpFreshnessGuard::new(b);
        let mut cache = cache(1);
        let mut f = Fixture::new(b, 100, 1);
        for weak in [
            "sms",
            "email",
            "email_otp",
            "otp",
            "totp",
            "pwd",
            "hwk\u{fe0f}",
            "HWK",
            "hwk\n",
            "",
        ] {
            for methods in [vec![weak.into()], vec!["hwk".into(), weak.into()]] {
                f.auth.amr = methods;
                assert_eq!(
                    guard.check(live(b), f.proof(), &mut cache, 100),
                    Err(InsufficientAssurance)
                );
            }
        }
        for methods in [
            vec![],
            vec!["mfa".into()],
            vec!["hwk".into(); MAX_AMR_METHODS + 1],
        ] {
            f.auth.amr = methods;
            assert_eq!(
                guard.check(live(b), f.proof(), &mut cache, 100),
                Err(InsufficientAssurance)
            );
        }
        f.auth.amr = vec!["mfa".into(), "passkey".into()];
        assert_eq!(guard.check(live(b), f.proof(), &mut cache, 100), Ok(()));
    }

    #[test]
    fn amr_alone_cannot_establish_the_factor_or_assurance_level() {
        let b = binding();
        let mut guard = MfaStepUpFreshnessGuard::new(b);
        let mut cache = cache(1);
        let mut f = Fixture::new(b, 100, 1);
        for (factor, acr) in [
            (Totp, "aal3"),
            (Unconfirmed, "aal2"),
            (Passkey, "aal1"),
            (HardwareKey, "aal4"),
        ] {
            f.issued.factor = factor;
            f.auth.acr = acr.into();
            assert_eq!(
                guard.check(live(b), f.proof(), &mut cache, 100),
                Err(InsufficientAssurance)
            );
        }
        f.issued.factor = HardwareKey;
        f.auth.acr = "aal2".into();
        f.auth.amr = vec!["webauthn".into()];
        assert_eq!(guard.check(live(b), f.proof(), &mut cache, 100), Ok(()));
    }

    #[test]
    fn hardware_floor_needs_aal3_and_verified_hardware_and_cannot_be_relaxed() {
        let b = binding();
        let mut guard = MfaStepUpFreshnessGuard::new(b);
        let mut cache = cache(1);
        let mut f = Fixture::new(b, 100, 1);
        let mut strict = live(b);
        strict.policy.floor = Floor::HardwareKey;
        for (factor, acr) in [
            (Unconfirmed, "aal3"),
            (Totp, "aal3"),
            (Passkey, "aal3"),
            (HardwareKey, "aal2"),
            (HardwareKey, ""),
        ] {
            f.issued.factor = factor;
            f.auth.acr = acr.into();
            assert_eq!(
                guard.check(strict, f.proof(), &mut cache, 100),
                Err(InsufficientAssurance)
            );
        }
        f.issued.factor = HardwareKey;
        f.auth.acr = "aal3".into();
        assert_eq!(
            guard.check(live(b), f.proof(), &mut cache, 101),
            Err(InvalidPolicy)
        );
        assert_eq!(guard.check(strict, f.proof(), &mut cache, 100), Ok(()));
    }

    #[test]
    fn invalid_policy_or_clock_cannot_tighten_policy_or_advance_time() {
        let b = binding();
        let mut guard = MfaStepUpFreshnessGuard::new(b);
        let mut cache = cache(1);
        let f = Fixture::new(b, 100, 1);
        let mut strict = live(b);
        strict.policy.floor = Floor::HardwareKey;
        for age in [i64::MIN, -1, 0, MAX_AGE_SECS + 1, i64::MAX] {
            strict.policy.max_age_secs = age;
            assert_eq!(
                guard.check(strict, f.proof(), &mut cache, 150),
                Err(InvalidPolicy)
            );
        }
        strict.policy.max_age_secs = 1;
        for now in [i64::MIN, -1, 99, i64::MAX - 1, i64::MAX] {
            assert_eq!(
                guard.check(strict, f.proof(), &mut cache, now),
                Err(InvalidTime)
            );
        }
        assert_eq!(guard.check(live(b), f.proof(), &mut cache, 100), Ok(()));
    }

    #[test]
    fn signed_auth_time_anchors_exclusive_expiry_even_after_refresh() {
        let b = binding();
        let mut guard = MfaStepUpFreshnessGuard::new(b);
        let mut cache = cache(2);
        let mut f = Fixture::new(b, 100, 1);
        for time in [None, Some(-1), Some(0), Some(101)] {
            f.auth.context.auth_time = time;
            assert_eq!(
                guard.check(live(b), f.proof(), &mut cache, 101),
                Err(InvalidTime)
            );
        }
        f.auth.context.auth_time = Some(100);
        f.auth.issued_at = 999;
        assert_eq!(
            guard.check(live(b), f.proof(), &mut cache, 998),
            Err(InvalidTime)
        );
        assert_eq!(guard.check(live(b), f.proof(), &mut cache, 999), Ok(()));
        let fresh = Fixture::new(b, 100, 2);
        assert_eq!(
            guard.check(live(b), fresh.proof(), &mut cache, 1000),
            Err(Expired)
        );
        assert_eq!(
            guard.check(live(b), fresh.proof(), &mut cache, 999),
            Err(InvalidTime)
        );
    }

    #[test]
    fn quotas_and_rosters_fail_closed() {
        let id = actor(2);
        for capacity in [0, MAX_TOKENS_PER_USER + 1, usize::MAX] {
            assert!(matches!(
                ReplayCache::new(7, &[id], capacity),
                Err(Capacity)
            ));
        }
        assert!(matches!(ReplayCache::new(7, &[], 1), Err(InvalidBinding)));
        assert!(matches!(
            ReplayCache::new(7, &[id, id], 1),
            Err(InvalidBinding)
        ));
        assert!(matches!(
            ReplayCache::new(7, &[id; MAX_USERS_PER_TENANT + 1], 1),
            Err(InvalidBinding)
        ));
        assert!(matches!(
            ReplayCache::new(7, &[id; MAX_USERS_PER_TENANT], MAX_TOKENS_PER_USER),
            Err(Capacity)
        ));
        let b = binding();
        let mut guard = MfaStepUpFreshnessGuard::new(b);
        let f = Fixture::new(b, 100, 1);
        for mut other in [
            ReplayCache::new(8, &[id], 1).unwrap(),
            ReplayCache::new(7, &[actor(3)], 1).unwrap(),
        ] {
            assert_eq!(
                guard.check(live(b), f.proof(), &mut other, 100),
                Err(WrongBinding)
            );
        }
    }

    #[test]
    fn replay_is_shared_across_actions_and_generations_for_the_full_horizon() {
        let b = binding();
        let mut guard = MfaStepUpFreshnessGuard::new(b);
        let mut cache = cache(2);
        let f = Fixture::new(b, 100, 1);
        let mut short = live(b);
        short.policy.max_age_secs = 2;
        assert_eq!(guard.check(short, f.proof(), &mut cache, 100), Ok(()));
        assert_eq!(guard.check(short, f.proof(), &mut cache, 101), Err(Replay));
        assert_eq!(guard.check(short, f.proof(), &mut cache, 102), Err(Expired));
        assert_eq!(
            guard.check(live(b), f.proof(), &mut cache, 102),
            Err(InvalidPolicy)
        );
        for other in [
            Binding { action_id: 20, ..b },
            Binding {
                generation: Generation(5),
                ..b
            },
        ] {
            let mut guard = MfaStepUpFreshnessGuard::new(other);
            let reused = Fixture::new(other, 100, 1);
            assert_eq!(
                guard.check(live(other), reused.proof(), &mut cache, 999),
                Err(Replay)
            );
        }
    }

    #[test]
    fn saturation_expires_per_user_without_eviction_or_rollback() {
        let b = binding();
        let mut guard = MfaStepUpFreshnessGuard::new(b);
        let mut cache = cache(2);
        let later = Fixture::new(b, 150, 1);
        let earlier = Fixture::new(b, 100, 2);
        let next = Fixture::new(b, 200, 3);
        assert_eq!(guard.check(live(b), later.proof(), &mut cache, 150), Ok(()));
        assert_eq!(
            guard.check(live(b), earlier.proof(), &mut cache, 150),
            Ok(())
        );
        for now in [200, 999] {
            assert_eq!(
                guard.check(live(b), next.proof(), &mut cache, now),
                Err(Capacity)
            );
            assert_eq!(
                guard.check(live(b), later.proof(), &mut cache, now),
                Err(Replay)
            );
        }
        assert_eq!(cache.buckets.first().unwrap().sealed_until, Some(1000));
        let other = Binding {
            user_id: actor(3),
            ..b
        };
        let mut independent = MfaStepUpFreshnessGuard::new(other);
        let distinct = Fixture::new(other, 100, 2);
        assert_eq!(
            independent.check(live(other), distinct.proof(), &mut cache, 100),
            Ok(())
        );
        assert_eq!(guard.check(live(b), next.proof(), &mut cache, 1000), Ok(()));
        assert_eq!(cache.buckets.first().unwrap().sealed_until, None);
        assert_eq!(
            guard.check(live(b), earlier.proof(), &mut cache, 999),
            Err(InvalidTime)
        );
        assert_eq!(
            guard.check(live(b), later.proof(), &mut cache, 1000),
            Err(Replay)
        );
        assert_eq!(
            guard.check(live(b), next.proof(), &mut cache, 1000),
            Err(Replay)
        );
    }
}
