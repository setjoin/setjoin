//! Step-up for one server-issued session generation and operation. Serialize
//! checks and use with revocation. The host must propagate session fences to
//! every outstanding operation and restore them from durable state on restart.
//! Route permissions and resource ownership still require live authorization.
#![forbid(unsafe_code)]

use crate::principals::UserPrincipal;
use crate::session_step_up_guard::SessionBinding;
pub use crate::session_step_up_guard::{
    Denial, Sensitivity, SessionStatus, StepUpEvidence, VerifiedFactor, MAX_AGE_SECS,
};
use setjoin_contracts::ids::{ActorId, Generation};
use sha2::{digest::CtOutput, Sha256};

const MAX_AMR_METHODS: usize = 8;
const MAX_METHOD_BYTES: usize = 8;

/// The server computes the digest over the canonical operation, including
/// its target and arguments. SessionBinding retains only a fingerprint of
/// the verified access JTI. Neither binding nor proof implements Debug.
#[derive(Eq, PartialEq)]
pub struct Binding {
    session: SessionBinding,
    operation_digest: CtOutput<Sha256>,
}

impl Binding {
    pub fn new(
        tenant_id: i64,
        actor: ActorId,
        session_id: &str,
        generation: Generation,
        operation_digest: [u8; 32],
    ) -> Result<Self, Denial> {
        let operation_digest = CtOutput::new(operation_digest.into());
        if generation == Generation(0) || operation_digest == CtOutput::new([0; 32].into()) {
            return Err(Denial::InvalidBinding);
        }
        Ok(Self {
            session: SessionBinding::new(tenant_id, actor.get(), session_id, generation.0)?,
            operation_digest,
        })
    }
}

/// Mint the principal and Authorized from the same admission. Supply the
/// generation, tenant, verified factor and operation digest from the issuer's
/// ceremony record for that JTI, independently of the requested operation.
/// Only verified FIDO2/WebAuthn ceremonies qualify as Passkey or HardwareKey.
pub struct Proof<'a> {
    pub user: &'a UserPrincipal,
    pub issued: StepUpEvidence<'a>,
    pub operation_digest: [u8; 32],
}

impl Proof<'_> {
    fn require_direct_user(&self, expected: &Binding) -> Result<(), Denial> {
        let user = self.user;
        let auth = self.issued.authorized;
        let context = auth.context();
        if user.domain_id() != Some(self.issued.tenant_id)
            || user.generation() == Generation(0)
            || user.generation() != Generation(self.issued.generation)
            || user.user().get() != context.user_id()
            || user.is_guest()
            || user.impersonator().is_some()
            || user.agent_grant_id().is_some()
            || context.is_guest()
            || context.actor_id().is_some()
            || context.mailbox_blocked()
        {
            return Err(Denial::Ineligible);
        }
        let issued = Binding::new(
            self.issued.tenant_id,
            user.user(),
            auth.token_id(),
            user.generation(),
            self.operation_digest,
        )?;
        if &issued != expected {
            return Err(Denial::WrongBinding);
        }
        Ok(())
    }

    fn require_assurance(&self, floor: Sensitivity) -> Result<(), Denial> {
        use VerifiedFactor::{HardwareKey, Passkey, Totp, Unconfirmed};

        let auth = self.issued.authorized;
        let factor = self.issued.factor;
        let meets_floor = match floor {
            Sensitivity::Sensitive => {
                matches!(auth.acr(), "aal2" | "aal3") && factor != Unconfirmed
            }
            Sensitivity::High => {
                matches!(auth.acr(), "aal2" | "aal3") && matches!(factor, Passkey | HardwareKey)
            }
            Sensitivity::Critical => auth.acr() == "aal3" && factor == HardwareKey,
        };
        let methods = auth.amr();
        if !meets_floor || methods.len() > MAX_AMR_METHODS {
            return Err(Denial::InsufficientAssurance);
        }

        // The issuer uses hwk for WebAuthn. Neither hwk nor generic otp
        // alone identifies the ceremony. Reject contradictory method sets.
        let mut confirmed = false;
        for method in methods {
            if method.len() > MAX_METHOD_BYTES {
                return Err(Denial::InsufficientAssurance);
            }
            match method.as_str() {
                "mfa" | "user" => continue,
                "pwd" if floor == Sensitivity::Sensitive => continue,
                "otp" | "totp" if factor == Totp => confirmed = true,
                "passkey" if factor == Passkey => confirmed = true,
                "hwk" | "fido2" | "webauthn" if matches!(factor, Passkey | HardwareKey) => {
                    confirmed = true;
                }
                _ => return Err(Denial::InsufficientAssurance),
            }
        }
        confirmed.then_some(()).ok_or(Denial::InsufficientAssurance)
    }
}

/// Fixed space per binding. A new ceremony must use a fresh binding.
pub struct StepUpAmrFloorGuard {
    binding: Binding,
    terminal: Option<Denial>,
    last_seen: i64,
}

impl StepUpAmrFloorGuard {
    pub fn new(binding: Binding) -> Self {
        Self {
            binding,
            terminal: None,
            last_seen: 0,
        }
    }

    /// Apply authoritative status independently of any proof, clock or policy.
    /// An error can record a permanent fence. Preserve the first terminal reason.
    pub fn observe(&mut self, live: &Binding, status: SessionStatus) -> Result<(), Denial> {
        if live != &self.binding {
            return Err(Denial::WrongBinding);
        }
        if let Some(denial) = self.terminal {
            return Err(denial);
        }
        match status {
            SessionStatus::Revoked | SessionStatus::Compromised => {
                self.terminal = Some(Denial::Terminal);
                Err(Denial::Terminal)
            }
            SessionStatus::Ineligible => Err(Denial::Ineligible),
            SessionStatus::ActiveDirectUser => Ok(()),
        }
    }

    /// Bind `live` to the current session and requested operation. High requires
    /// phishing-resistant authentication. Critical also requires AAL3 and
    /// verified hardware binding. Times are Unix seconds, expiry exclusive.
    pub fn check(
        &mut self,
        live: &Binding,
        status: SessionStatus,
        proof: Proof<'_>,
        floor: Sensitivity,
        max_age_secs: i64,
        now: i64,
    ) -> Result<(), Denial> {
        self.observe(live, status)?;
        proof.require_direct_user(live)?;
        if !(1..=MAX_AGE_SECS).contains(&max_age_secs) {
            return Err(Denial::InvalidMaxAge);
        }
        // The watermark starts at zero. Require a representable policy
        // horizon before allowing the clock to expire or advance this guard.
        if now < self.last_seen || now.checked_add(max_age_secs).is_none() {
            return Err(Denial::InvalidTime);
        }
        let auth = proof.issued.authorized;
        let auth_time = auth.context().auth_time().ok_or(Denial::InvalidTime)?;
        // mint_user_from_authorized omits the audit copy. It can corroborate
        // the signed time when present, but never supply a missing claim.
        if auth_time <= 0
            || proof
                .user
                .audit_meta()
                .auth_time
                .is_some_and(|t| t != auth_time)
            || auth_time > auth.issued_at()
            || auth.issued_at() > now
        {
            return Err(Denial::InvalidTime);
        }
        let expires_at = auth_time
            .checked_add(max_age_secs)
            .ok_or(Denial::InvalidTime)?;
        if now >= expires_at {
            self.terminal = Some(Denial::Expired);
            return Err(Denial::Expired);
        }
        proof.require_assurance(floor)?;
        self.last_seen = now;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{gates::SessionState, principals::AuditMeta, AuthContext, Authorized};
    use Denial::*;
    use Sensitivity::{Critical, High, Sensitive};
    use SessionStatus::{ActiveDirectUser, Compromised, Revoked};
    use VerifiedFactor::{HardwareKey, Passkey, Totp, Unconfirmed};

    const OP: [u8; 32] = [3; 32];
    const GEN: Generation = Generation(4);

    fn actor(id: i64) -> ActorId {
        ActorId::new(id).unwrap()
    }

    fn binding() -> Binding {
        Binding::new(7, actor(2), "session-A", GEN, OP).unwrap()
    }

    fn guard() -> StepUpAmrFloorGuard {
        StepUpAmrFloorGuard::new(binding())
    }

    fn principal(
        domain: Option<i64>,
        generation: Generation,
        guest: bool,
        impersonator: Option<ActorId>,
        auth_time: Option<i64>,
    ) -> UserPrincipal {
        let mut meta = AuditMeta::new("", "");
        meta.auth_time = auth_time;
        UserPrincipal::new(
            actor(2),
            guest,
            domain,
            Default::default(),
            Default::default(),
            generation,
            impersonator,
            meta,
        )
    }

    fn user() -> UserPrincipal {
        principal(Some(7), GEN, false, None, Some(100))
    }

    fn authorized() -> Authorized {
        Authorized::from_gate(
            AuthContext {
                guest: false,
                user_id: 2,
                email: String::new(),
                mailbox_id: 5,
                domain_scope: Some(7),
                admin: false,
                permissions: Vec::new(),
                roles: Vec::new(),
                auth_time: Some(100),
                actor_id: None,
                mailbox_blocked: false,
            },
            SessionState::default(),
            100,
            "session-A".into(),
            String::new(),
            "aal2".into(),
            vec!["hwk".into()],
            String::new(),
        )
    }

    fn proof<'a>(user: &'a UserPrincipal, authorized: &'a Authorized) -> Proof<'a> {
        Proof {
            user,
            issued: StepUpEvidence {
                authorized,
                tenant_id: 7,
                generation: GEN.0,
                factor: Passkey,
            },
            operation_digest: OP,
        }
    }

    fn check(guard: &mut StepUpAmrFloorGuard, proof: Proof<'_>) -> Result<(), Denial> {
        guard.check(&binding(), ActiveDirectUser, proof, High, 60, 100)
    }

    #[test]
    fn binding_rejects_missing_or_malformed_identity_and_digest() {
        for (tenant, id, generation, digest) in [
            (0, "a", GEN, OP),
            (7, "", GEN, OP),
            (7, "a\n", GEN, OP),
            (7, "a\u{3164}", GEN, OP),
            (7, "a", Generation(0), OP),
            (7, "a", GEN, [0; 32]),
            (7, &"a".repeat(129), GEN, OP),
        ] {
            assert!(matches!(
                Binding::new(tenant, actor(2), id, generation, digest),
                Err(InvalidBinding)
            ));
        }
    }

    #[test]
    fn only_the_exact_live_binding_can_set_or_read_a_fence() {
        let mut guard = guard();
        let others = [
            Binding::new(8, actor(2), "session-A", GEN, OP),
            Binding::new(7, actor(3), "session-A", GEN, OP),
            Binding::new(7, actor(2), "session-a", GEN, OP),
            Binding::new(7, actor(2), "session-A", Generation(5), OP),
            Binding::new(7, actor(2), "session-A", GEN, [4; 32]),
        ]
        .map(Result::unwrap);
        for other in &others {
            for status in [ActiveDirectUser, Revoked, Compromised] {
                assert_eq!(guard.observe(other, status), Err(WrongBinding));
            }
        }
        assert_eq!(check(&mut guard, proof(&user(), &authorized())), Ok(()));
        assert_eq!(guard.observe(&binding(), Revoked), Err(Terminal));
        for other in &others {
            assert_eq!(guard.observe(other, ActiveDirectUser), Err(WrongBinding));
        }
    }

    #[test]
    fn terminal_status_survives_bad_proof_policy_clock_and_stale_live_state() {
        for status in [Revoked, Compromised] {
            for (age, now) in [(60, -1), (0, 100), (60, 99), (60, i64::MAX), (1, 500)] {
                let mut guard = guard();
                let user = user();
                let auth = authorized();
                assert_eq!(check(&mut guard, proof(&user, &auth)), Ok(()));
                let mut invalid = proof(&user, &auth);
                invalid.operation_digest = [0; 32];
                assert_eq!(
                    guard.check(&binding(), status, invalid, Critical, age, now),
                    Err(Terminal)
                );
                assert_eq!(
                    guard.check(
                        &binding(),
                        SessionStatus::Ineligible,
                        proof(&user, &auth),
                        High,
                        0,
                        -1
                    ),
                    Err(Terminal)
                );
                assert_eq!(check(&mut guard, proof(&user, &auth)), Err(Terminal));
            }
        }
    }

    #[test]
    fn sealed_domain_generation_and_direct_actor_are_mandatory() {
        let mut guard = guard();
        let auth = authorized();
        for invalid in [
            principal(None, GEN, false, None, Some(100)),
            principal(Some(8), GEN, false, None, Some(100)),
            principal(Some(7), Generation(0), false, None, Some(100)),
            principal(Some(7), Generation(3), false, None, Some(100)),
            principal(Some(7), GEN, true, None, Some(100)),
            principal(Some(7), GEN, false, Some(actor(3)), Some(100)),
            user().with_agent_grant_id(Some(String::new())),
        ] {
            assert_eq!(check(&mut guard, proof(&invalid, &auth)), Err(Ineligible));
        }
        for change in [
            |c: &mut AuthContext| c.guest = true,
            |c: &mut AuthContext| c.actor_id = Some(3),
            |c: &mut AuthContext| c.mailbox_blocked = true,
            |c: &mut AuthContext| c.user_id = 3,
        ] {
            let mut invalid = authorized();
            change(&mut invalid.context);
            assert_eq!(check(&mut guard, proof(&user(), &invalid)), Err(Ineligible));
        }
        assert_eq!(
            guard.observe(&binding(), SessionStatus::Ineligible),
            Err(Ineligible)
        );
        assert_eq!(check(&mut guard, proof(&user(), &auth)), Ok(()));
    }

    #[test]
    fn ceremony_must_match_the_session_generation_and_operation() {
        let mut guard = guard();
        let user = user();
        let auth = authorized();
        let mut other = authorized();
        other.token_id = "session-B".into();
        assert_eq!(check(&mut guard, proof(&user, &other)), Err(WrongBinding));
        for generation in [0, 3, 5] {
            let mut invalid = proof(&user, &auth);
            invalid.issued.generation = generation;
            assert_eq!(check(&mut guard, invalid), Err(Ineligible));
        }
        let mut invalid = proof(&user, &auth);
        invalid.issued.tenant_id = 8;
        assert_eq!(check(&mut guard, invalid), Err(Ineligible));
        for digest in [[0; 32], [5; 32]] {
            let mut invalid = proof(&user, &auth);
            invalid.operation_digest = digest;
            assert!(check(&mut guard, invalid).is_err());
        }
        assert_eq!(check(&mut guard, proof(&user, &auth)), Ok(()));
    }

    #[test]
    fn acr_method_and_verified_ceremony_must_each_meet_the_floor() {
        let user = user();
        let mut auth = authorized();
        for (floor, acr, method, factor, allowed) in [
            (Sensitive, "aal2", "otp", Totp, true),
            (Sensitive, "aal2", "otp", Unconfirmed, false),
            (Sensitive, "aal1", "totp", Totp, false),
            (Sensitive, "aal2", "pwd", Totp, false),
            (High, "aal3", "totp", Totp, false),
            (High, "aal2", "hwk", Unconfirmed, false),
            (High, "aal2", "hwk", Passkey, true),
            (High, "aal2", "passkey", Passkey, true),
            (High, "aal2", "webauthn", Passkey, true),
            (High, "aal2", "fido2", HardwareKey, true),
            (High, "aal1", "fido2", HardwareKey, false),
            (High, "aal4", "hwk", HardwareKey, false),
            (High, "", "hwk", HardwareKey, false),
            (Critical, "aal2", "hwk", HardwareKey, false),
            (Critical, "aal3", "hwk", Passkey, false),
            (Critical, "aal3", "hwk", HardwareKey, true),
        ] {
            auth.acr = acr.into();
            auth.amr = vec![method.into()];
            let mut evidence = proof(&user, &auth);
            evidence.issued.factor = factor;
            let result = guard().check(&binding(), ActiveDirectUser, evidence, floor, 60, 100);
            assert_eq!(
                result,
                if allowed {
                    Ok(())
                } else {
                    Err(InsufficientAssurance)
                }
            );
        }
    }

    #[test]
    fn no_weak_or_malformed_method_can_hide_in_a_phishing_resistant_proof() {
        let mut auth = authorized();
        let user = user();
        for method in [
            "sms",
            "email",
            "email_otp",
            "otp",
            "totp",
            "pwd",
            "swk",
            "unknown",
            "WebAuthn",
            "hwk\u{fe0f}",
            "hwk\n",
            "",
        ] {
            for methods in [vec![method.into()], vec!["webauthn".into(), method.into()]] {
                auth.amr = methods;
                assert_eq!(
                    check(&mut guard(), proof(&user, &auth)),
                    Err(InsufficientAssurance)
                );
            }
        }
        for methods in [
            vec![],
            vec!["mfa".into()],
            vec!["hwk".into(); MAX_AMR_METHODS + 1],
        ] {
            auth.amr = methods;
            assert_eq!(
                check(&mut guard(), proof(&user, &auth)),
                Err(InsufficientAssurance)
            );
        }
    }

    #[test]
    fn signed_time_is_required_even_when_the_principal_has_an_audit_copy() {
        let mut auth = authorized();
        let without_copy = principal(Some(7), GEN, false, None, None);
        assert_eq!(check(&mut guard(), proof(&without_copy, &auth)), Ok(()));
        auth.context.auth_time = None;
        assert_eq!(check(&mut guard(), proof(&user(), &auth)), Err(InvalidTime));
    }

    #[test]
    fn policy_is_bounded_and_expiry_cannot_slide_or_be_overwritten() {
        let mut guard = guard();
        let user = user();
        let mut auth = authorized();
        auth.issued_at = 399;
        let mut attempt = |age, now| {
            guard.check(
                &binding(),
                ActiveDirectUser,
                proof(&user, &auth),
                High,
                age,
                now,
            )
        };
        for age in [i64::MIN, -1, 0, MAX_AGE_SECS + 1, i64::MAX] {
            assert_eq!(attempt(age, 500), Err(InvalidMaxAge));
        }
        assert_eq!(attempt(MAX_AGE_SECS, 399), Ok(()));
        assert_eq!(attempt(MAX_AGE_SECS, 400), Err(Expired));
        assert_eq!(attempt(0, -1), Err(Expired));
        assert_eq!(guard.observe(&binding(), Revoked), Err(Expired));
    }

    #[test]
    fn invalid_times_do_not_poison_the_clock_or_revive_an_expired_proof() {
        let mut guard = guard();
        for (time, issued_at, now) in [
            (None, 100, 100),
            (Some(0), 100, 100),
            (Some(-1), 100, 100),
            (Some(100), 100, -1),
            (Some(101), 101, 100),
            (Some(101), 100, 101),
            (Some(100), 101, 100),
            (Some(100), 100, i64::MAX),
            (Some(i64::MAX), i64::MAX, i64::MAX),
        ] {
            let mut auth = authorized();
            auth.issued_at = issued_at;
            auth.context.auth_time = time;
            let user = principal(Some(7), GEN, false, None, time);
            assert_eq!(
                guard.check(
                    &binding(),
                    ActiveDirectUser,
                    proof(&user, &auth),
                    High,
                    2,
                    now
                ),
                Err(InvalidTime)
            );
        }
        let other = principal(Some(7), GEN, false, None, Some(99));
        assert_eq!(
            check(&mut guard, proof(&other, &authorized())),
            Err(InvalidTime)
        );
        let mut attempt = |age, now| {
            guard.check(
                &binding(),
                ActiveDirectUser,
                proof(&user(), &authorized()),
                High,
                age,
                now,
            )
        };
        assert_eq!(attempt(2, 101), Ok(()));
        assert_eq!(attempt(2, 100), Err(InvalidTime));
        assert_eq!(attempt(2, 102), Err(Expired));
        assert_eq!(attempt(MAX_AGE_SECS, 102), Err(Expired));
    }
}
