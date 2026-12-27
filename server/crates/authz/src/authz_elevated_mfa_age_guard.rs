//! Single-use step-up for one server-defined privileged action and target.
//! Pin its required permissions at provisioning. Serialize checks and events,
//! and preserve the clock, policy, consumption and terminal state on denial.
//! Retire the generation on state loss or changes to the action.
//!
//! The host verifies the credential, resolves its unique issuance record,
//! and commits consumption, target authorization and audit with the action.
//! Return a uniform refusal to clients. Never log proofs or principals.
#![forbid(unsafe_code)]

use crate::principals::{perm_sod_classes, AdminPrincipal, UserPrincipal};
use crate::scope_token_binding_guard::{MAX_SCOPES, MAX_SCOPE_BYTES};
use crate::session_step_up_guard::{SessionBinding, VerifiedFactor};
use crate::Authorized;
use setjoin_contracts::ids::{ActorId, Generation};
use sha2::{digest::CtOutput, Sha256};
use std::collections::BTreeSet;

pub const MAX_MFA_AGE_SECS: i64 = crate::mfa_stepup_freshness_guard::MAX_AGE_SECS;
const MAX_UNIX_SECONDS: i64 = 253_402_300_799;
const MAX_PER_USER: usize = crate::mfa_stepup_freshness_guard::MAX_TOKENS_PER_USER;
const MAX_PER_ACTION: usize = 1024;
const SECURITY: &str = "security";

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    InvalidBinding,
    WrongBinding,
    Forbidden,
    LegalHold,
    Immutable,
    Locked,
    Compromised,
    Revoked,
    Disabled,
    Quarantined,
    InvalidPolicy,
    InvalidTime,
    StepUpRequired,
    InvalidToken,
    Replay,
    Capacity,
}

#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Binding {
    pub tenant_id: i64,
    pub action_id: i64,
    pub generation: Generation,
}

#[derive(Clone, Copy, Default)]
pub struct Status {
    pub eligible: bool,
    pub legal_hold: bool,
    pub immutable: bool,
    pub locked: bool,
    pub compromised: bool,
    pub revoked: bool,
    pub disabled: bool,
    pub quarantined: bool,
}

#[derive(Clone, Copy)]
pub struct Policy {
    pub max_mfa_age_secs: i64,
    /// Union of the exact signed AMR spellings below.
    pub allowed_amr: u8,
    /// Require an issuer-confirmed hardware key at AAL3.
    pub require_aal3: bool,
}

impl Policy {
    pub const HWK: u8 = 1;
    pub const WEBAUTHN: u8 = 2;
    pub const FIDO2: u8 = 4;
    pub const PASSKEY: u8 = 8;
    pub const ALL: u8 = Self::HWK | Self::WEBAUTHN | Self::FIDO2 | Self::PASSKEY;

    fn validate(self, ceiling: Self) -> Result<(), Denial> {
        if !(1..=ceiling.max_mfa_age_secs).contains(&self.max_mfa_age_secs)
            || self.allowed_amr == 0
            || self.allowed_amr & !ceiling.allowed_amr != 0
            || (ceiling.require_aal3 && !self.require_aal3)
            || (self.require_aal3 && self.allowed_amr == Self::PASSKEY)
        {
            return Err(Denial::InvalidPolicy);
        }
        Ok(())
    }

    fn intersect(self, live: Self) -> Self {
        Self {
            max_mfa_age_secs: self.max_mfa_age_secs.min(live.max_mfa_age_secs),
            allowed_amr: self.allowed_amr & live.allowed_amr,
            require_aal3: self.require_aal3 || live.require_aal3,
        }
    }
}

#[derive(Clone, Copy)]
pub struct Live {
    pub binding: Binding,
    pub status: Status,
    pub policy: Policy,
}

/// Immutable issuer record for the exact action and verified access JTI.
/// Only a verified WebAuthn ceremony can establish Passkey or HardwareKey.
/// The token digest covers the complete credential, unique across issuances.
pub struct Ceremony {
    pub binding: Binding,
    pub session: SessionBinding,
    /// Original MFA time in Unix seconds, preserved across token refresh.
    pub mfa_auth_at: i64,
    pub factor: VerifiedFactor,
    pub token_digest: CtOutput<Sha256>,
}

/// The verifier supplies both the signed session and the digest of the
/// credential it authenticated. Never take either digest from request fields.
pub struct StepUp<'a> {
    pub authorized: &'a Authorized,
    pub issued: &'a Ceremony,
    pub presented_digest: CtOutput<Sha256>,
}

pub struct Request<'a> {
    pub binding: Binding,
    pub step_up: Option<StepUp<'a>>,
}

fn require_direct_user(user: &UserPrincipal, tenant: i64) -> Result<(), Denial> {
    if user.domain_id() != Some(tenant)
        || user.generation() == Generation(0)
        || user.is_guest()
        || user.impersonator().is_some()
        || user.agent_grant_id().is_some()
    {
        return Err(Denial::Forbidden);
    }
    Ok(())
}

struct Authority<'a> {
    user: &'a UserPrincipal,
    admin: (ActorId, Generation),
    admin_scope: Option<i64>,
    roles: &'a [i64],
    unconfined: bool,
    global_any: bool,
    classes: Option<&'a BTreeSet<String>>,
    permissions: &'a BTreeSet<String>,
}

impl<'a> Authority<'a> {
    fn sealed(user: &'a UserPrincipal, admin: &'a AdminPrincipal) -> Self {
        Self {
            user,
            admin: (admin.actor(), admin.generation()),
            admin_scope: admin.enforced_domain_scope(),
            roles: admin.role_group_ids(),
            unconfined: admin.is_unconfined(),
            global_any: !admin.global_permissions().is_empty(),
            classes: admin.sod_enforced().then(|| admin.active_sod_classes()),
            permissions: admin.permissions(),
        }
    }

    fn authorize(&self, tenant: i64, required: &[&str]) -> Result<(), Denial> {
        require_direct_user(self.user, tenant)?;
        // The operator's session generation is independent of the action.
        // A second role could lend unrestricted reach to an OU-only grant.
        if self.admin != (self.user.user(), self.user.generation())
            || self.admin_scope != Some(tenant)
            || self.roles.len() != 1
            || self.roles.first().is_none_or(|id| *id <= 0)
            || !self.unconfined
            || self.global_any
            || self
                .classes
                .is_none_or(|c| c.len() != 1 || !c.contains(SECURITY))
            || self.permissions.len() > MAX_SCOPES
            || self.permissions.iter().any(|p| {
                p.len() > MAX_SCOPE_BYTES
                    || p == "users.impersonate"
                    || !perm_sod_classes(p).contains(&SECURITY)
            })
            || required.len() > self.permissions.len()
            || required.iter().any(|&p| !self.permissions.contains(p))
        {
            return Err(Denial::Forbidden);
        }
        Ok(())
    }
}

impl StepUp<'_> {
    fn verify(&self, user: &UserPrincipal, tenant: i64, now: i64) -> Result<i64, Denial> {
        let auth = self.authorized;
        let context = auth.context();
        let zero = CtOutput::<Sha256>::new([0; 32].into());
        if context.user_id() != user.user().get()
            || context.signed_domain_scope().is_some_and(|d| d != tenant)
            || context.is_guest()
            || context.actor_id().is_some()
            || context.mailbox_blocked()
            || self.presented_digest == zero
            || self.issued.token_digest == zero
            || self.presented_digest != self.issued.token_digest
        {
            return Err(Denial::InvalidToken);
        }
        let session = SessionBinding::new(
            tenant,
            user.user().get(),
            auth.token_id(),
            user.generation().0,
        )
        .map_err(|_| Denial::InvalidToken)?;
        if session != self.issued.session {
            return Err(Denial::InvalidToken);
        }
        let mfa_auth_at = self.issued.mfa_auth_at;
        if mfa_auth_at <= 0
            || mfa_auth_at > now
            || context.auth_time().ok_or(Denial::StepUpRequired)? != mfa_auth_at
            || mfa_auth_at > auth.issued_at()
            || auth.issued_at() > now
            || user
                .audit_meta()
                .auth_time
                .is_some_and(|t| t != mfa_auth_at)
        {
            return Err(Denial::InvalidTime);
        }
        Ok(mfa_auth_at)
    }

    fn require_amr(&self, floor: Policy) -> Result<(), Denial> {
        use VerifiedFactor::{HardwareKey, Passkey};

        match (self.issued.factor, self.authorized.acr()) {
            (HardwareKey, "aal3") => {}
            (Passkey | HardwareKey, "aal2") if !floor.require_aal3 => {}
            _ => return Err(Denial::StepUpRequired),
        }
        // At most one key plus two distinct informational markers. Aliases
        // cannot count as multiple ceremonies or bypass a withdrawn spelling.
        let methods = self.authorized.amr();
        if !(1..=3).contains(&methods.len()) {
            return Err(Denial::StepUpRequired);
        }
        let mut key = 0;
        let mut user = false;
        let mut mfa = false;
        for method in methods {
            if method.len() > "webauthn".len() {
                return Err(Denial::StepUpRequired);
            }
            match method.as_str() {
                "user" if !user => user = true,
                "mfa" if !mfa => mfa = true,
                "hwk" if key == 0 => key = Policy::HWK,
                "webauthn" if key == 0 => key = Policy::WEBAUTHN,
                "fido2" if key == 0 => key = Policy::FIDO2,
                "passkey" if key == 0 && self.issued.factor == Passkey => key = Policy::PASSKEY,
                _ => return Err(Denial::StepUpRequired),
            }
        }
        if key & floor.allowed_amr == 0 {
            return Err(Denial::StepUpRequired);
        }
        Ok(())
    }
}

struct Used {
    actor: ActorId,
    token: CtOutput<Sha256>,
    mfa_auth_at: i64,
}

pub struct AuthzElevatedMfaAgeGuard<'a> {
    binding: Binding,
    required: &'a [&'a str],
    ceiling: Policy,
    held_floor: Policy,
    terminal: Option<Denial>,
    last_now: i64,
    used: Vec<Used>,
}

impl<'a> AuthzElevatedMfaAgeGuard<'a> {
    /// Pin a nonempty set of security-exclusive permissions for this action.
    /// A security role may additionally carry shared reads.
    pub fn new(binding: Binding, required: &'a [&'a str], ceiling: Policy) -> Result<Self, Denial> {
        if binding.tenant_id <= 0 || binding.action_id <= 0 || binding.generation == Generation(0) {
            return Err(Denial::InvalidBinding);
        }
        if !(1..=MAX_SCOPES).contains(&required.len()) {
            return Err(Denial::Forbidden);
        }
        let mut remaining = required;
        while let Some((&key, rest)) = remaining.split_first() {
            if key.len() > MAX_SCOPE_BYTES
                || key == "users.impersonate"
                || perm_sod_classes(key) != [SECURITY]
                || rest.contains(&key)
            {
                return Err(Denial::Forbidden);
            }
            remaining = rest;
        }
        ceiling.validate(Policy {
            max_mfa_age_secs: MAX_MFA_AGE_SECS,
            allowed_amr: Policy::ALL,
            require_aal3: false,
        })?;
        Ok(Self {
            binding,
            required,
            ceiling,
            held_floor: ceiling,
            terminal: None,
            last_now: 0,
            used: Vec::new(),
        })
    }

    /// Apply authoritative terminal events without a clock or a credential.
    /// Success grants no access. Quarantine is evaluated on each check.
    pub fn observe(&mut self, binding: Binding, status: Status) -> Result<(), Denial> {
        if binding != self.binding {
            return Err(Denial::WrongBinding);
        }
        self.terminal = [
            (status.legal_hold, Denial::LegalHold),
            (status.immutable, Denial::Immutable),
            (status.locked, Denial::Locked),
            (status.compromised, Denial::Compromised),
            (status.revoked, Denial::Revoked),
            (status.disabled, Denial::Disabled),
        ]
        .into_iter()
        .find_map(|(set, reason)| (set || self.terminal == Some(reason)).then_some(reason));
        self.terminal.map_or(Ok(()), Err)
    }

    /// Resolve both principals from the same admission. Use trusted Unix
    /// seconds. A successful check consumes the step-up for this action.
    pub fn check(
        &mut self,
        live: Live,
        user: &UserPrincipal,
        admin: &AdminPrincipal,
        request: Request<'_>,
        now: i64,
    ) -> Result<(), Denial> {
        self.check_with(live, || Authority::sealed(user, admin), request, now)
    }

    fn check_with<'op>(
        &mut self,
        live: Live,
        authority: impl FnOnce() -> Authority<'op>,
        request: Request<'_>,
        now: i64,
    ) -> Result<(), Denial> {
        if request.binding != self.binding
            || live.binding != self.binding
            || request
                .step_up
                .as_ref()
                .is_some_and(|p| p.issued.binding != self.binding)
        {
            return Err(Denial::WrongBinding);
        }
        self.observe(live.binding, live.status)?;
        let operator = authority();
        operator.authorize(self.binding.tenant_id, self.required)?;
        if !live.status.eligible {
            return Err(Denial::Forbidden);
        }
        if live.status.quarantined {
            return Err(Denial::Quarantined);
        }
        live.policy.validate(self.ceiling)?;
        let floor = self.held_floor.intersect(live.policy);
        floor.validate(self.ceiling)?;
        if !(0..=MAX_UNIX_SECONDS).contains(&now) || now < self.last_now {
            return Err(Denial::InvalidTime);
        }

        // Keep trusted tightening even when the proof fails. The inclusive
        // cutoff also retains tokens consumed in the last admissible second.
        let cutoff = now
            .checked_sub(floor.max_mfa_age_secs)
            .ok_or(Denial::InvalidTime)?;
        self.held_floor = floor;
        self.last_now = now;
        self.used.retain(|entry| entry.mfa_auth_at >= cutoff);

        let proof = request.step_up.ok_or(Denial::StepUpRequired)?;
        let user = operator.user;
        let mfa_auth_at = proof.verify(user, self.binding.tenant_id, now)?;
        let age = now.checked_sub(mfa_auth_at).ok_or(Denial::InvalidTime)?;
        if age > self.held_floor.max_mfa_age_secs {
            return Err(Denial::StepUpRequired);
        }
        proof.require_amr(self.held_floor)?;
        if self.used.iter().any(|e| e.token == proof.presented_digest) {
            return Err(Denial::Replay);
        }
        if self.used.len() >= MAX_PER_ACTION
            || self.used.iter().filter(|e| e.actor == user.user()).count() >= MAX_PER_USER
        {
            return Err(Denial::Capacity);
        }
        self.used.try_reserve(1).map_err(|_| Denial::Capacity)?;
        self.used.push(Used {
            actor: user.user(),
            token: proof.presented_digest,
            mfa_auth_at,
        });
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{gates::SessionState, principals::AuditMeta, AuthContext};
    use Denial::*;
    use VerifiedFactor::{HardwareKey, Passkey, Totp, Unconfirmed};

    const ACTION: Binding = Binding {
        tenant_id: 7,
        action_id: 9,
        generation: Generation(11),
    };
    const SESSION: Generation = Generation(3);
    const REQUIRED: &[&str] = &["security.write"];
    const BASE: Policy = Policy {
        max_mfa_age_secs: 60,
        allowed_amr: Policy::ALL,
        require_aal3: false,
    };

    fn live() -> Live {
        Live {
            binding: ACTION,
            policy: BASE,
            status: Status {
                eligible: true,
                ..Status::default()
            },
        }
    }

    fn guard() -> AuthzElevatedMfaAgeGuard<'static> {
        AuthzElevatedMfaAgeGuard::new(ACTION, REQUIRED, BASE).unwrap()
    }

    fn digest(byte: u8) -> CtOutput<Sha256> {
        CtOutput::new([byte; 32].into())
    }

    fn principal(
        id: i64,
        domain: Option<i64>,
        generation: Generation,
        guest: bool,
        act: bool,
    ) -> UserPrincipal {
        UserPrincipal::new(
            ActorId::new(id).unwrap(),
            guest,
            domain,
            Default::default(),
            Default::default(),
            generation,
            act.then(|| ActorId::new(5).unwrap()),
            AuditMeta::new("", ""),
        )
    }

    struct Fixture {
        user: UserPrincipal,
        classes: BTreeSet<String>,
        permissions: BTreeSet<String>,
        auth: Authorized,
        issued: Ceremony,
    }

    impl Fixture {
        fn new(id: i64) -> Self {
            Self {
                user: principal(id, Some(7), SESSION, false, false),
                classes: BTreeSet::from([SECURITY.into()]),
                permissions: BTreeSet::from(["security.write".into()]),
                auth: Authorized::from_gate(
                    AuthContext {
                        guest: false,
                        user_id: id,
                        email: String::new(),
                        mailbox_id: 8,
                        domain_scope: Some(7),
                        admin: true,
                        permissions: Vec::new(),
                        roles: Vec::new(),
                        auth_time: Some(100),
                        actor_id: None,
                        mailbox_blocked: false,
                    },
                    SessionState::default(),
                    100,
                    "test-session".into(),
                    String::new(),
                    "aal3".into(),
                    vec!["hwk".into()],
                    String::new(),
                ),
                issued: Ceremony {
                    binding: ACTION,
                    session: SessionBinding::new(7, id, "test-session", SESSION.0).unwrap(),
                    mfa_auth_at: 100,
                    factor: HardwareKey,
                    token_digest: digest(1),
                },
            }
        }

        fn authority(&self) -> Authority<'_> {
            Authority {
                user: &self.user,
                admin: (self.user.user(), SESSION),
                admin_scope: Some(7),
                roles: &[13],
                unconfined: true,
                global_any: false,
                classes: Some(&self.classes),
                permissions: &self.permissions,
            }
        }

        fn request(&self) -> Request<'_> {
            Request {
                binding: ACTION,
                step_up: Some(StepUp {
                    authorized: &self.auth,
                    issued: &self.issued,
                    presented_digest: self.issued.token_digest.clone(),
                }),
            }
        }

        fn check(
            &self,
            g: &mut AuthzElevatedMfaAgeGuard<'_>,
            l: Live,
            now: i64,
        ) -> Result<(), Denial> {
            g.check_with(l, || self.authority(), self.request(), now)
        }
    }

    #[test]
    fn provisioning_requires_a_real_action_and_exact_security_permissions() {
        for binding in [
            Binding {
                tenant_id: -1,
                ..ACTION
            },
            Binding {
                action_id: 0,
                ..ACTION
            },
            Binding {
                generation: Generation(0),
                ..ACTION
            },
        ] {
            assert!(matches!(
                AuthzElevatedMfaAgeGuard::new(binding, REQUIRED, BASE),
                Err(InvalidBinding)
            ));
        }
        for keys in [
            &[][..],
            &["users.impersonate"],
            &["users.read"],
            &["audit.read"],
            &["security.write.extra"],
            &["security.write", "security.write"],
            &["security.write"; MAX_SCOPES + 1],
        ] {
            assert!(matches!(
                AuthzElevatedMfaAgeGuard::new(ACTION, keys, BASE),
                Err(Forbidden)
            ));
        }
        for policy in [
            Policy {
                max_mfa_age_secs: 0,
                ..BASE
            },
            Policy {
                max_mfa_age_secs: MAX_MFA_AGE_SECS + 1,
                ..BASE
            },
            Policy {
                allowed_amr: 0,
                ..BASE
            },
            Policy {
                allowed_amr: 16,
                ..BASE
            },
            Policy {
                allowed_amr: Policy::PASSKEY,
                require_aal3: true,
                ..BASE
            },
        ] {
            assert!(matches!(
                AuthzElevatedMfaAgeGuard::new(ACTION, REQUIRED, policy),
                Err(InvalidPolicy)
            ));
        }
    }

    #[test]
    fn foreign_bindings_cannot_set_or_read_terminal_or_quarantine_state() {
        let mut f = Fixture::new(2);
        let mut l = live();
        l.status.compromised = true;
        l.status.quarantined = true;
        for foreign in [
            Binding {
                tenant_id: 8,
                ..ACTION
            },
            Binding {
                action_id: 10,
                ..ACTION
            },
            Binding {
                generation: SESSION,
                ..ACTION
            },
        ] {
            let mut g = guard();
            for terminal in [false, true] {
                if terminal {
                    assert_eq!(g.observe(ACTION, l.status), Err(Compromised));
                }
                let request = Request {
                    binding: foreign,
                    ..f.request()
                };
                assert_eq!(
                    g.check_with(l, || unreachable!(), request, 0),
                    Err(WrongBinding)
                );
                assert_eq!(g.observe(foreign, l.status), Err(WrongBinding));
                assert_eq!(
                    f.check(
                        &mut g,
                        Live {
                            binding: foreign,
                            ..l
                        },
                        0
                    ),
                    Err(WrongBinding)
                );
                f.issued.binding = foreign;
                assert_eq!(f.check(&mut g, l, 0), Err(WrongBinding));
                f.issued.binding = ACTION;
                assert_eq!(g.terminal, terminal.then_some(Compromised));
            }
        }
    }

    #[test]
    fn terminal_observation_is_clockless_and_only_upgrades() {
        let mut g = guard();
        let mut l = live();
        l.status.eligible = false;
        l.status.disabled = true;
        let f = Fixture::new(2);
        assert_eq!(
            g.check_with(l, || unreachable!(), f.request(), i64::MAX),
            Err(Disabled)
        );
        for (status, reason) in [
            (
                Status {
                    revoked: true,
                    ..Status::default()
                },
                Revoked,
            ),
            (
                Status {
                    compromised: true,
                    revoked: true,
                    ..Status::default()
                },
                Compromised,
            ),
            (
                Status {
                    locked: true,
                    ..Status::default()
                },
                Locked,
            ),
            (
                Status {
                    immutable: true,
                    ..Status::default()
                },
                Immutable,
            ),
            (
                Status {
                    legal_hold: true,
                    ..Status::default()
                },
                LegalHold,
            ),
        ] {
            assert_eq!(g.observe(ACTION, status), Err(reason));
            assert_eq!(g.observe(ACTION, l.status), Err(reason));
            assert_eq!(f.check(&mut g, live(), 100), Err(reason));
        }
    }

    #[test]
    fn direct_single_role_authority_precedes_quarantine_policy_time_and_proof() {
        let mut g = guard();
        let f = Fixture::new(2);
        let mut l = live();
        l.status.quarantined = true;
        l.policy.allowed_amr = 0;
        let other = ActorId::new(4).unwrap();
        let mixed = BTreeSet::from([SECURITY.into(), "audit".into()]);
        let bad_class = BTreeSet::from(["security.extra".into()]);
        let mut denied = |auth| {
            g.check_with(
                l,
                || auth,
                Request {
                    binding: ACTION,
                    step_up: None,
                },
                i64::MAX,
            )
        };
        for auth in [
            Authority {
                admin: (other, SESSION),
                ..f.authority()
            },
            Authority {
                admin: (f.user.user(), ACTION.generation),
                ..f.authority()
            },
            Authority {
                admin_scope: None,
                ..f.authority()
            },
            Authority {
                admin_scope: Some(8),
                ..f.authority()
            },
            Authority {
                roles: &[],
                ..f.authority()
            },
            Authority {
                roles: &[0],
                ..f.authority()
            },
            Authority {
                roles: &[13, 14],
                ..f.authority()
            },
            Authority {
                unconfined: false,
                ..f.authority()
            },
            Authority {
                global_any: true,
                ..f.authority()
            },
            Authority {
                classes: None,
                ..f.authority()
            },
            Authority {
                classes: Some(&mixed),
                ..f.authority()
            },
            Authority {
                classes: Some(&bad_class),
                ..f.authority()
            },
        ] {
            assert_eq!(denied(auth), Err(Forbidden));
        }
        assert_eq!(denied(f.authority()), Err(Quarantined));
        for user in [
            principal(2, None, SESSION, false, false),
            principal(2, Some(8), SESSION, false, false),
            principal(2, Some(7), Generation(0), false, false),
            principal(2, Some(7), SESSION, true, false),
            principal(2, Some(7), SESSION, false, true),
            principal(2, Some(7), SESSION, false, false).with_agent_grant_id(Some("agent".into())),
        ] {
            let auth = Authority {
                user: &user,
                admin: (user.user(), user.generation()),
                ..f.authority()
            };
            assert_eq!(g.check_with(l, || auth, f.request(), -1), Err(Forbidden));
        }
        l.status.quarantined = false;
        for key in [
            "users.impersonate",
            "audit.read",
            "security.write.extra",
            "unknown",
        ] {
            let permissions = BTreeSet::from([key.into(), "security.write".into()]);
            let auth = Authority {
                permissions: &permissions,
                ..f.authority()
            };
            assert_eq!(g.check_with(l, || auth, f.request(), -1), Err(Forbidden));
        }
        assert_eq!(
            f.authority().authorize(7, &["roles.manage"]),
            Err(Forbidden)
        );
        assert_eq!(
            f.authority()
                .authorize(7, &["security.write", "roles.manage"]),
            Err(Forbidden)
        );
        assert_eq!(f.check(&mut g, live(), 100), Ok(()));
    }

    #[test]
    fn inclusive_age_and_retention_use_original_mfa_time() {
        let mut g = guard();
        let mut f = Fixture::new(2);
        f.auth.issued_at = 160;
        assert_eq!(f.check(&mut g, live(), 160), Ok(()));
        assert_eq!(f.check(&mut g, live(), 160), Err(Replay));
        assert_eq!(f.check(&mut g, live(), 161), Err(StepUpRequired));
        assert!(g.used.is_empty());
        assert_eq!(f.check(&mut g, live(), 160), Err(InvalidTime));
        f.auth.context.auth_time = Some(161);
        f.auth.issued_at = 161;
        assert_eq!(f.check(&mut g, live(), 161), Err(InvalidTime));
        f.issued.mfa_auth_at = 161;
        f.issued.token_digest = digest(2);
        assert_eq!(f.check(&mut g, live(), 161), Ok(()));
    }

    #[test]
    fn missing_future_or_inconsistent_authentication_cannot_consume() {
        let mut g = guard();
        let mut f = Fixture::new(2);
        f.auth.context.auth_time = None;
        assert_eq!(f.check(&mut g, live(), 100), Err(StepUpRequired));
        for (at, issued) in [
            (i64::MIN, 100),
            (0, 100),
            (101, 101),
            (100, 99),
            (100, 101),
            (i64::MAX, 100),
        ] {
            f.issued.mfa_auth_at = at;
            f.auth.context.auth_time = Some(at);
            f.auth.issued_at = issued;
            assert_eq!(f.check(&mut g, live(), 100), Err(InvalidTime));
        }
        f.issued.mfa_auth_at = 100;
        f.auth.context.auth_time = Some(100);
        f.auth.issued_at = 100;
        assert_eq!(f.check(&mut g, live(), 100), Ok(()));
    }

    #[test]
    fn valid_tightening_survives_denial_and_stale_looser_snapshots() {
        let mut g = guard();
        let mut f = Fixture::new(2);
        let mut tight = live();
        tight.policy = Policy {
            allowed_amr: Policy::HWK,
            max_mfa_age_secs: 10,
            require_aal3: true,
        };
        assert_eq!(
            g.check_with(
                tight,
                || f.authority(),
                Request {
                    binding: ACTION,
                    step_up: None
                },
                100
            ),
            Err(StepUpRequired)
        );
        f.auth.acr = "aal2".into();
        assert_eq!(f.check(&mut g, live(), 100), Err(StepUpRequired));
        f.auth.acr = "aal3".into();
        f.auth.amr = vec!["webauthn".into()];
        assert_eq!(f.check(&mut g, live(), 100), Err(StepUpRequired));
        f.auth.amr = vec!["hwk".into()];
        assert_eq!(f.check(&mut g, live(), 111), Err(StepUpRequired));
        assert_eq!(f.check(&mut g, live(), 110), Err(InvalidTime));
        assert!(g.used.is_empty());
    }

    #[test]
    fn invalid_disjoint_and_extreme_observations_cannot_change_floor_clock_or_cache() {
        let mut g = guard();
        let mut f = Fixture::new(2);
        let mut l = live();
        l.policy.allowed_amr = Policy::HWK;
        assert_eq!(f.check(&mut g, l, 100), Ok(()));
        l.policy.max_mfa_age_secs = 1;
        l.policy.require_aal3 = true;
        for now in [-1, 99, i64::MAX] {
            assert_eq!(f.check(&mut g, l, now), Err(InvalidTime));
        }
        for allowed in [0, 128, Policy::WEBAUTHN] {
            l.policy.allowed_amr = allowed;
            assert_eq!(f.check(&mut g, l, 200), Err(InvalidPolicy));
        }
        l.policy = Policy {
            max_mfa_age_secs: 61,
            ..BASE
        };
        assert_eq!(f.check(&mut g, l, 200), Err(InvalidPolicy));
        assert_eq!(g.last_now, 100);
        assert_eq!(g.held_floor.allowed_amr, Policy::HWK);
        assert_eq!(f.check(&mut g, live(), 160), Err(Replay));
        f.auth.acr = "aal2".into();
        f.issued.token_digest = digest(2);
        assert_eq!(f.check(&mut g, live(), 160), Ok(()));
    }

    #[test]
    fn hardware_requirement_cannot_leave_only_a_passkey_spelling() {
        let mut g = guard();
        let f = Fixture::new(2);
        let mut l = live();
        l.policy.allowed_amr = Policy::HWK | Policy::PASSKEY;
        l.policy.require_aal3 = true;
        assert_eq!(f.check(&mut g, l, 100), Ok(()));
        // The masks overlap, but the only shared spelling requires a
        // passkey and therefore cannot satisfy the held hardware requirement.
        l.policy.allowed_amr = Policy::FIDO2 | Policy::PASSKEY;
        l.policy.require_aal3 = false;
        assert_eq!(f.check(&mut g, l, 200), Err(InvalidPolicy));
        assert_eq!(f.check(&mut g, live(), 100), Err(Replay));
    }

    #[test]
    fn amr_requires_one_allowed_key_and_a_matching_verified_ceremony() {
        let mut f = Fixture::new(2);
        let mut g = guard();
        for methods in [
            &[][..],
            &["user", "mfa"],
            &["otp"],
            &["hwk", "pwd"],
            &["hwk", "totp"],
            &["hwk", "hwk"],
            &["hwk", "fido2"],
            &["mfa", "hwk", "mfa"],
            &["user", "mfa", "hwk", "user"],
            &["passkey"],
            &["HWK"],
            &["hwk "],
        ] {
            f.auth.amr = methods.iter().map(|s| String::from(*s)).collect();
            assert_eq!(f.check(&mut g, live(), 100), Err(StepUpRequired));
        }
        for c in [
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
            f.auth.amr = vec![format!("hwk{c}")];
            assert_eq!(f.check(&mut g, live(), 100), Err(StepUpRequired));
        }
        f.auth.amr = vec!["hwk".into()];
        for factor in [Totp, Unconfirmed, Passkey] {
            f.issued.factor = factor;
            assert_eq!(f.check(&mut g, live(), 100), Err(StepUpRequired));
        }
        f.auth.acr = "aal2".into();
        for (method, bit) in [
            ("hwk", Policy::HWK),
            ("webauthn", Policy::WEBAUTHN),
            ("fido2", Policy::FIDO2),
            ("passkey", Policy::PASSKEY),
        ] {
            f.auth.amr = vec!["user".into(), method.into(), "mfa".into()];
            let mut l = live();
            l.policy.allowed_amr = bit;
            assert_eq!(f.check(&mut guard(), l, 100), Ok(()));
        }
    }

    #[test]
    fn token_and_session_must_match_the_issuer_record() {
        let mut g = guard();
        let mut f = Fixture::new(2);
        for byte in [0, 2] {
            let mut request = f.request();
            request.step_up.as_mut().unwrap().presented_digest = digest(byte);
            assert_eq!(
                g.check_with(live(), || f.authority(), request, 100),
                Err(InvalidToken)
            );
        }
        f.issued.token_digest = digest(0);
        assert_eq!(f.check(&mut g, live(), 100), Err(InvalidToken));
        f.issued.token_digest = digest(1);
        f.auth.context.user_id = 4;
        assert_eq!(f.check(&mut g, live(), 100), Err(InvalidToken));
        f.auth.context.user_id = 2;
        for (id, jti, generation) in [
            (4, "test-session", 3),
            (2, "other", 3),
            (2, "test-session", 11),
        ] {
            f.issued.session = SessionBinding::new(7, id, jti, generation).unwrap();
            assert_eq!(f.check(&mut g, live(), 100), Err(InvalidToken));
        }
        assert!(g.used.is_empty());
    }

    #[test]
    fn per_user_capacity_preserves_other_users_and_reclaims_only_after_expiry() {
        let mut g = guard();
        let mut f = Fixture::new(2);
        for byte in 1..=u8::try_from(MAX_PER_USER).unwrap() {
            f.issued.token_digest = digest(byte);
            assert_eq!(f.check(&mut g, live(), 100), Ok(()));
        }
        f.issued.token_digest = digest(200);
        assert_eq!(f.check(&mut g, live(), 160), Err(Capacity));
        let mut other = Fixture::new(4);
        other.issued.token_digest = digest(201);
        assert_eq!(other.check(&mut g, live(), 160), Ok(()));
        f.issued.token_digest = digest(1);
        assert_eq!(f.check(&mut g, live(), 160), Err(Replay));
        f.issued.token_digest = digest(202);
        f.issued.mfa_auth_at = 161;
        f.auth.context.auth_time = Some(161);
        f.auth.issued_at = 161;
        assert_eq!(f.check(&mut g, live(), 161), Ok(()));
        assert_eq!(g.used.len(), 1);
    }
}
