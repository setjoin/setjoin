//! Keep one [UserFloor] per tenant and user across all sessions and generations,
//! and one guard per issued access JTI and generation. Serialize checks with
//! lifecycle events. Restore this state from the authority after state loss or
//! invalidate outstanding sessions. Never initialize either from request data.
//! Route permissions, separation of duties and target access remain separate.
#![forbid(unsafe_code)]

use crate::principals::UserPrincipal;
pub use crate::session_step_up_guard::{SessionStatus, MAX_AGE_SECS};
use crate::Authorized;
use setjoin_contracts::ids::{ActorId, Generation};
use sha2::{digest::CtOutput, Digest, Sha256};

const MAX_SESSION_ID_BYTES: usize = 128;
const MAX_AMR_METHODS: usize = 8;
const MAX_METHOD_BYTES: usize = 8;

/// Internal classifications only. Return a uniform denial on the wire.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    InvalidBinding,
    WrongBinding,
    Ineligible,
    InvalidPolicy,
    InvalidTime,
    InvalidAmr,
    InsufficientAssurance,
    Expired,
    Revoked,
    Compromised,
    Capacity,
}

#[derive(Clone, Copy, Eq, PartialEq)]
struct Subject {
    tenant_id: i64,
    user_id: ActorId,
}

/// The issuer must never reuse a session ID across generations.
#[derive(Eq, PartialEq)]
pub struct Binding {
    subject: Subject,
    session_id: CtOutput<Sha256>,
    generation: Generation,
}

fn fingerprint(id: &str) -> Result<CtOutput<Sha256>, Denial> {
    if id.is_empty()
        || id.len() > MAX_SESSION_ID_BYTES
        || !id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
    {
        return Err(Denial::InvalidBinding);
    }
    let digest = CtOutput::<Sha256>::new(Sha256::digest(id.as_bytes()));
    if digest == CtOutput::new([0; 32].into()) {
        return Err(Denial::InvalidBinding);
    }
    Ok(digest)
}

impl Binding {
    pub fn new(
        tenant_id: i64,
        user_id: ActorId,
        session_id: &str,
        generation: Generation,
    ) -> Result<Self, Denial> {
        if tenant_id <= 0 || generation == Generation(0) {
            return Err(Denial::InvalidBinding);
        }
        Ok(Self {
            subject: Subject { tenant_id, user_id },
            session_id: fingerprint(session_id)?,
            generation,
        })
    }
}

/// Ordered from weakest to strongest.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub enum Assurance {
    Password,
    Otp,
    Mfa,
    PhishingResistant,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Policy {
    pub floor: Assurance,
    /// Unix seconds since signed auth_time, with an exclusive deadline.
    pub max_age_secs: i64,
}

/// Fixed space per subject. A new session inherits both the strictest valid
/// policy and the strongest assurance previously accepted for this user.
pub struct UserFloor {
    subject: Subject,
    approved: Policy,
    held_floor: Policy,
    last_now: i64,
}

impl UserFloor {
    pub fn new(binding: &Binding, approved: Policy) -> Result<Self, Denial> {
        if !(1..=MAX_AGE_SECS).contains(&approved.max_age_secs) {
            return Err(Denial::InvalidPolicy);
        }
        Ok(Self {
            subject: binding.subject,
            approved,
            held_floor: approved,
            last_now: 0,
        })
    }
}

/// The session authority supplies status and policy independently of proof.
pub struct Live<'a> {
    pub binding: &'a Binding,
    pub status: SessionStatus,
    pub policy: Policy,
}

/// Actual ceremony verified by the issuer for this JTI at auth_time. A backup
/// code cannot establish Totp. Only verified WebAuthn qualifies as a key.
#[derive(Clone, Copy)]
pub enum VerifiedMethod {
    Password,
    Totp,
    Passkey,
    HardwareKey,
}

/// Mint both principals from one admission. Resolve issued and method from
/// the issuer record, never from the live generation or AMR strings alone.
pub struct Proof<'a> {
    pub user: &'a UserPrincipal,
    pub authorized: &'a Authorized,
    pub issued: &'a Binding,
    pub method: VerifiedMethod,
}

impl Proof<'_> {
    fn require_direct_user(&self, binding: &Binding) -> Result<(), Denial> {
        let Subject { tenant_id, user_id } = binding.subject;
        let user = self.user;
        let context = self.authorized.context();
        if user.domain_id() != Some(tenant_id)
            || user.user() != user_id
            || user.generation() != binding.generation
            || user.is_guest()
            || user.impersonator().is_some()
            || user.agent_grant_id().is_some()
            || context.user_id() != user_id.get()
            || context
                .signed_domain_scope()
                .is_some_and(|id| id != tenant_id)
            || context.is_guest()
            || context.actor_id().is_some()
            || context.mailbox_blocked()
        {
            return Err(Denial::Ineligible);
        }
        if self.issued != binding || fingerprint(self.authorized.token_id())? != binding.session_id
        {
            return Err(Denial::WrongBinding);
        }
        Ok(())
    }

    fn auth_time(&self, now: i64) -> Result<i64, Denial> {
        let time = self
            .authorized
            .context()
            .auth_time()
            .ok_or(Denial::InvalidTime)?;
        if time <= 0
            || time > self.authorized.issued_at()
            || self.authorized.issued_at() > now
            || self.user.audit_meta().auth_time.is_some_and(|t| t != time)
        {
            return Err(Denial::InvalidTime);
        }
        Ok(time)
    }

    fn assurance(&self) -> Result<Assurance, Denial> {
        use VerifiedMethod::{HardwareKey, Passkey, Password, Totp};

        let methods = self.authorized.amr();
        if !(1..=MAX_AMR_METHODS).contains(&methods.len()) {
            return Err(Denial::InvalidAmr);
        }
        // Exact ASCII vocabulary excludes whitespace, controls and invisible
        // characters. Canonicalize aliases before checking for duplicates.
        let mut seen = Vec::new();
        seen.try_reserve(methods.len())
            .map_err(|_| Denial::Capacity)?;
        for value in methods {
            if value.len() > MAX_METHOD_BYTES {
                return Err(Denial::InvalidAmr);
            }
            let method = match value.as_str() {
                "pwd" | "user" | "mfa" => value.as_str(),
                "otp" | "totp" => "otp",
                "passkey" if matches!(self.method, Passkey) => "key",
                "hwk" | "webauthn" | "fido2" => "key",
                _ => return Err(Denial::InvalidAmr),
            };
            if seen.contains(&method) {
                return Err(Denial::InvalidAmr);
            }
            seen.push(method);
        }

        // Neither an ACR nor the generic mfa marker proves a second factor.
        let pwd = seen.contains(&"pwd");
        let otp = seen.contains(&"otp");
        let key = seen.contains(&"key");
        let multi = seen.contains(&"mfa");
        match (self.authorized.acr(), self.method) {
            ("aal1", Password) if pwd && !otp && !key && !multi => Ok(Assurance::Password),
            ("aal1" | "aal2", Totp) if otp && !pwd && !key && !multi => Ok(Assurance::Otp),
            ("aal2", Totp) if pwd && otp && !key => Ok(Assurance::Mfa),
            ("aal2", Passkey | HardwareKey) | ("aal3", HardwareKey) if key && !pwd && !otp => {
                Ok(Assurance::PhishingResistant)
            }
            _ => Err(Denial::InsufficientAssurance),
        }
    }
}

pub struct AuthzStepUpAcrFloorGuard {
    binding: Binding,
    terminal: Option<Denial>,
}

impl AuthzStepUpAcrFloorGuard {
    pub fn new(binding: Binding) -> Self {
        Self {
            binding,
            terminal: None,
        }
    }

    /// Deliver matching events even without a proof, clock or policy. Report
    /// simultaneous revocation and compromise as Compromised.
    pub fn observe(&mut self, binding: &Binding, status: SessionStatus) -> Result<(), Denial> {
        if binding != &self.binding {
            return Err(Denial::WrongBinding);
        }
        if status == SessionStatus::Compromised {
            self.terminal = Some(Denial::Compromised);
        } else if status == SessionStatus::Revoked && self.terminal.is_none() {
            self.terminal = Some(Denial::Revoked);
        }
        if let Some(reason) = self.terminal {
            return Err(reason);
        }
        if status != SessionStatus::ActiveDirectUser {
            return Err(Denial::Ineligible);
        }
        Ok(())
    }

    /// Use trusted Unix seconds and the same user floor for every session.
    /// A valid tightening survives stale or insufficient authentication.
    pub fn check(
        &mut self,
        live: Live<'_>,
        proof: Proof<'_>,
        user: &mut UserFloor,
        now: i64,
    ) -> Result<(), Denial> {
        self.observe(live.binding, live.status)?;
        if user.subject != self.binding.subject {
            return Err(Denial::WrongBinding);
        }
        proof.require_direct_user(&self.binding)?;
        if live.policy.floor < user.approved.floor
            || !(1..=user.approved.max_age_secs).contains(&live.policy.max_age_secs)
        {
            return Err(Denial::InvalidPolicy);
        }
        if now < 0 || now < user.last_now || now.checked_add(MAX_AGE_SECS).is_none() {
            return Err(Denial::InvalidTime);
        }
        let auth_time = proof.auth_time(now)?;
        let held = Policy {
            floor: user.held_floor.floor.max(live.policy.floor),
            max_age_secs: user.held_floor.max_age_secs.min(live.policy.max_age_secs),
        };
        let expires = auth_time
            .checked_add(held.max_age_secs)
            .ok_or(Denial::InvalidTime)?;
        user.held_floor = held;
        user.last_now = now;
        if now >= expires {
            return Err(Denial::Expired);
        }
        let assurance = proof.assurance()?;
        if assurance < held.floor {
            return Err(Denial::InsufficientAssurance);
        }
        user.held_floor.floor = assurance;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{gates::SessionState, principals::AuditMeta, AuthContext};
    use Assurance::{Mfa, Otp, Password, PhishingResistant};
    use Denial::*;
    use SessionStatus::ActiveDirectUser;
    use VerifiedMethod::{HardwareKey, Passkey, Totp};

    const GEN: Generation = Generation(3);
    const BASE: Policy = Policy {
        floor: Password,
        max_age_secs: MAX_AGE_SECS,
    };

    fn actor(id: i64) -> ActorId {
        ActorId::new(id).unwrap()
    }

    fn binding(id: &str, generation: Generation) -> Binding {
        Binding::new(7, actor(2), id, generation).unwrap()
    }

    fn principal(
        domain: Option<i64>,
        generation: Generation,
        guest: bool,
        impersonator: Option<ActorId>,
        time: Option<i64>,
    ) -> UserPrincipal {
        let mut meta = AuditMeta::new("", "");
        meta.auth_time = time;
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

    struct Session {
        binding: Binding,
        guard: AuthzStepUpAcrFloorGuard,
        user: UserPrincipal,
        auth: Authorized,
        method: VerifiedMethod,
    }

    impl Session {
        fn new(id: &str, generation: Generation) -> Self {
            let auth = Authorized::from_gate(
                AuthContext {
                    guest: false,
                    user_id: 2,
                    email: String::new(),
                    mailbox_id: 5,
                    domain_scope: None,
                    admin: false,
                    permissions: Vec::new(),
                    roles: Vec::new(),
                    auth_time: Some(100),
                    actor_id: None,
                    mailbox_blocked: false,
                },
                SessionState::default(),
                100,
                id.into(),
                String::new(),
                "aal2".into(),
                vec!["pwd".into(), "otp".into(), "mfa".into()],
                String::new(),
            );
            Self {
                binding: binding(id, generation),
                guard: AuthzStepUpAcrFloorGuard::new(binding(id, generation)),
                user: principal(Some(7), generation, false, None, Some(100)),
                auth,
                method: Totp,
            }
        }

        fn claims(&mut self, acr: &str, methods: &[&str], method: VerifiedMethod) {
            self.auth.acr = acr.into();
            self.auth.amr = methods.iter().map(|s| String::from(*s)).collect();
            self.method = method;
        }

        fn check(&mut self, floor: &mut UserFloor, policy: Policy, now: i64) -> Result<(), Denial> {
            self.guard.check(
                Live {
                    binding: &self.binding,
                    status: ActiveDirectUser,
                    policy,
                },
                Proof {
                    user: &self.user,
                    authorized: &self.auth,
                    issued: &self.binding,
                    method: self.method,
                },
                floor,
                now,
            )
        }
    }

    fn session() -> Session {
        Session::new("session-A", GEN)
    }

    fn floor() -> UserFloor {
        UserFloor::new(&binding("session-A", GEN), BASE).unwrap()
    }

    #[test]
    fn only_positive_ids_and_bounded_canonical_sessions() {
        for (tenant, id, generation) in [
            (0, "a", GEN),
            (-1, "a", GEN),
            (7, "", GEN),
            (7, "a", Generation(0)),
            (7, "a\n", GEN),
            (7, "a\u{3164}", GEN),
            (7, &"a".repeat(MAX_SESSION_ID_BYTES + 1), GEN),
        ] {
            assert!(matches!(
                Binding::new(tenant, actor(2), id, generation),
                Err(InvalidBinding)
            ));
        }
        assert!(Binding::new(7, actor(2), &"a".repeat(MAX_SESSION_ID_BYTES), GEN).is_ok());
    }

    #[test]
    fn foreign_bindings_cannot_set_or_read_a_fence_or_supply_issuance() {
        let mut s = session();
        let mut user = floor();
        let others = [
            Binding::new(8, actor(2), "session-A", GEN).unwrap(),
            Binding::new(7, actor(3), "session-A", GEN).unwrap(),
            binding("session-a", GEN),
            binding("session-A", Generation(4)),
        ];
        for other in &others {
            assert_eq!(
                s.guard.observe(other, SessionStatus::Compromised),
                Err(WrongBinding)
            );
            let proof = Proof {
                user: &s.user,
                authorized: &s.auth,
                issued: other,
                method: s.method,
            };
            let live = Live {
                binding: &s.binding,
                status: ActiveDirectUser,
                policy: BASE,
            };
            assert_eq!(
                s.guard.check(live, proof, &mut user, 120),
                Err(WrongBinding)
            );
        }
        for other in others.iter().take(2) {
            let mut foreign = UserFloor::new(other, BASE).unwrap();
            assert_eq!(s.check(&mut foreign, BASE, 120), Err(WrongBinding));
            assert_eq!(foreign.last_now, 0);
        }
        s.auth.token_id = "session-B".into();
        assert_eq!(s.check(&mut user, BASE, 120), Err(WrongBinding));
        s.auth.token_id = "session-A".into();
        assert_eq!(s.check(&mut user, BASE, 100), Ok(()));
        assert_eq!(
            s.guard.observe(&s.binding, SessionStatus::Revoked),
            Err(Revoked)
        );
        for other in &others {
            assert_eq!(s.guard.observe(other, ActiveDirectUser), Err(WrongBinding));
        }
    }

    #[test]
    fn matching_terminal_evidence_always_wins_and_compromise_upgrades_revocation() {
        for (status, reason) in [
            (SessionStatus::Revoked, Revoked),
            (SessionStatus::Compromised, Compromised),
        ] {
            let mut s = session();
            let mut user = floor();
            assert_eq!(
                s.guard.observe(&s.binding, SessionStatus::Ineligible),
                Err(Ineligible)
            );
            assert_eq!(s.check(&mut user, BASE, 100), Ok(()));
            let invalid = principal(None, Generation(0), true, None, None);
            let proof = Proof {
                user: &invalid,
                authorized: &s.auth,
                issued: &s.binding,
                method: s.method,
            };
            let live = Live {
                binding: &s.binding,
                status,
                policy: Policy {
                    floor: PhishingResistant,
                    max_age_secs: 0,
                },
            };
            assert_eq!(s.guard.check(live, proof, &mut user, i64::MAX), Err(reason));
            assert_eq!(
                s.guard.observe(&s.binding, SessionStatus::Ineligible),
                Err(reason)
            );
            assert_eq!(s.check(&mut user, BASE, -1), Err(reason));
            assert_eq!(
                s.guard.observe(&s.binding, SessionStatus::Compromised),
                Err(Compromised)
            );
            assert_eq!(
                s.guard.observe(&s.binding, SessionStatus::Revoked),
                Err(Compromised)
            );
            assert_eq!(s.check(&mut user, BASE, 101), Err(Compromised));
            assert_eq!(
                Session::new("session-B", GEN).check(&mut user, BASE, 101),
                Ok(())
            );
        }
    }

    #[test]
    fn both_principals_must_be_direct_and_bound_to_the_sealed_domain() {
        let mut user = floor();
        let strict = Policy {
            floor: PhishingResistant,
            max_age_secs: 1,
        };
        for invalid in [
            principal(None, GEN, false, None, None),
            principal(Some(8), GEN, false, None, None),
            principal(Some(7), Generation(0), false, None, None),
            principal(Some(7), Generation(4), false, None, None),
            principal(Some(7), GEN, true, None, None),
            principal(Some(7), GEN, false, Some(actor(3)), None),
            session().user.with_agent_grant_id(Some(String::new())),
        ] {
            let mut s = session();
            s.auth.context.domain_scope = Some(7);
            s.user = invalid;
            assert_eq!(s.check(&mut user, strict, 120), Err(Ineligible));
        }
        for change in [
            |c: &mut AuthContext| c.guest = true,
            |c: &mut AuthContext| c.actor_id = Some(3),
            |c: &mut AuthContext| c.user_id = 3,
            |c: &mut AuthContext| c.domain_scope = Some(8),
            |c: &mut AuthContext| c.mailbox_blocked = true,
        ] {
            let mut s = session();
            change(&mut s.auth.context);
            assert_eq!(s.check(&mut user, strict, 120), Err(Ineligible));
        }
        assert_eq!(session().check(&mut user, BASE, 100), Ok(()));
    }

    #[test]
    fn every_assurance_tier_satisfies_exactly_its_own_and_lower_floors() {
        let tiers = [Password, Otp, Mfa, PhishingResistant];
        for (rank, (acr, methods, method)) in [
            ("aal1", &["pwd"][..], VerifiedMethod::Password),
            ("aal1", &["otp"], Totp),
            ("aal2", &["totp", "mfa", "pwd"], Totp),
            ("aal2", &["hwk", "user"], Passkey),
        ]
        .into_iter()
        .enumerate()
        {
            for (required, level) in tiers.into_iter().enumerate() {
                let mut s = session();
                s.claims(acr, methods, method);
                let policy = Policy {
                    floor: level,
                    ..BASE
                };
                let expected = if rank >= required {
                    Ok(())
                } else {
                    Err(InsufficientAssurance)
                };
                assert_eq!(s.check(&mut floor(), policy, 100), expected);
            }
        }
        let mut s = session();
        s.claims("aal3", &["fido2"], HardwareKey);
        assert_eq!(
            s.check(
                &mut floor(),
                Policy {
                    floor: PhishingResistant,
                    ..BASE
                },
                100
            ),
            Ok(())
        );
    }

    #[test]
    fn an_acr_or_marker_alone_never_upgrades_a_weak_or_contradictory_method() {
        for (acr, amr, method) in [
            ("", &["pwd"][..], VerifiedMethod::Password),
            ("aal4", &["hwk"], HardwareKey),
            ("aal1", &["hwk"], Passkey),
            ("aal3", &["passkey"], Passkey),
            ("aal3", &["otp", "pwd"], Totp),
            ("aal2", &["pwd", "mfa"], VerifiedMethod::Password),
            ("aal2", &["mfa", "user"], Totp),
            ("aal2", &["hwk"], Totp),
            ("aal2", &["otp", "hwk"], HardwareKey),
            ("aal2", &["pwd", "webauthn"], Passkey),
        ] {
            let mut s = session();
            s.claims(acr, amr, method);
            assert_eq!(s.check(&mut floor(), BASE, 100), Err(InsufficientAssurance));
        }
        let mut s = session();
        s.claims("aal2", &["otp"], Totp);
        assert_eq!(
            s.check(&mut floor(), Policy { floor: Mfa, ..BASE }, 100),
            Err(InsufficientAssurance)
        );
    }

    #[test]
    fn reject_entire_amr_on_duplicates_aliases_empty_unknown_or_invisible_values() {
        let mut s = session();
        for bad in [
            "",
            "otp",
            "totp",
            "pwd",
            "mfa",
            "OTP",
            "sms",
            "otp ",
            "otp\t",
            "otp\n",
            "\u{c}",
            "\u{85}",
            "\u{a0}",
            "\u{34f}",
            "\u{115f}",
            "\u{1160}",
            "\u{3164}",
            "\u{ffa0}",
            "\u{200b}",
            "\u{202e}",
            "\u{fe00}",
            "\u{fe0f}",
            "\u{e0100}",
            "\u{e01ef}",
            &"a".repeat(MAX_METHOD_BYTES + 1),
        ] {
            s.claims("aal2", &["pwd", "otp", "mfa", bad], Totp);
            assert_eq!(s.check(&mut floor(), BASE, 100), Err(InvalidAmr));
        }
        for methods in [&[][..], &["hwk", "fido2"], &["hwk"; MAX_AMR_METHODS + 1]] {
            s.claims("aal2", methods, HardwareKey);
            assert_eq!(s.check(&mut floor(), BASE, 100), Err(InvalidAmr));
        }
    }

    #[test]
    fn changing_session_or_generation_cannot_lower_accepted_assurance() {
        let mut user = floor();
        assert_eq!(session().check(&mut user, BASE, 100), Ok(()));
        for generation in [GEN, Generation(4)] {
            let mut other = Session::new("session-B", generation);
            other.claims("aal1", &["pwd"], VerifiedMethod::Password);
            assert_eq!(
                other.check(&mut user, BASE, 100),
                Err(InsufficientAssurance)
            );
        }
        let mut key = Session::new("session-C", Generation(5));
        key.claims("aal2", &["webauthn"], Passkey);
        assert_eq!(key.check(&mut user, BASE, 101), Ok(()));
        assert_eq!(
            session().check(&mut user, BASE, 102),
            Err(InsufficientAssurance)
        );
    }

    #[test]
    fn valid_tightening_survives_denial_and_age_never_slides_with_issue_time() {
        let mut user = floor();
        let strict = Policy {
            floor: PhishingResistant,
            max_age_secs: 10,
        };
        assert_eq!(
            session().check(&mut user, strict, 100),
            Err(InsufficientAssurance)
        );
        let mut s = Session::new("session-B", Generation(4));
        s.auth.issued_at = 109;
        assert_eq!(s.check(&mut user, BASE, 109), Err(InsufficientAssurance));
        s.claims("aal2", &["passkey"], Passkey);
        assert_eq!(s.check(&mut user, BASE, 109), Ok(()));
        assert_eq!(s.check(&mut user, BASE, 110), Err(Expired));
        assert_eq!(s.check(&mut user, BASE, 109), Err(InvalidTime));
        assert_eq!(user.held_floor, strict);
        assert_eq!(user.last_now, 110);
    }

    #[test]
    fn invalid_or_unapproved_policy_and_bad_clocks_never_advance_either_limit() {
        let mut s = session();
        for age in [i64::MIN, -1, 0, MAX_AGE_SECS + 1, i64::MAX] {
            assert!(matches!(
                UserFloor::new(
                    &s.binding,
                    Policy {
                        max_age_secs: age,
                        ..BASE
                    }
                ),
                Err(InvalidPolicy)
            ));
        }
        let approved = Policy {
            floor: Otp,
            max_age_secs: 60,
        };
        let mut user = UserFloor::new(&s.binding, approved).unwrap();
        assert_eq!(s.check(&mut user, approved, 100), Ok(()));
        let held = user.held_floor;
        for age in [-1, 0, 61, MAX_AGE_SECS + 1, i64::MAX] {
            let invalid = Policy {
                floor: PhishingResistant,
                max_age_secs: age,
            };
            assert_eq!(s.check(&mut user, invalid, 500), Err(InvalidPolicy));
        }
        assert_eq!(
            s.check(
                &mut user,
                Policy {
                    floor: Password,
                    max_age_secs: 1
                },
                500
            ),
            Err(InvalidPolicy)
        );
        for now in [i64::MIN, -1, 99, i64::MAX - 1, i64::MAX] {
            let strict = Policy {
                floor: PhishingResistant,
                max_age_secs: 1,
            };
            assert_eq!(s.check(&mut user, strict, now), Err(InvalidTime));
        }
        assert_eq!((user.held_floor, user.last_now), (held, 100));
        assert_eq!(s.check(&mut user, approved, 101), Ok(()));
    }

    #[test]
    fn signed_auth_time_is_mandatory_and_audit_time_can_only_corroborate_it() {
        let mut user = floor();
        for (signed, audit, issued) in [
            (None, Some(100), 100),
            (Some(100), Some(99), 100),
            (Some(0), None, 100),
            (Some(-1), None, 100),
            (Some(101), None, 100),
            (Some(100), None, 121),
        ] {
            let mut s = session();
            s.user = principal(Some(7), GEN, false, None, audit);
            s.auth.context.auth_time = signed;
            s.auth.issued_at = issued;
            assert_eq!(s.check(&mut user, BASE, 120), Err(InvalidTime));
        }
        let mut s = session();
        s.user = principal(Some(7), GEN, false, None, None);
        assert_eq!(s.check(&mut user, BASE, 100), Ok(()));
    }
}
