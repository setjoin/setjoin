//! Keep one guard per server-side session generation and serialize checks with
//! revocation. Rehydrate terminal state from the durable session authority after
//! restart. Never recreate a guard from a request or reuse a JTI across generations.
//!
//! This checks authentication strength only. The route still owns surface
//! admission, live permissions, separation of duties and resource ownership.
#![forbid(unsafe_code)]

use crate::Authorized;
use sha2::{digest::CtOutput, Digest, Sha256};

pub const MAX_AGE_SECS: i64 = 300;
const MAX_SESSION_ID_BYTES: usize = 128;
const MAX_AMR_METHODS: usize = 8;
const MAX_METHOD_BYTES: usize = 8;

/// Server-selected action floor. Policy may shorten the freshness window.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Sensitivity {
    /// AAL2 or higher with TOTP, a passkey or a hardware key.
    Sensitive,
    /// AAL2 or higher with a passkey or a hardware key.
    High,
    /// AAL3 with a hardware key.
    Critical,
}

/// The factor actually verified at auth_time, from the issuer's ceremony
/// record. Generic "otp" can also represent a backup code, and "hwk" alone
/// does not establish that a passkey is hardware bound.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum VerifiedFactor {
    /// Missing, recovery-only or otherwise unsupported ceremony evidence.
    Unconfirmed,
    Totp,
    Passkey,
    HardwareKey,
}

/// Resolve tenant, generation and factor from the issuance record for this
/// verified JTI. Never substitute the current generation or a domain claim.
pub struct StepUpEvidence<'a> {
    pub authorized: &'a Authorized,
    pub tenant_id: i64,
    pub generation: u64,
    pub factor: VerifiedFactor,
}

/// Classify from the live authority. Only an eligible human session on a
/// step-up capable surface qualifies. Agents and delegates are ineligible.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SessionStatus {
    ActiveDirectUser,
    Ineligible,
    Revoked,
    Compromised,
}

/// Internal reasons only. Return a uniform denial to the caller.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    InvalidBinding,
    WrongBinding,
    Terminal,
    Ineligible,
    InvalidMaxAge,
    InvalidTime,
    Expired,
    InsufficientAssurance,
}

/// Exact server session identity. Retain only a constant-time comparable
/// fingerprint of the access JTI. No bearer credential is needed.
#[derive(Eq, PartialEq)]
pub struct SessionBinding {
    tenant_id: i64,
    user_id: i64,
    session_id: CtOutput<Sha256>,
    generation: u64,
}

impl SessionBinding {
    pub fn new(
        tenant_id: i64,
        user_id: i64,
        session_id: &str,
        generation: u64,
    ) -> Result<Self, Denial> {
        if tenant_id <= 0
            || user_id <= 0
            || generation == 0
            || session_id.is_empty()
            || session_id.len() > MAX_SESSION_ID_BYTES
            || !session_id
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
        {
            return Err(Denial::InvalidBinding);
        }
        Ok(Self {
            tenant_id,
            user_id,
            session_id: CtOutput::new(Sha256::digest(session_id.as_bytes())),
            generation,
        })
    }
}

/// Fixed space for one binding, with no cache, eviction or reset path.
pub struct SessionStepUpGuard {
    binding: SessionBinding,
    terminal: bool,
    last_seen: i64,
}

impl SessionStepUpGuard {
    pub fn new(binding: SessionBinding) -> Self {
        Self {
            binding,
            terminal: false,
            last_seen: 0,
        }
    }

    /// Apply an authoritative session observation even when no user proof
    /// is available. A terminal observation takes effect despite returning Err.
    pub fn observe(&mut self, live: &SessionBinding, status: SessionStatus) -> Result<(), Denial> {
        if live != &self.binding {
            return Err(Denial::WrongBinding);
        }
        if matches!(status, SessionStatus::Revoked | SessionStatus::Compromised) {
            self.terminal = true;
        }
        if self.terminal {
            return Err(Denial::Terminal);
        }
        if status != SessionStatus::ActiveDirectUser {
            return Err(Denial::Ineligible);
        }
        Ok(())
    }

    /// Supply a fresh authoritative binding and status independently of the
    /// proof. Times are Unix seconds. Expiry is exclusive and never slides.
    pub fn check(
        &mut self,
        live: &SessionBinding,
        status: SessionStatus,
        proof: StepUpEvidence<'_>,
        sensitivity: Sensitivity,
        max_age_secs: i64,
        now: i64,
    ) -> Result<(), Denial> {
        self.observe(live, status)?;
        // The initial watermark is zero, so this also rejects pre-epoch time.
        if now < self.last_seen {
            return Err(Denial::InvalidTime);
        }
        proof.require_direct_user(live)?;
        if !(1..=MAX_AGE_SECS).contains(&max_age_secs) {
            return Err(Denial::InvalidMaxAge);
        }
        let auth_time = proof
            .authorized
            .context()
            .auth_time()
            .ok_or(Denial::InvalidTime)?;
        let issued_at = proof.authorized.issued_at();
        if auth_time <= 0 || auth_time > issued_at || issued_at > now {
            return Err(Denial::InvalidTime);
        }
        let expiry = auth_time
            .checked_add(max_age_secs)
            .ok_or(Denial::InvalidTime)?;
        // Remember even an expired observation so rollback cannot revive it.
        self.last_seen = now;
        if now >= expiry {
            return Err(Denial::Expired);
        }
        proof.require_assurance(sensitivity)
    }
}

impl StepUpEvidence<'_> {
    fn require_direct_user(&self, live: &SessionBinding) -> Result<(), Denial> {
        let actor = self.authorized.context();
        if actor.is_guest() || actor.actor_id().is_some() || actor.mailbox_blocked() {
            return Err(Denial::Ineligible);
        }
        let issued = SessionBinding::new(
            self.tenant_id,
            actor.user_id(),
            self.authorized.token_id(),
            self.generation,
        )?;
        if &issued != live {
            return Err(Denial::WrongBinding);
        }
        Ok(())
    }

    fn require_assurance(&self, sensitivity: Sensitivity) -> Result<(), Denial> {
        let acr = self.authorized.acr();
        let meets_floor = match sensitivity {
            Sensitivity::Sensitive => {
                matches!(acr, "aal2" | "aal3") && self.factor != VerifiedFactor::Unconfirmed
            }
            Sensitivity::High => {
                matches!(acr, "aal2" | "aal3")
                    && matches!(
                        self.factor,
                        VerifiedFactor::Passkey | VerifiedFactor::HardwareKey
                    )
            }
            Sensitivity::Critical => acr == "aal3" && self.factor == VerifiedFactor::HardwareKey,
        };
        let amr = self.authorized.amr();
        if !meets_floor || amr.len() > MAX_AMR_METHODS {
            return Err(Denial::InsufficientAssurance);
        }
        let mut confirmed = false;
        for method in amr {
            if method.len() > MAX_METHOD_BYTES {
                return Err(Denial::InsufficientAssurance);
            }
            confirmed |= match method.as_str() {
                "otp" | "totp" => self.factor == VerifiedFactor::Totp,
                "passkey" | "webauthn" => self.factor == VerifiedFactor::Passkey,
                "hwk" => matches!(
                    self.factor,
                    VerifiedFactor::Passkey | VerifiedFactor::HardwareKey
                ),
                "pwd" | "mfa" | "user" | "swk" => false,
                _ => return Err(Denial::InsufficientAssurance),
            };
        }
        confirmed.then_some(()).ok_or(Denial::InsufficientAssurance)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{gates::SessionState, AuthContext};
    use Sensitivity::{Critical, High, Sensitive};
    use SessionStatus::{ActiveDirectUser, Compromised, Ineligible, Revoked};
    use VerifiedFactor::{HardwareKey, Passkey, Totp, Unconfirmed};

    fn binding() -> SessionBinding {
        SessionBinding::new(1, 2, "session-A", 3).unwrap()
    }

    fn guard() -> SessionStepUpGuard {
        SessionStepUpGuard::new(binding())
    }

    fn authorized() -> Authorized {
        Authorized::from_gate(
            AuthContext {
                guest: false,
                user_id: 2,
                email: String::new(),
                mailbox_id: 4,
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
            "session-A".into(),
            String::new(),
            "aal2".into(),
            vec!["pwd".into(), "mfa".into(), "otp".into()],
            String::new(),
        )
    }

    fn proof(authorized: &Authorized) -> StepUpEvidence<'_> {
        StepUpEvidence {
            authorized,
            tenant_id: 1,
            generation: 3,
            factor: Totp,
        }
    }

    #[test]
    fn success_never_carries_over_to_a_stronger_action_or_survives_revocation() {
        let mut guard = guard();
        let auth = authorized();
        let live = binding();
        assert_eq!(
            guard.check(&live, ActiveDirectUser, proof(&auth), Sensitive, 60, 120),
            Ok(())
        );
        assert_eq!(
            guard.check(&live, ActiveDirectUser, proof(&auth), High, 60, 120),
            Err(Denial::InsufficientAssurance)
        );
        assert_eq!(
            guard.check(&live, ActiveDirectUser, proof(&auth), Sensitive, 60, 119),
            Err(Denial::InvalidTime)
        );
        assert_eq!(
            guard.check(&live, Revoked, proof(&auth), Sensitive, 60, 119),
            Err(Denial::Terminal)
        );
        assert_eq!(
            guard.check(&live, ActiveDirectUser, proof(&auth), Sensitive, 60, 121),
            Err(Denial::Terminal)
        );
    }

    #[test]
    fn terminal_observations_precede_every_other_check_and_cannot_be_cleared() {
        let mut invalid = authorized();
        invalid.context.guest = true;
        invalid.context.auth_time = None;
        for status in [Revoked, Compromised] {
            for (age, now) in [(1, -1), (0, 100), (i64::MAX, i64::MAX), (1, 500)] {
                let mut guard = guard();
                assert_eq!(
                    guard.check(&binding(), status, proof(&invalid), Critical, age, now),
                    Err(Denial::Terminal)
                );
                for retry in [-1, 100] {
                    assert_eq!(
                        guard.check(
                            &binding(),
                            ActiveDirectUser,
                            proof(&authorized()),
                            Sensitive,
                            1,
                            retry
                        ),
                        Err(Denial::Terminal)
                    );
                }
            }
        }
    }

    #[test]
    fn unrelated_observations_neither_authorize_nor_poison_the_session() {
        let mut guard = guard();
        for other in [
            SessionBinding::new(9, 2, "session-A", 3),
            SessionBinding::new(1, 9, "session-A", 3),
            SessionBinding::new(1, 2, "session-a", 3),
            SessionBinding::new(1, 2, "session-A", 4),
        ] {
            let other = other.unwrap();
            for status in [ActiveDirectUser, Revoked, Compromised] {
                assert_eq!(guard.observe(&other, status), Err(Denial::WrongBinding));
            }
        }
        assert_eq!(
            guard.check(
                &binding(),
                ActiveDirectUser,
                proof(&authorized()),
                Sensitive,
                1,
                100
            ),
            Ok(())
        );
    }

    #[test]
    fn proof_must_match_all_four_issuance_fields() {
        let auth = authorized();
        let mut other_user = authorized();
        other_user.context.user_id = 9;
        let mut other_session = authorized();
        other_session.token_id = "session-B".into();
        for evidence in [
            StepUpEvidence {
                tenant_id: 9,
                ..proof(&auth)
            },
            StepUpEvidence {
                generation: 2,
                ..proof(&auth)
            },
            StepUpEvidence {
                generation: 4,
                ..proof(&auth)
            },
            proof(&other_user),
            proof(&other_session),
        ] {
            assert_eq!(
                guard().check(&binding(), ActiveDirectUser, evidence, Sensitive, 1, 100),
                Err(Denial::WrongBinding)
            );
        }
    }

    #[test]
    fn invalid_identifiers_and_non_direct_actors_fail_closed() {
        for invalid in [
            SessionBinding::new(0, 2, "a", 1),
            SessionBinding::new(1, -1, "a", 1),
            SessionBinding::new(1, 2, "a", 0),
            SessionBinding::new(1, 2, "", 1),
            SessionBinding::new(1, 2, "a\n", 1),
            SessionBinding::new(1, 2, &"a".repeat(MAX_SESSION_ID_BYTES + 1), 1),
        ] {
            assert!(matches!(invalid, Err(Denial::InvalidBinding)));
        }
        let mut guest = authorized();
        guest.context.guest = true;
        let mut impersonated = authorized();
        impersonated.context.actor_id = Some(2);
        let mut blocked = authorized();
        blocked.context.mailbox_blocked = true;
        for auth in [guest, impersonated, blocked] {
            assert_eq!(
                guard().check(
                    &binding(),
                    ActiveDirectUser,
                    proof(&auth),
                    Sensitive,
                    1,
                    100
                ),
                Err(Denial::Ineligible)
            );
        }
        assert_eq!(
            guard().observe(&binding(), Ineligible),
            Err(Denial::Ineligible)
        );
    }

    #[test]
    fn action_requires_both_signed_claims_and_the_confirmed_factor() {
        let mut auth = authorized();
        for (action, factor, acr, method, allowed) in [
            (Sensitive, Totp, "aal2", "otp", true),
            (Sensitive, Totp, "aal2", "totp", true),
            (Sensitive, Unconfirmed, "aal2", "otp", false),
            (Sensitive, Totp, "aal1", "otp", false),
            (Sensitive, Totp, "", "otp", false),
            (Sensitive, Totp, "aal4", "otp", false),
            (Sensitive, Totp, "aal3", "mfa", false),
            (Sensitive, Totp, "aal2", "pwd", false),
            (Sensitive, Totp, "aal2", "OTP", false),
            (High, Totp, "aal3", "totp", false),
            (High, Passkey, "aal2", "passkey", true),
            (High, Passkey, "aal2", "hwk", true),
            (High, Passkey, "aal2", "otp", false),
            (High, HardwareKey, "aal2", "hwk", true),
            (Critical, Passkey, "aal3", "hwk", false),
            (Critical, HardwareKey, "aal2", "hwk", false),
            (Critical, HardwareKey, "aal3", "webauthn", false),
            (Critical, HardwareKey, "aal3", "hwk", true),
        ] {
            auth.acr = acr.into();
            auth.amr = vec![method.into()];
            let evidence = StepUpEvidence {
                factor,
                ..proof(&auth)
            };
            let expected = if allowed {
                Ok(())
            } else {
                Err(Denial::InsufficientAssurance)
            };
            assert_eq!(
                guard().check(&binding(), ActiveDirectUser, evidence, action, 1, 100),
                expected
            );
        }
    }

    #[test]
    fn malformed_or_unbounded_methods_cannot_hide_behind_a_valid_factor() {
        let mut auth = authorized();
        for methods in [
            vec![],
            vec!["otp".into(), "unknown".into()],
            vec!["otp".into(), "a".repeat(1000)],
            vec!["otp".into(); MAX_AMR_METHODS + 1],
        ] {
            auth.amr = methods;
            assert_eq!(
                guard().check(
                    &binding(),
                    ActiveDirectUser,
                    proof(&auth),
                    Sensitive,
                    1,
                    100
                ),
                Err(Denial::InsufficientAssurance)
            );
        }
    }

    #[test]
    fn expiry_is_exclusive_and_a_refresh_or_clock_rollback_cannot_extend_it() {
        let mut auth = authorized();
        auth.issued_at = 399;
        let mut guard = guard();
        let mut check = |age, now| {
            guard.check(
                &binding(),
                ActiveDirectUser,
                proof(&auth),
                Sensitive,
                age,
                now,
            )
        };
        for invalid in [i64::MIN, -1, 0, MAX_AGE_SECS + 1, i64::MAX] {
            assert_eq!(check(invalid, 500), Err(Denial::InvalidMaxAge));
        }
        assert_eq!(check(MAX_AGE_SECS, 399), Ok(()));
        assert_eq!(check(MAX_AGE_SECS, 400), Err(Denial::Expired));
        assert_eq!(check(MAX_AGE_SECS, 399), Err(Denial::InvalidTime));
    }

    #[test]
    fn invalid_clocks_and_overflow_never_advance_the_watermark() {
        let mut guard = guard();
        for (auth_time, issued_at, now) in [
            (None, 100, 100),
            (Some(-1), 100, 100),
            (Some(0), 100, 100),
            (Some(100), 100, -1),
            (Some(101), 101, 100),
            (Some(101), 100, 101),
            (Some(100), 101, 100),
            (Some(i64::MAX), i64::MAX, i64::MAX),
        ] {
            let mut auth = authorized();
            auth.context.auth_time = auth_time;
            auth.issued_at = issued_at;
            assert_eq!(
                guard.check(
                    &binding(),
                    ActiveDirectUser,
                    proof(&auth),
                    Sensitive,
                    1,
                    now
                ),
                Err(Denial::InvalidTime)
            );
        }
        assert_eq!(
            guard.check(
                &binding(),
                ActiveDirectUser,
                proof(&authorized()),
                Sensitive,
                1,
                100
            ),
            Ok(())
        );
        assert_eq!(
            guard.check(
                &binding(),
                ActiveDirectUser,
                proof(&authorized()),
                Sensitive,
                1,
                101
            ),
            Err(Denial::Expired)
        );
    }
}
