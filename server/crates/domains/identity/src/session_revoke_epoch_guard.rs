//! Serialize all sessions of one (tenant, user, generation) through one guard
//! with revocation and use. Restore the epoch and terminal state from durable
//! authority before serving requests. Never seed a guard from a presented JWT.
//! The durable authority owns revocation writes and cross-process ordering.
#![forbid(unsafe_code)]

use setjoin_authz::{
    policy_gate::{AuthKind, GateAdmission},
    principals::UserPrincipal,
};
use setjoin_contracts::ids::{ActorId, Generation};
use sha2::{digest::CtOutput, Digest, Sha256};

/// Same ceiling as the auth server's JWT_EXPIRY (720 hours).
pub const MAX_TTL_SECS: i64 = 2_592_000;
const MAX_SESSION_ID_BYTES: usize = 128;

/// Internal reasons only. Return a uniform refusal at the transport boundary.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    InvalidBinding,
    WrongBinding,
    AccountDisabled,
    Compromised,
    Revoked,
    Ineligible,
    InvalidSession,
    InvalidPolicy,
    InvalidTime,
    Expired,
    InvalidEpoch,
    EpochRollback,
    StaleSession,
}

#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Binding {
    tenant_id: i64,
    user_id: ActorId,
    generation: Generation,
}

impl Binding {
    pub fn new(tenant_id: i64, user_id: ActorId, generation: Generation) -> Result<Self, Denial> {
        if tenant_id <= 0 || generation == Generation(0) {
            return Err(Denial::InvalidBinding);
        }
        Ok(Self {
            tenant_id,
            user_id,
            generation,
        })
    }
}

/// Account-wide evidence for this generation. A single signed-out device
/// must not be reported as a global revocation.
#[derive(Clone, Copy)]
pub enum Status {
    Active,
    AccountDisabled,
    Compromised,
    Revoked,
}

/// Fresh server projection, resolved independently of the presented session.
#[derive(Clone, Copy)]
pub struct Live {
    pub binding: Binding,
    pub status: Status,
    /// Inclusive minimum session epoch. Only the account authority can raise it.
    pub revocation_epoch: u64,
    /// Maximum signed lifetime in 1..=MAX_TTL_SECS.
    pub max_ttl_secs: i64,
}

/// Immutable issuance record for the verified JTI. Never substitute the
/// current user epoch or derive the stored digest from request data.
pub struct SessionRecord {
    pub binding: Binding,
    pub session_epoch: u64,
    pub session_id_sha256: [u8; 32],
}

fn nonzero(bytes: [u8; 32]) -> Result<CtOutput<Sha256>, Denial> {
    let digest = CtOutput::new(bytes.into());
    if digest == CtOutput::new([0; 32].into()) {
        return Err(Denial::InvalidSession);
    }
    Ok(digest)
}

struct Proof<'a> {
    domain_id: Option<i64>,
    user_id: ActorId,
    generation: Generation,
    actor: ActorId,
    kind: AuthKind,
    guest: bool,
    impersonated: bool,
    agent: bool,
    mailbox_blocked: bool,
    session_id: &'a str,
    issued_at: i64,
    expires_at: Option<i64>,
}

impl Proof<'_> {
    fn require_direct_user(&self, binding: Binding) -> Result<(), Denial> {
        if self.domain_id != Some(binding.tenant_id)
            || self.user_id != binding.user_id
            || self.generation != binding.generation
            || self.actor != binding.user_id
            || self.kind != AuthKind::JwtBearer
            || self.guest
            || self.impersonated
            || self.agent
            || self.mailbox_blocked
        {
            return Err(Denial::Ineligible);
        }
        Ok(())
    }

    fn verify_session(&self, expected: [u8; 32]) -> Result<(), Denial> {
        // Use the same bounded JTI alphabet as the session step-up guard.
        if !(1..=MAX_SESSION_ID_BYTES).contains(&self.session_id.len())
            || !self
                .session_id
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
        {
            return Err(Denial::InvalidSession);
        }
        let presented = nonzero(Sha256::digest(self.session_id.as_bytes()).into())?;
        if presented != nonzero(expected)? {
            return Err(Denial::InvalidSession);
        }
        Ok(())
    }
}

/// Fixed space per account generation, independent of the number of sessions.
pub struct SessionRevokeEpochGuard {
    binding: Binding,
    revocation_epoch: u64,
    last_now: i64,
    terminal: Option<Denial>,
}

impl SessionRevokeEpochGuard {
    pub fn new(binding: Binding, revocation_epoch: u64) -> Result<Self, Denial> {
        if revocation_epoch == 0 {
            return Err(Denial::InvalidEpoch);
        }
        Ok(Self {
            binding,
            revocation_epoch,
            last_now: 0,
            terminal: None,
        })
    }

    /// Apply trusted lifecycle evidence without a clock or a requesting user.
    /// A matching terminal observation is permanent even though it returns Err.
    pub fn observe(&mut self, binding: Binding, status: Status) -> Result<(), Denial> {
        if binding != self.binding {
            return Err(Denial::WrongBinding);
        }
        if let Some(reason) = self.terminal {
            return Err(reason);
        }
        let reason = match status {
            Status::Active => return Ok(()),
            Status::AccountDisabled => Denial::AccountDisabled,
            Status::Compromised => Denial::Compromised,
            Status::Revoked => Denial::Revoked,
        };
        self.terminal = Some(reason);
        Err(reason)
    }

    /// Use a principal minted from this same admission and trusted Unix seconds.
    pub fn check(
        &mut self,
        live: Live,
        session: &SessionRecord,
        user: &UserPrincipal,
        admission: &GateAdmission,
        now: i64,
    ) -> Result<(), Denial> {
        self.check_with(live, session, now, || Proof {
            domain_id: user.domain_id(),
            user_id: user.user(),
            generation: user.generation(),
            actor: admission.actor(),
            kind: admission.auth_kind(),
            guest: user.is_guest() || admission.is_guest(),
            impersonated: user.impersonator().is_some() || admission.impersonator().is_some(),
            agent: user.agent_grant_id().is_some() || admission.agent_grant_id().is_some(),
            mailbox_blocked: admission.mailbox_blocked(),
            session_id: admission.token_id(),
            issued_at: admission.issued_at(),
            expires_at: admission.expires_at(),
        })
    }

    fn check_with<'a>(
        &mut self,
        live: Live,
        session: &SessionRecord,
        now: i64,
        proof: impl FnOnce() -> Proof<'a>,
    ) -> Result<(), Denial> {
        self.observe(live.binding, live.status)?;
        if session.binding != self.binding {
            return Err(Denial::WrongBinding);
        }
        let proof = proof();
        proof.require_direct_user(self.binding)?;
        if !(1..=MAX_TTL_SECS).contains(&live.max_ttl_secs) {
            return Err(Denial::InvalidPolicy);
        }
        if now < self.last_now || now.checked_add(MAX_TTL_SECS).is_none() {
            return Err(Denial::InvalidTime);
        }
        if live.revocation_epoch == 0 || session.session_epoch == 0 {
            return Err(Denial::InvalidEpoch);
        }
        if live.revocation_epoch < self.revocation_epoch {
            return Err(Denial::EpochRollback);
        }
        proof.verify_session(session.session_id_sha256)?;
        let expires_at = proof.expires_at.ok_or(Denial::InvalidTime)?;
        if proof.issued_at < 0 || proof.issued_at > now || expires_at <= proof.issued_at {
            return Err(Denial::InvalidTime);
        }
        let deadline = proof
            .issued_at
            .checked_add(live.max_ttl_secs)
            .ok_or(Denial::InvalidTime)?;
        if expires_at > deadline {
            return Err(Denial::InvalidPolicy);
        }

        // An old session may be the first to encounter a global epoch bump.
        // Retain both trusted floors even on a stale or expired session so
        // a later stale snapshot or clock rollback cannot resurrect it.
        self.revocation_epoch = live.revocation_epoch;
        self.last_now = now;
        if session.session_epoch < self.revocation_epoch {
            return Err(Denial::StaleSession);
        }
        if now >= expires_at {
            return Err(Denial::Expired);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use Denial::*;

    fn binding() -> Binding {
        Binding::new(7, ActorId::new(13).unwrap(), Generation(3)).unwrap()
    }

    fn live(epoch: u64) -> Live {
        Live {
            binding: binding(),
            status: Status::Active,
            revocation_epoch: epoch,
            max_ttl_secs: 60,
        }
    }

    fn proof() -> Proof<'static> {
        let owner = binding();
        Proof {
            domain_id: Some(owner.tenant_id),
            user_id: owner.user_id,
            generation: owner.generation,
            actor: owner.user_id,
            kind: AuthKind::JwtBearer,
            guest: false,
            impersonated: false,
            agent: false,
            mailbox_blocked: false,
            session_id: "first_JTI-1",
            issued_at: 10,
            expires_at: Some(70),
        }
    }

    fn record(epoch: u64) -> SessionRecord {
        SessionRecord {
            binding: binding(),
            session_epoch: epoch,
            session_id_sha256: Sha256::digest(proof().session_id.as_bytes()).into(),
        }
    }

    fn guard() -> SessionRevokeEpochGuard {
        SessionRevokeEpochGuard::new(binding(), 1).unwrap()
    }

    fn foreign_bindings() -> [Binding; 3] {
        [
            Binding {
                tenant_id: 8,
                ..binding()
            },
            Binding {
                user_id: ActorId::new(14).unwrap(),
                ..binding()
            },
            Binding {
                generation: Generation(4),
                ..binding()
            },
        ]
    }

    #[test]
    fn rejects_invalid_seeds_and_zero_epochs_without_moving_floors() {
        let owner = binding().user_id;
        for tenant in [-1, 0] {
            assert_eq!(
                Binding::new(tenant, owner, Generation(1)).err(),
                Some(InvalidBinding)
            );
        }
        assert_eq!(
            Binding::new(1, owner, Generation(0)).err(),
            Some(InvalidBinding)
        );
        assert_eq!(
            SessionRevokeEpochGuard::new(binding(), 0).err(),
            Some(InvalidEpoch)
        );
        let mut guard = guard();
        for (user, issued) in [(0, 1), (2, 0), (0, 0)] {
            assert_eq!(
                guard.check_with(live(user), &record(issued), 60, proof),
                Err(InvalidEpoch)
            );
        }
        assert_eq!(guard.check_with(live(1), &record(1), 10, proof), Ok(()));
    }

    #[test]
    fn newer_issuance_does_not_revoke_other_current_sessions() {
        let mut guard = guard();
        let policy = Live {
            max_ttl_secs: MAX_TTL_SECS,
            ..live(1)
        };
        let newer = SessionRecord {
            session_id_sha256: Sha256::digest(b"newer").into(),
            ..record(2)
        };
        assert_eq!(
            guard.check_with(policy, &newer, 10, || Proof {
                session_id: "newer",
                expires_at: Some(10 + MAX_TTL_SECS),
                ..proof()
            }),
            Ok(())
        );
        assert_eq!(guard.check_with(policy, &record(1), 10, proof), Ok(()));
    }

    #[test]
    fn stale_session_observes_global_bump_across_distinct_sessions() {
        let mut guard = guard();
        let old = record(1);
        assert_eq!(guard.check_with(live(1), &old, 10, proof), Ok(()));
        assert_eq!(
            guard.check_with(live(2), &old, 11, proof),
            Err(StaleSession)
        );
        assert_eq!(
            guard.check_with(live(1), &old, 12, proof),
            Err(EpochRollback)
        );
        let other = "second-JTI";
        let fresh = SessionRecord {
            session_id_sha256: Sha256::digest(other.as_bytes()).into(),
            ..record(2)
        };
        let second = || Proof {
            session_id: other,
            ..proof()
        };
        assert_eq!(guard.check_with(live(2), &fresh, 12, second), Ok(()));
        assert_eq!(guard.check_with(live(2), &fresh, 12, second), Ok(()));
        assert_eq!(
            guard.check_with(live(2), &old, 13, proof),
            Err(StaleSession)
        );
        assert_eq!(
            guard.check_with(live(u64::MAX), &record(u64::MAX), 14, proof),
            Ok(())
        );
        assert_eq!(
            guard.check_with(live(2), &fresh, 15, second),
            Err(EpochRollback)
        );
    }

    #[test]
    fn only_matching_account_evidence_can_set_or_read_a_latch() {
        let mut guard = guard();
        for foreign in foreign_bindings() {
            assert_eq!(guard.observe(foreign, Status::Revoked), Err(WrongBinding));
            let wrong = SessionRecord {
                binding: foreign,
                ..record(2)
            };
            assert_eq!(
                guard.check_with(live(2), &wrong, 60, proof),
                Err(WrongBinding)
            );
        }
        assert_eq!(guard.check_with(live(1), &record(1), 10, proof), Ok(()));
        assert_eq!(
            guard.observe(binding(), Status::Compromised),
            Err(Compromised)
        );
        for foreign in foreign_bindings() {
            assert_eq!(guard.observe(foreign, Status::Active), Err(WrongBinding));
        }
        assert_eq!(guard.observe(binding(), Status::Revoked), Err(Compromised));
        assert_eq!(guard.observe(binding(), Status::Active), Err(Compromised));
    }

    #[test]
    fn terminal_status_precedes_proof_clock_policy_and_epoch_checks() {
        for (status, reason) in [
            (Status::AccountDisabled, AccountDisabled),
            (Status::Compromised, Compromised),
            (Status::Revoked, Revoked),
        ] {
            let mut guard = guard();
            let terminal = Live {
                status,
                max_ttl_secs: 0,
                ..live(0)
            };
            let mut called = false;
            assert_eq!(
                guard.check_with(terminal, &record(0), -1, || {
                    called = true;
                    Proof {
                        guest: true,
                        ..proof()
                    }
                }),
                Err(reason)
            );
            assert!(!called);
            for now in [i64::MAX, -1, 10] {
                assert_eq!(
                    guard.check_with(live(2), &record(2), now, proof),
                    Err(reason)
                );
            }
            assert_eq!((guard.last_now, guard.revocation_epoch), (0, 1));
        }
    }

    #[test]
    fn requires_the_direct_owner_and_a_matching_bearer_admission() {
        let mut guard = guard();
        let other = ActorId::new(14).unwrap();
        for invalid in [
            Proof {
                domain_id: None,
                ..proof()
            },
            Proof {
                domain_id: Some(8),
                ..proof()
            },
            Proof {
                user_id: other,
                ..proof()
            },
            Proof {
                generation: Generation(0),
                ..proof()
            },
            Proof {
                generation: Generation(4),
                ..proof()
            },
            Proof {
                actor: other,
                ..proof()
            },
            Proof {
                kind: AuthKind::AgentOAuthJwt,
                ..proof()
            },
            Proof {
                guest: true,
                ..proof()
            },
            Proof {
                impersonated: true,
                ..proof()
            },
            Proof {
                agent: true,
                ..proof()
            },
            Proof {
                mailbox_blocked: true,
                ..proof()
            },
        ] {
            assert_eq!(
                guard.check_with(live(2), &record(2), 60, || invalid),
                Err(Ineligible)
            );
        }
        assert_eq!(guard.check_with(live(1), &record(1), 10, proof), Ok(()));
    }

    #[test]
    fn validates_bounded_jti_and_nonzero_digest_without_echoing_either() {
        let mut guard = guard();
        let mut stored = record(2);
        stored.session_id_sha256 = [0; 32];
        assert_eq!(
            guard.check_with(live(2), &stored, 60, proof),
            Err(InvalidSession)
        );
        let long = "x".repeat(MAX_SESSION_ID_BYTES + 1);
        for session_id in [
            "",
            "bad id",
            "bad\u{000c}",
            "bad\u{3164}",
            "bad\u{fe0f}",
            &long,
        ] {
            stored.session_id_sha256 = Sha256::digest(session_id.as_bytes()).into();
            assert_eq!(
                guard.check_with(live(2), &stored, 60, || Proof {
                    session_id,
                    ..proof()
                }),
                Err(InvalidSession)
            );
        }
        let mismatch = guard.check_with(live(2), &record(2), 60, || Proof {
            session_id: "another-JTI",
            ..proof()
        });
        assert_eq!(format!("{mismatch:?}"), "Err(InvalidSession)");
        let max = "a".repeat(MAX_SESSION_ID_BYTES);
        let valid = SessionRecord {
            session_id_sha256: Sha256::digest(max.as_bytes()).into(),
            ..record(1)
        };
        assert_eq!(
            guard.check_with(live(1), &valid, 10, || Proof {
                session_id: &max,
                ..proof()
            }),
            Ok(())
        );
    }

    #[test]
    fn invalid_policy_never_advances_either_floor() {
        let mut guard = guard();
        assert_eq!(guard.check_with(live(2), &record(2), 12, proof), Ok(()));
        for max_ttl_secs in [i64::MIN, -1, 0, 59, MAX_TTL_SECS + 1, i64::MAX] {
            let invalid = Live {
                max_ttl_secs,
                ..live(u64::MAX)
            };
            assert_eq!(
                guard.check_with(invalid, &record(u64::MAX), 60, proof),
                Err(InvalidPolicy)
            );
            assert_eq!((guard.last_now, guard.revocation_epoch), (12, 2));
        }
        assert_eq!(guard.check_with(live(2), &record(2), 12, proof), Ok(()));
    }

    #[test]
    fn invalid_or_overflowing_times_do_not_poison_a_valid_clock() {
        let mut guard = guard();
        for (now, issued_at, expires_at) in [
            (-1, 0, Some(1)),
            (10, -1, Some(20)),
            (10, 11, Some(20)),
            (10, 10, None),
            (10, 10, Some(10)),
            (10, 10, Some(9)),
            (i64::MAX, 10, Some(70)),
            (i64::MAX - 1, i64::MAX - 1, Some(i64::MAX)),
        ] {
            assert_eq!(
                guard.check_with(live(2), &record(2), now, || Proof {
                    issued_at,
                    expires_at,
                    ..proof()
                }),
                Err(InvalidTime)
            );
        }
        assert_eq!(
            guard.check_with(live(1), &record(1), 0, || Proof {
                issued_at: 0,
                expires_at: Some(1),
                ..proof()
            }),
            Ok(())
        );
    }

    #[test]
    fn expiry_is_exclusive_and_clock_rollback_cannot_revive_a_session() {
        let mut guard = guard();
        let session = record(1);
        assert_eq!(guard.check_with(live(1), &session, 69, proof), Ok(()));
        assert_eq!(guard.check_with(live(1), &session, 70, proof), Err(Expired));
        assert_eq!(
            guard.check_with(live(1), &session, 69, proof),
            Err(InvalidTime)
        );
    }
}
