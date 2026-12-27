//! Admission for one ordered password-hash sync stream per connector generation.
//! Authenticate the envelope (including its target, epoch and KDF metadata) and
//! verify its digests against the payload before calling this guard. Only the
//! connector owner supplies live status, target resolution and policy. Feed
//! terminal evidence to Guard::observe even when envelope verification fails.
//!
//! Serialize under the source lease. Restore the durable epoch and terminal
//! evidence before use, persist fences even on denial, and commit the admitted
//! epoch with the corresponding write. Never recreate a guard to retry a denial.
#![forbid(unsafe_code)]

use setjoin_authz::principals::{AdminPrincipal, UserPrincipal};
use setjoin_contracts::ids::{ActorId, Generation};
use sha2::{digest::CtOutput, Sha256};
use std::collections::BTreeSet;

pub const MIN_ITERATIONS: u32 = 600_000;
pub const MAX_ITERATIONS: u32 = 2_000_000;
const MAX_UNIX_SECONDS: i64 = 253_402_300_799;

#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Binding {
    pub tenant_id: i64,
    pub connector_id: i64,
    pub generation: Generation,
}

#[derive(Clone, Copy)]
pub enum Status {
    Active,
    Paused,
    Compromised,
    Revoked,
}

/// Independently resolved directory target and connector policy.
#[derive(Clone, Copy)]
pub struct Live {
    pub binding: Binding,
    pub status: Status,
    pub target: ActorId,
    pub min_iterations: u32,
}

/// Classify the original payload before reducing it to digest evidence.
/// Unrecognized algorithms and ambiguous encodings must map to Unknown.
pub enum Algorithm {
    Plaintext,
    Md4,
    Md5,
    Sha1,
    NtlmRaw,
    Unknown,
    Pbkdf2HmacSha256 { iterations: u32 },
}

/// Fixed-width evidence only. Never supply password, salt or verifier bytes.
pub struct Envelope {
    pub binding: Binding,
    pub target: ActorId,
    pub epoch: u64,
    pub algorithm: Algorithm,
    pub salt_sha256: [u8; 32],
    pub hash_sha256: [u8; 32],
}

/// Internal reasons only. Return a uniform refusal across trust boundaries.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    InvalidBinding,
    Compromised,
    Revoked,
    Paused,
    Forbidden,
    InvalidClock,
    InvalidPolicy,
    UnsupportedAlgorithm,
    InvalidWorkFactor,
    InvalidDigest,
    Replay,
}

impl Envelope {
    fn validate(&self, floor: u32) -> Result<(), Denial> {
        let Algorithm::Pbkdf2HmacSha256 { iterations } = self.algorithm else {
            return Err(Denial::UnsupportedAlgorithm);
        };
        if !(floor..=MAX_ITERATIONS).contains(&iterations) {
            return Err(Denial::InvalidWorkFactor);
        }
        let zero = CtOutput::<Sha256>::new([0; 32].into());
        let salt = CtOutput::<Sha256>::new(self.salt_sha256.into());
        let hash = CtOutput::<Sha256>::new(self.hash_sha256.into());
        if (salt == zero) | (hash == zero) {
            return Err(Denial::InvalidDigest);
        }
        Ok(())
    }
}

// Only the sealed principals in check() can supply this projection.
struct Access<'a> {
    user: (ActorId, Generation),
    admin: (ActorId, Generation),
    domain_id: Option<i64>,
    guest: bool,
    impersonated: bool,
    agent: bool,
    admin_scope: Option<i64>,
    unconfined: bool,
    roles: usize,
    enforced_classes: Option<&'a BTreeSet<String>>,
}

impl Access<'_> {
    fn require_direct_user(&self, tenant: i64) -> Result<(), Denial> {
        if self.domain_id != Some(tenant)
            || self.guest
            || self.impersonated
            || self.agent
            || self.user.1 == Generation(0)
            || self.user != self.admin
            || self.admin_scope.is_some_and(|id| id != tenant)
            || !self.unconfined
            || self.roles == 0
            || !self
                .enforced_classes
                .is_some_and(|classes| classes.len() == 1 && classes.contains("security"))
        {
            return Err(Denial::Forbidden);
        }
        Ok(())
    }

    fn require_write(&self, identity_write: bool, global_write: bool) -> Result<(), Denial> {
        // A different unrestricted role cannot lift an OU-only identity grant.
        let single_domain = self.roles == 1 && self.admin_scope.is_some();
        if !identity_write || (!single_domain && !global_write) {
            return Err(Denial::Forbidden);
        }
        Ok(())
    }
}

/// One fixed-size stream. No tenant-wide replay table or retained digests.
pub struct Guard {
    binding: Binding,
    terminal: Option<Denial>,
    last_epoch: u64,
    last_now: i64,
    held_floor: u32,
}

impl Guard {
    /// Zero is the initial watermark only for a previously unused stream.
    pub fn new(binding: Binding, last_epoch: u64) -> Result<Self, Denial> {
        if binding.tenant_id <= 0
            || binding.connector_id <= 0
            || binding.generation == Generation(0)
        {
            return Err(Denial::InvalidBinding);
        }
        Ok(Self {
            binding,
            terminal: None,
            last_epoch,
            last_now: 0,
            held_floor: MIN_ITERATIONS,
        })
    }

    /// Accept independent, trusted connector observations without an envelope
    /// or session. The first matching terminal reason is permanent.
    pub fn observe(&mut self, binding: Binding, status: Status) -> Result<(), Denial> {
        if binding != self.binding {
            return Err(Denial::InvalidBinding);
        }
        if let Some(reason) = self.terminal {
            return Err(reason);
        }
        let reason = match status {
            Status::Compromised => Denial::Compromised,
            Status::Revoked => Denial::Revoked,
            Status::Paused => return Err(Denial::Paused),
            Status::Active => return Ok(()),
        };
        self.terminal = Some(reason);
        Err(reason)
    }

    /// Use fresh principals from the same direct session and trusted Unix seconds.
    /// Success spends this epoch across the whole connector stream.
    pub fn check(
        &mut self,
        user: &UserPrincipal,
        admin: &AdminPrincipal,
        live: Live,
        envelope: &Envelope,
        now: i64,
    ) -> Result<(), Denial> {
        self.check_with(live, envelope, now, |tenant| {
            let access = Access {
                user: (user.user(), user.generation()),
                admin: (admin.actor(), admin.generation()),
                domain_id: user.domain_id(),
                guest: user.is_guest(),
                impersonated: user.impersonator().is_some(),
                agent: user.agent_grant_id().is_some(),
                admin_scope: admin.enforced_domain_scope(),
                unconfined: admin.is_unconfined(),
                roles: admin.role_group_ids().len(),
                enforced_classes: admin.sod_enforced().then(|| admin.active_sod_classes()),
            };
            access.require_direct_user(tenant)?;
            access.require_write(
                admin.require_any_permission(&crate::IDENTITY_WRITE).is_ok(),
                admin.global_any(&crate::IDENTITY_WRITE),
            )
        })
    }

    fn check_with(
        &mut self,
        live: Live,
        envelope: &Envelope,
        now: i64,
        authorize: impl FnOnce(i64) -> Result<(), Denial>,
    ) -> Result<(), Denial> {
        // A foreign proposal must neither learn the connector's status nor
        // suppress an independently observed terminal event.
        let bound = envelope.binding == self.binding && envelope.target == live.target;
        let observed = self.observe(live.binding, live.status);
        if !bound {
            return Err(Denial::InvalidBinding);
        }
        observed?;
        if !(0..=MAX_UNIX_SECONDS).contains(&now) || now < self.last_now {
            return Err(Denial::InvalidClock);
        }
        authorize(self.binding.tenant_id)?;
        if !(MIN_ITERATIONS..=MAX_ITERATIONS).contains(&live.min_iterations) {
            return Err(Denial::InvalidPolicy);
        }
        if envelope.epoch <= self.last_epoch {
            return Err(Denial::Replay);
        }
        // A valid, stricter live minimum survives even a rejected payload.
        self.held_floor = self.held_floor.max(live.min_iterations);
        envelope.validate(self.held_floor)?;
        self.last_now = now;
        self.last_epoch = envelope.epoch;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use Denial::*;

    const BINDING: Binding = Binding {
        tenant_id: 7,
        connector_id: 12,
        generation: Generation(3),
    };

    fn live() -> Live {
        Live {
            binding: BINDING,
            status: Status::Active,
            target: ActorId::new(41).unwrap(),
            min_iterations: MIN_ITERATIONS,
        }
    }

    fn envelope(epoch: u64) -> Envelope {
        Envelope {
            binding: BINDING,
            target: live().target,
            epoch,
            algorithm: Algorithm::Pbkdf2HmacSha256 {
                iterations: MIN_ITERATIONS,
            },
            salt_sha256: [1; 32],
            hash_sha256: [2; 32],
        }
    }

    fn guard() -> Guard {
        Guard::new(BINDING, 0).unwrap()
    }

    fn access(classes: &BTreeSet<String>) -> Access<'_> {
        let actor = (ActorId::new(9).unwrap(), Generation(4));
        Access {
            user: actor,
            admin: actor,
            domain_id: Some(BINDING.tenant_id),
            guest: false,
            impersonated: false,
            agent: false,
            admin_scope: Some(BINDING.tenant_id),
            unconfined: true,
            roles: 1,
            enforced_classes: Some(classes),
        }
    }

    fn authorize(tenant: i64) -> Result<(), Denial> {
        let classes = BTreeSet::from(["security".into()]);
        let writer = access(&classes);
        writer.require_direct_user(tenant)?;
        writer.require_write(true, false)
    }

    #[test]
    fn requires_same_direct_session_sealed_tenant_and_nonzero_generation() {
        let classes = BTreeSet::from(["security".into()]);
        let writer = || access(&classes);
        let id = writer().user.0;
        let zero = (id, Generation(0));
        for denied in [
            Access {
                guest: true,
                ..writer()
            },
            Access {
                impersonated: true,
                ..writer()
            },
            Access {
                agent: true,
                ..writer()
            },
            Access {
                domain_id: None,
                ..writer()
            },
            Access {
                domain_id: Some(8),
                ..writer()
            },
            Access {
                admin_scope: Some(8),
                roles: 2,
                ..writer()
            },
            Access {
                user: zero,
                admin: zero,
                ..writer()
            },
            Access {
                admin: (id, Generation(5)),
                ..writer()
            },
            Access {
                admin: (live().target, Generation(4)),
                ..writer()
            },
            Access {
                unconfined: false,
                ..writer()
            },
            Access {
                roles: 0,
                ..writer()
            },
            Access {
                enforced_classes: None,
                ..writer()
            },
        ] {
            assert_eq!(denied.require_direct_user(7), Err(Forbidden));
        }
        for invalid in [
            BTreeSet::new(),
            BTreeSet::from(["system".into()]),
            BTreeSet::from(["Security".into()]),
            BTreeSet::from(["security".into(), "audit".into()]),
        ] {
            assert_eq!(access(&invalid).require_direct_user(7), Err(Forbidden));
        }
    }

    #[test]
    fn only_a_single_domain_role_can_prove_reach_without_global_write() {
        let classes = BTreeSet::from(["security".into()]);
        for (roles, admin_scope, expected) in [
            (1, Some(7), Ok(())),
            (2, Some(7), Err(Forbidden)),
            (1, None, Err(Forbidden)),
            (2, None, Err(Forbidden)),
        ] {
            let actor = Access {
                roles,
                admin_scope,
                ..access(&classes)
            };
            assert_eq!(actor.require_direct_user(7), Ok(()));
            assert_eq!(actor.require_write(true, false), expected);
            assert_eq!(actor.require_write(false, true), Err(Forbidden));
            assert_eq!(actor.require_write(true, true), Ok(()));
        }
    }

    #[test]
    fn foreign_evidence_neither_sets_nor_discloses_a_latch() {
        let mut g = guard();
        let foreign = [
            Binding {
                tenant_id: 8,
                ..BINDING
            },
            Binding {
                connector_id: 13,
                ..BINDING
            },
            Binding {
                generation: Generation(4),
                ..BINDING
            },
            Binding {
                generation: Generation(0),
                ..BINDING
            },
        ];
        for binding in foreign {
            assert_eq!(g.observe(binding, Status::Revoked), Err(InvalidBinding));
            let wrong = Envelope {
                binding,
                ..envelope(1)
            };
            assert_eq!(
                g.check_with(live(), &wrong, 0, authorize),
                Err(InvalidBinding)
            );
        }
        let wrong = Envelope {
            target: ActorId::new(42).unwrap(),
            ..envelope(1)
        };
        assert_eq!(
            g.check_with(live(), &wrong, 0, authorize),
            Err(InvalidBinding)
        );
        assert_eq!(g.check_with(live(), &envelope(1), 0, authorize), Ok(()));
        assert_eq!(g.observe(BINDING, Status::Revoked), Err(Revoked));
        for binding in foreign {
            assert_eq!(g.observe(binding, Status::Active), Err(InvalidBinding));
            let wrong = Envelope {
                binding,
                ..envelope(1)
            };
            assert_eq!(
                g.check_with(live(), &wrong, -1, authorize),
                Err(InvalidBinding)
            );
        }
        for binding in [
            Binding {
                tenant_id: 0,
                ..BINDING
            },
            Binding {
                connector_id: -1,
                ..BINDING
            },
            Binding {
                generation: Generation(0),
                ..BINDING
            },
        ] {
            assert!(matches!(Guard::new(binding, 0), Err(InvalidBinding)));
        }
    }

    #[test]
    fn a_foreign_proposal_cannot_suppress_independent_revocation() {
        let mut g = guard();
        let revoked = Live {
            status: Status::Revoked,
            ..live()
        };
        let wrong = Envelope {
            binding: Binding {
                tenant_id: 8,
                ..BINDING
            },
            ..envelope(1)
        };
        assert_eq!(
            g.check_with(revoked, &wrong, -1, authorize),
            Err(InvalidBinding)
        );
        assert_eq!(
            g.check_with(live(), &envelope(1), 0, authorize),
            Err(Revoked)
        );
    }

    #[test]
    fn terminal_evidence_precedes_authority_clock_policy_and_payload_and_never_changes() {
        for (status, reason) in [
            (Status::Compromised, Compromised),
            (Status::Revoked, Revoked),
        ] {
            let mut g = guard();
            let bad = Live {
                status,
                min_iterations: u32::MAX,
                ..live()
            };
            let never = |_| panic!("authorization ran before terminal evidence");
            assert_eq!(g.check_with(bad, &envelope(0), -1, never), Err(reason));
            for next in [
                Status::Active,
                Status::Paused,
                Status::Revoked,
                Status::Compromised,
            ] {
                assert_eq!(g.observe(BINDING, next), Err(reason));
            }
            assert_eq!(g.check_with(live(), &envelope(1), -1, never), Err(reason));
            assert_eq!(
                g.check_with(live(), &envelope(1), 1, authorize),
                Err(reason)
            );
        }
    }

    #[test]
    fn rejects_weak_unknown_or_zero_evidence_without_spending_epoch() {
        let mut g = guard();
        for algorithm in [
            Algorithm::Plaintext,
            Algorithm::Md4,
            Algorithm::Md5,
            Algorithm::Sha1,
            Algorithm::NtlmRaw,
            Algorithm::Unknown,
        ] {
            let weak = Envelope {
                algorithm,
                ..envelope(1)
            };
            assert_eq!(
                g.check_with(live(), &weak, 10, authorize),
                Err(UnsupportedAlgorithm)
            );
        }
        for (salt, hash) in [(0, 2), (1, 0), (0, 0)] {
            let zero = Envelope {
                salt_sha256: [salt; 32],
                hash_sha256: [hash; 32],
                ..envelope(1)
            };
            assert_eq!(
                g.check_with(live(), &zero, 10, authorize),
                Err(InvalidDigest)
            );
        }
        assert_eq!(g.check_with(live(), &envelope(1), 1, authorize), Ok(()));
    }

    #[test]
    fn policy_is_bounded_and_a_valid_tightening_survives_a_weak_attempt() {
        let mut g = guard();
        for iterations in [0, MIN_ITERATIONS - 1, MAX_ITERATIONS + 1, u32::MAX] {
            let bad = Live {
                min_iterations: iterations,
                ..live()
            };
            assert_eq!(
                g.check_with(bad, &envelope(1), 100, authorize),
                Err(InvalidPolicy)
            );
            let bad = Envelope {
                algorithm: Algorithm::Pbkdf2HmacSha256 { iterations },
                ..envelope(1)
            };
            assert_eq!(
                g.check_with(live(), &bad, 50, authorize),
                Err(InvalidWorkFactor)
            );
        }
        assert_eq!(g.check_with(live(), &envelope(1), 1, authorize), Ok(()));
        let strong = Live {
            min_iterations: MAX_ITERATIONS,
            ..live()
        };
        for snapshot in [strong, live()] {
            assert_eq!(
                g.check_with(snapshot, &envelope(2), 2, authorize),
                Err(InvalidWorkFactor)
            );
        }
        let at_limit = Envelope {
            algorithm: Algorithm::Pbkdf2HmacSha256 {
                iterations: MAX_ITERATIONS,
            },
            ..envelope(2)
        };
        assert_eq!(g.check_with(strong, &at_limit, 2, authorize), Ok(()));
    }

    #[test]
    fn epoch_is_strict_across_targets_and_cannot_wrap_or_fence_a_different_connector() {
        let mut g = Guard::new(BINDING, 5).unwrap();
        for epoch in [0, 4, 5] {
            assert_eq!(
                g.check_with(live(), &envelope(epoch), 0, authorize),
                Err(Replay)
            );
        }
        assert_eq!(g.check_with(live(), &envelope(6), 0, authorize), Ok(()));
        let target = ActorId::new(42).unwrap();
        let other = Live { target, ..live() };
        let replay = Envelope {
            target,
            ..envelope(6)
        };
        assert_eq!(g.check_with(other, &replay, 0, authorize), Err(Replay));
        assert_eq!(
            g.check_with(live(), &envelope(u64::MAX), 0, authorize),
            Ok(())
        );
        assert_eq!(
            g.check_with(live(), &envelope(1), 0, authorize),
            Err(Replay)
        );
        let binding = Binding {
            connector_id: 13,
            ..BINDING
        };
        let mut independent = Guard::new(binding, 0).unwrap();
        let next = Envelope {
            binding,
            ..envelope(1)
        };
        assert_eq!(
            independent.check_with(Live { binding, ..live() }, &next, 0, authorize),
            Ok(())
        );
    }

    #[test]
    fn pause_invalid_time_and_denied_authority_cannot_advance_state() {
        let mut g = guard();
        let strong = Live {
            min_iterations: MAX_ITERATIONS,
            ..live()
        };
        let paused = Live {
            status: Status::Paused,
            ..strong
        };
        assert_eq!(
            g.check_with(paused, &envelope(1), 99, authorize),
            Err(Paused)
        );
        assert_eq!(
            g.check_with(strong, &envelope(1), 99, |_| Err(Forbidden)),
            Err(Forbidden)
        );
        for now in [-1, i64::MAX] {
            assert_eq!(
                g.check_with(strong, &envelope(1), now, authorize),
                Err(InvalidClock)
            );
        }
        assert_eq!(g.check_with(live(), &envelope(1), 5, authorize), Ok(()));
        assert_eq!(
            g.check_with(strong, &envelope(2), 4, authorize),
            Err(InvalidClock)
        );
        assert_eq!(g.check_with(live(), &envelope(2), 5, authorize), Ok(()));
    }
}
