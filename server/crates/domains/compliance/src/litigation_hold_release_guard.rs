//! Litigation hold release preflight for one server-owned hold generation.
//! Keep one guard across requests, including denials. A change of target or
//! release terms requires a new generation. Restore durable fences on restart.
//! The writer must serialize this check with the release and mandatory audit.
//! This module performs no I/O and never receives case or justification text.
#![forbid(unsafe_code)]

use setjoin_authz::principals::{AdminPrincipal, UserPrincipal};
use setjoin_contracts::ids::{ActorId, Generation};
use std::collections::BTreeSet;

const MAX_UNIX_SECONDS: i64 = 253_402_300_799;
const WRITE: &str = "compliance.write";
const EXPORT: &str = "audit.export";

// Security and Audit entries of admin-identity/src/roles.rs PERM_CLASSES.
// That table and authz's perm_sod_classes are crate-private. Check the union
// of all active grants, including grants on roles unrelated to this action.
const PERM_CLASSES: &[(&str, &[&str])] = &[
    ("users.read", &["system", "security", "audit"]),
    ("users.suspend", &["security"]),
    ("users.password_reset", &["security"]),
    ("roles.manage", &["security"]),
    ("security.write", &["security"]),
    ("mail.security", &["security"]),
    ("identity.write", &["security"]),
    ("mam.write", &["security"]),
    (WRITE, &["security"]),
    ("compliance.read", &["security", "audit"]),
    ("scope_sets.manage", &["security"]),
    ("approvals.view", &["security"]),
    ("approvals.manage", &["security"]),
    ("sharing.read", &["security"]),
    ("sharing.manage", &["security"]),
    ("audit.read", &["audit"]),
    (EXPORT, &["audit"]),
    ("mam.read", &["audit"]),
    ("access.policy_read", &["security"]),
    ("access.policy_write", &["security"]),
    ("exchange.assessment.read", &["system", "security", "audit"]),
    ("exchange.assessment.decide", &["security"]),
    ("exchange.assessment.attest", &["audit"]),
    ("exchange.assessment.audit", &["audit"]),
    ("exchange.assessment.publish", &["security"]),
];

#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Binding {
    pub tenant_id: i64,
    pub hold_id: i64,
    /// Independent of either signer's session generation.
    pub generation: Generation,
}

#[derive(Clone, Copy)]
pub struct Limits {
    pub tenant_id: i64,
    pub minimum_cooling_seconds: i64,
    pub maximum_cooling_seconds: i64,
}

/// Trusted protection evidence. An active hold is an independent preservation
/// requirement that would be violated by this release.
#[derive(Clone, Copy)]
pub struct Evidence {
    pub binding: Binding,
    pub immutable: bool,
    pub active_hold: bool,
    pub revoked: bool,
}

/// Fresh principals from the same authenticated session.
pub struct Signer<'a> {
    pub user: &'a UserPrincipal,
    pub admin: &'a AdminPrincipal,
}

pub enum Action<'a> {
    Request(Signer<'a>),
    Approve(Signer<'a>),
    Release {
        writer: Signer<'a>,
        approver: Signer<'a>,
    },
}

/// Only fieldless outcomes are suitable for diagnostics.
#[must_use]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Decision {
    Requested,
    Approved,
    ReleaseAuthorized,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    Forbidden,
    Immutable,
    ActiveHold,
    Revoked,
    InvalidTime,
    ClockRollback,
    InvalidPolicy,
    InvalidTransition,
    SelfApproval,
    CoolingOff,
    AlreadyReleased,
}

type Session = (ActorId, Generation);

fn require_direct_user(
    user: Session,
    admin: Session,
    tenant: i64,
    domain: Option<i64>,
    guest: bool,
    impersonator: Option<ActorId>,
    agent_grant: Option<&str>,
) -> Result<(), Denial> {
    if user != admin
        || user.1 == Generation(0)
        || domain != Some(tenant)
        || guest
        || impersonator.is_some()
        || agent_grant.is_some()
    {
        return Err(Denial::Forbidden);
    }
    Ok(())
}

#[derive(Clone, Copy)]
enum Role {
    Writer,
    Approver,
}

struct Grants<'a> {
    admin_scope: Option<i64>,
    roles: usize,
    unconfined: bool,
    classes: Option<&'a BTreeSet<String>>,
    permissions: &'a BTreeSet<String>,
}

impl Grants<'_> {
    fn require(
        &self,
        tenant: i64,
        role: Role,
        global_any: impl FnOnce(&[&str]) -> bool,
    ) -> Result<(), Denial> {
        let (permission, expected) = match role {
            Role::Writer => (WRITE, "security"),
            Role::Approver => (EXPORT, "audit"),
        };
        let admin_scope = self.admin_scope;
        // audit.export is global-only. With multiple roles an unrelated
        // unrestricted assignment cannot widen an OU-confined permission.
        if admin_scope.is_some_and(|id| id != tenant)
            || (matches!(role, Role::Approver) && admin_scope.is_some())
            || self.roles == 0
            || !self.unconfined
            || self.classes.is_none()
            || self
                .classes
                .is_some_and(|c| c.len() != 1 || !c.contains(expected))
            || self.permissions.len() > PERM_CLASSES.len()
            || !self.permissions.contains(permission)
            || ((self.roles > 1 || admin_scope.is_none()) && !global_any(&[permission]))
            || !self.permissions.iter().all(|p| {
                PERM_CLASSES
                    .iter()
                    .any(|&(key, classes)| p == key && classes.contains(&expected))
            })
        {
            return Err(Denial::Forbidden);
        }
        Ok(())
    }
}

impl Signer<'_> {
    fn verify(self, tenant: i64, role: Role) -> Result<Session, Denial> {
        let Self { user, admin } = self;
        let session = (user.user(), user.generation());
        require_direct_user(
            session,
            (admin.actor(), admin.generation()),
            tenant,
            user.domain_id(),
            user.is_guest(),
            user.impersonator(),
            user.agent_grant_id(),
        )?;
        Grants {
            admin_scope: admin.enforced_domain_scope(),
            roles: admin.role_group_ids().len(),
            unconfined: admin.is_unconfined(),
            classes: admin.sod_enforced().then(|| admin.active_sod_classes()),
            permissions: admin.permissions(),
        }
        .require(tenant, role, |keys| admin.global_any(keys))?;
        Ok(session)
    }
}

enum Step {
    Request(Session),
    Approve(Session),
    Release(Session, Session),
}

#[derive(Clone, Copy)]
enum State {
    Open,
    Requested(Session),
    Approved {
        writer: Session,
        approver: Session,
        at: i64,
    },
    Released,
}

pub struct LitigationHoldReleaseGuard {
    evidence: Evidence,
    state: State,
    cooling_floor: i64,
    maximum_cooling_seconds: i64,
    last_now: i64,
}

impl LitigationHoldReleaseGuard {
    /// Initialize once from a verified binding and independent tenant limits.
    pub fn new(binding: Binding, limits: Limits) -> Result<Self, Denial> {
        if binding.tenant_id <= 0
            || binding.tenant_id != limits.tenant_id
            || binding.hold_id <= 0
            || binding.generation == Generation(0)
        {
            return Err(Denial::Forbidden);
        }
        if !(1..=limits.maximum_cooling_seconds).contains(&limits.minimum_cooling_seconds)
            || limits.maximum_cooling_seconds > MAX_UNIX_SECONDS
        {
            return Err(Denial::InvalidPolicy);
        }
        Ok(Self {
            evidence: Evidence {
                binding,
                immutable: false,
                active_hold: false,
                revoked: false,
            },
            state: State::Open,
            cooling_floor: limits.minimum_cooling_seconds,
            maximum_cooling_seconds: limits.maximum_cooling_seconds,
            last_now: 0,
        })
    }

    /// Record every matching fence, even on a denied operation or without
    /// principals, policy or a clock. A clear snapshot cannot reopen a guard.
    pub fn observe(&mut self, live: Evidence) -> Result<(), Denial> {
        if live.binding != self.evidence.binding {
            return Err(Denial::Forbidden);
        }
        self.evidence.immutable |= live.immutable;
        self.evidence.active_hold |= live.active_hold;
        self.evidence.revoked |= live.revoked;
        if self.evidence.immutable {
            Err(Denial::Immutable)
        } else if self.evidence.active_hold {
            Err(Denial::ActiveHold)
        } else if self.evidence.revoked {
            Err(Denial::Revoked)
        } else if matches!(self.state, State::Released) {
            Err(Denial::AlreadyReleased)
        } else {
            Ok(())
        }
    }

    /// Use trusted UTC Unix seconds and the current tenant cooling period.
    /// Cooling starts at Audit approval. Both original sessions must still
    /// qualify when the writer consumes the single release authorization.
    pub fn evaluate(
        &mut self,
        live: Evidence,
        action: Action<'_>,
        cooling_seconds: i64,
        now: i64,
    ) -> Result<Decision, Denial> {
        self.check(live, cooling_seconds, now, |tenant| {
            Ok(match action {
                Action::Request(writer) => Step::Request(writer.verify(tenant, Role::Writer)?),
                Action::Approve(approver) => {
                    Step::Approve(approver.verify(tenant, Role::Approver)?)
                }
                Action::Release { writer, approver } => Step::Release(
                    writer.verify(tenant, Role::Writer)?,
                    approver.verify(tenant, Role::Approver)?,
                ),
            })
        })
    }

    fn check(
        &mut self,
        live: Evidence,
        cooling_seconds: i64,
        now: i64,
        authorize: impl FnOnce(i64) -> Result<Step, Denial>,
    ) -> Result<Decision, Denial> {
        self.observe(live)?;
        if !(0..=MAX_UNIX_SECONDS).contains(&now) {
            return Err(Denial::InvalidTime);
        }
        if now < self.last_now {
            return Err(Denial::ClockRollback);
        }
        if !(self.cooling_floor..=self.maximum_cooling_seconds).contains(&cooling_seconds) {
            return Err(Denial::InvalidPolicy);
        }
        let start = match self.state {
            State::Approved { at, .. } => at,
            _ => now,
        };
        let deadline = start
            .checked_add(cooling_seconds)
            .filter(|end| *end <= MAX_UNIX_SECONDS)
            .ok_or(Denial::InvalidPolicy)?;

        let step = authorize(live.binding.tenant_id)?;
        let (next, decision) = match (self.state, step) {
            (State::Open, Step::Request(writer)) => (State::Requested(writer), Decision::Requested),
            (State::Requested(writer), Step::Approve(approver)) => {
                if writer.0 == approver.0 {
                    return Err(Denial::SelfApproval);
                }
                (
                    State::Approved {
                        writer,
                        approver,
                        at: now,
                    },
                    Decision::Approved,
                )
            }
            (
                State::Approved {
                    writer, approver, ..
                },
                Step::Release(first, second),
            ) => {
                if first != writer || second != approver {
                    return Err(Denial::Forbidden);
                }
                // A valid, stronger delay survives an early release attempt.
                if now < deadline {
                    self.cooling_floor = cooling_seconds;
                    self.last_now = now;
                    return Err(Denial::CoolingOff);
                }
                (State::Released, Decision::ReleaseAuthorized)
            }
            _ => return Err(Denial::InvalidTransition),
        };
        self.state = next;
        self.cooling_floor = cooling_seconds;
        self.last_now = now;
        Ok(decision)
    }
}

#[cfg(test)]
mod tests {
    use super::Decision::*;
    use super::Denial::*;
    use super::*;

    const BINDING: Binding = Binding {
        tenant_id: 7,
        hold_id: 11,
        generation: Generation(3),
    };
    const LIMITS: Limits = Limits {
        tenant_id: 7,
        minimum_cooling_seconds: 2,
        maximum_cooling_seconds: 60,
    };
    const CLEAR: Evidence = Evidence {
        binding: BINDING,
        immutable: false,
        active_hold: false,
        revoked: false,
    };

    fn session(id: i64) -> Session {
        (ActorId::new(id).unwrap(), Generation(5))
    }

    fn guard() -> LitigationHoldReleaseGuard {
        LitigationHoldReleaseGuard::new(BINDING, LIMITS).unwrap()
    }

    fn run(
        guard: &mut LitigationHoldReleaseGuard,
        step: Step,
        seconds: i64,
        now: i64,
    ) -> Result<Decision, Denial> {
        guard.check(CLEAR, seconds, now, |tenant| {
            assert_eq!(tenant, 7);
            Ok(step)
        })
    }

    fn release() -> Step {
        Step::Release(session(1), session(2))
    }

    fn approved() -> LitigationHoldReleaseGuard {
        let mut guard = guard();
        assert_eq!(
            run(&mut guard, Step::Request(session(1)), 10, 0),
            Ok(Requested)
        );
        assert_eq!(
            run(&mut guard, Step::Approve(session(2)), 10, 20),
            Ok(Approved)
        );
        guard
    }

    #[test]
    fn positive_binding_and_independent_tenant_limits() {
        for binding in [
            Binding {
                tenant_id: 0,
                ..BINDING
            },
            Binding {
                tenant_id: 8,
                ..BINDING
            },
            Binding {
                hold_id: -1,
                ..BINDING
            },
            Binding {
                generation: Generation(0),
                ..BINDING
            },
        ] {
            assert_eq!(
                LitigationHoldReleaseGuard::new(binding, LIMITS).err(),
                Some(Forbidden)
            );
        }
        for (minimum, maximum) in [(0, 1), (2, 1), (1, i64::MAX)] {
            let limits = Limits {
                minimum_cooling_seconds: minimum,
                maximum_cooling_seconds: maximum,
                ..LIMITS
            };
            assert_eq!(
                LitigationHoldReleaseGuard::new(BINDING, limits).err(),
                Some(InvalidPolicy)
            );
        }
    }

    #[test]
    fn direct_nonzero_same_session_in_bound_tenant_only() {
        let user = session(1);
        let direct = |admin, domain, guest, impersonator, agent| {
            require_direct_user(user, admin, 7, domain, guest, impersonator, agent)
        };
        assert_eq!(direct(user, Some(7), false, None, None), Ok(()));
        for domain in [None, Some(0), Some(8)] {
            assert_eq!(direct(user, domain, false, None, None), Err(Forbidden));
        }
        for admin in [session(2), (user.0, Generation(6))] {
            assert_eq!(direct(admin, Some(7), false, None, None), Err(Forbidden));
        }
        let zero = (user.0, Generation(0));
        assert_eq!(
            require_direct_user(zero, zero, 7, Some(7), false, None, None),
            Err(Forbidden)
        );
        for (guest, impersonator, agent) in [
            (true, None, None),
            (false, Some(user.0), None),
            (false, None, Some("")),
        ] {
            assert_eq!(
                direct(user, Some(7), guest, impersonator, agent),
                Err(Forbidden)
            );
        }
    }

    fn names(values: &[&str]) -> BTreeSet<String> {
        values.iter().map(|s| String::from(*s)).collect()
    }

    #[test]
    fn both_roles_require_enforced_exact_class_and_compatible_permissions() {
        for (role, permission, expected, other, incompatible) in [
            (Role::Writer, WRITE, "security", "audit", "mam.read"),
            (Role::Approver, EXPORT, "audit", "security", "mam.write"),
        ] {
            let verify = |classes: Option<&[&str]>, permissions: &[&str]| {
                Grants {
                    admin_scope: None,
                    roles: 1,
                    unconfined: true,
                    classes: classes.map(names).as_ref(),
                    permissions: &names(permissions),
                }
                .require(7, role, |wanted| wanted == [permission])
            };
            let exact = [expected];
            let valid = [
                permission,
                "users.read",
                "compliance.read",
                "exchange.assessment.read",
            ];
            assert_eq!(verify(Some(&exact), &valid), Ok(()));
            for classes in [
                None,
                Some(&[][..]),
                Some(&[other]),
                Some(&[expected, other]),
            ] {
                assert_eq!(verify(classes, &valid), Err(Forbidden));
            }
            for p in [
                "users.impersonate",
                "users.delete",
                "audit.export.more",
                "compliance.write.more",
                "compliance.*",
                "unknown",
                incompatible,
            ] {
                assert_eq!(verify(Some(&exact), &[permission, p]), Err(Forbidden));
            }
            for permissions in [
                &["users.read"][..],
                &[WRITE, EXPORT],
                &["audit.read"],
                &["security.write"],
            ] {
                assert_eq!(verify(Some(&exact), permissions), Err(Forbidden));
            }
        }
    }

    #[test]
    fn an_unrelated_unconfined_role_cannot_widen_scope() {
        let check = |admin_scope, roles, unconfined, global| {
            Grants {
                admin_scope,
                roles,
                unconfined,
                classes: Some(&names(&["security"])),
                permissions: &names(&[WRITE]),
            }
            .require(7, Role::Writer, |keys| global && keys == [WRITE])
        };
        assert_eq!(check(Some(7), 1, true, false), Ok(()));
        assert_eq!(check(Some(7), 2, true, true), Ok(()));
        for (scope, roles, unconfined, global) in [
            (Some(8), 1, true, true),
            (Some(7), 0, true, true),
            (Some(7), 1, false, true),
            (Some(7), 2, true, false),
            (None, 1, true, false),
        ] {
            assert_eq!(check(scope, roles, unconfined, global), Err(Forbidden));
        }
        let scoped_audit = Grants {
            admin_scope: Some(7),
            roles: 1,
            unconfined: true,
            classes: Some(&names(&["audit"])),
            permissions: &names(&[EXPORT]),
        };
        assert_eq!(
            scoped_audit.require(7, Role::Approver, |_| true),
            Err(Forbidden)
        );
    }

    #[test]
    fn quorum_is_ordered_and_cannot_be_replaced_or_replayed() {
        let mut guard = guard();
        let writer = session(1);
        let approver = session(2);
        let rotated = (writer.0, Generation(6));
        for step in [release(), Step::Approve(approver)] {
            assert_eq!(run(&mut guard, step, 10, 0), Err(InvalidTransition));
        }
        assert_eq!(run(&mut guard, Step::Request(writer), 10, 1), Ok(Requested));
        for step in [release(), Step::Request(approver)] {
            assert_eq!(run(&mut guard, step, 10, 2), Err(InvalidTransition));
        }
        for signer in [writer, rotated] {
            assert_eq!(
                run(&mut guard, Step::Approve(signer), 10, 2),
                Err(SelfApproval)
            );
        }
        assert_eq!(
            run(&mut guard, Step::Approve(approver), 10, 20),
            Ok(Approved)
        );
        assert_eq!(
            run(&mut guard, Step::Approve(session(3)), 10, 20),
            Err(InvalidTransition)
        );
        for step in [
            Step::Release(rotated, approver),
            Step::Release(writer, (approver.0, Generation(6))),
            Step::Release(writer, session(3)),
            Step::Release(approver, writer),
        ] {
            assert_eq!(run(&mut guard, step, 10, 30), Err(Forbidden));
        }
        assert_eq!(run(&mut guard, release(), 10, 29), Err(CoolingOff));
        assert_eq!(run(&mut guard, release(), 10, 30), Ok(ReleaseAuthorized));
        for step in [release(), Step::Request(writer), Step::Approve(approver)] {
            assert_eq!(run(&mut guard, step, 0, -1), Err(AlreadyReleased));
        }
    }

    #[test]
    fn matching_protection_latches_before_auth_clock_policy_and_state() {
        for (immutable, active_hold, revoked, denial) in [
            (true, false, false, Immutable),
            (false, true, false, ActiveHold),
            (false, false, true, Revoked),
            (true, true, true, Immutable),
            (false, true, true, ActiveHold),
        ] {
            let live = Evidence {
                immutable,
                active_hold,
                revoked,
                ..CLEAR
            };
            for (delay, now) in [(10, 30), (0, 30), (10, -1), (i64::MAX, i64::MAX)] {
                let mut guard = approved();
                assert_eq!(
                    guard.check(live, delay, now, |_| Err(Forbidden)),
                    Err(denial)
                );
                assert_eq!(run(&mut guard, release(), 10, 30), Err(denial));
                assert_eq!(
                    run(&mut guard, Step::Request(session(1)), 0, -1),
                    Err(denial)
                );
                assert_eq!((guard.last_now, guard.cooling_floor), (20, 10));
            }
        }
    }

    #[test]
    fn clockless_observation_is_binding_first_and_preserves_stronger_fences() {
        let mut guard = approved();
        let foreign = [
            Binding {
                tenant_id: 8,
                ..BINDING
            },
            Binding {
                hold_id: 12,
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
            let live = Evidence {
                binding,
                immutable: true,
                ..CLEAR
            };
            assert_eq!(guard.observe(live), Err(Forbidden));
        }
        assert_eq!(guard.observe(CLEAR), Ok(()));
        assert_eq!(
            guard.observe(Evidence {
                revoked: true,
                ..CLEAR
            }),
            Err(Revoked)
        );
        assert_eq!(
            guard.observe(Evidence {
                active_hold: true,
                ..CLEAR
            }),
            Err(ActiveHold)
        );
        for binding in foreign {
            let live = Evidence {
                binding,
                immutable: true,
                ..CLEAR
            };
            assert_eq!(
                guard.check(live, 0, -1, |_| Err(InvalidTransition)),
                Err(Forbidden)
            );
        }
        assert_eq!(guard.observe(CLEAR), Err(ActiveHold));
        assert_eq!(
            guard.observe(Evidence {
                immutable: true,
                ..CLEAR
            }),
            Err(Immutable)
        );
        assert_eq!(guard.observe(CLEAR), Err(Immutable));
        assert_eq!(
            run(&mut approved(), release(), 10, 30),
            Ok(ReleaseAuthorized)
        );
    }

    #[test]
    fn only_valid_authorized_attempts_can_raise_the_floor_or_clock() {
        let mut guard = approved();
        for now in [-1, i64::MAX] {
            assert_eq!(run(&mut guard, release(), 60, now), Err(InvalidTime));
        }
        for delay in [-1, 0, 1, 9, 61, i64::MAX] {
            assert_eq!(run(&mut guard, release(), delay, 100), Err(InvalidPolicy));
        }
        assert_eq!(
            guard.check(CLEAR, 60, 100, |_| Err(Forbidden)),
            Err(Forbidden)
        );
        assert_eq!((guard.last_now, guard.cooling_floor), (20, 10));
        assert_eq!(run(&mut guard, release(), 20, 30), Err(CoolingOff));
        assert_eq!(run(&mut guard, release(), 20, 29), Err(ClockRollback));
        assert_eq!(run(&mut guard, release(), 10, 100), Err(InvalidPolicy));
        assert_eq!(run(&mut guard, release(), 20, 40), Ok(ReleaseAuthorized));
    }

    #[test]
    fn unrepresentable_deadline_cannot_poison_a_pending_request() {
        let mut guard = guard();
        let approve = || Step::Approve(session(2));
        let latest = MAX_UNIX_SECONDS - 2;
        assert_eq!(
            run(&mut guard, Step::Request(session(1)), 2, 0),
            Ok(Requested)
        );
        assert_eq!(
            run(&mut guard, approve(), 60, latest + 1),
            Err(InvalidPolicy)
        );
        assert_eq!(run(&mut guard, approve(), 2, latest), Ok(Approved));
        assert_eq!(
            run(&mut guard, release(), 3, MAX_UNIX_SECONDS),
            Err(InvalidPolicy)
        );
        assert_eq!(
            run(&mut guard, release(), 2, MAX_UNIX_SECONDS),
            Ok(ReleaseAuthorized)
        );
    }
}
