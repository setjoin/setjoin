//! Preflight a personal retention tag change on one primary user folder.
//! Keep one guard per trusted binding across retries. Restore durable fences
//! before use and recheck under the reducer's write lock. Only the operation
//! and personal tag selector may come from a request. This grants no right to
//! change the policy, reset an item's original retention start or dispose of it.
#![forbid(unsafe_code)]

use crate::archive_mailbox_policy::FolderKind;
use crate::recoverable_items::Hold;
use crate::retention_tag_assign::{Action, TagKind, MAX_RETENTION_DAYS};
use crate::retention_tag_guard::PolicyTag;
use setjoin_authz::principals::{AdminPrincipal, MailboxPrincipal, UserPrincipal};
use setjoin_contracts::ids::{ActorId, Generation};
use std::collections::BTreeSet;

const DAY: i64 = 86_400;
const MAX_TIME: i64 = 253_402_300_799; // Last Unix second of year 9999.

#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Binding {
    pub tenant_id: i64,
    pub mailbox_id: i64,
    pub folder_id: i64,
    pub generation: Generation,
}

/// Forward positive evidence even on a partial read or a failed login.
/// Only Some(Hold::None) and Some(false) establish absence of protection.
#[derive(Clone, Copy)]
pub struct Evidence {
    pub binding: Binding,
    pub hold: Option<Hold>,
    pub preservation_lock: Option<bool>,
    pub revoked: bool,
}

/// Resolve both slots from the validated mailbox policy, including tenant
/// membership and uniqueness. None in a slot means confirmed absence.
/// The default is inherited. Only an explicit minimum binds personal tags.
#[derive(Clone, Copy)]
pub struct Policy {
    /// Folder for which these slots and the effective minimum were resolved.
    pub binding: Binding,
    pub default: Option<PolicyTag>,
    pub personal: Option<PolicyTag>,
    pub minimum_days: Option<i64>,
}

#[derive(Clone, Copy)]
pub struct Snapshot {
    pub evidence: Evidence,
    pub active: bool,
    pub folder: FolderKind,
    /// None for any incomplete, stale or ambiguous policy read.
    pub policy: Option<Policy>,
}

pub enum Authority<'a> {
    Owner(&'a MailboxPrincipal),
    Admin(&'a AdminPrincipal),
}

#[derive(Clone, Copy)]
pub enum Request {
    Personal(i64),
    /// Remove the personal override and inherit the default, if present.
    Clear,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Source {
    Personal,
    DefaultPolicy,
    PolicyFloor,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[must_use]
pub enum Decision {
    Unassigned,
    /// Projected for a new item starting at the supplied Unix second.
    Retain {
        source: Source,
        days: i64,
        until: i64,
    },
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    InvalidScope,
    Forbidden,
    LegalHold,
    Locked,
    Revoked,
    Unavailable,
    InvalidTime,
    InvalidPolicy,
}

fn require_direct_user(
    binding: Binding,
    actor: (ActorId, Generation),
    tenant: Option<i64>,
    direct: bool,
    authority: (ActorId, Generation),
) -> Result<(), Denial> {
    if !direct
        || tenant != Some(binding.tenant_id)
        || actor.1 == Generation(0)
        || actor != authority
    {
        return Err(Denial::Forbidden);
    }
    Ok(())
}

fn require_admin(
    tenant: i64,
    admin_scope: Option<i64>,
    unconfined: bool,
    roles: usize,
    classes: Option<&BTreeSet<String>>,
    granted: impl FnOnce(bool) -> bool,
) -> Result<(), Denial> {
    if admin_scope.is_some_and(|id| id != tenant)
        || !unconfined
        || roles == 0
        || classes.is_some_and(|set| set.len() != 1 || !set.contains("system"))
        // Another role's unrestricted reach cannot lift an OU limit.
        || !granted(roles > 1 || admin_scope.is_none())
    {
        return Err(Denial::Forbidden);
    }
    Ok(())
}

impl Authority<'_> {
    fn authorize(self, user: &UserPrincipal, binding: Binding) -> Result<(), Denial> {
        let identity = match &self {
            Self::Owner(owner) => (owner.actor(), owner.generation()),
            Self::Admin(admin) => (admin.actor(), admin.generation()),
        };
        require_direct_user(
            binding,
            (user.user(), user.generation()),
            user.domain_id(),
            !user.is_guest() && user.impersonator().is_none() && user.agent_grant_id().is_none(),
            identity,
        )?;
        match self {
            Self::Owner(owner) => {
                if owner.mailbox().get() != binding.mailbox_id
                    || owner.impersonator().is_some()
                    || owner.agent_grant_id().is_some()
                    || !owner.authority().is_owner()
                {
                    return Err(Denial::Forbidden);
                }
            }
            Self::Admin(admin) => require_admin(
                binding.tenant_id,
                admin.enforced_domain_scope(),
                admin.is_unconfined(),
                admin.role_group_ids().len(),
                admin.sod_enforced().then(|| admin.active_sod_classes()),
                |multi| {
                    (!multi || admin.global_any(&crate::USERS_CREATE))
                        && admin.require_any_permission(&crate::USERS_CREATE).is_ok()
                },
            )?,
        }
        Ok(())
    }
}

pub struct RetentionTagApplyGuard {
    binding: Binding,
    ceiling_days: i64,
    held_floor: Option<i64>,
    last_now: Option<i64>,
    terminal: Option<Denial>,
}

impl RetentionTagApplyGuard {
    /// Pin the directory binding and tenant ceiling. Within this generation
    /// an admitted policy minimum can only increase.
    pub fn new(binding: Binding, ceiling_days: i64) -> Result<Self, Denial> {
        if binding.tenant_id <= 0
            || binding.mailbox_id <= 0
            || binding.folder_id <= 0
            || binding.generation == Generation(0)
        {
            return Err(Denial::InvalidScope);
        }
        if !(1..=MAX_RETENTION_DAYS).contains(&ceiling_days) {
            return Err(Denial::InvalidPolicy);
        }
        Ok(Self {
            binding,
            ceiling_days,
            held_floor: None,
            last_now: None,
            terminal: None,
        })
    }

    /// Record the first terminal reason even without usable principals or a
    /// clock. All changes, including clearing and shortening, stop here.
    pub fn observe(&mut self, evidence: Evidence) -> Result<(), Denial> {
        if evidence.binding != self.binding {
            return Err(Denial::InvalidScope);
        }
        if let Some(reason) = self.terminal {
            return Err(reason);
        }
        let reason = if matches!(evidence.hold, Some(Hold::Litigation | Hold::Discovery)) {
            Denial::LegalHold
        } else if evidence.preservation_lock == Some(true) {
            Denial::Locked
        } else if evidence.revoked {
            Denial::Revoked
        } else {
            return Ok(());
        };
        self.terminal = Some(reason);
        Err(reason)
    }

    /// Supply fresh principals from the same direct session. Enforce the
    /// returned period even when the selected tag alone would be shorter.
    pub fn evaluate(
        &mut self,
        user: &UserPrincipal,
        authority: Authority<'_>,
        live: &Snapshot,
        request: Request,
        now: i64,
    ) -> Result<Decision, Denial> {
        self.check(live, request, now, |binding| {
            authority.authorize(user, binding)
        })
    }

    fn check(
        &mut self,
        live: &Snapshot,
        request: Request,
        now: i64,
        authorize: impl FnOnce(Binding) -> Result<(), Denial>,
    ) -> Result<Decision, Denial> {
        self.observe(live.evidence)?;
        if !(0..=MAX_TIME).contains(&now) || self.last_now.is_some_and(|last| now < last) {
            return Err(Denial::InvalidTime);
        }
        authorize(self.binding)?;
        if !live.active
            || live.folder != FolderKind::User
            || live.evidence.hold != Some(Hold::None)
            || live.evidence.preservation_lock != Some(false)
        {
            return Err(Denial::Unavailable);
        }
        let policy = live.policy.ok_or(Denial::InvalidPolicy)?;
        let selected = self.select(policy, request, now)?;
        let floor = self.held_floor.max(policy.minimum_days);
        let effective = match floor {
            Some(min) if selected.is_none_or(|(_, days)| min > days) => {
                Some((Source::PolicyFloor, min))
            }
            _ => selected,
        };
        let decision = match effective {
            None => Decision::Unassigned,
            Some((source, days)) => {
                let until = days
                    .checked_mul(DAY)
                    .and_then(|age| now.checked_add(age))
                    .filter(|&end| end <= MAX_TIME)
                    .ok_or(Denial::InvalidTime)?;
                Decision::Retain {
                    source,
                    days,
                    until,
                }
            }
        };
        // Only validated policy minima survive weaker snapshots. A personal
        // selection is never itself a permanent minimum.
        self.held_floor = floor;
        self.last_now = Some(now);
        Ok(decision)
    }

    fn select(
        &self,
        policy: Policy,
        request: Request,
        now: i64,
    ) -> Result<Option<(Source, i64)>, Denial> {
        let valid = |days: i64| (1..=self.ceiling_days).contains(&days);
        if policy.binding != self.binding
            || policy.minimum_days.is_some_and(|days| !valid(days))
            || matches!((policy.default, policy.personal), (Some(d), Some(p)) if d.tag.id == p.tag.id)
        {
            return Err(Denial::InvalidPolicy);
        }
        let validate = |entry: PolicyTag, kind| {
            if entry.tenant_id != self.binding.tenant_id
                || entry.tag.id <= 0
                || entry.tag.kind != kind
                || entry.tag.action == Action::MoveToArchive
                || !entry.enabled
                || entry
                    .expires_at
                    .is_some_and(|end| end <= now || end > MAX_TIME)
            {
                return Err(Denial::InvalidPolicy);
            }
            entry
                .tag
                .retention_days
                .filter(|&days| valid(days))
                .ok_or(Denial::InvalidPolicy)
        };
        let default = policy
            .default
            .map(|tag| validate(tag, TagKind::Default))
            .transpose()?;
        let personal = policy
            .personal
            .map(|tag| validate(tag, TagKind::Personal))
            .transpose()?;
        match request {
            Request::Clear => Ok(default.map(|days| (Source::DefaultPolicy, days))),
            Request::Personal(id) if policy.personal.is_some_and(|entry| entry.tag.id == id) => {
                Ok(personal.map(|days| (Source::Personal, days)))
            }
            Request::Personal(_) => Err(Denial::InvalidPolicy),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::retention_tag_assign::Tag;

    const BINDING: Binding = Binding {
        tenant_id: 101,
        mailbox_id: 202,
        folder_id: 303,
        generation: Generation(4),
    };
    const PERSONAL: PolicyTag = PolicyTag {
        tenant_id: BINDING.tenant_id,
        tag: Tag {
            id: 404,
            kind: TagKind::Personal,
            action: Action::DeleteAndAllowRecovery,
            retention_days: Some(10),
        },
        enabled: true,
        expires_at: None,
    };
    const DEFAULT: PolicyTag = PolicyTag {
        tag: Tag {
            id: 505,
            kind: TagKind::Default,
            retention_days: Some(30),
            ..PERSONAL.tag
        },
        ..PERSONAL
    };
    const APPLY: Request = Request::Personal(PERSONAL.tag.id);
    const POLICY: Policy = Policy {
        binding: BINDING,
        default: Some(DEFAULT),
        personal: Some(PERSONAL),
        minimum_days: None,
    };
    const CLEAR: Evidence = Evidence {
        binding: BINDING,
        hold: Some(Hold::None),
        preservation_lock: Some(false),
        revoked: false,
    };
    const LIVE: Snapshot = Snapshot {
        evidence: CLEAR,
        active: true,
        folder: FolderKind::User,
        policy: Some(POLICY),
    };

    fn guard() -> RetentionTagApplyGuard {
        RetentionTagApplyGuard::new(BINDING, 90).unwrap()
    }

    fn check(
        guard: &mut RetentionTagApplyGuard,
        policy: Policy,
        request: Request,
        now: i64,
    ) -> Result<Decision, Denial> {
        let live = Snapshot {
            policy: Some(policy),
            ..LIVE
        };
        guard.check(&live, request, now, |_| Ok(()))
    }

    #[test]
    fn personal_overrides_default_until_an_explicit_stricter_minimum_wins() {
        let mut guard = guard();
        let target = |source, days| {
            Ok(Decision::Retain {
                source,
                days,
                until: days * DAY,
            })
        };
        assert_eq!(
            check(&mut guard, POLICY, APPLY, 0),
            target(Source::Personal, 10)
        );
        assert_eq!(
            check(&mut guard, POLICY, Request::Clear, 0),
            target(Source::DefaultPolicy, 30)
        );
        let none = Policy {
            binding: BINDING,
            default: None,
            personal: None,
            minimum_days: None,
        };
        assert_eq!(
            check(&mut guard, none, Request::Clear, 0),
            Ok(Decision::Unassigned)
        );
        let minimum = |days| Policy {
            minimum_days: Some(days),
            ..POLICY
        };
        assert_eq!(
            check(&mut guard, minimum(10), APPLY, 0),
            target(Source::Personal, 10)
        );
        assert_eq!(
            check(&mut guard, minimum(11), APPLY, 0),
            target(Source::PolicyFloor, 11)
        );
        assert_eq!(
            check(&mut guard, minimum(90), Request::Clear, 0),
            target(Source::PolicyFloor, 90)
        );
        assert_eq!(
            check(&mut guard, none, Request::Clear, 0),
            target(Source::PolicyFloor, 90)
        );
        assert_eq!(
            check(&mut guard, minimum(1), APPLY, 0),
            target(Source::PolicyFloor, 90)
        );
    }

    #[test]
    fn only_matching_evidence_can_set_or_reveal_a_latch() {
        for binding in [
            Binding {
                tenant_id: 0,
                ..BINDING
            },
            Binding {
                mailbox_id: -1,
                ..BINDING
            },
            Binding {
                folder_id: 0,
                ..BINDING
            },
            Binding {
                generation: Generation(0),
                ..BINDING
            },
        ] {
            assert!(matches!(
                RetentionTagApplyGuard::new(binding, 90),
                Err(Denial::InvalidScope)
            ));
        }
        for binding in [
            Binding {
                tenant_id: 1,
                ..BINDING
            },
            Binding {
                mailbox_id: 2,
                ..BINDING
            },
            Binding {
                folder_id: 3,
                ..BINDING
            },
            Binding {
                generation: Generation(5),
                ..BINDING
            },
        ] {
            let mut guard = guard();
            let other = Evidence {
                binding,
                revoked: true,
                ..CLEAR
            };
            assert_eq!(guard.observe(other), Err(Denial::InvalidScope));
            assert_eq!(guard.observe(CLEAR), Ok(()));
            assert_eq!(
                guard.observe(Evidence {
                    preservation_lock: Some(true),
                    ..CLEAR
                }),
                Err(Denial::Locked)
            );
            assert_eq!(guard.observe(other), Err(Denial::InvalidScope));
            assert_eq!(guard.observe(CLEAR), Err(Denial::Locked));
        }
    }

    #[test]
    fn first_terminal_reason_survives_failed_auth_bad_clock_and_stale_retries() {
        for (hold, lock, revoked, reason) in [
            (Some(Hold::Litigation), Some(true), true, Denial::LegalHold),
            (Some(Hold::Discovery), None, false, Denial::LegalHold),
            (None, Some(true), true, Denial::Locked),
            (Some(Hold::None), Some(true), false, Denial::Locked),
            (None, None, true, Denial::Revoked),
        ] {
            for now in [-1, 1] {
                let mut guard = guard();
                let evidence = Evidence {
                    hold,
                    preservation_lock: lock,
                    revoked,
                    ..CLEAR
                };
                let live = Snapshot {
                    evidence,
                    policy: None,
                    active: false,
                    ..LIVE
                };
                assert_eq!(
                    guard.check(&live, APPLY, now, |_| unreachable!()),
                    Err(reason)
                );
                assert_eq!(
                    guard.observe(Evidence {
                        hold: Some(Hold::Discovery),
                        ..CLEAR
                    }),
                    Err(reason)
                );
                for request in [APPLY, Request::Clear] {
                    assert_eq!(
                        guard.check(&LIVE, request, -1, |_| unreachable!()),
                        Err(reason)
                    );
                    assert_eq!(check(&mut guard, POLICY, request, 2), Err(reason));
                }
                assert_eq!((guard.held_floor, guard.last_now), (None, None));
            }
        }
    }

    #[test]
    fn invalid_policy_never_advances_floor_or_clock() {
        for ceiling in [-1, 0, MAX_RETENTION_DAYS + 1, i64::MAX] {
            assert!(matches!(
                RetentionTagApplyGuard::new(BINDING, ceiling),
                Err(Denial::InvalidPolicy)
            ));
        }
        let mut guard = guard();
        let baseline = Policy {
            minimum_days: Some(20),
            ..POLICY
        };
        let _ = check(&mut guard, baseline, APPLY, 1).unwrap();
        let mut reject = |policy| {
            assert_eq!(
                check(&mut guard, policy, APPLY, 100),
                Err(Denial::InvalidPolicy)
            );
            assert_eq!((guard.held_floor, guard.last_now), (Some(20), Some(1)));
        };
        let stricter = Policy {
            minimum_days: Some(89),
            ..POLICY
        };
        reject(Policy {
            binding: Binding {
                folder_id: 999,
                ..BINDING
            },
            ..stricter
        });
        let mut duplicate = DEFAULT;
        duplicate.tag.id = PERSONAL.tag.id;
        reject(Policy {
            default: Some(duplicate),
            ..stricter
        });
        for days in [-1, 0, 91, i64::MAX] {
            reject(Policy {
                minimum_days: Some(days),
                ..POLICY
            });
            let mut default = DEFAULT;
            default.tag.retention_days = Some(days);
            reject(Policy {
                default: Some(default),
                ..stricter
            });
        }
        for personal in [
            None,
            Some(PolicyTag {
                tenant_id: 1,
                ..PERSONAL
            }),
            Some(PolicyTag {
                enabled: false,
                ..PERSONAL
            }),
            Some(PolicyTag {
                expires_at: Some(100),
                ..PERSONAL
            }),
            Some(PolicyTag {
                expires_at: Some(i64::MAX),
                ..PERSONAL
            }),
            Some(PolicyTag {
                tag: Tag {
                    retention_days: None,
                    ..PERSONAL.tag
                },
                ..PERSONAL
            }),
            Some(PolicyTag {
                tag: Tag {
                    kind: TagKind::Default,
                    ..PERSONAL.tag
                },
                ..PERSONAL
            }),
            Some(PolicyTag {
                tag: Tag {
                    action: Action::MoveToArchive,
                    ..PERSONAL.tag
                },
                ..PERSONAL
            }),
        ] {
            reject(Policy {
                personal,
                ..stricter
            });
        }
        for id in [0, DEFAULT.tag.id, 999] {
            assert_eq!(
                check(&mut guard, stricter, Request::Personal(id), 100),
                Err(Denial::InvalidPolicy)
            );
        }
        assert_eq!(
            check(&mut guard, POLICY, APPLY, 2),
            Ok(Decision::Retain {
                source: Source::PolicyFloor,
                days: 20,
                until: 2 + 20 * DAY,
            })
        );
    }

    #[test]
    fn outcomes_are_independent_of_identifiers() {
        let binding = Binding {
            tenant_id: 1111,
            mailbox_id: 2222,
            folder_id: 3333,
            generation: Generation(44),
        };
        let mut other = RetentionTagApplyGuard::new(binding, 90).unwrap();
        let mut personal = PERSONAL;
        personal.tenant_id = binding.tenant_id;
        personal.tag.id = 5555;
        let live = Snapshot {
            evidence: Evidence { binding, ..CLEAR },
            policy: Some(Policy {
                binding,
                personal: Some(personal),
                default: None,
                ..POLICY
            }),
            ..LIVE
        };
        for (request, original) in [
            (Request::Personal(personal.tag.id), APPLY),
            (APPLY, Request::Personal(personal.tag.id)),
        ] {
            let result = other.check(&live, request, 0, |_| Ok(()));
            assert_eq!(result, check(&mut guard(), POLICY, original, 0));
        }
    }

    #[test]
    fn checked_deadline_and_clock_rollback_fail_without_changing_state() {
        let mut guard = RetentionTagApplyGuard::new(BINDING, MAX_RETENTION_DAYS).unwrap();
        let policy = Policy {
            minimum_days: Some(MAX_RETENTION_DAYS),
            ..POLICY
        };
        let latest = MAX_TIME - MAX_RETENTION_DAYS * DAY;
        for now in [i64::MIN, -1, latest + 1, MAX_TIME, i64::MAX] {
            assert_eq!(
                check(&mut guard, policy, APPLY, now),
                Err(Denial::InvalidTime)
            );
            assert_eq!((guard.held_floor, guard.last_now), (None, None));
        }
        assert_eq!(
            check(&mut guard, policy, APPLY, latest),
            Ok(Decision::Retain {
                source: Source::PolicyFloor,
                days: MAX_RETENTION_DAYS,
                until: MAX_TIME,
            })
        );
        assert_eq!(
            check(&mut guard, POLICY, APPLY, latest - 1),
            Err(Denial::InvalidTime)
        );
    }

    #[test]
    fn partial_or_inactive_reads_and_failed_grants_cannot_advance_state() {
        let mut guard = guard();
        for live in [
            Snapshot {
                evidence: Evidence {
                    hold: None,
                    ..CLEAR
                },
                ..LIVE
            },
            Snapshot {
                evidence: Evidence {
                    preservation_lock: None,
                    ..CLEAR
                },
                ..LIVE
            },
            Snapshot {
                folder: FolderKind::System,
                ..LIVE
            },
            Snapshot {
                active: false,
                ..LIVE
            },
        ] {
            assert_eq!(
                guard.check(&live, APPLY, 2, |_| Ok(())),
                Err(Denial::Unavailable)
            );
        }
        assert_eq!(
            guard.check(&LIVE, APPLY, 2, |_| Err(Denial::Forbidden)),
            Err(Denial::Forbidden)
        );
        assert_eq!((guard.held_floor, guard.last_now), (None, None));
        assert!(check(&mut guard, POLICY, APPLY, 1).is_ok());
    }

    #[test]
    fn direct_user_must_match_tenant_actor_and_live_generation() {
        let actor = (ActorId::new(7).unwrap(), BINDING.generation);
        let rotated = (ActorId::new(7).unwrap(), Generation(99));
        let tenant = Some(BINDING.tenant_id);
        let zero = (actor.0, Generation(0));
        assert_eq!(
            require_direct_user(BINDING, actor, tenant, true, actor),
            Ok(())
        );
        // Caller session generation is independent of the folder's directory generation.
        assert_eq!(
            require_direct_user(BINDING, rotated, tenant, true, rotated),
            Ok(())
        );
        for (user, domain, direct, authority) in [
            (actor, None, true, actor),
            (actor, Some(999), true, actor),
            (actor, tenant, false, actor),
            (actor, tenant, true, (ActorId::new(8).unwrap(), actor.1)),
            (actor, tenant, true, zero),
            (zero, tenant, true, zero),
        ] {
            assert_eq!(
                require_direct_user(BINDING, user, domain, direct, authority),
                Err(Denial::Forbidden)
            );
        }
    }

    #[test]
    fn admin_requires_exact_system_class_and_permission_on_unrestricted_role() {
        let system = BTreeSet::from(["system".to_owned()]);
        let wrong = BTreeSet::from(["security".to_owned()]);
        let mixed = BTreeSet::from(["system".to_owned(), "audit".to_owned()]);
        for (scope, unrestricted, roles, classes) in [
            (Some(2), true, 1, &system),
            (None, false, 1, &system),
            (None, true, 0, &system),
            (None, true, 1, &wrong),
            (None, true, 1, &mixed),
            (None, true, 1, &BTreeSet::new()),
        ] {
            assert_eq!(
                require_admin(
                    1,
                    scope,
                    unrestricted,
                    roles,
                    Some(classes),
                    |_| unreachable!()
                ),
                Err(Denial::Forbidden)
            );
        }
        assert_eq!(
            require_admin(1, Some(1), true, 1, Some(&system), |multi| !multi),
            Ok(())
        );
        assert_eq!(
            require_admin(1, None, true, 2, None, |multi| !multi),
            Err(Denial::Forbidden)
        );
        assert_eq!(
            require_admin(1, None, true, 2, Some(&system), |multi| multi),
            Ok(())
        );
    }
}
