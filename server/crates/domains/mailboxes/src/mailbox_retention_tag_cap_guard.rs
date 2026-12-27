//! Preflight a complete retention-tag replacement under the mailbox write lock.
//! Keep one guard per trusted binding across retries. Restore durable protection
//! before use and rotate generation to release a fence or lower the minimum.
//! The reducer must recheck reach, protection and the inventory across writers.
//! This check grants no authority to change policy or dispose of mail.
#![forbid(unsafe_code)]

pub use crate::mailbox_quota_warn_guard::{Binding, State};
use crate::retention_tag_assign::{MAX_POLICY_TAGS, MAX_RETENTION_DAYS};
use setjoin_authz::principals::{AdminPrincipal, UserPrincipal};
use setjoin_contracts::ids::{ActorId, Generation};
use std::collections::{BTreeSet, HashSet};

const MAX_TIME: i64 = 253_402_300_799; // Last Unix second of year 9999.
const MAX_ROLES: usize = 256;

// System column of admin-identity's private roles::PERM_CLASSES, including
// shared grants. The parity test detects drift in the canonical table.
const SYSTEM_PERMISSIONS: &[&str] = &[
    "users.read",
    "users.create",
    "users.delete",
    "domains.read",
    "domains.write",
    "queue.read",
    "queue.write",
    "backup.read",
    "backup.write",
    "system.config",
    "system.upgrade",
    "mail.pipeline",
    "mail.offline_policy",
    "reports.read",
    "exchange.assessment.read",
    "exchange.assessment.run",
    "exchange.assessment.delete",
];

#[derive(Clone, Copy)]
pub struct Policy {
    pub binding: Binding,
    pub max_tags: usize,
    pub min_retention_days: i64,
}

/// Server-resolved slot in the proposed catalog. Include disabled slots with
/// their effective inherited period. Resolve tag actions separately.
#[derive(Clone, Copy)]
pub struct Tag {
    pub binding: Binding,
    pub tag_id: i64,
    pub effective_days: i64,
}

/// Aggregate protection over the mailbox and all current tags, including
/// those omitted from the replacement. Forward positive evidence even on
/// partial reads. Only explicit negatives establish clearance.
#[derive(Clone, Copy)]
pub struct Snapshot {
    pub binding: Binding,
    pub state: State,
    /// Includes both litigation and discovery holds.
    pub legal_hold: Option<bool>,
    pub immutable: Option<bool>,
    pub locked: Option<bool>,
    pub policy: Option<Policy>,
}

/// Internal categories only. Give untrusted callers a uniform refusal.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    Forbidden,
    LegalHold,
    Immutable,
    Locked,
    Revoked,
    InvalidTime,
    Unavailable,
    InvalidPolicy,
    TagLimit,
    InvalidTag,
    AllocationFailed,
}

#[derive(Clone, Copy)]
struct Access<'a> {
    user: (ActorId, Generation),
    admin: (ActorId, Generation),
    domain: Option<i64>,
    direct: bool,
    admin_scope: Option<i64>,
    unconfined: bool,
    roles: usize,
    classes: Option<&'a BTreeSet<String>>,
    permissions: &'a BTreeSet<String>,
}

impl Access<'_> {
    fn require_direct_user(
        self,
        binding: Binding,
        global_any: impl FnOnce(&[&str]) -> bool,
    ) -> Result<(), Denial> {
        let tenant = binding.tenant_id;
        let expected = "system";
        let [permission] = crate::USERS_CREATE;
        if !self.direct
            || self.user != (binding.actor_id, binding.generation)
            || self.admin != self.user
            || self.domain != Some(tenant)
            || self.admin_scope.is_some_and(|id| id != tenant)
            || !self.unconfined
            || !(1..=MAX_ROLES).contains(&self.roles)
            || self.classes.is_none()
            || self.classes.is_some_and(|c| c.len() != 1 || !c.contains(expected))
            || self.permissions.len() > SYSTEM_PERMISSIONS.len()
            || self.permissions.iter().any(|p| !SYSTEM_PERMISSIONS.contains(&p.as_str()))
            || !self.permissions.contains(permission)
            // An unrelated unconfined role cannot lift the writer's OU limit.
            || ((self.roles > 1 || self.admin_scope.is_none()) && !global_any(&[permission]))
        {
            return Err(Denial::Forbidden);
        }
        Ok(())
    }
}

pub struct MailboxRetentionTagCapGuard {
    binding: Binding,
    ceiling_tags: usize,
    ceiling_days: i64,
    held_floor: i64,
    last_now: i64,
    terminal: Option<Denial>,
}

impl MailboxRetentionTagCapGuard {
    /// Pin independently provisioned tenant ceilings for this generation.
    pub fn new(binding: Binding, ceiling_tags: usize, ceiling_days: i64) -> Result<Self, Denial> {
        if binding.tenant_id <= 0 || binding.generation == Generation(0) {
            return Err(Denial::Forbidden);
        }
        if !(1..=MAX_POLICY_TAGS).contains(&ceiling_tags)
            || !(1..=MAX_RETENTION_DAYS).contains(&ceiling_days)
        {
            return Err(Denial::InvalidPolicy);
        }
        Ok(Self {
            binding,
            ceiling_tags,
            ceiling_days,
            held_floor: 0,
            last_now: 0,
            terminal: None,
        })
    }

    /// Record matching evidence without a clock or session. Stronger fences
    /// supersede prior reasons. A clear read cannot reopen this generation.
    pub fn observe(&mut self, live: &Snapshot) -> Result<(), Denial> {
        if live.binding != self.binding {
            return Err(Denial::Forbidden);
        }
        for (present, reason) in [
            (live.legal_hold == Some(true), Denial::LegalHold),
            (live.immutable == Some(true), Denial::Immutable),
            (live.locked == Some(true), Denial::Locked),
            (live.state == State::Revoked, Denial::Revoked),
        ] {
            if present || self.terminal == Some(reason) {
                self.terminal = Some(reason);
                return Err(reason);
            }
        }
        Ok(())
    }

    /// Supply fresh principals from the same direct session and a complete
    /// post-change catalog resolved for this mailbox.
    pub fn evaluate(
        &mut self,
        user: &UserPrincipal,
        admin: &AdminPrincipal,
        live: &Snapshot,
        proposed: &[Tag],
        now: i64,
    ) -> Result<(), Denial> {
        self.check(live, proposed, now, |binding| {
            Access {
                user: (user.user(), user.generation()),
                admin: (admin.actor(), admin.generation()),
                domain: user.domain_id(),
                direct: !user.is_guest()
                    && user.impersonator().is_none()
                    && user.agent_grant_id().is_none(),
                admin_scope: admin.enforced_domain_scope(),
                unconfined: admin.is_unconfined(),
                roles: admin.role_group_ids().len(),
                classes: admin.sod_enforced().then(|| admin.active_sod_classes()),
                permissions: admin.permissions(),
            }
            .require_direct_user(binding, |wanted| admin.global_any(wanted))
        })
    }

    fn check(
        &mut self,
        live: &Snapshot,
        proposed: &[Tag],
        now: i64,
        authorize: impl FnOnce(Binding) -> Result<(), Denial>,
    ) -> Result<(), Denial> {
        self.observe(live)?;
        if !(self.last_now..=MAX_TIME).contains(&now) {
            return Err(Denial::InvalidTime);
        }
        authorize(self.binding)?;
        if live.state != State::Active
            || live.legal_hold != Some(false)
            || live.immutable != Some(false)
            || live.locked != Some(false)
        {
            return Err(Denial::Unavailable);
        }
        let policy = live.policy.ok_or(Denial::InvalidPolicy)?;
        if policy.binding != self.binding
            || !(1..=self.ceiling_tags).contains(&policy.max_tags)
            || !(1..=self.ceiling_days).contains(&policy.min_retention_days)
            || policy.min_retention_days < self.held_floor
        {
            return Err(Denial::InvalidPolicy);
        }
        if proposed.len() > policy.max_tags {
            return Err(Denial::TagLimit);
        }
        if proposed.is_empty() {
            return Err(Denial::InvalidTag);
        }
        let mut ids = HashSet::new();
        ids.try_reserve(proposed.len())
            .map_err(|_| Denial::AllocationFailed)?;
        for tag in proposed {
            if tag.binding != self.binding
                || tag.tag_id <= 0
                || !(policy.min_retention_days..=self.ceiling_days).contains(&tag.effective_days)
                || !ids.insert(tag.tag_id)
            {
                return Err(Denial::InvalidTag);
            }
        }
        self.held_floor = policy.min_retention_days;
        self.last_now = now;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use setjoin_contracts::ids::MailboxId;
    use Denial::*;

    fn binding() -> Binding {
        Binding {
            tenant_id: 11,
            mailbox_id: MailboxId::new(22).unwrap(),
            actor_id: ActorId::new(33).unwrap(),
            generation: Generation(4),
        }
    }

    fn guard() -> MailboxRetentionTagCapGuard {
        MailboxRetentionTagCapGuard::new(binding(), 3, 90).unwrap()
    }

    fn live() -> Snapshot {
        Snapshot {
            binding: binding(),
            state: State::Active,
            legal_hold: Some(false),
            immutable: Some(false),
            locked: Some(false),
            policy: Some(Policy {
                binding: binding(),
                max_tags: 2,
                min_retention_days: 30,
            }),
        }
    }

    fn tag(tag_id: i64, effective_days: i64) -> Tag {
        Tag {
            binding: binding(),
            tag_id,
            effective_days,
        }
    }

    #[test]
    fn refuses_invalid_bindings_and_unrepresentable_ceilings() {
        let b = binding();
        for invalid in [
            Binding { tenant_id: 0, ..b },
            Binding { tenant_id: -1, ..b },
            Binding {
                generation: Generation(0),
                ..b
            },
        ] {
            assert_eq!(
                MailboxRetentionTagCapGuard::new(invalid, 1, 1).err(),
                Some(Forbidden)
            );
        }
        for (tags, days) in [
            (0, 1),
            (MAX_POLICY_TAGS + 1, 1),
            (1, 0),
            (1, MAX_RETENTION_DAYS + 1),
        ] {
            assert_eq!(
                MailboxRetentionTagCapGuard::new(b, tags, days).err(),
                Some(InvalidPolicy)
            );
        }
        assert!(MailboxRetentionTagCapGuard::new(b, MAX_POLICY_TAGS, MAX_RETENTION_DAYS).is_ok());
    }

    #[test]
    fn complete_catalog_is_bounded_before_allocation_and_never_deduplicated() {
        let mut g = guard();
        let check = |g: &mut MailboxRetentionTagCapGuard, tags: &[Tag]| {
            g.check(&live(), tags, 0, |_| Ok(()))
        };
        let first = tag(1, 30);
        let second = tag(2, 90);
        assert_eq!(check(&mut g, &[first, second, first]), Err(TagLimit));
        assert_eq!(check(&mut g, &[]), Err(InvalidTag));
        for invalid in [
            first,
            tag(0, 30),
            tag(-1, 30),
            tag(2, 29),
            tag(2, 91),
            Tag {
                binding: Binding {
                    tenant_id: 12,
                    ..binding()
                },
                ..second
            },
            Tag {
                binding: Binding {
                    mailbox_id: MailboxId::new(23).unwrap(),
                    ..binding()
                },
                ..second
            },
        ] {
            assert_eq!(check(&mut g, &[first, invalid]), Err(InvalidTag));
        }
        assert_eq!(g.held_floor, 0);
        assert_eq!(check(&mut g, &[first, second]), Ok(()));
        assert_eq!(check(&mut g, &[second, first]), Ok(()));
    }

    #[test]
    fn only_admitted_policy_and_time_can_raise_the_floor_or_clock() {
        let mut g = guard();
        let mut snapshot = live();
        let policy = snapshot.policy.unwrap();
        let tags = [tag(1, 90)];
        assert_eq!(g.check(&snapshot, &tags, 10, |_| Ok(())), Ok(()));
        for bad in [
            None,
            Some(Policy {
                max_tags: 0,
                ..policy
            }),
            Some(Policy {
                max_tags: 4,
                min_retention_days: 80,
                ..policy
            }),
            Some(Policy {
                max_tags: usize::MAX,
                ..policy
            }),
            Some(Policy {
                min_retention_days: 0,
                ..policy
            }),
            Some(Policy {
                min_retention_days: 29,
                ..policy
            }),
            Some(Policy {
                min_retention_days: 91,
                ..policy
            }),
            Some(Policy {
                min_retention_days: i64::MAX,
                ..policy
            }),
            Some(Policy {
                binding: Binding {
                    generation: Generation(5),
                    ..binding()
                },
                ..policy
            }),
        ] {
            snapshot.policy = bad;
            assert_eq!(
                g.check(&snapshot, &tags, 20, |_| Ok(())),
                Err(InvalidPolicy)
            );
            assert_eq!((g.held_floor, g.last_now), (30, 10));
        }
        snapshot.policy = Some(Policy {
            min_retention_days: 60,
            ..policy
        });
        for now in [-1, 9, MAX_TIME + 1, i64::MAX] {
            assert_eq!(
                g.check(&snapshot, &tags, now, |_| unreachable!()),
                Err(InvalidTime)
            );
        }
        assert_eq!(
            g.check(&snapshot, &tags, 20, |_| Err(Forbidden)),
            Err(Forbidden)
        );
        assert_eq!((g.held_floor, g.last_now), (30, 10));
        assert_eq!(g.check(&snapshot, &tags, 11, |_| Ok(())), Ok(()));
        assert_eq!(g.check(&live(), &tags, 12, |_| Ok(())), Err(InvalidPolicy));
        assert_eq!((g.held_floor, g.last_now), (60, 11));
    }

    #[test]
    fn terminal_evidence_precedes_clock_auth_and_policy_and_only_strengthens() {
        let mut g = guard();
        let mut snapshot = live();
        assert_eq!(g.check(&snapshot, &[tag(1, 30)], 1, |_| Ok(())), Ok(()));
        snapshot.policy = None;
        snapshot.state = State::Revoked;
        for reason in [Revoked, Locked, Immutable, LegalHold] {
            snapshot.locked = Some(matches!(reason, Locked | Immutable | LegalHold));
            snapshot.immutable = Some(matches!(reason, Immutable | LegalHold));
            snapshot.legal_hold = Some(reason == LegalHold);
            assert_eq!(
                g.check(&snapshot, &[], i64::MAX, |_| unreachable!()),
                Err(reason)
            );
            assert_eq!(g.observe(&live()), Err(reason));
            assert_eq!(g.check(&live(), &[], -1, |_| unreachable!()), Err(reason));
            assert_eq!((g.held_floor, g.last_now), (30, 1));
        }
    }

    #[test]
    fn clockless_protection_fences_shorter_replacements_across_clear_reads() {
        for (evidence, reason) in [
            (
                Snapshot {
                    legal_hold: Some(true),
                    ..live()
                },
                LegalHold,
            ),
            (
                Snapshot {
                    immutable: Some(true),
                    ..live()
                },
                Immutable,
            ),
            (
                Snapshot {
                    locked: Some(true),
                    ..live()
                },
                Locked,
            ),
        ] {
            let mut g = guard();
            assert_eq!(g.check(&live(), &[tag(1, 30)], 1, |_| Ok(())), Ok(()));
            assert_eq!(g.observe(&evidence), Err(reason));
            let mut weaker = live();
            weaker.policy.as_mut().unwrap().min_retention_days = 1;
            assert_eq!(
                g.check(&weaker, &[tag(1, 1)], 2, |_| unreachable!()),
                Err(reason)
            );
            assert_eq!((g.held_floor, g.last_now), (30, 1));
        }
    }

    #[test]
    fn foreign_evidence_neither_sets_nor_discloses_a_fence() {
        let b = binding();
        for other in [
            Binding { tenant_id: 12, ..b },
            Binding {
                mailbox_id: MailboxId::new(23).unwrap(),
                ..b
            },
            Binding {
                actor_id: ActorId::new(34).unwrap(),
                ..b
            },
            Binding {
                generation: Generation(5),
                ..b
            },
        ] {
            let mut g = guard();
            let foreign = Snapshot {
                binding: other,
                legal_hold: Some(true),
                ..live()
            };
            assert_eq!(g.observe(&foreign), Err(Forbidden));
            assert_eq!(g.observe(&live()), Ok(()));
            assert_eq!(
                g.observe(&Snapshot {
                    locked: Some(true),
                    ..live()
                }),
                Err(Locked)
            );
            assert_eq!(g.observe(&foreign), Err(Forbidden));
            assert_eq!(g.observe(&live()), Err(Locked));
        }
    }

    #[test]
    fn quarantine_and_partial_clearance_are_transient() {
        let mut g = guard();
        let tags = [tag(1, 30)];
        for snapshot in [
            Snapshot {
                state: State::Quarantined,
                ..live()
            },
            Snapshot {
                state: State::Unavailable,
                ..live()
            },
            Snapshot {
                legal_hold: None,
                ..live()
            },
            Snapshot {
                immutable: None,
                ..live()
            },
            Snapshot {
                locked: None,
                ..live()
            },
        ] {
            assert_eq!(g.check(&snapshot, &tags, 2, |_| Ok(())), Err(Unavailable));
        }
        assert_eq!((g.held_floor, g.last_now), (0, 0));
        assert_eq!(g.check(&live(), &tags, 0, |_| Ok(())), Ok(()));
    }

    #[test]
    fn system_permissions_match_canonical_perm_classes() {
        let (_, source) = include_str!("../../admin-identity/src/roles.rs")
            .split_once("const PERM_CLASSES:")
            .unwrap();
        let (table, _) = source.split_once("];").unwrap();
        let canonical: BTreeSet<_> = table
            .lines()
            .filter_map(|line| line.split_once(", &["))
            .filter(|(_, classes)| classes.split('"').any(|class| class == "system"))
            .map(|(key, _)| key.split('"').nth(1).unwrap())
            .collect();
        assert_eq!(canonical, SYSTEM_PERMISSIONS.iter().copied().collect());
    }

    #[test]
    fn exact_system_grant_requires_direct_bound_session_and_unconfined_reach() {
        let b = binding();
        let set = |keys: &[&str]| {
            keys.iter()
                .map(|key| key.to_string())
                .collect::<BTreeSet<_>>()
        };
        let valid = Access {
            user: (b.actor_id, b.generation),
            admin: (b.actor_id, b.generation),
            domain: Some(b.tenant_id),
            direct: true,
            admin_scope: Some(b.tenant_id),
            unconfined: true,
            roles: 1,
            classes: Some(&set(&["system"])),
            permissions: &set(&["users.create", "users.read"]),
        };
        let check = |access: Access<'_>| access.require_direct_user(b, |_| unreachable!());
        assert_eq!(check(valid), Ok(()));
        let other = (ActorId::new(34).unwrap(), b.generation);
        for invalid in [
            Access {
                user: other,
                admin: other,
                ..valid
            },
            Access {
                admin: other,
                ..valid
            },
            Access {
                admin: (b.actor_id, Generation(0)),
                ..valid
            },
            Access {
                domain: None,
                ..valid
            },
            Access {
                domain: Some(12),
                ..valid
            },
            Access {
                direct: false,
                ..valid
            },
            Access {
                admin_scope: Some(12),
                ..valid
            },
            Access {
                unconfined: false,
                ..valid
            },
            Access { roles: 0, ..valid },
            Access {
                roles: MAX_ROLES + 1,
                ..valid
            },
            Access {
                classes: None,
                ..valid
            },
            Access {
                classes: Some(&set(&[])),
                ..valid
            },
            Access {
                classes: Some(&set(&["security"])),
                ..valid
            },
            Access {
                classes: Some(&set(&["system", "audit"])),
                ..valid
            },
            Access {
                permissions: &set(&["users.delete"]),
                ..valid
            },
            Access {
                permissions: &set(&["users.create.extra"]),
                ..valid
            },
            Access {
                permissions: &set(&["users.create", "users.impersonate"]),
                ..valid
            },
            Access {
                permissions: &set(&["users.create", "mail.security"]),
                ..valid
            },
        ] {
            assert_eq!(check(invalid), Err(Forbidden));
        }
        for scoped in [
            Access { roles: 2, ..valid },
            Access {
                admin_scope: None,
                ..valid
            },
        ] {
            assert_eq!(scoped.require_direct_user(b, |_| false), Err(Forbidden));
            assert_eq!(
                scoped.require_direct_user(b, |wanted| wanted == ["users.create"]),
                Ok(())
            );
        }
    }
}
