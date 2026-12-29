//! In-Place Archive auto-move preflight for a single server-resolved binding.
//! Keep the guard across retries and restore durable fences before reuse.
//! Rotate the generation on rebind or release. Resolve the effective tag,
//! protection and usage under the move lock. A projection reserves no space
//! and never authorizes a purge or source removal. The writer must recheck
//! protection and verify an audited copy before removing any original.
#![forbid(unsafe_code)]

use crate::archive_move_quota_guard::MAX_BATCH_BYTES;
use crate::recoverable_items::Hold;
use crate::retention_tag_assign::{Action, Tag, TagKind, MAX_RETENTION_DAYS};
use setjoin_authz::principals::{AdminPrincipal, UserPrincipal};
use setjoin_contracts::ids::{ActorId, Generation, MailboxId};
use std::collections::BTreeSet;

const DAY: i64 = 86_400;
const MAX_TIME: i64 = 253_402_300_799; // Last UTC second of year 9999.

// System column of admin-identity's private roles::PERM_CLASSES, including
// shared reads. Only the mailbox write permission admits an archive move.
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

#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Binding {
    pub tenant_id: i64,
    pub mailbox_id: MailboxId,
    pub actor_id: ActorId,
    pub generation: Generation,
}

#[derive(Clone, Copy)]
pub struct Policy {
    pub binding: Binding,
    /// Mailbox-wide minimum, independent of the selected tag.
    pub minimum_days: i64,
    /// Inclusive prohibit-send-and-receive threshold for the archive.
    pub archive_quota_bytes: u64,
}

#[derive(Clone, Copy, Eq, PartialEq)]
pub enum State {
    Active,
    Quarantined,
    Inactive,
    Revoked,
}

/// Trusted aggregate for the primary, its archive and all selected items.
/// Report known protections even on partial reads. Only explicit clearance
/// and an active pair with a live grant can admit a move.
#[derive(Clone, Copy)]
pub struct Snapshot {
    pub binding: Binding,
    pub hold: Option<Hold>,
    pub immutable: Option<bool>,
    pub locked: Option<bool>,
    pub state: State,
    pub policy: Option<Policy>,
    pub archive_used_bytes: u64,
    pub confirmed_capacity_bytes: u64,
}

/// One validated, same-tag selection from the primary. Supply the latest
/// original retention start and the full byte sum without reclamation credit.
#[derive(Clone, Copy)]
pub struct Batch {
    pub binding: Binding,
    pub tag: Tag,
    pub youngest_retention_start: i64,
    pub bytes: u64,
}

#[must_use]
#[derive(Debug, Eq, PartialEq)]
pub struct Decision {
    pub projected_archive_bytes: u64,
}

/// Internal reasons only. Return a uniform refusal to untrusted callers.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    InvalidScope,
    Forbidden,
    LegalHold,
    Immutable,
    Locked,
    Revoked,
    Unavailable,
    InvalidPolicy,
    InvalidTime,
    InvalidBatch,
    NotDue,
    Overflow,
    ArchiveFull,
}

struct Session<'a> {
    user: (ActorId, Generation),
    admin: (ActorId, Generation),
    domain: Option<i64>,
    direct: bool,
    admin_scope: Option<i64>,
    roles: usize,
    unconfined: bool,
    classes: Option<&'a BTreeSet<String>>,
    permissions: &'a BTreeSet<String>,
}

impl Session<'_> {
    fn require_direct_user(
        &self,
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
            || self.roles == 0
            || !self.unconfined
        {
            return Err(Denial::Forbidden);
        }
        // An unrelated role cannot lift the writer's OU confinement.
        if self.classes.is_none()
            || self
                .classes
                .is_some_and(|c| c.len() != 1 || !c.contains(expected))
            || self.permissions.len() > SYSTEM_PERMISSIONS.len()
            || self
                .permissions
                .iter()
                .any(|p| !SYSTEM_PERMISSIONS.contains(&p.as_str()))
            || !self.permissions.contains(permission)
            || ((self.roles > 1 || self.admin_scope.is_none()) && !global_any(&[permission]))
        {
            return Err(Denial::Forbidden);
        }
        Ok(())
    }
}

pub struct ArchiveRetentionHoldGuard {
    binding: Binding,
    ceiling_days: i64,
    ceiling_bytes: u64,
    held_floor: i64,
    last_now: i64,
    terminal: Option<Denial>,
}

impl ArchiveRetentionHoldGuard {
    /// Pin independently resolved tenant ceilings for this generation.
    pub fn new(binding: Binding, ceiling_days: i64, ceiling_bytes: u64) -> Result<Self, Denial> {
        if binding.tenant_id <= 0 || binding.generation == Generation(0) {
            return Err(Denial::InvalidScope);
        }
        if !(1..=MAX_RETENTION_DAYS).contains(&ceiling_days) || ceiling_bytes == 0 {
            return Err(Denial::InvalidPolicy);
        }
        Ok(Self {
            binding,
            ceiling_days,
            ceiling_bytes,
            held_floor: 0,
            last_now: 0,
            terminal: None,
        })
    }

    /// Clockless lifecycle observation. Stronger protection can supersede a
    /// prior denial. A clear read never releases a fence or grants authority.
    pub fn observe(&mut self, live: &Snapshot) -> Result<(), Denial> {
        if live.binding != self.binding {
            return Err(Denial::InvalidScope);
        }
        let held = matches!(live.hold, Some(Hold::Litigation | Hold::Discovery));
        for (present, reason) in [
            (held, Denial::LegalHold),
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

    /// Supply fresh sealed principals from the same direct session.
    pub fn evaluate(
        &mut self,
        user: &UserPrincipal,
        admin: &AdminPrincipal,
        live: &Snapshot,
        batch: Batch,
        now: i64,
    ) -> Result<Decision, Denial> {
        self.check(live, batch, now, |binding| {
            Session {
                user: (user.user(), user.generation()),
                admin: (admin.actor(), admin.generation()),
                domain: user.domain_id(),
                direct: !user.is_guest()
                    && user.impersonator().is_none()
                    && user.agent_grant_id().is_none(),
                admin_scope: admin.enforced_domain_scope(),
                roles: admin.role_group_ids().len(),
                unconfined: admin.is_unconfined(),
                classes: admin.sod_enforced().then(|| admin.active_sod_classes()),
                permissions: admin.permissions(),
            }
            .require_direct_user(binding, |wanted| admin.global_any(wanted))
        })
    }

    fn check(
        &mut self,
        live: &Snapshot,
        batch: Batch,
        now: i64,
        authorize: impl FnOnce(Binding) -> Result<(), Denial>,
    ) -> Result<Decision, Denial> {
        if batch.binding != self.binding {
            return Err(Denial::InvalidScope);
        }
        self.observe(live)?;
        if !(self.last_now..=MAX_TIME).contains(&now)
            || !(0..=now).contains(&batch.youngest_retention_start)
        {
            return Err(Denial::InvalidTime);
        }
        if live.state != State::Active
            || live.hold != Some(Hold::None)
            || live.immutable != Some(false)
            || live.locked != Some(false)
        {
            return Err(Denial::Unavailable);
        }
        let policy = live.policy.ok_or(Denial::InvalidPolicy)?;
        if policy.binding != self.binding
            || !(1..=self.ceiling_days).contains(&policy.minimum_days)
            || !(1..=self.ceiling_bytes).contains(&policy.archive_quota_bytes)
            || batch.tag.id <= 0
            || batch.tag.action != Action::MoveToArchive
            || matches!(batch.tag.kind, TagKind::Rpt(_))
        {
            return Err(Denial::InvalidPolicy);
        }
        let days = batch
            .tag
            .retention_days
            .filter(|days| (1..=self.ceiling_days).contains(days))
            .ok_or(Denial::InvalidPolicy)?;
        let floor = self.held_floor.max(policy.minimum_days);
        let due_at = days
            .max(floor)
            .checked_mul(DAY)
            .and_then(|age| batch.youngest_retention_start.checked_add(age))
            .filter(|end| *end <= MAX_TIME)
            .ok_or(Denial::InvalidTime)?;
        if !(1..=MAX_BATCH_BYTES).contains(&batch.bytes) {
            return Err(Denial::InvalidBatch);
        }
        let projected_archive_bytes = live
            .archive_used_bytes
            .checked_add(batch.bytes)
            .ok_or(Denial::Overflow)?;
        if live.confirmed_capacity_bytes == 0
            || live.archive_used_bytes > live.confirmed_capacity_bytes
        {
            return Err(Denial::Unavailable);
        }
        authorize(self.binding)?;

        // A valid stricter minimum survives a full archive or a not-yet-due
        // batch. Invalid inputs and failed authorization cannot advance time.
        self.held_floor = floor;
        self.last_now = now;
        if now < due_at {
            return Err(Denial::NotDue);
        }
        if projected_archive_bytes >= policy.archive_quota_bytes
            || projected_archive_bytes > live.confirmed_capacity_bytes
        {
            return Err(Denial::ArchiveFull);
        }
        Ok(Decision {
            projected_archive_bytes,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::retention_tag_assign::DefaultFolder;

    const DUE: i64 = 7 + 2 * DAY;

    fn binding() -> Binding {
        Binding {
            tenant_id: 1,
            mailbox_id: MailboxId::new(2).unwrap(),
            actor_id: ActorId::new(3).unwrap(),
            generation: Generation(4),
        }
    }

    fn guard() -> ArchiveRetentionHoldGuard {
        ArchiveRetentionHoldGuard::new(binding(), 30, 100).unwrap()
    }

    fn policy() -> Policy {
        Policy {
            binding: binding(),
            minimum_days: 2,
            archive_quota_bytes: 100,
        }
    }

    fn live() -> Snapshot {
        Snapshot {
            binding: binding(),
            hold: Some(Hold::None),
            immutable: Some(false),
            locked: Some(false),
            state: State::Active,
            policy: Some(policy()),
            archive_used_bytes: 89,
            confirmed_capacity_bytes: 99,
        }
    }

    fn batch() -> Batch {
        Batch {
            binding: binding(),
            tag: Tag {
                id: 5,
                kind: TagKind::Default,
                action: Action::MoveToArchive,
                retention_days: Some(1),
            },
            youngest_retention_start: 7,
            bytes: 10,
        }
    }

    fn allow(b: Binding) -> Result<(), Denial> {
        assert!(b == binding());
        Ok(())
    }

    fn no_lookup(_: Binding) -> Result<(), Denial> {
        unreachable!("unexpected grant lookup")
    }

    #[test]
    fn rejects_invalid_bindings_and_ceilings() {
        let new = ArchiveRetentionHoldGuard::new;
        for b in [
            Binding {
                tenant_id: 0,
                ..binding()
            },
            Binding {
                generation: Generation(0),
                ..binding()
            },
        ] {
            assert!(matches!(new(b, 30, 100), Err(Denial::InvalidScope)));
        }
        for (days, bytes) in [(0, 100), (MAX_RETENTION_DAYS + 1, 100), (1, 0)] {
            assert!(matches!(
                new(binding(), days, bytes),
                Err(Denial::InvalidPolicy)
            ));
        }
    }

    #[test]
    fn foreign_evidence_cannot_set_or_read_a_fence() {
        for other in [
            Binding {
                tenant_id: 9,
                ..binding()
            },
            Binding {
                mailbox_id: MailboxId::new(9).unwrap(),
                ..binding()
            },
            Binding {
                actor_id: ActorId::new(9).unwrap(),
                ..binding()
            },
            Binding {
                generation: Generation(9),
                ..binding()
            },
        ] {
            let mut guard = guard();
            let held = Snapshot {
                binding: other,
                hold: Some(Hold::Discovery),
                ..live()
            };
            assert_eq!(guard.observe(&held), Err(Denial::InvalidScope));
            let mismatched = Batch {
                binding: other,
                ..batch()
            };
            let local_hold = Snapshot {
                binding: binding(),
                ..held
            };
            for snapshot in [live(), local_hold] {
                assert_eq!(
                    guard.check(&snapshot, mismatched, DUE, no_lookup),
                    Err(Denial::InvalidScope)
                );
            }
            assert!(guard.check(&live(), batch(), DUE, allow).is_ok());
            let revoked = Snapshot {
                state: State::Revoked,
                ..live()
            };
            assert_eq!(guard.observe(&revoked), Err(Denial::Revoked));
            assert_eq!(
                guard.check(&live(), mismatched, DUE, no_lookup),
                Err(Denial::InvalidScope)
            );
            assert_eq!(
                guard.check(&held, batch(), -1, no_lookup),
                Err(Denial::InvalidScope)
            );
            assert_eq!(guard.observe(&live()), Err(Denial::Revoked));
        }
    }

    #[test]
    fn protection_precedes_revocation_clock_policy_and_authorization() {
        let revoked = Snapshot {
            state: State::Revoked,
            policy: None,
            ..live()
        };
        let locked = Snapshot {
            locked: Some(true),
            ..revoked
        };
        let immutable = Snapshot {
            immutable: Some(true),
            ..locked
        };
        let purge = Batch {
            tag: Tag {
                action: Action::PermanentlyDelete,
                ..batch().tag
            },
            ..batch()
        };
        let mut escalating = guard();
        for (event, reason) in [
            (revoked, Denial::Revoked),
            (locked, Denial::Locked),
            (immutable, Denial::Immutable),
            (
                Snapshot {
                    hold: Some(Hold::Litigation),
                    ..immutable
                },
                Denial::LegalHold,
            ),
            (
                Snapshot {
                    hold: Some(Hold::Discovery),
                    ..live()
                },
                Denial::LegalHold,
            ),
        ] {
            assert_eq!(escalating.observe(&event), Err(reason));
            let mut guard = guard();
            assert_eq!(guard.check(&event, purge, -1, no_lookup), Err(reason));
            let later = Snapshot {
                state: State::Quarantined,
                ..live()
            };
            assert_eq!(
                guard.check(&later, batch(), i64::MAX, no_lookup),
                Err(reason)
            );
            assert_eq!(guard.check(&live(), batch(), DUE, no_lookup), Err(reason));
            assert_eq!(guard.observe(&revoked), Err(reason));
            assert_eq!((guard.held_floor, guard.last_now), (0, 0));
        }
    }

    #[test]
    fn incomplete_protection_and_quarantine_are_retryable() {
        let mut guard = guard();
        for snapshot in [
            Snapshot {
                hold: None,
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
            Snapshot {
                state: State::Quarantined,
                ..live()
            },
            Snapshot {
                state: State::Inactive,
                ..live()
            },
        ] {
            assert_eq!(
                guard.check(&snapshot, batch(), MAX_TIME, no_lookup),
                Err(Denial::Unavailable)
            );
        }
        assert_eq!(
            guard.check(&live(), batch(), DUE, allow),
            Ok(Decision {
                projected_archive_bytes: 99
            })
        );
    }

    #[test]
    fn invalid_policy_or_clock_cannot_raise_the_floor_or_advance_time() {
        let mut guard = guard();
        assert_eq!(
            guard.check(&live(), batch(), DUE - 1, allow),
            Err(Denial::NotDue)
        );
        for bad in [
            None,
            Some(Policy {
                minimum_days: 0,
                ..policy()
            }),
            Some(Policy {
                minimum_days: 31,
                ..policy()
            }),
            Some(Policy {
                archive_quota_bytes: 0,
                ..policy()
            }),
            Some(Policy {
                minimum_days: 30,
                archive_quota_bytes: 101,
                ..policy()
            }),
            Some(Policy {
                binding: Binding {
                    tenant_id: 8,
                    ..binding()
                },
                ..policy()
            }),
        ] {
            let invalid = Snapshot {
                policy: bad,
                ..live()
            };
            assert_eq!(
                guard.check(&invalid, batch(), MAX_TIME, no_lookup),
                Err(Denial::InvalidPolicy)
            );
        }
        let strict = Snapshot {
            policy: Some(Policy {
                minimum_days: 30,
                ..policy()
            }),
            ..live()
        };
        for now in [-1, DUE - 2, MAX_TIME + 1, i64::MAX] {
            assert_eq!(
                guard.check(&strict, batch(), now, no_lookup),
                Err(Denial::InvalidTime)
            );
        }
        for start in [-1, MAX_TIME, i64::MAX] {
            let invalid = Batch {
                youngest_retention_start: start,
                ..batch()
            };
            assert_eq!(
                guard.check(&strict, invalid, MAX_TIME, no_lookup),
                Err(Denial::InvalidTime)
            );
        }
        assert_eq!(
            guard.check(&strict, batch(), MAX_TIME, |_| Err(Denial::Forbidden)),
            Err(Denial::Forbidden)
        );
        assert_eq!((guard.held_floor, guard.last_now), (2, DUE - 1));
        assert!(guard.check(&live(), batch(), DUE, allow).is_ok());
        assert_eq!(
            guard.check(&strict, batch(), DUE, allow),
            Err(Denial::NotDue)
        );
        assert_eq!(
            guard.check(&live(), batch(), DUE, allow),
            Err(Denial::NotDue)
        );
        assert!(guard.check(&live(), batch(), 7 + 30 * DAY, allow).is_ok());
    }

    #[test]
    fn only_due_archive_tags_are_admitted_and_tag_age_is_not_a_mailbox_floor() {
        let tag = batch().tag;
        let mut guard = guard();
        for invalid in [
            Tag { id: 0, ..tag },
            Tag {
                kind: TagKind::Rpt(DefaultFolder::Inbox),
                ..tag
            },
            Tag {
                action: Action::PermanentlyDelete,
                ..tag
            },
            Tag {
                action: Action::DeleteAndAllowRecovery,
                ..tag
            },
            Tag {
                action: Action::MarkAsPastRetentionLimit,
                ..tag
            },
            Tag {
                retention_days: None,
                ..tag
            },
            Tag {
                retention_days: Some(0),
                ..tag
            },
            Tag {
                retention_days: Some(31),
                ..tag
            },
        ] {
            let candidate = Batch {
                tag: invalid,
                ..batch()
            };
            assert_eq!(
                guard.check(&live(), candidate, MAX_TIME, no_lookup),
                Err(Denial::InvalidPolicy)
            );
        }
        let personal = Batch {
            tag: Tag {
                kind: TagKind::Personal,
                retention_days: Some(3),
                ..tag
            },
            ..batch()
        };
        assert_eq!(
            guard.check(&live(), personal, DUE, allow),
            Err(Denial::NotDue)
        );
        assert!(guard.check(&live(), batch(), DUE, allow).is_ok());
        assert!(guard.check(&live(), personal, DUE + DAY, allow).is_ok());
    }

    #[test]
    fn checked_projection_respects_inclusive_receive_limit_and_confirmed_space() {
        let mut guard = guard();
        for bytes in [0, MAX_BATCH_BYTES + 1] {
            let invalid = Batch { bytes, ..batch() };
            assert_eq!(
                guard.check(&live(), invalid, DUE, no_lookup),
                Err(Denial::InvalidBatch)
            );
        }
        let overflow = Snapshot {
            archive_used_bytes: u64::MAX,
            ..live()
        };
        assert_eq!(
            guard.check(&overflow, batch(), MAX_TIME, no_lookup),
            Err(Denial::Overflow)
        );
        for confirmed_capacity_bytes in [0, 88] {
            let inconsistent = Snapshot {
                confirmed_capacity_bytes,
                ..live()
            };
            assert_eq!(
                guard.check(&inconsistent, batch(), MAX_TIME, no_lookup),
                Err(Denial::Unavailable)
            );
        }
        assert_eq!((guard.held_floor, guard.last_now), (0, 0));
        for full in [
            Snapshot {
                archive_used_bytes: 90,
                confirmed_capacity_bytes: 200,
                ..live()
            },
            Snapshot {
                confirmed_capacity_bytes: 98,
                ..live()
            },
        ] {
            assert_eq!(
                guard.check(&full, batch(), DUE, allow),
                Err(Denial::ArchiveFull)
            );
        }
        let admitted = guard.check(&live(), batch(), DUE, allow).unwrap();
        assert_eq!(
            format!("{admitted:?}"),
            "Decision { projected_archive_bytes: 99 }"
        );
    }

    #[test]
    fn system_permissions_match_the_canonical_catalog() {
        let (_, source) = include_str!("../../admin-identity/src/roles.rs")
            .split_once("const PERM_CLASSES:")
            .unwrap();
        let (table, _) = source.split_once("];").unwrap();
        let system: BTreeSet<_> = table
            .lines()
            .filter_map(|row| row.split_once(", &["))
            .filter(|(_, classes)| classes.contains("\"system\""))
            .map(|(name, _)| name.split('"').nth(1).unwrap())
            .collect();
        assert_eq!(system, SYSTEM_PERMISSIONS.iter().copied().collect());
    }

    #[test]
    fn direct_session_exact_system_grants_and_ou_reach_are_required() {
        let b = binding();
        let identity = (b.actor_id, b.generation);
        let system = BTreeSet::from(["system".to_owned()]);
        let permissions = BTreeSet::from(["users.create".to_owned()]);
        let actor = Session {
            user: identity,
            admin: identity,
            domain: Some(b.tenant_id),
            direct: true,
            admin_scope: Some(b.tenant_id),
            roles: 1,
            unconfined: true,
            classes: Some(&system),
            permissions: &permissions,
        };
        let denied = |s: Session<'_>| {
            assert_eq!(
                s.require_direct_user(b, |_| unreachable!()),
                Err(Denial::Forbidden)
            );
        };
        let stale = (b.actor_id, Generation(0));
        let foreign = (ActorId::new(9).unwrap(), b.generation);
        for invalid in [
            Session {
                user: foreign,
                admin: foreign,
                ..actor
            },
            Session {
                admin: foreign,
                ..actor
            },
            Session {
                user: stale,
                admin: stale,
                ..actor
            },
            Session {
                admin: stale,
                ..actor
            },
            Session {
                direct: false,
                ..actor
            },
            Session {
                domain: None,
                ..actor
            },
            Session {
                domain: Some(9),
                ..actor
            },
            Session {
                admin_scope: Some(9),
                ..actor
            },
            Session { roles: 0, ..actor },
            Session {
                unconfined: false,
                ..actor
            },
            Session {
                classes: None,
                ..actor
            },
        ] {
            denied(invalid);
        }
        for classes in [
            BTreeSet::new(),
            BTreeSet::from(["security".into()]),
            BTreeSet::from(["system".into(), "audit".into()]),
        ] {
            denied(Session {
                classes: Some(&classes),
                ..actor
            });
        }
        for p in [
            "users.impersonate",
            "users.create.extra",
            "compliance.write",
            "audit.read",
            "users.suspend",
        ] {
            let mixed = BTreeSet::from([p.into(), "users.create".into()]);
            denied(Session {
                permissions: &mixed,
                ..actor
            });
        }
        denied(Session {
            permissions: &BTreeSet::from(["users.read".into()]),
            ..actor
        });
        assert_eq!(actor.require_direct_user(b, |_| unreachable!()), Ok(()));
        for scoped in [
            Session { roles: 2, ..actor },
            Session {
                admin_scope: None,
                ..actor
            },
        ] {
            assert_eq!(
                scoped.require_direct_user(b, |_| false),
                Err(Denial::Forbidden)
            );
            assert_eq!(
                scoped.require_direct_user(b, |wanted| wanted == ["users.create"]),
                Ok(())
            );
        }
        let all = SYSTEM_PERMISSIONS
            .iter()
            .copied()
            .map(String::from)
            .collect();
        assert_eq!(
            Session {
                permissions: &all,
                ..actor
            }
            .require_direct_user(b, |_| false),
            Ok(())
        );
    }
}
