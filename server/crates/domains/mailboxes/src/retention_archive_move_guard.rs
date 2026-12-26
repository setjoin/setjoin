//! Eligibility for one server-issued retention move batch. Resolve the effective
//! tag, original retention starts, holds and destination from trusted storage.
//! Keep one guard across retries. Never reuse an attempt for different items.
//! Recheck under the move lock. Quota admission and audited source removal
//! remain separate checks in `archive_move_quota_guard`.
#![forbid(unsafe_code)]

use crate::archive_mailbox_policy::{Binding, Mailbox, State};
use crate::archive_move_quota_guard::{Attempt, MAX_BATCH_ITEMS};
use crate::mailbox_quota::Store;
use crate::recoverable_items::Hold;
use crate::retention_tag_assign::{Action, Tag, TagKind, MAX_RETENTION_DAYS};
use setjoin_authz::principals::{AdminPrincipal, UserPrincipal};
use setjoin_contracts::ids::{ActorId, Generation};
use std::collections::{BTreeSet, HashMap};

const DAY: i64 = 86_400;
const MAX_TIME: i64 = 253_402_300_799; // Last Unix second of year 9999.

/// Both paths only inspect eligibility under an already assigned policy.
#[derive(Clone, Copy)]
pub enum Access {
    Compliance,
    Mailbox,
}

#[derive(Clone, Copy)]
pub struct Policy {
    pub binding: Binding,
    pub tag: Tag,
    pub enabled: bool,
}

#[derive(Clone, Copy)]
pub struct Item {
    pub mailbox: Mailbox,
    pub message_id: i64,
    pub tag_id: i64,
    pub retention_start: i64,
}

#[derive(Clone, Copy)]
pub struct Snapshot<'a> {
    pub attempt: Attempt,
    pub archive_state: State,
    pub source_store: Store,
    pub target_store: Store,
    pub source_deleted: bool,
    pub target_deleted: bool,
    /// Effective across both mailboxes and every item in the attempt.
    /// Any known hold wins even on a partial read. Only complete coverage
    /// can produce Some(Hold::None).
    pub hold: Option<Hold>,
    /// Any matching durable archive receipt for these source IDs. Only a
    /// complete read under the move lock can establish Some(false).
    pub already_archived: Option<bool>,
    pub policy: Policy,
    pub items: &'a [Item],
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    Forbidden,
    InvalidScope,
    Revoked,
    LegalHold,
    UnknownHold,
    Unavailable,
    InvalidPolicy,
    InvalidTime,
    InvalidBatch,
    DuplicateId,
    AlreadyArchived,
    NotDue,
    AllocationFailed,
}

struct Authority<'a> {
    user: (ActorId, Generation),
    admin: (ActorId, Generation),
    guest: bool,
    impersonated: bool,
    agent: bool,
    tenant: Option<i64>,
    scope: Option<i64>,
    unconfined: bool,
    roles: usize,
    sod: Option<&'a BTreeSet<String>>,
}

impl Authority<'_> {
    fn require_direct_user(
        &self,
        tenant: i64,
        access: Access,
        granted: impl FnOnce(&str, bool) -> bool,
    ) -> Result<(), Denial> {
        let (permission, class) = match access {
            Access::Compliance => ("compliance.write", "security"),
            Access::Mailbox => ("users.create", "system"),
        };
        if self.user != self.admin
            || self.user.1 == Generation(0)
            || self.guest
            || self.impersonated
            || self.agent
            || self.tenant != Some(tenant)
            || self.scope.is_some_and(|scope| scope != tenant)
            || !self.unconfined
            || self.roles == 0
            || self.sod.is_some_and(|classes| classes.len() != 1 || !classes.contains(class))
            // An unrelated unrestricted role cannot lift another role's OU limit.
            || !granted(permission, self.roles > 1)
        {
            return Err(Denial::Forbidden);
        }
        Ok(())
    }
}

impl Policy {
    fn days(self, binding: Binding) -> Result<i64, Denial> {
        if self.binding != binding
            || !self.enabled
            || self.tag.id <= 0
            || self.tag.action != Action::MoveToArchive
            || matches!(self.tag.kind, TagKind::Rpt(_))
        {
            return Err(Denial::InvalidPolicy);
        }
        self.tag
            .retention_days
            .filter(|days| (1..=MAX_RETENTION_DAYS).contains(days))
            .ok_or(Denial::InvalidPolicy)
    }
}

pub struct RetentionArchiveMoveGuard {
    attempt: Attempt,
    tag_id: i64,
    tag_kind: TagKind,
    held_floor: i64,
    // Pin source IDs and original starts on the first valid observation,
    // including a batch that is not due yet. Row order is immaterial.
    starts: Option<HashMap<i64, i64>>,
    terminal: Option<Denial>,
}

impl RetentionArchiveMoveGuard {
    /// Pin the directory binding and approved minimum age before any retries.
    pub fn new(attempt: Attempt, policy: Policy) -> Result<Self, Denial> {
        let Binding {
            primary,
            archive,
            generation,
        } = attempt.binding;
        if primary.tenant_id <= 0
            || primary.mailbox_id <= 0
            || archive.tenant_id != primary.tenant_id
            || archive.mailbox_id <= 0
            || archive == primary
            || generation == 0
            || attempt.operation_id == [0; 16]
        {
            return Err(Denial::InvalidScope);
        }
        Ok(Self {
            attempt,
            tag_id: policy.tag.id,
            tag_kind: policy.tag.kind,
            held_floor: policy.days(attempt.binding)?,
            starts: None,
            terminal: None,
        })
    }

    /// Supply fresh principals from the same session on every evaluation.
    /// Success covers the complete batch and authorizes no write.
    pub fn evaluate(
        &mut self,
        user: &UserPrincipal,
        admin: &AdminPrincipal,
        access: Access,
        live: &Snapshot<'_>,
        now: i64,
    ) -> Result<(), Denial> {
        Authority {
            user: (user.user(), user.generation()),
            admin: (admin.actor(), admin.generation()),
            guest: user.is_guest(),
            impersonated: user.impersonator().is_some(),
            agent: user.agent_grant_id().is_some(),
            tenant: user.domain_id(),
            scope: admin.enforced_domain_scope(),
            unconfined: admin.is_unconfined(),
            roles: admin.role_group_ids().len(),
            sod: admin.sod_enforced().then(|| admin.active_sod_classes()),
        }
        .require_direct_user(
            self.attempt.binding.primary.tenant_id,
            access,
            |permission, multi| {
                admin.require_permission(permission).is_ok()
                    && (!multi || admin.global_any(&[permission]))
            },
        )?;
        self.check(live, now)
    }

    fn check(&mut self, live: &Snapshot<'_>, now: i64) -> Result<(), Denial> {
        if live.attempt != self.attempt {
            return Err(Denial::InvalidScope);
        }
        // A bad clock, unreadable policy or inactive store cannot mask a
        // terminal observation. Preserve the first reason across retries.
        if self.terminal.is_none() {
            if live.archive_state == State::Revoked || live.source_deleted || live.target_deleted {
                self.terminal = Some(Denial::Revoked);
            } else if matches!(live.hold, Some(Hold::Litigation | Hold::Discovery)) {
                self.terminal = Some(Denial::LegalHold);
            } else if live.already_archived == Some(true) {
                self.terminal = Some(Denial::AlreadyArchived);
            }
        }
        if let Some(reason) = self.terminal {
            return Err(reason);
        }
        if !(0..=MAX_TIME).contains(&now) {
            return Err(Denial::InvalidTime);
        }
        if live.hold != Some(Hold::None) {
            return Err(Denial::UnknownHold);
        }
        if live.already_archived != Some(false)
            || live.archive_state != State::Active
            || live.source_store != Store::Primary
            || live.target_store != Store::InPlaceArchive
        {
            return Err(Denial::Unavailable);
        }
        if live.policy.tag.id != self.tag_id || live.policy.tag.kind != self.tag_kind {
            return Err(Denial::InvalidPolicy);
        }
        let days = live.policy.days(self.attempt.binding)?.max(self.held_floor);
        let age = days.checked_mul(DAY).ok_or(Denial::InvalidTime)?;
        if !(1..=MAX_BATCH_ITEMS).contains(&live.items.len()) {
            return Err(Denial::InvalidBatch);
        }

        let mut due_at = 0;
        for item in live.items {
            if item.mailbox != self.attempt.binding.primary || item.tag_id != self.tag_id {
                return Err(Denial::InvalidScope);
            }
            if item.message_id <= 0 {
                return Err(Denial::InvalidBatch);
            }
            if !(0..=now).contains(&item.retention_start) {
                return Err(Denial::InvalidTime);
            }
            let deadline = item
                .retention_start
                .checked_add(age)
                .filter(|end| *end <= MAX_TIME)
                .ok_or(Denial::InvalidTime)?;
            due_at = due_at.max(deadline);
        }
        let mut starts = HashMap::new();
        starts
            .try_reserve(live.items.len())
            .map_err(|_| Denial::AllocationFailed)?;
        for item in live.items {
            if starts
                .insert(item.message_id, item.retention_start)
                .is_some()
            {
                return Err(Denial::DuplicateId);
            }
        }
        match &self.starts {
            Some(pinned) if pinned != &starts => return Err(Denial::InvalidBatch),
            None => self.starts = Some(starts),
            Some(_) => {}
        }
        // Only a fully validated batch can tighten the age on later retries.
        self.held_floor = days;
        if now < due_at {
            return Err(Denial::NotDue);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::retention_tag_assign::DefaultFolder;

    const PRIMARY: Mailbox = Mailbox {
        tenant_id: 1,
        mailbox_id: 2,
    };
    const ARCHIVE: Mailbox = Mailbox {
        mailbox_id: 3,
        ..PRIMARY
    };
    const BINDING: Binding = Binding {
        primary: PRIMARY,
        archive: ARCHIVE,
        generation: 1,
    };
    const ATTEMPT: Attempt = Attempt {
        binding: BINDING,
        operation_id: [1; 16],
    };
    const TAG: Tag = Tag {
        id: 4,
        kind: TagKind::Default,
        action: Action::MoveToArchive,
        retention_days: Some(2),
    };
    const POLICY: Policy = Policy {
        binding: BINDING,
        tag: TAG,
        enabled: true,
    };
    const ITEM: Item = Item {
        mailbox: PRIMARY,
        message_id: 5,
        tag_id: TAG.id,
        retention_start: 10,
    };
    const SECOND: Item = Item {
        message_id: 6,
        retention_start: 0,
        ..ITEM
    };
    const DUE: i64 = ITEM.retention_start + 2 * DAY;
    const LIVE: Snapshot<'static> = Snapshot {
        attempt: ATTEMPT,
        archive_state: State::Active,
        source_store: Store::Primary,
        target_store: Store::InPlaceArchive,
        source_deleted: false,
        target_deleted: false,
        hold: Some(Hold::None),
        already_archived: Some(false),
        policy: POLICY,
        items: &[ITEM, SECOND],
    };

    fn guard() -> RetentionArchiveMoveGuard {
        RetentionArchiveMoveGuard::new(ATTEMPT, POLICY).expect("trusted binding")
    }

    fn with_days(days: i64) -> Snapshot<'static> {
        Snapshot {
            policy: Policy {
                tag: Tag {
                    retention_days: Some(days),
                    ..TAG
                },
                ..POLICY
            },
            ..LIVE
        }
    }

    #[test]
    fn direct_same_session_and_tenant_precede_grant_lookup() {
        let identity = (ActorId::new(7).unwrap(), Generation(1));
        let actor = Authority {
            user: identity,
            admin: identity,
            guest: false,
            agent: false,
            impersonated: false,
            tenant: Some(1),
            scope: Some(1),
            unconfined: true,
            roles: 1,
            sod: None,
        };
        let zero = (identity.0, Generation(0));
        for denied in [
            Authority {
                guest: true,
                ..actor
            },
            Authority {
                impersonated: true,
                ..actor
            },
            Authority {
                agent: true,
                ..actor
            },
            Authority {
                user: zero,
                admin: zero,
                ..actor
            },
            Authority {
                admin: (identity.0, Generation(2)),
                ..actor
            },
            Authority {
                admin: (ActorId::new(8).unwrap(), identity.1),
                ..actor
            },
            Authority {
                tenant: None,
                ..actor
            },
            Authority {
                tenant: Some(2),
                ..actor
            },
            Authority {
                scope: Some(2),
                ..actor
            },
            Authority {
                unconfined: false,
                ..actor
            },
            Authority { roles: 0, ..actor },
        ] {
            assert_eq!(
                denied.require_direct_user(1, Access::Compliance, |_, _| unreachable!()),
                Err(Denial::Forbidden)
            );
        }
    }

    #[test]
    fn exact_permission_class_and_unrestricted_assignment_must_coincide() {
        let identity = (ActorId::new(7).unwrap(), Generation(1));
        for (access, permission, class) in [
            (Access::Compliance, "compliance.write", "security"),
            (Access::Mailbox, "users.create", "system"),
        ] {
            let classes = BTreeSet::from([class.to_owned()]);
            let mixed = BTreeSet::from([class.to_owned(), "audit".into()]);
            let wrong = BTreeSet::from(["audit".into()]);
            let empty = BTreeSet::new();
            let check = |sod, roles, global| {
                Authority {
                    user: identity,
                    admin: identity,
                    guest: false,
                    agent: false,
                    impersonated: false,
                    tenant: Some(1),
                    scope: None,
                    unconfined: true,
                    roles,
                    sod,
                }
                .require_direct_user(1, access, |p, multi| p == permission && (!multi || global))
            };
            assert_eq!(check(Some(&classes), 1, false), Ok(()));
            assert_eq!(check(Some(&classes), 2, false), Err(Denial::Forbidden));
            assert_eq!(check(Some(&classes), 2, true), Ok(()));
            assert_eq!(check(None, 2, false), Err(Denial::Forbidden));
            for invalid in [&mixed, &wrong, &empty] {
                assert_eq!(check(Some(invalid), 1, true), Err(Denial::Forbidden));
            }
        }
    }

    #[test]
    fn refuse_invalid_bindings_and_isolate_foreign_evidence() {
        for binding in [
            Binding {
                generation: 0,
                ..BINDING
            },
            Binding {
                archive: PRIMARY,
                ..BINDING
            },
            Binding {
                archive: Mailbox {
                    tenant_id: 2,
                    ..ARCHIVE
                },
                ..BINDING
            },
            Binding {
                archive: Mailbox {
                    mailbox_id: 0,
                    ..ARCHIVE
                },
                ..BINDING
            },
            Binding {
                primary: Mailbox {
                    mailbox_id: -1,
                    ..PRIMARY
                },
                ..BINDING
            },
        ] {
            assert!(matches!(
                RetentionArchiveMoveGuard::new(
                    Attempt { binding, ..ATTEMPT },
                    Policy { binding, ..POLICY }
                ),
                Err(Denial::InvalidScope)
            ));
        }
        assert!(RetentionArchiveMoveGuard::new(
            Attempt {
                operation_id: [0; 16],
                ..ATTEMPT
            },
            POLICY
        )
        .is_err());
        let mut guard = guard();
        for binding in [
            Binding {
                generation: 2,
                ..BINDING
            },
            Binding {
                primary: Mailbox {
                    mailbox_id: 9,
                    ..PRIMARY
                },
                ..BINDING
            },
            Binding {
                archive: Mailbox {
                    mailbox_id: 9,
                    ..ARCHIVE
                },
                ..BINDING
            },
            Binding {
                archive: Mailbox {
                    tenant_id: 2,
                    ..ARCHIVE
                },
                ..BINDING
            },
        ] {
            let foreign = Snapshot {
                attempt: Attempt { binding, ..ATTEMPT },
                archive_state: State::Revoked,
                hold: Some(Hold::Discovery),
                ..LIVE
            };
            assert_eq!(guard.check(&foreign, -1), Err(Denial::InvalidScope));
            let wrong_policy = Snapshot {
                policy: Policy { binding, ..POLICY },
                ..LIVE
            };
            assert_eq!(guard.check(&wrong_policy, DUE), Err(Denial::InvalidPolicy));
        }
        let other = Snapshot {
            attempt: Attempt {
                operation_id: [2; 16],
                ..ATTEMPT
            },
            hold: Some(Hold::Litigation),
            ..LIVE
        };
        assert_eq!(guard.check(&other, DUE), Err(Denial::InvalidScope));
        assert_eq!(guard.check(&LIVE, DUE), Ok(()));
    }

    #[test]
    fn first_terminal_reason_survives_bad_clock_bad_policy_and_later_clear_reads() {
        for (event, reason) in [
            (
                Snapshot {
                    hold: Some(Hold::Litigation),
                    ..LIVE
                },
                Denial::LegalHold,
            ),
            (
                Snapshot {
                    hold: Some(Hold::Discovery),
                    ..LIVE
                },
                Denial::LegalHold,
            ),
            (
                Snapshot {
                    archive_state: State::Revoked,
                    ..LIVE
                },
                Denial::Revoked,
            ),
            (
                Snapshot {
                    target_deleted: true,
                    ..LIVE
                },
                Denial::Revoked,
            ),
            (
                Snapshot {
                    source_deleted: true,
                    ..LIVE
                },
                Denial::Revoked,
            ),
            (
                Snapshot {
                    already_archived: Some(true),
                    ..LIVE
                },
                Denial::AlreadyArchived,
            ),
        ] {
            let mut guard = guard();
            let bad = Snapshot {
                policy: with_days(i64::MAX).policy,
                target_store: Store::Primary,
                items: &[],
                ..event
            };
            assert_eq!(guard.check(&bad, -1), Err(reason));
            assert_eq!(guard.held_floor, 2);
            let later = Snapshot {
                archive_state: State::Disabled,
                hold: None,
                ..LIVE
            };
            assert_eq!(guard.check(&later, -1), Err(reason));
            assert_eq!(guard.check(&later, DUE), Err(reason));
            assert_eq!(guard.check(&LIVE, DUE), Err(reason));
            let revoked = Snapshot {
                archive_state: State::Revoked,
                ..LIVE
            };
            assert_eq!(guard.check(&revoked, DUE), Err(reason));
        }
    }

    #[test]
    fn requires_positive_evidence_of_active_archive_and_clear_source() {
        let mut guard = guard();
        for live in [
            Snapshot {
                archive_state: State::Disabled,
                ..LIVE
            },
            Snapshot {
                archive_state: State::Unprovisioned,
                ..LIVE
            },
            Snapshot {
                source_store: Store::InPlaceArchive,
                ..LIVE
            },
            Snapshot {
                source_store: Store::RecoverableItems,
                ..LIVE
            },
            Snapshot {
                target_store: Store::Primary,
                ..LIVE
            },
            Snapshot {
                target_store: Store::RecoverableItems,
                ..LIVE
            },
            Snapshot {
                already_archived: None,
                ..LIVE
            },
        ] {
            assert_eq!(guard.check(&live, DUE), Err(Denial::Unavailable));
        }
        assert_eq!(
            guard.check(&Snapshot { hold: None, ..LIVE }, DUE),
            Err(Denial::UnknownHold)
        );
        assert_eq!(guard.check(&LIVE, DUE), Ok(()));
    }

    #[test]
    fn youngest_item_is_due_at_the_exact_second_and_age_never_shortens() {
        let mut guard = guard();
        assert_eq!(guard.check(&LIVE, -1), Err(Denial::InvalidTime));
        assert_eq!(guard.check(&LIVE, i64::MAX), Err(Denial::InvalidTime));
        assert_eq!(guard.check(&with_days(1), DUE - 1), Err(Denial::NotDue));
        assert_eq!(guard.check(&LIVE, DUE), Ok(()));
        assert_eq!(guard.check(&with_days(3), DUE), Err(Denial::NotDue));
        assert_eq!(guard.check(&LIVE, DUE + DAY - 1), Err(Denial::NotDue));
        assert_eq!(guard.check(&LIVE, DUE + DAY), Ok(()));
        assert_eq!(
            guard.check(&with_days(MAX_RETENTION_DAYS), MAX_TIME),
            Ok(())
        );
    }

    #[test]
    fn a_retry_cannot_replace_an_item_or_backdate_the_youngest() {
        let mut guard = guard();
        assert_eq!(guard.check(&LIVE, DUE - 1), Err(Denial::NotDue));
        for changed in [
            Item {
                message_id: 7,
                ..ITEM
            },
            Item {
                retention_start: 0,
                ..ITEM
            },
        ] {
            let items = [changed, SECOND];
            let retry = Snapshot {
                items: &items,
                ..with_days(30)
            };
            assert_eq!(guard.check(&retry, DUE), Err(Denial::InvalidBatch));
        }
        let reversed = Snapshot {
            items: &[SECOND, ITEM],
            ..LIVE
        };
        assert_eq!(guard.check(&reversed, DUE), Ok(()));
    }

    #[test]
    fn rejected_policy_and_invalid_times_cannot_raise_the_floor() {
        let mut guard = guard();
        for tag in [
            Tag { id: 0, ..TAG },
            Tag { id: 9, ..TAG },
            Tag {
                action: Action::PermanentlyDelete,
                ..TAG
            },
            Tag {
                kind: TagKind::Rpt(DefaultFolder::Inbox),
                ..TAG
            },
            Tag {
                retention_days: None,
                ..TAG
            },
            with_days(-1).policy.tag,
            with_days(0).policy.tag,
            with_days(MAX_RETENTION_DAYS + 1).policy.tag,
            with_days(i64::MAX).policy.tag,
        ] {
            let live = Snapshot {
                policy: Policy { tag, ..POLICY },
                ..LIVE
            };
            assert_eq!(guard.check(&live, DUE), Err(Denial::InvalidPolicy));
        }
        let disabled = Snapshot {
            policy: Policy {
                enabled: false,
                ..POLICY
            },
            ..LIVE
        };
        assert_eq!(guard.check(&disabled, DUE), Err(Denial::InvalidPolicy));
        for (retention_start, now) in [
            (-1, DUE),
            (DUE + 1, DUE),
            (MAX_TIME, MAX_TIME),
            (i64::MAX, MAX_TIME),
        ] {
            let items = [Item {
                retention_start,
                ..ITEM
            }];
            let live = Snapshot {
                items: &items,
                ..with_days(30)
            };
            assert_eq!(guard.check(&live, now), Err(Denial::InvalidTime));
        }
        assert_eq!(guard.check(&with_days(30), -1), Err(Denial::InvalidTime));
        assert_eq!(guard.check(&LIVE, DUE), Ok(()));
    }

    #[test]
    fn batch_is_bounded_tenant_scoped_and_unique_by_source_id() {
        let mut guard = guard();
        let mut check = |items: &[Item]| guard.check(&Snapshot { items, ..LIVE }, DUE);
        assert_eq!(check(&[]), Err(Denial::InvalidBatch));
        assert_eq!(
            check(&[ITEM; MAX_BATCH_ITEMS + 1]),
            Err(Denial::InvalidBatch)
        );
        assert_eq!(
            check(&[
                ITEM,
                Item {
                    message_id: 0,
                    ..SECOND
                }
            ]),
            Err(Denial::InvalidBatch)
        );
        assert_eq!(
            check(&[
                ITEM,
                Item {
                    mailbox: ARCHIVE,
                    ..SECOND
                }
            ]),
            Err(Denial::InvalidScope)
        );
        assert_eq!(
            check(&[
                ITEM,
                Item {
                    tag_id: 8,
                    ..SECOND
                }
            ]),
            Err(Denial::InvalidScope)
        );
        assert_eq!(
            check(&[
                ITEM,
                SECOND,
                Item {
                    retention_start: 1,
                    ..ITEM
                }
            ]),
            Err(Denial::DuplicateId)
        );
        let mut full = [ITEM; MAX_BATCH_ITEMS];
        for (id, item) in (1_i64..).zip(&mut full) {
            item.message_id = id;
        }
        assert_eq!(check(&full), Ok(()));
    }
}
