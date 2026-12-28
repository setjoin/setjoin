//! Stage B (#1568, EX13-20). Resolve the exact deleted UID set before admission.
//! Keep authority, policy, versions and holds locked through the reducer
//! transaction. Apply one batch, check its effects before commit and roll back
//! on any error. Emit IMAP removals only after a known commit.
#![forbid(unsafe_code)]

pub use crate::expunge_batch_fence_guard::{Binding, MAX_BATCH_UIDS};
use crate::namespace_acl_guard::Guard as Namespace;
use crate::select_mailbox_acl_guard::{Selection, Snapshot};
use crate::shared_namespace::Permission;
use setjoin_authz::principals::{MailboxPrincipal, UserPrincipal};
use setjoin_contracts::ids::{Generation, MessageId, VersionId};
use std::collections::BTreeSet;
use std::fmt;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    AccessDenied,
    InvalidBatch,
    MissingEvidence,
    Protected,
    InvalidRetention,
    RetentionActive,
    InvalidUsage,
    QuotaReached,
    UnexpectedEffects,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Operation {
    /// EXPUNGE, UID EXPUNGE or the deletion side of read-write CLOSE.
    Expunge,
    /// Separately authorized permanent removal from Recoverable Items.
    Purge,
}

/// Original folder membership and immutable version, including for a later purge.
#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Target {
    pub binding: Binding,
    pub uid: u32,
    pub message_id: MessageId,
    pub version_id: VersionId,
}

/// Effective protections for this exact version. In-Place includes matching
/// queries. Unknown membership must remain None.
#[derive(Clone, Copy, Eq, PartialEq)]
pub struct HoldSnapshot {
    pub target: Target,
    pub legal_hold: Option<bool>,
    pub litigation_hold: Option<bool>,
    pub in_place_hold: Option<bool>,
    pub worm: Option<bool>,
    pub delete_protected_version: Option<bool>,
}

impl HoldSnapshot {
    fn check(self, operation: Operation) -> Result<(), Denial> {
        let evidence = [
            self.legal_hold,
            self.litigation_hold,
            self.in_place_hold,
            self.worm,
            self.delete_protected_version,
        ];
        if operation == Operation::Purge && evidence.contains(&Some(true)) {
            return Err(Denial::Protected);
        }
        if evidence.contains(&None) {
            return Err(Denial::MissingEvidence);
        }
        Ok(())
    }
}

#[derive(Clone, Copy)]
pub enum Source {
    Selected {
        deleted: bool,
    },
    /// Only Recoverable Items/Deletions is eligible. Preserve the original
    /// deadline even if the current policy has since become shorter.
    Deletions {
        deleted_at: i64,
        retain_until: i64,
    },
}

#[derive(Clone, Copy)]
pub struct Row {
    pub target: Target,
    pub source: Source,
    pub bytes: u64,
    pub holds: Option<HoldSnapshot>,
}

/// One complete locked read, independent of the requested targets. Supply
/// None for missing policy or usage. Times are UTC Unix seconds.
#[derive(Clone, Copy)]
pub struct Live<'a> {
    pub binding: Binding,
    pub active: bool,
    pub purge_allowed: bool,
    pub now: i64,
    pub retention_seconds: u64,
    /// All Recoverable Items folders and outstanding reservations.
    pub used_bytes: u64,
    pub quota_bytes: u64,
    pub rows: &'a [Row],
}

#[derive(Clone, Copy)]
pub struct Request<'a> {
    pub operation: Operation,
    /// Exact resolved targets in increasing membership UID order.
    pub targets: &'a [Target],
}

pub struct Guard<'s> {
    selected: &'s Selection,
    binding: Binding,
}

fn validate_binding(binding: Binding) -> Result<(), Denial> {
    let folder = binding.folder;
    if folder.tenant_id <= 0
        || folder.key.user_id <= 0
        || folder.key.mailbox_id <= 0
        || folder.key.tag_id <= 0
        || binding.uid_validity == 0
        || binding.generation == Generation(0)
    {
        return Err(Denial::AccessDenied);
    }
    Ok(())
}

fn require_owner(
    binding: Binding,
    user: &UserPrincipal,
    mailbox: &MailboxPrincipal,
) -> Result<(), Denial> {
    let folder = binding.folder;
    if user.domain_id() != Some(folder.tenant_id)
        || user.user().get() != folder.key.user_id
        || user.generation() != binding.generation
        || user.is_guest()
        || user.impersonator().is_some()
        || user.agent_grant_id().is_some()
        || mailbox.actor() != user.user()
        || mailbox.mailbox().get() != folder.key.mailbox_id
        || mailbox.generation() != binding.generation
        || mailbox.impersonator().is_some()
        || mailbox.agent_grant_id().is_some()
        || !mailbox.authority().is_owner()
        || mailbox.require_mutate().is_err()
    {
        return Err(Denial::AccessDenied);
    }
    Ok(())
}

impl<'s> Guard<'s> {
    /// Pin the authenticated generation at selection time.
    pub fn new(
        selected: &'s Selection,
        user: &UserPrincipal,
        mailbox: &MailboxPrincipal,
    ) -> Result<Self, Denial> {
        let binding = Binding {
            folder: selected.folder(),
            uid_validity: selected.checkpoint().uid_validity,
            generation: user.generation(),
        };
        validate_binding(binding)?;
        require_owner(binding, user, mailbox)?;
        if selected.is_read_only() {
            return Err(Denial::AccessDenied);
        }
        Ok(Self { selected, binding })
    }

    /// Supply fresh principals and ACLs even on retry. Empty UID matches
    /// need no reducer call and cannot produce a mutation plan.
    pub fn admit<'a>(
        &'a self,
        user: &UserPrincipal,
        mailbox: &MailboxPrincipal,
        session: &Namespace<'_>,
        current: &Snapshot<'_>,
        request: Request<'a>,
        live: Option<Live<'a>>,
    ) -> Result<Plan<'a>, Denial> {
        require_owner(self.binding, user, mailbox)?;
        self.check_selection(session, current)?;
        plan(self.binding, request, live)
    }

    fn check_selection(
        &self,
        session: &Namespace<'_>,
        current: &Snapshot<'_>,
    ) -> Result<(), Denial> {
        if current.mailbox.owner_user_id != Some(self.binding.folder.key.user_id) {
            return Err(Denial::AccessDenied);
        }
        self.selected
            .require_write(session, current, Permission::Expunge)
            .map_err(|_| Denial::AccessDenied)
    }
}

#[derive(Clone, Copy, Eq, PartialEq)]
pub enum Action {
    /// Preserve the same version and its protections in Deletions while
    /// removing the selected membership in the same transaction.
    MoveToRecoverable {
        deleted_at: i64,
        retain_until: i64,
    },
    Purge,
}

#[must_use = "check the reducer's complete effects before committing"]
pub struct Plan<'a> {
    targets: &'a [Target],
    rows: &'a [Row],
    action: Action,
}

fn plan<'a>(
    binding: Binding,
    request: Request<'a>,
    live: Option<Live<'a>>,
) -> Result<Plan<'a>, Denial> {
    let live = live.ok_or(Denial::MissingEvidence)?;
    let Request { operation, targets } = request;
    if live.binding != binding
        || !live.active
        || (operation == Operation::Purge && !live.purge_allowed)
    {
        return Err(Denial::AccessDenied);
    }
    if !(1..=MAX_BATCH_UIDS).contains(&targets.len()) || targets.len() != live.rows.len() {
        return Err(Denial::InvalidBatch);
    }

    // Bind every row and hold lookup before inspecting any protection state.
    let mut last_uid = 0;
    let mut messages = BTreeSet::new();
    for (&target, row) in targets.iter().zip(live.rows) {
        if target.binding != binding
            || row.target != target
            || row.holds.is_some_and(|h| h.target != target)
        {
            return Err(Denial::AccessDenied);
        }
        if target.uid <= last_uid || !messages.insert(target.message_id) {
            return Err(Denial::InvalidBatch);
        }
        last_uid = target.uid;
    }
    for row in live.rows {
        row.holds.ok_or(Denial::MissingEvidence)?.check(operation)?;
    }

    if live.now < 0 || live.retention_seconds == 0 {
        return Err(Denial::InvalidRetention);
    }
    let deadline = |start: i64| {
        start
            .checked_add_unsigned(live.retention_seconds)
            .ok_or(Denial::InvalidRetention)
    };
    let mut bytes = 0_u64;
    for row in live.rows {
        match (operation, row.source) {
            (Operation::Expunge, Source::Selected { deleted: true }) => {}
            (
                Operation::Purge,
                Source::Deletions {
                    deleted_at,
                    retain_until,
                },
            ) => {
                if !(0..=live.now).contains(&deleted_at) || retain_until <= deleted_at {
                    return Err(Denial::InvalidRetention);
                }
                if live.now < retain_until.max(deadline(deleted_at)?) {
                    return Err(Denial::RetentionActive);
                }
            }
            _ => return Err(Denial::InvalidBatch),
        }
        if row.bytes == 0 {
            return Err(Denial::InvalidUsage);
        }
        bytes = bytes.checked_add(row.bytes).ok_or(Denial::InvalidUsage)?;
    }

    if live.quota_bytes == 0 {
        return Err(Denial::InvalidUsage);
    }
    let action = match operation {
        Operation::Expunge => {
            let projected = live
                .used_bytes
                .checked_add(bytes)
                .ok_or(Denial::InvalidUsage)?;
            if projected >= live.quota_bytes {
                return Err(Denial::QuotaReached);
            }
            Action::MoveToRecoverable {
                deleted_at: live.now,
                retain_until: deadline(live.now)?,
            }
        }
        Operation::Purge => {
            if bytes > live.used_bytes {
                return Err(Denial::InvalidUsage);
            }
            Action::Purge
        }
    };
    Ok(Plan {
        targets,
        rows: live.rows,
        action,
    })
}

/// Actual Deletions row read back from the reducer, scoped by original version.
#[derive(Clone, Copy)]
pub struct Preserved {
    /// Re-read effective protections for the preserved version.
    pub holds: HoldSnapshot,
    pub deleted_at: i64,
    pub retain_until: i64,
}

/// Complete, independently observed write sets in original UID order.
pub struct Effects<'a> {
    pub removed_memberships: &'a [Target],
    pub preserved: &'a [Preserved],
    pub permanently_deleted: &'a [Target],
}

impl Plan<'_> {
    pub fn targets(&self) -> &[Target] {
        self.targets
    }

    pub fn action(&self) -> Action {
        self.action
    }

    pub fn validate_effects(self, effects: Effects<'_>) -> Result<(), Denial> {
        let exact = match self.action {
            Action::MoveToRecoverable {
                deleted_at,
                retain_until,
            } => {
                effects.permanently_deleted.is_empty()
                    && effects.removed_memberships == self.targets
                    && effects.preserved.len() == self.targets.len()
                    && effects.preserved.iter().zip(self.rows).all(|(copy, row)| {
                        Some(copy.holds) == row.holds
                            && copy.deleted_at == deleted_at
                            && copy.retain_until == retain_until
                    })
            }
            Action::Purge => {
                effects.removed_memberships.is_empty()
                    && effects.preserved.is_empty()
                    && effects.permanently_deleted == self.targets
            }
        };
        if !exact {
            return Err(Denial::UnexpectedEffects);
        }
        Ok(())
    }
}

macro_rules! redacted {
    ($($name:ty),+ $(,)?) => {
        $(impl fmt::Debug for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str(concat!(stringify!($name), " [redacted]"))
            }
        })+
    };
}

redacted!(
    Target,
    HoldSnapshot,
    Source,
    Row,
    Live<'_>,
    Request<'_>,
    Guard<'_>,
    Plan<'_>,
    Action,
    Preserved,
    Effects<'_>
);

#[cfg(test)]
mod tests {
    use super::*;
    use crate::acl_rights_matrix::DelegateRole;
    use crate::idle_notify::FolderKey;
    use crate::namespace_acl_guard::{Mailbox, Namespace as Kind, Prefixes};
    use crate::notify_event_guard::{Acl, Folder};
    use crate::qresync_plan::Checkpoint;
    use crate::select_mailbox_acl_guard::{Command, Policy, Target as FolderTarget, TenantBudget};
    use Denial::*;
    use Operation::*;

    const FOLDER: Folder = Folder {
        tenant_id: 1,
        key: FolderKey {
            user_id: 2,
            mailbox_id: 3,
            tag_id: 4,
        },
    };
    const BINDING: Binding = Binding {
        folder: FOLDER,
        generation: Generation(5),
        uid_validity: 6,
    };
    const LIVE: Live<'static> = Live {
        binding: BINDING,
        active: true,
        purge_allowed: true,
        now: 100,
        retention_seconds: 10,
        used_bytes: 80,
        quota_bytes: 100,
        rows: &[],
    };
    const MOVE: Action = Action::MoveToRecoverable {
        deleted_at: 100,
        retain_until: 110,
    };

    fn target(uid: u32) -> Target {
        Target {
            binding: BINDING,
            uid,
            message_id: MessageId::new(i64::from(uid) + 10).unwrap(),
            version_id: VersionId::new(i64::from(uid) + 20).unwrap(),
        }
    }

    fn row(target: Target, op: Operation) -> Row {
        Row {
            target,
            source: match op {
                Expunge => Source::Selected { deleted: true },
                Purge => Source::Deletions {
                    deleted_at: 90,
                    retain_until: 100,
                },
            },
            bytes: 5,
            holds: Some(HoldSnapshot {
                target,
                legal_hold: Some(false),
                litigation_hold: Some(false),
                in_place_hold: Some(false),
                worm: Some(false),
                delete_protected_version: Some(false),
            }),
        }
    }

    fn run(operation: Operation, targets: &[Target], live: Live<'_>) -> Result<Action, Denial> {
        plan(BINDING, Request { operation, targets }, Some(live)).map(|p| p.action())
    }

    #[test]
    fn selection_rechecks_owner_acl_read_only_and_checkpoint() {
        let session = Namespace::new(1, 2, '/', Prefixes::default()).unwrap();
        let budget = TenantBudget::new(
            1,
            Policy {
                max_per_user: 1,
                max_per_tenant: 1,
            },
        )
        .unwrap();
        let snapshot = || Snapshot {
            mailbox: Mailbox {
                folder: FOLDER,
                owner_user_id: Some(2),
                path: "INBOX",
                acl: Some(Acl {
                    folder: FOLDER,
                    grant: DelegateRole::Owner.grant(),
                    negative_rights: "",
                }),
            },
            selectable: true,
            read_only: false,
            checkpoint: Checkpoint {
                uid_validity: 6,
                highest_modseq: 9,
            },
        };
        let folder = FolderTarget {
            folder: FOLDER,
            namespace: Kind::Personal,
        };
        let selected = budget
            .open(&session, Command::Select, folder, &snapshot())
            .unwrap();
        let guard = Guard {
            selected: &selected,
            binding: BINDING,
        };
        assert_eq!(guard.check_selection(&session, &snapshot()), Ok(()));
        for change in [
            |s: &mut Snapshot<'static>| s.mailbox.owner_user_id = None,
            |s: &mut Snapshot<'static>| s.mailbox.owner_user_id = Some(7),
            |s: &mut Snapshot<'static>| s.mailbox.acl = None,
            |s: &mut Snapshot<'static>| s.mailbox.acl.as_mut().unwrap().negative_rights = "-e",
            |s: &mut Snapshot<'static>| s.read_only = true,
            |s: &mut Snapshot<'static>| s.checkpoint.uid_validity += 1,
            |s: &mut Snapshot<'static>| s.checkpoint.highest_modseq -= 1,
        ] {
            let mut current = snapshot();
            change(&mut current);
            assert_eq!(guard.check_selection(&session, &current), Err(AccessDenied));
        }
    }

    #[test]
    fn rejects_nonpositive_identities_and_zero_generation() {
        assert_eq!(validate_binding(BINDING), Ok(()));
        for change in [
            |b: &mut Binding| b.folder.tenant_id = 0,
            |b: &mut Binding| b.folder.key.user_id = -1,
            |b: &mut Binding| b.folder.key.mailbox_id = 0,
            |b: &mut Binding| b.folder.key.tag_id = -1,
            |b: &mut Binding| b.uid_validity = 0,
            |b: &mut Binding| b.generation = Generation(0),
        ] {
            let mut binding = BINDING;
            change(&mut binding);
            assert_eq!(validate_binding(binding), Err(AccessDenied));
        }
    }

    #[test]
    fn every_hold_combination_vetoes_only_destruction_even_above_quota() {
        let targets = [target(1), target(u32::MAX)];
        for mask in 0..32 {
            for op in [Expunge, Purge] {
                let mut rows = targets.map(|t| row(t, op));
                let holds = rows[1].holds.as_mut().unwrap();
                holds.litigation_hold = Some(mask & 1 != 0);
                holds.in_place_hold = Some(mask & 2 != 0);
                holds.worm = Some(mask & 4 != 0);
                holds.delete_protected_version = Some(mask & 8 != 0);
                holds.legal_hold = Some(mask & 16 != 0);
                for used_bytes in [89, 90, 100, 101] {
                    let live = Live {
                        rows: &rows,
                        used_bytes,
                        ..LIVE
                    };
                    let expected = match op {
                        Purge if mask != 0 => Err(Protected),
                        Purge => Ok(Action::Purge),
                        Expunge if used_bytes >= 90 => Err(QuotaReached),
                        Expunge => Ok(MOVE),
                    };
                    assert_eq!(run(op, &targets, live), expected);
                }
            }
        }
    }

    #[test]
    fn missing_or_partial_evidence_never_grants_a_move_or_purge() {
        let targets = [target(1), target(2)];
        for operation in [Expunge, Purge] {
            let request = Request {
                operation,
                targets: &targets,
            };
            assert_eq!(plan(BINDING, request, None).err(), Some(MissingEvidence));
            for change in [
                |h: &mut HoldSnapshot| h.legal_hold = None,
                |h: &mut HoldSnapshot| h.litigation_hold = None,
                |h: &mut HoldSnapshot| h.in_place_hold = None,
                |h: &mut HoldSnapshot| h.worm = None,
                |h: &mut HoldSnapshot| h.delete_protected_version = None,
            ] {
                let mut rows = targets.map(|t| row(t, operation));
                change(rows[1].holds.as_mut().unwrap());
                let live = Live {
                    rows: &rows,
                    ..LIVE
                };
                assert_eq!(run(operation, &targets, live), Err(MissingEvidence));
            }
            let mut rows = targets.map(|t| row(t, operation));
            rows[1].holds = None;
            assert_eq!(
                run(
                    operation,
                    &targets,
                    Live {
                        rows: &rows,
                        ..LIVE
                    }
                ),
                Err(MissingEvidence)
            );
        }
    }

    #[test]
    fn foreign_snapshots_cannot_clear_or_set_holds() {
        let targets = [target(1), target(2)];
        for change in [
            |t: &mut Target| t.binding.folder.tenant_id += 1,
            |t: &mut Target| t.binding.folder.key.user_id += 1,
            |t: &mut Target| t.binding.folder.key.mailbox_id += 1,
            |t: &mut Target| t.binding.folder.key.tag_id += 1,
            |t: &mut Target| t.binding.generation = Generation(4),
            |t: &mut Target| t.binding.uid_validity += 1,
            |t: &mut Target| t.uid += 1,
            |t: &mut Target| t.message_id = target(3).message_id,
            |t: &mut Target| t.version_id = target(3).version_id,
        ] {
            for op in [Expunge, Purge] {
                let mut rows = targets.map(|t| row(t, op));
                change(&mut rows[1].holds.as_mut().unwrap().target);
                let live = Live {
                    rows: &rows,
                    ..LIVE
                };
                assert_eq!(run(op, &targets, live), Err(AccessDenied));
                rows[0].holds = None;
                change(&mut rows[1].target);
                assert_eq!(
                    run(
                        op,
                        &targets,
                        Live {
                            rows: &rows,
                            ..LIVE
                        }
                    ),
                    Err(AccessDenied)
                );
            }
        }
    }

    #[test]
    fn live_authority_and_source_are_operation_specific() {
        let targets = [target(1)];
        for op in [Expunge, Purge] {
            let rows = [row(targets[0], op)];
            let live = Live {
                rows: &rows,
                ..LIVE
            };
            let mut foreign = live;
            foreign.binding.generation = Generation(8);
            for invalid in [
                foreign,
                Live {
                    active: false,
                    ..live
                },
            ] {
                assert_eq!(run(op, &targets, invalid), Err(AccessDenied));
            }
            let restricted = Live {
                purge_allowed: false,
                ..live
            };
            assert_eq!(
                run(op, &targets, restricted),
                if op == Purge {
                    Err(AccessDenied)
                } else {
                    Ok(MOVE)
                }
            );
            let other = if op == Purge { Expunge } else { Purge };
            assert_eq!(run(other, &targets, live), Err(InvalidBatch));
            let visible = [Row {
                source: Source::Selected { deleted: false },
                ..rows[0]
            }];
            assert_eq!(
                run(
                    op,
                    &targets,
                    Live {
                        rows: &visible,
                        ..live
                    }
                ),
                Err(InvalidBatch)
            );
        }
    }

    #[test]
    fn bounded_exact_batch_never_admits_a_prefix_or_duplicate() {
        let check = |targets: &[Target]| {
            let rows: Vec<_> = targets.iter().map(|&t| row(t, Expunge)).collect();
            run(
                Expunge,
                targets,
                Live {
                    rows: &rows,
                    quota_bytes: u64::MAX,
                    ..LIVE
                },
            )
        };
        assert_eq!(check(&[]), Err(InvalidBatch));
        assert_eq!(check(&[target(0)]), Err(InvalidBatch));
        assert_eq!(check(&[target(2), target(1)]), Err(InvalidBatch));
        assert_eq!(check(&[target(1), target(1)]), Err(InvalidBatch));
        let duplicate = Target {
            message_id: target(1).message_id,
            ..target(2)
        };
        assert_eq!(check(&[target(1), duplicate]), Err(InvalidBatch));
        let targets: Vec<_> = (1..=MAX_BATCH_UIDS + 1)
            .map(|i| target(u32::try_from(i).unwrap()))
            .collect();
        assert_eq!(check(&targets[..MAX_BATCH_UIDS]), Ok(MOVE));
        assert_eq!(check(&targets), Err(InvalidBatch));
        let rows = [row(targets[0], Expunge)];
        assert_eq!(
            run(
                Expunge,
                &targets[..2],
                Live {
                    rows: &rows,
                    ..LIVE
                }
            ),
            Err(InvalidBatch)
        );
    }

    #[test]
    fn original_and_extended_deadlines_are_both_inclusive() {
        let targets = [target(1)];
        for (retain_until, retention_seconds) in [(100, 5), (95, 10), (100, 10)] {
            let rows = [Row {
                source: Source::Deletions {
                    deleted_at: 90,
                    retain_until,
                },
                ..row(targets[0], Purge)
            }];
            let live = Live {
                rows: &rows,
                retention_seconds,
                used_bytes: 101,
                ..LIVE
            };
            assert_eq!(
                run(Purge, &targets, Live { now: 99, ..live }),
                Err(RetentionActive)
            );
            assert_eq!(run(Purge, &targets, live), Ok(Action::Purge));
        }
    }

    #[test]
    fn invalid_or_overflowing_retention_never_expires() {
        let targets = [target(1)];
        for op in [Expunge, Purge] {
            let rows = [row(targets[0], op)];
            let live = Live {
                rows: &rows,
                ..LIVE
            };
            for invalid in [
                Live { now: -1, ..live },
                Live {
                    retention_seconds: 0,
                    ..live
                },
                Live {
                    retention_seconds: u64::MAX,
                    ..live
                },
            ] {
                assert_eq!(run(op, &targets, invalid), Err(InvalidRetention));
            }
        }
        for (deleted_at, retain_until) in [(-1, 90), (101, 111), (90, 90), (90, 89)] {
            let rows = [Row {
                source: Source::Deletions {
                    deleted_at,
                    retain_until,
                },
                ..row(targets[0], Purge)
            }];
            assert_eq!(
                run(
                    Purge,
                    &targets,
                    Live {
                        rows: &rows,
                        ..LIVE
                    }
                ),
                Err(InvalidRetention)
            );
        }
    }

    #[test]
    fn usage_is_checked_for_the_whole_batch_without_purge_credit() {
        let targets = [target(1), target(2)];
        for op in [Expunge, Purge] {
            let mut rows = targets.map(|t| row(t, op));
            let live = Live {
                rows: &rows,
                ..LIVE
            };
            let bad_usage = if op == Purge { 9 } else { u64::MAX - 9 };
            assert_eq!(
                run(
                    op,
                    &targets,
                    Live {
                        used_bytes: bad_usage,
                        ..live
                    }
                ),
                Err(InvalidUsage)
            );
            assert_eq!(
                run(
                    op,
                    &targets,
                    Live {
                        quota_bytes: 0,
                        ..live
                    }
                ),
                Err(InvalidUsage)
            );
            for bytes in [0, u64::MAX] {
                rows[1].bytes = bytes;
                assert_eq!(
                    run(
                        op,
                        &targets,
                        Live {
                            rows: &rows,
                            ..LIVE
                        }
                    ),
                    Err(InvalidUsage)
                );
            }
        }
    }

    #[test]
    fn expunge_requires_exact_preservation_of_every_version_and_hold() {
        let targets = [target(1), target(2)];
        let mut rows = targets.map(|t| row(t, Expunge));
        rows[1].holds.as_mut().unwrap().worm = Some(true);
        let request = Request {
            operation: Expunge,
            targets: &targets,
        };
        let live = Live {
            rows: &rows,
            ..LIVE
        };
        let copies = rows.map(|r| Preserved {
            holds: r.holds.unwrap(),
            deleted_at: 100,
            retain_until: 110,
        });
        let check = |effects: Effects<'_>| {
            let batch = plan(BINDING, request, Some(live)).unwrap();
            assert_eq!(batch.targets(), &targets);
            batch.validate_effects(effects)
        };
        let exact = || Effects {
            removed_memberships: &targets,
            preserved: &copies,
            permanently_deleted: &[],
        };
        assert_eq!(check(exact()), Ok(()));
        for effects in [
            Effects {
                removed_memberships: &targets[..1],
                ..exact()
            },
            Effects {
                preserved: &copies[..1],
                ..exact()
            },
            Effects {
                permanently_deleted: &targets[1..],
                ..exact()
            },
        ] {
            assert_eq!(check(effects), Err(UnexpectedEffects));
        }
        for change in [
            |p: &mut Preserved| p.holds.target.binding.folder.tenant_id += 1,
            |p: &mut Preserved| p.holds.target.version_id = target(1).version_id,
            |p: &mut Preserved| p.holds.worm = Some(false),
            |p: &mut Preserved| p.holds.litigation_hold = None,
            |p: &mut Preserved| p.deleted_at += 1,
            |p: &mut Preserved| p.retain_until -= 1,
        ] {
            let mut altered = copies;
            change(&mut altered[1]);
            assert_eq!(
                check(Effects {
                    preserved: &altered,
                    ..exact()
                }),
                Err(UnexpectedEffects)
            );
        }
    }

    #[test]
    fn permanent_effects_must_match_only_the_expired_targets() {
        let targets = [target(1), target(2)];
        let rows = targets.map(|t| row(t, Purge));
        let request = Request {
            operation: Purge,
            targets: &targets,
        };
        let live = Live {
            rows: &rows,
            ..LIVE
        };
        let exact = || Effects {
            removed_memberships: &[],
            preserved: &[],
            permanently_deleted: &targets,
        };
        let batch = || plan(BINDING, request, Some(live)).unwrap();
        assert_eq!(batch().validate_effects(exact()), Ok(()));
        for effects in [
            Effects {
                permanently_deleted: &targets[..1],
                ..exact()
            },
            Effects {
                removed_memberships: &targets,
                ..exact()
            },
        ] {
            assert_eq!(batch().validate_effects(effects), Err(UnexpectedEffects));
        }
        for debug in [
            format!("{:?}", targets[0]),
            format!("{:?}", rows[0].holds.unwrap()),
            format!("{live:?}"),
            format!("{request:?}"),
            format!("{:?}", batch()),
            format!("{:?}", exact()),
        ] {
            assert!(debug.ends_with(" [redacted]"));
            assert!(!debug.contains(|c: char| c.is_ascii_digit()));
        }
    }
}
