//! Per-message placement of the sender's Sent copy (U03, #987). The mailbox
//! policy still determines which mailboxes receive copies. Only a folder ID
//! within the sender's mailbox is selectable.
//!
//! Keep one guard per submission. Supply complete trusted reads, refreshed
//! under the submission lock at each handoff. The eventual writer must persist
//! progress, serialize against revocation and deduplicate by submission. This
//! in-memory planner neither authorizes delivery nor performs any writes.
#![forbid(unsafe_code)]

pub use crate::delegate_sent_items_guard::{Binding, Folder};
use setjoin_contracts::ids::{ActorId, Generation, MessageId, OperationId};
use std::collections::BTreeMap;

/// Includes deleted, read-only and duplicate rows before filtering.
pub const MAX_TARGETS: usize = 4096;

/// Server-issued identity of one immutable message within a submission batch.
#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Submission {
    pub binding: Binding,
    pub message_id: MessageId,
    pub operation: OperationId,
}

#[derive(Clone, Copy)]
pub struct Target {
    /// The folder ID names a tag in this mailbox.
    pub folder: Folder,
    /// Rotate on replacement or a change to the effective grant.
    pub generation: Generation,
    pub writable: bool,
    pub deleted: bool,
}

/// Resolve independently of the request. Reject partial reads at the source.
#[derive(Clone, Copy)]
pub struct Snapshot<'a> {
    pub submission: Submission,
    pub mailbox_owner: ActorId,
    /// Current actor, mailbox lifecycle and sender-copy policy all permit placement.
    pub sender_copy_allowed: bool,
    pub default_folder_id: i64,
    pub targets: &'a [Target],
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    InvalidScope,
    Unavailable,
    TooManyTargets,
    InvalidTarget,
    DuplicateTarget,
    Reselect,
    Pending,
    Complete,
    ReceiptMismatch,
    AttemptsExhausted,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Action {
    Send,
    RestoreCopyOnly,
}

#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Destination {
    pub folder_id: i64,
    pub generation: Generation,
}

#[derive(Clone, Copy, Eq, PartialEq)]
#[must_use]
pub struct Plan {
    pub submission: Submission,
    pub destination: Destination,
    pub action: Action,
    pub attempt: u32,
}

/// Both outcomes require confirmed delivery of the original message.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Outcome {
    Archived,
    DeliveredButCopyFailed,
}

enum State {
    Ready(Action),
    Pending(Plan),
    Complete,
}

pub struct SentCopyChoice {
    submission: Submission,
    selected: Option<Destination>,
    state: State,
    attempt: u32,
}

impl SentCopyChoice {
    /// Start only for a new, unsent message.
    pub fn new(submission: Submission) -> Result<Self, Error> {
        if submission.binding.tenant_id <= 0
            || submission.binding.generation == Generation(0)
            || submission.operation == OperationId([0; 16])
        {
            return Err(Error::InvalidScope);
        }
        Ok(Self {
            submission,
            selected: None,
            state: State::Ready(Action::Send),
            attempt: 0,
        })
    }

    /// Report the next operation for the prompt, even if a new folder is
    /// required. Only `plan` checks the live destination and reserves an attempt.
    pub fn next_action(&self) -> Result<Action, Error> {
        match self.state {
            State::Ready(action) => Ok(action),
            State::Pending(_) => Err(Error::Pending),
            State::Complete => Err(Error::Complete),
        }
    }

    fn targets<'a>(&self, live: Snapshot<'a>) -> Result<BTreeMap<i64, &'a Target>, Error> {
        let binding = self.submission.binding;
        if live.submission != self.submission || live.mailbox_owner != binding.actor_id {
            return Err(Error::InvalidScope);
        }
        if !live.sender_copy_allowed {
            return Err(Error::Unavailable);
        }
        if live.targets.len() > MAX_TARGETS {
            return Err(Error::TooManyTargets);
        }
        if live.default_folder_id <= 0 {
            return Err(Error::InvalidTarget);
        }
        let mut rows = BTreeMap::new();
        for target in live.targets {
            let folder = target.folder;
            if folder.tenant_id != binding.tenant_id
                || folder.mailbox_id != binding.mailbox_id.get()
            {
                return Err(Error::InvalidScope);
            }
            if folder.folder_id <= 0 || target.generation == Generation(0) {
                return Err(Error::InvalidTarget);
            }
            if rows.insert(folder.folder_id, target).is_some() {
                return Err(Error::DuplicateTarget);
            }
        }
        // Validate duplicates before filtering, including contradictory grants.
        rows.retain(|_, target| target.writable && !target.deleted);
        Ok(rows)
    }

    pub fn writable_folders(&self, live: Snapshot<'_>) -> Result<Vec<i64>, Error> {
        Ok(self.targets(live)?.into_keys().collect())
    }

    /// None explicitly selects the current default. Pin it just like an override.
    /// A failed selection never leaves an earlier choice armed.
    pub fn select(&mut self, live: Snapshot<'_>, folder_id: Option<i64>) -> Result<(), Error> {
        self.next_action()?;
        self.selected = None;
        let folder_id = folder_id.unwrap_or(live.default_folder_id);
        let targets = self.targets(live)?;
        let target = targets.get(&folder_id).ok_or(Error::Reselect)?;
        self.selected = Some(Destination {
            folder_id,
            generation: target.generation,
        });
        Ok(())
    }

    /// Recheck at send and again at every copy-only attempt. Never fall back
    /// to another folder when the selected one disappears or loses access.
    pub fn plan(&mut self, live: Snapshot<'_>) -> Result<Plan, Error> {
        let action = self.next_action()?;
        let destination = self.selected.ok_or(Error::Reselect)?;
        let targets = self.targets(live)?;
        if targets.get(&destination.folder_id).map(|t| t.generation) != Some(destination.generation)
        {
            self.selected = None;
            return Err(Error::Reselect);
        }
        self.attempt = self
            .attempt
            .checked_add(1)
            .ok_or(Error::AttemptsExhausted)?;
        let plan = Plan {
            submission: self.submission,
            destination,
            action,
            attempt: self.attempt,
        };
        self.state = State::Pending(plan);
        Ok(plan)
    }

    /// Use the exact plan from a trusted receipt. On an unknown outcome leave
    /// the plan pending until reconciled. No transition can re-enable sending.
    pub fn confirm(&mut self, receipt: Plan, outcome: Outcome) -> Result<(), Error> {
        if !matches!(self.state, State::Pending(plan) if plan == receipt) {
            return Err(Error::ReceiptMismatch);
        }
        self.state = match outcome {
            Outcome::Archived => State::Complete,
            Outcome::DeliveredButCopyFailed => State::Ready(Action::RestoreCopyOnly),
        };
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use setjoin_contracts::ids::MailboxId;

    const DEFAULT: Target = Target {
        folder: Folder {
            tenant_id: 11,
            mailbox_id: 23,
            folder_id: 40,
        },
        generation: Generation(1),
        writable: true,
        deleted: false,
    };

    fn target(id: i64) -> Target {
        Target {
            folder: Folder {
                folder_id: id,
                ..DEFAULT.folder
            },
            ..DEFAULT
        }
    }

    fn snapshot(message: i64, targets: &[Target]) -> Result<Snapshot<'_>, Error> {
        let actor_id = ActorId::new(3).map_err(|_| Error::InvalidScope)?;
        Ok(Snapshot {
            submission: Submission {
                binding: Binding {
                    tenant_id: 11,
                    mailbox_id: MailboxId::new(23).map_err(|_| Error::InvalidScope)?,
                    actor_id,
                    generation: Generation(5),
                },
                message_id: MessageId::new(message).map_err(|_| Error::InvalidScope)?,
                operation: OperationId([7; 16]),
            },
            mailbox_owner: actor_id,
            sender_copy_allowed: true,
            default_folder_id: 40,
            targets,
        })
    }

    #[test]
    fn lists_only_live_writable_folders_and_rejects_conflicting_rows() -> Result<(), Error> {
        let read_only = Target {
            writable: false,
            ..target(42)
        };
        let deleted = Target {
            deleted: true,
            ..target(43)
        };
        let rows = [target(41), read_only, deleted, DEFAULT];
        let live = snapshot(1, &rows)?;
        let mut choice = SentCopyChoice::new(live.submission)?;
        assert_eq!(choice.writable_folders(live)?, [40, 41]);
        for id in [0, 42, 43, 44] {
            choice.select(live, Some(41))?;
            assert_eq!(choice.select(live, Some(id)), Err(Error::Reselect));
            assert_eq!(choice.plan(live).err(), Some(Error::Reselect));
        }
        for row in [target(42), read_only] {
            let conflict = [DEFAULT, read_only, row];
            assert_eq!(
                choice.writable_folders(snapshot(1, &conflict)?),
                Err(Error::DuplicateTarget)
            );
        }
        Ok(())
    }

    #[test]
    fn rejects_foreign_rows_owner_and_stale_submission_evidence() -> Result<(), Error> {
        let live = snapshot(1, &[DEFAULT])?;
        let mut choice = SentCopyChoice::new(live.submission)?;
        choice.select(live, None)?;
        let mut foreign_tenant = target(41);
        foreign_tenant.folder.tenant_id = 12;
        let mut foreign_mailbox = target(42);
        foreign_mailbox.folder.mailbox_id = 24;
        for row in [foreign_tenant, foreign_mailbox] {
            let mixed = [DEFAULT, row];
            let bad = snapshot(1, &mixed)?;
            assert_eq!(choice.writable_folders(bad), Err(Error::InvalidScope));
            assert_eq!(choice.plan(bad).err(), Some(Error::InvalidScope));
        }
        let mut other_owner = live;
        other_owner.mailbox_owner = ActorId::new(9).map_err(|_| Error::InvalidScope)?;
        let mut other_actor = other_owner;
        other_actor.submission.binding.actor_id = other_owner.mailbox_owner;
        let mut renewed = live;
        renewed.submission.binding.generation = Generation(6);
        let mut other_operation = live;
        other_operation.submission.operation = OperationId([8; 16]);
        for bad in [
            other_owner,
            other_actor,
            renewed,
            other_operation,
            snapshot(2, &[DEFAULT])?,
        ] {
            assert_eq!(choice.plan(bad).err(), Some(Error::InvalidScope));
        }
        let blocked = Snapshot {
            sender_copy_allowed: false,
            ..live
        };
        assert_eq!(choice.writable_folders(blocked), Err(Error::Unavailable));
        assert_eq!(choice.plan(blocked).err(), Some(Error::Unavailable));
        Ok(())
    }

    #[test]
    fn validates_ids_and_bounds_the_entire_inventory() -> Result<(), Error> {
        let live = snapshot(1, &[DEFAULT])?;
        let mut bad = live.submission;
        bad.binding.tenant_id = 0;
        assert_eq!(SentCopyChoice::new(bad).err(), Some(Error::InvalidScope));
        bad = live.submission;
        bad.binding.generation = Generation(0);
        assert_eq!(SentCopyChoice::new(bad).err(), Some(Error::InvalidScope));
        bad = live.submission;
        bad.operation = OperationId([0; 16]);
        assert_eq!(SentCopyChoice::new(bad).err(), Some(Error::InvalidScope));

        let choice = SentCopyChoice::new(live.submission)?;
        let mut stale = DEFAULT;
        stale.generation = Generation(0);
        for row in [target(-1), stale] {
            assert_eq!(
                choice.writable_folders(snapshot(1, &[row])?),
                Err(Error::InvalidTarget)
            );
        }
        let limit = i64::try_from(MAX_TARGETS).map_err(|_| Error::TooManyTargets)?;
        let mut rows: Vec<_> = (1..=limit).map(target).collect();
        assert_eq!(
            choice.writable_folders(snapshot(1, &rows)?)?.len(),
            MAX_TARGETS
        );
        rows.push(DEFAULT);
        assert_eq!(
            choice.writable_folders(snapshot(1, &rows)?),
            Err(Error::TooManyTargets)
        );
        Ok(())
    }

    #[test]
    fn two_messages_keep_independent_choices_and_leave_default_intact() -> Result<(), Error> {
        let rows = [DEFAULT, target(41), target(42)];
        let first = snapshot(1, &rows)?;
        let second = snapshot(2, &rows)?;
        let mut a = SentCopyChoice::new(first.submission)?;
        let mut b = SentCopyChoice::new(second.submission)?;
        a.select(first, Some(41))?;
        b.select(second, Some(42))?;
        let sent = a.plan(first)?;
        assert_eq!(sent.action, Action::Send);
        assert_eq!(sent.destination.folder_id, 41);
        a.confirm(sent, Outcome::Archived)?;
        assert_eq!(a.plan(first).err(), Some(Error::Complete));

        let revoked = Target {
            writable: false,
            ..target(42)
        };
        let changed = [DEFAULT, target(41), revoked];
        let now = snapshot(2, &changed)?;
        assert_eq!(b.plan(now).err(), Some(Error::Reselect));
        assert_eq!(b.plan(second).err(), Some(Error::Reselect));
        b.select(now, Some(41))?;
        assert_eq!(b.plan(now)?.destination.folder_id, 41);

        let third = snapshot(3, &rows)?;
        let mut c = SentCopyChoice::new(third.submission)?;
        c.select(third, None)?;
        assert_eq!(c.plan(third)?.destination.folder_id, 40);
        Ok(())
    }

    #[test]
    fn missing_deleted_or_reissued_target_never_falls_back() -> Result<(), Error> {
        let rows = [DEFAULT, target(41)];
        let live = snapshot(1, &rows)?;
        let mut choice = SentCopyChoice::new(live.submission)?;
        let deleted = Target {
            deleted: true,
            ..target(41)
        };
        let reissued = Target {
            generation: Generation(2),
            ..target(41)
        };
        let cases: [&[Target]; 3] = [&[DEFAULT], &[DEFAULT, deleted], &[DEFAULT, reissued]];
        for changed in cases {
            choice.select(live, Some(41))?;
            assert_eq!(
                choice.plan(snapshot(1, changed)?).err(),
                Some(Error::Reselect)
            );
        }
        Ok(())
    }

    #[test]
    fn failed_copy_can_only_restore_even_after_reselection_and_retries() -> Result<(), Error> {
        let rows = [DEFAULT, target(41)];
        let live = snapshot(1, &rows)?;
        let mut choice = SentCopyChoice::new(live.submission)?;
        choice.select(live, Some(41))?;
        let send = choice.plan(live)?;
        assert_eq!(send.action, Action::Send);
        let mut foreign = send;
        foreign.submission = snapshot(2, &rows)?.submission;
        assert_eq!(
            choice.confirm(foreign, Outcome::Archived),
            Err(Error::ReceiptMismatch)
        );
        assert_eq!(choice.plan(live).err(), Some(Error::Pending));
        assert_eq!(choice.select(live, None), Err(Error::Pending));
        choice.confirm(send, Outcome::DeliveredButCopyFailed)?;
        assert_eq!(choice.next_action()?, Action::RestoreCopyOnly);

        let now = snapshot(1, &[DEFAULT])?;
        assert_eq!(choice.plan(now).err(), Some(Error::Reselect));
        assert_eq!(choice.next_action()?, Action::RestoreCopyOnly);
        choice.select(now, None)?;
        let restore = choice.plan(now)?;
        assert_eq!(restore.action, Action::RestoreCopyOnly);
        assert!(restore.submission == send.submission);
        assert_eq!(restore.destination.folder_id, 40);
        assert_eq!(choice.plan(now).err(), Some(Error::Pending));
        choice.confirm(restore, Outcome::DeliveredButCopyFailed)?;
        let retry = choice.plan(now)?;
        assert_eq!(retry.action, Action::RestoreCopyOnly);
        assert_eq!(retry.attempt, 3);
        assert_eq!(
            choice.confirm(restore, Outcome::Archived),
            Err(Error::ReceiptMismatch)
        );
        choice.confirm(retry, Outcome::Archived)?;
        assert_eq!(choice.plan(now).err(), Some(Error::Complete));
        assert_eq!(choice.select(now, Some(41)), Err(Error::Complete));
        Ok(())
    }

    #[test]
    fn recovery_cannot_wrap_attempt_ids_or_reopen_delivery() -> Result<(), Error> {
        let live = snapshot(1, &[DEFAULT])?;
        let mut choice = SentCopyChoice::new(live.submission)?;
        choice.select(live, None)?;
        let send = choice.plan(live)?;
        choice.confirm(send, Outcome::DeliveredButCopyFailed)?;
        choice.attempt = u32::MAX;
        assert_eq!(choice.plan(live).err(), Some(Error::AttemptsExhausted));
        assert_eq!(choice.next_action()?, Action::RestoreCopyOnly);
        Ok(())
    }
}
