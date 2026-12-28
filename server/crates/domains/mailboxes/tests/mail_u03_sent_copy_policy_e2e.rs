//! U03 (#987) exercises the in-memory Sent copy planner across submission handoffs.

use setjoin_contracts::ids::{ActorId, Generation, MailboxId, MessageId, OperationId};
use setjoin_mailboxes::sent_copy_choice::{
    Action, Binding, Error, Folder, Outcome, SentCopyChoice, Snapshot, Submission, Target,
    MAX_TARGETS,
};
use setjoin_mailboxes::sent_copy_policy::{
    DelegatedSend, SendMode, SentCopyLocation, SentCopyPolicy,
};

const SENDER: i64 = 23;
const SHARED: i64 = 31;

fn target(folder_id: i64) -> Target {
    Target {
        folder: Folder {
            tenant_id: 7,
            mailbox_id: SENDER,
            folder_id,
        },
        generation: Generation(4),
        writable: true,
        deleted: false,
    }
}

fn snapshot(message: i64, targets: &[Target]) -> Snapshot<'_> {
    let actor_id = ActorId::new(11).expect("sender");
    Snapshot {
        submission: Submission {
            binding: Binding {
                tenant_id: 7,
                mailbox_id: MailboxId::new(SENDER).expect("sender mailbox"),
                actor_id,
                generation: Generation(2),
            },
            message_id: MessageId::new(message).expect("message"),
            operation: OperationId([9; 16]),
        },
        mailbox_owner: actor_id,
        sender_copy_allowed: true,
        default_folder_id: 1,
        targets,
    }
}

#[test]
fn inventory_limit_counts_ineligible_rows_at_selection_and_send() -> Result<(), Error> {
    assert_eq!(MAX_TARGETS, 4096);
    let mut rows: Vec<_> = (1..=4096).map(target).collect();
    rows[1].deleted = true;
    rows[2].writable = false;
    rows.push(Target {
        deleted: true,
        ..target(4097)
    });
    let full = snapshot(1, &rows[..MAX_TARGETS]);
    let over = snapshot(1, &rows);
    let mut choice = SentCopyChoice::new(full.submission)?;
    let folders = choice.writable_folders(full)?;
    assert_eq!(folders.len(), 4094);
    assert_eq!(&folders[..2], &[1, 4]);
    assert_eq!(choice.writable_folders(over), Err(Error::TooManyTargets));

    for unavailable in [2, 3, 4097] {
        choice.select(full, None)?;
        assert_eq!(choice.select(full, Some(unavailable)), Err(Error::Reselect));
        assert_eq!(choice.plan(full).err(), Some(Error::Reselect));
    }
    choice.select(full, Some(4096))?;
    assert_eq!(choice.plan(over).err(), Some(Error::TooManyTargets));
    assert_eq!(choice.select(over, None), Err(Error::TooManyTargets));
    assert_eq!(choice.plan(full).err(), Some(Error::Reselect));
    choice.select(full, Some(4096))?;
    let send = choice.plan(full)?;
    assert_eq!(send.destination.folder_id, 4096);
    assert_eq!(send.attempt, 1);
    choice.confirm(send, Outcome::Archived)
}

#[test]
fn invalid_hidden_rows_cannot_be_filtered_into_a_valid_choice() -> Result<(), Error> {
    let rows = [target(1), target(2)];
    let live = snapshot(1, &rows);
    let mut choice = SentCopyChoice::new(live.submission)?;
    let mut foreign = target(3);
    foreign.folder.mailbox_id = SHARED;
    let mut other_tenant = target(3);
    other_tenant.folder.tenant_id = 8;
    let mut unversioned = target(3);
    unversioned.generation = Generation(0);
    for (mut hidden, error) in [
        (foreign, Error::InvalidScope),
        (other_tenant, Error::InvalidScope),
        (unversioned, Error::InvalidTarget),
        (target(0), Error::InvalidTarget),
        (target(2), Error::DuplicateTarget),
    ] {
        hidden.deleted = true;
        let mixed = [rows[0], rows[1], hidden];
        let bad = snapshot(1, &mixed);
        choice.select(live, Some(2))?;
        assert_eq!(choice.plan(bad).err(), Some(error));
        assert_eq!(choice.select(bad, None), Err(error));
        assert_eq!(choice.plan(live).err(), Some(Error::Reselect));
    }
    Ok(())
}

#[test]
fn batch_members_pin_their_own_default_or_override_and_receipt() -> Result<(), Error> {
    let rows = [target(3), target(2), target(1)];
    let mut first = snapshot(1, &rows);
    let second = snapshot(2, &rows);
    let mut default = SentCopyChoice::new(first.submission)?;
    let mut custom = SentCopyChoice::new(second.submission)?;
    default.select(first, None)?;
    custom.select(second, Some(2))?;

    first.default_folder_id = 3;
    assert_eq!(default.plan(second).err(), Some(Error::InvalidScope));
    let a = default.plan(first)?;
    let b = custom.plan(second)?;
    assert_eq!(a.destination.folder_id, 1);
    assert_eq!(b.destination.folder_id, 2);
    assert!(a.submission == first.submission);
    assert!(b.submission == second.submission);

    let mut wrong_message = a;
    wrong_message.submission = b.submission;
    assert_eq!(
        default.confirm(wrong_message, Outcome::Archived),
        Err(Error::ReceiptMismatch)
    );
    custom.confirm(b, Outcome::Archived)?;
    assert_eq!(default.next_action(), Err(Error::Pending));
    default.confirm(a, Outcome::Archived)
}

#[test]
fn delegated_policy_limits_the_sender_override_at_handoff() -> Result<(), Error> {
    let rows = [target(1), target(2)];
    let mut live = snapshot(1, &rows);
    let send = DelegatedSend {
        sender_mailbox_id: SENDER,
        shared_mailbox_id: SHARED,
        mode: SendMode::SendAs,
        grant_active: true,
    };
    let digest = [5; 32];
    let policy = SentCopyPolicy {
        send_as: SentCopyLocation::SharedMailboxOnly,
        send_on_behalf: SentCopyLocation::SenderOnly,
    };
    let mut choice = SentCopyChoice::new(live.submission)?;
    let initial = SentCopyPolicy::from_exchange_flags(true, true)
        .evaluate(send, &digest)
        .expect("dual copy");
    assert_eq!(initial.mailbox_ids, [SENDER, SHARED]);
    live.sender_copy_allowed = initial.mailbox_ids.contains(&SENDER);
    choice.select(live, Some(2))?;

    let shared = policy.evaluate(send, &digest).expect("shared copy");
    assert_eq!(shared.mailbox_ids, [SHARED]);
    live.sender_copy_allowed = shared.mailbox_ids.contains(&SENDER);
    assert_eq!(choice.plan(live).err(), Some(Error::Unavailable));
    assert_eq!(choice.select(live, None), Err(Error::Unavailable));

    let behalf = DelegatedSend {
        mode: SendMode::SendOnBehalf,
        ..send
    };
    let sender = policy.evaluate(behalf, &digest).expect("sender copy");
    assert_eq!(sender.mailbox_ids, [SENDER]);
    let mut next = snapshot(2, &rows);
    next.sender_copy_allowed = sender.mailbox_ids.contains(&SENDER);
    let mut choice = SentCopyChoice::new(next.submission)?;
    choice.select(next, Some(2))?;
    let plan = choice.plan(next)?;
    assert_eq!(plan.submission.binding.mailbox_id.get(), SENDER);
    assert_eq!(plan.destination.folder_id, 2);
    choice.confirm(plan, Outcome::Archived)
}

#[test]
fn recovery_rechecks_rights_and_never_resends_or_accepts_an_old_attempt() -> Result<(), Error> {
    let rows = [target(1), target(2)];
    let live = snapshot(1, &rows);
    let mut choice = SentCopyChoice::new(live.submission)?;
    choice.select(live, Some(2))?;
    let send = choice.plan(live)?;
    assert_eq!(send.action, Action::Send);
    assert_eq!(send.destination.generation, Generation(4));
    assert_eq!(choice.plan(live).err(), Some(Error::Pending));
    assert_eq!(choice.select(live, None), Err(Error::Pending));
    choice.confirm(send, Outcome::DeliveredButCopyFailed)?;

    let mut renewed = live;
    renewed.submission.binding.generation = Generation(3);
    assert_eq!(choice.plan(renewed).err(), Some(Error::InvalidScope));
    let mut transferred = live;
    transferred.mailbox_owner = ActorId::new(12).expect("new mailbox owner");
    assert_eq!(choice.plan(transferred).err(), Some(Error::InvalidScope));

    let mut revoked = rows;
    revoked[1].writable = false;
    let mut deleted = rows;
    deleted[1].deleted = true;
    let mut replaced = rows;
    replaced[1].generation = Generation(5);
    for changed in [&revoked[..], &deleted, &rows[..1], &replaced] {
        assert_eq!(choice.next_action()?, Action::RestoreCopyOnly);
        assert_eq!(
            choice.plan(snapshot(1, changed)).err(),
            Some(Error::Reselect)
        );
        assert_eq!(choice.plan(live).err(), Some(Error::Reselect));
        choice.select(live, Some(2))?;
    }

    let now = snapshot(1, &replaced);
    choice.select(now, Some(2))?;
    let restore = choice.plan(now)?;
    assert_eq!(restore.action, Action::RestoreCopyOnly);
    assert_eq!(restore.attempt, 2);
    assert_eq!(restore.destination.folder_id, 2);
    assert_eq!(restore.destination.generation, Generation(5));
    choice.confirm(restore, Outcome::DeliveredButCopyFailed)?;
    let retry = choice.plan(now)?;
    assert_eq!(retry.action, Action::RestoreCopyOnly);
    assert_eq!(retry.attempt, 3);
    assert!(retry.submission == send.submission);
    assert!(retry.destination == restore.destination);
    assert_eq!(
        choice.confirm(restore, Outcome::Archived),
        Err(Error::ReceiptMismatch)
    );
    assert_eq!(choice.next_action(), Err(Error::Pending));
    choice.confirm(retry, Outcome::Archived)?;
    assert_eq!(choice.plan(now).err(), Some(Error::Complete));
    assert_eq!(choice.select(now, None), Err(Error::Complete));
    Ok(())
}
