//! U10 (#989). Exercise switch intent before owner resolution, then check
//! independently scoped cache entries and queued mail against the next account.

use setjoin_contracts::ids::{ActorId, Generation, MailboxId, MessageId, OperationId};
use setjoin_mailboxes::{
    account_switch_guard::{AccountSwitchGuard, Binding, Denial, Folder, Selection, Sender},
    sent_copy_choice as sent, shared_offline as cache,
};
use std::num::NonZeroU64;

const TENANT: i64 = 17;

// Alias and folder numbers are local selectors and deliberately collide.
fn account(actor: i64, mailbox: i64) -> Selection {
    Selection {
        binding: Binding {
            tenant_id: TENANT,
            actor_id: ActorId::new(actor).unwrap(),
            mailbox_id: MailboxId::new(mailbox).unwrap(),
            generation: Generation(3),
        },
        sender: Sender::Alias(41),
        folder_id: 7,
    }
}

#[test]
fn pending_switch_never_publishes_an_unverified_sender_or_folder() -> Result<(), Denial> {
    let a = account(41, 101);
    let b = account(42, 102);
    let mut guard = AccountSwitchGuard::new(TENANT)?;
    let _first = guard.begin_switch(a)?;
    assert!(guard.current().is_none());
    let _second = guard.begin_switch(b)?;
    assert!(guard.current().is_none());

    // The same number was valid as B's alias. It cannot select A as B's primary.
    let mixed = Selection {
        sender: Sender::Primary(a.binding.actor_id),
        ..b
    };
    assert!(matches!(
        guard.begin_switch(mixed),
        Err(Denial::InvalidSelection)
    ));
    assert!(guard.current().is_none());
    let _retry = guard.begin_switch(Selection {
        sender: Sender::Primary(b.binding.actor_id),
        ..b
    })?;
    assert!(guard.current().is_none());
    Ok(())
}

#[test]
fn invalid_switches_are_recoverable_but_logout_is_terminal() -> Result<(), Denial> {
    let a = account(41, 101);
    let mut foreign = a;
    foreign.binding.tenant_id += 1;
    let mut unversioned = a;
    unversioned.binding.generation = Generation(0);
    let mut guard = AccountSwitchGuard::new(TENANT)?;
    let invalid = [
        foreign,
        unversioned,
        Selection { folder_id: 0, ..a },
        Selection {
            sender: Sender::Alias(0),
            ..a
        },
    ];
    for target in invalid {
        let _pending = guard.begin_switch(a)?;
        assert!(matches!(
            guard.begin_switch(target),
            Err(Denial::InvalidSelection)
        ));
        assert!(guard.current().is_none());
    }
    let _pending = guard.begin_switch(a)?;
    guard.logout();
    for target in [a, account(42, 102), foreign] {
        assert!(matches!(guard.begin_switch(target), Err(Denial::SignedOut)));
    }
    assert!(guard.current().is_none());
    let _fresh = AccountSwitchGuard::new(TENANT)?.begin_switch(a)?;
    Ok(())
}

fn cached_body(binding: Binding) -> cache::Scope {
    cache::Scope {
        tenant_id: binding.tenant_id,
        actor_id: binding.actor_id,
        mailbox_id: binding.mailbox_id,
        generation: NonZeroU64::new(binding.generation.0).unwrap(),
        device_id: NonZeroU64::MIN,
        message_id: MessageId::new(9).unwrap(),
        part: cache::Part::Body,
    }
}

fn online(scope: cache::Scope, now: i64) -> cache::Event {
    cache::Event::Online(Some(cache::Snapshot {
        scope,
        checked_at: now,
        read_until: 200,
        offline: Some(cache::OfflineGrant {
            scope,
            valid_from: 100,
            expires_at: 200,
            max_offline_seconds: 30,
        }),
    }))
}

#[test]
fn switching_accounts_blocks_cached_mail_even_after_returning_to_the_original_account() {
    let a = cached_body(account(41, 101).binding);
    let b = cached_body(account(42, 102).binding);
    // Isolate each key as well as changing both. The device, message and part
    // stay identical and all checks occur inside the original offline window.
    for next in [
        b,
        cache::Scope {
            actor_id: b.actor_id,
            ..a
        },
        cache::Scope {
            mailbox_id: b.mailbox_id,
            ..a
        },
        cache::Scope {
            tenant_id: TENANT + 1,
            ..a
        },
        cache::Scope {
            generation: NonZeroU64::new(4).unwrap(),
            ..a
        },
    ] {
        let mut original = cache::Guard::new(a);
        assert!(original.plan(a, 100, 1, online(a, 100)).can_display());
        assert!(original
            .plan(a, 101, 1, cache::Event::Offline)
            .can_display());

        let mut replacement = cache::Guard::new(next);
        assert!(replacement
            .plan(next, 102, 1, online(next, 102))
            .can_display());
        for denied in [
            original.plan(next, 102, 1, cache::Event::Offline),
            original.plan(a, 103, 1, online(a, 103)),
        ] {
            assert_eq!(denied.access, Err(cache::Denial::ScopeMismatch));
            assert!(!denied.can_display());
            assert!(denied.purge_required());
            assert_eq!(denied.pending, cache::PendingActions::Block);
        }
        assert!(replacement
            .plan(next, 103, 1, cache::Event::Offline)
            .can_display());
    }
}

fn sent_folder(account: Selection) -> sent::Target {
    sent::Target {
        folder: Folder {
            tenant_id: account.binding.tenant_id,
            mailbox_id: account.binding.mailbox_id.get(),
            folder_id: account.folder_id,
        },
        generation: Generation(5),
        writable: true,
        deleted: false,
    }
}

fn draft(account: Selection, targets: &[sent::Target]) -> sent::Snapshot<'_> {
    let binding = account.binding;
    sent::Snapshot {
        submission: sent::Submission {
            binding: sent::Binding {
                tenant_id: binding.tenant_id,
                actor_id: binding.actor_id,
                mailbox_id: binding.mailbox_id,
                generation: binding.generation,
            },
            message_id: MessageId::new(9).unwrap(),
            operation: OperationId([1; 16]),
        },
        mailbox_owner: binding.actor_id,
        sender_copy_allowed: true,
        default_folder_id: account.folder_id,
        targets,
    }
}

#[test]
fn switched_account_cannot_redirect_a_draft_or_complete_its_sent_copy() -> Result<(), sent::Error> {
    let a = account(41, 101);
    let b = account(42, 102);
    let folders_a = [sent_folder(a)];
    let folders_b = [sent_folder(b)];
    let first = draft(a, &folders_a);
    let second = draft(b, &folders_b);
    let mut original = sent::SentCopyChoice::new(first.submission)?;
    let mut other = sent::SentCopyChoice::new(second.submission)?;
    original.select(first, Some(a.folder_id))?;
    other.select(second, Some(b.folder_id))?;

    for mixed in [
        second,
        sent::Snapshot {
            submission: second.submission,
            ..first
        },
        sent::Snapshot {
            mailbox_owner: second.mailbox_owner,
            ..first
        },
        sent::Snapshot {
            targets: second.targets,
            ..first
        },
    ] {
        assert!(matches!(
            original.plan(mixed),
            Err(sent::Error::InvalidScope)
        ));
    }

    let plan_a = original.plan(first)?;
    let plan_b = other.plan(second)?;
    assert_eq!(plan_a.action, sent::Action::Send);
    assert_eq!(plan_a.attempt, 1);
    assert!(plan_a.submission == first.submission);
    assert!(plan_b.submission == second.submission);
    assert_eq!(plan_a.destination.folder_id, a.folder_id);
    assert!(plan_a.destination == plan_b.destination);
    assert_eq!(
        original.confirm(plan_b, sent::Outcome::Archived),
        Err(sent::Error::ReceiptMismatch)
    );
    other.confirm(plan_b, sent::Outcome::Archived)?;
    original.confirm(plan_a, sent::Outcome::DeliveredButCopyFailed)?;
    assert!(matches!(
        original.plan(second),
        Err(sent::Error::InvalidScope)
    ));
    let retry = original.plan(first)?;
    assert_eq!(retry.action, sent::Action::RestoreCopyOnly);
    assert!(retry.submission == first.submission);
    original.confirm(retry, sent::Outcome::Archived)?;
    assert_eq!(original.next_action(), Err(sent::Error::Complete));
    Ok(())
}
