//! Native My Day (#1020) through the public JMAP planner and fresh task snapshots.

use jiff::{civil::date, Timestamp};
use setjoin_contracts::ids::{ActorId, MailboxId};
use setjoin_jmap::my_day::{
    plan,
    Action::{self, Add, Complete, Refresh, Remove, Reorder},
    Completion, Day, Denial, NativePlan, Scope,
    Status::{self, Cancelled, Completed, InProgress, NeedsAction},
    Task, MAX_MEMBERS, MAX_TASKS,
};

const ZONE: &str = "Asia/Kathmandu";
const BEFORE: &str = "2026-12-31T18:14:59Z";
const MIDNIGHT: &str = "2026-12-31T18:15:00Z";

fn owner() -> Scope {
    Scope {
        tenant_id: 10,
        user_id: ActorId::new(20).unwrap(),
        mailbox_id: MailboxId::new(30).unwrap(),
    }
}

fn task(id: i64, status: Status) -> Task {
    Task {
        scope: owner(),
        id,
        status,
    }
}

fn today(ids: &[i64]) -> Day {
    Day {
        scope: owner(),
        date: date(2026, 12, 31),
        task_ids: ids.to_vec(),
    }
}

fn at(instant: &str) -> Timestamp {
    instant.parse().unwrap()
}

fn edit(day: &Day, tasks: &[Task], action: Action<'_>) -> Result<NativePlan, Denial> {
    plan(owner(), ZONE, at(BEFORE), Some(day), tasks, action)
}

#[test]
fn rank_survives_projection_changes_and_readding_appends() -> Result<(), Denial> {
    let mut tasks = [
        task(7, NeedsAction),
        task(4, InProgress),
        task(9, NeedsAction),
        task(2, NeedsAction),
    ];
    let mut current = plan(owner(), ZONE, at(BEFORE), None, &tasks, Refresh)?;
    assert_eq!(current.day, today(&[]));
    assert_eq!(current.complete, None);
    let edits: [(Action<'_>, &[i64]); 8] = [
        (Add(9), &[9]),
        (Add(4), &[9, 4]),
        (Add(7), &[9, 4, 7]),
        (Reorder(&[7, 9, 4]), &[7, 9, 4]),
        (Add(9), &[7, 9, 4]),
        (Remove(9), &[7, 4]),
        (Refresh, &[7, 4]),
        (Add(9), &[7, 4, 9]),
    ];
    for (action, expected) in edits {
        tasks.rotate_left(1);
        current = edit(&current.day, &tasks, action)?;
        assert_eq!(current.day, today(expected), "{action:?}");
        assert_eq!(current.complete, None, "{action:?}");
    }

    for order in [&[7, 9][..], &[7, 4, 9, 4], &[7, 4, 2], &[7, 4, 9, 2]] {
        assert_eq!(
            edit(&current.day, &tasks, Reorder(order)),
            Err(Denial::InvalidOrder),
            "{order:?}"
        );
    }
    for action in [Complete(2), Remove(2)] {
        assert_eq!(edit(&current.day, &tasks, action), Err(Denial::NotMember));
    }
    Ok(())
}

#[test]
fn native_status_controls_completion_retry_and_midnight_order() -> Result<(), Denial> {
    let day = today(&[9, 4, 7, 2]);
    let mut tasks = [
        task(2, NeedsAction),
        task(4, InProgress),
        task(7, InProgress),
        task(9, NeedsAction),
    ];
    let intent = edit(&day, &tasks, Complete(4))?;
    assert_eq!(intent.day, day);
    assert_eq!(
        intent.complete,
        Some(Completion {
            scope: owner(),
            task_id: 4,
        })
    );
    let rollover = |tasks: &[Task], action| {
        plan(
            owner(),
            ZONE,
            at(MIDNIGHT),
            Some(&intent.day),
            tasks,
            action,
        )
    };
    // A completion intent alone cannot drop a task at rollover.
    assert_eq!(rollover(&tasks, Refresh)?.day.task_ids, [9, 4, 7, 2]);
    tasks[1].status = Completed;
    tasks[0].status = Cancelled;
    let retry = edit(&intent.day, &tasks, Complete(4))?;
    assert_eq!(retry.day, day);
    assert_eq!(retry.complete, None);
    assert_eq!(edit(&day, &tasks, Complete(2)), Err(Denial::ClosedTask));

    let rolled = rollover(&tasks, Refresh)?;
    assert_eq!(rolled.day.date, date(2027, 1, 1));
    assert_eq!(rolled.day.scope, owner());
    assert_eq!(rolled.day.task_ids, [9, 7]);
    assert_eq!(rolled.complete, None);
    assert_eq!(rollover(&tasks, Reorder(&[7, 9]))?.day.task_ids, [7, 9]);
    assert_eq!(
        rollover(&tasks, Reorder(&[7, 4, 9])),
        Err(Denial::InvalidOrder)
    );
    assert_eq!(rollover(&tasks, Complete(4)), Err(Denial::NotMember));
    for id in [2, 4] {
        assert_eq!(rollover(&tasks, Add(id)), Err(Denial::ClosedTask));
    }
    assert_eq!(edit(&rolled.day, &tasks, Refresh), Err(Denial::FutureDay));
    Ok(())
}

#[test]
fn matching_task_ids_cannot_bridge_tenants_users_or_mailboxes() -> Result<(), Denial> {
    let day = today(&[5]);
    let own = task(5, NeedsAction);
    let invalid = Scope {
        tenant_id: 0,
        ..owner()
    };
    assert_eq!(
        plan(invalid, ZONE, at(BEFORE), None, &[], Refresh),
        Err(Denial::InvalidScope)
    );
    for scope in [
        Scope {
            tenant_id: 11,
            ..owner()
        },
        Scope {
            user_id: ActorId::new(21).unwrap(),
            ..owner()
        },
        Scope {
            mailbox_id: MailboxId::new(31).unwrap(),
            ..owner()
        },
    ] {
        let other = Task { scope, ..own };
        let other_day = Day {
            scope,
            ..day.clone()
        };
        let allowed = plan(
            scope,
            ZONE,
            at(BEFORE),
            Some(&other_day),
            &[other],
            Complete(5),
        )?;
        assert_eq!(allowed.complete, Some(Completion { scope, task_id: 5 }));
        assert_eq!(
            edit(&other_day, &[own], Complete(5)),
            Err(Denial::InvalidScope)
        );
        assert_eq!(edit(&day, &[other], Complete(5)), Err(Denial::InvalidScope));
        let unrelated = Task { id: 6, ..other };
        assert_eq!(
            edit(&day, &[own, unrelated], Complete(5)),
            Err(Denial::InvalidScope)
        );
    }
    Ok(())
}

#[test]
fn incomplete_or_ambiguous_snapshots_cannot_be_repaired_by_an_edit() {
    let day = today(&[5, 8]);
    let own = task(5, NeedsAction);
    let tasks = [own, task(8, Completed)];
    assert_eq!(edit(&day, &[own], Remove(8)), Err(Denial::MissingTask));
    assert_eq!(
        plan(
            owner(),
            ZONE,
            at("2027-01-10T12:00:00Z"),
            Some(&day),
            &[own],
            Complete(5),
        ),
        Err(Denial::MissingTask)
    );
    assert_eq!(
        edit(&day, &[own, tasks[1], task(8, InProgress)], Remove(8)),
        Err(Denial::DuplicateTask)
    );
    assert_eq!(
        edit(&today(&[5, 5]), &tasks, Reorder(&[5])),
        Err(Denial::InvalidOrder)
    );
    assert_eq!(edit(&day, &tasks, Add(0)), Err(Denial::InvalidId));
    assert_eq!(
        edit(&day, &tasks, Reorder(&[5, -8])),
        Err(Denial::InvalidId)
    );
    for zone in ["", "Etc/Unknown", "Asia//Kathmandu"] {
        assert_eq!(
            plan(owner(), zone, at(BEFORE), Some(&day), &tasks, Complete(5)),
            Err(Denial::InvalidZone)
        );
    }
}

#[test]
fn completed_member_counts_toward_capacity_until_local_rollover() -> Result<(), Denial> {
    assert_eq!((MAX_MEMBERS, MAX_TASKS), (256, 4096));
    let mut tasks: Vec<_> = (1..=4096).map(|id| task(id, NeedsAction)).collect();
    tasks[1].status = Completed;
    let mut ids: Vec<_> = (1..=256).rev().collect();
    let full = today(&ids);
    assert_eq!(edit(&full, &tasks, Add(42))?.day, full);
    assert_eq!(edit(&full, &tasks, Add(4096)), Err(Denial::TooManyMembers));
    let next = plan(owner(), ZONE, at(MIDNIGHT), Some(&full), &tasks, Add(4096))?;
    ids.retain(|&id| id != 2);
    ids.push(4096);
    assert_eq!(next.day.task_ids, ids);
    assert_eq!(next.complete, None);
    tasks.push(task(4097, NeedsAction));
    assert_eq!(edit(&full, &tasks, Refresh), Err(Denial::TooManyTasks));
    Ok(())
}
