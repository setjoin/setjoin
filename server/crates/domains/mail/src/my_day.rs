//! Native My Day preflight (#1020). Supply the verified personal scope, user
//! time zone, clock and fresh native task projections. No cloud or write path.
#![forbid(unsafe_code)]

use jiff::{civil::Date, tz::TimeZone, Timestamp};
use setjoin_contracts::ids::{ActorId, MailboxId};
use std::collections::{BTreeMap, BTreeSet};

pub const MAX_TASKS: usize = 4096;
pub const MAX_MEMBERS: usize = 256;
const MAX_ZONE_BYTES: usize = 64;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Scope {
    pub tenant_id: i64,
    pub user_id: ActorId,
    pub mailbox_id: MailboxId,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Status {
    NeedsAction,
    InProgress,
    Completed,
    Cancelled,
}

impl Status {
    fn open(self) -> bool {
        matches!(self, Self::NeedsAction | Self::InProgress)
    }
}

/// Read from the original task, including when it changed outside My Day.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Task {
    pub scope: Scope,
    pub id: i64,
    pub status: Status,
}

/// Position in the list is the only rank. No task fields are persisted here.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Day {
    pub scope: Scope,
    pub date: Date,
    pub task_ids: Vec<i64>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Action<'a> {
    Refresh,
    Add(i64),
    Reorder(&'a [i64]),
    Remove(i64),
    Complete(i64),
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Completion {
    pub scope: Scope,
    pub task_id: i64,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct NativePlan {
    pub day: Day,
    /// Intent only. The original task writer owns status and completedAt.
    pub complete: Option<Completion>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    InvalidScope,
    InvalidZone,
    FutureDay,
    TooManyTasks,
    TooManyMembers,
    InvalidId,
    DuplicateTask,
    MissingTask,
    ClosedTask,
    NotMember,
    InvalidOrder,
}

fn local_date(zone: &str, now: Timestamp) -> Result<Date, Denial> {
    if zone.is_empty()
        || zone.len() > MAX_ZONE_BYTES
        || !zone
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'/' | b'_' | b'-' | b'+'))
        || zone.split('/').any(str::is_empty)
    {
        return Err(Denial::InvalidZone);
    }
    let zone = TimeZone::get(zone).map_err(|_| Denial::InvalidZone)?;
    // Jiff also resolves the CLDR placeholder Etc/Unknown with a zero offset.
    if zone.is_unknown() {
        return Err(Denial::InvalidZone);
    }
    Ok(zone.to_datetime(now).date())
}

fn task_index(scope: Scope, tasks: &[Task]) -> Result<BTreeMap<i64, Status>, Denial> {
    if tasks.len() > MAX_TASKS {
        return Err(Denial::TooManyTasks);
    }
    let mut index = BTreeMap::new();
    for task in tasks {
        if task.scope != scope {
            return Err(Denial::InvalidScope);
        }
        if task.id <= 0 {
            return Err(Denial::InvalidId);
        }
        if index.insert(task.id, task.status).is_some() {
            return Err(Denial::DuplicateTask);
        }
    }
    Ok(index)
}

fn members(ids: &[i64]) -> Result<BTreeSet<i64>, Denial> {
    if ids.len() > MAX_MEMBERS {
        return Err(Denial::TooManyMembers);
    }
    let mut seen = BTreeSet::new();
    for &id in ids {
        if id <= 0 {
            return Err(Denial::InvalidId);
        }
        if !seen.insert(id) {
            return Err(Denial::InvalidOrder);
        }
    }
    Ok(seen)
}

/// Validate the entire snapshot before returning a replacement. A missing
/// original is never evidence of completion, even after several missed days.
/// Apply the action to today's membership after rollover.
pub fn plan(
    scope: Scope,
    zone: &str,
    now: Timestamp,
    previous: Option<&Day>,
    tasks: &[Task],
    action: Action<'_>,
) -> Result<NativePlan, Denial> {
    if scope.tenant_id <= 0 || previous.is_some_and(|day| day.scope != scope) {
        return Err(Denial::InvalidScope);
    }
    let date = local_date(zone, now)?;
    let index = task_index(scope, tasks)?;
    let status = |id: i64| {
        if id <= 0 {
            return Err(Denial::InvalidId);
        }
        index.get(&id).copied().ok_or(Denial::MissingTask)
    };
    let mut task_ids = Vec::new();
    let mut active = BTreeSet::new();
    if let Some(day) = previous {
        if day.date > date {
            return Err(Denial::FutureDay);
        }
        active = members(&day.task_ids)?;
        for &id in &day.task_ids {
            let original = status(id)?;
            if day.date == date || original.open() {
                task_ids.push(id);
            } else {
                active.remove(&id);
            }
        }
    }

    let member = |id| {
        let original = status(id)?;
        active
            .contains(&id)
            .then_some(original)
            .ok_or(Denial::NotMember)
    };
    let mut complete = None;
    match action {
        Action::Refresh => {}
        Action::Add(id) => {
            let original = status(id)?;
            if !active.contains(&id) {
                if !original.open() {
                    return Err(Denial::ClosedTask);
                }
                if task_ids.len() >= MAX_MEMBERS {
                    return Err(Denial::TooManyMembers);
                }
                task_ids.push(id);
            }
        }
        Action::Reorder(order) => {
            if members(order)? != active {
                return Err(Denial::InvalidOrder);
            }
            task_ids = order.to_vec();
        }
        Action::Remove(id) => {
            member(id)?;
            task_ids.retain(|&other| other != id);
        }
        Action::Complete(id) => match member(id)? {
            Status::Cancelled => return Err(Denial::ClosedTask),
            Status::Completed => {}
            Status::NeedsAction | Status::InProgress => {
                complete = Some(Completion { scope, task_id: id });
            }
        },
    }
    Ok(NativePlan {
        day: Day {
            scope,
            date,
            task_ids,
        },
        complete,
    })
}

#[cfg(test)]
mod tests {
    use super::{Action::*, Denial::*, Status::*, *};
    use jiff::civil::date;

    fn owner() -> Scope {
        Scope {
            tenant_id: 11,
            user_id: ActorId::new(22).unwrap(),
            mailbox_id: MailboxId::new(33).unwrap(),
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
            date: date(2026, 3, 8),
            task_ids: ids.to_vec(),
        }
    }

    fn at(instant: &str) -> Timestamp {
        instant.parse().unwrap()
    }

    fn edit(day: &Day, tasks: &[Task], action: Action<'_>) -> Result<NativePlan, Denial> {
        plan(
            owner(),
            "UTC",
            at("2026-03-08T12:00:00Z"),
            Some(day),
            tasks,
            action,
        )
    }

    #[test]
    fn offline_edits_only_change_membership_and_order() -> Result<(), Denial> {
        let tasks = [task(7, InProgress), task(9, NeedsAction)];
        let first = plan(
            owner(),
            "UTC",
            at("2026-03-08T00:00:00Z"),
            None,
            &tasks,
            Add(7),
        )?;
        assert_eq!(first.day, today(&[7]));
        assert_eq!(first.complete, None);
        let both = edit(&first.day, &tasks, Add(9))?;
        assert_eq!(both.day, today(&[7, 9]));
        assert_eq!(edit(&both.day, &tasks, Add(7))?, both);
        let sorted = edit(&both.day, &tasks, Reorder(&[9, 7]))?;
        assert_eq!(sorted.day, today(&[9, 7]));
        assert_eq!(sorted.complete, None);
        let removed = edit(&sorted.day, &tasks, Remove(9))?;
        assert_eq!(removed, first);
        assert_eq!(edit(&removed.day, &tasks, Add(9))?, both);
        Ok(())
    }

    #[test]
    fn completion_targets_original_and_waits_for_native_status() -> Result<(), Denial> {
        let day = today(&[9, 7]);
        let open = [task(7, InProgress), task(9, NeedsAction)];
        let intent = edit(&day, &open, Complete(7))?;
        assert_eq!(intent.day, day);
        assert_eq!(
            intent.complete,
            Some(Completion {
                scope: owner(),
                task_id: 7,
            })
        );
        let done = [task(7, Completed), task(9, NeedsAction)];
        let retry = edit(&intent.day, &done, Complete(7))?;
        assert_eq!(retry.day, day);
        assert_eq!(retry.complete, None);

        let later = |tasks: &[Task], action| {
            plan(
                owner(),
                "UTC",
                at("2026-04-01T00:00:00Z"),
                Some(&intent.day),
                tasks,
                action,
            )
        };
        assert_eq!(later(&open, Refresh)?.day.task_ids, [9, 7]);
        assert_eq!(later(&done, Refresh)?.day.task_ids, [9]);
        assert_eq!(later(&done, Reorder(&[7, 9])), Err(InvalidOrder));
        assert_eq!(later(&[task(9, NeedsAction)], Refresh), Err(MissingTask));
        Ok(())
    }

    #[test]
    fn rollover_uses_local_midnight_after_short_and_long_days() -> Result<(), Denial> {
        let tasks = [
            task(1, NeedsAction),
            task(2, Completed),
            task(3, InProgress),
            task(4, Cancelled),
        ];
        for (start, before, midnight, next) in [
            (
                date(2026, 3, 8),
                "2026-03-09T03:59:59Z",
                "2026-03-09T04:00:00Z",
                date(2026, 3, 9),
            ),
            (
                date(2026, 11, 1),
                "2026-11-02T04:59:59Z",
                "2026-11-02T05:00:00Z",
                date(2026, 11, 2),
            ),
        ] {
            let day = Day {
                date: start,
                ..today(&[3, 2, 1, 4])
            };
            let refresh = |instant| {
                plan(
                    owner(),
                    "America/New_York",
                    at(instant),
                    Some(&day),
                    &tasks,
                    Refresh,
                )
            };
            assert_eq!(refresh(before)?.day, day);
            let rolled = refresh(midnight)?;
            assert_eq!(rolled.day.date, next);
            assert_eq!(rolled.day.task_ids, [3, 1]);
            assert_eq!(rolled.complete, None);
        }
        Ok(())
    }

    #[test]
    fn reorder_requires_exact_membership_and_other_edits_check_targets() {
        let day = today(&[1, 2]);
        let tasks = [
            task(1, InProgress),
            task(2, Cancelled),
            task(3, NeedsAction),
        ];
        for ids in [&[1, 1][..], &[1], &[1, 3], &[1, 2, 3]] {
            assert_eq!(edit(&day, &tasks, Reorder(ids)), Err(InvalidOrder));
        }
        assert_eq!(edit(&day, &tasks, Complete(2)), Err(ClosedTask));
        assert_eq!(edit(&day, &tasks, Complete(3)), Err(NotMember));
        assert_eq!(edit(&day, &tasks, Remove(3)), Err(NotMember));
        assert_eq!(edit(&day, &tasks, Add(4)), Err(MissingTask));
        assert_eq!(edit(&day, &tasks, Add(0)), Err(InvalidId));
        assert_eq!(edit(&today(&[]), &tasks, Add(2)), Err(ClosedTask));
        assert_eq!(day, today(&[1, 2]));
    }

    #[test]
    fn rejects_mixed_scopes_even_for_unreferenced_tasks() {
        let day = today(&[1]);
        let own = task(1, NeedsAction);
        for scope in [
            Scope {
                tenant_id: 12,
                ..owner()
            },
            Scope {
                user_id: ActorId::new(23).unwrap(),
                ..owner()
            },
            Scope {
                mailbox_id: MailboxId::new(34).unwrap(),
                ..owner()
            },
        ] {
            let foreign = Task {
                scope,
                ..task(2, NeedsAction)
            };
            assert_eq!(edit(&day, &[own, foreign], Complete(1)), Err(InvalidScope));
            let foreign_day = Day {
                scope,
                ..today(&[1])
            };
            assert_eq!(edit(&foreign_day, &[own], Remove(1)), Err(InvalidScope));
        }
    }

    #[test]
    fn rejects_invalid_snapshots_dates_and_zone_fallbacks() {
        let own = task(1, NeedsAction);
        let day = today(&[1]);
        let invalid = Scope {
            tenant_id: 0,
            ..owner()
        };
        let now = at("2026-03-07T16:00:00Z");
        assert_eq!(
            plan(invalid, "UTC", now, None, &[], Refresh),
            Err(InvalidScope)
        );
        assert_eq!(edit(&day, &[task(-1, InProgress)], Refresh), Err(InvalidId));
        assert_eq!(edit(&day, &[own, own], Refresh), Err(DuplicateTask));
        assert_eq!(edit(&today(&[1, 1]), &[own], Refresh), Err(InvalidOrder));
        assert_eq!(edit(&today(&[-1]), &[own], Refresh), Err(InvalidId));
        let long_zone = "a".repeat(MAX_ZONE_BYTES + 1);
        let refresh = |zone| plan(owner(), zone, now, Some(&day), &[own], Refresh);
        assert_eq!(refresh("UTC"), Err(FutureDay));
        assert_eq!(refresh("Asia/Shanghai").map(|p| p.day), Ok(day.clone()));
        for zone in ["", "Etc/Unknown", "Invalid/Zone", "../UTC", &long_zone] {
            assert_eq!(refresh(zone), Err(InvalidZone));
        }
    }

    #[test]
    fn bounds_inputs_before_scanning_and_never_evicts_to_make_room() -> Result<(), Denial> {
        let ids: Vec<_> = (1..=i64::try_from(MAX_MEMBERS).unwrap()).collect();
        let mut tasks: Vec<_> = (1..=i64::try_from(MAX_TASKS).unwrap())
            .map(|id| task(id, NeedsAction))
            .collect();
        let full = today(&ids);
        assert_eq!(edit(&full, &tasks, Add(1))?.day, full);
        assert_eq!(edit(&full, &tasks, Add(257)), Err(TooManyMembers));
        let excess = vec![1; MAX_MEMBERS + 1];
        assert_eq!(edit(&full, &tasks, Reorder(&excess)), Err(TooManyMembers));
        assert_eq!(edit(&today(&excess), &tasks, Refresh), Err(TooManyMembers));
        tasks.push(task(i64::MAX, NeedsAction));
        assert_eq!(edit(&full, &tasks, Refresh), Err(TooManyTasks));
        Ok(())
    }
}
