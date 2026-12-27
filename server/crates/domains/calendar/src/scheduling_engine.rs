//! In-memory scheduling previews over caller-authorized snapshots. The caller
//! supplies verified identities, current grants, complete busy time and a clock.
//! No operation reserves a slot, delivers a reminder or writes a contact or task.
#![forbid(unsafe_code)]

use crate::{
    booking_slots::{generate_slots, BookingPage, SlotError},
    contact_dedup::{self, ContactRef, DedupError, DuplicateCluster},
    delegate_acl::{CalendarItem, DelegateAcl, ItemAccess},
    recurrence_dst::{self, DstPolicy, ExpansionError, Occurrence, Series},
    reminder_planner::{PlanError, Recurrence, Reminder, ReminderKind, Schedule},
    resource_booking_itip::{self as itip, Method, ResourcePolicy, Revision, Transition},
    room_policy::{self, BookingRequest},
    task_dependency_dag::{self as dag, Dependency, DueDateShift, Task, TaskDependencyDag},
    vcard_merge::{self, Contact, MergeResult, VersionedContact},
};
use jiff::{civil::DateTime, tz::TimeZone, SignedDuration, Span, Timestamp};
use std::ops::Range;

/// Limit independent recurrence scans even when no occurrences overlap.
pub const MAX_BUSY_SERIES: usize = 256;
/// Shared by snapshot intervals and expanded occurrences, before merging.
pub const MAX_BUSY_INTERVALS: usize = recurrence_dst::MAX_OCCURRENCES;

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum SchedulingError {
    Expansion(ExpansionError),
    Reminder(PlanError),
    Slots(SlotError),
    Resource(itip::Error),
    SubsecondTime,
    DetachedRequestRequired,
    UnknownOccurrence,
    Merge(vcard_merge::MergeError),
    Dedup(DedupError),
    Tasks(dag::DagError),
}

/// The planner normally resolves folds to their first instant. Once the series
/// or task has resolved a civil time, anchor the one-shot alarm in UTC instead.
fn alarm(kind: ReminderKind, id: i64, due: Timestamp) -> Result<Reminder, SchedulingError> {
    Reminder::new(
        kind,
        id,
        0,
        Schedule {
            start: TimeZone::UTC.to_datetime(due),
            zone: TimeZone::UTC,
            recurrence: Recurrence::Once,
        },
    )
    .map_err(SchedulingError::Reminder)
}

#[derive(Debug, Eq, PartialEq)]
pub struct EventPlan {
    recurring: bool,
    occurrences: Vec<Occurrence>,
}

impl EventPlan {
    pub fn expand(
        series: &Series<'_>,
        window: Range<Timestamp>,
        limit: usize,
    ) -> Result<Self, SchedulingError> {
        Ok(Self {
            occurrences: series
                .expand(window, limit)
                .map_err(SchedulingError::Expansion)?,
            recurring: !series.rrule.trim().is_empty(),
        })
    }

    pub fn occurrences(&self) -> &[Occurrence] {
        &self.occurrences
    }

    fn resource_events(
        &self,
        recurrence_id: Option<i64>,
    ) -> Result<&[Occurrence], SchedulingError> {
        if let Some(id) = recurrence_id {
            let original =
                Timestamp::from_second(id).map_err(|_| SchedulingError::UnknownOccurrence)?;
            return self
                .occurrences
                .iter()
                .find(|o| o.recurrence_id == original)
                .map(std::slice::from_ref)
                .ok_or(SchedulingError::UnknownOccurrence);
        }
        // A master reply uses the slot start as the RECURRENCE-ID for each
        // excluded instance, which would misidentify a moved exception.
        if self.occurrences.iter().any(|o| o.start != o.recurrence_id) {
            return Err(SchedulingError::DetachedRequestRequired);
        }
        Ok(&self.occurrences)
    }

    /// Initial reminders in occurrence order. The lead is elapsed time before
    /// the effective start, even if it crosses a transition or the window edge.
    pub fn reminders(
        &self,
        event_id: i64,
        lead_seconds: u32,
    ) -> Result<Vec<Reminder>, SchedulingError> {
        if event_id <= 0 {
            return Err(SchedulingError::Reminder(PlanError::InvalidItemId));
        }
        let lead = SignedDuration::from_secs(i64::from(lead_seconds));
        self.occurrences
            .iter()
            .map(|event| {
                let due = event
                    .start
                    .checked_sub(lead)
                    .map_err(|_| SchedulingError::Reminder(PlanError::TimeOutOfRange))?;
                alarm(ReminderKind::Event, event_id, due)
            })
            .collect()
    }
}

/// Only full-access projections retain original recurrence IDs and exceptions.
#[derive(Debug, Eq, PartialEq)]
pub enum DelegateSchedule<'a> {
    Denied,
    BusyOnly(Vec<Range<Timestamp>>),
    Details {
        access: ItemAccess<'a>,
        plan: EventPlan,
    },
}

pub enum ResourceAction<'a> {
    /// For a master REQUEST expand the complete series, not a display page.
    /// For a detached REQUEST the revision selects the original recurrence ID.
    Request {
        plan: &'a EventPlan,
        private: bool,
    },
    Cancel,
}

/// One scheduling snapshot. Refresh it and the ACL on each retry.
pub struct SchedulingEngine {
    now: Timestamp,
    busy: Vec<Range<Timestamp>>,
}

// Match generate_slots' elapsed-day horizon, including across DST. Apply
// margins only after intersecting the query with the bookable interval.
fn busy_window(
    page: &BookingPage<'_>,
    now: Timestamp,
    window: &Range<Timestamp>,
) -> Result<Option<Range<Timestamp>>, SlotError> {
    use SlotError::OutOfRange;
    if window.is_empty() {
        return Err(SlotError::InvalidWindow);
    }
    if !(1..=365).contains(&page.max_advance_days) {
        return Err(SlotError::InvalidHorizon);
    }
    let notice = SignedDuration::from_mins(i64::from(page.min_notice_minutes));
    let hours = i64::from(page.max_advance_days)
        .checked_mul(24)
        .ok_or(OutOfRange)?;
    let horizon = SignedDuration::from_hours(hours);
    let earliest = window
        .start
        .max(now.checked_add(notice).map_err(|_| OutOfRange)?);
    let latest = window
        .end
        .min(now.checked_add(horizon).map_err(|_| OutOfRange)?);
    if earliest >= latest {
        return Ok(None);
    }
    let before = SignedDuration::from_mins(i64::from(page.buffer_before_minutes));
    let after = SignedDuration::from_mins(i64::from(page.buffer_after_minutes));
    Ok(Some(
        earliest.checked_sub(before).map_err(|_| OutOfRange)?
            ..latest.checked_add(after).map_err(|_| OutOfRange)?,
    ))
}

impl SchedulingEngine {
    /// Include holds and buffer margins. For resource updates exclude the
    /// reservation being replaced. Unknown availability must fail upstream.
    /// Supply a whole-second clock for delegate and resource decisions.
    pub fn new(now: Timestamp, busy: &[Range<Timestamp>]) -> Result<Self, SchedulingError> {
        if busy.len() > MAX_BUSY_INTERVALS {
            return Err(SchedulingError::Expansion(ExpansionError::OccurrenceLimit));
        }
        if busy.iter().any(|span| span.end < span.start) {
            return Err(SchedulingError::Slots(SlotError::InvalidBusyInterval));
        }
        let mut busy: Vec<_> = busy
            .iter()
            .filter(|span| !span.is_empty())
            .cloned()
            .collect();
        busy.sort_unstable_by_key(|span| span.start);
        Ok(Self { now, busy })
    }

    pub fn delegate_schedule<'a>(
        &self,
        acl: &DelegateAcl,
        actor: i64,
        item: CalendarItem<'a>,
        series: &Series<'_>,
        window: Range<Timestamp>,
        limit: usize,
    ) -> Result<DelegateSchedule<'a>, SchedulingError> {
        let access = acl.evaluate(actor, item, seconds(self.now)?);
        if access == ItemAccess::Denied {
            return Ok(DelegateSchedule::Denied);
        }
        let plan = EventPlan::expand(series, window, limit)?;
        if access == ItemAccess::BusyOnly {
            let spans = plan
                .occurrences
                .into_iter()
                .map(|o| o.start..o.end)
                .collect();
            return Ok(DelegateSchedule::BusyOnly(spans));
        }
        Ok(DelegateSchedule::Details { access, plan })
    }

    /// Expand busy series only across the bookable window and its margins.
    /// Exceeding either busy limit fails the whole preview.
    pub fn available_slots(
        &self,
        page: &BookingPage<'_>,
        window: Range<Timestamp>,
        series: &[Series<'_>],
        limit: usize,
    ) -> Result<Vec<Range<Timestamp>>, SchedulingError> {
        const EXCEEDED: SchedulingError =
            SchedulingError::Expansion(ExpansionError::OccurrenceLimit);
        if series.len() > MAX_BUSY_SERIES {
            return Err(EXCEEDED);
        }
        let generate = |busy: &[Range<Timestamp>]| {
            generate_slots(page, self.now, window.clone(), busy, limit)
                .map_err(SchedulingError::Slots)
        };
        if series.is_empty() {
            return generate(&self.busy);
        }
        let Some(bounds) = busy_window(page, self.now, &window).map_err(SchedulingError::Slots)?
        else {
            // Preserve page validation even when the intersection is empty.
            return generate(&self.busy);
        };
        let mut busy = self.busy.clone();
        for source in series {
            let remaining = MAX_BUSY_INTERVALS.checked_sub(busy.len()).ok_or(EXCEEDED)?;
            // The expander requires a positive limit. At capacity, still allow
            // a series with no overlaps and reject its first actual occurrence.
            let occurrences = source
                .expand(bounds.clone(), remaining.max(1))
                .map_err(SchedulingError::Expansion)?;
            if occurrences.len() > remaining {
                return Err(EXCEEDED);
            }
            busy.extend(occurrences.into_iter().map(|o| o.start..o.end));
        }
        generate(&busy)
    }

    /// Excluded indices on a master reply refer to the supplied plan's order.
    /// Pass the last committed revision (including cancellations) for replay checks.
    pub fn process_resource<'a>(
        &self,
        policy: &ResourcePolicy<'_>,
        previous: Option<Revision<'_>>,
        revision: Revision<'a>,
        action: ResourceAction<'_>,
    ) -> Result<Option<Transition<'a>>, SchedulingError> {
        let slots;
        let method = match action {
            ResourceAction::Cancel => Method::Cancel,
            ResourceAction::Request { plan, private } => {
                let events = plan.resource_events(revision.key.recurrence_id)?;
                // Both lists are ordered by start. Once the earliest remaining
                // interval starts at or after this event's end, none can clash.
                let mut busy = self.busy.iter().peekable();
                slots = events
                    .iter()
                    .map(|event| {
                        while busy.next_if(|span| span.end <= event.start).is_some() {}
                        Ok(room_policy::Occurrence {
                            start: seconds(event.start)?,
                            end: seconds(event.end)?,
                            conflicts: busy.peek().is_some_and(|span| span.start < event.end),
                        })
                    })
                    .collect::<Result<Vec<_>, SchedulingError>>()?;
                let booking = match slots.as_slice() {
                    [one] if !plan.recurring || revision.key.recurrence_id.is_some() => {
                        BookingRequest::Single(one)
                    }
                    _ => BookingRequest::Recurring(&slots),
                };
                Method::Request { booking, private }
            }
        };
        itip::process_itip(policy, previous, revision, method, seconds(self.now)?)
            .map_err(SchedulingError::Resource)
    }
}

// Policy and wire contracts take whole Unix seconds. Never truncate an
// occurrence, recurrence ID or revocation boundary.
fn seconds(at: Timestamp) -> Result<i64, SchedulingError> {
    if at.subsec_nanosecond() != 0 {
        return Err(SchedulingError::SubsecondTime);
    }
    Ok(at.as_second())
}

/// A tentative three-way merge. Review conflicts and duplicate suggestions
/// before using the returned resolution for a conditional write.
#[derive(Debug, Eq, PartialEq)]
pub struct ContactSync {
    id: i64,
    pub merged: MergeResult,
}

impl ContactSync {
    pub fn preview(
        id: i64,
        base: VersionedContact<'_>,
        local: &Contact,
        remote: VersionedContact<'_>,
    ) -> Result<Self, SchedulingError> {
        if id <= 0 {
            return Err(SchedulingError::Dedup(DedupError::InvalidId));
        }
        let merged =
            vcard_merge::merge_contact(base, local, remote).map_err(SchedulingError::Merge)?;
        Ok(Self { id, merged })
    }

    /// Supply the other contacts in this address book, excluding this resource.
    /// Borrowing the merge keeps the full cluster previews available for review.
    pub fn duplicates<'a>(
        &'a self,
        peers: &[ContactRef<'a>],
    ) -> Result<Vec<DuplicateCluster<'a>>, SchedulingError> {
        if peers.len() >= contact_dedup::MAX_CONTACTS {
            return Err(SchedulingError::Dedup(DedupError::TooManyContacts));
        }
        let mut contacts = peers.to_vec();
        contacts.push(ContactRef {
            id: self.id,
            contact: &self.merged.contact,
        });
        contact_dedup::detect_duplicates(&contacts).map_err(SchedulingError::Dedup)
    }
}

#[derive(Debug, Eq, PartialEq)]
pub struct TaskPlan {
    pub order: Vec<i64>,
    pub schedule: dag::Schedule,
    pub shifts: Vec<DueDateShift>,
}

impl TaskPlan {
    /// The optional shift is (task ID, signed day delta). Critical path and
    /// slack describe dependency constraints independently of due dates.
    pub fn preview(
        tasks: &[Task],
        dependencies: &[Dependency],
        shift: Option<(i64, i64)>,
    ) -> Result<Self, SchedulingError> {
        let graph = TaskDependencyDag::new(tasks, dependencies).map_err(SchedulingError::Tasks)?;
        let schedule = graph.critical_path().map_err(SchedulingError::Tasks)?;
        let shifts = match shift {
            Some((id, delta)) => graph
                .preview_due_date_shift(id, delta)
                .map_err(SchedulingError::Tasks)?,
            None => Vec::new(),
        };
        Ok(Self {
            order: graph.topological_order().to_vec(),
            schedule,
            shifts,
        })
    }

    /// Day zero includes the desired local alarm time. Preserve shift order
    /// and represent a skipped gap explicitly with a missing reminder.
    pub fn shifted_reminders(
        &self,
        day_zero: DateTime,
        zone: &TimeZone,
        policy: DstPolicy,
    ) -> Result<Vec<Option<Reminder>>, SchedulingError> {
        self.shifts
            .iter()
            .map(|shift| {
                let local = Span::new()
                    .try_days(shift.new_due_day)
                    .and_then(|days| day_zero.checked_add(days))
                    .map_err(|_| SchedulingError::Reminder(PlanError::TimeOutOfRange))?;
                recurrence_dst::resolve_local(zone, local, policy)
                    .map_err(SchedulingError::Expansion)?
                    .map(|due| alarm(ReminderKind::Task, shift.task_id, due))
                    .transpose()
            })
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        booking_slots::WorkingHours,
        contact_dedup::MatchReason,
        delegate_acl::{Delegate, DelegateRole},
        recurrence_dst::{FoldPolicy, GapPolicy, Override},
        room_policy::{BookingMode, CalendarProcessing, DeclineReason, Organizer},
        vcard_merge::{Conflict, Resolution},
    };
    use itip::{BookingKey, Decision, Decline, ResourceKind};
    use jiff::civil::Weekday;
    use setjoin_contracts::ids::ActorId;

    fn ts(value: &str) -> Timestamp {
        value.parse().unwrap()
    }

    fn series<'a>(zone: &'a TimeZone, local: &str, rrule: &'a str) -> Series<'a> {
        Series {
            dtstart: local.parse().unwrap(),
            zone,
            duration: SignedDuration::from_mins(30),
            rrule,
            policy: DstPolicy::default(),
            exdates: &[],
            overrides: &[],
        }
    }

    fn acl() -> DelegateAcl {
        DelegateAcl::new(
            1,
            [Delegate {
                actor_id: 7,
                role: DelegateRole::Editor,
                can_view_private_items: false,
                receive_copies_of_meeting_messages: true,
                revoked_at: Some(ts("2026-11-01T00:00Z").as_second()),
            }],
        )
        .unwrap()
    }

    fn processing() -> CalendarProcessing {
        CalendarProcessing {
            mode: BookingMode::AutoAccept,
            booking_window_days: 30,
            max_duration_minutes: 60,
            allow_recurring: true,
            conflict_percentage_allowed: 50,
            allow_conflicts: false,
            book_in_policy_users: [1].into(),
            request_in_policy_users: Default::default(),
        }
    }

    fn policy(processing: &CalendarProcessing) -> ResourcePolicy<'_> {
        ResourcePolicy {
            kind: ResourceKind::Room,
            processing,
            minimum_lead_minutes: 0,
            working_hours: None,
            delegates: None,
        }
    }

    fn revision() -> Revision<'static> {
        Revision {
            key: BookingKey {
                resource_email: "room@example.org",
                organizer_email: "owner@example.org",
                organizer: Organizer::Internal(ActorId::new(1).unwrap()),
                uid: "meeting-1",
                recurrence_id: None,
            },
            sequence: 1,
        }
    }

    #[test]
    fn second_fold_alarm_and_conflict_share_the_resolved_instant() {
        let ny = TimeZone::get("America/New_York").unwrap();
        let mut source = series(&ny, "2026-10-31T01:30", "FREQ=DAILY;COUNT=2");
        source.policy.fold = FoldPolicy::Second;
        let now = ts("2026-10-30T00:00Z");
        let plan = EventPlan::expand(&source, now..ts("2026-11-02T00:00Z"), 2).unwrap();
        let mut reminders = plan.reminders(42, 900).unwrap();
        let [first, second] = reminders.as_mut_slice() else {
            panic!("two alarms")
        };
        assert_eq!(first.next_fire(), Some(ts("2026-10-31T05:15Z")));
        let due = ts("2026-11-01T06:15Z");
        assert_eq!(second.next_fire(), Some(due));
        assert_eq!(second.fire(0, ts("2026-11-01T05:15Z")).unwrap(), None);
        let key = second.fire(0, due).unwrap().unwrap();
        assert_eq!(
            (key.kind, key.item_id, key.due_at),
            (ReminderKind::Event, 42, due)
        );
        assert_eq!(second.fire(1, due).unwrap(), None);

        let engine = SchedulingEngine::new(
            now,
            &[
                ts("2026-11-01T06:45Z")..ts("2026-11-01T07:00Z"),
                ts("2026-10-31T05:00Z")..ts("2026-10-31T05:30Z"),
            ],
        )
        .unwrap();
        let rules = processing();
        let policy = policy(&rules);
        let request = ResourceAction::Request {
            plan: &plan,
            private: false,
        };
        let result = engine
            .process_resource(&policy, None, revision(), request)
            .unwrap()
            .unwrap();
        assert_eq!(result.decision, Decision::Accepted { excluded: vec![1] });
        assert!(result
            .reply
            .unwrap()
            .contains("RECURRENCE-ID:20261101T063000Z"));
        let cancel = Revision {
            sequence: 2,
            ..revision()
        };
        let released = engine
            .process_resource(
                &policy,
                Some(result.revision),
                cancel,
                ResourceAction::Cancel,
            )
            .unwrap()
            .unwrap();
        assert_eq!(released.decision, Decision::Cancelled);
        assert_eq!(released.reply, None);
        let replay = ResourceAction::Request {
            plan: &plan,
            private: false,
        };
        assert_eq!(
            engine.process_resource(&policy, Some(released.revision), revision(), replay),
            Ok(None)
        );
    }

    #[test]
    fn resource_preview_preserves_series_policy_and_rejects_lossy_times() {
        let now = ts("2026-10-30T00:00Z");
        let window = now..ts("2026-11-02T00:00Z");
        let engine = SchedulingEngine::new(now, &[]).unwrap();
        let utc = TimeZone::UTC;
        let mut source = series(&utc, "2026-11-01T09:00", "FREQ=DAILY;COUNT=1");
        let mut rules = processing();
        rules.allow_recurring = false;
        let policy = policy(&rules);
        let request = |plan: &EventPlan| {
            engine.process_resource(
                &policy,
                None,
                revision(),
                ResourceAction::Request {
                    plan,
                    private: false,
                },
            )
        };
        let plan = EventPlan::expand(&source, window.clone(), 1).unwrap();
        assert_eq!(
            request(&plan).unwrap().unwrap().decision,
            Decision::Declined(Decline::Policy(DeclineReason::RecurringDisabled))
        );
        source.duration = SignedDuration::from_millis(1500);
        let fractional = EventPlan::expand(&source, window.clone(), 1).unwrap();
        assert_eq!(request(&fractional), Err(SchedulingError::SubsecondTime));
        source.rrule = "FREQ=DAILY;COUNT=2";
        assert_eq!(
            EventPlan::expand(&source, now..ts("2026-11-03T00:00Z"), 1),
            Err(SchedulingError::Expansion(ExpansionError::OccurrenceLimit))
        );
    }

    #[test]
    fn moved_booking_uses_original_identity_but_effective_busy_time_and_alarm() {
        let now = ts("2026-10-30T00:00Z");
        let original = ts("2026-11-01T09:00Z");
        let moved = ts("2026-11-02T11:00Z");
        let utc = TimeZone::UTC;
        let mut source = series(&utc, "2026-11-01T09:00", "FREQ=DAILY;COUNT=2");
        let changes = [Override {
            recurrence_id: original,
            replacement: Some(moved..ts("2026-11-02T11:30Z")),
        }];
        source.overrides = &changes;
        let exdates = [ts("2026-11-02T09:00Z")];
        source.exdates = &exdates;
        let plan = EventPlan::expand(&source, now..ts("2026-11-03T00:00Z"), 2).unwrap();
        assert_eq!(
            plan.reminders(1, 0)
                .unwrap()
                .first()
                .and_then(Reminder::next_fire),
            Some(moved)
        );
        let engine = SchedulingEngine::new(now, &[moved..ts("2026-11-02T11:15Z")]).unwrap();
        let rules = processing();
        let policy = policy(&rules);
        let request = || ResourceAction::Request {
            plan: &plan,
            private: false,
        };
        assert_eq!(
            engine.process_resource(&policy, None, revision(), request()),
            Err(SchedulingError::DetachedRequestRequired)
        );
        let mut detached = revision();
        detached.key.recurrence_id = Some(original.as_second());
        let result = engine
            .process_resource(&policy, None, detached, request())
            .unwrap()
            .unwrap();
        assert_eq!(
            result.decision,
            Decision::Declined(Decline::Policy(DeclineReason::Conflict))
        );
        assert!(result
            .reply
            .unwrap()
            .contains("RECURRENCE-ID:20261101T090000Z"));
        detached.key.recurrence_id = Some(moved.as_second());
        assert_eq!(
            engine.process_resource(&policy, None, detached, request()),
            Err(SchedulingError::UnknownOccurrence)
        );
    }

    #[test]
    fn private_or_revoked_delegate_cannot_receive_actionable_requests() {
        let grants = acl();
        let item = CalendarItem {
            created_by: 1,
            is_private: true,
            subject: "private",
            body: "",
            location: "",
        };
        let utc = TimeZone::UTC;
        let source = series(&utc, "2026-11-02T12:00", "");
        let window = ts("2026-11-02T00:00Z")..ts("2026-11-03T00:00Z");
        let plan = EventPlan::expand(&source, window.clone(), 1).unwrap();
        let mut rules = processing();
        rules.mode = BookingMode::Manual;
        let mut policy = policy(&rules);
        policy.delegates = Some(&grants);
        let before = SchedulingEngine::new(ts("2026-10-31T23:59:59Z"), &[]).unwrap();
        let after = SchedulingEngine::new(ts("2026-11-01T00:00Z"), &[]).unwrap();
        assert_eq!(
            before.delegate_schedule(&grants, 7, item, &source, window.clone(), 1),
            Ok(DelegateSchedule::BusyOnly(vec![
                ts("2026-11-02T12:00Z")..ts("2026-11-02T12:30Z")
            ]))
        );
        assert_eq!(
            after.delegate_schedule(&grants, 7, item, &source, window, 1),
            Ok(DelegateSchedule::Denied)
        );
        let decision = |engine: &SchedulingEngine, private| {
            engine
                .process_resource(
                    &policy,
                    None,
                    revision(),
                    ResourceAction::Request {
                        plan: &plan,
                        private,
                    },
                )
                .unwrap()
                .unwrap()
                .decision
        };
        let denied = Decision::Declined(Decline::NoEligibleDelegate);
        assert_eq!(decision(&before, true), denied);
        assert_eq!(
            decision(&before, false),
            Decision::Tentative {
                excluded: vec![],
                delegates: vec![7]
            }
        );
        assert_eq!(decision(&after, false), denied);
    }

    #[test]
    fn booking_grid_skips_spring_gap_and_checks_busy_time_outside_the_window() {
        let ny = TimeZone::get("America/New_York").unwrap();
        let page = BookingPage {
            zone: &ny,
            working_hours: &[WorkingHours {
                weekday: Weekday::Sunday,
                start_minute: 60,
                end_minute: 240,
            }],
            duration_minutes: 30,
            buffer_before_minutes: 10,
            buffer_after_minutes: 0,
            min_notice_minutes: 0,
            max_advance_days: 7,
        };
        let engine = SchedulingEngine::new(
            ts("2026-03-07T00:00Z"),
            &[ts("2026-03-08T07:00Z")..ts("2026-03-08T07:15Z")],
        )
        .unwrap();
        let busy = series(&ny, "2026-03-07T00:25", "FREQ=DAILY;COUNT=2");
        let window = ts("2026-03-08T06:00Z")..ts("2026-03-08T08:00Z");
        assert_eq!(
            engine.available_slots(&page, window, &[busy], 10).unwrap(),
            [
                ts("2026-03-08T06:30Z")..ts("2026-03-08T07:00Z"),
                ts("2026-03-08T07:30Z")..ts("2026-03-08T08:00Z"),
            ]
        );
    }

    #[test]
    fn booking_clamps_extreme_windows_before_expanding_both_margins() {
        let page = BookingPage {
            zone: &TimeZone::UTC,
            working_hours: &[WorkingHours {
                weekday: Weekday::Monday,
                start_minute: 540,
                end_minute: 630,
            }],
            duration_minutes: 30,
            buffer_before_minutes: 10,
            buffer_after_minutes: 10,
            min_notice_minutes: 1350,
            max_advance_days: 1,
        };
        let now = ts("2026-01-04T10:30Z");
        let engine = SchedulingEngine::new(now, &[]).unwrap();
        let sources = [
            series(page.zone, "2026-01-05T08:25", ""),
            series(page.zone, "2026-01-05T10:35", ""),
        ];
        assert_eq!(
            engine
                .available_slots(&page, Timestamp::MIN..Timestamp::MAX, &sources, 10)
                .unwrap(),
            [ts("2026-01-05T09:30Z")..ts("2026-01-05T10:00Z")]
        );
        assert_eq!(
            engine.available_slots(&page, Timestamp::MIN..now, &sources, 10),
            Ok(vec![])
        );
    }

    #[test]
    fn booking_limits_series_and_combined_busy_intervals_without_truncation() {
        let page = BookingPage {
            zone: &TimeZone::UTC,
            working_hours: &[WorkingHours {
                weekday: Weekday::Monday,
                start_minute: 540,
                end_minute: 600,
            }],
            duration_minutes: 30,
            buffer_before_minutes: 0,
            buffer_after_minutes: 0,
            min_notice_minutes: 0,
            max_advance_days: 1,
        };
        let now = ts("2026-01-05T00:00Z");
        let window = now..ts("2026-01-06T00:00Z");
        let busy = vec![window.clone(); MAX_BUSY_INTERVALS + 1];
        let error = SchedulingError::Expansion(ExpansionError::OccurrenceLimit);
        assert_eq!(SchedulingEngine::new(now, &busy).err(), Some(error.clone()));
        let engine = SchedulingEngine::new(now, &busy[..MAX_BUSY_INTERVALS - 1]).unwrap();
        let mut sources = vec![series(page.zone, "2026-01-05T09:00", "")];
        assert_eq!(
            engine.available_slots(&page, window.clone(), &sources, 1),
            Ok(vec![])
        );
        sources.push(series(page.zone, "2026-01-05T09:30", ""));
        assert_eq!(
            engine.available_slots(&page, window.clone(), &sources, 1),
            Err(error.clone())
        );
        let empty: Vec<_> = (0..=MAX_BUSY_SERIES)
            .map(|_| series(page.zone, "2026-01-07T00:00", ""))
            .collect();
        assert_eq!(engine.available_slots(&page, window, &empty, 1), Err(error));
    }

    #[test]
    fn rebased_contact_is_checked_against_peers_without_losing_review_conflicts() {
        let base = Contact::default();
        let local = Contact {
            emails: vec!["a@example.org".into()],
            ..base.clone()
        };
        let remote = Contact {
            title: "Editor".into(),
            ..base.clone()
        };
        let peer = Contact {
            emails: vec!["A@example.org".into()],
            ..base.clone()
        };
        let preview = |local: &Contact| {
            ContactSync::preview(
                9,
                VersionedContact {
                    contact: &base,
                    etag: "v1",
                },
                local,
                VersionedContact {
                    contact: &remote,
                    etag: "v2",
                },
            )
            .unwrap()
        };
        let sync = preview(&local);
        assert_eq!(sync.merged.contact.title, "Editor");
        assert_eq!(
            sync.merged.resolution,
            Resolution::Update {
                if_match: "\"v2\"".into(),
                rebased: true
            }
        );
        let clusters = sync
            .duplicates(&[ContactRef {
                id: 2,
                contact: &peer,
            }])
            .unwrap();
        let [cluster] = clusters.as_slice() else {
            panic!("one cluster")
        };
        assert_eq!(cluster.contact_ids, [2, 9]);
        assert_eq!(
            cluster.pairs.first().unwrap().reasons,
            [MatchReason::ExactEmail]
        );
        assert_eq!(
            sync.duplicates(&[ContactRef {
                id: 9,
                contact: &peer
            }]),
            Err(SchedulingError::Dedup(DedupError::DuplicateId))
        );
        let conflicting = preview(&Contact {
            title: "Author".into(),
            ..local
        });
        assert_eq!(
            conflicting.merged.resolution,
            Resolution::Review(vec![Conflict::Title])
        );
    }

    #[test]
    fn task_delay_propagates_in_civil_days_and_cycle_aborts_the_preview() {
        let tasks = [
            Task {
                id: 2,
                duration_days: 1,
                due_day: 2,
            },
            Task {
                id: 1,
                duration_days: 1,
                due_day: 1,
            },
        ];
        let edge = Dependency {
            predecessor: 1,
            successor: 2,
            kind: dag::DependencyKind::FinishToStart,
            lag_days: 0,
        };
        let plan = TaskPlan::preview(&tasks, &[edge], Some((1, 1))).unwrap();
        assert_eq!(plan.order, [1, 2]);
        assert_eq!(plan.schedule.critical_path, [1, 2]);
        let ny = TimeZone::get("America/New_York").unwrap();
        let policy = DstPolicy {
            gap: GapPolicy::Skip,
            ..DstPolicy::default()
        };
        let mut reminders = plan
            .shifted_reminders("2026-03-06T02:30".parse().unwrap(), &ny, policy)
            .unwrap();
        let [None, Some(next)] = reminders.as_mut_slice() else {
            panic!("skip the gap only")
        };
        let due = ts("2026-03-09T06:30Z");
        let key = next.fire(0, due).unwrap().unwrap();
        assert_eq!(
            (key.kind, key.item_id, key.due_at),
            (ReminderKind::Task, 2, due)
        );
        let reverse = Dependency {
            predecessor: 2,
            successor: 1,
            ..edge
        };
        assert!(matches!(
            TaskPlan::preview(&tasks, &[edge, reverse], None),
            Err(SchedulingError::Tasks(dag::DagError::Cycle(_)))
        ));
    }
}
