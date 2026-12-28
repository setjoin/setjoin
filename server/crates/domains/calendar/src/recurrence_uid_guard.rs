//! Read-only checks for a complete, decoded iCalendar or EWS timed series.
//! Resolve the binding and each component's provenance independently on the
//! server. A UID is case-sensitive and only identifies a series within its
//! tenant, owner mailbox and calendar. Never take authority from wire fields.
#![forbid(unsafe_code)]

use crate::delegate_booking_audit::Actor;
use crate::freebusy_cache_guard::CalendarScope;
use crate::freebusy_sharing_policy::{SharingLevel, MAX_QUERY_DAYS};
use crate::ical_uid_dedup::MAX_UID_BYTES;
use crate::meeting_series_exceptions::{EventTime, Exception, MeetingSeries};
use crate::org_freebusy::BusyStatus;
use crate::recurrence_dst::{resolve_local, DstPolicy, GapPolicy, Occurrence, MAX_OCCURRENCES};
use jiff::{SignedDuration, Timestamp};
use std::collections::{BTreeMap, BTreeSet};
use std::ops::Range;

#[derive(Clone, Copy, Eq, PartialEq)]
pub struct SeriesKey<'a> {
    pub calendar: CalendarScope,
    pub uid: &'a str,
}

/// Preserve the original component, including edits that only change content.
/// Resolve inherited fields and status before constructing a detached instance.
pub struct Component<'a, T> {
    pub calendar: CalendarScope,
    pub timing: T,
    pub status: BusyStatus,
    pub subject: &'a str,
    pub attendees: &'a [&'a str],
    pub body: &'a str,
}

pub type Master<'a> = Component<'a, MeetingSeries<'a>>;
pub type Detached<'a> = Component<'a, Exception<'a>>;

/// One current revision per instance, including cancellations. Use None for
/// an incomplete read, even when the master was available.
#[derive(Clone, Copy)]
pub struct Snapshot<'a> {
    pub master: &'a Master<'a>,
    pub exceptions: &'a [Detached<'a>],
}

/// Original components remain attached to the master. Both indexes use the
/// original UTC start, including when a move also has a matching EXDATE.
pub struct ValidatedSeries<'a> {
    pub master: &'a Master<'a>,
    pub exdates: BTreeSet<Timestamp>,
    pub exceptions: BTreeMap<Timestamp, &'a Detached<'a>>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    AccessDenied,
    Incomplete,
    InvalidSeries,
    DuplicateInstance,
    OrphanInstance,
    InvalidWindow,
}

fn instant(value: EventTime<'_>, policy: DstPolicy) -> Result<Timestamp, Denial> {
    match value {
        EventTime::Utc(at) => Ok(at),
        EventTime::Zoned(local, zone) => resolve_local(zone, local, policy)
            .map_err(|_| Denial::InvalidSeries)?
            .ok_or(Denial::InvalidSeries),
    }
}

/// Validate the complete series after reconciling revisions. Supply a fresh
/// authorized binding, or None for missing or revoked access.
pub fn validate_series<'a>(
    binding: Option<SeriesKey<'_>>,
    snapshot: Option<Snapshot<'a>>,
) -> Result<ValidatedSeries<'a>, Denial> {
    let key = binding.ok_or(Denial::AccessDenied)?;
    let (series, _) = check_series(key, snapshot, None)?;
    Ok(series)
}

fn check_series<'a>(
    key: SeriesKey<'_>,
    snapshot: Option<Snapshot<'a>>,
    query: Option<Range<Timestamp>>,
) -> Result<(ValidatedSeries<'a>, Vec<Occurrence>), Denial> {
    let calendar = key.calendar;
    if calendar.tenant_id <= 0 || calendar.owner_mailbox_id <= 0 || calendar.calendar_id <= 0 {
        return Err(Denial::AccessDenied);
    }
    let Snapshot { master, exceptions } = snapshot.ok_or(Denial::Incomplete)?;
    let series = &master.timing;
    if master.calendar != calendar || series.uid != key.uid {
        return Err(Denial::AccessDenied);
    }
    if series.uid.len() > MAX_UID_BYTES
        || series.rrule.trim().is_empty()
        || series.exdates.len() > MAX_OCCURRENCES
        || exceptions.len() > MAX_OCCURRENCES
    {
        return Err(Denial::InvalidSeries);
    }

    let mut detached = BTreeMap::new();
    let mut updates = Vec::with_capacity(exceptions.len());
    for component in exceptions {
        let update = &component.timing;
        if component.calendar != calendar || update.uid != key.uid {
            return Err(Denial::AccessDenied);
        }
        // The merger ignores stale updates. A snapshot must lose no rows.
        if update.sequence < series.sequence {
            return Err(Denial::InvalidSeries);
        }
        let id = instant(update.recurrence_id, series.policy)?;
        if detached.insert(id, component).is_some() {
            return Err(Denial::DuplicateInstance);
        }
        updates.push(update.clone());
    }
    let exdates = series
        .exdates
        .iter()
        .map(|&date| instant(date, series.policy))
        .collect::<Result<_, _>>()?;

    // The merger extends the scan to every original ID, EXDATE and move
    // destination. For validation alone, seed it with just the master start.
    let window = match query {
        Some(window) => window,
        None => {
            let start = match resolve_local(series.zone, series.dtstart, series.policy)
                .map_err(|_| Denial::InvalidSeries)?
            {
                Some(start) => start,
                // Shift only the validation window. The merger still skips the gap.
                None => instant(
                    EventTime::Zoned(series.dtstart, series.zone),
                    DstPolicy {
                        gap: GapPolicy::ShiftForward,
                        ..series.policy
                    },
                )?,
            };
            let end = start
                .checked_add(SignedDuration::from_nanos(1))
                .map_err(|_| Denial::InvalidSeries)?;
            start..end
        }
    };
    let merged = series
        .merge(None, &updates, window, MAX_OCCURRENCES)
        .map_err(|_| Denial::InvalidSeries)?;
    if !merged.orphaned_exceptions.is_empty() || !merged.orphaned_exdates.is_empty() {
        return Err(Denial::OrphanInstance);
    }
    Ok((
        ValidatedSeries {
            master,
            exdates,
            exceptions: detached,
        },
        merged.occurrences,
    ))
}

/// Effective grant for this read. Missing, ambiguous or revoked grants must
/// be absent or have level None. The publication bounds come from the server.
pub struct Grant<'a> {
    pub viewer: Actor,
    pub series: SeriesKey<'a>,
    pub level: SharingLevel,
    pub window: Range<Timestamp>,
}

/// No source references, identifiers or detail fields, even for Full grants.
#[derive(Debug, Eq, PartialEq)]
pub struct Slot {
    pub window: Range<Timestamp>,
    pub status: BusyStatus,
}

impl Slot {
    pub fn ews_status(&self) -> &'static str {
        match self.status {
            BusyStatus::Free => "Free",
            BusyStatus::Busy => "Busy",
            BusyStatus::Tentative => "Tentative",
            BusyStatus::OutOfOffice => "OOF",
        }
    }
}

/// Project a single series into the authorized half-open query. A failed
/// read or invalid component never produces partial slots or known free time.
pub fn project_free_busy(
    viewer: Option<Actor>,
    grant: Option<Grant<'_>>,
    snapshot: Option<Snapshot<'_>>,
    query: Range<Timestamp>,
) -> Result<Vec<Slot>, Denial> {
    let viewer = viewer.ok_or(Denial::AccessDenied)?;
    let grant = grant.ok_or(Denial::AccessDenied)?;
    if viewer.actor_id <= 0
        || viewer.tenant_id <= 0
        || viewer != grant.viewer
        || viewer.tenant_id != grant.series.calendar.tenant_id
        || grant.series.calendar.owner_mailbox_id <= 0
        || grant.series.calendar.calendar_id <= 0
        || grant.level == SharingLevel::None
    {
        return Err(Denial::AccessDenied);
    }
    if query.is_empty()
        || query.start < grant.window.start
        || query.end > grant.window.end
        || query.end.duration_since(query.start) > SignedDuration::from_hours(MAX_QUERY_DAYS * 24)
    {
        return Err(Denial::InvalidWindow);
    }
    let checked = check_series(grant.series, snapshot, Some(query.clone()));
    let (series, events) = checked.map_err(|_| Denial::Incomplete)?;
    let mut slots = Vec::with_capacity(events.len());
    for event in events {
        let status = if event.overridden {
            series
                .exceptions
                .get(&event.recurrence_id)
                .ok_or(Denial::Incomplete)?
                .status
        } else {
            series.master.status
        };
        slots.push(Slot {
            window: event.start.max(query.start)..event.end.min(query.end),
            status,
        });
    }
    Ok(slots)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::recurrence_dst::FoldPolicy;
    use jiff::tz::TimeZone;
    use EventTime::{Utc, Zoned};

    const KEY: SeriesKey<'static> = SeriesKey {
        calendar: CalendarScope {
            tenant_id: 4,
            owner_mailbox_id: 17,
            calendar_id: 81,
        },
        uid: "Review@example.org",
    };
    const VIEWER: Actor = Actor {
        tenant_id: 4,
        actor_id: 23,
    };
    static UTC: TimeZone = TimeZone::UTC;

    fn ts(value: &str) -> Timestamp {
        value.parse().unwrap()
    }

    fn march() -> Range<Timestamp> {
        ts("2026-03-01T00:00Z")..ts("2026-04-01T00:00Z")
    }

    fn grant(level: SharingLevel) -> Grant<'static> {
        Grant {
            viewer: VIEWER,
            series: KEY,
            level,
            window: march(),
        }
    }

    fn master(zone: &TimeZone) -> Master<'_> {
        Component {
            calendar: KEY.calendar,
            timing: MeetingSeries {
                uid: KEY.uid,
                sequence: 2,
                dtstart: "2026-03-02T09:00".parse().unwrap(),
                zone,
                duration: SignedDuration::from_hours(1),
                rrule: "FREQ=WEEKLY;COUNT=4",
                policy: DstPolicy::default(),
                exdates: &[],
            },
            status: BusyStatus::Busy,
            subject: "Private review",
            attendees: &["member@example.org"],
            body: "Confidential agenda",
        }
    }

    fn detached(id: EventTime<'_>) -> Detached<'_> {
        Component {
            calendar: KEY.calendar,
            timing: Exception {
                uid: KEY.uid,
                sequence: 3,
                recurrence_id: id,
                replacement: None,
            },
            status: BusyStatus::Tentative,
            subject: "Revised subject",
            attendees: &["delegate@example.org"],
            body: "Revised agenda",
        }
    }

    fn snapshot<'a>(
        master: &'a Master<'a>,
        exceptions: &'a [Detached<'a>],
    ) -> Option<Snapshot<'a>> {
        Some(Snapshot { master, exceptions })
    }

    #[test]
    fn move_keeps_original_id_and_exdate_across_spring_dst() {
        let zone = TimeZone::get("America/New_York").unwrap();
        let local = |value: &str| Zoned(value.parse().unwrap(), &zone);
        let original = ts("2026-03-09T13:00Z");
        let excluded = ts("2026-03-16T13:00Z");
        let cancelled = ts("2026-03-23T13:00Z");
        let dates = [local("2026-03-16T09:00"), Utc(original), Utc(excluded)];
        let mut event = master(&zone);
        event.timing.exdates = &dates;
        let mut moved = detached(local("2026-03-09T09:00"));
        moved.timing.replacement = Some(local("2026-03-10T11:00")..local("2026-03-10T11:30"));
        let changes = [detached(Utc(cancelled)), moved];
        let source = snapshot(&event, &changes);
        let result = validate_series(Some(KEY), source).unwrap();
        assert_eq!(result.master.timing.uid, KEY.uid);
        assert_eq!(result.master.timing.rrule, "FREQ=WEEKLY;COUNT=4");
        assert_eq!(result.master.timing.exdates.len(), 3);
        assert_eq!(result.exdates, BTreeSet::from([original, excluded]));
        assert_eq!(
            result.exceptions.keys().copied().collect::<Vec<_>>(),
            [original, cancelled]
        );
        assert!(result.exceptions[&cancelled].timing.replacement.is_none());
        assert_eq!(result.exceptions[&original].subject, "Revised subject");
        assert_eq!(result.exceptions[&original].timing.sequence, 3);

        let access = Some(grant(SharingLevel::BusyOnly));
        let slots = project_free_busy(Some(VIEWER), access, source, march()).unwrap();
        assert_eq!(
            slots,
            [
                Slot {
                    window: ts("2026-03-02T14:00Z")..ts("2026-03-02T15:00Z"),
                    status: BusyStatus::Busy,
                },
                Slot {
                    window: ts("2026-03-10T15:00Z")..ts("2026-03-10T15:30Z"),
                    status: BusyStatus::Tentative,
                },
            ]
        );
        let rendered = format!("{slots:?}");
        let moved = result.exceptions[&original];
        for hidden in [moved.subject, moved.attendees[0], moved.body] {
            assert!(!rendered.contains(hidden));
        }
    }

    #[test]
    fn fold_policy_selects_one_original_and_absolute_ids_keep_their_side() {
        let zone = TimeZone::get("America/New_York").unwrap();
        let mut event = master(&zone);
        event.timing.dtstart = "2026-10-25T01:30".parse().unwrap();
        let local = Zoned("2026-11-01T01:30".parse().unwrap(), &zone);
        let first = ts("2026-11-01T05:30Z");
        let second = ts("2026-11-01T06:30Z");
        for (fold, selected, other) in [
            (FoldPolicy::First, first, second),
            (FoldPolicy::Second, second, first),
        ] {
            event.timing.policy.fold = fold;
            let changes = [detached(local)];
            let result = validate_series(Some(KEY), snapshot(&event, &changes)).unwrap();
            assert!(result.exceptions.contains_key(&selected));
            let duplicate = [detached(Utc(selected)), detached(local)];
            assert_eq!(
                validate_series(Some(KEY), snapshot(&event, &duplicate)).err(),
                Some(Denial::DuplicateInstance)
            );
            assert_eq!(
                validate_series(Some(KEY), snapshot(&event, &[detached(Utc(other))])).err(),
                Some(Denial::OrphanInstance)
            );
        }
    }

    #[test]
    fn skipped_dtstart_gap_preserves_the_first_valid_occurrence() {
        let zone = TimeZone::get("America/New_York").unwrap();
        let mut event = master(&zone);
        event.timing.dtstart = "2026-03-08T02:30".parse().unwrap();
        event.timing.rrule = "FREQ=DAILY;COUNT=1";
        event.timing.policy.gap = GapPolicy::Skip;
        let source = snapshot(&event, &[]);
        assert!(validate_series(Some(KEY), source).is_ok());

        let access = Some(grant(SharingLevel::BusyOnly));
        assert_eq!(
            project_free_busy(Some(VIEWER), access, source, march()),
            Ok(vec![Slot {
                window: ts("2026-03-09T06:30Z")..ts("2026-03-09T07:30Z"),
                status: BusyStatus::Busy,
            }])
        );

        // The shifted validation start is not a member of the series.
        let shifted = [detached(Utc(ts("2026-03-08T07:30Z")))];
        assert_eq!(
            validate_series(Some(KEY), snapshot(&event, &shifted)).err(),
            Some(Denial::OrphanInstance)
        );
    }

    #[test]
    fn skipped_gap_cannot_turn_a_detached_instance_into_a_master() {
        let zone = TimeZone::get("America/New_York").unwrap();
        let mut event = master(&zone);
        event.timing.dtstart = "2026-03-01T02:30".parse().unwrap();
        let changes = [detached(Zoned("2026-03-08T02:30".parse().unwrap(), &zone))];
        let shifted = validate_series(Some(KEY), snapshot(&event, &changes)).unwrap();
        assert!(shifted.exceptions.contains_key(&ts("2026-03-08T07:30Z")));
        event.timing.policy.gap = GapPolicy::Skip;
        assert_eq!(
            validate_series(Some(KEY), snapshot(&event, &changes)).err(),
            Some(Denial::InvalidSeries)
        );
    }

    #[test]
    fn matching_uid_never_links_foreign_masters_or_detached_rows() {
        let event = master(&UTC);
        for calendar in [
            CalendarScope {
                tenant_id: 5,
                ..KEY.calendar
            },
            CalendarScope {
                owner_mailbox_id: 18,
                ..KEY.calendar
            },
            CalendarScope {
                calendar_id: 82,
                ..KEY.calendar
            },
        ] {
            let foreign = SeriesKey { calendar, ..KEY };
            assert_eq!(
                validate_series(Some(foreign), snapshot(&event, &[])).err(),
                Some(Denial::AccessDenied)
            );
            let mut change = detached(Utc(ts("2026-03-23T09:00Z")));
            change.calendar = calendar;
            let changes = [change];
            let source = snapshot(&event, &changes);
            assert_eq!(
                validate_series(Some(KEY), source).err(),
                Some(Denial::AccessDenied)
            );
            // Even a foreign cancellation outside the query denies the whole read.
            let query = ts("2026-03-02T09:00Z")..ts("2026-03-02T10:00Z");
            assert_eq!(
                project_free_busy(Some(VIEWER), Some(grant(SharingLevel::Full)), source, query),
                Err(Denial::Incomplete)
            );
        }
    }

    #[test]
    fn matching_invalid_mailbox_ids_do_not_establish_ownership() {
        let mut event = master(&UTC);
        event.calendar.owner_mailbox_id = 0;
        let key = SeriesKey {
            calendar: event.calendar,
            ..KEY
        };
        assert_eq!(
            validate_series(Some(key), snapshot(&event, &[])).err(),
            Some(Denial::AccessDenied)
        );
    }

    #[test]
    fn uid_is_exact_bounded_and_never_repaired() {
        let mut event = master(&UTC);
        let mut change = detached(Utc(ts("2026-03-02T09:00Z")));
        change.timing.uid = "review@example.org";
        assert_eq!(
            validate_series(Some(KEY), snapshot(&event, &[change])).err(),
            Some(Denial::AccessDenied)
        );
        let max = "x".repeat(MAX_UID_BYTES);
        let too_long = format!("{max}x");
        for uid in ["", "   ", "x\r\ny", &too_long] {
            event.timing.uid = uid;
            let key = SeriesKey { uid, ..KEY };
            assert_eq!(
                validate_series(Some(key), snapshot(&event, &[])).err(),
                Some(Denial::InvalidSeries)
            );
        }
        event.timing.uid = &max;
        let key = SeriesKey { uid: &max, ..KEY };
        assert!(validate_series(Some(key), snapshot(&event, &[])).is_ok());
    }

    #[test]
    fn missing_authority_invalid_rule_and_incomplete_series_fail_closed() {
        let mut event = master(&UTC);
        assert_eq!(
            validate_series(None, snapshot(&event, &[])).err(),
            Some(Denial::AccessDenied)
        );
        assert_eq!(
            validate_series(Some(KEY), None).err(),
            Some(Denial::Incomplete)
        );
        let mut change = detached(Utc(ts("2026-03-02T09:00Z")));
        change.timing.sequence = 1;
        assert_eq!(
            validate_series(Some(KEY), snapshot(&event, &[change])).err(),
            Some(Denial::InvalidSeries)
        );
        let dates = [Utc(ts("2026-03-30T09:00Z"))];
        event.timing.exdates = &dates;
        assert_eq!(
            validate_series(Some(KEY), snapshot(&event, &[])).err(),
            Some(Denial::OrphanInstance)
        );
        event.timing.exdates = &[];
        for rule in ["", " ", "FREQ=WEEKLY;COUNT=0"] {
            event.timing.rrule = rule;
            assert_eq!(
                validate_series(Some(KEY), snapshot(&event, &[])).err(),
                Some(Denial::InvalidSeries)
            );
        }
    }

    #[test]
    fn raw_exdate_limit_applies_before_normalization_and_deduplication() {
        let mut event = master(&UTC);
        let dates = vec![Utc(ts("2026-03-02T09:00Z")); MAX_OCCURRENCES + 1];
        event.timing.exdates = &dates[..MAX_OCCURRENCES];
        let series = validate_series(Some(KEY), snapshot(&event, &[])).unwrap();
        assert_eq!(series.exdates.len(), 1);
        event.timing.exdates = &dates;
        assert_eq!(
            validate_series(Some(KEY), snapshot(&event, &[])).err(),
            Some(Denial::InvalidSeries)
        );
    }

    #[test]
    fn invalid_move_or_collision_with_an_unmodified_start_rejects_all_slots() {
        let event = master(&UTC);
        let original = Utc(ts("2026-03-02T09:00Z"));
        let next = Utc(ts("2026-03-09T09:00Z"));
        for replacement in [original..original, next..Utc(ts("2026-03-09T09:30Z"))] {
            let mut moved = detached(original);
            moved.timing.replacement = Some(replacement);
            let changes = [moved];
            let source = snapshot(&event, &changes);
            assert_eq!(
                validate_series(Some(KEY), source).err(),
                Some(Denial::InvalidSeries)
            );
            let access = Some(grant(SharingLevel::BusyOnly));
            assert_eq!(
                project_free_busy(Some(VIEWER), access, source, march()),
                Err(Denial::Incomplete)
            );
        }
    }

    #[test]
    fn every_level_projects_only_clipped_times_and_four_statuses() {
        let mut event = master(&UTC);
        let query = ts("2026-03-02T09:15Z")..ts("2026-03-02T09:45Z");
        for (status, label) in [
            (BusyStatus::Free, "Free"),
            (BusyStatus::Busy, "Busy"),
            (BusyStatus::Tentative, "Tentative"),
            (BusyStatus::OutOfOffice, "OOF"),
        ] {
            event.status = status;
            for level in [
                SharingLevel::BusyOnly,
                SharingLevel::Limited,
                SharingLevel::Full,
            ] {
                let slots = project_free_busy(
                    Some(VIEWER),
                    Some(grant(level)),
                    snapshot(&event, &[]),
                    query.clone(),
                )
                .unwrap();
                assert_eq!(slots.len(), 1);
                let Slot {
                    window,
                    status: projected,
                } = &slots[0];
                assert_eq!(window, &query);
                assert_eq!(*projected, status);
                assert_eq!(slots[0].ews_status(), label);
                let rendered = format!("{slots:?}");
                for hidden in [KEY.uid, event.subject, event.attendees[0], event.body] {
                    assert!(!rendered.contains(hidden));
                }
            }
        }
    }

    #[test]
    fn nonpositive_scope_ids_deny_free_busy_before_window_checks() {
        for id in [0, -1] {
            for calendar in [
                CalendarScope {
                    tenant_id: id,
                    ..KEY.calendar
                },
                CalendarScope {
                    owner_mailbox_id: id,
                    ..KEY.calendar
                },
                CalendarScope {
                    calendar_id: id,
                    ..KEY.calendar
                },
            ] {
                let viewer = Actor {
                    tenant_id: calendar.tenant_id,
                    ..VIEWER
                };
                let mut event = master(&UTC);
                event.calendar = calendar;
                let source = snapshot(&event, &[]);
                for query in [march(), march().end..ts("2026-04-02T00:00Z")] {
                    let access = Grant {
                        viewer,
                        series: SeriesKey { calendar, ..KEY },
                        ..grant(SharingLevel::BusyOnly)
                    };
                    assert_eq!(
                        project_free_busy(Some(viewer), Some(access), source, query),
                        Err(Denial::AccessDenied)
                    );
                }
            }
        }
    }

    #[test]
    fn denied_viewers_get_no_status_even_with_matching_numeric_ids() {
        let event = master(&UTC);
        let source = snapshot(&event, &[]);
        let foreign = Actor {
            tenant_id: 5,
            ..VIEWER
        };
        let other = Actor {
            actor_id: 24,
            ..VIEWER
        };
        let full = || grant(SharingLevel::Full);
        let foreign_grant = Grant {
            viewer: foreign,
            ..full()
        };
        for (viewer, access) in [
            (None, Some(full())),
            (Some(VIEWER), None),
            (Some(VIEWER), Some(grant(SharingLevel::None))),
            (Some(other), Some(full())),
            (Some(foreign), Some(foreign_grant)),
        ] {
            assert_eq!(
                project_free_busy(viewer, access, source, march()),
                Err(Denial::AccessDenied)
            );
        }
    }

    #[test]
    fn empty_coverage_missing_rows_and_out_of_policy_windows_are_distinct() {
        let event = master(&UTC);
        let project = |source, query| {
            let access = Some(grant(SharingLevel::BusyOnly));
            project_free_busy(Some(VIEWER), access, source, query)
        };
        let source = snapshot(&event, &[]);
        let between = ts("2026-03-02T10:00Z")..ts("2026-03-09T09:00Z");
        assert_eq!(project(source, between), Ok(vec![]));
        assert_eq!(project(None, march()), Err(Denial::Incomplete));
        let start = march().start;
        for query in [start..start, start..ts("2026-04-01T00:00:01Z")] {
            assert_eq!(project(source, query), Err(Denial::InvalidWindow));
        }
    }
}
