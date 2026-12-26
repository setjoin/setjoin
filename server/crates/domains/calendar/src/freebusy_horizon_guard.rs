//! Admit a batch before reading busy time, then project the complete result
//! under the same grants. Resolve each requested user or room on the server,
//! preserving order and duplicates. Never take tenant IDs, grants or limits
//! from the request. All windows are half-open UTC Unix seconds.
//!
//! This batch guard has a stricter disclosure ceiling than single-calendar
//! publication. Only a local Full grant can reveal ordinary event details.
#![forbid(unsafe_code)]

use crate::freebusy_cache_guard::CalendarScope;
use crate::freebusy_sharing_policy::{SharingLevel, MAX_DETAIL_BYTES, MAX_EVENTS, MAX_QUERY_DAYS};
use crate::org_freebusy::{Sensitivity, TimeWindow};
pub use crate::working_hours_plan::MAX_ATTENDEES;

pub const MAX_SPAN_SECONDS: i64 = MAX_QUERY_DAYS * 86_400;
/// Bound raw work across the entire batch, even for duplicate or disjoint rows.
pub const MAX_BUSY_BLOCKS: usize = MAX_EVENTS;

#[derive(Clone, Copy)]
pub struct Limits {
    pub max_span_seconds: i64,
    pub max_attendees: usize,
    pub max_busy_blocks: usize,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            max_span_seconds: MAX_SPAN_SECONDS,
            max_attendees: MAX_ATTENDEES,
            max_busy_blocks: MAX_BUSY_BLOCKS,
        }
    }
}

/// One resolved target with the viewer's live grant. External access also
/// requires affirmative permission from the target's sharing policy for this
/// specific viewer. A missing grant must use [SharingLevel::None].
#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Attendee {
    pub calendar: CalendarScope,
    pub level: SharingLevel,
    pub external_sharing_allowed: bool,
}

/// Validate text when preparing the source data. Projection never needs to
/// inspect a hidden field or charge its length against the viewer's budget.
#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Details<'a> {
    title: Option<&'a str>,
    location: Option<&'a str>,
    organizer: Option<&'a str>,
    bytes: usize,
}

impl<'a> Details<'a> {
    pub fn new(
        title: Option<&'a str>,
        location: Option<&'a str>,
        organizer: Option<&'a str>,
    ) -> Result<Self, Denial> {
        let mut bytes = 0usize;
        for text in [title, location, organizer].into_iter().flatten() {
            bytes = bytes.checked_add(text.len()).ok_or(InvalidDetails)?;
            if bytes > MAX_DETAIL_BYTES || text.chars().any(forbidden_char) {
                return Err(InvalidDetails);
            }
        }
        Ok(Self {
            title,
            location,
            organizer,
            bytes,
        })
    }

    pub fn title(&self) -> Option<&'a str> {
        self.title
    }

    pub fn location(&self) -> Option<&'a str> {
        self.location
    }

    pub fn organizer(&self) -> Option<&'a str> {
        self.organizer
    }
}

fn forbidden_char(c: char) -> bool {
    c.is_control()
        || matches!(
            c,
            '\u{061c}' | '\u{200e}' | '\u{200f}' | '\u{2028}'..='\u{202e}' | '\u{2066}'..='\u{206f}'
        )
}

#[derive(Clone, Copy)]
pub struct BusyBlock<'a> {
    pub window: TimeWindow,
    pub sensitivity: Sensitivity,
    pub details: Option<Details<'a>>,
}

/// Expanded blocking occurrences for one target. Unknown coverage must use
/// None. Only a complete read can supply Some(&[]) for known free time.
#[derive(Clone, Copy)]
pub struct Snapshot<'a> {
    pub calendar: CalendarScope,
    pub coverage: TimeWindow,
    pub blocks: Option<&'a [BusyBlock<'a>]>,
}

/// Intentionally carries no calendar, grant, sensitivity or source record.
#[derive(Eq, PartialEq)]
pub struct ProjectedBlock<'a> {
    pub window: TimeWindow,
    pub details: Option<Details<'a>>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    InvalidPolicy,
    InvalidScope,
    AccessDenied,
    InvalidWindow,
    HorizonExceeded,
    InvalidAttendeeCount,
    IncompleteCoverage,
    InvalidBlock,
    InvalidDetails,
    TooManyBlocks,
    Capacity,
}

use Denial::*;

#[must_use]
pub struct Admission<'a> {
    viewer_tenant_id: i64,
    window: TimeWindow,
    attendees: &'a [Attendee],
    max_busy_blocks: usize,
}

fn valid_window(window: TimeWindow) -> bool {
    window.start >= 0 && window.start < window.end
}

/// Apply trusted tenant limits within the service ceilings. Count every
/// requested slot before doing any work proportional to the batch size.
pub fn admit(
    viewer_tenant_id: i64,
    window: TimeWindow,
    attendees: &[Attendee],
    limits: Limits,
) -> Result<Admission<'_>, Denial> {
    if !(1..=MAX_SPAN_SECONDS).contains(&limits.max_span_seconds)
        || !(1..=MAX_ATTENDEES).contains(&limits.max_attendees)
        || !(1..=MAX_BUSY_BLOCKS).contains(&limits.max_busy_blocks)
    {
        return Err(InvalidPolicy);
    }
    if viewer_tenant_id <= 0 {
        return Err(InvalidScope);
    }
    if !(1..=limits.max_attendees).contains(&attendees.len()) {
        return Err(InvalidAttendeeCount);
    }
    for (index, attendee) in attendees.iter().enumerate() {
        let calendar = attendee.calendar;
        if calendar.tenant_id <= 0 || calendar.owner_mailbox_id <= 0 || calendar.calendar_id <= 0 {
            return Err(InvalidScope);
        }
        if attendee.level == SharingLevel::None
            || (calendar.tenant_id != viewer_tenant_id && !attendee.external_sharing_allowed)
        {
            return Err(AccessDenied);
        }
        // A repeated calendar cannot acquire a broader grant in another slot.
        if attendees
            .iter()
            .take(index)
            .any(|prior| prior.calendar == calendar && prior != attendee)
        {
            return Err(InvalidScope);
        }
    }
    if !valid_window(window) {
        return Err(InvalidWindow);
    }
    if window.end.checked_sub(window.start).ok_or(InvalidWindow)? > limits.max_span_seconds {
        return Err(HorizonExceeded);
    }
    Ok(Admission {
        viewer_tenant_id,
        window,
        attendees,
        max_busy_blocks: limits.max_busy_blocks,
    })
}

impl Admission<'_> {
    /// Require one matching snapshot per input. Never return a partial batch
    /// or truncate a busy list, which would falsely signal availability.
    pub fn project<'a>(
        self,
        snapshots: &[Snapshot<'a>],
    ) -> Result<Vec<Vec<ProjectedBlock<'a>>>, Denial> {
        if snapshots.len() != self.attendees.len() {
            return Err(IncompleteCoverage);
        }
        let mut result = Vec::new();
        result.try_reserve(snapshots.len()).map_err(|_| Capacity)?;
        let mut raw_remaining = MAX_BUSY_BLOCKS;
        let mut output_remaining = self.max_busy_blocks;
        let mut bytes_remaining = MAX_DETAIL_BYTES;
        for (attendee, snapshot) in self.attendees.iter().zip(snapshots) {
            if snapshot.calendar != attendee.calendar {
                return Err(InvalidScope);
            }
            if !valid_window(snapshot.coverage)
                || snapshot.coverage.start > self.window.start
                || snapshot.coverage.end < self.window.end
            {
                return Err(IncompleteCoverage);
            }
            let blocks = snapshot.blocks.ok_or(IncompleteCoverage)?;
            raw_remaining = raw_remaining
                .checked_sub(blocks.len())
                .ok_or(TooManyBlocks)?;
            let full = attendee.calendar.tenant_id == self.viewer_tenant_id
                && attendee.level == SharingLevel::Full;
            let row = project_row(self.window, blocks, full, &mut bytes_remaining)?;
            output_remaining = output_remaining
                .checked_sub(row.len())
                .ok_or(TooManyBlocks)?;
            result.push(row);
        }
        Ok(result)
    }
}

fn project_row<'a>(
    query: TimeWindow,
    blocks: &[BusyBlock<'a>],
    full: bool,
    bytes_remaining: &mut usize,
) -> Result<Vec<ProjectedBlock<'a>>, Denial> {
    let mut row = Vec::new();
    row.try_reserve(blocks.len()).map_err(|_| Capacity)?;
    for block in blocks {
        if !valid_window(block.window) {
            return Err(InvalidBlock);
        }
        let window = TimeWindow {
            start: block.window.start.max(query.start),
            end: block.window.end.min(query.end),
        };
        if window.start < window.end {
            let details = if full && block.sensitivity == Sensitivity::Normal {
                block.details
            } else {
                None
            };
            if let Some(visible) = details {
                *bytes_remaining = bytes_remaining
                    .checked_sub(visible.bytes)
                    .ok_or(InvalidDetails)?;
            }
            row.push(ProjectedBlock { window, details });
        }
    }
    row.sort_unstable_by_key(|block| (block.window.start, block.window.end));
    if !full {
        // Time-only viewers cannot distinguish adjacent or overlapping meetings.
        row.dedup_by(|next, prior| {
            if next.window.start > prior.window.end {
                return false;
            }
            prior.window.end = prior.window.end.max(next.window.end);
            true
        });
    }
    Ok(row)
}

#[cfg(test)]
mod tests {
    use super::*;

    const LOCAL: Attendee = Attendee {
        calendar: CalendarScope {
            tenant_id: 1,
            owner_mailbox_id: 10,
            calendar_id: 20,
        },
        level: SharingLevel::Full,
        external_sharing_allowed: false,
    };
    const REMOTE: Attendee = Attendee {
        calendar: CalendarScope {
            tenant_id: 2,
            ..LOCAL.calendar
        },
        external_sharing_allowed: true,
        ..LOCAL
    };
    const QUERY: TimeWindow = window(10, 60);

    fn details() -> Details<'static> {
        Details::new(Some("Planning"), Some("Room 7"), Some("host@example.org")).unwrap()
    }

    const fn window(start: i64, end: i64) -> TimeWindow {
        TimeWindow { start, end }
    }

    fn busy(start: i64, end: i64) -> BusyBlock<'static> {
        BusyBlock {
            window: window(start, end),
            sensitivity: Sensitivity::Normal,
            details: Some(details()),
        }
    }

    fn snapshot<'a>(attendee: Attendee, blocks: &'a [BusyBlock<'a>]) -> Snapshot<'a> {
        Snapshot {
            calendar: attendee.calendar,
            coverage: QUERY,
            blocks: Some(blocks),
        }
    }

    fn query(attendees: &[Attendee]) -> Admission<'_> {
        admit(1, QUERY, attendees, Limits::default()).unwrap()
    }

    #[test]
    fn elapsed_horizon_and_signed_boundaries() {
        let check = |window| admit(1, window, &[LOCAL], Limits::default()).err();
        assert_eq!(check(window(0, MAX_SPAN_SECONDS)), None);
        assert_eq!(
            check(window(0, MAX_SPAN_SECONDS + 1)),
            Some(HorizonExceeded)
        );
        assert_eq!(check(window(1, i64::MAX)), Some(HorizonExceeded));
        assert_eq!(check(window(i64::MAX - 1, i64::MAX)), None);
        for invalid in [
            window(i64::MIN, i64::MAX),
            window(-1, 1),
            window(2, -1),
            window(2, 2),
            window(2, 1),
        ] {
            assert_eq!(check(invalid), Some(InvalidWindow));
        }
    }

    #[test]
    fn limits_and_viewer_checked_even_on_empty_input() {
        let defaults = Limits::default();
        for limits in [
            Limits {
                max_span_seconds: 0,
                ..defaults
            },
            Limits {
                max_span_seconds: MAX_SPAN_SECONDS + 1,
                ..defaults
            },
            Limits {
                max_attendees: 0,
                ..defaults
            },
            Limits {
                max_attendees: usize::MAX,
                ..defaults
            },
            Limits {
                max_busy_blocks: 0,
                ..defaults
            },
            Limits {
                max_busy_blocks: usize::MAX,
                ..defaults
            },
        ] {
            assert_eq!(admit(1, QUERY, &[], limits).err(), Some(InvalidPolicy));
        }
        assert_eq!(admit(0, QUERY, &[], defaults).err(), Some(InvalidScope));
        assert_eq!(
            admit(1, QUERY, &[], defaults).err(),
            Some(InvalidAttendeeCount)
        );
    }

    #[test]
    fn repeated_targets_count_against_service_and_tenant_limits() {
        let check = |attendees: &[Attendee], limits| admit(1, QUERY, attendees, limits).err();
        let limits = Limits::default();
        assert_eq!(check(&[LOCAL; MAX_ATTENDEES], limits), None);
        assert_eq!(
            check(&[LOCAL; MAX_ATTENDEES + 1], limits),
            Some(InvalidAttendeeCount)
        );
        let narrow = Limits {
            max_span_seconds: 49,
            max_attendees: 1,
            ..limits
        };
        assert_eq!(check(&[LOCAL], narrow), Some(HorizonExceeded));
        assert_eq!(check(&[LOCAL, LOCAL], narrow), Some(InvalidAttendeeCount));
    }

    #[test]
    fn a_late_denial_or_conflicting_grant_refuses_the_batch() {
        let check = |last| admit(1, QUERY, &[LOCAL, last], Limits::default()).err();
        for denied in [
            Attendee {
                external_sharing_allowed: false,
                ..REMOTE
            },
            Attendee {
                level: SharingLevel::None,
                ..REMOTE
            },
            Attendee {
                level: SharingLevel::None,
                ..LOCAL
            },
        ] {
            assert_eq!(check(denied), Some(AccessDenied));
        }
        for calendar in [
            CalendarScope {
                tenant_id: -1,
                ..LOCAL.calendar
            },
            CalendarScope {
                owner_mailbox_id: 0,
                ..LOCAL.calendar
            },
            CalendarScope {
                calendar_id: 0,
                ..LOCAL.calendar
            },
        ] {
            assert_eq!(check(Attendee { calendar, ..LOCAL }), Some(InvalidScope));
        }
        assert_eq!(
            check(Attendee {
                level: SharingLevel::Limited,
                ..LOCAL
            }),
            Some(InvalidScope)
        );
    }

    #[test]
    fn per_target_projection_strips_all_details_and_clips_to_query() {
        for level in [SharingLevel::Limited, SharingLevel::BusyOnly] {
            let limited = Attendee {
                calendar: CalendarScope {
                    calendar_id: 30,
                    ..LOCAL.calendar
                },
                level,
                ..LOCAL
            };
            let blocks = [
                busy(55, 80),
                busy(0, 10),
                busy(60, 90),
                busy(5, 20),
                BusyBlock {
                    sensitivity: Sensitivity::Private,
                    ..busy(30, 40)
                },
            ];
            let targets = [LOCAL, REMOTE, limited];
            let rows = query(&targets)
                .project(&targets.map(|target| snapshot(target, &blocks)))
                .unwrap();
            assert_eq!(rows.len(), 3);
            for (index, row) in rows.iter().enumerate() {
                assert_eq!(
                    row.iter().map(|block| block.window).collect::<Vec<_>>(),
                    [window(10, 20), window(30, 40), window(55, 60)]
                );
                assert!(row[0].details == (index == 0).then(details));
                assert!(row[1].details.is_none());
                assert!(row[2].details == (index == 0).then(details));
            }
        }
    }

    #[test]
    fn unknown_missing_or_swapped_results_cannot_report_free_time() {
        let empty = snapshot(LOCAL, &[]);
        let remote = snapshot(REMOTE, &[]);
        let check = |rows: &[Snapshot<'_>]| query(&[LOCAL, REMOTE]).project(rows).err();
        assert_eq!(check(&[empty, remote]), None);
        assert_eq!(check(&[empty]), Some(IncompleteCoverage));
        assert_eq!(check(&[remote, empty]), Some(InvalidScope));
        assert_eq!(check(&[empty, empty]), Some(InvalidScope));
        let unknown = Snapshot {
            blocks: None,
            ..remote
        };
        assert_eq!(check(&[empty, unknown]), Some(IncompleteCoverage));
        for coverage in [
            window(-1, 60),
            window(11, 60),
            window(10, 59),
            window(60, 10),
        ] {
            let partial = Snapshot { coverage, ..remote };
            assert_eq!(check(&[empty, partial]), Some(IncompleteCoverage));
        }
    }

    #[test]
    fn invalid_blocks_fail_even_after_valid_rows_or_outside_query() {
        for invalid in [busy(-1, 10), busy(15, 15), busy(100, 80)] {
            let first = [busy(20, 30)];
            let last = [invalid];
            let rows = [snapshot(LOCAL, &first), snapshot(REMOTE, &last)];
            assert_eq!(
                query(&[LOCAL, REMOTE]).project(&rows).err(),
                Some(InvalidBlock)
            );
        }
    }

    #[test]
    fn output_limit_is_global_after_time_only_union() {
        let limits = Limits {
            max_busy_blocks: 2,
            ..Limits::default()
        };
        let batch = || admit(1, QUERY, &[REMOTE, LOCAL], limits).unwrap();
        let blocks = [busy(30, 50), busy(10, 25), busy(20, 30)];
        let remote = snapshot(REMOTE, &blocks);
        let local = [busy(10, 15)];
        let rows = batch().project(&[remote, snapshot(LOCAL, &local)]).unwrap();
        assert_eq!(rows[0].len(), 1);
        assert_eq!(rows[0][0].window, window(10, 50));
        assert!(rows[0][0].details.is_none());
        let extra = [busy(10, 15), busy(20, 25)];
        assert_eq!(
            batch().project(&[remote, snapshot(LOCAL, &extra)]).err(),
            Some(TooManyBlocks)
        );
    }

    #[test]
    fn raw_budget_cannot_be_bypassed_by_merging_or_clipping() {
        let blocks = vec![busy(15, 25); MAX_BUSY_BLOCKS];
        let full = query(&[LOCAL])
            .project(&[snapshot(LOCAL, &blocks)])
            .unwrap();
        assert_eq!(full[0].len(), MAX_BUSY_BLOCKS);
        let outside = [busy(60, 80)];
        let result = query(&[REMOTE, LOCAL])
            .project(&[snapshot(REMOTE, &blocks), snapshot(LOCAL, &outside)]);
        assert_eq!(result.err(), Some(TooManyBlocks));
    }

    #[test]
    fn forbidden_characters_are_rejected_in_each_field() {
        for bad in [
            "\0", "\n", "\u{85}", "\u{061c}", "\u{200e}", "\u{200f}", "\u{2028}", "\u{2029}",
            "\u{202e}", "\u{2066}", "\u{2069}",
        ] {
            for result in [
                Details::new(Some(bad), None, None),
                Details::new(None, Some(bad), None),
                Details::new(None, None, Some(bad)),
            ] {
                assert_eq!(result.err(), Some(InvalidDetails));
            }
        }
    }

    #[test]
    fn detail_byte_budget_spans_the_batch() {
        let title = "é".repeat(MAX_DETAIL_BYTES / 2);
        assert_eq!(
            Details::new(Some(&title), Some("x"), None).err(),
            Some(InvalidDetails)
        );
        let details = Details::new(Some(&title), None, None).unwrap();
        let blocks = [BusyBlock {
            details: Some(details),
            ..busy(10, 30)
        }];
        let first = snapshot(LOCAL, &blocks);
        assert!(query(&[LOCAL]).project(&[first]).is_ok());
        assert_eq!(
            query(&[LOCAL, LOCAL]).project(&[first, first]).err(),
            Some(InvalidDetails)
        );
    }

    #[test]
    fn hidden_details_cannot_exhaust_the_visible_budget() {
        let title = "x".repeat(MAX_DETAIL_BYTES);
        let blocks = [BusyBlock {
            details: Some(Details::new(Some(&title), None, None).unwrap()),
            ..busy(10, 30)
        }];
        let local = [busy(30, 40)];
        let rows = query(&[REMOTE, LOCAL])
            .project(&[snapshot(REMOTE, &blocks), snapshot(LOCAL, &local)])
            .unwrap();
        assert!(rows[0][0].details.is_none());
        let visible = rows[1][0].details.unwrap();
        assert_eq!(visible.title(), Some("Planning"));
        assert_eq!(visible.location(), Some("Room 7"));
        assert_eq!(visible.organizer(), Some("host@example.org"));
    }
}
