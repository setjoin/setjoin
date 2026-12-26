//! Free/busy for one resolved calendar. Supply the authenticated viewer and
//! current, unambiguous ACL from trusted state on every read. Only the requested
//! visibility and query may come from the client. Times are half-open UTC Unix
//! seconds. Expand recurrence and resolve inherited privacy before projection.
#![forbid(unsafe_code)]

use crate::delegate_booking_audit::{Actor, Calendar};
use crate::freebusy_horizon_guard::MAX_SPAN_SECONDS;
use crate::freebusy_sharing_policy::{
    SharingLevel, MAX_ATTENDEES_PER_EVENT, MAX_DETAIL_BYTES, MAX_EVENTS,
};
use crate::org_freebusy::{BusyStatus, CalendarItem, Sensitivity, TimeWindow};
use crate::resource_auto_accept::MAX_SUBJECT_BYTES;
use std::fmt;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ViewerKind {
    Member,
    Delegate,
    Guest,
    External,
}

#[derive(Clone, Copy)]
pub struct Viewer {
    pub actor: Actor,
    pub kind: ViewerKind,
}

/// The effective grant includes tenant sharing restrictions. Use
/// `SharingLevel::None` for missing, ambiguous or revoked access.
#[derive(Clone, Copy)]
pub struct Grant {
    pub calendar: Calendar,
    pub grantee: Actor,
    pub level: SharingLevel,
    /// Explicit private-item ACL for this grantee and calendar.
    pub private_read: bool,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Visibility {
    BusyOnly,
    LimitedDetails,
    FullDetails,
}

#[derive(Clone, Copy)]
pub struct Event<'a> {
    pub calendar: Calendar,
    pub item: CalendarItem<'a>,
    /// Bare mailbox addresses, in source order.
    pub attendees: &'a [&'a str],
}

pub struct Snapshot<'a> {
    pub calendar: Calendar,
    pub coverage: TimeWindow,
    /// None for incomplete reads. Only a complete read may report known free time.
    pub events: Option<&'a [Event<'a>]>,
}

#[derive(Eq, PartialEq)]
pub struct Details<'a> {
    pub window: TimeWindow,
    pub subject: Option<&'a str>,
    pub location: Option<&'a str>,
    /// Absent at LimitedDetails, even when the source roster is empty.
    pub attendees: Option<&'a [&'a str]>,
}

impl fmt::Debug for Details<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Details")
            .field("window", &self.window)
            .finish_non_exhaustive()
    }
}

#[derive(Debug, Eq, PartialEq)]
pub struct Projection<'a> {
    // Expose slices so spare capacity cannot reveal the raw occurrence count.
    busy: Vec<TimeWindow>,
    details: Vec<Details<'a>>,
}

impl<'a> Projection<'a> {
    /// Union across all statuses and privacy boundaries except Free.
    pub fn busy(&self) -> &[TimeWindow] {
        &self.busy
    }

    /// Only authorized occurrences, each with its own clipped interval.
    pub fn details(&self) -> &[Details<'a>] {
        &self.details
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    InvalidScope,
    AccessDenied,
    InvalidWindow,
    IncompleteCoverage,
    InvalidEvent,
    InvalidDetails,
    LimitExceeded,
    Capacity,
}

use Denial::*;

impl Grant {
    fn authorize(self, viewer: Viewer, calendar: Calendar, tier: Visibility) -> Result<(), Denial> {
        if calendar.tenant_id <= 0
            || calendar.owner_id <= 0
            || calendar.calendar_id <= 0
            || viewer.actor.tenant_id <= 0
            || viewer.actor.actor_id <= 0
            || self.calendar != calendar
            || self.grantee != viewer.actor
        {
            return Err(InvalidScope);
        }
        let required = match tier {
            Visibility::BusyOnly => SharingLevel::BusyOnly,
            Visibility::LimitedDetails => SharingLevel::Limited,
            Visibility::FullDetails => SharingLevel::Full,
        };
        let local = viewer.actor.tenant_id == calendar.tenant_id
            && matches!(viewer.kind, ViewerKind::Member | ViewerKind::Delegate);
        if self.level < required || (!local && tier != Visibility::BusyOnly) {
            return Err(AccessDenied);
        }
        Ok(())
    }
}

fn valid_window(window: TimeWindow) -> bool {
    window.start >= 0 && window.start < window.end
}

/// Reject an overprivileged request even on an empty calendar. No partial
/// result escapes if any occurrence has the wrong scope or invalid bounds.
pub fn project<'a>(
    viewer: Viewer,
    grant: Grant,
    tier: Visibility,
    query: TimeWindow,
    snapshot: Snapshot<'a>,
) -> Result<Projection<'a>, Denial> {
    grant.authorize(viewer, snapshot.calendar, tier)?;
    if !valid_window(query)
        || query.end.checked_sub(query.start).ok_or(InvalidWindow)? > MAX_SPAN_SECONDS
    {
        return Err(InvalidWindow);
    }
    if !valid_window(snapshot.coverage)
        || snapshot.coverage.start > query.start
        || snapshot.coverage.end < query.end
    {
        return Err(IncompleteCoverage);
    }
    let events = snapshot.events.ok_or(IncompleteCoverage)?;
    if events.len() > MAX_EVENTS {
        return Err(LimitExceeded);
    }
    let mut busy = Vec::new();
    busy.try_reserve(events.len()).map_err(|_| Capacity)?;
    let mut details = Vec::new();
    let mut remaining = MAX_DETAIL_BYTES;
    for event in events {
        if event.calendar != snapshot.calendar {
            return Err(InvalidScope);
        }
        let item = event.item;
        if !valid_window(item.window) {
            return Err(InvalidEvent);
        }
        let window = TimeWindow {
            start: query.start.max(item.window.start),
            end: query.end.min(item.window.end),
        };
        if item.status == BusyStatus::Free || window.start >= window.end {
            continue;
        }
        busy.push(window);
        if let Some(detail) = event.details(window, tier, grant.private_read, &mut remaining)? {
            details.try_reserve(1).map_err(|_| Capacity)?;
            details.push(detail);
        }
    }

    busy.sort_unstable_by_key(|w| (w.start, w.end));
    busy.dedup_by(|next, prior| {
        if next.start > prior.end {
            return false;
        }
        prior.end = prior.end.max(next.end);
        true
    });
    details.sort_unstable_by_key(|d| (d.window.start, d.window.end));
    Ok(Projection { busy, details })
}

impl<'a> Event<'a> {
    // Never inspect or charge masked fields. Even validation failures would
    // disclose information about the source text or roster.
    fn details(
        &self,
        window: TimeWindow,
        tier: Visibility,
        private_read: bool,
        remaining: &mut usize,
    ) -> Result<Option<Details<'a>>, Denial> {
        match (tier, self.item.sensitivity) {
            (Visibility::LimitedDetails | Visibility::FullDetails, Sensitivity::Normal) => {}
            (Visibility::FullDetails, Sensitivity::Private) if private_read => {}
            _ => return Ok(None),
        }
        let mut charge = |text: &str| {
            *remaining = remaining.checked_sub(text.len()).ok_or(LimitExceeded)?;
            Ok(())
        };
        let CalendarItem {
            subject, location, ..
        } = self.item;
        for text in [subject, location].into_iter().flatten() {
            if text.len() > MAX_SUBJECT_BYTES {
                return Err(LimitExceeded);
            }
            charge(text)?;
            if text.chars().any(forbidden) {
                return Err(InvalidDetails);
            }
        }
        let attendees = if tier == Visibility::FullDetails {
            if self.attendees.len() > MAX_ATTENDEES_PER_EVENT {
                return Err(LimitExceeded);
            }
            for address in self.attendees {
                charge(address)?;
                if !valid_mailbox(address) {
                    return Err(InvalidDetails);
                }
            }
            Some(self.attendees)
        } else {
            None
        };
        Ok(Some(Details {
            window,
            subject,
            location,
            attendees,
        }))
    }
}

fn forbidden(c: char) -> bool {
    c.is_control()
        || matches!(
            c,
            '\u{00ad}' | '\u{034f}' | '\u{061c}' | '\u{180e}' | '\u{200b}'..='\u{200f}'
                | '\u{2028}'..='\u{202e}' | '\u{2060}'..='\u{206f}' | '\u{feff}'
                | '\u{e0000}'..='\u{e007f}'
        )
}

fn valid_mailbox(address: &str) -> bool {
    if address.len() > 254 {
        return false;
    }
    let Some((local, domain)) = address.split_once('@') else {
        return false;
    };
    local.len() <= 64
        && local.split('.').all(|atom| {
            !atom.is_empty()
                && atom
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"!#$%&'*+-/=?^_`{|}~".contains(&b))
        })
        && setjoin_http_wire::input::domain(domain).is_ok()
        && matches!(url::Host::parse(domain), Ok(url::Host::Domain(host)) if host.eq_ignore_ascii_case(domain))
}

#[cfg(test)]
mod tests {
    use super::*;
    use Visibility::*;

    const CALENDAR: Calendar = Calendar {
        tenant_id: 1,
        owner_id: 2,
        calendar_id: 3,
    };
    const VIEWER: Viewer = Viewer {
        actor: Actor {
            tenant_id: 1,
            actor_id: 4,
        },
        kind: ViewerKind::Delegate,
    };
    const GRANT: Grant = Grant {
        calendar: CALENDAR,
        grantee: VIEWER.actor,
        level: SharingLevel::Full,
        private_read: false,
    };
    const QUERY: TimeWindow = span(0, 100);
    const EVENT: Event<'static> = Event {
        calendar: CALENDAR,
        item: CalendarItem {
            window: span(10, 20),
            status: BusyStatus::Busy,
            sensitivity: Sensitivity::Normal,
            subject: Some("Unannounced launch"),
            location: Some("Board room"),
        },
        attendees: &["Alice@example.org"],
    };

    const fn span(start: i64, end: i64) -> TimeWindow {
        TimeWindow { start, end }
    }

    fn event(window: TimeWindow, sensitivity: Sensitivity) -> Event<'static> {
        Event {
            item: CalendarItem {
                window,
                sensitivity,
                ..EVENT.item
            },
            ..EVENT
        }
    }

    fn snapshot<'a>(events: &'a [Event<'a>]) -> Snapshot<'a> {
        Snapshot {
            calendar: CALENDAR,
            coverage: QUERY,
            events: Some(events),
        }
    }

    #[test]
    fn tier_caps_apply_even_with_a_private_read_grant() {
        let grant = Grant {
            private_read: true,
            ..GRANT
        };
        let events = [EVENT, event(span(20, 30), Sensitivity::Private)];
        for tier in [BusyOnly, LimitedDetails, FullDetails] {
            let result = project(VIEWER, grant, tier, QUERY, snapshot(&events)).unwrap();
            assert_eq!(result.busy(), [span(10, 30)]);
            let detail = |window| Details {
                window,
                subject: EVENT.item.subject,
                location: EVENT.item.location,
                attendees: (tier == FullDetails).then_some(EVENT.attendees),
            };
            match tier {
                BusyOnly => assert!(result.details().is_empty()),
                LimitedDetails => assert_eq!(result.details(), [detail(span(10, 20))]),
                FullDetails => {
                    assert_eq!(
                        result.details(),
                        [detail(span(10, 20)), detail(span(20, 30))]
                    )
                }
            }
        }
    }

    #[test]
    fn private_boundaries_disappear_without_explicit_permission() {
        let mut free = EVENT;
        free.item.status = BusyStatus::Free;
        free.item.window = QUERY;
        let mut tentative = event(span(35, 45), Sensitivity::Private);
        tentative.item.status = BusyStatus::Tentative;
        let events = [
            event(span(60, 120), Sensitivity::Normal),
            tentative,
            event(span(20, 40), Sensitivity::Private),
            event(span(15, 25), Sensitivity::Private),
            event(span(0, 15), Sensitivity::Normal),
            event(span(10, 12), Sensitivity::Private),
            free,
            event(span(90, 100), Sensitivity::Normal),
        ];
        let query = span(5, 90);
        for kind in [ViewerKind::Delegate, ViewerKind::Member] {
            let viewer = Viewer { kind, ..VIEWER };
            let result = project(viewer, GRANT, FullDetails, query, snapshot(&events)).unwrap();
            assert_eq!(result.busy(), [span(5, 45), span(60, 90)]);
            assert_eq!(
                result
                    .details()
                    .iter()
                    .map(|d| d.window)
                    .collect::<Vec<_>>(),
                [span(5, 15), span(60, 90)]
            );
        }
    }

    #[test]
    fn guests_and_foreign_principals_cannot_request_details_even_with_full_grants() {
        for (kind, tenant_id) in [
            (ViewerKind::Guest, 1),
            (ViewerKind::External, 1),
            (ViewerKind::Member, 2),
            (ViewerKind::Delegate, 2),
            (ViewerKind::External, 2),
        ] {
            let actor = Actor {
                tenant_id,
                ..VIEWER.actor
            };
            let viewer = Viewer { actor, kind };
            let grant = Grant {
                grantee: actor,
                private_read: true,
                ..GRANT
            };
            for tier in [LimitedDetails, FullDetails] {
                assert_eq!(
                    project(viewer, grant, tier, QUERY, snapshot(&[])),
                    Err(AccessDenied)
                );
            }
            let result = project(viewer, grant, BusyOnly, QUERY, snapshot(&[EVENT])).unwrap();
            assert_eq!(result.busy(), [EVENT.item.window]);
            assert!(result.details().is_empty());
        }
    }

    #[test]
    fn grants_never_upgrade_or_transfer_between_viewers() {
        for (level, tier) in [
            (SharingLevel::None, BusyOnly),
            (SharingLevel::BusyOnly, LimitedDetails),
            (SharingLevel::Limited, FullDetails),
        ] {
            let grant = Grant { level, ..GRANT };
            assert_eq!(
                project(VIEWER, grant, tier, QUERY, snapshot(&[])),
                Err(AccessDenied)
            );
        }
        for actor in [
            Actor {
                actor_id: 5,
                ..VIEWER.actor
            },
            Actor {
                tenant_id: 2,
                ..VIEWER.actor
            },
            Actor {
                actor_id: 0,
                ..VIEWER.actor
            },
            Actor {
                tenant_id: -1,
                ..VIEWER.actor
            },
        ] {
            let viewer = Viewer { actor, ..VIEWER };
            assert_eq!(
                project(viewer, GRANT, BusyOnly, QUERY, snapshot(&[])),
                Err(InvalidScope)
            );
        }
    }

    #[test]
    fn scope_checks_include_empty_results_and_nonblocking_rows() {
        for calendar in [
            Calendar {
                tenant_id: 8,
                ..CALENDAR
            },
            Calendar {
                owner_id: 8,
                ..CALENDAR
            },
            Calendar {
                calendar_id: 8,
                ..CALENDAR
            },
        ] {
            let source = Snapshot {
                calendar,
                ..snapshot(&[])
            };
            assert_eq!(
                project(VIEWER, GRANT, BusyOnly, QUERY, source),
                Err(InvalidScope)
            );
            let mut foreign = Event { calendar, ..EVENT };
            foreign.item.status = BusyStatus::Free;
            let rows = [EVENT, foreign];
            assert_eq!(
                project(VIEWER, GRANT, FullDetails, QUERY, snapshot(&rows)),
                Err(InvalidScope)
            );
        }
        for calendar in [
            Calendar {
                tenant_id: 0,
                ..CALENDAR
            },
            Calendar {
                owner_id: -1,
                ..CALENDAR
            },
            Calendar {
                calendar_id: 0,
                ..CALENDAR
            },
        ] {
            let source = Snapshot {
                calendar,
                ..snapshot(&[])
            };
            let grant = Grant { calendar, ..GRANT };
            assert_eq!(
                project(VIEWER, grant, BusyOnly, QUERY, source),
                Err(InvalidScope)
            );
        }
    }

    #[test]
    fn unknown_coverage_is_never_free_and_all_bounds_are_validated() {
        let run = |query, source| project(VIEWER, GRANT, BusyOnly, query, source);
        assert!(run(QUERY, snapshot(&[])).unwrap().busy().is_empty());
        let unknown = Snapshot {
            events: None,
            ..snapshot(&[])
        };
        assert_eq!(run(QUERY, unknown), Err(IncompleteCoverage));
        for coverage in [span(-1, 100), span(1, 100), span(0, 99)] {
            assert_eq!(
                run(
                    QUERY,
                    Snapshot {
                        coverage,
                        ..snapshot(&[])
                    }
                ),
                Err(IncompleteCoverage)
            );
        }
        for invalid in [
            span(-1, 1),
            span(0, 0),
            span(120, 110),
            span(i64::MIN, i64::MAX),
        ] {
            assert_eq!(run(invalid, snapshot(&[])), Err(InvalidWindow));
            let mut bad = event(invalid, Sensitivity::Private);
            bad.item.status = BusyStatus::Free;
            let rows = [EVENT, bad];
            assert_eq!(
                project(VIEWER, GRANT, BusyOnly, QUERY, snapshot(&rows)),
                Err(InvalidEvent)
            );
        }
        let end = i64::MAX;
        let coverage = span(0, end);
        let source = || Snapshot {
            coverage,
            ..snapshot(&[])
        };
        assert!(run(span(end - MAX_SPAN_SECONDS, end), source()).is_ok());
        assert_eq!(
            run(span(end - MAX_SPAN_SECONDS - 1, end), source()),
            Err(InvalidWindow)
        );
    }

    #[test]
    fn hidden_text_and_rosters_cannot_change_the_result() {
        let oversized = &["x"; MAX_ATTENDEES_PER_EVENT + 1];
        let mut bad = Event {
            attendees: oversized,
            ..EVENT
        };
        let run = |row| {
            let rows = [row];
            project(VIEWER, GRANT, FullDetails, QUERY, snapshot(&rows)).map(|p| p.details().len())
        };
        assert_eq!(run(bad), Err(LimitExceeded));
        assert!(project(VIEWER, GRANT, LimitedDetails, QUERY, snapshot(&[bad])).is_ok());
        bad.item.subject = Some("hidden\nsubject");
        assert!(project(VIEWER, GRANT, BusyOnly, QUERY, snapshot(&[bad])).is_ok());
        bad.item.sensitivity = Sensitivity::Private;
        assert_eq!(run(bad), Ok(0));
    }

    #[test]
    fn visible_fields_reject_controls_and_invalid_mailboxes_without_echoing_text() {
        let result = project(VIEWER, GRANT, FullDetails, QUERY, snapshot(&[EVENT])).unwrap();
        let debug = format!("{result:?}");
        for secret in ["Unannounced launch", "Board room", "Alice@example.org"] {
            assert!(!debug.contains(secret));
        }
        for c in [
            '\t',
            '\r',
            '\n',
            '\u{00ad}',
            '\u{034f}',
            '\u{061c}',
            '\u{180e}',
            '\u{200b}',
            '\u{2028}',
            '\u{2029}',
            '\u{202e}',
            '\u{2067}',
            '\u{feff}',
            '\u{e0061}',
        ] {
            let secret = format!("secret{c}location");
            let mut row = EVENT;
            row.item.location = Some(&secret);
            let rows = [EVENT, row];
            let error = project(VIEWER, GRANT, LimitedDetails, QUERY, snapshot(&rows)).unwrap_err();
            assert_eq!(format!("{error:?}"), "InvalidDetails");
        }
        for mailbox in [
            "x@0x7f.1",
            "x@xn--a.example",
            "x@y.example\n",
            "a..b@example.org",
        ] {
            let roster = [mailbox];
            let rows = [Event {
                attendees: &roster,
                ..EVENT
            }];
            assert_eq!(
                project(VIEWER, GRANT, FullDetails, QUERY, snapshot(&rows)),
                Err(InvalidDetails)
            );
        }
    }

    #[test]
    fn raw_occurrences_and_total_disclosed_bytes_are_bounded_before_merging() {
        let mut rows = vec![EVENT; MAX_EVENTS];
        assert_eq!(
            project(VIEWER, GRANT, BusyOnly, QUERY, snapshot(&rows))
                .unwrap()
                .busy(),
            [EVENT.item.window]
        );
        rows.push(EVENT);
        assert_eq!(
            project(VIEWER, GRANT, BusyOnly, QUERY, snapshot(&rows)),
            Err(LimitExceeded)
        );

        let title = "x".repeat(MAX_SUBJECT_BYTES);
        let mut row = EVENT;
        row.item.subject = Some(&title);
        row.item.location = None;
        let mut rows = vec![row; MAX_DETAIL_BYTES / MAX_SUBJECT_BYTES];
        assert!(project(VIEWER, GRANT, LimitedDetails, QUERY, snapshot(&rows)).is_ok());
        rows.push(row);
        assert_eq!(
            project(VIEWER, GRANT, LimitedDetails, QUERY, snapshot(&rows)),
            Err(LimitExceeded)
        );
    }
}
