//! Bound publication to one owner's calendar. Resolve the viewer, current
//! grant (including external sharing restrictions), policy and clock from
//! trusted state on each request. Only the query comes from the client.
//! Use [SharingLevel::None] for missing, revoked or ambiguous permissions.
//!
//! External callers and admitted guests see merged busy time only. Local
//! members can also see ordinary subjects and locations. Only local delegates
//! with Full access see attendees, and private items additionally require
//! explicit private-read permission. Hidden items contribute only busy time.
//!
//! Admit before reading occurrences. Supply complete, expanded events with
//! inherited privacy resolved under the same authority snapshot. All windows
//! are half-open UTC Unix seconds.
#![forbid(unsafe_code)]

use crate::busy_slot_privacy_guard::{
    self, Grant, Projection, Snapshot, Viewer, ViewerKind, Visibility,
};
use crate::delegate_booking_audit::Calendar;
use crate::freebusy_horizon_guard::MAX_SPAN_SECONDS;
use crate::freebusy_sharing_policy::{SharingLevel, MAX_EVENTS};
use crate::org_freebusy::TimeWindow;

#[derive(Clone, Copy)]
pub struct Policy {
    pub calendar: Calendar,
    /// Owner's publication ceiling, independent of the viewer's grant.
    pub level: SharingLevel,
    pub hide_from_guests: bool,
    /// Maximum lead time to the end of the query, measured from now.
    pub horizon_seconds: i64,
    /// Bounds both requested time slots and raw occurrences before merging.
    pub max_slots: usize,
}

#[derive(Clone, Copy)]
pub struct Query {
    pub window: TimeWindow,
    /// Count a partial final slot. The projection preserves exact busy bounds.
    pub slot_seconds: i64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    AccessDenied,
    InvalidPolicy,
    InvalidWindow,
    SlotLimit,
    Unavailable,
}

/// Single-use authorization for one query. It cannot be widened after admission.
#[must_use]
pub struct Admission {
    viewer: Viewer,
    grant: Grant,
    visibility: Visibility,
    window: TimeWindow,
    max_slots: usize,
}

impl Policy {
    fn visibility(self, viewer: Viewer, grant: Grant) -> Result<Visibility, Denial> {
        let calendar = self.calendar;
        if calendar.tenant_id <= 0
            || calendar.owner_id <= 0
            || calendar.calendar_id <= 0
            || viewer.actor.tenant_id <= 0
            || viewer.actor.actor_id <= 0
            || grant.calendar != calendar
            || grant.grantee != viewer.actor
        {
            return Err(Denial::AccessDenied);
        }

        let local = viewer.actor.tenant_id == calendar.tenant_id;
        let ceiling = match viewer.kind {
            ViewerKind::External => SharingLevel::BusyOnly,
            ViewerKind::Guest if !self.hide_from_guests => SharingLevel::BusyOnly,
            ViewerKind::Member if local => SharingLevel::Limited,
            ViewerKind::Delegate if local => SharingLevel::Full,
            _ => return Err(Denial::AccessDenied),
        };
        match self.level.min(grant.level).min(ceiling) {
            SharingLevel::None => Err(Denial::AccessDenied),
            SharingLevel::BusyOnly => Ok(Visibility::BusyOnly),
            SharingLevel::Limited => Ok(Visibility::LimitedDetails),
            SharingLevel::Full => Ok(Visibility::FullDetails),
        }
    }

    /// Refuse out-of-policy queries in full. Clamping would make unpublished
    /// time appear free. Only a local Full delegate can use private_read.
    pub fn admit(
        self,
        viewer: Viewer,
        grant: Grant,
        now: i64,
        query: Query,
    ) -> Result<Admission, Denial> {
        let visibility = self.visibility(viewer, grant)?;
        if !(1..=MAX_SPAN_SECONDS).contains(&self.horizon_seconds)
            || !(1..=MAX_EVENTS).contains(&self.max_slots)
        {
            return Err(Denial::InvalidPolicy);
        }
        let TimeWindow { start, end } = query.window;
        if now < 0
            || start < now
            || start >= end
            || !(1..=MAX_SPAN_SECONDS).contains(&query.slot_seconds)
        {
            return Err(Denial::InvalidWindow);
        }
        let cutoff = now
            .checked_add(self.horizon_seconds)
            .ok_or(Denial::InvalidWindow)?;
        if end > cutoff {
            return Err(Denial::InvalidWindow);
        }
        // Compare durations directly so a partial last slot counts in full.
        let capacity = i64::try_from(self.max_slots)
            .ok()
            .and_then(|slots| slots.checked_mul(query.slot_seconds))
            .ok_or(Denial::SlotLimit)?;
        if end.checked_sub(start).ok_or(Denial::InvalidWindow)? > capacity {
            return Err(Denial::SlotLimit);
        }
        Ok(Admission {
            viewer,
            grant,
            visibility,
            window: query.window,
            max_slots: self.max_slots,
        })
    }
}

impl Admission {
    /// Recheck the calendar on the snapshot and every occurrence, including
    /// free and disjoint rows. A failed read, invalid row or excessive result
    /// yields the same opaque error, with no partial intervals or source data.
    pub fn project<'a>(self, snapshot: Snapshot<'a>) -> Result<Projection<'a>, Denial> {
        if snapshot.calendar != self.grant.calendar
            || snapshot
                .events
                .is_none_or(|rows| rows.len() > self.max_slots)
        {
            return Err(Denial::Unavailable);
        }
        busy_slot_privacy_guard::project(
            self.viewer,
            self.grant,
            self.visibility,
            self.window,
            snapshot,
        )
        .map_err(|_| Denial::Unavailable)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::busy_slot_privacy_guard::{Details, Event};
    use crate::delegate_booking_audit::Actor;
    use crate::org_freebusy::{BusyStatus, CalendarItem, Sensitivity};

    const CALENDAR: Calendar = Calendar {
        tenant_id: 1,
        owner_id: 2,
        calendar_id: 3,
    };
    const POLICY: Policy = Policy {
        calendar: CALENDAR,
        level: SharingLevel::Full,
        hide_from_guests: false,
        horizon_seconds: 100,
        max_slots: 4,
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
        private_read: true,
    };
    const QUERY: Query = Query {
        window: span(10, 110),
        slot_seconds: 25,
    };
    const EVENT: Event<'static> = Event {
        calendar: CALENDAR,
        item: CalendarItem {
            window: span(5, 30),
            status: BusyStatus::Tentative,
            sensitivity: Sensitivity::Normal,
            subject: Some("Review"),
            location: Some("Room 1"),
        },
        attendees: &["user@example.org"],
    };
    const PRIVATE: Event<'static> = Event {
        item: CalendarItem {
            window: span(30, 120),
            status: BusyStatus::OutOfOffice,
            sensitivity: Sensitivity::Private,
            subject: Some("Private subject"),
            location: Some("Private location"),
        },
        attendees: &["private@example.org"],
        ..EVENT
    };

    const fn span(start: i64, end: i64) -> TimeWindow {
        TimeWindow { start, end }
    }

    fn snapshot<'a>(events: &'a [Event<'a>]) -> Snapshot<'a> {
        Snapshot {
            calendar: CALENDAR,
            coverage: QUERY.window,
            events: Some(events),
        }
    }

    #[test]
    fn publication_and_grant_can_only_narrow_the_viewer_tier() {
        use SharingLevel::{BusyOnly, Full, Limited, None};
        use ViewerKind::{Delegate, External, Guest, Member};
        let events = [PRIVATE, EVENT];
        for (kind, tenant_id, ceiling) in [
            (External, 9, BusyOnly),
            (External, 1, BusyOnly),
            (Guest, 1, BusyOnly),
            (Member, 1, Limited),
            (Delegate, 1, Full),
        ] {
            let actor = Actor {
                tenant_id,
                ..VIEWER.actor
            };
            let viewer = Viewer { actor, kind };
            for level in [None, BusyOnly, Limited, Full] {
                for granted in [None, BusyOnly, Limited, Full] {
                    let policy = Policy { level, ..POLICY };
                    let grant = Grant {
                        level: granted,
                        grantee: actor,
                        ..GRANT
                    };
                    let result = policy
                        .admit(viewer, grant, 10, QUERY)
                        .and_then(|read| read.project(snapshot(&events)));
                    let effective = ceiling.min(level).min(granted);
                    if let Ok(view) = &result {
                        assert_eq!(view.busy(), [QUERY.window]);
                    }
                    let ordinary = Details {
                        window: span(10, 30),
                        subject: EVENT.item.subject,
                        location: EVENT.item.location,
                        attendees: (effective == Full).then_some(EVENT.attendees),
                    };
                    match effective {
                        None => assert_eq!(result, Err(Denial::AccessDenied)),
                        BusyOnly => assert!(result.unwrap().details().is_empty()),
                        Limited => assert_eq!(result.unwrap().details(), [ordinary]),
                        Full => assert_eq!(
                            result.unwrap().details(),
                            [
                                ordinary,
                                Details {
                                    window: span(30, 110),
                                    subject: PRIVATE.item.subject,
                                    location: PRIVATE.item.location,
                                    attendees: Some(PRIVATE.attendees),
                                }
                            ]
                        ),
                    }
                }
            }
        }
    }

    #[test]
    fn hidden_guests_foreign_local_roles_and_unbound_grants_are_denied() {
        let hidden = Policy {
            hide_from_guests: true,
            ..POLICY
        };
        let guest = Viewer {
            kind: ViewerKind::Guest,
            ..VIEWER
        };
        assert_eq!(
            hidden.admit(guest, GRANT, 10, QUERY).err(),
            Some(Denial::AccessDenied)
        );
        for kind in [ViewerKind::Member, ViewerKind::Delegate] {
            let actor = Actor {
                tenant_id: 2,
                ..VIEWER.actor
            };
            let viewer = Viewer { actor, kind };
            let grant = Grant {
                grantee: actor,
                ..GRANT
            };
            assert_eq!(
                POLICY.admit(viewer, grant, 10, QUERY).err(),
                Some(Denial::AccessDenied)
            );
        }
        for actor in [
            Actor {
                tenant_id: 0,
                ..VIEWER.actor
            },
            Actor {
                actor_id: -1,
                ..VIEWER.actor
            },
            Actor {
                actor_id: 9,
                ..VIEWER.actor
            },
            Actor {
                tenant_id: 9,
                ..VIEWER.actor
            },
        ] {
            let viewer = Viewer {
                actor,
                kind: ViewerKind::External,
            };
            assert_eq!(
                POLICY.admit(viewer, GRANT, 10, QUERY).err(),
                Some(Denial::AccessDenied)
            );
            if actor.tenant_id <= 0 || actor.actor_id <= 0 {
                let grant = Grant {
                    grantee: actor,
                    ..GRANT
                };
                assert_eq!(
                    POLICY.admit(viewer, grant, 10, QUERY).err(),
                    Some(Denial::AccessDenied)
                );
            }
        }
    }

    #[test]
    fn scope_binds_policy_grant_snapshot_and_every_row() {
        for calendar in [
            Calendar {
                tenant_id: 9,
                ..CALENDAR
            },
            Calendar {
                owner_id: 9,
                ..CALENDAR
            },
            Calendar {
                calendar_id: 9,
                ..CALENDAR
            },
        ] {
            let grant = Grant { calendar, ..GRANT };
            assert_eq!(
                POLICY.admit(VIEWER, grant, 10, QUERY).err(),
                Some(Denial::AccessDenied)
            );
            let read = || POLICY.admit(VIEWER, GRANT, 10, QUERY).unwrap();
            let wrong = Snapshot {
                calendar,
                ..snapshot(&[])
            };
            assert_eq!(read().project(wrong), Err(Denial::Unavailable));
            let mut foreign = Event {
                calendar,
                ..PRIVATE
            };
            foreign.item.status = BusyStatus::Free;
            foreign.item.window = span(120, 130);
            assert_eq!(
                read().project(snapshot(&[EVENT, foreign])),
                Err(Denial::Unavailable)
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
            let policy = Policy { calendar, ..POLICY };
            let grant = Grant { calendar, ..GRANT };
            assert_eq!(
                policy.admit(VIEWER, grant, 10, QUERY).err(),
                Some(Denial::AccessDenied)
            );
        }
    }

    #[test]
    fn horizon_is_relative_to_now_and_all_bounds_are_checked() {
        let check = |now, window| POLICY.admit(VIEWER, GRANT, now, Query { window, ..QUERY });
        assert!(check(10, QUERY.window).is_ok());
        assert!(check(i64::MAX - 100, span(i64::MAX - 100, i64::MAX)).is_ok());
        for (now, window) in [
            (-1, span(0, 1)),
            (0, span(-1, 1)),
            (10, span(9, 11)),
            (10, span(10, 10)),
            (10, span(11, 10)),
            (10, span(110, 111)),
            (0, span(i64::MIN, i64::MAX)),
            (i64::MAX - 1, span(i64::MAX - 1, i64::MAX)),
        ] {
            assert_eq!(check(now, window).err(), Some(Denial::InvalidWindow));
        }
        for policy in [
            Policy {
                max_slots: 0,
                ..POLICY
            },
            Policy {
                max_slots: usize::MAX,
                ..POLICY
            },
            Policy {
                horizon_seconds: 0,
                ..POLICY
            },
            Policy {
                horizon_seconds: MAX_SPAN_SECONDS + 1,
                ..POLICY
            },
        ] {
            assert_eq!(
                policy.admit(VIEWER, GRANT, 10, QUERY).err(),
                Some(Denial::InvalidPolicy)
            );
        }
    }

    #[test]
    fn partial_slots_count_and_merging_cannot_bypass_the_raw_limit() {
        for slot_seconds in [-1, 0, i64::MAX] {
            let query = Query {
                slot_seconds,
                ..QUERY
            };
            assert_eq!(
                POLICY.admit(VIEWER, GRANT, 10, query).err(),
                Some(Denial::InvalidWindow)
            );
        }
        let query = Query {
            window: span(10, 107),
            slot_seconds: 24,
        };
        assert_eq!(
            POLICY.admit(VIEWER, GRANT, 10, query).err(),
            Some(Denial::SlotLimit)
        );
        let policy = Policy {
            level: SharingLevel::BusyOnly,
            ..POLICY
        };
        let read = || policy.admit(VIEWER, GRANT, 10, QUERY).unwrap();
        let view = read().project(snapshot(&[EVENT; 4])).unwrap();
        assert_eq!(view.busy(), [span(10, 30)]);
        assert_eq!(
            read().project(snapshot(&[EVENT; 5])),
            Err(Denial::Unavailable)
        );
    }

    #[test]
    fn masked_metadata_never_affects_results_or_appears_in_errors() {
        let grant = Grant {
            private_read: false,
            ..GRANT
        };
        let read = || POLICY.admit(VIEWER, grant, 10, QUERY).unwrap();
        let mut malformed = PRIVATE;
        malformed.item.subject = Some("Private subject\n");
        malformed.item.location = Some("Private location\u{202e}");
        malformed.attendees = &["private@0x7f.1"];
        let rows = [EVENT, malformed];
        let view = read().project(snapshot(&rows)).unwrap();
        assert_eq!(view.busy(), [QUERY.window]);
        assert_eq!(view.details().len(), 1);
        assert_eq!(view, read().project(snapshot(&[EVENT, PRIVATE])).unwrap());

        let full = || POLICY.admit(VIEWER, GRANT, 10, QUERY).unwrap();
        let err = full().project(snapshot(&rows)).unwrap_err();
        assert_eq!(format!("{err:?}"), "Unavailable");
        let mut invalid_roster = EVENT;
        invalid_roster.attendees = &["private@xn--a.example"];
        let viewer = Viewer {
            kind: ViewerKind::Member,
            ..VIEWER
        };
        let member = POLICY.admit(viewer, GRANT, 10, QUERY).unwrap();
        let rows = [invalid_roster];
        let limited = member.project(snapshot(&rows)).unwrap();
        assert_eq!(limited.details().len(), 1);
        assert!(limited.details().iter().all(|row| row.attendees.is_none()));
        assert_eq!(full().project(snapshot(&rows)), Err(Denial::Unavailable));
    }

    #[test]
    fn unknown_or_invalid_data_never_reports_free_time_or_partial_results() {
        let read = || POLICY.admit(VIEWER, GRANT, 10, QUERY).unwrap();
        assert!(read().project(snapshot(&[])).unwrap().busy().is_empty());
        for source in [
            Snapshot {
                events: None,
                ..snapshot(&[])
            },
            Snapshot {
                coverage: span(11, 110),
                ..snapshot(&[])
            },
            Snapshot {
                coverage: span(10, 109),
                ..snapshot(&[])
            },
            Snapshot {
                coverage: span(-1, 110),
                ..snapshot(&[])
            },
        ] {
            assert_eq!(read().project(source), Err(Denial::Unavailable));
        }
        for window in [span(-1, 0), span(15, 15), span(18, 16)] {
            let mut bad = PRIVATE;
            bad.item.window = window;
            assert_eq!(
                read().project(snapshot(&[EVENT, bad])),
                Err(Denial::Unavailable)
            );
        }
    }
}
