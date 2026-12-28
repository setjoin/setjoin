//! A11 / EX13-16 Stage B. Resolve one decoded timed meeting identity for a
//! delegate. Bind the authenticated member, current calendar and live ACL
//! independently of the requested properties on every read, including retries.
//! Keep the read and this check under the same protection against revocation.
#![forbid(unsafe_code)]

use crate::delegate_acl::DelegateRole;
use crate::delegate_booking_audit::Actor;
use crate::freebusy_cache_guard::CalendarScope;
use crate::ical_uid_dedup::MAX_UID_BYTES;
use crate::meeting_series_exceptions::EventTime;
use crate::recurrence_dst::{resolve_local, MAX_OCCURRENCES};
use crate::recurrence_uid_guard::{validate_series, SeriesKey, Snapshot, ValidatedSeries};
use jiff::{SignedDuration, Timestamp};
use std::fmt;

#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Viewer {
    pub actor: Actor,
    pub mailbox_id: i64,
}

#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Scope {
    pub calendar: CalendarScope,
    pub owner_id: i64,
    /// Current server generation. Rotate on ownership and ACL changes.
    pub generation: i64,
}

#[derive(Clone, Copy)]
pub struct Grant {
    pub scope: Scope,
    pub delegate: Viewer,
    pub role: DelegateRole,
    pub can_view_private_items: bool,
    /// First unusable Unix second for each cutoff.
    pub revoked_at: Option<i64>,
    pub expires_at: Option<i64>,
}

/// One stored master with all current detached revisions and cancellations.
/// Include private exceptions in the privacy decision for the whole series.
#[derive(Clone, Copy)]
pub struct Candidate<'a> {
    pub scope: Scope,
    pub contains_private_items: bool,
    pub series: Snapshot<'a>,
}

/// Preserve all property occurrences. Only an absent RECURRENCE-ID names the
/// master. Reject malformed, floating, DATE and RANGE values before calling.
#[derive(Clone, Copy)]
pub struct Lookup<'a> {
    pub uids: &'a [&'a str],
    pub recurrence_ids: &'a [EventTime<'a>],
}

/// Identity only. No edit, invitation, delivery or subsequent read authority.
#[derive(Clone, Copy, Eq, PartialEq)]
pub struct CanonicalKey<'a> {
    pub scope: Scope,
    pub viewer: Viewer,
    pub uid: &'a str,
    /// Original UTC start, including for moved and cancelled instances.
    pub recurrence_id: Option<Timestamp>,
}

impl fmt::Debug for CanonicalKey<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CanonicalKey").finish_non_exhaustive()
    }
}

/// Conceal missing, ambiguous, private and inaccessible records alike.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Denied;

impl Grant {
    fn permits(self, scope: Scope, viewer: Viewer, now: i64) -> bool {
        let calendar = scope.calendar;
        let valid_time = 0..=253_402_300_799; // Unix epoch through year 9999.
        calendar.tenant_id > 0
            && calendar.owner_mailbox_id > 0
            && calendar.calendar_id > 0
            && scope.owner_id > 0
            && scope.generation > 0
            && viewer.actor.tenant_id == calendar.tenant_id
            && viewer.actor.actor_id > 0
            && viewer.actor.actor_id != scope.owner_id
            && viewer.mailbox_id > 0
            && viewer.mailbox_id != calendar.owner_mailbox_id
            && self.scope == scope
            && self.delegate == viewer
            && matches!(
                self.role,
                DelegateRole::Reviewer | DelegateRole::Author | DelegateRole::Editor
            )
            && valid_time.contains(&now)
            && [self.revoked_at, self.expires_at]
                .into_iter()
                .flatten()
                .all(|end| valid_time.contains(&end) && now < end)
    }
}

// UID is decoded, opaque TEXT. Reject ambiguous padding and invisible controls
// instead of repairing them or changing the case of any part of the value.
fn valid_uid(uid: &str) -> bool {
    !uid.is_empty()
        && uid.len() <= MAX_UID_BYTES
        && uid.trim() == uid
        && !uid.chars().any(|c| {
            c.is_control()
                || matches!(
                    c,
                    '\u{00ad}' | '\u{034f}' | '\u{061c}' | '\u{180e}'
                        | '\u{200b}'..='\u{200f}' | '\u{2028}'..='\u{202e}'
                        | '\u{2060}'..='\u{206f}' | '\u{feff}' | '\u{e0000}'..='\u{e007f}'
                )
        })
}

fn original_start(
    series: &ValidatedSeries<'_>,
    requested: EventTime<'_>,
) -> Result<Timestamp, Denied> {
    let master = &series.master.timing;
    let id = match requested {
        EventTime::Utc(at) => at,
        EventTime::Zoned(local, zone) => resolve_local(zone, local, master.policy)
            .map_err(|_| Denied)?
            .ok_or(Denied)?,
    };
    // A validated detached row owns its original ID even with a matching EXDATE.
    if series.exceptions.contains_key(&id) {
        return Ok(id);
    }
    // Check ordinary starts against the unmodified rule and EXDATEs. Overlap
    // with another occurrence or a moved destination cannot establish identity.
    let end = id
        .checked_add(SignedDuration::from_nanos(1))
        .map_err(|_| Denied)?;
    let originals = master
        .merge(None, &[], id..end, MAX_OCCURRENCES)
        .map_err(|_| Denied)?;
    if originals
        .occurrences
        .iter()
        .any(|event| event.recurrence_id == id)
    {
        Ok(id)
    } else {
        Err(Denied)
    }
}

/// Pass None for a guest, inactive or unresolved viewer. Supply all matching
/// grant rows and UID candidates without choosing a winner or filtering out
/// collisions. Pass empty slices on incomplete reads. Use trusted Unix time.
pub fn authorize<'a>(
    viewer: Option<Viewer>,
    scope: Scope,
    grants: &[Grant],
    lookup: Lookup<'_>,
    candidates: &[Candidate<'a>],
    now: i64,
) -> Result<CanonicalKey<'a>, Denied> {
    let viewer = viewer.ok_or(Denied)?;
    let [grant] = grants else {
        return Err(Denied);
    };
    if !grant.permits(scope, viewer, now) {
        return Err(Denied);
    }
    let ([uid], [candidate]) = (lookup.uids, candidates) else {
        return Err(Denied);
    };
    if candidate.scope != scope
        || (candidate.contains_private_items && !grant.can_view_private_items)
        || !valid_uid(uid)
        || lookup.recurrence_ids.len() > 1
    {
        return Err(Denied);
    }
    let key = SeriesKey {
        calendar: scope.calendar,
        uid,
    };
    let series = validate_series(Some(key), Some(candidate.series)).map_err(|_| Denied)?;
    let recurrence_id = lookup
        .recurrence_ids
        .first()
        .map(|&id| original_start(&series, id))
        .transpose()?;
    Ok(CanonicalKey {
        scope,
        viewer,
        uid: series.master.timing.uid,
        recurrence_id,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::meeting_series_exceptions::{Exception, MeetingSeries};
    use crate::org_freebusy::BusyStatus;
    use crate::recurrence_dst::{DstPolicy, FoldPolicy, GapPolicy};
    use crate::recurrence_uid_guard::{Component, Detached, Master};
    use jiff::tz::TimeZone;
    use EventTime::{Utc, Zoned};

    static UTC: TimeZone = TimeZone::UTC;
    const UID: &str = "Review-É@example.test";
    const LOOKUP: Lookup<'static> = Lookup {
        uids: &[UID],
        recurrence_ids: &[],
    };
    const CALENDAR: CalendarScope = CalendarScope {
        tenant_id: 11,
        owner_mailbox_id: 21,
        calendar_id: 31,
    };
    const SCOPE: Scope = Scope {
        calendar: CALENDAR,
        owner_id: 41,
        generation: 51,
    };
    const VIEWER: Viewer = Viewer {
        actor: Actor {
            tenant_id: 11,
            actor_id: 61,
        },
        mailbox_id: 71,
    };
    const GRANT: Grant = Grant {
        scope: SCOPE,
        delegate: VIEWER,
        role: DelegateRole::Reviewer,
        can_view_private_items: false,
        revoked_at: None,
        expires_at: None,
    };
    const NOW: i64 = 100;

    fn ts(value: &str) -> Timestamp {
        value.parse().unwrap()
    }

    fn component<T>(timing: T) -> Component<'static, T> {
        Component {
            calendar: CALENDAR,
            timing,
            status: BusyStatus::Busy,
            subject: "Private review",
            attendees: &[],
            body: "Agenda",
        }
    }

    fn master(zone: &TimeZone) -> Master<'_> {
        component(MeetingSeries {
            uid: UID,
            sequence: 1,
            dtstart: "2026-03-02T09:00".parse().unwrap(),
            zone,
            duration: SignedDuration::from_hours(1),
            rrule: "FREQ=WEEKLY;COUNT=4",
            policy: DstPolicy::default(),
            exdates: &[],
        })
    }

    fn cancelled(id: EventTime<'_>) -> Detached<'_> {
        component(Exception {
            uid: UID,
            sequence: 2,
            recurrence_id: id,
            replacement: None,
        })
    }

    fn candidate<'a>(master: &'a Master<'a>, exceptions: &'a [Detached<'a>]) -> Candidate<'a> {
        Candidate {
            scope: SCOPE,
            contains_private_items: false,
            series: Snapshot { master, exceptions },
        }
    }

    fn resolve<'a>(
        stored: Candidate<'a>,
        recurrence_ids: &[EventTime<'_>],
    ) -> Result<CanonicalKey<'a>, Denied> {
        let lookup = Lookup {
            recurrence_ids,
            ..LOOKUP
        };
        authorize(Some(VIEWER), SCOPE, &[GRANT], lookup, &[stored], NOW)
    }

    #[test]
    fn original_identity_survives_moves_cancellations_and_dst() -> Result<(), Denied> {
        let zone = TimeZone::get("America/New_York").unwrap();
        let local = |value: &str| Zoned(value.parse().unwrap(), &zone);
        let first = ts("2026-03-02T14:00Z");
        let moved_id = ts("2026-03-09T13:00Z");
        let cancelled_id = ts("2026-03-16T13:00Z");
        let excluded = ts("2026-03-23T13:00Z");
        let dates = [Utc(moved_id), Utc(excluded)];
        let mut event = master(&zone);
        event.timing.exdates = &dates;
        let mut moved = cancelled(local("2026-03-09T09:00"));
        moved.timing.replacement = Some(local("2026-03-10T11:00")..local("2026-03-10T12:00"));
        let rows = [cancelled(Utc(cancelled_id)), moved];
        let stored = candidate(&event, &rows);
        let key = resolve(stored, &[])?;
        assert_eq!(key.uid, UID);
        assert!(key.scope == SCOPE && key.viewer == VIEWER);
        assert_eq!(key.recurrence_id, None);
        assert_eq!(format!("{key:?}"), "CanonicalKey { .. }");
        for (wall, original) in [
            ("2026-03-02T09:00", first),
            ("2026-03-09T09:00", moved_id),
            ("2026-03-16T09:00", cancelled_id),
        ] {
            let expected = CanonicalKey {
                recurrence_id: Some(original),
                ..key
            };
            assert_eq!(resolve(stored, &[local(wall)]), Ok(expected));
            assert_eq!(resolve(stored, &[Utc(original)]), Ok(expected));
        }
        for bad in [
            local("2026-03-02T09:01"),
            local("2026-03-10T11:00"),
            Utc(excluded),
            local("2026-03-30T09:00"),
            Utc(Timestamp::MAX),
        ] {
            assert_eq!(resolve(stored, &[bad]), Err(Denied));
        }
        Ok(())
    }

    #[test]
    fn fold_side_is_exact_and_skipped_gap_cannot_name_a_master() {
        let zone = TimeZone::get("America/New_York").unwrap();
        let mut event = master(&zone);
        event.timing.dtstart = "2026-11-01T01:30".parse().unwrap();
        event.timing.policy.fold = FoldPolicy::Second;
        let second = ts("2026-11-01T06:30Z");
        let wall = Zoned(event.timing.dtstart, &zone);
        let stored = candidate(&event, &[]);
        assert_eq!(
            resolve(stored, &[wall]).unwrap().recurrence_id,
            Some(second)
        );
        assert_eq!(
            resolve(stored, &[Utc(ts("2026-11-01T05:30Z"))]),
            Err(Denied)
        );

        event.timing.dtstart = "2026-03-08T02:30".parse().unwrap();
        event.timing.policy.gap = GapPolicy::Skip;
        let gap = Zoned(event.timing.dtstart, &zone);
        assert_eq!(resolve(candidate(&event, &[]), &[gap]), Err(Denied));
    }

    #[test]
    fn exact_uid_bytes_and_singleton_properties() {
        fn read<'a>(uids: &[&str], stored: Candidate<'a>) -> Result<CanonicalKey<'a>, Denied> {
            let lookup = Lookup { uids, ..LOOKUP };
            authorize(Some(VIEWER), SCOPE, &[GRANT], lookup, &[stored], NOW)
        }

        let max = "é".repeat(MAX_UID_BYTES / 2);
        let too_long = format!("{max}x");
        for uid in [
            "",
            " ",
            " padded",
            "padded ",
            "a\r\nb",
            "a\0b",
            "a\u{202e}b",
            "a\u{200b}b",
            &too_long,
        ] {
            let mut event = master(&UTC);
            event.timing.uid = uid;
            assert_eq!(read(&[uid], candidate(&event, &[])), Err(Denied));
        }
        let mut event = master(&UTC);
        let stored = candidate(&event, &[]);
        assert_eq!(read(&[], stored), Err(Denied));
        assert_eq!(read(&[UID, UID], stored), Err(Denied));
        assert_eq!(read(&[UID, "other"], stored), Err(Denied));
        assert_eq!(read(&["review-É@example.test"], stored), Err(Denied));
        assert_eq!(read(&["Review-E\u{301}@example.test"], stored), Err(Denied));
        let id = Utc(ts("2026-03-02T09:00Z"));
        assert_eq!(resolve(stored, &[id, id]), Err(Denied));
        event.timing.uid = &max;
        assert_eq!(read(&[&max], candidate(&event, &[])).unwrap().uid, max);
    }

    #[test]
    fn reject_colliding_candidates_and_foreign_or_duplicate_detached_rows() {
        let zone = TimeZone::get("America/New_York").unwrap();
        let event = master(&zone);
        let stored = candidate(&event, &[]);
        let mut foreign = stored;
        foreign.scope.calendar.tenant_id += 1;
        let collisions: &[&[Candidate<'_>]] = &[
            &[],
            &[foreign],
            &[stored, stored],
            &[stored, foreign],
            &[foreign, stored],
        ];
        for &candidates in collisions {
            assert_eq!(
                authorize(Some(VIEWER), SCOPE, &[GRANT], LOOKUP, candidates, NOW),
                Err(Denied)
            );
        }
        for calendar in [
            CalendarScope {
                tenant_id: 12,
                ..CALENDAR
            },
            CalendarScope {
                owner_mailbox_id: 22,
                ..CALENDAR
            },
            CalendarScope {
                calendar_id: 32,
                ..CALENDAR
            },
        ] {
            let mut other = master(&zone);
            other.calendar = calendar;
            assert_eq!(resolve(candidate(&other, &[]), &[]), Err(Denied));
        }
        let id = Utc(ts("2026-03-09T13:00Z"));
        let wall = Zoned("2026-03-09T09:00".parse().unwrap(), &zone);
        let duplicate = [cancelled(id), cancelled(wall)];
        assert_eq!(resolve(candidate(&event, &duplicate), &[]), Err(Denied));
        let mut wrong_tenant = cancelled(id);
        wrong_tenant.calendar.tenant_id += 1;
        let mut wrong_uid = cancelled(id);
        wrong_uid.timing.uid = "other";
        let orphan = cancelled(Utc(ts("2026-03-30T13:00Z")));
        for row in [wrong_tenant, wrong_uid, orphan] {
            assert_eq!(resolve(candidate(&event, &[row]), &[]), Err(Denied));
        }
    }

    #[test]
    fn missing_ambiguous_and_revoked_grants_deny_even_on_retry() {
        let event = master(&UTC);
        let stored = candidate(&event, &[]);
        let read =
            |grants: &[Grant], now| authorize(Some(VIEWER), SCOPE, grants, LOOKUP, &[stored], now);
        assert_eq!(
            authorize(None, SCOPE, &[GRANT], LOOKUP, &[stored], NOW),
            Err(Denied)
        );
        assert_eq!(read(&[], NOW), Err(Denied));
        assert_eq!(read(&[GRANT, GRANT], NOW), Err(Denied));
        let revoked = Grant {
            revoked_at: Some(NOW),
            ..GRANT
        };
        let expired = Grant {
            expires_at: Some(NOW),
            ..GRANT
        };
        for grant in [revoked, expired] {
            assert!(read(&[grant], NOW - 1).is_ok());
            assert_eq!(read(&[grant], NOW), Err(Denied));
            assert_eq!(read(&[grant], NOW + 1), Err(Denied));
            assert_eq!(read(&[GRANT, grant], NOW), Err(Denied));
            assert_eq!(read(&[grant, GRANT], NOW), Err(Denied));
        }
        for bad in [-1, 253_402_300_800, i64::MAX] {
            assert_eq!(read(&[GRANT], bad), Err(Denied));
            let invalid_revocation = Grant {
                revoked_at: Some(bad),
                ..GRANT
            };
            let invalid_expiry = Grant {
                expires_at: Some(bad),
                ..GRANT
            };
            assert_eq!(read(&[invalid_revocation], NOW), Err(Denied));
            assert_eq!(read(&[invalid_expiry], NOW), Err(Denied));
        }
        assert!(read(&[GRANT], 0).is_ok());
        assert!(read(&[GRANT], 253_402_300_799).is_ok());
    }

    #[test]
    fn calendar_roles_and_private_item_permission_are_independent() {
        let event = master(&UTC);
        let public = candidate(&event, &[]);
        let private = Candidate {
            contains_private_items: true,
            ..public
        };
        let read = |role, can_view_private_items, stored| {
            let grant = Grant {
                role,
                can_view_private_items,
                ..GRANT
            };
            authorize(Some(VIEWER), SCOPE, &[grant], LOOKUP, &[stored], NOW)
        };
        for role in [DelegateRole::None, DelegateRole::Unknown] {
            assert_eq!(read(role, true, public), Err(Denied));
            assert_eq!(read(role, true, private), Err(Denied));
        }
        for role in [
            DelegateRole::Reviewer,
            DelegateRole::Author,
            DelegateRole::Editor,
        ] {
            assert!(read(role, false, public).is_ok());
            assert_eq!(read(role, false, private), Err(Denied));
            assert!(read(role, true, private).is_ok());
        }
    }

    #[test]
    fn viewer_must_be_the_granted_member_in_the_granted_mailbox() {
        let event = master(&UTC);
        let stored = candidate(&event, &[]);
        let read = |viewer, delegate| {
            let grant = Grant { delegate, ..GRANT };
            authorize(Some(viewer), SCOPE, &[grant], LOOKUP, &[stored], NOW)
        };
        let viewer = |tenant_id, actor_id, mailbox_id| Viewer {
            actor: Actor {
                tenant_id,
                actor_id,
            },
            mailbox_id,
        };
        for other in [viewer(12, 61, 71), viewer(11, 62, 71), viewer(11, 61, 72)] {
            assert_eq!(read(other, VIEWER), Err(Denied));
            assert_eq!(read(VIEWER, other), Err(Denied));
        }
        for invalid in [
            viewer(12, 61, 71),
            viewer(11, SCOPE.owner_id, 71),
            viewer(11, 61, CALENDAR.owner_mailbox_id),
            viewer(11, 0, 71),
            viewer(11, -1, 71),
            viewer(11, 61, 0),
            viewer(11, 61, -1),
        ] {
            assert_eq!(read(invalid, invalid), Err(Denied));
        }
    }

    fn scopes(value: i64) -> [Scope; 5] {
        [
            Scope {
                calendar: CalendarScope {
                    tenant_id: value,
                    ..CALENDAR
                },
                ..SCOPE
            },
            Scope {
                calendar: CalendarScope {
                    owner_mailbox_id: value,
                    ..CALENDAR
                },
                ..SCOPE
            },
            Scope {
                calendar: CalendarScope {
                    calendar_id: value,
                    ..CALENDAR
                },
                ..SCOPE
            },
            Scope {
                owner_id: value,
                ..SCOPE
            },
            Scope {
                generation: value,
                ..SCOPE
            },
        ]
    }

    #[test]
    fn target_grant_and_snapshot_must_share_every_scope_field() {
        let event = master(&UTC);
        let stored = candidate(&event, &[]);
        for scope in scopes(50) {
            let other_grant = Grant { scope, ..GRANT };
            let other_row = Candidate { scope, ..stored };
            for (target, grant, row) in [
                (scope, GRANT, stored),
                (SCOPE, other_grant, stored),
                (SCOPE, GRANT, other_row),
                (SCOPE, other_grant, other_row),
            ] {
                assert_eq!(
                    authorize(Some(VIEWER), target, &[grant], LOOKUP, &[row], NOW),
                    Err(Denied)
                );
            }
        }
    }

    #[test]
    fn regrant_changes_the_key_and_cannot_reuse_the_old_snapshot() -> Result<(), Denied> {
        let event = master(&UTC);
        let stored = candidate(&event, &[]);
        let old = resolve(stored, &[])?;
        let scope = Scope {
            generation: i64::MAX,
            ..SCOPE
        };
        let live = Grant { scope, ..GRANT };
        let refreshed = Candidate { scope, ..stored };
        let read = |grant, row| authorize(Some(VIEWER), scope, &[grant], LOOKUP, &[row], NOW);
        assert_eq!(read(GRANT, refreshed), Err(Denied));
        assert_eq!(read(live, stored), Err(Denied));
        assert_ne!(read(live, refreshed)?, old);
        Ok(())
    }

    #[test]
    fn matching_nonpositive_ids_and_generations_are_still_invalid() {
        for scope in [0, -1, i64::MIN].into_iter().flat_map(scopes) {
            let mut event = master(&UTC);
            event.calendar = scope.calendar;
            let mut viewer = VIEWER;
            viewer.actor.tenant_id = scope.calendar.tenant_id;
            let grant = Grant {
                scope,
                delegate: viewer,
                ..GRANT
            };
            let stored = Candidate {
                scope,
                ..candidate(&event, &[])
            };
            assert_eq!(
                authorize(Some(viewer), scope, &[grant], LOOKUP, &[stored], NOW),
                Err(Denied)
            );
        }
    }
}
