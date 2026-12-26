//! Read-only preflight for one edit to an active recurring event. Resolve the
//! principal, effective ACL and affected components from trusted state on every
//! attempt. Recheck them atomically with the write. Times are UTC Unix seconds.
#![forbid(unsafe_code)]

use crate::delegate_acl::DelegateRole;
use crate::delegate_booking_audit::{Actor, Calendar};
use crate::org_freebusy::TimeWindow;

// Unix epoch through the last second of year 9999.
const UTC_SECONDS: std::ops::RangeInclusive<i64> = 0..=253_402_300_799;

#[derive(Clone, Copy)]
pub enum Principal {
    Member(Actor),
    Guest,
}

/// Effective write permissions for this member on exactly one calendar.
/// Private viewing and send-on-behalf rights confer neither edit permission.
#[derive(Clone, Copy)]
pub struct EditGrant {
    pub calendar: Calendar,
    pub actor_id: i64,
    pub role: DelegateRole,
    pub edit_private_items: bool,
    pub edit_series: bool,
    /// First unusable second.
    pub revoked_at: Option<i64>,
}

#[derive(Clone, Copy, Eq, PartialEq)]
pub struct SeriesKey {
    pub calendar: Calendar,
    pub series_id: i64,
}

/// Resolve against the stored master before applying any proposed changes.
/// Include privacy of both the stored and proposed versions in all privacy flags.
#[derive(Clone, Copy)]
pub struct Series {
    pub key: SeriesKey,
    pub organizer_id: i64,
    pub created_by: i64,
    pub is_private: bool,
    pub affected: Affected,
}

#[derive(Clone, Copy)]
pub enum Affected {
    /// Missing occurrence, incomplete exception coverage or unknown privacy.
    Unknown,
    Instance {
        /// Original start verified to belong to this series, even after a move.
        recurrence_id: i64,
        is_private: bool,
    },
    WholeSeries {
        has_private_exceptions: bool,
    },
}

/// Derive from the complete mutation. An override changes one detached
/// occurrence only. Reject mixed or unsupported patches before calling.
#[derive(Clone, Copy)]
pub enum Edit {
    Override {
        recurrence_id: i64,
        replacement: TimeWindow,
    },
    ChangeRrule,
    DeleteSeries,
}

/// Internal reasons only. Never disclose whether a hidden item is private.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    InvalidScope,
    Unauthorized,
    InvalidTarget,
    InvalidOverride,
}

/// Authorize only the supplied target and operation. Pass `None` for a missing
/// or ambiguous grant. Even the stored organizer needs current write access.
pub fn authorize(
    principal: Principal,
    grant: Option<EditGrant>,
    series: Series,
    target: SeriesKey,
    edit: Edit,
    now: i64,
) -> Result<(), Denial> {
    let Principal::Member(actor) = principal else {
        return Err(Denial::Unauthorized);
    };
    let calendar = series.key.calendar;
    if actor.tenant_id <= 0
        || actor.actor_id <= 0
        || actor.tenant_id != calendar.tenant_id
        || calendar.owner_id <= 0
        || calendar.calendar_id <= 0
        || series.key.series_id <= 0
        || series.key != target
    {
        return Err(Denial::InvalidScope);
    }
    let grant = grant.ok_or(Denial::Unauthorized)?;
    if grant.calendar != calendar
        || grant.actor_id != actor.actor_id
        || !UTC_SECONDS.contains(&now)
        || grant
            .revoked_at
            .is_some_and(|cutoff| !UTC_SECONDS.contains(&cutoff) || now >= cutoff)
    {
        return Err(Denial::Unauthorized);
    }
    let writable = match grant.role {
        DelegateRole::Editor => true,
        DelegateRole::Author => series.created_by == actor.actor_id,
        DelegateRole::None | DelegateRole::Unknown | DelegateRole::Reviewer => false,
    };
    if !writable || (series.is_private && !grant.edit_private_items) {
        return Err(Denial::Unauthorized);
    }
    if series.organizer_id <= 0 || series.created_by <= 0 {
        return Err(Denial::InvalidTarget);
    }

    match (edit, series.affected) {
        (
            Edit::Override {
                recurrence_id,
                replacement,
            },
            Affected::Instance {
                recurrence_id: original,
                is_private,
            },
        ) => {
            if is_private && !grant.edit_private_items {
                return Err(Denial::Unauthorized);
            }
            if recurrence_id != original
                || !UTC_SECONDS.contains(&recurrence_id)
                || !UTC_SECONDS.contains(&replacement.start)
                || !UTC_SECONDS.contains(&replacement.end)
                || replacement.start >= replacement.end
            {
                return Err(Denial::InvalidOverride);
            }
        }
        (
            Edit::ChangeRrule | Edit::DeleteSeries,
            Affected::WholeSeries {
                has_private_exceptions,
            },
        ) => {
            let series_editor = grant.role == DelegateRole::Editor && grant.edit_series;
            if (has_private_exceptions && !grant.edit_private_items)
                || (actor.actor_id != series.organizer_id && !series_editor)
            {
                return Err(Denial::Unauthorized);
            }
        }
        _ => return Err(Denial::InvalidTarget),
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    const ACTOR: Actor = Actor {
        tenant_id: 1,
        actor_id: 2,
    };
    const MEMBER: Principal = Principal::Member(ACTOR);
    const CALENDAR: Calendar = Calendar {
        tenant_id: 1,
        owner_id: 3,
        calendar_id: 4,
    };
    const KEY: SeriesKey = SeriesKey {
        calendar: CALENDAR,
        series_id: 5,
    };
    const EDITOR: EditGrant = EditGrant {
        calendar: CALENDAR,
        actor_id: ACTOR.actor_id,
        role: DelegateRole::Editor,
        edit_private_items: false,
        edit_series: false,
        revoked_at: None,
    };
    const SERIES_EDITOR: EditGrant = EditGrant {
        edit_series: true,
        ..EDITOR
    };
    const MASTER: Series = Series {
        key: KEY,
        organizer_id: CALENDAR.owner_id,
        created_by: CALENDAR.owner_id,
        is_private: false,
        affected: Affected::WholeSeries {
            has_private_exceptions: false,
        },
    };
    const INSTANCE: Series = Series {
        affected: Affected::Instance {
            recurrence_id: 100,
            is_private: false,
        },
        ..MASTER
    };
    const MOVE: Edit = Edit::Override {
        recurrence_id: 100,
        replacement: TimeWindow { start: 0, end: 1 },
    };
    const FULL: [Edit; 2] = [Edit::ChangeRrule, Edit::DeleteSeries];
    const CASES: [(Series, Edit); 3] = [
        (INSTANCE, MOVE),
        (MASTER, Edit::ChangeRrule),
        (MASTER, Edit::DeleteSeries),
    ];

    fn check(grant: EditGrant, series: Series, edit: Edit) -> Result<(), Denial> {
        authorize(MEMBER, Some(grant), series, KEY, edit, 10)
    }

    // APP_CAL_DELEGATED_SERIES_EDIT: ordinary writing applies to one occurrence.
    // Creation, calendar ownership and the series flag alone confer no organizer rights.
    #[test]
    fn only_writable_organizer_or_explicit_series_editor_can_mutate_master() {
        assert_eq!(check(EDITOR, INSTANCE, MOVE), Ok(()));
        let author = EditGrant {
            role: DelegateRole::Author,
            ..SERIES_EDITOR
        };
        assert_eq!(check(author, INSTANCE, MOVE), Err(Denial::Unauthorized));
        let own = Series {
            created_by: ACTOR.actor_id,
            ..INSTANCE
        };
        assert_eq!(check(author, own, MOVE), Ok(()));

        for edit in FULL {
            assert_eq!(check(EDITOR, MASTER, edit), Err(Denial::Unauthorized));
            assert_eq!(check(SERIES_EDITOR, MASTER, edit), Ok(()));
            let created = Series {
                created_by: ACTOR.actor_id,
                ..MASTER
            };
            assert_eq!(check(author, created, edit), Err(Denial::Unauthorized));
            let organized = Series {
                organizer_id: ACTOR.actor_id,
                ..MASTER
            };
            assert_eq!(check(EDITOR, organized, edit), Ok(()));
            assert_eq!(check(author, organized, edit), Err(Denial::Unauthorized));
            let owner = Actor {
                actor_id: CALENDAR.owner_id,
                ..ACTOR
            };
            let grant = EditGrant {
                actor_id: owner.actor_id,
                ..EDITOR
            };
            assert_eq!(
                authorize(
                    Principal::Member(owner),
                    Some(grant),
                    organized,
                    KEY,
                    edit,
                    10
                ),
                Err(Denial::Unauthorized)
            );
        }
    }

    #[test]
    fn guests_missing_and_read_only_grants_cannot_use_organizer_or_private_rights() {
        let grant = EditGrant {
            edit_private_items: true,
            ..SERIES_EDITOR
        };
        for (series, edit) in CASES {
            let organized = Series {
                organizer_id: ACTOR.actor_id,
                is_private: true,
                ..series
            };
            assert_eq!(check(grant, organized, edit), Ok(()));
            for (principal, acl) in [(Principal::Guest, Some(grant)), (MEMBER, None)] {
                assert_eq!(
                    authorize(principal, acl, organized, KEY, edit, 10),
                    Err(Denial::Unauthorized)
                );
            }
            for role in [
                DelegateRole::Reviewer,
                DelegateRole::None,
                DelegateRole::Unknown,
            ] {
                assert_eq!(
                    check(EditGrant { role, ..grant }, organized, edit),
                    Err(Denial::Unauthorized)
                );
            }
        }
    }

    #[test]
    fn master_and_affected_exception_privacy_each_require_explicit_edit_access() {
        let private_editor = EditGrant {
            edit_private_items: true,
            ..SERIES_EDITOR
        };
        for (series, edit) in CASES {
            let private_master = Series {
                is_private: true,
                organizer_id: ACTOR.actor_id,
                ..series
            };
            let private_exception = Series {
                affected: match edit {
                    Edit::Override { .. } => Affected::Instance {
                        recurrence_id: 100,
                        is_private: true,
                    },
                    _ => Affected::WholeSeries {
                        has_private_exceptions: true,
                    },
                },
                ..series
            };
            for target in [private_master, private_exception] {
                assert_eq!(
                    check(SERIES_EDITOR, target, edit),
                    Err(Denial::Unauthorized)
                );
                assert_eq!(check(private_editor, target, edit), Ok(()));
            }
        }
    }

    #[test]
    fn binds_actor_grant_stored_calendar_and_requested_series_independently() {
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
            let grant = EditGrant {
                calendar,
                ..SERIES_EDITOR
            };
            let key = SeriesKey { calendar, ..KEY };
            for (series, edit) in CASES {
                assert_eq!(check(grant, series, edit), Err(Denial::Unauthorized));
                assert_eq!(
                    authorize(MEMBER, Some(SERIES_EDITOR), series, key, edit, 10),
                    Err(Denial::InvalidScope)
                );
                assert_eq!(
                    check(grant, Series { key, ..series }, edit),
                    Err(Denial::InvalidScope)
                );
            }
        }
        let other_series = SeriesKey {
            series_id: 6,
            ..KEY
        };
        assert_eq!(
            authorize(MEMBER, Some(EDITOR), INSTANCE, other_series, MOVE, 10),
            Err(Denial::InvalidScope)
        );
        let other = Actor {
            tenant_id: 9,
            ..ACTOR
        };
        assert_eq!(
            authorize(
                Principal::Member(other),
                Some(EDITOR),
                INSTANCE,
                KEY,
                MOVE,
                10
            ),
            Err(Denial::InvalidScope)
        );
        let stolen = EditGrant {
            actor_id: 9,
            ..EDITOR
        };
        assert_eq!(check(stolen, INSTANCE, MOVE), Err(Denial::Unauthorized));
    }

    #[test]
    fn matching_invalid_ids_never_grant_access() {
        let attempt = |actor: Actor, calendar, series_id| {
            let grant = EditGrant {
                calendar,
                actor_id: actor.actor_id,
                ..SERIES_EDITOR
            };
            let key = SeriesKey {
                calendar,
                series_id,
            };
            let series = Series { key, ..MASTER };
            authorize(
                Principal::Member(actor),
                Some(grant),
                series,
                key,
                Edit::DeleteSeries,
                10,
            )
        };
        for id in [0, -1] {
            let actor = Actor {
                tenant_id: id,
                ..ACTOR
            };
            let calendar = Calendar {
                tenant_id: id,
                ..CALENDAR
            };
            let invalid = Err(Denial::InvalidScope);
            assert_eq!(attempt(actor, calendar, 5), invalid);
            let actor = Actor {
                actor_id: id,
                ..ACTOR
            };
            assert_eq!(attempt(actor, CALENDAR, 5), invalid);
            let owner = Calendar {
                owner_id: id,
                ..CALENDAR
            };
            assert_eq!(attempt(ACTOR, owner, 5), invalid);
            let calendar = Calendar {
                calendar_id: id,
                ..CALENDAR
            };
            assert_eq!(attempt(ACTOR, calendar, 5), invalid);
            assert_eq!(attempt(ACTOR, CALENDAR, id), invalid);
            for series in [
                Series {
                    organizer_id: id,
                    ..MASTER
                },
                Series {
                    created_by: id,
                    ..MASTER
                },
            ] {
                assert_eq!(
                    check(SERIES_EDITOR, series, Edit::DeleteSeries),
                    Err(Denial::InvalidTarget)
                );
            }
        }
    }

    #[test]
    fn rechecks_revocation_on_retry_and_rejects_invalid_clocks() {
        let attempt = |now, cutoff| {
            let grant = EditGrant {
                revoked_at: Some(cutoff),
                ..EDITOR
            };
            authorize(MEMBER, Some(grant), INSTANCE, KEY, MOVE, now)
        };
        assert_eq!(attempt(0, 10), Ok(()));
        assert_eq!(attempt(9, 10), Ok(()));
        for now in [-1, 10, 11] {
            assert_eq!(attempt(now, 10), Err(Denial::Unauthorized));
        }
        assert_eq!(attempt(9, i64::MAX), Err(Denial::Unauthorized));
    }

    #[test]
    fn unknown_or_wrong_component_cannot_downgrade_a_series_operation() {
        for (series, edit) in CASES {
            let unresolved = Series {
                affected: Affected::Unknown,
                ..series
            };
            assert_eq!(
                check(SERIES_EDITOR, unresolved, edit),
                Err(Denial::InvalidTarget)
            );
        }
        assert_eq!(
            check(SERIES_EDITOR, MASTER, MOVE),
            Err(Denial::InvalidTarget)
        );
        for edit in FULL {
            assert_eq!(
                check(SERIES_EDITOR, INSTANCE, edit),
                Err(Denial::InvalidTarget)
            );
        }
    }

    // RFC 5545 RECURRENCE-ID stays at the original start after rescheduling.
    #[test]
    fn override_requires_the_original_occurrence_and_a_positive_utc_interval() {
        const LAST: i64 = 253_402_300_799;
        let attempt = |original, recurrence_id, start, end| {
            let series = Series {
                affected: Affected::Instance {
                    recurrence_id: original,
                    is_private: false,
                },
                ..INSTANCE
            };
            let edit = Edit::Override {
                recurrence_id,
                replacement: TimeWindow { start, end },
            };
            check(SERIES_EDITOR, series, edit)
        };
        assert_eq!(attempt(0, 0, 0, LAST), Ok(()));
        assert_eq!(attempt(LAST, LAST, 0, 1), Ok(()));
        for (original, id, start, end) in [
            (100, 101, 0, 1),
            (-1, -1, 0, 1),
            (i64::MAX, i64::MAX, 0, 1),
            (0, 0, -1, 1),
            (0, 0, i64::MIN, -1),
            (0, 0, 1, 1),
            (0, 0, 2, 1),
            (0, 0, 0, LAST + 1),
        ] {
            assert_eq!(
                attempt(original, id, start, end),
                Err(Denial::InvalidOverride)
            );
        }
    }

    #[test]
    fn denial_diagnostics_are_fixed_and_carry_no_input() {
        for (reason, label) in [
            (Denial::InvalidScope, "InvalidScope"),
            (Denial::Unauthorized, "Unauthorized"),
            (Denial::InvalidTarget, "InvalidTarget"),
            (Denial::InvalidOverride, "InvalidOverride"),
        ] {
            assert_eq!(format!("{reason:?}"), label);
        }
    }
}
