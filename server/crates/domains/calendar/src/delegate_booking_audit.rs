//! Delegate preflight for one booking. Resolve the authenticated actor, live
//! grant and target from trusted state on every attempt, including retries.
//! The reducer must recheck them and commit the mutation and audit together.
//! An authorization here is neither a commit receipt nor a reusable grant.
#![forbid(unsafe_code)]

use crate::delegate_acl::{CalendarItem, Delegate, DelegateAcl, DelegateRole, ItemAccess};
use crate::freebusy_sharing_policy::MAX_DETAIL_BYTES;
use crate::resource_auto_accept::MAX_SUBJECT_BYTES;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Actor {
    pub tenant_id: i64,
    pub actor_id: i64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Calendar {
    pub tenant_id: i64,
    pub owner_id: i64,
    pub calendar_id: i64,
}

/// Missing SendOnBehalf and ViewPrivateItems permissions both default to false.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct Permissions {
    pub send_on_behalf: bool,
    pub view_private_items: bool,
}

/// Supply a single unambiguous grant for this actor and calendar. Use
/// `None` when the lookup fails or conflicting grants cannot be resolved.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Grant {
    pub calendar: Calendar,
    pub actor_id: i64,
    pub role: DelegateRole,
    pub permissions: Permissions,
    /// First unusable Unix second.
    pub revoked_at: Option<i64>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Action {
    Create,
    Modify,
    Cancel,
}

/// Resolve the master even for detached instances. A cancelled master always
/// wins. Only a confirmed absence, including absence of a tombstone, is Vacant.
#[derive(Clone, Copy, Debug)]
pub enum Series<'a> {
    Unknown,
    Vacant,
    Active {
        organizer_id: i64,
        /// Stored creator and privacy before any proposed edits.
        item: CalendarItem<'a>,
    },
    Cancelled,
}

#[derive(Clone, Copy, Debug)]
pub struct Booking<'a> {
    pub calendar: Calendar,
    /// Internal key reserved by the server for a create. Never an iCalendar UID.
    pub series_id: i64,
    pub series: Series<'a>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    InvalidScope,
    Unauthorized,
    CancelledSeries,
    InvalidState,
    OrganizerMismatch,
    PrivateItem,
    DetailLimit,
}

/// Internal audit of an attempt. No addresses, wire identifiers or event text.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct AuditEntry {
    pub actor: Actor,
    pub calendar: Calendar,
    pub series_id: i64,
    pub action: Action,
    pub at: i64,
    pub outcome: Result<(), Denial>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SendOnBehalf {
    pub organizer_id: i64,
    pub sent_by_id: i64,
}

/// A masked response holds no reference to the original item.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum View<'a> {
    Hidden,
    BusyOnly,
    Details(CalendarItem<'a>),
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[must_use]
pub struct Decision<'a> {
    audit: AuditEntry,
    pub view: View<'a>,
}

impl Decision<'_> {
    pub fn audit(&self) -> &AuditEntry {
        &self.audit
    }

    /// Use these verified identities for ORGANIZER and SENT-BY, replacing
    /// any supplied originators. The delegate sends as themselves.
    pub fn attribution(&self) -> Option<SendOnBehalf> {
        self.audit.outcome.ok().map(|()| SendOnBehalf {
            organizer_id: self.audit.calendar.owner_id,
            sent_by_id: self.audit.actor.actor_id,
        })
    }
}

/// Evaluate at the trusted Unix second `now`. Every refusal yields an audit
/// entry. Keep its reason internal, especially for inaccessible calendars.
pub fn evaluate<'a>(
    actor: Actor,
    grant: Option<Grant>,
    booking: Booking<'a>,
    action: Action,
    now: i64,
) -> Decision<'a> {
    let result = authorize(actor, grant, booking, action, now);
    Decision {
        audit: AuditEntry {
            actor,
            calendar: booking.calendar,
            series_id: booking.series_id,
            action,
            at: now,
            outcome: result.map(|_| ()),
        },
        view: match result {
            Ok(view) => view,
            Err(Denial::PrivateItem) => View::BusyOnly,
            Err(_) => View::Hidden,
        },
    }
}

fn authorize<'a>(
    actor: Actor,
    grant: Option<Grant>,
    booking: Booking<'a>,
    action: Action,
    now: i64,
) -> Result<View<'a>, Denial> {
    use Denial::*;

    let calendar = booking.calendar;
    if actor.tenant_id <= 0
        || actor.tenant_id != calendar.tenant_id
        || actor.actor_id <= 0
        || calendar.owner_id <= 0
        || actor.actor_id == calendar.owner_id
        || calendar.calendar_id <= 0
        || booking.series_id <= 0
    {
        return Err(InvalidScope);
    }
    let grant = grant.ok_or(Unauthorized)?;
    if grant.calendar != calendar
        || grant.actor_id != actor.actor_id
        || !grant.permissions.send_on_behalf
    {
        return Err(Unauthorized);
    }
    let delegate = Delegate {
        actor_id: grant.actor_id,
        role: grant.role,
        can_view_private_items: grant.permissions.view_private_items,
        receive_copies_of_meeting_messages: false,
        revoked_at: grant.revoked_at,
    };
    let acl = DelegateAcl::new(calendar.owner_id, [delegate]).map_err(|_| InvalidScope)?;
    // Only live Authors and Editors can attempt writes. Check before exposing
    // anything about the series, including its existence or cancellation.
    if !acl.can_create(actor.actor_id, now) {
        return Err(Unauthorized);
    }
    match (action, booking.series) {
        (_, Series::Cancelled) => Err(CancelledSeries),
        (Action::Create, Series::Vacant) => Ok(View::Hidden),
        (Action::Modify | Action::Cancel, Series::Active { organizer_id, item }) => {
            if organizer_id != calendar.owner_id {
                return Err(OrganizerMismatch);
            }
            if item.created_by <= 0 {
                return Err(InvalidState);
            }
            match acl.evaluate(actor.actor_id, item, now) {
                ItemAccess::Denied | ItemAccess::ReadOnly(_) => Err(Unauthorized),
                ItemAccess::BusyOnly => Err(PrivateItem),
                ItemAccess::ReadWrite(visible) => details(visible),
            }
        }
        _ => Err(InvalidState),
    }
}

// Only inspect visible fields so hidden lengths cannot change the response.
fn details(item: CalendarItem<'_>) -> Result<View<'_>, Denial> {
    if item.subject.len() > MAX_SUBJECT_BYTES {
        return Err(Denial::DetailLimit);
    }
    MAX_DETAIL_BYTES
        .checked_sub(item.subject.len())
        .and_then(|left| left.checked_sub(item.location.len()))
        .and_then(|left| left.checked_sub(item.body.len()))
        .ok_or(Denial::DetailLimit)?;
    Ok(View::Details(item))
}

#[cfg(test)]
mod tests {
    use super::*;
    use Action::*;

    const ACTOR: Actor = Actor {
        tenant_id: 1,
        actor_id: 2,
    };
    const CALENDAR: Calendar = Calendar {
        tenant_id: 1,
        owner_id: 3,
        calendar_id: 4,
    };
    const GRANT: Grant = Grant {
        calendar: CALENDAR,
        actor_id: ACTOR.actor_id,
        role: DelegateRole::Editor,
        permissions: Permissions {
            send_on_behalf: true,
            view_private_items: false,
        },
        revoked_at: None,
    };
    const ITEM: CalendarItem<'static> = CalendarItem {
        created_by: CALENDAR.owner_id,
        is_private: false,
        subject: "Confidential appointment",
        body: "invitee@example.invalid",
        location: "Suite 123",
    };
    const VACANT: Booking<'static> = Booking {
        calendar: CALENDAR,
        series_id: 5,
        series: Series::Vacant,
    };

    fn active(item: CalendarItem<'_>) -> Booking<'_> {
        Booking {
            series: Series::Active {
                organizer_id: CALENDAR.owner_id,
                item,
            },
            ..VACANT
        }
    }

    fn denied(decision: Decision<'_>, reason: Denial) {
        assert_eq!(decision.audit().outcome, Err(reason));
        assert_eq!(decision.attribution(), None);
        assert_eq!(
            decision.view,
            if reason == Denial::PrivateItem {
                View::BusyOnly
            } else {
                View::Hidden
            }
        );
    }

    #[test]
    fn all_actions_preserve_the_owner_and_audit_the_actual_sender() {
        for (action, target) in [
            (Create, VACANT),
            (Modify, active(ITEM)),
            (Cancel, active(ITEM)),
        ] {
            let decision = evaluate(ACTOR, Some(GRANT), target, action, 10);
            assert_eq!(
                decision.attribution(),
                Some(SendOnBehalf {
                    organizer_id: CALENDAR.owner_id,
                    sent_by_id: ACTOR.actor_id,
                })
            );
            assert_eq!(
                *decision.audit(),
                AuditEntry {
                    actor: ACTOR,
                    calendar: CALENDAR,
                    series_id: 5,
                    action,
                    at: 10,
                    outcome: Ok(()),
                }
            );
        }
    }

    #[test]
    fn grant_must_match_actor_tenant_owner_and_calendar() {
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
            denied(
                evaluate(ACTOR, Some(grant), VACANT, Create, 10),
                Denial::Unauthorized,
            );
        }
        let foreign = Actor {
            tenant_id: 9,
            ..ACTOR
        };
        denied(
            evaluate(foreign, Some(GRANT), VACANT, Create, 10),
            Denial::InvalidScope,
        );
        let other = Actor {
            actor_id: 9,
            ..ACTOR
        };
        let attempt = evaluate(other, Some(GRANT), active(ITEM), Cancel, 10);
        denied(attempt, Denial::Unauthorized);
        assert_eq!(attempt.audit().actor, other);
    }

    #[test]
    fn invalid_and_self_delegated_identities_fail_before_grant_checks() {
        for (actor_id, owner_id) in [
            (0, CALENDAR.owner_id),
            (-1, CALENDAR.owner_id),
            (ACTOR.actor_id, 0),
            (ACTOR.actor_id, -1),
            (CALENDAR.owner_id, CALENDAR.owner_id),
        ] {
            let actor = Actor { actor_id, ..ACTOR };
            let calendar = Calendar {
                owner_id,
                ..CALENDAR
            };
            let booking = Booking { calendar, ..VACANT };
            let matching = Grant {
                actor_id,
                calendar,
                ..GRANT
            };
            for grant in [None, Some(GRANT), Some(matching)] {
                denied(
                    evaluate(actor, grant, booking, Create, 10),
                    Denial::InvalidScope,
                );
            }
        }
        let invalid = Booking {
            series_id: 0,
            ..VACANT
        };
        denied(
            evaluate(ACTOR, Some(GRANT), invalid, Create, 10),
            Denial::InvalidScope,
        );
    }

    #[test]
    fn requires_both_send_on_behalf_and_a_live_write_grant() {
        let mut grant = GRANT;
        grant.permissions = Permissions::default();
        assert!(!grant.permissions.view_private_items);
        for action in [Create, Modify, Cancel] {
            let target = if action == Create {
                VACANT
            } else {
                active(ITEM)
            };
            for missing in [None, Some(grant)] {
                denied(
                    evaluate(ACTOR, missing, target, action, 10),
                    Denial::Unauthorized,
                );
            }
            for role in [
                DelegateRole::None,
                DelegateRole::Reviewer,
                DelegateRole::Unknown,
            ] {
                let read = Grant { role, ..GRANT };
                denied(
                    evaluate(ACTOR, Some(read), target, action, 10),
                    Denial::Unauthorized,
                );
            }
            let expiring = Grant {
                revoked_at: Some(10),
                ..GRANT
            };
            assert!(evaluate(ACTOR, Some(expiring), target, action, 9)
                .attribution()
                .is_some());
            denied(
                evaluate(ACTOR, Some(expiring), target, action, 10),
                Denial::Unauthorized,
            );
        }
    }

    #[test]
    fn authors_can_only_change_their_own_bookings_and_cannot_replace_the_organizer() {
        let author = Grant {
            role: DelegateRole::Author,
            ..GRANT
        };
        let own = active(CalendarItem {
            created_by: ACTOR.actor_id,
            ..ITEM
        });
        assert!(evaluate(ACTOR, Some(author), VACANT, Create, 10)
            .attribution()
            .is_some());
        for action in [Modify, Cancel] {
            assert!(evaluate(ACTOR, Some(author), own, action, 10)
                .attribution()
                .is_some());
            denied(
                evaluate(ACTOR, Some(author), active(ITEM), action, 10),
                Denial::Unauthorized,
            );
            let forged = Booking {
                series: Series::Active {
                    organizer_id: ACTOR.actor_id,
                    item: ITEM,
                },
                ..VACANT
            };
            denied(
                evaluate(ACTOR, Some(GRANT), forged, action, 10),
                Denial::OrganizerMismatch,
            );
        }
    }

    #[test]
    fn no_revival_or_repeated_cancellation_and_no_guessing_on_missing_state() {
        for action in [Create, Modify, Cancel] {
            let check =
                |series| evaluate(ACTOR, Some(GRANT), Booking { series, ..VACANT }, action, 10);
            denied(check(Series::Cancelled), Denial::CancelledSeries);
            denied(check(Series::Unknown), Denial::InvalidState);
            let wrong = if action == Create {
                active(ITEM)
            } else {
                VACANT
            };
            denied(check(wrong.series), Denial::InvalidState);
        }
    }

    #[test]
    fn private_writes_require_opt_in_and_never_log_details() {
        let private = CalendarItem {
            is_private: true,
            ..ITEM
        };
        let mut allowed = GRANT;
        allowed.permissions.view_private_items = true;
        for action in [Modify, Cancel] {
            let masked = evaluate(ACTOR, Some(GRANT), active(private), action, 10);
            denied(masked, Denial::PrivateItem);
            let visible = evaluate(ACTOR, Some(allowed), active(private), action, 10);
            assert_eq!(visible.view, View::Details(private));
            assert!(visible.attribution().is_some());
            let public = evaluate(ACTOR, Some(GRANT), active(ITEM), action, 10);
            assert_eq!(public.view, View::Details(ITEM));
            assert_eq!(visible.audit(), public.audit());
            let log = format!("{masked:?} {visible:#?} {public:?}");
            for field in [ITEM.subject, ITEM.body, ITEM.location] {
                assert!(!log.contains(field));
            }
        }
    }

    #[test]
    fn detail_caps_apply_only_after_masking() {
        let body = "b".repeat(MAX_DETAIL_BYTES);
        let subject = "s".repeat(MAX_SUBJECT_BYTES);
        let item = CalendarItem {
            subject: &subject,
            body: &body,
            ..ITEM
        };
        let check = |item| evaluate(ACTOR, Some(GRANT), active(item), Modify, 10);
        denied(check(item), Denial::DetailLimit);
        denied(
            check(CalendarItem {
                is_private: true,
                ..item
            }),
            Denial::PrivateItem,
        );
        let exact = CalendarItem {
            subject: "",
            location: "",
            ..item
        };
        assert_eq!(check(exact).view, View::Details(exact));
        let oversized = "s".repeat(MAX_SUBJECT_BYTES + 1);
        denied(
            check(CalendarItem {
                subject: &oversized,
                ..ITEM
            }),
            Denial::DetailLimit,
        );
    }
}
