//! Window and disclosure checks for one proposed delegate booking. Resolve the
//! actor, grant, calendar policy and item privacy from trusted state on every
//! attempt. Times are UTC Unix seconds. The reducer must recheck authorization
//! at commit, including the action and existing item checks in
//! [delegate_booking_audit](crate::delegate_booking_audit).
#![forbid(unsafe_code)]

use crate::delegate_acl::DelegateRole;
use crate::delegate_booking_audit::{Actor, Calendar, Grant};
use crate::freebusy_sharing_policy::{MAX_ATTENDEES_PER_EVENT, MAX_DETAIL_BYTES};
use crate::org_freebusy::TimeWindow;
use crate::recurrence_dst::MAX_OCCURRENCES;
use crate::resource_auto_accept::MAX_SUBJECT_BYTES;
use std::fmt;

/// Same upper bound as Exchange CalendarProcessing in resource_auto_accept.
pub const MAX_HORIZON_DAYS: u16 = 1080;

#[derive(Clone, Copy, Debug)]
pub struct Policy {
    pub calendar: Calendar,
    /// Elapsed 24-hour days from the trusted decision time. Original and
    /// replacement intervals must fit in full. An end at the limit is valid.
    pub max_horizon_days: u16,
    /// Per complete series, including existing exceptions. Zero disables them.
    pub max_overrides: usize,
}

#[derive(Clone, Copy, Debug)]
pub enum Exception {
    Unchanged,
    Cancelled,
    /// Also use for a detail-only override with unchanged times.
    Replace(TimeWindow),
}

#[derive(Clone, Copy, Debug)]
pub struct Occurrence {
    pub original: TimeWindow,
    pub exception: Exception,
}

#[derive(Clone, Copy, Debug)]
pub enum Schedule<'a> {
    Single(TimeWindow),
    Recurring {
        /// Complete expansion in original start order, before exclusions.
        /// Bind each detached revision to its original occurrence upstream.
        occurrences: &'a [Occurrence],
        /// Independently resolved from the master. Open or unknown ends deny.
        last_original_start: Option<i64>,
    },
}

#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Details<'a> {
    pub title: &'a str,
    pub body: &'a str,
    pub attendees: &'a [&'a str],
}

impl fmt::Debug for Details<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Details").finish_non_exhaustive()
    }
}

pub struct Booking<'a> {
    pub calendar: Calendar,
    pub schedule: Schedule<'a>,
    /// Inherit privacy from the master even for a detached occurrence.
    pub is_private: bool,
    pub details: Details<'a>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum View<'a> {
    BusyOnly,
    Details(Details<'a>),
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    InvalidPolicy,
    InvalidScope,
    Unauthorized,
    TimeOverflow,
    InvalidSchedule,
    OutsideHorizon,
    OverrideLimit,
    DetailLimit,
    InvalidText,
}

/// Check the whole proposal or return no projection. Success alone grants
/// no right to edit an existing item. Missing or ambiguous grants use None.
pub fn evaluate<'a>(
    actor: Actor,
    grant: Option<Grant>,
    policy: Policy,
    booking: Booking<'a>,
    now: i64,
) -> Result<View<'a>, Error> {
    let calendar = policy.calendar;
    if actor.tenant_id <= 0
        || actor.tenant_id != calendar.tenant_id
        || actor.actor_id <= 0
        || actor.actor_id == calendar.owner_id
        || calendar.owner_id <= 0
        || calendar.calendar_id <= 0
        || booking.calendar != calendar
    {
        return Err(Error::InvalidScope);
    }
    if !(1..=MAX_HORIZON_DAYS).contains(&policy.max_horizon_days)
        || policy.max_overrides > MAX_OCCURRENCES
    {
        return Err(Error::InvalidPolicy);
    }
    let grant = grant.ok_or(Error::Unauthorized)?;
    if grant.calendar != calendar
        || grant.actor_id != actor.actor_id
        || grant.revoked_at.is_some_and(|cutoff| now >= cutoff)
        || !grant.permissions.send_on_behalf
        || !matches!(grant.role, DelegateRole::Author | DelegateRole::Editor)
    {
        return Err(Error::Unauthorized);
    }

    let end = i64::from(policy.max_horizon_days)
        .checked_mul(86_400)
        .and_then(|seconds| now.checked_add(seconds))
        .ok_or(Error::TimeOverflow)?;
    booking
        .schedule
        .validate(TimeWindow { start: now, end }, policy.max_overrides)?;

    // Hidden text, lengths and attendee counts must never affect the result.
    let private_read = grant.permissions.view_private_items;
    if booking.is_private && !private_read {
        return Ok(View::BusyOnly);
    }
    booking.details.validate()?;
    Ok(View::Details(booking.details))
}

impl Schedule<'_> {
    fn validate(self, horizon: TimeWindow, mut remaining: usize) -> Result<(), Error> {
        let check = |slot: TimeWindow| {
            if slot.start >= slot.end {
                return Err(Error::InvalidSchedule);
            }
            if slot.start < horizon.start || slot.end > horizon.end {
                return Err(Error::OutsideHorizon);
            }
            Ok(())
        };
        let (occurrences, last) = match self {
            Self::Single(slot) => return check(slot),
            Self::Recurring {
                occurrences,
                last_original_start,
            } => (
                occurrences,
                last_original_start.ok_or(Error::InvalidSchedule)?,
            ),
        };
        if occurrences.len() > MAX_OCCURRENCES
            || occurrences.last().map(|row| row.original.start) != Some(last)
        {
            return Err(Error::InvalidSchedule);
        }
        let mut previous = None;
        let mut has_booking = false;
        for row in occurrences {
            check(row.original)?;
            if previous.is_some_and(|start| row.original.start <= start) {
                return Err(Error::InvalidSchedule);
            }
            previous = Some(row.original.start);
            if !matches!(row.exception, Exception::Unchanged) {
                remaining = remaining.checked_sub(1).ok_or(Error::OverrideLimit)?;
            }
            match row.exception {
                Exception::Unchanged => {}
                Exception::Cancelled => continue,
                Exception::Replace(slot) => check(slot)?,
            }
            has_booking = true;
        }
        if !has_booking {
            return Err(Error::InvalidSchedule);
        }
        Ok(())
    }
}

impl Details<'_> {
    fn validate(self) -> Result<(), Error> {
        if self.title.len() > MAX_SUBJECT_BYTES || self.attendees.len() > MAX_ATTENDEES_PER_EVENT {
            return Err(Error::DetailLimit);
        }
        let mut remaining = MAX_DETAIL_BYTES;
        for text in [self.title, self.body]
            .into_iter()
            .chain(self.attendees.iter().copied())
        {
            remaining = remaining
                .checked_sub(text.len())
                .ok_or(Error::DetailLimit)?;
            if text.chars().any(|c| {
                c.is_control()
                    || matches!(
                        c,
                        '\u{061c}' | '\u{200e}' | '\u{200f}'
                            | '\u{2028}'..='\u{202e}' | '\u{2066}'..='\u{206f}'
                    )
            }) {
                return Err(Error::InvalidText);
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::delegate_booking_audit::Permissions;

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
    const POLICY: Policy = Policy {
        calendar: CALENDAR,
        max_horizon_days: 1,
        max_overrides: 1,
    };
    const NOW: i64 = 100;
    const END: i64 = NOW + 86_400;
    const SLOT: TimeWindow = TimeWindow {
        start: 200,
        end: 300,
    };
    const DETAILS: Details<'static> = Details {
        title: "Budget review",
        body: "Confidential agenda",
        attendees: &["participant@example.invalid"],
    };
    const BOOKING: Booking<'static> = Booking {
        calendar: CALENDAR,
        schedule: Schedule::Single(SLOT),
        is_private: false,
        details: DETAILS,
    };
    const PRIVATE: Booking<'static> = Booking {
        is_private: true,
        ..BOOKING
    };

    fn check(schedule: Schedule<'_>) -> Result<View<'_>, Error> {
        let proposal = Booking {
            schedule,
            ..BOOKING
        };
        evaluate(ACTOR, Some(GRANT), POLICY, proposal, NOW)
    }

    #[test]
    fn whole_interval_must_fit_even_at_the_last_second() {
        for (start, end) in [(NOW, NOW + 1), (END - 1, END), (NOW, END)] {
            assert_eq!(
                check(Schedule::Single(TimeWindow { start, end })),
                Ok(View::Details(DETAILS))
            );
        }
        for (start, end) in [(NOW - 1, NOW), (NOW, END + 1), (END, END + 1)] {
            assert_eq!(
                check(Schedule::Single(TimeWindow { start, end })),
                Err(Error::OutsideHorizon)
            );
        }
        for end in [NOW, NOW - 1] {
            assert_eq!(
                check(Schedule::Single(TimeWindow { start: NOW, end })),
                Err(Error::InvalidSchedule)
            );
        }
        assert_eq!(
            evaluate(ACTOR, Some(GRANT), POLICY, PRIVATE, i64::MAX),
            Err(Error::TimeOverflow)
        );
    }

    #[test]
    fn invalid_policy_cannot_return_busy_or_skip_caps_for_singles() {
        for policy in [
            Policy {
                max_horizon_days: 0,
                ..POLICY
            },
            Policy {
                max_horizon_days: MAX_HORIZON_DAYS + 1,
                ..POLICY
            },
            Policy {
                max_overrides: MAX_OCCURRENCES + 1,
                ..POLICY
            },
        ] {
            assert_eq!(
                evaluate(ACTOR, Some(GRANT), policy, PRIVATE, NOW),
                Err(Error::InvalidPolicy)
            );
        }
    }

    #[test]
    fn bind_actor_policy_grant_and_booking_before_disclosure() {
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
            let policy = Policy { calendar, ..POLICY };
            let booking = Booking {
                calendar,
                ..PRIVATE
            };
            assert_eq!(
                evaluate(ACTOR, Some(grant), POLICY, PRIVATE, NOW),
                Err(Error::Unauthorized)
            );
            assert_eq!(
                evaluate(ACTOR, Some(GRANT), policy, PRIVATE, NOW),
                Err(Error::InvalidScope)
            );
            assert_eq!(
                evaluate(ACTOR, Some(GRANT), POLICY, booking, NOW),
                Err(Error::InvalidScope)
            );
        }
        for actor in [
            Actor {
                tenant_id: 9,
                ..ACTOR
            },
            Actor {
                actor_id: 0,
                ..ACTOR
            },
            Actor {
                actor_id: CALENDAR.owner_id,
                ..ACTOR
            },
        ] {
            let grant = Grant {
                actor_id: actor.actor_id,
                ..GRANT
            };
            assert_eq!(
                evaluate(actor, Some(grant), POLICY, PRIVATE, NOW),
                Err(Error::InvalidScope)
            );
        }
    }

    #[test]
    fn private_read_alone_never_authorizes_booking() {
        let mut grant = GRANT;
        grant.permissions.view_private_items = true;
        for missing in [
            None,
            Some(Grant {
                actor_id: 9,
                ..grant
            }),
            Some(Grant {
                role: DelegateRole::None,
                ..grant
            }),
            Some(Grant {
                role: DelegateRole::Unknown,
                ..grant
            }),
            Some(Grant {
                role: DelegateRole::Reviewer,
                ..grant
            }),
            Some(Grant {
                permissions: Permissions {
                    send_on_behalf: false,
                    ..grant.permissions
                },
                ..grant
            }),
        ] {
            assert_eq!(
                evaluate(ACTOR, missing, POLICY, PRIVATE, NOW),
                Err(Error::Unauthorized)
            );
        }
    }

    #[test]
    fn recheck_revocation_and_private_read_on_each_attempt() {
        for role in [DelegateRole::Author, DelegateRole::Editor] {
            let mut grant = Grant {
                role,
                revoked_at: Some(NOW + 1),
                ..GRANT
            };
            for private_read in [true, false] {
                grant.permissions.view_private_items = private_read;
                let check_at = |now| evaluate(ACTOR, Some(grant), POLICY, PRIVATE, now);
                let expected = if private_read {
                    View::Details(DETAILS)
                } else {
                    View::BusyOnly
                };
                assert_eq!(check_at(NOW), Ok(expected));
                for now in [NOW + 1, NOW + 2] {
                    assert_eq!(check_at(now), Err(Error::Unauthorized));
                    assert_eq!(
                        evaluate(ACTOR, Some(grant), POLICY, BOOKING, now),
                        Err(Error::Unauthorized)
                    );
                }
                let log = format!("{:?} {expected:#?}", PRIVATE.details);
                for field in [DETAILS.title, DETAILS.body, "participant@example.invalid"] {
                    assert!(!log.contains(field));
                }
            }
        }
    }

    const FIRST: Occurrence = Occurrence {
        original: SLOT,
        exception: Exception::Unchanged,
    };
    const SECOND: Occurrence = Occurrence {
        original: TimeWindow {
            start: 400,
            end: 500,
        },
        exception: Exception::Cancelled,
    };

    fn series(rows: &[Occurrence]) -> Schedule<'_> {
        Schedule::Recurring {
            occurrences: rows,
            last_original_start: Some(SECOND.original.start),
        }
    }

    #[test]
    fn every_detached_instance_counts_including_cancellations_and_detail_only_changes() {
        assert_eq!(check(series(&[FIRST, SECOND])), Ok(View::Details(DETAILS)));
        let changed = Occurrence {
            exception: Exception::Replace(SLOT),
            ..FIRST
        };
        assert_eq!(check(series(&[changed, SECOND])), Err(Error::OverrideLimit));
        let policy = Policy {
            max_overrides: 0,
            ..POLICY
        };
        let rows = [FIRST, SECOND];
        let proposal = Booking {
            schedule: series(&rows),
            ..PRIVATE
        };
        assert_eq!(
            evaluate(ACTOR, Some(GRANT), policy, proposal, NOW),
            Err(Error::OverrideLimit)
        );
    }

    #[test]
    fn moving_an_occurrence_cannot_evade_either_boundary() {
        let outside = TimeWindow {
            start: END - 1,
            end: END + 1,
        };
        for (original, replacement) in [
            (SLOT, outside),
            (outside, SLOT),
            (
                SLOT,
                TimeWindow {
                    start: NOW - 1,
                    end: NOW,
                },
            ),
        ] {
            let row = Occurrence {
                original,
                exception: Exception::Replace(replacement),
            };
            let schedule = Schedule::Recurring {
                occurrences: &[row],
                last_original_start: Some(original.start),
            };
            assert_eq!(check(schedule), Err(Error::OutsideHorizon));
        }
    }

    #[test]
    fn incomplete_duplicate_or_empty_series_fail_closed() {
        for schedule in [
            series(&[]),
            series(&[FIRST]),
            series(&[SECOND]),
            series(&[FIRST, FIRST, SECOND]),
            Schedule::Recurring {
                occurrences: &[FIRST],
                last_original_start: None,
            },
        ] {
            assert_eq!(check(schedule), Err(Error::InvalidSchedule));
        }
    }

    #[test]
    fn expansion_cap_is_independent_of_the_override_budget() {
        let mut rows = Vec::new();
        let mut start = NOW;
        for _ in 0..=MAX_OCCURRENCES {
            let end = start + 1;
            rows.push(Occurrence {
                original: TimeWindow { start, end },
                exception: Exception::Unchanged,
            });
            start = end;
        }
        for expected in [Err(Error::InvalidSchedule), Ok(View::Details(DETAILS))] {
            let schedule = Schedule::Recurring {
                occurrences: &rows,
                last_original_start: rows.last().map(|row| row.original.start),
            };
            assert_eq!(check(schedule), expected);
            rows.pop();
        }
    }

    fn visible(details: Details<'_>) -> Result<View<'_>, Error> {
        evaluate(
            ACTOR,
            Some(GRANT),
            POLICY,
            Booking { details, ..BOOKING },
            NOW,
        )
    }

    #[test]
    fn reject_unsafe_visible_text_in_every_field() {
        for ch in [
            '\0', '\n', '\u{85}', '\u{61c}', '\u{200f}', '\u{2028}', '\u{2029}', '\u{202e}',
            '\u{2066}', '\u{2069}',
        ] {
            let text = format!("a{ch}b");
            for details in [
                Details {
                    title: &text,
                    ..DETAILS
                },
                Details {
                    body: &text,
                    ..DETAILS
                },
                Details {
                    attendees: &["ok", &text],
                    ..DETAILS
                },
            ] {
                assert_eq!(visible(details), Err(Error::InvalidText));
            }
        }
    }

    #[test]
    fn only_visible_details_consume_the_shared_byte_and_attendee_budgets() {
        let attendees = ["a"; MAX_ATTENDEES_PER_EVENT];
        let title = "t".repeat(MAX_SUBJECT_BYTES);
        let body = "b".repeat(MAX_DETAIL_BYTES - title.len() - attendees.len());
        let exact = Details {
            title: &title,
            body: &body,
            attendees: &attendees,
        };
        assert_eq!(visible(exact), Ok(View::Details(exact)));
        let over = format!("{body}b");
        let long_title = format!("{title}t");
        let many = ["a"; MAX_ATTENDEES_PER_EVENT + 1];
        for details in [
            Details {
                body: &over,
                ..exact
            },
            Details {
                title: &long_title,
                ..DETAILS
            },
            Details {
                attendees: &many,
                ..DETAILS
            },
        ] {
            assert_eq!(visible(details), Err(Error::DetailLimit));
            assert_eq!(
                evaluate(
                    ACTOR,
                    Some(GRANT),
                    POLICY,
                    Booking { details, ..PRIVATE },
                    NOW
                ),
                Ok(View::BusyOnly)
            );
        }
    }
}
