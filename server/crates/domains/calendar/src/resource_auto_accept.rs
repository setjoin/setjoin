//! Exchange CalendarProcessing decisions for a room or equipment mailbox.
//! Use a current, mailbox-scoped policy, a verified organizer and complete
//! free/busy evidence (including exceptions). Times are UTC Unix seconds.
//! This module does not reserve dates, modify ACLs or send responses.
#![forbid(unsafe_code)]

use crate::delegate_acl::{CalendarItem, Delegate, DelegateAcl, MeetingDelivery};
use crate::recurrence_dst::MAX_OCCURRENCES;
use crate::room_policy::{Occurrence, Organizer};
use setjoin_contracts::ids::ActorId;

pub const MAX_PRINCIPALS: usize = 1024;
pub const MAX_SUBJECT_BYTES: usize = 4096;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AutomateProcessing {
    None,
    AutoUpdate,
    AutoAccept,
}

/// Normalize each Exchange `All*` flag and its corresponding list into one
/// grant. All includes only verified internal organizers. Empty grants deny.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Permission<'a> {
    All,
    Users(&'a [ActorId]),
}

impl Permission<'_> {
    fn allows(self, actor: ActorId) -> Result<bool, Error> {
        match self {
            Self::All => Ok(true),
            Self::Users(ids) if ids.len() > MAX_PRINCIPALS => Err(Error::InvalidPolicy),
            Self::Users(ids) => Ok(ids.contains(&actor)),
        }
    }
}

/// For delegate-only booking, leave BookInPolicy empty and grant
/// RequestInPolicy to the permitted organizers. Delegates are approvers,
/// not implicit holders of booking rights.
#[derive(Clone, Copy, Debug)]
pub struct CalendarProcessing<'a> {
    pub resource_owner: ActorId,
    pub automate_processing: AutomateProcessing,
    pub booking_window_in_days: u16,
    pub maximum_duration_in_minutes: u32,
    pub allow_recurring_meetings: bool,
    /// Reject open or over-horizon series when true. Otherwise keep only
    /// starts through the horizon, provided the series starts in the window.
    pub enforce_scheduling_horizon: bool,
    /// Explicit double booking bypasses both conflict limits.
    pub allow_conflicts: bool,
    pub conflict_percentage_allowed: u8,
    pub maximum_conflict_instances: u32,
    /// BookInPolicy or AllBookInPolicy.
    pub book_in_policy: Permission<'a>,
    /// RequestInPolicy or AllRequestInPolicy.
    pub request_in_policy: Permission<'a>,
    /// RequestOutOfPolicy or AllRequestOutOfPolicy. Only duration and
    /// partial-series conflict limits are eligible for exceptions.
    pub request_out_of_policy: Permission<'a>,
    pub resource_delegates: &'a [Delegate],
    /// Also remove non-private subjects from the resource copy.
    pub delete_subject: bool,
}

#[derive(Clone, Copy, Debug)]
pub enum Schedule<'a> {
    Single(&'a Occurrence),
    Recurring {
        /// Complete, ordered expansion. For an open series supply all
        /// occurrences through the inclusive booking horizon.
        occurrences: &'a [Occurrence],
        /// Effective final start after COUNT/UNTIL and exceptions. None
        /// means genuinely open-ended, never an unknown or failed expansion.
        last_start: Option<i64>,
    },
}

pub struct Request<'a> {
    pub organizer: Organizer,
    pub schedule: Schedule<'a>,
    pub is_private: bool,
    pub subject: &'a str,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    InvalidPolicy,
    InvalidSubject,
    InvalidSchedule,
    TimeOverflow,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DeclineReason {
    Unauthorized,
    RecurringDisabled,
    MissingEndDate,
    OutsideBookingWindow,
    TooLong,
    Conflict,
    NoEligibleDelegate,
}

/// Only these occurrences may be reserved, even after delegate approval.
/// Never replay the original recurrence rule from a partial acceptance.
#[derive(Debug, Eq, PartialEq)]
pub struct CalendarCopy<'a> {
    pub subject: Option<&'a str>,
    pub occurrences: Vec<Occurrence>,
    pub truncated_at_horizon: bool,
}

/// All exceptions the delegate must approve for the proposed booking.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct Exceptions {
    pub too_long: bool,
    pub excess_conflicts: bool,
}

#[derive(Debug, Eq, PartialEq)]
pub enum Decision<'a> {
    NoAction,
    /// Calendar Attendant only. No reservation, approval or automatic reply.
    Tentative {
        subject: Option<&'a str>,
    },
    Accepted(CalendarCopy<'a>),
    Declined(DeclineReason),
    /// No reservation until approved. Actor IDs are for internal routing only.
    RequestApproval {
        delegates: Vec<i64>,
        exceptions: Exceptions,
        proposed: CalendarCopy<'a>,
    },
}

impl<'a> Schedule<'a> {
    fn validate(self) -> Result<&'a [Occurrence], Error> {
        let slots = match self {
            Self::Single(slot) => std::slice::from_ref(slot),
            Self::Recurring {
                occurrences,
                last_start,
            } => {
                if occurrences.is_empty()
                    || occurrences.len() > MAX_OCCURRENCES
                    || last_start
                        .is_some_and(|end| occurrences.last().map(|s| s.start) != Some(end))
                {
                    return Err(Error::InvalidSchedule);
                }
                occurrences
            }
        };
        // Validate even the tail that might later be clipped or declined.
        let mut previous_end = None;
        for slot in slots {
            if slot.start >= slot.end || previous_end.is_some_and(|end| slot.start < end) {
                return Err(Error::InvalidSchedule);
            }
            slot.end
                .checked_sub(slot.start)
                .ok_or(Error::TimeOverflow)?;
            previous_end = Some(slot.end);
        }
        Ok(slots)
    }
}

impl CalendarProcessing<'_> {
    fn validate(&self) -> Result<DelegateAcl, Error> {
        if self.booking_window_in_days > 1080
            || self.maximum_duration_in_minutes == 0
            || i32::try_from(self.maximum_duration_in_minutes).is_err()
            || self.conflict_percentage_allowed > 100
            || i32::try_from(self.maximum_conflict_instances).is_err()
            || self.resource_delegates.len() > MAX_PRINCIPALS
        {
            return Err(Error::InvalidPolicy);
        }
        DelegateAcl::new(
            self.resource_owner.get(),
            self.resource_delegates.iter().copied(),
        )
        .map_err(|_| Error::InvalidPolicy)
    }

    fn booking_window<'a>(
        &self,
        schedule: Schedule<'_>,
        slots: &'a [Occurrence],
        now: i64,
        horizon: i64,
    ) -> Result<(&'a [Occurrence], bool), DeclineReason> {
        use DeclineReason::*;
        let first = slots.first().ok_or(OutsideBookingWindow)?;
        if !(now..=horizon).contains(&first.start) {
            return Err(OutsideBookingWindow);
        }
        let open = match schedule {
            Schedule::Single(_) => false,
            Schedule::Recurring { .. } if !self.allow_recurring_meetings => {
                return Err(RecurringDisabled);
            }
            Schedule::Recurring { last_start, .. } => last_start.is_none(),
        };
        if open && self.enforce_scheduling_horizon {
            return Err(MissingEndDate);
        }
        let count = slots.partition_point(|s| s.start <= horizon);
        let truncated = open || count < slots.len();
        if truncated && self.enforce_scheduling_horizon {
            return Err(OutsideBookingWindow);
        }
        Ok((slots.get(..count).ok_or(OutsideBookingWindow)?, truncated))
    }

    // Compare exact fractions over the retained window. Busy dates are
    // excluded once each, even when both limits permit a partial booking.
    fn exceeds_conflicts(&self, total: usize, retained: usize) -> Result<bool, Error> {
        let busy = total.checked_sub(retained).ok_or(Error::InvalidSchedule)?;
        let busy = u32::try_from(busy).map_err(|_| Error::InvalidSchedule)?;
        let total = u32::try_from(total).map_err(|_| Error::InvalidSchedule)?;
        let allowed = total
            .checked_mul(u32::from(self.conflict_percentage_allowed))
            .ok_or(Error::InvalidSchedule)?;
        Ok(busy > self.maximum_conflict_instances
            || busy.checked_mul(100).ok_or(Error::InvalidSchedule)? > allowed)
    }
}

/// Evaluate one request against one snapshot. Errors authorize no action.
/// The rolling horizon includes starts exactly on the boundary. Durations
/// are elapsed seconds per occurrence, including moved instances.
pub fn evaluate<'a>(
    policy: &CalendarProcessing<'_>,
    request: &Request<'a>,
    now: i64,
) -> Result<Decision<'a>, Error> {
    use Decision::Declined;
    use DeclineReason::*;

    if policy.automate_processing == AutomateProcessing::None {
        return Ok(Decision::NoAction);
    }
    let acl = policy.validate()?;
    let update_only = policy.automate_processing == AutomateProcessing::AutoUpdate;
    let unauthorized = if update_only {
        Decision::NoAction
    } else {
        Declined(Unauthorized)
    };
    let Organizer::Internal(actor) = request.organizer else {
        return Ok(unauthorized);
    };
    let direct = policy.book_in_policy.allows(actor)?;
    let approval = policy.request_in_policy.allows(actor)?;
    let can_request_exception = policy.request_out_of_policy.allows(actor)?;
    if !direct && !approval && (!can_request_exception || update_only) {
        return Ok(unauthorized);
    }

    if request.subject.len() > MAX_SUBJECT_BYTES || request.subject.chars().any(char::is_control) {
        return Err(Error::InvalidSubject);
    }
    let subject = (!request.is_private && !policy.delete_subject).then_some(request.subject);
    let slots = request.schedule.validate()?;
    if update_only {
        return Ok(Decision::Tentative { subject });
    }

    let window = i64::from(policy.booking_window_in_days)
        .checked_mul(86_400)
        .ok_or(Error::TimeOverflow)?;
    let horizon = now.checked_add(window).ok_or(Error::TimeOverflow)?;
    let (within, truncated) = match policy.booking_window(request.schedule, slots, now, horizon) {
        Ok(window) => window,
        Err(reason) => return Ok(Declined(reason)),
    };
    let max_seconds = i64::from(policy.maximum_duration_in_minutes)
        .checked_mul(60)
        .ok_or(Error::TimeOverflow)?;
    let mut too_long = false;
    let mut occurrences = Vec::with_capacity(within.len());
    for slot in within {
        let duration = slot
            .end
            .checked_sub(slot.start)
            .ok_or(Error::TimeOverflow)?;
        too_long |= duration > max_seconds;
        if !slot.conflicts || policy.allow_conflicts {
            occurrences.push(*slot);
        }
    }
    if occurrences.is_empty() {
        return Ok(Declined(Conflict));
    }

    let excess_conflicts = policy.exceeds_conflicts(within.len(), occurrences.len())?;
    let proposed = CalendarCopy {
        subject,
        occurrences,
        truncated_at_horizon: truncated,
    };
    if too_long || excess_conflicts {
        if !can_request_exception {
            return Ok(Declined(if too_long { TooLong } else { Conflict }));
        }
    } else if direct {
        return Ok(Decision::Accepted(proposed));
    } else if !approval {
        return Ok(Declined(Unauthorized));
    }

    // Preserve the private flag for ACL evaluation even after redaction.
    let item = CalendarItem {
        created_by: actor.get(),
        is_private: request.is_private,
        subject: "",
        body: "",
        location: "",
    };
    let mut delegates = acl
        .route_meeting_request(MeetingDelivery::DelegatesOnly, item, now)
        .delegates;
    delegates.retain(|&id| id != actor.get());
    if delegates.is_empty() {
        return Ok(Declined(NoEligibleDelegate));
    }
    Ok(Decision::RequestApproval {
        delegates,
        exceptions: Exceptions {
            too_long,
            excess_conflicts,
        },
        proposed,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::delegate_acl::DelegateRole;
    use Decision::*;
    use DeclineReason::*;

    const FREE: Occurrence = Occurrence {
        start: 0,
        end: 3600,
        conflicts: false,
    };
    const BUSY: Occurrence = Occurrence {
        conflicts: true,
        ..FREE
    };
    const EDITOR: Delegate = Delegate {
        actor_id: 3,
        role: DelegateRole::Editor,
        can_view_private_items: false,
        receive_copies_of_meeting_messages: true,
        revoked_at: None,
    };

    fn actor(id: i64) -> ActorId {
        ActorId::new(id).unwrap()
    }

    fn policy<'a>() -> CalendarProcessing<'a> {
        CalendarProcessing {
            resource_owner: actor(1),
            automate_processing: AutomateProcessing::AutoAccept,
            booking_window_in_days: 1,
            maximum_duration_in_minutes: 60,
            allow_recurring_meetings: true,
            enforce_scheduling_horizon: true,
            allow_conflicts: false,
            conflict_percentage_allowed: 0,
            maximum_conflict_instances: 0,
            book_in_policy: Permission::All,
            request_in_policy: Permission::Users(&[]),
            request_out_of_policy: Permission::Users(&[]),
            resource_delegates: &[EDITOR],
            delete_subject: false,
        }
    }

    fn request<'a>() -> Request<'a> {
        Request {
            organizer: Organizer::Internal(actor(2)),
            schedule: Schedule::Single(&FREE),
            is_private: false,
            subject: "Planning",
        }
    }

    fn series(slots: &[Occurrence]) -> Request<'_> {
        Request {
            schedule: Schedule::Recurring {
                occurrences: slots,
                last_start: slots.last().map(|s| s.start),
            },
            ..request()
        }
    }

    fn at(start: i64) -> Occurrence {
        Occurrence {
            start,
            end: start + 3600,
            conflicts: false,
        }
    }

    fn copy(slots: &[Occurrence]) -> CalendarCopy<'static> {
        CalendarCopy {
            subject: Some("Planning"),
            occurrences: slots.to_vec(),
            truncated_at_horizon: false,
        }
    }

    #[test]
    fn none_is_inert_and_auto_update_never_books_or_replies() {
        let mut p = policy();
        let mut r = request();
        p.automate_processing = AutomateProcessing::None;
        assert_eq!(evaluate(&p, &r, 0), Ok(NoAction));
        p.automate_processing = AutomateProcessing::AutoUpdate;
        r.schedule = Schedule::Single(&BUSY);
        assert_eq!(
            evaluate(&p, &r, 0),
            Ok(Tentative {
                subject: Some("Planning")
            })
        );
        r.is_private = true;
        assert_eq!(evaluate(&p, &r, 0), Ok(Tentative { subject: None }));
        r.organizer = Organizer::External;
        assert_eq!(evaluate(&p, &r, 0), Ok(NoAction));
    }

    #[test]
    fn direct_booking_wins_in_policy_but_delegates_have_no_implicit_grant() {
        let users = [actor(2)];
        let mut p = policy();
        p.book_in_policy = Permission::Users(&users);
        p.request_in_policy = Permission::Users(&users);
        let mut r = request();
        assert_eq!(evaluate(&p, &r, 0), Ok(Accepted(copy(&[FREE]))));
        r.organizer = Organizer::Internal(actor(3));
        assert_eq!(evaluate(&p, &r, 0), Ok(Declined(Unauthorized)));
        p.book_in_policy = Permission::All;
        p.request_in_policy = Permission::All;
        p.request_out_of_policy = Permission::All;
        r.organizer = Organizer::External;
        assert_eq!(evaluate(&p, &r, 0), Ok(Declined(Unauthorized)));
    }

    #[test]
    fn delegate_only_filters_revoked_opted_out_non_editors_and_self() {
        let delegates = [
            Delegate {
                actor_id: 2,
                ..EDITOR
            },
            Delegate {
                actor_id: 4,
                revoked_at: Some(0),
                ..EDITOR
            },
            Delegate {
                actor_id: 5,
                role: DelegateRole::Author,
                ..EDITOR
            },
            Delegate {
                actor_id: 6,
                receive_copies_of_meeting_messages: false,
                ..EDITOR
            },
            EDITOR,
        ];
        let mut p = policy();
        p.resource_delegates = &delegates;
        p.book_in_policy = Permission::Users(&[]);
        p.request_in_policy = Permission::All;
        assert_eq!(
            evaluate(&p, &request(), 0),
            Ok(RequestApproval {
                delegates: vec![3],
                exceptions: Exceptions::default(),
                proposed: copy(&[FREE]),
            })
        );
        p.resource_delegates = &delegates[..4];
        assert_eq!(
            evaluate(&p, &request(), 0),
            Ok(Declined(NoEligibleDelegate))
        );
        p.resource_delegates = &[];
        assert_eq!(
            evaluate(&p, &request(), 0),
            Ok(Declined(NoEligibleDelegate))
        );
    }

    #[test]
    fn private_subject_never_leaves_engine_and_redaction_preserves_acl() {
        let mut p = policy();
        let mut r = request();
        let hidden = || CalendarCopy {
            subject: None,
            ..copy(&[FREE])
        };
        p.delete_subject = true;
        assert_eq!(evaluate(&p, &r, 0), Ok(Accepted(hidden())));
        p.delete_subject = false;
        r.is_private = true;
        assert_eq!(evaluate(&p, &r, 0), Ok(Accepted(hidden())));
        p.book_in_policy = Permission::Users(&[]);
        p.request_in_policy = Permission::All;
        assert_eq!(evaluate(&p, &r, 0), Ok(Declined(NoEligibleDelegate)));
        p.resource_delegates = &[Delegate {
            can_view_private_items: true,
            ..EDITOR
        }];
        assert_eq!(
            evaluate(&p, &r, 0),
            Ok(RequestApproval {
                delegates: vec![3],
                exceptions: Exceptions::default(),
                proposed: hidden(),
            })
        );
    }

    #[test]
    fn both_conflict_limits_are_inclusive_and_never_round_down() {
        let mut p = policy();
        let slots = [BUSY, at(3600), at(7200), at(10800)];
        p.conflict_percentage_allowed = 25;
        assert_eq!(evaluate(&p, &series(&slots), 0), Ok(Declined(Conflict)));
        p.maximum_conflict_instances = 1;
        assert_eq!(
            evaluate(&p, &series(&slots), 0),
            Ok(Accepted(copy(&slots[1..])))
        );
        p.conflict_percentage_allowed = 33;
        assert_eq!(
            evaluate(&p, &series(&slots[..3]), 0),
            Ok(Declined(Conflict))
        );
        p.conflict_percentage_allowed = 100;
        let mut two = slots;
        two[2].conflicts = true;
        assert_eq!(evaluate(&p, &series(&two), 0), Ok(Declined(Conflict)));
        p.maximum_conflict_instances = 2;
        assert_eq!(
            evaluate(&p, &series(&two), 0),
            Ok(Accepted(copy(&[two[1], two[3]])))
        );
    }

    #[test]
    fn no_empty_booking_and_double_booking_requires_explicit_permission() {
        let mut p = policy();
        p.conflict_percentage_allowed = 100;
        p.maximum_conflict_instances = 1;
        let r = Request {
            schedule: Schedule::Single(&BUSY),
            ..request()
        };
        assert_eq!(evaluate(&p, &r, 0), Ok(Declined(Conflict)));
        assert_eq!(evaluate(&p, &series(&[BUSY]), 0), Ok(Declined(Conflict)));
        p.allow_conflicts = true;
        p.conflict_percentage_allowed = 0;
        p.maximum_conflict_instances = 0;
        assert_eq!(evaluate(&p, &r, 0), Ok(Accepted(copy(&[BUSY]))));
    }

    #[test]
    fn out_of_policy_requires_distinct_permission_and_never_restores_busy_dates() {
        let mut p = policy();
        p.request_in_policy = Permission::All;
        let over = [
            FREE,
            Occurrence {
                start: 3600,
                end: 7201,
                conflicts: false,
            },
        ];
        assert_eq!(evaluate(&p, &series(&over), 0), Ok(Declined(TooLong)));
        p.request_out_of_policy = Permission::All;
        assert_eq!(
            evaluate(&p, &series(&over), 0),
            Ok(RequestApproval {
                delegates: vec![3],
                exceptions: Exceptions {
                    too_long: true,
                    excess_conflicts: false
                },
                proposed: copy(&over),
            })
        );
        p.book_in_policy = Permission::Users(&[]);
        p.request_in_policy = Permission::Users(&[]);
        assert_eq!(evaluate(&p, &request(), 0), Ok(Declined(Unauthorized)));
        let slots = [BUSY, at(3600)];
        assert_eq!(
            evaluate(&p, &series(&slots), 0),
            Ok(RequestApproval {
                delegates: vec![3],
                exceptions: Exceptions {
                    too_long: false,
                    excess_conflicts: true
                },
                proposed: copy(&slots[1..]),
            })
        );
    }

    #[test]
    fn delegates_see_every_required_exception() {
        let p = CalendarProcessing {
            request_out_of_policy: Permission::All,
            ..policy()
        };
        let slots = [
            BUSY,
            Occurrence {
                end: 7201,
                ..at(3600)
            },
        ];
        assert_eq!(
            evaluate(&p, &series(&slots), 0),
            Ok(RequestApproval {
                delegates: vec![3],
                exceptions: Exceptions {
                    too_long: true,
                    excess_conflicts: true
                },
                proposed: copy(&slots[1..]),
            })
        );
    }

    #[test]
    fn inclusive_start_horizon_checks_the_whole_series_and_clips_only_by_policy() {
        let mut p = policy();
        let slots = [FREE, at(86400), at(90000)];
        assert_eq!(
            evaluate(&p, &series(&slots[..2]), 0),
            Ok(Accepted(copy(&slots[..2])))
        );
        assert_eq!(
            evaluate(&p, &series(&slots), 0),
            Ok(Declined(OutsideBookingWindow))
        );
        p.enforce_scheduling_horizon = false;
        assert_eq!(
            evaluate(&p, &series(&slots), 0),
            Ok(Accepted(CalendarCopy {
                truncated_at_horizon: true,
                ..copy(&slots[..2])
            }))
        );
        for start in [-1, 86401] {
            assert_eq!(
                evaluate(&p, &series(&[at(start)]), 0),
                Ok(Declined(OutsideBookingWindow))
            );
        }
        p.conflict_percentage_allowed = 40;
        p.maximum_conflict_instances = 1;
        let clipped = [BUSY, at(86400), at(90000)];
        assert_eq!(evaluate(&p, &series(&clipped), 0), Ok(Declined(Conflict)));
    }

    #[test]
    fn open_series_needs_a_cutoff_and_single_date_series_still_needs_permission() {
        let mut p = policy();
        let r = Request {
            schedule: Schedule::Recurring {
                occurrences: &[FREE],
                last_start: None,
            },
            ..request()
        };
        assert_eq!(evaluate(&p, &r, 0), Ok(Declined(MissingEndDate)));
        p.enforce_scheduling_horizon = false;
        assert_eq!(
            evaluate(&p, &r, 0),
            Ok(Accepted(CalendarCopy {
                truncated_at_horizon: true,
                ..copy(&[FREE])
            }))
        );
        p.allow_recurring_meetings = false;
        assert_eq!(
            evaluate(&p, &series(&[FREE]), 0),
            Ok(Declined(RecurringDisabled))
        );
        assert_eq!(evaluate(&p, &request(), 0), Ok(Accepted(copy(&[FREE]))));
    }

    #[test]
    fn malformed_or_incomplete_schedules_and_overflow_fail_closed() {
        let mut p = policy();
        p.enforce_scheduling_horizon = false;
        p.request_out_of_policy = Permission::All;
        let invalid_tail = Occurrence {
            start: 90000,
            end: 90000,
            conflicts: false,
        };
        for slots in [
            &[][..],
            &[FREE, FREE],
            &[FREE, at(3599)],
            &[FREE, invalid_tail],
        ] {
            assert_eq!(evaluate(&p, &series(slots), 0), Err(Error::InvalidSchedule));
        }
        let r = Request {
            schedule: Schedule::Recurring {
                occurrences: &[FREE],
                last_start: Some(86400),
            },
            ..request()
        };
        assert_eq!(evaluate(&p, &r, 0), Err(Error::InvalidSchedule));
        assert_eq!(evaluate(&p, &request(), i64::MAX), Err(Error::TimeOverflow));
        let huge = Occurrence {
            start: i64::MIN,
            end: i64::MAX,
            conflicts: false,
        };
        assert_eq!(
            evaluate(&p, &series(&[huge]), i64::MIN),
            Err(Error::TimeOverflow)
        );
    }

    #[test]
    fn invalid_configuration_cannot_be_bypassed_by_direct_booking() {
        for p in [
            CalendarProcessing {
                booking_window_in_days: 1081,
                ..policy()
            },
            CalendarProcessing {
                maximum_duration_in_minutes: 0,
                ..policy()
            },
            CalendarProcessing {
                maximum_duration_in_minutes: u32::MAX,
                ..policy()
            },
            CalendarProcessing {
                conflict_percentage_allowed: 101,
                ..policy()
            },
            CalendarProcessing {
                maximum_conflict_instances: u32::MAX,
                ..policy()
            },
            CalendarProcessing {
                resource_delegates: &[EDITOR, EDITOR],
                ..policy()
            },
        ] {
            assert_eq!(evaluate(&p, &request(), 0), Err(Error::InvalidPolicy));
        }
    }

    #[test]
    fn bounds_are_enforced_before_filtering_or_copying() {
        let users = vec![actor(2); MAX_PRINCIPALS + 1];
        let p = CalendarProcessing {
            request_in_policy: Permission::Users(&users),
            ..policy()
        };
        assert_eq!(evaluate(&p, &request(), 0), Err(Error::InvalidPolicy));
        let slots: Vec<_> = (0..=MAX_OCCURRENCES)
            .map(|i| {
                let start = i64::try_from(i).unwrap();
                Occurrence {
                    start,
                    end: start + 1,
                    conflicts: false,
                }
            })
            .collect();
        assert_eq!(
            evaluate(&policy(), &series(&slots[..MAX_OCCURRENCES]), 0),
            Ok(Accepted(copy(&slots[..MAX_OCCURRENCES])))
        );
        assert_eq!(
            evaluate(&policy(), &series(&slots), 0),
            Err(Error::InvalidSchedule)
        );
        for subject in ["bad\nline", &"x".repeat(MAX_SUBJECT_BYTES + 1)] {
            let r = Request {
                subject,
                ..request()
            };
            assert_eq!(evaluate(&policy(), &r, 0), Err(Error::InvalidSubject));
        }
    }
}
