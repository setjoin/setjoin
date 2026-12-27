//! Preflight one exclusive room or equipment reservation in UTC Unix seconds.
//! The caller verifies ordinary booking rights and supplies current policy,
//! approvals and complete busy time (including holds and expanded exceptions).
//! Recheck in the booking transaction. This preview reserves nothing.
#![forbid(unsafe_code)]

use crate::delegate_booking_audit::Actor;
use crate::delegate_window_cap::MAX_HORIZON_DAYS;
use crate::freebusy_horizon_guard::MAX_SPAN_SECONDS;
use crate::org_freebusy::TimeWindow;
use crate::room_equipment_buffer::{Reservation, Resource, Snapshot, MAX_BUFFER_MINUTES};
use crate::scheduling_engine::MAX_BUSY_INTERVALS;

#[derive(Clone, Copy, Debug)]
pub struct Policy {
    pub resource: Resource,
    /// As in room_policy, the last permitted start is inclusive.
    pub horizon_days: u16,
    pub max_duration_minutes: u32,
    /// One minimum gap between meetings, charged only once per pair.
    pub buffer_minutes: u16,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Exception {
    Horizon,
    Duration,
    HorizonAndDuration,
}

/// Effective exception rights resolved for one resource by the server.
/// Ordinary calendar edit access alone confers no override rights.
#[derive(Clone, Copy, Debug)]
pub struct OverrideGrant {
    pub resource: Resource,
    pub delegate_id: i64,
    pub permits: Exception,
    /// First unusable Unix second.
    pub revoked_at: Option<i64>,
}

/// Supply only for a verified delegate approving this exact proposal.
/// Resolve the grant independently of the authenticated approving actor.
#[derive(Clone, Copy, Debug)]
pub struct Approval {
    pub actor: Actor,
    pub grant: OverrideGrant,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Admission {
    InPolicy,
    Overridden(Exception),
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    InvalidScope,
    InvalidPolicy,
    InvalidTime,
    TimeOverflow,
    TooManyReservations,
    InsufficientCoverage,
    UnauthorizedOverride,
    InPast,
    OutOfPolicy(Exception),
    Overlap,
    InsufficientGap,
}

fn duration(window: TimeWindow) -> Result<i64, Error> {
    if window.start < 0 || window.end <= window.start {
        return Err(Error::InvalidTime);
    }
    window
        .end
        .checked_sub(window.start)
        .ok_or(Error::TimeOverflow)
}

impl Policy {
    fn validate(&self) -> Result<(), Error> {
        if !(1..=MAX_HORIZON_DAYS).contains(&self.horizon_days)
            || self.max_duration_minutes == 0
            || i32::try_from(self.max_duration_minutes).is_err()
            || self.buffer_minutes > MAX_BUFFER_MINUTES
        {
            return Err(Error::InvalidPolicy);
        }
        Ok(())
    }

    fn admission(
        &self,
        now: i64,
        slot: TimeWindow,
        permits: Option<Exception>,
    ) -> Result<Admission, Error> {
        let horizon = i64::from(self.horizon_days)
            .checked_mul(86_400)
            .and_then(|seconds| now.checked_add(seconds))
            .ok_or(Error::TimeOverflow)?;
        let limit = i64::from(self.max_duration_minutes)
            .checked_mul(60)
            .ok_or(Error::TimeOverflow)?;
        let length = duration(slot)?;
        if slot.start < now {
            return Err(Error::InPast);
        }
        let required = match (slot.start > horizon, length > limit) {
            (false, false) => return Ok(Admission::InPolicy),
            (true, false) => Exception::Horizon,
            (false, true) => Exception::Duration,
            (true, true) => Exception::HorizonAndDuration,
        };
        match permits {
            None => Err(Error::OutOfPolicy(required)),
            Some(allowed) if allowed == required || allowed == Exception::HorizonAndDuration => {
                Ok(Admission::Overridden(required))
            }
            Some(_) => Err(Error::UnauthorizedOverride),
        }
    }
}

/// Check both neighbors without sorting or expanding the busy intervals.
/// Only the proposal is padded. Exact contact with its margins is legal.
fn check_availability(
    slot: TimeWindow,
    buffer_minutes: u16,
    snapshot: &Snapshot<'_>,
) -> Result<(), Error> {
    let gap = i64::from(buffer_minutes)
        .checked_mul(60)
        .ok_or(Error::TimeOverflow)?;
    let earliest = slot
        .start
        .checked_sub(gap)
        .ok_or(Error::TimeOverflow)?
        .max(0);
    let latest = slot.end.checked_add(gap).ok_or(Error::TimeOverflow)?;
    if duration(snapshot.coverage)? > MAX_SPAN_SECONDS
        || snapshot.coverage.start > earliest
        || snapshot.coverage.end < latest
    {
        return Err(Error::InsufficientCoverage);
    }

    let mut short_gap = false;
    for reservation in snapshot.reservations {
        let busy = reservation.window;
        if slot.start < busy.end && busy.start < slot.end {
            return Err(Error::Overlap);
        }
        short_gap |= earliest < busy.end && busy.start < latest;
    }
    if short_gap {
        return Err(Error::InsufficientGap);
    }
    Ok(())
}

/// Supply the authenticated organizer and trusted clock. Omit approval for
/// ordinary requests or when no unambiguous grant exists. An override can
/// waive only the specified limits. All errors deny admission.
pub fn evaluate(
    organizer: Actor,
    policy: &Policy,
    booking: Reservation,
    snapshot: &Snapshot<'_>,
    approval: Option<Approval>,
    now: i64,
) -> Result<Admission, Error> {
    let resource = policy.resource;
    if organizer.tenant_id <= 0
        || organizer.actor_id <= 0
        || organizer.tenant_id != resource.tenant_id
        || resource.resource_id <= 0
        || booking.resource != resource
        || snapshot.resource != resource
    {
        return Err(Error::InvalidScope);
    }
    policy.validate()?;
    if now < 0 {
        return Err(Error::InvalidTime);
    }
    if snapshot.reservations.len() > MAX_BUSY_INTERVALS {
        return Err(Error::TooManyReservations);
    }
    // Never hide a foreign or malformed row behind an earlier conflict.
    for reservation in snapshot.reservations {
        if reservation.resource != resource {
            return Err(Error::InvalidScope);
        }
        duration(reservation.window)?;
    }
    if let Some(Approval { actor, grant }) = approval {
        if actor.tenant_id != resource.tenant_id || grant.resource != resource {
            return Err(Error::InvalidScope);
        }
        if actor.actor_id <= 0
            || actor.actor_id == organizer.actor_id
            || actor.actor_id != grant.delegate_id
            || grant.revoked_at.is_some_and(|cutoff| now >= cutoff)
        {
            return Err(Error::UnauthorizedOverride);
        }
    }
    let admission = policy.admission(now, booking.window, approval.map(|a| a.grant.permits))?;
    check_availability(booking.window, policy.buffer_minutes, snapshot)?;
    Ok(admission)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::resource_booking_itip::ResourceKind;

    const ROOM: Resource = Resource {
        tenant_id: 7,
        resource_id: 42,
        kind: ResourceKind::Room,
    };
    const ORGANIZER: Actor = Actor {
        tenant_id: 7,
        actor_id: 10,
    };
    const POLICY: Policy = Policy {
        resource: ROOM,
        horizon_days: 1,
        max_duration_minutes: 2,
        buffer_minutes: 1,
    };
    const APPROVAL: Approval = Approval {
        actor: Actor {
            tenant_id: 7,
            actor_id: 11,
        },
        grant: OverrideGrant {
            resource: ROOM,
            delegate_id: 11,
            permits: Exception::HorizonAndDuration,
            revoked_at: None,
        },
    };
    const NOW: i64 = 100;
    const SLOT: Reservation = booking(300, 420);

    const fn booking(start: i64, end: i64) -> Reservation {
        Reservation {
            resource: ROOM,
            window: TimeWindow { start, end },
        }
    }

    fn snapshot(reservations: &[Reservation]) -> Snapshot<'_> {
        Snapshot {
            resource: ROOM,
            coverage: TimeWindow {
                start: 0,
                end: 90_000,
            },
            reservations,
        }
    }

    fn check(
        slot: Reservation,
        busy: &[Reservation],
        approval: Option<Approval>,
    ) -> Result<Admission, Error> {
        evaluate(ORGANIZER, &POLICY, slot, &snapshot(busy), approval, NOW)
    }

    #[test]
    fn starts_and_durations_are_inclusive_to_the_second() {
        for slot in [booking(NOW, 220), booking(86_500, 86_620)] {
            assert_eq!(check(slot, &[], None), Ok(Admission::InPolicy));
        }
        assert_eq!(
            check(booking(99, 200), &[], Some(APPROVAL)),
            Err(Error::InPast)
        );
        for (slot, required) in [
            (booking(86_501, 86_621), Exception::Horizon),
            (booking(300, 421), Exception::Duration),
            (booking(86_501, 86_622), Exception::HorizonAndDuration),
        ] {
            assert_eq!(check(slot, &[], None), Err(Error::OutOfPolicy(required)));
            assert_eq!(
                check(slot, &[], Some(APPROVAL)),
                Ok(Admission::Overridden(required))
            );
        }
    }

    #[test]
    fn a_partial_grant_cannot_waive_both_limits() {
        for (permits, slot) in [
            (Exception::Horizon, booking(86_501, 86_621)),
            (Exception::Duration, booking(300, 421)),
        ] {
            let mut approval = APPROVAL;
            approval.grant.permits = permits;
            assert_eq!(
                check(slot, &[], Some(approval)),
                Ok(Admission::Overridden(permits))
            );
            assert_eq!(
                check(booking(86_501, 86_622), &[], Some(approval)),
                Err(Error::UnauthorizedOverride)
            );
        }
    }

    #[test]
    fn only_an_independent_matching_live_delegate_can_approve() {
        let slot = booking(300, 421);
        for (actor_id, delegate_id) in [(0, 0), (10, 10), (11, 12)] {
            let mut approval = APPROVAL;
            approval.actor.actor_id = actor_id;
            approval.grant.delegate_id = delegate_id;
            assert_eq!(
                check(slot, &[], Some(approval)),
                Err(Error::UnauthorizedOverride)
            );
        }
        let mut approval = APPROVAL;
        approval.grant.revoked_at = Some(NOW + 1);
        assert_eq!(
            check(slot, &[], Some(approval)),
            Ok(Admission::Overridden(Exception::Duration))
        );
        approval.grant.revoked_at = Some(NOW);
        for proposal in [SLOT, slot] {
            assert_eq!(
                check(proposal, &[], Some(approval)),
                Err(Error::UnauthorizedOverride)
            );
        }
        approval.actor.tenant_id = 8;
        assert_eq!(check(slot, &[], Some(approval)), Err(Error::InvalidScope));
    }

    #[test]
    fn all_evidence_must_name_the_same_resource_even_after_a_conflict() {
        for resource in [
            Resource {
                tenant_id: 8,
                ..ROOM
            },
            Resource {
                resource_id: 43,
                ..ROOM
            },
            Resource {
                kind: ResourceKind::Equipment,
                ..ROOM
            },
        ] {
            let foreign = Reservation { resource, ..SLOT };
            assert_eq!(check(foreign, &[], None), Err(Error::InvalidScope));
            assert_eq!(
                check(SLOT, &[SLOT, foreign], None),
                Err(Error::InvalidScope)
            );
            let mut approval = APPROVAL;
            approval.grant.resource = resource;
            assert_eq!(check(SLOT, &[], Some(approval)), Err(Error::InvalidScope));
            let other = Snapshot {
                resource,
                ..snapshot(&[])
            };
            assert_eq!(
                evaluate(ORGANIZER, &POLICY, SLOT, &other, None, NOW),
                Err(Error::InvalidScope)
            );
        }
    }

    #[test]
    fn positive_verified_scope_is_required_for_equipment_too() {
        let run = |organizer, resource| {
            let policy = Policy { resource, ..POLICY };
            let slot = Reservation { resource, ..SLOT };
            let evidence = Snapshot {
                resource,
                ..snapshot(&[])
            };
            evaluate(organizer, &policy, slot, &evidence, None, NOW)
        };
        let equipment = Resource {
            kind: ResourceKind::Equipment,
            ..ROOM
        };
        assert_eq!(run(ORGANIZER, equipment), Ok(Admission::InPolicy));
        assert_eq!(
            run(
                ORGANIZER,
                Resource {
                    resource_id: 0,
                    ..equipment
                }
            ),
            Err(Error::InvalidScope)
        );
        for actor in [
            Actor {
                actor_id: -1,
                ..ORGANIZER
            },
            Actor {
                tenant_id: 8,
                ..ORGANIZER
            },
        ] {
            assert_eq!(run(actor, equipment), Err(Error::InvalidScope));
        }
    }

    #[test]
    fn invalid_policy_cannot_be_overridden() {
        for policy in [
            Policy {
                horizon_days: 0,
                ..POLICY
            },
            Policy {
                horizon_days: MAX_HORIZON_DAYS + 1,
                ..POLICY
            },
            Policy {
                max_duration_minutes: 0,
                ..POLICY
            },
            Policy {
                max_duration_minutes: u32::MAX,
                ..POLICY
            },
            Policy {
                buffer_minutes: MAX_BUFFER_MINUTES + 1,
                ..POLICY
            },
        ] {
            assert_eq!(
                evaluate(
                    ORGANIZER,
                    &policy,
                    SLOT,
                    &snapshot(&[]),
                    Some(APPROVAL),
                    NOW
                ),
                Err(Error::InvalidPolicy)
            );
        }
    }

    #[test]
    fn invalid_times_deny_even_in_trailing_rows() {
        assert_eq!(
            evaluate(ORGANIZER, &POLICY, SLOT, &snapshot(&[]), None, -1),
            Err(Error::InvalidTime)
        );
        for bad in [booking(-1, 1), booking(200, 200), booking(201, 200)] {
            assert_eq!(check(bad, &[], Some(APPROVAL)), Err(Error::InvalidTime));
            assert_eq!(check(SLOT, &[SLOT, bad], None), Err(Error::InvalidTime));
            let evidence = Snapshot {
                coverage: bad.window,
                ..snapshot(&[])
            };
            assert_eq!(
                evaluate(ORGANIZER, &POLICY, SLOT, &evidence, None, NOW),
                Err(Error::InvalidTime)
            );
        }
    }

    #[test]
    fn a_single_gap_is_required_on_each_side_even_with_an_override() {
        let slot = booking(300, 421);
        assert_eq!(
            check(
                slot,
                &[booking(481, 600), booking(100, 240)],
                Some(APPROVAL)
            ),
            Ok(Admission::Overridden(Exception::Duration))
        );
        for busy in [booking(100, 241), booking(480, 600), booking(421, 500)] {
            assert_eq!(
                check(slot, &[busy], Some(APPROVAL)),
                Err(Error::InsufficientGap)
            );
        }
        for busy in [
            booking(100, 301),
            booking(420, 500),
            booking(310, 320),
            booking(0, 500),
            slot,
        ] {
            assert_eq!(check(slot, &[busy], Some(APPROVAL)), Err(Error::Overlap));
        }
    }

    #[test]
    fn zero_gap_allows_touching_but_never_an_overlap() {
        let policy = Policy {
            buffer_minutes: 0,
            ..POLICY
        };
        let run =
            |busy: &[Reservation]| evaluate(ORGANIZER, &policy, SLOT, &snapshot(busy), None, NOW);
        assert_eq!(
            run(&[booking(420, 500), booking(100, 300)]),
            Ok(Admission::InPolicy)
        );
        assert_eq!(run(&[booking(419, 500)]), Err(Error::Overlap));
    }

    #[test]
    fn an_empty_snapshot_must_still_cover_both_margins() {
        let run = |start, end| {
            let evidence = Snapshot {
                coverage: TimeWindow { start, end },
                ..snapshot(&[])
            };
            evaluate(ORGANIZER, &POLICY, SLOT, &evidence, None, NOW)
        };
        assert_eq!(run(240, 480), Ok(Admission::InPolicy));
        for (start, end) in [(241, 480), (240, 479), (0, MAX_SPAN_SECONDS + 1)] {
            assert_eq!(run(start, end), Err(Error::InsufficientCoverage));
        }
        let busy = vec![booking(10, 20); MAX_BUSY_INTERVALS + 1];
        assert_eq!(check(SLOT, &busy, None), Err(Error::TooManyReservations));
    }

    #[test]
    fn checked_horizon_and_turnover_at_the_clock_limits() {
        let run = |slot, now| {
            evaluate(
                ORGANIZER,
                &POLICY,
                slot,
                &snapshot(&[]),
                Some(APPROVAL),
                now,
            )
        };
        assert_eq!(run(booking(0, 1), 0), Ok(Admission::InPolicy));
        let last = booking(i64::MAX - 1, i64::MAX);
        assert_eq!(run(last, NOW), Err(Error::TimeOverflow));
        let no_buffer = Policy {
            buffer_minutes: 0,
            ..POLICY
        };
        assert_eq!(
            evaluate(
                ORGANIZER,
                &no_buffer,
                last,
                &snapshot(&[]),
                None,
                i64::MAX - 1
            ),
            Err(Error::TimeOverflow)
        );
    }
}
