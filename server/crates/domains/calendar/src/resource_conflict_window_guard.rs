//! Preflight one exclusive room or equipment booking in half-open UTC Unix
//! seconds. Resolve the organizer, effective ACL, approvals and policy from
//! trusted state on each attempt. Recheck in the booking transaction.
//! This guard neither reserves a slot nor grants access to calendar details.
#![forbid(unsafe_code)]

use crate::delegate_booking_audit::Actor;
use crate::freebusy_horizon_guard::MAX_SPAN_SECONDS;
use crate::org_freebusy::TimeWindow;
use crate::resource_book_window::Policy as WindowPolicy;
use crate::room_conflict_resolver::{ApprovalTier, BookingGrant};
use crate::room_equipment_buffer::{Request, Resource, Snapshot, MAX_BUFFER_MINUTES};
use crate::scheduling_engine::MAX_BUSY_INTERVALS;
use crate::working_hours_plan::MAX_WINDOWS;

pub struct Policy<'a> {
    /// Duration limits the meeting alone. Charge one minimum gap per pair
    /// by padding only the proposal. Both margins must fit between now and
    /// the horizon, which cannot exceed one free/busy query (366 days).
    pub window: WindowPolicy,
    /// Seats including the organizer, or equipment units.
    pub capacity: u32,
    /// Active holds and reservations intersecting this resource's horizon,
    /// including the proposed booking.
    pub max_bookings: usize,
    /// Resource-local shifts expanded to UTC in start order, including DST
    /// and holiday exceptions. Empty closes the resource.
    pub working_hours: &'a [TimeWindow],
}

/// A live right to approve this organizer's requests for one resource.
/// Ordinary calendar editing and the right to book do not imply this grant.
#[derive(Clone, Copy)]
pub struct ApprovalGrant {
    pub resource: Resource,
    pub organizer_id: i64,
    pub delegate_id: i64,
    /// First unusable second.
    pub revoked_at: Option<i64>,
}

/// Verified affirmative decision for this exact proposal and revision.
/// Resolve the approver's current grant independently of the decision.
#[derive(Clone, Copy)]
pub struct Approval {
    pub actor: Actor,
    pub organizer: Actor,
    pub booking: Request,
    pub grant: ApprovalGrant,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    Unauthorized,
    ApprovalRequired,
    InvalidPolicy,
    InvalidWindow,
    TimeOverflow,
    OutsideHorizon,
    DurationExceeded,
    CapacityExceeded,
    OutsideWorkingHours,
    Unavailable,
    BookingLimit,
    Conflict,
}

fn authorize(
    organizer: Actor,
    resource: Resource,
    grant: Option<BookingGrant>,
    request: Request,
    approvals: &[Approval],
    now: i64,
) -> Result<(), Denial> {
    let grant = grant.ok_or(Denial::Unauthorized)?;
    if now < 0
        || organizer.tenant_id <= 0
        || organizer.actor_id <= 0
        || resource.tenant_id != organizer.tenant_id
        || resource.resource_id <= 0
        || request.reservation.resource != resource
        || grant.resource != resource
        || grant.organizer_id != organizer.actor_id
        || grant.revoked_at.is_some_and(|end| now >= end)
    {
        return Err(Denial::Unauthorized);
    }

    // The effective tier includes all mandatory approvals. A delegate can
    // neither self-approve nor fill both positions on a two-person request.
    let required = match grant.tier {
        ApprovalTier::Direct => 0,
        ApprovalTier::OneDelegate => 1,
        ApprovalTier::TwoDelegates => 2,
    };
    if approvals.len() != required {
        return Err(Denial::ApprovalRequired);
    }
    if let [first, second] = approvals {
        if first.actor == second.actor {
            return Err(Denial::ApprovalRequired);
        }
    }
    for approval in approvals {
        let actor = approval.actor;
        let right = approval.grant;
        if actor.tenant_id != resource.tenant_id
            || actor.actor_id <= 0
            || actor == organizer
            || approval.organizer != organizer
            || approval.booking.reservation.resource != resource
            || approval.booking.reservation.window != request.reservation.window
            || approval.booking.quantity != request.quantity
            || right.resource != resource
            || right.organizer_id != organizer.actor_id
            || right.delegate_id != actor.actor_id
            || right.revoked_at.is_some_and(|end| now >= end)
        {
            return Err(Denial::ApprovalRequired);
        }
    }
    Ok(())
}

fn duration(window: TimeWindow) -> Option<i64> {
    if window.start < 0 {
        return None;
    }
    window
        .end
        .checked_sub(window.start)
        .filter(|span| (1..=MAX_SPAN_SECONDS).contains(span))
}

impl Policy<'_> {
    fn check_request(
        &self,
        request: Request,
        now: i64,
    ) -> Result<(TimeWindow, TimeWindow), Denial> {
        let span = i64::from(self.window.horizon_days)
            .checked_mul(86_400)
            .ok_or(Denial::TimeOverflow)?;
        let limit = i64::from(self.window.max_duration_minutes)
            .checked_mul(60)
            .ok_or(Denial::TimeOverflow)?;
        if !(1..=MAX_SPAN_SECONDS).contains(&span)
            || !(1..=MAX_SPAN_SECONDS).contains(&limit)
            || self.window.buffer_minutes > MAX_BUFFER_MINUTES
            || self.capacity == 0
            || i32::try_from(self.capacity).is_err()
            || !(1..=MAX_BUSY_INTERVALS).contains(&self.max_bookings)
            || self.working_hours.len() > MAX_WINDOWS
        {
            return Err(Denial::InvalidPolicy);
        }
        let horizon = TimeWindow {
            start: now,
            end: now.checked_add(span).ok_or(Denial::TimeOverflow)?,
        };
        let slot = request.reservation.window;
        let length = duration(slot).ok_or(Denial::InvalidWindow)?;
        let gap = i64::from(self.window.buffer_minutes)
            .checked_mul(60)
            .ok_or(Denial::TimeOverflow)?;
        let occupied = TimeWindow {
            start: slot.start.checked_sub(gap).ok_or(Denial::TimeOverflow)?,
            end: slot.end.checked_add(gap).ok_or(Denial::TimeOverflow)?,
        };
        if occupied.start < horizon.start || occupied.end > horizon.end {
            return Err(Denial::OutsideHorizon);
        }
        if length > limit {
            return Err(Denial::DurationExceeded);
        }
        if request.quantity == 0 || request.quantity > self.capacity {
            return Err(Denial::CapacityExceeded);
        }
        self.check_hours(occupied)?;
        Ok((horizon, occupied))
    }

    fn check_hours(&self, occupied: TimeWindow) -> Result<(), Denial> {
        // Join touching shifts but never jump a gap. Check trailing periods
        // even after the full interval has been covered.
        let mut through = occupied.start;
        let mut previous_start = 0;
        for &shift in self.working_hours {
            if duration(shift).is_none() || shift.start < previous_start {
                return Err(Denial::InvalidPolicy);
            }
            previous_start = shift.start;
            if shift.start <= through {
                through = through.max(shift.end);
            }
        }
        if through < occupied.end {
            return Err(Denial::OutsideWorkingHours);
        }
        Ok(())
    }
}

fn overlaps(a: TimeWindow, b: TimeWindow) -> bool {
    a.start < b.end && b.start < a.end
}

/// Return the padded conflict window only on success. Supply None for an
/// ineligible actor or absent, inactive or ambiguous ACL. The effective
/// booking tier must include all mandatory approvals. Load complete, unmerged
/// reservations (including holds and expanded exceptions) for the supplied
/// resource and horizon, or return None for unknown or incomplete evidence.
pub fn evaluate<'a>(
    organizer: Actor,
    grant: Option<BookingGrant>,
    policy: &Policy<'_>,
    request: Request,
    approvals: &[Approval],
    now: i64,
    load: impl FnOnce(Resource, TimeWindow) -> Option<Snapshot<'a>>,
) -> Result<TimeWindow, Denial> {
    let resource = policy.window.resource;
    authorize(organizer, resource, grant, request, approvals, now)?;
    let (horizon, occupied) = policy.check_request(request, now)?;
    let snapshot = load(resource, horizon).ok_or(Denial::Unavailable)?;
    if snapshot.resource != resource
        || duration(snapshot.coverage).is_none()
        || snapshot.coverage.start > horizon.start
        || snapshot.coverage.end < horizon.end
        || snapshot.reservations.len() > MAX_BUSY_INTERVALS
    {
        return Err(Denial::Unavailable);
    }

    // A foreign or malformed tail invalidates even an apparent conflict.
    // Count only bookings in this horizon when coverage is wider.
    let mut count = 0_usize;
    let mut conflict = false;
    for busy in snapshot.reservations {
        if busy.resource != resource || duration(busy.window).is_none() {
            return Err(Denial::Unavailable);
        }
        if overlaps(horizon, busy.window) {
            count = count.checked_add(1).ok_or(Denial::BookingLimit)?;
            conflict |= overlaps(occupied, busy.window);
        }
    }
    if count >= policy.max_bookings {
        return Err(Denial::BookingLimit);
    }
    if conflict {
        return Err(Denial::Conflict);
    }
    Ok(occupied)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::resource_booking_itip::ResourceKind;
    use crate::room_equipment_buffer::Reservation;

    const ROOM: Resource = Resource {
        tenant_id: 7,
        resource_id: 42,
        kind: ResourceKind::Room,
    };
    const ORGANIZER: Actor = Actor {
        tenant_id: 7,
        actor_id: 10,
    };
    const NOW: i64 = 100;
    const HORIZON: TimeWindow = window(NOW, NOW + 86_400);
    const OCCUPIED: TimeWindow = window(240, 480);

    const fn window(start: i64, end: i64) -> TimeWindow {
        TimeWindow { start, end }
    }

    const fn booking(start: i64, end: i64) -> Reservation {
        Reservation {
            resource: ROOM,
            window: window(start, end),
        }
    }

    struct Case<'a> {
        organizer: Actor,
        grant: Option<BookingGrant>,
        policy: Policy<'a>,
        request: Request,
        approvals: &'a [Approval],
        now: i64,
    }

    fn grant(tier: ApprovalTier) -> BookingGrant {
        BookingGrant {
            resource: ROOM,
            organizer_id: ORGANIZER.actor_id,
            tier,
            revoked_at: None,
        }
    }

    fn case<'a>() -> Case<'a> {
        Case {
            organizer: ORGANIZER,
            grant: Some(grant(ApprovalTier::Direct)),
            policy: Policy {
                window: WindowPolicy {
                    resource: ROOM,
                    horizon_days: 1,
                    max_duration_minutes: 2,
                    buffer_minutes: 1,
                },
                capacity: 8,
                max_bookings: 3,
                working_hours: &[HORIZON],
            },
            request: Request {
                reservation: booking(300, 420),
                quantity: 8,
            },
            approvals: &[],
            now: NOW,
        }
    }

    impl Case<'_> {
        fn check<'a>(
            &self,
            load: impl FnOnce(Resource, TimeWindow) -> Option<Snapshot<'a>>,
        ) -> Result<TimeWindow, Denial> {
            evaluate(
                self.organizer,
                self.grant,
                &self.policy,
                self.request,
                self.approvals,
                self.now,
                load,
            )
        }

        fn deny_before_load(&self, denial: Denial) {
            let mut loaded = false;
            let result = self.check(|_, _| {
                loaded = true;
                None
            });
            assert!(!loaded);
            assert_eq!(result, Err(denial));
        }

        fn run(&self, reservations: &[Reservation]) -> Result<TimeWindow, Denial> {
            self.check(|resource, coverage| {
                assert_eq!(resource, self.request.reservation.resource);
                assert_eq!(coverage, HORIZON);
                Some(Snapshot {
                    resource,
                    coverage,
                    reservations,
                })
            })
        }
    }

    #[test]
    fn only_a_live_matching_booking_grant_can_probe_availability() {
        let direct = grant(ApprovalTier::Direct);
        for acl in [
            None,
            Some(BookingGrant {
                organizer_id: 11,
                ..direct
            }),
            Some(BookingGrant {
                revoked_at: Some(NOW),
                ..direct
            }),
        ] {
            Case {
                grant: acl,
                ..case()
            }
            .deny_before_load(Denial::Unauthorized);
        }
        for foreign in [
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
            let mut c = case();
            c.request.reservation.resource = foreign;
            c.deny_before_load(Denial::Unauthorized);
            c.grant = Some(BookingGrant {
                resource: foreign,
                ..direct
            });
            c.request.reservation.resource = ROOM;
            c.deny_before_load(Denial::Unauthorized);
        }
        let mut c = case();
        c.organizer.actor_id = 0;
        c.deny_before_load(Denial::Unauthorized);
        c.organizer = Actor {
            tenant_id: 8,
            ..ORGANIZER
        };
        c.deny_before_load(Denial::Unauthorized);
        c.organizer = ORGANIZER;
        c.now = -1;
        c.deny_before_load(Denial::Unauthorized);
    }

    #[test]
    fn even_consistently_invalid_scope_cannot_authorize_a_lookup() {
        for (tenant_id, resource_id, actor_id) in [(0, 42, 10), (7, -1, 10), (7, 42, 0)] {
            let resource = Resource {
                tenant_id,
                resource_id,
                ..ROOM
            };
            let mut c = case();
            c.organizer = Actor {
                tenant_id,
                actor_id,
            };
            c.policy.window.resource = resource;
            c.request.reservation.resource = resource;
            c.grant = Some(BookingGrant {
                resource,
                organizer_id: actor_id,
                ..grant(ApprovalTier::Direct)
            });
            c.deny_before_load(Denial::Unauthorized);
        }
    }

    #[test]
    fn one_gap_per_pair_and_exact_contact_on_both_sides() {
        let mut c = case();
        assert_eq!(c.run(&[booking(200, 240), booking(480, 600)]), Ok(OCCUPIED));
        c.request.quantity = 1;
        for busy in [booking(200, 241), booking(479, 600), booking(300, 420)] {
            assert_eq!(c.run(&[busy]), Err(Denial::Conflict));
        }
        c.policy.window.buffer_minutes = 0;
        assert_eq!(
            c.run(&[booking(100, 300), booking(420, 500)]),
            Ok(window(300, 420))
        );
    }

    #[test]
    fn equipment_units_are_bounded_and_do_not_allow_double_booking() {
        let equipment = Resource {
            kind: ResourceKind::Equipment,
            ..ROOM
        };
        let mut c = case();
        c.policy.window.resource = equipment;
        c.grant = Some(BookingGrant {
            resource: equipment,
            revoked_at: Some(NOW + 1),
            ..grant(ApprovalTier::Direct)
        });
        c.request.reservation.resource = equipment;
        assert_eq!(c.run(&[]), Ok(OCCUPIED));
        for quantity in [0, 9, u32::MAX] {
            c.request.quantity = quantity;
            c.deny_before_load(Denial::CapacityExceeded);
        }
        c.request.quantity = 1;
        assert_eq!(c.run(&[c.request.reservation]), Err(Denial::Conflict));
    }

    #[test]
    fn duration_excludes_padding_but_the_horizon_includes_it() {
        let mut c = case();
        for (start, end) in [(NOW, NOW + 240), (HORIZON.end - 240, HORIZON.end)] {
            c.request.reservation = booking(start + 60, end - 60);
            assert_eq!(c.run(&[]), Ok(window(start, end)));
        }
        for slot in [booking(159, 200), booking(86_400, 86_441)] {
            c.request.reservation = slot;
            c.deny_before_load(Denial::OutsideHorizon);
        }
        c.request.reservation = booking(300, 421);
        c.deny_before_load(Denial::DurationExceeded);
    }

    #[test]
    fn invalid_times_and_overflows_never_reach_the_loader() {
        let mut c = case();
        for slot in [
            booking(-1, 10),
            booking(1, 1),
            booking(20, 10),
            booking(0, i64::MAX),
        ] {
            c.request.reservation = slot;
            c.deny_before_load(Denial::InvalidWindow);
        }
        c.now = 0;
        c.request.reservation = booking(59, 60);
        c.deny_before_load(Denial::OutsideHorizon);
        c.request.reservation = booking(i64::MAX - 1, i64::MAX);
        c.deny_before_load(Denial::TimeOverflow);
        c.now = i64::MAX;
        c.request.reservation = booking(300, 420);
        c.deny_before_load(Denial::TimeOverflow);
    }

    #[test]
    fn shifts_may_touch_but_must_cover_both_margins_and_every_second_between() {
        let mut c = case();
        let shifts = [window(240, 350), window(350, 480)];
        c.policy.working_hours = &shifts;
        assert_eq!(c.run(&[]), Ok(OCCUPIED));
        for hours in [
            &[] as &[TimeWindow],
            &[window(241, 480)],
            &[window(240, 479)],
            &[window(240, 350), window(351, 480)],
        ] {
            let mut closed = case();
            closed.policy.working_hours = hours;
            closed.deny_before_load(Denial::OutsideWorkingHours);
        }
        for tail in [
            window(500, 500),
            window(600, 500),
            window(-1, 1),
            window(150, 200),
        ] {
            let shifts = [OCCUPIED, tail];
            let mut bad = case();
            bad.policy.working_hours = &shifts;
            bad.deny_before_load(Denial::InvalidPolicy);
        }
    }

    #[test]
    fn out_of_range_policy_is_never_clamped() {
        for value in [0, u16::MAX] {
            let mut c = case();
            c.policy.window.horizon_days = value;
            c.deny_before_load(Denial::InvalidPolicy);
        }
        for value in [0, u32::MAX] {
            let mut c = case();
            c.policy.window.max_duration_minutes = value;
            c.deny_before_load(Denial::InvalidPolicy);
            let mut c = case();
            c.policy.capacity = value;
            c.deny_before_load(Denial::InvalidPolicy);
        }
        for value in [0, MAX_BUSY_INTERVALS + 1] {
            let mut c = case();
            c.policy.max_bookings = value;
            c.deny_before_load(Denial::InvalidPolicy);
        }
        let mut c = case();
        c.policy.window.buffer_minutes = MAX_BUFFER_MINUTES + 1;
        c.deny_before_load(Denial::InvalidPolicy);
        let hours = vec![HORIZON; MAX_WINDOWS + 1];
        let mut c = case();
        c.policy.working_hours = &hours;
        c.deny_before_load(Denial::InvalidPolicy);
    }

    fn approval(id: i64) -> Approval {
        Approval {
            actor: Actor {
                actor_id: id,
                ..ORGANIZER
            },
            organizer: ORGANIZER,
            booking: case().request,
            grant: ApprovalGrant {
                resource: ROOM,
                organizer_id: ORGANIZER.actor_id,
                delegate_id: id,
                revoked_at: Some(NOW + 1),
            },
        }
    }

    #[test]
    fn approval_quorum_is_independent_and_cannot_waive_conflicts() {
        let mut c = case();
        c.grant = Some(grant(ApprovalTier::TwoDelegates));
        c.deny_before_load(Denial::ApprovalRequired);
        let first = approval(11);
        c.approvals = std::slice::from_ref(&first);
        c.deny_before_load(Denial::ApprovalRequired);
        let duplicate = [first, first];
        c.approvals = &duplicate;
        c.deny_before_load(Denial::ApprovalRequired);
        let both = [first, approval(12)];
        c.approvals = &both;
        assert_eq!(c.run(&[]), Ok(OCCUPIED));
        assert_eq!(c.run(&[booking(400, 401)]), Err(Denial::Conflict));
        c.grant = None;
        c.deny_before_load(Denial::Unauthorized);
    }

    #[test]
    fn only_current_approvals_for_this_organizer_and_proposal_count() {
        let good = approval(11);
        let mut c = case();
        c.grant = Some(grant(ApprovalTier::OneDelegate));
        c.approvals = std::slice::from_ref(&good);
        assert_eq!(c.run(&[]), Ok(OCCUPIED));

        let changes: &[fn(&mut Approval)] = &[
            |a| *a = approval(0),
            |a| *a = approval(ORGANIZER.actor_id),
            |a| a.actor.tenant_id = 8,
            |a| a.grant.revoked_at = Some(NOW),
            |a| a.grant.delegate_id = 12,
            |a| a.grant.organizer_id = 12,
            |a| a.grant.resource.resource_id = 43,
            |a| a.organizer.actor_id = 12,
            |a| a.booking.quantity = 7,
            |a| a.booking.reservation.window.start = 299,
            |a| a.booking.reservation.resource.tenant_id = 8,
        ];
        for change in changes {
            let mut invalid = good;
            change(&mut invalid);
            let mut denied = case();
            denied.grant = c.grant;
            denied.approvals = std::slice::from_ref(&invalid);
            denied.deny_before_load(Denial::ApprovalRequired);
        }
    }

    #[test]
    fn incomplete_or_corrupt_evidence_masks_conflict_and_quota() {
        let mut c = case();
        c.policy.max_bookings = 1;
        assert_eq!(c.check(|_, _| None), Err(Denial::Unavailable));
        for coverage in [
            OCCUPIED,
            window(-1, HORIZON.end),
            window(0, MAX_SPAN_SECONDS + 1),
        ] {
            let result = c.check(|resource, _| {
                Some(Snapshot {
                    resource,
                    coverage,
                    reservations: &[],
                })
            });
            assert_eq!(result, Err(Denial::Unavailable));
        }
        let foreign = Resource {
            tenant_id: 8,
            ..ROOM
        };
        let result = c.check(|_, coverage| {
            Some(Snapshot {
                resource: foreign,
                coverage,
                reservations: &[],
            })
        });
        assert_eq!(result, Err(Denial::Unavailable));
        let busy = c.request.reservation;
        for tail in [
            Reservation {
                resource: foreign,
                ..busy
            },
            booking(-1, 5),
            booking(510, 510),
            booking(550, 540),
            booking(500, i64::MAX),
        ] {
            assert_eq!(c.run(&[busy, tail]), Err(Denial::Unavailable));
        }
        assert_eq!(
            c.run(&vec![busy; MAX_BUSY_INTERVALS + 1]),
            Err(Denial::Unavailable)
        );
    }

    #[test]
    fn cap_counts_carry_in_and_the_proposal_but_not_expired_bookings() {
        let mut c = case();
        c.policy.max_bookings = 2;
        let reservations = [booking(0, NOW), booking(500, 501)];
        let result = c.check(|resource, _| {
            Some(Snapshot {
                resource,
                coverage: window(0, HORIZON.end),
                reservations: &reservations,
            })
        });
        assert_eq!(result, Ok(OCCUPIED));
        assert_eq!(
            c.run(&[booking(90, NOW + 1), booking(500, 501)]),
            Err(Denial::BookingLimit)
        );
    }
}
