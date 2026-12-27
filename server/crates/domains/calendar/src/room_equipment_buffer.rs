//! Exclusive room and equipment availability in half-open UTC Unix seconds.
//! The caller verifies booking rights and supplies current policy and complete
//! busy time. A preview never reserves a resource. Recheck at commit time.
#![forbid(unsafe_code)]

use crate::org_freebusy::TimeWindow;
use crate::resource_booking_itip::ResourceKind;
use crate::scheduling_engine::MAX_BUSY_INTERVALS;

pub const MAX_ALTERNATIVES: usize = 3;
pub const MAX_BUFFER_MINUTES: u16 = 1440;
// Match the calendar free/busy request horizon.
const MAX_COVERAGE_SECONDS: i64 = 366 * 86_400;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Resource {
    pub tenant_id: i64,
    pub resource_id: i64,
    pub kind: ResourceKind,
}

#[derive(Clone, Copy, Debug)]
pub struct Policy {
    pub resource: Resource,
    /// Seats for a room or units for an equipment reservation. Spare capacity
    /// never authorizes an overlapping reservation.
    pub capacity: u32,
    pub setup_minutes: u16,
    pub teardown_minutes: u16,
}

/// Unbuffered meeting time. No organizer, subject or event ID is needed.
#[derive(Clone, Copy, Debug)]
pub struct Reservation {
    pub resource: Resource,
    pub window: TimeWindow,
}

#[derive(Clone, Copy, Debug)]
pub struct Request {
    pub reservation: Reservation,
    /// Total attendees including the organizer, or required equipment units.
    pub quantity: u32,
}

/// Supply only known coverage for this resource, including holds and expanded
/// exceptions. Include reservations outside the window whose buffers reach
/// into it. An empty slice certifies that the entire window is free.
pub struct Snapshot<'a> {
    pub resource: Resource,
    pub coverage: TimeWindow,
    pub reservations: &'a [Reservation],
}

#[derive(Debug, Eq, PartialEq)]
pub enum Decision {
    /// Includes setup and teardown.
    Available {
        occupied: TimeWindow,
    },
    CapacityExceeded,
    /// Meeting times only, in ascending order, without the buffer margins.
    Conflict {
        alternatives: Vec<TimeWindow>,
    },
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    InvalidScope,
    InvalidPolicy,
    InvalidQuantity,
    InvalidInterval,
    TimeOverflow,
    InsufficientCoverage,
    TooManyReservations,
}

fn duration(window: TimeWindow) -> Result<i64, Error> {
    if window.start >= window.end {
        return Err(Error::InvalidInterval);
    }
    window
        .end
        .checked_sub(window.start)
        .ok_or(Error::TimeOverflow)
}

struct Buffers {
    setup: i64,
    teardown: i64,
}

impl Buffers {
    fn from_policy(policy: &Policy) -> Result<Self, Error> {
        if policy.capacity == 0 {
            return Err(Error::InvalidPolicy);
        }
        let seconds = |minutes: u16| {
            if minutes > MAX_BUFFER_MINUTES {
                return Err(Error::InvalidPolicy);
            }
            i64::from(minutes)
                .checked_mul(60)
                .ok_or(Error::TimeOverflow)
        };
        Ok(Self {
            setup: seconds(policy.setup_minutes)?,
            teardown: seconds(policy.teardown_minutes)?,
        })
    }

    fn occupied(&self, meeting: TimeWindow) -> Result<TimeWindow, Error> {
        duration(meeting)?;
        let occupied = TimeWindow {
            start: meeting
                .start
                .checked_sub(self.setup)
                .ok_or(Error::TimeOverflow)?,
            end: meeting
                .end
                .checked_add(self.teardown)
                .ok_or(Error::TimeOverflow)?,
        };
        duration(occupied)?;
        Ok(occupied)
    }
}

/// Evaluate one resource under the authenticated tenant. A scope mismatch
/// anywhere invalidates the snapshot, even for an unrelated time. Errors
/// authorize no booking and disclose no availability.
pub fn evaluate(
    verified_tenant_id: i64,
    policy: &Policy,
    request: Request,
    snapshot: &Snapshot<'_>,
) -> Result<Decision, Error> {
    let resource = policy.resource;
    if verified_tenant_id <= 0
        || resource.tenant_id != verified_tenant_id
        || resource.resource_id <= 0
        || request.reservation.resource != resource
        || snapshot.resource != resource
    {
        return Err(Error::InvalidScope);
    }
    if snapshot.reservations.len() > MAX_BUSY_INTERVALS {
        return Err(Error::TooManyReservations);
    }
    if snapshot.reservations.iter().any(|r| r.resource != resource) {
        return Err(Error::InvalidScope);
    }
    if request.quantity == 0 {
        return Err(Error::InvalidQuantity);
    }
    let buffers = Buffers::from_policy(policy)?;
    let occupied = buffers.occupied(request.reservation.window)?;
    let coverage = snapshot.coverage;
    if duration(coverage)? > MAX_COVERAGE_SECONDS
        || occupied.start < coverage.start
        || occupied.end > coverage.end
    {
        return Err(Error::InsufficientCoverage);
    }

    // Validate the entire snapshot before returning even the first conflict.
    let busy = snapshot
        .reservations
        .iter()
        .map(|r| buffers.occupied(r.window))
        .collect::<Result<Vec<_>, _>>()?;
    if request.quantity > policy.capacity {
        return Ok(Decision::CapacityExceeded);
    }
    if busy
        .iter()
        .any(|b| occupied.start < b.end && b.start < occupied.end)
    {
        return Ok(Decision::Conflict {
            alternatives: alternatives(busy, occupied, &buffers, coverage.end)?,
        });
    }
    Ok(Decision::Available { occupied })
}

/// Pack the earliest later, mutually disjoint slots of the same duration.
/// Each iteration consumes a busy interval or emits a bounded suggestion.
fn alternatives(
    mut busy: Vec<TimeWindow>,
    occupied: TimeWindow,
    buffers: &Buffers,
    coverage_end: i64,
) -> Result<Vec<TimeWindow>, Error> {
    busy.sort_unstable_by_key(|b| b.start);
    let mut blocks = busy.into_iter().peekable();
    let length = duration(occupied)?;
    let latest = coverage_end
        .checked_sub(length)
        .ok_or(Error::TimeOverflow)?;
    let mut start = occupied.start;
    let mut slots = Vec::with_capacity(MAX_ALTERNATIVES);
    while start <= latest && slots.len() < MAX_ALTERNATIVES {
        let end = start.checked_add(length).ok_or(Error::TimeOverflow)?;
        if let Some(block) = blocks.next_if(|b| b.start < end) {
            start = start.max(block.end);
            continue;
        }
        slots.push(TimeWindow {
            start: start
                .checked_add(buffers.setup)
                .ok_or(Error::TimeOverflow)?,
            end: end
                .checked_sub(buffers.teardown)
                .ok_or(Error::TimeOverflow)?,
        });
        start = end;
    }
    Ok(slots)
}

#[cfg(test)]
mod tests {
    use super::*;

    const ROOM: Resource = Resource {
        tenant_id: 7,
        resource_id: 42,
        kind: ResourceKind::Room,
    };
    const POLICY: Policy = Policy {
        resource: ROOM,
        capacity: 8,
        setup_minutes: 1,
        teardown_minutes: 2,
    };
    const REQUEST: Request = Request {
        reservation: booking(100, 220),
        quantity: 8,
    };

    const fn window(start: i64, end: i64) -> TimeWindow {
        TimeWindow { start, end }
    }

    const fn booking(start: i64, end: i64) -> Reservation {
        Reservation {
            resource: ROOM,
            window: window(start, end),
        }
    }

    fn snapshot(reservations: &[Reservation]) -> Snapshot<'_> {
        Snapshot {
            resource: ROOM,
            coverage: window(-1000, 2000),
            reservations,
        }
    }

    fn check(reservations: &[Reservation]) -> Result<Decision, Error> {
        evaluate(7, &POLICY, REQUEST, &snapshot(reservations))
    }

    #[test]
    fn buffered_contact_is_allowed_but_one_second_of_overlap_is_not() {
        assert_eq!(
            check(&[booking(-200, -80), booking(400, 500)]),
            Ok(Decision::Available {
                occupied: window(40, 340)
            })
        );
        for busy in [
            booking(-200, -79),
            booking(399, 500),
            booking(-100, 900),
            booking(110, 120),
        ] {
            assert!(matches!(check(&[busy]), Ok(Decision::Conflict { .. })));
        }
    }

    #[test]
    fn room_seats_and_equipment_units_are_limits_on_exclusive_reservations() {
        for kind in [ResourceKind::Room, ResourceKind::Equipment] {
            let resource = Resource { kind, ..ROOM };
            let policy = Policy { resource, ..POLICY };
            let reservation = Reservation {
                resource,
                ..REQUEST.reservation
            };
            let evaluate_quantity = |quantity, reservations: &[Reservation]| {
                evaluate(
                    7,
                    &policy,
                    Request {
                        reservation,
                        quantity,
                    },
                    &Snapshot {
                        resource,
                        ..snapshot(reservations)
                    },
                )
            };
            assert_eq!(evaluate_quantity(0, &[]), Err(Error::InvalidQuantity));
            assert!(matches!(
                evaluate_quantity(8, &[]),
                Ok(Decision::Available { .. })
            ));
            assert_eq!(
                evaluate_quantity(9, &[reservation]),
                Ok(Decision::CapacityExceeded)
            );
            assert!(matches!(
                evaluate_quantity(1, &[reservation]),
                Ok(Decision::Conflict { .. })
            ));
        }
    }

    #[test]
    fn alternatives_skip_nested_and_duplicate_blocks_and_fit_exact_gaps() {
        let mut busy = [
            booking(980, 1100),
            booking(370, 500),
            booking(100, 220),
            booking(400, 460),
            booking(100, 220),
        ];
        let expected = Ok(Decision::Conflict {
            alternatives: vec![window(680, 800), window(1280, 1400), window(1580, 1700)],
        });
        assert_eq!(check(&busy), expected);
        busy.reverse();
        assert_eq!(check(&busy), expected);

        let reservations = [REQUEST.reservation];
        let mut evidence = snapshot(&reservations);
        evidence.coverage.end = 639;
        assert_eq!(
            evaluate(7, &POLICY, REQUEST, &evidence),
            Ok(Decision::Conflict {
                alternatives: vec![]
            })
        );
        evidence.coverage.end = 640;
        assert_eq!(
            evaluate(7, &POLICY, REQUEST, &evidence),
            Ok(Decision::Conflict {
                alternatives: vec![window(400, 520)]
            })
        );
    }

    #[test]
    fn zero_buffers_match_a_second_by_second_search() {
        let policy = Policy {
            setup_minutes: 0,
            teardown_minutes: 0,
            ..POLICY
        };
        let request = Request {
            reservation: booking(0, 2),
            ..REQUEST
        };
        for first in -2..=8 {
            for second in -2..=8 {
                let busy = [booking(first, first + 2), booking(second, second + 3)];
                let evidence = Snapshot {
                    coverage: window(0, 12),
                    ..snapshot(&busy)
                };
                let free = |start| {
                    (start..start + 2).all(|t| {
                        busy.iter()
                            .all(|b| !(b.window.start..b.window.end).contains(&t))
                    })
                };
                let expected = if free(0) {
                    Decision::Available {
                        occupied: window(0, 2),
                    }
                } else {
                    let mut alternatives = Vec::new();
                    let mut earliest = 1;
                    for t in 1..=10 {
                        if t >= earliest && free(t) && alternatives.len() < MAX_ALTERNATIVES {
                            alternatives.push(window(t, t + 2));
                            earliest = t + 2;
                        }
                    }
                    Decision::Conflict { alternatives }
                };
                assert_eq!(evaluate(7, &policy, request, &evidence), Ok(expected));
            }
        }
    }

    #[test]
    fn tenant_and_resource_must_match_at_every_boundary() {
        let denied = Err(Error::InvalidScope);
        for tenant in [0, -1, 8] {
            assert_eq!(evaluate(tenant, &POLICY, REQUEST, &snapshot(&[])), denied);
        }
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
            let foreign = Reservation {
                resource,
                ..booking(1200, 1300)
            };
            assert_eq!(check(&[REQUEST.reservation, foreign]), denied);
            let request = Request {
                reservation: foreign,
                ..REQUEST
            };
            assert_eq!(evaluate(7, &POLICY, request, &snapshot(&[])), denied);
            let evidence = Snapshot {
                resource,
                ..snapshot(&[])
            };
            assert_eq!(evaluate(7, &POLICY, REQUEST, &evidence), denied);
            assert_eq!(
                evaluate(7, &Policy { resource, ..POLICY }, REQUEST, &snapshot(&[])),
                denied
            );
        }
    }

    #[test]
    fn invalid_policy_and_incomplete_coverage_cannot_offer_slots() {
        for policy in [
            Policy {
                capacity: 0,
                ..POLICY
            },
            Policy {
                setup_minutes: MAX_BUFFER_MINUTES + 1,
                ..POLICY
            },
            Policy {
                teardown_minutes: u16::MAX,
                ..POLICY
            },
        ] {
            assert_eq!(
                evaluate(7, &policy, REQUEST, &snapshot(&[])),
                Err(Error::InvalidPolicy)
            );
        }
        for coverage in [
            window(41, 340),
            window(40, 339),
            window(0, MAX_COVERAGE_SECONDS + 1),
        ] {
            let evidence = Snapshot {
                coverage,
                ..snapshot(&[])
            };
            assert_eq!(
                evaluate(7, &POLICY, REQUEST, &evidence),
                Err(Error::InsufficientCoverage)
            );
        }
    }

    #[test]
    fn malformed_requests_and_invalid_tails_fail_closed() {
        for (reservation, error) in [
            (booking(5, 5), Error::InvalidInterval),
            (booking(1, 0), Error::InvalidInterval),
            (booking(i64::MIN, 0), Error::TimeOverflow),
            (booking(i64::MIN, i64::MIN + 60), Error::TimeOverflow),
            (booking(0, i64::MAX), Error::TimeOverflow),
            (booking(-1000, i64::MAX - 1000), Error::TimeOverflow),
        ] {
            let request = Request {
                reservation,
                ..REQUEST
            };
            assert_eq!(evaluate(7, &POLICY, request, &snapshot(&[])), Err(error));
            assert_eq!(check(&[REQUEST.reservation, reservation]), Err(error));
        }
    }

    #[test]
    fn reservation_bound_applies_before_deduplication() {
        let mut busy = vec![booking(-200, -80); MAX_BUSY_INTERVALS];
        assert!(matches!(check(&busy), Ok(Decision::Available { .. })));
        busy.push(REQUEST.reservation);
        assert_eq!(check(&busy), Err(Error::TooManyReservations));
    }
}
