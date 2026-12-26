//! Preview one exclusive room booking in half-open UTC Unix seconds.
//! Supply the verified organizer, current room policy and complete busy snapshot
//! (including holds and expanded occurrences). Recheck all evidence and any
//! required approvals in the booking transaction. This preview reserves nothing.
#![forbid(unsafe_code)]

use crate::delegate_acl::{CalendarItem, Delegate, DelegateAcl, MeetingDelivery};
use crate::delegate_booking_audit::Actor;
use crate::org_freebusy::TimeWindow;
use crate::resource_auto_accept::MAX_PRINCIPALS;
use crate::resource_booking_itip::ResourceKind;
use crate::room_equipment_buffer::{self as buffer, Resource, Snapshot};
use std::collections::BTreeSet;

pub const MAX_EQUIPMENT_TAGS: usize = 64;
pub const MAX_TAG_BYTES: usize = 128;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ApprovalTier {
    Direct,
    OneDelegate,
    TwoDelegates,
}

/// The effective grant from trusted policy for this organizer and room.
/// Missing or ambiguous grants must be supplied as `None`.
#[derive(Clone, Copy, Debug)]
pub struct BookingGrant {
    pub resource: Resource,
    pub organizer_id: i64,
    pub tier: ApprovalTier,
    /// First unusable UTC second.
    pub revoked_at: Option<i64>,
}

#[derive(Clone, Copy, Debug)]
pub struct RoomDelegate {
    pub resource: Resource,
    pub grant: Delegate,
}

pub struct Policy<'a> {
    /// Apply these setup and teardown margins to every meeting in the room.
    pub room: buffer::Policy,
    pub equipment: &'a BTreeSet<String>,
    pub owner_id: i64,
    pub delegates: &'a [RoomDelegate],
}

pub struct Request<'a> {
    /// Unbuffered interval and total attendance including the organizer.
    pub booking: buffer::Request,
    /// Exact, case-sensitive directory tags, as in `room_policy::RoomFilter`.
    pub required_equipment: &'a BTreeSet<String>,
    pub is_private: bool,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    InvalidScope,
    Unauthorized,
    InvalidEquipment,
    InvalidDelegates,
    Availability(buffer::Error),
}

impl From<buffer::Error> for Error {
    fn from(error: buffer::Error) -> Self {
        match error {
            buffer::Error::InvalidScope => Self::InvalidScope,
            other => Self::Availability(other),
        }
    }
}

#[derive(Debug, Eq, PartialEq)]
#[must_use]
pub enum Decision {
    /// Direct booking is eligible for the entire buffered interval.
    Available {
        occupied: TimeWindow,
    },
    /// Still unbooked. Require this many distinct approvals from the listed
    /// actors. IDs are for internal routing only.
    RequestApproval {
        occupied: TimeWindow,
        required: usize,
        delegates: Vec<i64>,
    },
    InsufficientDelegates,
    CapacityExceeded,
    MissingEquipment,
    /// Later meeting times without margins. Each needs a fresh decision.
    Conflict {
        alternatives: Vec<TimeWindow>,
    },
}

// Exact directory keys must not differ only by hidden characters. Unicode
// 17.0 Cf, Default_Ignorable_Code_Point, line/paragraph separators and
// braille blank, in addition to the Cc controls covered by is_control.
fn invalid_tag_char(c: char) -> bool {
    c.is_control()
        || matches!(
            c,
            '\u{00ad}'
                | '\u{034f}'
                | '\u{0600}'..='\u{0605}'
                | '\u{061c}'
                | '\u{06dd}'
                | '\u{070f}'
                | '\u{0890}'..='\u{0891}'
                | '\u{08e2}'
                | '\u{115f}'..='\u{1160}'
                | '\u{17b4}'..='\u{17b5}'
                | '\u{180b}'..='\u{180f}'
                | '\u{200b}'..='\u{200f}'
                | '\u{2028}'..='\u{202e}'
                | '\u{2060}'..='\u{206f}'
                | '\u{2800}'
                | '\u{3164}'
                | '\u{fe00}'..='\u{fe0f}'
                | '\u{feff}'
                | '\u{ffa0}'
                | '\u{fff0}'..='\u{fffb}'
                | '\u{110bd}'
                | '\u{110cd}'
                | '\u{13430}'..='\u{1343f}'
                | '\u{1bca0}'..='\u{1bca3}'
                | '\u{1d173}'..='\u{1d17a}'
                | '\u{e0000}'..='\u{e0fff}'
        )
}

fn validate_tags(tags: &BTreeSet<String>) -> Result<(), Error> {
    if tags.len() > MAX_EQUIPMENT_TAGS
        || tags.iter().any(|tag| {
            tag.is_empty()
                || tag.len() > MAX_TAG_BYTES
                || tag.trim() != tag
                || tag.chars().any(invalid_tag_char)
        })
    {
        return Err(Error::InvalidEquipment);
    }
    Ok(())
}

impl Policy<'_> {
    fn delegate_acl(&self) -> Result<DelegateAcl, Error> {
        if self.delegates.len() > MAX_PRINCIPALS {
            return Err(Error::InvalidDelegates);
        }
        if self
            .delegates
            .iter()
            .any(|d| d.resource != self.room.resource)
        {
            return Err(Error::InvalidScope);
        }
        DelegateAcl::new(self.owner_id, self.delegates.iter().map(|d| d.grant))
            .map_err(|_| Error::InvalidDelegates)
    }
}

/// Resolve against trusted state at `now` (UTC Unix seconds). Neither a
/// delegate role nor a request field grants booking rights. Errors disclose
/// no slots. No approval tier can waive room eligibility or exclusivity.
pub fn resolve(
    organizer: Actor,
    grant: Option<BookingGrant>,
    policy: &Policy<'_>,
    request: &Request<'_>,
    snapshot: &Snapshot<'_>,
    now: i64,
) -> Result<Decision, Error> {
    let room = policy.room.resource;
    if organizer.tenant_id <= 0
        || organizer.actor_id <= 0
        || organizer.tenant_id != room.tenant_id
        || room.resource_id <= 0
        || room.kind != ResourceKind::Room
    {
        return Err(Error::InvalidScope);
    }
    let grant = grant.ok_or(Error::Unauthorized)?;
    if grant.resource != room
        || grant.organizer_id != organizer.actor_id
        || grant.revoked_at.is_some_and(|end| now >= end)
    {
        return Err(Error::Unauthorized);
    }

    validate_tags(policy.equipment)?;
    validate_tags(request.required_equipment)?;
    let acl = policy.delegate_acl()?;
    // Validate the entire snapshot, including unrelated and trailing rows,
    // before returning any decision or suggesting a different time.
    let availability =
        buffer::evaluate(organizer.tenant_id, &policy.room, request.booking, snapshot)?;
    if !request.required_equipment.is_subset(policy.equipment) {
        return Ok(Decision::MissingEquipment);
    }
    let occupied = match availability {
        buffer::Decision::CapacityExceeded => return Ok(Decision::CapacityExceeded),
        buffer::Decision::Conflict { alternatives } => {
            return Ok(Decision::Conflict { alternatives });
        }
        buffer::Decision::Available { occupied } => occupied,
    };

    let required = match grant.tier {
        ApprovalTier::Direct => return Ok(Decision::Available { occupied }),
        ApprovalTier::OneDelegate => 1,
        ApprovalTier::TwoDelegates => 2,
    };
    let item = CalendarItem {
        created_by: organizer.actor_id,
        is_private: request.is_private,
        subject: "",
        body: "",
        location: "",
    };
    let mut delegates = acl
        .route_meeting_request(MeetingDelivery::DelegatesOnly, item, now)
        .delegates;
    delegates.retain(|&id| id != organizer.actor_id);
    if delegates.len() < required {
        return Ok(Decision::InsufficientDelegates);
    }
    Ok(Decision::RequestApproval {
        occupied,
        required,
        delegates,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::delegate_acl::DelegateRole;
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
    const DIRECT: BookingGrant = BookingGrant {
        resource: ROOM,
        organizer_id: ORGANIZER.actor_id,
        tier: ApprovalTier::Direct,
        revoked_at: None,
    };
    const OCCUPIED: TimeWindow = TimeWindow { start: 0, end: 300 };
    static EMPTY: BTreeSet<String> = BTreeSet::new();

    fn booking(start: i64, end: i64) -> Reservation {
        Reservation {
            resource: ROOM,
            window: TimeWindow { start, end },
        }
    }

    fn editor(actor_id: i64) -> RoomDelegate {
        RoomDelegate {
            resource: ROOM,
            grant: Delegate {
                actor_id,
                role: DelegateRole::Editor,
                can_view_private_items: true,
                receive_copies_of_meeting_messages: true,
                revoked_at: None,
            },
        }
    }

    struct Case<'a> {
        organizer: Actor,
        grant: Option<BookingGrant>,
        policy: Policy<'a>,
        request: Request<'a>,
        snapshot: Snapshot<'a>,
    }

    impl Case<'_> {
        fn check(&self) -> Result<Decision, Error> {
            resolve(
                self.organizer,
                self.grant,
                &self.policy,
                &self.request,
                &self.snapshot,
                0,
            )
        }
    }

    fn case<'a>() -> Case<'a> {
        Case {
            organizer: ORGANIZER,
            grant: Some(DIRECT),
            policy: Policy {
                room: buffer::Policy {
                    resource: ROOM,
                    capacity: 8,
                    setup_minutes: 1,
                    teardown_minutes: 2,
                },
                equipment: &EMPTY,
                owner_id: 1,
                delegates: &[],
            },
            request: Request {
                booking: buffer::Request {
                    reservation: booking(60, 180),
                    quantity: 8,
                },
                required_equipment: &EMPTY,
                is_private: false,
            },
            snapshot: Snapshot {
                resource: ROOM,
                coverage: TimeWindow { start: 0, end: 600 },
                reservations: &[],
            },
        }
    }

    #[test]
    fn both_margins_allow_contact_but_one_second_blocks_the_room() {
        let touching = [booking(-200, -120), booking(360, 420)];
        let mut c = case();
        c.snapshot.reservations = &touching;
        assert_eq!(c.check(), Ok(Decision::Available { occupied: OCCUPIED }));
        for busy in [booking(-200, -119), booking(359, 420), booking(90, 100)] {
            let mut c = case();
            c.request.booking.quantity = 1;
            c.snapshot.reservations = std::slice::from_ref(&busy);
            assert!(matches!(c.check(), Ok(Decision::Conflict { .. })));
        }
    }

    #[test]
    fn alternatives_are_unbuffered_and_never_bypass_approval() {
        let busy = [booking(60, 180)];
        let delegates = [editor(2)];
        let mut c = case();
        c.snapshot.reservations = &busy;
        c.policy.delegates = &delegates;
        c.grant = Some(BookingGrant {
            tier: ApprovalTier::OneDelegate,
            ..DIRECT
        });
        let later = booking(360, 480);
        assert_eq!(
            c.check(),
            Ok(Decision::Conflict {
                alternatives: vec![later.window]
            })
        );
        c.request.booking.reservation = later;
        assert_eq!(
            c.check(),
            Ok(Decision::RequestApproval {
                occupied: TimeWindow {
                    start: 300,
                    end: 600
                },
                required: 1,
                delegates: vec![2],
            })
        );
    }

    #[test]
    fn exact_equipment_and_seat_limits_gate_availability() {
        let inventory = BTreeSet::from(["screen".into(), "camera".into()]);
        let required = BTreeSet::from(["screen".into()]);
        let missing = BTreeSet::from(["screen".into(), "Camera".into()]);
        let mut c = case();
        c.policy.equipment = &inventory;
        c.request.required_equipment = &required;
        assert_eq!(c.check(), Ok(Decision::Available { occupied: OCCUPIED }));
        c.request.booking.quantity = 9;
        assert_eq!(c.check(), Ok(Decision::CapacityExceeded));
        c.request.booking.quantity = 0;
        assert_eq!(
            c.check(),
            Err(Error::Availability(buffer::Error::InvalidQuantity))
        );
        c.request.booking.quantity = 8;
        c.request.required_equipment = &missing;
        assert_eq!(c.check(), Ok(Decision::MissingEquipment));
    }

    #[test]
    fn malformed_and_oversized_equipment_on_either_side_fails_closed() {
        let hidden = [
            '\u{00ad}',
            '\u{034f}',
            '\u{061c}',
            '\u{180e}',
            '\u{2800}',
            '\u{fe0f}',
            '\u{feff}',
            '\u{13430}',
            '\u{e007f}',
            '\u{e0100}',
        ]
        .into_iter()
        .chain('\u{200b}'..='\u{200f}')
        .chain('\u{2028}'..='\u{202e}')
        .chain('\u{2060}'..='\u{206f}');
        for tags in [
            BTreeSet::from([String::new()]),
            BTreeSet::from([" screen".into()]),
            BTreeSet::from(["a\0b".into()]),
            BTreeSet::from(["x".repeat(MAX_TAG_BYTES + 1)]),
            (0..=MAX_EQUIPMENT_TAGS).map(|i| i.to_string()).collect(),
        ]
        .into_iter()
        .chain(hidden.map(|ch| BTreeSet::from([format!("scr{ch}een")])))
        {
            let mut c = case();
            c.request.required_equipment = &tags;
            assert_eq!(c.check(), Err(Error::InvalidEquipment));
            c.request.required_equipment = &EMPTY;
            c.policy.equipment = &tags;
            assert_eq!(c.check(), Err(Error::InvalidEquipment));
        }
        assert_eq!(validate_tags(&BTreeSet::from(["投影仪 4K".into()])), Ok(()));
    }

    #[test]
    fn tiers_count_only_independent_live_editors_with_private_access() {
        let mut revoked = editor(3);
        revoked.grant.revoked_at = Some(0);
        let mut reviewer = editor(4);
        reviewer.grant.role = DelegateRole::Reviewer;
        let mut opted_out = editor(5);
        opted_out.grant.receive_copies_of_meeting_messages = false;
        let mut public_only = editor(6);
        public_only.grant.can_view_private_items = false;
        let delegates = [
            editor(10),
            editor(7),
            revoked,
            reviewer,
            opted_out,
            public_only,
        ];
        let mut c = case();
        c.policy.delegates = &delegates;
        c.grant = Some(BookingGrant {
            tier: ApprovalTier::TwoDelegates,
            ..DIRECT
        });
        assert_eq!(
            c.check(),
            Ok(Decision::RequestApproval {
                occupied: OCCUPIED,
                required: 2,
                delegates: vec![6, 7],
            })
        );
        c.request.is_private = true;
        assert_eq!(c.check(), Ok(Decision::InsufficientDelegates));
        c.grant = Some(BookingGrant {
            tier: ApprovalTier::OneDelegate,
            ..DIRECT
        });
        assert_eq!(
            c.check(),
            Ok(Decision::RequestApproval {
                occupied: OCCUPIED,
                required: 1,
                delegates: vec![7],
            })
        );
        c.policy.delegates = &[];
        assert_eq!(c.check(), Ok(Decision::InsufficientDelegates));
    }

    #[test]
    fn no_implicit_booking_rights_or_ambiguous_delegations() {
        let delegates = [editor(10)];
        let mut c = case();
        c.policy.delegates = &delegates;
        for grant in [
            None,
            Some(BookingGrant {
                organizer_id: 11,
                ..DIRECT
            }),
            Some(BookingGrant {
                revoked_at: Some(0),
                ..DIRECT
            }),
        ] {
            c.grant = grant;
            assert_eq!(c.check(), Err(Error::Unauthorized));
        }
        for invalid in [vec![editor(2), editor(2)], vec![editor(1)]] {
            let mut c = case();
            c.policy.delegates = &invalid;
            assert_eq!(c.check(), Err(Error::InvalidDelegates));
        }
    }

    #[test]
    fn delegate_limit_applies_to_distinct_valid_grants() {
        let mut delegates: Vec<_> = (20..).take(MAX_PRINCIPALS).map(editor).collect();
        let mut c = case();
        c.policy.delegates = &delegates;
        assert_eq!(c.check(), Ok(Decision::Available { occupied: OCCUPIED }));
        delegates.push(editor(2));
        let mut c = case();
        c.policy.delegates = &delegates;
        assert_eq!(c.check(), Err(Error::InvalidDelegates));
    }

    #[test]
    fn matching_equipment_mailbox_ids_do_not_make_a_room() {
        let resource = Resource {
            kind: ResourceKind::Equipment,
            ..ROOM
        };
        let mut c = case();
        c.policy.room.resource = resource;
        c.request.booking.reservation.resource = resource;
        c.snapshot.resource = resource;
        c.grant = Some(BookingGrant { resource, ..DIRECT });
        assert_eq!(c.check(), Err(Error::InvalidScope));
    }

    #[test]
    fn scope_is_checked_even_after_a_conflict_and_for_unused_delegates() {
        let mut c = case();
        c.organizer.tenant_id = 8;
        assert_eq!(c.check(), Err(Error::InvalidScope));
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
            let mut c = case();
            c.grant = Some(BookingGrant { resource, ..DIRECT });
            assert_eq!(c.check(), Err(Error::Unauthorized));
            let mut c = case();
            let delegates = [RoomDelegate {
                resource,
                ..editor(2)
            }];
            c.policy.delegates = &delegates;
            assert_eq!(c.check(), Err(Error::InvalidScope));
            let mut c = case();
            let busy = [
                booking(60, 180),
                Reservation {
                    resource,
                    ..booking(700, 800)
                },
            ];
            c.snapshot.reservations = &busy;
            assert_eq!(c.check(), Err(Error::InvalidScope));
        }
    }

    #[test]
    fn invalid_times_overflow_and_incomplete_coverage_never_yield_slots() {
        let mut c = case();
        c.snapshot.coverage.start = 1;
        assert_eq!(
            c.check(),
            Err(Error::Availability(buffer::Error::InsufficientCoverage))
        );
        for (bad, error) in [
            (booking(1, 1), buffer::Error::InvalidInterval),
            (booking(1, 0), buffer::Error::InvalidInterval),
            (booking(i64::MIN, i64::MIN + 1), buffer::Error::TimeOverflow),
            (booking(i64::MAX - 1, i64::MAX), buffer::Error::TimeOverflow),
        ] {
            let mut c = case();
            let busy = [booking(60, 180), bad];
            c.snapshot.reservations = &busy;
            assert_eq!(c.check(), Err(Error::Availability(error)));
            c.snapshot.reservations = &[];
            c.request.booking.reservation = bad;
            assert_eq!(c.check(), Err(Error::Availability(error)));
        }
    }
}
