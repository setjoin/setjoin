//! Stage B (#1044). Preflight one room or equipment mutation against live server
//! evidence. Recheck under the reducer's lock on every attempt. A returned key
//! identifies the stored component only and conveys no reusable authority.
//! Reject mixed patches, duplicate properties and unresolved recurrence IDs
//! before calling. Times and exclusive cutoffs are UTC Unix seconds.
#![forbid(unsafe_code)]

use crate::delegate_booking_audit::Actor;
use crate::delegate_uid_guard::Scope as OwnerScope;
use crate::ical_uid_dedup::{RecurrenceId, MAX_UID_BYTES};
use crate::org_freebusy::TimeWindow;
use crate::resource_conflict_window_guard::{self as conflict, Denial, Policy};
use crate::room_conflict_resolver::BookingGrant;
use crate::room_equipment_buffer::{Request, Resource, Snapshot};
use std::fmt;

const UTC_SECONDS: std::ops::RangeInclusive<i64> = 0..=253_402_300_799;

/// Rotate the owner generation on resource reassignment, ACL or policy changes.
#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Scope {
    pub owner: OwnerScope,
    pub resource: Resource,
}

/// Preserve the provenance of each independent policy and grant read.
#[derive(Clone, Copy)]
pub struct Scoped<T> {
    pub scope: Scope,
    pub value: T,
}

#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Key<'a> {
    pub scope: Scope,
    pub event_id: i64,
    pub organizer_id: i64,
    /// Positive server revision of the proposal, advanced on every change.
    pub revision: i64,
    pub uid: &'a str,
    /// None for the master. Moves keep the original start and value type.
    pub recurrence_id: Option<RecurrenceId>,
}

impl fmt::Debug for Key<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Key").finish_non_exhaustive()
    }
}

impl Key<'_> {
    fn valid(self) -> bool {
        let owner = self.scope.owner;
        let calendar = owner.calendar;
        let resource = self.scope.resource;
        calendar.tenant_id > 0
            && calendar.owner_mailbox_id > 0
            && calendar.calendar_id > 0
            && owner.owner_id > 0
            && owner.generation > 0
            && resource.tenant_id == calendar.tenant_id
            && resource.resource_id > 0
            && self.event_id > 0
            && self.organizer_id > 0
            && self.revision > 0
            && valid_uid(self.uid)
            && match self.recurrence_id {
                None => true,
                Some(RecurrenceId::Date(t)) => UTC_SECONDS.contains(&t) && t % 86_400 == 0,
                Some(RecurrenceId::DateTime(t)) => UTC_SECONDS.contains(&t),
            }
    }
}

// Match delegate UID admission. Never normalize opaque text to obtain a match.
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

#[derive(Clone, Copy, Eq, PartialEq)]
pub enum Role {
    Organizer,
    Attendee,
}

/// Effective permission on the active component, including its master. Resolve
/// original instance membership and organizer from storage, even after a move.
#[derive(Clone, Copy)]
pub struct Access<'a> {
    pub key: Key<'a>,
    pub member: Actor,
    pub role: Role,
    /// Earliest expiry or revocation. None means an open-ended live grant.
    pub valid_until: Option<i64>,
}

/// Verified affirmative decision and independently loaded current approval
/// grant. Use the earlier of grant expiry and revocation for grant.revoked_at.
#[derive(Clone, Copy)]
pub struct Approval<'a> {
    pub key: Key<'a>,
    pub grant_scope: Scope,
    pub decision: conflict::Approval,
    pub expires_at: i64,
}

/// The original query key identifies the only component that could be
/// excluded from this read. Never relabel cached results for another request.
pub struct Availability<'a> {
    pub key: Key<'a>,
    pub busy: Snapshot<'a>,
}

/// Authenticated member and current resource binding, independent of the target.
/// Pass None for absent, ambiguous, incomplete, inactive or cancelled access.
pub struct Context<'a> {
    pub actor: Actor,
    pub scope: Scope,
    pub access: Option<Access<'a>>,
    pub now: i64,
}

impl<'a> Context<'a> {
    fn authorize(&self, target: Key<'_>, role: Role) -> Result<Key<'a>, Denial> {
        let access = self.access.ok_or(Denial::Unauthorized)?;
        let key = access.key;
        if !key.valid()
            || key.scope != self.scope
            || key != target
            || self.actor.tenant_id != self.scope.resource.tenant_id
            || self.actor.actor_id <= 0
            || self.actor != access.member
            || access.role != role
            || (self.actor.actor_id == key.organizer_id) != (role == Role::Organizer)
            || !UTC_SECONDS.contains(&self.now)
            || access.valid_until.is_some_and(|end| !self.live(end))
        {
            return Err(Denial::Unauthorized);
        }
        Ok(key)
    }

    fn live(&self, end: i64) -> bool {
        UTC_SECONDS.contains(&end) && self.now < end
    }

    /// Cancel this component only. Attendee declines never cancel a booking.
    pub fn cancel(&self, target: Key<'_>) -> Result<Key<'a>, Denial> {
        self.authorize(target, Role::Organizer)
    }

    /// Only the caller's own attendance status may change.
    pub fn reply(&self, target: Key<'_>, attendee_id: i64) -> Result<Key<'a>, Denial> {
        let key = self.authorize(target, Role::Attendee)?;
        if attendee_id != self.actor.actor_id {
            return Err(Denial::Unauthorized);
        }
        Ok(key)
    }

    /// Reserve or move one occurrence. Supply one effective booking grant or
    /// None on uncertainty. Load complete, unmerged holds and reservations for
    /// the entire horizon, excluding only the exact component being replaced.
    /// Include expanded siblings and exceptions. Return None on partial reads.
    pub fn book<'b>(
        &self,
        target: Key<'_>,
        request: Request,
        policy: &Scoped<Policy<'_>>,
        grant: Option<Scoped<BookingGrant>>,
        approvals: &[Approval<'_>],
        load: impl FnOnce(Key<'a>, TimeWindow) -> Option<Availability<'b>>,
    ) -> Result<Key<'a>, Denial> {
        let key = self.authorize(target, Role::Organizer)?;
        let grant = grant.ok_or(Denial::Unauthorized)?;
        if policy.scope != self.scope
            || policy.value.window.resource != self.scope.resource
            || grant.scope != self.scope
            || grant.value.revoked_at.is_some_and(|end| !self.live(end))
        {
            return Err(Denial::Unauthorized);
        }
        if !UTC_SECONDS.contains(&request.reservation.window.end) {
            return Err(Denial::InvalidWindow);
        }

        // The shared checker enforces the exact tier, distinct non-self
        // approvers, live delegate rights, resource, interval and quantity.
        if approvals.len() > 2 {
            return Err(Denial::ApprovalRequired);
        }
        let mut decisions = Vec::with_capacity(approvals.len());
        for approval in approvals {
            if approval.key != key
                || approval.grant_scope != self.scope
                || !self.live(approval.expires_at)
                || approval
                    .decision
                    .grant
                    .revoked_at
                    .is_some_and(|end| !self.live(end))
            {
                return Err(Denial::ApprovalRequired);
            }
            decisions.push(approval.decision);
        }

        conflict::evaluate(
            self.actor,
            Some(grant.value),
            &policy.value,
            request,
            &decisions,
            self.now,
            |_, horizon| {
                let read = load(key, horizon)?;
                (read.key == key).then_some(read.busy)
            },
        )?;
        Ok(key)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::freebusy_cache_guard::CalendarScope;
    use crate::resource_book_window::Policy as WindowPolicy;
    use crate::resource_booking_itip::ResourceKind;
    use crate::room_conflict_resolver::ApprovalTier;
    use crate::room_equipment_buffer::Reservation;

    const NOW: i64 = 100;
    const HORIZON: TimeWindow = window(NOW, NOW + 86_400);
    const ORGANIZER: Actor = actor(11);
    const SCOPE: Scope = Scope {
        owner: OwnerScope {
            calendar: CalendarScope {
                tenant_id: 7,
                owner_mailbox_id: 8,
                calendar_id: 9,
            },
            owner_id: 10,
            generation: 5,
        },
        resource: Resource {
            tenant_id: 7,
            resource_id: 42,
            kind: ResourceKind::Room,
        },
    };
    const KEY: Key<'static> = Key {
        scope: SCOPE,
        event_id: 123,
        organizer_id: ORGANIZER.actor_id,
        revision: 2,
        uid: "Case-Sensitive",
        recurrence_id: Some(RecurrenceId::DateTime(86_400)),
    };

    const fn actor(actor_id: i64) -> Actor {
        Actor {
            tenant_id: 7,
            actor_id,
        }
    }

    const fn window(start: i64, end: i64) -> TimeWindow {
        TimeWindow { start, end }
    }

    fn access(key: Key<'_>) -> Access<'_> {
        Access {
            key,
            member: ORGANIZER,
            role: Role::Organizer,
            valid_until: Some(NOW + 1),
        }
    }

    fn context(key: Key<'_>) -> Context<'_> {
        Context {
            scope: key.scope,
            actor: ORGANIZER,
            access: Some(access(key)),
            now: NOW,
        }
    }

    struct Case {
        context: Context<'static>,
        target: Key<'static>,
        request: Request,
        policy: Scoped<Policy<'static>>,
        grant: Scoped<BookingGrant>,
    }

    impl Case {
        fn new(target: Key<'static>, tier: ApprovalTier) -> Self {
            let scope = target.scope;
            let resource = scope.resource;
            Self {
                context: context(target),
                target,
                request: Request {
                    reservation: Reservation {
                        resource,
                        window: window(300, 420),
                    },
                    quantity: 2,
                },
                policy: Scoped {
                    scope,
                    value: Policy {
                        window: WindowPolicy {
                            resource,
                            horizon_days: 1,
                            max_duration_minutes: 2,
                            buffer_minutes: 0,
                        },
                        capacity: 2,
                        max_bookings: 4,
                        working_hours: &[HORIZON],
                    },
                },
                grant: Scoped {
                    scope,
                    value: BookingGrant {
                        resource,
                        organizer_id: ORGANIZER.actor_id,
                        tier,
                        revoked_at: Some(NOW + 1),
                    },
                },
            }
        }

        fn approval(&self, delegate_id: i64) -> Approval<'static> {
            Approval {
                key: self.target,
                grant_scope: self.context.scope,
                decision: conflict::Approval {
                    actor: actor(delegate_id),
                    organizer: ORGANIZER,
                    booking: self.request,
                    grant: conflict::ApprovalGrant {
                        resource: self.context.scope.resource,
                        organizer_id: ORGANIZER.actor_id,
                        delegate_id,
                        revoked_at: Some(NOW + 1),
                    },
                },
                expires_at: NOW + 1,
            }
        }

        fn run<'b>(
            &self,
            approvals: &[Approval<'_>],
            load: impl FnOnce(Key<'static>, TimeWindow) -> Option<Availability<'b>>,
        ) -> Result<Key<'static>, Denial> {
            self.context.book(
                self.target,
                self.request,
                &self.policy,
                Some(self.grant),
                approvals,
                load,
            )
        }

        fn deny_before_load(&self, approvals: &[Approval<'_>], reason: Denial) {
            let mut loaded = false;
            let result = self.run(approvals, |_, _| {
                loaded = true;
                None
            });
            assert!(!loaded);
            assert_eq!(result, Err(reason));
        }

        fn check(
            &self,
            approvals: &[Approval<'_>],
            busy: &[Reservation],
        ) -> Result<Key<'static>, Denial> {
            self.run(approvals, |key, horizon| {
                assert_eq!(key, self.target);
                assert_eq!(horizon, HORIZON);
                Some(snapshot(key, busy))
            })
        }
    }

    fn snapshot<'a>(key: Key<'a>, reservations: &'a [Reservation]) -> Availability<'a> {
        Availability {
            key,
            busy: Snapshot {
                resource: key.scope.resource,
                coverage: HORIZON,
                reservations,
            },
        }
    }

    #[test]
    fn both_kinds_are_exclusive_but_touching_intervals_are_free() {
        for kind in [ResourceKind::Room, ResourceKind::Equipment] {
            let mut key = KEY;
            key.scope.resource.kind = kind;
            let mut case = Case::new(key, ApprovalTier::Direct);
            let busy = |start, end| Reservation {
                resource: key.scope.resource,
                window: window(start, end),
            };
            assert_eq!(case.check(&[], &[busy(100, 300), busy(420, 421)]), Ok(key));
            for row in [
                busy(299, 301),
                busy(419, 420),
                busy(300, 420),
                busy(200, 500),
                busy(350, 360),
            ] {
                assert_eq!(case.check(&[], &[row]), Err(Denial::Conflict));
            }
            case.policy.value.window.buffer_minutes = 1;
            assert_eq!(case.check(&[], &[busy(239, 240), busy(480, 481)]), Ok(key));
            assert_eq!(case.check(&[], &[busy(240, 241)]), Err(Denial::Conflict));
        }
    }

    #[test]
    fn incomplete_or_malformed_busy_evidence_never_yields_a_decision() {
        let case = Case::new(KEY, ApprovalTier::Direct);
        assert_eq!(case.run(&[], |_, _| None), Err(Denial::Unavailable));
        let mut partial = snapshot(KEY, &[]);
        partial.busy.coverage.end -= 1;
        assert_eq!(
            case.run(&[], |_, _| Some(partial)),
            Err(Denial::Unavailable)
        );
        let overlap = case.request.reservation;
        let mut foreign = overlap;
        foreign.resource.tenant_id += 1;
        for tail in [
            foreign,
            Reservation {
                window: window(500, 500),
                ..overlap
            },
            Reservation {
                window: window(501, 500),
                ..overlap
            },
        ] {
            assert_eq!(case.check(&[], &[overlap, tail]), Err(Denial::Unavailable));
        }
    }

    #[test]
    fn invalid_windows_and_excess_quantity_fail_before_loading() {
        for slot in [
            window(300, 300),
            window(400, 300),
            window(-1, 10),
            window(1, i64::MAX),
        ] {
            let mut case = Case::new(KEY, ApprovalTier::Direct);
            case.request.reservation.window = slot;
            case.deny_before_load(&[], Denial::InvalidWindow);
        }
        for quantity in [0, 3] {
            let mut case = Case::new(KEY, ApprovalTier::Direct);
            case.request.quantity = quantity;
            case.deny_before_load(&[], Denial::CapacityExceeded);
        }
    }

    #[test]
    fn only_an_invited_attendee_can_change_their_own_response() {
        let mut case = Case::new(KEY, ApprovalTier::Direct);
        assert_eq!(case.context.cancel(KEY), Ok(KEY));
        assert_eq!(
            case.context.reply(KEY, ORGANIZER.actor_id),
            Err(Denial::Unauthorized)
        );
        let attendee = actor(12);
        case.context.actor = attendee;
        case.context.access = Some(Access {
            member: attendee,
            role: Role::Attendee,
            ..access(KEY)
        });
        assert_eq!(case.context.reply(KEY, 12), Ok(KEY));
        for other in [0, -1, 11, 13] {
            assert_eq!(case.context.reply(KEY, other), Err(Denial::Unauthorized));
        }
        assert_eq!(case.context.cancel(KEY), Err(Denial::Unauthorized));
        case.deny_before_load(&[], Denial::Unauthorized);
        case.context.actor = actor(13);
        assert_eq!(case.context.reply(KEY, 13), Err(Denial::Unauthorized));
        case.context.actor = attendee;
        case.context.access = Some(Access {
            member: attendee,
            ..access(KEY)
        });
        case.deny_before_load(&[], Denial::Unauthorized);
    }

    #[test]
    fn missing_foreign_and_expired_authority_cannot_probe_busy_time() {
        let mut case = Case::new(KEY, ApprovalTier::Direct);
        for grant in [
            None,
            Some(Access {
                valid_until: Some(NOW),
                ..access(KEY)
            }),
            Some(Access {
                valid_until: Some(i64::MAX),
                ..access(KEY)
            }),
            Some(Access {
                member: actor(12),
                ..access(KEY)
            }),
        ] {
            case.context.access = grant;
            case.deny_before_load(&[], Denial::Unauthorized);
        }
        for member in [
            actor(0),
            actor(-1),
            Actor {
                tenant_id: 6,
                ..ORGANIZER
            },
        ] {
            case.context.actor = member;
            case.context.access = Some(Access {
                member,
                ..access(KEY)
            });
            case.deny_before_load(&[], Denial::Unauthorized);
        }
        case.context = context(KEY);
        assert_eq!(
            case.context
                .book(KEY, case.request, &case.policy, None, &[], |_, _| None),
            Err(Denial::Unauthorized)
        );
        case.grant.value.revoked_at = Some(NOW);
        case.deny_before_load(&[], Denial::Unauthorized);
    }

    #[test]
    fn matching_but_nonpositive_identifiers_and_generations_are_invalid() {
        for bad in [0, -1] {
            let mut keys = [KEY; 9];
            keys[0].scope.owner.calendar.tenant_id = bad;
            keys[0].scope.resource.tenant_id = bad;
            keys[1].scope.owner.calendar.owner_mailbox_id = bad;
            keys[2].scope.owner.calendar.calendar_id = bad;
            keys[3].scope.owner.owner_id = bad;
            keys[4].scope.owner.generation = bad;
            keys[5].scope.resource.resource_id = bad;
            keys[6].event_id = bad;
            keys[7].organizer_id = bad;
            keys[8].revision = bad;
            for key in keys {
                assert!(!key.valid());
                assert_eq!(context(key).cancel(key), Err(Denial::Unauthorized));
            }
        }
    }

    #[test]
    fn each_read_must_match_the_current_resource_binding() {
        let mut foreign = [SCOPE; 8];
        foreign[0].owner.calendar.tenant_id += 1;
        foreign[1].owner.calendar.owner_mailbox_id += 1;
        foreign[2].owner.calendar.calendar_id += 1;
        foreign[3].owner.owner_id += 1;
        foreign[4].owner.generation += 1;
        foreign[5].resource.tenant_id += 1;
        foreign[6].resource.resource_id += 1;
        foreign[7].resource.kind = ResourceKind::Equipment;
        for scope in foreign {
            let mut case = Case::new(KEY, ApprovalTier::Direct);
            case.context.scope = scope;
            case.deny_before_load(&[], Denial::Unauthorized);
            case.context.scope = SCOPE;
            case.policy.scope = scope;
            case.deny_before_load(&[], Denial::Unauthorized);
            case.policy.scope = SCOPE;
            case.grant.scope = scope;
            case.deny_before_load(&[], Denial::Unauthorized);
            case.grant.scope = SCOPE;
            assert_eq!(
                case.run(&[], |_, _| Some(snapshot(Key { scope, ..KEY }, &[]))),
                Err(Denial::Unavailable)
            );

            case.grant.value.tier = ApprovalTier::OneDelegate;
            let mut approval = case.approval(12);
            approval.grant_scope = scope;
            case.deny_before_load(&[approval], Denial::ApprovalRequired);
            approval.grant_scope = SCOPE;
            approval.key.scope = scope;
            case.deny_before_load(&[approval], Denial::ApprovalRequired);
        }
    }

    #[test]
    fn matching_scope_cannot_hide_a_different_resource_in_the_payload() {
        let mut case = Case::new(KEY, ApprovalTier::Direct);
        let other = Resource {
            kind: ResourceKind::Equipment,
            ..SCOPE.resource
        };
        case.request.reservation.resource = other;
        case.deny_before_load(&[], Denial::Unauthorized);
        case.grant.value.resource = other;
        case.policy.value.window.resource = other;
        case.deny_before_load(&[], Denial::Unauthorized);
        case.policy.value.window.resource = SCOPE.resource;
        case.request.reservation.resource = SCOPE.resource;
        case.deny_before_load(&[], Denial::Unauthorized);
        case.grant.value.resource = SCOPE.resource;
        let mut wrong_room = snapshot(KEY, &[]);
        wrong_room.busy.resource = other;
        assert_eq!(
            case.run(&[], |_, _| Some(wrong_room)),
            Err(Denial::Unavailable)
        );
    }

    #[test]
    fn delegate_count_independence_and_conflicts_are_mandatory() {
        let mut case = Case::new(KEY, ApprovalTier::TwoDelegates);
        let first = case.approval(12);
        let second = case.approval(13);
        case.deny_before_load(&[], Denial::ApprovalRequired);
        case.deny_before_load(&[first], Denial::ApprovalRequired);
        case.deny_before_load(&[first, first], Denial::ApprovalRequired);
        case.deny_before_load(
            &[first, second, case.approval(14)],
            Denial::ApprovalRequired,
        );
        assert_eq!(case.check(&[first, second], &[]), Ok(KEY));
        assert_eq!(
            case.check(&[first, second], &[case.request.reservation]),
            Err(Denial::Conflict)
        );
        case.grant.value.tier = ApprovalTier::Direct;
        case.deny_before_load(&[first], Denial::ApprovalRequired);
        case.grant.value.tier = ApprovalTier::OneDelegate;
        assert_eq!(case.check(&[first], &[]), Ok(KEY));
        for id in [-1, 0, ORGANIZER.actor_id] {
            case.deny_before_load(&[case.approval(id)], Denial::ApprovalRequired);
        }
    }

    #[test]
    fn approval_requires_a_live_grant_for_the_exact_proposal_and_delegate() {
        let case = Case::new(KEY, ApprovalTier::OneDelegate);
        let mut invalid = [case.approval(12); 10];
        invalid[0].expires_at = NOW;
        invalid[1].decision.grant.revoked_at = Some(NOW);
        invalid[2].decision.grant.delegate_id += 1;
        invalid[3].decision.grant.organizer_id += 1;
        invalid[4].decision.grant.resource.resource_id += 1;
        invalid[5].decision.actor.tenant_id += 1;
        invalid[6].decision.organizer.actor_id += 1;
        invalid[7].decision.booking.reservation.window.start += 1;
        invalid[8].decision.booking.quantity -= 1;
        invalid[9].decision.booking.reservation.resource.kind = ResourceKind::Equipment;
        for approval in invalid {
            case.deny_before_load(&[approval], Denial::ApprovalRequired);
        }
    }

    #[test]
    fn moving_an_instance_preserves_original_identity_and_prevents_replay() {
        let mut case = Case::new(KEY, ApprovalTier::OneDelegate);
        let approval = case.approval(12);
        let moved = case.request.reservation.window.start;
        assert_ne!(KEY.recurrence_id, Some(RecurrenceId::DateTime(moved)));
        assert_eq!(case.check(&[approval], &[]), Ok(KEY));
        let mut other = [KEY; 7];
        other[0].uid = "case-sensitive";
        other[1].recurrence_id = None;
        other[2].recurrence_id = Some(RecurrenceId::DateTime(moved));
        other[3].recurrence_id = Some(RecurrenceId::Date(86_400));
        other[4].event_id += 1;
        other[5].organizer_id += 1;
        other[6].revision -= 1;
        for key in other {
            case.target = key;
            case.deny_before_load(&[approval], Denial::Unauthorized);
            assert_eq!(case.context.cancel(key), Err(Denial::Unauthorized));
            case.target = KEY;
            case.deny_before_load(&[Approval { key, ..approval }], Denial::ApprovalRequired);
            assert_eq!(
                case.run(&[approval], |_, _| Some(snapshot(key, &[]))),
                Err(Denial::Unavailable)
            );
        }
        let master = Key {
            recurrence_id: None,
            ..KEY
        };
        assert_eq!(context(master).cancel(master), Ok(master));
        assert_eq!(context(master).cancel(KEY), Err(Denial::Unauthorized));
    }

    #[test]
    fn reject_malformed_stored_identity_and_redact_debug_output() {
        let limit = "é".repeat(MAX_UID_BYTES / 2);
        let over = format!("{limit}x");
        for uid in [
            "",
            " ",
            " a",
            "a ",
            "a\0b",
            "a\nb",
            "a\u{200b}",
            "\u{202e}a",
            &over,
        ] {
            let key = Key { uid, ..KEY };
            assert_eq!(context(key).cancel(key), Err(Denial::Unauthorized));
        }
        for id in [
            RecurrenceId::Date(1),
            RecurrenceId::DateTime(-1),
            RecurrenceId::DateTime(i64::MAX),
        ] {
            let key = Key {
                recurrence_id: Some(id),
                ..KEY
            };
            assert_eq!(context(key).cancel(key), Err(Denial::Unauthorized));
        }
        let key = Key {
            uid: &limit,
            recurrence_id: Some(RecurrenceId::DateTime(0)),
            ..KEY
        };
        assert_eq!(context(key).cancel(key), Ok(key));
        assert_eq!(format!("{KEY:?}"), "Key { .. }");
    }
}
