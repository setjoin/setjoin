//! One in-memory queue per tenant, meeting and room. Serialize commands with
//! committed presence and role changes. Only the server supplies joins, roles,
//! departures, kicks and meeting end. Bind commands to the caller's live session.
//! On meeting end, drain every room. Discard the queue on loss of authority and
//! restore committed kicks before admitting anyone after a restart.
//!
//! Reducers own admission and moderation. This projection performs no I/O.
#![forbid(unsafe_code)]

use super::rtc_session_policy::{Identity, RoomId};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;

const MAX_PARTICIPANTS: usize = 256;
const MAX_KICKS: usize = 4096;
pub const MAX_RAISED_HANDS: usize = MAX_PARTICIPANTS;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Scope {
    pub tenant_id: i64,
    pub meeting_id: i64,
    pub room: RoomId,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Participant {
    pub scope: Scope,
    pub identity: Identity,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Role {
    Host,
    CoHost,
    Member,
    /// Both guest accounts and admitted public guests.
    Guest,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    InvalidScope,
    InvalidLimit,
    InvalidIdentity,
    AlreadyActive,
    Inactive,
    Kicked,
    Forbidden,
    AlreadyRaised,
    QueueFull,
    StaleHand,
    SequenceExhausted,
    Capacity,
    Ended,
}

/// Server-held handle unique to one admission, even across queue replacements.
pub struct Session(Arc<Participant>);

struct Seat {
    participant: Arc<Participant>,
    role: Role,
}

/// A moderation target identifies one specific raise, never a mutable position.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct RaisedHand {
    pub participant: Participant,
    pub sequence: u64,
    queue_id: u64,
}

pub struct HandRaiseQueue {
    queue_id: u64,
    scope: Scope,
    limit: usize,
    seats: Vec<Seat>,
    kicked: Vec<Identity>,
    hands: Vec<RaisedHand>,
    last_sequence: u64,
    ended: bool,
}

impl HandRaiseQueue {
    pub fn new(scope: Scope, limit: usize) -> Result<Self, Denial> {
        if scope.tenant_id <= 0 || scope.meeting_id <= 0 || scope.room == 0 {
            return Err(Denial::InvalidScope);
        }
        if !(1..=MAX_RAISED_HANDS).contains(&limit) {
            return Err(Denial::InvalidLimit);
        }
        // A replacement queue can issue the same sequence to the same participant.
        static NEXT_QUEUE_ID: AtomicU64 = AtomicU64::new(1);
        let queue_id = NEXT_QUEUE_ID
            .fetch_update(Ordering::Relaxed, Ordering::Relaxed, |id| id.checked_add(1))
            .map_err(|_| Denial::SequenceExhausted)?;
        Ok(Self {
            queue_id,
            scope,
            limit,
            seats: Vec::new(),
            kicked: Vec::new(),
            hands: Vec::new(),
            last_sequence: 0,
            ended: false,
        })
    }

    fn check(&self, participant: Participant) -> Result<(), Denial> {
        if participant.scope != self.scope {
            return Err(Denial::InvalidScope);
        }
        if !matches!(
            participant.identity,
            Identity::User(1..) | Identity::Guest(1..)
        ) {
            return Err(Denial::InvalidIdentity);
        }
        if self.ended {
            return Err(Denial::Ended);
        }
        Ok(())
    }

    fn role(&self, session: &Session) -> Result<Role, Denial> {
        self.check(*session.0)?;
        self.seats
            .iter()
            .find(|seat| Arc::ptr_eq(&seat.participant, &session.0))
            .map(|seat| seat.role)
            .ok_or(Denial::Inactive)
    }

    fn check_role(&self, identity: Identity, role: Role) -> Result<(), Denial> {
        if matches!(identity, Identity::Guest(_)) && role != Role::Guest {
            return Err(Denial::Forbidden);
        }
        if role == Role::Host
            && self
                .seats
                .iter()
                .any(|seat| seat.role == Role::Host && seat.participant.identity != identity)
        {
            return Err(Denial::Forbidden);
        }
        Ok(())
    }

    /// Register confirmed active presence, including guest status from authority.
    pub fn join(&mut self, participant: Participant, role: Role) -> Result<Session, Denial> {
        self.check(participant)?;
        self.check_role(participant.identity, role)?;
        if self.kicked.contains(&participant.identity) {
            return Err(Denial::Kicked);
        }
        if self
            .seats
            .iter()
            .any(|seat| *seat.participant == participant)
        {
            return Err(Denial::AlreadyActive);
        }
        if self.seats.len() >= MAX_PARTICIPANTS {
            return Err(Denial::Capacity);
        }
        self.seats.try_reserve(1).map_err(|_| Denial::Capacity)?;
        let participant = Arc::new(participant);
        self.seats.push(Seat {
            participant: Arc::clone(&participant),
            role,
        });
        Ok(Session(participant))
    }

    /// Apply committed changes before the next command. Demote the previous
    /// host first on transfer. A change of guest status requires readmission.
    pub fn update_role(&mut self, session: &Session, role: Role) -> Result<(), Denial> {
        self.check(*session.0)?;
        self.check_role(session.0.identity, role)?;
        let seat = self
            .seats
            .iter_mut()
            .find(|seat| Arc::ptr_eq(&seat.participant, &session.0))
            .ok_or(Denial::Inactive)?;
        if (seat.role == Role::Guest) != (role == Role::Guest) {
            return Err(Denial::Forbidden);
        }
        seat.role = role;
        Ok(())
    }

    /// Borrow the FIFO in acceptance order. Removals never renumber survivors.
    pub fn hands(&self, actor: &Session) -> Result<&[RaisedHand], Denial> {
        self.role(actor)?;
        Ok(&self.hands)
    }

    pub fn raise(&mut self, actor: &Session) -> Result<RaisedHand, Denial> {
        self.role(actor)?;
        let participant = *actor.0;
        if self.hands.iter().any(|h| h.participant == participant) {
            return Err(Denial::AlreadyRaised);
        }
        if self.hands.len() >= self.limit {
            return Err(Denial::QueueFull);
        }
        let sequence = self
            .last_sequence
            .checked_add(1)
            .ok_or(Denial::SequenceExhausted)?;
        self.hands.try_reserve(1).map_err(|_| Denial::Capacity)?;
        let hand = RaisedHand {
            participant,
            sequence,
            queue_id: self.queue_id,
        };
        self.hands.push(hand);
        self.last_sequence = sequence;
        Ok(hand)
    }

    /// Anyone may lower their own hand. A delayed command cannot lower a
    /// subsequent raise by the same participant.
    pub fn lower(&mut self, actor: &Session, hand: RaisedHand) -> Result<(), Denial> {
        let role = self.role(actor)?;
        self.check(hand.participant)?;
        if hand.participant != *actor.0 && !matches!(role, Role::Host | Role::CoHost) {
            return Err(Denial::Forbidden);
        }
        let before = self.hands.len();
        self.hands.retain(|entry| *entry != hand);
        if self.hands.len() == before {
            return Err(Denial::StaleHand);
        }
        Ok(())
    }

    pub fn lower_all(&mut self, actor: &Session) -> Result<usize, Denial> {
        if !matches!(self.role(actor)?, Role::Host | Role::CoHost) {
            return Err(Denial::Forbidden);
        }
        let count = self.hands.len();
        self.hands.clear();
        Ok(count)
    }

    fn evict(&mut self, participant: Participant) {
        self.seats.retain(|seat| *seat.participant != participant);
        self.hands.retain(|hand| hand.participant != participant);
    }

    pub fn leave(&mut self, session: &Session) -> Result<(), Denial> {
        self.role(session)?;
        self.evict(*session.0);
        Ok(())
    }

    /// Apply a committed kick even if it arrives before a join. If the ban
    /// cannot be remembered, retire the queue without leaving live handles.
    pub fn kick(&mut self, participant: Participant) -> Result<(), Denial> {
        self.check(participant)?;
        if self.kicked.contains(&participant.identity) {
            return Ok(());
        }
        if self.kicked.len() >= MAX_KICKS || self.kicked.try_reserve(1).is_err() {
            self.end_meeting(self.scope)?;
            return Err(Denial::Capacity);
        }
        self.kicked.push(participant.identity);
        self.evict(participant);
        Ok(())
    }

    pub fn end_meeting(&mut self, scope: Scope) -> Result<(), Denial> {
        if scope != self.scope {
            return Err(Denial::InvalidScope);
        }
        self.ended = true;
        self.seats.clear();
        self.hands.clear();
        self.kicked.clear();
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const ROOM: Scope = Scope {
        tenant_id: 1,
        meeting_id: 2,
        room: 3,
    };

    fn user(id: i64) -> Participant {
        Participant {
            scope: ROOM,
            identity: Identity::User(id),
        }
    }

    #[test]
    fn fifo_survives_duplicates_capacity_and_repeated_raises() -> Result<(), Denial> {
        let mut q = HandRaiseQueue::new(ROOM, 3)?;
        let a = q.join(user(9), Role::Member)?;
        let b = q.join(user(5), Role::Member)?;
        let c = q.join(user(1), Role::Member)?;
        let host = q.join(user(2), Role::Host)?;
        let first = q.raise(&a)?;
        let middle = q.raise(&b)?;
        let last = q.raise(&c)?;
        assert_eq!((first.sequence, middle.sequence, last.sequence), (1, 2, 3));
        assert_eq!(q.raise(&b), Err(Denial::AlreadyRaised));
        assert_eq!(q.raise(&host), Err(Denial::QueueFull));
        assert_eq!(q.hands(&host)?, &[first, middle, last]);

        q.lower(&b, middle)?;
        let again = q.raise(&b)?;
        assert_eq!(again.sequence, 4);
        assert_eq!(q.lower(&host, middle), Err(Denial::StaleHand));
        assert_eq!(q.hands(&b)?, &[first, last, again]);
        assert_eq!(q.lower_all(&host)?, 3);
        assert_eq!(q.raise(&host)?.sequence, 5);
        Ok(())
    }

    #[test]
    fn only_live_moderators_can_lower_others_or_clear_even_an_empty_queue() -> Result<(), Denial> {
        let mut q = HandRaiseQueue::new(ROOM, 2)?;
        let host = q.join(user(1), Role::Host)?;
        let deputy = q.join(user(2), Role::CoHost)?;
        let member = q.join(user(3), Role::Member)?;
        let guest = q.join(user(4), Role::Guest)?;
        assert_eq!(q.lower_all(&member), Err(Denial::Forbidden));
        let hand = q.raise(&host)?;
        for actor in [&guest, &member] {
            assert_eq!(q.lower(actor, hand), Err(Denial::Forbidden));
            assert_eq!(q.lower_all(actor), Err(Denial::Forbidden));
        }
        assert_eq!(q.update_role(&guest, Role::CoHost), Err(Denial::Forbidden));
        assert_eq!(q.hands(&host)?, &[hand]);
        q.lower(&deputy, hand)?;
        let hand = q.raise(&member)?;
        q.update_role(&deputy, Role::Member)?;
        assert_eq!(q.lower(&deputy, hand), Err(Denial::Forbidden));
        assert_eq!(q.lower_all(&deputy), Err(Denial::Forbidden));
        q.lower(&host, hand)?;
        q.update_role(&member, Role::CoHost)?;
        q.raise(&guest)?;
        assert_eq!(q.lower_all(&member)?, 1);
        assert_eq!(q.lower_all(&host)?, 0);
        Ok(())
    }

    #[test]
    fn leave_invalidates_the_admission_without_touching_a_rejoin() -> Result<(), Denial> {
        let mut q = HandRaiseQueue::new(ROOM, 2)?;
        let host = q.join(user(1), Role::Host)?;
        let old = q.join(user(2), Role::CoHost)?;
        let hand = q.raise(&old)?;
        let other = q.raise(&host)?;
        q.leave(&old)?;
        assert_eq!(q.hands(&host)?, &[other]);
        let new = q.join(user(2), Role::Member)?;
        let latest = q.raise(&new)?;
        assert_eq!(q.leave(&old), Err(Denial::Inactive));
        assert_eq!(q.raise(&old), Err(Denial::Inactive));
        assert_eq!(q.hands(&old), Err(Denial::Inactive));
        assert_eq!(q.lower(&old, latest), Err(Denial::Inactive));
        assert_eq!(q.lower_all(&old), Err(Denial::Inactive));
        assert_eq!(q.lower_all(&new), Err(Denial::Forbidden));
        assert_eq!(q.lower(&host, hand), Err(Denial::StaleHand));
        assert_eq!(q.hands(&host)?, &[other, latest]);
        Ok(())
    }

    #[test]
    fn kicks_fence_reentry_and_keep_user_and_guest_namespaces_distinct() -> Result<(), Denial> {
        let mut q = HandRaiseQueue::new(ROOM, 2)?;
        let guest = Participant {
            scope: ROOM,
            identity: Identity::Guest(7),
        };
        let visitor = q.join(guest, Role::Guest)?;
        let deputy = q.join(user(7), Role::CoHost)?;
        let first = q.raise(&visitor)?;
        q.raise(&deputy)?;
        q.kick(user(7))?;
        q.kick(user(7))?;
        assert_eq!(q.hands(&visitor)?, &[first]);
        assert_eq!(q.lower_all(&deputy), Err(Denial::Inactive));
        assert_eq!(q.raise(&deputy), Err(Denial::Inactive));
        assert_eq!(q.join(user(7), Role::Member).err(), Some(Denial::Kicked));
        q.kick(user(8))?;
        assert_eq!(q.join(user(8), Role::Host).err(), Some(Denial::Kicked));
        q.lower(&visitor, first)?;
        Ok(())
    }

    #[test]
    fn foreign_scope_cannot_read_moderate_or_evict_matching_ids() -> Result<(), Denial> {
        let mut q = HandRaiseQueue::new(ROOM, 1)?;
        let host = q.join(user(1), Role::Host)?;
        let hand = q.raise(&host)?;
        for scope in [
            Scope {
                tenant_id: 9,
                ..ROOM
            },
            Scope {
                meeting_id: 9,
                ..ROOM
            },
            Scope { room: 9, ..ROOM },
        ] {
            let mut other = HandRaiseQueue::new(scope, 1)?;
            let target = Participant { scope, ..user(1) };
            let foreign = other.join(target, Role::Host)?;
            let foreign_hand = other.raise(&foreign)?;
            assert_eq!(q.join(target, Role::Host).err(), Some(Denial::InvalidScope));
            assert_eq!(q.hands(&foreign), Err(Denial::InvalidScope));
            assert_eq!(q.raise(&foreign), Err(Denial::InvalidScope));
            assert_eq!(q.lower(&foreign, hand), Err(Denial::InvalidScope));
            assert_eq!(q.lower(&host, foreign_hand), Err(Denial::InvalidScope));
            assert_eq!(q.lower_all(&foreign), Err(Denial::InvalidScope));
            assert_eq!(q.leave(&foreign), Err(Denial::InvalidScope));
            assert_eq!(q.kick(target), Err(Denial::InvalidScope));
            assert_eq!(q.end_meeting(scope), Err(Denial::InvalidScope));
            assert_eq!(q.hands(&host)?, &[hand]);
        }
        Ok(())
    }

    #[test]
    fn meeting_end_is_terminal_and_handles_cannot_cross_replacements() -> Result<(), Denial> {
        let mut q = HandRaiseQueue::new(ROOM, 1)?;
        let host = q.join(user(1), Role::Host)?;
        let hand = q.raise(&host)?;
        q.end_meeting(ROOM)?;
        q.end_meeting(ROOM)?;
        assert!(q.hands.is_empty() && q.seats.is_empty());
        assert_eq!(q.hands(&host), Err(Denial::Ended));
        assert_eq!(q.lower(&host, hand), Err(Denial::Ended));
        assert_eq!(q.lower_all(&host), Err(Denial::Ended));
        assert_eq!(q.raise(&host), Err(Denial::Ended));
        assert_eq!(q.join(user(1), Role::Host).err(), Some(Denial::Ended));
        let mut replacement = HandRaiseQueue::new(ROOM, 1)?;
        let current = replacement.join(user(1), Role::Host)?;
        assert_eq!(replacement.lower_all(&host), Err(Denial::Inactive));
        let latest = replacement.raise(&current)?;
        assert_eq!(latest.sequence, hand.sequence);
        assert_eq!(replacement.lower(&current, hand), Err(Denial::StaleHand));
        assert_eq!(replacement.hands(&current)?, &[latest]);
        replacement.lower(&current, latest)?;
        Ok(())
    }

    #[test]
    fn invalid_scopes_limits_identities_and_roles_are_rejected() -> Result<(), Denial> {
        for scope in [
            Scope {
                tenant_id: -1,
                ..ROOM
            },
            Scope {
                meeting_id: 0,
                ..ROOM
            },
            Scope { room: 0, ..ROOM },
        ] {
            assert_eq!(
                HandRaiseQueue::new(scope, 1).err(),
                Some(Denial::InvalidScope)
            );
        }
        for limit in [0, MAX_RAISED_HANDS + 1, usize::MAX] {
            assert_eq!(
                HandRaiseQueue::new(ROOM, limit).err(),
                Some(Denial::InvalidLimit)
            );
        }
        let mut q = HandRaiseQueue::new(ROOM, MAX_RAISED_HANDS)?;
        for identity in [Identity::User(0), Identity::Guest(-1)] {
            let p = Participant {
                scope: ROOM,
                identity,
            };
            assert_eq!(q.join(p, Role::Guest).err(), Some(Denial::InvalidIdentity));
            assert_eq!(q.kick(p), Err(Denial::InvalidIdentity));
        }
        let guest = Participant {
            scope: ROOM,
            identity: Identity::Guest(3),
        };
        assert_eq!(q.join(guest, Role::CoHost).err(), Some(Denial::Forbidden));
        q.join(user(1), Role::Host)?;
        assert_eq!(q.join(user(2), Role::Host).err(), Some(Denial::Forbidden));
        assert_eq!(
            q.join(user(1), Role::Member).err(),
            Some(Denial::AlreadyActive)
        );
        Ok(())
    }

    #[test]
    fn sequence_exhaustion_preserves_fifo_and_allows_cleanup() -> Result<(), Denial> {
        let mut q = HandRaiseQueue::new(ROOM, 2)?;
        let a = q.join(user(1), Role::Member)?;
        let b = q.join(user(2), Role::Member)?;
        q.last_sequence = u64::MAX - 1;
        let hand = q.raise(&a)?;
        assert_eq!(hand.sequence, u64::MAX);
        assert_eq!(q.raise(&b), Err(Denial::SequenceExhausted));
        assert_eq!(q.hands(&b)?, &[hand]);
        q.leave(&a)?;
        assert!(q.hands(&b)?.is_empty());
        assert_eq!(q.raise(&b), Err(Denial::SequenceExhausted));
        Ok(())
    }

    #[test]
    fn bounded_roster_and_full_kick_list_fail_closed() -> Result<(), Denial> {
        let mut q = HandRaiseQueue::new(ROOM, MAX_RAISED_HANDS)?;
        let host = q.join(user(1), Role::Host)?;
        q.raise(&host)?;
        for id in 2..=MAX_PARTICIPANTS as i64 {
            let member = q.join(user(id), Role::Member)?;
            q.raise(&member)?;
        }
        assert_eq!(q.hands(&host)?.len(), MAX_RAISED_HANDS);
        assert_eq!(
            q.join(user(i64::MAX), Role::Member).err(),
            Some(Denial::Capacity)
        );
        q.kicked = (1..=MAX_KICKS as i64).map(Identity::Guest).collect();
        assert_eq!(q.kick(user(1)), Err(Denial::Capacity));
        assert!(q.hands.is_empty() && q.seats.is_empty());
        assert_eq!(q.raise(&host), Err(Denial::Ended));
        Ok(())
    }
}
