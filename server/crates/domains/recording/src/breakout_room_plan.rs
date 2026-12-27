//! One in-memory breakout session. The caller supplies the verified Meet roster,
//! authenticated actors and a monotonic clock, and handles delivery and media
//! eviction. Room numbers are one-based slots within this plan.
#![forbid(unsafe_code)]

use setjoin_contracts::ids::ActorId;
use std::collections::BTreeMap;
use std::ops::RangeInclusive;

pub const MAX_ROOMS: u8 = 20;
pub const MAX_PARTICIPANTS: usize = 500;
pub const MAX_PER_ROOM: usize = 100;
pub const MAX_ANNOUNCEMENT_BYTES: usize = 512;
pub const MAX_COUNTDOWN_SECS: u64 = 300;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Role {
    Host,
    Member,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Participant {
    pub role: Role,
    /// None means the participant is in the main meeting.
    pub room: Option<u8>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum State {
    Draft,
    Open,
    Closing {
        deadline_secs: u64,
        remaining_secs: u64,
    },
    Closed,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PlanError {
    InvalidRoom,
    TooManyParticipants,
    DuplicateParticipant,
    MissingHost,
    NotHost,
    UnknownParticipant,
    RoomFull,
    InvalidTransition,
    InvalidAnnouncement,
    InvalidCountdown,
    ClockOverflow,
    ClockRegression,
}

/// A single plain-text broadcast to all open rooms. Render as text.
#[derive(Debug, PartialEq, Eq)]
pub struct Announcement<'a> {
    pub rooms: RangeInclusive<u8>,
    pub text: &'a str,
}

pub struct BreakoutRoomPlan {
    room_count: u8,
    state: State,
    // One record owns both the role and the only possible room assignment.
    roster: BTreeMap<ActorId, Participant>,
}

impl BreakoutRoomPlan {
    /// Hosts count toward the cap. The roster can only shrink during a session.
    pub fn new(room_count: u8, roster: &[(ActorId, Role)]) -> Result<Self, PlanError> {
        if !(1..=MAX_ROOMS).contains(&room_count) {
            return Err(PlanError::InvalidRoom);
        }
        if roster.len() > MAX_PARTICIPANTS {
            return Err(PlanError::TooManyParticipants);
        }
        let mut participants = BTreeMap::new();
        for &(actor, role) in roster {
            let participant = Participant { role, room: None };
            if participants.insert(actor, participant).is_some() {
                return Err(PlanError::DuplicateParticipant);
            }
        }
        if !participants.values().any(|p| p.role == Role::Host) {
            return Err(PlanError::MissingHost);
        }
        Ok(Self {
            room_count,
            state: State::Draft,
            roster: participants,
        })
    }

    pub fn state(&self) -> State {
        self.state
    }

    pub fn participant(&self, actor: ActorId) -> Option<Participant> {
        self.roster.get(&actor).copied()
    }

    pub fn assignments(&self) -> impl Iterator<Item = (ActorId, u8)> + '_ {
        self.roster
            .iter()
            .filter_map(|(&actor, p)| Some((actor, p.room?)))
    }

    fn require_host(&self, actor: ActorId) -> Result<(), PlanError> {
        if self
            .participant(actor)
            .is_some_and(|p| p.role == Role::Host)
        {
            Ok(())
        } else {
            Err(PlanError::NotHost)
        }
    }

    /// Move directly between rooms or return to main with None. Validate the
    /// destination before changing the old assignment, even for a live move.
    pub fn assign(
        &mut self,
        host: ActorId,
        target: ActorId,
        room: Option<u8>,
    ) -> Result<(), PlanError> {
        self.require_host(host)?;
        if !matches!(self.state, State::Draft | State::Open) {
            return Err(PlanError::InvalidTransition);
        }
        if let Some(slot) = room {
            if !(1..=self.room_count).contains(&slot) {
                return Err(PlanError::InvalidRoom);
            }
            let occupants = self
                .assignments()
                .filter(|&(id, r)| id != target && r == slot);
            if occupants.count() >= MAX_PER_ROOM {
                return Err(PlanError::RoomFull);
            }
        }
        let participant = self
            .roster
            .get_mut(&target)
            .ok_or(PlanError::UnknownParticipant)?;
        participant.room = room;
        Ok(())
    }

    pub fn open(&mut self, host: ActorId) -> Result<(), PlanError> {
        self.require_host(host)?;
        if self.state != State::Draft {
            return Err(PlanError::InvalidTransition);
        }
        self.state = State::Open;
        Ok(())
    }

    pub fn broadcast<'a>(
        &self,
        host: ActorId,
        text: &'a str,
    ) -> Result<Announcement<'a>, PlanError> {
        self.require_host(host)?;
        if self.state != State::Open {
            return Err(PlanError::InvalidTransition);
        }
        // Bound the raw input before scanning. Reject markup delimiters,
        // controls, line separators and bidirectional formatting controls.
        if text.len() > MAX_ANNOUNCEMENT_BYTES
            || text.trim().is_empty()
            || text.chars().any(|c| {
                c.is_control()
                    || matches!(c, '<' | '>' | '\u{061c}' | '\u{200e}' | '\u{200f}'
                        | '\u{2028}'..='\u{202e}' | '\u{2066}'..='\u{2069}')
            })
        {
            return Err(PlanError::InvalidAnnouncement);
        }
        Ok(Announcement {
            rooms: 1..=self.room_count,
            text: text.trim(),
        })
    }

    /// Freeze assignments and return the absolute deadline. A zero countdown
    /// is due on the first tick, which may be at the same instant.
    pub fn recall(
        &mut self,
        host: ActorId,
        now_secs: u64,
        countdown_secs: u64,
    ) -> Result<u64, PlanError> {
        self.require_host(host)?;
        if self.state != State::Open {
            return Err(PlanError::InvalidTransition);
        }
        if countdown_secs > MAX_COUNTDOWN_SECS {
            return Err(PlanError::InvalidCountdown);
        }
        let deadline_secs = now_secs
            .checked_add(countdown_secs)
            .ok_or(PlanError::ClockOverflow)?;
        self.state = State::Closing {
            deadline_secs,
            remaining_secs: countdown_secs,
        };
        Ok(deadline_secs)
    }

    /// Trusted timer ticks need no host. At or past the deadline all remaining
    /// participants return to main and the breakout roles expire.
    pub fn tick(&mut self, now_secs: u64) -> Result<u64, PlanError> {
        let State::Closing {
            deadline_secs,
            remaining_secs,
        } = self.state
        else {
            return Err(PlanError::InvalidTransition);
        };
        if now_secs >= deadline_secs {
            self.close();
            return Ok(0);
        }
        let remaining = deadline_secs
            .checked_sub(now_secs)
            .ok_or(PlanError::ClockRegression)?;
        if remaining > remaining_secs {
            return Err(PlanError::ClockRegression);
        }
        self.state = State::Closing {
            deadline_secs,
            remaining_secs: remaining,
        };
        Ok(remaining)
    }

    fn close(&mut self) {
        self.roster.clear();
        self.state = State::Closed;
    }

    /// Trusted global revocation bypasses all host, phase and clock checks.
    /// Return the old role and room for eviction. No command can reinsert them.
    /// Losing the last host cancels a draft or starts immediate recall if open.
    pub fn revoke(&mut self, actor: ActorId) -> Option<Participant> {
        let removed = self.roster.remove(&actor)?;
        if removed.role == Role::Host && !self.roster.values().any(|p| p.role == Role::Host) {
            match self.state {
                State::Draft => self.close(),
                State::Open => {
                    self.state = State::Closing {
                        deadline_secs: 0,
                        remaining_secs: 0,
                    };
                }
                State::Closing { .. } | State::Closed => {}
            }
        }
        Some(removed)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use PlanError::*;
    use Role::{Host, Member};

    fn actor(id: i64) -> ActorId {
        ActorId::new(id).unwrap()
    }

    fn draft() -> BreakoutRoomPlan {
        BreakoutRoomPlan::new(2, &[(actor(1), Host), (actor(2), Member)]).unwrap()
    }

    #[test]
    fn bounds_and_identity_are_checked_before_opening() {
        let host = (actor(1), Host);
        for count in [0, MAX_ROOMS.checked_add(1).unwrap()] {
            assert_eq!(
                BreakoutRoomPlan::new(count, &[host]).err(),
                Some(InvalidRoom)
            );
        }
        assert_eq!(
            BreakoutRoomPlan::new(1, &[(actor(1), Member)]).err(),
            Some(MissingHost)
        );
        assert_eq!(
            BreakoutRoomPlan::new(1, &[host, (actor(1), Member)]).err(),
            Some(DuplicateParticipant)
        );
        let mut roster = vec![host];
        for id in 2..=i64::try_from(MAX_PARTICIPANTS).unwrap() {
            roster.push((actor(id), Member));
        }
        assert!(BreakoutRoomPlan::new(MAX_ROOMS, &roster).is_ok());
        roster.push((actor(i64::MAX), Member));
        assert_eq!(
            BreakoutRoomPlan::new(1, &roster).err(),
            Some(TooManyParticipants)
        );
    }

    #[test]
    fn moves_are_exclusive_and_failed_moves_preserve_the_old_room() {
        let mut plan = draft();
        let (host, member) = (actor(1), actor(2));
        plan.assign(host, member, Some(1)).unwrap();
        plan.open(host).unwrap();
        plan.assign(host, member, Some(2)).unwrap();
        for slot in [0, 3] {
            assert_eq!(plan.assign(host, member, Some(slot)), Err(InvalidRoom));
        }
        assert_eq!(plan.assignments().collect::<Vec<_>>(), [(member, 2)]);
        plan.assign(host, member, None).unwrap();
        assert_eq!(plan.assignments().next(), None);
        assert_eq!(
            plan.participant(member),
            Some(Participant {
                role: Member,
                room: None
            })
        );
    }

    #[test]
    fn full_room_accepts_retries_and_reuses_vacated_places() {
        let host = actor(i64::MAX);
        let mut roster = vec![(host, Host)];
        let ids = 1..=i64::try_from(MAX_PER_ROOM).unwrap();
        roster.extend(ids.clone().map(|id| (actor(id), Member)));
        let mut plan = BreakoutRoomPlan::new(2, &roster).unwrap();
        for id in ids {
            plan.assign(host, actor(id), Some(1)).unwrap();
        }
        plan.assign(host, actor(1), Some(1)).unwrap();
        plan.assign(host, host, Some(2)).unwrap();
        assert_eq!(plan.assign(host, host, Some(1)), Err(RoomFull));
        assert_eq!(plan.participant(host).unwrap().room, Some(2));
        plan.revoke(actor(1));
        plan.assign(host, host, Some(1)).unwrap();
        assert_eq!(plan.assignments().count(), MAX_PER_ROOM);
    }

    #[test]
    fn only_hosts_can_control_a_session() {
        let mut plan = draft();
        let (host, member) = (actor(1), actor(2));
        assert_eq!(plan.assign(member, member, Some(1)), Err(NotHost));
        assert_eq!(plan.open(member), Err(NotHost));
        assert_eq!(plan.broadcast(host, "Hi"), Err(InvalidTransition));
        assert_eq!(plan.recall(host, 1, 1), Err(InvalidTransition));
        assert_eq!(plan.state(), State::Draft);
        plan.open(host).unwrap();
        assert_eq!(plan.open(host), Err(InvalidTransition));
        assert_eq!(plan.broadcast(member, "Hi"), Err(NotHost));
        assert_eq!(plan.recall(member, 1, 1), Err(NotHost));
        assert_eq!(plan.tick(2), Err(InvalidTransition));
        assert_eq!(plan.state(), State::Open);
    }

    #[test]
    fn broadcasts_are_bounded_single_line_plain_text_for_every_room() {
        let mut plan = draft();
        let host = actor(1);
        plan.open(host).unwrap();
        assert_eq!(
            plan.broadcast(host, "  欢迎 everyone  ").unwrap(),
            Announcement {
                rooms: 1..=2,
                text: "欢迎 everyone"
            }
        );
        for bad in [
            "",
            "  ",
            "x\r\ny",
            "x\0",
            "<b>hi</b>",
            "x\u{202e}",
            "x\u{2028}y",
        ] {
            assert_eq!(plan.broadcast(host, bad), Err(InvalidAnnouncement));
        }
        let mut text = "é".repeat(MAX_ANNOUNCEMENT_BYTES.checked_div("é".len()).unwrap());
        assert_eq!(text.len(), MAX_ANNOUNCEMENT_BYTES);
        assert!(plan.broadcast(host, &text).is_ok());
        text.push(' ');
        assert_eq!(plan.broadcast(host, &text), Err(InvalidAnnouncement));
    }

    #[test]
    fn countdown_cannot_restart_or_run_backwards_and_closes_at_deadline() {
        let mut plan = draft();
        let (host, member) = (actor(1), actor(2));
        plan.open(host).unwrap();
        plan.assign(host, member, Some(1)).unwrap();
        assert_eq!(
            plan.recall(host, 0, MAX_COUNTDOWN_SECS.checked_add(1).unwrap()),
            Err(InvalidCountdown)
        );
        assert_eq!(plan.recall(host, u64::MAX, 1), Err(ClockOverflow));
        assert_eq!(plan.state(), State::Open);
        let start = u64::MAX.checked_sub(MAX_COUNTDOWN_SECS).unwrap();
        assert_eq!(plan.recall(host, start, MAX_COUNTDOWN_SECS), Ok(u64::MAX));
        assert_eq!(plan.recall(host, start, 1), Err(InvalidTransition));
        assert_eq!(plan.assign(host, member, None), Err(InvalidTransition));
        assert_eq!(plan.broadcast(host, "Hi"), Err(InvalidTransition));
        assert_eq!(plan.tick(u64::MAX.checked_sub(1).unwrap()), Ok(1));
        assert_eq!(plan.tick(start), Err(ClockRegression));
        assert_eq!(
            plan.state(),
            State::Closing {
                deadline_secs: u64::MAX,
                remaining_secs: 1
            }
        );
        assert_eq!(plan.assignments().next(), Some((member, 1)));
        assert_eq!(plan.tick(u64::MAX), Ok(0));
        assert_eq!(plan.state(), State::Closed);
        assert_eq!(plan.assignments().next(), None);
        assert_eq!(plan.participant(host), None);
        assert_eq!(plan.tick(u64::MAX), Err(InvalidTransition));
        assert!(plan.open(host).is_err());
    }

    #[test]
    fn zero_countdown_closes_on_the_same_tick_even_at_clock_limit() {
        let mut plan = draft();
        plan.open(actor(1)).unwrap();
        assert_eq!(plan.recall(actor(1), u64::MAX, 0), Ok(u64::MAX));
        assert_eq!(plan.tick(u64::MAX), Ok(0));
        assert_eq!(plan.state(), State::Closed);
    }

    #[test]
    fn global_revocation_removes_role_and_membership_without_reentry() {
        let (host, other, member) = (actor(1), actor(2), actor(3));
        let mut plan =
            BreakoutRoomPlan::new(2, &[(host, Host), (other, Host), (member, Member)]).unwrap();
        plan.assign(host, host, Some(1)).unwrap();
        plan.assign(host, member, Some(1)).unwrap();
        plan.open(host).unwrap();
        plan.assign(host, host, Some(2)).unwrap();
        assert_eq!(
            plan.revoke(host),
            Some(Participant {
                role: Host,
                room: Some(2)
            })
        );
        assert_eq!(plan.revoke(host), None);
        assert_eq!(plan.participant(host), None);
        assert_eq!(plan.assignments().collect::<Vec<_>>(), [(member, 1)]);
        assert_eq!(plan.broadcast(host, "stale"), Err(NotHost));
        assert_eq!(plan.assign(host, member, None), Err(NotHost));
        assert_eq!(plan.recall(host, 10, 5), Err(NotHost));
        assert_eq!(plan.assign(other, host, Some(1)), Err(UnknownParticipant));
        plan.recall(other, 10, 5).unwrap();
        plan.revoke(member);
        plan.revoke(other);
        assert_eq!(plan.assignments().next(), None);
        assert_eq!(plan.participant(other), None);
        assert_eq!(plan.tick(12), Ok(3));
        assert_eq!(plan.tick(20), Ok(0));
        assert_eq!(plan.revoke(member), None);
    }

    #[test]
    fn only_losing_the_last_draft_host_cancels_assignments() {
        let (host, other, member) = (actor(1), actor(2), actor(3));
        let mut plan =
            BreakoutRoomPlan::new(2, &[(host, Host), (other, Host), (member, Member)]).unwrap();
        plan.assign(host, member, Some(1)).unwrap();
        plan.revoke(host);
        assert_eq!(plan.state(), State::Draft);
        assert_eq!(plan.assignments().next(), Some((member, 1)));

        plan.assign(other, other, Some(2)).unwrap();
        assert_eq!(
            plan.revoke(other),
            Some(Participant {
                role: Host,
                room: Some(2)
            })
        );
        assert_eq!(plan.state(), State::Closed);
        assert_eq!(plan.assignments().next(), None);
        assert_eq!(plan.participant(member), None);
        assert_eq!(plan.open(other), Err(NotHost));
        assert_eq!(plan.tick(0), Err(InvalidTransition));
    }

    #[test]
    fn losing_the_last_host_triggers_immediate_recall() {
        let mut plan = draft();
        plan.open(actor(1)).unwrap();
        plan.revoke(actor(1));
        assert_eq!(plan.participant(actor(1)), None);
        assert_eq!(plan.tick(0), Ok(0));
        assert_eq!(plan.state(), State::Closed);
    }
}
