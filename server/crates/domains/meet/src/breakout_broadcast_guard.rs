//! Serialize sends and committed end events through one guard per meeting.
//! Supply fresh reducer facts, the verified live participant and server monotonic
//! time on every send. Only the target list and message come from the request.
//! The caller owns feature gates and synchronous delivery. Never queue a grant
//! or reuse it for retries. This module performs no I/O and keeps no messages.
#![forbid(unsafe_code)]

pub use super::breakout_timer_guard::{Actor, MAX_BREAKOUTS, MAX_BROADCAST_BYTES};
use super::rtc_session_policy::{Identity, Role, RoomId};

pub const MAX_BROADCASTS: usize = 5;
pub const WINDOW_SECS: u64 = 60;

#[derive(Clone, Copy)]
pub struct BreakoutRoom {
    pub meeting_id: i64,
    pub id: RoomId,
    pub active: bool,
}

/// Current breakout set, including each child's open state. The cleanup
/// inventory also contains recently closed rooms and cannot prove activity.
#[derive(Clone, Copy)]
pub struct Meeting<'a> {
    pub meeting_id: i64,
    pub host_user_id: i64,
    pub ended: bool,
    pub rooms: &'a [BreakoutRoom],
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    InvalidScope,
    MeetingEnded,
    HostRequired,
    InvalidRooms,
    InvalidTargets,
    ClockRegression,
    RateLimited,
    InvalidMessage,
    Capacity,
}

/// Deliver only as plain text to these exact children. The borrow confines
/// delivery to the current serialized decision. Do not log message contents.
#[must_use]
pub struct Broadcast<'a> {
    meeting_id: i64,
    rooms: &'a [RoomId],
    text: String,
}

impl Broadcast<'_> {
    pub fn meeting_id(&self) -> i64 {
        self.meeting_id
    }

    pub fn rooms(&self) -> &[RoomId] {
        self.rooms
    }

    pub fn text(&self) -> &str {
        self.text.trim()
    }
}

pub struct BreakoutBroadcastGuard {
    meeting_id: i64,
    main: RoomId,
    ended: bool,
    last_secs: u64,
    sent: [Option<u64>; MAX_BROADCASTS],
}

impl BreakoutBroadcastGuard {
    pub fn new(meeting_id: i64, main: RoomId) -> Result<Self, Denial> {
        if meeting_id <= 0 || main == 0 {
            return Err(Denial::InvalidScope);
        }
        Ok(Self {
            meeting_id,
            main,
            ended: false,
            last_secs: 0,
            sent: [None; MAX_BROADCASTS],
        })
    }

    /// Apply a committed end immediately, even without a host or clock.
    pub fn end(&mut self, meeting_id: i64) -> Result<(), Denial> {
        if meeting_id != self.meeting_id {
            return Err(Denial::InvalidScope);
        }
        self.ended = true;
        Ok(())
    }

    /// One successful send costs one slot across all targets and host changes.
    /// An empty list never means "all". Explicitly name every intended room.
    pub fn broadcast<'a>(
        &'a mut self,
        meeting: Meeting<'_>,
        actor: Actor,
        now_secs: u64,
        targets: &'a [RoomId],
        message: &[u8],
    ) -> Result<Broadcast<'a>, Denial> {
        if meeting.meeting_id != self.meeting_id {
            return Err(Denial::InvalidScope);
        }
        if meeting.ended {
            self.ended = true;
        }
        if self.ended {
            return Err(Denial::MeetingEnded);
        }
        if actor.meeting_id != self.meeting_id
            || actor.role != Role::Host
            || meeting.host_user_id <= 0
            || actor.identity != Identity::User(meeting.host_user_id)
        {
            return Err(Denial::HostRequired);
        }
        if now_secs < self.last_secs {
            return Err(Denial::ClockRegression);
        }
        self.last_secs = now_secs;
        self.check_targets(meeting.rooms, targets)?;

        // Expire each timestamp independently. Subtracting ages also works
        // at the clock ceiling, where computing an expiry would overflow.
        let slot = self
            .sent
            .iter_mut()
            .find(|slot| {
                slot.is_none_or(|at| {
                    now_secs
                        .checked_sub(at)
                        .is_some_and(|age| age >= WINDOW_SECS)
                })
            })
            .ok_or(Denial::RateLimited)?;
        let text = sanitize(message)?;
        *slot = Some(now_secs);
        Ok(Broadcast {
            meeting_id: self.meeting_id,
            rooms: targets,
            text,
        })
    }

    fn check_targets(&self, rooms: &[BreakoutRoom], targets: &[RoomId]) -> Result<(), Denial> {
        if !(1..=MAX_BREAKOUTS).contains(&rooms.len()) {
            return Err(Denial::InvalidRooms);
        }
        if !(1..=rooms.len()).contains(&targets.len()) {
            return Err(Denial::InvalidTargets);
        }
        // Both lists are bounded at twenty. Reject ambiguous snapshots and
        // mixed valid/invalid requests as a whole before issuing any grant.
        for (i, room) in rooms.iter().enumerate() {
            if room.meeting_id != self.meeting_id
                || room.id == 0
                || room.id == self.main
                || rooms.iter().take(i).any(|other| other.id == room.id)
            {
                return Err(Denial::InvalidRooms);
            }
        }
        for (i, &id) in targets.iter().enumerate() {
            if targets.iter().take(i).any(|&other| other == id)
                || !rooms.iter().any(|room| room.id == id && room.active)
            {
                return Err(Denial::InvalidTargets);
            }
        }
        Ok(())
    }
}

fn sanitize(message: &[u8]) -> Result<String, Denial> {
    if message.len() > MAX_BROADCAST_BYTES {
        return Err(Denial::InvalidMessage);
    }
    let raw = std::str::from_utf8(message).map_err(|_| Denial::InvalidMessage)?;
    let mut text = String::new();
    text.try_reserve_exact(raw.len())
        .map_err(|_| Denial::Capacity)?;
    for ch in raw.chars() {
        // Reject markup delimiters instead of parsing HTML or emitting entities.
        if matches!(ch, '<' | '>') {
            return Err(Denial::InvalidMessage);
        }
        if !ch.is_control() && !invisible(ch) {
            text.push(ch);
        }
    }
    if text.trim().is_empty() {
        return Err(Denial::InvalidMessage);
    }
    Ok(text)
}

// Unicode format and bidi controls, line separators, default ignorables
// (including joiners, variation selectors and tags), and blank fillers.
pub(super) fn invisible(ch: char) -> bool {
    matches!(ch,
        '\u{ad}' | '\u{34f}' | '\u{600}'..='\u{605}' | '\u{61c}' | '\u{6dd}'
        | '\u{70f}' | '\u{890}'..='\u{891}' | '\u{8e2}' | '\u{115f}'..='\u{1160}'
        | '\u{17b4}'..='\u{17b5}' | '\u{180b}'..='\u{180f}' | '\u{200b}'..='\u{200f}'
        | '\u{2028}'..='\u{202e}' | '\u{2060}'..='\u{206f}' | '\u{2800}' | '\u{3164}'
        | '\u{fe00}'..='\u{fe0f}' | '\u{feff}' | '\u{ffa0}' | '\u{fff0}'..='\u{fffb}'
        | '\u{110bd}' | '\u{110cd}' | '\u{13430}'..='\u{1343f}'
        | '\u{1bca0}'..='\u{1bca3}' | '\u{1d173}'..='\u{1d17a}' | '\u{e0000}'..='\u{e0fff}'
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    const HOST: Actor = Actor {
        meeting_id: 7,
        identity: Identity::User(11),
        role: Role::Host,
    };
    const LIVE: Meeting<'static> = Meeting {
        meeting_id: 7,
        host_user_id: 11,
        ended: false,
        rooms: &[room(2), room(3), room(4)],
    };

    const fn room(id: RoomId) -> BreakoutRoom {
        BreakoutRoom {
            meeting_id: 7,
            id,
            active: true,
        }
    }

    fn guard() -> Result<BreakoutBroadcastGuard, Denial> {
        BreakoutBroadcastGuard::new(7, 1)
    }

    #[test]
    fn requires_the_verified_current_host_in_this_meeting() -> Result<(), Denial> {
        for (meeting, main) in [(0, 1), (-1, 1), (7, 0)] {
            assert_eq!(
                BreakoutBroadcastGuard::new(meeting, main).err(),
                Some(Denial::InvalidScope)
            );
        }
        let mut guard = guard()?;
        for actor in [
            Actor {
                meeting_id: 8,
                ..HOST
            },
            Actor {
                identity: Identity::User(12),
                ..HOST
            },
            Actor {
                identity: Identity::Guest(11),
                ..HOST
            },
            Actor {
                role: Role::Member,
                ..HOST
            },
            Actor {
                role: Role::GuestAccount,
                ..HOST
            },
            Actor {
                role: Role::PublicGuest,
                ..HOST
            },
        ] {
            assert_eq!(
                guard.broadcast(LIVE, actor, 99, &[2], b"hi").err(),
                Some(Denial::HostRequired)
            );
        }
        for id in [0, -1] {
            let meeting = Meeting {
                host_user_id: id,
                ..LIVE
            };
            let actor = Actor {
                identity: Identity::User(id),
                ..HOST
            };
            assert_eq!(
                guard.broadcast(meeting, actor, 99, &[2], b"hi").err(),
                Some(Denial::HostRequired)
            );
        }
        assert!(guard.broadcast(LIVE, HOST, 0, &[2], b"hi").is_ok());
        Ok(())
    }

    #[test]
    fn rejects_invalid_snapshots_even_if_the_target_looks_valid() -> Result<(), Denial> {
        let mut guard = guard()?;
        let foreign = BreakoutRoom {
            meeting_id: 8,
            ..room(3)
        };
        let oversized: Vec<_> = (2..=22).map(room).collect();
        let snapshots: &[&[BreakoutRoom]] = &[
            &[],
            &[room(2), room(0)],
            &[room(2), room(1)],
            &[room(2), room(2)],
            &[room(2), foreign],
            &oversized,
        ];
        for &rooms in snapshots {
            let meeting = Meeting { rooms, ..LIVE };
            assert_eq!(
                guard.broadcast(meeting, HOST, 0, &[2], b"hi").err(),
                Some(Denial::InvalidRooms)
            );
        }
        let rooms: Vec<_> = (2..=21).map(room).collect();
        let targets: Vec<_> = (2..=21).collect();
        let meeting = Meeting {
            rooms: &rooms,
            ..LIVE
        };
        let all = guard.broadcast(meeting, HOST, 0, &targets, b"hi")?;
        assert_eq!(all.rooms(), targets);
        Ok(())
    }

    #[test]
    fn scopes_every_send_to_exactly_the_requested_open_children() -> Result<(), Denial> {
        let mut guard = guard()?;
        let first = guard.broadcast(LIVE, HOST, 0, &[3, 2], b"hi")?;
        assert_eq!(first.meeting_id(), 7);
        assert_eq!(first.rooms(), &[3, 2]);

        let closed = BreakoutRoom {
            active: false,
            ..room(3)
        };
        let meeting = Meeting {
            rooms: &[room(2), closed, room(4)],
            ..LIVE
        };
        let invalid: &[&[RoomId]] = &[
            &[],
            &[0],
            &[1],
            &[2, 3],
            &[2, 99],
            &[2, 4, 2],
            &[2; MAX_BREAKOUTS + 1],
        ];
        for targets in invalid {
            assert_eq!(
                guard.broadcast(meeting, HOST, 1, targets, b"hi").err(),
                Some(Denial::InvalidTargets)
            );
        }
        let single = guard.broadcast(meeting, HOST, 1, &[4], b"hi")?;
        assert_eq!(single.rooms(), &[4]);
        Ok(())
    }

    #[test]
    fn strips_controls_bidi_and_invisibles_without_losing_unicode() -> Result<(), Denial> {
        let mut guard = guard()?;
        let controls: String = ('\0'..='\u{1f}')
            .chain('\u{7f}'..='\u{9f}')
            .chain('\u{200b}'..='\u{200f}')
            .chain('\u{2028}'..='\u{202e}')
            .chain('\u{2060}'..='\u{206f}')
            .collect();
        let hidden = "\u{ad}\u{34f}\u{61c}\u{180e}\u{feff}\u{fe0f}\u{e0001}\u{e0100}";
        let raw = format!("{hidden}  你好{controls} مرحبا{hidden} e\u{301} 🚀  {controls}");
        let send = guard.broadcast(LIVE, HOST, 0, &[2], raw.as_bytes())?;
        assert_eq!(send.text(), "你好 مرحبا e\u{301} 🚀");
        Ok(())
    }

    #[test]
    fn rejects_bad_input_before_charging_and_bounds_bytes_before_stripping() -> Result<(), Denial> {
        let mut guard = guard()?;
        let full = "é".repeat(MAX_BROADCAST_BYTES / 2);
        let oversized = format!("{full}\0");
        let invalid: &[&[u8]] = &[
            b"",
            b"\xff",
            b"hi\xe2\x80",
            b"\xc0\x80",
            b"<b>hi</b>",
            b"a<",
            b">",
            " \u{3000}\u{200b}\u{200d}\u{2066}\u{2800}\u{3164}\0".as_bytes(),
            oversized.as_bytes(),
        ];
        for message in invalid {
            assert_eq!(
                guard.broadcast(LIVE, HOST, 0, &[2], message).err(),
                Some(Denial::InvalidMessage)
            );
        }
        for _ in 0..MAX_BROADCASTS {
            let send = guard.broadcast(LIVE, HOST, 0, &[2], full.as_bytes())?;
            assert_eq!(send.text(), full);
        }
        assert_eq!(
            guard.broadcast(LIVE, HOST, 0, &[2], b"hi").err(),
            Some(Denial::RateLimited)
        );
        Ok(())
    }

    #[test]
    fn rolling_limit_survives_host_and_room_changes() -> Result<(), Denial> {
        let mut guard = guard()?;
        assert!(guard.broadcast(LIVE, HOST, 0, &[2, 3], b"hi").is_ok());
        for _ in 1..MAX_BROADCASTS {
            assert!(guard.broadcast(LIVE, HOST, 1, &[2], b"hi").is_ok());
        }
        let next = Meeting {
            host_user_id: 12,
            ..LIVE
        };
        let actor = Actor {
            identity: Identity::User(12),
            ..HOST
        };
        assert_eq!(
            guard.broadcast(next, HOST, 59, &[4], b"hi").err(),
            Some(Denial::HostRequired)
        );
        for time in [1, 59] {
            assert_eq!(
                guard.broadcast(next, actor, time, &[4], b"hi").err(),
                Some(Denial::RateLimited)
            );
        }
        assert!(guard.broadcast(next, actor, 60, &[4], b"hi").is_ok());
        assert_eq!(
            guard.broadcast(next, actor, 60, &[4], b"hi").err(),
            Some(Denial::RateLimited)
        );
        assert!(guard.broadcast(next, actor, 61, &[4], b"hi").is_ok());
        Ok(())
    }

    #[test]
    fn clock_never_rewinds_or_wraps() -> Result<(), Denial> {
        let mut guard = guard()?;
        assert_eq!(
            guard.broadcast(LIVE, HOST, u64::MAX, &[2], b"").err(),
            Some(Denial::InvalidMessage)
        );
        assert_eq!(
            guard.broadcast(LIVE, HOST, 0, &[2], b"hi").err(),
            Some(Denial::ClockRegression)
        );
        for _ in 0..MAX_BROADCASTS {
            assert!(guard.broadcast(LIVE, HOST, u64::MAX, &[2], b"hi").is_ok());
        }
        assert_eq!(
            guard.broadcast(LIVE, HOST, u64::MAX, &[2], b"hi").err(),
            Some(Denial::RateLimited)
        );
        Ok(())
    }

    #[test]
    fn end_is_immediate_scoped_and_irreversible() -> Result<(), Denial> {
        let ended = Meeting {
            ended: true,
            ..LIVE
        };
        let foreign = Meeting {
            meeting_id: 8,
            ..ended
        };
        for explicit in [true, false] {
            let mut guard = guard()?;
            assert_eq!(guard.end(8), Err(Denial::InvalidScope));
            assert_eq!(
                guard.broadcast(foreign, HOST, 9, &[2], b"hi").err(),
                Some(Denial::InvalidScope)
            );
            assert!(guard.broadcast(LIVE, HOST, 9, &[2], b"hi").is_ok());
            if explicit {
                guard.end(7)?;
                guard.end(7)?;
            } else {
                assert_eq!(
                    guard.broadcast(ended, HOST, 0, &[], b"").err(),
                    Some(Denial::MeetingEnded)
                );
            }
            assert_eq!(
                guard.broadcast(LIVE, HOST, u64::MAX, &[2], b"hi").err(),
                Some(Denial::MeetingEnded)
            );
        }
        Ok(())
    }
}
