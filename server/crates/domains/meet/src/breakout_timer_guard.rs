//! One timer per committed set of breakout rooms. Serialize commands and ticks
//! using server monotonic seconds. Supply the current verified participant on
//! every command. Never take identity, role, room membership or time from a client.
//!
//! Retire the guard when the room set closes. The caller owns delivery and
//! retries, and must recheck the room set before committing a return through
//! the meeting reducer. This guard performs no I/O and grants no media access.
#![forbid(unsafe_code)]

use super::rtc_session_policy::{Identity, Role, RoomId};

pub const MAX_BREAKOUTS: usize = 20;
pub const MAX_DURATION_SECS: u64 = 4 * 60 * 60;
pub const MAX_GRACE_SECS: u64 = 5 * 60;
pub const MAX_BROADCAST_BYTES: usize = 1024;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Actor {
    pub meeting_id: i64,
    pub identity: Identity,
    pub role: Role,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    InvalidScope,
    InvalidRooms,
    HostRequired,
    InvalidDuration,
    InvalidGrace,
    ClockRegression,
    TimeOverflow,
    AlreadyStarted,
    NotRunning,
    InvalidBroadcast,
}

/// Countdown values are positive. A late tick can skip grace entirely.
#[must_use = "dispatch and retain any return action for reconciliation"]
#[derive(Debug, Eq, PartialEq)]
pub enum Tick<'a> {
    Ready,
    Running {
        remaining_secs: u64,
    },
    Grace {
        remaining_secs: u64,
    },
    ReturnToMain {
        meeting_id: i64,
        from: &'a [RoomId],
        to: RoomId,
    },
    /// Return already issued. This says nothing about delivery success.
    Returned,
}

/// Deliver immediately as plain text to these children only.
#[must_use]
pub struct Broadcast<'a, 'text> {
    pub meeting_id: i64,
    pub rooms: &'a [RoomId],
    pub text: &'text str,
}

#[derive(Clone, Copy)]
enum State {
    Ready,
    Scheduled { ends_at: u64, return_at: u64 },
    Returned,
}

pub struct BreakoutTimer<'a> {
    host: Actor,
    main: RoomId,
    rooms: &'a [RoomId],
    last_secs: u64,
    state: State,
}

impl<'a> BreakoutTimer<'a> {
    /// Bind the host and all open children from the same meeting snapshot.
    pub fn new(
        meeting_id: i64,
        host_user_id: i64,
        main: RoomId,
        rooms: &'a [RoomId],
    ) -> Result<Self, Denial> {
        if meeting_id <= 0 || host_user_id <= 0 || main == 0 {
            return Err(Denial::InvalidScope);
        }
        if !(1..=MAX_BREAKOUTS).contains(&rooms.len()) {
            return Err(Denial::InvalidRooms);
        }
        // At most twenty children. Check uniqueness without allocating a roster.
        for (index, &room) in rooms.iter().enumerate() {
            if room == 0 || room == main || rooms.iter().take(index).any(|&r| r == room) {
                return Err(Denial::InvalidRooms);
            }
        }
        Ok(Self {
            host: Actor {
                meeting_id,
                identity: Identity::User(host_user_id),
                role: Role::Host,
            },
            main,
            rooms,
            last_secs: 0,
            state: State::Ready,
        })
    }

    fn observe(&mut self, now_secs: u64) -> Result<(), Denial> {
        if now_secs < self.last_secs {
            return Err(Denial::ClockRegression);
        }
        self.last_secs = now_secs;
        Ok(())
    }

    fn authorize(&mut self, actor: Actor, now_secs: u64) -> Result<(), Denial> {
        if actor != self.host {
            return Err(Denial::HostRequired);
        }
        // Even a rejected host command must not allow a later clock rollback
        // to resurrect a deadline. Only tick consumes the return action.
        self.observe(now_secs)
    }

    /// Start once. Zero grace requests immediate return at the deadline.
    pub fn start(
        &mut self,
        actor: Actor,
        now_secs: u64,
        duration_secs: u64,
        grace_secs: u64,
    ) -> Result<(), Denial> {
        self.authorize(actor, now_secs)?;
        if !matches!(self.state, State::Ready) {
            return Err(Denial::AlreadyStarted);
        }
        if !(1..=MAX_DURATION_SECS).contains(&duration_secs) {
            return Err(Denial::InvalidDuration);
        }
        if grace_secs > MAX_GRACE_SECS {
            return Err(Denial::InvalidGrace);
        }
        let ends_at = now_secs
            .checked_add(duration_secs)
            .ok_or(Denial::TimeOverflow)?;
        let return_at = ends_at
            .checked_add(grace_secs)
            .ok_or(Denial::TimeOverflow)?;
        self.state = State::Scheduled { ends_at, return_at };
        Ok(())
    }

    fn running(&mut self, actor: Actor, now_secs: u64) -> Result<(u64, u64), Denial> {
        self.authorize(actor, now_secs)?;
        match self.state {
            State::Scheduled { ends_at, return_at } if now_secs < ends_at => {
                Ok((ends_at, return_at))
            }
            _ => Err(Denial::NotRunning),
        }
    }

    /// Begin the configured grace now. Repeated closes cannot extend it.
    pub fn close_early(&mut self, actor: Actor, now_secs: u64) -> Result<Tick<'a>, Denial> {
        let (ends_at, return_at) = self.running(actor, now_secs)?;
        let grace = return_at.checked_sub(ends_at).ok_or(Denial::TimeOverflow)?;
        self.state = State::Scheduled {
            ends_at: now_secs,
            return_at: now_secs.checked_add(grace).ok_or(Denial::TimeOverflow)?,
        };
        self.tick(now_secs)
    }

    /// Validate the entire input before trimming so controls at the edges
    /// cannot disappear. No message history is retained.
    pub fn broadcast<'text>(
        &mut self,
        actor: Actor,
        now_secs: u64,
        text: &'text str,
    ) -> Result<Broadcast<'a, 'text>, Denial> {
        self.running(actor, now_secs)?;
        if text.len() > MAX_BROADCAST_BYTES
            || text.chars().any(|c| {
                c.is_control()
                    || matches!(
                        c,
                        '\u{061c}' | '\u{200e}' | '\u{200f}' | '\u{2028}'..='\u{202e}'
                            | '\u{2066}'..='\u{206f}'
                    )
            })
        {
            return Err(Denial::InvalidBroadcast);
        }
        let text = text.trim();
        if !crate::has_visible_text(text) {
            return Err(Denial::InvalidBroadcast);
        }
        Ok(Broadcast {
            meeting_id: self.host.meeting_id,
            rooms: self.rooms,
            text,
        })
    }

    /// Drive from the server scheduler, even in the absence of host commands.
    /// Both deadlines are absolute, so missed ticks never prolong the session.
    pub fn tick(&mut self, now_secs: u64) -> Result<Tick<'a>, Denial> {
        self.observe(now_secs)?;
        let (ends_at, return_at) = match self.state {
            State::Ready => return Ok(Tick::Ready),
            State::Returned => return Ok(Tick::Returned),
            State::Scheduled { ends_at, return_at } => (ends_at, return_at),
        };
        if now_secs < ends_at {
            return Ok(Tick::Running {
                remaining_secs: ends_at.checked_sub(now_secs).ok_or(Denial::TimeOverflow)?,
            });
        }
        if now_secs < return_at {
            return Ok(Tick::Grace {
                remaining_secs: return_at
                    .checked_sub(now_secs)
                    .ok_or(Denial::TimeOverflow)?,
            });
        }
        self.state = State::Returned;
        Ok(Tick::ReturnToMain {
            meeting_id: self.host.meeting_id,
            from: self.rooms,
            to: self.main,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const HOST: Actor = Actor {
        meeting_id: 7,
        identity: Identity::User(11),
        role: Role::Host,
    };
    const ROOMS: &[RoomId] = &[3, 2];

    fn timer() -> Result<BreakoutTimer<'static>, Denial> {
        BreakoutTimer::new(7, 11, 1, ROOMS)
    }

    fn return_action() -> Tick<'static> {
        Tick::ReturnToMain {
            meeting_id: 7,
            from: ROOMS,
            to: 1,
        }
    }

    #[test]
    fn requires_a_valid_scope_and_bounded_distinct_children() {
        for (meeting, host, main) in [(0, 11, 1), (7, -1, 1), (7, 11, 0)] {
            assert_eq!(
                BreakoutTimer::new(meeting, host, main, ROOMS).err(),
                Some(Denial::InvalidScope)
            );
        }
        let children = (2..=22).collect::<Vec<RoomId>>();
        for rooms in [&[][..], &[0], &[2, 1], &[3, 2, 3], &children] {
            assert_eq!(
                BreakoutTimer::new(7, 11, 1, rooms).err(),
                Some(Denial::InvalidRooms)
            );
        }
        assert!(BreakoutTimer::new(7, 11, 1, &[2]).is_ok());
        let full = (2..=21).collect::<Vec<RoomId>>();
        assert!(BreakoutTimer::new(7, 11, 1, &full).is_ok());
    }

    #[test]
    fn every_command_requires_the_live_host_of_this_meeting() -> Result<(), Denial> {
        let mut timer = timer()?;
        let denied = [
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
                identity: Identity::Guest(11),
                role: Role::PublicGuest,
                ..HOST
            },
        ];
        for actor in denied {
            assert_eq!(timer.start(actor, 99, 10, 5), Err(Denial::HostRequired));
        }
        timer.start(HOST, 0, 10, 5)?;
        for actor in denied {
            assert_eq!(timer.close_early(actor, 99), Err(Denial::HostRequired));
            assert_eq!(
                timer.broadcast(actor, 99, "hi").err(),
                Some(Denial::HostRequired)
            );
        }
        assert_eq!(timer.tick(0)?, Tick::Running { remaining_secs: 10 });
        Ok(())
    }

    #[test]
    fn invalid_bounds_and_overflow_never_partially_start() -> Result<(), Denial> {
        let mut timer = timer()?;
        for duration in [0, MAX_DURATION_SECS + 1, u64::MAX] {
            assert_eq!(
                timer.start(HOST, 0, duration, 0),
                Err(Denial::InvalidDuration)
            );
        }
        for grace in [MAX_GRACE_SECS + 1, u64::MAX] {
            assert_eq!(timer.start(HOST, 0, 1, grace), Err(Denial::InvalidGrace));
        }
        assert_eq!(timer.tick(0)?, Tick::Ready);
        timer.start(HOST, 0, MAX_DURATION_SECS, MAX_GRACE_SECS)?;
        assert_eq!(
            timer.tick(MAX_DURATION_SECS)?,
            Tick::Grace {
                remaining_secs: MAX_GRACE_SECS
            }
        );
        Ok(())
    }

    #[test]
    fn both_deadlines_must_fit_the_clock() -> Result<(), Denial> {
        let mut timer = timer()?;
        let now = u64::MAX - 1;
        assert_eq!(timer.start(HOST, now, 2, 0), Err(Denial::TimeOverflow));
        assert_eq!(timer.start(HOST, now, 1, 1), Err(Denial::TimeOverflow));
        assert_eq!(timer.tick(now)?, Tick::Ready);
        timer.start(HOST, now, 1, 0)?;
        assert_eq!(timer.tick(u64::MAX)?, return_action());
        Ok(())
    }

    #[test]
    fn exact_deadlines_return_once_and_forbid_restart() -> Result<(), Denial> {
        let mut timer = timer()?;
        assert_eq!(
            timer.broadcast(HOST, 10, "hi").err(),
            Some(Denial::NotRunning)
        );
        assert_eq!(timer.close_early(HOST, 10), Err(Denial::NotRunning));
        timer.start(HOST, 10, 5, 2)?;
        assert_eq!(timer.start(HOST, 11, 60, 2), Err(Denial::AlreadyStarted));
        assert_eq!(timer.tick(14)?, Tick::Running { remaining_secs: 1 });
        assert_eq!(
            timer.broadcast(HOST, 15, "hi").err(),
            Some(Denial::NotRunning)
        );
        assert_eq!(timer.tick(15)?, Tick::Grace { remaining_secs: 2 });
        assert_eq!(timer.tick(16)?, Tick::Grace { remaining_secs: 1 });
        assert_eq!(timer.tick(17)?, return_action());
        assert_eq!(timer.tick(17)?, Tick::Returned);
        assert_eq!(
            timer.broadcast(HOST, 18, "hi").err(),
            Some(Denial::NotRunning)
        );
        assert_eq!(timer.start(HOST, 18, 5, 2), Err(Denial::AlreadyStarted));
        assert_eq!(timer.close_early(HOST, 18), Err(Denial::NotRunning));
        assert_eq!(timer.tick(19)?, Tick::Returned);
        Ok(())
    }

    #[test]
    fn failed_commands_cannot_rewind_or_consume_a_missed_return() -> Result<(), Denial> {
        let mut timer = timer()?;
        timer.start(HOST, 10, 10, 5)?;
        assert_eq!(timer.tick(15)?, Tick::Running { remaining_secs: 5 });
        assert_eq!(timer.close_early(HOST, 14), Err(Denial::ClockRegression));
        assert_eq!(
            timer.broadcast(HOST, 30, "hi").err(),
            Some(Denial::NotRunning)
        );
        assert_eq!(
            timer.broadcast(HOST, 19, "hi").err(),
            Some(Denial::ClockRegression)
        );
        assert_eq!(timer.tick(24), Err(Denial::ClockRegression));
        assert_eq!(timer.tick(30)?, return_action());
        assert_eq!(timer.tick(10), Err(Denial::ClockRegression));
        assert_eq!(timer.tick(31)?, Tick::Returned);
        Ok(())
    }

    #[test]
    fn early_close_preserves_grace_without_renewing_it() -> Result<(), Denial> {
        let mut timer = timer()?;
        timer.start(HOST, 0, 60, 5)?;
        assert_eq!(
            timer.close_early(HOST, 3)?,
            Tick::Grace { remaining_secs: 5 }
        );
        assert_eq!(timer.close_early(HOST, 4), Err(Denial::NotRunning));
        assert_eq!(
            timer.broadcast(HOST, 4, "hi").err(),
            Some(Denial::NotRunning)
        );
        assert_eq!(timer.tick(8)?, return_action());
        Ok(())
    }

    #[test]
    fn zero_grace_returns_immediately_on_early_close() -> Result<(), Denial> {
        let mut timer = timer()?;
        timer.start(HOST, 0, 60, 0)?;
        assert_eq!(timer.close_early(HOST, 3)?, return_action());
        assert_eq!(timer.tick(3)?, Tick::Returned);
        Ok(())
    }

    #[test]
    fn broadcast_is_bounded_single_line_plain_text_for_children_only() -> Result<(), Denial> {
        let mut timer = timer()?;
        timer.start(HOST, 0, 10, 0)?;
        let full = "é".repeat(MAX_BROADCAST_BYTES / 2);
        for bad in [
            "",
            " \u{3000}",
            " \u{200b}\u{200d}\u{feff} ",
            "\nhi",
            "hi\r",
            "a\tb",
            "\0",
            "a\u{85}b",
            "\u{061c}",
            "a\u{200e}",
            "\u{200f}b",
            "a\u{2028}b",
            "a\u{2029}b",
            "\u{202a}a",
            "a\u{202e}b",
            "\u{2066}a",
            "a\u{2069}",
            &format!("{full} "),
        ] {
            assert_eq!(
                timer.broadcast(HOST, 1, bad).err(),
                Some(Denial::InvalidBroadcast)
            );
        }
        assert_eq!(timer.broadcast(HOST, 1, &full)?.text, full);
        let message = timer.broadcast(HOST, 2, "  مرحبا 世界  ")?;
        assert_eq!(message.meeting_id, 7);
        assert_eq!(message.rooms, ROOMS);
        assert_eq!(message.text, "مرحبا 世界");
        assert_eq!(timer.tick(10)?, return_action());
        Ok(())
    }
}
