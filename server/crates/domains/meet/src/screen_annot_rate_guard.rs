//! Serialize ephemeral ink delivery through one guard per share. Select the
//! guard by the target scope and supply fresh committed share and participant
//! facts for the verified connection on every call. Keep the same identity
//! across reconnects. Only points and the requested action come from the client.
//! Deliver immediately on success and recheck retries. No ink is retained.
#![forbid(unsafe_code)]

use super::rtc_session_policy::{Identity, Role};

/// Matches the Meet stage frame's MAX_INK_POINTS, counting x/y pairs.
pub const MAX_POINTS_PER_STROKE: usize = 512;
pub const WINDOW_MS: i64 = 1_000;
pub const MAX_EVENTS_PER_PARTICIPANT: usize = 20;
pub const MAX_EVENTS_PER_SHARE: usize = 120;

#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Scope {
    pub tenant_id: i64,
    pub meeting_id: i64,
    /// Publication epoch. Never reuse it for a replacement share.
    pub share_id: u64,
}

#[derive(Clone, Copy, Eq, PartialEq)]
pub enum ShareState {
    Active,
    Paused,
    Ended,
}

#[derive(Clone, Copy)]
pub struct Share {
    pub scope: Scope,
    pub state: ShareState,
    pub presenter_user_id: i64,
    pub host_user_id: i64,
}

#[derive(Clone, Copy)]
pub struct Participant {
    pub scope: Scope,
    pub identity: Identity,
    pub role: Role,
    pub active: bool,
    /// Current grant for this exact share, including for the host and presenter.
    pub can_annotate: bool,
}

#[derive(Clone, Copy)]
pub struct Point {
    pub x: f64,
    pub y: f64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    InvalidScope,
    Paused,
    Ended,
    Forbidden,
    InvalidPointCount,
    InvalidCoordinate,
    InvalidTime,
    RateLimited,
}

#[derive(Clone, Copy)]
struct Event {
    actor: Identity,
    at_ms: i64,
}

pub struct ScreenAnnotRateGuard {
    scope: Scope,
    ended: bool,
    last_ms: i64,
    events: [Option<Event>; MAX_EVENTS_PER_SHARE],
}

impl ScreenAnnotRateGuard {
    pub fn new(scope: Scope) -> Result<Self, Denial> {
        if scope.tenant_id <= 0 || scope.meeting_id <= 0 || scope.share_id == 0 {
            return Err(Denial::InvalidScope);
        }
        Ok(Self {
            scope,
            ended: false,
            last_ms: 0,
            events: [None; MAX_EVENTS_PER_SHARE],
        })
    }

    /// Apply a committed end even when no participant is sending ink.
    pub fn end(&mut self, scope: Scope) -> Result<(), Denial> {
        if scope != self.scope {
            return Err(Denial::InvalidScope);
        }
        self.ended = true;
        self.events.fill(None);
        Ok(())
    }

    fn authorize(&mut self, share: Share, actor: Participant) -> Result<(), Denial> {
        if share.scope != self.scope || actor.scope != self.scope {
            return Err(Denial::InvalidScope);
        }
        if share.state == ShareState::Ended {
            self.end(share.scope)?;
        }
        if self.ended {
            return Err(Denial::Ended);
        }
        if share.state == ShareState::Paused {
            return Err(Denial::Paused);
        }
        if !actor.active
            || !actor.can_annotate
            || share.host_user_id <= 0
            || share.presenter_user_id <= 0
        {
            return Err(Denial::Forbidden);
        }
        match (actor.identity, actor.role) {
            (Identity::User(id @ 1..), Role::Host) if id == share.host_user_id => Ok(()),
            (Identity::User(id @ 1..), Role::Member) if id != share.host_user_id => Ok(()),
            (Identity::User(id @ 1..), Role::GuestAccount)
                if id != share.host_user_id && id != share.presenter_user_id =>
            {
                Ok(())
            }
            (Identity::Guest(1..), Role::PublicGuest) => Ok(()),
            _ => Err(Denial::Forbidden),
        }
    }

    /// Accept the complete stroke or none of it. Use server monotonic milliseconds.
    pub fn stroke(
        &mut self,
        share: Share,
        actor: Participant,
        now_ms: i64,
        points: &[Point],
    ) -> Result<(), Denial> {
        self.authorize(share, actor)?;
        if !(1..=MAX_POINTS_PER_STROKE).contains(&points.len()) {
            return Err(Denial::InvalidPointCount);
        }
        for point in points {
            if !(0.0..=1.0).contains(&point.x) || !(0.0..=1.0).contains(&point.y) {
                return Err(Denial::InvalidCoordinate);
            }
        }
        self.charge(actor.identity, now_ms)
    }

    /// Clearing consumes a slot and never resets anyone's stroke budget.
    pub fn clear_all(
        &mut self,
        share: Share,
        actor: Participant,
        now_ms: i64,
    ) -> Result<(), Denial> {
        self.authorize(share, actor)?;
        if actor.identity != Identity::User(share.presenter_user_id)
            && actor.identity != Identity::User(share.host_user_id)
        {
            return Err(Denial::Forbidden);
        }
        self.charge(actor.identity, now_ms)
    }

    // Both budgets use (now - window, now]. Reuse only expired slots, so
    // participant churn cannot evict live entries or grow the ledger.
    fn charge(&mut self, actor: Identity, now_ms: i64) -> Result<(), Denial> {
        if now_ms < 0 || now_ms < self.last_ms {
            return Err(Denial::InvalidTime);
        }
        let cutoff = now_ms.checked_sub(WINDOW_MS).ok_or(Denial::InvalidTime)?;
        self.last_ms = now_ms;
        let used = self
            .events
            .iter()
            .flatten()
            .filter(|event| event.actor == actor && event.at_ms > cutoff)
            .count();
        if used >= MAX_EVENTS_PER_PARTICIPANT {
            return Err(Denial::RateLimited);
        }
        let slot = self
            .events
            .iter_mut()
            .find(|slot| slot.is_none_or(|event| event.at_ms <= cutoff))
            .ok_or(Denial::RateLimited)?;
        *slot = Some(Event {
            actor,
            at_ms: now_ms,
        });
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SCOPE: Scope = Scope {
        tenant_id: 1,
        meeting_id: 2,
        share_id: 3,
    };
    const LIVE: Share = Share {
        scope: SCOPE,
        state: ShareState::Active,
        presenter_user_id: 10,
        host_user_id: 11,
    };
    const MEMBER: Participant = Participant {
        scope: SCOPE,
        identity: Identity::User(12),
        role: Role::Member,
        active: true,
        can_annotate: true,
    };
    const PRESENTER: Participant = Participant {
        identity: Identity::User(LIVE.presenter_user_id),
        ..MEMBER
    };
    const HOST: Participant = Participant {
        identity: Identity::User(LIVE.host_user_id),
        role: Role::Host,
        ..MEMBER
    };
    const DOT: Point = Point { x: 0.0, y: 1.0 };

    #[test]
    fn scope_precedes_state_and_foreign_ends_cannot_close_the_share() -> Result<(), Denial> {
        for scope in [
            Scope {
                tenant_id: -1,
                ..SCOPE
            },
            Scope {
                meeting_id: 0,
                ..SCOPE
            },
            Scope {
                share_id: 0,
                ..SCOPE
            },
        ] {
            assert_eq!(
                ScreenAnnotRateGuard::new(scope).err(),
                Some(Denial::InvalidScope)
            );
        }
        let mut guard = ScreenAnnotRateGuard::new(SCOPE)?;
        let ended = Share {
            state: ShareState::Ended,
            ..LIVE
        };
        for scope in [
            Scope {
                tenant_id: 9,
                ..SCOPE
            },
            Scope {
                meeting_id: 9,
                ..SCOPE
            },
            Scope {
                share_id: 9,
                ..SCOPE
            },
        ] {
            assert_eq!(guard.end(scope), Err(Denial::InvalidScope));
            assert_eq!(
                guard.stroke(Share { scope, ..ended }, MEMBER, -1, &[]),
                Err(Denial::InvalidScope)
            );
            assert_eq!(
                guard.clear_all(ended, Participant { scope, ..HOST }, 0),
                Err(Denial::InvalidScope)
            );
        }
        guard.stroke(LIVE, MEMBER, 0, &[DOT])?;
        assert_eq!(guard.clear_all(ended, HOST, 0), Err(Denial::Ended));
        assert_eq!(guard.stroke(LIVE, MEMBER, 1, &[DOT]), Err(Denial::Ended));
        let foreign = Scope {
            share_id: 4,
            ..SCOPE
        };
        assert_eq!(
            guard.clear_all(
                Share {
                    scope: foreign,
                    ..LIVE
                },
                HOST,
                1
            ),
            Err(Denial::InvalidScope)
        );
        Ok(())
    }

    #[test]
    fn pause_blocks_both_actions_and_authority_is_rechecked() -> Result<(), Denial> {
        let mut guard = ScreenAnnotRateGuard::new(SCOPE)?;
        let paused = Share {
            state: ShareState::Paused,
            ..LIVE
        };
        assert_eq!(
            guard.stroke(paused, PRESENTER, 0, &[DOT]),
            Err(Denial::Paused)
        );
        assert_eq!(guard.clear_all(paused, HOST, 0), Err(Denial::Paused));
        for actor in [MEMBER, PRESENTER, HOST] {
            guard.stroke(LIVE, actor, 0, &[DOT])?;
            for denied in [
                Participant {
                    can_annotate: false,
                    ..actor
                },
                Participant {
                    active: false,
                    ..actor
                },
            ] {
                assert_eq!(
                    guard.stroke(LIVE, denied, 1, &[DOT]),
                    Err(Denial::Forbidden)
                );
                assert_eq!(guard.clear_all(LIVE, denied, 1), Err(Denial::Forbidden));
            }
        }
        guard.end(SCOPE)?;
        assert_eq!(guard.clear_all(LIVE, HOST, 2), Err(Denial::Ended));
        Ok(())
    }

    #[test]
    fn only_current_presenter_or_host_can_clear() -> Result<(), Denial> {
        let mut guard = ScreenAnnotRateGuard::new(SCOPE)?;
        guard.clear_all(LIVE, PRESENTER, 0)?;
        guard.clear_all(LIVE, HOST, 0)?;
        let guest = Participant {
            identity: Identity::Guest(LIVE.presenter_user_id),
            role: Role::PublicGuest,
            ..MEMBER
        };
        guard.stroke(LIVE, guest, 0, &[DOT])?;
        for actor in [
            MEMBER,
            guest,
            Participant {
                role: Role::Host,
                ..MEMBER
            },
            Participant {
                role: Role::GuestAccount,
                ..PRESENTER
            },
            Participant {
                role: Role::Member,
                ..HOST
            },
        ] {
            assert_eq!(guard.clear_all(LIVE, actor, 0), Err(Denial::Forbidden));
        }
        let transferred = Share {
            presenter_user_id: 12,
            host_user_id: 13,
            ..LIVE
        };
        for former in [PRESENTER, HOST] {
            assert_eq!(
                guard.clear_all(transferred, former, 1),
                Err(Denial::Forbidden)
            );
        }
        guard.clear_all(transferred, MEMBER, 1)
    }

    #[test]
    fn invalid_authority_and_identity_fail_closed() -> Result<(), Denial> {
        let mut guard = ScreenAnnotRateGuard::new(SCOPE)?;
        for share in [
            Share {
                presenter_user_id: 0,
                ..LIVE
            },
            Share {
                host_user_id: -1,
                ..LIVE
            },
        ] {
            assert_eq!(
                guard.stroke(share, MEMBER, 0, &[DOT]),
                Err(Denial::Forbidden)
            );
        }
        for identity in [Identity::User(0), Identity::User(-1), Identity::Guest(12)] {
            let actor = Participant { identity, ..MEMBER };
            assert_eq!(guard.stroke(LIVE, actor, 0, &[DOT]), Err(Denial::Forbidden));
        }
        Ok(())
    }

    #[test]
    fn reject_whole_invalid_strokes_without_charging() -> Result<(), Denial> {
        let mut guard = ScreenAnnotRateGuard::new(SCOPE)?;
        assert_eq!(
            guard.stroke(LIVE, MEMBER, 0, &[]),
            Err(Denial::InvalidPointCount)
        );
        assert_eq!(
            guard.stroke(LIVE, MEMBER, 0, &[DOT; MAX_POINTS_PER_STROKE + 1]),
            Err(Denial::InvalidPointCount)
        );
        for bad in [
            f64::NAN,
            f64::INFINITY,
            f64::NEG_INFINITY,
            -f64::EPSILON,
            1.0 + f64::EPSILON,
        ] {
            for point in [Point { x: bad, ..DOT }, Point { y: bad, ..DOT }] {
                assert_eq!(
                    guard.stroke(LIVE, MEMBER, 0, &[DOT, point]),
                    Err(Denial::InvalidCoordinate)
                );
            }
        }
        guard.stroke(LIVE, MEMBER, 0, &[DOT; MAX_POINTS_PER_STROKE])?;
        for _ in 1..MAX_EVENTS_PER_PARTICIPANT {
            guard.stroke(LIVE, MEMBER, 0, &[Point { x: 1.0, y: 0.0 }])?;
        }
        assert_eq!(
            guard.stroke(LIVE, MEMBER, 0, &[DOT]),
            Err(Denial::RateLimited)
        );
        Ok(())
    }

    #[test]
    fn clears_share_the_rolling_budget_and_expire_individually() -> Result<(), Denial> {
        let mut guard = ScreenAnnotRateGuard::new(SCOPE)?;
        guard.clear_all(LIVE, HOST, 0)?;
        for _ in 1..MAX_EVENTS_PER_PARTICIPANT {
            guard.stroke(LIVE, HOST, 100, &[DOT])?;
        }
        assert_eq!(
            guard.clear_all(LIVE, HOST, WINDOW_MS - 1),
            Err(Denial::RateLimited)
        );
        guard.stroke(LIVE, MEMBER, WINDOW_MS - 1, &[DOT])?;
        guard.stroke(LIVE, HOST, WINDOW_MS, &[DOT])?;
        assert_eq!(
            guard.stroke(LIVE, HOST, WINDOW_MS, &[DOT]),
            Err(Denial::RateLimited)
        );
        guard.clear_all(LIVE, HOST, WINDOW_MS + 100)
    }

    #[test]
    fn churn_cannot_evict_live_events() -> Result<(), Denial> {
        let mut guard = ScreenAnnotRateGuard::new(SCOPE)?;
        for id in 100..100 + MAX_EVENTS_PER_SHARE as i64 {
            let actor = Participant {
                identity: Identity::User(id),
                ..MEMBER
            };
            guard.stroke(LIVE, actor, 0, &[DOT])?;
        }
        assert_eq!(
            guard.clear_all(LIVE, HOST, WINDOW_MS - 1),
            Err(Denial::RateLimited)
        );
        guard.clear_all(LIVE, HOST, WINDOW_MS)
    }

    #[test]
    fn time_is_nonnegative_and_monotonic_across_actors_at_both_extremes() -> Result<(), Denial> {
        let mut guard = ScreenAnnotRateGuard::new(SCOPE)?;
        for now in [i64::MIN, -1] {
            assert_eq!(
                guard.stroke(LIVE, MEMBER, now, &[DOT]),
                Err(Denial::InvalidTime)
            );
        }
        guard.stroke(LIVE, MEMBER, 0, &[DOT])?;
        guard.clear_all(LIVE, HOST, i64::MAX - WINDOW_MS)?;
        assert_eq!(
            guard.stroke(LIVE, MEMBER, 1, &[DOT]),
            Err(Denial::InvalidTime)
        );
        for _ in 0..MAX_EVENTS_PER_PARTICIPANT {
            guard.clear_all(LIVE, HOST, i64::MAX)?;
        }
        assert_eq!(
            guard.clear_all(LIVE, HOST, i64::MAX - 1),
            Err(Denial::InvalidTime)
        );
        assert_eq!(
            guard.clear_all(LIVE, HOST, i64::MAX),
            Err(Denial::RateLimited)
        );
        Ok(())
    }
}
