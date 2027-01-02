//! Serialize one guard per live board with committed membership and lock changes.
//! Supply fresh server facts and monotonic time for every operation, including
//! retries. Keep the guard across reconnects and presenter changes. Retire it on
//! meeting end or loss of authority. Only apply the returned drawing, as plain
//! text and geometry, to the named board. The caller owns CRDT merge and I/O.
#![forbid(unsafe_code)]

pub use super::hand_raise_queue::Scope;
use super::rtc_session_policy::{Identity, Role};
use std::collections::{HashSet, VecDeque};

/// Match the Meet client's whiteboard data-channel budget.
pub const MAX_OP_BYTES: usize = 14_000;
pub const MAX_BOARD_BYTES: usize = 8 * 1024 * 1024;
pub const MAX_BOARD_OPS: usize = 10_000;
pub const MAX_POINTS: usize = 512;
pub const MAX_TEXT_BYTES: usize = 4096;
pub const MAX_COORDINATE: f64 = 1_000_000.0;
pub const MAX_USER_OPS_PER_SECOND: usize = 60;
pub const MAX_BOARD_OPS_PER_SECOND: usize = 240;

#[derive(Clone, Copy)]
pub enum Access {
    ReadOnly,
    Open,
    /// The current presenter's verified user ID. Hosts have no override.
    PresenterOnly(i64),
}

#[derive(Clone, Copy)]
pub struct Policy {
    pub scope: Scope,
    pub access: Access,
}

/// Verified session facts. Active requires live admission and entitlement.
/// A board write grant is required even for the host and presenter.
#[derive(Clone, Copy)]
pub struct Actor {
    pub scope: Scope,
    pub identity: Identity,
    pub role: Role,
    pub active: bool,
    pub revoked: bool,
    pub can_write: bool,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    InvalidScope,
    InvalidPolicy,
    Forbidden,
    PresenterRequired,
    InvalidOperation,
    Duplicate,
    RevisionConflict,
    InvalidPointCount,
    InvalidCoordinate,
    DegenerateShape,
    InvalidText,
    FrameTooLarge,
    BoardFull,
    ClockRegression,
    RateLimited,
    Capacity,
}

#[derive(Clone, Copy, PartialEq)]
pub struct Point {
    pub x: f64,
    pub y: f64,
}

impl Point {
    fn check(self) -> Result<(), Denial> {
        if [self.x, self.y]
            .into_iter()
            .all(|v| v.is_finite() && v.abs() <= MAX_COORDINATE)
        {
            Ok(())
        } else {
            Err(Denial::InvalidCoordinate)
        }
    }
}

#[derive(Clone, Copy)]
pub enum Shape {
    Line,
    Rectangle,
    Ellipse,
}

/// Use absolute endpoints or opposite corners so bounds cover the whole shape.
pub enum Drawing<'a, Text> {
    Stroke(&'a [Point]),
    Shape { kind: Shape, from: Point, to: Point },
    Text { at: Point, text: Text },
}

/// Decoded request. IDs are unique per author within the board, in any order.
pub struct Operation<'a> {
    pub scope: Scope,
    pub id: u64,
    /// Board revision observed by the author, starting at zero.
    pub base_revision: u64,
    pub drawing: Drawing<'a, &'a str>,
}

#[must_use]
pub struct Admission<'a> {
    pub scope: Scope,
    pub author: i64,
    pub id: u64,
    /// Board revision after this operation.
    pub revision: u64,
    pub drawing: Drawing<'a, String>,
}

impl<'a> Drawing<'a, &'a str> {
    fn validate(self) -> Result<Drawing<'a, String>, Denial> {
        match self {
            Self::Stroke(points) => {
                if !(1..=MAX_POINTS).contains(&points.len()) {
                    return Err(Denial::InvalidPointCount);
                }
                for point in points {
                    point.check()?;
                }
                Ok(Drawing::Stroke(points))
            }
            Self::Shape { kind, from, to } => {
                from.check()?;
                to.check()?;
                let degenerate = match kind {
                    Shape::Line => from == to,
                    Shape::Rectangle | Shape::Ellipse => from.x == to.x || from.y == to.y,
                };
                if degenerate {
                    return Err(Denial::DegenerateShape);
                }
                Ok(Drawing::Shape { kind, from, to })
            }
            Self::Text { at, text } => {
                at.check()?;
                Ok(Drawing::Text {
                    at,
                    text: sanitize(text)?,
                })
            }
        }
    }
}

fn sanitize(raw: &str) -> Result<String, Denial> {
    if raw.len() > MAX_TEXT_BYTES {
        return Err(Denial::InvalidText);
    }
    let mut clean = String::new();
    clean
        .try_reserve_exact(raw.len())
        .map_err(|_| Denial::Capacity)?;
    for ch in raw.chars() {
        if !ch.is_control()
            && !matches!(ch, '\u{00ad}' | '\u{034f}' | '\u{061c}' | '\u{180e}'
                | '\u{200b}' | '\u{200e}' | '\u{200f}' | '\u{2028}'..='\u{202e}'
                | '\u{2060}'..='\u{206f}' | '\u{feff}' | '\u{fffe}' | '\u{ffff}'
                | '\u{e0000}'..='\u{e007f}')
        {
            clean.push(ch);
        }
    }
    if !crate::has_visible_text(&clean) {
        return Err(Denial::InvalidText);
    }
    Ok(clean)
}

pub struct WhiteboardOpGuard {
    scope: Scope,
    seen: HashSet<(i64, u64)>,
    bytes: usize,
    last_ms: u64,
    recent: VecDeque<(u64, i64)>,
}

impl WhiteboardOpGuard {
    pub fn new(scope: Scope) -> Result<Self, Denial> {
        if scope.tenant_id <= 0 || scope.meeting_id <= 0 || scope.room == 0 {
            return Err(Denial::InvalidScope);
        }
        Ok(Self {
            scope,
            seen: HashSet::new(),
            bytes: 0,
            last_ms: 0,
            recent: VecDeque::new(),
        })
    }

    /// Each accepted operation adds one key, never evicted during the board's
    /// lifetime. MAX_BOARD_OPS bounds the revision independently of client IDs.
    pub fn revision(&self) -> u64 {
        self.seen.len() as u64
    }

    fn authorize(&self, policy: Policy, actor: Actor, target: Scope) -> Result<i64, Denial> {
        if policy.scope != self.scope || actor.scope != self.scope || target != self.scope {
            return Err(Denial::InvalidScope);
        }
        if matches!(policy.access, Access::PresenterOnly(..=0)) {
            return Err(Denial::InvalidPolicy);
        }
        if !actor.active || actor.revoked || !actor.can_write {
            return Err(Denial::Forbidden);
        }
        let (Identity::User(user @ 1..), Role::Host | Role::Member) = (actor.identity, actor.role)
        else {
            return Err(Denial::Forbidden);
        };
        match policy.access {
            Access::ReadOnly => Err(Denial::Forbidden),
            Access::PresenterOnly(id) if id != user => Err(Denial::PresenterRequired),
            Access::Open | Access::PresenterOnly(_) => Ok(user),
        }
    }

    /// Use the actual received frame length measured before decoding or
    /// sanitizing, never a client-declared size. Enforce MAX_OP_BYTES at ingress
    /// too. Each accepted operation consumes one slot in both rolling windows.
    pub fn admit<'a>(
        &mut self,
        policy: Policy,
        actor: Actor,
        now_ms: u64,
        wire_bytes: usize,
        op: Operation<'a>,
    ) -> Result<Admission<'a>, Denial> {
        let author = self.authorize(policy, actor, op.scope)?;
        if now_ms < self.last_ms {
            return Err(Denial::ClockRegression);
        }
        self.last_ms = now_ms;
        if op.id == 0 || wire_bytes == 0 {
            return Err(Denial::InvalidOperation);
        }
        if wire_bytes > MAX_OP_BYTES {
            return Err(Denial::FrameTooLarge);
        }
        let key = (author, op.id);
        if self.seen.contains(&key) {
            return Err(Denial::Duplicate);
        }
        if op.base_revision != self.revision() {
            return Err(Denial::RevisionConflict);
        }
        let bytes = self
            .bytes
            .checked_add(wire_bytes)
            .ok_or(Denial::BoardFull)?;
        if self.seen.len() >= MAX_BOARD_OPS || bytes > MAX_BOARD_BYTES {
            return Err(Denial::BoardFull);
        }

        // A single bounded history covers all authors, including reconnects.
        while let Some(&(at, _)) = self.recent.front() {
            if now_ms.checked_sub(at).ok_or(Denial::ClockRegression)? < 1000 {
                break;
            }
            self.recent.pop_front();
        }
        if self.recent.len() >= MAX_BOARD_OPS_PER_SECOND
            || self
                .recent
                .iter()
                .filter(|(_, user)| *user == author)
                .count()
                >= MAX_USER_OPS_PER_SECOND
        {
            return Err(Denial::RateLimited);
        }

        let drawing = op.drawing.validate()?;
        self.seen.try_reserve(1).map_err(|_| Denial::Capacity)?;
        self.recent.try_reserve(1).map_err(|_| Denial::Capacity)?;
        self.seen.insert(key);
        self.recent.push_back((now_ms, author));
        self.bytes = bytes;
        Ok(Admission {
            scope: self.scope,
            author,
            id: op.id,
            revision: self.revision(),
            drawing,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SCOPE: Scope = Scope {
        tenant_id: 1,
        meeting_id: 2,
        room: 3,
    };
    const OPEN: Policy = Policy {
        scope: SCOPE,
        access: Access::Open,
    };
    const MEMBER: Actor = Actor {
        scope: SCOPE,
        identity: Identity::User(7),
        role: Role::Member,
        active: true,
        revoked: false,
        can_write: true,
    };
    const A: Point = Point {
        x: -MAX_COORDINATE,
        y: 0.0,
    };
    const B: Point = Point {
        x: 0.0,
        y: MAX_COORDINATE,
    };

    fn stroke(id: u64) -> Operation<'static> {
        stroke_at(id, 0)
    }

    fn stroke_at(id: u64, base_revision: u64) -> Operation<'static> {
        Operation {
            scope: SCOPE,
            id,
            base_revision,
            drawing: Drawing::Stroke(&[A, B]),
        }
    }

    fn guard() -> WhiteboardOpGuard {
        WhiteboardOpGuard::new(SCOPE).unwrap()
    }

    #[test]
    fn every_source_must_match_all_scope_fields_before_replay_checks() {
        let mut board = guard();
        assert!(board.admit(OPEN, MEMBER, 0, 100, stroke(1)).is_ok());
        for scope in [
            Scope {
                tenant_id: 0,
                ..SCOPE
            },
            Scope {
                meeting_id: -1,
                ..SCOPE
            },
            Scope { room: 0, ..SCOPE },
        ] {
            assert_eq!(
                WhiteboardOpGuard::new(scope).err(),
                Some(Denial::InvalidScope)
            );
        }
        for scope in [
            Scope {
                tenant_id: 4,
                ..SCOPE
            },
            Scope {
                meeting_id: 4,
                ..SCOPE
            },
            Scope { room: 4, ..SCOPE },
        ] {
            for (policy, actor, op) in [
                (Policy { scope, ..OPEN }, MEMBER, stroke(1)),
                (OPEN, Actor { scope, ..MEMBER }, stroke(1)),
                (OPEN, MEMBER, Operation { scope, ..stroke(1) }),
            ] {
                assert_eq!(
                    board.admit(policy, actor, u64::MAX, 100, op).err(),
                    Some(Denial::InvalidScope)
                );
            }
        }
        assert!(board.admit(OPEN, MEMBER, 0, 100, stroke_at(2, 1)).is_ok());
    }

    #[test]
    fn lock_tracks_current_presenter_and_never_promotes_guests_or_hosts() {
        let mut board = guard();
        let locked = |user| Policy {
            access: Access::PresenterOnly(user),
            ..OPEN
        };
        let host = Actor {
            role: Role::Host,
            identity: Identity::User(8),
            ..MEMBER
        };
        for actor in [
            Actor {
                active: false,
                ..MEMBER
            },
            Actor {
                role: Role::GuestAccount,
                ..MEMBER
            },
            Actor {
                role: Role::PublicGuest,
                identity: Identity::Guest(7),
                ..MEMBER
            },
            Actor {
                identity: Identity::Guest(7),
                ..MEMBER
            },
            Actor {
                identity: Identity::User(0),
                ..MEMBER
            },
        ] {
            for policy in [OPEN, locked(7)] {
                assert_eq!(
                    board.admit(policy, actor, 0, 100, stroke(1)).err(),
                    Some(Denial::Forbidden)
                );
            }
        }
        let read_only = Policy {
            access: Access::ReadOnly,
            ..OPEN
        };
        assert_eq!(
            board.admit(read_only, host, 0, 100, stroke(1)).err(),
            Some(Denial::Forbidden)
        );
        assert_eq!(
            board.admit(locked(7), host, 0, 100, stroke(1)).err(),
            Some(Denial::PresenterRequired)
        );
        assert!(board.admit(locked(7), MEMBER, 0, 100, stroke(1)).is_ok());
        assert_eq!(
            board.admit(locked(0), MEMBER, 0, 100, stroke(1)).err(),
            Some(Denial::InvalidPolicy)
        );
        assert_eq!(
            board.admit(locked(8), MEMBER, 0, 100, stroke(1)).err(),
            Some(Denial::PresenterRequired)
        );
        assert!(board
            .admit(locked(8), host, 0, 100, stroke_at(1, 1))
            .is_ok());
    }

    #[test]
    fn competing_authors_must_rebase_without_losing_their_operation_id() -> Result<(), Denial> {
        let mut board = guard();
        let other = Actor {
            identity: Identity::User(8),
            ..MEMBER
        };
        assert_eq!(board.revision(), 0);
        let first = board.admit(OPEN, MEMBER, 10, 100, stroke(99))?;
        assert_eq!(first.revision, 1);
        for base in [0, 2, u64::MAX] {
            assert_eq!(
                board.admit(OPEN, other, 11, 100, stroke_at(99, base)).err(),
                Some(Denial::RevisionConflict)
            );
        }
        assert_eq!(board.revision(), 1);
        assert_eq!(board.bytes, 100);
        assert_eq!(board.recent.len(), 1);
        let second = board.admit(OPEN, other, 12, 100, stroke_at(99, first.revision))?;
        assert_eq!(second.revision, 2);
        assert_eq!(
            board.admit(OPEN, other, 12, 100, stroke_at(99, 1)).err(),
            Some(Denial::Duplicate)
        );
        let third = board.admit(OPEN, MEMBER, 12, 100, stroke_at(1, second.revision))?;
        assert_eq!(third.revision, 3);
        Ok(())
    }

    #[test]
    fn revoked_and_view_only_presenters_cannot_write_or_probe_replays() -> Result<(), Denial> {
        let mut board = guard();
        let locked = Policy {
            access: Access::PresenterOnly(7),
            ..OPEN
        };
        let first = board.admit(OPEN, MEMBER, 0, 100, stroke(1))?;
        for actor in [
            Actor {
                revoked: true,
                ..MEMBER
            },
            Actor {
                can_write: false,
                ..MEMBER
            },
        ] {
            for policy in [OPEN, locked] {
                for op in [stroke(1), stroke(2), stroke_at(2, first.revision)] {
                    assert_eq!(
                        board.admit(policy, actor, 1, 100, op).err(),
                        Some(Denial::Forbidden)
                    );
                }
            }
        }
        assert_eq!(board.revision(), 1);
        assert_eq!(board.bytes, 100);
        assert_eq!(board.recent.len(), 1);
        let next = board.admit(locked, MEMBER, 2, 100, stroke_at(2, first.revision))?;
        assert_eq!(next.revision, 2);
        Ok(())
    }

    #[test]
    fn stroke_limits_apply_together_before_advancing_the_board() -> Result<(), Denial> {
        let mut board = guard();
        let mut points = [A; MAX_POINTS + 1];
        points[MAX_POINTS - 1].y = MAX_COORDINATE + 1.0;
        for (len, denial) in [
            (MAX_POINTS + 1, Denial::InvalidPointCount),
            (MAX_POINTS, Denial::InvalidCoordinate),
        ] {
            let op = Operation {
                drawing: Drawing::Stroke(&points[..len]),
                ..stroke(1)
            };
            assert_eq!(
                board.admit(OPEN, MEMBER, 0, MAX_OP_BYTES, op).err(),
                Some(denial)
            );
        }
        assert_eq!(board.revision(), 0);
        assert_eq!(board.bytes, 0);
        assert!(board.recent.is_empty());
        points[MAX_POINTS - 1].y = MAX_COORDINATE;
        let op = Operation {
            drawing: Drawing::Stroke(&points[..MAX_POINTS]),
            ..stroke(1)
        };
        assert_eq!(board.admit(OPEN, MEMBER, 0, MAX_OP_BYTES, op)?.revision, 1);
        Ok(())
    }

    #[test]
    fn all_coordinates_are_checked_before_charging_or_recording_an_id() {
        let mut board = guard();
        for value in [
            f64::NAN,
            f64::INFINITY,
            f64::NEG_INFINITY,
            MAX_COORDINATE + 1.0,
            -MAX_COORDINATE - 1.0,
        ] {
            for bad in [Point { x: value, ..B }, Point { y: value, ..A }] {
                let points = [A, B, bad];
                for drawing in [
                    Drawing::Stroke(&points),
                    Drawing::Shape {
                        kind: Shape::Line,
                        from: bad,
                        to: B,
                    },
                    Drawing::Shape {
                        kind: Shape::Rectangle,
                        from: A,
                        to: bad,
                    },
                    Drawing::Text {
                        at: bad,
                        text: "hello",
                    },
                ] {
                    let op = Operation {
                        drawing,
                        ..stroke(1)
                    };
                    assert_eq!(
                        board.admit(OPEN, MEMBER, 0, 100, op).err(),
                        Some(Denial::InvalidCoordinate)
                    );
                }
            }
        }
        assert_eq!(board.bytes, 0);
        assert!(board.recent.is_empty());
        assert!(board.admit(OPEN, MEMBER, 0, 100, stroke(1)).is_ok());
    }

    #[test]
    fn point_limits_and_shape_dimensions() {
        for points in [&[][..], &[A; MAX_POINTS + 1]] {
            assert_eq!(
                Drawing::Stroke(points).validate().err(),
                Some(Denial::InvalidPointCount)
            );
        }
        assert!(Drawing::Stroke(&[A; MAX_POINTS]).validate().is_ok());
        let shape = |kind, to| Drawing::Shape { kind, from: A, to }.validate();
        let horizontal = Point { x: B.x, y: A.y };
        assert!(shape(Shape::Line, horizontal).is_ok());
        assert_eq!(shape(Shape::Line, A).err(), Some(Denial::DegenerateShape));
        for kind in [Shape::Rectangle, Shape::Ellipse] {
            assert_eq!(shape(kind, horizontal).err(), Some(Denial::DegenerateShape));
            assert!(shape(kind, B).is_ok());
        }
    }

    #[test]
    fn text_is_bounded_before_filtering_and_only_clean_text_leaves() {
        let mut board = guard();
        let exact = "é".repeat(MAX_TEXT_BYTES / 2);
        for text in ["", " \t\u{2029}\u{2066}", "\u{fe0f}", &format!("{exact}\n")] {
            let op = Operation {
                drawing: Drawing::Text { at: A, text },
                ..stroke(1)
            };
            assert_eq!(
                board.admit(OPEN, MEMBER, 1, MAX_OP_BYTES, op).err(),
                Some(Denial::InvalidText)
            );
        }
        let text =
            "中\r\n\0\u{85}\u{061c}\u{200e}\u{200f}\u{2028}\u{2029}\u{202e}\u{2066}\u{2069}é";
        let op = Operation {
            drawing: Drawing::Text { at: A, text },
            ..stroke(1)
        };
        let accepted = board.admit(OPEN, MEMBER, 1, 200, op).unwrap();
        assert_eq!(
            (accepted.scope, accepted.author, accepted.id),
            (SCOPE, 7, 1)
        );
        assert!(matches!(accepted.drawing, Drawing::Text { at, text } if at == A && text == "中é"));
        assert_eq!(sanitize(&exact).unwrap(), exact);
        assert_eq!(sanitize("❤\u{fe0f}").as_deref(), Ok("❤\u{fe0f}"));
    }

    #[test]
    fn invisible_text_cannot_stand_alone_or_survive_between_visible_characters() {
        for ch in ['\u{00ad}', '\u{034f}', '\u{180e}', '\u{fffe}', '\u{ffff}']
            .into_iter()
            .chain('\u{e0000}'..='\u{e007f}')
        {
            assert_eq!(sanitize(&ch.to_string()), Err(Denial::InvalidText));
            assert_eq!(sanitize(&format!("a{ch}b")).as_deref(), Ok("ab"));
        }
    }

    #[test]
    fn rolling_limit_follows_author_across_role_changes_and_expires_per_op() {
        let mut board = guard();
        let host = Actor {
            role: Role::Host,
            ..MEMBER
        };
        let other = Actor {
            identity: Identity::User(8),
            ..MEMBER
        };
        for id in (1..=MAX_USER_OPS_PER_SECOND as u64).rev() {
            let time = if id == 1 { 1 } else { 0 };
            let op = stroke_at(id, board.revision());
            assert!(board.admit(OPEN, MEMBER, time, 100, op).is_ok());
        }
        let next = stroke_at(100, board.revision());
        assert_eq!(
            board.admit(OPEN, host, 999, 100, next).err(),
            Some(Denial::RateLimited)
        );
        let op = stroke_at(1, board.revision());
        assert!(board.admit(OPEN, other, 999, 100, op).is_ok());
        let op = stroke_at(100, board.revision());
        assert!(board.admit(OPEN, host, 1000, 100, op).is_ok());
        assert_eq!(board.recent.len(), 3);
        assert_eq!(
            board.admit(OPEN, host, 1000, 100, stroke(1)).err(),
            Some(Denial::Duplicate)
        );
        let op = stroke_at(101, board.revision());
        assert!(board.admit(OPEN, MEMBER, u64::MAX, 100, op).is_ok());
        assert_eq!(
            board.admit(OPEN, MEMBER, 0, 100, stroke(102)).err(),
            Some(Denial::ClockRegression)
        );
    }

    #[test]
    fn rotating_authors_cannot_bypass_board_rate_or_lifetime_count() {
        let mut board = guard();
        for i in 0..MAX_BOARD_OPS {
            let actor = Actor {
                identity: Identity::User(i as i64 + 1),
                ..MEMBER
            };
            let time = (i / MAX_BOARD_OPS_PER_SECOND) as u64 * 1000;
            if i == MAX_BOARD_OPS_PER_SECOND {
                assert_eq!(
                    board
                        .admit(OPEN, actor, 999, 100, stroke_at(1, i as u64))
                        .err(),
                    Some(Denial::RateLimited)
                );
            }
            assert!(board
                .admit(OPEN, actor, time, 100, stroke_at(1, i as u64))
                .is_ok());
        }
        let op = stroke_at(2, MAX_BOARD_OPS as u64);
        assert_eq!(
            board.admit(OPEN, MEMBER, u64::MAX, 100, op).err(),
            Some(Denial::BoardFull)
        );
    }

    #[test]
    fn frame_and_cumulative_byte_caps_are_inclusive() {
        let mut board = guard();
        for (id, bytes, reason) in [
            (0, 100, Denial::InvalidOperation),
            (1, 0, Denial::InvalidOperation),
            (1, MAX_OP_BYTES + 1, Denial::FrameTooLarge),
            (1, usize::MAX, Denial::FrameTooLarge),
        ] {
            assert_eq!(
                board.admit(OPEN, MEMBER, 0, bytes, stroke(id)).err(),
                Some(reason)
            );
        }
        board.bytes = MAX_BOARD_BYTES - MAX_OP_BYTES;
        assert!(board
            .admit(OPEN, MEMBER, 0, MAX_OP_BYTES, stroke(1))
            .is_ok());
        assert_eq!(
            board.admit(OPEN, MEMBER, 1000, 1, stroke_at(2, 1)).err(),
            Some(Denial::BoardFull)
        );
        assert_eq!(board.bytes, MAX_BOARD_BYTES);
        assert_eq!(board.seen.len(), 1);
    }
}
