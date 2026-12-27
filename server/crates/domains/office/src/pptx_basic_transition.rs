//! D06 Stage A (#1141). Validate a basic slide transition once, then sample
//! the presentation engine's slide layers without changing the source deck.
#![forbid(unsafe_code)]

use setjoin_presentation_format::{
    clamp_progress, evaluate_transition_frame, CardinalDirection, TransitionEffect,
};
pub use setjoin_presentation_format::{
    EightDirection, SplitDirection, TransitionFrameDescriptor, TransitionOrientation,
};

pub const MAX_DURATION_MS: u32 = 60_000;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TransitionKind {
    Fade,
    Push,
    Wipe,
    Split,
    Cut,
    Uncover,
    Cover,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Direction {
    /// Fade and Cut have no direction.
    None,
    /// Push and Wipe accept cardinal directions. Cover and Uncover also accept diagonals.
    Compass(EightDirection),
    Split {
        orient: TransitionOrientation,
        dir: SplitDirection,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TransitionError {
    UnsupportedDirection {
        kind: TransitionKind,
        direction: Direction,
    },
    InvalidDurationMs(u32),
}

/// A validated effect and its authored duration in milliseconds.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TransitionSpec {
    effect: TransitionEffect,
    duration_ms: u32,
}

impl TransitionSpec {
    /// Only Cut may be instantaneous. All durations are capped at 60 seconds.
    pub fn new(
        kind: TransitionKind,
        direction: Direction,
        duration_ms: u32,
    ) -> Result<Self, TransitionError> {
        use TransitionKind::*;

        let unsupported = TransitionError::UnsupportedDirection { kind, direction };
        let effect = match (kind, direction) {
            (Fade, Direction::None) => TransitionEffect::Fade { thru_blk: false },
            (Cut, Direction::None) => TransitionEffect::Cut { thru_blk: false },
            (Push | Wipe, Direction::Compass(dir)) => {
                let dir = match dir {
                    EightDirection::Left => CardinalDirection::Left,
                    EightDirection::Right => CardinalDirection::Right,
                    EightDirection::Up => CardinalDirection::Up,
                    EightDirection::Down => CardinalDirection::Down,
                    _ => return Err(unsupported),
                };
                if kind == Push {
                    TransitionEffect::Push { dir }
                } else {
                    TransitionEffect::Wipe { dir }
                }
            }
            (Split, Direction::Split { orient, dir }) => TransitionEffect::Split { orient, dir },
            (Uncover, Direction::Compass(dir)) => TransitionEffect::Uncover { dir },
            (Cover, Direction::Compass(dir)) => TransitionEffect::Cover { dir },
            _ => return Err(unsupported),
        };
        if duration_ms > MAX_DURATION_MS || (duration_ms == 0 && kind != Cut) {
            return Err(TransitionError::InvalidDurationMs(duration_ms));
        }
        Ok(Self {
            effect,
            duration_ms,
        })
    }

    /// Sample elapsed milliseconds with cubic smoothstep easing. Negative and
    /// NaN times start at zero. A timed Cut switches slides at the midpoint.
    /// Reduced motion always shows the incoming slide immediately.
    pub fn evaluate(&self, elapsed_ms: f64, reduced_motion: bool) -> TransitionFrameDescriptor {
        if reduced_motion || self.duration_ms == 0 {
            return evaluate_transition_frame(&TransitionEffect::Cut { thru_blk: false }, 1.0);
        }
        let t = clamp_progress(elapsed_ms / f64::from(self.duration_ms));
        evaluate_transition_frame(&self.effect, t * t * (3.0 - 2.0 * t))
    }
}

#[cfg(test)]
mod tests {
    use super::TransitionKind::*;
    use super::*;
    use setjoin_presentation_format::basic_transition_variant_catalog;

    #[test]
    fn every_kind_direction_pair_matches_the_d06_catalog_or_is_rejected() {
        use Direction::Compass;
        use EightDirection::*;
        use SplitDirection::{In, Out};
        use TransitionOrientation::{Horizontal, Vertical};

        let catalog = basic_transition_variant_catalog();
        let split = |orient, dir| Direction::Split { orient, dir };
        let directions = [
            (Direction::None, "default"),
            (Compass(Left), "l"),
            (Compass(Right), "r"),
            (Compass(Up), "u"),
            (Compass(Down), "d"),
            (Compass(LeftUp), "lu"),
            (Compass(RightUp), "ru"),
            (Compass(LeftDown), "ld"),
            (Compass(RightDown), "rd"),
            (split(Horizontal, In), "horz-in"),
            (split(Horizontal, Out), "horz-out"),
            (split(Vertical, In), "vert-in"),
            (split(Vertical, Out), "vert-out"),
        ];
        let mut accepted = 0;
        for (kind, family) in [
            (Fade, "fade"),
            (Push, "push"),
            (Wipe, "wipe"),
            (Split, "split"),
            (Cut, "cut"),
            (Uncover, "uncover"),
            (Cover, "cover"),
        ] {
            for (direction, key) in directions {
                let key = if kind == Fade && direction == Direction::None {
                    "smooth"
                } else {
                    key
                };
                let expected = catalog
                    .iter()
                    .find(|item| item.family == family && item.variant_key == key);
                let result = TransitionSpec::new(kind, direction, 400);
                if let Some(item) = expected {
                    accepted += 1;
                    let spec = result.unwrap();
                    assert_eq!(
                        spec.evaluate(100.0, true),
                        evaluate_transition_frame(&TransitionEffect::Cut { thru_blk: false }, 1.0)
                    );
                    assert_eq!(
                        spec.evaluate(100.0, false),
                        evaluate_transition_frame(&item.effect, 0.15625),
                        "{kind:?} {direction:?}"
                    );
                } else {
                    assert_eq!(
                        result,
                        Err(TransitionError::UnsupportedDirection { kind, direction })
                    );
                }
            }
        }
        assert_eq!(accepted, 30);
    }

    #[test]
    fn duration_bounds_and_instant_cut() {
        for ms in [1, 60_000] {
            assert!(TransitionSpec::new(Fade, Direction::None, ms).is_ok());
        }
        for ms in [0, 60_001, u32::MAX] {
            assert_eq!(
                TransitionSpec::new(Fade, Direction::None, ms),
                Err(TransitionError::InvalidDurationMs(ms))
            );
        }
        let cut = TransitionSpec::new(Cut, Direction::None, 0).unwrap();
        let frame = cut.evaluate(0.0, false);
        assert_eq!(frame.progress, 1.0);
        assert!(frame.incoming.visible && !frame.outgoing.visible);
        let timed = TransitionSpec::new(Cut, Direction::None, 100).unwrap();
        assert!(!timed.evaluate(49.0, false).incoming.visible);
        assert!(timed.evaluate(50.0, false).incoming.visible);
        assert_eq!(
            TransitionSpec::new(Cut, Direction::None, 60_001),
            Err(TransitionError::InvalidDurationMs(60_001))
        );
    }

    #[test]
    fn smoothstep_clamps_before_easing_and_drives_the_slide_layers() {
        let fade = TransitionSpec::new(Fade, Direction::None, 400).unwrap();
        for (elapsed, expected) in [
            (f64::NEG_INFINITY, 0.0),
            (-100.0, 0.0),
            (f64::NAN, 0.0),
            (0.0, 0.0),
            (100.0, 0.15625),
            (200.0, 0.5),
            (300.0, 0.84375),
            (400.0, 1.0),
            (800.0, 1.0),
            (f64::INFINITY, 1.0),
        ] {
            let frame = fade.evaluate(elapsed, false);
            assert_eq!(frame.progress, expected);
            assert_eq!(frame.incoming.opacity, expected);
        }
    }
}
