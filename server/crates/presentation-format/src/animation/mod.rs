//! Slide-local object effects. No slide transitions, presenter content or wall clock.
#[cfg(test)]
mod animation_tests;
mod path;
mod playback;
mod xml;

use crate::{ObjectId, ObjectRegistry};
use std::sync::Arc;

pub use path::{MotionPath, MotionPoint, MAX_PATH_BYTES, MAX_PATH_SEGMENTS};
pub use playback::{
    AnimationFrame, AnimationPlayer, AnimationStart, AnimationValue, START_TOLERANCE_MS,
};
pub(crate) use xml::{order_transition, parse_slide_timing, splice_slide_timing};
pub use xml::{TimingXml, MAX_TIMING_BYTES, MAX_TIMING_DEPTH, MAX_TIMING_NODES};

pub const MAX_ANIMATION_STEPS: usize = 256;
pub const MAX_REPEAT_COUNT: u32 = 100;
pub const MAX_DELAY_MS: u32 = 3_600_000;
pub const MAX_DURATION_MS: u32 = 600_000;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AnimationError {
    InvalidIndex,
    UnknownObject(ObjectId),
    InvalidPath,
    InvalidDuration,
    InvalidDelay,
    InvalidRepeat,
    TooManySteps,
    TimingLimit,
    InvalidTiming,
    /// Replacing this time tree would discard unsupported behavior or extensions.
    UnsupportedTiming,
}

impl std::fmt::Display for AnimationError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "object animation: {self:?}")
    }
}
impl std::error::Error for AnimationError {}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AnimationClass {
    Entrance,
    Emphasis,
    Exit,
    MotionPath,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AnimationEffect {
    Appear,
    Fade,
    FlyIn,
    Zoom,
    Pulse,
    Spin,
    GrowShrink,
    ColorChange([u8; 3]),
    Disappear,
    FadeOut,
    FlyOut,
    MotionPath(MotionPath),
}

impl AnimationEffect {
    pub fn class(&self) -> AnimationClass {
        use AnimationClass::*;
        match self {
            Self::Appear | Self::Fade | Self::FlyIn | Self::Zoom => Entrance,
            Self::Pulse | Self::Spin | Self::GrowShrink | Self::ColorChange(_) => Emphasis,
            Self::Disappear | Self::FadeOut | Self::FlyOut => Exit,
            Self::MotionPath(_) => MotionPath,
        }
    }
}

/// With/after steps follow the immediately preceding step, including in a
/// trigger group. At the head of the timeline they start relative to entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AnimationStartMode {
    OnClick,
    WithPrevious,
    AfterPrevious,
    OnShapeClick(ObjectId),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AnimationStep {
    pub target: ObjectId,
    pub effect: AnimationEffect,
    pub start: AnimationStartMode,
    pub delay_ms: u32,
    pub duration_ms: u32,
    pub repeat_count: u32,
}

impl AnimationStep {
    fn check_targets(&self, exists: &impl Fn(ObjectId) -> bool) -> Result<(), AnimationError> {
        let check = |id: ObjectId| {
            if id.0 == 0 || !exists(id) {
                return Err(AnimationError::UnknownObject(id));
            }
            Ok(())
        };
        check(self.target)?;
        if let AnimationStartMode::OnShapeClick(id) = self.start {
            check(id)?;
        }
        Ok(())
    }

    fn validate(&self) -> Result<(), AnimationError> {
        self.check_targets(&|_| true)?;
        if !(1..=MAX_DURATION_MS).contains(&self.duration_ms) {
            return Err(AnimationError::InvalidDuration);
        }
        if self.delay_ms > MAX_DELAY_MS {
            return Err(AnimationError::InvalidDelay);
        }
        if !(1..=MAX_REPEAT_COUNT).contains(&self.repeat_count) {
            return Err(AnimationError::InvalidRepeat);
        }
        Ok(())
    }

    pub(crate) fn span(&self) -> u64 {
        u64::from(self.duration_ms) * u64::from(self.repeat_count)
    }

    fn starts_group(&self) -> bool {
        matches!(
            self.start,
            AnimationStartMode::OnClick | AnimationStartMode::OnShapeClick(_)
        )
    }
}

/// Copy-on-write so a running show keeps a stable, validated snapshot.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct AnimationTimeline(Arc<Vec<AnimationStep>>);

impl AnimationTimeline {
    pub fn new(steps: Vec<AnimationStep>) -> Result<Self, AnimationError> {
        if steps.len() > MAX_ANIMATION_STEPS {
            return Err(AnimationError::TooManySteps);
        }
        for step in &steps {
            step.validate()?;
        }
        Ok(Self(Arc::new(steps)))
    }

    pub fn steps(&self) -> &[AnimationStep] {
        &self.0
    }

    pub fn validate_objects(&self, registry: &ObjectRegistry) -> Result<(), AnimationError> {
        self.check_targets(|id| registry.contains(id))
    }

    pub(crate) fn check_targets(
        &self,
        exists: impl Fn(ObjectId) -> bool,
    ) -> Result<(), AnimationError> {
        self.steps()
            .iter()
            .try_for_each(|s| s.check_targets(&exists))
    }

    pub fn insert(&mut self, index: usize, step: AnimationStep) -> Result<(), AnimationError> {
        if self.0.len() >= MAX_ANIMATION_STEPS {
            return Err(AnimationError::TooManySteps);
        }
        if index > self.0.len() {
            return Err(AnimationError::InvalidIndex);
        }
        step.validate()?;
        Arc::make_mut(&mut self.0).insert(index, step);
        Ok(())
    }

    pub fn replace(&mut self, index: usize, step: AnimationStep) -> Result<(), AnimationError> {
        step.validate()?;
        *Arc::make_mut(&mut self.0)
            .get_mut(index)
            .ok_or(AnimationError::InvalidIndex)? = step;
        Ok(())
    }

    pub fn remove(&mut self, index: usize) -> Result<AnimationStep, AnimationError> {
        if index >= self.0.len() {
            return Err(AnimationError::InvalidIndex);
        }
        Ok(Arc::make_mut(&mut self.0).remove(index))
    }

    /// Move a step to its final zero-based index. Dependencies follow the new order.
    pub fn reorder(&mut self, from: usize, to: usize) -> Result<(), AnimationError> {
        if to >= self.0.len() {
            return Err(AnimationError::InvalidIndex);
        }
        let step = self.remove(from)?;
        Arc::make_mut(&mut self.0).insert(to, step);
        Ok(())
    }

    fn groups(&self) -> impl Iterator<Item = (usize, &[AnimationStep])> {
        let mut index = 0;
        std::iter::from_fn(move || {
            let first = index;
            self.0.get(index)?;
            index += 1;
            while self.0.get(index).is_some_and(|s| !s.starts_group()) {
                index += 1;
            }
            Some((first, &self.0[first..index]))
        })
    }
}
