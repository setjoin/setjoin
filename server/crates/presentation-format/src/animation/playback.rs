use super::{AnimationEffect, AnimationError, AnimationStartMode, AnimationTimeline, MotionPoint};
use crate::{ObjectId, SlideId};
use std::collections::BTreeSet;

pub const START_TOLERANCE_MS: u64 = 100;

/// A step's first start, measured in unpaused time since entering its slide.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AnimationStart {
    pub slide: SlideId,
    pub step: usize,
    pub target: ObjectId,
    pub scheduled_ms: u64,
    pub started_ms: u64,
}

impl AnimationStart {
    /// Also accepts an independently observed timestamp on the same clock.
    pub fn within_tolerance(&self, observed_ms: u64) -> bool {
        self.scheduled_ms.abs_diff(observed_ms) <= START_TOLERANCE_MS
    }
}

/// Normalized path positions and changes relative to a shape's authored
/// appearance. Fly is a signed fraction of travel from the original center
/// to just outside the left (-1) or right (+1) edge.
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum AnimationValue {
    Opacity(f64),
    Fly(f64),
    Scale(f64),
    RotationDegrees(f64),
    Fill { rgb: [u8; 3], mix: f64 },
    Position(MotionPoint),
}

impl AnimationEffect {
    pub fn sample(&self, progress: f64) -> AnimationValue {
        use AnimationValue::*;
        let t = if progress.is_nan() {
            0.0
        } else {
            progress.clamp(0.0, 1.0)
        };
        match self {
            Self::Appear => Opacity(1.0),
            Self::Disappear => Opacity(0.0),
            Self::Fade => Opacity(t),
            Self::FadeOut => Opacity(1.0 - t),
            Self::FlyIn => Fly(t - 1.0),
            Self::FlyOut => Fly(t),
            Self::Zoom => Scale(t),
            Self::Pulse => Scale(1.0 + 0.1 * (1.0 - (2.0 * t - 1.0).abs())),
            Self::Spin => RotationDegrees(t * 360.0),
            Self::GrowShrink => Scale(1.0 + 0.5 * t),
            Self::ColorChange(rgb) => Fill { rgb: *rgb, mix: t },
            Self::MotionPath(path) => Position(path.sample(t)),
        }
    }
}

/// Public effect sample for a renderer. Progress restarts for each repetition.
#[derive(Debug, Clone, PartialEq)]
pub struct AnimationFrame<'a> {
    pub start: AnimationStart,
    pub effect: &'a AnimationEffect,
    pub iteration: u32,
    pub progress: f64,
    pub value: AnimationValue,
}

/// The entire mutable state is scoped to one visit. A trigger group is
/// consumed exactly once per visit, even during its initial delay.
#[derive(Debug, Clone, Default)]
struct Visit {
    index: usize,
    clock_ms: u64,
    paused: bool,
    consumed: BTreeSet<usize>,
    pending: BTreeSet<(u64, usize)>,
    starts: Vec<AnimationStart>,
}

#[derive(Debug, Clone, Default)]
pub struct AnimationPlayer {
    slides: Vec<(SlideId, AnimationTimeline)>,
    visit: Option<Visit>,
}

impl AnimationPlayer {
    /// Enter the first slide if present. No metadata, notes or XML enter this deck.
    pub fn new(slides: Vec<(SlideId, AnimationTimeline)>) -> Self {
        let mut player = Self::idle(slides);
        if !player.slides.is_empty() {
            player.enter(0);
        }
        player
    }

    pub(crate) fn idle(slides: Vec<(SlideId, AnimationTimeline)>) -> Self {
        Self {
            slides,
            visit: None,
        }
    }

    pub(crate) fn enter(&mut self, index: usize) {
        self.visit = Some(Visit {
            index,
            ..Visit::default()
        });
        self.schedule(None);
    }

    /// Every successful jump starts a clean visit, including a replay.
    pub fn jump_to_slide(&mut self, slide_idx: usize) -> Result<(), AnimationError> {
        if slide_idx >= self.slides.len() {
            return Err(AnimationError::InvalidIndex);
        }
        self.enter(slide_idx);
        Ok(())
    }

    pub fn cancel(&mut self) {
        self.visit = None;
    }

    pub fn pause(&mut self) {
        if let Some(v) = &mut self.visit {
            v.paused = true;
        }
    }

    pub fn resume(&mut self) {
        if let Some(v) = &mut self.visit {
            v.paused = false;
        }
    }

    pub fn is_paused(&self) -> bool {
        self.visit.as_ref().is_some_and(|v| v.paused)
    }

    pub fn current_index(&self) -> Option<usize> {
        self.visit.as_ref().map(|v| v.index)
    }

    pub fn elapsed_ms(&self) -> u64 {
        self.visit.as_ref().map_or(0, |v| v.clock_ms)
    }

    pub fn starts(&self) -> &[AnimationStart] {
        self.visit.as_ref().map_or(&[], |v| &v.starts)
    }

    /// An object whose first effect is an entrance remains hidden until
    /// the first entrance actually starts, including its click delay.
    pub fn awaiting_entrance(&self, target: ObjectId) -> bool {
        let Some(v) = &self.visit else { return false };
        let steps = self.slides[v.index].1.steps();
        let entrance =
            |step: &super::AnimationStep| step.effect.class() == super::AnimationClass::Entrance;
        steps
            .iter()
            .find(|s| s.target == target)
            .is_some_and(entrance)
            && !v
                .starts
                .iter()
                .any(|event| event.target == target && entrance(&steps[event.step]))
    }

    pub fn trigger_armed(&self, shape: ObjectId) -> bool {
        self.visit.as_ref().is_some_and(|v| {
            self.slides[v.index]
                .1
                .steps()
                .iter()
                .enumerate()
                .any(|(i, step)| {
                    step.start == AnimationStartMode::OnShapeClick(shape)
                        && !v.consumed.contains(&i)
                })
        })
    }

    pub fn advance_click(&mut self) -> bool {
        self.schedule(Some(AnimationStartMode::OnClick))
    }

    pub fn fire_trigger(&mut self, shape_id: ObjectId) -> bool {
        self.schedule(Some(AnimationStartMode::OnShapeClick(shape_id)))
    }

    fn schedule(&mut self, input: Option<AnimationStartMode>) -> bool {
        let Some(v) = self.visit.as_mut().filter(|v| !v.paused) else {
            return false;
        };
        // Stage a whole input before consuming it. Even near the end of
        // the clock's range a delay cannot wrap or become an early start.
        let mut heads = Vec::new();
        let mut pending = Vec::new();
        for (first, group) in self.slides[v.index].1.groups() {
            let head = &group[0];
            if v.consumed.contains(&first) || head.starts_group().then_some(head.start) != input {
                continue;
            }
            let mut start = v.clock_ms;
            let mut end = start;
            for (offset, step) in group.iter().enumerate() {
                if step.start == AnimationStartMode::AfterPrevious {
                    start = end;
                }
                let Some(at) = start.checked_add(step.delay_ms.into()) else {
                    return false;
                };
                let Some(until) = at.checked_add(step.span()) else {
                    return false;
                };
                start = at;
                end = until;
                pending.push((start, first + offset));
            }
            heads.push(first);
            if input == Some(AnimationStartMode::OnClick) {
                break;
            }
        }
        if heads.is_empty() {
            return false;
        }
        v.consumed.extend(heads);
        v.pending.extend(pending);
        self.tick(0);
        true
    }

    /// Dispatch every crossed boundary in time/index order, even for coarse ticks.
    pub fn tick(&mut self, elapsed_ms: u64) {
        let Some(v) = self.visit.as_mut().filter(|v| !v.paused) else {
            return;
        };
        let (slide, timeline) = &self.slides[v.index];
        let until = v.clock_ms.saturating_add(elapsed_ms);
        while let Some(&(scheduled_ms, step)) = v.pending.first() {
            if scheduled_ms > until {
                break;
            }
            v.pending.pop_first();
            v.clock_ms = scheduled_ms;
            v.starts.push(AnimationStart {
                slide: *slide,
                step,
                target: timeline.steps()[step].target,
                scheduled_ms,
                started_ms: v.clock_ms,
            });
        }
        v.clock_ms = until;
    }

    /// Pausing suspends all active output while retaining the exact playhead.
    pub fn active_frames(&self) -> Vec<AnimationFrame<'_>> {
        self.frames(false)
    }

    /// Include held end values, e.g. a completed exit stays transparent.
    pub fn render_frames(&self) -> Vec<AnimationFrame<'_>> {
        self.frames(true)
    }

    fn frames(&self, hold: bool) -> Vec<AnimationFrame<'_>> {
        let Some(v) = self.visit.as_ref().filter(|v| !v.paused) else {
            return Vec::new();
        };
        v.starts
            .iter()
            .filter_map(|start| {
                let step = &self.slides[v.index].1.steps()[start.step];
                let elapsed = v.clock_ms - start.started_ms;
                let complete = elapsed >= step.span();
                if complete && !hold {
                    return None;
                }
                let duration = u64::from(step.duration_ms);
                let (iteration, progress) = if complete {
                    (step.repeat_count, 1.0)
                } else {
                    (
                        (elapsed / duration) as u32 + 1,
                        (elapsed % duration) as f64 / duration as f64,
                    )
                };
                Some(AnimationFrame {
                    start: *start,
                    effect: &step.effect,
                    iteration,
                    progress,
                    value: step.effect.sample(progress),
                })
            })
            .collect()
    }
}
