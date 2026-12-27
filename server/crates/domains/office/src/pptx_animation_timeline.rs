//! D12 Stage A. Validate one slide's explicit effect graph and plan each
//! input independently. No clock, XML parsing or slide transitions.
#![forbid(unsafe_code)]

use std::collections::{BTreeMap, BTreeSet, VecDeque};

pub use setjoin_presentation_format::animation::{
    MAX_ANIMATION_STEPS as MAX_EFFECTS, MAX_DELAY_MS, MAX_DURATION_MS,
};
use setjoin_presentation_format::animation::{MAX_PATH_SEGMENTS, MAX_TIMING_DEPTH};
use setjoin_presentation_format::slide_diff::MAX_ELEMENTS_PER_SLIDE;
pub use setjoin_presentation_format::{AnimationEffect, AnimationValue, MotionPoint, ObjectId};

/// The initial point plus one endpoint per linear segment.
pub const MAX_WAYPOINTS: usize = MAX_PATH_SEGMENTS + 1;
/// Counts effects on a dependency chain, including the root.
pub const MAX_TRIGGER_DEPTH: usize = MAX_TIMING_DEPTH;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Trigger {
    OnEntry,
    OnClick,
    OnShapeClick(ObjectId),
    /// Relative to the referenced effect's start, including its delay.
    With(u32),
    /// Relative to the referenced effect's end.
    After(u32),
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub enum EffectKind<'a> {
    /// A format-engine preset or an already decoded, validated path.
    Decoded(&'a AnimationEffect),
    /// Absolute, normalized slide coordinates supplied by the editor.
    MotionPath(&'a [MotionPoint]),
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Effect<'a> {
    /// Nonzero and unique within the slide's timeline.
    pub id: u32,
    pub target: ObjectId,
    pub trigger: Trigger,
    pub kind: EffectKind<'a>,
    pub delay_ms: i64,
    pub duration_ms: i64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MotionMode {
    Normal,
    Reduced,
}

/// Only dispatch the group matching the current input. Slide clicks are
/// numbered from one in author order. A shape click fires all its roots.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Gate {
    Entry,
    Click(usize),
    ShapeClick(ObjectId),
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub enum Action<'a> {
    Animate(EffectKind<'a>),
    Set(AnimationValue),
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub struct ScheduledEffect<'a> {
    pub id: u32,
    pub target: ObjectId,
    /// Relative to the gate, excluding any wait for user input.
    pub start_ms: u64,
    pub duration_ms: u64,
    pub action: Action<'a>,
}

pub type Timeline<'a> = BTreeMap<Gate, Vec<ScheduledEffect<'a>>>;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    InvalidObjectInventory,
    UnknownObject(ObjectId),
    TooManyEffects,
    InvalidEffectId(u32),
    UnknownDependency(u32),
    TriggerCycle,
    TriggerDepthExceeded,
    InvalidDuration(u32),
    InvalidDelay(u32),
    InvalidPath(u32),
}

fn milliseconds(value: i64, cap: u32) -> Option<u64> {
    u64::try_from(value).ok().filter(|&ms| ms <= u64::from(cap))
}

impl<'a> Effect<'a> {
    fn schedule(self, base_ms: u64, mode: MotionMode) -> Result<ScheduledEffect<'a>, Error> {
        let delay =
            milliseconds(self.delay_ms, MAX_DELAY_MS).ok_or(Error::InvalidDelay(self.id))?;
        let duration_ms = milliseconds(self.duration_ms, MAX_DURATION_MS)
            .ok_or(Error::InvalidDuration(self.id))?;
        let final_value = match self.kind {
            EffectKind::Decoded(effect) => effect.sample(1.0),
            EffectKind::MotionPath(points) => {
                let valid = |v: f64| v.is_finite() && (0.0..=1.0).contains(&v);
                if !(2..=MAX_WAYPOINTS).contains(&points.len())
                    || !points.iter().all(|p| valid(p.x) && valid(p.y))
                {
                    return Err(Error::InvalidPath(self.id));
                }
                AnimationValue::Position(*points.last().ok_or(Error::InvalidPath(self.id))?)
            }
        };
        // Even the longest admitted chain fits in u64 (32 * 4,200,000 ms).
        Ok(ScheduledEffect {
            id: self.id,
            target: self.target,
            start_ms: base_ms + delay,
            duration_ms,
            action: match mode {
                MotionMode::Normal => Action::Animate(self.kind),
                MotionMode::Reduced => Action::Set(final_value),
            },
        })
    }
}

/// Validate the entire slide before returning any playable group. Forward
/// references are allowed. Every follower inherits its ancestor's input.
pub fn validate_timeline<'a>(
    objects: &[ObjectId],
    effects: &[Effect<'a>],
    mode: MotionMode,
) -> Result<Timeline<'a>, Error> {
    if effects.len() > MAX_EFFECTS {
        return Err(Error::TooManyEffects);
    }
    if objects.len() > MAX_ELEMENTS_PER_SLIDE {
        return Err(Error::InvalidObjectInventory);
    }
    let shapes: BTreeSet<_> = objects.iter().copied().collect();
    if shapes.len() != objects.len() || shapes.contains(&ObjectId(0)) {
        return Err(Error::InvalidObjectInventory);
    }

    let mut ids = BTreeSet::new();
    let mut followers = BTreeMap::<u32, Vec<Effect<'a>>>::new();
    let mut ready = VecDeque::new();
    let mut clicks = 0;
    for &effect in effects {
        if effect.id == 0 || !ids.insert(effect.id) {
            return Err(Error::InvalidEffectId(effect.id));
        }
        if !shapes.contains(&effect.target) {
            return Err(Error::UnknownObject(effect.target));
        }
        let gate = match effect.trigger {
            Trigger::OnEntry => Gate::Entry,
            Trigger::OnClick => {
                clicks += 1;
                Gate::Click(clicks)
            }
            Trigger::OnShapeClick(shape) => {
                if !shapes.contains(&shape) {
                    return Err(Error::UnknownObject(shape));
                }
                Gate::ShapeClick(shape)
            }
            Trigger::With(parent) | Trigger::After(parent) => {
                followers.entry(parent).or_default().push(effect);
                continue;
            }
        };
        ready.push_back((effect, gate, 0, 1));
    }
    for &parent in followers.keys() {
        if !ids.contains(&parent) {
            return Err(Error::UnknownDependency(parent));
        }
    }

    // Each effect has at most one parent. Removing its outgoing edges once
    // leaves exactly the components that cannot be reached from any gate.
    let mut plan = Timeline::new();
    while let Some((effect, gate, base, depth)) = ready.pop_front() {
        if depth > MAX_TRIGGER_DEPTH {
            return Err(Error::TriggerDepthExceeded);
        }
        let step = effect.schedule(base, mode)?;
        if let Some(children) = followers.remove(&effect.id) {
            for child in children {
                let at = if matches!(child.trigger, Trigger::After(_)) {
                    step.start_ms + step.duration_ms
                } else {
                    step.start_ms
                };
                ready.push_back((child, gate, at, depth + 1));
            }
        }
        plan.entry(gate).or_default().push(step);
    }
    if !followers.is_empty() {
        return Err(Error::TriggerCycle);
    }

    // Stable ties keep parents before children and siblings in author order.
    // Settle overlapping effects in their original completion order before
    // dropping timing, so a longer effect still writes its final value last.
    for group in plan.values_mut() {
        match mode {
            MotionMode::Normal => group.sort_by_key(|step| step.start_ms),
            MotionMode::Reduced => {
                group.sort_by_key(|step| step.start_ms + step.duration_ms);
                for step in group {
                    step.start_ms = 0;
                    step.duration_ms = 0;
                }
            }
        }
    }
    Ok(plan)
}

#[cfg(test)]
mod tests {
    use super::*;
    use MotionMode::{Normal, Reduced};
    use Trigger::{After, OnClick, OnEntry, OnShapeClick, With};

    const TARGET: ObjectId = ObjectId(2);
    const BUTTON: ObjectId = ObjectId(3);
    const OBJECTS: &[ObjectId] = &[TARGET, BUTTON];
    const START: MotionPoint = MotionPoint { x: 0.0, y: 1.0 };
    const END: MotionPoint = MotionPoint { x: 1.0, y: 0.0 };
    static FADE: AnimationEffect = AnimationEffect::Fade;
    static EXIT: AnimationEffect = AnimationEffect::FadeOut;

    fn effect<'a>(id: u32, trigger: Trigger) -> Effect<'a> {
        Effect {
            id,
            target: TARGET,
            trigger,
            kind: EffectKind::Decoded(&FADE),
            delay_ms: 10,
            duration_ms: 100,
        }
    }

    fn rejects(effects: &[Effect<'_>], error: Error) {
        for mode in [Normal, Reduced] {
            assert_eq!(validate_timeline(OBJECTS, effects, mode), Err(error));
        }
    }

    #[test]
    fn checks_slide_inventory_targets_and_click_sources() {
        assert_eq!(validate_timeline(&[], &[], Normal), Ok(Timeline::new()));
        let objects: Vec<_> = (1..=MAX_ELEMENTS_PER_SLIDE as u32 + 1)
            .map(ObjectId)
            .collect();
        assert_eq!(
            validate_timeline(&objects, &[], Normal),
            Err(Error::InvalidObjectInventory)
        );
        for objects in [[TARGET, TARGET], [TARGET, ObjectId(0)]] {
            assert_eq!(
                validate_timeline(&objects, &[], Normal),
                Err(Error::InvalidObjectInventory)
            );
        }
        let missing = ObjectId(4);
        rejects(
            &[Effect {
                target: missing,
                ..effect(1, OnClick)
            }],
            Error::UnknownObject(missing),
        );
        rejects(
            &[effect(1, OnShapeClick(missing))],
            Error::UnknownObject(missing),
        );
    }

    #[test]
    fn rejects_ambiguous_missing_and_cyclic_dependencies() {
        rejects(&[effect(0, OnEntry)], Error::InvalidEffectId(0));
        rejects(
            &[effect(1, OnClick), effect(1, After(1))],
            Error::InvalidEffectId(1),
        );
        rejects(&[effect(1, With(2))], Error::UnknownDependency(2));
        rejects(&[effect(1, After(1))], Error::TriggerCycle);
        rejects(
            &[
                effect(1, OnEntry),
                effect(2, With(3)),
                effect(3, After(4)),
                effect(4, With(2)),
            ],
            Error::TriggerCycle,
        );
    }

    #[test]
    fn enforces_effect_and_chain_limits_independently() {
        let mut effects: Vec<_> = (1..=MAX_EFFECTS as u32)
            .map(|id| effect(id, OnClick))
            .collect();
        assert_eq!(
            validate_timeline(OBJECTS, &effects, Reduced).unwrap().len(),
            MAX_EFFECTS
        );
        effects.push(effect(1000, OnEntry));
        rejects(&effects, Error::TooManyEffects);

        let mut chain = vec![effect(1, OnClick)];
        for parent in 1..MAX_TRIGGER_DEPTH as u32 {
            chain.push(effect(parent + 1, After(parent)));
        }
        assert!(validate_timeline(OBJECTS, &chain, Normal).is_ok());
        chain.push(effect(1000, With(MAX_TRIGGER_DEPTH as u32)));
        rejects(&chain, Error::TriggerDepthExceeded);
    }

    #[test]
    fn accepts_zero_and_inclusive_time_caps_but_never_clamps_invalid_input() {
        let mut step = effect(1, OnEntry);
        for (duration, delay) in [(0, 0), (MAX_DURATION_MS, MAX_DELAY_MS)] {
            step.duration_ms = duration.into();
            step.delay_ms = delay.into();
            let plan = validate_timeline(OBJECTS, &[step], Normal).unwrap();
            let actual = plan[&Gate::Entry][0];
            assert_eq!(actual.start_ms, u64::from(delay));
            assert_eq!(actual.duration_ms, u64::from(duration));
        }
        for duration_ms in [-1, i64::from(MAX_DURATION_MS) + 1, i64::MAX] {
            rejects(
                &[Effect {
                    duration_ms,
                    ..step
                }],
                Error::InvalidDuration(1),
            );
        }
        for delay_ms in [i64::MIN, -1, i64::from(MAX_DELAY_MS) + 1] {
            rejects(&[Effect { delay_ms, ..step }], Error::InvalidDelay(1));
        }
    }

    #[test]
    fn validates_every_waypoint_before_reducing() {
        let path = |points: &[MotionPoint]| {
            let step = Effect {
                kind: EffectKind::MotionPath(points),
                ..effect(1, OnClick)
            };
            rejects(&[step], Error::InvalidPath(1));
        };
        path(&[]);
        path(&[START]);
        path(&[START; MAX_WAYPOINTS + 1]);
        for bad in [f64::NAN, f64::INFINITY, f64::NEG_INFINITY, -0.01, 1.01] {
            path(&[START, MotionPoint { x: bad, ..START }, END]);
            path(&[START, MotionPoint { y: bad, ..START }, END]);
        }
        let points = [START; MAX_WAYPOINTS];
        let step = Effect {
            kind: EffectKind::MotionPath(&points),
            ..effect(1, OnEntry)
        };
        let plan = validate_timeline(OBJECTS, &[step], Normal).unwrap();
        assert_eq!(plan[&Gate::Entry][0].action, Action::Animate(step.kind));
    }

    #[test]
    fn resolves_forward_references_and_branch_delays_from_the_same_gate() {
        let effects = [
            effect(7, After(5)),
            effect(5, With(9)),
            effect(9, OnShapeClick(BUTTON)),
            effect(2, After(9)),
        ];
        let plan = validate_timeline(OBJECTS, &effects, Normal).unwrap();
        assert_eq!(plan.len(), 1);
        let starts: Vec<_> = plan[&Gate::ShapeClick(BUTTON)]
            .iter()
            .map(|s| (s.id, s.start_ms))
            .collect();
        assert_eq!(starts, [(9, 10), (5, 20), (2, 120), (7, 130)]);
    }

    #[test]
    fn reduction_keeps_clicks_distinct_and_settles_paths_only_on_their_trigger() {
        let points = [START, MotionPoint { x: 0.5, y: 0.25 }, END];
        let effects = [
            effect(1, OnEntry),
            effect(9, OnClick),
            Effect {
                kind: EffectKind::MotionPath(&points),
                ..effect(4, After(9))
            },
            effect(3, OnShapeClick(BUTTON)),
            Effect {
                kind: EffectKind::Decoded(&EXIT),
                ..effect(2, OnClick)
            },
            effect(6, With(3)),
        ];
        let plan = validate_timeline(OBJECTS, &effects, Reduced).unwrap();
        assert_eq!(validate_timeline(OBJECTS, &effects, Reduced).unwrap(), plan);
        assert_eq!(plan.len(), 4);
        let ids = |gate| plan[&gate].iter().map(|s| s.id).collect::<Vec<_>>();
        assert_eq!(ids(Gate::Entry), [1]);
        assert_eq!(ids(Gate::Click(1)), [9, 4]);
        assert_eq!(ids(Gate::Click(2)), [2]);
        assert_eq!(ids(Gate::ShapeClick(BUTTON)), [3, 6]);
        assert!(plan
            .values()
            .flatten()
            .all(|s| s.start_ms == 0 && s.duration_ms == 0 && matches!(s.action, Action::Set(_))));
        assert_eq!(
            plan[&Gate::Click(1)][1].action,
            Action::Set(AnimationValue::Position(END))
        );
        assert_eq!(
            plan[&Gate::Click(2)][0].action,
            Action::Set(AnimationValue::Opacity(0.0))
        );
    }

    #[test]
    fn instant_follower_stays_after_its_parent_even_if_authored_first() {
        let effects = [
            Effect {
                duration_ms: 0,
                delay_ms: 0,
                kind: EffectKind::Decoded(&EXIT),
                ..effect(1, After(2))
            },
            effect(2, OnClick),
        ];
        let plan = validate_timeline(OBJECTS, &effects, Reduced).unwrap();
        let steps = &plan[&Gate::Click(1)];
        assert_eq!(steps[0].action, Action::Set(AnimationValue::Opacity(1.0)));
        assert_eq!(steps[1].action, Action::Set(AnimationValue::Opacity(0.0)));
    }

    #[test]
    fn overlapping_effects_settle_by_end_time_with_stable_ties() {
        let effects = [
            effect(9, OnClick),
            Effect {
                duration_ms: 10,
                kind: EffectKind::Decoded(&EXIT),
                ..effect(8, With(9))
            },
            Effect {
                duration_ms: 10,
                ..effect(3, With(9))
            },
        ];
        let plan = validate_timeline(OBJECTS, &effects, Reduced).unwrap();
        let steps = &plan[&Gate::Click(1)];
        assert_eq!(steps.iter().map(|s| s.id).collect::<Vec<_>>(), [8, 3, 9]);
        assert_eq!(steps[2].action, Action::Set(AnimationValue::Opacity(1.0)));
    }
}
