//! Read-only slide builds for presenter seeking and deterministic recording.
//!
//! Step zero runs on entry. Slide clicks advance the main sequence only.
//! Recording time omits human waits and starts each step at the preceding
//! step's latest end. Presenter time is relative to the selected click.
//!
//! [`TimelinePlan::from_xml`] retains the grouping of a standalone
//! PresentationML `p:timing` tree. Interactive sequences use the same decoder
//! as [`crate::AnimationPlayer`]. Seek them with [`TimelinePlan::frame_after_shape_click`].
//! A shape whose first effect is an entrance starts hidden. Entrances reveal
//! at their start and exits hide at their end. Motion and emphasis preserve
//! visibility. Simultaneous changes apply in document order.
#![forbid(unsafe_code)]

use std::collections::{BTreeMap, BTreeSet};

use roxmltree::Node;

use crate::animation::{
    TimingXml, MAX_ANIMATION_STEPS, MAX_DELAY_MS, MAX_DURATION_MS, MAX_REPEAT_COUNT,
    MAX_TIMING_BYTES, MAX_TIMING_NODES,
};
use crate::ooxml::{child, is_el, parse_xml, PM_NS};
use crate::{AnimationClass, AnimationError, AnimationStartMode, AnimationTimeline, ObjectId};
use AnimationError::{InvalidTiming, TimingLimit, UnsupportedTiming};
use AnimationStartMode::{AfterPrevious, OnClick, OnShapeClick, WithPrevious};

/// Counts nested par/seq containers, including the preset container.
pub const MAX_NESTING_DEPTH: usize = 16;
pub const MAX_CLICK_STEPS: usize = MAX_ANIMATION_STEPS;
pub const MAX_TOTAL_DURATION_MS: u64 = 3_600_000;

type Result<T> = std::result::Result<T, AnimationError>;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PlannedEffect {
    pub target: ObjectId,
    pub kind: AnimationClass,
    /// Local trigger within the containing group. The step owns any parent click.
    pub trigger: AnimationStartMode,
    /// Absolute recording times, including delay and all repetitions.
    pub start_ms: u64,
    pub end_ms: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BuildStep {
    pub start_ms: u64,
    pub end_ms: u64,
    /// Document order, also used to break ties between visibility changes.
    pub effects: Vec<PlannedEffect>,
    changes: Vec<VisibilityChange>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct VisibilityChange {
    at: u64,
    target: ObjectId,
    visible: bool,
}

impl VisibilityChange {
    fn for_effect(target: ObjectId, kind: AnimationClass, start: u64, end: u64) -> Option<Self> {
        let (at, visible) = match kind {
            AnimationClass::Entrance => (start, true),
            AnimationClass::Exit => (end, false),
            AnimationClass::MotionPath | AnimationClass::Emphasis => return None,
        };
        Some(Self {
            at,
            target,
            visible,
        })
    }

    fn apply(&self, hidden: &mut BTreeSet<ObjectId>) {
        if self.visible {
            hidden.remove(&self.target);
        } else {
            hidden.insert(self.target);
        }
    }
}

/// Replay only started effects from this visit, never one event per repeat.
/// A late exit can overtake an entrance. Independent triggers can also start
/// in a different order from the document at the very same millisecond.
pub(crate) fn live_hidden(
    timeline: &AnimationTimeline,
    player: &crate::AnimationPlayer,
) -> BTreeSet<ObjectId> {
    let steps = timeline.steps();
    let mut hidden = initially_hidden(steps.iter().map(|s| (s.target, s.effect.class())));
    let mut changes: Vec<_> = player
        .starts()
        .iter()
        .filter_map(|start| {
            let step = steps.get(start.step)?;
            let end = start.started_ms.checked_add(step.span())?;
            let change = VisibilityChange::for_effect(
                step.target,
                step.effect.class(),
                start.started_ms,
                end,
            )?;
            (change.at <= player.elapsed_ms()).then_some((start.step, change))
        })
        .collect();
    changes.sort_unstable_by_key(|(step, change)| (change.at, *step));
    for (_, change) in changes {
        change.apply(&mut hidden);
    }
    hidden
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StepFrame {
    pub step: usize,
    pub time_ms: u64,
    /// Visibility mask over the original slide. Untargeted shapes are unchanged.
    pub hidden: BTreeSet<ObjectId>,
}

impl StepFrame {
    pub fn is_visible(&self, target: ObjectId) -> bool {
        !self.hidden.contains(&target)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TimelinePlan {
    steps: Vec<BuildStep>,
    slide_steps: usize,
    initially_hidden: BTreeSet<ObjectId>,
}

impl TimelinePlan {
    /// Plan an already validated, flat timeline from a slide snapshot.
    pub fn from_timeline(timeline: &AnimationTimeline) -> Result<Self> {
        let mut planner = Planner::new();
        // A shape click launches every group for that shape together. Keep
        // relative followers with their head, even across the main sequence.
        let mut groups = BTreeMap::<_, Vec<_>>::new();
        let mut shape = None;
        for step in timeline.steps() {
            match step.start {
                OnShapeClick(id) => shape = Some(id),
                OnClick => shape = None,
                WithPrevious | AfterPrevious => {}
            }
            groups.entry(shape).or_default().push(step);
        }
        let mut slide_steps = 1;
        for (shape, group) in groups {
            if shape.is_some() {
                let at = planner.steps.last().ok_or(InvalidTiming)?.end_ms;
                planner.steps.push(BuildStep::new(at));
            }
            let mut previous = Span::default();
            for step in group {
                let start = planner.start(step.start, previous, step.delay_ms)?;
                previous = planner.effect(
                    step.target,
                    step.effect.class(),
                    step.start,
                    start,
                    span_ms(step.duration_ms, step.repeat_count)?,
                )?;
            }
            if shape.is_none() {
                slide_steps = planner.steps.len();
            }
        }
        // The writer stores main and interactive sequences separately. The
        // original author order determines each target's initial visibility.
        let hidden = initially_hidden(
            timeline
                .steps()
                .iter()
                .map(|s| (s.target, s.effect.class())),
        );
        Ok(planner.finish(slide_steps, hidden))
    }

    /// Read builds without expanding repetitions or sampling a clock.
    pub fn from_xml(xml: &str) -> Result<Self> {
        if xml.len() > MAX_TIMING_BYTES {
            return Err(TimingLimit);
        }
        let doc = parse_xml("p:timing", xml).map_err(|_| InvalidTiming)?;
        let root = doc.root_element();
        if !is_el(root, PM_NS, "timing") {
            return Err(InvalidTiming);
        }
        if root.descendants().nth(MAX_TIMING_NODES).is_some() {
            return Err(TimingLimit);
        }
        let list = required(root, "tnLst")?;
        if children(list).next().is_none() {
            return Err(InvalidTiming);
        }
        if has_interactive_sequence(list)? {
            // Decode the whole tree so reserved effect IDs restore author order
            // and a nested clickEffect consumes its parent's shape gate once.
            return Self::from_timeline(&crate::animation::parse_slide_timing(root)?);
        }
        let mut planner = Planner::new();
        planner.group(list, false, 0, 0)?;
        let hidden = initially_hidden(
            planner
                .steps
                .iter()
                .flat_map(|s| &s.effects)
                .map(|e| (e.target, e.kind)),
        );
        let slide_steps = planner.steps.len();
        Ok(planner.finish(slide_steps, hidden))
    }

    /// Entry and slide clicks, then independent shape builds. Include all
    /// effects here for deck-wide target validation and resource accounting.
    pub fn steps(&self) -> &[BuildStep] {
        &self.steps
    }

    pub fn click_count(&self) -> usize {
        self.slide_steps - 1
    }

    /// Finite work including each shape build once, excluding human waits.
    pub fn total_duration_ms(&self) -> u64 {
        self.steps.last().map_or(0, |step| step.end_ms)
    }

    /// One settled frame per slide click, plus entry before the first click.
    pub fn step_frames(&self) -> impl Iterator<Item = StepFrame> + '_ {
        self.steps[..self.slide_steps].iter().enumerate().scan(
            self.initially_hidden.clone(),
            |hidden, (index, step)| {
                step.apply(hidden, step.end_ms);
                Some(StepFrame {
                    step: index,
                    time_ms: step.end_ms,
                    hidden: hidden.clone(),
                })
            },
        )
    }

    /// Seek independently of earlier calls. Waiting past the end holds the
    /// settled frame without consuming the next click, even at a shared time.
    pub fn frame_at(&self, step: usize, elapsed_ms: u64) -> Option<StepFrame> {
        let current = self.steps[..self.slide_steps].get(step)?;
        let duration = current.end_ms.checked_sub(current.start_ms)?;
        let time_ms = current.start_ms.checked_add(elapsed_ms.min(duration))?;
        let mut hidden = self.initially_hidden.clone();
        for prior in self.steps.get(..step)? {
            prior.apply(&mut hidden, prior.end_ms);
        }
        current.apply(&mut hidden, time_ms);
        Some(StepFrame {
            step,
            time_ms,
            hidden,
        })
    }

    /// Preview a shape click on a settled slide step. Time is relative to
    /// the shape click. Use [`crate::AnimationPlayer`] for a stateful visit.
    pub fn frame_after_shape_click(
        &self,
        step: usize,
        shape: ObjectId,
        elapsed_ms: u64,
    ) -> Option<StepFrame> {
        let build = self.steps[self.slide_steps..].iter().find(|build| {
            build
                .effects
                .first()
                .is_some_and(|e| e.trigger == OnShapeClick(shape))
        })?;
        let mut frame = self.frame_at(step, u64::MAX)?;
        let elapsed = elapsed_ms.min(build.end_ms - build.start_ms);
        build.apply(&mut frame.hidden, build.start_ms + elapsed);
        frame.time_ms += elapsed;
        Some(frame)
    }
}

fn initially_hidden(
    effects: impl Iterator<Item = (ObjectId, AnimationClass)>,
) -> BTreeSet<ObjectId> {
    let mut seen = BTreeSet::new();
    effects
        .filter_map(|(target, kind)| {
            (seen.insert(target) && kind == AnimationClass::Entrance).then_some(target)
        })
        .collect()
}

impl BuildStep {
    fn new(start_ms: u64) -> Self {
        Self {
            start_ms,
            end_ms: start_ms,
            effects: Vec::new(),
            changes: Vec::new(),
        }
    }

    fn apply(&self, hidden: &mut BTreeSet<ObjectId>, until: u64) {
        for change in self.changes.iter().take_while(|c| c.at <= until) {
            change.apply(hidden);
        }
    }
}

fn span_ms(duration: u32, repeats: u32) -> Result<u64> {
    if !(1..=MAX_DURATION_MS).contains(&duration) {
        return Err(AnimationError::InvalidDuration);
    }
    if !(1..=MAX_REPEAT_COUNT).contains(&repeats) {
        return Err(AnimationError::InvalidRepeat);
    }
    u64::from(duration)
        .checked_mul(u64::from(repeats))
        .ok_or(TimingLimit)
}

fn advance(at: u64, delta: u64) -> Result<u64> {
    at.checked_add(delta)
        .filter(|end| *end <= MAX_TOTAL_DURATION_MS)
        .ok_or(TimingLimit)
}

#[derive(Clone, Copy, Default)]
struct Span {
    start: u64,
    end: u64,
}

struct Planner {
    steps: Vec<BuildStep>,
    effect_count: usize,
    ids: BTreeSet<u32>,
}

impl Planner {
    fn new() -> Self {
        Self {
            steps: vec![BuildStep::new(0)],
            effect_count: 0,
            ids: BTreeSet::new(),
        }
    }

    fn finish(mut self, slide_steps: usize, initially_hidden: BTreeSet<ObjectId>) -> TimelinePlan {
        // Compile once so seeking and recording never re-sort events.
        for step in &mut self.steps {
            step.changes
                .extend(step.effects.iter().filter_map(|effect| {
                    VisibilityChange::for_effect(
                        effect.target,
                        effect.kind,
                        effect.start_ms,
                        effect.end_ms,
                    )
                }));
            step.changes.sort_by_key(|change| change.at);
        }
        TimelinePlan {
            steps: self.steps,
            slide_steps,
            initially_hidden,
        }
    }

    fn start(&mut self, mode: AnimationStartMode, previous: Span, delay: u32) -> Result<u64> {
        let current = self.steps.last().ok_or(InvalidTiming)?;
        let base = match mode {
            // PowerPoint can put an indefinite gate around a clickEffect.
            // Both describe the same click until its first effect is scheduled.
            OnClick if self.steps.len() == 1 || !current.effects.is_empty() => {
                if self.steps.len() > MAX_CLICK_STEPS {
                    return Err(TimingLimit);
                }
                let at = current.end_ms;
                self.steps.push(BuildStep::new(at));
                at.max(previous.start)
            }
            OnClick | WithPrevious => previous.start.max(current.start_ms),
            AfterPrevious => previous.end.max(current.start_ms),
            OnShapeClick(_) => current.start_ms,
        };
        advance(base, delay.into())
    }

    fn effect(
        &mut self,
        target: ObjectId,
        kind: AnimationClass,
        trigger: AnimationStartMode,
        start: u64,
        duration: u64,
    ) -> Result<Span> {
        if target.0 == 0 {
            return Err(AnimationError::UnknownObject(target));
        }
        if self.effect_count >= MAX_ANIMATION_STEPS {
            return Err(AnimationError::TooManySteps);
        }
        self.effect_count = self.effect_count.checked_add(1).ok_or(TimingLimit)?;
        let end = advance(start, duration)?;
        let step = self.steps.last_mut().ok_or(InvalidTiming)?;
        step.end_ms = step.end_ms.max(end);
        step.effects.push(PlannedEffect {
            target,
            kind,
            trigger,
            start_ms: start,
            end_ms: end,
        });
        Ok(Span { start, end })
    }

    fn register(&mut self, ct: Node<'_, '_>) -> Result<u32> {
        let id = number(ct, "id")?;
        if !self.ids.insert(id) {
            return Err(InvalidTiming);
        }
        Ok(id)
    }

    // A relative trigger points to the preceding sibling, which may itself
    // be a group. An implicit parallel child starts at the group's origin.
    fn group(
        &mut self,
        list: Node<'_, '_>,
        sequential: bool,
        origin: u64,
        depth: usize,
    ) -> Result<Span> {
        let anchor = Span {
            start: origin,
            end: origin,
        };
        let mut previous = anchor;
        let mut previous_id = None;
        let mut end = origin;
        for node in children(list) {
            if depth >= MAX_NESTING_DEPTH {
                return Err(TimingLimit);
            }
            let seq = match node.tag_name().name() {
                "seq" => true,
                "par" => false,
                _ => return Err(UnsupportedTiming),
            };
            if node.attribute("nodeType") == Some("interactiveSeq") {
                return Err(UnsupportedTiming);
            }
            let ct = required(node, "cTn")?;
            let id = self.register(ct)?;
            TimingXml::require_forward(ct)?;
            let (explicit, delay) = condition(ct, previous_id)?;
            let (mode, reference) = match explicit {
                Some(mode) => (mode, previous),
                None if sequential && previous_id.is_some() => (AfterPrevious, previous),
                None => (WithPrevious, anchor),
            };
            let start = self.start(mode, reference, delay)?;
            let nested = required(ct, "childTnLst")?;
            previous = if let Some(class) = ct.attribute("presetClass") {
                let kind = match class {
                    "entr" => AnimationClass::Entrance,
                    "emph" => AnimationClass::Emphasis,
                    "exit" => AnimationClass::Exit,
                    "path" => AnimationClass::MotionPath,
                    _ => return Err(UnsupportedTiming),
                };
                let (target, duration) = self.behavior(ct, nested)?;
                self.effect(target, kind, mode, start, duration)?
            } else {
                if TimingXml::has_repetition(ct) {
                    return Err(UnsupportedTiming);
                }
                let before = self.effect_count;
                let mut span =
                    self.group(nested, seq, start, depth.checked_add(1).ok_or(TimingLimit)?)?;
                if mode == OnClick && before == self.effect_count {
                    return Err(InvalidTiming);
                }
                if let Some(value) = ct.attribute("dur").filter(|v| *v != "indefinite") {
                    let until = advance(start, value.parse().map_err(|_| InvalidTiming)?)?;
                    if until < span.end {
                        return Err(UnsupportedTiming);
                    }
                    span.end = until;
                }
                let step = self.steps.last_mut().ok_or(InvalidTiming)?;
                step.end_ms = step.end_ms.max(span.end);
                span
            };
            previous_id = Some(id);
            end = end.max(previous.end);
        }
        Ok(Span { start: origin, end })
    }

    // A visibility set may precede the behavior. Both must target the same
    // object. A repeat rule on the leading set cannot be discarded.
    fn behavior(&mut self, ct: Node<'_, '_>, list: Node<'_, '_>) -> Result<(ObjectId, u64)> {
        let mut target = None;
        let mut last = None;
        let mut allow_next = true;
        for behavior in children(list) {
            if let Some((_, leading)) = last {
                TimingXml::require_forward(leading)?;
                if TimingXml::has_repetition(leading) {
                    return Err(UnsupportedTiming);
                }
            }
            if !allow_next
                || !matches!(
                    behavior.tag_name().name(),
                    "set"
                        | "anim"
                        | "animEffect"
                        | "animClr"
                        | "animRot"
                        | "animScale"
                        | "animMotion"
                )
            {
                return Err(UnsupportedTiming);
            }
            allow_next = last.is_none() && is_el(behavior, PM_NS, "set");
            let common = required(behavior, "cBhvr")?;
            let time = required(common, "cTn")?;
            self.register(time)?;
            if child(time, PM_NS, "childTnLst").is_some() {
                return Err(UnsupportedTiming);
            }
            let shape = required(required(common, "tgtEl")?, "spTgt")?;
            // A paragraph or chart-item build cannot mask the whole object.
            if children(shape).next().is_some() {
                return Err(UnsupportedTiming);
            }
            let id = ObjectId(number(shape, "spid")?);
            if target.replace(id).is_some_and(|other| other != id) {
                return Err(InvalidTiming);
            }
            last = Some((behavior, time));
        }
        let (behavior, timing) = last.ok_or(InvalidTiming)?;
        let (duration, repeats) = TimingXml::effect_timing(ct, behavior, timing)?;
        Ok((target.ok_or(InvalidTiming)?, span_ms(duration, repeats)?))
    }
}

fn children<'a, 'b>(node: Node<'a, 'b>) -> impl Iterator<Item = Node<'a, 'b>> {
    node.children()
        .filter(|n| n.tag_name().namespace() == Some(PM_NS) && !is_el(*n, PM_NS, "extLst"))
}

fn required<'a, 'b>(node: Node<'a, 'b>, name: &str) -> Result<Node<'a, 'b>> {
    unique(node, name)?.ok_or(InvalidTiming)
}

fn unique<'a, 'b>(node: Node<'a, 'b>, name: &str) -> Result<Option<Node<'a, 'b>>> {
    let mut matches = node.children().filter(|n| is_el(*n, PM_NS, name));
    let first = matches.next();
    if matches.next().is_some() {
        return Err(InvalidTiming);
    }
    Ok(first)
}

fn number(node: Node<'_, '_>, key: &str) -> Result<u32> {
    node.attribute(key)
        .and_then(|v| v.parse().ok())
        .ok_or(InvalidTiming)
}

// Follow only live containers. The shared decoder validates triggers and
// followers, but its flat output cannot preserve a trailing container hold.
fn has_interactive_sequence(list: Node<'_, '_>) -> Result<bool> {
    let mut interactive = false;
    let mut finite_hold = false;
    let mut lists = vec![list];
    while let Some(list) = lists.pop() {
        for node in children(list) {
            let seq = is_el(node, PM_NS, "seq");
            if !seq && !is_el(node, PM_NS, "par") {
                return Err(UnsupportedTiming);
            }
            let ct = required(node, "cTn")?;
            if !ct.has_attribute("presetClass") {
                finite_hold |= ct.attribute("dur").is_some_and(|v| v != "indefinite");
                lists.push(required(ct, "childTnLst")?);
            }
            if ct.attribute("nodeType") == Some("interactiveSeq")
                || node.attribute("nodeType") == Some("interactiveSeq")
            {
                let cond = required(required(ct, "stCondLst")?, "cond")?;
                if !seq || cond.attribute("evt") != Some("onClick") || children(cond).count() != 1 {
                    return Err(UnsupportedTiming);
                }
                required(required(cond, "tgtEl")?, "spTgt")?;
                interactive = true;
            }
        }
    }
    if interactive && finite_hold {
        return Err(UnsupportedTiming);
    }
    Ok(interactive)
}

fn condition(
    ct: Node<'_, '_>,
    previous_id: Option<u32>,
) -> Result<(Option<AnimationStartMode>, u32)> {
    let mode = match ct.attribute("nodeType") {
        Some("clickEffect" | "clickPar") => Some(OnClick),
        Some("withEffect" | "withGroup") => Some(WithPrevious),
        Some("afterEffect" | "afterGroup") => Some(AfterPrevious),
        Some("tmRoot" | "mainSeq") | None => None,
        _ => return Err(UnsupportedTiming),
    };
    let Some(list) = unique(ct, "stCondLst")? else {
        return Ok((mode, 0));
    };
    let cond = required(list, "cond")?;
    if let Some(target) = unique(cond, "tgtEl")? {
        let mut targets = children(target);
        if !targets.next().is_some_and(|n| is_el(n, PM_NS, "sldTgt")) || targets.next().is_some() {
            return Err(UnsupportedTiming);
        }
    }
    if let Some(reference) = unique(cond, "tn")? {
        if Some(number(reference, "val")?) != previous_id {
            return Err(UnsupportedTiming);
        }
    }
    let delay = cond.attribute("delay");
    let event = match cond.attribute("evt") {
        Some("onClick" | "onNext") => Some(OnClick),
        Some("onBegin") => Some(WithPrevious),
        Some("onEnd") => Some(AfterPrevious),
        None if delay == Some("indefinite") => Some(OnClick),
        None => None,
        _ => return Err(UnsupportedTiming),
    };
    if mode.is_some() && event.is_some() && mode != event {
        return Err(UnsupportedTiming);
    }
    let delay = match delay {
        Some("indefinite") | None => 0,
        Some(value) => value
            .parse::<u32>()
            .ok()
            .filter(|v| *v <= MAX_DELAY_MS)
            .ok_or(AnimationError::InvalidDelay)?,
    };
    Ok((mode.or(event), delay))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{AnimationEffect, AnimationStep};

    fn effect(
        target: u32,
        effect: AnimationEffect,
        start: AnimationStartMode,
        delay_ms: u32,
        duration_ms: u32,
    ) -> AnimationStep {
        AnimationStep {
            target: ObjectId(target),
            effect,
            start,
            delay_ms,
            duration_ms,
            repeat_count: 1,
        }
    }

    fn plan(steps: Vec<AnimationStep>) -> TimelinePlan {
        let timeline = AnimationTimeline::new(steps).unwrap();
        let flat = TimelinePlan::from_timeline(&timeline).unwrap();
        let xml = TimelinePlan::from_xml(&timeline.to_xml()).unwrap();
        assert_eq!(flat, xml);
        flat
    }

    #[test]
    fn empty_slide_has_one_entry_frame() {
        let timeline = plan(vec![]);
        assert_eq!(timeline.click_count(), 0);
        assert_eq!(timeline.total_duration_ms(), 0);
        assert_eq!(
            timeline.step_frames().collect::<Vec<_>>(),
            [StepFrame {
                step: 0,
                time_ms: 0,
                hidden: BTreeSet::new()
            }]
        );
        assert_eq!(timeline.frame_at(usize::MAX, 0), None);
    }

    #[test]
    fn entry_followers_and_click_barriers_match_authored_xml() {
        use AnimationEffect::*;
        let path = crate::MotionPath::parse("M0 0 L1 1 E").unwrap();
        let timeline = plan(vec![
            effect(1, Fade, AfterPrevious, 5, 10),
            effect(2, Appear, OnClick, 10, 100),
            AnimationStep {
                repeat_count: 2,
                ..effect(2, Spin, WithPrevious, 5, 20)
            },
            effect(3, MotionPath(path), AfterPrevious, 2, 5),
            effect(2, FadeOut, OnClick, 0, 30),
        ]);
        assert_eq!(timeline.click_count(), 2);
        assert_eq!(timeline.total_duration_ms(), 155);
        let spans: Vec<_> = timeline
            .steps()
            .iter()
            .flat_map(|s| &s.effects)
            .map(|e| (e.start_ms, e.end_ms))
            .collect();
        assert_eq!(spans, [(5, 15), (25, 125), (30, 70), (72, 77), (125, 155)]);
        let visible = |step, ms, id| {
            timeline
                .frame_at(step, ms)
                .unwrap()
                .is_visible(ObjectId(id))
        };
        assert!(!visible(0, 4, 1));
        assert!(visible(0, 5, 1));
        assert!(!visible(0, u64::MAX, 2));
        assert!(!visible(1, 9, 2));
        assert!(visible(1, 10, 2));
        assert!(visible(1, 60, 3));
        assert!(visible(2, 29, 2));
        assert!(!visible(2, 30, 2));
        assert!(visible(2, 30, 99));
        let frames = timeline.step_frames().collect::<Vec<_>>();
        assert_eq!(
            frames.iter().map(|f| f.time_ms).collect::<Vec<_>>(),
            [15, 125, 155]
        );
        for frame in frames.iter().rev() {
            assert_eq!(
                timeline.frame_at(frame.step, u64::MAX).as_ref(),
                Some(frame)
            );
        }
    }

    #[test]
    fn visibility_uses_event_time_then_document_order() {
        use AnimationEffect::*;
        let timeline = plan(vec![
            effect(1, FadeOut, OnClick, 0, 100),
            effect(1, Appear, WithPrevious, 50, 10),
            effect(1, Spin, AfterPrevious, 50, 10),
            effect(1, Appear, OnClick, 0, 20),
            effect(1, FadeOut, AfterPrevious, 0, 20),
            effect(1, Fade, AfterPrevious, 0, 10),
        ]);
        // The first exit completes after the overlapping entrance. The
        // second exit ties an entrance, so the later entrance wins.
        let frames: Vec<_> = timeline
            .step_frames()
            .map(|f| f.is_visible(ObjectId(1)))
            .collect();
        assert_eq!(frames, [true, false, true]);
        assert!(!timeline
            .frame_at(1, u64::MAX)
            .unwrap()
            .is_visible(ObjectId(1)));
        assert!(timeline.frame_at(2, 0).unwrap().is_visible(ObjectId(1)));
    }

    fn timing(content: &str) -> String {
        format!(r#"<p:timing xmlns:p="{PM_NS}"><p:tnLst>{content}</p:tnLst></p:timing>"#)
    }

    fn leaf(id: u32, duration: u32) -> String {
        format!(
            r#"<p:par><p:cTn id="{id}" presetClass="entr"><p:childTnLst>
          <p:set><p:cBhvr><p:cTn id="1{id}" dur="{duration}"/>
          <p:tgtEl><p:spTgt spid="{id}"/></p:tgtEl></p:cBhvr></p:set>
        </p:childTnLst></p:cTn></p:par>"#
        )
    }

    #[test]
    fn sequence_waits_for_longest_parallel_branch_including_group_delay() {
        let xml = timing(&format!(
            r#"
          <p:seq><p:cTn id="1"><p:childTnLst>
            <p:par><p:cTn id="2"><p:stCondLst><p:cond evt="onClick" delay="7"/></p:stCondLst>
              <p:childTnLst>{}{}</p:childTnLst></p:cTn></p:par>
            {}
          </p:childTnLst></p:cTn></p:seq>"#,
            leaf(3, 100),
            leaf(4, 20),
            leaf(5, 30)
        ));
        let plan = TimelinePlan::from_xml(&xml).unwrap();
        assert_eq!(plan.click_count(), 1);
        let effects = &plan.steps()[1].effects;
        assert_eq!(
            effects.iter().map(|e| e.start_ms).collect::<Vec<_>>(),
            [7, 7, 107]
        );
        assert_eq!(plan.total_duration_ms(), 137);
        assert_eq!(
            plan.frame_at(1, 7).unwrap().hidden,
            BTreeSet::from([ObjectId(5)])
        );
        assert_eq!(
            TimelinePlan::from_xml(
                &xml.replace("<p:", "<s:")
                    .replace("</p:", "</s:")
                    .replace("xmlns:p=", "xmlns:s=")
            ),
            Ok(plan)
        );
    }

    #[test]
    fn nested_click_markers_consume_one_click_and_hold_group_duration() {
        let first = leaf(3, 10).replace("presetClass", r#"nodeType="clickEffect" presetClass"#);
        let xml = timing(&format!(
            r#"<p:seq><p:cTn id="1"><p:childTnLst>
              <p:par><p:cTn id="2" nodeType="clickPar" dur="50">
                <p:stCondLst><p:cond delay="indefinite"/></p:stCondLst>
                <p:childTnLst>{first}</p:childTnLst>
              </p:cTn></p:par>{}
            </p:childTnLst></p:cTn></p:seq>"#,
            leaf(4, 20)
        ));
        let plan = TimelinePlan::from_xml(&xml).unwrap();
        assert_eq!(plan.click_count(), 1);
        assert_eq!(plan.total_duration_ms(), 70);
        assert!(!plan.frame_at(1, 49).unwrap().is_visible(ObjectId(4)));
        assert!(plan.frame_at(1, 50).unwrap().is_visible(ObjectId(4)));
        assert_eq!(
            TimelinePlan::from_xml(&xml.replace(r#"dur="50""#, r#"dur="5""#)),
            Err(UnsupportedTiming)
        );
    }

    #[test]
    fn recording_rejects_reversals_on_groups_presets_sets_and_non_pulse_effects() {
        let xml =
            AnimationTimeline::new(vec![effect(3, AnimationEffect::Spin, WithPrevious, 0, 10)])
                .unwrap()
                .to_xml();
        let set = r#"<p:set><p:cBhvr><p:cTn id="30" dur="1"/><p:tgtEl><p:spTgt spid="3"/></p:tgtEl></p:cBhvr></p:set>"#;
        let xml = xml.replace("<p:animRot ", &format!("{set}<p:animRot "));
        let expected = TimelinePlan::from_xml(&xml).unwrap();
        for id in [1, 2, 4, 5, 6, 30] {
            let marker = format!(r#"id="{id}" "#);
            let reversed = xml.replace(&marker, &format!(r#"{marker}autoRev="1" "#));
            assert_eq!(TimelinePlan::from_xml(&reversed), Err(UnsupportedTiming));
            assert_eq!(TimingXml::parse(&reversed).unwrap_err(), UnsupportedTiming);
            let forward = reversed.replace(r#"autoRev="1""#, r#"autoRev="false""#);
            assert_eq!(TimelinePlan::from_xml(&forward).unwrap(), expected);
        }
    }

    #[test]
    fn recording_and_player_agree_on_reversing_pulse_and_followers() {
        let xml = AnimationTimeline::new(vec![
            AnimationStep {
                repeat_count: 3,
                ..effect(3, AnimationEffect::Pulse, WithPrevious, 0, 20)
            },
            effect(4, AnimationEffect::Appear, AfterPrevious, 7, 10),
        ])
        .unwrap()
        .to_xml()
        .replace(r#"dur="20" repeatCount"#, "repeatCount");
        let planned = TimelinePlan::from_xml(&xml).unwrap();
        assert_eq!(planned.steps()[0].effects[1].start_ms, 67);
        assert_eq!(planned.total_duration_ms(), 77);
        let decoded = TimingXml::parse(&xml).unwrap();
        assert_eq!(TimelinePlan::from_timeline(&decoded.timeline), Ok(planned));
        for invalid in [
            xml.replace(r#"autoRev="1""#, r#"autoRev="0""#),
            xml.replace(r#"presetID="26""#, r#"presetID="6""#),
            xml.replace(r#"y="110000""#, r#"y="111000""#),
        ] {
            assert_eq!(TimelinePlan::from_xml(&invalid), Err(UnsupportedTiming));
            assert_eq!(TimingXml::parse(&invalid).unwrap_err(), UnsupportedTiming);
        }
    }

    #[test]
    fn nesting_limit_counts_time_containers() {
        let mut xml = leaf(900, 10);
        for id in 1..MAX_NESTING_DEPTH {
            xml = format!(
                r#"<p:seq><p:cTn id="{id}"><p:childTnLst>{xml}</p:childTnLst></p:cTn></p:seq>"#
            );
        }
        assert_eq!(
            TimelinePlan::from_xml(&timing(&xml))
                .unwrap()
                .total_duration_ms(),
            10
        );
        let deep =
            format!(r#"<p:par><p:cTn id="20"><p:childTnLst>{xml}</p:childTnLst></p:cTn></p:par>"#);
        assert_eq!(TimelinePlan::from_xml(&timing(&deep)), Err(TimingLimit));
    }

    #[test]
    fn click_limit_is_inclusive_and_excludes_entry() {
        let step = effect(2, AnimationEffect::Fade, OnClick, 0, 1);
        let timeline = AnimationTimeline::new(vec![step; MAX_CLICK_STEPS]).unwrap();
        let xml = timeline.to_xml();
        assert_eq!(
            TimelinePlan::from_xml(&xml).unwrap().click_count(),
            MAX_CLICK_STEPS
        );
        let extra = leaf(9000, 1).replace("presetClass", r#"nodeType="clickEffect" presetClass"#);
        assert_eq!(
            TimelinePlan::from_xml(&xml.replace("</p:tnLst>", &format!("{extra}</p:tnLst>"))),
            Err(TimingLimit)
        );
    }

    #[test]
    fn duration_cap_counts_repeats_delays_and_parallel_overlap() {
        let full = AnimationStep {
            repeat_count: 6,
            ..effect(1, AnimationEffect::Spin, OnClick, 0, 600_000)
        };
        let ok = plan(vec![
            full.clone(),
            AnimationStep {
                start: WithPrevious,
                ..full.clone()
            },
        ]);
        assert_eq!(ok.total_duration_ms(), MAX_TOTAL_DURATION_MS);
        let over = AnimationTimeline::new(vec![AnimationStep {
            delay_ms: 1,
            ..full
        }])
        .unwrap();
        assert_eq!(TimelinePlan::from_timeline(&over), Err(TimingLimit));
        assert_eq!(TimelinePlan::from_xml(&over.to_xml()), Err(TimingLimit));
    }

    #[test]
    fn saved_shape_entrance_waits_for_its_trigger_in_deck_playback() {
        use crate::deck_playback_facade::DeckPlayback;
        let slide = crate::SlideId(256);
        let target = ObjectId(2);
        let trigger = ObjectId(4);
        let timeline = AnimationTimeline::new(vec![effect(
            2,
            AnimationEffect::Appear,
            OnShapeClick(trigger),
            10,
            20,
        )])
        .unwrap();
        let mut doc = crate::tests::standard_deck();
        doc.set_slide_animations(slide, timeline.clone()).unwrap();
        let deck = DeckPlayback::from_pptx(&doc.to_bytes().unwrap()).unwrap();
        let plan = deck.timeline(slide).unwrap();
        assert_eq!(plan, &TimelinePlan::from_timeline(&timeline).unwrap());
        assert_eq!(plan.click_count(), 0);
        assert_eq!(plan.total_duration_ms(), 30);
        assert!(!deck
            .frame_at(slide, 0, u64::MAX)
            .unwrap()
            .is_visible(target));
        assert_eq!(deck.frame_at(slide, 1, 0), None);
        assert_eq!(plan.frame_after_shape_click(0, target, 10), None);
        let visible = |ms| {
            plan.frame_after_shape_click(0, trigger, ms)
                .unwrap()
                .is_visible(target)
        };
        assert!(!visible(9));
        assert!(visible(10));
    }

    #[test]
    fn shape_groups_keep_followers_and_run_independently_of_slide_clicks() {
        use AnimationEffect::*;
        let trigger = OnShapeClick(ObjectId(4));
        let timeline = plan(vec![
            effect(2, Appear, trigger, 5, 10),
            effect(3, Appear, WithPrevious, 2, 20),
            effect(3, FadeOut, AfterPrevious, 3, 10),
            effect(2, Spin, OnClick, 0, 12),
            effect(5, Appear, trigger, 1, 10),
            effect(6, Appear, OnShapeClick(ObjectId(7)), 0, 20),
        ]);
        assert_eq!(timeline.click_count(), 1);
        assert_eq!(timeline.total_duration_ms(), 12 + 40 + 20);
        let frames: Vec<_> = timeline.step_frames().collect();
        assert_eq!(frames.len(), 2);
        assert_eq!(frames[1].time_ms, 12);
        for frame in frames {
            assert_eq!(frame.hidden, BTreeSet::from([2, 3, 5, 6].map(ObjectId)));
        }
        let clicked = |ms| {
            timeline
                .frame_after_shape_click(1, ObjectId(4), ms)
                .unwrap()
        };
        assert!(clicked(1).is_visible(ObjectId(5)));
        assert!(!clicked(6).is_visible(ObjectId(3)));
        assert!(clicked(7).is_visible(ObjectId(3)));
        assert!(clicked(39).is_visible(ObjectId(3)));
        assert_eq!(
            clicked(u64::MAX).hidden,
            BTreeSet::from([ObjectId(3), ObjectId(6)])
        );
    }

    #[test]
    fn rejects_malformed_shape_gates_and_excessive_trigger_work() {
        let shape = effect(2, AnimationEffect::Appear, OnShapeClick(ObjectId(4)), 0, 20);
        let xml = AnimationTimeline::new(vec![shape.clone()])
            .unwrap()
            .to_xml();
        for bad in [
            xml.replace(r#"evt="onClick""#, r#"evt="onNext""#),
            xml.replace(
                r#"nodeType="interactiveSeq""#,
                r#"nodeType="interactiveSeq" dur="3600001""#,
            ),
            xml.replace(
                r#"<p:tgtEl><p:spTgt spid="4"/>"#,
                r#"<p:tn val="2"/><p:tgtEl><p:spTgt spid="4"/>"#,
            ),
            xml.replace(r#"<p:spTgt spid="4"/>"#, "<p:sldTgt/>"),
            xml.replace(r#"spid="4""#, r#"spid="0""#),
            xml.replace(
                r#"<p:spTgt spid="4"/>"#,
                r#"<p:spTgt spid="4"><p:txEl/></p:spTgt>"#,
            ),
            xml.replace(
                r#"<p:spTgt spid="4"/>"#,
                r#"<p:spTgt spid="4"/><p:sldTgt/>"#,
            ),
        ] {
            assert!(TimelinePlan::from_xml(&bad).is_err(), "{bad}");
        }
        let over = AnimationTimeline::new(vec![
            effect(2, AnimationEffect::Spin, OnClick, MAX_DELAY_MS - 1, 1),
            shape,
        ])
        .unwrap();
        assert_eq!(TimelinePlan::from_timeline(&over), Err(TimingLimit));
        assert_eq!(TimelinePlan::from_xml(&over.to_xml()), Err(TimingLimit));
    }

    #[test]
    fn facade_still_validates_shape_triggered_effect_targets() {
        use crate::deck_playback_facade::{DeckError, DeckPlayback};
        let mut deck = crate::tests::fixture::Fixture::standard();
        let animation = effect(999, AnimationEffect::Fade, OnShapeClick(ObjectId(4)), 0, 20);
        let xml = AnimationTimeline::new(vec![animation]).unwrap().to_xml();
        deck.replace(
            "ppt/slides/slide1.xml",
            "</p:sld>",
            &format!("{xml}</p:sld>"),
        );
        assert_eq!(
            DeckPlayback::from_pptx(&deck.bytes()).err(),
            Some(DeckError::UnknownTarget(crate::SlideId(256), ObjectId(999)))
        );
    }

    #[test]
    fn rejects_invalid_timing_without_partial_plans() {
        let xml = timing(&leaf(1, 5));
        for bad in [
            xml.replace(PM_NS, "urn:foreign"),
            xml.replace(r#"id="11""#, r#"id="1""#),
            xml.replace(r#"spid="1""#, r#"spid="0""#),
            xml.replace(r#"spid="1"/>"#, r#"spid="1"><p:txEl/></p:spTgt>"#),
            xml.replacen(
                "<p:childTnLst>",
                "<p:stCondLst><p:cond/><p:cond/></p:stCondLst><p:childTnLst>",
                1,
            ),
            xml.replace("entr", "unknown"),
            xml.replace(r#"dur="5""#, r#"dur="0""#),
            xml.replace(r#"dur="5""#, r#"dur="4294967296""#),
            xml.replace(r#"dur="5""#, r#"dur="5" repeatCount="500""#),
            xml.replace("</p:tnLst>", "<p:audio/></p:tnLst>"),
        ] {
            assert!(TimelinePlan::from_xml(&bad).is_err(), "{bad}");
        }
    }
}
