use std::collections::BTreeSet;

use super::super::{
    AnimationEffect as Effect, AnimationError, AnimationStartMode as Mode, AnimationStep,
    AnimationTimeline, MotionPath, MAX_ANIMATION_STEPS, MAX_DELAY_MS, MAX_REPEAT_COUNT,
};
use super::TimingXml;
use crate::ooxml::{child, is_el, parse_xml, A_NS, PM_NS};
use crate::ObjectId;
use roxmltree::Node;
use AnimationError::{InvalidTiming, UnsupportedTiming};

fn number(node: Node<'_, '_>, name: &str) -> Result<u32, AnimationError> {
    node.attribute(name)
        .and_then(|v| v.parse().ok())
        .ok_or(InvalidTiming)
}

fn target(node: Node<'_, '_>) -> Result<ObjectId, AnimationError> {
    let target = unique_child(node, "tgtEl")?.ok_or(InvalidTiming)?;
    let shape = unique_child(target, "spTgt")?.ok_or(InvalidTiming)?;
    // ObjectId cannot describe a paragraph, chart item or other subtarget.
    if timing_children(shape).next().is_some() || timing_children(target).count() != 1 {
        return Err(UnsupportedTiming);
    }
    number(shape, "spid").map(ObjectId)
}

fn auto_reverse(ct: Node<'_, '_>) -> Result<bool, AnimationError> {
    match ct.attribute("autoRev") {
        None | Some("0" | "false") => Ok(false),
        Some("1" | "true") => Ok(true),
        _ => Err(InvalidTiming),
    }
}

fn parse_scale(
    class: &str,
    preset: Option<u32>,
    behavior: Node<'_, '_>,
) -> Result<Effect, AnimationError> {
    // The sampler has fixed, uniform endpoints for each supported preset.
    let (effect, from, to) = match (class, preset) {
        ("entr", Some(23)) => (Effect::Zoom, 0, 100_000),
        ("emph", Some(6)) => (Effect::GrowShrink, 100_000, 150_000),
        ("emph", Some(26)) => (Effect::Pulse, 100_000, 110_000),
        _ => return Err(UnsupportedTiming),
    };
    if behavior.attributes().any(|a| {
        a.namespace().is_none()
            && (a.name() != "zoomContents" || !matches!(a.value(), "0" | "false"))
    }) || timing_children(behavior).count() != 3
    {
        // step already requires one cBhvr. No relative by or extra points.
        return Err(UnsupportedTiming);
    }
    for (name, value) in [("from", from), ("to", to)] {
        let point = unique_child(behavior, name)?.ok_or(UnsupportedTiming)?;
        if number(point, "x")? != value
            || number(point, "y")? != value
            || timing_children(point).next().is_some()
        {
            return Err(UnsupportedTiming);
        }
    }
    Ok(effect)
}

fn parse_effect(ct: Node<'_, '_>, behavior: Node<'_, '_>) -> Result<Effect, AnimationError> {
    let preset = ct
        .attribute("presetID")
        .map(|_| number(ct, "presetID"))
        .transpose()?;
    let kind = behavior.tag_name().name();
    Ok(match (ct.attribute("presetClass"), kind) {
        (Some("entr"), "set") => Effect::Appear,
        (Some("exit"), "set") => Effect::Disappear,
        (Some("entr"), "animEffect") if behavior.attribute("filter") == Some("fade") => {
            Effect::Fade
        }
        (Some("exit"), "animEffect") if behavior.attribute("filter") == Some("fade") => {
            Effect::FadeOut
        }
        (Some("entr"), "anim") if preset == Some(2) => Effect::FlyIn,
        (Some("exit"), "anim") if preset == Some(2) => Effect::FlyOut,
        (Some(class), "animScale") => parse_scale(class, preset, behavior)?,
        // Spin samples one positive revolution relative to the authored angle.
        (Some("emph"), "animRot")
            if !behavior.has_attribute("from")
                && !behavior.has_attribute("to")
                && behavior
                    .attribute("by")
                    .is_none_or(|v| v.parse::<i32>() == Ok(360 * 60_000)) =>
        {
            Effect::Spin
        }
        (Some("emph"), "animClr") => {
            let color = child(behavior, PM_NS, "to")
                .and_then(|n| child(n, A_NS, "srgbClr"))
                .and_then(|n| n.attribute("val"))
                .filter(|s| s.len() == 6 && s.bytes().all(|b| b.is_ascii_hexdigit()))
                .ok_or(UnsupportedTiming)?;
            let [_, r, g, b] = u32::from_str_radix(color, 16)
                .map_err(|_| InvalidTiming)?
                .to_be_bytes();
            Effect::ColorChange([r, g, b])
        }
        (Some("path"), "animMotion") => Effect::MotionPath(MotionPath::parse(
            behavior.attribute("path").ok_or(InvalidTiming)?,
        )?),
        _ => return Err(UnsupportedTiming),
    })
}

fn condition(
    ct: Node<'_, '_>,
    previous_id: Option<u32>,
) -> Result<(Option<Mode>, u32), AnimationError> {
    let mode = match ct.attribute("nodeType") {
        Some("clickEffect" | "clickPar") => Some(Mode::OnClick),
        Some("withEffect" | "withGroup") => Some(Mode::WithPrevious),
        Some("afterEffect" | "afterGroup") => Some(Mode::AfterPrevious),
        Some("tmRoot" | "mainSeq" | "interactiveSeq") if !ct.has_attribute("presetClass") => None,
        None => None,
        _ => return Err(UnsupportedTiming),
    };
    let Some(list) = unique_child(ct, "stCondLst")? else {
        return Ok((mode, 0));
    };
    let cond = unique_child(list, "cond")?.ok_or(InvalidTiming)?;
    if let Some(reference) = unique_child(cond, "tn")? {
        if Some(number(reference, "val")?) != previous_id {
            return Err(UnsupportedTiming);
        }
    }
    let delay = match cond.attribute("delay") {
        None | Some("indefinite") => 0,
        Some(value) => value
            .parse::<u32>()
            .ok()
            .filter(|&ms| ms <= MAX_DELAY_MS)
            .ok_or(AnimationError::InvalidDelay)?,
    };
    if let Some(targets) = unique_child(cond, "tgtEl")? {
        if timing_children(targets).count() != 1 {
            return Err(UnsupportedTiming);
        }
        if child(targets, PM_NS, "sldTgt").is_none() {
            if cond.attribute("evt") != Some("onClick") {
                return Err(UnsupportedTiming);
            }
            return Ok((Some(Mode::OnShapeClick(target(cond)?)), delay));
        }
    }
    let event = match cond.attribute("evt") {
        Some("onClick" | "onNext") => Mode::OnClick,
        Some("onBegin") => Mode::WithPrevious,
        Some("onEnd") => Mode::AfterPrevious,
        None if cond.attribute("delay") == Some("indefinite") => Mode::OnClick,
        None => return Ok((mode, delay)),
        _ => return Err(UnsupportedTiming),
    };
    if mode.is_some_and(|m| m != event) {
        return Err(UnsupportedTiming);
    }
    Ok((Some(event), delay))
}

// Only extension lists and foreign markup are inert. Callers must account
// for every other PresentationML child, including unsupported media nodes.
fn timing_children<'a, 'b>(list: Node<'a, 'b>) -> impl Iterator<Item = Node<'a, 'b>> {
    list.children()
        .filter(|n| n.tag_name().namespace() == Some(PM_NS) && !is_el(*n, PM_NS, "extLst"))
}

fn unique_child<'a, 'b>(
    node: Node<'a, 'b>,
    name: &str,
) -> Result<Option<Node<'a, 'b>>, AnimationError> {
    let mut matches = node.children().filter(|n| is_el(*n, PM_NS, name));
    let first = matches.next();
    if matches.next().is_some() {
        return Err(InvalidTiming);
    }
    Ok(first)
}

impl TimingXml<'_> {
    pub(crate) fn require_forward(node: Node<'_, '_>) -> Result<(), AnimationError> {
        if auto_reverse(node)? {
            return Err(UnsupportedTiming);
        }
        Ok(())
    }

    pub(crate) fn has_repetition(node: Node<'_, '_>) -> bool {
        node.has_attribute("repeatCount") || node.has_attribute("repeatDur")
    }

    // Both the flat decoder and the grouped planner need the same full cycle.
    pub(crate) fn effect_timing(
        ct: Node<'_, '_>,
        behavior: Node<'_, '_>,
        timing: Node<'_, '_>,
    ) -> Result<(u32, u32), AnimationError> {
        // Recording can retain unrecognized forward effects. A reverse
        // traversal, however, must be the supported two-way Pulse preset.
        let reverse = auto_reverse(timing)?;
        if reverse {
            if parse_effect(ct, behavior)? != Effect::Pulse {
                return Err(UnsupportedTiming);
            }
        } else if is_el(behavior, PM_NS, "animScale")
            && ct.attribute("presetClass") == Some("emph")
            && number(ct, "presetID") == Ok(26)
        {
            return Err(UnsupportedTiming);
        }
        let duration_ms = cycle_duration(ct, timing, reverse)?;
        Ok((duration_ms, repeat_count(ct, timing, duration_ms)?))
    }
}

fn repeat_count(
    ct: Node<'_, '_>,
    timing: Node<'_, '_>,
    duration_ms: u32,
) -> Result<u32, AnimationError> {
    use AnimationError::InvalidRepeat;

    // A flat step has one repeat rule. Never shadow a nested rule or
    // round a partial final cycle up to a different end time.
    let source = if TimingXml::has_repetition(ct) {
        if TimingXml::has_repetition(timing) {
            return Err(UnsupportedTiming);
        }
        ct
    } else {
        timing
    };
    let (raw, unit) = match (
        source.attribute("repeatCount"),
        source.attribute("repeatDur"),
    ) {
        (None, None) => return Ok(1),
        (Some(count), None) => (count, 1000),
        (None, Some(span)) => (span, duration_ms),
        (Some(_), Some(_)) => return Err(UnsupportedTiming),
    };
    let value = raw.parse::<u32>().map_err(|_| InvalidRepeat)?;
    if !raw.bytes().all(|b| b.is_ascii_digit())
        || (source.has_attribute("repeatDur") && value > MAX_DELAY_MS)
        || unit == 0
        || !value.is_multiple_of(unit)
    {
        return Err(InvalidRepeat);
    }
    let count = value / unit;
    (1..=MAX_REPEAT_COUNT)
        .contains(&count)
        .then_some(count)
        .ok_or(InvalidRepeat)
}

fn step(
    decoder: &mut Decoder,
    ct: Node<'_, '_>,
    list: Node<'_, '_>,
    start: Mode,
    delay_ms: u32,
) -> Result<AnimationStep, AnimationError> {
    let mut behaviors = timing_children(list).map(|behavior| {
        let common = unique_child(behavior, "cBhvr")?.ok_or(UnsupportedTiming)?;
        let timing = unique_child(common, "cTn")?.ok_or(InvalidTiming)?;
        if child(timing, PM_NS, "childTnLst").is_some() {
            return Err(UnsupportedTiming);
        }
        decoder.register(timing)?;
        Ok((behavior, timing, target(common)?))
    });
    let (mut behavior, mut timing, target_id) =
        behaviors.next().transpose()?.ok_or(UnsupportedTiming)?;
    // PowerPoint often emits a visibility set before the actual behavior.
    if is_el(behavior, PM_NS, "set") {
        if let Some((next, next_timing, next_target)) = behaviors.next().transpose()? {
            TimingXml::require_forward(timing)?;
            if TimingXml::has_repetition(timing) {
                return Err(UnsupportedTiming);
            }
            if target_id != next_target {
                return Err(InvalidTiming);
            }
            behavior = next;
            timing = next_timing;
        }
    }
    if behaviors.next().is_some() {
        return Err(UnsupportedTiming);
    }
    let effect = parse_effect(ct, behavior)?;
    let (duration_ms, repeat_count) = TimingXml::effect_timing(ct, behavior, timing)?;
    Ok(AnimationStep {
        target: target_id,
        effect,
        start,
        delay_ms,
        duration_ms,
        repeat_count,
    })
}

fn cycle_duration(
    ct: Node<'_, '_>,
    timing: Node<'_, '_>,
    reverse: bool,
) -> Result<u32, AnimationError> {
    let duration_ms = if reverse {
        // Pulse already samples both directions. The writer stores the full
        // cycle on the preset and rounds its half-cycle up on the behavior.
        let half = number(timing, "dur")?;
        if ct.has_attribute("dur") {
            let cycle = number(ct, "dur")?;
            if cycle.div_ceil(2) != half {
                return Err(UnsupportedTiming);
            }
            cycle
        } else {
            half.checked_mul(2).ok_or(AnimationError::InvalidDuration)?
        }
    } else if ct.attribute("dur").is_some() {
        number(ct, "dur")?
    } else {
        number(timing, "dur")?
    };
    if timing.has_attribute("repeatDur") && ct.has_attribute("dur") {
        let directions = if reverse { 2 } else { 1 };
        if number(timing, "dur")?.checked_mul(directions) != Some(duration_ms) {
            return Err(UnsupportedTiming);
        }
    }
    Ok(duration_ms)
}

#[derive(Clone, Copy, Default)]
struct Span {
    start: u64,
    end: u64,
}

#[derive(Clone, Copy)]
struct Start {
    mode: Mode,
    at: u64,
}

struct Group {
    origin: Start,
    sequential: bool,
    interactive: bool,
    previous: Option<(u32, Span)>,
    emitted: bool,
}

impl Group {
    // A bare wrapper defers its dependency to the first leaf. Keep any
    // intervening group delay and reject additional clicks in this sequence.
    fn interactive_start(
        &self,
        last: Span,
        explicit: Option<Mode>,
        preset: bool,
    ) -> Result<(Mode, u64), AnimationError> {
        if matches!(explicit, Some(Mode::OnShapeClick(_) | Mode::OnClick))
            || (preset && explicit.is_none())
        {
            return Err(UnsupportedTiming);
        }
        if self.emitted {
            return Ok((Mode::WithPrevious, last.start));
        }
        if self.origin.mode == Mode::AfterPrevious {
            return Ok((Mode::AfterPrevious, self.origin.at));
        }
        let base = self.origin.at;
        if explicit == Some(Mode::AfterPrevious) {
            let at = base
                .checked_add(last.end - last.start)
                .ok_or(InvalidTiming)?;
            return Ok((Mode::AfterPrevious, at));
        }
        Ok((Mode::WithPrevious, base))
    }

    fn start(
        &self,
        decoder: &Decoder,
        explicit: Option<Mode>,
        delay: u32,
        preset: bool,
    ) -> Result<Start, AnimationError> {
        use Mode::*;
        // Resolve the named sibling's own boundaries, including empty wrappers
        // and parallel groups whose final leaf finishes before another branch.
        let relative = match (explicit, self.previous) {
            (Some(WithPrevious), Some((_, span))) => Some((WithPrevious, span.start)),
            (Some(AfterPrevious), Some((_, span))) => Some((AfterPrevious, span.end)),
            _ => None,
        };
        // An empty sibling can be referenced, but only a leaf consumes a click.
        let (mode, base) = if !self.emitted
            && matches!(self.origin.mode, OnClick | OnShapeClick(_))
            && !matches!(explicit, Some(OnShapeClick(_)))
        {
            let at = relative.map_or(self.origin.at, |(_, at)| at);
            (self.origin.mode, at)
        } else if let Some(relative) = relative {
            relative
        } else if self.interactive {
            self.interactive_start(decoder.last, explicit, preset)?
        } else if let Some(mode @ (OnClick | OnShapeClick(_))) = explicit {
            (mode, decoder.end.max(self.origin.at))
        } else if let Some((_, previous)) = self.previous {
            if self.sequential {
                (AfterPrevious, previous.end)
            } else {
                (WithPrevious, self.origin.at)
            }
        } else {
            // Carry a parent's gate or sequential dependency to its first leaf.
            let mode = match self.origin.mode {
                WithPrevious => explicit.unwrap_or(WithPrevious),
                inherited => inherited,
            };
            (mode, self.origin.at)
        };
        let at = base
            .max(decoder.gate)
            .checked_add(u64::from(delay))
            .ok_or(AnimationError::InvalidDelay)?;
        Ok(Start { mode, at })
    }
}

/// Use a virtual clock with no waits between clicks. Only relative delays
/// within a single input group reach the player.
/// Depth is checked by time_list before traversal.
#[derive(Default)]
struct Decoder {
    steps: Vec<(u32, AnimationStep)>,
    ids: BTreeSet<u32>,
    last: Span,
    gate: u64,
    end: u64,
}

impl Decoder {
    fn register(&mut self, ct: Node<'_, '_>) -> Result<u32, AnimationError> {
        let id = number(ct, "id")?;
        if !self.ids.insert(id) {
            return Err(InvalidTiming);
        }
        Ok(id)
    }

    // Playback can reference only the preceding leaf. For a sequence after a
    // parallel group, encode the gap from that leaf to the longest branch.
    fn push(
        &mut self,
        id: u32,
        ct: Node<'_, '_>,
        list: Node<'_, '_>,
        start: Start,
    ) -> Result<u64, AnimationError> {
        if self.steps.len() >= MAX_ANIMATION_STEPS {
            return Err(AnimationError::TooManySteps);
        }
        let base = match start.mode {
            Mode::OnClick | Mode::OnShapeClick(_) => {
                self.gate = self.end;
                self.gate
            }
            Mode::WithPrevious => self.last.start,
            Mode::AfterPrevious => self.last.end,
        };
        // A negative delay would require reordering the document's effects.
        let gap = start.at.checked_sub(base).ok_or(UnsupportedTiming)?;
        let delay_ms = u32::try_from(gap).map_err(|_| AnimationError::InvalidDelay)?;
        let effect = step(self, ct, list, start.mode, delay_ms)?;
        let end = start.at.checked_add(effect.span()).ok_or(InvalidTiming)?;
        self.last = Span {
            start: start.at,
            end,
        };
        self.end = self.end.max(end);
        self.steps.push((id, effect));
        Ok(end)
    }

    fn visit(
        &mut self,
        list: Node<'_, '_>,
        sequential: bool,
        origin: Start,
        in_interactive: bool,
    ) -> Result<u64, AnimationError> {
        let mut group = Group {
            origin,
            sequential,
            interactive: in_interactive,
            previous: None,
            emitted: false,
        };
        let mut end = origin.at;
        for node in timing_children(list) {
            let seq = is_el(node, PM_NS, "seq");
            if !is_el(node, PM_NS, "par") && !seq {
                return Err(UnsupportedTiming);
            }
            let ct = unique_child(node, "cTn")?.ok_or(InvalidTiming)?;
            let children = unique_child(ct, "childTnLst")?;
            let id = self.register(ct)?;
            TimingXml::require_forward(ct)?;
            let before = self.steps.len();
            let preset = ct.has_attribute("presetClass");
            let (explicit, delay) = condition(ct, group.previous.map(|(id, _)| id))?;
            let interactive = ct.attribute("nodeType") == Some("interactiveSeq")
                || node.attribute("nodeType") == Some("interactiveSeq");
            let shape = matches!(explicit, Some(Mode::OnShapeClick(_)));
            if interactive && !shape {
                return Err(InvalidTiming);
            }
            let start = group.start(self, explicit, delay, preset)?;
            let at = start.at;
            let until = if preset {
                self.push(id, ct, children.ok_or(InvalidTiming)?, start)?
            } else {
                if TimingXml::has_repetition(ct) {
                    return Err(UnsupportedTiming);
                }
                let mut until = match children {
                    Some(list) => self.visit(list, seq, start, in_interactive || shape)?,
                    None => at,
                };
                if before == self.steps.len() && (shape || explicit == Some(Mode::OnClick)) {
                    return Err(InvalidTiming);
                }
                if let Some(dur) = ct.attribute("dur").filter(|s| *s != "indefinite") {
                    until = at
                        .checked_add(dur.parse().map_err(|_| InvalidTiming)?)
                        .filter(|&limit| limit >= until)
                        .ok_or(UnsupportedTiming)?;
                    self.end = self.end.max(until);
                }
                until
            };
            let span = Span {
                start: at,
                end: until,
            };
            group.previous = Some((id, span));
            group.emitted |= before != self.steps.len();
            end = end.max(until);
        }
        Ok(end)
    }
}

// Compare the writer's live PresentationML structure, including wrapper IDs,
// gates and predecessor references. Extensions and foreign markup stay inert.
fn matches_writer(actual: Node<'_, '_>, written: Node<'_, '_>) -> bool {
    let structural = matches!(written.tag_name().name(), "par" | "seq" | "cTn" | "cond");
    let local_attrs = actual.attributes().filter(|a| a.namespace().is_none());
    if actual.tag_name() != written.tag_name()
        || (structural && local_attrs.count() != written.attributes().len())
        || !written
            .attributes()
            .all(|a| actual.attribute(a.name()) == Some(a.value()))
    {
        return false;
    }
    let mut children = timing_children(actual);
    timing_children(written).all(|expected| {
        children
            .next()
            .is_some_and(|node| matches_writer(node, expected))
    }) && children.next().is_none()
}

pub(super) fn decode(list: Node<'_, '_>) -> Result<AnimationTimeline, AnimationError> {
    let mut decoder = Decoder::default();
    decoder.visit(
        list,
        false,
        Start {
            mode: Mode::WithPrevious,
            at: 0,
        },
        false,
    )?;
    let (ids, steps): (Vec<_>, Vec<_>) = decoder.steps.into_iter().unzip();
    let timeline = AnimationTimeline::new(steps)?;
    // IDs can only interleave whole groups across main and interactive
    // sequences. Never move a relative follower away from its predecessor.
    let mut groups: Vec<_> = timeline.groups().collect();
    if groups.is_sorted_by_key(|&(first, _)| ids[first]) || super::managed_list(list).is_err() {
        return Ok(timeline);
    }
    groups.sort_by_key(|&(first, _)| ids[first]);
    let candidate = AnimationTimeline::new(
        groups
            .into_iter()
            .flat_map(|(_, group)| group.iter().cloned())
            .collect(),
    )?;
    let xml = candidate.to_xml();
    let doc = parse_xml("p:timing", &xml).map_err(|_| InvalidTiming)?;
    let written = child(doc.root_element(), PM_NS, "tnLst").ok_or(InvalidTiming)?;
    if matches_writer(list, written) {
        Ok(candidate)
    } else {
        Ok(timeline)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::animation_timeline::TimelinePlan;
    use crate::{AnimationPlayer, SlideId};

    fn leaf(id: u32, duration: u32) -> String {
        format!(
            r#"<par><cTn id="{id}" presetClass="entr"><childTnLst>
              <set><cBhvr><cTn id="1{id}" dur="{duration}"/>
                <tgtEl><spTgt spid="{id}"/></tgtEl></cBhvr></set>
            </childTnLst></cTn></par>"#
        )
    }

    fn triggered(effects: &str) -> String {
        format!(
            r#"<timing xmlns="{PM_NS}"><tnLst>
              <seq><cTn id="1" nodeType="interactiveSeq">
                <stCondLst><cond evt="onClick"><tgtEl><spTgt spid="4"/></tgtEl></cond></stCondLst>
                <childTnLst>{effects}</childTnLst>
              </cTn></seq>
            </tnLst></timing>"#
        )
    }

    #[test]
    fn dense_imported_ids_cannot_release_a_shape_follower_on_entry() {
        for (kind, delay) in [("withEffect", 0), ("afterEffect", 10)] {
            let follower =
                leaf(5, 10).replace("presetClass", &format!(r#"nodeType="{kind}" presetClass"#));
            let xml = triggered(&format!("{}{follower}", leaf(9, 10)));
            let timeline = TimingXml::parse(&xml).unwrap().timeline;
            let plan = TimelinePlan::from_xml(&xml).unwrap();
            assert!(!plan.frame_at(0, u64::MAX).unwrap().is_visible(ObjectId(5)));
            let mut player = AnimationPlayer::new(vec![(SlideId(256), timeline)]);
            assert!(player.starts().is_empty());
            assert!(player.fire_trigger(ObjectId(4)));
            player.tick(10);
            let starts: Vec<_> = player
                .starts()
                .iter()
                .map(|event| (event.target.0, event.started_ms))
                .collect();
            assert_eq!(starts, [(9, 0), (5, delay)]);
        }
    }

    fn appear(id: u32, start: Mode) -> AnimationStep {
        AnimationStep {
            target: ObjectId(id),
            effect: Effect::Appear,
            start,
            duration_ms: 10,
            delay_ms: 0,
            repeat_count: 1,
        }
    }

    #[test]
    fn only_writer_sequences_restore_interleaved_groups() {
        let head = appear(2, Mode::OnShapeClick(ObjectId(4)));
        let follower = appear(3, Mode::WithPrevious);
        let main = appear(5, Mode::OnClick);
        let timeline =
            AnimationTimeline::new(vec![head.clone(), follower.clone(), main.clone()]).unwrap();
        let xml = timeline.to_xml();
        assert_eq!(TimingXml::parse(&xml).unwrap().timeline, timeline);

        // Even dense, internally ordered groups need the writer's wrappers.
        let imported = xml.replace(r#"id="3" restart="#, r#"id="33" restart="#);
        assert_eq!(
            TimingXml::parse(&imported).unwrap().timeline.steps(),
            [main, head, follower]
        );
    }

    #[test]
    fn shape_trigger_follower_uses_the_referenced_parallel_group_boundaries() {
        let long = leaf(3, 100).replace("dur=", r#"repeatCount="3000" dur="#);
        let short = leaf(6, 20)
            .replace("presetClass", r#"nodeType="withEffect" presetClass"#)
            .replace(
                "<childTnLst>",
                r#"<stCondLst><cond delay="40"/></stCondLst><childTnLst>"#,
            );
        // The group runs from 7 to 307 ms. Its last leaf runs from 47 to 67 ms.
        // A referenced empty sibling can have a different start and end.
        let empty = r#"<par><cTn id="8">
          <stCondLst><cond evt="onBegin" delay="40"><tn val="2"/></cond></stCondLst>
          <childTnLst/></cTn></par>"#;
        let later = empty.replace(r#"delay="40""#, r#"delay="80""#);
        for (event, sibling, reference, expected) in [
            ("onBegin", "", 2, 57),
            ("onEnd", "", 2, 357),
            ("onBegin", empty, 8, 97),
            ("onEnd", later.as_str(), 8, 137),
        ] {
            let follower = leaf(5, 30).replace(
                "<childTnLst>",
                &format!(
                    r#"<stCondLst><cond evt="{event}" delay="50"><tn val="{reference}"/></cond></stCondLst><childTnLst>"#
                ),
            );
            let xml = triggered(&format!(
                r#"<par><cTn id="2"><stCondLst><cond delay="7"/></stCondLst>
                  <childTnLst>{long}{short}</childTnLst></cTn></par>{sibling}{follower}"#
            ));
            let timeline = TimingXml::parse(&xml).unwrap().timeline;
            let plan = TimelinePlan::from_xml(&xml).unwrap();
            let visible = |ms| {
                plan.frame_after_shape_click(0, ObjectId(4), ms)
                    .unwrap()
                    .is_visible(ObjectId(5))
            };
            assert!(!visible(expected - 1));
            assert!(visible(expected));
            let reopened = TimingXml::parse(&timeline.to_xml()).unwrap().timeline;
            assert_eq!(reopened, timeline);
            let mut player = AnimationPlayer::new(vec![(SlideId(256), reopened)]);
            assert!(player.fire_trigger(ObjectId(4)));
            assert!(!player.fire_trigger(ObjectId(4)));
            player.tick(expected - 1);
            assert!(player.awaiting_entrance(ObjectId(5)));
            player.tick(1);
            assert!(!player.awaiting_entrance(ObjectId(5)));
            let starts: Vec<_> = player
                .starts()
                .iter()
                .map(|event| (event.target.0, event.started_ms))
                .collect();
            assert_eq!(starts, [(3, 7), (6, 47), (5, expected)]);
        }
    }

    #[test]
    fn referenced_empty_sibling_does_not_consume_the_first_click() {
        let first = leaf(5, 30).replace(
            "<childTnLst>",
            r#"<stCondLst><cond evt="onBegin" delay="50"><tn val="8"/></cond></stCondLst><childTnLst>"#,
        );
        let effects = format!(
            r#"<par><cTn id="8"><stCondLst><cond delay="47"/></stCondLst>
              <childTnLst/></cTn></par>{first}"#
        );
        let main = main_sequence(&format!(
            r#"<par><cTn id="9" nodeType="clickPar"><childTnLst>{effects}</childTnLst></cTn></par>"#
        ));
        for (xml, trigger) in [
            (main, Mode::OnClick),
            (triggered(&effects), Mode::OnShapeClick(ObjectId(4))),
        ] {
            let timeline = TimingXml::parse(&xml).unwrap().timeline;
            assert_eq!(timeline.steps().len(), 1);
            assert_eq!(timeline.steps()[0].start, trigger);
            assert_eq!(timeline.steps()[0].delay_ms, 97);
            let mut player = AnimationPlayer::new(vec![(SlideId(256), timeline)]);
            player.tick(200);
            assert!(player.starts().is_empty());
            if trigger == Mode::OnClick {
                assert!(player.advance_click());
            } else {
                assert!(player.fire_trigger(ObjectId(4)));
            }
            player.tick(96);
            assert!(player.starts().is_empty());
            player.tick(1);
            assert_eq!(player.starts()[0].started_ms, 297);
        }
    }

    #[test]
    fn one_click_waits_for_the_longest_parallel_branch() {
        for (first, second, repeats, expected) in [
            (1000, 20, 1000, 1007),
            (100, 20, 3000, 307),
            (10, 200, 1000, 207),
        ] {
            let xml = format!(
                r#"<timing xmlns="{PM_NS}"><tnLst>
                  <seq><cTn id="1"><childTnLst>
                    <par><cTn id="2"><stCondLst><cond evt="onClick" delay="7"/></stCondLst>
                      <childTnLst>{}{}</childTnLst></cTn></par>
                    {}
                  </childTnLst></cTn></seq>
                </tnLst></timing>"#,
                leaf(3, first).replace("dur=", &format!(r#"repeatCount="{repeats}" dur="#)),
                leaf(4, second),
                leaf(5, 30),
            );
            let timeline = TimingXml::parse(&xml).unwrap().timeline;
            let plan = TimelinePlan::from_xml(&xml).unwrap();
            assert_eq!(plan.click_count(), 1);
            assert_eq!(plan.total_duration_ms(), expected + 30);
            let mut player = AnimationPlayer::new(vec![(SlideId(256), timeline)]);
            assert!(player.advance_click());
            assert!(!player.advance_click());
            player.tick(expected);
            let starts: Vec<_> = player
                .starts()
                .iter()
                .map(|event| (event.target.0, event.started_ms))
                .collect();
            assert_eq!(starts, [(3, 7), (4, 7), (5, expected)]);
        }
    }

    #[test]
    fn nested_gate_keeps_one_click_and_holds_the_group_duration() {
        let xml = format!(
            r#"<timing xmlns="{PM_NS}"><tnLst>
              <seq><cTn id="1"><childTnLst>
                <par><cTn id="2" nodeType="clickPar" dur="50">
                  <stCondLst><cond delay="indefinite"/></stCondLst>
                  <childTnLst>{}</childTnLst>
                </cTn></par>{}
              </childTnLst></cTn></seq>
            </tnLst></timing>"#,
            leaf(3, 10).replace("presetClass", r#"nodeType="clickEffect" presetClass"#),
            leaf(4, 20),
        );
        let timeline = TimingXml::parse(&xml).unwrap().timeline;
        assert_eq!(timeline.steps()[0].start, Mode::OnClick);
        assert_eq!(timeline.steps()[1].start, Mode::AfterPrevious);
        assert_eq!(timeline.steps()[1].delay_ms, 40);
        assert_eq!(
            TimingXml::parse(&timeline.to_xml()).unwrap().timeline,
            timeline
        );
    }

    fn spin() -> String {
        format!(
            r#"<timing xmlns="{PM_NS}"><tnLst>
              <par><cTn id="1" presetClass="emph" nodeType="clickEffect"><childTnLst>
                <animRot by="21600000"><cBhvr><cTn id="2" dur="1000"/>
                  <tgtEl><spTgt spid="3"/></tgtEl></cBhvr></animRot>
              </childTnLst></cTn></par>
            </tnLst></timing>"#
        )
    }

    #[test]
    fn spin_cannot_discard_angles_or_reverse_traversals() {
        let xml = spin();
        let plain = TimingXml::parse(&xml).unwrap().timeline;
        assert_eq!(plain.steps()[0].effect, Effect::Spin);
        for angle in [r#"by="-5400000""#, r#"by="0""#, r#"from="0" to="5400000""#] {
            let custom = xml.replace(r#"by="21600000""#, angle);
            assert_eq!(TimingXml::parse(&custom).unwrap_err(), UnsupportedTiming);
        }
        for marker in ["presetClass=", "dur="] {
            let reverse = xml.replace(marker, &format!(r#"autoRev="1" {marker}"#));
            assert_eq!(TimingXml::parse(&reverse).unwrap_err(), UnsupportedTiming);
            let forward = reverse.replace(r#"autoRev="1""#, r#"autoRev="false""#);
            assert_eq!(TimingXml::parse(&forward).unwrap().timeline, plain);
        }
    }

    #[test]
    fn scale_presets_require_the_sampled_endpoints_on_both_axes() {
        for (effect, from, to) in [
            (Effect::Zoom, 0, 100_000),
            (Effect::GrowShrink, 100_000, 150_000),
            (Effect::Pulse, 100_000, 110_000),
        ] {
            let timeline = AnimationTimeline::new(vec![AnimationStep {
                effect,
                ..appear(3, Mode::OnClick)
            }])
            .unwrap();
            let xml = timeline.to_xml();
            assert_eq!(TimingXml::parse(&xml).unwrap().timeline, timeline);
            let start = format!(r#"<p:from x="{from}" y="{from}"/>"#);
            let end = format!(r#"<p:to x="{to}" y="{to}"/>"#);
            for bad in [
                xml.replace(r#"presetID=""#, r#"presetID="9"#),
                xml.replace(&start, ""),
                xml.replace(&start, r#"<p:from x="50000" y="100000"/>"#),
                xml.replace(&end, r#"<p:to x="50000" y="50000"/>"#),
                xml.replace(&end, &format!(r#"<p:to x="{to}" y="50000"/>"#)),
                xml.replace("</p:animScale>", r#"<p:by x="1" y="1"/></p:animScale>"#),
                xml.replace(&end, &start),
            ] {
                assert!(TimingXml::parse(&bad).is_err(), "{bad}");
            }
        }
    }

    #[test]
    fn pulse_round_trip_keeps_the_full_cycle() {
        let mut timeline = TimingXml::parse(&spin()).unwrap().timeline;
        let mut pulse = timeline.steps()[0].clone();
        pulse.effect = Effect::Pulse;
        pulse.start = Mode::OnShapeClick(ObjectId(4));
        pulse.duration_ms = 501;
        let mut follower = timeline.steps()[0].clone();
        follower.start = Mode::AfterPrevious;
        follower.delay_ms = 7;
        timeline.replace(0, pulse).unwrap();
        timeline.insert(1, follower).unwrap();
        let forward = timeline
            .to_xml()
            .replace(r#"autoRev="1""#, r#"autoRev="0""#);
        assert_eq!(TimingXml::parse(&forward).unwrap_err(), UnsupportedTiming);
        assert_eq!(
            TimingXml::parse(&timeline.to_xml()).unwrap().timeline,
            timeline
        );
    }

    #[test]
    fn repeat_duration_holds_followers_until_the_last_whole_cycle() {
        for marker in ["presetClass=", "dur="] {
            let head = leaf(3, 10).replace(marker, &format!(r#"repeatDur="1000" {marker}"#));
            let follower =
                leaf(5, 20).replace("presetClass", r#"nodeType="afterEffect" presetClass"#);
            let xml = triggered(&format!("{head}{follower}"));
            let timeline = TimingXml::parse(&xml).unwrap().timeline;
            assert_eq!(timeline.steps()[0].repeat_count, 100);
            let plan = TimelinePlan::from_xml(&xml).unwrap();
            assert_eq!(plan.total_duration_ms(), 1020);
            let mut player = AnimationPlayer::new(vec![(SlideId(256), timeline)]);
            assert!(player.fire_trigger(ObjectId(4)));
            player.tick(999);
            assert_eq!(player.starts().len(), 1);
            player.tick(1);
            assert_eq!(player.starts()[1].started_ms, 1000);
        }
    }

    fn main_sequence(effects: &str) -> String {
        format!(
            r#"<timing xmlns="{PM_NS}"><tnLst>
              <seq><cTn id="1" nodeType="mainSeq"><childTnLst>{effects}</childTnLst></cTn></seq>
            </tnLst></timing>"#
        )
    }

    #[test]
    fn main_sequence_plan_uses_the_decoded_repeat_span() {
        for marker in ["presetClass=", "dur="] {
            let head = leaf(3, 10).replace(marker, &format!(r#"repeatDur="1000" {marker}"#));
            let xml = main_sequence(&format!("{head}{}", leaf(5, 20)));
            let plan = TimelinePlan::from_xml(&xml).unwrap();
            assert_eq!(plan.steps()[0].effects[1].start_ms, 1000);
            assert_eq!(plan.total_duration_ms(), 1020);
            let timeline = TimingXml::parse(&xml).unwrap().timeline;
            assert_eq!(TimelinePlan::from_timeline(&timeline), Ok(plan));
            let mut player = AnimationPlayer::new(vec![(SlideId(256), timeline)]);
            player.tick(1000);
            assert_eq!(player.starts()[1].started_ms, 1000);
        }
    }

    #[test]
    fn main_sequence_repeat_duration_counts_full_pulse_cycles() {
        let pulse = AnimationStep {
            effect: Effect::Pulse,
            ..appear(3, Mode::OnClick)
        };
        let xml = AnimationTimeline::new(vec![pulse])
            .unwrap()
            .to_xml()
            .replace(r#"dur="10" repeatCount="1000""#, "")
            .replace(r#"dur="5""#, r#"dur="5" repeatDur="20""#);
        let plan = TimelinePlan::from_xml(&xml).unwrap();
        assert_eq!(plan.total_duration_ms(), 20);
        let partial = xml.replace(r#"repeatDur="20""#, r#"repeatDur="15""#);
        assert_eq!(
            TimelinePlan::from_xml(&partial),
            Err(AnimationError::InvalidRepeat)
        );
    }

    #[test]
    fn unrepresentable_repeat_rules_are_never_ignored() {
        let effect = leaf(3, 10);
        for xml in [main_sequence(&effect), triggered(&effect)] {
            check_invalid_repeats(&xml);
        }
    }

    fn check_invalid_repeats(xml: &str) {
        for raw in ["indefinite", "0", "15", "1010", "+10", "4294967296"] {
            let bad = xml.replace("dur=", &format!(r#"repeatDur="{raw}" dur="#));
            assert_eq!(
                TimingXml::parse(&bad).unwrap_err(),
                AnimationError::InvalidRepeat
            );
            assert_eq!(
                TimelinePlan::from_xml(&bad),
                Err(AnimationError::InvalidRepeat)
            );
        }
        for bad in [
            xml.replace("nodeType=", r#"repeatDur="1000" nodeType="#),
            xml.replace("dur=", r#"repeatCount="2000" repeatDur="10" dur="#),
            xml.replace("presetClass=", r#"repeatCount="1000" presetClass="#)
                .replace("dur=", r#"repeatDur="indefinite" dur="#),
            xml.replace("dur=", r#"repeatDur="1000" dur="#)
                .replace("presetClass=", r#"dur="20" presetClass="#),
            xml.replace(
                "<set>",
                r#"<set><cBhvr><cTn id="7" dur="1" repeatDur="10"/>
                  <tgtEl><spTgt spid="3"/></tgtEl></cBhvr></set><set>"#,
            ),
        ] {
            assert_eq!(TimingXml::parse(&bad).unwrap_err(), UnsupportedTiming);
            assert_eq!(TimelinePlan::from_xml(&bad), Err(UnsupportedTiming));
        }
    }

    #[test]
    fn paragraph_build_cannot_hide_the_whole_shape() {
        let xml = format!(
            r#"<timing xmlns="{PM_NS}"><tnLst>{}</tnLst></timing>"#,
            leaf(3, 100)
        );
        let paragraph = xml.replace(
            r#"<spTgt spid="3"/>"#,
            r#"<spTgt spid="3"><txEl><pRg st="1" end="1"/></txEl></spTgt>"#,
        );
        assert_eq!(TimingXml::parse(&paragraph).unwrap_err(), UnsupportedTiming);
        assert_eq!(TimelinePlan::from_xml(&paragraph), Err(UnsupportedTiming));
    }
}
