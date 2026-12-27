use std::collections::BTreeSet;

use super::super::{
    AnimationEffect as Effect, AnimationError, AnimationStartMode as Mode, AnimationStep,
    AnimationTimeline, MotionPath, MAX_ANIMATION_STEPS,
};
use super::write::effect_id;
use crate::ooxml::{child, is_el, A_NS, PM_NS};
use crate::ObjectId;
use roxmltree::Node;
use AnimationError::{InvalidTiming, UnsupportedTiming};

fn number(node: Node<'_, '_>, name: &str) -> Result<u32, AnimationError> {
    node.attribute(name)
        .and_then(|v| v.parse().ok())
        .ok_or(InvalidTiming)
}

fn target(node: Node<'_, '_>) -> Result<ObjectId, AnimationError> {
    let shape = child(node, PM_NS, "tgtEl")
        .and_then(|n| child(n, PM_NS, "spTgt"))
        .ok_or(InvalidTiming)?;
    number(shape, "spid").map(ObjectId)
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
        (Some("entr"), "animScale") => Effect::Zoom,
        (Some("emph"), "animScale") if preset == Some(26) => Effect::Pulse,
        (Some("emph"), "animScale") => Effect::GrowShrink,
        (Some("emph"), "animRot") => Effect::Spin,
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

fn condition<'a, 'b>(ct: Node<'a, 'b>) -> Option<Node<'a, 'b>> {
    child(ct, PM_NS, "stCondLst").and_then(|list| child(list, PM_NS, "cond"))
}

fn trigger(ct: Node<'_, '_>) -> Result<Option<ObjectId>, AnimationError> {
    if let Some(cond) = condition(ct).filter(|n| {
        n.attribute("evt") == Some("onClick")
            && child(*n, PM_NS, "tgtEl").is_some_and(|t| child(t, PM_NS, "sldTgt").is_none())
    }) {
        return target(cond).map(Some);
    }
    Ok(None)
}

fn delay(ct: Node<'_, '_>) -> Result<u32, AnimationError> {
    match condition(ct).and_then(|c| c.attribute("delay")) {
        None | Some("indefinite") => Ok(0),
        Some(v) => v.parse().map_err(|_| AnimationError::InvalidDelay),
    }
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

fn step(
    decoder: &mut Decoder,
    ct: Node<'_, '_>,
    list: Node<'_, '_>,
    interactive: Option<ObjectId>,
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
    let duration_ms = if ct.attribute("dur").is_some() {
        number(ct, "dur")?
    } else {
        number(timing, "dur")?
    };
    let repeats = ct
        .attribute("repeatCount")
        .or_else(|| timing.attribute("repeatCount"))
        .unwrap_or("1000")
        .parse::<u32>()
        .map_err(|_| AnimationError::InvalidRepeat)?;
    if !repeats.is_multiple_of(1000) {
        return Err(AnimationError::InvalidRepeat);
    }
    let delay_ms = delay(ct)?;
    let start = match trigger(ct)?.or(interactive) {
        Some(id) => Mode::OnShapeClick(id),
        None => match ct.attribute("nodeType") {
            Some("clickEffect") | None => Mode::OnClick,
            Some("withEffect" | "withGroup") => Mode::WithPrevious,
            Some("afterEffect" | "afterGroup") => Mode::AfterPrevious,
            _ => return Err(UnsupportedTiming),
        },
    };
    Ok(AnimationStep {
        target: target_id,
        effect: parse_effect(ct, behavior)?,
        start,
        delay_ms,
        duration_ms,
        repeat_count: repeats / 1000,
    })
}

/// Descend through actual time containers only. Scope a shape condition to
/// its own subtree, so an empty sequence cannot steal a sibling's first step.
/// Depth is checked by time_list before traversal.
#[derive(Default)]
struct Decoder {
    steps: Vec<(u32, AnimationStep)>,
    ids: BTreeSet<u32>,
}

impl Decoder {
    fn register(&mut self, ct: Node<'_, '_>) -> Result<u32, AnimationError> {
        let id = number(ct, "id")?;
        if !self.ids.insert(id) {
            return Err(InvalidTiming);
        }
        Ok(id)
    }

    fn visit(
        &mut self,
        list: Node<'_, '_>,
        mut inherited: Option<ObjectId>,
        in_interactive: bool,
    ) -> Result<(), AnimationError> {
        for node in timing_children(list) {
            if !is_el(node, PM_NS, "par") && !is_el(node, PM_NS, "seq") {
                return Err(UnsupportedTiming);
            }
            let ct = unique_child(node, "cTn")?.ok_or(InvalidTiming)?;
            let children = unique_child(ct, "childTnLst")?;
            let id = self.register(ct)?;
            let before = self.steps.len();
            // A consumed shape trigger does not switch its descendants
            // back to the main sequence. Only relative followers fit.
            let preset = ct.attribute("presetClass").is_some();
            if in_interactive
                && inherited.is_none()
                && (ct.attribute("nodeType") == Some("clickEffect")
                    || (preset && ct.attribute("nodeType").is_none()))
            {
                return Err(UnsupportedTiming);
            }
            if preset {
                if before >= MAX_ANIMATION_STEPS {
                    return Err(AnimationError::TooManySteps);
                }
                let list = children.ok_or(InvalidTiming)?;
                let effect = step(self, ct, list, inherited.take())?;
                self.steps.push((id, effect));
            } else {
                let own = trigger(ct)?;
                let interactive = ct.attribute("nodeType") == Some("interactiveSeq")
                    || node.attribute("nodeType") == Some("interactiveSeq");
                if interactive && own.is_none() {
                    return Err(InvalidTiming);
                }
                if in_interactive && own.is_some() {
                    return Err(UnsupportedTiming);
                }
                if let Some(children) = children {
                    self.visit(children, own.or(inherited), in_interactive || interactive)?;
                }
                if let Some((_, head)) = self.steps.get_mut(before) {
                    // Group delays apply once. Followers derive their clock
                    // from that head, never from a preceding sibling group.
                    head.delay_ms = head
                        .delay_ms
                        .checked_add(delay(ct)?)
                        .ok_or(AnimationError::InvalidDelay)?;
                    inherited = None;
                } else if own.is_some() {
                    return Err(InvalidTiming);
                }
            }
        }
        Ok(())
    }
}

pub(super) fn decode(list: Node<'_, '_>) -> Result<AnimationTimeline, AnimationError> {
    let mut decoder = Decoder::default();
    decoder.visit(list, None, false)?;
    let mut steps = decoder.steps;
    // Only the reserved dense authoring pattern implies interleaved order.
    // Arbitrary imported IDs are identities, never ordering instructions.
    if steps.iter().all(|(id, _)| {
        let id = *id as usize;
        id >= effect_id(0) && id < effect_id(steps.len()) && (id - effect_id(0)).is_multiple_of(4)
    }) {
        steps.sort_by_key(|entry| entry.0);
    }
    AnimationTimeline::new(steps.into_iter().map(|(_, s)| s).collect())
}
