//! Resource preflight for a standalone PresentationML timing tree. The caller
//! supplies the slide's actual shape inventory. This does not decode effects.
//!
//! Charge siblings serially (even in parallel groups) and charge a container
//! for at least its children's work. This deliberately bounds finite playback
//! more conservatively than a wall-clock estimate. Human waits are excluded.
#![forbid(unsafe_code)]

use std::collections::BTreeSet;

use roxmltree::Node;

use crate::animation::{
    MAX_DELAY_MS, MAX_DURATION_MS, MAX_REPEAT_COUNT, MAX_TIMING_BYTES, MAX_TIMING_DEPTH,
    MAX_TIMING_NODES,
};
use crate::animation_timeline::MAX_TOTAL_DURATION_MS;
use crate::ooxml::{child, is_el, parse_xml, A_NS, PM_NS};
use crate::slide_diff::MAX_ELEMENTS_PER_SLIDE;
use crate::{ObjectId, ReadOnlyCode, SlideTransition, SoundAction};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PlaybackMode {
    /// Record indefinite gates and loops while still checking all finite work.
    Interactive,
    /// Refuse every indefinite time, including root and main sequence gates.
    AutomatedExport,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TimingError {
    XmlLimit,
    InvalidTree,
    UnsupportedTiming,
    InvalidDuration,
    InvalidRepeat,
    Indefinite,
    DurationLimit,
    InvalidShapeInventory,
    MissingShape,
    InvalidTransition,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct TimingReport {
    /// Upper bound for the finite portion only. Never expand repetitions.
    pub finite_duration_ms: u64,
    pub has_indefinite: bool,
}

type Result<T> = std::result::Result<T, TimingError>;

/// Validate a namespace-complete p:timing fragment.
pub fn validate_timing(
    xml: &str,
    shape_ids: &[ObjectId],
    mode: PlaybackMode,
) -> Result<TimingReport> {
    validate_slide_timing(&SlideTransition::none(), Some(xml), shape_ids, mode)
}

/// Include transition playback and any automatic advance delay in the same
/// slide budget. Opaque transitions cannot establish a finite playback bound.
pub fn validate_slide_timing(
    transition: &SlideTransition,
    timing_xml: Option<&str>,
    shape_ids: &[ObjectId],
    mode: PlaybackMode,
) -> Result<TimingReport> {
    if shape_ids.len() > MAX_ELEMENTS_PER_SLIDE {
        return Err(TimingError::InvalidShapeInventory);
    }
    let shapes: BTreeSet<_> = shape_ids.iter().copied().collect();
    if shapes.len() != shape_ids.len() || shapes.contains(&ObjectId(0)) {
        return Err(TimingError::InvalidShapeInventory);
    }
    if transition.is_unknown() || transition.validate().is_err() {
        return Err(TimingError::InvalidTransition);
    }
    let mut guard = Guard {
        mode,
        shapes,
        time_ids: BTreeSet::new(),
        has_indefinite: false,
    };
    if matches!(
        transition.sound,
        SoundAction::StartSound {
            loop_sound: true,
            ..
        }
    ) {
        guard.indefinite()?;
    }
    let mut total = add(
        transition.effective_duration_ms().into(),
        transition.advance_after_ms.unwrap_or_default().into(),
    )?;
    if let Some(xml) = timing_xml {
        check_tokens(xml)?;
        let doc = parse_xml("p:timing", xml).map_err(|reason| match reason.code {
            ReadOnlyCode::LimitExceeded => TimingError::XmlLimit,
            _ => TimingError::InvalidTree,
        })?;
        let root = doc.root_element();
        if !is_el(root, PM_NS, "timing") {
            return Err(TimingError::InvalidTree);
        }
        // Bound recursion before visiting even opaque or non-element content.
        for (i, node) in root.descendants().enumerate() {
            if i >= MAX_TIMING_NODES
                || node.ancestors().take_while(|n| *n != root).count() >= MAX_TIMING_DEPTH
            {
                return Err(TimingError::XmlLimit);
            }
        }
        total = add(total, guard.visit(root)?.ms)?;
    }
    Ok(TimingReport {
        finite_duration_ms: total,
        has_indefinite: guard.has_indefinite,
    })
}

// roxmltree reserves storage from literal '<' and '=' counts before its node
// limit applies. Also bound attribute uniqueness checks and namespace copying.
fn check_tokens(xml: &str) -> Result<()> {
    if xml.len() > MAX_TIMING_BYTES
        || xml.matches('<').nth(2 * MAX_TIMING_NODES + 1).is_some()
        || xml.matches('=').nth(4 * MAX_TIMING_NODES).is_some()
        || xml.matches("xmlns").nth(1024).is_some()
        || xml.split('<').any(|tag| tag.matches('=').nth(64).is_some())
    {
        return Err(TimingError::XmlLimit);
    }
    Ok(())
}

fn add(a: u64, b: u64) -> Result<u64> {
    a.checked_add(b)
        .filter(|ms| *ms <= MAX_TOTAL_DURATION_MS)
        .ok_or(TimingError::DurationLimit)
}

fn number(value: &str) -> Option<u32> {
    if !value.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    value.parse().ok()
}

fn required<'a, 'b>(node: Node<'a, 'b>, name: &str) -> Result<Node<'a, 'b>> {
    let mut matches = node.children().filter(|n| is_el(*n, PM_NS, name));
    let first = matches.next().ok_or(TimingError::InvalidTree)?;
    if matches.next().is_some() {
        return Err(TimingError::InvalidTree);
    }
    Ok(first)
}

#[derive(Default)]
struct Work {
    ms: u64,
    // Largest multiplier along any one branch, including nested groups.
    repeats: u32,
}

struct Guard {
    mode: PlaybackMode,
    shapes: BTreeSet<ObjectId>,
    time_ids: BTreeSet<u32>,
    has_indefinite: bool,
}

impl Guard {
    fn indefinite(&mut self) -> Result<()> {
        if self.mode == PlaybackMode::AutomatedExport {
            return Err(TimingError::Indefinite);
        }
        self.has_indefinite = true;
        Ok(())
    }

    fn time(&mut self, raw: &str, min: u32, max: u32) -> Result<u32> {
        if raw == "indefinite" {
            self.indefinite()?;
            return Ok(0);
        }
        number(raw)
            .filter(|v| (min..=max).contains(v))
            .ok_or(TimingError::InvalidDuration)
    }

    fn repeat_count(&mut self, node: Node<'_, '_>, duration: u32) -> Result<u32> {
        // OOXML expresses repeatCount in thousandths of an iteration. Like
        // the animation codec, admit only whole, positive cycles.
        let mut count = match node.attribute("repeatCount") {
            None => 1,
            Some("indefinite") => {
                self.indefinite()?;
                1
            }
            Some(raw) => number(raw)
                .filter(|n| *n > 0 && n.is_multiple_of(1000))
                .map(|n| n / 1000)
                .ok_or(TimingError::InvalidRepeat)?,
        };
        if let Some(raw) = node.attribute("repeatDur") {
            let span = self.time(raw, 1, MAX_DELAY_MS)?;
            if span > 0 {
                // A duration-only repeat needs a known, nonzero cycle length.
                if duration == 0 {
                    return Err(TimingError::InvalidRepeat);
                }
                count = count.max(span.div_ceil(duration));
            }
        }
        if count > MAX_REPEAT_COUNT {
            return Err(TimingError::InvalidRepeat);
        }
        Ok(count)
    }

    fn finish_time(&mut self, node: Node<'_, '_>, mut work: Work) -> Result<Work> {
        let id = node
            .attribute("id")
            .and_then(number)
            .ok_or(TimingError::InvalidTree)?;
        if id == 0 || !self.time_ids.insert(id) {
            return Err(TimingError::InvalidTree);
        }
        let duration = match node.attribute("dur") {
            Some(raw) => self.time(raw, 1, MAX_DURATION_MS)?,
            None if child(node, PM_NS, "childTnLst")
                .is_some_and(|list| list.children().any(|n| n.is_element())) =>
            {
                0
            }
            None => return Err(TimingError::InvalidDuration),
        };
        let count = self.repeat_count(node, duration)?;
        let directions = match node.attribute("autoRev") {
            None | Some("0" | "false") => 1,
            Some("1" | "true") => 2,
            _ => return Err(TimingError::InvalidTree),
        };
        // The codec resolves preset duration and repeatCount independently.
        // A long preset can inherit the repeats of a much shorter behavior.
        let inherited = if node.has_attribute("presetClass") && !node.has_attribute("repeatCount") {
            work.repeats.max(1)
        } else {
            1
        };
        let declared_ms = u64::from(duration)
            .checked_mul(inherited.into())
            .ok_or(TimingError::DurationLimit)?;
        work.repeats = work
            .repeats
            .max(1)
            .checked_mul(count)
            .filter(|n| *n <= MAX_REPEAT_COUNT)
            .ok_or(TimingError::InvalidRepeat)?;
        work.ms = work
            .ms
            .max(declared_ms)
            .checked_mul(count.into())
            .and_then(|ms| ms.checked_mul(directions))
            .filter(|ms| *ms <= MAX_TOTAL_DURATION_MS)
            .ok_or(TimingError::DurationLimit)?;
        Ok(work)
    }

    fn visit(&mut self, node: Node<'_, '_>) -> Result<Work> {
        let name = node.tag_name().name();
        check_structure(node)?;
        match name {
            "spTgt" | "bldP" | "bldDgm" | "bldOleChart" | "bldGraphic" => {
                let id = node
                    .attribute("spid")
                    .and_then(number)
                    .ok_or(TimingError::MissingShape)?;
                if !self.shapes.contains(&ObjectId(id)) {
                    return Err(TimingError::MissingShape);
                }
            }
            "tn" => {
                // Match TimelinePlan's previous-sibling rule. This also
                // prevents a group from depending on its own descendants.
                let id = node
                    .attribute("val")
                    .and_then(number)
                    .ok_or(TimingError::InvalidTree)?;
                let previous = node
                    .ancestors()
                    .find(|n| is_el(*n, PM_NS, "cTn"))
                    .and_then(|n| n.parent_element())
                    .and_then(|n| n.prev_sibling_element())
                    .and_then(|n| child(n, PM_NS, "cTn"))
                    .and_then(|n| n.attribute("id"))
                    .and_then(number);
                if previous != Some(id) {
                    return Err(TimingError::InvalidTree);
                }
            }
            _ => {}
        }
        let mut work = Work::default();
        let mut delay = 0;
        if let Some(raw) = node.attribute("delay") {
            delay = self.time(raw, 0, MAX_DELAY_MS)?.into();
        }
        for item in node.children().filter(Node::is_element) {
            let nested = self.visit(item)?;
            if is_el(item, PM_NS, "stCondLst") {
                delay = add(delay, nested.ms)?;
            } else {
                work.ms = add(work.ms, nested.ms)?;
            }
            work.repeats = work.repeats.max(nested.repeats);
        }
        if name == "cTn" {
            work = self.finish_time(node, work)?;
        }
        work.ms = add(delay, work.ms)?;
        Ok(work)
    }
}

// Admit the slide animation codec's containers and behaviors. Reject opaque
// extensions, iteration, speed changes and media whose cost is not modeled.
fn check_structure(node: Node<'_, '_>) -> Result<()> {
    let name = node.tag_name().name();
    if node.tag_name().namespace() != Some(PM_NS) && !is_el(node, A_NS, "srgbClr") {
        return Err(TimingError::UnsupportedTiming);
    }
    for attr in node.attributes() {
        let supported = match attr.name() {
            "dur" | "repeatCount" | "repeatDur" | "autoRev" => name == "cTn",
            "delay" => name == "cond",
            "advAuto" => false,
            "spd" => name == "cTn" && attr.value() == "100000",
            "restart" => name == "cTn" && attr.value() == "never",
            _ => true,
        };
        if !supported || attr.namespace().is_some() {
            return Err(TimingError::UnsupportedTiming);
        }
    }

    let children = || node.children().filter(Node::is_element);
    let allowed: &[&str] = match name {
        "timing" => {
            required(node, "tnLst")?;
            &["tnLst", "bldLst"]
        }
        "tnLst" | "childTnLst" => {
            if name == "tnLst" && children().next().is_none() {
                return Err(TimingError::InvalidTree);
            }
            &[
                "par",
                "seq",
                "anim",
                "animEffect",
                "animRot",
                "animScale",
                "animClr",
                "animMotion",
                "set",
            ]
        }
        "par" | "seq" => {
            required(node, "cTn")?;
            &["cTn", "prevCondLst", "nextCondLst"]
        }
        "cTn" => {
            for kind in ["stCondLst", "endCondLst", "childTnLst"] {
                if children()
                    .filter(|n| is_el(*n, PM_NS, kind))
                    .nth(1)
                    .is_some()
                {
                    return Err(TimingError::InvalidTree);
                }
            }
            if node.attribute("nodeType") == Some("interactiveSeq") {
                let trigger = child(node, PM_NS, "stCondLst")
                    .and_then(|n| child(n, PM_NS, "cond"))
                    .filter(|n| n.attribute("evt") == Some("onClick"))
                    .and_then(|n| child(n, PM_NS, "tgtEl"))
                    .and_then(|n| child(n, PM_NS, "spTgt"));
                if trigger.is_none() {
                    return Err(TimingError::MissingShape);
                }
            }
            if node.has_attribute("presetClass") {
                let list = required(node, "childTnLst")?;
                if !list.children().any(|n| child(n, PM_NS, "cBhvr").is_some()) {
                    return Err(TimingError::MissingShape);
                }
            }
            &["stCondLst", "endCondLst", "childTnLst"]
        }
        "anim" | "animEffect" | "animRot" | "animScale" | "animClr" | "animMotion" | "set" => {
            required(node, "cBhvr").map_err(|_| TimingError::MissingShape)?;
            &["cBhvr", "from", "by", "to"]
        }
        "cBhvr" => {
            required(node, "cTn")?;
            let target = required(node, "tgtEl").map_err(|_| TimingError::MissingShape)?;
            required(target, "spTgt").map_err(|_| TimingError::MissingShape)?;
            &["cTn", "tgtEl", "attrNameLst"]
        }
        "stCondLst" | "endCondLst" | "prevCondLst" | "nextCondLst" => {
            required(node, "cond")?;
            &["cond"]
        }
        "cond" => {
            if children().nth(1).is_some() {
                return Err(TimingError::InvalidTree);
            }
            &["tn", "tgtEl"]
        }
        "tgtEl" => {
            if children().count() != 1 {
                return Err(TimingError::MissingShape);
            }
            &["spTgt", "sldTgt"]
        }
        "bldLst" => &["bldP", "bldDgm", "bldOleChart", "bldGraphic"],
        "attrNameLst" => &["attrName"],
        "from" | "by" | "to" => &["strVal", "srgbClr"],
        "spTgt" | "sldTgt" | "tn" | "attrName" | "strVal" | "srgbClr" | "bldP" | "bldDgm"
        | "bldOleChart" | "bldGraphic" => &[],
        _ => return Err(TimingError::UnsupportedTiming),
    };
    if children().any(|n| !allowed.contains(&n.tag_name().name()))
        || (name != "attrName" && crate::ooxml::has_non_whitespace_text(node))
    {
        return Err(TimingError::UnsupportedTiming);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{AnimationEffect, AnimationStartMode, AnimationStep, AnimationTimeline};
    use PlaybackMode::{AutomatedExport, Interactive};

    fn timing(body: &str) -> String {
        format!(r#"<p:timing xmlns:p="{PM_NS}"><p:tnLst>{body}</p:tnLst></p:timing>"#)
    }

    fn group(attributes: &str, contents: &str) -> String {
        format!(r#"<p:seq><p:cTn id="1" {attributes}>{contents}</p:cTn></p:seq>"#)
    }

    fn effect(attributes: &str) -> String {
        format!(
            r#"<p:animEffect><p:cBhvr><p:cTn id="2" {attributes}/>
            <p:tgtEl><p:spTgt spid="7"/></p:tgtEl></p:cBhvr></p:animEffect>"#
        )
    }

    fn export(body: &str) -> Result<TimingReport> {
        validate_timing(&timing(body), &[ObjectId(7)], AutomatedExport)
    }

    #[test]
    fn charges_nested_repeats_reverse_and_delays_without_double_counting_presets() {
        let leaf = effect(r#"dur="25" autoRev="1" repeatCount="2000""#);
        let body = group(
            r#"dur="100" repeatCount="3000" presetClass="emph""#,
            &format!(
                r#"<p:stCondLst><p:cond delay="5"/></p:stCondLst>
                <p:childTnLst>{leaf}</p:childTnLst>"#
            ),
        );
        assert_eq!(
            export(&body),
            Ok(TimingReport {
                finite_duration_ms: 305,
                has_indefinite: false
            })
        );
        let hidden = body.replace("3000", "51000");
        assert_eq!(export(&hidden), Err(TimingError::InvalidRepeat));
    }

    #[test]
    fn preset_duration_and_inherited_behavior_repeats_are_charged_together() {
        let leaf = effect(r#"dur="1" repeatCount="7000""#);
        let body = group(
            r#"dur="600000" presetClass="entr""#,
            &format!("<p:childTnLst>{leaf}</p:childTnLst>"),
        );
        assert_eq!(export(&body), Err(TimingError::DurationLimit));
        assert_eq!(
            export(&body.replace("7000", "6000"))
                .unwrap()
                .finite_duration_ms,
            MAX_TOTAL_DURATION_MS
        );
    }

    #[test]
    fn total_includes_all_siblings_and_repeated_descendants() {
        let exact = group(r#"dur="600000" repeatCount="6000""#, "");
        assert_eq!(
            export(&exact).unwrap().finite_duration_ms,
            MAX_TOTAL_DURATION_MS
        );
        let over = format!("{exact}{}", effect(r#"dur="1""#));
        assert_eq!(export(&over), Err(TimingError::DurationLimit));
        let nested = group(
            r#"repeatCount="7000""#,
            &format!("<p:childTnLst>{}</p:childTnLst>", effect(r#"dur="600000""#)),
        );
        assert_eq!(export(&nested), Err(TimingError::DurationLimit));
    }

    #[test]
    fn validates_whole_cycles_and_duration_based_repeats() {
        let leaf = effect(r#"dur="10" repeatDur="1000""#);
        assert_eq!(export(&leaf).unwrap().finite_duration_ms, 1000);
        assert_eq!(
            export(&leaf.replace("1000", "1001")),
            Err(TimingError::InvalidRepeat)
        );
        for raw in ["0", "1", "1500", "-1000", "NaN", "101000", "4294967296000"] {
            let leaf = effect(&format!(r#"dur="1" repeatCount="{raw}""#));
            assert_eq!(export(&leaf), Err(TimingError::InvalidRepeat));
        }
    }

    #[test]
    fn rejects_malformed_or_out_of_range_times() {
        for raw in [
            "",
            "-1",
            "+1",
            "1.0",
            "NaN",
            "inf",
            "1e3",
            " 4",
            "4294967296",
        ] {
            for attr in [
                format!(r#"dur="{raw}""#),
                format!(r#"dur="1" repeatDur="{raw}""#),
            ] {
                assert_eq!(export(&effect(&attr)), Err(TimingError::InvalidDuration));
            }
            let condition = format!(r#"<p:stCondLst><p:cond delay="{raw}"/></p:stCondLst>"#);
            assert_eq!(
                export(&group(r#"dur="1""#, &condition)),
                Err(TimingError::InvalidDuration)
            );
        }
        for attrs in ["", r#"dur="0""#, r#"dur="600001""#] {
            assert_eq!(export(&effect(attrs)), Err(TimingError::InvalidDuration));
        }
    }

    #[test]
    fn indefinite_is_explicit_and_never_masks_invalid_finite_work() {
        for attrs in [
            r#"dur="indefinite""#,
            r#"dur="1" repeatCount="indefinite""#,
            r#"dur="1" repeatDur="indefinite""#,
        ] {
            let body = effect(attrs);
            assert_eq!(export(&body), Err(TimingError::Indefinite));
            assert!(
                validate_timing(&timing(&body), &[ObjectId(7)], Interactive)
                    .unwrap()
                    .has_indefinite
            );
        }
        let gate = r#"<p:stCondLst><p:cond delay="indefinite"/></p:stCondLst>"#;
        assert_eq!(
            export(&group(r#"dur="5""#, gate)),
            Err(TimingError::Indefinite)
        );
        let xml = timing(&group(r#"dur="NaN""#, gate));
        assert_eq!(
            validate_timing(&xml, &[], Interactive),
            Err(TimingError::InvalidDuration)
        );
    }

    #[test]
    fn checks_real_writer_output_including_click_triggers_and_relative_starts() {
        let step = AnimationStep {
            target: ObjectId(7),
            effect: AnimationEffect::Fade,
            start: AnimationStartMode::OnShapeClick(ObjectId(8)),
            delay_ms: 5,
            duration_ms: 100,
            repeat_count: 2,
        };
        let follower = AnimationStep {
            start: AnimationStartMode::AfterPrevious,
            ..step.clone()
        };
        let xml = AnimationTimeline::new(vec![step, follower])
            .unwrap()
            .to_xml();
        let shapes = [ObjectId(7), ObjectId(8)];
        assert_eq!(
            validate_timing(&xml, &shapes, Interactive),
            Ok(TimingReport {
                finite_duration_ms: 410,
                has_indefinite: true
            })
        );
        assert_eq!(
            validate_timing(&xml, &shapes, AutomatedExport),
            Err(TimingError::Indefinite)
        );
        for missing in shapes {
            assert_eq!(
                validate_timing(&xml, &[missing], Interactive),
                Err(TimingError::MissingShape)
            );
        }
    }

    #[test]
    fn rejects_absent_malformed_or_ambiguous_targets() {
        let good = effect(r#"dur="1""#);
        for target in ["", "<p:spTgt/>", r#"<p:spTgt spid="0"/>"#, "<p:sldTgt/>"] {
            assert_eq!(
                export(&good.replace(r#"<p:spTgt spid="7"/>"#, target)),
                Err(TimingError::MissingShape)
            );
        }
        assert_eq!(export("<p:anim/>"), Err(TimingError::MissingShape));
        assert_eq!(
            export(&group(r#"dur="1" nodeType="interactiveSeq""#, "")),
            Err(TimingError::MissingShape)
        );
        for ids in [
            vec![ObjectId(0)],
            vec![ObjectId(7); 2],
            vec![ObjectId(7); MAX_ELEMENTS_PER_SLIDE + 1],
        ] {
            assert_eq!(
                validate_timing(&timing(&good), &ids, AutomatedExport),
                Err(TimingError::InvalidShapeInventory)
            );
        }
    }

    #[test]
    fn fails_closed_on_unknown_markup_duplicate_ids_and_dependency_cycles() {
        let leaf = effect(r#"dur="1""#);
        assert_eq!(export(&leaf.repeat(2)), Err(TimingError::InvalidTree));
        let cond = r#"<p:stCondLst><p:cond evt="onEnd"><p:tn val="1"/></p:cond></p:stCondLst>"#;
        assert_eq!(
            export(&group(r#"dur="1""#, cond)),
            Err(TimingError::InvalidTree)
        );
        assert_eq!(
            export(&effect(r#"dur="100" spd="1""#)),
            Err(TimingError::UnsupportedTiming)
        );
        assert!(export("<p:audio/>").is_err());
        for xml in [
            timing(&leaf).replace(PM_NS, "urn:other"),
            timing(&leaf).replace("<p:cTn", "<x:cTn xmlns:x='urn:other'"),
            format!("<!DOCTYPE timing>{}", timing(&leaf)),
            "<p:timing>".to_owned(),
        ] {
            assert!(validate_timing(&xml, &[ObjectId(7)], AutomatedExport).is_err());
        }
    }

    #[test]
    fn admits_exact_xml_limits_and_checks_build_shape_references() {
        let mut body = group(
            r#"dur="1""#,
            "<p:stCondLst><p:cond><p:tgtEl><p:sldTgt/></p:tgtEl></p:cond></p:stCondLst>",
        );
        for id in 2..=9 {
            body = format!(
                r#"<p:par><p:cTn id="{id}"><p:childTnLst>{body}</p:childTnLst></p:cTn></p:par>"#
            );
        }
        assert_eq!(export(&body).unwrap().finite_duration_ms, 1);
        let deeper = body.replace("<p:sldTgt/>", "<p:sldTgt> </p:sldTgt>");
        assert_eq!(export(&deeper), Err(TimingError::XmlLimit));

        let builds = r#"<p:bldP spid="7"/>"#.repeat(MAX_TIMING_NODES - 5);
        let xml = timing(&group(r#"dur="1""#, "")).replace(
            "</p:timing>",
            &format!("<p:bldLst>{builds}</p:bldLst></p:timing>"),
        );
        assert!(validate_timing(&xml, &[ObjectId(7)], AutomatedExport).is_ok());
        assert_eq!(
            validate_timing(&xml, &[], AutomatedExport),
            Err(TimingError::MissingShape)
        );
    }

    #[test]
    fn bounds_the_entire_xml_before_visiting_effects() {
        for depth in [MAX_TIMING_DEPTH, crate::ooxml::MAX_XML_DEPTH] {
            let deep = format!("{}{}", "<p:par>".repeat(depth), "</p:par>".repeat(depth));
            assert_eq!(export(&deep), Err(TimingError::XmlLimit));
        }
        assert_eq!(export("<p:par>"), Err(TimingError::InvalidTree));
        assert_eq!(
            export(&"<p:par/>".repeat(MAX_TIMING_NODES)),
            Err(TimingError::XmlLimit)
        );
        assert_eq!(
            export(&" ".repeat(MAX_TIMING_BYTES)),
            Err(TimingError::XmlLimit)
        );
        assert_eq!(export(&"=".repeat(65)), Err(TimingError::XmlLimit));
    }

    #[test]
    fn transition_and_advance_share_the_export_budget() {
        let transition = SlideTransition::none()
            .with_duration_ms(10)
            .with_advance_after_ms(20);
        let xml = timing(&group(r#"dur="600000" repeatCount="6000""#, ""));
        assert_eq!(
            validate_slide_timing(&transition, Some(&xml), &[], AutomatedExport),
            Err(TimingError::DurationLimit)
        );
        assert_eq!(
            validate_slide_timing(&transition, None, &[], AutomatedExport)
                .unwrap()
                .finite_duration_ms,
            30
        );
        let mut looping = transition;
        looping.sound = SoundAction::StartSound {
            rel_id: "rId1".into(),
            name: None,
            loop_sound: true,
        };
        assert_eq!(
            validate_slide_timing(&looping, None, &[], AutomatedExport),
            Err(TimingError::Indefinite)
        );
        looping.duration_ms = Some(0);
        assert_eq!(
            validate_slide_timing(&looping, None, &[], Interactive),
            Err(TimingError::InvalidTransition)
        );
    }
}
