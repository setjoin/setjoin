use std::collections::BTreeMap;

use roxmltree::Node;

use super::{MediaError, SourceDuration, Start, MAX_MEDIA_ITEMS, MAX_TRIM_MS};
use crate::ooxml::{has_non_whitespace_text, is_el, P14_NS, PM_NS};
use crate::ObjectId;

type Result<T> = std::result::Result<T, MediaError>;

pub(super) struct Timing {
    pub video: Option<bool>,
    pub is_narration: bool,
    pub start: Start,
    /// Elapsed time after the trigger, independent of the source trim.
    pub delay_ms: u32,
    pub looping: bool,
    pub slide_span: u32,
    pub volume: u32,
    pub muted: bool,
}

fn number(node: Node<'_, '_>, attr: &str, default: u32) -> Result<u32> {
    node.attribute(attr).map_or(Ok(default), |v| {
        v.parse().map_err(|_| MediaError::InvalidTiming)
    })
}

fn flag(node: Node<'_, '_>, attr: &str) -> Result<bool> {
    match node.attribute(attr) {
        Some("1" | "true" | "on") => Ok(true),
        Some("0" | "false" | "off") | None => Ok(false),
        _ => Err(MediaError::InvalidTiming),
    }
}

fn target(node: Node<'_, '_>) -> Result<Option<ObjectId>> {
    let container = unique_timing_child(node, "tgtEl")?.ok_or(MediaError::InvalidTiming)?;
    let choice = container
        .first_element_child()
        .ok_or(MediaError::InvalidTiming)?;
    if choice.next_sibling_element().is_some()
        || choice.first_element_child().is_some()
        || has_non_whitespace_text(container)
        || has_non_whitespace_text(choice)
    {
        return Err(MediaError::InvalidTiming);
    }
    if is_el(choice, PM_NS, "sldTgt") {
        return Ok(None);
    }
    if !is_el(choice, PM_NS, "spTgt") {
        return Err(MediaError::InvalidTiming);
    }
    let id = choice
        .attribute("spid")
        .and_then(|v| v.parse().ok())
        .filter(|id| *id != 0)
        .ok_or(MediaError::InvalidTiming)?;
    Ok(Some(ObjectId(id)))
}

pub(super) fn collect<'a, 'i>(root: Node<'a, 'i>) -> Result<BTreeMap<ObjectId, Node<'a, 'i>>> {
    let mut by_object = BTreeMap::new();
    if let Some(timing) = unique_timing_child(root, "timing")? {
        for node in timing
            .descendants()
            .filter(|n| is_el(*n, PM_NS, "cMediaNode"))
        {
            if by_object.len() >= MAX_MEDIA_ITEMS {
                return Err(MediaError::TooManyItems);
            }
            let object = target(node)?.ok_or(MediaError::InvalidTiming)?;
            if by_object.insert(object, node).is_some() {
                return Err(MediaError::InvalidTiming);
            }
        }
    }
    Ok(by_object)
}

fn unique_timing_child<'a, 'input>(
    parent: Node<'a, 'input>,
    local: &str,
) -> Result<Option<Node<'a, 'input>>> {
    let mut matches = parent.children().filter(|n| is_el(*n, PM_NS, local));
    let first = matches.next();
    if matches.next().is_some() {
        return Err(MediaError::InvalidTiming);
    }
    Ok(first)
}

fn start_condition(time: Node<'_, '_>, object: ObjectId) -> Result<(Start, u32)> {
    let Some(list) = unique_timing_child(time, "stCondLst")? else {
        return Ok((Start::OnClick(Some(object)), 0));
    };
    let mut conditions = list.children().filter(Node::is_element);
    let cond = conditions.next().ok_or(MediaError::InvalidTiming)?;
    if conditions.next().is_some()
        || !is_el(cond, PM_NS, "cond")
        || has_non_whitespace_text(list)
        || has_non_whitespace_text(cond)
        || cond
            .attributes()
            .any(|attr| attr.namespace().is_some() || !matches!(attr.name(), "evt" | "delay"))
    {
        return Err(MediaError::InvalidTiming);
    }
    match (
        cond.attribute("evt"),
        cond.attribute("delay").unwrap_or("0"),
    ) {
        (None, "indefinite") if cond.first_element_child().is_none() => {
            Ok((Start::OnClick(Some(object)), 0))
        }
        (None, delay) if cond.first_element_child().is_none() => {
            let delay_ms = delay.parse().map_err(|_| MediaError::InvalidTiming)?;
            // Keep the existing immediate-start gate strict.
            if delay.starts_with('+') || (delay_ms == 0 && delay != "0") {
                return Err(MediaError::InvalidTiming);
            }
            Ok((Start::OnEnter, delay_ms))
        }
        (Some("onClick"), "0") => {
            let trigger = match cond.first_element_child() {
                None => None,
                Some(first) if first.next_sibling_element().is_none() => target(cond)?,
                Some(_) => return Err(MediaError::InvalidTiming),
            };
            Ok((Start::OnClick(trigger), 0))
        }
        _ => Err(MediaError::InvalidTiming),
    }
}

pub(super) fn parse(node: Option<Node<'_, '_>>, object: ObjectId) -> Result<Timing> {
    let timing = decode(node, object)?;
    // MediaClip cannot represent delayed starts or distinguish narration
    // from ordinary audio.
    if timing.delay_ms != 0 || timing.is_narration {
        return Err(MediaError::InvalidTiming);
    }
    Ok(timing)
}

fn decode(node: Option<Node<'_, '_>>, object: ObjectId) -> Result<Timing> {
    let mut timing = Timing {
        video: None,
        is_narration: false,
        start: Start::OnClick(Some(object)),
        delay_ms: 0,
        looping: false,
        slide_span: 1,
        volume: 100_000,
        muted: false,
    };
    let Some(node) = node else { return Ok(timing) };
    let parent = node.parent_element().ok_or(MediaError::InvalidTiming)?;
    if is_el(parent, PM_NS, "audio") {
        timing.video = Some(false);
        timing.is_narration = flag(parent, "isNarration")?;
    } else if is_el(parent, PM_NS, "video") {
        timing.video = Some(true);
    } else {
        return Err(MediaError::InvalidTiming);
    }
    timing.slide_span = number(node, "numSld", 1)?;
    timing.volume = number(node, "vol", 100_000)?;
    if !(1..=1000).contains(&timing.slide_span) || timing.volume > 100_000 {
        return Err(MediaError::InvalidTiming);
    }
    timing.muted = flag(node, "mute")?;
    if let Some(time) = unique_timing_child(node, "cTn")? {
        timing.looping = match time.attribute("repeatCount") {
            None | Some("1000") => false,
            Some("indefinite") => true,
            _ => return Err(MediaError::InvalidTiming),
        };
        (timing.start, timing.delay_ms) = start_condition(time, object)?;
    }
    Ok(timing)
}

pub(super) fn trim(media: Node<'_, '_>, duration: SourceDuration) -> Result<(u64, u64)> {
    let mut trims = media
        .descendants()
        .filter(|n| n.is_element() && n.tag_name().name() == "trim");
    let Some(trim) = trims.next() else {
        return window(0, None, duration);
    };
    // Never interpret a misspelled or qualified bound as an omitted endpoint.
    if !is_el(media, P14_NS, "media")
        || !is_el(trim, P14_NS, "trim")
        || trim.parent_element() != Some(media)
        || trims.next().is_some()
        || trim.children().any(|n| n.is_element())
        || has_non_whitespace_text(trim)
        || trim.attributes().any(|attr| {
            attr.namespace().is_some()
                || !matches!(attr.name(), "st" | "end")
                || !attr.value().bytes().all(|b| b.is_ascii_digit())
        })
    {
        return Err(MediaError::InvalidTrim);
    }
    let bound = |attr| {
        trim.attribute(attr)
            .map(str::parse::<u64>)
            .transpose()
            .map_err(|_| MediaError::InvalidTrim)
    };
    window(bound("st")?.unwrap_or(0), bound("end")?, duration)
}

pub(super) fn window(start: u64, end: Option<u64>, duration: SourceDuration) -> Result<(u64, u64)> {
    let start_units = duration.ms_units(start);
    let end_units = end.map_or(duration.units(), |ms| duration.ms_units(ms));
    if start_units >= end_units
        || end_units > duration.units()
        || end_units - start_units > duration.ms_units(MAX_TRIM_MS)
    {
        return Err(MediaError::InvalidTrim);
    }
    Ok((start, end.unwrap_or_else(|| duration.ceil_ms())))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ooxml::{child, parse_xml};

    fn audio(attrs: &str, condition: &str) -> String {
        format!(
            r#"<p:audio xmlns:p="{PM_NS}" {attrs}><p:cMediaNode>
                <p:cTn><p:stCondLst>{condition}</p:stCondLst></p:cTn>
                <p:tgtEl><p:spTgt spid="2"/></p:tgtEl>
            </p:cMediaNode></p:audio>"#
        )
    }

    #[test]
    fn entry_delay_is_separate_from_the_source_window() {
        let xml = audio("", r#"<p:cond delay="500"/>"#);
        let doc = parse_xml("audio", &xml).unwrap();
        let node = child(doc.root_element(), PM_NS, "cMediaNode").unwrap();
        let timing = decode(Some(node), ObjectId(2)).unwrap();
        assert_eq!((timing.start, timing.delay_ms), (Start::OnEnter, 500));
        let media = format!(
            r#"<p14:media xmlns:p14="{P14_NS}"><p14:trim st="100" end="900"/></p14:media>"#
        );
        let media = parse_xml("media", &media).unwrap();
        let duration = SourceDuration::new(1, 1).unwrap();
        assert_eq!(trim(media.root_element(), duration), Ok((100, 900)));
    }

    #[test]
    fn fractional_excess_cannot_slip_past_the_window_limit() {
        let duration = SourceDuration::new(MAX_TRIM_MS * 2 + 1, 2000).unwrap();
        assert_eq!(window(0, None, duration), Err(MediaError::InvalidTrim));
        assert_eq!(window(1, None, duration), Ok((1, MAX_TRIM_MS + 1)));
        assert_eq!(window(0, Some(MAX_TRIM_MS), duration), Ok((0, MAX_TRIM_MS)));
        assert_eq!(
            window(1, Some(MAX_TRIM_MS + 1), duration),
            Err(MediaError::InvalidTrim)
        );
    }

    #[test]
    fn invalid_delays_do_not_become_automatic_starts() {
        for delay in ["", "-1", "+0", "00", "0.5", "4294967296"] {
            let xml = audio("", &format!(r#"<p:cond delay="{delay}"/>"#));
            let doc = parse_xml("audio", &xml).unwrap();
            let node = child(doc.root_element(), PM_NS, "cMediaNode").unwrap();
            assert!(matches!(
                decode(Some(node), ObjectId(2)),
                Err(MediaError::InvalidTiming)
            ));
        }
    }

    #[test]
    fn narration_is_distinct_from_ordinary_audio_and_mute() {
        for (attrs, expected) in [
            ("", Ok(false)),
            (r#"isNarration="0""#, Ok(false)),
            (r#"isNarration="false""#, Ok(false)),
            (r#"isNarration="off""#, Ok(false)),
            (r#"isNarration="1""#, Ok(true)),
            (r#"isNarration="true""#, Ok(true)),
            (r#"isNarration="on""#, Ok(true)),
            (r#"isNarration="maybe""#, Err(MediaError::InvalidTiming)),
        ] {
            let xml = audio(attrs, r#"<p:cond delay="0"/>"#);
            let doc = parse_xml("audio", &xml).unwrap();
            let node = child(doc.root_element(), PM_NS, "cMediaNode").unwrap();
            let expected_start = match expected {
                Ok(false) => Ok(Start::OnEnter),
                _ => Err(MediaError::InvalidTiming),
            };
            let start = parse(Some(node), ObjectId(2)).map(|t| t.start);
            assert_eq!(start, expected_start);
            let timing = decode(Some(node), ObjectId(2));
            assert_eq!(
                timing.map(|t| (t.is_narration, t.muted, t.start)),
                expected.map(|flag| (flag, false, Start::OnEnter))
            );
        }
    }
}
