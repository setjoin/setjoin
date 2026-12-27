use std::collections::BTreeMap;

use roxmltree::Node;

use super::{MediaError, Start, MAX_MEDIA_ITEMS, MAX_TRIM_MS};
use crate::ooxml::{child, is_el, P14_NS, PM_NS};
use crate::ObjectId;

type Result<T> = std::result::Result<T, MediaError>;

pub(super) struct Timing {
    pub video: Option<bool>,
    pub start: Start,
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

fn target(node: Node<'_, '_>) -> Result<ObjectId> {
    child(node, PM_NS, "tgtEl")
        .and_then(|t| child(t, PM_NS, "spTgt"))
        .and_then(|s| s.attribute("spid"))
        .and_then(|v| v.parse().ok())
        .filter(|id| *id != 0)
        .map(ObjectId)
        .ok_or(MediaError::InvalidTiming)
}

pub(super) fn collect<'a, 'i>(root: Node<'a, 'i>) -> Result<BTreeMap<ObjectId, Node<'a, 'i>>> {
    let mut by_object = BTreeMap::new();
    for timing in root.children().filter(|n| is_el(*n, PM_NS, "timing")) {
        for node in timing
            .descendants()
            .filter(|n| is_el(*n, PM_NS, "cMediaNode"))
        {
            if by_object.len() >= MAX_MEDIA_ITEMS {
                return Err(MediaError::TooManyItems);
            }
            let object = target(node)?;
            if by_object.insert(object, node).is_some() {
                return Err(MediaError::InvalidTiming);
            }
        }
    }
    Ok(by_object)
}

fn start_condition(time: Node<'_, '_>, object: ObjectId) -> Result<Start> {
    let Some(list) = child(time, PM_NS, "stCondLst") else {
        return Ok(Start::OnClick(Some(object)));
    };
    let mut conditions = list.children().filter(Node::is_element);
    let cond = conditions.next().ok_or(MediaError::InvalidTiming)?;
    if conditions.next().is_some() || !is_el(cond, PM_NS, "cond") {
        return Err(MediaError::InvalidTiming);
    }
    match (
        cond.attribute("evt"),
        cond.attribute("delay").unwrap_or("0"),
    ) {
        (None, "indefinite") => Ok(Start::OnClick(Some(object))),
        (None, "0") if !cond.children().any(|c| c.is_element()) => Ok(Start::OnEnter),
        (Some("onClick"), "0") => {
            let on_slide =
                child(cond, PM_NS, "tgtEl").is_none_or(|el| child(el, PM_NS, "sldTgt").is_some());
            Ok(Start::OnClick(if on_slide {
                None
            } else {
                Some(target(cond)?)
            }))
        }
        _ => Err(MediaError::InvalidTiming),
    }
}

pub(super) fn parse(node: Option<Node<'_, '_>>, object: ObjectId) -> Result<Timing> {
    let mut timing = Timing {
        video: None,
        start: Start::OnClick(Some(object)),
        looping: false,
        slide_span: 1,
        volume: 100_000,
        muted: false,
    };
    let Some(node) = node else { return Ok(timing) };
    let parent = node.parent_element().ok_or(MediaError::InvalidTiming)?;
    timing.video = Some(if is_el(parent, PM_NS, "audio") {
        false
    } else if is_el(parent, PM_NS, "video") {
        true
    } else {
        return Err(MediaError::InvalidTiming);
    });
    timing.slide_span = number(node, "numSld", 1)?;
    timing.volume = number(node, "vol", 100_000)?;
    if !(1..=1000).contains(&timing.slide_span) || timing.volume > 100_000 {
        return Err(MediaError::InvalidTiming);
    }
    timing.muted = match node.attribute("mute") {
        Some("1" | "true" | "on") => true,
        Some("0" | "false" | "off") | None => false,
        _ => return Err(MediaError::InvalidTiming),
    };
    if let Some(time) = child(node, PM_NS, "cTn") {
        timing.looping = match time.attribute("repeatCount") {
            None | Some("1000") => false,
            Some("indefinite") => true,
            _ => return Err(MediaError::InvalidTiming),
        };
        timing.start = start_condition(time, object)?;
    }
    Ok(timing)
}

pub(super) fn trim(media: Node<'_, '_>, duration: u64) -> Result<(u64, u64)> {
    let mut trims = media.children().filter(|n| is_el(*n, P14_NS, "trim"));
    let trim = trims.next();
    let bound = |attr, default| {
        trim.and_then(|n| n.attribute(attr))
            .map_or(Ok(default), |value| {
                value.parse::<u64>().map_err(|_| MediaError::InvalidTrim)
            })
    };
    if trims.next().is_some() {
        return Err(MediaError::InvalidTrim);
    }
    window(bound("st", 0)?, bound("end", duration)?, duration)
}

pub(super) fn window(start: u64, end: u64, duration: u64) -> Result<(u64, u64)> {
    if start >= end || end > duration || end - start > MAX_TRIM_MS {
        return Err(MediaError::InvalidTrim);
    }
    Ok((start, end))
}
