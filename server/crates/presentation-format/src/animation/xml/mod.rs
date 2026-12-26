//! Only replace understood sequence trees. Preserve all surrounding markup
//! in place, including namespace declarations inherited from the slide.
mod read;
mod write;

use super::{AnimationError, AnimationTimeline};
use crate::ooxml::{
    append_child_markup, child, children_named, is_el, parse_xml, splice, MC_NS, PM_NS,
};
use crate::EditError;
use roxmltree::Node;
use AnimationError::{InvalidTiming, TimingLimit, UnsupportedTiming};

pub const MAX_TIMING_BYTES: usize = 2 * 1024 * 1024;
pub const MAX_TIMING_NODES: usize = 24_000;
pub const MAX_TIMING_DEPTH: usize = 32;

/// A borrowed standalone timing tree. Keeping XML separate from the timeline
/// prevents opaque extension payloads from entering the playback API.
#[derive(Debug)]
pub struct TimingXml<'a> {
    original: &'a str,
    pub timeline: AnimationTimeline,
}

impl<'a> TimingXml<'a> {
    pub fn parse(xml: &'a str) -> Result<Self, AnimationError> {
        if xml.len() > MAX_TIMING_BYTES {
            return Err(TimingLimit);
        }
        let doc = parse_xml("p:timing", xml).map_err(|_| InvalidTiming)?;
        let timeline = parse_slide_timing(doc.root_element())?;
        Ok(Self {
            original: xml,
            timeline,
        })
    }

    /// Re-emit this tree with the edited timeline, preserving unrelated XML.
    pub fn with_timeline(&self, timeline: &AnimationTimeline) -> Result<String, AnimationError> {
        let doc = parse_xml("p:timing", self.original).map_err(|_| InvalidTiming)?;
        let updated = rewrite(self.original, doc.root_element(), timeline)?;
        if TimingXml::parse(&updated)?.timeline != *timeline {
            return Err(UnsupportedTiming);
        }
        Ok(updated)
    }
}

fn time_list<'a, 'b>(timing: Node<'a, 'b>) -> Result<Node<'a, 'b>, AnimationError> {
    if !is_el(timing, PM_NS, "timing") {
        return Err(InvalidTiming);
    }
    if timing.range().len() > MAX_TIMING_BYTES {
        return Err(TimingLimit);
    }
    for (i, node) in timing.descendants().enumerate() {
        if i >= MAX_TIMING_NODES
            || node.ancestors().take_while(|n| *n != timing).count() >= MAX_TIMING_DEPTH
        {
            return Err(TimingLimit);
        }
    }
    let lists = children_named(timing, PM_NS, "tnLst");
    let [list] = lists.as_slice() else {
        return Err(InvalidTiming);
    };
    if !list
        .children()
        .any(|n| is_el(n, PM_NS, "par") || is_el(n, PM_NS, "seq"))
    {
        return Err(InvalidTiming);
    }
    Ok(*list)
}

pub(crate) fn parse_slide_timing(
    timing: Node<'_, '_>,
) -> Result<AnimationTimeline, AnimationError> {
    read::decode(time_list(timing)?)
}

// Ignore prefix and formatting differences, but never erase foreign
// attributes, behavior parameters, additional conditions or unknown nodes.
fn same_tree(a: Node<'_, '_>, b: Node<'_, '_>) -> bool {
    if a.tag_name() != b.tag_name()
        || a.attributes().len() != b.attributes().len()
        || !a.attributes().all(|attr| {
            b.attributes().any(|other| {
                attr.namespace() == other.namespace()
                    && attr.name() == other.name()
                    && attr.value() == other.value()
            })
        })
    {
        return false;
    }
    let content =
        |n: &Node<'_, '_>| n.is_element() || n.text().is_some_and(|s| !s.trim().is_empty());
    let mut right = b.children().filter(content);
    a.children().filter(content).all(|left| {
        right.next().is_some_and(|r| {
            if left.is_element() {
                same_tree(left, r)
            } else {
                r.is_text() && left.text() == r.text()
            }
        })
    }) && right.next().is_none()
}

fn managed_list<'a, 'b>(list: Node<'a, 'b>) -> Result<Node<'a, 'b>, AnimationError> {
    child(list, PM_NS, "par")
        .and_then(|n| child(n, PM_NS, "cTn"))
        .filter(|n| n.attribute("nodeType") == Some("tmRoot") && n.attribute("id") == Some("1"))
        .and_then(|n| child(n, PM_NS, "childTnLst"))
        .ok_or(UnsupportedTiming)
}

fn rewrite(
    xml: &str,
    timing: Node<'_, '_>,
    timeline: &AnimationTimeline,
) -> Result<String, AnimationError> {
    let list = time_list(timing)?;
    let old = read::decode(list)?;
    if old == *timeline {
        return Ok(xml.to_owned());
    }
    let managed = managed_list(list)?;
    let expected = format!("<sequences>{}</sequences>", old.sequences());
    let doc = parse_xml("sequences", &expected).map_err(|_| InvalidTiming)?;
    let expected_sequences = children_named(doc.root_element(), PM_NS, "seq");
    let sequences = children_named(managed, PM_NS, "seq");
    if sequences.len() != expected_sequences.len()
        || !sequences
            .iter()
            .zip(expected_sequences)
            .all(|(a, b)| same_tree(*a, b))
    {
        return Err(UnsupportedTiming);
    }
    // Replace only the owned seq elements. Preserve every other byte, even
    // extension siblings between two interactive sequences. Each new seq
    // binds its own prefix so the containing slide can use any prefix.
    let replacement = timeline.sequences();
    let mut output = String::new();
    let mut cursor = 0;
    for (index, seq) in sequences.into_iter().enumerate() {
        let range = seq.range();
        output.push_str(xml.get(cursor..range.start).ok_or(InvalidTiming)?);
        if index == 0 {
            output.push_str(&replacement);
        }
        cursor = range.end;
    }
    output.push_str(xml.get(cursor..).ok_or(InvalidTiming)?);
    Ok(output)
}

pub(crate) fn splice_slide_timing(
    xml: &str,
    timeline: &AnimationTimeline,
) -> Result<String, AnimationError> {
    let doc = parse_xml("slide", xml).map_err(|_| InvalidTiming)?;
    let slide = doc.root_element();
    if let Some(timing) = child(slide, PM_NS, "timing") {
        let range = timing.range();
        if timeline.steps().is_empty()
            && xml.get(range.clone()) == Some(&parse_slide_timing(timing)?.to_xml())
        {
            return splice(xml, range.start, range.end, "").ok_or(InvalidTiming);
        }
        rewrite(xml, timing, timeline)
    } else {
        append_child_markup(xml, slide.range(), &timeline.to_xml()).ok_or(InvalidTiming)
    }
}

/// D05 appends newly created transitions at slide end. Move that element
/// before timing as required by CT_Slide without touching either payload.
pub(crate) fn order_transition(xml: String) -> Result<String, EditError> {
    let doc = parse_xml("slide", &xml).map_err(|e| EditError::Integrity(e.to_string()))?;
    let root = doc.root_element();
    let Some(timing) = child(root, PM_NS, "timing") else {
        return Ok(xml);
    };
    let at = timing.range().start;
    if let Some(transition) = root
        .children()
        .find(|n| is_el(*n, PM_NS, "transition") || is_el(*n, MC_NS, "AlternateContent"))
    {
        let range = transition.range();
        if at < range.start {
            return splice(&xml, range.start, range.end, "")
                .and_then(|s| splice(&s, at, at, xml.get(range)?))
                .ok_or_else(|| EditError::Integrity("invalid slide element range".into()));
        }
    }
    Ok(xml)
}
