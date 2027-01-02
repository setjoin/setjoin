//! Read-only PPTX playback and review. Open once with [DeckPlayback::from_pptx].
//! Playback and handouts follow visible presentation order. Review includes
//! hidden slides and compares the original package, including notes digests.
//! Callers supply decoded theme pairs for the text runs they want to check.
#![forbid(unsafe_code)]

use std::collections::{BTreeMap, BTreeSet};

use roxmltree::Node;

use crate::animation::MAX_TIMING_BYTES;
use crate::animation_timeline::{StepFrame, TimelinePlan, MAX_TOTAL_DURATION_MS};
use crate::archive::{read_archive, Entries};
use crate::master_theme::{ColorScheme, RgbColor};
use crate::model::RT_SLIDE;
use crate::notes_handout::{self, HandoutPage, Orientation, UnsupportedSlidesPerPage};
use crate::ooxml::{
    child, is_el, parse_xml, part_text, qname_of, xml_escape_attr, PKG_REL_NS, PM_NS, R_NS,
};
use crate::slide_diff::{self, Deck, DeckDiff};
use crate::theme_color_resolve::{self as color, ColorMap, ColorTransform};
use crate::{
    AnimationError, AnimationTimeline, ObjectId, ReadOnlyCode, ReadOnlyReason, SlideId,
    SpeakerNotes,
};

/// Count edits and moves separately, even when both affect one object.
pub const MAX_DIFF_ENTRIES: usize = slide_diff::MAX_ELEMENTS;
/// Aggregate across all slides, in addition to the planner's per-slide limits.
pub const MAX_DECK_EFFECTS: usize = slide_diff::MAX_ELEMENTS;
pub const MAX_DECK_DURATION_MS: u64 = MAX_TOTAL_DURATION_MS;
pub const MAX_CONTRAST_CHECKS: usize = slide_diff::MAX_ELEMENTS;
pub const MAX_COLOR_TRANSFORMS: usize = 64;
pub const MAX_COLOR_ALIASES: usize = 32;
pub const MAX_COLOR_NAME_BYTES: usize = 64;

const PRESENTATION: &str = "ppt/presentation.xml";
const NOTES: &str =
    "http://schemas.openxmlformats.org/officeDocument/2006/relationships/notesSlide";

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DeckError {
    Package(ReadOnlyCode),
    Timing(SlideId, AnimationError),
    AnimationLimit,
    DiffLimit,
    ContrastLimit,
    UnknownTarget(SlideId, ObjectId),
    UnresolvedColor(SlideId, ObjectId),
    TranslucentColor(SlideId, ObjectId),
}

impl From<ReadOnlyReason> for DeckError {
    fn from(reason: ReadOnlyReason) -> Self {
        Self::Package(reason.code)
    }
}

impl std::fmt::Display for DeckError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "deck playback and review failed ({self:?})")
    }
}

impl std::error::Error for DeckError {}

/// A DrawingML scheme color with transforms in document order.
#[derive(Clone, Copy)]
pub struct ThemeColor<'a> {
    pub name: &'a str,
    pub transforms: &'a [ColorTransform],
}

/// The effective scheme and map may differ between slides and masters.
#[derive(Clone, Copy)]
pub struct ContrastCheck<'a> {
    pub slide: SlideId,
    pub object: ObjectId,
    pub scheme: &'a ColorScheme,
    pub map: &'a ColorMap<'a>,
    pub text: ThemeColor<'a>,
    pub background: ThemeColor<'a>,
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub struct ContrastResult {
    pub slide: SlideId,
    pub object: ObjectId,
    pub text: RgbColor,
    pub background: RgbColor,
    pub ratio: f64,
    pub meets_aa: bool,
    pub meets_aa_large_text: bool,
}

#[derive(Debug, PartialEq)]
pub struct DeckReview {
    /// None when no baseline was supplied. An unchanged deck has an empty diff.
    pub diff: Option<DeckDiff>,
    /// One result per request, in input order.
    pub contrast: Vec<ContrastResult>,
}

struct Slide {
    objects: BTreeSet<ObjectId>,
    timeline: TimelinePlan,
    notes: SpeakerNotes,
}

/// Private notes stay in the presenter model. Neither the model nor its
/// slides derive Debug, so ordinary diagnostic output cannot print the notes.
pub struct DeckPlayback {
    revision: Deck,
    visible: Vec<SlideId>,
    slides: BTreeMap<SlideId, Slide>,
}

impl DeckPlayback {
    /// Validate identities, relationships and resource limits before projecting
    /// playback. The diff index retains no XML, so read the same immutable
    /// archive again for the slide and notes bodies.
    pub fn from_pptx(bytes: &[u8]) -> Result<Self, DeckError> {
        let revision = Deck::from_pptx(bytes)?;
        let entries = read_archive(bytes)?;
        let doc = parse_xml(PRESENTATION, part_text(&entries, PRESENTATION)?)?;
        let list = child(doc.root_element(), PM_NS, "sldIdLst").ok_or(INVALID)?;
        let parts = links(&entries, PRESENTATION, RT_SLIDE)?;
        let mut visible = Vec::new();
        let mut slides = BTreeMap::new();
        let mut effects_left = MAX_DECK_EFFECTS;
        let mut duration_left = MAX_DECK_DURATION_MS;

        for item in list.children().filter(Node::is_element) {
            let id = SlideId(numeric_id(item)?);
            let part = item
                .attribute((R_NS, "id"))
                .and_then(|rid| parts.get(rid))
                .ok_or(INVALID)?;
            let xml = part_text(&entries, part)?;
            let slide = parse_xml(part, xml)?;
            let root = slide.root_element();
            let objects = object_ids(root)?;
            let timeline = plan(root, xml).map_err(|error| DeckError::Timing(id, error))?;
            duration_left = duration_left
                .checked_sub(timeline.total_duration_ms())
                .ok_or(DeckError::AnimationLimit)?;
            for step in timeline.steps() {
                effects_left = effects_left
                    .checked_sub(step.effects.len())
                    .ok_or(DeckError::AnimationLimit)?;
                for effect in &step.effects {
                    if !objects.contains(&effect.target) {
                        return Err(DeckError::UnknownTarget(id, effect.target));
                    }
                    if let crate::AnimationStartMode::OnShapeClick(trigger) = effect.trigger {
                        if !objects.contains(&trigger) {
                            return Err(DeckError::UnknownTarget(id, trigger));
                        }
                    }
                }
            }
            let notes = match links(&entries, part, NOTES)?.values().next() {
                Some(page) => notes_handout::extract_speaker_notes(part_text(&entries, page)?)?,
                None => SpeakerNotes::default(),
            };
            let show = match root.attribute("show") {
                Some(value) => crate::transition::parse_bool(value).ok_or(INVALID)?,
                None => true,
            };
            if show {
                visible.push(id);
            }
            slides.insert(
                id,
                Slide {
                    objects,
                    timeline,
                    notes,
                },
            );
        }
        Ok(Self {
            revision,
            visible,
            slides,
        })
    }

    pub fn visible_slides(&self) -> &[SlideId] {
        &self.visible
    }

    /// Direct lookup also permits the presenter to preview hidden slides.
    pub fn timeline(&self, slide: SlideId) -> Option<&TimelinePlan> {
        Some(&self.slides.get(&slide)?.timeline)
    }

    /// Step zero is entry. Time is relative to this step and cannot cross a click.
    pub fn frame_at(&self, slide: SlideId, step: usize, elapsed_ms: u64) -> Option<StepFrame> {
        self.timeline(slide)?.frame_at(step, elapsed_ms)
    }

    pub fn presenter_notes(&self, slide: SlideId) -> Option<&SpeakerNotes> {
        Some(&self.slides.get(&slide)?.notes)
    }

    pub fn handouts(
        &self,
        slides_per_page: usize,
        orientation: Orientation,
    ) -> Result<impl ExactSizeIterator<Item = HandoutPage> + '_, UnsupportedSlidesPerPage> {
        notes_handout::plan_handouts(&self.visible, slides_per_page, orientation)
    }

    /// Compare the baseline to this revision and audit supplied pairs against WCAG
    /// 2.1 AA. Fail as a unit on unknown targets, ambiguous colors or overflow.
    pub fn review(
        &self,
        baseline: Option<&[u8]>,
        checks: &[ContrastCheck<'_>],
    ) -> Result<DeckReview, DeckError> {
        if checks.len() > MAX_CONTRAST_CHECKS {
            return Err(DeckError::ContrastLimit);
        }
        let mut contrast = Vec::with_capacity(checks.len());
        for check in checks {
            if !self
                .slides
                .get(&check.slide)
                .is_some_and(|s| s.objects.contains(&check.object))
            {
                return Err(DeckError::UnknownTarget(check.slide, check.object));
            }
            contrast.push(check.evaluate()?);
        }
        let diff = baseline
            .map(|bytes| {
                let before = Deck::from_pptx(bytes)?;
                bounded_diff(slide_diff::diff_decks(&before, &self.revision))
            })
            .transpose()?;
        Ok(DeckReview { diff, contrast })
    }
}

fn bounded_diff(diff: DeckDiff) -> Result<DeckDiff, DeckError> {
    if diff
        .changes
        .len()
        .checked_add(diff.reordered.len())
        .is_none_or(|n| n > MAX_DIFF_ENTRIES)
    {
        return Err(DeckError::DiffLimit);
    }
    Ok(diff)
}

impl ContrastCheck<'_> {
    fn evaluate(&self) -> Result<ContrastResult, DeckError> {
        // Bound alias walks and comparisons as well as the transform list.
        if self.map.len() > MAX_COLOR_ALIASES
            || self
                .map
                .iter()
                .any(|(k, v)| k.len() > MAX_COLOR_NAME_BYTES || v.len() > MAX_COLOR_NAME_BYTES)
        {
            return Err(DeckError::ContrastLimit);
        }
        let resolve = |input: ThemeColor<'_>| {
            if input.name.len() > MAX_COLOR_NAME_BYTES
                || input.transforms.len() > MAX_COLOR_TRANSFORMS
            {
                return Err(DeckError::ContrastLimit);
            }
            let resolved =
                color::resolve_theme_color(self.scheme, self.map, input.name, input.transforms)
                    .ok_or(DeckError::UnresolvedColor(self.slide, self.object))?;
            // WCAG expects final opaque colors. Never silently discard alpha.
            if !resolved.is_opaque() {
                return Err(DeckError::TranslucentColor(self.slide, self.object));
            }
            Ok(resolved.to_rgb())
        };
        let text = resolve(self.text)?;
        let background = resolve(self.background)?;
        Ok(ContrastResult {
            slide: self.slide,
            object: self.object,
            text,
            background,
            ratio: color::contrast_ratio(text, background),
            meets_aa: color::meets_aa(text, background),
            meets_aa_large_text: color::meets_aa_large_text(text, background),
        })
    }
}

const INVALID: DeckError = DeckError::Package(ReadOnlyCode::InconsistentPresentation);

fn numeric_id(node: Node<'_, '_>) -> Result<u32, DeckError> {
    node.attribute("id")
        .and_then(|s| s.parse().ok())
        .filter(|&id| id != 0)
        .ok_or(INVALID)
}

// Deck::from_pptx has already checked unique internal links, part existence,
// and at most one notes binding. Follow those links, never slide file numbers.
fn links(
    entries: &Entries,
    source: &str,
    kind: &str,
) -> Result<BTreeMap<String, String>, DeckError> {
    let (dir, file) = source.rsplit_once('/').ok_or(INVALID)?;
    let path = format!("{dir}/_rels/{file}.rels");
    let mut parts = BTreeMap::new();
    if !entries.contains_key(&path) {
        return Ok(parts);
    }
    let doc = parse_xml(&path, part_text(entries, &path)?)?;
    for rel in doc
        .root_element()
        .children()
        .filter(|r| is_el(*r, PKG_REL_NS, "Relationship") && r.attribute("Type") == Some(kind))
    {
        let id = rel.attribute("Id").ok_or(INVALID)?;
        let target = rel.attribute("Target").ok_or(INVALID)?;
        let mut segments = Vec::new();
        let relative = if let Some(absolute) = target.strip_prefix('/') {
            absolute
        } else {
            segments.extend(dir.split('/'));
            target
        };
        for segment in relative.split('/') {
            match segment {
                "." => {}
                ".." => {
                    segments.pop().ok_or(INVALID)?;
                }
                "" => return Err(INVALID),
                _ => segments.push(segment),
            }
        }
        parts.insert(id.to_owned(), segments.join("/"));
    }
    Ok(parts)
}

fn object_ids(root: Node<'_, '_>) -> Result<BTreeSet<ObjectId>, DeckError> {
    let tree = child(root, PM_NS, "cSld")
        .and_then(|s| child(s, PM_NS, "spTree"))
        .ok_or(INVALID)?;
    let mut ids = BTreeSet::new();
    // Follow only direct drawing children. Groups inside extensions or
    // AlternateContent cannot introduce targets or collide with live IDs.
    let mut stack = vec![tree];
    while let Some(parent) = stack.pop() {
        for drawing in parent.children() {
            let tag = drawing.tag_name();
            match (tag.namespace(), tag.name()) {
                (Some(PM_NS), "grpSp") => stack.push(drawing),
                (Some(PM_NS), "sp" | "pic" | "graphicFrame" | "cxnSp" | "contentPart") => {}
                _ => continue,
            }
            if !ids.insert(slide_diff::drawing_id(drawing)?) {
                return Err(INVALID);
            }
        }
    }
    Ok(ids)
}

fn plan(root: Node<'_, '_>, xml: &str) -> Result<TimelinePlan, AnimationError> {
    use AnimationError::{InvalidTiming, TimingLimit};
    let mut timings = root.descendants().filter(|n| is_el(*n, PM_NS, "timing"));
    let Some(timing) = timings.next() else {
        return TimelinePlan::from_timeline(&AnimationTimeline::default());
    };
    if timing.parent_element() != Some(root) || timings.next().is_some() {
        return Err(InvalidTiming);
    }
    if timing.range().len() > MAX_TIMING_BYTES {
        return Err(TimingLimit);
    }

    // The planner consumes standalone XML. Rebuild only the timing wrapper
    // with its in-scope namespaces, preserving nested groups byte for byte.
    let name = qname_of(xml.get(timing.range()).ok_or(InvalidTiming)?).ok_or(InvalidTiming)?;
    let first = timing
        .first_element_child()
        .ok_or(InvalidTiming)?
        .range()
        .start;
    let last = timing
        .last_element_child()
        .ok_or(InvalidTiming)?
        .range()
        .end;
    let mut standalone = format!("<{name}");
    for ns in timing.namespaces() {
        if ns.uri().len() > MAX_TIMING_BYTES
            || ns.name().is_some_and(|n| n.len() > MAX_TIMING_BYTES)
        {
            return Err(TimingLimit);
        }
        standalone.push_str(" xmlns");
        if let Some(prefix) = ns.name() {
            standalone.push(':');
            standalone.push_str(prefix);
        }
        standalone.push_str("=\"");
        standalone.push_str(&xml_escape_attr(ns.uri()));
        standalone.push('"');
        if standalone.len() > MAX_TIMING_BYTES {
            return Err(TimingLimit);
        }
    }
    standalone.push('>');
    standalone.push_str(xml.get(first..last).ok_or(InvalidTiming)?);
    standalone.push_str(&format!("</{name}>"));
    TimelinePlan::from_xml(&standalone)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ooxml::{A_NS, MC_NS};
    use crate::slide_diff::{Change, Reorder, Target};
    use crate::tests::fixture::Fixture;
    use crate::{AnimationEffect, AnimationStartMode, AnimationStep};

    const FIRST: SlideId = SlideId(256);
    const TITLE: ObjectId = ObjectId(2);
    const SLIDE: &str = "ppt/slides/slide1.xml";
    const RELS: &str = "ppt/slides/_rels/slide1.xml.rels";
    const PAGE: &str = "ppt/notesSlides/notesSlide7.xml";

    fn notes(f: &mut Fixture, text: &str) {
        f.replace(RELS, "</Relationships>", &format!(
            r#"<Relationship Id="n7" Type="{NOTES}" Target="../notesSlides/notesSlide7.xml"/></Relationships>"#
        ));
        f.set(
            PAGE,
            format!(
                r#"<p:notes xmlns:p="{PM_NS}" xmlns:a="{A_NS}"><p:cSld><p:spTree>
            <p:sp><p:nvSpPr><p:nvPr><p:ph type="body"/></p:nvPr></p:nvSpPr>
            <p:txBody><a:p><a:r><a:t>{text}</a:t></a:r></a:p></p:txBody></p:sp>
            </p:spTree></p:cSld></p:notes>"#
            ),
        );
    }

    fn entrance() -> AnimationStep {
        AnimationStep {
            target: TITLE,
            effect: AnimationEffect::Appear,
            start: AnimationStartMode::OnClick,
            delay_ms: 10,
            duration_ms: 50,
            repeat_count: 1,
        }
    }

    fn animate(f: &mut Fixture, part: &str, step: AnimationStep) {
        let timing = AnimationTimeline::new(vec![step])
            .unwrap()
            .to_xml()
            .replace(&format!(r#" xmlns:p="{PM_NS}""#), "");
        f.replace(part, "</p:sld>", &format!("{timing}</p:sld>"));
    }

    fn check<'a>(scheme: &'a ColorScheme, map: &'a ColorMap<'a>) -> ContrastCheck<'a> {
        ContrastCheck {
            slide: FIRST,
            object: TITLE,
            scheme,
            map,
            text: ThemeColor {
                name: "tx1",
                transforms: &[],
            },
            background: ThemeColor {
                name: "bg1",
                transforms: &[],
            },
        }
    }

    #[test]
    fn revised_pptx_plays_in_order_and_limits_private_notes_to_the_presenter() {
        let mut f = Fixture::without_sections();
        notes(&mut f, "Old cue");
        let before = f.bytes();
        f.replace(PAGE, "Old cue", "Private&#x202e; cue");
        f.replace(SLIDE, "Quarterly Plan", "Updated plan");
        f.replace(PRESENTATION,
            r#"<p:sldId id="256" r:id="rId2"/><p:sldId id="257" r:id="rId3"/><p:sldId id="258" r:id="rId4"/>"#,
            r#"<p:sldId id="258" r:id="rId4"/><p:sldId id="257" r:id="rId3"/><p:sldId id="256" r:id="rId2"/>"#);
        animate(&mut f, SLIDE, entrance());
        let current = f.bytes();
        let deck = DeckPlayback::from_pptx(&current).unwrap();
        assert_eq!(deck.visible_slides(), &[SlideId(258), FIRST, SlideId(259)]);
        assert_eq!(deck.presenter_notes(FIRST).unwrap().as_str(), "Private cue");
        assert!(deck.presenter_notes(SlideId(258)).unwrap().is_empty());

        let pages: Vec<_> = deck.handouts(2, Orientation::Landscape).unwrap().collect();
        assert_eq!(pages.len(), 2);
        assert_eq!(
            pages
                .iter()
                .flat_map(|p| p.slots.iter().map(|s| s.slide))
                .collect::<Vec<_>>(),
            deck.visible_slides()
        );
        assert!(matches!(
            deck.handouts(5, Orientation::Portrait),
            Err(UnsupportedSlidesPerPage(5))
        ));

        let timeline = deck.timeline(FIRST).unwrap();
        assert_eq!(timeline.click_count(), 1);
        assert_eq!(timeline.total_duration_ms(), 60);
        assert!(!deck.frame_at(FIRST, 0, u64::MAX).unwrap().is_visible(TITLE));
        assert!(!deck.frame_at(FIRST, 1, 9).unwrap().is_visible(TITLE));
        assert!(deck.frame_at(FIRST, 1, 10).unwrap().is_visible(TITLE));
        assert_eq!(deck.frame_at(FIRST, usize::MAX, 0), None);
        assert_eq!(deck.frame_at(SlideId(999), 0, 0), None);

        let mut scheme = ColorScheme::from_array([RgbColor::WHITE; 12]);
        scheme.accent1 = RgbColor::new(119, 119, 119);
        let map = ColorMap::from([("tx1", "accent1")]);
        let normal = check(&scheme, &map);
        let darker = ContrastCheck {
            text: ThemeColor {
                transforms: &[ColorTransform::Shade(0)],
                ..normal.text
            },
            ..normal
        };
        let review = deck.review(Some(&before), &[normal, darker]).unwrap();
        assert!(!format!("{pages:?} {review:?} {timeline:?}").contains("Private"));
        let diff = review.diff.unwrap();
        assert_eq!(
            diff.changes.get(&Target::SpeakerNotes(FIRST)),
            Some(&Change::Modified)
        );
        assert_eq!(
            diff.changes.get(&Target::Element(FIRST, TITLE)),
            Some(&Change::Modified)
        );
        assert_eq!(
            diff.reordered.get(&Target::Slide(FIRST)),
            Some(&Reorder { from: 0, to: 2 })
        );
        let [gray, black] = review.contrast.as_slice() else {
            panic!("missing checks")
        };
        assert!((4.47..4.49).contains(&gray.ratio));
        assert!(!gray.meets_aa && gray.meets_aa_large_text);
        assert_eq!(black.ratio, 21.0);
        assert!(black.meets_aa && black.meets_aa_large_text);
        assert_eq!(
            deck.review(Some(&current), &[]).unwrap().diff,
            Some(DeckDiff::default())
        );
        assert_eq!(deck.review(None, &[]).unwrap().diff, None);
    }

    #[test]
    fn invalid_pairs_cannot_produce_partial_or_misleading_results() {
        let deck = DeckPlayback::from_pptx(&Fixture::standard().bytes()).unwrap();
        let scheme = ColorScheme::from_array([RgbColor::WHITE; 12]);
        let map = ColorMap::new();
        let pair = check(&scheme, &map);
        let mut bad = pair;
        let cycle = ColorMap::from([("tx1", "loop"), ("loop", "tx1")]);
        bad.map = &cycle;
        assert_eq!(
            deck.review(None, &[pair, bad]),
            Err(DeckError::UnresolvedColor(FIRST, TITLE))
        );
        bad = pair;
        bad.background.transforms = &[ColorTransform::Alpha(50_000)];
        assert_eq!(
            deck.review(None, &[bad]),
            Err(DeckError::TranslucentColor(FIRST, TITLE))
        );
        bad.background.transforms = &[ColorTransform::LumMod(1); MAX_COLOR_TRANSFORMS + 1];
        assert_eq!(deck.review(None, &[bad]), Err(DeckError::ContrastLimit));
        bad.object = ObjectId(99);
        assert_eq!(
            deck.review(None, &[bad]),
            Err(DeckError::UnknownTarget(FIRST, ObjectId(99)))
        );
        assert!(matches!(
            deck.review(Some(b"bad archive"), &[pair]),
            Err(DeckError::Package(_))
        ));
    }

    #[test]
    fn only_admitted_groups_supply_contrast_and_animation_targets() {
        let mut f = Fixture::standard();
        f.replace(
            SLIDE,
            "</p:spTree>",
            r#"<p:grpSp><p:nvGrpSpPr><p:cNvPr id="998"/></p:nvGrpSpPr>
              <p:sp><p:nvSpPr><p:cNvPr id="999"/></p:nvSpPr></p:sp>
            </p:grpSp></p:spTree>"#,
        );
        let scheme = ColorScheme::from_array([RgbColor::WHITE; 12]);
        let map = ColorMap::new();
        let mut pair = check(&scheme, &map);
        pair.object = ObjectId(999);
        let deck = DeckPlayback::from_pptx(&f.bytes()).unwrap();
        assert!(deck.review(None, &[pair]).is_ok());

        f.replace(SLIDE, "<p:grpSp>", "<p:extLst><p:ext><p:grpSp>");
        f.replace(SLIDE, "</p:grpSp>", "</p:grpSp></p:ext></p:extLst>");
        let deck = DeckPlayback::from_pptx(&f.bytes()).unwrap();
        let unknown = DeckError::UnknownTarget(FIRST, pair.object);
        assert_eq!(deck.review(None, &[pair]), Err(unknown.clone()));
        animate(
            &mut f,
            SLIDE,
            AnimationStep {
                target: pair.object,
                ..entrance()
            },
        );
        assert_eq!(DeckPlayback::from_pptx(&f.bytes()).err(), Some(unknown));
    }

    #[test]
    fn grouped_shapes_cannot_supply_ambiguous_playback_targets() {
        let mut f = Fixture::standard();
        f.replace(
            SLIDE,
            "</p:spTree>",
            r#"<p:grpSp><p:nvGrpSpPr><p:cNvPr id="998"/></p:nvGrpSpPr>
              <p:sp><p:nvSpPr><p:cNvPr id="999"/><p:cNvPr id="997"/></p:nvSpPr></p:sp>
            </p:grpSp></p:spTree>"#,
        );
        assert_eq!(DeckPlayback::from_pptx(&f.bytes()).err(), Some(INVALID));
    }

    #[test]
    fn alternate_content_group_can_reuse_a_live_shape_id() {
        let mut f = Fixture::standard();
        f.replace(
            SLIDE,
            "</p:spTree>",
            &format!(
                r#"<mc:AlternateContent xmlns:mc="{MC_NS}"><mc:Fallback>
                  <p:grpSp><p:nvGrpSpPr><p:cNvPr id="998"/></p:nvGrpSpPr>
                    <p:sp><p:nvSpPr><p:cNvPr id="2"/></p:nvSpPr></p:sp>
                  </p:grpSp>
                </mc:Fallback></mc:AlternateContent></p:spTree>"#
            ),
        );
        animate(&mut f, SLIDE, entrance());
        let deck = DeckPlayback::from_pptx(&f.bytes()).unwrap();
        assert!(deck.frame_at(FIRST, 1, 10).unwrap().is_visible(TITLE));
    }

    #[test]
    fn shape_click_requires_a_live_trigger_on_the_effects_slide() {
        let trigger = ObjectId(999);
        let shape = r#"<p:sp><p:nvSpPr><p:cNvPr id="999"/></p:nvSpPr></p:sp>"#;
        let mut f = Fixture::standard();
        f.replace(
            "ppt/slides/slide3.xml",
            "</p:spTree>",
            &format!("{shape}</p:spTree>"),
        );
        animate(
            &mut f,
            SLIDE,
            AnimationStep {
                start: AnimationStartMode::OnShapeClick(trigger),
                ..entrance()
            },
        );
        assert_eq!(
            DeckPlayback::from_pptx(&f.bytes()).err(),
            Some(DeckError::UnknownTarget(FIRST, trigger))
        );
        f.replace(SLIDE, "</p:spTree>", &format!("{shape}</p:spTree>"));
        let deck = DeckPlayback::from_pptx(&f.bytes()).unwrap();
        let timeline = deck.timeline(FIRST).unwrap();
        assert!(!timeline.frame_at(0, u64::MAX).unwrap().is_visible(TITLE));
        assert!(timeline
            .frame_after_shape_click(0, trigger, 10)
            .unwrap()
            .is_visible(TITLE));
    }

    #[test]
    fn rejects_unknown_animation_targets_and_excessive_aggregate_duration() {
        let mut f = Fixture::standard();
        f.replace(
            SLIDE,
            "</p:spTree>",
            r#"<p:extLst><p:ext><p:cNvPr id="999"/></p:ext></p:extLst></p:spTree>"#,
        );
        animate(
            &mut f,
            SLIDE,
            AnimationStep {
                target: ObjectId(999),
                ..entrance()
            },
        );
        assert!(matches!(
            DeckPlayback::from_pptx(&f.bytes()),
            Err(DeckError::UnknownTarget(FIRST, ObjectId(999)))
        ));

        let mut f = Fixture::standard();
        animate(
            &mut f,
            SLIDE,
            AnimationStep {
                delay_ms: 0,
                duration_ms: 600_000,
                repeat_count: 6,
                ..entrance()
            },
        );
        let deck = DeckPlayback::from_pptx(&f.bytes()).unwrap();
        assert_eq!(
            deck.timeline(FIRST).unwrap().total_duration_ms(),
            MAX_DECK_DURATION_MS
        );
        animate(&mut f, "ppt/slides/slide3.xml", entrance());
        assert!(matches!(
            DeckPlayback::from_pptx(&f.bytes()),
            Err(DeckError::AnimationLimit)
        ));
    }

    #[test]
    fn oversized_notes_and_ambiguous_timing_are_refused() {
        let mut f = Fixture::standard();
        notes(&mut f, &"x".repeat(notes_handout::MAX_NOTES_BYTES + 1));
        assert!(matches!(
            DeckPlayback::from_pptx(&f.bytes()),
            Err(DeckError::Package(ReadOnlyCode::LimitExceeded))
        ));
        let mut f = Fixture::standard();
        animate(&mut f, SLIDE, entrance());
        animate(&mut f, SLIDE, entrance());
        assert!(matches!(
            DeckPlayback::from_pptx(&f.bytes()),
            Err(DeckError::Timing(FIRST, AnimationError::InvalidTiming))
        ));
    }

    #[test]
    fn inherited_namespace_and_nested_click_group_preserve_the_delay() {
        let mut f = Fixture::standard();
        f.replace(
            SLIDE,
            "</p:sld>",
            r#"
            <p:timing><p:tnLst><p:seq><p:cTn id="1"><p:childTnLst>
              <p:par><p:cTn id="2"><p:stCondLst><p:cond evt="onClick" delay="7"/></p:stCondLst>
                <p:childTnLst><p:par><p:cTn id="3" presetClass="entr"><p:childTnLst>
                  <p:set><p:cBhvr><p:cTn id="4" dur="10"/>
                    <p:tgtEl><p:spTgt spid="2"/></p:tgtEl></p:cBhvr></p:set>
                </p:childTnLst></p:cTn></p:par></p:childTnLst>
              </p:cTn></p:par>
            </p:childTnLst></p:cTn></p:seq></p:tnLst></p:timing></p:sld>"#,
        );
        let deck = DeckPlayback::from_pptx(&f.bytes()).unwrap();
        assert_eq!(deck.timeline(FIRST).unwrap().total_duration_ms(), 17);
        assert!(!deck.frame_at(FIRST, 1, 6).unwrap().is_visible(TITLE));
        assert!(deck.frame_at(FIRST, 1, 7).unwrap().is_visible(TITLE));
        f.replace(SLIDE, "<p:timing>", "<p:extLst><p:timing>");
        f.replace(SLIDE, "</p:timing>", "</p:timing></p:extLst>");
        assert!(matches!(
            DeckPlayback::from_pptx(&f.bytes()),
            Err(DeckError::Timing(FIRST, AnimationError::InvalidTiming))
        ));
    }

    #[test]
    fn moves_and_edits_share_the_diff_budget() {
        let mut diff = DeckDiff::default();
        for id in 1..=u32::try_from(MAX_DIFF_ENTRIES).unwrap() {
            diff.changes
                .insert(Target::Element(FIRST, ObjectId(id)), Change::Modified);
        }
        let mut diff = bounded_diff(diff).unwrap();
        diff.reordered
            .insert(Target::Element(FIRST, TITLE), Reorder { from: 0, to: 1 });
        assert_eq!(bounded_diff(diff), Err(DeckError::DiffLimit));
    }
}
