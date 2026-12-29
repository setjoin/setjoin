//! PowerPoint LTSC 2024 package and slideshow checks for D14 and D15.
//! These checks are independent of the editor's supported effect vocabulary.
#![forbid(unsafe_code)]

use std::collections::{BTreeMap, BTreeSet};

use roxmltree::{Document, Node};

use crate::archive::{read_archive, Entries};
use crate::model::{
    PPTX_MAIN_CT, RT_OFFICE_DOCUMENT, RT_SLIDE, RT_SLIDE_LAYOUT, RT_SLIDE_MASTER, RT_THEME,
};
use crate::ooxml::{
    children_named, has_non_whitespace_text, parse_xml, part_text, A_NS, CT_NS, PKG_REL_NS, PM_NS,
    R_NS,
};
use crate::presenter_notes_isolator::{
    check_deck_private, project_audience, ProjectionRole, MAX_SCAN_BYTES,
};
use crate::{DisplayId, OutputLayout, SlideshowDeck, SlideshowPhase, SlideshowTransition};

pub const POWERPOINT_BUILD: &str = "16.0.17932";

/// PpEntryEffect from Microsoft.Office.Interop.PowerPoint on build
/// 16.0.17932.21222, sorted by signed COM value. Includes Mixed and None.
/// Membership does not imply that an effect is a renderable slide transition.
pub const PP_ENTRY_EFFECTS: [(&str, i32); 189] = [
    ("ppEffectMixed", -2),
    ("ppEffectNone", 0),
    ("ppEffectCut", 257),
    ("ppEffectCutThroughBlack", 258),
    ("ppEffectRandom", 513),
    ("ppEffectBlindsHorizontal", 769),
    ("ppEffectBlindsVertical", 770),
    ("ppEffectCheckerboardAcross", 1025),
    ("ppEffectCheckerboardDown", 1026),
    ("ppEffectCoverLeft", 1281),
    ("ppEffectCoverUp", 1282),
    ("ppEffectCoverRight", 1283),
    ("ppEffectCoverDown", 1284),
    ("ppEffectCoverLeftUp", 1285),
    ("ppEffectCoverRightUp", 1286),
    ("ppEffectCoverLeftDown", 1287),
    ("ppEffectCoverRightDown", 1288),
    ("ppEffectDissolve", 1537),
    ("ppEffectFade", 1793),
    ("ppEffectUncoverLeft", 2049),
    ("ppEffectUncoverUp", 2050),
    ("ppEffectUncoverRight", 2051),
    ("ppEffectUncoverDown", 2052),
    ("ppEffectUncoverLeftUp", 2053),
    ("ppEffectUncoverRightUp", 2054),
    ("ppEffectUncoverLeftDown", 2055),
    ("ppEffectUncoverRightDown", 2056),
    ("ppEffectRandomBarsHorizontal", 2305),
    ("ppEffectRandomBarsVertical", 2306),
    ("ppEffectStripsUpLeft", 2561),
    ("ppEffectStripsUpRight", 2562),
    ("ppEffectStripsDownLeft", 2563),
    ("ppEffectStripsDownRight", 2564),
    ("ppEffectStripsLeftUp", 2565),
    ("ppEffectStripsRightUp", 2566),
    ("ppEffectStripsLeftDown", 2567),
    ("ppEffectStripsRightDown", 2568),
    ("ppEffectWipeLeft", 2817),
    ("ppEffectWipeUp", 2818),
    ("ppEffectWipeRight", 2819),
    ("ppEffectWipeDown", 2820),
    ("ppEffectBoxOut", 3073),
    ("ppEffectBoxIn", 3074),
    ("ppEffectFlyFromLeft", 3329),
    ("ppEffectFlyFromTop", 3330),
    ("ppEffectFlyFromRight", 3331),
    ("ppEffectFlyFromBottom", 3332),
    ("ppEffectFlyFromTopLeft", 3333),
    ("ppEffectFlyFromTopRight", 3334),
    ("ppEffectFlyFromBottomLeft", 3335),
    ("ppEffectFlyFromBottomRight", 3336),
    ("ppEffectPeekFromLeft", 3337),
    ("ppEffectPeekFromDown", 3338),
    ("ppEffectPeekFromRight", 3339),
    ("ppEffectPeekFromUp", 3340),
    ("ppEffectCrawlFromLeft", 3341),
    ("ppEffectCrawlFromUp", 3342),
    ("ppEffectCrawlFromRight", 3343),
    ("ppEffectCrawlFromDown", 3344),
    ("ppEffectZoomIn", 3345),
    ("ppEffectZoomInSlightly", 3346),
    ("ppEffectZoomOut", 3347),
    ("ppEffectZoomOutSlightly", 3348),
    ("ppEffectZoomCenter", 3349),
    ("ppEffectZoomBottom", 3350),
    ("ppEffectStretchAcross", 3351),
    ("ppEffectStretchLeft", 3352),
    ("ppEffectStretchUp", 3353),
    ("ppEffectStretchRight", 3354),
    ("ppEffectStretchDown", 3355),
    ("ppEffectSwivel", 3356),
    ("ppEffectSpiral", 3357),
    ("ppEffectSplitHorizontalOut", 3585),
    ("ppEffectSplitHorizontalIn", 3586),
    ("ppEffectSplitVerticalOut", 3587),
    ("ppEffectSplitVerticalIn", 3588),
    ("ppEffectFlashOnceFast", 3841),
    ("ppEffectFlashOnceMedium", 3842),
    ("ppEffectFlashOnceSlow", 3843),
    ("ppEffectAppear", 3844),
    ("ppEffectCircleOut", 3845),
    ("ppEffectDiamondOut", 3846),
    ("ppEffectCombHorizontal", 3847),
    ("ppEffectCombVertical", 3848),
    ("ppEffectFadeSmoothly", 3849),
    ("ppEffectNewsflash", 3850),
    ("ppEffectPlusOut", 3851),
    ("ppEffectPushDown", 3852),
    ("ppEffectPushLeft", 3853),
    ("ppEffectPushRight", 3854),
    ("ppEffectPushUp", 3855),
    ("ppEffectWedge", 3856),
    ("ppEffectWheel1Spoke", 3857),
    ("ppEffectWheel2Spokes", 3858),
    ("ppEffectWheel3Spokes", 3859),
    ("ppEffectWheel4Spokes", 3860),
    ("ppEffectWheel8Spokes", 3861),
    ("ppEffectWheelReverse1Spoke", 3862),
    ("ppEffectVortexLeft", 3863),
    ("ppEffectVortexUp", 3864),
    ("ppEffectVortexRight", 3865),
    ("ppEffectVortexDown", 3866),
    ("ppEffectRippleCenter", 3867),
    ("ppEffectRippleRightUp", 3868),
    ("ppEffectRippleLeftUp", 3869),
    ("ppEffectRippleLeftDown", 3870),
    ("ppEffectRippleRightDown", 3871),
    ("ppEffectGlitterDiamondLeft", 3872),
    ("ppEffectGlitterDiamondUp", 3873),
    ("ppEffectGlitterDiamondRight", 3874),
    ("ppEffectGlitterDiamondDown", 3875),
    ("ppEffectGlitterHexagonLeft", 3876),
    ("ppEffectGlitterHexagonUp", 3877),
    ("ppEffectGlitterHexagonRight", 3878),
    ("ppEffectGlitterHexagonDown", 3879),
    ("ppEffectGalleryLeft", 3880),
    ("ppEffectGalleryRight", 3881),
    ("ppEffectConveyorLeft", 3882),
    ("ppEffectConveyorRight", 3883),
    ("ppEffectDoorsVertical", 3884),
    ("ppEffectDoorsHorizontal", 3885),
    ("ppEffectWindowVertical", 3886),
    ("ppEffectWindowHorizontal", 3887),
    ("ppEffectWarpIn", 3888),
    ("ppEffectWarpOut", 3889),
    ("ppEffectFlyThroughIn", 3890),
    ("ppEffectFlyThroughOut", 3891),
    ("ppEffectFlyThroughInBounce", 3892),
    ("ppEffectFlyThroughOutBounce", 3893),
    ("ppEffectRevealSmoothLeft", 3894),
    ("ppEffectRevealSmoothRight", 3895),
    ("ppEffectRevealBlackLeft", 3896),
    ("ppEffectRevealBlackRight", 3897),
    ("ppEffectHoneycomb", 3898),
    ("ppEffectFerrisWheelLeft", 3899),
    ("ppEffectFerrisWheelRight", 3900),
    ("ppEffectSwitchLeft", 3901),
    ("ppEffectSwitchUp", 3902),
    ("ppEffectSwitchRight", 3903),
    ("ppEffectSwitchDown", 3904),
    ("ppEffectFlipLeft", 3905),
    ("ppEffectFlipUp", 3906),
    ("ppEffectFlipRight", 3907),
    ("ppEffectFlipDown", 3908),
    ("ppEffectFlashbulb", 3909),
    ("ppEffectShredStripsIn", 3910),
    ("ppEffectShredStripsOut", 3911),
    ("ppEffectShredRectangleIn", 3912),
    ("ppEffectShredRectangleOut", 3913),
    ("ppEffectCubeLeft", 3914),
    ("ppEffectCubeUp", 3915),
    ("ppEffectCubeRight", 3916),
    ("ppEffectCubeDown", 3917),
    ("ppEffectRotateLeft", 3918),
    ("ppEffectRotateUp", 3919),
    ("ppEffectRotateRight", 3920),
    ("ppEffectRotateDown", 3921),
    ("ppEffectBoxLeft", 3922),
    ("ppEffectBoxUp", 3923),
    ("ppEffectBoxRight", 3924),
    ("ppEffectBoxDown", 3925),
    ("ppEffectOrbitLeft", 3926),
    ("ppEffectOrbitUp", 3927),
    ("ppEffectOrbitRight", 3928),
    ("ppEffectOrbitDown", 3929),
    ("ppEffectPanLeft", 3930),
    ("ppEffectPanUp", 3931),
    ("ppEffectPanRight", 3932),
    ("ppEffectPanDown", 3933),
    ("ppEffectFallOverLeft", 3934),
    ("ppEffectFallOverRight", 3935),
    ("ppEffectDrapeLeft", 3936),
    ("ppEffectDrapeRight", 3937),
    ("ppEffectCurtains", 3938),
    ("ppEffectWindLeft", 3939),
    ("ppEffectWindRight", 3940),
    ("ppEffectPrestige", 3941),
    ("ppEffectFracture", 3942),
    ("ppEffectCrush", 3943),
    ("ppEffectPeelOffLeft", 3944),
    ("ppEffectPeelOffRight", 3945),
    ("ppEffectPageCurlSingleLeft", 3946),
    ("ppEffectPageCurlSingleRight", 3947),
    ("ppEffectPageCurlDoubleLeft", 3948),
    ("ppEffectPageCurlDoubleRight", 3949),
    ("ppEffectAirplaneLeft", 3950),
    ("ppEffectAirplaneRight", 3951),
    ("ppEffectOrigamiLeft", 3952),
    ("ppEffectOrigamiRight", 3953),
];

const MAIN: &str = "ppt/presentation.xml";
const THEME: &str = "ppt/theme/theme1.xml";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PreflightError {
    Archive,
    MissingPart,
    Xml,
    ContentType,
    Relationship,
    Size,
    GroupProperties,
}

use PreflightError::{ContentType, GroupProperties, Relationship, Size, Xml};

fn xml<'a>(
    parts: &'a Entries,
    name: &str,
    ns: &str,
    tag: &str,
) -> Result<Document<'a>, PreflightError> {
    if !parts.contains_key(name) {
        return Err(PreflightError::MissingPart);
    }
    let text = part_text(parts, name).map_err(|_| Xml)?;
    let doc = parse_xml(name, text).map_err(|_| Xml)?;
    if !doc.root_element().has_tag_name((ns, tag)) {
        return Err(Xml);
    }
    Ok(doc)
}

fn one<'a, 'i>(
    parent: Node<'a, 'i>,
    tag: &str,
    error: PreflightError,
) -> Result<Node<'a, 'i>, PreflightError> {
    match children_named(parent, PM_NS, tag).as_slice() {
        [node] => Ok(*node),
        _ => Err(error),
    }
}

fn check_tree(root: Node<'_, '_>) -> Result<(), PreflightError> {
    let common = one(root, "cSld", GroupProperties)?;
    let tree = one(common, "spTree", GroupProperties)?;
    for group in tree
        .descendants()
        .filter(|n| n.has_tag_name((PM_NS, "grpSp")) || n.has_tag_name((PM_NS, "spTree")))
    {
        one(group, "nvGrpSpPr", GroupProperties)?;
    }
    for props in tree
        .descendants()
        .filter(|n| n.has_tag_name((PM_NS, "nvGrpSpPr")))
    {
        let mut children = props.children().filter(Node::is_element);
        let identity = children.next().ok_or(GroupProperties)?;
        if has_non_whitespace_text(props)
            || !identity.has_tag_name((PM_NS, "cNvPr"))
            || identity
                .attribute("id")
                .and_then(|id| id.parse::<u32>().ok())
                .is_none_or(|id| id == 0)
            || !identity.has_attribute("name")
            || !children
                .next()
                .is_some_and(|n| n.has_tag_name((PM_NS, "cNvGrpSpPr")))
            || !children
                .next()
                .is_some_and(|n| n.has_tag_name((PM_NS, "nvPr")))
            || children.next().is_some()
        {
            return Err(GroupProperties);
        }
    }
    Ok(())
}

// Resolve only package-internal paths. Never follow a URL or leave the ZIP.
fn target(source: &str, raw: &str) -> Result<String, PreflightError> {
    if raw.contains(['\\', ':', '?', '#', '%']) || raw.len() > 2048 {
        return Err(Relationship);
    }
    let mut path = Vec::new();
    if !raw.starts_with('/') {
        if let Some((dir, _)) = source.rsplit_once('/') {
            path.extend(dir.split('/'));
        }
    }
    for segment in raw.strip_prefix('/').unwrap_or(raw).split('/') {
        match segment {
            "" => return Err(Relationship),
            "." => (),
            ".." => {
                path.pop().ok_or(Relationship)?;
            }
            _ => path.push(segment),
        }
    }
    Ok(path.join("/"))
}

struct Links(BTreeMap<String, (String, String)>);

impl Links {
    fn read(parts: &Entries, source: &str) -> Result<Self, PreflightError> {
        let name = match source.rsplit_once('/') {
            Some((dir, file)) => format!("{dir}/_rels/{file}.rels"),
            None => format!("_rels/{source}.rels"),
        };
        let doc = xml(parts, &name, PKG_REL_NS, "Relationships")?;
        let mut links = BTreeMap::new();
        let mut ids = BTreeSet::new();
        for rel in doc.root_element().children().filter(Node::is_element) {
            let id = rel.attribute("Id").ok_or(Relationship)?;
            if !rel.has_tag_name((PKG_REL_NS, "Relationship"))
                || id.trim().is_empty()
                || !ids.insert(id)
            {
                return Err(Relationship);
            }
            let kind = rel.attribute("Type").ok_or(Relationship)?;
            if !matches!(
                kind,
                RT_OFFICE_DOCUMENT | RT_THEME | RT_SLIDE | RT_SLIDE_MASTER | RT_SLIDE_LAYOUT
            ) {
                continue;
            }
            if rel.attribute("TargetMode").unwrap_or("Internal") != "Internal" {
                return Err(Relationship);
            }
            let part = target(source, rel.attribute("Target").ok_or(Relationship)?)?;
            if !parts.contains_key(&part) {
                return Err(PreflightError::MissingPart);
            }
            links.insert(id.to_owned(), (kind.to_owned(), part));
        }
        Ok(Self(links))
    }

    fn single(&self, kind: &str) -> Result<&str, PreflightError> {
        let mut matches = self.0.values().filter(|(k, _)| k == kind);
        let (_, part) = matches.next().ok_or(Relationship)?;
        if matches.next().is_some() {
            return Err(Relationship);
        }
        Ok(part)
    }

    fn listed(
        &self,
        root: Node<'_, '_>,
        list: &str,
        item: &str,
        kind: &str,
    ) -> Result<BTreeSet<&str>, PreflightError> {
        let mut result = BTreeSet::new();
        let mut slide_ids = BTreeSet::new();
        for node in one(root, list, Relationship)?
            .children()
            .filter(Node::is_element)
        {
            let id = node.attribute((R_NS, "id")).ok_or(Relationship)?;
            let (k, part) = self.0.get(id).ok_or(Relationship)?;
            if !node.has_tag_name((PM_NS, item)) || k != kind || !result.insert(part.as_str()) {
                return Err(Relationship);
            }
            if kind == RT_SLIDE {
                let slide = node
                    .attribute("id")
                    .and_then(|raw| raw.parse().ok())
                    .and_then(crate::SlideId::from_ooxml)
                    .ok_or(Relationship)?;
                if !slide_ids.insert(slide) {
                    return Err(Relationship);
                }
            }
        }
        if result.is_empty() || result.len() != self.0.values().filter(|(k, _)| k == kind).count() {
            return Err(Relationship);
        }
        Ok(result)
    }
}

/// Check the LTSC structural prerequisites in a bounded PPTX archive.
/// Follows the presentation lists and the layout → master → theme chain.
/// This is neither full schema validation nor a native reopen guarantee.
pub fn preflight_pptx(bytes: &[u8]) -> Result<(), PreflightError> {
    let parts = read_archive(bytes).map_err(|_| PreflightError::Archive)?;
    let types = xml(&parts, "[Content_Types].xml", CT_NS, "Types")?;
    let mut overrides = BTreeMap::new();
    for entry in children_named(types.root_element(), CT_NS, "Override") {
        let name = entry
            .attribute("PartName")
            .and_then(|s| s.strip_prefix('/'))
            .ok_or(ContentType)?;
        let mime = entry.attribute("ContentType").ok_or(ContentType)?;
        if overrides.insert(name.to_ascii_lowercase(), mime).is_some() {
            return Err(ContentType);
        }
    }
    let require_type = |part: &str, mime: &str| {
        if overrides.get(&part.to_ascii_lowercase()).copied() == Some(mime) {
            Ok(())
        } else {
            Err(ContentType)
        }
    };
    require_type(MAIN, PPTX_MAIN_CT)?;
    require_type(
        THEME,
        "application/vnd.openxmlformats-officedocument.theme+xml",
    )?;
    xml(&parts, THEME, A_NS, "theme")?;
    if Links::read(&parts, "")?.single(RT_OFFICE_DOCUMENT)? != MAIN {
        return Err(Relationship);
    }
    let doc = xml(&parts, MAIN, PM_NS, "presentation")?;
    let root = doc.root_element();
    for (tag, range) in [
        ("sldSz", crate::model::SLIDE_SIZE_RANGE),
        ("notesSz", 1..=27_273_042_316_900),
    ] {
        let size = one(root, tag, Size)?;
        for attr in ["cx", "cy"] {
            if size
                .attribute(attr)
                .and_then(|s| s.parse::<i64>().ok())
                .is_none_or(|v| !range.contains(&v))
            {
                return Err(Size);
            }
        }
    }
    let links = Links::read(&parts, MAIN)?;
    let mut layouts = BTreeSet::new();
    let mut themes = BTreeSet::new();
    for master in links.listed(root, "sldMasterIdLst", "sldMasterId", RT_SLIDE_MASTER)? {
        require_type(
            master,
            "application/vnd.openxmlformats-officedocument.presentationml.slideMaster+xml",
        )?;
        let doc = xml(&parts, master, PM_NS, "sldMaster")?;
        check_tree(doc.root_element())?;
        let master_links = Links::read(&parts, master)?;
        let theme = master_links.single(RT_THEME)?;
        if themes.insert(theme.to_owned()) && theme != THEME {
            require_type(
                theme,
                "application/vnd.openxmlformats-officedocument.theme+xml",
            )?;
            xml(&parts, theme, A_NS, "theme")?;
        }
        for layout in master_links.listed(
            doc.root_element(),
            "sldLayoutIdLst",
            "sldLayoutId",
            RT_SLIDE_LAYOUT,
        )? {
            require_type(
                layout,
                "application/vnd.openxmlformats-officedocument.presentationml.slideLayout+xml",
            )?;
            if !layouts.insert(layout.to_owned())
                || Links::read(&parts, layout)?.single(RT_SLIDE_MASTER)? != master
            {
                return Err(Relationship);
            }
            check_tree(xml(&parts, layout, PM_NS, "sldLayout")?.root_element())?;
        }
    }
    if !themes.contains(THEME) {
        return Err(Relationship);
    }
    for slide in links.listed(root, "sldIdLst", "sldId", RT_SLIDE)? {
        require_type(
            slide,
            "application/vnd.openxmlformats-officedocument.presentationml.slide+xml",
        )?;
        if !layouts.contains(Links::read(&parts, slide)?.single(RT_SLIDE_LAYOUT)?) {
            return Err(Relationship);
        }
        check_tree(xml(&parts, slide, PM_NS, "sld")?.root_element())?;
    }
    Ok(())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PlaybackError {
    UnsafeProjection,
    Display,
    MissingFrame,
    Audience,
    Presenter,
    Sequence,
}

/// Verify a nonempty fullscreen trace against independently confirmed display
/// IDs and a trusted deck with notes populated. Pass every controller update,
/// starting at fullscreen entry. A topology change requires a new trace.
/// Checks typed frame payloads, not pixels or the host display driver.
pub fn verify_dual_screen(
    deck: &SlideshowDeck,
    presenter_id: DisplayId,
    audience_id: DisplayId,
    trace: &[SlideshowTransition],
) -> Result<(), PlaybackError> {
    use PlaybackError::*;
    if trace.is_empty() {
        return Err(MissingFrame);
    }
    if presenter_id == audience_id {
        return Err(Display);
    }
    // Detect private text copied into public lines anywhere in the source,
    // including hidden-slide notes and text split across public runs.
    project_audience(
        ProjectionRole::Audience,
        deck,
        &BTreeMap::new(),
        crate::courseware::MAX_TEXT_BYTES,
    )
    .map_err(|_| UnsafeProjection)?;
    let mut previous = None;
    let mut scan_left = MAX_SCAN_BYTES;
    // The controller may be reused across sessions. After the first frame
    // require consecutive sequence numbers so omitted updates fail closed.
    let mut last = None;
    let mut check_sequence = |sequence: u64| {
        if sequence == 0 || last.is_some_and(|prev: u64| prev.checked_add(1) != Some(sequence)) {
            return Err(Sequence);
        }
        last = Some(sequence);
        Ok(())
    };
    let mut session = None;
    let mut preview_result = Ok(());
    for step in trace {
        let OutputLayout::DualScreen {
            presenter,
            audience,
        } = step.layout
        else {
            return Err(Display);
        };
        if presenter.id() != presenter_id
            || audience.id() != audience_id
            || step.phase != SlideshowPhase::Fullscreen
        {
            return Err(Display);
        }
        let index = step.current_slide.ok_or(MissingFrame)?;
        let source = deck.slide(index).filter(|s| !s.hidden).ok_or(Audience)?;
        let projected = step.projected_lines(deck).ok_or(Audience)?;
        let matches = |slide: &crate::AudienceSlide| {
            slide.index == index
                && slide.slide_id == source.id
                && slide.lines.iter().eq(projected.clone())
        };
        if previous.is_none_or(|prior| !step.same_build(prior)) {
            if step.audience_frames.is_empty() || step.presenter_frames.is_empty() {
                return Err(MissingFrame);
            }
            // Suppressing a middle shape can join two formerly separate
            // runs into private text that the full-deck scan did not see.
            if projected.clone().count() != source.lines.len() {
                let public: String = projected.clone().map(String::as_str).collect();
                if !public.is_empty() {
                    check_deck_private(deck, &public, &mut scan_left)
                        .map_err(|_| UnsafeProjection)?;
                }
            }
        }
        for frame in &step.audience_frames {
            if frame.destination() != audience || !frame.slide().is_some_and(matches) {
                return Err(Audience);
            }
            check_sequence(frame.sequence())?;
        }
        let expected_preview = deck
            .slides()
            .iter()
            .enumerate()
            .skip(index + 1)
            .find(|(_, slide)| !slide.hidden)
            .map(|(i, slide)| (i, slide.id, slide.lines.as_slice()));
        for frame in &step.presenter_frames {
            let meta = frame.metadata();
            if frame.destination() != presenter
                || meta.audience_display != Some(audience)
                || !meta.fullscreen
                || !matches(frame.current_slide())
                || frame.speaker_notes() != &source.notes
            {
                return Err(Presenter);
            }
            if session.is_some_and(|id| id != meta.session_serial) {
                return Err(Sequence);
            }
            let preview = frame
                .next_slide_preview()
                .map(|p| (p.index, p.slide_id, p.lines.as_slice()));
            if preview != expected_preview {
                // A later audience mismatch on the same slide takes precedence.
                preview_result = Err(Presenter);
            }
            session = Some(meta.session_serial);
            check_sequence(frame.sequence())?;
        }
        previous = Some(step);
    }
    preview_result
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tests::fixture::{Fixture, LAYOUT_PART, MASTER_PART};
    use crate::{
        DisplayEvent, FocusTarget, SlideId, SlideTransition, SlideshowController, SlideshowSlide,
        TransitionEffect,
    };
    use std::time::Duration;

    const MASTER_RELS: &str = "ppt/slideMasters/_rels/slideMaster1.xml.rels";
    const LAYOUT_RELS: &str = "ppt/slideLayouts/_rels/slideLayout1.xml.rels";

    #[test]
    fn com_inventory_is_sorted_and_includes_sentinels() {
        assert_eq!(PP_ENTRY_EFFECTS.len(), 189);
        assert!(PP_ENTRY_EFFECTS
            .windows(2)
            .all(|pair| pair[0].1 < pair[1].1));
        assert_eq!(
            PP_ENTRY_EFFECTS
                .iter()
                .map(|e| e.0)
                .collect::<BTreeSet<_>>()
                .len(),
            189
        );
        assert_eq!(PP_ENTRY_EFFECTS[0], ("ppEffectMixed", -2));
        assert_eq!(PP_ENTRY_EFFECTS[1], ("ppEffectNone", 0));
        assert_eq!(PP_ENTRY_EFFECTS[18], ("ppEffectFade", 1793));
        assert_eq!(PP_ENTRY_EFFECTS[188], ("ppEffectOrigamiRight", 3953));
    }

    #[test]
    fn accepts_standard_deck_and_absolute_theme_path() {
        let mut deck = Fixture::standard();
        assert_eq!(preflight_pptx(&deck.bytes()), Ok(()));
        deck.replace(MASTER_RELS, "../theme/theme1.xml", "/ppt/theme/theme1.xml");
        assert_eq!(preflight_pptx(&deck.bytes()), Ok(()));
    }

    #[test]
    fn rejects_invalid_archive_content_type_and_theme_root() {
        assert_eq!(preflight_pptx(b"invalid"), Err(PreflightError::Archive));
        let mut deck = Fixture::standard();
        deck.replace("[Content_Types].xml", PPTX_MAIN_CT, "application/xml");
        assert_eq!(preflight_pptx(&deck.bytes()), Err(ContentType));
        let mut deck = Fixture::standard();
        deck.set(THEME, b"<theme/>".to_vec());
        assert_eq!(preflight_pptx(&deck.bytes()), Err(Xml));
    }

    #[test]
    fn rejects_case_equivalent_slide_overrides() {
        let mut deck = Fixture::standard();
        deck.replace(
            "[Content_Types].xml",
            "</Types>",
            r#"<Override PartName="/ppt/slides/SLIDE1.xml" ContentType="application/xml"/></Types>"#,
        );
        assert_eq!(preflight_pptx(&deck.bytes()), Err(ContentType));
    }

    #[test]
    fn rejects_missing_parts_including_theme() {
        for part in [
            "[Content_Types].xml",
            MAIN,
            THEME,
            MASTER_RELS,
            LAYOUT_RELS,
            LAYOUT_PART,
            MASTER_PART,
            "ppt/slides/slide4.xml",
        ] {
            let mut deck = Fixture::standard();
            assert!(deck.entries.remove(part).is_some());
            assert_eq!(
                preflight_pptx(&deck.bytes()),
                Err(PreflightError::MissingPart),
                "{part}"
            );
        }
    }

    #[test]
    fn rejects_wrong_relationships_and_external_targets() {
        for (part, from, to) in [
            (MASTER_RELS, RT_THEME, RT_SLIDE),
            (
                MASTER_RELS,
                "../theme/theme1.xml",
                "../../../ppt/theme/theme1.xml",
            ),
            (
                MASTER_RELS,
                "Target=\"../theme",
                "TargetMode=\"External\" Target=\"../theme",
            ),
            (LAYOUT_RELS, RT_SLIDE_MASTER, RT_THEME),
            (
                "ppt/slides/_rels/slide2.xml.rels",
                RT_SLIDE_LAYOUT,
                RT_THEME,
            ),
        ] {
            let mut deck = Fixture::standard();
            deck.replace(part, from, to);
            assert_eq!(preflight_pptx(&deck.bytes()), Err(Relationship));
        }
    }

    #[test]
    fn slide_ids_must_be_present_in_range_and_unique_by_value() {
        for replacement in ["", r#"id="255""#, r#"id="2147483648""#, r#"id="0257""#] {
            let mut deck = Fixture::standard();
            deck.replace(MAIN, r#"id="256""#, replacement);
            assert_eq!(preflight_pptx(&deck.bytes()), Err(Relationship));
        }
        let mut deck = Fixture::standard();
        deck.replace(MAIN, r#"id="256""#, r#"id="2147483647""#);
        assert_eq!(preflight_pptx(&deck.bytes()), Ok(()));
    }

    #[test]
    fn slide_and_notes_dimensions_obey_their_coordinate_ranges() {
        for (original, limit, outside) in [
            ("12192000", "914400", "914399"),
            ("6858000", "51206400", "51206401"),
            ("9144000", "27273042316900", "27273042316901"),
        ] {
            let mut deck = Fixture::standard();
            deck.replace(MAIN, original, limit);
            assert_eq!(preflight_pptx(&deck.bytes()), Ok(()));
            deck.replace(MAIN, limit, outside);
            assert_eq!(preflight_pptx(&deck.bytes()), Err(Size));
        }
    }

    #[test]
    fn rejects_missing_or_invalid_dimensions() {
        for (from, to) in [
            ("p:sldSz", "p:other"),
            ("p:notesSz", "p:other"),
            ("cx=\"6858000\"", "cx=\"0\""),
        ] {
            let mut deck = Fixture::standard();
            deck.replace(MAIN, from, to);
            assert_eq!(preflight_pptx(&deck.bytes()), Err(Size));
        }
    }

    #[test]
    fn rejects_empty_or_spoofed_nonvisual_group_properties() {
        let good =
            r#"<p:nvGrpSpPr><p:cNvPr id="1" name=""/><p:cNvGrpSpPr/><p:nvPr/></p:nvGrpSpPr>"#;
        for part in [MASTER_PART, LAYOUT_PART, "ppt/slides/slide4.xml"] {
            for bad in [
                "<p:nvGrpSpPr/>".to_owned(),
                good.replace("p:cNvPr", "a:cNvPr"),
                good.replace("<p:nvPr/>", ""),
                good.replace("id=\"1\"", "id=\"0\""),
            ] {
                let mut deck = Fixture::standard();
                deck.replace(part, good, &bad);
                assert_eq!(preflight_pptx(&deck.bytes()), Err(GroupProperties));
            }
        }
    }

    const P: DisplayId = DisplayId(1);
    const A: DisplayId = DisplayId(2);
    fn deck(title: &str, notes: &str) -> SlideshowDeck {
        SlideshowDeck::new(vec![
            SlideshowSlide::new(SlideId(256), false, vec![title.into()], notes),
            SlideshowSlide::new(SlideId(257), true, vec!["Hidden".into()], "Private hidden"),
            SlideshowSlide::new(SlideId(258), false, vec!["Summary".into()], "Private end")
                .with_transition(SlideTransition::new(TransitionEffect::Fade {
                    thru_blk: false,
                })),
        ])
    }

    fn controller(deck: &SlideshowDeck) -> SlideshowController {
        let mut controller = SlideshowController::new(deck.clone(), FocusTarget::new("deck"));
        for display in [P, A] {
            controller.handle_display_event(DisplayEvent::DisplayAttached {
                display,
                primary: display == P,
            });
        }
        controller
    }

    fn playback(deck: &SlideshowDeck) -> Vec<SlideshowTransition> {
        let mut controller = controller(deck);
        vec![
            controller.enter_fullscreen().unwrap(),
            controller.next_slide().unwrap(),
            controller.tick(Duration::from_millis(100)),
            controller.previous_slide().unwrap(),
        ]
    }

    #[test]
    fn checks_exact_builds_including_duplicate_lines_static_text_and_triggered_exits() {
        use crate::{
            AnimationEffect, AnimationStartMode, AnimationStep, AnimationTimeline, ObjectId,
        };
        let mut snapshot = crate::tests::standard_deck().snapshot();
        snapshot.slides.truncate(1);
        let first = &mut snapshot.slides[0];
        first.shapes[0].paragraphs[0].text = "same".into();
        first.shapes[1].paragraphs[0].text = "same".into();
        first.shapes[1].paragraphs[1].text = "same".into();
        first.shapes[2].paragraphs[0].text = "tail".into();
        first.shapes[2].paragraphs[1].text = "static".into();
        let enter = AnimationStep {
            target: ObjectId(3),
            effect: AnimationEffect::Appear,
            start: AnimationStartMode::OnClick,
            delay_ms: 0,
            duration_ms: 10,
            repeat_count: 1,
        };
        let exit = AnimationStep {
            effect: AnimationEffect::FadeOut,
            start: AnimationStartMode::OnShapeClick(ObjectId(2)),
            ..enter.clone()
        };
        first.animations = AnimationTimeline::new(vec![enter.clone(), exit]).unwrap();
        let mut source = SlideshowDeck::from_snapshot(&snapshot);
        source.set_speaker_notes(0, "Private prompt").unwrap();
        let mut show = controller(&source);
        let mut trace = vec![
            show.enter_fullscreen().unwrap(),
            show.manual_click().unwrap(),
        ];
        assert!(show.fire_trigger(ObjectId(2)));
        trace.push(show.tick(Duration::from_millis(9)));
        // Replaying the click after the held exit gives it a strictly later
        // timestamp. At exactly 10 ms the higher-index exit would still win.
        trace.push(show.tick(Duration::from_millis(2)));
        trace.push(show.previous_slide().unwrap());
        trace.push(show.manual_click().unwrap());
        assert_eq!(verify_dual_screen(&source, P, A, &trace), Ok(()));
        assert_eq!(
            trace[0].audience_frames[0].slide().unwrap().lines,
            ["same", "tail", "static"]
        );
        assert_eq!(
            trace[1].audience_frames[0].slide().unwrap().lines,
            ["same", "same", "same", "tail", "static"]
        );
        assert_eq!(
            trace[3].audience_frames[0].slide(),
            trace[0].audience_frames[0].slide()
        );
        for step in [1, 3, 5] {
            let mut missing = trace.clone();
            missing[step].audience_frames.clear();
            assert_eq!(
                verify_dual_screen(&source, P, A, &missing),
                Err(PlaybackError::MissingFrame)
            );
            let mut missing = trace.clone();
            missing[step].presenter_frames.clear();
            assert_eq!(
                verify_dual_screen(&source, P, A, &missing),
                Err(PlaybackError::MissingFrame)
            );
        }
        // Matching sequence numbers, notes and a matching pair of surfaces
        // cannot authorize an arbitrary subset of a build.
        for forged in [
            vec!["tail", "static"],
            vec!["same", "same", "tail", "static"],
            vec!["same", "static", "tail"],
            vec!["same", "tail", "Private prompt"],
        ] {
            let mut slide = source.slides()[0].clone();
            slide.lines = forged.into_iter().map(String::from).collect();
            let other = SlideshowDeck::new(vec![slide]);
            let fake = controller(&other).enter_fullscreen().unwrap();
            let mut first = trace[0].clone();
            first.presenter_frames = fake.presenter_frames;
            assert_eq!(
                verify_dual_screen(&source, P, A, std::slice::from_ref(&first)),
                Err(PlaybackError::Presenter)
            );
            first.audience_frames = fake.audience_frames;
            assert_eq!(
                verify_dual_screen(&source, P, A, &[first]),
                Err(PlaybackError::Audience)
            );
        }
        snapshot.slides[0].animations = AnimationTimeline::new(vec![AnimationStep {
            target: ObjectId(4),
            ..enter
        }])
        .unwrap();
        let mut alternate = SlideshowDeck::from_snapshot(&snapshot);
        alternate.set_speaker_notes(0, "Private prompt").unwrap();
        let fake = controller(&alternate).enter_fullscreen().unwrap();
        assert_eq!(
            verify_dual_screen(&source, P, A, &[fake]),
            Err(PlaybackError::Audience)
        );
    }

    #[test]
    fn a_hidden_build_cannot_join_public_runs_into_a_private_note() {
        use crate::{
            AnimationEffect, AnimationStartMode, AnimationStep, AnimationTimeline, ObjectId,
        };
        let mut snapshot = crate::tests::standard_deck().snapshot();
        snapshot.slides.truncate(2);
        let first = &mut snapshot.slides[0];
        first.shapes[0].paragraphs[0].text = "North".into();
        first.shapes[2].paragraphs[0].text = "Star".into();
        first.animations = AnimationTimeline::new(vec![AnimationStep {
            target: ObjectId(3),
            effect: AnimationEffect::Fade,
            start: AnimationStartMode::OnClick,
            delay_ms: 0,
            duration_ms: 10,
            repeat_count: 1,
        }])
        .unwrap();
        let mut source = SlideshowDeck::from_snapshot(&snapshot);
        source
            .set_speaker_notes(1, "Private\u{2028}NorthStar")
            .unwrap();
        assert!(
            project_audience(ProjectionRole::Audience, &source, &BTreeMap::new(), 1024).is_ok()
        );
        let opening = controller(&source).enter_fullscreen().unwrap();
        assert_eq!(
            verify_dual_screen(&source, P, A, &[opening]),
            Err(PlaybackError::UnsafeProjection)
        );
    }

    #[test]
    fn verifies_forward_fade_timer_update_and_return_over_hidden_slide() {
        let source = deck("Title", "Private start");
        let trace = playback(&source);
        assert!(!trace[1].transition_events.is_empty());
        assert_eq!(trace[1].current_slide, Some(2));
        assert!(trace[2].audience_frames.is_empty());
        assert_eq!(verify_dual_screen(&source, P, A, &trace), Ok(()));
        assert_eq!(
            verify_dual_screen(&source, A, P, &trace),
            Err(PlaybackError::Display)
        );
        assert_eq!(
            verify_dual_screen(&source, P, P, &trace),
            Err(PlaybackError::Display)
        );
    }

    #[test]
    fn rejects_private_text_from_other_slides_even_on_first_frame() {
        for title in ["Private hidden", "Private end"] {
            let source = deck(title, "Private start");
            assert_eq!(
                verify_dual_screen(&source, P, A, &playback(&source)),
                Err(PlaybackError::UnsafeProjection)
            );
        }
    }

    #[test]
    fn detects_injected_audience_text_wrong_notes_and_missing_frames() {
        let source = deck("Title", "Private start");
        let mut trace = playback(&source);
        trace[0].audience_frames = playback(&deck("Private end", "Private start"))
            .remove(0)
            .audience_frames;
        assert_eq!(
            verify_dual_screen(&source, P, A, &trace),
            Err(PlaybackError::Audience)
        );
        let mut trace = playback(&deck("Title", "Wrong notes"));
        assert_eq!(
            verify_dual_screen(&source, P, A, &trace),
            Err(PlaybackError::Presenter)
        );
        trace = playback(&source);
        trace[1].presenter_frames.clear();
        assert_eq!(
            verify_dual_screen(&source, P, A, &trace),
            Err(PlaybackError::MissingFrame)
        );
        let mut trace = playback(&source);
        trace.remove(2);
        assert_eq!(
            verify_dual_screen(&source, P, A, &trace),
            Err(PlaybackError::Sequence)
        );
        let mut trace = playback(&source);
        trace.push(trace[0].clone());
        assert_eq!(
            verify_dual_screen(&source, P, A, &trace),
            Err(PlaybackError::Sequence)
        );
    }
}
