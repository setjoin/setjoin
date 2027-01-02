//! Public value types and the read-only/editable admission model for the
//! narrow `.pptx` slice. `parse_state` is the single source of truth for both
//! opening and post-edit validation.
use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use roxmltree::Node;
use sha2::{Digest, Sha256};

use crate::archive::Entries;
use crate::ooxml::{
    child, children_named, element_children, element_label, has_non_whitespace_text, is_el,
    parse_xml, part_text, P14_NS, PKG_REL_NS, PM_NS, R_NS, SECTION_EXT_URI,
};
use crate::slide::{self, ParsedShape};
use crate::transition::SlideTransition;

pub(crate) const SLIDE_SIZE_RANGE: std::ops::RangeInclusive<i64> = 914_400..=51_206_400;
pub(crate) const PPTX_MAIN_CT: &str =
    "application/vnd.openxmlformats-officedocument.presentationml.presentation.main+xml";
const SLIDE_CT: &str = "application/vnd.openxmlformats-officedocument.presentationml.slide+xml";
const SLIDE_LAYOUT_CT: &str =
    "application/vnd.openxmlformats-officedocument.presentationml.slideLayout+xml";
const SLIDE_MASTER_CT: &str =
    "application/vnd.openxmlformats-officedocument.presentationml.slideMaster+xml";
const THEME_CT: &str = "application/vnd.openxmlformats-officedocument.theme+xml";
const PRES_PROPS_CT: &str =
    "application/vnd.openxmlformats-officedocument.presentationml.presProps+xml";
const PRES_PROPS_PART: &str = "ppt/presProps.xml";
const VIEW_PROPS_CT: &str =
    "application/vnd.openxmlformats-officedocument.presentationml.viewProps+xml";
const TABLE_STYLES_CT: &str =
    "application/vnd.openxmlformats-officedocument.presentationml.tableStyles+xml";
const CORE_CT: &str = "application/vnd.openxmlformats-package.core-properties+xml";
const APP_CT: &str = "application/vnd.openxmlformats-officedocument.extended-properties+xml";
const RELS_CT: &str = "application/vnd.openxmlformats-package.relationships+xml";

pub(crate) const RT_OFFICE_DOCUMENT: &str =
    "http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument";
pub(crate) const RT_CORE: &str =
    "http://schemas.openxmlformats.org/package/2006/relationships/metadata/core-properties";
pub(crate) const RT_EXTENDED: &str =
    "http://schemas.openxmlformats.org/officeDocument/2006/relationships/extended-properties";
pub(crate) const RT_SLIDE: &str =
    "http://schemas.openxmlformats.org/officeDocument/2006/relationships/slide";
pub(crate) const RT_SLIDE_LAYOUT: &str =
    "http://schemas.openxmlformats.org/officeDocument/2006/relationships/slideLayout";
pub(crate) const RT_SLIDE_MASTER: &str =
    "http://schemas.openxmlformats.org/officeDocument/2006/relationships/slideMaster";
pub(crate) const RT_THEME: &str =
    "http://schemas.openxmlformats.org/officeDocument/2006/relationships/theme";
pub(crate) const RT_PRES_PROPS: &str =
    "http://schemas.openxmlformats.org/officeDocument/2006/relationships/presProps";
pub(crate) const RT_VIEW_PROPS: &str =
    "http://schemas.openxmlformats.org/officeDocument/2006/relationships/viewProps";
pub(crate) const RT_TABLE_STYLES: &str =
    "http://schemas.openxmlformats.org/officeDocument/2006/relationships/tableStyles";

/// Stable slide identity: `p:sldId/@id` from `ppt/presentation.xml`.
///
/// The value follows a slide across reorder, hiding and text edits. Duplicating
/// a slide mints a fresh, unused `SlideId`; the source slide's ID is never
/// rewritten.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SlideId(pub u32);

impl SlideId {
    /// PowerPoint reserves IDs below 256 and the high bit for other uses.
    pub(crate) fn from_ooxml(value: u32) -> Option<Self> {
        (256..=2_147_483_647)
            .contains(&value)
            .then_some(Self(value))
    }

    pub const fn get(self) -> u32 {
        self.0
    }
}

impl fmt::Display for SlideId {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "{}", self.0)
    }
}

/// Stable object identity within one slide: `p:cNvPr/@id`.
///
/// `(SlideId, ObjectId)` addresses a top-level `p:sp`. The pair remains valid
/// across reorder, hiding, duplication of other slides and simple text edits.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ObjectId(pub u32);

impl ObjectId {
    pub const fn get(self) -> u32 {
        self.0
    }
}

impl fmt::Display for ObjectId {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "{}", self.0)
    }
}

/// Text-placeholder role written on `p:ph/@type`.
///
/// Only roles that can be represented by a text `p:sp` are admitted. Picture,
/// chart, table, SmartArt, media and image placeholders stay read-only.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PlaceholderKind {
    Title,
    Body,
    CenteredTitle,
    Subtitle,
    Date,
    Footer,
    SlideNumber,
    Header,
    Object,
}

impl PlaceholderKind {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Title => "title",
            Self::Body => "body",
            Self::CenteredTitle => "ctrTitle",
            Self::Subtitle => "subTitle",
            Self::Date => "dt",
            Self::Footer => "ftr",
            Self::SlideNumber => "sldNum",
            Self::Header => "hdr",
            Self::Object => "obj",
        }
    }

    /// Roles a new slide materializes from its layout. Date, footer, slide
    /// number and header are layout chrome and are not cloned per slide.
    pub(crate) const fn is_content(self) -> bool {
        matches!(
            self,
            Self::Title | Self::Body | Self::CenteredTitle | Self::Subtitle | Self::Object
        )
    }

    pub(crate) fn parse(raw: &str) -> Option<Self> {
        Some(match raw {
            "title" => Self::Title,
            "body" => Self::Body,
            "ctrTitle" => Self::CenteredTitle,
            "subTitle" => Self::Subtitle,
            "dt" => Self::Date,
            "ftr" => Self::Footer,
            "sldNum" => Self::SlideNumber,
            "hdr" => Self::Header,
            "obj" => Self::Object,
            _ => return None,
        })
    }
}

/// Binding of a top-level text shape to a layout/master placeholder, as
/// written in `p:nvSpPr/p:nvPr/p:ph`.
///
/// `kind` is the `type` attribute as written; `None` means the attribute is
/// omitted and PowerPoint resolves the role from the layout placeholder with
/// the same `idx`. `idx` is the `idx` attribute as written.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PlaceholderRef {
    pub kind: Option<PlaceholderKind>,
    pub idx: Option<u32>,
}

/// Machine-stable reason codes for read-only outcomes and validation failures.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ReadOnlyCode {
    Archive,
    NotPresentation,
    Encrypted,
    EncryptedOrLegacy,
    MacroEnabled,
    MalformedXml,
    UnsupportedEncoding,
    UnsupportedMarkup,
    MissingPart,
    UnsupportedPart,
    ExternalRelationship,
    BrokenRelationship,
    UnsupportedRelationship,
    MissingContentType,
    UnsupportedContentType,
    UnsupportedPresentation,
    UnsupportedSlide,
    UnsupportedExtension,
    InconsistentPresentation,
    InconsistentSections,
    LimitExceeded,
}

impl ReadOnlyCode {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Archive => "archive",
            Self::NotPresentation => "not-presentation",
            Self::Encrypted => "encrypted",
            Self::EncryptedOrLegacy => "encrypted-or-legacy",
            Self::MacroEnabled => "macro-enabled",
            Self::MalformedXml => "malformed-xml",
            Self::UnsupportedEncoding => "unsupported-encoding",
            Self::UnsupportedMarkup => "unsupported-markup",
            Self::MissingPart => "missing-part",
            Self::UnsupportedPart => "unsupported-part",
            Self::ExternalRelationship => "external-relationship",
            Self::BrokenRelationship => "broken-relationship",
            Self::UnsupportedRelationship => "unsupported-relationship",
            Self::MissingContentType => "missing-content-type",
            Self::UnsupportedContentType => "unsupported-content-type",
            Self::UnsupportedPresentation => "unsupported-presentation",
            Self::UnsupportedSlide => "unsupported-slide",
            Self::UnsupportedExtension => "unsupported-extension",
            Self::InconsistentPresentation => "inconsistent-presentation",
            Self::InconsistentSections => "inconsistent-sections",
            Self::LimitExceeded => "limit-exceeded",
        }
    }
}

impl fmt::Display for ReadOnlyCode {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.as_str())
    }
}

/// One reason the original must stay read-only. `detail` is untrusted-looking
/// diagnostic text for a human or log, never an instruction.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReadOnlyReason {
    pub code: ReadOnlyCode,
    pub detail: String,
}

impl fmt::Display for ReadOnlyReason {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "{}: {}", self.code, self.detail)
    }
}

impl std::error::Error for ReadOnlyReason {}

pub(crate) fn ro(code: ReadOnlyCode, detail: impl Into<String>) -> ReadOnlyReason {
    ReadOnlyReason {
        code,
        detail: detail.into(),
    }
}

/// Why a requested edit was refused. A refused edit never changes the document
/// and never adds a history revision.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EditError {
    UnknownSlide(SlideId),
    UnknownObject {
        slide: SlideId,
        object: ObjectId,
    },
    SlideIndexOutOfRange {
        index: usize,
        len: usize,
    },
    NoTextBody {
        slide: SlideId,
        object: ObjectId,
    },
    ParagraphIndexOutOfRange {
        slide: SlideId,
        object: ObjectId,
        index: usize,
        paragraphs: usize,
    },
    UnsupportedParagraph {
        slide: SlideId,
        object: ObjectId,
        index: usize,
        detail: String,
    },
    ParagraphRunCountMismatch {
        slide: SlideId,
        object: ObjectId,
        index: usize,
        expected: usize,
        actual: usize,
    },
    InvalidText(String),
    SlideIdSpaceExhausted,
    SlidePartSpaceExhausted,
    RelationshipIdSpaceExhausted,
    InvalidEdit(String),
    Integrity(String),
}

impl fmt::Display for EditError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnknownSlide(slide) => write!(formatter, "slide {slide} does not exist"),
            Self::UnknownObject { slide, object } => {
                write!(formatter, "slide {slide} has no top-level object {object}")
            }
            Self::SlideIndexOutOfRange { index, len } => {
                write!(formatter, "slide index {index} is out of range (len {len})")
            }
            Self::NoTextBody { slide, object } => {
                write!(formatter, "object {object} on slide {slide} has no text body")
            }
            Self::ParagraphIndexOutOfRange {
                slide,
                object,
                index,
                paragraphs,
            } => write!(
                formatter,
                "paragraph {index} is out of range for object {object} on slide {slide} ({paragraphs} paragraphs)"
            ),
            Self::UnsupportedParagraph {
                slide,
                object,
                index,
                detail,
            } => write!(
                formatter,
                "paragraph {index} of object {object} on slide {slide} is outside the text slice: {detail}"
            ),
            Self::ParagraphRunCountMismatch {
                slide,
                object,
                index,
                expected,
                actual,
            } => write!(
                formatter,
                "paragraph {index} of object {object} on slide {slide} accepts {expected} run text(s); {actual} supplied"
            ),
            Self::InvalidText(detail) => write!(formatter, "invalid text: {detail}"),
            Self::SlideIdSpaceExhausted => {
                formatter.write_str("no unused PowerPoint slide id remains")
            }
            Self::SlidePartSpaceExhausted => {
                formatter.write_str("no unused slide part number remains")
            }
            Self::RelationshipIdSpaceExhausted => {
                formatter.write_str("no unused presentation relationship id remains")
            }
            Self::InvalidEdit(detail) => write!(formatter, "invalid edit: {detail}"),
            Self::Integrity(detail) => write!(formatter, "post-edit integrity check failed: {detail}"),
        }
    }
}

impl std::error::Error for EditError {}

/// Failure to serialize the current revision to ZIP.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SaveError {
    InvalidState(ReadOnlyReason),
    Archive(String),
}

impl fmt::Display for SaveError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidState(reason) => {
                write!(formatter, "current state failed validation: {reason}")
            }
            Self::Archive(detail) => write!(formatter, "could not write the OPC archive: {detail}"),
        }
    }
}

impl std::error::Error for SaveError {}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParagraphSnapshot {
    /// Display text of the paragraph (runs, fields and breaks concatenated).
    pub text: String,
    /// True when [`crate::PresentationDocument::set_paragraph_text`] accepts
    /// this paragraph: exactly one simple run, or an empty placeholder
    /// paragraph (no runs, breaks or fields) that can receive its first run.
    pub editable: bool,
    /// True when [`crate::PresentationDocument::set_paragraph_runs`] accepts
    /// this paragraph: any number of plain text runs, including an empty
    /// paragraph (supply one text for the first run). False for paragraphs
    /// containing a field or line break.
    pub run_editable: bool,
    /// Text of each plain `a:r` in document order when the paragraph contains
    /// only plain runs. Empty for a paragraph with a field or break, for an
    /// empty paragraph, and for a paragraph whose runs are not text-only.
    /// For mixed-format paragraphs pass exactly these texts, in order, to
    /// [`crate::PresentationDocument::set_paragraph_runs`].
    pub run_texts: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ShapeSnapshot {
    pub id: ObjectId,
    pub name: String,
    /// Hidden by this shape or its root group. The editor retains paragraphs
    /// and object identity, while audience projections omit the shape.
    pub hidden: bool,
    /// Placeholder binding for a `p:sp` bound by `p:ph`; `None` for an
    /// ordinary text box.
    pub placeholder: Option<PlaceholderRef>,
    pub paragraphs: Vec<ParagraphSnapshot>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SlideSnapshot {
    /// Effective show timeline. Use [`crate::PresentationDocument::slide_animations`]
    /// for the authored steps when the show suppresses animations.
    pub animations: crate::AnimationTimeline,
    pub index: usize,
    pub id: SlideId,
    pub part: String,
    pub hidden: bool,
    pub shapes: Vec<ShapeSnapshot>,
    /// Effective show transition. [`crate::PresentationDocument::slide_transition`]
    /// retains the authored advance settings even in a manual show.
    pub transition: Option<SlideTransition>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SectionSnapshot {
    pub name: String,
    /// `p14:section/@id` when present. Section IDs are preserved, not minted.
    pub id: Option<String>,
    pub slide_ids: Vec<SlideId>,
}

/// Observable state of one revision with saved show settings applied to
/// playback. The document retains the original timings for editing and saving.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PresentationSnapshot {
    pub slides: Vec<SlideSnapshot>,
    pub sections: Vec<SectionSnapshot>,
    /// SHA-256 of every `ppt/theme/themeN.xml`, ordered by part name.
    pub theme_sha256: Vec<String>,
    /// Current history cursor. After undo to the opened revision this is 0.
    pub revision: u64,
    pub can_undo: bool,
    pub can_redo: bool,
}

pub(crate) fn numbered_part(name: &str, prefix: &str, suffix: &str) -> bool {
    name.strip_prefix(prefix)
        .and_then(|rest| rest.strip_suffix(suffix))
        .is_some_and(|digits| {
            !digits.is_empty() && digits.bytes().all(|byte| byte.is_ascii_digit())
        })
}

/// Whitelist of package parts admitted into the editable slice. Everything
/// else is read-only with `UnsupportedPart`.
pub(crate) fn is_allowed_part(name: &str) -> bool {
    match name {
        "[Content_Types].xml"
        | "_rels/.rels"
        | "ppt/presentation.xml"
        | "ppt/_rels/presentation.xml.rels"
        | PRES_PROPS_PART
        | "ppt/viewProps.xml"
        | "ppt/tableStyles.xml"
        | "docProps/core.xml"
        | "docProps/app.xml" => true,
        _ => {
            numbered_part(name, "ppt/slides/slide", ".xml")
                || numbered_part(name, "ppt/slides/_rels/slide", ".xml.rels")
                || numbered_part(name, "ppt/slideLayouts/slideLayout", ".xml")
                || numbered_part(name, "ppt/slideLayouts/_rels/slideLayout", ".xml.rels")
                || numbered_part(name, "ppt/slideMasters/slideMaster", ".xml")
                || numbered_part(name, "ppt/slideMasters/_rels/slideMaster", ".xml.rels")
                || numbered_part(name, "ppt/theme/theme", ".xml")
        }
    }
}

fn expected_content_type(part: &str) -> Option<&'static str> {
    if part.ends_with(".rels") {
        return Some(RELS_CT);
    }
    if part == "ppt/presentation.xml" {
        return Some(PPTX_MAIN_CT);
    }
    if part == "docProps/core.xml" {
        return Some(CORE_CT);
    }
    if part == "docProps/app.xml" {
        return Some(APP_CT);
    }
    if part == PRES_PROPS_PART {
        return Some(PRES_PROPS_CT);
    }
    if part == "ppt/viewProps.xml" {
        return Some(VIEW_PROPS_CT);
    }
    if part == "ppt/tableStyles.xml" {
        return Some(TABLE_STYLES_CT);
    }
    if numbered_part(part, "ppt/slides/slide", ".xml") {
        return Some(SLIDE_CT);
    }
    if numbered_part(part, "ppt/slideLayouts/slideLayout", ".xml") {
        return Some(SLIDE_LAYOUT_CT);
    }
    if numbered_part(part, "ppt/slideMasters/slideMaster", ".xml") {
        return Some(SLIDE_MASTER_CT);
    }
    if numbered_part(part, "ppt/theme/theme", ".xml") {
        return Some(THEME_CT);
    }
    None
}

fn is_macro_content_type(value: &str) -> bool {
    let lower = value.to_ascii_lowercase();
    lower.contains("macroenabled") || lower.contains("vbaproject")
}

#[derive(Debug, Clone)]
struct ContentTypes {
    defaults: BTreeMap<String, String>,
    overrides: BTreeMap<String, String>,
}

impl ContentTypes {
    fn resolve(&self, part: &str) -> Option<&str> {
        if let Some(exact) = self.overrides.get(&part.to_ascii_lowercase()) {
            return Some(exact);
        }
        let extension = part
            .rsplit_once('.')
            .map(|(_, ext)| ext.to_ascii_lowercase())?;
        self.defaults.get(&extension).map(String::as_str)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Relationship {
    pub id: String,
    pub kind: String,
    pub target: String,
    pub resolved: String,
}

pub(crate) struct SlideState {
    pub animations: crate::AnimationTimeline,
    pub id: SlideId,
    /// firstSlideNum (default 1) plus the slide's zero-based position, including hidden slides.
    pub display_number: usize,
    pub rid: String,
    pub part: String,
    pub hidden: bool,
    pub shapes: Vec<ParsedShape>,
    pub transition: Option<SlideTransition>,
    pub layout_target_raw: String,
}

pub(crate) struct SectionState {
    pub name: String,
    pub id: Option<String>,
    pub slide_ids: Vec<SlideId>,
}

pub(crate) struct ShowSettings {
    pub use_timings: bool,
    pub show_animation: bool,
}

impl Default for ShowSettings {
    fn default() -> Self {
        Self {
            use_timings: true,
            show_animation: true,
        }
    }
}

impl ShowSettings {
    fn transition(&self, slide: &SlideState) -> Option<SlideTransition> {
        let mut transition = slide.transition.clone()?;
        if !self.use_timings && transition.advance_after_ms.is_some() {
            // A timer-only slide needs a manual way forward once its timer is gone.
            transition.advance_after_ms = None;
            transition.advance_on_click = true;
        }
        Some(transition)
    }
}

pub(crate) struct PresentationState {
    show_settings: ShowSettings,
    pub slides: Vec<SlideState>,
    pub sections: Vec<SectionState>,
    pub theme_sha256: Vec<String>,
    pub layout_target_raw: String,
    pub first_layout_part: String,
    pub slide_width: i64,
    pub slide_height: i64,
    pub next_presentation_rid: Option<u32>,
    pub next_slide_number: Option<u32>,
    pub overridden_parts: BTreeSet<String>,
}

impl PresentationState {
    pub(crate) fn snapshot(
        &self,
        revision: u64,
        can_undo: bool,
        can_redo: bool,
    ) -> PresentationSnapshot {
        PresentationSnapshot {
            slides: self
                .slides
                .iter()
                .enumerate()
                .map(|(index, slide)| SlideSnapshot {
                    animations: if self.show_settings.show_animation {
                        slide.animations.clone()
                    } else {
                        crate::AnimationTimeline::default()
                    },
                    index,
                    id: slide.id,
                    part: slide.part.clone(),
                    hidden: slide.hidden,
                    shapes: slide
                        .shapes
                        .iter()
                        .map(|shape| ShapeSnapshot {
                            id: ObjectId(shape.id),
                            name: shape.name.clone(),
                            hidden: shape.hidden,
                            placeholder: shape.placeholder,
                            paragraphs: shape
                                .paragraphs
                                .iter()
                                .map(|paragraph| ParagraphSnapshot {
                                    text: paragraph.text.clone(),
                                    editable: paragraph.editable(),
                                    run_editable: paragraph.run_editable(),
                                    run_texts: paragraph.run_texts().to_vec(),
                                })
                                .collect(),
                        })
                        .collect(),
                    transition: self.show_settings.transition(slide),
                })
                .collect(),
            sections: self
                .sections
                .iter()
                .map(|section| SectionSnapshot {
                    name: section.name.clone(),
                    id: section.id.clone(),
                    slide_ids: section.slide_ids.clone(),
                })
                .collect(),
            theme_sha256: self.theme_sha256.clone(),
            revision,
            can_undo,
            can_redo,
        }
    }
}

pub(crate) fn sha256_hex(bytes: &[u8]) -> String {
    format!("{:x}", Sha256::digest(bytes))
}

fn parse_content_types(entries: &Entries) -> Result<ContentTypes, ReadOnlyReason> {
    let part = "[Content_Types].xml";
    if !entries.contains_key(part) {
        return Err(ro(
            ReadOnlyCode::NotPresentation,
            "package has no [Content_Types].xml",
        ));
    }
    let text = part_text(entries, part)?;
    let doc = parse_xml(part, text)?;
    let root = doc.root_element();
    if !(root.tag_name().name() == "Types"
        && root.tag_name().namespace() == Some(crate::ooxml::CT_NS))
    {
        return Err(ro(
            ReadOnlyCode::NotPresentation,
            "[Content_Types].xml root is not a content-types Types element",
        ));
    }
    if has_non_whitespace_text(root) {
        return Err(ro(
            ReadOnlyCode::InconsistentPresentation,
            "[Content_Types].xml contains mixed text content",
        ));
    }
    let mut defaults = BTreeMap::new();
    let mut overrides = BTreeMap::new();
    for candidate in element_children(root) {
        if is_el(candidate, crate::ooxml::CT_NS, "Default") {
            if !element_children(candidate).is_empty() {
                return Err(ro(
                    ReadOnlyCode::InconsistentPresentation,
                    "[Content_Types].xml Default element has children",
                ));
            }
            let extension = candidate
                .attribute("Extension")
                .ok_or_else(|| {
                    ro(
                        ReadOnlyCode::InconsistentPresentation,
                        "[Content_Types].xml Default has no Extension",
                    )
                })?
                .to_ascii_lowercase();
            let content_type = candidate.attribute("ContentType").ok_or_else(|| {
                ro(
                    ReadOnlyCode::InconsistentPresentation,
                    "[Content_Types].xml Default has no ContentType",
                )
            })?;
            if extension.is_empty()
                || defaults
                    .insert(extension, content_type.to_owned())
                    .is_some()
            {
                return Err(ro(
                    ReadOnlyCode::InconsistentPresentation,
                    "[Content_Types].xml has an empty or duplicate Default extension",
                ));
            }
        } else if is_el(candidate, crate::ooxml::CT_NS, "Override") {
            if !element_children(candidate).is_empty() {
                return Err(ro(
                    ReadOnlyCode::InconsistentPresentation,
                    "[Content_Types].xml Override element has children",
                ));
            }
            let part_name = candidate.attribute("PartName").ok_or_else(|| {
                ro(
                    ReadOnlyCode::InconsistentPresentation,
                    "[Content_Types].xml Override has no PartName",
                )
            })?;
            let content_type = candidate.attribute("ContentType").ok_or_else(|| {
                ro(
                    ReadOnlyCode::InconsistentPresentation,
                    "[Content_Types].xml Override has no ContentType",
                )
            })?;
            let key = part_name.strip_prefix('/').ok_or_else(|| {
                ro(
                    ReadOnlyCode::InconsistentPresentation,
                    format!("[Content_Types].xml Override PartName {part_name:?} is not absolute"),
                )
            })?;
            if key.is_empty()
                || overrides
                    .insert(key.to_ascii_lowercase(), content_type.to_owned())
                    .is_some()
            {
                return Err(ro(
                    ReadOnlyCode::InconsistentPresentation,
                    format!(
                        "[Content_Types].xml has an empty or duplicate Override for {part_name}"
                    ),
                ));
            }
        } else {
            return Err(ro(
                ReadOnlyCode::UnsupportedPresentation,
                format!(
                    "[Content_Types].xml child {} is outside the slice",
                    element_label(candidate)
                ),
            ));
        }
    }
    Ok(ContentTypes {
        defaults,
        overrides,
    })
}

fn rels_source_part(rels_part: &str) -> Option<String> {
    if rels_part == "_rels/.rels" {
        return Some(String::new());
    }
    let (directory, file) = rels_part.rsplit_once("/_rels/")?;
    let source_file = file.strip_suffix(".rels")?;
    if source_file.is_empty() {
        return None;
    }
    Some(format!("{directory}/{source_file}"))
}

fn rels_part_for(source_part: &str) -> Option<String> {
    let (directory, file) = source_part.rsplit_once('/')?;
    Some(format!("{directory}/_rels/{file}.rels"))
}

fn resolve_target(source_part: &str, target: &str) -> Option<String> {
    if target.is_empty()
        || target.contains('\\')
        || target.contains('%')
        || target.contains('?')
        || target.contains('#')
        || target.contains(':')
        || target.contains("//")
        || matches!(target.rsplit('/').next()?, "" | "." | "..")
    {
        return None;
    }
    let (base, rest) = if let Some(stripped) = target.strip_prefix('/') {
        ("", stripped)
    } else {
        (
            source_part
                .rsplit_once('/')
                .map(|(directory, _)| directory)
                .unwrap_or(""),
            target,
        )
    };
    let mut segments: Vec<&str> = if base.is_empty() {
        Vec::new()
    } else {
        base.split('/').collect()
    };
    for segment in rest.split('/') {
        match segment {
            "." => {}
            ".." => {
                segments.pop()?;
            }
            other => segments.push(other),
        }
    }
    if segments.is_empty() {
        return None;
    }
    Some(segments.join("/"))
}

fn parse_relationship_part(
    part: &str,
    text: &str,
    source_part: &str,
) -> Result<Vec<Relationship>, ReadOnlyReason> {
    let doc = parse_xml(part, text)?;
    let root = doc.root_element();
    if !(root.tag_name().name() == "Relationships"
        && root.tag_name().namespace() == Some(PKG_REL_NS))
    {
        return Err(ro(
            ReadOnlyCode::UnsupportedPresentation,
            format!("{part}: root is not a package Relationships element"),
        ));
    }
    if has_non_whitespace_text(root) {
        return Err(ro(
            ReadOnlyCode::InconsistentPresentation,
            format!("{part}: mixed text content"),
        ));
    }
    let mut relationships = Vec::new();
    let mut ids: BTreeSet<String> = BTreeSet::new();
    for candidate in element_children(root) {
        if !is_el(candidate, PKG_REL_NS, "Relationship") {
            return Err(ro(
                ReadOnlyCode::UnsupportedPresentation,
                format!(
                    "{part}: child {} is outside the slice",
                    element_label(candidate)
                ),
            ));
        }
        if !element_children(candidate).is_empty() {
            return Err(ro(
                ReadOnlyCode::InconsistentPresentation,
                format!("{part}: Relationship element has children"),
            ));
        }
        let id = candidate
            .attribute("Id")
            .filter(|id| !id.trim().is_empty())
            .ok_or_else(|| {
                ro(
                    ReadOnlyCode::InconsistentPresentation,
                    format!("{part}: Relationship has no Id"),
                )
            })?;
        let kind = candidate.attribute("Type").ok_or_else(|| {
            ro(
                ReadOnlyCode::InconsistentPresentation,
                format!("{part}: relationship {id} has no Type"),
            )
        })?;
        let target = candidate.attribute("Target").ok_or_else(|| {
            ro(
                ReadOnlyCode::InconsistentPresentation,
                format!("{part}: relationship {id} has no Target"),
            )
        })?;
        let mode = candidate.attribute("TargetMode").unwrap_or("Internal");
        if !ids.insert(id.to_owned()) {
            return Err(ro(
                ReadOnlyCode::InconsistentPresentation,
                format!("{part}: duplicate relationship Id {id}"),
            ));
        }
        if mode == "External" {
            return Err(ro(
                ReadOnlyCode::ExternalRelationship,
                format!("{part}: relationship {id} is external ({target})"),
            ));
        }
        if mode != "Internal" {
            return Err(ro(
                ReadOnlyCode::UnsupportedRelationship,
                format!("{part}: relationship {id} has unsupported TargetMode {mode:?}"),
            ));
        }
        let resolved = resolve_target(source_part, target).ok_or_else(|| {
            ro(
                ReadOnlyCode::UnsupportedRelationship,
                format!(
                    "{part}: relationship {id} target {target:?} cannot be resolved inside the package"
                ),
            )
        })?;
        relationships.push(Relationship {
            id: id.to_owned(),
            kind: kind.to_owned(),
            target: target.to_owned(),
            resolved,
        });
    }
    Ok(relationships)
}

fn parse_relationship_part_by_name(
    entries: &Entries,
    rels_part: &str,
) -> Result<Vec<Relationship>, ReadOnlyReason> {
    let source = rels_source_part(rels_part).ok_or_else(|| {
        ro(
            ReadOnlyCode::UnsupportedPresentation,
            format!("{rels_part}: not a recognised relationship part"),
        )
    })?;
    let text = part_text(entries, rels_part)?;
    parse_relationship_part(rels_part, text, &source)
}

fn validate_part_root<'a>(
    entries: &'a Entries,
    part: &str,
    namespace: &str,
    local: &str,
) -> Result<roxmltree::Document<'a>, ReadOnlyReason> {
    let text = part_text(entries, part)?;
    let doc = parse_xml(part, text)?;
    let root = doc.root_element();
    if !is_el(root, namespace, local) {
        return Err(ro(
            ReadOnlyCode::UnsupportedPresentation,
            format!(
                "{part}: root element {} is not {namespace} {local}",
                element_label(root)
            ),
        ));
    }
    Ok(doc)
}

fn validate_master_or_layout_id(
    entry: Node<'_, '_>,
    ids: &mut BTreeSet<u32>,
) -> Result<(), ReadOnlyReason> {
    let Some(raw) = entry.attribute("id") else {
        return Ok(());
    };
    let Ok(id @ 2_147_483_648..) = raw.trim_ascii().parse::<u32>() else {
        return Err(ro(
            ReadOnlyCode::UnsupportedPresentation,
            format!("{} has an invalid numeric id", element_label(entry)),
        ));
    };
    if !ids.insert(id) {
        return Err(ro(
            ReadOnlyCode::InconsistentPresentation,
            format!("duplicate {} id {id}", element_label(entry)),
        ));
    }
    Ok(())
}

fn validate_master_layouts(
    part: &str,
    root: Node<'_, '_>,
    layout_rels: &BTreeMap<&str, &str>,
) -> Result<(), ReadOnlyReason> {
    let lists = children_named(root, PM_NS, "sldLayoutIdLst");
    let Some(&list) = lists.first() else {
        return Ok(());
    };
    if lists.len() != 1 || has_non_whitespace_text(list) {
        return Err(ro(
            ReadOnlyCode::UnsupportedPresentation,
            format!("{part}: duplicate or malformed p:sldLayoutIdLst"),
        ));
    }

    let mut seen = BTreeSet::new();
    let mut layout_ids = BTreeSet::new();
    for entry in element_children(list) {
        if !is_el(entry, PM_NS, "sldLayoutId") || has_non_whitespace_text(entry) {
            return Err(ro(
                ReadOnlyCode::UnsupportedPresentation,
                format!(
                    "{part}: invalid p:sldLayoutIdLst child {}",
                    element_label(entry)
                ),
            ));
        }
        validate_master_or_layout_id(entry, &mut layout_ids)?;
        let rid = entry
            .attribute((R_NS, "id"))
            .filter(|id| !id.trim().is_empty())
            .ok_or_else(|| {
                ro(
                    ReadOnlyCode::UnsupportedPresentation,
                    format!("{part}: p:sldLayoutId has no r:id"),
                )
            })?;
        let &target = layout_rels.get(rid).ok_or_else(|| {
            ro(
                ReadOnlyCode::InconsistentPresentation,
                format!("{part}: p:sldLayoutId r:id {rid} has no slideLayout relationship"),
            )
        })?;
        // Also reject distinct relationship IDs that alias the same layout.
        if !seen.insert(target) {
            return Err(ro(
                ReadOnlyCode::InconsistentPresentation,
                format!("{part}: p:sldLayoutId r:id {rid} repeats layout {target}"),
            ));
        }
    }
    Ok(())
}

fn presentation_show_settings(
    entries: &Entries,
    relationships: &[Relationship],
) -> Result<ShowSettings, ReadOnlyReason> {
    let mut links = relationships.iter().filter(|rel| rel.kind == RT_PRES_PROPS);
    let link = links.next();
    if links.next().is_some() || link.is_some_and(|rel| rel.resolved != PRES_PROPS_PART) {
        return Err(ro(
            ReadOnlyCode::UnsupportedRelationship,
            "expected at most one presProps relationship targeting ppt/presProps.xml",
        ));
    }
    if !entries.contains_key(PRES_PROPS_PART) {
        return Ok(ShowSettings::default());
    }
    let doc = parse_xml(PRES_PROPS_PART, part_text(entries, PRES_PROPS_PART)?)?;
    // Unlinked parts must still pass XML admission but cannot control playback.
    if link.is_none() {
        return Ok(ShowSettings::default());
    }
    parse_show_settings(doc.root_element())
}

/// Read only the direct PresentationML settings of a linked properties part.
pub(crate) fn parse_show_settings(root: Node<'_, '_>) -> Result<ShowSettings, ReadOnlyReason> {
    if !is_el(root, PM_NS, "presentationPr") {
        return Err(ro(
            ReadOnlyCode::UnsupportedPresentation,
            "ppt/presProps.xml: expected p:presentationPr",
        ));
    }
    let mut shows = root.children().filter(|node| is_el(*node, PM_NS, "showPr"));
    let Some(show) = shows.next() else {
        return Ok(ShowSettings::default());
    };
    if shows.next().is_some() {
        return Err(ro(
            ReadOnlyCode::UnsupportedPresentation,
            "ppt/presProps.xml: duplicate p:showPr",
        ));
    }
    let flag = |name: &str| {
        crate::transition::parse_bool(show.attribute(name).unwrap_or("true")).ok_or_else(|| {
            ro(
                ReadOnlyCode::UnsupportedPresentation,
                format!("ppt/presProps.xml: p:showPr/@{name} is not a boolean"),
            )
        })
    };
    Ok(ShowSettings {
        use_timings: flag("useTimings")?,
        show_animation: flag("showAnimation")?,
    })
}

fn next_presentation_rid(relationships: &[Relationship]) -> Option<u32> {
    let used: BTreeSet<&str> = relationships.iter().map(|rel| rel.id.as_str()).collect();
    let mut next: u32 = 1;
    loop {
        if !used.contains(format!("rId{next}").as_str()) {
            return Some(next);
        }
        next = next.checked_add(1)?;
    }
}

fn next_slide_number(entries: &Entries, content_types: &ContentTypes) -> Option<u32> {
    let mut number: u32 = 1;
    loop {
        let part = format!("ppt/slides/slide{number}.xml");
        let rels = format!("ppt/slides/_rels/slide{number}.xml.rels");
        if !entries.contains_key(&part)
            && !entries.contains_key(&rels)
            && !content_types.overrides.contains_key(&part)
            && content_types
                .overrides
                .get(&rels)
                .is_none_or(|kind| kind == RELS_CT)
        {
            return Some(number);
        }
        number = number.checked_add(1)?;
    }
}

fn parse_section_list(
    list: Node<'_, '_>,
    slide_ids: &BTreeSet<SlideId>,
) -> Result<Vec<SectionState>, ReadOnlyReason> {
    if has_non_whitespace_text(list) {
        return Err(ro(
            ReadOnlyCode::InconsistentSections,
            "p14:sectionLst contains mixed text content",
        ));
    }
    let mut sections = Vec::new();
    for section in element_children(list) {
        if !is_el(section, P14_NS, "section") {
            return Err(ro(
                ReadOnlyCode::InconsistentSections,
                format!(
                    "p14:sectionLst child {} is outside the slice",
                    element_label(section)
                ),
            ));
        }
        if has_non_whitespace_text(section) {
            return Err(ro(
                ReadOnlyCode::InconsistentSections,
                "p14:section contains mixed text content",
            ));
        }
        let name = section.attribute("name").unwrap_or("").to_owned();
        let id = section.attribute("id").map(str::to_owned);
        let kids = element_children(section);
        if kids.len() != 1 || !is_el(kids[0], P14_NS, "sldIdLst") {
            return Err(ro(
                ReadOnlyCode::InconsistentSections,
                format!("section {name:?} must contain exactly one p14:sldIdLst"),
            ));
        }
        let id_list = kids[0];
        if has_non_whitespace_text(id_list) {
            return Err(ro(
                ReadOnlyCode::InconsistentSections,
                format!("section {name:?} p14:sldIdLst contains mixed text content"),
            ));
        }
        let mut section_slide_ids = Vec::new();
        for candidate in element_children(id_list) {
            if !is_el(candidate, P14_NS, "sldId") || !element_children(candidate).is_empty() {
                return Err(ro(
                    ReadOnlyCode::InconsistentSections,
                    format!(
                        "section {name:?} contains {} instead of p14:sldId",
                        element_label(candidate)
                    ),
                ));
            }
            let raw = candidate.attribute("id").ok_or_else(|| {
                ro(
                    ReadOnlyCode::InconsistentSections,
                    format!("section {name:?} p14:sldId has no id"),
                )
            })?;
            if has_non_whitespace_text(candidate) || candidate.attributes().len() != 1 {
                return Err(ro(
                    ReadOnlyCode::InconsistentSections,
                    "p14:sldId contains data that section edits cannot preserve",
                ));
            }
            let numeric: u32 = raw.parse().map_err(|_| {
                ro(
                    ReadOnlyCode::InconsistentSections,
                    format!("section {name:?} p14:sldId id {raw:?} is not an integer"),
                )
            })?;
            let slide_id = SlideId(numeric);
            if !slide_ids.contains(&slide_id) {
                return Err(ro(
                    ReadOnlyCode::InconsistentSections,
                    format!("section {name:?} references unknown slide id {numeric}"),
                ));
            }
            section_slide_ids.push(slide_id);
        }
        sections.push(SectionState {
            name,
            id,
            slide_ids: section_slide_ids,
        });
    }
    Ok(sections)
}

/// Admit a package into the narrow editable slice and return its model.
/// Any refusal is a `ReadOnlyReason`; the caller still owns the original bytes.
pub(crate) fn parse_state(entries: &Entries) -> Result<PresentationState, ReadOnlyReason> {
    let content_types = parse_content_types(entries)?;

    if !entries.contains_key("_rels/.rels") {
        return Err(ro(
            ReadOnlyCode::NotPresentation,
            "package has no _rels/.rels",
        ));
    }
    let root_rels = parse_relationship_part_by_name(entries, "_rels/.rels")?;
    for rel in &root_rels {
        if !entries.contains_key(&rel.resolved) {
            return Err(ro(
                ReadOnlyCode::BrokenRelationship,
                format!(
                    "_rels/.rels: relationship {} target {} is missing",
                    rel.id, rel.resolved
                ),
            ));
        }
        if !matches!(
            rel.kind.as_str(),
            RT_OFFICE_DOCUMENT | RT_CORE | RT_EXTENDED
        ) {
            return Err(ro(
                ReadOnlyCode::UnsupportedRelationship,
                format!(
                    "_rels/.rels: relationship {} has unsupported type {}",
                    rel.id, rel.kind
                ),
            ));
        }
    }
    let office_docs: Vec<&Relationship> = root_rels
        .iter()
        .filter(|rel| rel.kind == RT_OFFICE_DOCUMENT)
        .collect();
    if office_docs.len() != 1 {
        return Err(ro(
            ReadOnlyCode::NotPresentation,
            "_rels/.rels must contain exactly one officeDocument relationship",
        ));
    }
    let office_document = office_docs[0];
    if office_document.resolved != "ppt/presentation.xml" {
        return Err(ro(
            ReadOnlyCode::NotPresentation,
            format!(
                "officeDocument target {} is not ppt/presentation.xml",
                office_document.resolved
            ),
        ));
    }

    let main_content_type = content_types
        .resolve("ppt/presentation.xml")
        .ok_or_else(|| {
            ro(
                ReadOnlyCode::NotPresentation,
                "ppt/presentation.xml has no content type",
            )
        })?;
    if is_macro_content_type(main_content_type) {
        return Err(ro(
            ReadOnlyCode::MacroEnabled,
            format!("presentation main content type is macro-enabled: {main_content_type}"),
        ));
    }
    if main_content_type != PPTX_MAIN_CT {
        return Err(ro(
            ReadOnlyCode::NotPresentation,
            format!(
                "presentation main content type {main_content_type} is not a macro-free PPTX main part"
            ),
        ));
    }
    if let Some(part) = entries
        .keys()
        .find(|name| name.to_ascii_lowercase().ends_with("vbaproject.bin"))
    {
        return Err(ro(
            ReadOnlyCode::MacroEnabled,
            format!("package contains {part}"),
        ));
    }

    for part in entries.keys() {
        if !is_allowed_part(part) {
            return Err(ro(
                ReadOnlyCode::UnsupportedPart,
                format!("part {part} is outside the supported slice"),
            ));
        }
    }
    for part in entries.keys() {
        if let Some(expected) = expected_content_type(part) {
            match content_types.resolve(part) {
                None => {
                    return Err(ro(
                        ReadOnlyCode::MissingContentType,
                        format!("{part} has no content type"),
                    ));
                }
                Some(actual) if is_macro_content_type(actual) => {
                    return Err(ro(
                        ReadOnlyCode::MacroEnabled,
                        format!("{part} has macro-enabled content type {actual}"),
                    ));
                }
                Some(actual) if actual != expected => {
                    return Err(ro(
                        ReadOnlyCode::UnsupportedContentType,
                        format!("{part} has content type {actual}; expected {expected}"),
                    ));
                }
                Some(_) => {}
            }
        }
    }
    // Validate preserved XML here. Presentation properties are validated
    // with their relationship below before applying any show settings.
    for part in [
        "ppt/viewProps.xml",
        "ppt/tableStyles.xml",
        "docProps/core.xml",
        "docProps/app.xml",
    ] {
        if entries.contains_key(part) {
            let text = part_text(entries, part)?;
            let _parsed = parse_xml(part, text)?;
        }
    }

    for name in entries.keys() {
        if let Some(source) = rels_source_part(name) {
            if !source.is_empty() && !entries.contains_key(&source) {
                return Err(ro(
                    ReadOnlyCode::InconsistentPresentation,
                    format!("relationship part {name} has no source part {source}"),
                ));
            }
        }
    }

    let presentation_part = "ppt/presentation.xml";
    let presentation_rels_part = "ppt/_rels/presentation.xml.rels";
    let presentation_text = part_text(entries, presentation_part)?;
    let presentation_doc = parse_xml(presentation_part, presentation_text)?;
    let root = presentation_doc.root_element();
    if !is_el(root, PM_NS, "presentation") {
        return Err(ro(
            ReadOnlyCode::UnsupportedPresentation,
            format!(
                "{presentation_part}: root element {} is not p:presentation",
                element_label(root)
            ),
        ));
    }
    if has_non_whitespace_text(root) {
        return Err(ro(
            ReadOnlyCode::UnsupportedPresentation,
            format!("{presentation_part}: p:presentation contains mixed text content"),
        ));
    }

    // firstSlideNum is an OOXML xsd:int. This slice supports nonnegative numbers.
    let first_slide_number = root
        .attribute("firstSlideNum")
        .unwrap_or("1")
        .parse::<i32>()
        .ok()
        .and_then(|number| usize::try_from(number).ok())
        .ok_or_else(|| {
            ro(
                ReadOnlyCode::UnsupportedPresentation,
                "p:presentation/@firstSlideNum must be a nonnegative 32-bit signed integer",
            )
        })?;
    let presentation_rels = parse_relationship_part_by_name(entries, presentation_rels_part)?;
    for rel in &presentation_rels {
        if !entries.contains_key(&rel.resolved) {
            return Err(ro(
                ReadOnlyCode::BrokenRelationship,
                format!(
                    "{presentation_rels_part}: relationship {} target {} is missing",
                    rel.id, rel.resolved
                ),
            ));
        }
        if !matches!(
            rel.kind.as_str(),
            RT_SLIDE | RT_SLIDE_MASTER | RT_THEME | RT_PRES_PROPS | RT_VIEW_PROPS | RT_TABLE_STYLES
        ) {
            return Err(ro(
                ReadOnlyCode::UnsupportedRelationship,
                format!(
                    "{presentation_rels_part}: relationship {} has unsupported type {}",
                    rel.id, rel.kind
                ),
            ));
        }
    }

    let show_settings = presentation_show_settings(entries, &presentation_rels)?;
    let mut master_id_list: Option<Node<'_, '_>> = None;
    let mut slide_id_list: Option<Node<'_, '_>> = None;
    let mut presentation_ext_list: Option<Node<'_, '_>> = None;
    let mut slide_size = None;
    for candidate in element_children(root) {
        if is_el(candidate, PM_NS, "sldMasterIdLst") {
            if master_id_list.replace(candidate).is_some() {
                return Err(ro(
                    ReadOnlyCode::UnsupportedPresentation,
                    "duplicate p:sldMasterIdLst",
                ));
            }
        } else if is_el(candidate, PM_NS, "sldIdLst") {
            if slide_id_list.replace(candidate).is_some() {
                return Err(ro(
                    ReadOnlyCode::UnsupportedPresentation,
                    "duplicate p:sldIdLst",
                ));
            }
        } else if is_el(candidate, PM_NS, "sldSz") {
            let width = candidate
                .attribute("cx")
                .and_then(|raw| raw.parse::<i64>().ok())
                .filter(|value| SLIDE_SIZE_RANGE.contains(value));
            let height = candidate
                .attribute("cy")
                .and_then(|raw| raw.parse::<i64>().ok())
                .filter(|value| SLIDE_SIZE_RANGE.contains(value));
            match (width, height) {
                (Some(width), Some(height)) => {
                    if slide_size.replace((width, height)).is_some() {
                        return Err(ro(
                            ReadOnlyCode::UnsupportedPresentation,
                            "duplicate p:sldSz",
                        ));
                    }
                }
                _ => {
                    return Err(ro(
                        ReadOnlyCode::UnsupportedPresentation,
                        "p:sldSz must carry supported cx and cy coordinates",
                    ));
                }
            }
        } else if is_el(candidate, PM_NS, "notesSz") || is_el(candidate, PM_NS, "defaultTextStyle")
        {
            // Preserved verbatim; not interpreted by this slice.
        } else if is_el(candidate, PM_NS, "extLst") {
            if presentation_ext_list.replace(candidate).is_some() {
                return Err(ro(
                    ReadOnlyCode::UnsupportedPresentation,
                    "duplicate p:extLst",
                ));
            }
        } else {
            return Err(ro(
                ReadOnlyCode::UnsupportedPresentation,
                format!(
                    "p:presentation child {} is outside the slice",
                    element_label(candidate)
                ),
            ));
        }
    }

    let (slide_width, slide_height) = slide_size.unwrap_or((9_144_000, 6_858_000));
    let master_id_list = master_id_list.ok_or_else(|| {
        ro(
            ReadOnlyCode::UnsupportedPresentation,
            "presentation has no p:sldMasterIdLst",
        )
    })?;
    if has_non_whitespace_text(master_id_list) {
        return Err(ro(
            ReadOnlyCode::UnsupportedPresentation,
            "p:sldMasterIdLst contains mixed text content",
        ));
    }
    let mut master_rids: BTreeSet<String> = BTreeSet::new();
    let mut master_ids = BTreeSet::new();
    for candidate in element_children(master_id_list) {
        if !is_el(candidate, PM_NS, "sldMasterId") || !element_children(candidate).is_empty() {
            return Err(ro(
                ReadOnlyCode::UnsupportedPresentation,
                format!(
                    "p:sldMasterIdLst child {} is outside the slice",
                    element_label(candidate)
                ),
            ));
        }
        validate_master_or_layout_id(candidate, &mut master_ids)?;
        let rid = candidate.attribute((R_NS, "id")).ok_or_else(|| {
            ro(
                ReadOnlyCode::UnsupportedPresentation,
                "p:sldMasterId has no r:id",
            )
        })?;
        if !master_rids.insert(rid.to_owned()) {
            return Err(ro(
                ReadOnlyCode::InconsistentPresentation,
                format!("duplicate p:sldMasterId r:id {rid}"),
            ));
        }
    }
    if master_rids.is_empty() {
        return Err(ro(
            ReadOnlyCode::UnsupportedPresentation,
            "presentation has no slide master",
        ));
    }
    let mut master_parts: BTreeSet<String> = BTreeSet::new();
    for rel in presentation_rels
        .iter()
        .filter(|rel| rel.kind == RT_SLIDE_MASTER)
    {
        if !master_rids.contains(&rel.id) {
            return Err(ro(
                ReadOnlyCode::InconsistentPresentation,
                format!(
                    "slideMaster relationship {} is not in p:sldMasterIdLst",
                    rel.id
                ),
            ));
        }
        if !master_parts.insert(rel.resolved.clone()) {
            return Err(ro(
                ReadOnlyCode::InconsistentPresentation,
                format!("duplicate slide master part {}", rel.resolved),
            ));
        }
    }
    for rid in &master_rids {
        let rel = presentation_rels
            .iter()
            .find(|rel| &rel.id == rid)
            .ok_or_else(|| {
                ro(
                    ReadOnlyCode::InconsistentPresentation,
                    format!("p:sldMasterId r:id {rid} has no relationship"),
                )
            })?;
        if rel.kind != RT_SLIDE_MASTER {
            return Err(ro(
                ReadOnlyCode::InconsistentPresentation,
                format!(
                    "p:sldMasterId r:id {rid} points to a relationship of type {}",
                    rel.kind
                ),
            ));
        }
    }

    let slide_id_list = slide_id_list.ok_or_else(|| {
        ro(
            ReadOnlyCode::UnsupportedPresentation,
            "presentation has no p:sldIdLst",
        )
    })?;
    if has_non_whitespace_text(slide_id_list) {
        return Err(ro(
            ReadOnlyCode::UnsupportedPresentation,
            "p:sldIdLst contains mixed text content",
        ));
    }
    let mut slide_refs: Vec<(SlideId, String, String)> = Vec::new();
    let mut slide_ids: BTreeSet<SlideId> = BTreeSet::new();
    let mut slide_rids: BTreeSet<String> = BTreeSet::new();
    let mut slide_parts: BTreeSet<String> = BTreeSet::new();
    for candidate in element_children(slide_id_list) {
        if !is_el(candidate, PM_NS, "sldId") || !element_children(candidate).is_empty() {
            return Err(ro(
                ReadOnlyCode::UnsupportedPresentation,
                format!(
                    "p:sldIdLst child {} is outside the slice",
                    element_label(candidate)
                ),
            ));
        }
        let raw_id = candidate
            .attribute("id")
            .ok_or_else(|| ro(ReadOnlyCode::UnsupportedPresentation, "p:sldId has no id"))?;
        let numeric: u32 = raw_id.parse().map_err(|_| {
            ro(
                ReadOnlyCode::UnsupportedPresentation,
                format!("p:sldId id {raw_id:?} is not an integer"),
            )
        })?;
        let slide_id = SlideId::from_ooxml(numeric).ok_or_else(|| {
            ro(
                ReadOnlyCode::UnsupportedPresentation,
                format!("p:sldId id {numeric} is outside the PowerPoint slide id range"),
            )
        })?;
        if !slide_ids.insert(slide_id) {
            return Err(ro(
                ReadOnlyCode::InconsistentPresentation,
                format!("duplicate p:sldId id {numeric}"),
            ));
        }
        let rid = candidate
            .attribute((R_NS, "id"))
            .ok_or_else(|| {
                ro(
                    ReadOnlyCode::UnsupportedPresentation,
                    format!("p:sldId id {numeric} has no r:id"),
                )
            })?
            .to_owned();
        if !slide_rids.insert(rid.clone()) {
            return Err(ro(
                ReadOnlyCode::InconsistentPresentation,
                format!("duplicate p:sldId r:id {rid}"),
            ));
        }
        let rel = presentation_rels
            .iter()
            .find(|rel| rel.id == rid)
            .ok_or_else(|| {
                ro(
                    ReadOnlyCode::InconsistentPresentation,
                    format!("p:sldId r:id {rid} has no relationship"),
                )
            })?;
        if rel.kind != RT_SLIDE {
            return Err(ro(
                ReadOnlyCode::InconsistentPresentation,
                format!(
                    "p:sldId r:id {rid} points to a relationship of type {}",
                    rel.kind
                ),
            ));
        }
        if !numbered_part(&rel.resolved, "ppt/slides/slide", ".xml") {
            return Err(ro(
                ReadOnlyCode::UnsupportedRelationship,
                format!(
                    "slide relationship {rid} targets non-slide part {}",
                    rel.resolved
                ),
            ));
        }
        if !slide_parts.insert(rel.resolved.clone()) {
            return Err(ro(
                ReadOnlyCode::InconsistentPresentation,
                format!(
                    "p:sldId r:id {rid} resolves to duplicate slide part {}",
                    rel.resolved
                ),
            ));
        }
        slide_refs.push((slide_id, rid, rel.resolved.clone()));
    }
    if slide_refs.is_empty() {
        return Err(ro(
            ReadOnlyCode::UnsupportedPresentation,
            "presentation has no slides; this slice requires at least one slide and layout",
        ));
    }
    if slide_refs.len() > 1000 {
        return Err(ro(
            ReadOnlyCode::LimitExceeded,
            format!(
                "presentation has {} slides; limit is 1000",
                slide_refs.len()
            ),
        ));
    }
    let presentation_slide_rels: BTreeSet<&str> = presentation_rels
        .iter()
        .filter(|rel| rel.kind == RT_SLIDE)
        .map(|rel| rel.id.as_str())
        .collect();
    if presentation_slide_rels.len() != slide_rids.len() {
        return Err(ro(
            ReadOnlyCode::InconsistentPresentation,
            "presentation has slide relationships not referenced by p:sldIdLst",
        ));
    }
    for rel in root_rels.iter().chain(&presentation_rels) {
        let expected = match rel.kind.as_str() {
            RT_CORE => CORE_CT,
            RT_EXTENDED => APP_CT,
            RT_VIEW_PROPS => VIEW_PROPS_CT,
            RT_TABLE_STYLES => TABLE_STYLES_CT,
            RT_THEME => THEME_CT,
            _ => continue,
        };
        if expected_content_type(&rel.resolved) != Some(expected) {
            return Err(ro(
                ReadOnlyCode::UnsupportedRelationship,
                format!(
                    "relationship {} of type {} cannot target {}",
                    rel.id, rel.kind, rel.resolved
                ),
            ));
        }
    }
    let disk_slide_parts: BTreeSet<&String> = entries
        .keys()
        .filter(|name| numbered_part(name, "ppt/slides/slide", ".xml"))
        .collect();
    if disk_slide_parts.len() != slide_parts.len()
        || !disk_slide_parts
            .iter()
            .all(|part| slide_parts.contains(*part))
    {
        return Err(ro(
            ReadOnlyCode::InconsistentPresentation,
            "slide parts in the package do not match the slides referenced by presentation.xml",
        ));
    }

    let mut slides: Vec<SlideState> = Vec::with_capacity(slide_refs.len());
    let mut first_layout_part: Option<String> = None;
    for (index, (slide_id, rid, part)) in slide_refs.into_iter().enumerate() {
        let rels_part = rels_part_for(&part).ok_or_else(|| {
            ro(
                ReadOnlyCode::InconsistentPresentation,
                format!("slide part {part} has no relationship path"),
            )
        })?;
        if !entries.contains_key(&rels_part) {
            return Err(ro(
                ReadOnlyCode::MissingPart,
                format!("slide {slide_id} has no relationships part {rels_part}"),
            ));
        }
        let slide_rels = parse_relationship_part_by_name(entries, &rels_part)?;
        let mut layout_rel: Option<&Relationship> = None;
        for rel in &slide_rels {
            if !entries.contains_key(&rel.resolved) {
                return Err(ro(
                    ReadOnlyCode::BrokenRelationship,
                    format!(
                        "{rels_part}: relationship {} target {} is missing",
                        rel.id, rel.resolved
                    ),
                ));
            }
            if rel.kind != RT_SLIDE_LAYOUT {
                return Err(ro(
                    ReadOnlyCode::UnsupportedRelationship,
                    format!(
                        "{rels_part}: relationship {} of type {} is outside the text-only slide slice",
                        rel.id, rel.kind
                    ),
                ));
            }
            if layout_rel.replace(rel).is_some() {
                return Err(ro(
                    ReadOnlyCode::InconsistentPresentation,
                    format!("{rels_part}: more than one slideLayout relationship"),
                ));
            }
        }
        let layout_rel = layout_rel.ok_or_else(|| {
            ro(
                ReadOnlyCode::BrokenRelationship,
                format!("{rels_part}: no slideLayout relationship"),
            )
        })?;
        if !numbered_part(&layout_rel.resolved, "ppt/slideLayouts/slideLayout", ".xml") {
            return Err(ro(
                ReadOnlyCode::UnsupportedRelationship,
                format!(
                    "{rels_part}: layout relationship targets non-layout part {}",
                    layout_rel.resolved
                ),
            ));
        }
        let text = part_text(entries, &part)?;
        let display_number = first_slide_number
            .checked_add(index)
            .filter(|&number| i32::try_from(number).is_ok())
            .ok_or_else(|| {
                ro(
                    ReadOnlyCode::UnsupportedPresentation,
                    "p:presentation/@firstSlideNum plus slide position exceeds the supported range",
                )
            })?;
        let parsed = slide::parse_slide_with_number(&part, text, Some(display_number))?;
        if first_layout_part.is_none() {
            first_layout_part = Some(layout_rel.resolved.clone());
        }
        slides.push(SlideState {
            animations: parsed.animations,
            id: slide_id,
            display_number,
            rid,
            part,
            hidden: parsed.hidden,
            shapes: parsed.shapes,
            transition: parsed.transition,
            layout_target_raw: layout_rel.target.clone(),
        });
    }

    let layout_parts: BTreeSet<String> = entries
        .keys()
        .filter(|name| numbered_part(name, "ppt/slideLayouts/slideLayout", ".xml"))
        .cloned()
        .collect();
    let master_parts_on_disk: BTreeSet<String> = entries
        .keys()
        .filter(|name| numbered_part(name, "ppt/slideMasters/slideMaster", ".xml"))
        .cloned()
        .collect();
    let theme_parts: BTreeSet<String> = entries
        .keys()
        .filter(|name| numbered_part(name, "ppt/theme/theme", ".xml"))
        .cloned()
        .collect();
    if master_parts_on_disk.is_empty() || master_parts_on_disk != master_parts {
        return Err(ro(
            ReadOnlyCode::InconsistentPresentation,
            "slide master parts do not match p:sldMasterIdLst",
        ));
    }
    if layout_parts.is_empty() {
        return Err(ro(
            ReadOnlyCode::UnsupportedPresentation,
            "presentation has no slide layout",
        ));
    }
    if theme_parts.is_empty() {
        return Err(ro(
            ReadOnlyCode::UnsupportedPresentation,
            "presentation has no theme part",
        ));
    }
    for theme_part in &theme_parts {
        validate_part_root(entries, theme_part, crate::ooxml::A_NS, "theme")?;
    }
    let mut layout_masters = BTreeMap::new();
    for layout_part in &layout_parts {
        validate_part_root(entries, layout_part, PM_NS, "sldLayout")?;
        let rels_part = rels_part_for(layout_part).ok_or_else(|| {
            ro(
                ReadOnlyCode::InconsistentPresentation,
                format!("layout {layout_part} has no relationship path"),
            )
        })?;
        let rels = parse_relationship_part_by_name(entries, &rels_part)?;
        let mut master_rel: Option<&Relationship> = None;
        for rel in &rels {
            if !entries.contains_key(&rel.resolved) {
                return Err(ro(
                    ReadOnlyCode::BrokenRelationship,
                    format!(
                        "{rels_part}: relationship {} target {} is missing",
                        rel.id, rel.resolved
                    ),
                ));
            }
            if rel.kind != RT_SLIDE_MASTER {
                return Err(ro(
                    ReadOnlyCode::UnsupportedRelationship,
                    format!(
                        "{rels_part}: relationship {} of type {} is outside the slice",
                        rel.id, rel.kind
                    ),
                ));
            }
            if master_rel.replace(rel).is_some() {
                return Err(ro(
                    ReadOnlyCode::InconsistentPresentation,
                    format!("{rels_part}: more than one slideMaster relationship"),
                ));
            }
        }
        let master_rel = master_rel.ok_or_else(|| {
            ro(
                ReadOnlyCode::BrokenRelationship,
                format!("{rels_part}: no slideMaster relationship"),
            )
        })?;
        if !master_parts.contains(&master_rel.resolved) {
            return Err(ro(
                ReadOnlyCode::InconsistentPresentation,
                format!(
                    "{rels_part}: layout points at master {} which is not in p:sldMasterIdLst",
                    master_rel.resolved
                ),
            ));
        }
        layout_masters.insert(layout_part.as_str(), master_rel.resolved.clone());
    }

    let mut referenced_themes: BTreeSet<String> = BTreeSet::new();
    for master_part in &master_parts_on_disk {
        let master_doc = validate_part_root(entries, master_part, PM_NS, "sldMaster")?;
        let rels_part = rels_part_for(master_part).ok_or_else(|| {
            ro(
                ReadOnlyCode::InconsistentPresentation,
                format!("master {master_part} has no relationship path"),
            )
        })?;
        let rels = parse_relationship_part_by_name(entries, &rels_part)?;
        let mut theme_rel: Option<&Relationship> = None;
        let mut layout_rels = BTreeMap::new();
        for rel in &rels {
            if !entries.contains_key(&rel.resolved) {
                return Err(ro(
                    ReadOnlyCode::BrokenRelationship,
                    format!(
                        "{rels_part}: relationship {} target {} is missing",
                        rel.id, rel.resolved
                    ),
                ));
            }
            if rel.kind == RT_THEME {
                if theme_rel.replace(rel).is_some() {
                    return Err(ro(
                        ReadOnlyCode::InconsistentPresentation,
                        format!("{rels_part}: more than one theme relationship"),
                    ));
                }
            } else if rel.kind == RT_SLIDE_LAYOUT {
                if layout_masters.get(rel.resolved.as_str()) != Some(master_part) {
                    return Err(ro(
                        ReadOnlyCode::InconsistentPresentation,
                        format!(
                            "{rels_part}: master points at layout {} without a matching slideMaster relationship",
                            rel.resolved
                        ),
                    ));
                }
                layout_rels.insert(rel.id.as_str(), rel.resolved.as_str());
            } else {
                return Err(ro(
                    ReadOnlyCode::UnsupportedRelationship,
                    format!(
                        "{rels_part}: relationship {} of type {} is outside the slice",
                        rel.id, rel.kind
                    ),
                ));
            }
        }
        let theme_rel = theme_rel.ok_or_else(|| {
            ro(
                ReadOnlyCode::BrokenRelationship,
                format!("{rels_part}: no theme relationship"),
            )
        })?;
        if !theme_parts.contains(&theme_rel.resolved) {
            return Err(ro(
                ReadOnlyCode::InconsistentPresentation,
                format!(
                    "{rels_part}: theme target {} is not present",
                    theme_rel.resolved
                ),
            ));
        }
        referenced_themes.insert(theme_rel.resolved.clone());
        if layout_rels.is_empty() {
            return Err(ro(
                ReadOnlyCode::InconsistentPresentation,
                format!("{rels_part}: slide master has no slideLayout relationship"),
            ));
        }
        validate_master_layouts(master_part, master_doc.root_element(), &layout_rels)?;
    }
    if referenced_themes.is_empty() {
        return Err(ro(
            ReadOnlyCode::UnsupportedPresentation,
            "no slide master reaches a theme part",
        ));
    }

    let mut sections: Vec<SectionState> = Vec::new();
    if let Some(ext_list) = presentation_ext_list {
        if has_non_whitespace_text(ext_list) {
            return Err(ro(
                ReadOnlyCode::UnsupportedExtension,
                "p:extLst contains mixed text content",
            ));
        }
        let mut section_lists = 0usize;
        for ext in element_children(ext_list) {
            if !is_el(ext, PM_NS, "ext") || has_non_whitespace_text(ext) {
                return Err(ro(
                    ReadOnlyCode::UnsupportedExtension,
                    format!("p:extLst child {} is outside the slice", element_label(ext)),
                ));
            }
            let uri = ext.attribute("uri").unwrap_or("");
            if uri != SECTION_EXT_URI {
                return Err(ro(
                    ReadOnlyCode::UnsupportedExtension,
                    format!("p:ext uri {uri:?} is outside the slice"),
                ));
            }
            let kids = element_children(ext);
            if kids.len() != 1 || !is_el(kids[0], P14_NS, "sectionLst") {
                return Err(ro(
                    ReadOnlyCode::UnsupportedExtension,
                    "section extension must contain exactly one p14:sectionLst",
                ));
            }
            section_lists += 1;
            if section_lists > 1 {
                return Err(ro(
                    ReadOnlyCode::InconsistentSections,
                    "presentation has more than one p14:sectionLst",
                ));
            }
            sections = parse_section_list(kids[0], &slide_ids)?;
        }
    }
    if !sections.is_empty() {
        let mut ordered: Vec<SlideId> = Vec::new();
        for section in &sections {
            ordered.extend(section.slide_ids.iter().copied());
        }
        let expected: Vec<SlideId> = slides.iter().map(|slide| slide.id).collect();
        if ordered != expected {
            return Err(ro(
                ReadOnlyCode::InconsistentSections,
                "sections must partition the slide list in display order",
            ));
        }
        let mut section_ids: BTreeSet<&str> = BTreeSet::new();
        for section in &sections {
            if let Some(id) = &section.id {
                if !id.is_empty() && !section_ids.insert(id.as_str()) {
                    return Err(ro(
                        ReadOnlyCode::InconsistentSections,
                        format!("duplicate section id {id}"),
                    ));
                }
            }
        }
    }

    let theme_sha256: Vec<String> = theme_parts
        .iter()
        .map(|part| sha256_hex(&entries[part]))
        .collect();
    let layout_target_raw = slides
        .first()
        .map(|slide| slide.layout_target_raw.clone())
        .ok_or_else(|| {
            ro(
                ReadOnlyCode::UnsupportedPresentation,
                "presentation has no slide to provide a layout",
            )
        })?;

    Ok(PresentationState {
        show_settings,
        slides,
        sections,
        theme_sha256,
        layout_target_raw,
        first_layout_part: first_layout_part.ok_or_else(|| {
            ro(
                ReadOnlyCode::UnsupportedPresentation,
                "presentation has no slide to provide a layout",
            )
        })?,
        slide_width,
        slide_height,
        next_presentation_rid: next_presentation_rid(&presentation_rels),
        next_slide_number: next_slide_number(entries, &content_types),
        overridden_parts: content_types.overrides.into_keys().collect(),
    })
}

/// Find an existing `p:sldIdLst` / `p14:sldIdLst` node range plus its element
/// raw slices, using the same admission rules as `parse_state`. Kept here so
/// document edits and validation share the structure helpers.
pub(crate) fn slide_id_list_children(xml: &str) -> Result<SlideIdList, ReadOnlyReason> {
    let doc = parse_xml("ppt/presentation.xml", xml)?;
    let root = doc.root_element();
    let list = children_named(root, PM_NS, "sldIdLst")
        .into_iter()
        .next()
        .ok_or_else(|| {
            ro(
                ReadOnlyCode::InconsistentPresentation,
                "p:sldIdLst is missing",
            )
        })?;
    let mut children = Vec::new();
    for candidate in element_children(list) {
        let raw = xml.get(candidate.range()).ok_or_else(|| {
            ro(
                ReadOnlyCode::InconsistentPresentation,
                "p:sldId range vanished",
            )
        })?;
        let numeric = candidate
            .attribute("id")
            .and_then(|raw| raw.parse::<u32>().ok())
            .ok_or_else(|| {
                ro(
                    ReadOnlyCode::InconsistentPresentation,
                    "p:sldId id is not an integer",
                )
            })?;
        children.push((SlideId(numeric), raw.to_owned()));
    }
    Ok(SlideIdList {
        range: list.range(),
        children,
    })
}

pub(crate) struct SlideIdList {
    pub range: std::ops::Range<usize>,
    pub children: Vec<(SlideId, String)>,
}

/// One section's `p14:sldIdLst` range, in section order.
pub(crate) fn section_id_list_ranges(
    xml: &str,
) -> Result<Vec<std::ops::Range<usize>>, ReadOnlyReason> {
    let doc = parse_xml("ppt/presentation.xml", xml)?;
    let root = doc.root_element();
    let ext_list = child(root, PM_NS, "extLst").ok_or_else(|| {
        ro(
            ReadOnlyCode::InconsistentSections,
            "p:extLst disappeared while updating sections",
        )
    })?;
    let mut ranges = Vec::new();
    for ext in element_children(ext_list) {
        if !is_el(ext, PM_NS, "ext") || ext.attribute("uri") != Some(SECTION_EXT_URI) {
            continue;
        }
        for section_list in children_named(ext, P14_NS, "sectionLst") {
            for section in children_named(section_list, P14_NS, "section") {
                let lists = children_named(section, P14_NS, "sldIdLst");
                if lists.len() != 1 {
                    return Err(ro(
                        ReadOnlyCode::InconsistentSections,
                        "section does not contain exactly one p14:sldIdLst",
                    ));
                }
                ranges.push(lists[0].range());
            }
        }
    }
    Ok(ranges)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ooxml::MC_NS;
    use crate::tests::fixture::{Fixture, MASTER_PART, PRESENTATION_PART, PRESENTATION_RELS_PART};
    use crate::tests::{editable, unzip};
    use crate::{
        AnimationEffect, AnimationStartMode, AnimationStep, AnimationTimeline, FocusTarget,
        SlideshowController,
    };

    const FIRST_SLIDE: &str = "ppt/slides/slide1.xml";

    #[test]
    fn slide_number_follows_display_order_without_rewriting_the_field_cache() {
        let part = "ppt/slides/slide3.xml";
        let mut fixture = Fixture::placeholders();
        fixture.replace(part, "<a:t>3</a:t>", "<a:t>99</a:t>");
        let mut deck = editable(fixture.bytes());
        let check = |snapshot: PresentationSnapshot, index: usize, expected: &str| {
            let slide = &snapshot.slides[index];
            assert_eq!(slide.part, part);
            let field = &slide.shapes[1].paragraphs[2];
            assert_eq!(field.text, expected);
            assert!(!field.editable && !field.run_editable);
        };

        check(deck.snapshot(), 2, "3");
        deck.move_slide(2, 0).expect("move to first");
        check(deck.snapshot(), 0, "1");
        assert!(deck.undo());
        check(deck.snapshot(), 2, "3");
        assert!(deck.redo());
        check(deck.snapshot(), 0, "1");

        let bytes = deck.to_bytes().expect("save reordered deck");
        assert_eq!(unzip(&bytes)[part], fixture.entries[part]);
        check(editable(bytes).snapshot(), 0, "1");
    }

    fn numbered_fixture(start: &str) -> Fixture {
        let mut fixture = Fixture::placeholders();
        fixture.replace(
            PRESENTATION_PART,
            "<p:presentation ",
            &format!(r#"<p:presentation firstSlideNum="{start}" "#),
        );
        fixture
    }

    #[test]
    fn first_slide_number_applies_across_hidden_slides_and_reordering() {
        for (start, third) in [("0", "2"), ("10", "12"), ("2147483645", "2147483647")] {
            let mut deck = editable(numbered_fixture(start).bytes());
            let before = deck.snapshot();
            assert_eq!(before.slides[2].shapes[1].paragraphs[2].text, third);
            deck.move_slide(2, 0).expect("move numbered slide to first");
            let after = editable(deck.to_bytes().expect("save reordered deck")).snapshot();
            assert_eq!(after.slides[0].shapes[1].paragraphs[2].text, start);
        }
    }

    #[test]
    fn invalid_first_slide_number_or_display_overflow_is_read_only() {
        for start in ["", "ten", "-1", "2147483648", "2147483646"] {
            let bytes = numbered_fixture(start).bytes();
            let refused = crate::open(bytes.clone()).into_read_only().unwrap();
            assert!(
                refused.has_code(ReadOnlyCode::UnsupportedPresentation),
                "{start}"
            );
            assert_eq!(refused.original_bytes(), bytes);
        }
    }

    #[test]
    fn property_and_theme_relationships_cannot_target_a_layout() {
        for (part, target) in [
            ("_rels/.rels", "docProps/core.xml"),
            ("_rels/.rels", "docProps/app.xml"),
            (PRESENTATION_RELS_PART, "viewProps.xml"),
            (PRESENTATION_RELS_PART, "tableStyles.xml"),
            (PRESENTATION_RELS_PART, "theme/theme1.xml"),
        ] {
            let mut fixture = Fixture::standard();
            fixture.replace(
                PRESENTATION_RELS_PART,
                "</Relationships>",
                &format!(
                    r#"<Relationship Id="rId9" Type="{RT_THEME}" Target="theme/theme1.xml"/></Relationships>"#
                ),
            );
            assert!(crate::open(fixture.bytes()).is_editable());
            fixture.replace(part, target, "/ppt/slideLayouts/slideLayout1.xml");
            let bytes = fixture.bytes();
            let refused = crate::open(bytes.clone()).into_read_only().unwrap();
            assert!(refused.has_code(ReadOnlyCode::UnsupportedRelationship));
            assert_eq!(refused.original_bytes(), bytes);
        }
    }

    #[test]
    fn slide_layout_relationship_requires_a_nonblank_id() {
        use crate::ltsc_2024_transitions::{preflight_pptx, PreflightError};

        for id in ["", "  "] {
            let mut fixture = Fixture::standard();
            fixture.replace(
                "ppt/slides/_rels/slide1.xml.rels",
                r#"Id="rId1""#,
                &format!(r#"Id="{id}""#),
            );
            let bytes = fixture.bytes();
            assert_eq!(preflight_pptx(&bytes), Err(PreflightError::Relationship));
            assert_eq!(
                crate::a11y_deck_audit::audit_deck(&bytes),
                Err(ReadOnlyCode::InconsistentPresentation)
            );
            assert_eq!(
                crate::slide_diff::Deck::from_pptx(&bytes).unwrap_err().code,
                ReadOnlyCode::InconsistentPresentation
            );
            let refused = crate::open(bytes.clone()).into_read_only().unwrap();
            assert!(refused.has_code(ReadOnlyCode::InconsistentPresentation));
            assert_eq!(refused.original_bytes(), bytes);
        }
    }

    #[test]
    fn case_equivalent_layout_overrides_are_ambiguous() {
        let mut fixture = Fixture::standard();
        fixture.replace(
            "[Content_Types].xml",
            "</Types>",
            r#"<Override PartName="/ppt/slideLayouts/SLIDELAYOUT1.xml" ContentType="application/xml"/></Types>"#,
        );
        let bytes = fixture.bytes();
        let refused = crate::open(bytes.clone()).into_read_only().unwrap();
        assert!(refused.has_code(ReadOnlyCode::InconsistentPresentation));
        assert_eq!(refused.original_bytes(), bytes);
    }

    #[test]
    fn new_slide_skips_case_equivalent_reserved_override() {
        let mut fixture = Fixture::standard();
        fixture.replace(
            "[Content_Types].xml",
            "</Types>",
            r#"<Override PartName="/ppt/slides/SLIDE5.xml" ContentType="application/xml"/></Types>"#,
        );
        let mut doc = editable(fixture.bytes());
        doc.add_slide().unwrap();
        let reopened = editable(doc.to_bytes().unwrap());
        assert_eq!(reopened.snapshot().slides[4].part, "ppt/slides/slide6.xml");
    }

    #[test]
    fn new_slides_skip_conflicting_relationship_part_overrides() {
        let mut fixture = Fixture::standard();
        fixture.replace(
            "[Content_Types].xml",
            "</Types>",
            r#"<Override PartName="/ppt/slides/_rels/SLIDE5.xml.rels" ContentType="application/xml"/></Types>"#,
        );
        let mut doc = editable(fixture.bytes());
        doc.add_slide().unwrap();
        let reopened = editable(doc.to_bytes().unwrap());
        assert_eq!(reopened.snapshot().slides[4].part, "ppt/slides/slide6.xml");
        assert!(doc.undo());
        doc.duplicate_slide(SlideId(256)).unwrap();
        let reopened = editable(doc.to_bytes().unwrap());
        assert_eq!(reopened.snapshot().slides[1].part, "ppt/slides/slide6.xml");
    }

    #[test]
    fn master_and_layout_ids_use_the_upper_unsigned_range() {
        for (part, old) in [
            (PRESENTATION_PART, "2147483648"),
            (MASTER_PART, "2147483649"),
        ] {
            for id in ["2147483647", "4294967296", "bad", "4294967295"] {
                let mut fixture = Fixture::standard();
                fixture.replace(part, old, id);
                let bytes = fixture.bytes();
                if id == "4294967295" {
                    assert!(crate::open(bytes).is_editable());
                } else {
                    let refused = crate::open(bytes.clone()).into_read_only().unwrap();
                    assert!(refused.has_code(ReadOnlyCode::UnsupportedPresentation));
                    assert_eq!(refused.original_bytes(), bytes);
                }
            }
        }
    }

    #[test]
    fn distinct_master_relationships_cannot_alias_one_part() {
        let mut fixture = Fixture::standard();
        fixture.replace(
            PRESENTATION_PART,
            "</p:sldMasterIdLst>",
            r#"<p:sldMasterId id="2147483650" r:id="rId9"/></p:sldMasterIdLst>"#,
        );
        fixture.replace(
            PRESENTATION_RELS_PART,
            "</Relationships>",
            &format!(
                r#"<Relationship Id="rId9" Type="{RT_SLIDE_MASTER}" Target="/{MASTER_PART}"/></Relationships>"#
            ),
        );
        let bytes = fixture.bytes();
        let refused = crate::open(bytes.clone()).into_read_only().unwrap();
        assert!(refused.has_code(ReadOnlyCode::InconsistentPresentation));
        assert_eq!(refused.original_bytes(), bytes);
    }

    #[test]
    fn master_layout_entries_require_distinct_layout_relationships() {
        // The master already lists rId1 (layout). Its rId2 targets the theme.
        for (attribute, code) in [
            ("", ReadOnlyCode::UnsupportedPresentation),
            (r#"r:id="missing""#, ReadOnlyCode::InconsistentPresentation),
            (r#"r:id="rId1""#, ReadOnlyCode::InconsistentPresentation),
            (r#"r:id="rId2""#, ReadOnlyCode::InconsistentPresentation),
        ] {
            let mut fixture = Fixture::standard();
            fixture.replace(
                MASTER_PART,
                "</p:sldLayoutIdLst>",
                &format!(r#"<p:sldLayoutId id="2147483650" {attribute}/></p:sldLayoutIdLst>"#),
            );
            let bytes = fixture.bytes();
            let refused = crate::open(bytes.clone()).into_read_only().unwrap();
            assert!(refused.has_code(code), "{attribute}");
            assert_eq!(refused.original_bytes(), bytes);
        }
    }

    fn show_fixture(properties: &str) -> Fixture {
        let mut fixture = Fixture::standard();
        fixture.set(
            PRES_PROPS_PART,
            format!(r#"<p:presentationPr xmlns:p="{PM_NS}">{properties}</p:presentationPr>"#),
        );
        fixture
    }

    fn timed_fixture(properties: &str) -> (Fixture, AnimationTimeline) {
        let mut fixture = show_fixture(properties);
        let timeline = AnimationTimeline::new(vec![AnimationStep {
            target: ObjectId(2),
            effect: AnimationEffect::Fade,
            start: AnimationStartMode::WithPrevious,
            delay_ms: 0,
            duration_ms: 100,
            repeat_count: 1,
        }])
        .unwrap();
        fixture.replace(
            FIRST_SLIDE,
            "</p:sld>",
            &format!(
                r#"<p:transition advClick="0" advTm="50"><p:fade/></p:transition>{}</p:sld>"#,
                timeline.to_xml()
            ),
        );
        (fixture, timeline)
    }

    #[test]
    fn slide_transitions_must_precede_animation_timing() {
        let (_, timeline) = timed_fixture("");
        let timing = timeline.to_xml();
        for transition in [
            "<p:transition/>".to_owned(),
            format!(
                r#"<mc:AlternateContent xmlns:mc="{MC_NS}" xmlns:p14="{P14_NS}"><mc:Choice Requires="p14"><p:transition/></mc:Choice><mc:Fallback><p:transition/></mc:Fallback></mc:AlternateContent>"#
            ),
        ] {
            let mut fixture = Fixture::standard();
            fixture.replace(
                FIRST_SLIDE,
                "</p:sld>",
                &format!("{transition}{timing}</p:sld>"),
            );
            assert!(crate::open(fixture.bytes()).is_editable());
            fixture.replace(
                FIRST_SLIDE,
                &format!("{transition}{timing}"),
                &format!("{timing}{transition}"),
            );
            let bytes = fixture.bytes();
            let refused = crate::open(bytes.clone()).into_read_only().unwrap();
            assert!(refused.has_code(ReadOnlyCode::UnsupportedSlide));
            assert_eq!(refused.original_bytes(), bytes);
        }
    }

    #[test]
    fn manual_show_suppresses_playback_but_preserves_authored_timing() {
        let (fixture, timeline) = timed_fixture(r#"<p:showPr useTimings="0" showAnimation="0"/>"#);
        let mut document = editable(fixture.bytes());
        document.add_slide().unwrap();
        let bytes = document.to_bytes().unwrap();
        let saved = unzip(&bytes);
        assert_eq!(saved[FIRST_SLIDE], fixture.entries[FIRST_SLIDE]);
        assert_eq!(saved[PRES_PROPS_PART], fixture.entries[PRES_PROPS_PART]);

        let reopened = editable(bytes);
        let first = SlideId(256);
        assert_eq!(reopened.slide_animations(first).unwrap(), timeline);
        let authored = reopened.slide_transition(first).unwrap().unwrap();
        assert_eq!(authored.advance_after_ms, Some(50));
        assert!(!authored.advance_on_click);

        let snapshot = reopened.snapshot();
        let transition = snapshot.slides[0].transition.as_ref().unwrap();
        assert_eq!(transition.effect, authored.effect);
        assert_eq!(transition.advance_after_ms, None);
        assert!(transition.advance_on_click);
        assert!(snapshot.slides[0].animations.steps().is_empty());
        let mut show = SlideshowController::from_snapshot(&snapshot, FocusTarget::new("test"));
        show.enter_fullscreen().unwrap();
        show.tick(std::time::Duration::from_secs(5));
        assert_eq!(show.current_slide_id(), Some(first));
        assert!(show.animations().starts().is_empty());
        show.manual_click().unwrap();
        assert_eq!(show.current_slide_id(), Some(SlideId(258)));
    }

    #[test]
    fn show_flags_default_independently_and_ignore_extension_markup() {
        for (properties, delay, steps) in [
            ("", Some(50), 1),
            ("<p:showPr/>", Some(50), 1),
            (r#"<p:showPr useTimings="false"/>"#, None, 1),
            (r#"<p:showPr showAnimation="false"/>"#, Some(50), 0),
            (
                r#"<p:extLst><p:showPr useTimings="0"/></p:extLst>"#,
                Some(50),
                1,
            ),
            (
                r#"<x:showPr xmlns:x="urn:test" showAnimation="0"/>"#,
                Some(50),
                1,
            ),
        ] {
            let (fixture, _) = timed_fixture(properties);
            let snapshot = editable(fixture.bytes()).snapshot();
            let slide = &snapshot.slides[0];
            let transition = slide.transition.as_ref().unwrap();
            assert_eq!(transition.advance_after_ms, delay, "{properties}");
            assert_eq!(transition.advance_on_click, delay.is_none(), "{properties}");
            assert_eq!(slide.animations.steps().len(), steps, "{properties}");
        }
    }

    #[test]
    fn suppressed_animations_still_require_valid_targets() {
        let (mut fixture, _) = timed_fixture(r#"<p:showPr showAnimation="0"/>"#);
        fixture.replace(FIRST_SLIDE, r#"spid="2""#, r#"spid="999""#);
        let bytes = fixture.bytes();
        let refused = crate::open(bytes.clone()).into_read_only().unwrap();
        assert!(refused.has_code(ReadOnlyCode::UnsupportedSlide));
        assert_eq!(refused.original_bytes(), bytes);
    }

    #[test]
    fn invalid_show_settings_are_read_only_and_recoverable() {
        for properties in [
            r#"<p:showPr useTimings="maybe"/>"#,
            r#"<p:showPr showAnimation="2"/>"#,
            "<p:showPr/><p:showPr/>",
        ] {
            let bytes = show_fixture(properties).bytes();
            let refused = crate::open(bytes.clone()).into_read_only().unwrap();
            assert!(refused.has_code(ReadOnlyCode::UnsupportedPresentation));
            assert_eq!(refused.original_bytes(), bytes);
        }
    }

    #[test]
    fn relationship_source_names_reject_empty_or_missing_markers() {
        assert_eq!(rels_source_part("_rels/.rels").as_deref(), Some(""));
        assert_eq!(rels_source_part("ppt/_rels/.rels"), None);
        assert_eq!(rels_source_part("ppt/presentation.xml"), None);
        assert_eq!(rels_source_part("ppt/_rels/slide1.xml"), None);

        let entries = Entries::new();
        let reason = parse_relationship_part_by_name(&entries, "ppt/_rels/.rels")
            .expect_err("unrecognised relationship part name must fail");
        assert_eq!(reason.code, ReadOnlyCode::UnsupportedPresentation);
        assert!(reason.detail.contains("not a recognised relationship part"));
    }
}
