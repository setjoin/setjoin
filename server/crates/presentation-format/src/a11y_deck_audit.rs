//! Read-only WCAG 2.1 AA checks on PPTX bytes, including hidden slides.
//! Findings follow presentation and shape-tree order. They contain identifiers
//! and measurements only. An empty report cannot certify accessibility. In
//! particular, title uniqueness, table style flags and visual reading order
//! are review heuristics. Alt text quality still requires human judgment.
//!
//! Contrast covers DrawingML runs and fields in shapes and table cells,
//! using direct or paragraph default formatting and opaque solid colors.
//! Unspecified type size uses the stricter normal-text threshold. The slide
//! canvas defaults to white only when no slide, layout or master background
//! is declared. Overlapping objects and effects require visual inspection.
#![forbid(unsafe_code)]

use std::collections::{BTreeMap, BTreeSet};

use roxmltree::{Document, Node};

use crate::archive::{read_archive, Entries, MAX_TOTAL_UNCOMPRESSED};
use crate::master_theme::{RgbColor, ThemeColorSlot};
use crate::model::{
    numbered_part, RT_OFFICE_DOCUMENT, RT_SLIDE, RT_SLIDE_LAYOUT, RT_SLIDE_MASTER, RT_THEME,
};
use crate::ooxml::{child, is_el, parse_xml, part_text, A_NS, PKG_REL_NS, PM_NS, R_NS};
use crate::theme_color_resolve::{
    apply_transforms, contrast_ratio, resolve_slot, ColorMap, ColorTransform,
};
use crate::{ObjectId, ReadOnlyCode, SlideId, MAX_GROUP_DEPTH};

pub const MAX_SLIDES: usize = 1_000;
pub const MAX_OBJECTS_PER_SLIDE: usize = 512;
pub const MAX_OBJECTS: usize = 16_384;
pub const MAX_RUNS: usize = 100_000;
pub const MAX_FINDINGS: usize = 16_384;
const MAX_TITLE_BYTES: usize = 4_096;
const DECORATIVE_NS: &str = "http://schemas.microsoft.com/office/drawing/2017/decorative";
const INVALID: ReadOnlyCode = ReadOnlyCode::InconsistentPresentation;
const LIMIT: ReadOnlyCode = ReadOnlyCode::LimitExceeded;
type Result<T> = std::result::Result<T, ReadOnlyCode>;

#[derive(Debug, Clone, PartialEq)]
pub struct AuditReport {
    pub slides: usize,
    pub findings: Vec<Finding>,
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Finding {
    pub slide: SlideId,
    pub object: Option<ObjectId>,
    pub issue: Issue,
}

/// Run indices are zero-based within the object, including blank runs and
/// fields, in document order across paragraphs and table cells.
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum Issue {
    MissingAltText,
    DecorativeWithAltText,
    MissingTitle,
    DuplicateTitle {
        first_slide: SlideId,
    },
    AmbiguousReadingOrder,
    LowContrast {
        run: usize,
        ratio: f64,
        required: f64,
    },
    /// The foreground or backdrop needs rendering or further inheritance.
    UnresolvedContrast {
        run: usize,
    },
    MissingTableHeader,
}

fn required<'a, 'i>(node: Node<'a, 'i>, ns: &str, name: &str) -> Result<Node<'a, 'i>> {
    optional(node, ns, name)?.ok_or(INVALID)
}

fn optional<'a, 'i>(node: Node<'a, 'i>, ns: &str, name: &str) -> Result<Option<Node<'a, 'i>>> {
    let mut found = node.children().filter(|n| is_el(*n, ns, name));
    let first = found.next();
    if found.next().is_some() {
        return Err(INVALID);
    }
    Ok(first)
}

fn id(node: Node<'_, '_>) -> Result<u32> {
    node.attribute("id")
        .and_then(|s| s.parse().ok())
        .filter(|n| *n != 0)
        .ok_or(INVALID)
}

fn flag(value: Option<&str>) -> Result<bool> {
    match value {
        Some("1" | "true" | "on") => Ok(true),
        None | Some("0" | "false" | "off") => Ok(false),
        _ => Err(INVALID),
    }
}

// Shared layouts, masters and themes are charged on every visit. The fixed
// relationship chain never follows links into media, notes or external files.
struct Package<'a> {
    entries: &'a Entries,
    xml_left: usize,
}

impl<'a> Package<'a> {
    fn xml(&mut self, part: &str, ns: &str, name: &str) -> Result<Document<'a>> {
        let text = part_text(self.entries, part).map_err(|e| e.code)?;
        self.xml_left = self.xml_left.checked_sub(text.len()).ok_or(LIMIT)?;
        let doc = parse_xml(part, text).map_err(|e| e.code)?;
        if !is_el(doc.root_element(), ns, name) {
            return Err(INVALID);
        }
        Ok(doc)
    }

    fn targets(&mut self, source: &str, kind: &str) -> Result<BTreeMap<String, String>> {
        let (path, relative) = match source.rsplit_once('/') {
            None => ("_rels/.rels".to_owned(), ""),
            Some((dir, file)) => (
                format!("{dir}/_rels/{file}.rels"),
                if dir == "ppt" { "" } else { "../" },
            ),
        };
        let mut targets = BTreeMap::new();
        if !self.entries.contains_key(&path) {
            return Ok(targets);
        }
        let doc = self.xml(&path, PKG_REL_NS, "Relationships")?;
        let mut ids = BTreeSet::new();
        for rel in doc.root_element().children().filter(Node::is_element) {
            let attr = |key| {
                rel.attribute(key)
                    .filter(|s| s.len() <= 1024 && !s.trim().is_empty())
                    .ok_or(INVALID)
            };
            let key = attr("Id")?;
            if !is_el(rel, PKG_REL_NS, "Relationship") || !ids.insert(key) {
                return Err(INVALID);
            }
            if attr("Type")? != kind {
                continue;
            }
            if !matches!(rel.attribute("TargetMode"), None | Some("Internal")) {
                return Err(ReadOnlyCode::ExternalRelationship);
            }
            let raw = attr("Target")?;
            let part = if let Some(absolute) = raw.strip_prefix('/') {
                absolute.to_owned()
            } else if source.is_empty() {
                raw.to_owned()
            } else {
                format!("ppt/{}", raw.strip_prefix(relative).ok_or(INVALID)?)
            };
            let valid = match kind {
                RT_OFFICE_DOCUMENT => part == "ppt/presentation.xml",
                RT_SLIDE => numbered_part(&part, "ppt/slides/slide", ".xml"),
                RT_SLIDE_LAYOUT => numbered_part(&part, "ppt/slideLayouts/slideLayout", ".xml"),
                RT_SLIDE_MASTER => numbered_part(&part, "ppt/slideMasters/slideMaster", ".xml"),
                RT_THEME => numbered_part(&part, "ppt/theme/theme", ".xml"),
                _ => false,
            };
            if !valid || !self.entries.contains_key(&part) {
                return Err(ReadOnlyCode::BrokenRelationship);
            }
            if targets.len() >= MAX_SLIDES {
                return Err(LIMIT);
            }
            targets.insert(key.to_owned(), part);
        }
        Ok(targets)
    }

    fn parent(
        &mut self,
        source: &str,
        kind: &str,
        ns: &str,
        name: &str,
    ) -> Result<(String, Document<'a>)> {
        let mut targets = self.targets(source, kind)?.into_values();
        let part = targets.next().ok_or(ReadOnlyCode::BrokenRelationship)?;
        if targets.next().is_some() {
            return Err(INVALID);
        }
        let doc = self.xml(&part, ns, name)?;
        Ok((part, doc))
    }
}

/// Audit a conventional PresentationML package without enabling edits. Requires
/// unambiguous local slide → layout → master → theme relationships. Invalid
/// input and exhausted budgets return a code, never a partial report.
pub fn audit_deck(pptx: &[u8]) -> Result<AuditReport> {
    let entries = read_archive(pptx).map_err(|e| e.code)?;
    let mut package = Package {
        entries: &entries,
        xml_left: MAX_TOTAL_UNCOMPRESSED.saturating_mul(2),
    };
    let (main, doc) = package.parent("", RT_OFFICE_DOCUMENT, PM_NS, "presentation")?;
    let slides = package.targets(&main, RT_SLIDE)?;
    let list = required(doc.root_element(), PM_NS, "sldIdLst")?;
    let mut ids = BTreeSet::new();
    let mut used = BTreeSet::new();
    let mut audit = Audit::default();
    for node in list.children().filter(Node::is_element) {
        let slide = SlideId(id(node)?);
        let part = node
            .attribute((R_NS, "id"))
            .and_then(|key| slides.get(key))
            .ok_or(ReadOnlyCode::BrokenRelationship)?;
        if !is_el(node, PM_NS, "sldId")
            || !(256..=2_147_483_647).contains(&slide.0)
            || !ids.insert(slide)
            || !used.insert(part)
        {
            return Err(INVALID);
        }
        let page = package.xml(part, PM_NS, "sld")?;
        let (layout_path, layout) = package.parent(part, RT_SLIDE_LAYOUT, PM_NS, "sldLayout")?;
        let (master_path, master) =
            package.parent(&layout_path, RT_SLIDE_MASTER, PM_NS, "sldMaster")?;
        let (_, theme) = package.parent(&master_path, RT_THEME, A_NS, "theme")?;
        let styles = Styles::read(
            page.root_element(),
            layout.root_element(),
            master.root_element(),
            theme.root_element(),
        )?;
        let tree = required(
            required(page.root_element(), PM_NS, "cSld")?,
            PM_NS,
            "spTree",
        )?;
        let mut state = SlideAudit {
            slide,
            styles,
            audit: &mut audit,
            ids: BTreeSet::new(),
            title: None,
        };
        let root_hidden = match optional(tree, PM_NS, "nvGrpSpPr")? {
            Some(nv) => flag(required(nv, PM_NS, "cNvPr")?.attribute("hidden"))?,
            None => false,
        };
        if !root_hidden {
            state.walk(tree, MAX_GROUP_DEPTH)?;
        }
        state.finish()?;
    }
    if ids.is_empty() || used.len() != slides.len() {
        return Err(INVALID);
    }
    Ok(AuditReport {
        slides: ids.len(),
        findings: audit.findings,
    })
}

fn placeholder<'a, 'i>(nv: Node<'a, 'i>) -> Option<Node<'a, 'i>> {
    child(nv, PM_NS, "nvPr").and_then(|n| child(n, PM_NS, "ph"))
}

fn placeholder_index(ph: Node<'_, '_>) -> Result<u32> {
    ph.attribute("idx")
        .unwrap_or("0")
        .parse()
        .map_err(|_| INVALID)
}

fn rgb(node: Node<'_, '_>) -> Option<RgbColor> {
    let hex = if is_el(node, A_NS, "srgbClr") {
        node.attribute("val")?
    } else if is_el(node, A_NS, "sysClr") {
        node.attribute("lastClr")?
    } else {
        return None;
    };
    if hex.len() != 6 {
        return None;
    }
    RgbColor::parse_hex(hex).ok()
}

struct Styles<'a> {
    title_indices: BTreeSet<u32>,
    palette: BTreeMap<ThemeColorSlot, RgbColor>,
    map: ColorMap<'a>,
    background: Option<RgbColor>,
}

impl<'a> Styles<'a> {
    fn read(
        page: Node<'a, '_>,
        layout: Node<'a, '_>,
        master: Node<'a, '_>,
        theme: Node<'a, '_>,
    ) -> Result<Self> {
        let mut title_indices = BTreeSet::new();
        let tree = required(required(layout, PM_NS, "cSld")?, PM_NS, "spTree")?;
        for shape in tree.children().filter(|n| is_el(*n, PM_NS, "sp")) {
            if let Some(ph) = child(shape, PM_NS, "nvSpPr").and_then(placeholder) {
                if matches!(ph.attribute("type"), Some("title" | "ctrTitle")) {
                    title_indices.insert(placeholder_index(ph)?);
                }
            }
        }
        let mut map = ColorMap::new();
        let overrides = [layout, page].into_iter().filter_map(|layer| {
            child(layer, PM_NS, "clrMapOvr").and_then(|n| child(n, A_NS, "overrideClrMapping"))
        });
        for node in child(master, PM_NS, "clrMap").into_iter().chain(overrides) {
            for attr in node.attributes() {
                if attr.namespace().is_some() {
                    continue;
                }
                if attr.value().len() > 32 || (map.len() >= 16 && !map.contains_key(attr.name())) {
                    return Err(LIMIT);
                }
                map.insert(attr.name(), attr.value());
            }
        }
        let elements = required(theme, A_NS, "themeElements")?;
        let scheme = required(elements, A_NS, "clrScheme")?;
        let mut palette = BTreeMap::new();
        for slot in ThemeColorSlot::ALL {
            let Some(node) = optional(scheme, A_NS, slot.as_str())? else {
                continue;
            };
            let color = node.first_element_child().ok_or(INVALID)?;
            if color.next_sibling_element().is_some() {
                return Err(INVALID);
            }
            if let Some(value) = rgb(color).filter(|_| color.first_element_child().is_none()) {
                palette.insert(slot, value);
            }
        }
        let mut styles = Self {
            title_indices,
            palette,
            map,
            background: None,
        };
        styles.background = Some(RgbColor::WHITE);
        for layer in [page, layout, master] {
            let content = required(layer, PM_NS, "cSld")?;
            if let Some(bg) = optional(content, PM_NS, "bg")? {
                styles.background = styles.background_color(bg, elements);
                break;
            }
        }
        Ok(styles)
    }

    fn background_color(&self, bg: Node<'_, '_>, elements: Node<'_, '_>) -> Option<RgbColor> {
        if let Some(props) = child(bg, PM_NS, "bgPr") {
            return self.fill(Some(props), None, None);
        }
        // A bgRef supplies the placeholder color, which is only the final
        // background for an unmodified solid phClr style.
        let reference = child(bg, PM_NS, "bgRef")?;
        let idx = reference
            .attribute("idx")?
            .parse::<usize>()
            .ok()?
            .checked_sub(1001)?;
        let list = child(child(elements, A_NS, "fmtScheme")?, A_NS, "bgFillStyleLst")?;
        let fill = list.children().filter(Node::is_element).nth(idx)?;
        let ph = child(fill, A_NS, "schemeClr")?;
        if !is_el(fill, A_NS, "solidFill")
            || ph.attribute("val") != Some("phClr")
            || ph.first_element_child().is_some()
        {
            return None;
        }
        self.color(reference)
    }

    fn color(&self, fill: Node<'_, '_>) -> Option<RgbColor> {
        let node = fill.first_element_child()?;
        if node.next_sibling_element().is_some() {
            return None;
        }
        let base = if is_el(node, A_NS, "schemeClr") {
            *self
                .palette
                .get(&resolve_slot(node.attribute("val")?, &self.map)?)?
        } else {
            rgb(node)?
        };
        let mut transforms = Vec::new();
        for operation in node.children().filter(Node::is_element) {
            if operation.tag_name().namespace() != Some(A_NS) || transforms.len() >= 16 {
                return None;
            }
            let value = operation.attribute("val")?.parse().ok()?;
            let transform = ColorTransform::parse(operation.tag_name().name(), value)?;
            if matches!(transform, ColorTransform::Alpha(a) if a != 100_000) {
                return None;
            }
            transforms.push(transform);
        }
        Some(apply_transforms(base, &transforms).to_rgb())
    }

    fn fill(
        &self,
        properties: Option<Node<'_, '_>>,
        inherited: Option<RgbColor>,
        transparent: Option<RgbColor>,
    ) -> Option<RgbColor> {
        let Some(props) = properties else {
            return inherited;
        };
        let mut fills = props.children().filter(|n| {
            n.tag_name().namespace() == Some(A_NS)
                && matches!(
                    n.tag_name().name(),
                    "solidFill" | "noFill" | "gradFill" | "blipFill" | "pattFill" | "grpFill"
                )
        });
        let Some(fill) = fills.next() else {
            return inherited;
        };
        if fills.next().is_some() {
            return None;
        }
        match fill.tag_name().name() {
            "solidFill" => self.color(fill),
            "noFill" => transparent,
            _ => None,
        }
    }
}

#[derive(Clone, Copy, Default)]
struct TextStyle {
    color: Option<RgbColor>,
    size: u32,
    bold: bool,
}

impl TextStyle {
    fn with(mut self, props: Option<Node<'_, '_>>, styles: &Styles<'_>) -> Result<Self> {
        if let Some(n) = props {
            if let Some(size) = n.attribute("sz") {
                self.size = size
                    .parse()
                    .ok()
                    .filter(|s| (100..=400_000).contains(s))
                    .ok_or(INVALID)?;
            }
            if let Some(bold) = n.attribute("b") {
                self.bold = flag(Some(bold))?;
            }
            self.color = styles.fill(props, self.color, None);
        }
        Ok(self)
    }

    fn contrast(self, run: usize, background: Option<RgbColor>) -> Option<Issue> {
        let Some((text, bg)) = self.color.zip(background) else {
            return Some(Issue::UnresolvedContrast { run });
        };
        // DrawingML sz uses hundredths of a point. Never round before testing.
        let large = self.size >= 1800 || (self.bold && self.size >= 1400);
        let required = if large { 3.0 } else { 4.5 };
        let ratio = contrast_ratio(text, bg);
        (ratio < required).then_some(Issue::LowContrast {
            run,
            ratio,
            required,
        })
    }
}

#[derive(Default)]
struct Audit {
    findings: Vec<Finding>,
    titles: BTreeMap<String, SlideId>,
    objects: usize,
    runs: usize,
}

struct SlideAudit<'a, 'doc> {
    slide: SlideId,
    styles: Styles<'doc>,
    audit: &'a mut Audit,
    ids: BTreeSet<ObjectId>,
    title: Option<(ObjectId, String)>,
}

fn decorative(props: Node<'_, '_>) -> Result<bool> {
    let mut markers = props
        .descendants()
        .filter(|n| is_el(*n, DECORATIVE_NS, "decorative"));
    let Some(marker) = markers.next() else {
        return Ok(false);
    };
    let extension = marker.parent_element().filter(|n| is_el(*n, A_NS, "ext"));
    let list = extension
        .and_then(|n| n.parent_element())
        .filter(|n| is_el(*n, A_NS, "extLst"));
    if markers.next().is_some() || list.and_then(|n| n.parent_element()) != Some(props) {
        return Err(INVALID);
    }
    flag(Some(marker.attribute("val").ok_or(INVALID)?))
}

type Position = (i64, i64);

fn position(shape: Node<'_, '_>) -> Option<Position> {
    let transform = child(shape, PM_NS, "xfrm").or_else(|| {
        child(shape, PM_NS, "spPr")
            .or_else(|| child(shape, PM_NS, "grpSpPr"))
            .and_then(|p| child(p, A_NS, "xfrm"))
    })?;
    let off = child(transform, A_NS, "off")?;
    Some((
        off.attribute("y")?.parse().ok()?,
        off.attribute("x")?.parse().ok()?,
    ))
}

fn append_title(title: &mut String, text: &str) -> Result<()> {
    if title
        .len()
        .checked_add(text.len())
        .is_none_or(|n| n > MAX_TITLE_BYTES)
    {
        return Err(LIMIT);
    }
    title.push_str(text);
    Ok(())
}

impl SlideAudit<'_, '_> {
    fn report(&mut self, object: Option<ObjectId>, issue: Issue) -> Result<()> {
        if self.audit.findings.len() >= MAX_FINDINGS {
            return Err(LIMIT);
        }
        self.audit.findings.push(Finding {
            slide: self.slide,
            object,
            issue,
        });
        Ok(())
    }

    fn finish(mut self) -> Result<()> {
        let Some((object, title)) = self.title.take() else {
            return self.report(None, Issue::MissingTitle);
        };
        // Preserve intra-word run boundaries, fold whitespace across breaks.
        let key = title
            .split_whitespace()
            .collect::<Vec<_>>()
            .join(" ")
            .to_lowercase();
        if let Some(&first_slide) = self.audit.titles.get(&key) {
            self.report(Some(object), Issue::DuplicateTitle { first_slide })?;
        } else {
            self.audit.titles.insert(key, self.slide);
        }
        Ok(())
    }

    fn walk(&mut self, tree: Node<'_, '_>, depth_left: usize) -> Result<()> {
        // Compare only siblings. Group coordinates are local to their parent.
        let mut previous: Option<(bool, Option<Position>)> = None;
        for shape in tree.children().filter(Node::is_element) {
            if shape.tag_name().namespace() != Some(PM_NS) {
                return Err(ReadOnlyCode::UnsupportedSlide);
            }
            let kind = shape.tag_name().name();
            let nv_name = match kind {
                "nvGrpSpPr" | "grpSpPr" | "extLst" => continue,
                "sp" => "nvSpPr",
                "pic" => "nvPicPr",
                "graphicFrame" => "nvGraphicFramePr",
                "cxnSp" => "nvCxnSpPr",
                "grpSp" => "nvGrpSpPr",
                _ => return Err(ReadOnlyCode::UnsupportedSlide),
            };
            if self.ids.len() >= MAX_OBJECTS_PER_SLIDE || self.audit.objects >= MAX_OBJECTS {
                return Err(LIMIT);
            }
            self.audit.objects = self.audit.objects.checked_add(1).ok_or(LIMIT)?;
            let nv = required(shape, PM_NS, nv_name)?;
            let props = required(nv, PM_NS, "cNvPr")?;
            let object = ObjectId(id(props)?);
            if !self.ids.insert(object) {
                return Err(INVALID);
            }
            if flag(props.attribute("hidden"))? {
                continue;
            }
            let alt = ["descr", "title"]
                .into_iter()
                .any(|name| props.attribute(name).is_some_and(|s| !s.trim().is_empty()));
            if decorative(props)? {
                if alt {
                    self.report(Some(object), Issue::DecorativeWithAltText)?;
                }
                continue;
            }

            let mut title = false;
            match kind {
                "grpSp" => self.walk(shape, depth_left.checked_sub(1).ok_or(LIMIT)?)?,
                "graphicFrame" => {
                    let data = required(required(shape, A_NS, "graphic")?, A_NS, "graphicData")?;
                    if let Some(table) = optional(data, A_NS, "tbl")? {
                        self.table(object, table)?;
                    } else if !alt {
                        self.report(Some(object), Issue::MissingAltText)?;
                    }
                }
                "sp" => {
                    let ph = placeholder(nv);
                    title = match ph {
                        Some(n) => match n.attribute("type") {
                            Some(role) => matches!(role, "title" | "ctrTitle"),
                            None => self.styles.title_indices.contains(&placeholder_index(n)?),
                        },
                        None => false,
                    };
                    let mut text = String::new();
                    let mut has_text = false;
                    let props = optional(shape, PM_NS, "spPr")?;
                    if let Some(body) = optional(shape, PM_NS, "txBody")? {
                        let canvas = self.styles.background;
                        let styled = child(shape, PM_NS, "style")
                            .and_then(|style| child(style, A_NS, "fillRef"))
                            .is_some_and(|reference| reference.attribute("idx") != Some("0"));
                        let bg =
                            self.styles
                                .fill(props, if styled { None } else { canvas }, canvas);
                        let mut run = 0;
                        has_text =
                            self.text(object, body, bg, &mut run, title.then_some(&mut text))?;
                    }
                    if title && has_text && self.title.is_none() {
                        self.title = Some((object, text));
                    }
                    let picture_fill = props.and_then(|p| child(p, A_NS, "blipFill")).is_some();
                    if !has_text && ph.is_some() && !picture_fill {
                        continue;
                    }
                    if (!has_text || picture_fill) && !alt {
                        self.report(Some(object), Issue::MissingAltText)?;
                    }
                }
                _ if !alt => self.report(Some(object), Issue::MissingAltText)?,
                _ => {}
            }

            // A title after content, coincident/reversed top-left anchors or
            // an indeterminate sequence of peers deserves a manual check.
            let anchor = position(shape);
            if let Some((was_title, before)) = previous {
                if title || before.zip(anchor).map_or(!was_title, |(a, b)| a >= b) {
                    self.report(Some(object), Issue::AmbiguousReadingOrder)?;
                }
            }
            previous = Some((title, anchor));
        }
        Ok(())
    }

    fn table(&mut self, object: ObjectId, table: Node<'_, '_>) -> Result<()> {
        let props = optional(table, A_NS, "tblPr")?;
        let row = flag(props.and_then(|p| p.attribute("firstRow")))?;
        let column = flag(props.and_then(|p| p.attribute("firstCol")))?;
        if !row && !column {
            self.report(Some(object), Issue::MissingTableHeader)?;
        }
        let mut run = 0;
        for row in table.children().filter(|n| is_el(*n, A_NS, "tr")) {
            for cell in row.children().filter(|n| is_el(*n, A_NS, "tc")) {
                if let Some(body) = optional(cell, A_NS, "txBody")? {
                    // A table style may override the slide background.
                    let bg = self.styles.fill(
                        optional(cell, A_NS, "tcPr")?,
                        None,
                        self.styles.background,
                    );
                    self.text(object, body, bg, &mut run, None)?;
                }
            }
        }
        Ok(())
    }

    fn text(
        &mut self,
        object: ObjectId,
        body: Node<'_, '_>,
        bg: Option<RgbColor>,
        index: &mut usize,
        mut title: Option<&mut String>,
    ) -> Result<bool> {
        let mut nonempty = false;
        for para in body.children().filter(|n| is_el(*n, A_NS, "p")) {
            let defaults = match optional(para, A_NS, "pPr")? {
                Some(props) => optional(props, A_NS, "defRPr")?,
                None => None,
            };
            let style = TextStyle::default().with(defaults, &self.styles)?;
            if let Some(s) = title.as_deref_mut().filter(|s| !s.is_empty()) {
                append_title(s, " ")?;
            }
            for run in para.children().filter(Node::is_element) {
                if is_el(run, A_NS, "br") || is_el(run, A_NS, "tab") {
                    if let Some(s) = title.as_deref_mut() {
                        append_title(s, " ")?;
                    }
                    continue;
                }
                if is_el(run, A_NS, "pPr") || is_el(run, A_NS, "endParaRPr") {
                    continue;
                }
                if !is_el(run, A_NS, "r") && !is_el(run, A_NS, "fld") {
                    return Err(ReadOnlyCode::UnsupportedMarkup);
                }
                if self.audit.runs >= MAX_RUNS {
                    return Err(LIMIT);
                }
                self.audit.runs = self.audit.runs.checked_add(1).ok_or(LIMIT)?;
                let ordinal = *index;
                *index = index.checked_add(1).ok_or(LIMIT)?;
                let value = optional(run, A_NS, "t")?
                    .and_then(|n| n.text())
                    .unwrap_or_default();
                if let Some(s) = title.as_deref_mut() {
                    append_title(s, value)?;
                }
                if !value.trim().is_empty() {
                    nonempty = true;
                    let effective = style.with(optional(run, A_NS, "rPr")?, &self.styles)?;
                    if let Some(issue) = effective.contrast(ordinal, bg) {
                        self.report(Some(object), issue)?;
                    }
                }
            }
        }
        Ok(nonempty)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tests::fixture::{
        Fixture, LAYOUT_PART, MASTER_PART, PRESENTATION_PART, PRESENTATION_RELS_PART,
    };

    const FIRST: &str = "ppt/slides/slide1.xml";
    const LOW_CONTRAST_TITLE: Finding = Finding {
        slide: SlideId(256),
        object: Some(ObjectId(2)),
        issue: Issue::LowContrast {
            run: 0,
            ratio: 1.0,
            required: 3.0,
        },
    };

    fn page(objects: &str) -> String {
        format!(
            r#"<p:sld xmlns:p="{PM_NS}" xmlns:a="{A_NS}" xmlns:d="{DECORATIVE_NS}">
            <p:cSld><p:spTree>{objects}</p:spTree></p:cSld></p:sld>"#
        )
    }

    fn shape(ph: &str, runs: &str) -> String {
        format!(
            r#"<p:sp><p:nvSpPr><p:cNvPr id="2"/><p:nvPr>{ph}</p:nvPr></p:nvSpPr>
            <p:spPr/><p:txBody><a:p>{runs}</a:p></p:txBody></p:sp>"#
        )
    }

    fn run(text: &str, hex: &str, attrs: &str) -> String {
        format!(
            r#"<a:r><a:rPr {attrs}><a:solidFill><a:srgbClr val="{hex}"/></a:solidFill>
            </a:rPr><a:t>{text}</a:t></a:r>"#
        )
    }

    fn title(text: &str) -> String {
        shape(r#"<p:ph type="title"/>"#, &run(text, "000000", ""))
    }

    fn deck(first: &str) -> Fixture {
        let mut deck = Fixture::placeholders();
        deck.set(FIRST, page(first));
        deck.set("ppt/slides/slide2.xml", page(&title("Second")));
        deck.set("ppt/slides/slide3.xml", page(&title("Third")));
        deck
    }

    fn issues(objects: &str) -> Vec<(Option<ObjectId>, Issue)> {
        audit_deck(&deck(objects).bytes())
            .unwrap()
            .findings
            .into_iter()
            .map(|f| {
                assert_eq!(f.slide, SlideId(256));
                (f.object, f.issue)
            })
            .collect()
    }

    #[test]
    fn titles_use_display_order_layout_role_and_complete_normalized_text() {
        let runs = run("Se", "000000", "") + &run("ConD  ", "000000", "");
        let mut fixture = deck(&shape("<p:ph/>", &runs));
        fixture.set(
            "ppt/slides/slide2.xml",
            page(&shape(
                r#"<p:ph type="ctrTitle"/>"#,
                &run(" second", "000000", ""),
            )),
        );
        fixture.set(
            "ppt/slides/slide3.xml",
            page(&shape(r#"<p:ph type="subTitle"/>"#, &runs)),
        );
        fixture.replace(
            PRESENTATION_PART,
            r#"<p:sldId id="256" r:id="rId2"/><p:sldId id="257" r:id="rId3"/>"#,
            r#"<p:sldId id="257" r:id="rId3"/><p:sldId id="256" r:id="rId2"/>"#,
        );
        let bytes = fixture.bytes();
        let report = audit_deck(&bytes).unwrap();
        assert_eq!(report, audit_deck(&bytes).unwrap());
        assert_eq!(report.slides, 3);
        assert_eq!(
            report.findings,
            [
                Finding {
                    slide: SlideId(256),
                    object: Some(ObjectId(2)),
                    issue: Issue::DuplicateTitle {
                        first_slide: SlideId(257)
                    }
                },
                Finding {
                    slide: SlideId(258),
                    object: None,
                    issue: Issue::MissingTitle
                },
            ]
        );
        assert_eq!(issues(&title("  ")), [(None, Issue::MissingTitle)]);
    }

    #[test]
    fn hidden_slide_and_inherited_theme_are_audited() {
        let mut deck = Fixture::placeholders();
        deck.replace(FIRST, r#"val="tx1""#, r#"val="bg1""#);
        let report = audit_deck(&deck.bytes()).unwrap();
        assert_eq!(report.findings.first(), Some(&LOW_CONTRAST_TITLE));
        assert!(report.findings.contains(&Finding {
            slide: SlideId(257),
            object: None,
            issue: Issue::MissingTitle,
        }));
    }

    #[test]
    fn slide_master_mapping_inherits_layout_override() {
        let mut deck = Fixture::placeholders();
        assert!(deck.text(FIRST).contains("<a:masterClrMapping/>"));
        deck.replace(
            LAYOUT_PART,
            "<a:masterClrMapping/>",
            r#"<a:overrideClrMapping tx1="lt1"/>"#,
        );
        let report = audit_deck(&deck.bytes()).unwrap();
        assert_eq!(report.findings.first(), Some(&LOW_CONTRAST_TITLE));
    }

    #[test]
    fn partial_overrides_preserve_master_background_and_layout_text() {
        let mut deck = Fixture::placeholders();
        deck.replace(MASTER_PART, r#"bg1="lt1""#, r#"bg1="dk2""#);
        deck.replace(
            LAYOUT_PART,
            "<a:masterClrMapping/>",
            r#"<a:overrideClrMapping tx1="dk2"/>"#,
        );
        deck.replace(
            FIRST,
            "<a:masterClrMapping/>",
            r#"<a:overrideClrMapping tx2="lt1"/>"#,
        );
        let report = audit_deck(&deck.bytes()).unwrap();
        assert_eq!(report.findings.first(), Some(&LOW_CONTRAST_TITLE));

        deck.replace(FIRST, r#"tx2="lt1""#, r#"tx1="lt1""#);
        let report = audit_deck(&deck.bytes()).unwrap();
        assert!(!report
            .findings
            .iter()
            .any(|f| { f.slide == SlideId(256) && f.object == Some(ObjectId(2)) }));
    }

    #[test]
    fn color_map_limits_count_distinct_keys_across_layers() {
        let mut deck = Fixture::placeholders();
        // Four new keys fill the remaining space after the twelve master mappings.
        deck.replace(
            LAYOUT_PART,
            "<a:masterClrMapping/>",
            r#"<a:overrideClrMapping x1="dk1" x2="dk1" x3="dk1" x4="dk1"/>"#,
        );
        deck.replace(
            FIRST,
            "<a:masterClrMapping/>",
            r#"<a:overrideClrMapping tx1="lt1"/>"#,
        );
        let report = audit_deck(&deck.bytes()).unwrap();
        assert_eq!(report.findings.first(), Some(&LOW_CONTRAST_TITLE));
        deck.replace(FIRST, r#"tx1="lt1""#, r#"x5="lt1""#);
        assert_eq!(audit_deck(&deck.bytes()), Err(LIMIT));
    }

    fn picture(id: u32, attrs: &str, marker: &str, y: i32) -> String {
        format!(
            r#"<p:pic><p:nvPicPr><p:cNvPr id="{id}" {attrs}>{marker}</p:cNvPr></p:nvPicPr>
            <p:spPr><a:xfrm><a:off x="0" y="{y}"/></a:xfrm></p:spPr></p:pic>"#
        )
    }

    #[test]
    fn hidden_root_group_excludes_titles_and_pictures() {
        let objects = |hidden: &str| {
            format!(
                r#"<p:nvGrpSpPr><p:cNvPr id="1" hidden="{hidden}"/></p:nvGrpSpPr>
                <p:grpSpPr/>{}{}"#,
                title("First").replace(r#"id="2""#, r#"id="2" hidden="false""#),
                picture(3, "", "", 20)
            )
        };
        assert_eq!(issues(&objects("1")), [(None, Issue::MissingTitle)]);
        assert_eq!(
            issues(&objects("0")),
            [(Some(ObjectId(3)), Issue::MissingAltText)]
        );
        assert_eq!(audit_deck(&deck(&objects("bad")).bytes()), Err(INVALID));
    }

    #[test]
    fn decorative_and_hidden_objects_stay_out_of_reading_order() {
        let marker =
            r#"<a:extLst><a:ext uri="decorative"><d:decorative val="1"/></a:ext></a:extLst>"#;
        let objects = title("First")
            + &picture(3, r#"descr="  " name="Picture 1""#, "", 20)
            + &picture(4, "", marker, 1)
            + &picture(5, r#"title="conflict""#, marker, 1)
            + &picture(6, r#"hidden="true""#, "", 1)
            + &picture(7, r#"descr="Sunset""#, "", 30);
        assert_eq!(
            issues(&objects),
            [
                (Some(ObjectId(3)), Issue::MissingAltText),
                (Some(ObjectId(5)), Issue::DecorativeWithAltText),
            ]
        );
    }

    #[test]
    fn checks_late_title_and_reversed_or_tied_group_members() {
        let objects = format!(
            r#"<p:grpSp><p:nvGrpSpPr><p:cNvPr id="3"/></p:nvGrpSpPr>
            {}{}{}</p:grpSp>{}"#,
            picture(4, r#"descr="first""#, "", 20),
            picture(5, r#"descr="second""#, "", 10),
            picture(6, r#"descr="third""#, "", 10),
            title("Late")
        );
        assert_eq!(
            issues(&objects),
            [5, 6, 2].map(|id| (Some(ObjectId(id)), Issue::AmbiguousReadingOrder))
        );
    }

    #[test]
    fn unrounded_aa_thresholds_and_exact_large_type_boundaries() {
        let runs = run(" ", "FFFFFF", "")
            + &run("normal pass", "767676", "")
            + &run("normal fail", "6868E2", r#"sz="1799""#)
            + &run("large pass", "777777", r#"sz="1800""#)
            + &run("bold pass", "777777", r#"sz="1400" b="true""#)
            + &run("small bold", "777777", r#"sz="1399" b="1""#)
            + &run("large fail", "8B8BEC", r#"sz="1800""#);
        let result = issues(&shape("<p:ph/>", &runs));
        assert_eq!(result.len(), 3);
        for ((object, issue), (index, expected, threshold)) in result.into_iter().zip([
            (2, 4.499741811281674, 4.5),
            (5, 4.478089453577214, 4.5),
            (6, 2.9991144935510228, 3.0),
        ]) {
            assert_eq!(object, Some(ObjectId(2)));
            let Issue::LowContrast {
                run,
                ratio,
                required,
            } = issue
            else {
                panic!("expected contrast")
            };
            assert_eq!((run, required), (index, threshold));
            assert!((ratio - expected).abs() < 1e-12);
        }
    }

    #[test]
    fn paragraph_defaults_shape_background_and_unsupported_fills() {
        let runs = r#"<a:pPr><a:defRPr sz="1400" b="1"><a:solidFill><a:srgbClr val="666666"/></a:solidFill></a:defRPr></a:pPr>
            <a:r><a:t>Large</a:t></a:r><a:r><a:rPr b="0"/><a:t>Small</a:t></a:r>
            <a:fld><a:rPr><a:gradFill/></a:rPr><a:t>Field</a:t></a:fld>
            <a:r><a:rPr><a:solidFill><a:srgbClr val="FFFFFF"><a:alpha val="20000"/></a:srgbClr></a:solidFill></a:rPr><a:t>Alpha</a:t></a:r>"#;
        let object = shape("<p:ph/>", runs).replace(
            "<p:spPr/>",
            r#"<p:spPr><a:solidFill><a:srgbClr val="000000"/></a:solidFill></p:spPr>"#,
        );
        assert!(matches!(
            issues(&object).as_slice(),
            [
                (
                    _,
                    Issue::LowContrast {
                        run: 1,
                        required: 4.5,
                        ..
                    }
                ),
                (_, Issue::UnresolvedContrast { run: 2 }),
                (_, Issue::UnresolvedContrast { run: 3 }),
            ]
        ));
    }

    #[test]
    fn checks_table_flags_and_each_cell_in_document_order() {
        let cell = |color| {
            format!(
                r#"<a:tc><a:txBody><a:p>{}</a:p></a:txBody>
            <a:tcPr><a:solidFill><a:srgbClr val="FFFFFF"/></a:solidFill></a:tcPr></a:tc>"#,
                run("Cell", color, "")
            )
        };
        let table = format!(
            r#"{}<p:graphicFrame><p:nvGraphicFramePr><p:cNvPr id="3"/></p:nvGraphicFramePr>
            <a:graphic><a:graphicData><a:tbl><a:tblPr firstRow="0"/><a:tr>{}{}</a:tr>
            </a:tbl></a:graphicData></a:graphic></p:graphicFrame>"#,
            title("First"),
            cell("000000"),
            cell("FFFFFF")
        );
        let contrast = (
            Some(ObjectId(3)),
            Issue::LowContrast {
                run: 1,
                ratio: 1.0,
                required: 4.5,
            },
        );
        assert_eq!(
            issues(&table),
            [(Some(ObjectId(3)), Issue::MissingTableHeader), contrast]
        );
        for attr in [r#"firstRow="1""#, r#"firstCol="true""#] {
            assert_eq!(issues(&table.replace(r#"firstRow="0""#, attr)), [contrast]);
        }
    }

    #[test]
    fn refuses_ambiguous_text_and_does_not_guess_a_style_fill() {
        let clean = title("First");
        assert!(issues(&clean).is_empty());
        let styled = clean.replace(
            "<p:spPr/>",
            r#"<p:spPr/><p:style><a:fillRef idx="1"/></p:style>"#,
        );
        assert_eq!(
            issues(&styled),
            [(Some(ObjectId(2)), Issue::UnresolvedContrast { run: 0 })]
        );
        let duplicate = clean.replace("</a:t>", "</a:t><a:t>Another</a:t>");
        assert_eq!(audit_deck(&deck(&duplicate).bytes()), Err(INVALID));
        let marker = picture(3, "", r#"<d:decorative val="1"/>"#, 0);
        assert_eq!(audit_deck(&deck(&marker).bytes()), Err(INVALID));
    }

    #[test]
    fn rejects_invalid_packages_and_ambiguous_identities_without_partial_reports() {
        assert!(audit_deck(b"bad").is_err());
        let mut fixture = deck("");
        fixture.replace(
            PRESENTATION_RELS_PART,
            r#"Target="slides/slide2.xml""#,
            r#"TargetMode="External" Target="slides/slide2.xml""#,
        );
        assert_eq!(
            audit_deck(&fixture.bytes()),
            Err(ReadOnlyCode::ExternalRelationship)
        );
        let mut fixture = deck("");
        fixture.replace(PRESENTATION_PART, r#"id="257""#, r#"id="256""#);
        assert_eq!(audit_deck(&fixture.bytes()), Err(INVALID));
        assert_eq!(
            audit_deck(&deck(&title("One").repeat(2)).bytes()),
            Err(INVALID)
        );
        assert_eq!(
            audit_deck(&deck(&picture(3, r#"hidden="maybe""#, "", 1)).bytes()),
            Err(INVALID)
        );
    }

    #[test]
    fn rejects_excessive_titles_and_object_counts() {
        let oversized = title(&"a".repeat(MAX_TITLE_BYTES + 1));
        assert_eq!(audit_deck(&deck(&oversized).bytes()), Err(LIMIT));
        let objects = (0..=MAX_OBJECTS_PER_SLIDE)
            .map(|i| picture(u32::try_from(i + 2).unwrap(), "", "", 1))
            .collect::<String>();
        assert_eq!(audit_deck(&deck(&objects).bytes()), Err(LIMIT));
    }
}
