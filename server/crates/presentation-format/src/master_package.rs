//! Standard OOXML persistence bridge for D02 (slide masters, layouts, themes
//! and slide-to-layout links) inside the existing `presentation-format`
//! package slice.
//!
//! Every persisted value lives in a standard PresentationML part that this
//! crate already admits (`ppt/theme/themeN.xml`,
//! `ppt/slideMasters/slideMasterN.xml`, `ppt/slideLayouts/slideLayoutN.xml`,
//! `ppt/slides/_rels/slideN.xml.rels`). No additive or non-standard part and
//! no repository schema change is required.
//!
//! The bridge reads the D02 subset (twelve-slot color scheme, major/minor
//! Latin/East Asian/Complex Script fonts, text placeholder roles, geometry,
//! first-run text styles at the paragraph's list level and slide-to-layout
//! relationships) into the [`InheritanceEngine`] model. Targeted XML splices
//! preserve every untouched byte of the surrounding parts.

use std::collections::{BTreeMap, BTreeSet};

use roxmltree::Node;

use crate::archive::Entries;
use crate::master_theme::{
    validate_font_family, Background, ColorRef, ColorScheme, ColorSource, ColorTransform,
    DefaultTextStyles, FontChoice, FontOverride, FontRole, FontScheme, FontScript, FontSet,
    Geometry, InheritanceEngine, LayoutId, LayoutPlaceholder, MasterId, MasterPlaceholder,
    ObjectId, PlaceholderId, PlaceholderKind, PlaceholderRef, RgbColor, Slide, SlideElement,
    SlideLayout, SlideMaster, TextStyle, TextStyleSlot, Theme, ThemeColorSlot, ThemeId,
};
use crate::model::{
    is_allowed_part, numbered_part, parse_state, EditError, SlideState, RT_SLIDE_LAYOUT,
    RT_SLIDE_MASTER, RT_THEME,
};
use crate::ooxml::{
    append_child_markup, child, element_children, has_non_whitespace_text, insert_attr, is_el,
    parse_xml, part_text, replace_element_inner, splice, valid_drawing_transform, xml_escape_attr,
    A_NS, PKG_REL_NS, PM_NS,
};
use crate::slide;

fn invalid_edit(detail: impl Into<String>) -> EditError {
    EditError::InvalidEdit(detail.into())
}

fn integrity_reason(reason: impl std::fmt::Display) -> EditError {
    EditError::Integrity(reason.to_string())
}

fn part_number(part: &str, prefix: &str, suffix: &str) -> Option<u32> {
    part.strip_prefix(prefix)?
        .strip_suffix(suffix)?
        .parse::<u32>()
        .ok()
}

fn require_part_root(
    entries: &Entries,
    part: &str,
    namespace: &str,
    local: &str,
) -> Result<String, EditError> {
    let text = part_text(entries, part).map_err(integrity_reason)?;
    let doc = parse_xml(part, text).map_err(integrity_reason)?;
    if !is_el(doc.root_element(), namespace, local) {
        return Err(invalid_edit(format!(
            "{part}: root element is not {namespace} {local}"
        )));
    }
    Ok(text.to_owned())
}

struct RelationshipEntry {
    kind: String,
    resolved: String,
}

fn resolve_relationship_target(source_part: &str, target: &str) -> Result<String, EditError> {
    if target.is_empty() || target.contains('\\') || target.starts_with("//") {
        return Err(invalid_edit(format!(
            "relationship target {target:?} from {source_part} cannot be resolved"
        )));
    }
    let (base, rest) = match target.strip_prefix('/') {
        Some(stripped) => ("", stripped),
        None => (
            source_part
                .rsplit_once('/')
                .map(|(directory, _)| directory)
                .unwrap_or(""),
            target,
        ),
    };
    let mut segments: Vec<&str> = if base.is_empty() {
        Vec::new()
    } else {
        base.split('/').collect()
    };
    for segment in rest.split('/') {
        match segment {
            "" | "." => {}
            ".." => {
                if segments.pop().is_none() {
                    return Err(invalid_edit(format!(
                        "relationship target {target:?} escapes the package root"
                    )));
                }
            }
            other => segments.push(other),
        }
    }
    if segments.is_empty() {
        return Err(invalid_edit(format!(
            "relationship target {target:?} resolves to an empty part name"
        )));
    }
    Ok(segments.join("/"))
}

fn parse_rels(
    entries: &Entries,
    rels_part: &str,
    source_part: &str,
) -> Result<Vec<RelationshipEntry>, EditError> {
    let text = part_text(entries, rels_part).map_err(integrity_reason)?;
    let doc = parse_xml(rels_part, text).map_err(integrity_reason)?;
    let root = doc.root_element();
    if !is_el(root, PKG_REL_NS, "Relationships") {
        return Err(invalid_edit(format!(
            "{rels_part}: root is not a package Relationships element"
        )));
    }
    let mut relationships = Vec::new();
    for candidate in element_children(root) {
        if !is_el(candidate, PKG_REL_NS, "Relationship") {
            continue;
        }
        if candidate.attribute("Id").is_none() {
            continue;
        }
        let Some(kind) = candidate.attribute("Type") else {
            continue;
        };
        let Some(target) = candidate.attribute("Target") else {
            continue;
        };
        if candidate
            .attribute("TargetMode")
            .is_some_and(|mode| mode.eq_ignore_ascii_case("External"))
        {
            continue;
        }
        let resolved = resolve_relationship_target(source_part, target)?;
        relationships.push(RelationshipEntry {
            kind: kind.to_owned(),
            resolved,
        });
    }
    Ok(relationships)
}

fn rels_part_for(source_part: &str) -> Result<String, EditError> {
    let (directory, file) = source_part
        .rsplit_once('/')
        .ok_or_else(|| invalid_edit(format!("{source_part} has no directory")))?;
    Ok(format!("{directory}/_rels/{file}.rels"))
}

fn relative_part_target(source_part: &str, target_part: &str) -> Result<String, EditError> {
    let source: Vec<&str> = source_part.split('/').collect();
    let target: Vec<&str> = target_part.split('/').collect();
    if source.len() < 2 || target.is_empty() {
        return Err(invalid_edit(format!(
            "cannot compute relative target from {source_part} to {target_part}"
        )));
    }
    let source_dir = &source[..source.len() - 1];
    let target_dir = &target[..target.len() - 1];
    let mut common = 0usize;
    while common < source_dir.len()
        && common < target_dir.len()
        && source_dir[common] == target_dir[common]
    {
        common += 1;
    }
    let mut segments: Vec<String> = Vec::new();
    for _ in common..source_dir.len() {
        segments.push("..".to_owned());
    }
    for segment in &target_dir[common..] {
        segments.push((*segment).to_owned());
    }
    let file = target
        .last()
        .ok_or_else(|| invalid_edit("relationship target has no file"))?;
    segments.push((*file).to_owned());
    Ok(segments.join("/"))
}

fn parse_bool_attribute(raw: &str) -> Option<bool> {
    match raw {
        "1" | "true" | "on" => Some(true),
        "0" | "false" | "off" => Some(false),
        _ => None,
    }
}

#[derive(Clone, Copy)]
struct ColorMap<'a> {
    theme: Option<&'a PackageTheme<'a>>,
    bg1: ThemeColorSlot,
    tx1: ThemeColorSlot,
    bg2: ThemeColorSlot,
    tx2: ThemeColorSlot,
    accent1: ThemeColorSlot,
    accent2: ThemeColorSlot,
    accent3: ThemeColorSlot,
    accent4: ThemeColorSlot,
    accent5: ThemeColorSlot,
    accent6: ThemeColorSlot,
    hlink: ThemeColorSlot,
    fol_hlink: ThemeColorSlot,
}

impl Default for ColorMap<'_> {
    fn default() -> Self {
        Self {
            theme: None,
            bg1: ThemeColorSlot::Lt1,
            tx1: ThemeColorSlot::Dk1,
            bg2: ThemeColorSlot::Lt2,
            tx2: ThemeColorSlot::Dk2,
            accent1: ThemeColorSlot::Accent1,
            accent2: ThemeColorSlot::Accent2,
            accent3: ThemeColorSlot::Accent3,
            accent4: ThemeColorSlot::Accent4,
            accent5: ThemeColorSlot::Accent5,
            accent6: ThemeColorSlot::Accent6,
            hlink: ThemeColorSlot::Hlink,
            fol_hlink: ThemeColorSlot::FolHlink,
        }
    }
}

impl ColorMap<'_> {
    fn apply_attrs(&mut self, node: Node<'_, '_>) {
        let set = |attr: &str, target: &mut ThemeColorSlot| {
            if let Some(raw) = node.attribute(attr) {
                if let Some(slot) = ThemeColorSlot::parse(raw) {
                    *target = slot;
                }
            }
        };
        set("bg1", &mut self.bg1);
        set("tx1", &mut self.tx1);
        set("bg2", &mut self.bg2);
        set("tx2", &mut self.tx2);
        set("accent1", &mut self.accent1);
        set("accent2", &mut self.accent2);
        set("accent3", &mut self.accent3);
        set("accent4", &mut self.accent4);
        set("accent5", &mut self.accent5);
        set("accent6", &mut self.accent6);
        set("hlink", &mut self.hlink);
        set("folHlink", &mut self.fol_hlink);
    }

    fn from_master(root: Node<'_, '_>) -> Self {
        let mut map = Self::default();
        if let Some(clr_map) = child(root, PM_NS, "clrMap") {
            map.apply_attrs(clr_map);
        }
        map
    }

    fn with_override(&self, root: Node<'_, '_>) -> Self {
        let mut map = *self;
        if let Some(override_node) =
            child(root, PM_NS, "clrMapOvr").and_then(|ovr| child(ovr, A_NS, "overrideClrMapping"))
        {
            map.apply_attrs(override_node);
        }
        map
    }

    fn resolve(&self, raw: &str) -> Option<ThemeColorSlot> {
        Some(match raw {
            "bg1" => self.bg1,
            "tx1" => self.tx1,
            "bg2" => self.bg2,
            "tx2" => self.tx2,
            "accent1" => self.accent1,
            "accent2" => self.accent2,
            "accent3" => self.accent3,
            "accent4" => self.accent4,
            "accent5" => self.accent5,
            "accent6" => self.accent6,
            "hlink" => self.hlink,
            "folHlink" => self.fol_hlink,
            other => ThemeColorSlot::parse(other)?,
        })
    }
}

fn parse_color_element(
    element: Node<'_, '_>,
    color_map: &ColorMap<'_>,
) -> Result<Option<ColorRef>, EditError> {
    parse_fill_color(element, color_map, None)
}

fn parse_fill_color(
    element: Node<'_, '_>,
    color_map: &ColorMap<'_>,
    reference: Option<Node<'_, '_>>,
) -> Result<Option<ColorRef>, EditError> {
    let Some(fill) = element.first_element_child() else {
        return Ok(None);
    };
    let placeholder = is_el(fill, A_NS, "schemeClr") && fill.attribute("val") == Some("phClr");
    let base = if placeholder {
        reference
            .and_then(|node| node.first_element_child())
            .ok_or_else(|| invalid_edit("missing phClr reference color"))?
    } else {
        fill
    };
    if base.tag_name().namespace() != Some(A_NS) {
        return Ok(None);
    }
    let source = match base.tag_name().name() {
        "srgbClr" | "sysClr" => {
            let attr = if is_el(base, A_NS, "sysClr") {
                "lastClr"
            } else {
                "val"
            };
            let Some(raw) = base.attribute(attr) else {
                return Ok(None);
            };
            ColorSource::Rgb(RgbColor::parse_hex(raw).map_err(|err| invalid_edit(err.to_string()))?)
        }
        "schemeClr" => {
            let Some(slot) = base.attribute("val").and_then(|raw| color_map.resolve(raw)) else {
                return Ok(None);
            };
            ColorSource::Scheme(slot)
        }
        _ => return Ok(None),
    };
    let mut color = ColorRef {
        source,
        transforms: Vec::new(),
    };
    // A phClr fill operates on the reference *after* its own transforms.
    for parent in std::iter::once(base).chain(placeholder.then_some(fill)) {
        for node in parent.children().filter(Node::is_element) {
            let name = node.tag_name().name();
            if node.tag_name().namespace() != Some(A_NS)
                || !matches!(
                    name,
                    "tint" | "shade" | "alpha" | "alphaMod" | "lumMod" | "lumOff" | "satMod"
                )
            {
                continue;
            }
            let val = node
                .attribute("val")
                .and_then(|v| v.parse::<i32>().ok())
                .ok_or_else(|| {
                    invalid_edit(format!(
                        "a:{name} color transform has missing or invalid val"
                    ))
                })?;
            if matches!(name, "lumMod" | "lumOff" | "satMod") {
                // Theme slots must remain untransformed literals.
                if color_map.theme.is_none() {
                    return Err(invalid_edit("color transform requires a theme"));
                }
                color.transforms.push(match name {
                    "lumMod" => ColorTransform::LumMod(val),
                    "lumOff" => ColorTransform::LumOff(val),
                    _ => ColorTransform::SatMod(val),
                });
                continue;
            }
            if !(0..=100_000).contains(&val) {
                return Err(invalid_edit(format!(
                    "a:{name} color transform val {val} outside 0..=100000"
                )));
            }
            color.transforms.push(match name {
                "tint" => ColorTransform::Tint(val as u32),
                "shade" => ColorTransform::Shade(val as u32),
                "alpha" => ColorTransform::Alpha(val as u32),
                _ => ColorTransform::AlphaMod(val as u32),
            });
        }
    }
    Ok(Some(color))
}

fn parse_color_from_container(
    container: Node<'_, '_>,
    color_map: &ColorMap<'_>,
) -> Result<Option<ColorRef>, EditError> {
    let Some(solid_fill) = child(container, A_NS, "solidFill") else {
        return Ok(None);
    };
    parse_color_element(solid_fill, color_map)
}

fn parse_typeface(typeface: &str) -> Option<FontChoice> {
    if typeface.is_empty() {
        return None;
    }
    if let Some(suffix) = typeface.strip_prefix("+mj-") {
        if matches!(suffix, "lt" | "ea" | "cs") {
            return Some(FontChoice::major());
        }
    }
    if let Some(suffix) = typeface.strip_prefix("+mn-") {
        if matches!(suffix, "lt" | "ea" | "cs") {
            return Some(FontChoice::minor());
        }
    }
    Some(FontChoice::named(typeface))
}

fn parse_text_style_from_rpr(
    rpr: Node<'_, '_>,
    color_map: &ColorMap<'_>,
) -> Result<TextStyle, EditError> {
    let mut style = TextStyle::new();
    if let Some(size) = rpr.attribute("sz").and_then(|raw| raw.parse::<u32>().ok()) {
        if size > 0 {
            style.size_hundredths_pt = Some(size);
        }
    }
    if let Some(bold) = rpr.attribute("b").and_then(parse_bool_attribute) {
        style.bold = Some(bold);
    }
    if let Some(italic) = rpr.attribute("i").and_then(parse_bool_attribute) {
        style.italic = Some(italic);
    }
    if let Some(color) = parse_color_from_container(rpr, color_map)? {
        style.color = Some(color);
    }
    let mut fonts = FontOverride::new();
    for (local, script) in [
        ("latin", FontScript::Latin),
        ("ea", FontScript::EastAsian),
        ("cs", FontScript::ComplexScript),
    ] {
        if let Some(choice) = child(rpr, A_NS, local)
            .and_then(|node| node.attribute("typeface"))
            .and_then(parse_typeface)
        {
            match script {
                FontScript::Latin => fonts.latin = Some(choice),
                FontScript::EastAsian => fonts.east_asian = Some(choice),
                FontScript::ComplexScript => fonts.complex_script = Some(choice),
            }
        }
    }
    if !fonts.is_empty() {
        style.font_overrides = fonts;
    }
    Ok(style)
}

// Earlier layers take precedence independently for each property and script.
fn inherit(style: &mut TextStyle, parent: &TextStyle) {
    style.bold = style.bold.or(parent.bold);
    style.italic = style.italic.or(parent.italic);
    style.size_hundredths_pt = style.size_hundredths_pt.or(parent.size_hundredths_pt);
    if style.color.is_none() {
        style.color.clone_from(&parent.color);
    }
    let fonts = &mut style.font_overrides;
    if fonts.latin.is_none() {
        fonts.latin = parent.font_for_script(FontScript::Latin).cloned();
    }
    if fonts.east_asian.is_none() {
        fonts.east_asian = parent.font_for_script(FontScript::EastAsian).cloned();
    }
    if fonts.complex_script.is_none() {
        fonts.complex_script = parent.font_for_script(FontScript::ComplexScript).cloned();
    }
}

const LEVELS: [&str; 9] = [
    "lvl1pPr", "lvl2pPr", "lvl3pPr", "lvl4pPr", "lvl5pPr", "lvl6pPr", "lvl7pPr", "lvl8pPr",
    "lvl9pPr",
];

fn paragraph_level(paragraph: Node<'_, '_>) -> Result<usize, EditError> {
    child(paragraph, A_NS, "pPr")
        .and_then(|p| p.attribute("lvl"))
        .unwrap_or("0")
        .parse::<usize>()
        .ok()
        .filter(|lvl| *lvl < LEVELS.len())
        .ok_or_else(|| invalid_edit("paragraph level outside 0..=8"))
}

#[derive(Default)]
struct TextLevels {
    default: TextStyle,
    levels: BTreeMap<usize, TextStyle>,
}

impl TextLevels {
    fn parse(list: Option<Node<'_, '_>>, map: &ColorMap<'_>) -> Result<Self, EditError> {
        let mut result = Self::default();
        let Some(list) = list else { return Ok(result) };
        for node in list.children().filter(Node::is_element) {
            let Some(rpr) = child(node, A_NS, "defRPr") else {
                continue;
            };
            if is_el(node, A_NS, "defPPr") {
                result.default = parse_text_style_from_rpr(rpr, map)?;
            } else if let Some(level) = LEVELS.iter().position(|name| is_el(node, A_NS, name)) {
                result
                    .levels
                    .insert(level, parse_text_style_from_rpr(rpr, map)?);
            }
        }
        Ok(result)
    }

    fn at(&self, level: usize) -> TextStyle {
        let mut style = self.levels.get(&level).cloned().unwrap_or_default();
        inherit(&mut style, &self.default);
        style
    }
}

fn shape_transform<'a, 'input>(
    shape: Node<'a, 'input>,
) -> Result<Option<Node<'a, 'input>>, EditError> {
    let unique = |parent: Node<'a, 'input>, ns: &str, name: &str| {
        let mut nodes = parent.children().filter(|n| is_el(*n, ns, name));
        let first = nodes.next();
        if nodes.next().is_some() {
            return Err(invalid_edit(format!("duplicate geometry element {name}")));
        }
        Ok(first)
    };
    let Some(props) = unique(shape, PM_NS, "spPr")? else {
        return Ok(None);
    };
    let transform = unique(props, A_NS, "xfrm")?;
    if let Some(xfrm) = transform {
        unique(xfrm, A_NS, "off")?;
        unique(xfrm, A_NS, "ext")?;
    }
    Ok(transform)
}

pub(crate) fn parse_geometry_from_shape(
    shape: Node<'_, '_>,
) -> Result<Option<Geometry>, EditError> {
    let Some(xfrm) = shape_transform(shape)? else {
        return Ok(None);
    };
    let off = child(xfrm, A_NS, "off");
    let ext = child(xfrm, A_NS, "ext");
    let parse = |node: Node<'_, '_>, name: &str| -> Result<i64, EditError> {
        node.attribute(name)
            .and_then(|raw| raw.parse::<i64>().ok())
            .ok_or_else(|| invalid_edit(format!("geometry attribute {name} is missing or invalid")))
    };
    let (x, y) = match off {
        Some(node) => (parse(node, "x")?, parse(node, "y")?),
        None => (0, 0),
    };
    let (cx, cy) = match ext {
        Some(node) => (parse(node, "cx")?, parse(node, "cy")?),
        None => (0, 0),
    };
    if !valid_drawing_transform(x, y, cx, cy) {
        return Err(invalid_edit("shape exceeds DrawingML limits"));
    }
    Ok((off.is_some() && ext.is_some()).then_some(Geometry::new(x, y, cx, cy)))
}

fn parse_background(
    root: Node<'_, '_>,
    color_map: &ColorMap<'_>,
) -> Result<Option<Background>, EditError> {
    let Some(c_sld) = child(root, PM_NS, "cSld") else {
        return Ok(None);
    };
    let Some(bg) = child(c_sld, PM_NS, "bg") else {
        return Ok(None);
    };
    if let Some(bg_ref) = child(bg, PM_NS, "bgRef") {
        let idx = bg_ref
            .attribute("idx")
            .and_then(|raw| raw.parse::<u32>().ok())
            .ok_or_else(|| invalid_edit("invalid background style index"))?;
        let (list, index) = match idx {
            0 | 1000 => return Ok(None),
            1..=999 => ("fillStyleLst", idx - 1),
            _ => ("bgFillStyleLst", idx - 1001),
        };
        let styles = color_map
            .theme
            .and_then(|theme| theme.elements())
            .and_then(|elements| child(elements, A_NS, "fmtScheme"))
            .and_then(|scheme| child(scheme, A_NS, list));
        if let Some(styles) = styles {
            let fill = styles
                .children()
                .filter(|node| node.is_element() && node.tag_name().namespace() == Some(A_NS))
                .nth(index as usize)
                .ok_or_else(|| invalid_edit(format!("missing background style {idx}")))?;
            if !is_el(fill, A_NS, "solidFill") {
                return Err(invalid_edit(format!("unsupported background style {idx}")));
            }
            return Ok(parse_fill_color(fill, color_map, Some(bg_ref))?.map(Background::solid));
        }
        // Minimal themes may omit the format lists for the identity fill.
        if index != 0 {
            return Err(invalid_edit(format!("missing background style {idx}")));
        }
        return Ok(parse_color_element(bg_ref, color_map)?.map(Background::solid));
    }
    if let Some(bg_pr) = child(bg, PM_NS, "bgPr") {
        if let Some(color) = parse_color_from_container(bg_pr, color_map)? {
            return Ok(Some(Background::solid(color)));
        }
    }
    Ok(None)
}

struct ParsedPlaceholderShape {
    idx: u32,
    kind: PlaceholderKind,
    geometry: Option<Geometry>,
    styles: TextLevels,
}

/// Effective placeholder role: an omitted `type` defaults to `obj` per OOXML
/// `CT_Placeholder`, while present non-text or unknown types return `None` so
/// they stay outside the text-placeholder slice.
fn effective_placeholder_kind(ph: Node<'_, '_>) -> Option<PlaceholderKind> {
    match ph.attribute("type") {
        Some(raw) => PlaceholderKind::parse(raw),
        None => Some(PlaceholderKind::Object),
    }
}

/// OOXML `CT_Placeholder/@idx` defaults to `0` only when the attribute is
/// absent; a present malformed value is rejected instead of coerced to `0`.
fn parse_placeholder_idx(ph: Node<'_, '_>, part: &str) -> Result<u32, EditError> {
    if ph
        .parent_element()
        .is_some_and(|nv| nv.children().any(|n| n != ph && is_el(n, PM_NS, "ph")))
    {
        return Err(invalid_edit(format!("{part}: duplicate p:ph in p:nvPr")));
    }
    match ph.attribute("idx") {
        None => Ok(0),
        Some(raw) => raw.parse::<u32>().map_err(|_| {
            invalid_edit(format!(
                "{part}: placeholder idx {raw:?} is not a non-negative integer"
            ))
        }),
    }
}

/// Placeholder roles fall into three inheritance families: title
/// (`title`/`ctrTitle`), body (`body`/`subTitle`/`obj`) and chrome (`dt`,
/// `ftr`, `sldNum`, `hdr`), where chrome only matches the same role. Title and
/// body roles are never interchangeable even when they share an `idx`.
fn placeholder_kinds_compatible(a: PlaceholderKind, b: PlaceholderKind) -> bool {
    match (a, b) {
        (
            PlaceholderKind::Title | PlaceholderKind::CenteredTitle,
            PlaceholderKind::Title | PlaceholderKind::CenteredTitle,
        ) => true,
        (
            PlaceholderKind::Body | PlaceholderKind::Subtitle | PlaceholderKind::Object,
            PlaceholderKind::Body | PlaceholderKind::Subtitle | PlaceholderKind::Object,
        ) => true,
        _ => a == b,
    }
}

fn placeholder_nodes<'a, 'input>(
    root: Node<'a, 'input>,
) -> Result<Vec<(Node<'a, 'input>, Node<'a, 'input>)>, EditError> {
    let mut nodes = Vec::new();
    let invalid = |reason: crate::ReadOnlyReason| invalid_edit(reason.detail);
    let Some(tree) = slide::layout_path(root, &["cSld", "spTree"]).map_err(invalid)? else {
        return Ok(nodes);
    };
    for shape in tree.children().filter(|n| is_el(*n, PM_NS, "sp")) {
        if let Some(ph) = slide::layout_path(shape, &["nvSpPr", "nvPr", "ph"]).map_err(invalid)? {
            nodes.push((shape, ph));
        }
    }
    Ok(nodes)
}

fn parse_placeholder_shapes(
    root: Node<'_, '_>,
    part: &str,
    color_map: &ColorMap<'_>,
) -> Result<Vec<ParsedPlaceholderShape>, EditError> {
    let mut placeholders = Vec::new();
    for (candidate, ph) in placeholder_nodes(root)? {
        let idx = parse_placeholder_idx(ph, part)?;
        let Some(kind) = effective_placeholder_kind(ph) else {
            continue;
        };
        let geometry = parse_geometry_from_shape(candidate)?;
        let list = child(candidate, PM_NS, "txBody").and_then(|body| child(body, A_NS, "lstStyle"));
        placeholders.push(ParsedPlaceholderShape {
            idx,
            kind,
            geometry,
            styles: TextLevels::parse(list, color_map)?,
        });
    }
    Ok(placeholders)
}

fn parse_font_set(element: Node<'_, '_>) -> FontSet {
    let typeface = |local: &str| -> Option<String> {
        child(element, A_NS, local)
            .and_then(|node| node.attribute("typeface"))
            .filter(|value| !value.is_empty())
            .map(str::to_owned)
    };
    let latin = typeface("latin").unwrap_or_else(|| "Calibri".to_owned());
    let east_asian = typeface("ea").unwrap_or_else(|| latin.clone());
    let complex_script = typeface("cs").unwrap_or_else(|| latin.clone());
    FontSet::new(latin, east_asian, complex_script)
}

struct PackageTheme<'input> {
    model: Theme,
    xml: roxmltree::Document<'input>,
}

impl PackageTheme<'_> {
    fn elements(&self) -> Option<Node<'_, '_>> {
        child(self.xml.root_element(), A_NS, "themeElements")
    }

    fn supplemental_font(&self, role: FontRole, script: &str) -> Option<&str> {
        let scheme = child(self.elements()?, A_NS, "fontScheme")?;
        let set = child(
            scheme,
            A_NS,
            match role {
                FontRole::Major => "majorFont",
                FontRole::Minor => "minorFont",
            },
        )?;
        if child(set, A_NS, "ea")
            .and_then(|ea| ea.attribute("typeface"))
            .is_some_and(|s| !s.is_empty())
        {
            return None;
        }
        set.children()
            .find(|n| is_el(*n, A_NS, "font") && n.attribute("script") == Some(script))?
            .attribute("typeface")
            .filter(|s| !s.is_empty())
    }
}

fn unique_theme_slot<'a, 'i>(
    scheme: Node<'a, 'i>,
    part: &str,
    slot: ThemeColorSlot,
) -> Result<Node<'a, 'i>, EditError> {
    let mut matches = scheme.children().filter(|n| is_el(*n, A_NS, slot.as_str()));
    let node = matches
        .next()
        .ok_or_else(|| invalid_edit(format!("{part}: a:clrScheme is missing {slot}")))?;
    if matches.next().is_some() || node.children().filter(Node::is_element).nth(1).is_some() {
        return Err(invalid_edit(format!("{part}: ambiguous color slot {slot}")));
    }
    Ok(node)
}

fn parse_theme<'a>(
    entries: &'a Entries,
    part: &str,
    id: u32,
) -> Result<PackageTheme<'a>, EditError> {
    let xml = part_text(entries, part).map_err(integrity_reason)?;
    let doc = parse_xml(part, xml).map_err(integrity_reason)?;
    let root = doc.root_element();
    if !is_el(root, A_NS, "theme") {
        return Err(invalid_edit(format!("{part}: invalid theme root")));
    }
    let name = root
        .attribute("name")
        .filter(|value| {
            !value.is_empty()
                && value.trim() == *value
                && value.chars().count() <= 128
                && !value.chars().any(char::is_control)
        })
        .map(str::to_owned)
        .unwrap_or_else(|| format!("Theme {id}"));
    let theme_elements = child(root, A_NS, "themeElements")
        .ok_or_else(|| invalid_edit(format!("{part}: missing a:themeElements")))?;
    let clr_scheme = child(theme_elements, A_NS, "clrScheme")
        .ok_or_else(|| invalid_edit(format!("{part}: missing a:clrScheme")))?;
    let mut slots = [RgbColor::BLACK; 12];
    for (index, slot) in ThemeColorSlot::ALL.iter().enumerate() {
        let slot_element = unique_theme_slot(clr_scheme, part, *slot)?;
        let color = parse_color_element(slot_element, &ColorMap::default())?.ok_or_else(|| {
            invalid_edit(format!("{part}: color slot {} is empty", slot.as_str()))
        })?;
        let ColorSource::Rgb(rgb) = color.source else {
            return Err(invalid_edit(format!(
                "{part}: color slot {} is not a literal RGB color",
                slot.as_str()
            )));
        };
        // The fill parser skips unmodeled transforms. A palette entry must
        // be literal even when its transform is outside that subset.
        if slot_element
            .first_element_child()
            .and_then(|base| base.first_element_child())
            .is_some()
        {
            return Err(invalid_edit(format!(
                "{part}: theme slot {} carries unsupported transforms",
                slot.as_str()
            )));
        }
        slots[index] = rgb;
    }
    let font_scheme_element = child(theme_elements, A_NS, "fontScheme")
        .ok_or_else(|| invalid_edit(format!("{part}: missing a:fontScheme")))?;
    let major_font = child(font_scheme_element, A_NS, "majorFont")
        .ok_or_else(|| invalid_edit(format!("{part}: missing a:majorFont")))?;
    let minor_font = child(font_scheme_element, A_NS, "minorFont")
        .ok_or_else(|| invalid_edit(format!("{part}: missing a:minorFont")))?;
    let model = Theme::new(
        ThemeId(id),
        name,
        ColorScheme::from_array(slots),
        FontScheme::new(parse_font_set(major_font), parse_font_set(minor_font)),
    );
    Ok(PackageTheme { model, xml: doc })
}

#[derive(Default)]
struct PartStyles {
    shapes: Vec<ParsedPlaceholderShape>,
    defaults: BTreeMap<TextStyleSlot, TextLevels>,
}

impl PartStyles {
    fn parse(root: Node<'_, '_>, part: &str, map: &ColorMap<'_>) -> Result<Self, EditError> {
        let shapes = parse_placeholder_shapes(root, part, map)?;
        let mut defaults = BTreeMap::new();
        if let Some(tx) = child(root, PM_NS, "txStyles") {
            for slot in TextStyleSlot::ALL {
                let list = child(tx, PM_NS, &format!("{}Style", slot.as_str()));
                defaults.insert(slot, TextLevels::parse(list, map)?);
            }
        }
        Ok(Self { shapes, defaults })
    }

    fn first_level(&self) -> DefaultTextStyles {
        let mut result = DefaultTextStyles::new();
        for (slot, styles) in &self.defaults {
            *result.get_mut(*slot) = styles.at(0);
        }
        result
    }
}

#[derive(Clone, Copy, Default)]
struct StyleChain<'a> {
    layout: Option<&'a PartStyles>,
    master: Option<&'a PartStyles>,
}

struct BoundStyles<'a> {
    layout: Option<&'a ParsedPlaceholderShape>,
    master: Option<&'a ParsedPlaceholderShape>,
    defaults: Option<&'a TextLevels>,
    slot: TextStyleSlot,
}

impl<'a> StyleChain<'a> {
    fn bind(self, binding: Option<PlaceholderRef>) -> BoundStyles<'a> {
        let idx = binding.and_then(|ph| ph.idx).unwrap_or(0);
        let kind = binding.and_then(|ph| ph.kind);
        let layout = binding.and(self.layout).and_then(|part| {
            part.shapes.iter().find(|p| {
                p.idx == idx && kind.is_none_or(|k| placeholder_kinds_compatible(p.kind, k))
            })
        });
        let role = layout.map(|p| p.kind).or(kind);
        let slot = role
            .map(TextStyleSlot::for_placeholder)
            .unwrap_or(TextStyleSlot::Other);
        let master = binding.and(self.master).and_then(|part| {
            part.shapes
                .iter()
                .find(|p| {
                    p.idx == idx && role.is_none_or(|k| placeholder_kinds_compatible(p.kind, k))
                })
                .or_else(|| {
                    let kind = role?;
                    let mut matches = part.shapes.iter().filter(|p| p.kind == kind);
                    let first = matches.next()?;
                    (!kind.is_content() || matches.next().is_none()).then_some(first)
                })
        });
        BoundStyles {
            layout,
            master,
            slot,
            defaults: self.master.and_then(|part| part.defaults.get(&slot)),
        }
    }
}

impl BoundStyles<'_> {
    fn inherited(&self, level: usize) -> TextStyle {
        let mut result = TextStyle::new();
        for styles in [
            self.layout.map(|p| &p.styles),
            self.master.map(|p| &p.styles),
            self.defaults,
        ]
        .into_iter()
        .flatten()
        {
            inherit(&mut result, &styles.at(level));
        }
        result
    }

    fn font_role(&self) -> FontRole {
        if self.slot == TextStyleSlot::Title {
            FontRole::Major
        } else {
            FontRole::Minor
        }
    }
}

// Extraction and unbinding both project the first run. A later run's
// language must never replace the paragraph default for that run.
fn first_run_east_asian_script(
    run: Option<Node<'_, '_>>,
    defaults: Option<Node<'_, '_>>,
) -> Option<&'static str> {
    let lang = run
        .and_then(|r| r.attribute("lang"))
        .or_else(|| defaults.and_then(|r| r.attribute("lang")))?;
    let tag = lang.to_ascii_lowercase();
    let mut parts = tag.split('-');
    match parts.next()? {
        "ja" => Some("Jpan"),
        "ko" => Some("Hang"),
        "zh" => match parts.next()? {
            "hans" | "cn" | "sg" | "my" => Some("Hans"),
            "hant" | "tw" | "hk" | "mo" => Some("Hant"),
            _ => None,
        },
        _ => None,
    }
}

fn paragraph_style(
    body: Node<'_, '_>,
    paragraph: Node<'_, '_>,
    map: &ColorMap<'_>,
    bound: &BoundStyles<'_>,
) -> Result<TextStyle, EditError> {
    let level = paragraph_level(paragraph)?;
    let run = child(paragraph, A_NS, "r").and_then(|r| child(r, A_NS, "rPr"));
    let default = child(paragraph, A_NS, "pPr").and_then(|p| child(p, A_NS, "defRPr"));
    let mut style = TextStyle::new();
    for rpr in [run, default].into_iter().flatten() {
        inherit(&mut style, &parse_text_style_from_rpr(rpr, map)?);
    }
    let list = TextLevels::parse(child(body, A_NS, "lstStyle"), map)?;
    inherit(&mut style, &list.at(level));
    // The public model stores one default per role. Keep its normal cascade
    // for level one and project the selected deeper level for this element.
    if level != 0 {
        inherit(&mut style, &bound.inherited(level));
    }
    let script = first_run_east_asian_script(run, default);
    if let (Some(theme), Some(script)) = (map.theme, script) {
        let inherited = bound.inherited(level);
        let role = style
            .font_for_script(FontScript::EastAsian)
            .or_else(|| inherited.font_for_script(FontScript::EastAsian));
        let role = match role {
            Some(FontChoice::Named(_)) => return Ok(style),
            Some(FontChoice::Theme(role)) => *role,
            None => bound.font_role(),
        };
        if let Some(family) = theme.supplemental_font(role, script) {
            style.font_overrides.east_asian = Some(FontChoice::named(family));
        }
    }
    Ok(style)
}

struct MasterDraft {
    id: MasterId,
    master: SlideMaster,
}

struct ChromeRekey {
    layout_id: LayoutId,
    raw_idx: u32,
    kind: PlaceholderKind,
    synthetic: u32,
}

#[cfg(test)]
fn parse_slide_elements(xml: &str, part: &str) -> Result<Vec<SlideElement>, EditError> {
    let doc = parse_xml(part, xml).map_err(integrity_reason)?;
    parse_slide_elements_from_root(
        doc.root_element(),
        part,
        &ColorMap::default(),
        StyleChain::default(),
    )
}

fn parse_slide_elements_from_root(
    root: Node<'_, '_>,
    part: &str,
    color_map: &ColorMap<'_>,
    chain: StyleChain<'_>,
) -> Result<Vec<SlideElement>, EditError> {
    let Some(sp_tree) = child(root, PM_NS, "cSld").and_then(|c| child(c, PM_NS, "spTree")) else {
        return Ok(Vec::new());
    };
    let mut elements = Vec::new();
    for candidate in element_children(sp_tree) {
        if !is_el(candidate, PM_NS, "sp") {
            continue;
        }
        let Some(nv_sp) = child(candidate, PM_NS, "nvSpPr") else {
            continue;
        };
        let Some(cnv_pr) = child(nv_sp, PM_NS, "cNvPr") else {
            continue;
        };
        let id = cnv_pr
            .attribute("id")
            .and_then(|raw| raw.parse::<u32>().ok())
            .ok_or_else(|| invalid_edit(format!("{part}: shape has invalid cNvPr id")))?;
        let name = cnv_pr.attribute("name").unwrap_or("").to_owned();
        let placeholder =
            match child(nv_sp, PM_NS, "nvPr").and_then(|nv_pr| child(nv_pr, PM_NS, "ph")) {
                Some(ph) => {
                    let idx = parse_placeholder_idx(ph, part)?;
                    // Keep an omitted `type` as `None` so `extract_engine` can
                    // inherit the matched layout placeholder's role at the
                    // same `idx`; a present unknown/non-text type stays
                    // unbound.
                    let kind = match ph.attribute("type") {
                        None => Some(None),
                        Some(raw) => PlaceholderKind::parse(raw).map(Some),
                    };
                    kind.map(|kind| PlaceholderRef {
                        kind,
                        idx: Some(idx),
                    })
                }
                None => None,
            };
        let geometry = parse_geometry_from_shape(candidate)?;
        let text_style = child(candidate, PM_NS, "txBody")
            .and_then(|body| child(body, A_NS, "p").map(|paragraph| (body, paragraph)))
            .map(|(body, paragraph)| {
                paragraph_style(body, paragraph, color_map, &chain.bind(placeholder))
            })
            .transpose()?
            .unwrap_or_default();
        let mut element = SlideElement::new(ObjectId(id), name);
        element.placeholder = placeholder;
        element.geometry = geometry;
        element.text_style = text_style;
        elements.push(element);
    }
    Ok(elements)
}

/// Build a live [`InheritanceEngine`] from the current package parts. Missing
/// master placeholders are synthesized as empty placeholders (common in
/// minimal or externally authored decks) so layout inheritance remains
/// resolvable without copying any one layout's local style or geometry onto
/// sibling layouts; compatible content roles sharing an `idx` across layouts
/// under one master are aligned to the master role, while duplicate and
/// genuinely incompatible placeholder identities are still rejected by the
/// engine. An omitted `type` on a master/layout placeholder is always `obj`
/// (`Body` family).
pub(crate) fn extract_engine(entries: &Entries) -> Result<InheritanceEngine, EditError> {
    let state = parse_state(entries).map_err(integrity_reason)?;
    let slide_raw_ids = collect_slide_raw_placeholder_ids(&state.slides);

    let presentation_rels = parse_rels(
        entries,
        "ppt/_rels/presentation.xml.rels",
        "ppt/presentation.xml",
    )?;

    let mut theme_parts: BTreeSet<String> = entries
        .keys()
        .filter(|name| numbered_part(name, "ppt/theme/theme", ".xml"))
        .cloned()
        .collect();
    for rel in &presentation_rels {
        if rel.kind == RT_THEME {
            theme_parts.insert(rel.resolved.clone());
        }
    }

    let mut engine = InheritanceEngine::new();
    let mut themes = BTreeMap::new();
    for part in &theme_parts {
        let Some(id) = part_number(part, "ppt/theme/theme", ".xml") else {
            continue;
        };
        let theme = parse_theme(entries, part, id)?;
        engine
            .insert_theme(theme.model.clone())
            .map_err(|diagnostic| invalid_edit(diagnostic.to_string()))?;
        themes.insert(ThemeId(id), theme);
    }

    let mut master_styles = BTreeMap::new();
    let mut layout_styles = BTreeMap::new();
    let mut master_drafts: Vec<MasterDraft> = Vec::new();
    let mut master_color_maps = BTreeMap::new();
    let mut layout_color_maps = BTreeMap::new();
    let mut layout_drafts: Vec<SlideLayout> = Vec::new();
    let mut chrome_rekeys: Vec<ChromeRekey> = Vec::new();
    let mut synthetic_ids_by_layout: BTreeMap<LayoutId, BTreeSet<u32>> = BTreeMap::new();

    let master_parts: Vec<String> = entries
        .keys()
        .filter(|name| numbered_part(name, "ppt/slideMasters/slideMaster", ".xml"))
        .cloned()
        .collect();
    for part in &master_parts {
        let Some(id) = part_number(part, "ppt/slideMasters/slideMaster", ".xml") else {
            continue;
        };
        let master_rels_part = rels_part_for(part)?;
        let rels = parse_rels(entries, &master_rels_part, part)?;
        let theme_part = rels
            .iter()
            .find(|rel| rel.kind == RT_THEME)
            .ok_or_else(|| invalid_edit(format!("{part}: missing theme relationship")))?;
        let theme_id = part_number(&theme_part.resolved, "ppt/theme/theme", ".xml")
            .ok_or_else(|| invalid_edit(format!("{part}: unexpected theme target")))?;
        let xml = require_part_root(entries, part, PM_NS, "sldMaster")?;
        let doc = parse_xml(part, &xml).map_err(integrity_reason)?;
        let root = doc.root_element();
        let name = child(root, PM_NS, "cSld")
            .and_then(|c_sld| c_sld.attribute("name"))
            .map(str::to_owned)
            .unwrap_or_else(|| format!("Master {id}"));
        let mut color_map = ColorMap::from_master(root);
        color_map.theme = themes.get(&ThemeId(theme_id));
        master_color_maps.insert(MasterId(id), color_map);
        let background = parse_background(root, &color_map)?;
        let styles = PartStyles::parse(root, part, &color_map)?;
        let mut master = SlideMaster::new(MasterId(id), name, ThemeId(theme_id))
            .with_default_text_styles(styles.first_level());
        if let Some(background) = background {
            master = master.with_background(background);
        }
        for placeholder in &styles.shapes {
            master = master.with_placeholder(
                MasterPlaceholder::new(
                    PlaceholderId(placeholder.idx),
                    placeholder.kind,
                    placeholder.geometry.unwrap_or_else(|| {
                        Geometry::new(0, 0, state.slide_width, state.slide_height)
                    }),
                )
                .with_text_style(placeholder.styles.at(0)),
            );
        }
        master_styles.insert(master.id, styles);
        master_drafts.push(MasterDraft {
            id: MasterId(id),
            master,
        });
    }

    let layout_parts: Vec<String> = entries
        .keys()
        .filter(|name| numbered_part(name, "ppt/slideLayouts/slideLayout", ".xml"))
        .cloned()
        .collect();
    for part in &layout_parts {
        let Some(id) = part_number(part, "ppt/slideLayouts/slideLayout", ".xml") else {
            continue;
        };
        let layout_rels_part = rels_part_for(part)?;
        let rels = parse_rels(entries, &layout_rels_part, part)?;
        let master_part = rels
            .iter()
            .find(|rel| rel.kind == RT_SLIDE_MASTER)
            .ok_or_else(|| invalid_edit(format!("{part}: missing master relationship")))?;
        let master_id = part_number(
            &master_part.resolved,
            "ppt/slideMasters/slideMaster",
            ".xml",
        )
        .ok_or_else(|| invalid_edit(format!("{part}: unexpected master target")))?;
        let xml = require_part_root(entries, part, PM_NS, "sldLayout")?;
        let doc = parse_xml(part, &xml).map_err(integrity_reason)?;
        let root = doc.root_element();
        let name = child(root, PM_NS, "cSld")
            .and_then(|c_sld| c_sld.attribute("name"))
            .map(str::to_owned)
            .unwrap_or_else(|| format!("Layout {id}"));
        let color_map = master_color_maps
            .get(&MasterId(master_id))
            .copied()
            .unwrap_or_default()
            .with_override(root);
        layout_color_maps.insert(LayoutId(id), color_map);
        let background = parse_background(root, &color_map)?;
        let mut layout = SlideLayout::new(LayoutId(id), name, MasterId(master_id));
        if let Some(background) = background {
            layout = layout.with_background(background);
        }
        let styles = PartStyles::parse(root, part, &color_map)?;
        for placeholder in &styles.shapes {
            let mut layout_placeholder =
                LayoutPlaceholder::new(PlaceholderId(placeholder.idx), placeholder.kind)
                    .with_text_style(placeholder.styles.at(0));
            if let Some(geometry) = placeholder.geometry {
                layout_placeholder = layout_placeholder.with_geometry(geometry);
            }
            layout = layout.with_placeholder(layout_placeholder);
        }
        layout_styles.insert(layout.id, styles);
        layout_drafts.push(layout);
    }

    // Reconcile layout placeholders with their master. Content roles bind by
    // idx and compatible family, then by unique exact role. Missing content
    // placeholders are synthesized at each idx with an empty text style and
    // default slide-bounds geometry so no sibling layout's local overrides leak
    // across layouts, while genuinely incompatible roles are left for the
    // engine to reject explicitly. Chrome placeholders (`dt`/`ftr`/`sldNum`/
    // `hdr`) bind by chrome kind instead of raw idx (standard Office Theme
    // masters put chrome at idx 2..4 while layouts put content there and chrome
    // at 10..12), and master chrome ids are re-keyed in memory when they
    // collide with layout content ids. Nothing is rewritten in the package
    // parts.
    for layout_draft in &layout_drafts {
        ensure_unique_layout_placeholder_ids(layout_draft)?;
    }
    for draft in &mut master_drafts {
        let original = draft.master.placeholders.clone();
        let mut original_ids = BTreeSet::new();
        for placeholder in &original {
            if !original_ids.insert(placeholder.id.0) {
                return Err(invalid_edit(format!(
                    "master {} defines duplicate placeholder id {}",
                    draft.id, placeholder.id
                )));
            }
        }
        let mut final_master: BTreeMap<u32, MasterPlaceholder> = original
            .iter()
            .filter(|placeholder| placeholder.kind.is_content())
            .map(|placeholder| (placeholder.id.0, placeholder.clone()))
            .collect();

        // Content/title placeholders bind by idx and compatible family.
        for layout_draft in &mut layout_drafts {
            if layout_draft.master != draft.id {
                continue;
            }
            for placeholder in &mut layout_draft.placeholders {
                if !placeholder.kind.is_content() {
                    continue;
                }
                let idx = placeholder.id.0;
                if let Some(canonical) = final_master.get(&idx) {
                    if placeholder_kinds_compatible(placeholder.kind, canonical.kind) {
                        placeholder.kind = canonical.kind;
                    }
                } else {
                    // Search only real master shapes. A previously generated
                    // alias must not make a unique role ambiguous.
                    let mut matches = original.iter().filter(|p| p.kind == placeholder.kind);
                    let bound = match (matches.next(), matches.next()) {
                        (Some(template), None) => MasterPlaceholder {
                            id: placeholder.id,
                            ..template.clone()
                        },
                        (None, _) => MasterPlaceholder::new(
                            placeholder.id,
                            placeholder.kind,
                            Geometry::new(0, 0, state.slide_width, state.slide_height),
                        ),
                        _ => return Err(invalid_edit(format!(
                            "ambiguous-placeholder: master {} has multiple {} placeholders for idx {idx}",
                            draft.id, placeholder.kind.as_str()
                        ))),
                    };
                    final_master.insert(idx, bound);
                }
            }
        }

        // Chrome placeholders bind by chrome kind. A layout chrome placeholder
        // at idx 11 inherits the master's footer definition even when the
        // master stores its footer at idx 3. When a layout chrome raw idx
        // collides with an incompatible master entry (for example a sibling
        // layout's content at idx 2, or another chrome role at idx 10), that
        // layout placeholder is re-keyed in memory to a deterministic
        // synthetic id strictly above every raw master/layout idx and a
        // matching master placeholder is materialized under the same id.
        // Slides bound to that exact layout raw idx and chrome kind follow the
        // synthetic id in memory; no package part is rewritten here.
        let master_id = draft.id;
        let reserved_ids: BTreeSet<u32> = original
            .iter()
            .map(|placeholder| placeholder.id.0)
            .chain(
                layout_drafts
                    .iter()
                    .filter(|layout_draft| layout_draft.master == master_id)
                    .flat_map(|layout_draft| {
                        layout_draft
                            .placeholders
                            .iter()
                            .map(|placeholder| placeholder.id.0)
                    }),
            )
            .chain(slide_raw_ids.iter().copied())
            .collect();
        let max_raw_id = reserved_ids.iter().copied().max().unwrap_or(0);
        let mut next_synthetic = u64::from(max_raw_id) + 1;
        for kind in [
            PlaceholderKind::Date,
            PlaceholderKind::Footer,
            PlaceholderKind::SlideNumber,
            PlaceholderKind::Header,
        ] {
            let originals: Vec<MasterPlaceholder> = original
                .iter()
                .filter(|placeholder| placeholder.kind == kind)
                .cloned()
                .collect();
            let layout_locations: Vec<(usize, usize, u32)> = layout_drafts
                .iter()
                .enumerate()
                .filter(|(_, layout_draft)| layout_draft.master == master_id)
                .flat_map(|(layout_index, layout_draft)| {
                    layout_draft
                        .placeholders
                        .iter()
                        .enumerate()
                        .filter(move |(_, placeholder)| placeholder.kind == kind)
                        .map(move |(placeholder_index, placeholder)| {
                            (layout_index, placeholder_index, placeholder.id.0)
                        })
                })
                .collect();
            let mut used_indices: Vec<u32> = Vec::new();
            for (_, _, raw_idx) in &layout_locations {
                if !used_indices.contains(raw_idx) {
                    used_indices.push(*raw_idx);
                }
            }
            let mut rekeyed_indices: BTreeMap<u32, u32> = BTreeMap::new();
            if originals.is_empty() {
                for idx in used_indices {
                    match final_master.get(&idx) {
                        Some(existing) if existing.kind == kind => {}
                        Some(_) => {
                            let synthetic = allocate_placeholder_id(
                                &final_master,
                                &reserved_ids,
                                &mut next_synthetic,
                            )?;
                            let synthesized = MasterPlaceholder::new(
                                PlaceholderId(synthetic),
                                kind,
                                Geometry::new(0, 0, state.slide_width, state.slide_height),
                            );
                            final_master.insert(synthetic, synthesized);
                            rekeyed_indices.insert(idx, synthetic);
                        }
                        None => {
                            let synthesized = MasterPlaceholder::new(
                                PlaceholderId(idx),
                                kind,
                                Geometry::new(0, 0, state.slide_width, state.slide_height),
                            );
                            final_master.insert(idx, synthesized);
                        }
                    }
                }
            } else if used_indices.is_empty() {
                for placeholder in &originals {
                    let target_id = if final_master.contains_key(&placeholder.id.0) {
                        allocate_placeholder_id(&final_master, &reserved_ids, &mut next_synthetic)?
                    } else {
                        placeholder.id.0
                    };
                    let mut moved = placeholder.clone();
                    moved.id = PlaceholderId(target_id);
                    final_master.insert(target_id, moved);
                }
            } else {
                let fallback_index = used_indices
                    .iter()
                    .find_map(|idx| originals.iter().position(|p| p.id.0 == *idx))
                    .unwrap_or(0);
                let mut consumed_originals: BTreeSet<usize> = BTreeSet::new();
                for idx in used_indices {
                    let matched = originals.iter().position(|p| p.id.0 == idx);
                    match final_master.get(&idx) {
                        Some(existing) if existing.kind == kind => {}
                        Some(_) => {
                            let template_index = matched.unwrap_or(fallback_index);
                            consumed_originals.insert(template_index);
                            let synthetic = allocate_placeholder_id(
                                &final_master,
                                &reserved_ids,
                                &mut next_synthetic,
                            )?;
                            let mut bound = originals[template_index].clone();
                            bound.id = PlaceholderId(synthetic);
                            final_master.insert(synthetic, bound);
                            rekeyed_indices.insert(idx, synthetic);
                        }
                        None => {
                            let template_index = matched.unwrap_or(fallback_index);
                            consumed_originals.insert(template_index);
                            let mut bound = originals[template_index].clone();
                            bound.id = PlaceholderId(idx);
                            final_master.insert(idx, bound);
                        }
                    }
                }
                for (index, placeholder) in originals.iter().enumerate() {
                    if consumed_originals.contains(&index) {
                        continue;
                    }
                    let target_id = if final_master.contains_key(&placeholder.id.0) {
                        allocate_placeholder_id(&final_master, &reserved_ids, &mut next_synthetic)?
                    } else {
                        placeholder.id.0
                    };
                    let mut moved = placeholder.clone();
                    moved.id = PlaceholderId(target_id);
                    final_master.insert(target_id, moved);
                }
            }
            for (layout_index, placeholder_index, raw_idx) in layout_locations {
                let Some(&synthetic) = rekeyed_indices.get(&raw_idx) else {
                    continue;
                };
                let layout_id = layout_drafts[layout_index].id;
                let layout_draft = &mut layout_drafts[layout_index];
                layout_draft.placeholders[placeholder_index].id = PlaceholderId(synthetic);
                synthetic_ids_by_layout
                    .entry(layout_id)
                    .or_default()
                    .insert(synthetic);
                chrome_rekeys.push(ChromeRekey {
                    layout_id,
                    raw_idx,
                    kind,
                    synthetic,
                });
            }
        }
        draft.master.placeholders = final_master.into_values().collect();
    }

    for draft in master_drafts {
        engine
            .insert_master(draft.master)
            .map_err(|diagnostic| invalid_edit(diagnostic.to_string()))?;
    }
    for draft in layout_drafts {
        engine
            .insert_layout(draft)
            .map_err(|diagnostic| invalid_edit(diagnostic.to_string()))?;
    }

    for slide_state in &state.slides {
        let slide_rels_part = rels_part_for(&slide_state.part)?;
        let slide_rels = parse_rels(entries, &slide_rels_part, &slide_state.part)?;
        let layout_part = slide_rels
            .iter()
            .find(|rel| rel.kind == RT_SLIDE_LAYOUT)
            .ok_or_else(|| {
                invalid_edit(format!("{}: missing layout relationship", slide_state.part))
            })?;
        let layout_id = part_number(
            &layout_part.resolved,
            "ppt/slideLayouts/slideLayout",
            ".xml",
        )
        .ok_or_else(|| invalid_edit(format!("{}: unexpected layout target", slide_state.part)))?;
        let layout_key = LayoutId(layout_id);
        let xml = part_text(entries, &slide_state.part).map_err(integrity_reason)?;
        let slide_doc = parse_xml(&slide_state.part, xml).map_err(integrity_reason)?;
        let slide_root = slide_doc.root_element();
        let color_map = layout_color_maps
            .get(&layout_key)
            .copied()
            .or_else(|| {
                engine
                    .layout(layout_key)
                    .and_then(|layout| master_color_maps.get(&layout.master).copied())
            })
            .unwrap_or_default()
            .with_override(slide_root);
        let background = parse_background(slide_root, &color_map)?;
        let chain = StyleChain {
            layout: layout_styles.get(&layout_key),
            master: engine
                .layout(layout_key)
                .and_then(|layout| master_styles.get(&layout.master)),
        };
        let mut elements =
            parse_slide_elements_from_root(slide_root, &slide_state.part, &color_map, chain)?;
        // Both readers traverse only the admitted direct p:sp children, in
        // document order. Carry the effective root-group visibility through.
        if elements.len() != slide_state.shapes.len() {
            return Err(invalid_edit(format!(
                "{}: inconsistent shape list",
                slide_state.part
            )));
        }
        for (element, shape) in elements.iter_mut().zip(&slide_state.shapes) {
            if element.id != ObjectId(shape.id) {
                return Err(invalid_edit(format!(
                    "{}: inconsistent shape id",
                    slide_state.part
                )));
            }
            if shape.hidden {
                element.hidden = Some(true);
            }
            let element_id = element.id;
            let Some(reference) = element.placeholder.as_mut() else {
                continue;
            };
            let Some(raw_idx) = reference.idx else {
                continue;
            };
            let mut idx = raw_idx;
            let rekey = chrome_rekeys.iter().find(|rekey| {
                rekey.layout_id == layout_key
                    && rekey.raw_idx == raw_idx
                    && reference.kind.is_none_or(|kind| kind == rekey.kind)
            });
            if rekey.is_none()
                && synthetic_ids_by_layout
                    .get(&layout_key)
                    .is_some_and(|ids| ids.contains(&raw_idx))
            {
                return Err(invalid_edit(format!(
                    "unresolved-placeholder: slide {} element {} binds placeholder idx {raw_idx}, which layout {layout_key} does not define",
                    slide_state.id, element_id
                )));
            }
            if let Some(rekey) = rekey {
                // An omitted slide `type` follows the layout's original raw
                // idx only when the layout still defines a placeholder there;
                // otherwise it follows the re-keyed chrome placeholder.
                let layout_defines_raw_idx = reference.kind.is_none()
                    && engine.layout(layout_key).is_some_and(|layout| {
                        layout
                            .placeholders
                            .iter()
                            .any(|placeholder| placeholder.id == PlaceholderId(raw_idx))
                    });
                if !layout_defines_raw_idx {
                    idx = rekey.synthetic;
                    reference.idx = Some(idx);
                }
            }
            let layout_kind = engine.layout(layout_key).and_then(|layout| {
                let id = PlaceholderId(idx);
                let mut matches = layout
                    .placeholders
                    .iter()
                    .filter(|placeholder| placeholder.id == id);
                let first = matches.next()?;
                if matches.next().is_some() {
                    None
                } else {
                    Some(first.kind)
                }
            });
            let Some(layout_kind) = layout_kind else {
                continue;
            };
            match reference.kind {
                None => reference.kind = Some(layout_kind),
                Some(kind) if placeholder_kinds_compatible(kind, layout_kind) => {
                    reference.kind = Some(layout_kind);
                }
                Some(_) => {}
            }
        }
        let mut slide = Slide::new(
            slide_state.id,
            format!("Slide {}", slide_state.id),
            LayoutId(layout_id),
        )
        .with_hidden(slide_state.hidden);
        if let Some(background) = background {
            slide = slide.with_background(background);
        }
        for element in elements {
            slide = slide.with_element(element);
        }
        engine
            .insert_slide(slide)
            .map_err(|diagnostic| invalid_edit(diagnostic.to_string()))?;
    }
    Ok(engine)
}

fn allocate_placeholder_id(
    used: &BTreeMap<u32, MasterPlaceholder>,
    reserved: &BTreeSet<u32>,
    next: &mut u64,
) -> Result<u32, EditError> {
    while *next <= u64::from(u32::MAX) {
        let candidate = u32::try_from(*next)
            .map_err(|_| invalid_edit("master placeholder id space is exhausted"))?;
        *next += 1;
        if !used.contains_key(&candidate) && !reserved.contains(&candidate) {
            return Ok(candidate);
        }
    }
    // A raw master, layout or slide placeholder index may sit at `u32::MAX`,
    // pushing the direct allocation cursor past the representable range. Scan
    // the whole `u32` space for an id unused by the master and unreserved by
    // any raw placeholder id before failing closed.
    for candidate in 0..=u32::MAX {
        if !used.contains_key(&candidate) && !reserved.contains(&candidate) {
            return Ok(candidate);
        }
    }
    Err(invalid_edit("master placeholder id space is exhausted"))
}

fn collect_slide_raw_placeholder_ids(slides: &[SlideState]) -> BTreeSet<u32> {
    slides
        .iter()
        .flat_map(|slide| &slide.shapes)
        .filter_map(|shape| shape.placeholder.map(|ph| ph.idx.unwrap_or(0)))
        .collect()
}

fn ensure_unique_layout_placeholder_ids(layout: &SlideLayout) -> Result<(), EditError> {
    let mut seen = BTreeSet::new();
    for placeholder in &layout.placeholders {
        if !seen.insert(placeholder.id.0) {
            return Err(invalid_edit(format!(
                "layout {} defines duplicate placeholder id {}",
                layout.id, placeholder.id
            )));
        }
    }
    Ok(())
}

fn escape_family(family: &str) -> Result<String, EditError> {
    validate_font_family(family).map_err(invalid_edit)?;
    Ok(xml_escape_attr(family))
}

/// Persist one theme color slot in `ppt/theme/themeN.xml`.
pub(crate) fn set_theme_color(
    entries: &mut Entries,
    theme_part: &str,
    slot: ThemeColorSlot,
    color: RgbColor,
) -> Result<bool, EditError> {
    if !is_allowed_part(theme_part) || !numbered_part(theme_part, "ppt/theme/theme", ".xml") {
        return Err(invalid_edit(format!("{theme_part} is not a theme part")));
    }
    let xml = require_part_root(entries, theme_part, A_NS, "theme")?;
    let doc = parse_xml(theme_part, &xml).map_err(integrity_reason)?;
    let root = doc.root_element();
    let theme_elements = child(root, A_NS, "themeElements")
        .ok_or_else(|| invalid_edit(format!("{theme_part}: missing a:themeElements")))?;
    let clr_scheme = child(theme_elements, A_NS, "clrScheme")
        .ok_or_else(|| invalid_edit(format!("{theme_part}: missing a:clrScheme")))?;
    let slot_element = unique_theme_slot(clr_scheme, theme_part, slot)?;
    // The slot's own prefix (including the default namespace) is known to
    // resolve to DrawingML here, even when a producer has rebound "a".
    let name = crate::ooxml::qname_of(&xml[slot_element.range()])
        .ok_or_else(|| invalid_edit(format!("{theme_part}: malformed color slot")))?;
    let prefix = name
        .strip_suffix(slot.as_str())
        .ok_or_else(|| invalid_edit(format!("{theme_part}: unexpected color slot name")))?;
    let replacement = format!("<{prefix}srgbClr val=\"{}\"/>", color.to_hex());
    let updated = replace_element_inner(&xml, slot_element.range(), &replacement)
        .ok_or_else(|| invalid_edit(format!("{theme_part}: could not rewrite slot {slot}")))?;
    if updated == xml {
        return Ok(false);
    }
    entries.insert(theme_part.to_owned(), updated.into_bytes());
    Ok(true)
}

/// Persist one major/minor font family for one script in a theme part.
pub(crate) fn set_theme_font_family(
    entries: &mut Entries,
    theme_part: &str,
    role: FontRole,
    script: FontScript,
    family: &str,
) -> Result<bool, EditError> {
    if !is_allowed_part(theme_part) || !numbered_part(theme_part, "ppt/theme/theme", ".xml") {
        return Err(invalid_edit(format!("{theme_part} is not a theme part")));
    }
    let escaped = escape_family(family)?;
    let xml = require_part_root(entries, theme_part, A_NS, "theme")?;
    let doc = parse_xml(theme_part, &xml).map_err(integrity_reason)?;
    let root = doc.root_element();
    let theme_elements = child(root, A_NS, "themeElements")
        .ok_or_else(|| invalid_edit(format!("{theme_part}: missing a:themeElements")))?;
    let font_scheme = child(theme_elements, A_NS, "fontScheme")
        .ok_or_else(|| invalid_edit(format!("{theme_part}: missing a:fontScheme")))?;
    let role_local = match role {
        FontRole::Major => "majorFont",
        FontRole::Minor => "minorFont",
    };
    let role_element = child(font_scheme, A_NS, role_local)
        .ok_or_else(|| invalid_edit(format!("{theme_part}: missing a:{role_local}")))?;
    let script_local = match script {
        FontScript::Latin => "latin",
        FontScript::EastAsian => "ea",
        FontScript::ComplexScript => "cs",
    };
    let updated = if let Some(font_element) = child(role_element, A_NS, script_local) {
        if let Some(attribute) = font_element.attribute_node("typeface") {
            if attribute.value() == family {
                return Ok(false);
            }
            let value = attribute.range_value();
            splice(&xml, value.start, value.end, &escaped)
                .ok_or_else(|| invalid_edit(format!("{theme_part}: could not update typeface")))?
        } else {
            insert_attr(
                &xml,
                font_element.range(),
                &format!("typeface=\"{escaped}\""),
            )
            .ok_or_else(|| invalid_edit(format!("{theme_part}: could not insert typeface")))?
        }
    } else {
        let ns = namespace_decl(role_element, "a", A_NS);
        let markup = format!(r#"<a:{script_local}{ns} typeface="{escaped}"/>"#);
        let next = role_element.children().find(|node| {
            is_el(*node, A_NS, "font")
                || is_el(*node, A_NS, "extLst")
                || (script == FontScript::Latin && is_el(*node, A_NS, "ea"))
                || (script != FontScript::ComplexScript && is_el(*node, A_NS, "cs"))
        });
        if let Some(next) = next {
            let at = next.range().start;
            splice(&xml, at, at, &markup)
        } else {
            append_child_markup(&xml, role_element.range(), &markup)
        }
        .ok_or_else(|| invalid_edit(format!("{theme_part}: could not insert font element")))?
    };
    if updated == xml {
        return Ok(false);
    }
    entries.insert(theme_part.to_owned(), updated.into_bytes());
    Ok(true)
}

fn unique_placeholder<'a, 'input>(
    root: Node<'a, 'input>,
    part: &str,
    selector: PlaceholderRef,
) -> Result<Node<'a, 'input>, EditError> {
    if selector.kind.is_none() && selector.idx.is_none() {
        return Err(invalid_edit(format!("{part}: empty placeholder selector")));
    }
    let mut matched = None;
    for (shape, ph) in placeholder_nodes(root)? {
        let idx = parse_placeholder_idx(ph, part)?;
        let Some(kind) = effective_placeholder_kind(ph) else {
            continue;
        };
        if selector.kind.is_some_and(|k| k != kind) || selector.idx.is_some_and(|i| i != idx) {
            continue;
        }
        if matched.replace(shape).is_some() {
            return Err(invalid_edit(format!(
                "{part}: ambiguous-placeholder: multiple placeholders match the selector"
            )));
        }
    }
    matched.ok_or_else(|| invalid_edit(format!("{part}: no placeholder matches the selector")))
}

fn namespace_decl(parent: Node<'_, '_>, prefix: &str, uri: &str) -> String {
    if parent.lookup_namespace_uri(Some(prefix)) == Some(uri) {
        String::new()
    } else {
        format!(r#" xmlns:{prefix}="{uri}""#)
    }
}

fn xfrm_children(ns: &str, geometry: Geometry) -> Result<(String, String), EditError> {
    if !valid_drawing_transform(geometry.x, geometry.y, geometry.width, geometry.height) {
        return Err(invalid_edit("placeholder exceeds DrawingML limits"));
    }
    Ok((
        format!(r#"<a:off{ns} x="{}" y="{}"/>"#, geometry.x, geometry.y),
        format!(
            r#"<a:ext{ns} cx="{}" cy="{}"/>"#,
            geometry.width, geometry.height
        ),
    ))
}

/// Persist one layout or master placeholder geometry override.
pub(crate) fn set_placeholder_geometry(
    entries: &mut Entries,
    part: &str,
    selector: PlaceholderRef,
    geometry: Geometry,
) -> Result<bool, EditError> {
    geometry
        .validate()
        .map_err(|diagnostic| invalid_edit(diagnostic.to_string()))?;
    let xml = part_text(entries, part)
        .map_err(integrity_reason)?
        .to_owned();
    let doc = parse_xml(part, &xml).map_err(integrity_reason)?;
    let root = doc.root_element();
    if !is_el(root, PM_NS, "sldLayout") && !is_el(root, PM_NS, "sldMaster") {
        return Err(invalid_edit(format!(
            "{part}: root is neither p:sldLayout nor p:sldMaster"
        )));
    }
    let shape = unique_placeholder(root, part, selector)?;
    let updated = if let Some(xfrm) = shape_transform(shape)? {
        if has_non_whitespace_text(xfrm)
            || xfrm.children().filter(Node::is_element).any(|node| {
                let fields = if is_el(node, A_NS, "off") {
                    ["x", "y"]
                } else if is_el(node, A_NS, "ext") {
                    ["cx", "cy"]
                } else {
                    return true;
                };
                node.first_element_child().is_some()
                    || has_non_whitespace_text(node)
                    || node
                        .attributes()
                        .any(|attr| attr.namespace().is_some() || !fields.contains(&attr.name()))
            })
        {
            return Err(invalid_edit(format!(
                "{part}: geometry edit would discard unsupported a:xfrm content"
            )));
        }
        let (off, ext) = xfrm_children(&namespace_decl(xfrm, "a", A_NS), geometry)?;
        replace_element_inner(&xml, xfrm.range(), &format!("{off}{ext}"))
            .ok_or_else(|| invalid_edit(format!("{part}: could not rewrite a:xfrm")))?
    } else {
        insert_shape_transform(part, &xml, shape, geometry)?
    };
    if updated == xml {
        return Ok(false);
    }
    // Verify using the same namespace-aware reader as inheritance extraction.
    let candidate = parse_xml(part, &updated).map_err(integrity_reason)?;
    let edited = unique_placeholder(candidate.root_element(), part, selector)?;
    if parse_geometry_from_shape(edited)? != Some(geometry) {
        return Err(invalid_edit(format!(
            "{part}: placeholder geometry did not persist"
        )));
    }
    entries.insert(part.to_owned(), updated.into_bytes());
    Ok(true)
}

enum PlaceholderRewrite {
    RebindIndex(u32),
    Unbind(PlaceholderRef),
}

fn find_slide_shape_node<'a, 'input>(
    sp_tree: Node<'a, 'input>,
    shape_id: u32,
) -> Option<Node<'a, 'input>> {
    element_children(sp_tree).into_iter().find(|candidate| {
        is_el(*candidate, PM_NS, "sp")
            && child(*candidate, PM_NS, "nvSpPr")
                .and_then(|nv| child(nv, PM_NS, "cNvPr"))
                .and_then(|cnv| cnv.attribute("id"))
                .and_then(|raw| raw.parse::<u32>().ok())
                == Some(shape_id)
    })
}

fn rewrite_shape_placeholder_idx(
    slide_part: &str,
    slide_xml: &str,
    shape_id: u32,
    new_idx: u32,
) -> Result<String, EditError> {
    let doc = parse_xml(slide_part, slide_xml).map_err(integrity_reason)?;
    let root = doc.root_element();
    let sp_tree = child(root, PM_NS, "cSld")
        .and_then(|c| child(c, PM_NS, "spTree"))
        .ok_or_else(|| invalid_edit(format!("{slide_part}: missing p:spTree")))?;
    let shape = find_slide_shape_node(sp_tree, shape_id)
        .ok_or_else(|| invalid_edit(format!("{slide_part}: shape {shape_id} not found")))?;
    let ph = child(shape, PM_NS, "nvSpPr")
        .and_then(|nv| child(nv, PM_NS, "nvPr"))
        .and_then(|nv_pr| child(nv_pr, PM_NS, "ph"))
        .ok_or_else(|| invalid_edit(format!("{slide_part}: shape {shape_id} has no p:ph")))?;
    if let Some(attribute) = ph.attribute_node("idx") {
        let range = attribute.range_value();
        return splice(slide_xml, range.start, range.end, &new_idx.to_string())
            .ok_or_else(|| invalid_edit(format!("{slide_part}: could not rewrite p:ph/@idx")));
    }
    insert_attr(slide_xml, ph.range(), &format!("idx=\"{new_idx}\""))
        .ok_or_else(|| invalid_edit(format!("{slide_part}: could not add p:ph/@idx")))
}

fn ensure_slide_shape_geometry(
    slide_part: &str,
    slide_xml: &str,
    shape_id: u32,
    geometry: Geometry,
) -> Result<String, EditError> {
    geometry
        .validate()
        .map_err(|diagnostic| invalid_edit(diagnostic.to_string()))?;
    let doc = parse_xml(slide_part, slide_xml).map_err(integrity_reason)?;
    let root = doc.root_element();
    let sp_tree = child(root, PM_NS, "cSld")
        .and_then(|c| child(c, PM_NS, "spTree"))
        .ok_or_else(|| invalid_edit(format!("{slide_part}: missing p:spTree")))?;
    let shape = find_slide_shape_node(sp_tree, shape_id)
        .ok_or_else(|| invalid_edit(format!("{slide_part}: shape {shape_id} not found")))?;
    let Some(xfrm) = shape_transform(shape)? else {
        return insert_shape_transform(slide_part, slide_xml, shape, geometry);
    };
    let off = child(xfrm, A_NS, "off");
    let ext = child(xfrm, A_NS, "ext");
    if off.is_some() && ext.is_some() {
        return Ok(slide_xml.to_owned());
    }
    let inner = complete_xfrm_inner(
        slide_part,
        slide_xml,
        xfrm,
        off.map(|node| node.range()),
        ext.map(|node| node.range()),
        geometry,
    )?;
    replace_element_inner(slide_xml, xfrm.range(), &inner)
        .ok_or_else(|| invalid_edit(format!("{slide_part}: could not complete a:xfrm")))
}

fn insert_shape_transform(
    part: &str,
    xml: &str,
    shape: Node<'_, '_>,
    geometry: Geometry,
) -> Result<String, EditError> {
    let props = child(shape, PM_NS, "spPr");
    let ns = namespace_decl(props.unwrap_or(shape), "a", A_NS);
    let (off, ext) = xfrm_children("", geometry)?;
    let xfrm = format!("<a:xfrm{ns}>{off}{ext}</a:xfrm>");
    if let Some(sp_pr) = props {
        // CT_ShapeProperties puts xfrm before any existing children.
        return if let Some(first) = sp_pr.first_child() {
            let at = first.range().start;
            splice(xml, at, at, &xfrm)
        } else {
            replace_element_inner(xml, sp_pr.range(), &xfrm)
        }
        .ok_or_else(|| invalid_edit(format!("{part}: could not insert a:xfrm")));
    }
    let insertion = child(shape, PM_NS, "txBody")
        .map(|body| body.range().start)
        .ok_or_else(|| invalid_edit(format!("{part}: shape has no p:txBody")))?;
    let ns = namespace_decl(shape, "p", PM_NS);
    let markup = format!("<p:spPr{ns}>{xfrm}</p:spPr>");
    splice(xml, insertion, insertion, &markup)
        .ok_or_else(|| invalid_edit(format!("{part}: could not insert p:spPr")))
}

fn complete_xfrm_inner(
    slide_part: &str,
    slide_xml: &str,
    xfrm: Node<'_, '_>,
    off_range: Option<std::ops::Range<usize>>,
    ext_range: Option<std::ops::Range<usize>>,
    geometry: Geometry,
) -> Result<String, EditError> {
    let xfrm_range = xfrm.range();
    let raw = slide_xml
        .get(xfrm_range.clone())
        .ok_or_else(|| invalid_edit(format!("{slide_part}: malformed a:xfrm")))?;
    let open_end = crate::ooxml::find_unquoted_gt(raw)
        .ok_or_else(|| invalid_edit(format!("{slide_part}: malformed a:xfrm start tag")))?;
    let self_closing = raw
        .get(..open_end)
        .is_some_and(|open| open.trim_end().ends_with('/'));
    let existing_inner = if self_closing {
        ""
    } else {
        let close = raw
            .rfind("</")
            .ok_or_else(|| invalid_edit(format!("{slide_part}: malformed a:xfrm element")))?;
        raw.get(open_end + 1..close)
            .ok_or_else(|| invalid_edit(format!("{slide_part}: malformed a:xfrm range")))?
    };
    let (off_markup, ext_markup) = xfrm_children(&namespace_decl(xfrm, "a", A_NS), geometry)?;
    let inner_start = xfrm_range
        .start
        .checked_add(open_end)
        .and_then(|value| value.checked_add(1))
        .ok_or_else(|| invalid_edit(format!("{slide_part}: malformed a:xfrm range")))?;
    let splice_inner = |at: usize, markup: &str| -> Result<String, EditError> {
        let before = existing_inner
            .get(..at)
            .ok_or_else(|| invalid_edit(format!("{slide_part}: malformed a:xfrm child range")))?;
        let after = existing_inner
            .get(at..)
            .ok_or_else(|| invalid_edit(format!("{slide_part}: malformed a:xfrm child range")))?;
        Ok(format!("{before}{markup}{after}"))
    };
    match (off_range, ext_range) {
        (None, None) => Ok(format!("{off_markup}{ext_markup}{existing_inner}")),
        (None, Some(ext)) => {
            let at = ext.start.checked_sub(inner_start).ok_or_else(|| {
                invalid_edit(format!("{slide_part}: malformed a:xfrm child range"))
            })?;
            splice_inner(at, &off_markup)
        }
        (Some(off), None) => {
            let at = off.end.checked_sub(inner_start).ok_or_else(|| {
                invalid_edit(format!("{slide_part}: malformed a:xfrm child range"))
            })?;
            splice_inner(at, &ext_markup)
        }
        (Some(_), Some(_)) => Ok(existing_inner.to_owned()),
    }
}

// Insert the inherited defaults below the runs. A run's own properties
// (including explicit false values) therefore continue to win independently.
fn materialize_defaults(
    xml: &str,
    paragraph: Node<'_, '_>,
    mut style: TextStyle,
    role: FontRole,
    theme: &PackageTheme<'_>,
) -> Result<String, EditError> {
    let props = child(paragraph, A_NS, "pPr");
    let defaults = props.and_then(|node| child(node, A_NS, "defRPr"));
    let parent = defaults.or(props).unwrap_or(paragraph);
    let ns = namespace_decl(parent, "a", A_NS);
    let mut attrs = String::new();
    for (key, value) in [
        ("sz", style.size_hundredths_pt),
        ("b", Some(u32::from(style.bold.unwrap_or(false)))),
        ("i", Some(u32::from(style.italic.unwrap_or(false)))),
    ] {
        if let Some(value) = value {
            if defaults.is_none_or(|node| !node.has_attribute(key)) {
                attrs.push_str(&format!(r#" {key}="{value}""#));
            }
        }
    }
    let mut added = Vec::new();
    let color = style
        .color
        .take()
        .unwrap_or_else(|| ColorRef::scheme(ThemeColorSlot::Dk1));
    let color = theme
        .model
        .resolve_color(&color)
        .map_err(|e| invalid_edit(e.to_string()))?;
    let alpha = if color.is_opaque() {
        String::new()
    } else {
        let val = (u32::from(color.alpha) * 100_000 + 127) / 255;
        format!(r#"<a:alpha val="{val}"/>"#)
    };
    added.push((
        1,
        format!(
            r#"<a:solidFill{ns}><a:srgbClr val="{}">{alpha}</a:srgbClr></a:solidFill>"#,
            color.to_hex_rgb()
        ),
    ));
    let run = child(paragraph, A_NS, "r").and_then(|r| child(r, A_NS, "rPr"));
    let script = first_run_east_asian_script(run, defaults);
    for (position, tag, font_script) in [
        (3, "latin", FontScript::Latin),
        (4, "ea", FontScript::EastAsian),
        (5, "cs", FontScript::ComplexScript),
    ] {
        let family = match style.font_for_script(font_script) {
            Some(FontChoice::Named(name)) => name.as_str(),
            choice => {
                let role = match choice {
                    Some(FontChoice::Theme(role)) => *role,
                    _ => role,
                };
                let supplemental = if font_script == FontScript::EastAsian {
                    script.and_then(|s| theme.supplemental_font(role, s))
                } else {
                    None
                };
                supplemental.unwrap_or_else(|| theme.model.font_scheme.family(role, font_script))
            }
        };
        let family = escape_family(family)?;
        added.push((position, format!(r#"<a:{tag}{ns} typeface="{family}"/>"#)));
    }

    // Keep existing children verbatim and insert only missing properties in
    // CT_TextCharacterProperties order, including around effects and links.
    let mut inner = String::new();
    let mut added = added.into_iter().peekable();
    if let Some(node) = defaults {
        for item in node.children() {
            if !item.is_element() || item.tag_name().namespace() != Some(A_NS) {
                inner.push_str(&xml[item.range()]);
                continue;
            }
            let position = match item.tag_name().name() {
                "ln" => 0,
                "noFill" | "solidFill" | "gradFill" | "blipFill" | "pattFill" | "grpFill" => 1,
                "effectLst" | "effectDag" | "highlight" | "uLnTx" | "uLn" | "uFillTx" | "uFill" => {
                    2
                }
                "latin" => 3,
                "ea" => 4,
                "cs" => 5,
                _ => 6,
            };
            while let Some((rank, markup)) = added.next_if(|(rank, _)| *rank <= position) {
                if rank != position {
                    inner.push_str(&markup);
                }
            }
            inner.push_str(&xml[item.range()]);
        }
    }
    for (_, markup) in added {
        inner.push_str(&markup);
    }
    let malformed = || invalid_edit("cannot write paragraph defaults");
    let range = paragraph.range();
    let raw = &xml[range.clone()];
    let relative = |node: Node<'_, '_>| {
        let r = node.range();
        (r.start - range.start)..(r.end - range.start)
    };
    if let Some(node) = defaults {
        let r = relative(node);
        let mut updated = replace_element_inner(raw, r.clone(), &inner).ok_or_else(malformed)?;
        if !attrs.is_empty() {
            updated = insert_attr(&updated, r.start..updated.len(), attrs.trim())
                .ok_or_else(malformed)?;
        }
        return Ok(updated);
    }
    let markup = format!("<a:defRPr{ns}{attrs}>{inner}</a:defRPr>");
    if let Some(props) = props {
        if let Some(ext) = child(props, A_NS, "extLst") {
            let at = relative(ext).start;
            return splice(raw, at, at, &markup).ok_or_else(malformed);
        }
        return append_child_markup(raw, relative(props), &markup).ok_or_else(malformed);
    }
    let markup = format!("<a:pPr{ns}>{markup}</a:pPr>");
    if let Some(first) = paragraph.children().find(Node::is_element) {
        let at = relative(first).start;
        return splice(raw, at, at, &markup).ok_or_else(malformed);
    }
    replace_element_inner(raw, 0..raw.len(), &markup).ok_or_else(malformed)
}

fn unbind_shape_placeholder(
    slide_part: &str,
    slide_xml: &str,
    shape_id: u32,
    geometry: Geometry,
    styles: &BoundStyles<'_>,
    map: &ColorMap<'_>,
) -> Result<String, EditError> {
    let doc = parse_xml(slide_part, slide_xml).map_err(integrity_reason)?;
    let root = doc.root_element();
    let sp_tree = child(root, PM_NS, "cSld")
        .and_then(|c| child(c, PM_NS, "spTree"))
        .ok_or_else(|| invalid_edit(format!("{slide_part}: missing p:spTree")))?;
    let shape = find_slide_shape_node(sp_tree, shape_id)
        .ok_or_else(|| invalid_edit(format!("{slide_part}: shape {shape_id} not found")))?;
    let ph = child(shape, PM_NS, "nvSpPr")
        .and_then(|nv| child(nv, PM_NS, "nvPr"))
        .and_then(|nv_pr| child(nv_pr, PM_NS, "ph"))
        .ok_or_else(|| invalid_edit(format!("{slide_part}: shape {shape_id} has no p:ph")))?;
    let theme = map
        .theme
        .ok_or_else(|| invalid_edit("missing previous theme"))?;
    let range = ph.range();
    let Some(body) = child(shape, PM_NS, "txBody") else {
        let removed = splice(slide_xml, range.start, range.end, "")
            .ok_or_else(|| invalid_edit(format!("{slide_part}: could not remove p:ph")))?;
        return ensure_slide_shape_geometry(slide_part, &removed, shape_id, geometry);
    };
    if range.end > body.range().start {
        return Err(invalid_edit("placeholder follows text body"));
    }
    let list = TextLevels::parse(child(body, A_NS, "lstStyle"), map)?;
    let mut updated = slide_xml[..range.start].to_owned();
    let mut cursor = range.end;
    for paragraph in body.children().filter(|n| is_el(*n, A_NS, "p")) {
        let level = paragraph_level(paragraph)?;
        let mut style = list.at(level);
        inherit(&mut style, &styles.inherited(level));
        if level != 0 {
            // Match the engine's fallback for sparse deeper-level styles.
            inherit(&mut style, &styles.inherited(0));
        }
        updated.push_str(&slide_xml[cursor..paragraph.range().start]);
        updated.push_str(&materialize_defaults(
            slide_xml,
            paragraph,
            style,
            styles.font_role(),
            theme,
        )?);
        if updated.len() > crate::ooxml::MAX_XML_BYTES {
            return Err(invalid_edit("unbound slide exceeds XML size limit"));
        }
        cursor = paragraph.range().end;
    }
    updated.push_str(&slide_xml[cursor..]);
    ensure_slide_shape_geometry(slide_part, &updated, shape_id, geometry)
}

fn related_part(entries: &Entries, part: &str, kind: &str) -> Result<String, EditError> {
    parse_rels(entries, &rels_part_for(part)?, part)?
        .into_iter()
        .find(|rel| rel.kind == kind)
        .map(|rel| rel.resolved)
        .ok_or_else(|| invalid_edit(format!("{part}: missing relationship {kind}")))
}

fn part_document<'a>(
    entries: &'a Entries,
    part: &str,
) -> Result<roxmltree::Document<'a>, EditError> {
    parse_xml(part, part_text(entries, part).map_err(integrity_reason)?).map_err(integrity_reason)
}

/// Reapply a layout to one slide purely through standard OOXML parts:
///
/// * the slide's `slideLayout` relationship target is rewritten to the chosen
///   layout part;
/// * content placeholders exposed by the target layout and absent from the
///   slide are materialized as empty structured `p:sp` placeholder shapes;
/// * compatible bindings are preserved byte-for-byte. Unbinding materializes
///   the old text defaults beneath the existing runs and local overrides;
/// * a slide content placeholder whose effective `idx` collides with an
///   incompatible target-layout placeholder kind fails closed as
///   `placeholder-kind-mismatch` (matching `inheritance_engine()`), including
///   omitted-`idx` content bindings;
/// * a slide content placeholder whose effective `idx` is absent from the
///   target layout is unbound to an ordinary text shape with explicit geometry
///   resolved from the previous layout (falling back to slide bounds),
///   preserving text, runs and local formatting;
/// * a chrome placeholder whose `idx` collides or is absent is rebound to an
///   unclaimed matching target chrome placeholder when one exists, or unbound
///   to an ordinary text shape with explicit geometry resolved from the
///   previous layout (falling back to slide bounds);
/// * the candidate parts are validated with the same inheritance extraction
///   used on reopen before commit, so a failed reapply leaves every part
///   unchanged;
/// * no image or `p:pic` shape is ever created (whole-page image fallback is
///   impossible through this path).
pub(crate) fn reapply_layout(
    entries: &mut Entries,
    slide: &SlideState,
    target_layout_part: &str,
) -> Result<bool, EditError> {
    if !is_allowed_part(target_layout_part)
        || !numbered_part(target_layout_part, "ppt/slideLayouts/slideLayout", ".xml")
    {
        return Err(invalid_edit(format!(
            "{target_layout_part} is not a slide layout part"
        )));
    }
    if !entries.contains_key(target_layout_part) {
        return Err(invalid_edit(format!(
            "layout part {target_layout_part} does not exist"
        )));
    }
    let layout_xml = require_part_root(entries, target_layout_part, PM_NS, "sldLayout")?;
    let target_doc = parse_xml(target_layout_part, &layout_xml).map_err(integrity_reason)?;
    let mut layout_kinds = BTreeMap::new();
    for (_, ph) in placeholder_nodes(target_doc.root_element())? {
        let idx = parse_placeholder_idx(ph, target_layout_part)?;
        if let Some(kind) = effective_placeholder_kind(ph) {
            if layout_kinds.insert(idx, kind).is_some() {
                return Err(invalid_edit(format!(
                    "layout {target_layout_part} defines duplicate placeholder id {idx}"
                )));
            }
        }
    }
    let seeds = slide::layout_text_placeholders(&layout_xml)
        .map_err(|reason| invalid_edit(format!("{target_layout_part}: {}", reason.detail)))?;

    let slide_xml = part_text(entries, &slide.part)
        .map_err(integrity_reason)?
        .to_owned();
    let parsed =
        slide::parse_slide_with_number(&slide.part, &slide_xml, Some(slide.display_number))
            .map_err(integrity_reason)?;
    let rels_part = rels_part_for(&slide.part)?;
    let rels_xml = part_text(entries, &rels_part)
        .map_err(integrity_reason)?
        .to_owned();
    let previous_layout_part = related_part(entries, &slide.part, RT_SLIDE_LAYOUT)?;
    let previous_master_part = related_part(entries, &previous_layout_part, RT_SLIDE_MASTER)?;
    let theme_part = related_part(entries, &previous_master_part, RT_THEME)?;
    let theme_id = part_number(&theme_part, "ppt/theme/theme", ".xml")
        .ok_or_else(|| invalid_edit("unexpected theme target"))?;
    let theme = parse_theme(entries, &theme_part, theme_id)?;
    let master_doc = part_document(entries, &previous_master_part)?;
    let layout_doc = part_document(entries, &previous_layout_part)?;
    let slide_doc = part_document(entries, &slide.part)?;
    let mut map = ColorMap::from_master(master_doc.root_element());
    map.theme = Some(&theme);
    let master = PartStyles::parse(master_doc.root_element(), &previous_master_part, &map)?;
    let map = map.with_override(layout_doc.root_element());
    let layout = PartStyles::parse(layout_doc.root_element(), &previous_layout_part, &map)?;
    let map = map.with_override(slide_doc.root_element());
    let chain = StyleChain {
        layout: Some(&layout),
        master: Some(&master),
    };
    let state = parse_state(entries).map_err(integrity_reason)?;
    let slide_bounds = Geometry::new(0, 0, state.slide_width, state.slide_height);
    let mut rewrites: BTreeMap<u32, PlaceholderRewrite> = BTreeMap::new();
    // Reserve every original binding before assigning chrome rebinds.
    // Pop free slots in layout order without rescanning large layouts.
    let reserved: BTreeSet<_> = parsed
        .shapes
        .iter()
        .filter_map(|shape| shape.placeholder.map(|binding| binding.idx.unwrap_or(0)))
        .collect();
    let mut free_chrome = BTreeMap::<_, Vec<u32>>::new();
    for seed in seeds.iter().rev() {
        let kind = seed.effective_kind();
        let idx = seed.idx.unwrap_or(0);
        if !kind.is_content() && !reserved.contains(&idx) {
            free_chrome.entry(kind.as_str()).or_default().push(idx);
        }
    }
    let mut occupied = BTreeSet::new();
    for shape in &parsed.shapes {
        let Some(binding) = shape.placeholder else {
            continue;
        };
        let idx = binding.idx.unwrap_or(0);
        if let Some(&kind) = layout_kinds.get(&idx) {
            // An omitted type inherits the layout role at the defaulted index.
            let binding_kind = binding.kind.unwrap_or(kind);
            if placeholder_kinds_compatible(binding_kind, kind) {
                if !occupied.insert(idx) {
                    return Err(invalid_edit(format!(
                        "{}: duplicate-placeholder-id: multiple shapes bind layout placeholder {idx}",
                        slide.part
                    )));
                }
                continue;
            }
            if binding_kind.is_content() {
                return Err(invalid_edit(format!(
                    "{}: placeholder-kind-mismatch: slide placeholder idx {} binds as {}, but layout {} defines {}",
                    slide.part, idx, binding_kind.as_str(), target_layout_part, kind.as_str()
                )));
            }
        }
        let chrome_target = binding
            .kind
            .filter(|kind| !kind.is_content())
            .and_then(|kind| free_chrome.get_mut(kind.as_str()))
            .and_then(Vec::pop);
        let rewrite = match chrome_target {
            Some(target_idx) => PlaceholderRewrite::RebindIndex(target_idx),
            None => PlaceholderRewrite::Unbind(binding),
        };
        rewrites.insert(shape.id, rewrite);
    }
    // ParsedSlide omits the root group, which shares the drawing id space.
    let used_ids: BTreeSet<u32> = slide_doc
        .descendants()
        .filter(|node| is_el(*node, PM_NS, "cNvPr"))
        .filter_map(|node| node.attribute("id")?.parse().ok())
        .collect();
    let first = used_ids.last().copied().unwrap_or(1).saturating_add(1);
    let mut available = (first..=2_147_483_647)
        .chain(2..first.min(2_147_483_648))
        .filter(|id| !used_ids.contains(id));
    let tree = child(slide_doc.root_element(), PM_NS, "cSld")
        .and_then(|c| child(c, PM_NS, "spTree"))
        .ok_or_else(|| invalid_edit(format!("{}: missing p:spTree", slide.part)))?;
    let pm_decl = namespace_decl(tree, "p", PM_NS);
    let drawing_decl = namespace_decl(tree, "a", A_NS);
    let mut new_shapes: Vec<String> = Vec::new();
    for seed in &seeds {
        let kind = seed.effective_kind();
        let layout_idx = seed.idx.unwrap_or(0);
        if !kind.is_content() || occupied.contains(&layout_idx) {
            continue;
        }
        let id = available.next().ok_or(EditError::SlideIdSpaceExhausted)?;
        let name = format!("{} {}", seed.label(), id.saturating_sub(1));
        new_shapes.push(format!(
            "<p:sp{pm_decl}{drawing_decl}><p:nvSpPr><p:cNvPr id=\"{id}\" name=\"{}\"/><p:cNvSpPr><a:spLocks noGrp=\"1\"/></p:cNvSpPr><p:nvPr>{}</p:nvPr></p:nvSpPr><p:spPr/><p:txBody><a:bodyPr/><a:lstStyle/><a:p><a:endParaRPr lang=\"en-US\"/></a:p></p:txBody></p:sp>",
            xml_escape_attr(&name),
            seed.markup()
        ));
    }
    let mut updated_slide = slide_xml.clone();
    for (shape_id, rewrite) in rewrites {
        updated_slide = match rewrite {
            PlaceholderRewrite::RebindIndex(new_idx) => {
                rewrite_shape_placeholder_idx(&slide.part, &updated_slide, shape_id, new_idx)?
            }
            PlaceholderRewrite::Unbind(binding) => {
                let styles = chain.bind(Some(binding));
                let geometry = styles
                    .layout
                    .and_then(|p| p.geometry)
                    .or_else(|| styles.master.and_then(|p| p.geometry))
                    // Extraction supplies slide bounds for a bound layout
                    // with no geometry on its own or its matched master.
                    .or_else(|| styles.layout.map(|_| slide_bounds))
                    .or_else(|| {
                        // Only orphans may borrow another family member's box.
                        let kind = binding.kind?;
                        master
                            .shapes
                            .iter()
                            .filter(|p| placeholder_kinds_compatible(p.kind, kind))
                            .find_map(|p| p.geometry)
                    })
                    .or_else(|| {
                        let kind = binding.kind.filter(|k| !k.is_content())?;
                        layout
                            .shapes
                            .iter()
                            .filter(|p| p.kind == kind)
                            .find_map(|p| p.geometry)
                    })
                    .unwrap_or(slide_bounds);
                unbind_shape_placeholder(
                    &slide.part,
                    &updated_slide,
                    shape_id,
                    geometry,
                    &styles,
                    &map,
                )?
            }
        };
    }
    if !new_shapes.is_empty() {
        let doc = parse_xml(&slide.part, &updated_slide).map_err(integrity_reason)?;
        let root = doc.root_element();
        let sp_tree = child(root, PM_NS, "cSld")
            .and_then(|c| child(c, PM_NS, "spTree"))
            .ok_or_else(|| invalid_edit(format!("{}: missing p:spTree", slide.part)))?;
        updated_slide =
            append_child_markup(&updated_slide, sp_tree.range(), &new_shapes.join("\n"))
                .ok_or_else(|| {
                    invalid_edit(format!("{}: could not append placeholders", slide.part))
                })?;
    }

    let desired_target = relative_part_target(&slide.part, target_layout_part)?;
    let updated_rels = rewrite_slide_layout_relationship(&rels_xml, &rels_part, &desired_target)?;

    let slide_changed = updated_slide != slide_xml;
    if !slide_changed && updated_rels.is_none() {
        return Ok(false);
    }
    let mut candidate = entries.clone();
    if slide_changed {
        candidate.insert(slide.part.clone(), updated_slide.into_bytes());
    }
    if let Some(updated_rels) = updated_rels {
        candidate.insert(rels_part, updated_rels.into_bytes());
    }
    let engine = extract_engine(&candidate)?;
    let extracted_slide = engine.slide(slide.id).ok_or_else(|| {
        invalid_edit(format!(
            "{}: reapplied slide is missing from extracted package",
            slide.part
        ))
    })?;
    for element in &extracted_slide.elements {
        engine
            .resolve_element(slide.id, element.id)
            .map_err(|diagnostic| {
                invalid_edit(format!(
                    "{}: element {} does not resolve after reapply: {}",
                    slide.part, element.id, diagnostic
                ))
            })?;
    }
    *entries = candidate;
    Ok(true)
}

fn rewrite_slide_layout_relationship(
    rels_xml: &str,
    rels_part: &str,
    desired_target: &str,
) -> Result<Option<String>, EditError> {
    let doc = parse_xml(rels_part, rels_xml).map_err(integrity_reason)?;
    let root = doc.root_element();
    let mut relationship: Option<Node<'_, '_>> = None;
    for candidate in element_children(root) {
        if is_el(candidate, PKG_REL_NS, "Relationship")
            && candidate.attribute("Type") == Some(RT_SLIDE_LAYOUT)
        {
            relationship = Some(candidate);
            break;
        }
    }
    let relationship = relationship
        .ok_or_else(|| invalid_edit(format!("{rels_part}: missing slideLayout relationship")))?;
    let target_attribute = relationship.attribute_node("Target").ok_or_else(|| {
        invalid_edit(format!(
            "{rels_part}: slideLayout relationship has no Target"
        ))
    })?;
    if target_attribute.value() == desired_target {
        return Ok(None);
    }
    let value = target_attribute.range_value();
    let updated = splice(
        rels_xml,
        value.start,
        value.end,
        &xml_escape_attr(desired_target),
    )
    .ok_or_else(|| invalid_edit(format!("{rels_part}: could not rewrite Target")))?;
    Ok(Some(updated))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::master_theme::{ResolutionSource, SlideId};
    use crate::tests::editable;
    use crate::tests::fixture::{
        Fixture, CONTENT_TYPES_PART, LAYOUT_PART, MASTER_PART, THEME_PART,
    };

    const SLIDE: &str = "ppt/slides/slide1.xml";
    const BLANK: &str = "ppt/slideLayouts/slideLayout2.xml";
    const FIRST: SlideId = SlideId(256);
    const BODY: &str = r#"<p:ph type="body" idx="7"/>"#;

    const NAMESPACES: &str = r#"xmlns:a="http://schemas.openxmlformats.org/drawingml/2006/main" xmlns:p="http://schemas.openxmlformats.org/presentationml/2006/main""#;

    fn slide_shape(id: u32, ph: &str) -> String {
        format!(
            "<p:sp><p:nvSpPr><p:cNvPr id=\"{id}\" name=\"Shape {id}\"/><p:cNvSpPr/><p:nvPr>{ph}</p:nvPr></p:nvSpPr><p:spPr/></p:sp>"
        )
    }

    fn slide_xml(shapes: &[String]) -> String {
        format!(
            "<?xml version=\"1.0\" encoding=\"UTF-8\" standalone=\"yes\"?>\n<p:sld {NAMESPACES}><p:cSld><p:spTree>{}</p:spTree></p:cSld></p:sld>",
            shapes.join("")
        )
    }

    fn one_shape(ph: &str, paragraphs: &str) -> String {
        let group = r#"<p:nvGrpSpPr><p:cNvPr id="3" name=""/><p:cNvGrpSpPr/><p:nvPr/></p:nvGrpSpPr><p:grpSpPr/>"#;
        let shape = slide_shape(2, ph).replace(
            "</p:sp>",
            &format!("<p:txBody><a:bodyPr/><a:lstStyle/>{paragraphs}</p:txBody></p:sp>"),
        );
        slide_xml(&[group.to_owned(), shape])
    }

    fn add_shape(deck: &mut Fixture, part: &str, shape: &str) {
        deck.replace(part, "</p:spTree>", &format!("{shape}</p:spTree>"));
    }

    fn deck_with_blank_layout() -> Fixture {
        let mut deck = Fixture::standard();
        deck.set(BLANK, deck.text(LAYOUT_PART));
        deck.set(
            "ppt/slideLayouts/_rels/slideLayout2.xml.rels",
            deck.text("ppt/slideLayouts/_rels/slideLayout1.xml.rels"),
        );
        deck.replace(CONTENT_TYPES_PART, "</Types>", r#"<Override PartName="/ppt/slideLayouts/slideLayout2.xml" ContentType="application/vnd.openxmlformats-officedocument.presentationml.slideLayout+xml"/></Types>"#);
        deck
    }

    #[test]
    fn theme_color_round_trips_with_alternate_and_default_namespaces() {
        for (prefix, declaration) in [
            ("d:", "xmlns:d"),
            ("d:", r#"xmlns:a="urn:extension" xmlns:d"#),
            ("", "xmlns"),
        ] {
            let mut deck = Fixture::standard();
            let xml = deck
                .text(THEME_PART)
                .replace("a:", prefix)
                .replace("xmlns:a=", &format!("{declaration}="));
            deck.set(THEME_PART, xml);
            let mut doc = editable(deck.bytes());
            let color = RgbColor::new(12, 34, 56);
            doc.set_theme_color(THEME_PART, ThemeColorSlot::Accent1, color)
                .expect("edit");
            let reopened = editable(doc.to_bytes().expect("save"));
            let engine = reopened.inheritance_engine().expect("read edited color");
            assert_eq!(
                engine
                    .theme(ThemeId(1))
                    .expect("theme")
                    .color_scheme
                    .accent1,
                color
            );
        }
    }

    #[test]
    fn missing_theme_font_round_trips_in_drawingml_order_with_rebound_prefix() {
        let mut deck = Fixture::standard();
        deck.replace(THEME_PART, r#"<a:ea typeface="Microsoft YaHei"/>"#, "");
        let xml = deck
            .text(THEME_PART)
            .replace("a:", "d:")
            .replace("xmlns:a=", r#"xmlns:a="urn:extension" xmlns:d="#);
        deck.set(THEME_PART, xml);
        let mut doc = editable(deck.bytes());
        doc.set_theme_font_family(THEME_PART, FontRole::Major, FontScript::EastAsian, "SimSun")
            .expect("insert font");
        let saved = doc.to_bytes().expect("save");
        let entries = crate::tests::unzip(&saved);
        let xml = part_text(&entries, THEME_PART).expect("theme");
        let parsed = parse_xml(THEME_PART, xml).expect("theme XML");
        let major = parsed
            .descendants()
            .find(|n| is_el(*n, A_NS, "majorFont"))
            .expect("major font");
        let children = element_children(major);
        assert_eq!(children.len(), 3);
        assert!(is_el(children[0], A_NS, "latin"));
        assert!(is_el(children[1], A_NS, "ea"));
        assert!(is_el(children[2], A_NS, "cs"));
        let engine = editable(saved).inheritance_engine().expect("reopen");
        let theme = engine.theme(ThemeId(1)).expect("theme");
        assert_eq!(theme.font_scheme.major.east_asian, "SimSun");
    }

    #[test]
    fn geometry_requires_a_unique_placeholder_before_editing() {
        for part in [LAYOUT_PART, MASTER_PART] {
            let mut deck = Fixture::standard();
            let first = slide_shape(2, BODY);
            add_shape(&mut deck, part, &first);
            let second = slide_shape(3, r#"<p:ph type="body" idx="8"/>"#);
            add_shape(&mut deck, part, &second);
            let before = deck.entries.clone();
            let geometry = Geometry::new(1, 2, 300, 400);
            let role = PlaceholderRef::by_kind(PlaceholderKind::Body);
            assert!(matches!(
                set_placeholder_geometry(&mut deck.entries, part, role, geometry),
                Err(EditError::InvalidEdit(detail)) if detail.contains("ambiguous-placeholder")
            ));
            assert_eq!(deck.entries, before);
            let exact = PlaceholderRef::exact(PlaceholderKind::Body, 8);
            assert!(
                set_placeholder_geometry(&mut deck.entries, part, exact, geometry)
                    .expect("unique index")
            );
            assert!(deck.text(part).contains(&first));
        }
    }

    #[test]
    fn ambiguous_placeholder_geometry_blocks_extraction_and_edits_without_losing_redo() {
        let off = r#"<a:off x="1" y="2"/>"#;
        let ext = r#"<a:ext cx="3" cy="4"/>"#;
        let transform = format!("<a:xfrm>{off}{ext}</a:xfrm>");
        for props in [
            format!("<p:spPr>{transform}</p:spPr><p:spPr/>"),
            format!("<p:spPr>{transform}<a:xfrm/></p:spPr>"),
            format!(r#"<p:spPr><a:xfrm>{off}<a:off x="9" y="9"/>{ext}</a:xfrm></p:spPr>"#),
            format!(r#"<p:spPr><a:xfrm>{off}{ext}<a:ext cx="9" cy="9"/></a:xfrm></p:spPr>"#),
        ] {
            let mut deck = Fixture::standard();
            let shape = slide_shape(2, BODY).replace("<p:spPr/>", &props);
            add_shape(&mut deck, LAYOUT_PART, &shape);
            let mut doc = editable(deck.bytes());
            let before = doc.to_bytes().unwrap();
            doc.set_slide_hidden(FIRST, true).unwrap();
            assert!(doc.undo());
            assert!(matches!(
                doc.inheritance_engine(),
                Err(EditError::InvalidEdit(detail)) if detail.contains("duplicate geometry element")
            ));
            let selector = PlaceholderRef::by_idx(7);
            let geometry = Geometry::new(10, 20, 30, 40);
            assert!(matches!(
                doc.set_placeholder_geometry(LAYOUT_PART, selector, geometry),
                Err(EditError::InvalidEdit(_))
            ));
            assert!(matches!(
                doc.reapply_layout(FIRST, LAYOUT_PART),
                Err(EditError::InvalidEdit(_))
            ));
            assert_eq!(doc.to_bytes().unwrap(), before);
            assert!(doc.redo());
            assert!(doc.snapshot().slides[0].hidden);
        }
    }

    #[test]
    fn geometry_edits_cannot_discard_unmodeled_transform_content() {
        for inner in [
            r#"<a:off x="1" y="2"/><extra xmlns="urn:extension"/>"#,
            r#"<a:ext cx="3" cy="4" xmlns:e="urn:extension" e:cx="5"/>"#,
            r#"<a:off x="1" y="2"><extra xmlns="urn:extension"/></a:off>"#,
            r#"<a:ext cx="3" cy="4">data</a:ext>"#,
            "data",
        ] {
            let mut deck = Fixture::standard();
            let props = format!("<p:spPr><a:xfrm>{inner}</a:xfrm></p:spPr>");
            add_shape(
                &mut deck,
                LAYOUT_PART,
                &slide_shape(2, BODY).replace("<p:spPr/>", &props),
            );
            let mut doc = editable(deck.bytes());
            let before = doc.to_bytes().unwrap();
            doc.set_slide_hidden(FIRST, true).unwrap();
            assert!(doc.undo());
            assert!(matches!(
                doc.set_placeholder_geometry(
                    LAYOUT_PART,
                    PlaceholderRef::by_idx(7),
                    Geometry::new(10, 20, 30, 40),
                ),
                Err(EditError::InvalidEdit(detail)) if detail.contains("would discard")
            ));
            assert_eq!(doc.to_bytes().unwrap(), before);
            assert!(doc.redo());
        }
    }

    #[test]
    fn out_of_range_placeholder_transforms_leave_history_unchanged() {
        let mut deck = Fixture::standard();
        add_shape(&mut deck, LAYOUT_PART, &slide_shape(2, BODY));
        let mut doc = editable(deck.bytes());
        let selector = PlaceholderRef::by_idx(7);
        let before = doc.to_bytes().unwrap();
        let min = -27_273_042_329_600;
        let max = 27_273_042_316_900;
        for geometry in [
            Geometry::new(min - 1, 0, 1, 1),
            Geometry::new(0, max + 1, 1, 1),
            Geometry::new(0, 0, max + 1, 1),
            Geometry::new(0, 0, 1, max + 1),
        ] {
            assert!(matches!(
                doc.set_placeholder_geometry(LAYOUT_PART, selector, geometry),
                Err(EditError::InvalidEdit(_))
            ));
        }
        assert!(!doc.can_undo());
        assert_eq!(doc.to_bytes().unwrap(), before);
        doc.set_placeholder_geometry(LAYOUT_PART, selector, Geometry::new(min, max, 0, max))
            .unwrap();
    }

    #[test]
    fn duplicate_layout_containers_cannot_select_a_placeholder() {
        let other = r#"<p:nvPr><p:ph type="title"/></p:nvPr>"#;
        for (tag, extra) in [
            ("cSld", "<p:cSld><p:spTree/></p:cSld>".to_owned()),
            ("spTree", "<p:spTree/>".to_owned()),
            ("nvPr", other.to_owned()),
            ("nvSpPr", format!("<p:nvSpPr>{other}</p:nvSpPr>")),
        ] {
            let mut deck = Fixture::standard();
            let end = format!("</p:{tag}>");
            add_shape(&mut deck, LAYOUT_PART, &slide_shape(2, BODY));
            deck.replace(LAYOUT_PART, &end, &format!("{end}{extra}"));
            let mut doc = editable(deck.bytes());
            let before = doc.to_bytes().unwrap();
            doc.set_slide_hidden(FIRST, true).unwrap();
            assert!(doc.undo());
            assert!(matches!(
                doc.inheritance_engine(),
                Err(EditError::InvalidEdit(detail)) if detail.contains(&format!("duplicate p:{tag}"))
            ));
            assert!(matches!(
                doc.set_placeholder_geometry(
                    LAYOUT_PART,
                    PlaceholderRef::by_idx(7),
                    Geometry::new(1, 2, 300, 400),
                ),
                Err(EditError::InvalidEdit(_))
            ));
            assert!(matches!(
                doc.reapply_layout(FIRST, LAYOUT_PART),
                Err(EditError::InvalidEdit(_))
            ));
            assert_eq!(doc.to_bytes().unwrap(), before);
            assert!(doc.redo());
            doc.add_slide().unwrap();
            let reopened = editable(doc.to_bytes().unwrap());
            let snapshot = reopened.snapshot();
            let added = snapshot.slides.last().unwrap();
            assert_eq!(added.shapes.len(), 1);
            assert_eq!(added.shapes[0].name, "TextBox 1");
            assert_eq!(added.shapes[0].placeholder, None);
        }
    }

    #[test]
    fn duplicate_layout_binding_refuses_reapply_without_losing_redo() {
        let mut deck = Fixture::standard();
        let bindings = format!(r#"{BODY}<p:ph type="body" idx="bad"/>"#);
        add_shape(&mut deck, LAYOUT_PART, &slide_shape(2, &bindings));
        let mut doc = editable(deck.bytes());
        let before = doc.to_bytes().unwrap();
        doc.set_slide_hidden(FIRST, true).unwrap();
        assert!(doc.undo());
        assert!(matches!(
            doc.reapply_layout(FIRST, LAYOUT_PART),
            Err(EditError::InvalidEdit(detail)) if detail.contains("duplicate p:ph")
        ));
        assert_eq!(doc.to_bytes().unwrap(), before);
        assert!(doc.redo());
        assert!(doc.snapshot().slides[0].hidden);
    }

    #[test]
    fn reapply_refuses_out_of_range_layout_geometry_without_losing_redo() {
        for transform in [
            r#"<a:off x="-27273042329601" y="0"/><a:ext cx="1" cy="1"/>"#,
            r#"<a:off x="0" y="0"/><a:ext cx="27273042316901" cy="1"/>"#,
            r#"<a:off x="0" y="27273042316901"/>"#,
            r#"<a:ext cx="1" cy="-1"/>"#,
        ] {
            let mut deck = Fixture::standard();
            let shape = slide_shape(2, BODY).replace(
                "<p:spPr/>",
                &format!("<p:spPr><a:xfrm>{transform}</a:xfrm></p:spPr>"),
            );
            add_shape(&mut deck, LAYOUT_PART, &shape);
            let mut doc = editable(deck.bytes());
            let before = doc.to_bytes().unwrap();
            doc.set_slide_hidden(FIRST, true).unwrap();
            assert!(doc.undo());
            assert!(matches!(
                doc.reapply_layout(FIRST, LAYOUT_PART),
                Err(EditError::InvalidEdit(detail)) if detail.contains("DrawingML limits")
            ));
            assert_eq!(doc.to_bytes().unwrap(), before);
            assert!(doc.redo());
            assert!(doc.snapshot().slides[0].hidden);
        }
    }

    #[test]
    fn geometry_round_trips_when_the_drawing_prefix_is_rebound() {
        for props in [
            format!(
                r#"<p:spPr><d:xfrm xmlns:d="{A_NS}" xmlns:a="urn:extension" rot="60"><d:off x="1" y="2"/><d:ext cx="3" cy="4"/></d:xfrm></p:spPr>"#
            ),
            format!(r#"<p:spPr xmlns="{A_NS}" xmlns:a="urn:extension"><xfrm/></p:spPr>"#),
            r#"<p:spPr xmlns:a="urn:extension"/>"#.to_owned(),
        ] {
            let mut deck = Fixture::standard();
            let shape = slide_shape(2, BODY).replace("<p:spPr/>", &props);
            add_shape(&mut deck, LAYOUT_PART, &shape);
            deck.set(SLIDE, one_shape(BODY, "<a:p/>"));
            let mut doc = editable(deck.bytes());
            let geometry = Geometry::new(11, 22, 333, 444);
            doc.set_placeholder_geometry(LAYOUT_PART, PlaceholderRef::by_idx(7), geometry)
                .expect("edit geometry");
            let reopened = editable(doc.to_bytes().expect("save"));
            let body = reopened
                .resolve_slide_element(FIRST, ObjectId(2))
                .expect("body");
            assert_eq!(body.geometry, geometry);
            assert_eq!(body.geometry_source, ResolutionSource::LayoutPlaceholder);
        }
    }

    #[test]
    fn unique_master_body_inherits_at_layout_index() {
        let mut deck = Fixture::standard();
        let master = slide_shape(2, r#"<p:ph type="body" idx="1"/>"#).replace(
            "<p:spPr/>",
            r#"<p:spPr><a:xfrm><a:off x="11" y="22"/><a:ext cx="333" cy="444"/></a:xfrm></p:spPr>
            <p:txBody><a:bodyPr/><a:lstStyle><a:lvl1pPr><a:defRPr><a:solidFill><a:srgbClr val="112233"/></a:solidFill></a:defRPr></a:lvl1pPr></a:lstStyle><a:p/></p:txBody>"#,
        );
        add_shape(&mut deck, MASTER_PART, &master);
        add_shape(&mut deck, LAYOUT_PART, &slide_shape(2, BODY));
        deck.set(
            SLIDE,
            one_shape(BODY, "<a:p><a:r><a:t>Body</a:t></a:r></a:p>"),
        );
        let doc = editable(deck.bytes());
        let body = doc.resolve_slide_element(FIRST, ObjectId(2)).expect("body");
        assert_eq!(body.placeholder, Some(PlaceholderId(7)));
        assert_eq!(body.geometry, Geometry::new(11, 22, 333, 444));
        assert_eq!(body.color.to_hex_rgb(), "112233");
        assert_eq!(body.color_source, ResolutionSource::MasterPlaceholder);
        add_shape(
            &mut deck,
            MASTER_PART,
            &slide_shape(3, r#"<p:ph type="body" idx="2"/>"#),
        );
        assert!(extract_engine(&deck.entries).is_err());
    }

    #[test]
    fn paragraph_depth_and_local_defaults_resolve_per_property() {
        let mut deck = Fixture::standard();
        add_shape(&mut deck, LAYOUT_PART, &slide_shape(2, BODY));
        deck.replace(
            MASTER_PART,
            "</p:sldMaster>",
            r#"<p:txStyles><p:bodyStyle>
            <a:lvl1pPr><a:defRPr sz="3200"/></a:lvl1pPr>
            <a:lvl2pPr><a:defRPr sz="2400" b="1"/></a:lvl2pPr>
            </p:bodyStyle></p:txStyles></p:sldMaster>"#,
        );
        deck.set(SLIDE, one_shape(BODY, r#"<a:p><a:pPr lvl="1"><a:defRPr i="1"/></a:pPr><a:r><a:rPr b="0"/><a:t>Indented</a:t></a:r></a:p>"#));
        let body = editable(deck.bytes())
            .resolve_slide_element(FIRST, ObjectId(2))
            .expect("level two");
        assert_eq!(body.size_hundredths_pt, Some(2400));
        assert!(body.italic && !body.bold);
        deck.replace(
            SLIDE,
            "<a:lstStyle/>",
            r#"<a:lstStyle><a:lvl2pPr><a:defRPr sz="2200"/></a:lvl2pPr></a:lstStyle>"#,
        );
        let body = editable(deck.bytes())
            .resolve_slide_element(FIRST, ObjectId(2))
            .expect("local list");
        assert_eq!(body.size_hundredths_pt, Some(2200));
        deck.replace(SLIDE, r#"lvl="1""#, r#"lvl="9""#);
        assert!(extract_engine(&deck.entries).is_err());
    }

    #[test]
    fn unbinding_preserves_synthesized_bounds_and_only_falls_back_for_orphans() {
        let object = r#"<p:ph type="obj" idx="7"/>"#;
        let master = slide_shape(2, r#"<p:ph type="body" idx="1"/>"#).replace(
            "<p:spPr/>",
            r#"<p:spPr><a:xfrm><a:off x="11" y="22"/><a:ext cx="333" cy="444"/></a:xfrm></p:spPr>"#,
        );
        for bound in [true, false] {
            let mut deck = deck_with_blank_layout();
            add_shape(&mut deck, MASTER_PART, &master);
            if bound {
                add_shape(&mut deck, LAYOUT_PART, &slide_shape(2, object));
            }
            let slide = one_shape(object, "<a:p/>").replace(
                "<p:spPr/>",
                &format!(r#"<p:spPr><d:xfrm xmlns:d="{A_NS}" xmlns:a="urn:extension"/></p:spPr>"#),
            );
            deck.set(SLIDE, slide);
            let mut doc = editable(deck.bytes());
            let expected = if bound {
                let before = doc
                    .resolve_slide_element(FIRST, ObjectId(2))
                    .expect("object");
                assert_eq!(before.geometry, Geometry::new(0, 0, 12_192_000, 6_858_000));
                before.geometry
            } else {
                Geometry::new(11, 22, 333, 444)
            };
            doc.reapply_layout(FIRST, BLANK).expect("unbind");
            let reopened = editable(doc.to_bytes().expect("save"));
            let after = reopened
                .resolve_slide_element(FIRST, ObjectId(2))
                .expect("shape");
            assert_eq!(after.placeholder, None);
            assert_eq!(after.geometry, expected);
            assert_eq!(after.geometry_source, ResolutionSource::SlideElement);
        }
    }

    #[test]
    fn unbinding_keeps_inherited_title_style_and_local_runs_on_reopen() {
        let mut deck = deck_with_blank_layout();
        let title = r#"<p:ph type="title"/>"#;
        let layout = slide_shape(2, title).replace("</p:sp>", r#"<p:txBody><a:bodyPr/><a:lstStyle>
          <a:lvl1pPr><a:defRPr sz="3600" b="1" i="1"><a:solidFill><a:srgbClr val="FF0000"/></a:solidFill>
          <a:latin typeface="A &amp; B"/></a:defRPr></a:lvl1pPr></a:lstStyle><a:p/></p:txBody></p:sp>"#);
        add_shape(&mut deck, LAYOUT_PART, &layout);
        let local = r#"<a:r><a:rPr b="0" sz="1200"/><a:t>local</a:t></a:r>"#;
        deck.set(
            SLIDE,
            one_shape(
                title,
                &format!(
                    r#"<a:p><a:r><a:t>Heading</a:t></a:r>{local}</a:p>
            <a:p><a:pPr><a:defRPr i="0"><a:latin typeface="Keep"/></a:defRPr></a:pPr>{local}</a:p>"#
                ),
            ),
        );
        let mut doc = editable(deck.bytes());
        doc.reapply_layout(FIRST, BLANK).expect("unbind");
        let bytes = doc.to_bytes().expect("save");
        let entries = crate::tests::unzip(&bytes);
        let xml = part_text(&entries, SLIDE).expect("slide");
        assert_eq!(xml.matches(local).count(), 2);
        assert!(xml.contains(r#"<a:latin typeface="Keep"/>"#));
        let title = editable(bytes)
            .resolve_slide_element(FIRST, ObjectId(2))
            .expect("title");
        assert_eq!(title.placeholder, None);
        assert_eq!(title.size_hundredths_pt, Some(3600));
        assert_eq!(title.color.to_hex_rgb(), "FF0000");
        assert_eq!(title.fonts.latin, "A & B");
        assert!(title.bold && title.italic);
    }

    #[test]
    fn ambiguous_theme_slots_cannot_be_read_or_overwritten() {
        let slot = r#"<a:accent1><a:srgbClr val="2563EB"/></a:accent1>"#;
        for replacement in [
            format!(r#"{slot}<a:accent1><a:srgbClr val="000000"/></a:accent1>"#),
            slot.replace("</a:accent1>", r#"<a:srgbClr val="000000"/></a:accent1>"#),
        ] {
            let mut deck = Fixture::standard();
            deck.replace(THEME_PART, slot, &replacement);
            let original = deck.bytes();
            let mut doc = editable(original.clone());
            let error = invalid_edit(format!("{THEME_PART}: ambiguous color slot accent1"));
            assert_eq!(doc.inheritance_engine().unwrap_err(), error);
            assert_eq!(
                doc.set_theme_color(THEME_PART, ThemeColorSlot::Accent1, RgbColor::BLACK),
                Err(error)
            );
            assert!(!doc.can_undo());
            assert_eq!(doc.to_bytes().unwrap(), original);
        }
    }

    #[test]
    fn theme_slots_reject_unmodeled_color_transforms() {
        for op in [r#"<a:lum val="0"/>"#, "<a:inv/>"] {
            let mut deck = Fixture::standard();
            deck.replace(
                THEME_PART,
                r#"<a:srgbClr val="2563EB"/>"#,
                &format!(r#"<a:srgbClr val="2563EB">{op}</a:srgbClr>"#),
            );
            assert_eq!(
                extract_engine(&deck.entries).unwrap_err(),
                invalid_edit(format!(
                    "{THEME_PART}: theme slot accent1 carries unsupported transforms"
                ))
            );
        }
    }

    #[test]
    fn identity_hsl_keeps_scheme_tint_and_shade_live() {
        for (op, red, blue) in [("tint", "FF8080", "8080FF"), ("shade", "800000", "000080")] {
            let mut deck = Fixture::standard();
            deck.replace(THEME_PART, r#"val="2563EB""#, r#"val="FF0000""#);
            deck.replace(
                MASTER_PART,
                r#"<a:schemeClr val="bg1"/>"#,
                &format!(
                    r#"<a:schemeClr val="accent1"><a:lumOff val="0"/><a:{op} val="50000"/>
                    <a:lumMod val="100000"/><a:satMod val="100000"/></a:schemeClr>"#
                ),
            );
            let mut engine = extract_engine(&deck.entries).expect("background");
            let background = |engine: &InheritanceEngine| {
                engine
                    .resolve_background(FIRST)
                    .expect("color")
                    .color
                    .to_hex_rgb()
            };
            assert_eq!(background(&engine), red);
            engine
                .set_theme_color(
                    ThemeId(1),
                    ThemeColorSlot::Accent1,
                    RgbColor::new(0, 0, 255),
                )
                .expect("switch accent");
            assert_eq!(background(&engine), blue);
        }
    }

    #[test]
    fn nonidentity_hsl_follows_theme_edits_only_for_scheme_colors() {
        // D02 inheritance uses the current theme for each resolution. Offset
        // then double lightness to recover 50%, halve saturation and let the
        // indexed phClr shade halve the resulting (191, 64, 64) channels.
        for (tag, value, expected) in [
            ("schemeClr", "accent1", "202060"),
            ("srgbClr", "FF0000", "602020"),
        ] {
            let mut deck = Fixture::standard();
            deck.replace(THEME_PART, r#"val="2563EB""#, r#"val="FF0000""#);
            deck.replace(
                MASTER_PART,
                r#"<p:bgRef idx="1001"><a:schemeClr val="bg1"/>"#,
                &format!(
                    r#"<p:bgRef idx="1003"><a:{tag} val="{value}">
                    <a:lumOff val="-25000"/><a:alpha val="50000"/><a:lumMod val="200000"/>
                    <a:satMod val="50000"/></a:{tag}>"#
                ),
            );
            let mut engine = editable(deck.bytes()).inheritance_engine().expect("engine");
            let background = |engine: &InheritanceEngine| {
                engine.resolve_background(FIRST).expect("background").color
            };
            let before = background(&engine);
            assert_eq!(before.to_hex_rgb(), "602020");
            assert_eq!(before.alpha, 128);
            engine
                .set_theme_color(
                    ThemeId(1),
                    ThemeColorSlot::Accent1,
                    RgbColor::new(0, 0, 255),
                )
                .expect("switch accent");
            let after = background(&engine);
            assert_eq!(after.to_hex_rgb(), expected, "{tag}");
            assert_eq!(after.alpha, 128);
        }
    }

    #[test]
    fn hsl_groups_preserve_opacity_across_a_shade() {
        let mut deck = Fixture::standard();
        deck.replace(
            MASTER_PART,
            r#"<a:schemeClr val="bg1"/>"#,
            r#"<a:schemeClr val="dk1"><a:alpha val="50000"/><a:lumOff val="50000"/>
            <a:shade val="50000"/><a:alphaMod val="50000"/><a:lumMod val="50000"/></a:schemeClr>"#,
        );
        let engine = extract_engine(&deck.entries).expect("background");
        let color = engine.resolve_background(FIRST).expect("color").color;
        assert_eq!(color.to_hex_rgb(), "202020");
        assert_eq!(color.alpha, 64);
    }

    #[test]
    fn ordered_hsl_operations_and_indexed_background_fills() {
        for (idx, color, ops, expected) in [
            (1001, "lt1", r#"<a:lumMod val="50000"/>"#, "808080"),
            (
                1001,
                "dk1",
                r#"<a:tint val="50000"/><a:lumMod val="50000"/>"#,
                "404040",
            ),
            (1003, "lt1", r#"<a:lumMod val="50000"/>"#, "404040"),
            (
                1001,
                "dk1",
                r#"<a:lumOff val="50000"/><a:lumMod val="50000"/>"#,
                "404040",
            ),
            (
                1001,
                "dk1",
                r#"<a:lumMod val="50000"/><a:lumOff val="50000"/>"#,
                "808080",
            ),
            (1001, "accent2", r#"<a:satMod val="0"/>"#, "818181"),
            (1002, "dk1", "", "808080"),
            (1003, "lt1", "", "808080"),
            (1003, "dk1", r#"<a:tint val="50000"/>"#, "404040"),
        ] {
            let mut deck = Fixture::standard();
            deck.replace(
                MASTER_PART,
                r#"<p:bgRef idx="1001"><a:schemeClr val="bg1"/>"#,
                &format!(r#"<p:bgRef idx="{idx}"><a:schemeClr val="{color}">{ops}</a:schemeClr>"#),
            );
            let engine = extract_engine(&deck.entries).expect("background");
            assert_eq!(
                engine
                    .resolve_background(FIRST)
                    .expect("color")
                    .color
                    .to_hex_rgb(),
                expected
            );
        }
    }

    #[test]
    fn invalid_background_index_or_transform_is_rejected() {
        for replacement in [
            r#"<p:bgRef idx="1004"><a:schemeClr val="bg1"/>"#,
            r#"<p:bgRef idx="1001"><a:schemeClr val="bg1"><a:lumMod/></a:schemeClr>"#,
        ] {
            let mut deck = Fixture::standard();
            deck.replace(
                MASTER_PART,
                r#"<p:bgRef idx="1001"><a:schemeClr val="bg1"/>"#,
                replacement,
            );
            assert!(matches!(
                extract_engine(&deck.entries),
                Err(EditError::InvalidEdit(_))
            ));
        }
    }

    #[test]
    fn empty_ea_uses_the_run_language_and_font_role() {
        let mut deck = Fixture::standard();
        deck.replace(THEME_PART, r#"<a:minorFont><a:latin typeface="Aptos"/><a:ea typeface="Microsoft YaHei"/><a:cs typeface=""/>"#,
            r#"<a:minorFont><a:latin typeface="Aptos"/><a:ea typeface=""/><a:cs typeface=""/><a:font script="Hant" typeface="Ming"/><a:font script="Hans" typeface="Microsoft YaHei"/>"#);
        add_shape(&mut deck, LAYOUT_PART, &slide_shape(2, BODY));
        for (lang, family) in [("zh-CN", "Microsoft YaHei"), ("zh-Hant", "Ming")] {
            deck.set(SLIDE, one_shape(BODY, &format!(r#"<a:p><a:r><a:rPr lang="{lang}"><a:ea typeface="+mn-ea"/></a:rPr><a:t>中文</a:t></a:r></a:p>"#)));
            let body = editable(deck.bytes())
                .resolve_slide_element(FIRST, ObjectId(2))
                .expect("font");
            assert_eq!(body.fonts.east_asian, family);
            assert_eq!(body.fonts.latin, "Aptos");
        }
    }

    #[test]
    fn unbinding_keeps_first_run_theme_font_in_mixed_language_captions() {
        let mut deck = deck_with_blank_layout();
        deck.replace(
            THEME_PART,
            r#"<a:ea typeface="Microsoft YaHei"/><a:cs typeface=""/></a:minorFont>"#,
            r#"<a:ea typeface=""/><a:cs typeface=""/>
            <a:font script="Hant" typeface="明體"/><a:font script="Hans" typeface="黑体"/>
            </a:minorFont>"#,
        );
        let master = slide_shape(2, r#"<p:ph type="body" idx="1"/>"#).replace(
            "<p:spPr/>",
            r#"<p:spPr><a:xfrm><a:off x="11" y="22"/>
            <a:ext cx="3330000" cy="444000"/></a:xfrm></p:spPr>"#,
        );
        add_shape(&mut deck, MASTER_PART, &master);
        add_shape(&mut deck, LAYOUT_PART, &slide_shape(2, BODY));
        let tail = r#"<a:r><a:rPr lang="zh-CN"><a:ea typeface="K"/></a:rPr><a:t>简体</a:t></a:r>"#;
        let traditional = r#"<a:pPr><a:defRPr lang="zh-TW"/></a:pPr>"#;
        for (defaults, first, expected) in [
            (traditional, "", "明體"),
            ("", r#"<a:rPr b="1"/>"#, "Aptos"),
            (traditional, r#"<a:rPr lang="zh-CN"/>"#, "黑体"),
        ] {
            let caption = format!("<a:p>{defaults}<a:r>{first}<a:t>報告</a:t></a:r>{tail}</a:p>");
            deck.set(SLIDE, one_shape(r#"<p:ph idx="7"/>"#, &caption));
            let mut doc = editable(deck.bytes());
            let before = doc.resolve_slide_element(FIRST, ObjectId(2)).expect("body");
            assert_eq!(before.placeholder, Some(PlaceholderId(7)));
            assert_eq!(before.geometry_source, ResolutionSource::MasterPlaceholder);
            assert_eq!(before.geometry, Geometry::new(11, 22, 3_330_000, 444_000));
            assert_eq!(before.fonts.east_asian, expected);

            doc.reapply_layout(FIRST, BLANK).expect("unbind");
            doc.reapply_layout(FIRST, BLANK).expect("repeat");
            assert_eq!(doc.revision(), 1);
            let bytes = doc.to_bytes().expect("save");
            let entries = crate::tests::unzip(&bytes);
            assert!(part_text(&entries, SLIDE).expect("slide").contains(tail));
            let reopened = editable(bytes);
            let after = reopened
                .resolve_slide_element(FIRST, ObjectId(2))
                .expect("caption");
            assert_eq!(after.placeholder, None);
            assert_eq!(after.geometry, before.geometry);
            assert_eq!(after.fonts, before.fonts);
            assert_eq!(
                reopened.snapshot().slides[0].shapes[0].paragraphs[0].run_texts,
                ["報告", "简体"]
            );
        }
    }

    #[test]
    fn reapply_after_move_preserves_the_slide_number_field() {
        let mut deck = Fixture::standard();
        add_shape(&mut deck, LAYOUT_PART, &slide_shape(2, BODY));
        add_shape(
            &mut deck,
            LAYOUT_PART,
            &slide_shape(3, r#"<p:ph type="title"/>"#),
        );
        let field = r#"<a:p><a:fld type="slidenum"><a:t>1</a:t></a:fld></a:p>"#;
        deck.set(SLIDE, one_shape(BODY, field));
        let mut doc = editable(deck.bytes());
        doc.move_slide(0, 2).expect("move past hidden slide");
        doc.reapply_layout(FIRST, LAYOUT_PART).expect("add title");

        let bytes = doc.to_bytes().expect("save");
        let entries = crate::tests::unzip(&bytes);
        assert!(part_text(&entries, SLIDE).expect("slide").contains(field));
        let snapshot = editable(bytes).snapshot();
        let moved = &snapshot.slides[2];
        assert_eq!(moved.id, FIRST);
        assert_eq!(moved.shapes.len(), 2);
        assert_eq!(moved.shapes[0].paragraphs[0].text, "3");
    }

    #[test]
    fn reapply_reserves_root_group_id_and_wraps_at_the_drawing_limit() {
        for group in [3, 2_147_483_647] {
            let mut deck = Fixture::standard();
            add_shape(&mut deck, LAYOUT_PART, &slide_shape(2, BODY));
            add_shape(
                &mut deck,
                LAYOUT_PART,
                &slide_shape(3, r#"<p:ph type="title"/>"#),
            );
            let slide = one_shape(BODY, "<a:p/>").replace(r#"id="3""#, &format!(r#"id="{group}""#));
            deck.set(SLIDE, slide);
            let mut doc = editable(deck.bytes());
            doc.reapply_layout(FIRST, LAYOUT_PART).expect("add title");
            let snapshot = editable(doc.to_bytes().expect("save")).snapshot();
            let shapes = &snapshot.slides[0].shapes;
            assert_eq!(shapes.len(), 2);
            assert_ne!(shapes[1].id, ObjectId(group));
            assert_ne!(shapes[1].id, ObjectId(2));
        }
    }

    #[test]
    fn slide_elements_leave_non_text_or_unknown_placeholders_unbound() {
        let xml = slide_xml(&[
            slide_shape(2, r#"<p:ph type="title"/>"#),
            slide_shape(3, r#"<p:ph type="pic" idx="2"/>"#),
            slide_shape(4, r#"<p:ph type="bogus" idx="2"/>"#),
        ]);
        let elements =
            parse_slide_elements(&xml, "ppt/slides/slide1.xml").expect("slide XML parses");
        assert_eq!(elements.len(), 3);
        assert_eq!(
            elements[0].placeholder,
            Some(PlaceholderRef {
                kind: Some(PlaceholderKind::Title),
                idx: Some(0),
            })
        );
        assert_eq!(elements[1].placeholder, None);
        assert_eq!(elements[2].placeholder, None);
    }

    #[test]
    fn slide_elements_reject_malformed_present_placeholder_idx() {
        for bad_idx in ["abc", "-1"] {
            let xml = slide_xml(&[slide_shape(
                2,
                &format!(r#"<p:ph type="body" idx="{bad_idx}"/>"#),
            )]);
            let error = parse_slide_elements(&xml, "ppt/slides/slide1.xml")
                .expect_err("malformed present idx must fail");
            assert!(
                matches!(error, EditError::InvalidEdit(_)),
                "expected InvalidEdit for idx={bad_idx}, got {error:?}"
            );
            assert!(error.to_string().contains("idx"));
        }
    }
}
