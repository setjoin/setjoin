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
//! first-run text styles and slide-to-layout relationships) into the
//! [`InheritanceEngine`] model and writes targeted XML splices that preserve
//! every untouched byte of the surrounding parts.

use std::collections::{BTreeMap, BTreeSet};

use roxmltree::Node;

use crate::archive::Entries;
use crate::master_theme::{
    validate_font_family, Background, ColorRef, ColorScheme, ColorTransform, DefaultTextStyles,
    FontChoice, FontOverride, FontRole, FontScheme, FontScript, FontSet, Geometry,
    InheritanceEngine, LayoutId, LayoutPlaceholder, MasterId, MasterPlaceholder, ObjectId,
    PlaceholderId, PlaceholderKind, PlaceholderRef, RgbColor, Slide, SlideElement, SlideLayout,
    SlideMaster, TextStyle, Theme, ThemeColorSlot, ThemeId,
};
use crate::model::{
    is_allowed_part, numbered_part, parse_state, EditError, SlideState, RT_SLIDE_LAYOUT,
    RT_SLIDE_MASTER, RT_THEME,
};
use crate::ooxml::{
    append_child_markup, child, element_children, insert_attr, is_el, parse_xml, part_text,
    replace_element_inner, splice, xml_escape_attr, A_NS, PKG_REL_NS, PM_NS,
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
struct ColorMap {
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

impl Default for ColorMap {
    fn default() -> Self {
        Self {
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

impl ColorMap {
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

fn parse_scheme_slot(raw: &str, color_map: &ColorMap) -> Option<ThemeColorSlot> {
    color_map.resolve(raw)
}

fn parse_color_element(
    element: Node<'_, '_>,
    color_map: &ColorMap,
) -> Result<Option<ColorRef>, EditError> {
    let Some(color_node) = element_children(element).into_iter().next() else {
        return Ok(None);
    };
    let local = color_node.tag_name().name();
    if color_node.tag_name().namespace() != Some(A_NS) {
        return Ok(None);
    }
    let source = match local {
        "srgbClr" => {
            let Some(raw) = color_node.attribute("val") else {
                return Ok(None);
            };
            crate::master_theme::ColorSource::Rgb(
                RgbColor::parse_hex(raw)
                    .map_err(|diagnostic| invalid_edit(diagnostic.to_string()))?,
            )
        }
        "schemeClr" => {
            let Some(raw) = color_node.attribute("val") else {
                return Ok(None);
            };
            let Some(slot) = parse_scheme_slot(raw, color_map) else {
                return Ok(None);
            };
            crate::master_theme::ColorSource::Scheme(slot)
        }
        "sysClr" => {
            let Some(raw) = color_node.attribute("lastClr") else {
                return Ok(None);
            };
            crate::master_theme::ColorSource::Rgb(
                RgbColor::parse_hex(raw)
                    .map_err(|diagnostic| invalid_edit(diagnostic.to_string()))?,
            )
        }
        _ => return Ok(None),
    };
    let mut transforms = Vec::new();
    for transform_node in element_children(color_node) {
        if transform_node.tag_name().namespace() != Some(A_NS) {
            continue;
        }
        let transform_name = transform_node.tag_name().name();
        let constructor: fn(u32) -> ColorTransform = match transform_name {
            "tint" => ColorTransform::Tint,
            "shade" => ColorTransform::Shade,
            "alpha" => ColorTransform::Alpha,
            "alphaMod" => ColorTransform::AlphaMod,
            _ => continue,
        };
        let raw = transform_node.attribute("val").ok_or_else(|| {
            invalid_edit(format!("a:{transform_name} color transform is missing val"))
        })?;
        let value = raw.parse::<u32>().map_err(|_| {
            invalid_edit(format!(
                "a:{transform_name} color transform val {raw:?} is not a non-negative integer"
            ))
        })?;
        if value > 100_000 {
            return Err(invalid_edit(format!(
                "a:{transform_name} color transform val {value} exceeds 100000"
            )));
        }
        transforms.push(constructor(value));
    }
    Ok(Some(ColorRef { source, transforms }))
}

fn parse_color_from_container(
    container: Node<'_, '_>,
    color_map: &ColorMap,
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
    color_map: &ColorMap,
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

fn parse_lst_style(container: Node<'_, '_>, color_map: &ColorMap) -> Result<TextStyle, EditError> {
    let Some(list_style) = child(container, A_NS, "lstStyle") else {
        return Ok(TextStyle::new());
    };
    let Some(level) = child(list_style, A_NS, "lvl1pPr") else {
        return Ok(TextStyle::new());
    };
    let Some(def_rpr) = child(level, A_NS, "defRPr") else {
        return Ok(TextStyle::new());
    };
    parse_text_style_from_rpr(def_rpr, color_map)
}

fn parse_geometry_from_shape(shape: Node<'_, '_>) -> Result<Option<Geometry>, EditError> {
    let Some(sp_pr) = child(shape, PM_NS, "spPr") else {
        return Ok(None);
    };
    let Some(xfrm) = child(sp_pr, A_NS, "xfrm") else {
        return Ok(None);
    };
    let Some(off) = child(xfrm, A_NS, "off") else {
        return Ok(None);
    };
    let Some(ext) = child(xfrm, A_NS, "ext") else {
        return Ok(None);
    };
    let parse = |node: Node<'_, '_>, name: &str| -> Result<i64, EditError> {
        node.attribute(name)
            .and_then(|raw| raw.parse::<i64>().ok())
            .ok_or_else(|| invalid_edit(format!("geometry attribute {name} is missing or invalid")))
    };
    Ok(Some(Geometry::new(
        parse(off, "x")?,
        parse(off, "y")?,
        parse(ext, "cx")?,
        parse(ext, "cy")?,
    )))
}

fn parse_background(
    root: Node<'_, '_>,
    color_map: &ColorMap,
) -> Result<Option<Background>, EditError> {
    let Some(c_sld) = child(root, PM_NS, "cSld") else {
        return Ok(None);
    };
    let Some(bg) = child(c_sld, PM_NS, "bg") else {
        return Ok(None);
    };
    if let Some(bg_ref) = child(bg, PM_NS, "bgRef") {
        if let Some(color) = parse_color_element(bg_ref, color_map)? {
            return Ok(Some(Background::solid(color)));
        }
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
    text_style: TextStyle,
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

fn parse_placeholder_shapes(
    xml: &str,
    part: &str,
    color_map: &ColorMap,
) -> Result<Vec<ParsedPlaceholderShape>, EditError> {
    let doc = parse_xml(part, xml).map_err(integrity_reason)?;
    let root = doc.root_element();
    let Some(sp_tree) = child(root, PM_NS, "cSld").and_then(|c| child(c, PM_NS, "spTree")) else {
        return Ok(Vec::new());
    };
    let mut placeholders = Vec::new();
    for candidate in element_children(sp_tree) {
        if !is_el(candidate, PM_NS, "sp") {
            continue;
        }
        let Some(ph) = child(candidate, PM_NS, "nvSpPr")
            .and_then(|nv| child(nv, PM_NS, "nvPr"))
            .and_then(|nv_pr| child(nv_pr, PM_NS, "ph"))
        else {
            continue;
        };
        let idx = parse_placeholder_idx(ph, part)?;
        let Some(kind) = effective_placeholder_kind(ph) else {
            continue;
        };
        let geometry = parse_geometry_from_shape(candidate)?;
        let text_style = child(candidate, PM_NS, "txBody")
            .map(|body| parse_lst_style(body, color_map))
            .transpose()?
            .unwrap_or_default();
        placeholders.push(ParsedPlaceholderShape {
            idx,
            kind,
            geometry,
            text_style,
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

fn parse_theme(entries: &Entries, part: &str, id: u32) -> Result<Theme, EditError> {
    let xml = require_part_root(entries, part, A_NS, "theme")?;
    let doc = parse_xml(part, &xml).map_err(integrity_reason)?;
    let root = doc.root_element();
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
        let slot_element = child(clr_scheme, A_NS, slot.as_str()).ok_or_else(|| {
            invalid_edit(format!("{part}: a:clrScheme is missing {}", slot.as_str()))
        })?;
        let color = parse_color_element(slot_element, &ColorMap::default())?.ok_or_else(|| {
            invalid_edit(format!("{part}: color slot {} is empty", slot.as_str()))
        })?;
        let crate::master_theme::ColorSource::Rgb(rgb) = color.source else {
            return Err(invalid_edit(format!(
                "{part}: color slot {} is not a literal RGB color",
                slot.as_str()
            )));
        };
        if !color.transforms.is_empty() {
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
    Ok(Theme::new(
        ThemeId(id),
        name,
        ColorScheme::from_array(slots),
        FontScheme::new(parse_font_set(major_font), parse_font_set(minor_font)),
    ))
}

fn parse_default_text_style(
    element: Option<Node<'_, '_>>,
    color_map: &ColorMap,
) -> Result<TextStyle, EditError> {
    let Some(element) = element else {
        return Ok(TextStyle::new());
    };
    let Some(level) = child(element, A_NS, "lvl1pPr") else {
        return Ok(TextStyle::new());
    };
    let Some(def_rpr) = child(level, A_NS, "defRPr") else {
        return Ok(TextStyle::new());
    };
    parse_text_style_from_rpr(def_rpr, color_map)
}

fn parse_master_default_styles(
    xml: &str,
    part: &str,
    color_map: &ColorMap,
) -> Result<DefaultTextStyles, EditError> {
    let doc = parse_xml(part, xml).map_err(integrity_reason)?;
    let root = doc.root_element();
    let Some(tx_styles) = child(root, PM_NS, "txStyles") else {
        return Ok(DefaultTextStyles::new());
    };
    Ok(DefaultTextStyles {
        title: parse_default_text_style(child(tx_styles, PM_NS, "titleStyle"), color_map)?,
        body: parse_default_text_style(child(tx_styles, PM_NS, "bodyStyle"), color_map)?,
        other: parse_default_text_style(child(tx_styles, PM_NS, "otherStyle"), color_map)?,
    })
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
    parse_slide_elements_from_root(doc.root_element(), part, &ColorMap::default())
}

fn parse_slide_elements_from_root(
    root: Node<'_, '_>,
    part: &str,
    color_map: &ColorMap,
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
            .and_then(|body| child(body, A_NS, "p"))
            .and_then(|paragraph| child(paragraph, A_NS, "r"))
            .and_then(|run| child(run, A_NS, "rPr"))
            .map(|rpr| parse_text_style_from_rpr(rpr, color_map))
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
    let slide_raw_ids = collect_slide_raw_placeholder_ids(entries, &state.slides);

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
    for part in &theme_parts {
        let Some(id) = part_number(part, "ppt/theme/theme", ".xml") else {
            continue;
        };
        let theme = parse_theme(entries, part, id)?;
        engine
            .insert_theme(theme)
            .map_err(|diagnostic| invalid_edit(diagnostic.to_string()))?;
    }

    let mut master_drafts: Vec<MasterDraft> = Vec::new();
    let mut master_color_maps: BTreeMap<MasterId, ColorMap> = BTreeMap::new();
    let mut layout_color_maps: BTreeMap<LayoutId, ColorMap> = BTreeMap::new();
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
        let color_map = ColorMap::from_master(root);
        master_color_maps.insert(MasterId(id), color_map);
        let background = parse_background(root, &color_map)?;
        let parsed_placeholders = parse_placeholder_shapes(&xml, part, &color_map)?;
        let default_text_styles = parse_master_default_styles(&xml, part, &color_map)?;
        let mut master = SlideMaster::new(MasterId(id), name, ThemeId(theme_id))
            .with_default_text_styles(default_text_styles);
        if let Some(background) = background {
            master = master.with_background(background);
        }
        for placeholder in parsed_placeholders {
            master = master.with_placeholder(
                MasterPlaceholder::new(
                    PlaceholderId(placeholder.idx),
                    placeholder.kind,
                    placeholder.geometry.unwrap_or_else(|| {
                        Geometry::new(0, 0, state.slide_width, state.slide_height)
                    }),
                )
                .with_text_style(placeholder.text_style),
            );
        }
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
        let parsed_placeholders = parse_placeholder_shapes(&xml, part, &color_map)?;
        for placeholder in parsed_placeholders {
            let mut layout_placeholder =
                LayoutPlaceholder::new(PlaceholderId(placeholder.idx), placeholder.kind)
                    .with_text_style(placeholder.text_style);
            if let Some(geometry) = placeholder.geometry {
                layout_placeholder = layout_placeholder.with_geometry(geometry);
            }
            layout = layout.with_placeholder(layout_placeholder);
        }
        layout_drafts.push(layout);
    }

    // Reconcile layout placeholders with their master. Content roles bind by
    // idx and compatible family (title vs body); missing master content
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
                    final_master.insert(
                        idx,
                        MasterPlaceholder::new(
                            placeholder.id,
                            placeholder.kind,
                            Geometry::new(0, 0, state.slide_width, state.slide_height),
                        ),
                    );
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
        let mut elements =
            parse_slide_elements_from_root(slide_root, &slide_state.part, &color_map)?;
        for element in &mut elements {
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

fn collect_slide_raw_placeholder_ids(entries: &Entries, slides: &[SlideState]) -> BTreeSet<u32> {
    let mut ids = BTreeSet::new();
    for slide_state in slides {
        let Ok(xml) = part_text(entries, &slide_state.part) else {
            continue;
        };
        let Ok(doc) = parse_xml(&slide_state.part, xml) else {
            continue;
        };
        let root = doc.root_element();
        let Some(sp_tree) = child(root, PM_NS, "cSld").and_then(|c| child(c, PM_NS, "spTree"))
        else {
            continue;
        };
        for candidate in element_children(sp_tree) {
            if !is_el(candidate, PM_NS, "sp") {
                continue;
            }
            let Some(ph) = child(candidate, PM_NS, "nvSpPr")
                .and_then(|nv| child(nv, PM_NS, "nvPr"))
                .and_then(|nv_pr| child(nv_pr, PM_NS, "ph"))
            else {
                continue;
            };
            if let Ok(idx) = parse_placeholder_idx(ph, &slide_state.part) {
                ids.insert(idx);
            }
        }
    }
    ids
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

fn ensure_unique_raw_layout_placeholder_ids(
    layout_part: &str,
    placeholders: &[ParsedPlaceholderShape],
) -> Result<(), EditError> {
    let mut seen = BTreeSet::new();
    for placeholder in placeholders {
        if !seen.insert(placeholder.idx) {
            return Err(invalid_edit(format!(
                "layout {layout_part} defines duplicate placeholder id {}",
                PlaceholderId(placeholder.idx)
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
    let slot_element = child(clr_scheme, A_NS, slot.as_str())
        .ok_or_else(|| invalid_edit(format!("{theme_part}: missing color slot {slot}")))?;
    let replacement = format!("<a:srgbClr val=\"{}\"/>", color.to_hex());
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
        append_child_markup(
            &xml,
            role_element.range(),
            &format!("<a:{script_local} typeface=\"{escaped}\"/>"),
        )
        .ok_or_else(|| invalid_edit(format!("{theme_part}: could not append font element")))?
    };
    if updated == xml {
        return Ok(false);
    }
    entries.insert(theme_part.to_owned(), updated.into_bytes());
    Ok(true)
}

fn placeholder_selector_matches(
    placeholder_kind: PlaceholderKind,
    placeholder_idx: Option<u32>,
    selector: PlaceholderRef,
) -> bool {
    if selector.kind.is_none() && selector.idx.is_none() {
        return false;
    }
    let effective_idx = placeholder_idx.unwrap_or(0);
    selector.kind.is_none_or(|kind| kind == placeholder_kind)
        && selector.idx.is_none_or(|idx| idx == effective_idx)
}

fn xfrm_markup(geometry: Geometry) -> String {
    format!(
        "<a:xfrm><a:off x=\"{}\" y=\"{}\"/><a:ext cx=\"{}\" cy=\"{}\"/></a:xfrm>",
        geometry.x, geometry.y, geometry.width, geometry.height
    )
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
    let Some(sp_tree) = child(root, PM_NS, "cSld").and_then(|c| child(c, PM_NS, "spTree")) else {
        return Err(invalid_edit(format!("{part}: missing p:spTree")));
    };
    let mut matched: Option<Node<'_, '_>> = None;
    for candidate in element_children(sp_tree) {
        if !is_el(candidate, PM_NS, "sp") {
            continue;
        }
        let Some(ph) = child(candidate, PM_NS, "nvSpPr")
            .and_then(|nv| child(nv, PM_NS, "nvPr"))
            .and_then(|nv_pr| child(nv_pr, PM_NS, "ph"))
        else {
            continue;
        };
        let idx = parse_placeholder_idx(ph, part)?;
        let Some(kind) = effective_placeholder_kind(ph) else {
            continue;
        };
        if placeholder_selector_matches(kind, Some(idx), selector) {
            matched = Some(candidate);
            break;
        }
    }
    let shape = matched
        .ok_or_else(|| invalid_edit(format!("{part}: no placeholder matches the selector")))?;
    let xfrm = xfrm_markup(geometry);
    let updated = if let Some(sp_pr) = child(shape, PM_NS, "spPr") {
        if let Some(existing_xfrm) = child(sp_pr, A_NS, "xfrm") {
            let inner = format!(
                "<a:off x=\"{}\" y=\"{}\"/><a:ext cx=\"{}\" cy=\"{}\"/>",
                geometry.x, geometry.y, geometry.width, geometry.height
            );
            replace_element_inner(&xml, existing_xfrm.range(), &inner)
                .ok_or_else(|| invalid_edit(format!("{part}: could not rewrite a:xfrm")))?
        } else {
            let range = sp_pr.range();
            let raw = &xml[range.clone()];
            let open_end = crate::ooxml::find_unquoted_gt(raw)
                .ok_or_else(|| invalid_edit(format!("{part}: malformed p:spPr start tag")))?;
            let replacement = if raw
                .get(..open_end)
                .is_some_and(|open| open.trim_end().ends_with('/'))
            {
                xfrm.clone()
            } else {
                let close = raw
                    .rfind("</")
                    .ok_or_else(|| invalid_edit(format!("{part}: malformed p:spPr element")))?;
                let existing = raw
                    .get(open_end + 1..close)
                    .ok_or_else(|| invalid_edit(format!("{part}: malformed p:spPr range")))?;
                format!("{xfrm}{existing}")
            };
            replace_element_inner(&xml, range, &replacement)
                .ok_or_else(|| invalid_edit(format!("{part}: could not insert a:xfrm")))?
        }
    } else {
        let insertion = child(shape, PM_NS, "txBody")
            .map(|body| body.range().start)
            .ok_or_else(|| invalid_edit(format!("{part}: placeholder shape has no p:txBody")))?;
        splice(
            &xml,
            insertion,
            insertion,
            &format!("<p:spPr>{xfrm}</p:spPr>"),
        )
        .ok_or_else(|| invalid_edit(format!("{part}: could not insert p:spPr")))?
    };
    if updated == xml {
        return Ok(false);
    }
    entries.insert(part.to_owned(), updated.into_bytes());
    Ok(true)
}

fn slide_binding_matches(
    binding: Option<PlaceholderRef>,
    layout_idx: u32,
    layout_kind: PlaceholderKind,
) -> bool {
    let Some(binding) = binding else {
        return false;
    };
    // OOXML `CT_Placeholder` defaults: `idx` defaults to 0 and slide
    // placeholders inherit from the layout placeholder with the same effective
    // `idx` (MS-OI29500 §2.1.1127). An omitted slide `type` inherits the
    // matched layout placeholder's role at the same `idx`; an explicit slide
    // `type` must stay compatible with that role, so a slide `dt` at idx 2
    // never suppresses materializing a layout `obj` at idx 2 and a slide
    // `body` at idx 0 never suppresses materializing a layout `title` at
    // idx 0.
    if binding.idx.unwrap_or(0) != layout_idx {
        return false;
    }
    match binding.kind {
        None => true,
        Some(kind) => placeholder_kinds_compatible(kind, layout_kind),
    }
}

enum PlaceholderRewrite {
    RebindIndex(u32),
    Unbind { geometry: Geometry },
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
    let xfrm = xfrm_markup(geometry);
    if let Some(sp_pr) = child(shape, PM_NS, "spPr") {
        if let Some(existing_xfrm) = child(sp_pr, A_NS, "xfrm") {
            let off = child(existing_xfrm, A_NS, "off");
            let ext = child(existing_xfrm, A_NS, "ext");
            if off.is_some() && ext.is_some() {
                return Ok(slide_xml.to_owned());
            }
            let xfrm_range = existing_xfrm.range();
            let inner = complete_xfrm_inner(
                slide_part,
                slide_xml,
                xfrm_range.clone(),
                off.map(|node| node.range()),
                ext.map(|node| node.range()),
                geometry,
            )?;
            return replace_element_inner(slide_xml, xfrm_range, &inner)
                .ok_or_else(|| invalid_edit(format!("{slide_part}: could not complete a:xfrm")));
        }
        let range = sp_pr.range();
        let raw = slide_xml
            .get(range.clone())
            .ok_or_else(|| invalid_edit(format!("{slide_part}: malformed p:spPr")))?;
        let open_end = crate::ooxml::find_unquoted_gt(raw)
            .ok_or_else(|| invalid_edit(format!("{slide_part}: malformed p:spPr start tag")))?;
        let replacement = if raw
            .get(..open_end)
            .is_some_and(|open| open.trim_end().ends_with('/'))
        {
            xfrm
        } else {
            let close = raw
                .rfind("</")
                .ok_or_else(|| invalid_edit(format!("{slide_part}: malformed p:spPr element")))?;
            let existing = raw
                .get(open_end + 1..close)
                .ok_or_else(|| invalid_edit(format!("{slide_part}: malformed p:spPr range")))?;
            format!("{xfrm}{existing}")
        };
        return replace_element_inner(slide_xml, range, &replacement)
            .ok_or_else(|| invalid_edit(format!("{slide_part}: could not insert a:xfrm")));
    }
    let insertion = child(shape, PM_NS, "txBody")
        .map(|body| body.range().start)
        .ok_or_else(|| invalid_edit(format!("{slide_part}: shape {shape_id} has no p:txBody")))?;
    splice(
        slide_xml,
        insertion,
        insertion,
        &format!("<p:spPr>{xfrm}</p:spPr>"),
    )
    .ok_or_else(|| invalid_edit(format!("{slide_part}: could not insert p:spPr")))
}

fn complete_xfrm_inner(
    slide_part: &str,
    slide_xml: &str,
    xfrm_range: std::ops::Range<usize>,
    off_range: Option<std::ops::Range<usize>>,
    ext_range: Option<std::ops::Range<usize>>,
    geometry: Geometry,
) -> Result<String, EditError> {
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
    let off_markup = format!("<a:off x=\"{}\" y=\"{}\"/>", geometry.x, geometry.y);
    let ext_markup = format!(
        "<a:ext cx=\"{}\" cy=\"{}\"/>",
        geometry.width, geometry.height
    );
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

fn unbind_shape_placeholder(
    slide_part: &str,
    slide_xml: &str,
    shape_id: u32,
    geometry: Geometry,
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
    let range = ph.range();
    let removed = splice(slide_xml, range.start, range.end, "")
        .ok_or_else(|| invalid_edit(format!("{slide_part}: could not remove p:ph")))?;
    ensure_slide_shape_geometry(slide_part, &removed, shape_id, geometry)
}

fn placeholder_kind_for_idx(
    entries: &Entries,
    part: Option<&str>,
    idx: u32,
) -> Result<Option<PlaceholderKind>, EditError> {
    let Some(part) = part else {
        return Ok(None);
    };
    if !entries.contains_key(part) {
        return Ok(None);
    }
    let xml = part_text(entries, part)
        .map_err(integrity_reason)?
        .to_owned();
    let shapes = parse_placeholder_shapes(&xml, part, &ColorMap::default())?;
    Ok(shapes
        .into_iter()
        .find(|placeholder| placeholder.idx == idx)
        .map(|placeholder| placeholder.kind))
}

fn placeholder_geometry_for_kind(
    entries: &Entries,
    part: Option<&str>,
    kind: PlaceholderKind,
) -> Result<Option<Geometry>, EditError> {
    let Some(part) = part else {
        return Ok(None);
    };
    if !entries.contains_key(part) {
        return Ok(None);
    }
    let xml = part_text(entries, part)
        .map_err(integrity_reason)?
        .to_owned();
    let shapes = parse_placeholder_shapes(&xml, part, &ColorMap::default())?;
    Ok(shapes
        .iter()
        .find(|placeholder| placeholder.kind == kind && placeholder.geometry.is_some())
        .or_else(|| {
            shapes.iter().find(|placeholder| {
                placeholder_kinds_compatible(placeholder.kind, kind)
                    && placeholder.geometry.is_some()
            })
        })
        .and_then(|placeholder| placeholder.geometry))
}

fn placeholder_geometry_for_binding(
    entries: &Entries,
    part: Option<&str>,
    idx: u32,
    kind: Option<PlaceholderKind>,
) -> Result<Option<Geometry>, EditError> {
    let Some(part) = part else {
        return Ok(None);
    };
    if !entries.contains_key(part) {
        return Ok(None);
    }
    let xml = part_text(entries, part)
        .map_err(integrity_reason)?
        .to_owned();
    let shapes = parse_placeholder_shapes(&xml, part, &ColorMap::default())?;
    Ok(shapes
        .into_iter()
        .find(|placeholder| {
            placeholder.idx == idx
                && kind.is_none_or(|kind| placeholder_kinds_compatible(placeholder.kind, kind))
        })
        .and_then(|placeholder| placeholder.geometry))
}

/// Reapply a layout to one slide purely through standard OOXML parts:
///
/// * the slide's `slideLayout` relationship target is rewritten to the chosen
///   layout part;
/// * content placeholders exposed by the target layout and absent from the
///   slide are materialized as empty structured `p:sp` placeholder shapes;
/// * existing slide shapes are preserved byte-for-byte, keeping user text,
///   local formatting/geometry overrides and compatible placeholder bindings;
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
    let raw_layout_placeholders =
        parse_placeholder_shapes(&layout_xml, target_layout_part, &ColorMap::default())?;
    ensure_unique_raw_layout_placeholder_ids(target_layout_part, &raw_layout_placeholders)?;
    let seeds = slide::layout_text_placeholders(&layout_xml)
        .map_err(|reason| invalid_edit(format!("{target_layout_part}: {}", reason.detail)))?;
    let layout_chrome_seeds: Vec<(PlaceholderKind, u32)> = seeds
        .iter()
        .filter(|seed| !seed.effective_kind().is_content())
        .map(|seed| (seed.effective_kind(), seed.idx.unwrap_or(0)))
        .collect();

    let slide_xml = part_text(entries, &slide.part)
        .map_err(integrity_reason)?
        .to_owned();
    let parsed = slide::parse_slide(&slide.part, &slide_xml).map_err(integrity_reason)?;
    let rels_part = rels_part_for(&slide.part)?;
    let rels_xml = part_text(entries, &rels_part)
        .map_err(integrity_reason)?
        .to_owned();
    let previous_layout_part = parse_rels(entries, &rels_part, &slide.part)?
        .into_iter()
        .find(|rel| rel.kind == RT_SLIDE_LAYOUT)
        .map(|rel| rel.resolved);
    let previous_master_part = match previous_layout_part.as_deref() {
        Some(layout_part) if entries.contains_key(layout_part) => {
            let layout_rels_part = rels_part_for(layout_part)?;
            if entries.contains_key(&layout_rels_part) {
                parse_rels(entries, &layout_rels_part, layout_part)?
                    .into_iter()
                    .find(|rel| rel.kind == RT_SLIDE_MASTER)
                    .map(|rel| rel.resolved)
            } else {
                None
            }
        }
        _ => None,
    };
    let state = parse_state(entries).map_err(integrity_reason)?;
    let slide_bounds = Geometry::new(0, 0, state.slide_width, state.slide_height);
    let mut rewrites: BTreeMap<u32, PlaceholderRewrite> = BTreeMap::new();
    let mut claimed_chrome_targets: BTreeSet<u32> = BTreeSet::new();
    for shape in &parsed.shapes {
        let Some(binding) = shape.placeholder else {
            continue;
        };
        let binding_idx = binding.idx.unwrap_or(0);
        let seeds_at_idx: Vec<PlaceholderKind> = seeds
            .iter()
            .filter(|seed| seed.idx.unwrap_or(0) == binding_idx)
            .map(|seed| seed.effective_kind())
            .collect();
        let Some(binding_kind) = binding.kind else {
            // An omitted slide `type` inherits the matched layout placeholder
            // role at this `idx`. When no such target placeholder exists there
            // is nothing to inherit; resolve geometry from the previous layout
            // by `idx` alone, then fall back to the previous master before
            // slide bounds so inherited title or chrome placeholders keep
            // their geometry when unbound.
            if seeds_at_idx.is_empty() {
                let mut geometry = placeholder_geometry_for_binding(
                    entries,
                    previous_layout_part.as_deref(),
                    binding_idx,
                    None,
                )?;
                if geometry.is_none() {
                    let effective_kind = placeholder_kind_for_idx(
                        entries,
                        previous_layout_part.as_deref(),
                        binding_idx,
                    )?;
                    geometry = placeholder_geometry_for_binding(
                        entries,
                        previous_master_part.as_deref(),
                        binding_idx,
                        effective_kind,
                    )?;
                    if geometry.is_none() {
                        if let Some(kind) = effective_kind {
                            geometry = placeholder_geometry_for_kind(
                                entries,
                                previous_master_part.as_deref(),
                                kind,
                            )?;
                        }
                    }
                }
                rewrites.insert(
                    shape.id,
                    PlaceholderRewrite::Unbind {
                        geometry: geometry.unwrap_or(slide_bounds),
                    },
                );
            }
            continue;
        };
        if binding_kind.is_content() {
            if seeds_at_idx.is_empty() {
                let mut geometry = placeholder_geometry_for_binding(
                    entries,
                    previous_layout_part.as_deref(),
                    binding_idx,
                    Some(binding_kind),
                )?;
                if geometry.is_none() {
                    geometry = placeholder_geometry_for_binding(
                        entries,
                        previous_master_part.as_deref(),
                        binding_idx,
                        Some(binding_kind),
                    )?;
                }
                if geometry.is_none() {
                    geometry = placeholder_geometry_for_kind(
                        entries,
                        previous_master_part.as_deref(),
                        binding_kind,
                    )?;
                }
                rewrites.insert(
                    shape.id,
                    PlaceholderRewrite::Unbind {
                        geometry: geometry.unwrap_or(slide_bounds),
                    },
                );
            }
            continue;
        }
        if seeds_at_idx
            .iter()
            .any(|kind| placeholder_kinds_compatible(binding_kind, *kind))
        {
            continue;
        }
        let chrome_target = layout_chrome_seeds
            .iter()
            .filter(|(candidate_kind, _)| *candidate_kind == binding_kind)
            .map(|(_, idx)| *idx)
            .find(|target_idx| {
                !claimed_chrome_targets.contains(target_idx)
                    && !parsed.shapes.iter().any(|other| {
                        other.id != shape.id
                            && other.placeholder.is_some_and(|other_binding| {
                                other_binding.idx.unwrap_or(0) == *target_idx
                            })
                    })
            });
        let rewrite = match chrome_target {
            Some(target_idx) => {
                claimed_chrome_targets.insert(target_idx);
                PlaceholderRewrite::RebindIndex(target_idx)
            }
            None => {
                let mut geometry = placeholder_geometry_for_binding(
                    entries,
                    previous_layout_part.as_deref(),
                    binding_idx,
                    Some(binding_kind),
                )?;
                if geometry.is_none() {
                    geometry = placeholder_geometry_for_binding(
                        entries,
                        previous_master_part.as_deref(),
                        binding_idx,
                        Some(binding_kind),
                    )?;
                }
                if geometry.is_none() {
                    geometry = placeholder_geometry_for_kind(
                        entries,
                        previous_master_part.as_deref(),
                        binding_kind,
                    )?;
                }
                if geometry.is_none() {
                    geometry = placeholder_geometry_for_kind(
                        entries,
                        previous_layout_part.as_deref(),
                        binding_kind,
                    )?;
                }
                PlaceholderRewrite::Unbind {
                    geometry: geometry.unwrap_or(slide_bounds),
                }
            }
        };
        rewrites.insert(shape.id, rewrite);
    }
    let mut next_id = parsed
        .shapes
        .iter()
        .map(|shape| shape.id)
        .max()
        .unwrap_or(1)
        .saturating_add(1);
    let mut new_shapes: Vec<String> = Vec::new();
    for seed in &seeds {
        let kind = seed.effective_kind();
        let layout_idx = seed.idx.unwrap_or(0);
        let present = parsed
            .shapes
            .iter()
            .any(|shape| slide_binding_matches(shape.placeholder, layout_idx, kind));
        if let Some(conflicting_kind) = parsed.shapes.iter().find_map(|shape| {
            let binding = shape.placeholder?;
            if binding.idx.unwrap_or(0) != layout_idx {
                return None;
            }
            let binding_kind = binding.kind?;
            if !binding_kind.is_content() || placeholder_kinds_compatible(binding_kind, kind) {
                return None;
            }
            Some(binding_kind)
        }) {
            return Err(invalid_edit(format!(
                "{}: placeholder-kind-mismatch: slide placeholder idx {} binds as {}, but layout {} defines {}",
                slide.part,
                layout_idx,
                conflicting_kind.as_str(),
                target_layout_part,
                kind.as_str()
            )));
        }
        if !kind.is_content() || present {
            continue;
        }
        if next_id == 0 || next_id > 2_147_483_647 {
            return Err(EditError::SlideIdSpaceExhausted);
        }
        let id = next_id;
        next_id = next_id.saturating_add(1);
        let name = format!("{} {}", seed.label(), id.saturating_sub(1));
        new_shapes.push(format!(
            "<p:sp><p:nvSpPr><p:cNvPr id=\"{id}\" name=\"{}\"/><p:cNvSpPr><a:spLocks noGrp=\"1\"/></p:cNvSpPr><p:nvPr>{}</p:nvPr></p:nvSpPr><p:spPr/><p:txBody><a:bodyPr/><a:lstStyle/><a:p><a:endParaRPr lang=\"en-US\"/></a:p></p:txBody></p:sp>",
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
            PlaceholderRewrite::Unbind { geometry } => {
                unbind_shape_placeholder(&slide.part, &updated_slide, shape_id, geometry)?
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
