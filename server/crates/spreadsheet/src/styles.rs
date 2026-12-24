//! `xl/styles.xml` preservation and append-only style registration.
//!
//! Existing style entries are never rewritten: the original part is emitted
//! verbatim when no new style is requested. Requested formats append new
//! `numFmt`, `font`, `fill` and `xf` entries and bump the container counts, so
//! styles outside the settable vocabulary survive by untouched index.

use std::collections::{BTreeMap, HashMap};

use roxmltree::Node;

use crate::error::{Error, Result};
use crate::format::{
    builtin_format_code, is_date_format_code, CellFormat, FillDesc, FontDesc, HorizontalAlignment,
    Rgb, VerticalAlignment,
};
use crate::xml::{attr_value, escape_attr, parse_xml, set_attr, start_tag_slice, MAIN_NS};

const MAX_FONT_SIZE: f64 = 409.0;

const SKELETON: &str = concat!(
    "<?xml version=\"1.0\" encoding=\"UTF-8\" standalone=\"yes\"?>\n",
    "<styleSheet xmlns=\"http://schemas.openxmlformats.org/spreadsheetml/2006/main\">",
    "<fonts count=\"1\"><font><sz val=\"11\"/><name val=\"Calibri\"/></font></fonts>",
    "<fills count=\"2\"><fill><patternFill patternType=\"none\"/></fill>",
    "<fill><patternFill patternType=\"gray125\"/></fill></fills>",
    "<borders count=\"1\"><border><left/><right/><top/><bottom/><diagonal/></border></borders>",
    "<cellStyleXfs count=\"1\"><xf numFmtId=\"0\" fontId=\"0\" fillId=\"0\" borderId=\"0\"/></cellStyleXfs>",
    "<cellXfs count=\"1\"><xf numFmtId=\"0\" fontId=\"0\" fillId=\"0\" borderId=\"0\" xfId=\"0\"/></cellXfs>",
    "<cellStyles count=\"1\"><cellStyle name=\"Normal\" xfId=\"0\" builtinId=\"0\"/></cellStyles>",
    "</styleSheet>",
);

#[derive(Clone, Debug, Default, PartialEq)]
struct XfDesc {
    num_fmt_id: u32,
    font_id: u32,
    fill_id: u32,
    border_id: u32,
    horizontal: Option<HorizontalAlignment>,
    vertical: Option<VerticalAlignment>,
    wrap_text: bool,
}

/// The parsed style table plus any append-only additions.
#[derive(Clone, Debug)]
pub(crate) struct StyleTable {
    raw: String,
    prefix: String,
    num_fmts: BTreeMap<u32, String>,
    fonts: Vec<FontDesc>,
    fills: Vec<FillDesc>,
    xfs: Vec<XfDesc>,
    raw_xfs: Vec<String>,
    added_num_fmts: Vec<String>,
    added_fonts: Vec<String>,
    added_fills: Vec<String>,
    added_xfs: Vec<String>,
    base_num_fmt_count: usize,
    modified: bool,
    created_formats: HashMap<String, u32>,
}

fn element_children<'a, 'input>(node: Node<'a, 'input>) -> Vec<Node<'a, 'input>> {
    node.children()
        .filter(|child| child.is_element() && child.tag_name().namespace() == Some(MAIN_NS))
        .collect()
}

fn child_named<'a, 'input>(node: Node<'a, 'input>, name: &str) -> Option<Node<'a, 'input>> {
    element_children(node)
        .into_iter()
        .find(|child| child.tag_name().name() == name)
}

fn parse_u32(value: &str) -> Option<u32> {
    value.trim().parse::<u32>().ok()
}

fn parse_bool(value: &str) -> Option<bool> {
    match value.trim().to_ascii_lowercase().as_str() {
        "1" | "true" | "on" => Some(true),
        "0" | "false" | "off" => Some(false),
        _ => None,
    }
}

fn bool_attr(node: Node<'_, '_>, name: &str) -> Option<bool> {
    attr_value(node, name).and_then(parse_bool)
}

fn u32_attr(node: Node<'_, '_>, name: &str) -> Result<Option<u32>> {
    match attr_value(node, name) {
        None => Ok(None),
        Some(value) => parse_u32(value)
            .map(Some)
            .ok_or_else(|| Error::Invalid(format!("invalid {name} value {value:?} in styles.xml"))),
    }
}

fn qname_prefix(start_tag: &str) -> String {
    let body = start_tag.trim_start_matches('<');
    let name: String = body
        .chars()
        .take_while(|character| {
            !character.is_whitespace() && *character != '>' && *character != '/'
        })
        .collect();
    match name.split_once(':') {
        Some((prefix, _)) => prefix.to_owned(),
        None => String::new(),
    }
}

fn qn(prefix: &str, local: &str) -> String {
    if prefix.is_empty() {
        local.to_owned()
    } else {
        format!("{prefix}:{local}")
    }
}

fn format_float(value: f64) -> String {
    if value.fract() == 0.0 && value.abs() < 1e15 {
        format!("{}", value as i64)
    } else {
        value.to_string()
    }
}

impl StyleTable {
    /// Deterministic skeleton for a freshly created workbook. Mirrors the
    /// static [`SKELETON`] text without re-parsing it.
    pub(crate) fn fresh() -> Self {
        Self {
            raw: SKELETON.to_owned(),
            prefix: String::new(),
            num_fmts: BTreeMap::new(),
            fonts: vec![FontDesc {
                bold: false,
                italic: false,
                underline: false,
                name: Some("Calibri".to_owned()),
                size: Some(11.0),
                color: None,
                matchable: true,
            }],
            fills: vec![
                FillDesc {
                    solid_rgb: None,
                    matchable: true,
                },
                FillDesc {
                    solid_rgb: None,
                    matchable: true,
                },
            ],
            xfs: vec![XfDesc::default()],
            raw_xfs: vec![
                "<xf numFmtId=\"0\" fontId=\"0\" fillId=\"0\" borderId=\"0\" xfId=\"0\"/>"
                    .to_owned(),
            ],
            added_num_fmts: Vec::new(),
            added_fonts: Vec::new(),
            added_fills: Vec::new(),
            added_xfs: Vec::new(),
            base_num_fmt_count: 0,
            modified: false,
            created_formats: HashMap::new(),
        }
    }

    /// Parse `xl/styles.xml`; `None` builds the deterministic fresh-workbook
    /// skeleton.
    pub(crate) fn parse(styles_xml: Option<&str>) -> Result<Self> {
        let raw = match styles_xml {
            Some(xml) => xml.to_owned(),
            None => SKELETON.to_owned(),
        };
        let document = parse_xml(&raw, "xl/styles.xml")?;
        let root = document.root_element();
        if root.tag_name().name() != "styleSheet" || root.tag_name().namespace() != Some(MAIN_NS) {
            return Err(Error::Invalid(
                "xl/styles.xml root must be a SpreadsheetML styleSheet".to_owned(),
            ));
        }
        let start_tag = start_tag_slice(&raw, root.range().start)
            .ok_or_else(|| Error::Invalid("xl/styles.xml has an invalid root tag".to_owned()))?;
        let prefix = qname_prefix(start_tag);

        let fonts_node = child_named(root, "fonts")
            .ok_or_else(|| Error::Invalid("xl/styles.xml is missing <fonts>".to_owned()))?;
        let fills_node = child_named(root, "fills")
            .ok_or_else(|| Error::Invalid("xl/styles.xml is missing <fills>".to_owned()))?;
        let borders_node = child_named(root, "borders")
            .ok_or_else(|| Error::Invalid("xl/styles.xml is missing <borders>".to_owned()))?;
        let style_xfs_node = child_named(root, "cellStyleXfs")
            .ok_or_else(|| Error::Invalid("xl/styles.xml is missing <cellStyleXfs>".to_owned()))?;
        let xfs_node = child_named(root, "cellXfs")
            .ok_or_else(|| Error::Invalid("xl/styles.xml is missing <cellXfs>".to_owned()))?;

        let mut num_fmts = BTreeMap::new();
        let mut base_num_fmt_count = 0usize;
        if let Some(num_fmts_node) = child_named(root, "numFmts") {
            for entry in element_children(num_fmts_node) {
                if entry.tag_name().name() != "numFmt" {
                    continue;
                }
                base_num_fmt_count += 1;
                let id = u32_attr(entry, "numFmtId")?
                    .ok_or_else(|| Error::Invalid("numFmt without numFmtId".to_owned()))?;
                let code = attr_value(entry, "formatCode")
                    .ok_or_else(|| Error::Invalid("numFmt without formatCode".to_owned()))?;
                if let Some(existing) = num_fmts.insert(id, code.to_owned()) {
                    if existing != code {
                        return Err(Error::Invalid(format!(
                            "numFmtId {id} is defined twice with different format codes"
                        )));
                    }
                }
            }
        }

        let mut fonts = Vec::new();
        for font_node in element_children(fonts_node) {
            if font_node.tag_name().name() != "font" {
                continue;
            }
            let mut desc = FontDesc {
                matchable: true,
                ..FontDesc::default()
            };
            for child in element_children(font_node) {
                match child.tag_name().name() {
                    "b" => desc.bold = bool_attr(child, "val").unwrap_or(true),
                    "i" => desc.italic = bool_attr(child, "val").unwrap_or(true),
                    "u" => match attr_value(child, "val") {
                        None | Some("single") => desc.underline = true,
                        Some("none") => desc.underline = false,
                        Some(_) => {
                            desc.underline = true;
                            desc.matchable = false;
                        }
                    },
                    "sz" => {
                        if let Some(size) =
                            attr_value(child, "val").and_then(|v| v.trim().parse::<f64>().ok())
                        {
                            if size.is_finite() && size > 0.0 {
                                desc.size = Some(size);
                            } else {
                                desc.matchable = false;
                            }
                        } else {
                            desc.matchable = false;
                        }
                    }
                    "name" => desc.name = attr_value(child, "val").map(str::to_owned),
                    "color" => match attr_value(child, "rgb") {
                        Some(rgb) => match Rgb::from_hex(rgb) {
                            Some(color) => desc.color = Some(color),
                            None => desc.matchable = false,
                        },
                        None => {
                            desc.color = None;
                            if attr_value(child, "indexed").is_some() {
                                desc.matchable = false;
                            }
                        }
                    },
                    // Properties the slice neither sets nor interprets are
                    // preserved in the original `font` XML. Marking the font
                    // unmatchable keeps append-only reuse from silently
                    // adopting e.g. strikethrough when only bold was asked for.
                    "family" | "scheme" | "charset" => {}
                    "strike" | "vertAlign" | "condense" | "extend" | "outline" | "shadow" => {
                        desc.matchable = false;
                    }
                    _ => desc.matchable = false,
                }
            }
            fonts.push(desc);
        }

        let mut fills = Vec::new();
        for fill_node in element_children(fills_node) {
            if fill_node.tag_name().name() != "fill" {
                continue;
            }
            let mut desc = FillDesc {
                solid_rgb: None,
                matchable: false,
            };
            for child in element_children(fill_node) {
                if child.tag_name().name() != "patternFill" {
                    continue;
                }
                desc.matchable = true;
                if attr_value(child, "patternType") == Some("solid") {
                    if let Some(color_node) = child_named(child, "fgColor") {
                        if let Some(rgb) = attr_value(color_node, "rgb").and_then(Rgb::from_hex) {
                            desc.solid_rgb = Some(rgb);
                        } else {
                            desc.matchable = false;
                        }
                    }
                }
            }
            fills.push(desc);
        }

        let border_count = element_children(borders_node)
            .into_iter()
            .filter(|child| child.tag_name().name() == "border")
            .count();
        let style_xf_count = element_children(style_xfs_node)
            .into_iter()
            .filter(|child| child.tag_name().name() == "xf")
            .count();
        if fonts.is_empty() || fills.is_empty() || border_count == 0 || style_xf_count == 0 {
            return Err(Error::Invalid(
                "xl/styles.xml must define at least one font, fill, border and cellStyleXf"
                    .to_owned(),
            ));
        }

        let mut xfs = Vec::new();
        let mut raw_xfs = Vec::new();
        for xf_node in element_children(xfs_node) {
            if xf_node.tag_name().name() != "xf" {
                continue;
            }
            let num_fmt_id = u32_attr(xf_node, "numFmtId")?.unwrap_or(0);
            let font_id = u32_attr(xf_node, "fontId")?.unwrap_or(0);
            let fill_id = u32_attr(xf_node, "fillId")?.unwrap_or(0);
            let border_id = u32_attr(xf_node, "borderId")?.unwrap_or(0);
            let xf_id = u32_attr(xf_node, "xfId")?;
            if font_id as usize >= fonts.len()
                || fill_id as usize >= fills.len()
                || border_id as usize >= border_count
                || xf_id.is_some_and(|value| value as usize >= style_xf_count)
            {
                return Err(Error::Invalid(
                    "xl/styles.xml cellXf references a missing font, fill, border or style xf"
                        .to_owned(),
                ));
            }
            let mut desc = XfDesc {
                num_fmt_id,
                font_id,
                fill_id,
                border_id,
                horizontal: None,
                vertical: None,
                wrap_text: false,
            };
            for child in element_children(xf_node) {
                if child.tag_name().name() != "alignment" {
                    continue;
                }
                if let Some(value) = attr_value(child, "horizontal") {
                    desc.horizontal = HorizontalAlignment::parse(value);
                }
                if let Some(value) = attr_value(child, "vertical") {
                    desc.vertical = VerticalAlignment::parse(value);
                }
                if let Some(value) = attr_value(child, "wrapText").and_then(parse_bool) {
                    desc.wrap_text = value;
                }
            }
            xfs.push(desc);
            raw_xfs.push(raw[xf_node.range()].to_owned());
        }
        if xfs.is_empty() {
            return Err(Error::Invalid(
                "xl/styles.xml must define at least one cellXf".to_owned(),
            ));
        }

        if xfs_node.range().end > raw.len() {
            return Err(Error::Invalid("xl/styles.xml range error".to_owned()));
        }

        Ok(Self {
            raw,
            prefix,
            num_fmts,
            fonts,
            fills,
            xfs,
            raw_xfs,
            added_num_fmts: Vec::new(),
            added_fonts: Vec::new(),
            added_fills: Vec::new(),
            added_xfs: Vec::new(),
            base_num_fmt_count,
            modified: false,
            created_formats: HashMap::new(),
        })
    }

    /// Total number of cell formats (original plus appended).
    pub(crate) fn len(&self) -> usize {
        self.xfs.len()
    }

    fn num_format_code(&self, id: u32) -> String {
        if let Some(code) = self.num_fmts.get(&id) {
            return code.clone();
        }
        builtin_format_code(id).unwrap_or("General").to_owned()
    }

    /// True when the style index resolves to a date number format.
    pub(crate) fn is_date_style(&self, style: Option<u32>) -> bool {
        let Some(style) = style else {
            return false;
        };
        let Some(xf) = self.xfs.get(style as usize) else {
            return false;
        };
        is_date_format_code(&self.num_format_code(xf.num_fmt_id))
    }

    /// Resolve the supported format view for one style index.
    pub(crate) fn format(&self, index: u32) -> Option<CellFormat> {
        let xf = self.xfs.get(index as usize)?;
        let font = self
            .fonts
            .get(xf.font_id as usize)
            .cloned()
            .unwrap_or_default();
        let fill = self
            .fills
            .get(xf.fill_id as usize)
            .cloned()
            .unwrap_or_default();
        Some(CellFormat {
            number_format: self.num_format_code(xf.num_fmt_id),
            bold: font.bold,
            italic: font.italic,
            underline: font.underline,
            font_name: font.name,
            font_size: font.size,
            font_color: font.color,
            fill_color: fill.solid_rgb,
            horizontal: xf.horizontal,
            vertical: xf.vertical,
            wrap_text: xf.wrap_text,
        })
    }

    fn xf_xml(&self, index: u32) -> Result<String> {
        let index = index as usize;
        if index < self.raw_xfs.len() {
            return Ok(self.raw_xfs[index].clone());
        }
        self.added_xfs
            .get(index.saturating_sub(self.raw_xfs.len()))
            .cloned()
            .ok_or_else(|| Error::Conflict(format!("style index {index} does not exist")))
    }

    fn default_xf_xml(&self) -> String {
        format!(
            "<{} numFmtId=\"0\" fontId=\"0\" fillId=\"0\" borderId=\"0\" xfId=\"0\"/>",
            qn(&self.prefix, "xf")
        )
    }

    fn push_added_xf(&mut self, xml: String, desc: XfDesc) -> u32 {
        let index = self.xfs.len() as u32;
        self.xfs.push(desc);
        self.added_xfs.push(xml);
        self.modified = true;
        index
    }

    fn builtin_id_for_code(code: &str) -> Option<u32> {
        if code.eq_ignore_ascii_case("general") {
            return Some(0);
        }
        let ids = [
            1u32, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 37,
            38, 39, 40, 41, 42, 43, 44, 45, 46, 47, 48, 49,
        ];
        ids.into_iter()
            .find(|id| builtin_format_code(*id) == Some(code))
    }

    fn num_fmt_id_for(&mut self, code: &str) -> Result<u32> {
        if let Some(id) = Self::builtin_id_for_code(code) {
            return Ok(id);
        }
        if let Some((id, _)) = self
            .num_fmts
            .iter()
            .find(|(_, existing)| existing.as_str() == code)
        {
            return Ok(*id);
        }
        let max_existing = self.num_fmts.keys().copied().max().unwrap_or(163);
        let mut candidate = max_existing
            .max(163)
            .checked_add(1)
            .ok_or_else(|| Error::Conflict("number format id space is exhausted".to_owned()))?;
        while self.num_fmts.contains_key(&candidate) {
            candidate = candidate
                .checked_add(1)
                .ok_or_else(|| Error::Conflict("number format id space is exhausted".to_owned()))?;
        }
        self.num_fmts.insert(candidate, code.to_owned());
        self.added_num_fmts.push(format!(
            "<{} numFmtId=\"{}\" formatCode=\"{}\"/>",
            qn(&self.prefix, "numFmt"),
            candidate,
            escape_attr(code)
        ));
        self.modified = true;
        Ok(candidate)
    }

    /// Return a style index equal to `base` except for its number format, or a
    /// fresh style when `base` is `None`. Cloning the original `xf` keeps font,
    /// fill, border and alignment intact. Used when a value's type needs a
    /// compatible number format (date vs plain number).
    pub(crate) fn derive_number_format(&mut self, base: Option<u32>, code: &str) -> Result<u32> {
        if let Some(index) = base {
            if self
                .format(index)
                .is_some_and(|format| format.number_format == code)
            {
                return Ok(index);
            }
        }
        let num_fmt_id = self.num_fmt_id_for(code)?;
        let (base_xml, mut desc) = match base {
            Some(index) => {
                let descriptor = self.xfs.get(index as usize).cloned().ok_or_else(|| {
                    Error::Conflict(format!("style index {index} does not exist"))
                })?;
                (self.xf_xml(index)?, descriptor)
            }
            None => (self.default_xf_xml(), XfDesc::default()),
        };
        let opening_end = base_xml
            .find('>')
            .map(|index| index + 1)
            .ok_or_else(|| Error::Invalid("invalid xf fragment in style table".to_owned()))?;
        let mut start_tag = base_xml[..opening_end].to_owned();
        start_tag = set_attr(&start_tag, "numFmtId", &num_fmt_id.to_string());
        if num_fmt_id == 0 {
            start_tag = crate::xml::remove_attr(&start_tag, "applyNumberFormat");
        } else {
            start_tag = set_attr(&start_tag, "applyNumberFormat", "1");
        }
        let xml = format!("{start_tag}{}", &base_xml[opening_end..]);
        desc.num_fmt_id = num_fmt_id;
        Ok(self.push_added_xf(xml, desc))
    }

    /// Register a full format, reusing identical previously registered
    /// formats and matching existing fonts/fills where safe.
    pub(crate) fn register_format(&mut self, format: &CellFormat) -> Result<u32> {
        if format.number_format.is_empty() {
            return Err(Error::Invalid(
                "number format code must not be empty".to_owned(),
            ));
        }
        if !crate::value::is_xml_safe_text(&format.number_format) {
            return Err(Error::Unsupported(
                "number format code contains a character XML 1.0 cannot represent".to_owned(),
            ));
        }
        if let Some(size) = format.font_size {
            if !size.is_finite() || size <= 0.0 || size > MAX_FONT_SIZE {
                return Err(Error::Invalid(format!(
                    "font size {size} is outside 0..={MAX_FONT_SIZE} points"
                )));
            }
        }
        if let Some(name) = &format.font_name {
            if !crate::value::is_xml_safe_text(name) {
                return Err(Error::Unsupported(
                    "font name contains a character XML 1.0 cannot represent".to_owned(),
                ));
            }
        }
        let signature = format!("{format:?}");
        if let Some(index) = self.created_formats.get(&signature) {
            return Ok(*index);
        }

        let num_fmt_id = self.num_fmt_id_for(&format.number_format)?;

        let font_id = if !format.bold
            && !format.italic
            && !format.underline
            && format.font_name.is_none()
            && format.font_size.is_none()
            && format.font_color.is_none()
        {
            0
        } else {
            let desired = FontDesc {
                bold: format.bold,
                italic: format.italic,
                underline: format.underline,
                name: format.font_name.clone(),
                size: format.font_size,
                color: format.font_color,
                matchable: true,
            };
            if let Some(index) = self
                .fonts
                .iter()
                .position(|existing| existing.matchable && *existing == desired)
            {
                index as u32
            } else {
                let font = qn(&self.prefix, "font");
                let mut inner = String::new();
                if format.bold {
                    inner.push_str(&format!("<{} val=\"1\"/>", qn(&self.prefix, "b")));
                }
                if format.italic {
                    inner.push_str(&format!("<{} val=\"1\"/>", qn(&self.prefix, "i")));
                }
                if format.underline {
                    inner.push_str(&format!("<{} val=\"single\"/>", qn(&self.prefix, "u")));
                }
                if let Some(size) = format.font_size {
                    inner.push_str(&format!(
                        "<{} val=\"{}\"/>",
                        qn(&self.prefix, "sz"),
                        format_float(size)
                    ));
                }
                if let Some(color) = format.font_color {
                    inner.push_str(&format!(
                        "<{} rgb=\"{}\"/>",
                        qn(&self.prefix, "color"),
                        color.to_argb_hex()
                    ));
                }
                if let Some(name) = &format.font_name {
                    inner.push_str(&format!(
                        "<{} val=\"{}\"/>",
                        qn(&self.prefix, "name"),
                        escape_attr(name)
                    ));
                }
                self.added_fonts.push(format!("<{font}>{inner}</{font}>"));
                let index = self.fonts.len() as u32;
                self.fonts.push(desired);
                self.modified = true;
                index
            }
        };

        let fill_id = match format.fill_color {
            None => 0,
            Some(color) => {
                let desired = FillDesc {
                    solid_rgb: Some(color),
                    matchable: true,
                };
                if let Some(index) = self
                    .fills
                    .iter()
                    .position(|existing| existing.matchable && *existing == desired)
                {
                    index as u32
                } else {
                    let pattern = qn(&self.prefix, "patternFill");
                    let fill = format!(
                        "<{fill}><{pattern} patternType=\"solid\"><{} rgb=\"{}\"/><{} indexed=\"64\"/></{pattern}></{fill}>",
                        qn(&self.prefix, "fgColor"),
                        color.to_argb_hex(),
                        qn(&self.prefix, "bgColor"),
                        fill = qn(&self.prefix, "fill"),
                    );
                    self.added_fills.push(fill);
                    let index = self.fills.len() as u32;
                    self.fills.push(desired);
                    self.modified = true;
                    index
                }
            }
        };

        let alignment = {
            let mut attrs = String::new();
            if let Some(horizontal) = format.horizontal {
                attrs.push_str(&format!(" horizontal=\"{}\"", horizontal.as_str()));
            }
            if let Some(vertical) = format.vertical {
                attrs.push_str(&format!(" vertical=\"{}\"", vertical.as_str()));
            }
            if format.wrap_text {
                attrs.push_str(" wrapText=\"1\"");
            }
            if attrs.is_empty() {
                String::new()
            } else {
                format!("<{}{attrs}/>", qn(&self.prefix, "alignment"))
            }
        };
        let mut xf_attrs = format!(
            "numFmtId=\"{num_fmt_id}\" fontId=\"{font_id}\" fillId=\"{fill_id}\" borderId=\"0\" xfId=\"0\""
        );
        if num_fmt_id != 0 {
            xf_attrs.push_str(" applyNumberFormat=\"1\"");
        }
        if font_id != 0 {
            xf_attrs.push_str(" applyFont=\"1\"");
        }
        if fill_id != 0 {
            xf_attrs.push_str(" applyFill=\"1\"");
        }
        if !alignment.is_empty() {
            xf_attrs.push_str(" applyAlignment=\"1\"");
        }
        let xf_name = qn(&self.prefix, "xf");
        let xf_xml = if alignment.is_empty() {
            format!("<{xf_name} {xf_attrs}/>")
        } else {
            format!("<{xf_name} {xf_attrs}>{alignment}</{xf_name}>")
        };
        let desc = XfDesc {
            num_fmt_id,
            font_id,
            fill_id,
            border_id: 0,
            horizontal: format.horizontal,
            vertical: format.vertical,
            wrap_text: format.wrap_text,
        };
        let index = self.push_added_xf(xf_xml, desc);
        self.created_formats.insert(signature, index);
        Ok(index)
    }

    /// Render the style part. Without additions the original bytes are
    /// returned unchanged; otherwise counts and appended entries are patched.
    pub(crate) fn render(&self) -> Result<String> {
        if !self.modified {
            return Ok(self.raw.clone());
        }
        let document = parse_xml(&self.raw, "xl/styles.xml")?;
        let root = document.root_element();
        let mut edits: Vec<(usize, usize, String)> = Vec::new();

        let fonts_node = child_named(root, "fonts")
            .ok_or_else(|| Error::Invalid("xl/styles.xml is missing <fonts>".to_owned()))?;
        let fills_node = child_named(root, "fills")
            .ok_or_else(|| Error::Invalid("xl/styles.xml is missing <fills>".to_owned()))?;
        let xfs_node = child_named(root, "cellXfs")
            .ok_or_else(|| Error::Invalid("xl/styles.xml is missing <cellXfs>".to_owned()))?;

        if !self.added_fonts.is_empty() {
            let existing = element_children(fonts_node)
                .into_iter()
                .filter(|child| child.tag_name().name() == "font")
                .count();
            self.push_container_edit(
                &self.raw,
                fonts_node.range().start,
                fonts_node.range().end,
                existing + self.added_fonts.len(),
                &self.added_fonts,
                &mut edits,
            )?;
        }
        if !self.added_fills.is_empty() {
            let existing = element_children(fills_node)
                .into_iter()
                .filter(|child| child.tag_name().name() == "fill")
                .count();
            self.push_container_edit(
                &self.raw,
                fills_node.range().start,
                fills_node.range().end,
                existing + self.added_fills.len(),
                &self.added_fills,
                &mut edits,
            )?;
        }
        if !self.added_xfs.is_empty() {
            let existing = element_children(xfs_node)
                .into_iter()
                .filter(|child| child.tag_name().name() == "xf")
                .count();
            self.push_container_edit(
                &self.raw,
                xfs_node.range().start,
                xfs_node.range().end,
                existing + self.added_xfs.len(),
                &self.added_xfs,
                &mut edits,
            )?;
        }

        if !self.added_num_fmts.is_empty() {
            if let Some(num_fmts_node) = child_named(root, "numFmts") {
                let existing = element_children(num_fmts_node)
                    .into_iter()
                    .filter(|child| child.tag_name().name() == "numFmt")
                    .count();
                self.push_container_edit(
                    &self.raw,
                    num_fmts_node.range().start,
                    num_fmts_node.range().end,
                    existing + self.added_num_fmts.len(),
                    &self.added_num_fmts,
                    &mut edits,
                )?;
            } else {
                let count = self.base_num_fmt_count + self.added_num_fmts.len();
                let block = format!(
                    "<{} count=\"{count}\">{}</{}>",
                    qn(&self.prefix, "numFmts"),
                    self.added_num_fmts.concat(),
                    qn(&self.prefix, "numFmts")
                );
                let position = fonts_node.range().start;
                edits.push((position, position, block));
            }
        }

        edits.sort_by(|left, right| right.0.cmp(&left.0).then(right.1.cmp(&left.1)));
        let mut output = self.raw.clone();
        for (start, end, replacement) in edits {
            output.replace_range(start..end, &replacement);
        }
        Ok(output)
    }

    fn push_container_edit(
        &self,
        raw: &str,
        start: usize,
        end: usize,
        count: usize,
        additions: &[String],
        edits: &mut Vec<(usize, usize, String)>,
    ) -> Result<()> {
        let start_tag = start_tag_slice(raw, start).ok_or_else(|| {
            Error::Invalid("xl/styles.xml container has an invalid tag".to_owned())
        })?;
        let opening_end = start + start_tag.len();
        let updated_open = set_attr(start_tag, "count", &count.to_string());
        let payload = additions.concat();
        if start_tag.ends_with("/>") {
            let qname: String = start_tag
                .trim_start_matches('<')
                .chars()
                .take_while(|character| {
                    !character.is_whitespace() && *character != '>' && *character != '/'
                })
                .collect();
            let mut open = updated_open;
            if open.ends_with("/>") {
                open.truncate(open.len().saturating_sub(2));
                open.push('>');
            }
            let replacement = format!("{open}{payload}</{qname}>");
            edits.push((start, opening_end, replacement));
            return Ok(());
        }
        edits.push((start, opening_end, updated_open));
        let slice = raw
            .get(start..end)
            .ok_or_else(|| Error::Invalid("xl/styles.xml container range error".to_owned()))?;
        let relative_close = slice.rfind("</").ok_or_else(|| {
            Error::Invalid("xl/styles.xml container has no closing tag".to_owned())
        })?;
        let insert_at = start + relative_close;
        edits.push((insert_at, insert_at, payload));
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn skeleton_registers_date_and_bold_formats_and_renders_valid_xml() {
        let table = StyleTable::parse(None);
        assert!(table.is_ok());
        if let Ok(mut table) = table {
            assert_eq!(table.len(), 1);
            let date_index = table.register_format(&CellFormat::number_format("yyyy-mm-dd"));
            assert!(date_index.is_ok());
            if let Ok(index) = date_index {
                assert_ne!(index, 0);
                assert!(table.is_date_style(Some(index)));
                let resolved = table.format(index);
                assert_eq!(
                    resolved
                        .as_ref()
                        .map(|format| format.number_format.as_str()),
                    Some("yyyy-mm-dd")
                );
            }
            let bold = table.register_format(
                &CellFormat::general()
                    .with_bold()
                    .with_fill_color(Rgb::new(0xEE, 0xEE, 0xEE)),
            );
            assert!(bold.is_ok());
            let again = table.register_format(
                &CellFormat::general()
                    .with_bold()
                    .with_fill_color(Rgb::new(0xEE, 0xEE, 0xEE)),
            );
            assert_eq!(bold, again);
            let rendered = table.render();
            assert!(rendered.is_ok());
            if let Ok(xml) = rendered {
                assert!(xml.contains("numFmts count=\"1\""));
                assert!(xml.contains("yyyy-mm-dd"));
                assert!(xml.contains("cellXfs count=\"3\""));
                assert!(parse_xml(&xml, "rendered styles").is_ok());
            }
        }
    }

    #[test]
    fn derive_keeps_existing_xf_children_and_changes_only_number_format() {
        let source = concat!(
            "<styleSheet xmlns=\"http://schemas.openxmlformats.org/spreadsheetml/2006/main\">",
            "<fonts count=\"1\"><font><sz val=\"11\"/><name val=\"Calibri\"/></font></fonts>",
            "<fills count=\"1\"><fill><patternFill patternType=\"none\"/></fill></fills>",
            "<borders count=\"1\"><border><left/><right/><top/><bottom/><diagonal/></border></borders>",
            "<cellStyleXfs count=\"1\"><xf numFmtId=\"0\" fontId=\"0\" fillId=\"0\" borderId=\"0\"/></cellStyleXfs>",
            "<cellXfs count=\"2\"><xf numFmtId=\"0\" fontId=\"0\" fillId=\"0\" borderId=\"0\" xfId=\"0\"/>",
            "<xf numFmtId=\"0\" fontId=\"0\" fillId=\"0\" borderId=\"0\" xfId=\"0\" applyAlignment=\"1\"><alignment horizontal=\"center\"/></xf></cellXfs>",
            "</styleSheet>"
        );
        let table = StyleTable::parse(Some(source));
        assert!(table.is_ok());
        if let Ok(mut table) = table {
            let index = table.derive_number_format(Some(1), "yyyy-mm-dd");
            assert!(index.is_ok());
            if let Ok(index) = index {
                let resolved = table.format(index);
                assert_eq!(
                    resolved.as_ref().map(|format| format.horizontal),
                    Some(Some(HorizontalAlignment::Center))
                );
                assert!(table.is_date_style(Some(index)));
                assert!(table.render().is_ok());
            }
        }
    }
}
