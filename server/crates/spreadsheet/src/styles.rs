//! `xl/styles.xml` preservation and append-only style registration.
//!
//! Existing style entries are never rewritten: the original part is emitted
//! verbatim when no new style is requested. Requested formats append new
//! `numFmt`, `font`, `fill` and `xf` entries and bump the container counts, so
//! styles outside the settable vocabulary survive by untouched index.

use std::collections::{BTreeMap, HashMap};

use roxmltree::Node;

use crate::conditional_format::CfStyle;
use crate::error::{Error, Result};
use crate::format::{
    builtin_format_code, is_date_format_code, CellFormat, FillDesc, FontDesc, HorizontalAlignment,
    Rgb, VerticalAlignment,
};
use crate::value::is_xml_safe_text;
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

/// Maximum differential formatting (`<dxf>`) entries parsed/stored in `styles.xml`.
const MAX_DXFS: usize = 2_048;
/// Maximum byte length of a `<dxf>` `numFmt/@formatCode`.
pub(crate) const MAX_FORMAT_CODE_BYTES: usize = 1_024;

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
    dxfs: Vec<(CfStyle, bool)>,
    added_num_fmts: Vec<String>,
    added_fonts: Vec<String>,
    added_fills: Vec<String>,
    added_xfs: Vec<String>,
    added_dxfs: Vec<String>,
    base_num_fmt_count: usize,
    base_dxf_count: usize,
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

fn read_rgb(node: Node<'_, '_>, matchable: &mut bool) -> Option<Rgb> {
    let color = attr_value(node, "rgb").and_then(Rgb::from_hex);
    *matchable &= color.is_some() && node.attributes().len() == 1;
    color
}

fn parse_dxf_style(dxf_node: Node<'_, '_>) -> Result<(CfStyle, bool)> {
    let mut style = CfStyle::default();
    let mut matchable = true;
    for child in element_children(dxf_node) {
        match child.tag_name().name() {
            "font" => {
                for fchild in element_children(child) {
                    match fchild.tag_name().name() {
                        "b" => style.bold = Some(bool_attr(fchild, "val").unwrap_or(true)),
                        "i" => style.italic = Some(bool_attr(fchild, "val").unwrap_or(true)),
                        "color" => style.font_color = read_rgb(fchild, &mut matchable),
                        _ => matchable = false,
                    }
                }
            }
            "numFmt" => {
                if let Some(code) = attr_value(child, "formatCode") {
                    if code.len() > MAX_FORMAT_CODE_BYTES {
                        return Err(Error::LimitExceeded(format!(
                            "dxf formatCode exceeds {MAX_FORMAT_CODE_BYTES} bytes"
                        )));
                    }
                    style.number_format = Some(code.to_owned());
                }
            }
            "fill" => {
                if let Some(pattern) = child_named(child, "patternFill") {
                    let color = child_named(pattern, "bgColor")
                        .or_else(|| child_named(pattern, "fgColor"))
                        .and_then(|c| read_rgb(c, &mut matchable));
                    if color.is_none() {
                        matchable = false;
                    }
                    style.fill_color = color;
                } else {
                    matchable = false;
                }
            }
            _ => matchable = false,
        }
    }
    Ok((style, matchable))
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
            dxfs: Vec::new(),
            added_num_fmts: Vec::new(),
            added_fonts: Vec::new(),
            added_fills: Vec::new(),
            added_xfs: Vec::new(),
            added_dxfs: Vec::new(),
            base_num_fmt_count: 0,
            base_dxf_count: 0,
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
                    "color" => desc.color = read_rgb(child, &mut desc.matchable),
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
                        desc.solid_rgb = read_rgb(color_node, &mut desc.matchable);
                    }
                }
            }
            fills.push(desc);
        }

        let border_count = element_children(borders_node)
            .into_iter()
            .filter(|child| child.tag_name().name() == "border")
            .count();
        let xf_number_format = |xf: Node<'_, '_>| -> Result<u32> {
            let id = u32_attr(xf, "numFmtId")?.unwrap_or(0);
            if id >= 164 && !num_fmts.contains_key(&id) {
                return Err(Error::Invalid(format!(
                    "xl/styles.xml xf references missing custom numFmtId {id}"
                )));
            }
            Ok(id)
        };
        let mut style_xfs = style_xfs_node
            .children()
            .filter(|node| node.has_tag_name((MAIN_NS, "xf")))
            .peekable();
        if fonts.is_empty() || fills.is_empty() || border_count == 0 || style_xfs.peek().is_none() {
            return Err(Error::Invalid(
                "xl/styles.xml must define at least one font, fill, border and cellStyleXf"
                    .to_owned(),
            ));
        }
        let mut style_xf_count = 0usize;
        for xf in style_xfs {
            xf_number_format(xf)?;
            if u32_attr(xf, "fontId")?.unwrap_or(0) as usize >= fonts.len()
                || u32_attr(xf, "fillId")?.unwrap_or(0) as usize >= fills.len()
                || u32_attr(xf, "borderId")?.unwrap_or(0) as usize >= border_count
            {
                return Err(Error::Invalid(
                    "xl/styles.xml cellStyleXf references a missing font, fill or border".into(),
                ));
            }
            style_xf_count += 1;
        }

        let mut xfs = Vec::new();
        let mut raw_xfs = Vec::new();
        for xf_node in element_children(xfs_node) {
            if xf_node.tag_name().name() != "xf" {
                continue;
            }
            let num_fmt_id = xf_number_format(xf_node)?;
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

        let mut dxfs = Vec::new();
        let mut base_dxf_count = 0usize;
        if let Some(dxfs_node) = child_named(root, "dxfs") {
            for dxf_node in element_children(dxfs_node) {
                if dxf_node.tag_name().name() != "dxf" {
                    continue;
                }
                if dxfs.len() >= MAX_DXFS {
                    return Err(Error::LimitExceeded(format!(
                        "xl/styles.xml exceeds {MAX_DXFS} <dxf> entries"
                    )));
                }
                base_dxf_count += 1;
                dxfs.push(parse_dxf_style(dxf_node)?);
            }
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
            dxfs,
            added_num_fmts: Vec::new(),
            added_fonts: Vec::new(),
            added_fills: Vec::new(),
            added_xfs: Vec::new(),
            added_dxfs: Vec::new(),
            base_num_fmt_count,
            base_dxf_count,
            modified: false,
            created_formats: HashMap::new(),
        })
    }

    /// Total number of cell formats (original plus appended).
    pub(crate) fn len(&self) -> usize {
        self.xfs.len()
    }

    fn num_format_code(&self, id: u32) -> &str {
        if let Some(code) = self.num_fmts.get(&id) {
            return code;
        }
        builtin_format_code(id).unwrap_or("General")
    }

    /// Borrow just the number format without copying unrelated font and fill metadata.
    pub(crate) fn number_format(&self, index: u32) -> Option<&str> {
        let xf = self.xfs.get(index as usize)?;
        Some(self.num_format_code(xf.num_fmt_id))
    }

    /// True when the style index resolves to a date number format.
    pub(crate) fn is_date_style(&self, style: Option<u32>) -> bool {
        let Some(style) = style else {
            return false;
        };
        let Some(xf) = self.xfs.get(style as usize) else {
            return false;
        };
        is_date_format_code(self.num_format_code(xf.num_fmt_id))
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
            number_format: self.num_format_code(xf.num_fmt_id).to_owned(),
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
        let builtin = Self::builtin_id_for_code(code);
        if let Some(id) = builtin.filter(|id| !self.num_fmts.contains_key(id)) {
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
        let opening_end = start_tag_slice(&base_xml, 0)
            .map(str::len)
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

    /// Look up a parsed or appended differential format (`<dxf>`) by 0-based id.
    pub(crate) fn dxf(&self, id: u32) -> Option<&CfStyle> {
        self.dxfs.get(id as usize).map(|(style, _)| style)
    }

    /// Register (or reuse) a conditional-formatting differential style in `<dxfs>`.
    pub(crate) fn register_dxf(&mut self, style: &CfStyle) -> Result<u32> {
        if let Some(code) = &style.number_format {
            if !is_xml_safe_text(code) {
                return Err(Error::Unsupported(
                    "conditional format number_format contains XML-unsafe text".to_owned(),
                ));
            }
            if code.len() > MAX_FORMAT_CODE_BYTES {
                return Err(Error::LimitExceeded(format!(
                    "conditional format number_format exceeds {MAX_FORMAT_CODE_BYTES} bytes"
                )));
            }
        }
        if let Some(pos) = self
            .dxfs
            .iter()
            .position(|(existing, matchable)| *matchable && existing == style)
        {
            return Ok(pos as u32);
        }
        if self.dxfs.len() >= MAX_DXFS {
            return Err(Error::LimitExceeded(format!(
                "xl/styles.xml exceeds {MAX_DXFS} <dxf> entries"
            )));
        }
        let dxf_tag = qn(&self.prefix, "dxf");
        let mut xml = format!("<{dxf_tag}>");
        if style.bold.is_some() || style.italic.is_some() || style.font_color.is_some() {
            let font_tag = qn(&self.prefix, "font");
            xml.push_str(&format!("<{font_tag}>"));
            if let Some(bold) = style.bold {
                xml.push_str(&format!(
                    "<{} val=\"{}\"/>",
                    qn(&self.prefix, "b"),
                    if bold { "1" } else { "0" }
                ));
            }
            if let Some(italic) = style.italic {
                xml.push_str(&format!(
                    "<{} val=\"{}\"/>",
                    qn(&self.prefix, "i"),
                    if italic { "1" } else { "0" }
                ));
            }
            if let Some(color) = style.font_color {
                xml.push_str(&format!(
                    "<{} rgb=\"{}\"/>",
                    qn(&self.prefix, "color"),
                    color.to_argb_hex()
                ));
            }
            xml.push_str(&format!("</{font_tag}>"));
        }
        if let Some(code) = &style.number_format {
            xml.push_str(&format!(
                "<{} numFmtId=\"0\" formatCode=\"{}\"/>",
                qn(&self.prefix, "numFmt"),
                escape_attr(code)
            ));
        }
        if let Some(fill) = style.fill_color {
            let fill_tag = qn(&self.prefix, "fill");
            let pat_tag = qn(&self.prefix, "patternFill");
            let bg_tag = qn(&self.prefix, "bgColor");
            xml.push_str(&format!(
                "<{fill_tag}><{pat_tag} patternType=\"solid\"><{bg_tag} rgb=\"{}\"/></{pat_tag}></{fill_tag}>",
                fill.to_argb_hex()
            ));
        }
        xml.push_str(&format!("</{dxf_tag}>"));
        let id = self.dxfs.len() as u32;
        self.dxfs.push((style.clone(), true));
        self.added_dxfs.push(xml);
        self.modified = true;
        Ok(id)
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

        if !self.added_dxfs.is_empty() {
            if let Some(dxfs_node) = child_named(root, "dxfs") {
                let existing = element_children(dxfs_node)
                    .into_iter()
                    .filter(|child| child.tag_name().name() == "dxf")
                    .count();
                self.push_container_edit(
                    &self.raw,
                    dxfs_node.range().start,
                    dxfs_node.range().end,
                    existing + self.added_dxfs.len(),
                    &self.added_dxfs,
                    &mut edits,
                )?;
            } else {
                // ECMA-376 CT_Stylesheet order places `<dxfs>` before
                // `<tableStyles>`, `<colors>`, and `<extLst>`.
                let insert_pos = child_named(root, "tableStyles")
                    .or_else(|| child_named(root, "colors"))
                    .or_else(|| child_named(root, "extLst"))
                    .map(|node| node.range().start)
                    .or_else(|| self.raw.rfind("</"));
                if let Some(pos) = insert_pos {
                    let count = self.base_dxf_count + self.added_dxfs.len();
                    let block = format!(
                        "<{} count=\"{count}\">{}</{}>",
                        qn(&self.prefix, "dxfs"),
                        self.added_dxfs.concat(),
                        qn(&self.prefix, "dxfs")
                    );
                    edits.push((pos, pos, block));
                }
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

    const FONTS_ONE: &str =
        "<fonts count=\"1\"><font><sz val=\"11\"/><name val=\"Calibri\"/></font></fonts>";
    const FILLS_TWO: &str = "<fills count=\"2\"><fill><patternFill patternType=\"none\"/></fill><fill><patternFill patternType=\"gray125\"/></fill></fills>";
    const BORDERS_ONE: &str =
        "<borders count=\"1\"><border><left/><right/><top/><bottom/><diagonal/></border></borders>";
    const STYLE_XFS_ONE: &str = "<cellStyleXfs count=\"1\"><xf numFmtId=\"0\" fontId=\"0\" fillId=\"0\" borderId=\"0\"/></cellStyleXfs>";
    const XFS_ONE: &str = "<cellXfs count=\"1\"><xf numFmtId=\"0\" fontId=\"0\" fillId=\"0\" borderId=\"0\" xfId=\"0\"/></cellXfs>";

    fn style_sheet(body: &str) -> String {
        format!("<styleSheet xmlns=\"{MAIN_NS}\">{body}</styleSheet>")
    }

    fn base_style_body() -> String {
        format!("{FONTS_ONE}{FILLS_TWO}{BORDERS_ONE}{STYLE_XFS_ONE}{XFS_ONE}")
    }

    #[test]
    fn parse_rejects_wrong_root_missing_sections_and_empty_containers() {
        for xml in [
            "<notStyles/>".to_owned(),
            "<styleSheet xmlns=\"urn:wrong\"/>".to_owned(),
        ] {
            let error = StyleTable::parse(Some(&xml)).expect_err("wrong root must be rejected");
            assert_eq!(
                error.to_string(),
                "invalid spreadsheet package: xl/styles.xml root must be a SpreadsheetML styleSheet"
            );
        }
        let missing_fonts =
            style_sheet(&format!("{FILLS_TWO}{BORDERS_ONE}{STYLE_XFS_ONE}{XFS_ONE}"));
        let missing_fills =
            style_sheet(&format!("{FONTS_ONE}{BORDERS_ONE}{STYLE_XFS_ONE}{XFS_ONE}"));
        let missing_borders =
            style_sheet(&format!("{FONTS_ONE}{FILLS_TWO}{STYLE_XFS_ONE}{XFS_ONE}"));
        let missing_style_xfs =
            style_sheet(&format!("{FONTS_ONE}{FILLS_TWO}{BORDERS_ONE}{XFS_ONE}"));
        let missing_xfs = style_sheet(&format!(
            "{FONTS_ONE}{FILLS_TWO}{BORDERS_ONE}{STYLE_XFS_ONE}"
        ));
        for (xml, expected) in [
            (missing_fonts, "xl/styles.xml is missing <fonts>"),
            (missing_fills, "xl/styles.xml is missing <fills>"),
            (missing_borders, "xl/styles.xml is missing <borders>"),
            (missing_style_xfs, "xl/styles.xml is missing <cellStyleXfs>"),
            (missing_xfs, "xl/styles.xml is missing <cellXfs>"),
        ] {
            let error = StyleTable::parse(Some(&xml)).expect_err(expected);
            assert!(error.is_invalid());
            assert_eq!(
                error.to_string(),
                format!("invalid spreadsheet package: {expected}")
            );
        }

        let empty_containers = [
            format!("<fonts count=\"0\"/>{FILLS_TWO}{BORDERS_ONE}{STYLE_XFS_ONE}{XFS_ONE}"),
            format!("{FONTS_ONE}<fills count=\"0\"/>{BORDERS_ONE}{STYLE_XFS_ONE}{XFS_ONE}"),
            format!("{FONTS_ONE}{FILLS_TWO}<borders count=\"0\"/>{STYLE_XFS_ONE}{XFS_ONE}"),
            format!("{FONTS_ONE}{FILLS_TWO}{BORDERS_ONE}<cellStyleXfs count=\"0\"/>{XFS_ONE}"),
        ];
        for body in empty_containers {
            let error = StyleTable::parse(Some(&style_sheet(&body))).expect_err("empty container");
            assert_eq!(
                error.to_string(),
                "invalid spreadsheet package: xl/styles.xml must define at least one font, fill, border and cellStyleXf"
            );
        }
        let no_xf = style_sheet(&format!(
            "{FONTS_ONE}{FILLS_TWO}{BORDERS_ONE}{STYLE_XFS_ONE}<cellXfs count=\"0\"></cellXfs>"
        ));
        let error = StyleTable::parse(Some(&no_xf)).expect_err("empty cellXfs");
        assert_eq!(
            error.to_string(),
            "invalid spreadsheet package: xl/styles.xml must define at least one cellXf"
        );
    }

    #[test]
    fn parse_handles_num_format_font_fill_and_alignment_variants() {
        let num_fmts = concat!(
            "<numFmts count=\"4\">",
            "<numFmt numFmtId=\"164\" formatCode=\"0.0\"/>",
            "<foo/>",
            "<numFmt numFmtId=\"164\" formatCode=\"0.0\"/>",
            "<numFmt numFmtId=\"165\" formatCode=\"0.00\"/>",
            "</numFmts>"
        );
        let fonts = concat!(
            "<fonts count=\"5\">",
            "<font><b val=\"0\"/><i val=\"true\"/><u val=\"none\"/><sz val=\"12.5\"/>",
            "<name val=\"Arial\"/><color rgb=\"FF00FF00\"/></font>",
            "<font><b/><i/><u val=\"double\"/><sz val=\"0\"/><color rgb=\"nothex\"/></font>",
            "<font><u/><sz val=\"bogus\"/><color indexed=\"1\"/></font>",
            "<font><strike/><scheme val=\"minor\"/><foo/></font>",
            "<font><sz val=\"11\"/><name val=\"Calibri\"/></font>",
            "<foo/>",
            "</fonts>"
        );
        let fills = concat!(
            "<fills count=\"7\">",
            "<fill><patternFill patternType=\"none\"/></fill>",
            "<fill><foo/></fill>",
            "<fill><patternFill patternType=\"solid\"><fgColor rgb=\"FFFF0000\"/></patternFill></fill>",
            "<fill><patternFill patternType=\"solid\"><fgColor rgb=\"bad\"/></patternFill></fill>",
            "<fill><patternFill patternType=\"solid\"/></fill>",
            "<fill><patternFill patternType=\"none\"><fgColor rgb=\"FF00FF00\"/></patternFill></fill>",
            "<fill><gradientFill/></fill>",
            "<foo/>",
            "</fills>"
        );
        let xfs = concat!(
            "<cellXfs count=\"4\">",
            "<xf numFmtId=\"0\" fontId=\"0\" fillId=\"0\" borderId=\"0\" xfId=\"0\">",
            "<protection locked=\"1\"/>",
            "<alignment horizontal=\"center\" vertical=\"top\" wrapText=\"true\"/>",
            "</xf>",
            "<xf numFmtId=\"164\" fontId=\"0\" fillId=\"2\" borderId=\"0\" xfId=\"0\">",
            "<alignment horizontal=\"bogus\" vertical=\"bogus\" wrapText=\"maybe\"/>",
            "</xf>",
            "<foo/>",
            "<xf numFmtId=\"165\" fontId=\"1\" fillId=\"3\" borderId=\"0\" xfId=\"0\"/>",
            "</cellXfs>"
        );
        let xml = style_sheet(&format!(
            "{num_fmts}{fonts}{fills}{BORDERS_ONE}{STYLE_XFS_ONE}{xfs}"
        ));
        let table = StyleTable::parse(Some(&xml)).expect("styles should parse");
        assert_eq!(table.len(), 3);
        let first = table.format(0).expect("first format");
        assert!(!first.bold);
        assert!(first.italic);
        assert!(!first.underline);
        assert_eq!(first.horizontal, Some(HorizontalAlignment::Center));
        assert_eq!(first.vertical, Some(VerticalAlignment::Top));
        assert!(first.wrap_text);
        let second = table.format(1).expect("second format");
        assert_eq!(second.number_format, "0.0");
        assert_eq!(second.fill_color, Some(Rgb::new(255, 0, 0)));
        assert_eq!(second.horizontal, None);
        assert_eq!(second.vertical, None);
        assert!(!second.wrap_text);
        let third = table.format(2).expect("third format");
        assert_eq!(third.number_format, "0.00");
        assert_eq!(third.font_name, None);
        assert_eq!(third.font_color, None);
        // Direct helper checks for false/unknown booleans.
        assert_eq!(parse_bool("0"), Some(false));
        assert_eq!(parse_bool(" off "), Some(false));
        assert_eq!(parse_bool("maybe"), None);
        assert_eq!(parse_bool(" TRUE "), Some(true));
        // Out-of-range style indices resolve as non-date and no format.
        assert!(!table.is_date_style(Some(99)));
        assert!(!table.is_date_style(None));
        assert_eq!(table.format(99), None);
    }

    #[test]
    fn parse_rejects_invalid_num_formats_and_xf_references() {
        let cases = [
            (
                "<numFmts count=\"1\"><numFmt formatCode=\"0\"/></numFmts>",
                "invalid spreadsheet package: numFmt without numFmtId",
            ),
            (
                "<numFmts count=\"1\"><numFmt numFmtId=\"164\"/></numFmts>",
                "invalid spreadsheet package: numFmt without formatCode",
            ),
            (
                "<numFmts count=\"1\"><numFmt numFmtId=\"abc\" formatCode=\"0\"/></numFmts>",
                "invalid spreadsheet package: invalid numFmtId value \"abc\" in styles.xml",
            ),
            (
                "<numFmts count=\"2\"><numFmt numFmtId=\"164\" formatCode=\"0\"/><numFmt numFmtId=\"164\" formatCode=\"0.0\"/></numFmts>",
                "invalid spreadsheet package: numFmtId 164 is defined twice with different format codes",
            ),
        ];
        for (extra, expected) in cases {
            let xml = style_sheet(&format!("{extra}{}", base_style_body()));
            let error = StyleTable::parse(Some(&xml)).expect_err(expected);
            assert_eq!(error.to_string(), expected);
        }

        let bad_font_ref = style_sheet(&format!(
            "{FONTS_ONE}{FILLS_TWO}{BORDERS_ONE}{STYLE_XFS_ONE}<cellXfs count=\"1\"><xf numFmtId=\"0\" fontId=\"9\" fillId=\"0\" borderId=\"0\" xfId=\"0\"/></cellXfs>"
        ));
        let error = StyleTable::parse(Some(&bad_font_ref)).expect_err("missing font reference");
        assert_eq!(
            error.to_string(),
            "invalid spreadsheet package: xl/styles.xml cellXf references a missing font, fill, border or style xf"
        );
        let bad_xf_id = style_sheet(&format!(
            "{FONTS_ONE}{FILLS_TWO}{BORDERS_ONE}{STYLE_XFS_ONE}<cellXfs count=\"1\"><xf numFmtId=\"0\" fontId=\"0\" fillId=\"0\" borderId=\"0\" xfId=\"9\"/></cellXfs>"
        ));
        let error = StyleTable::parse(Some(&bad_xf_id)).expect_err("missing style xf reference");
        assert_eq!(
            error.to_string(),
            "invalid spreadsheet package: xl/styles.xml cellXf references a missing font, fill, border or style xf"
        );
    }

    #[test]
    fn cell_style_xfs_reject_missing_style_components() {
        for (attribute, index) in [("fontId", 1), ("fillId", 2), ("borderId", 1)] {
            let dangling = STYLE_XFS_ONE.replace(
                &format!(r#"{attribute}="0""#),
                &format!(r#"{attribute}="{index}""#),
            );
            let body = base_style_body().replace(STYLE_XFS_ONE, &dangling);
            assert!(matches!(
                StyleTable::parse(Some(&style_sheet(&body))),
                Err(Error::Invalid(message)) if message.contains("cellStyleXf references a missing")
            ));
        }
    }

    #[test]
    fn missing_custom_format_cannot_be_rebound_by_a_later_edit() {
        for section in [STYLE_XFS_ONE, XFS_ONE] {
            let dangling = section.replace(r#"numFmtId="0""#, r#"numFmtId="164""#);
            let body = base_style_body().replace(section, &dangling);
            assert!(matches!(
                StyleTable::parse(Some(&style_sheet(&body))),
                Err(Error::Invalid(message)) if message.contains("missing custom numFmtId 164")
            ));
        }
    }

    #[test]
    fn register_format_does_not_inherit_theme_or_tint() -> Result<()> {
        let fonts = concat!(
            r#"<fonts count="3"><font/><font><b/><color theme="4"/></font>"#,
            r#"<font><color rgb="FFFF0000" tint="0.5"/></font></fonts>"#
        );
        let fills = concat!(
            r#"<fills count="2"><fill><patternFill patternType="none"/></fill>"#,
            r#"<fill><patternFill patternType="solid"><fgColor rgb="FFFF0000" tint="0.5"/>"#,
            "</patternFill></fill></fills>"
        );
        let dxfs = concat!(
            r#"<dxfs count="2"><dxf><font><color rgb="FFFF0000" tint="0.5"/></font></dxf>"#,
            r#"<dxf><fill><patternFill patternType="solid"><bgColor rgb="FFFF0000" tint="0.5"/>"#,
            "</patternFill></fill></dxf></dxfs>"
        );
        let xml = style_sheet(&format!(
            "{fonts}{fills}{BORDERS_ONE}{STYLE_XFS_ONE}{XFS_ONE}{dxfs}"
        ));
        let mut table = StyleTable::parse(Some(&xml))?;
        let bold = table.register_format(&CellFormat::general().with_bold())?;
        assert_eq!(table.xfs[bold as usize].font_id, 3);
        let red = Rgb::new(255, 0, 0);
        let plain = table.register_format(
            &CellFormat::general()
                .with_font_color(red)
                .with_fill_color(red),
        )?;
        let xf = &table.xfs[plain as usize];
        assert_eq!((xf.font_id, xf.fill_id), (4, 2));
        let font = CfStyle {
            font_color: Some(red),
            ..CfStyle::default()
        };
        let fill = CfStyle {
            fill_color: Some(red),
            ..CfStyle::default()
        };
        assert_eq!(table.register_dxf(&font)?, 2);
        assert_eq!(table.register_dxf(&fill)?, 3);
        let rendered = table.render()?;
        assert!(rendered.contains(r#"<color theme="4"/>"#));
        assert_eq!(rendered.matches(r#"tint="0.5""#).count(), 4);
        Ok(())
    }

    #[test]
    fn register_format_reuses_fonts_fills_and_supports_prefixed_roots() {
        let source = style_sheet(&format!(
            "{FONTS_ONE}<fills count=\"2\"><fill><patternFill patternType=\"none\"/></fill><fill><patternFill patternType=\"solid\"><fgColor rgb=\"FFFF0000\"/></patternFill></fill></fills>{BORDERS_ONE}{STYLE_XFS_ONE}{XFS_ONE}"
        ));
        let mut table = StyleTable::parse(Some(&source)).expect("styles");
        let reused_font = table
            .register_format(
                &CellFormat::general()
                    .with_font_name("Calibri")
                    .with_font_size(11.0),
            )
            .expect("reuse font");
        assert!(
            table.added_fonts.is_empty(),
            "matching existing font must be reused"
        );
        assert_eq!(
            table
                .format(reused_font)
                .and_then(|format| format.font_name),
            Some("Calibri".to_owned())
        );
        let reused_fill = table
            .register_format(&CellFormat::general().with_fill_color(Rgb::new(255, 0, 0)))
            .expect("reuse fill");
        assert!(
            table.added_fills.is_empty(),
            "matching existing fill must be reused"
        );
        assert_eq!(
            table
                .format(reused_fill)
                .and_then(|format| format.fill_color),
            Some(Rgb::new(255, 0, 0))
        );
        let again = table
            .register_format(
                &CellFormat::general()
                    .with_font_name("Calibri")
                    .with_font_size(11.0),
            )
            .expect("cached format");
        assert_eq!(again, reused_font);

        let prefixed = concat!(
            "<ns:styleSheet xmlns:ns=\"http://schemas.openxmlformats.org/spreadsheetml/2006/main\">",
            "<ns:fonts count=\"1\"><ns:font><ns:sz val=\"11\"/><ns:name val=\"Calibri\"/></ns:font></ns:fonts>",
            "<ns:fills count=\"1\"><ns:fill><ns:patternFill patternType=\"none\"/></ns:fill></ns:fills>",
            "<ns:borders count=\"1\"><ns:border><ns:left/><ns:right/><ns:top/><ns:bottom/><ns:diagonal/></ns:border></ns:borders>",
            "<ns:cellStyleXfs count=\"1\"><ns:xf numFmtId=\"0\" fontId=\"0\" fillId=\"0\" borderId=\"0\"/></ns:cellStyleXfs>",
            "<ns:cellXfs count=\"1\"><ns:xf numFmtId=\"0\" fontId=\"0\" fillId=\"0\" borderId=\"0\" xfId=\"0\"/></ns:cellXfs>",
            "</ns:styleSheet>"
        );
        let mut table = StyleTable::parse(Some(prefixed)).expect("prefixed styles parse");
        assert_eq!(table.prefix, "ns");
        let format = CellFormat::general()
            .with_number_format("0.000")
            .with_bold()
            .with_italic()
            .with_underline()
            .with_font_size(12.5)
            .with_font_name("Arial")
            .with_font_color(Rgb::new(1, 2, 3))
            .with_fill_color(Rgb::new(4, 5, 6))
            .with_horizontal(HorizontalAlignment::Right)
            .with_vertical(VerticalAlignment::Bottom)
            .with_wrap_text();
        let index = table.register_format(&format).expect("register format");
        assert_eq!(table.format(index), Some(format));
        let rendered = table.render().expect("render");
        assert!(rendered.contains("<ns:numFmts count=\"1\">"));
        assert!(rendered.contains("<ns:font><ns:b val=\"1\"/><ns:i val=\"1\"/>"));
        assert!(rendered.contains("<ns:sz val=\"12.5\"/>"));
        assert!(rendered.contains("<ns:fill><ns:patternFill patternType=\"solid\">"));
        assert!(rendered
            .contains("<ns:alignment horizontal=\"right\" vertical=\"bottom\" wrapText=\"1\"/>"));
        assert!(parse_xml(&rendered, "rendered styles").is_ok());
    }

    #[test]
    fn derived_xf_preserves_quoted_greater_than_before_number_format() -> Result<()> {
        let body = base_style_body().replace(
            "<cellXfs count=\"1\"><xf ",
            r#"<cellXfs count="1"><xf xmlns:ext="urn:example" ext:label="a>b" "#,
        );
        let mut table = StyleTable::parse(Some(&style_sheet(&body)))?;
        let derived = table.derive_number_format(Some(0), "0.00")?;
        let rendered = table.render()?;
        let reopened = StyleTable::parse(Some(&rendered))?;
        assert_eq!(reopened.number_format(0), Some("General"));
        assert_eq!(reopened.number_format(derived), Some("0.00"));
        assert!(reopened.xf_xml(derived)?.contains(r#"ext:label="a>b""#));
        Ok(())
    }

    #[test]
    fn requested_date_format_preserves_an_overridden_builtin() -> Result<()> {
        let xml = style_sheet(&format!(
            "<numFmts count=\"1\"><numFmt numFmtId=\"14\" formatCode=\"0.000\"/></numFmts>{}",
            base_style_body()
        ));
        let mut table = StyleTable::parse(Some(&xml))?;
        let number = table.derive_number_format(None, "0.000")?;
        let date = table.derive_number_format(Some(number), "mm-dd-yy")?;
        let rendered = table.render()?;
        let reopened = StyleTable::parse(Some(&rendered))?;
        assert_eq!(reopened.number_format(number), Some("0.000"));
        assert_eq!(reopened.number_format(date), Some("mm-dd-yy"));
        assert!(reopened.is_date_style(Some(date)));
        Ok(())
    }

    #[test]
    fn derive_number_format_covers_reuse_defaults_and_invalid_fragments() {
        let mut table = StyleTable::parse(None).expect("skeleton");
        let date = table
            .register_format(&CellFormat::number_format("yyyy-mm-dd"))
            .expect("date format");
        assert_eq!(
            table.derive_number_format(Some(date), "yyyy-mm-dd"),
            Ok(date)
        );
        let error = table
            .derive_number_format(Some(99), "0.00")
            .expect_err("missing base style");
        assert_eq!(
            error.to_string(),
            "spreadsheet edit conflict: style index 99 does not exist"
        );
        table.raw_xfs[0] = "xf".to_owned();
        let error = table
            .derive_number_format(Some(0), "0.00")
            .expect_err("invalid xf fragment");
        assert_eq!(
            error.to_string(),
            "invalid spreadsheet package: invalid xf fragment in style table"
        );
        let error = table.xf_xml(99).expect_err("missing added xf must fail");
        assert_eq!(
            error.to_string(),
            "spreadsheet edit conflict: style index 99 does not exist"
        );

        let mut table = StyleTable::parse(None).expect("skeleton");
        table.num_fmts.insert(u32::MAX, "exhausted".to_owned());
        let error = table
            .derive_number_format(None, "0.000")
            .expect_err("id space exhausted");
        assert_eq!(
            error.to_string(),
            "spreadsheet edit conflict: number format id space is exhausted"
        );

        let custom = style_sheet(&format!(
            "<numFmts count=\"1\"><numFmt numFmtId=\"164\" formatCode=\"0.0\"/></numFmts><fonts count=\"1\"><font><sz val=\"11\"/><name val=\"Calibri\"/></font></fonts>{FILLS_TWO}{BORDERS_ONE}{STYLE_XFS_ONE}<cellXfs count=\"1\"><xf numFmtId=\"164\" fontId=\"0\" fillId=\"0\" borderId=\"0\" xfId=\"0\" applyNumberFormat=\"1\"/></cellXfs>"
        ));
        let mut table = StyleTable::parse(Some(&custom)).expect("custom styles");
        let index = table
            .derive_number_format(None, "0.0")
            .expect("reuse existing custom format");
        assert_eq!(
            table.format(index).map(|format| format.number_format),
            Some("0.0".to_owned())
        );
        let general = table
            .derive_number_format(Some(0), "General")
            .expect("derive General");
        assert_eq!(
            table.format(general).map(|format| format.number_format),
            Some("General".to_owned())
        );
        let rendered = table.render().expect("render derived style");
        assert!(parse_xml(&rendered, "rendered").is_ok());
    }

    #[test]
    fn render_reports_missing_containers_and_edits_existing_num_formats() {
        let skeleton = StyleTable::parse(None).expect("skeleton");
        let without_fonts = skeleton.raw.replace(FONTS_ONE, "");
        let without_fills = skeleton.raw.replace(FILLS_TWO, "");
        let without_xfs = skeleton.raw.replace(XFS_ONE, "");
        for (raw, expected) in [
            (without_fonts, "xl/styles.xml is missing <fonts>"),
            (without_fills, "xl/styles.xml is missing <fills>"),
            (without_xfs, "xl/styles.xml is missing <cellXfs>"),
        ] {
            let mut table = skeleton.clone();
            table.raw = raw;
            table.modified = true;
            let error = table.render().expect_err(expected);
            assert_eq!(
                error.to_string(),
                format!("invalid spreadsheet package: {expected}")
            );
        }

        let source = style_sheet(&format!(
            "<numFmts count=\"1\"><numFmt numFmtId=\"164\" formatCode=\"0.0\"/></numFmts>{FONTS_ONE}{FILLS_TWO}{BORDERS_ONE}{STYLE_XFS_ONE}{XFS_ONE}"
        ));
        let mut table = StyleTable::parse(Some(&source)).expect("styles");
        table
            .register_format(&CellFormat::number_format("0.000"))
            .expect("custom num fmt");
        let rendered = table.render().expect("render update");
        assert!(rendered.contains("<numFmts count=\"2\">"));
        assert!(rendered.contains("formatCode=\"0.0\""));
        assert!(rendered.contains("formatCode=\"0.000\""));

        let mut table = StyleTable::parse(None).expect("skeleton");
        table
            .register_format(
                &CellFormat::general()
                    .with_number_format("0.000")
                    .with_bold()
                    .with_fill_color(Rgb::new(0x10, 0x20, 0x30)),
            )
            .expect("bold fill");
        let rendered = table.render().expect("render additions");
        let num_fmts = rendered.find("<numFmts").expect("numFmts inserted");
        let fonts = rendered.find("<fonts").expect("fonts present");
        assert!(num_fmts < fonts);
        assert!(rendered.contains("formatCode=\"0.000\""));
        assert!(rendered.contains("<fonts count=\"2\">"));
        assert!(rendered.contains("<fills count=\"3\">"));
        assert!(rendered.contains("patternType=\"solid\""));
    }

    #[test]
    fn push_container_edit_covers_self_closing_closed_and_error_shapes() {
        let table = StyleTable::parse(None).expect("skeleton");

        let mut edits = Vec::new();
        let error = table
            .push_container_edit("not-a-tag", 0, 3, 1, &["<font/>".to_owned()], &mut edits)
            .expect_err("invalid tag");
        assert_eq!(
            error.to_string(),
            "invalid spreadsheet package: xl/styles.xml container has an invalid tag"
        );

        let raw = "<fonts count=\"1\"></fonts>";
        edits.clear();
        let error = table
            .push_container_edit(
                raw,
                0,
                raw.len() + 10,
                2,
                &["<font/>".to_owned()],
                &mut edits,
            )
            .expect_err("range error");
        assert_eq!(
            error.to_string(),
            "invalid spreadsheet package: xl/styles.xml container range error"
        );

        let raw = "<fonts count=\"1\">";
        edits.clear();
        let error = table
            .push_container_edit(raw, 0, raw.len(), 2, &["<font/>".to_owned()], &mut edits)
            .expect_err("missing closing tag");
        assert_eq!(
            error.to_string(),
            "invalid spreadsheet package: xl/styles.xml container has no closing tag"
        );

        let raw = "<fonts count=\"1\"/>";
        edits.clear();
        table
            .push_container_edit(raw, 0, raw.len(), 2, &["<font/>".to_owned()], &mut edits)
            .expect("self-closing container");
        assert_eq!(
            edits,
            vec![(
                0,
                raw.len(),
                "<fonts count=\"2\"><font/></fonts>".to_owned()
            )]
        );

        let raw = "<fonts count=\"1\"><font/></fonts>";
        edits.clear();
        table
            .push_container_edit(raw, 0, raw.len(), 2, &["<font/>".to_owned()], &mut edits)
            .expect("closed container");
        assert_eq!(edits.len(), 2);
        let open_len = "<fonts count=\"1\">".len();
        assert_eq!(edits[0], (0, open_len, "<fonts count=\"2\">".to_owned()));
        let insert_at = raw.rfind("</").expect("closing tag");
        assert_eq!(edits[1], (insert_at, insert_at, "<font/>".to_owned()));
    }
}
