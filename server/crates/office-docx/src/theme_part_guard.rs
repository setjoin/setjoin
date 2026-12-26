//! Read-only admission of one unpacked UTF-8 `word/theme/theme1.xml`.
//!
//! The supported DrawingML profile has one twelve-slot palette, one major/minor
//! font scheme and one format scheme. Formatting is limited to local colors,
//! linear gradients, lines and simple effects. No extension payloads, relationships,
//! font data or external resources are resolved or preserved by this guard.

#![forbid(unsafe_code)]

use roxmltree::{Document, Node, ParsingOptions};

pub use crate::styles_part_guard::{
    MAX_ATTRIBUTES, MAX_ATTRIBUTE_BYTES, MAX_XML_BYTES, MAX_XML_DEPTH,
};

const A: &str = "http://schemas.openxmlformats.org/drawingml/2006/main";
const XML_S: [char; 4] = [' ', '\t', '\r', '\n'];
const MAX_NODES: u32 = 262_144;
const SLOTS: [&str; 12] = [
    "dk1", "lt1", "dk2", "lt2", "accent1", "accent2", "accent3", "accent4", "accent5", "accent6",
    "hlink", "folHlink",
];

pub const MAX_NAME_BYTES: usize = 256;
/// Includes both collections' Latin, East Asian, complex script and supplemental fonts.
pub const MAX_FONTS: usize = 256;
pub const MAX_GRADIENTS: usize = 64;
pub const MAX_GRADIENT_STOPS: usize = 1024;
pub const MAX_EFFECT_STYLES: usize = 64;
pub const MAX_EFFECTS: usize = 256;
const MAX_STYLES_PER_LIST: usize = 64;

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct Report {
    pub color_schemes: usize,
    pub font_schemes: usize,
    pub fonts: usize,
    pub gradients: usize,
    pub gradient_stops: usize,
    pub effect_styles: usize,
    /// Individual effects, excluding their style and list wrappers.
    pub effects: usize,
}

/// Neither the report nor any diagnostic carries XML, names or parser errors.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    InvalidXml,
    XmlLimit,
    InvalidMarkup,
    InvalidColor,
    InvalidFont,
    InvalidName,
    FontLimit,
    GradientLimit,
    EffectLimit,
    StyleLimit,
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "DOCX theme part refused ({self:?})")
    }
}

impl std::error::Error for Error {}

type Result<T> = std::result::Result<T, Error>;

/// Validate the whole part before returning any counts.
pub fn validate(xml: &str) -> Result<Report> {
    let doc = Document::parse_with_options(
        preflight(xml)?,
        ParsingOptions {
            allow_dtd: false,
            nodes_limit: MAX_NODES,
            ..Default::default()
        },
    )
    .map_err(|e| match e {
        roxmltree::Error::NodesLimitReached => Error::XmlLimit,
        _ => Error::InvalidXml,
    })?;
    check_nodes(&doc)?;
    theme(doc.root_element())
}

fn forbidden(c: char) -> bool {
    c.is_control()
        || matches!(c, '\u{ad}' | '\u{34f}' | '\u{61c}' | '\u{180e}'
            | '\u{200b}'..='\u{200f}' | '\u{2028}'..='\u{202e}' | '\u{2060}'..='\u{206f}'
            | '\u{feff}' | '\u{fffd}'..='\u{ffff}' | '\u{e0000}'..='\u{e007f}')
}

fn quoted(input: &str) -> Result<(&str, &str)> {
    let mut chars = input.trim_start_matches(XML_S).chars();
    let quote = chars
        .next()
        .filter(|c| matches!(c, '\'' | '"'))
        .ok_or(Error::InvalidXml)?;
    chars.as_str().split_once(quote).ok_or(Error::InvalidXml)
}

// roxmltree 0.21 only recognizes "<?xml " with a literal space. Consume
// the declaration separately so every XML 1.0 S separator works.
fn declaration(pi: &str) -> Result<()> {
    let mut rest = pi.strip_prefix("xml").ok_or(Error::InvalidXml)?;
    for key in ["version", "encoding", "standalone"] {
        let field = rest.trim_start_matches(XML_S);
        if key != "version" && !field.starts_with(key) {
            continue;
        }
        if field.len() == rest.len() {
            return Err(Error::InvalidXml);
        }
        let raw = field
            .strip_prefix(key)
            .and_then(|s| s.trim_start_matches(XML_S).strip_prefix('='))
            .ok_or(Error::InvalidXml)?;
        let (value, tail) = quoted(raw)?;
        match key {
            "version" if value == "1.0" => {}
            "encoding" if value.eq_ignore_ascii_case("UTF-8") => {}
            "standalone" if matches!(value, "yes" | "no") => {}
            _ => return Err(Error::InvalidXml),
        }
        rest = tail;
    }
    if !rest.trim_matches(XML_S).is_empty() {
        return Err(Error::InvalidXml);
    }
    Ok(())
}

// Literal tabs and line breaks would be normalized to spaces before the
// decoded attribute checks. Include namespace declarations in these limits.
fn check_header(mut header: &str) -> Result<()> {
    if header.len() > 16_384 {
        return Err(Error::XmlLimit);
    }
    let mut remaining = 128usize;
    while let Some((_, raw)) = header.split_once('=') {
        remaining = remaining.checked_sub(1).ok_or(Error::XmlLimit)?;
        let (value, tail) = quoted(raw)?;
        if value.len() > MAX_ATTRIBUTE_BYTES {
            return Err(Error::XmlLimit);
        }
        if value.contains(['\t', '\r', '\n']) {
            return Err(Error::InvalidXml);
        }
        header = tail;
    }
    Ok(())
}

// Bound delimiter-based reservations and recursive descent before parsing.
// An opener must never contribute bytes to its own closing delimiter.
fn preflight(xml: &str) -> Result<&str> {
    if xml.len() > MAX_XML_BYTES
        || xml.matches('<').count() > MAX_NODES as usize
        || xml.matches('=').count() > MAX_ATTRIBUTES
        || xml.matches("xmlns").count() > 256
    {
        return Err(Error::XmlLimit);
    }
    let xml = xml.strip_prefix('\u{feff}').unwrap_or(xml);
    if xml.chars().any(|c| !XML_S.contains(&c) && forbidden(c)) {
        return Err(Error::InvalidXml);
    }
    let mut content = xml;
    let mut rest = xml;
    let mut depth = 0usize;
    while let Some((before, tag)) = rest.split_once('<') {
        if let Some(comment) = tag.strip_prefix("!--") {
            rest = comment.split_once("-->").ok_or(Error::InvalidXml)?.1;
            continue;
        }
        if let Some(cdata) = tag.strip_prefix("![CDATA[") {
            rest = cdata.split_once("]]>").ok_or(Error::InvalidXml)?.1;
            continue;
        }
        if let Some(instruction) = tag.strip_prefix('?') {
            let (pi, tail) = instruction.split_once("?>").ok_or(Error::InvalidXml)?;
            if !before.is_empty() || rest.len() != xml.len() {
                return Err(Error::InvalidXml);
            }
            declaration(pi)?;
            content = tail;
            rest = tail;
            continue;
        }
        if tag.starts_with('!') {
            return Err(Error::InvalidXml);
        }
        let header = crate::model::tag_header(tag).ok_or(Error::InvalidXml)?;
        rest = tag
            .strip_prefix(header)
            .and_then(|s| s.strip_prefix('>'))
            .ok_or(Error::InvalidXml)?;
        check_header(header)?;
        if header.starts_with('/') {
            depth = depth.checked_sub(1).ok_or(Error::InvalidXml)?;
        } else if depth >= MAX_XML_DEPTH {
            return Err(Error::XmlLimit);
        } else if !header.ends_with('/') {
            depth = depth.checked_add(1).ok_or(Error::XmlLimit)?;
        }
    }
    if depth != 0 {
        return Err(Error::InvalidXml);
    }
    Ok(content)
}

fn check_nodes(doc: &Document<'_>) -> Result<()> {
    for node in doc.descendants() {
        if node.is_pi()
            || (node.is_text()
                && node
                    .text()
                    .is_some_and(|s| !s.trim_matches(XML_S).is_empty()))
        {
            return Err(Error::InvalidMarkup);
        }
        if !node.is_element() {
            continue;
        }
        // ancestors includes the current element and the synthetic document root.
        if node.ancestors().filter(Node::is_element).count() > MAX_XML_DEPTH {
            return Err(Error::XmlLimit);
        }
        if node.tag_name().namespace() != Some(A) {
            return Err(Error::InvalidMarkup);
        }
        // Namespace declarations are absent from attributes(). Inspect inherited
        // bindings only where they may change, including duplicate defaults.
        let source = doc
            .input_text()
            .get(node.range())
            .ok_or(Error::InvalidXml)?;
        if crate::model::tag_header(source)
            .ok_or(Error::InvalidXml)?
            .contains("xmlns")
        {
            let mut default_seen = false;
            for ns in node.namespaces() {
                if ns.name().is_some_and(|p| p.len() > 128 || p == "xmlns")
                    || ns.uri().is_empty()
                    || ns.uri().chars().any(forbidden)
                    || (ns.name().is_none() && default_seen)
                {
                    return Err(Error::InvalidMarkup);
                }
                default_seen |= ns.name().is_none();
            }
        }
        for attr in node.attributes() {
            if attr.namespace().is_some() || attr.value().chars().any(forbidden) {
                return Err(Error::InvalidMarkup);
            }
        }
    }
    Ok(())
}

fn charge(count: &mut usize, limit: usize, error: Error) -> Result<()> {
    *count = count.checked_add(1).filter(|&n| n <= limit).ok_or(error)?;
    Ok(())
}

fn attributes(node: Node<'_, '_>, allowed: &[&str]) -> Result<()> {
    if node.attributes().any(|a| !allowed.contains(&a.name())) {
        return Err(Error::InvalidMarkup);
    }
    Ok(())
}

fn children<'a, 'input>(node: Node<'a, 'input>) -> impl Iterator<Item = Node<'a, 'input>> {
    node.children().filter(Node::is_element)
}

fn leaf(node: Node<'_, '_>) -> Result<()> {
    if children(node).next().is_some() {
        return Err(Error::InvalidMarkup);
    }
    Ok(())
}

fn single<'a, 'input>(node: Node<'a, 'input>) -> Result<Node<'a, 'input>> {
    let mut iter = children(node);
    let child = iter.next().ok_or(Error::InvalidMarkup)?;
    if iter.next().is_some() {
        return Err(Error::InvalidMarkup);
    }
    Ok(child)
}

// No URI schemes, network paths, percent escapes or CSS resource expressions.
// Validate decoded values so character references cannot smuggle delimiters.
fn name(value: &str) -> Result<()> {
    if value.len() > MAX_NAME_BYTES
        || !crate::model::is_attr_safe(value)
        || !value
            .chars()
            .all(|c| c.is_alphanumeric() || " .,'-+_&()".contains(c))
        || value
            .as_bytes()
            .windows(4)
            .any(|w| w.eq_ignore_ascii_case(b"url("))
    {
        return Err(Error::InvalidName);
    }
    Ok(())
}

fn named(node: Node<'_, '_>, required: bool) -> Result<()> {
    attributes(node, &["name"])?;
    match node.attribute("name") {
        Some(value) => name(value),
        None if required => Err(Error::InvalidName),
        None => Ok(()),
    }
}

fn theme(root: Node<'_, '_>) -> Result<Report> {
    if !root.has_tag_name((A, "theme")) {
        return Err(Error::InvalidMarkup);
    }
    named(root, false)?;
    let mut parts = children(root).peekable();
    let elements = parts
        .next()
        .filter(|n| n.has_tag_name("themeElements"))
        .ok_or(Error::InvalidMarkup)?;
    attributes(elements, &[])?;
    for expected in ["objectDefaults", "extraClrSchemeLst"] {
        if let Some(empty) = parts.next_if(|n| n.has_tag_name(expected)) {
            attributes(empty, &[])?;
            leaf(empty)?;
        }
    }
    if parts.next().is_some() {
        return Err(Error::InvalidMarkup);
    }

    let mut report = Report::default();
    let mut schemes = children(elements);
    let palette = schemes
        .next()
        .filter(|n| n.has_tag_name("clrScheme"))
        .ok_or(Error::InvalidMarkup)?;
    named(palette, true)?;
    if !children(palette).map(|n| n.tag_name().name()).eq(SLOTS) {
        return Err(Error::InvalidColor);
    }
    for slot in children(palette) {
        attributes(slot, &[])?;
        color(single(slot)?, false)?;
    }
    report.color_schemes = 1;

    let fonts = schemes
        .next()
        .filter(|n| n.has_tag_name("fontScheme"))
        .ok_or(Error::InvalidMarkup)?;
    named(fonts, true)?;
    if !children(fonts)
        .map(|n| n.tag_name().name())
        .eq(["majorFont", "minorFont"])
    {
        return Err(Error::InvalidFont);
    }
    for collection in children(fonts) {
        font_collection(collection, &mut report)?;
    }
    report.font_schemes = 1;

    let format = schemes
        .next()
        .filter(|n| n.has_tag_name("fmtScheme"))
        .ok_or(Error::InvalidMarkup)?;
    if schemes.next().is_some() {
        return Err(Error::InvalidMarkup);
    }
    named(format, false)?;
    format_scheme(format, &mut report)?;
    Ok(report)
}

fn hex(value: &str, digits: usize) -> bool {
    value.len() == digits && value.bytes().all(|b| b.is_ascii_hexdigit())
}

fn font_collection(collection: Node<'_, '_>, report: &mut Report) -> Result<()> {
    attributes(collection, &[])?;
    let mut base = ["latin", "ea", "cs"].into_iter();
    for font in children(collection) {
        charge(&mut report.fonts, MAX_FONTS, Error::FontLimit)?;
        leaf(font)?;
        let kind = font.tag_name().name();
        let face = font.attribute("typeface").ok_or(Error::InvalidFont)?;
        // Word uses empty typefaces for script-dependent ea and cs defaults.
        if !face.is_empty() || !matches!(kind, "ea" | "cs") {
            name(face)?;
        }
        if let Some(expected) = base.next() {
            if kind != expected {
                return Err(Error::InvalidFont);
            }
            attributes(font, &["typeface", "panose", "pitchFamily", "charset"])?;
            if font.attribute("panose").is_some_and(|v| !hex(v, 20))
                || font
                    .attribute("pitchFamily")
                    .is_some_and(|v| v.parse::<u8>().is_err())
                || font
                    .attribute("charset")
                    .is_some_and(|v| v.parse::<i8>().is_err())
            {
                return Err(Error::InvalidFont);
            }
        } else {
            attributes(font, &["typeface", "script"])?;
            let script = font.attribute("script").ok_or(Error::InvalidFont)?;
            if kind != "font"
                || script.len() != 4
                || !script.bytes().all(|b| b.is_ascii_alphabetic())
                || font.prev_siblings().skip(1).any(|n| {
                    n.attribute("script")
                        .is_some_and(|v| v.eq_ignore_ascii_case(script))
                })
            {
                return Err(Error::InvalidFont);
            }
        }
    }
    if base.next().is_some() {
        return Err(Error::InvalidFont);
    }
    Ok(())
}

fn number(value: &str, max: u32) -> Result<u32> {
    value
        .parse::<u32>()
        .ok()
        .filter(|&n| n <= max)
        .ok_or(Error::InvalidMarkup)
}

fn color(node: Node<'_, '_>, allow_reference: bool) -> Result<()> {
    let val = node.attribute("val").ok_or(Error::InvalidColor)?;
    match node.tag_name().name() {
        "srgbClr" if hex(val, 6) => attributes(node, &["val"])?,
        "sysClr"
            if node.attribute("lastClr").is_some_and(|v| hex(v, 6))
                && matches!(
                    val,
                    "scrollBar"
                        | "background"
                        | "activeCaption"
                        | "inactiveCaption"
                        | "menu"
                        | "window"
                        | "windowFrame"
                        | "menuText"
                        | "windowText"
                        | "captionText"
                        | "activeBorder"
                        | "inactiveBorder"
                        | "appWorkspace"
                        | "highlight"
                        | "highlightText"
                        | "btnFace"
                        | "btnShadow"
                        | "grayText"
                        | "btnText"
                        | "inactiveCaptionText"
                        | "btnHighlight"
                        | "3dDkShadow"
                        | "3dLight"
                        | "infoText"
                        | "infoBk"
                        | "hotLight"
                        | "gradientActiveCaption"
                        | "gradientInactiveCaption"
                        | "menuHighlight"
                        | "menuBar"
                ) =>
        {
            attributes(node, &["val", "lastClr"])?
        }
        "schemeClr"
            if allow_reference
                && (SLOTS.contains(&val)
                    || matches!(val, "phClr" | "bg1" | "bg2" | "tx1" | "tx2")) =>
        {
            attributes(node, &["val"])?
        }
        _ => return Err(Error::InvalidColor),
    }
    for transform in children(node) {
        leaf(transform)?;
        attributes(transform, &["val"])?;
        let limit = match transform.tag_name().name() {
            "alpha" | "tint" | "shade" | "lum" | "sat" => 100_000,
            // Multipliers in Office themes routinely exceed 100%.
            "satMod" | "lumMod" | "alphaMod" => 1_000_000,
            _ => return Err(Error::InvalidColor),
        };
        number(
            transform.attribute("val").ok_or(Error::InvalidColor)?,
            limit,
        )?;
    }
    Ok(())
}

fn format_scheme(format: Node<'_, '_>, report: &mut Report) -> Result<()> {
    let mut lists = [
        "fillStyleLst",
        "lnStyleLst",
        "effectStyleLst",
        "bgFillStyleLst",
    ]
    .into_iter();
    for list in children(format) {
        let kind = list.tag_name().name();
        // Lists may be omitted, but cannot recur or appear out of order.
        if !lists.any(|expected| expected == kind) {
            return Err(Error::InvalidMarkup);
        }
        attributes(list, &[])?;
        for (i, style) in children(list).enumerate() {
            match kind {
                "effectStyleLst" => effect_style(style, report)?,
                _ if i >= MAX_STYLES_PER_LIST => return Err(Error::StyleLimit),
                "lnStyleLst" if style.has_tag_name("ln") => line(style, report)?,
                "fillStyleLst" | "bgFillStyleLst" => fill(style, report)?,
                _ => return Err(Error::InvalidMarkup),
            }
        }
    }
    Ok(())
}

fn line(node: Node<'_, '_>, report: &mut Report) -> Result<()> {
    for a in node.attributes() {
        match (a.name(), a.value()) {
            ("w", width) => {
                number(width, 20_116_800)?;
            }
            ("cap", "rnd" | "sq" | "flat")
            | ("cmpd", "sng" | "dbl" | "thickThin" | "thinThick" | "tri")
            | ("algn", "ctr" | "in") => {}
            _ => return Err(Error::InvalidMarkup),
        }
    }
    let mut iter = children(node).peekable();
    if let Some(paint) = iter.next_if(|n| {
        n.has_tag_name("solidFill") || n.has_tag_name("noFill") || n.has_tag_name("gradFill")
    }) {
        fill(paint, report)?;
    }
    if let Some(dash) = iter.next_if(|n| n.has_tag_name("prstDash")) {
        leaf(dash)?;
        attributes(dash, &["val"])?;
        if !matches!(
            dash.attribute("val"),
            Some(
                "solid"
                    | "dot"
                    | "dash"
                    | "lgDash"
                    | "dashDot"
                    | "lgDashDot"
                    | "lgDashDotDot"
                    | "sysDash"
                    | "sysDot"
                    | "sysDashDot"
                    | "sysDashDotDot"
            )
        ) {
            return Err(Error::InvalidMarkup);
        }
    }
    if let Some(join) = iter.next_if(|n| n.has_tag_name("miter")) {
        leaf(join)?;
        attributes(join, &["lim"])?;
        if let Some(lim) = join.attribute("lim") {
            number(lim, 1_000_000)?;
        }
    }
    if iter.next().is_some() {
        return Err(Error::InvalidMarkup);
    }
    Ok(())
}

fn fill(node: Node<'_, '_>, report: &mut Report) -> Result<()> {
    if node.has_tag_name("gradFill") {
        return gradient(node, report);
    }
    attributes(node, &[])?;
    match node.tag_name().name() {
        "noFill" => leaf(node),
        "solidFill" => color(single(node)?, true),
        _ => Err(Error::InvalidMarkup),
    }
}

fn gradient(node: Node<'_, '_>, report: &mut Report) -> Result<()> {
    charge(&mut report.gradients, MAX_GRADIENTS, Error::GradientLimit)?;
    attributes(node, &["rotWithShape", "flip"])?;
    if !matches!(
        node.attribute("rotWithShape"),
        None | Some("0" | "1" | "true" | "false")
    ) || !matches!(
        node.attribute("flip"),
        None | Some("none" | "x" | "y" | "xy")
    ) {
        return Err(Error::InvalidMarkup);
    }
    let mut iter = children(node);
    let stops = iter
        .next()
        .filter(|n| n.has_tag_name("gsLst"))
        .ok_or(Error::InvalidMarkup)?;
    attributes(stops, &[])?;
    if children(stops).nth(1).is_none() {
        return Err(Error::InvalidMarkup);
    }
    for stop in children(stops) {
        charge(
            &mut report.gradient_stops,
            MAX_GRADIENT_STOPS,
            Error::GradientLimit,
        )?;
        if !stop.has_tag_name("gs") {
            return Err(Error::InvalidMarkup);
        }
        attributes(stop, &["pos"])?;
        number(stop.attribute("pos").ok_or(Error::InvalidMarkup)?, 100_000)?;
        color(single(stop)?, true)?;
    }
    if let Some(linear) = iter.next() {
        if !linear.has_tag_name("lin") || iter.next().is_some() {
            return Err(Error::InvalidMarkup);
        }
        leaf(linear)?;
        attributes(linear, &["ang", "scaled"])?;
        if let Some(angle) = linear.attribute("ang") {
            number(angle, 21_599_999)?;
        }
        if !matches!(
            linear.attribute("scaled"),
            None | Some("0" | "1" | "true" | "false")
        ) {
            return Err(Error::InvalidMarkup);
        }
    }
    Ok(())
}

fn effect_style(style: Node<'_, '_>, report: &mut Report) -> Result<()> {
    charge(
        &mut report.effect_styles,
        MAX_EFFECT_STYLES,
        Error::EffectLimit,
    )?;
    let list = single(style)?;
    if !style.has_tag_name("effectStyle") || !list.has_tag_name("effectLst") {
        return Err(Error::InvalidMarkup);
    }
    attributes(style, &[])?;
    attributes(list, &[])?;
    for effect in children(list) {
        charge(&mut report.effects, MAX_EFFECTS, Error::EffectLimit)?;
        match effect.tag_name().name() {
            "outerShdw" | "innerShdw" => {
                for a in effect.attributes() {
                    match (a.name(), a.value()) {
                        ("blurRad" | "dist", v) => {
                            number(v, u32::MAX)?;
                        }
                        ("dir", v) => {
                            number(v, 21_599_999)?;
                        }
                        ("algn", "tl" | "t" | "tr" | "l" | "ctr" | "r" | "bl" | "b" | "br")
                        | ("rotWithShape", "0" | "1" | "true" | "false") => {}
                        _ => return Err(Error::InvalidMarkup),
                    }
                }
                color(single(effect)?, true)?;
            }
            "glow" | "blur" | "softEdge" => {
                attributes(effect, &["rad"])?;
                number(
                    effect.attribute("rad").ok_or(Error::InvalidMarkup)?,
                    u32::MAX,
                )?;
                if effect.has_tag_name("glow") {
                    color(single(effect)?, true)?;
                } else {
                    leaf(effect)?;
                }
            }
            _ => return Err(Error::InvalidMarkup),
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;
    use proptest::test_runner::RngSeed;

    const FACE: &str = "<a:font script='Hans' typeface='宋体'/>";
    const FORMAT: &str = "
        <a:fillStyleLst><a:gradFill rotWithShape='1'><a:gsLst>
            <a:gs pos='0'><a:schemeClr val='phClr'><a:satMod val='105000'/></a:schemeClr></a:gs>
            <a:gs pos='100000'><a:srgbClr val='BeEF01'/></a:gs>
        </a:gsLst><a:lin ang='5400000' scaled='0'/></a:gradFill></a:fillStyleLst>
        <a:lnStyleLst><a:ln w='6350' cap='flat' cmpd='sng' algn='ctr'>
            <a:solidFill><a:schemeClr val='accent1'/></a:solidFill><a:prstDash val='solid'/>
        </a:ln></a:lnStyleLst>
        <a:effectStyleLst><a:effectStyle><a:effectLst>
            <a:outerShdw blurRad='40000' dist='20000' dir='5400000' rotWithShape='0'>
                <a:srgbClr val='010203'><a:alpha val='42000'/></a:srgbClr>
            </a:outerShdw>
        </a:effectLst></a:effectStyle></a:effectStyleLst>
        <a:bgFillStyleLst><a:noFill/></a:bgFillStyleLst>";

    fn sample(fonts: &str, format: &str) -> String {
        let mut slots =
            String::from("<a:dk1><a:sysClr val='windowText' lastClr='112233'/></a:dk1>");
        for slot in [
            "lt1", "dk2", "lt2", "accent1", "accent2", "accent3", "accent4", "accent5", "accent6",
            "hlink", "folHlink",
        ] {
            slots.push_str(&format!("<a:{slot}><a:srgbClr val='aBC09f'/></a:{slot}>"));
        }
        let base = "<a:latin typeface='Private Face' panose='020F0502020204030204'/>
                    <a:ea typeface=''/><a:cs typeface=''/>";
        format!(
            "<a:theme xmlns:a='{A}' name='Private Theme'><a:themeElements>
            <a:clrScheme name='Colors'>{slots}</a:clrScheme>
            <a:fontScheme name='Fonts'><a:majorFont>{base}{fonts}</a:majorFont>
              <a:minorFont>{base}</a:minorFont></a:fontScheme>
            <a:fmtScheme name='Formats'>{format}</a:fmtScheme>
            </a:themeElements><a:objectDefaults/><a:extraClrSchemeLst/></a:theme>"
        )
    }

    #[test]
    fn counts_local_entries_by_namespace() {
        let xml = sample(FACE, FORMAT);
        let expected = Ok(Report {
            color_schemes: 1,
            font_schemes: 1,
            fonts: 7,
            gradients: 1,
            gradient_stops: 2,
            effect_styles: 1,
            effects: 1,
        });
        assert_eq!(validate(&xml), expected);
        assert_eq!(
            validate(&xml.replace("xmlns:a", "xmlns").replace("a:", "")),
            expected
        );
        assert_eq!(
            validate(&xml.replace("xmlns:a", "xmlns:d").replace("a:", "d:")),
            expected
        );
    }

    #[test]
    fn refuses_missing_duplicate_and_misplaced_content() {
        let xml = sample(FACE, FORMAT);
        for (from, to) in [
            (A, "urn:wrong"),
            (
                "<a:theme ",
                "<a:theme xmlns='urn:first' xmlns='urn:second' ",
            ),
            ("<a:theme ", "<a:theme xmlns:x='urn:bad&#x200b;' "),
            ("</a:themeElements>", "</a:themeElements><a:themeElements/>"),
            (
                "<a:extraClrSchemeLst/>",
                "<a:extraClrSchemeLst><a:clrScheme/></a:extraClrSchemeLst>",
            ),
            ("<a:accent1><a:srgbClr val='aBC09f'/></a:accent1>", ""),
            ("accent2", "accent1"),
            ("<a:dk2>", "<a:dk2><a:srgbClr val='ffffff'/>"),
            ("<a:lt1>", "<a:lt1 xmlns:a='urn:other'>"),
            ("minorFont", "majorFont"),
            ("<a:ea typeface=''/>", ""),
            ("script='Hans'", "script='Hant1'"),
            ("script='Hans'", "a:script='Hans'"),
            ("<a:objectDefaults/>", "text"),
            ("<a:objectDefaults/>", "<![CDATA[hidden]]>"),
            ("pos='100000'", "pos='100001'"),
            ("val='42000'", "val='100001'"),
        ] {
            assert!(validate(&xml.replace(from, to)).is_err(), "{from}");
        }
        let doc = Document::parse(&xml).unwrap();
        for scheme in ["clrScheme", "fontScheme", "fmtScheme"] {
            let node = doc.descendants().find(|n| n.has_tag_name(scheme)).unwrap();
            let part = xml.get(node.range()).unwrap();
            assert!(validate(&xml.replace(part, "")).is_err());
            assert!(validate(&xml.replace(part, &part.repeat(2))).is_err());
        }
        assert_eq!(
            validate(&sample(&FACE.repeat(2), "")),
            Err(Error::InvalidFont)
        );
        assert!(validate(&format!("<a:theme xmlns:a='{A}'/>")).is_err());
    }

    #[test]
    fn rgb_is_exactly_six_ascii_hex_digits_in_every_context() {
        let xml = sample("", FORMAT);
        for token in ["aBC09f", "112233", "BeEF01", "010203"] {
            for bad in [
                "",
                "abc",
                "01234",
                "1234567",
                "ff00aabb",
                "#123456",
                "0x1122",
                "abcdef ",
                "１23456",
                "fff&#x47;00",
            ] {
                assert_eq!(
                    validate(&xml.replacen(token, bad, 1)),
                    Err(Error::InvalidColor)
                );
            }
        }
        assert!(validate(&xml.replace(" lastClr='112233'", "")).is_err());
        assert!(validate(&xml.replace("aBC09f", "0123&#x41;f")).is_ok());
    }

    #[test]
    fn no_external_or_embedded_resources_even_in_unused_styles() {
        let xml = sample(FACE, FORMAT);
        for value in [
            "https://example.invalid/f",
            "HtTp&#58;//example.invalid",
            "file:font",
            "data:font/ttf;base64,AA",
            "//example.invalid",
            r"\\share\face",
            "URL(font)",
            "font%3Afoo",
            "&#x2f;&#x2f;example.invalid",
        ] {
            for from in [
                "Private Face",
                "Private Theme",
                "宋体",
                "windowText",
                "phClr",
                "6350",
            ] {
                assert!(validate(&xml.replace(from, value)).is_err());
            }
        }
        for item in [
            "<a:embedRegular/>",
            "<a:embeddedFont/>",
            "<a:fontRef/>",
            "<a:extLst><a:ext uri='file:font'/></a:extLst>",
            "<a:blipFill/>",
        ] {
            assert!(validate(&sample(item, "")).is_err());
            assert!(validate(&sample(
                "",
                &format!("<a:fillStyleLst>{item}</a:fillStyleLst>")
            ))
            .is_err());
        }
        for attr in [
            "href='http://example.invalid'",
            "src='font.ttf'",
            "embed='rId1'",
            "xmlns:r='urn:rel' r:link='rId1'",
            "xml:base='file:font'",
        ] {
            assert!(validate(&xml.replace("<a:latin ", &format!("<a:latin {attr} "))).is_err());
        }
    }

    #[test]
    fn names_reject_raw_and_decoded_controls_and_obey_byte_limit() {
        let xml = sample(FACE, "");
        for c in [
            '\t',
            '\r',
            '\n',
            '\u{7f}',
            '\u{85}',
            '\u{ad}',
            '\u{34f}',
            '\u{61c}',
            '\u{180e}',
            '\u{200b}',
            '\u{200f}',
            '\u{2028}',
            '\u{2029}',
            '\u{202e}',
            '\u{2066}',
            '\u{feff}',
            '\u{e0001}',
            '\u{e007f}',
        ] {
            for name in ["Private Theme", "Fonts", "Private Face", "宋体"] {
                for bad in [format!("a{c}b"), format!("a&#x{:x};b", c as u32)] {
                    assert!(validate(&xml.replace(name, &bad)).is_err());
                }
            }
        }
        let limit = "é".repeat(MAX_NAME_BYTES / 2);
        assert!(validate(&xml.replace("Private Face", &limit)).is_ok());
        assert_eq!(
            validate(&xml.replace("Private Face", &(limit + "x"))),
            Err(Error::InvalidName)
        );
    }

    #[test]
    fn limits_charge_both_font_collections_and_all_style_lists() -> Result<()> {
        let mut fonts = String::new();
        for i in 0..MAX_FONTS - 6 {
            let a = char::from(b'a' + (i / 26) as u8);
            let b = char::from(b'a' + (i % 26) as u8);
            fonts.push_str(&format!("<a:font script='Qx{a}{b}' typeface='Local'/>"));
        }
        assert_eq!(validate(&sample(&fonts, ""))?.fonts, MAX_FONTS);
        assert_eq!(
            validate(&sample(&(fonts + FACE), "")),
            Err(Error::FontLimit)
        );

        let gradient = |count| {
            format!(
                "<a:gradFill><a:gsLst>{}</a:gsLst></a:gradFill>",
                "<a:gs pos='0'><a:srgbClr val='ABC123'/></a:gs>".repeat(count)
            )
        };
        let fills = |body: &str| format!("<a:fillStyleLst>{body}</a:fillStyleLst>");
        let full = fills(&gradient(2).repeat(MAX_GRADIENTS));
        assert_eq!(validate(&sample("", &full))?.gradients, MAX_GRADIENTS);
        let extra = format!("{full}<a:bgFillStyleLst>{}</a:bgFillStyleLst>", gradient(2));
        assert_eq!(validate(&sample("", &extra)), Err(Error::GradientLimit));
        assert_eq!(
            validate(&sample("", &fills(&gradient(MAX_GRADIENT_STOPS))))?.gradient_stops,
            MAX_GRADIENT_STOPS
        );
        assert_eq!(
            validate(&sample("", &fills(&gradient(MAX_GRADIENT_STOPS + 1)))),
            Err(Error::GradientLimit)
        );

        let effects = |styles, count| {
            let body = "<a:blur rad='1'/>".repeat(count);
            let style = format!("<a:effectStyle><a:effectLst>{body}</a:effectLst></a:effectStyle>");
            sample(
                "",
                &format!(
                    "<a:effectStyleLst>{}</a:effectStyleLst>",
                    style.repeat(styles)
                ),
            )
        };
        assert_eq!(
            validate(&effects(MAX_EFFECT_STYLES, 0))?.effect_styles,
            MAX_EFFECT_STYLES
        );
        assert_eq!(
            validate(&effects(MAX_EFFECT_STYLES + 1, 0)),
            Err(Error::EffectLimit)
        );
        assert_eq!(validate(&effects(1, MAX_EFFECTS))?.effects, MAX_EFFECTS);
        assert_eq!(
            validate(&effects(1, MAX_EFFECTS + 1)),
            Err(Error::EffectLimit)
        );
        Ok(())
    }

    #[test]
    fn only_a_leading_xml_10_declaration_is_allowed() {
        let xml = sample("", "");
        for space in [" ", "\t", "\r", "\n", "\r\n\t "] {
            for bom in ["", "\u{feff}"] {
                let header = format!(
                    "{bom}<?xml{space}version = '1.0'{space}encoding='utf-8' standalone=\"yes\"?>"
                );
                assert!(validate(&format!("{header}{xml}")).is_ok());
            }
        }
        for bad in [
            "<?xmlversion='1.0'?>",
            "<?xml\u{a0}version='1.0'?>",
            " <?xml version='1.0'?>",
            "<?xml version='1.0'encoding='UTF-8'?>",
            "<?xml version='1.0' encoding='utf-16'?>",
            "<?xml version='1.1'?>",
            "<?xml version='1.0'?><?xml version='1.0'?>",
            "<?xml-stylesheet href='file:font'?>",
            "<?pi?>",
            "<!DOCTYPE theme>",
            "<!DOCTYPE theme [<!ENTITY x SYSTEM 'file:font'>]>",
        ] {
            assert_eq!(validate(&format!("{bad}{xml}")), Err(Error::InvalidXml));
        }
        assert!(validate(&sample("<?pi?>", "")).is_err());
        assert!(validate(&format!("{xml}<?pi?>")).is_err());
    }

    #[test]
    fn opener_bytes_cannot_close_delimiters_or_hide_real_depth() {
        for incomplete in ["<!-->", "<!--->", "<?>", "<![CDATA[>"] {
            assert_eq!(preflight(&sample(incomplete, "")), Err(Error::InvalidXml));
        }
        assert!(validate(&sample("<!-->--><!--->--><![CDATA[ \t]]>", "")).is_ok());
        let open = "<a:x>".repeat(MAX_XML_DEPTH / 2);
        let close = "</a:x>".repeat(MAX_XML_DEPTH / 2);
        for (begin, end) in [("<!-->", "-->"), ("<![CDATA[", "]]>")] {
            let xml = format!("<a:theme xmlns:a='{A}'>{open}{begin}{close}{end}{open}{close}{begin}{open}{end}{close}</a:theme>");
            assert_eq!(preflight(&xml), Err(Error::XmlLimit));
            assert_eq!(validate(&xml), Err(Error::XmlLimit));
        }
    }

    #[test]
    fn both_depth_checks_charge_root_and_empty_leaf() {
        for (depth, expected) in [
            (MAX_XML_DEPTH, Ok(())),
            (MAX_XML_DEPTH + 1, Err(Error::XmlLimit)),
        ] {
            let xml = format!(
                "<a:theme xmlns:a='{A}'>{}<a:x/>{}</a:theme>",
                "<a:x v='>'><!-- </a:x> -->".repeat(depth - 2),
                "</a:x>".repeat(depth - 2)
            );
            assert_eq!(preflight(&xml).map(|_| ()), expected);
            assert_eq!(check_nodes(&Document::parse(&xml).unwrap()), expected);
        }
    }

    #[test]
    fn bounds_parser_work_and_redacts_diagnostics() {
        for xml in [
            " ".repeat(MAX_XML_BYTES + 1),
            "=".repeat(MAX_ATTRIBUTES + 1),
            "<".repeat(MAX_NODES as usize + 1),
            sample("", "").replace("Private Theme", &"x".repeat(MAX_ATTRIBUTE_BYTES + 1)),
            format!("<a:theme {}/>", "v='>' ".repeat(129)),
            "xmlns".repeat(257),
        ] {
            assert_eq!(validate(&xml), Err(Error::XmlLimit));
        }
        let xml = sample("", "");
        for bad in [
            xml.replace("Private Face", "Private Face&#58;secret"),
            xml.replace("aBC09f", "Private Theme"),
            xml.replace("</a:theme>", "</PrivateFace>"),
            xml.replace("Private Theme", "&PrivateTheme;"),
        ] {
            let error = validate(&bad).unwrap_err();
            assert!(!format!("{error:?} {error}").contains("Private"));
            assert!(std::error::Error::source(&error).is_none());
        }
        assert!(!format!("{:?}", validate(&xml).unwrap()).contains("Private"));
    }

    proptest! {
        #![proptest_config(ProptestConfig {
            cases: 256,
            max_shrink_iters: 1024,
            failure_persistence: None,
            rng_seed: RngSeed::Fixed(0x5e71_0713_00b0_0055),
            ..ProptestConfig::default()
        })]

        #[test]
        fn only_six_decoded_hex_digits_are_rgb(token in "[0-9a-fA-F]{6}|[0-9a-zA-Z# ]{0,9}") {
            let xml = sample("", "").replacen("aBC09f", &token, 1);
            let valid = token.len() == 6 && token.chars().all(|c| c.is_ascii_hexdigit());
            prop_assert_eq!(validate(&xml).is_ok(), valid);
        }
    }
}
