//! Read-only inheritance preflight for one UTF-8 WordprocessingML styles part.
//!
//! Only `basedOn` inherits. A self-next or reciprocal link is allowed here.
//! See [crate::style_cascade_guard] for the stricter all-reference policy.
//! Formatting is opaque. Charge the original UTF-8 spans of complete property
//! groups, including markup, nested fields and overrides, without expanding
//! them. Count document defaults once per named style and shared ancestors
//! once for every chain that uses them.

#![forbid(unsafe_code)]

use std::borrow::Cow;

use roxmltree::{Document, Node, ParsingOptions};

use crate::package::WML_NS as W;
use crate::style_cascade::Kind;
pub use crate::style_cascade_guard::{
    MAX_ATTRIBUTES, MAX_ATTRIBUTE_BYTES, MAX_DEPTH, MAX_STYLES, MAX_STYLE_ID_BYTES, MAX_XML_BYTES,
};

/// Aggregate across the whole sheet, including unused styles.
pub const MAX_EXPANDED_PROPERTY_BYTES: usize = 16 * 1024 * 1024;
const MAX_NODES: u32 = 262_144;
const MAX_XML_DEPTH: usize = 64;
const MC: &str = "http://schemas.openxmlformats.org/markup-compatibility/2006";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    InvalidXml,
    InvalidMarkup,
    InvalidId,
    DuplicateId,
    MissingTarget,
    KindMismatch,
    Cycle,
    XmlLimit,
    AttributeLimit,
    StyleLimit,
    DepthLimit,
    ExpansionLimit,
    Allocation,
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "DOCX style inheritance refused ({self:?})")
    }
}

impl std::error::Error for Error {}

type Result<T> = std::result::Result<T, Error>;

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct Report {
    pub styles: usize,
    /// Count both endpoints. A single style with no parent has depth one.
    pub max_depth: usize,
    pub expanded_property_bytes: usize,
}

/// Validate all definitions, including disconnected components and forward
/// references. No IDs, parser diagnostics or partial results escape on error.
pub fn validate(xml: &str) -> Result<Report> {
    let input = preflight(xml)?;
    let doc = Document::parse_with_options(
        &input,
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
    let root = doc.root_element();
    if !root.has_tag_name((W, "styles")) {
        return Err(Error::InvalidMarkup);
    }
    for node in doc.descendants() {
        check_node(node, root)?;
    }

    let count = root
        .children()
        .filter(|n| n.has_tag_name((W, "style")))
        .count();
    if count > MAX_STYLES {
        return Err(Error::StyleLimit);
    }
    let mut styles = Vec::new();
    styles
        .try_reserve_exact(count)
        .map_err(|_| Error::Allocation)?;
    let mut defaults = None;
    let mut latent = false;
    for node in root.children().filter(Node::is_element) {
        match node.tag_name().name() {
            "style" => styles.push(read_style(node)?),
            "docDefaults" if defaults.is_none() => defaults = Some(node.range().len()),
            "latentStyles" if !latent => latent = true,
            _ => return Err(Error::InvalidMarkup),
        }
    }
    styles.sort_unstable_by_key(|s| s.id);
    if styles
        .windows(2)
        .any(|pair| matches!(pair, [a, b] if a.id == b.id))
    {
        return Err(Error::DuplicateId);
    }
    check_chains(&styles, defaults.unwrap_or_default())
}

// roxmltree also substitutes U+FFFD for numeric references outside the
// Unicode scalar range. Refuse that ambiguous spelling in decoded values.
fn unsafe_char(c: char) -> bool {
    c.is_control()
        || matches!(c, '\u{ad}' | '\u{061c}' | '\u{200b}'..='\u{200f}'
            | '\u{2028}'..='\u{202e}' | '\u{2060}'..='\u{206f}'
            | '\u{feff}' | '\u{fffd}'..='\u{ffff}')
}

// roxmltree reserves from delimiter counts and parses elements recursively.
// Bound those costs before entering the parser, even for malformed input.
fn preflight(xml: &str) -> Result<Cow<'_, str>> {
    if xml.len() > MAX_XML_BYTES
        || xml.matches('<').count() > MAX_NODES as usize
        || xml.matches('=').count() > MAX_ATTRIBUTES
        || xml.matches("xmlns").count() > 256
    {
        return Err(Error::XmlLimit);
    }
    let mut rest = xml.strip_prefix('\u{feff}').unwrap_or(xml);
    if rest
        .chars()
        .any(|c| !matches!(c, '\t' | '\r' | '\n') && unsafe_char(c))
    {
        return Err(Error::InvalidXml);
    }
    let mut input = Cow::Borrowed(xml);
    if let Some(declaration) = rest.strip_prefix("<?xml") {
        let body = declaration
            .strip_prefix([' ', '\t', '\r', '\n'])
            .ok_or(Error::InvalidXml)?;
        let (header, tail) = body.split_once("?>").ok_or(Error::InvalidXml)?;
        if header.contains(['<', '&']) {
            return Err(Error::InvalidXml);
        }
        check_raw_values(header)?;
        rest = tail;
        // roxmltree 0.21 recognizes only "<?xml ". Normalize one XML S byte
        // so it validates the declaration and all source offsets stay intact.
        if !declaration.starts_with(' ') {
            let mut normalized = String::new();
            normalized
                .try_reserve_exact(xml.len())
                .map_err(|_| Error::Allocation)?;
            if xml.starts_with('\u{feff}') {
                normalized.push('\u{feff}');
            }
            normalized.push_str("<?xml ");
            normalized.push_str(body);
            input = Cow::Owned(normalized);
        }
    }
    let mut depth = 0usize;
    while let Some((_, tag)) = rest.split_once('<') {
        if let Some(comment) = tag.strip_prefix("!--") {
            rest = comment.split_once("-->").ok_or(Error::InvalidXml)?.1;
            continue;
        }
        if tag.starts_with(['!', '?']) {
            return Err(Error::InvalidXml);
        }
        let header = crate::model::tag_header(tag).ok_or(Error::InvalidXml)?;
        rest = tag
            .strip_prefix(header)
            .and_then(|s| s.strip_prefix('>'))
            .ok_or(Error::InvalidXml)?;
        check_raw_values(header)?;
        if header.starts_with('/') {
            depth = depth.checked_sub(1).ok_or(Error::InvalidXml)?;
        } else {
            let level = depth
                .checked_add(1)
                .filter(|&d| d <= MAX_XML_DEPTH)
                .ok_or(Error::XmlLimit)?;
            if !header.ends_with('/') {
                depth = level;
            }
        }
    }
    if depth != 0 {
        return Err(Error::InvalidXml);
    }
    Ok(input)
}

// XML normalizes literal tabs and line breaks in attributes to spaces. Check
// the source as well as decoded values, including namespace declarations.
fn check_raw_values(mut header: &str) -> Result<()> {
    if header.len() > 16_384 {
        return Err(Error::AttributeLimit);
    }
    let mut remaining = 128usize;
    while let Some((_, value)) = header.split_once('=') {
        remaining = remaining.checked_sub(1).ok_or(Error::AttributeLimit)?;
        let mut chars = value.trim_start().chars();
        let quote = chars
            .next()
            .filter(|c| matches!(c, '\'' | '"'))
            .ok_or(Error::InvalidXml)?;
        let (raw, tail) = chars.as_str().split_once(quote).ok_or(Error::InvalidXml)?;
        if raw.len() > MAX_ATTRIBUTE_BYTES {
            return Err(Error::AttributeLimit);
        }
        if raw.contains(['\t', '\r', '\n']) {
            return Err(Error::InvalidXml);
        }
        header = tail;
    }
    Ok(())
}

fn check_node(node: Node<'_, '_>, root: Node<'_, '_>) -> Result<()> {
    if node.is_pi()
        || (node.is_text()
            && node
                .text()
                .is_some_and(|s| !s.trim_matches([' ', '\t', '\r', '\n']).is_empty()))
    {
        return Err(Error::InvalidMarkup);
    }
    if !node.is_element() {
        return Ok(());
    }
    // ancestors() includes this element. Exclude the synthetic document root.
    if node.ancestors().filter(Node::is_element).count() > MAX_XML_DEPTH {
        return Err(Error::XmlLimit);
    }
    let tag = node.tag_name();
    if tag.namespace() != Some(W) || tag.name().len() > 128 {
        return Err(Error::InvalidMarkup);
    }
    let parent = node.parent_element();
    match tag.name() {
        "styles" if node != root => return Err(Error::InvalidMarkup),
        "style" | "docDefaults" | "latentStyles" if parent != Some(root) => {
            return Err(Error::InvalidMarkup)
        }
        "basedOn" | "next" | "link" if !parent.is_some_and(|p| p.has_tag_name((W, "style"))) => {
            return Err(Error::InvalidMarkup)
        }
        _ => {}
    }
    // Only rescan inherited namespace bindings where declarations can change.
    let source = node
        .document()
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
                || ns.uri().chars().any(unsafe_char)
                || (ns.name().is_none() && default_seen)
            {
                return Err(Error::InvalidMarkup);
            }
            default_seen |= ns.name().is_none();
        }
    }
    for attr in node.attributes() {
        if attr.name().len() > 128 || attr.value().len() > MAX_ATTRIBUTE_BYTES {
            return Err(Error::AttributeLimit);
        }
        if attr.value().chars().any(unsafe_char) {
            return Err(Error::InvalidMarkup);
        }
        if node == root && attr.namespace() == Some(MC) && attr.name() == "Ignorable" {
            for prefix in attr.value().split_ascii_whitespace() {
                if matches!(root.lookup_namespace_uri(Some(prefix)), None | Some(W)) {
                    return Err(Error::InvalidMarkup);
                }
            }
        } else if attr.namespace() != Some(W) || node == root {
            return Err(Error::InvalidMarkup);
        }
    }
    Ok(())
}

struct Style<'a> {
    id: &'a str,
    kind: Kind,
    based_on: Option<&'a str>,
    property_bytes: usize,
}

fn identifier<'a>(node: Node<'a, '_>, name: &str) -> Result<&'a str> {
    let id = node.attribute((W, name)).ok_or(Error::InvalidId)?;
    if id.len() > MAX_STYLE_ID_BYTES {
        return Err(Error::AttributeLimit);
    }
    if !crate::model::is_attr_safe(id) {
        return Err(Error::InvalidId);
    }
    Ok(id)
}

fn read_style<'a>(node: Node<'a, '_>) -> Result<Style<'a>> {
    if node
        .attributes()
        .any(|a| !matches!(a.name(), "styleId" | "type" | "default" | "customStyle"))
    {
        return Err(Error::InvalidMarkup);
    }
    let kind = match node.attribute((W, "type")) {
        Some("paragraph") | None => Kind::Paragraph,
        Some("character") => Kind::Character,
        Some("table") => Kind::Table,
        Some("numbering") => Kind::Numbering,
        _ => return Err(Error::InvalidMarkup),
    };
    let mut style = Style {
        id: identifier(node, "styleId")?,
        kind,
        based_on: None,
        property_bytes: 0,
    };
    let (mut next, mut link) = (None, None);
    for child in node.children().filter(Node::is_element) {
        let slot = match child.tag_name().name() {
            "basedOn" => &mut style.based_on,
            "next" => &mut next,
            "link" => &mut link,
            "pPr" | "rPr" | "tblPr" | "trPr" | "tcPr" | "tblStylePr" => {
                charge(&mut style.property_bytes, child.range().len())?;
                continue;
            }
            "name" | "aliases" | "autoRedefine" | "hidden" | "uiPriority" | "semiHidden"
            | "unhideWhenUsed" | "qFormat" | "locked" | "personal" | "personalCompose"
            | "personalReply" | "rsid"
                if !child.children().any(|n| n.is_element()) =>
            {
                continue
            }
            _ => return Err(Error::InvalidMarkup),
        };
        if slot.is_some()
            || child.attributes().len() != 1
            || child.children().any(|n| n.is_element())
        {
            return Err(Error::InvalidMarkup);
        }
        *slot = Some(identifier(child, "val")?);
    }
    Ok(style)
}

fn charge(total: &mut usize, bytes: usize) -> Result<()> {
    *total = total
        .checked_add(bytes)
        .filter(|&n| n <= MAX_EXPANDED_PROPERTY_BYTES)
        .ok_or(Error::ExpansionLimit)?;
    Ok(())
}

fn check_chains(styles: &[Style<'_>], defaults: usize) -> Result<Report> {
    let mut report = Report {
        styles: styles.len(),
        ..Report::default()
    };
    // At most MAX_STYLES * MAX_DEPTH visits. Reuse a single bounded path,
    // charging each definition afresh even if an earlier chain included it.
    let mut path = Vec::new();
    path.try_reserve_exact(MAX_DEPTH)
        .map_err(|_| Error::Allocation)?;
    for start in styles {
        path.clear();
        charge(&mut report.expanded_property_bytes, defaults)?;
        let mut current = start;
        loop {
            if path.contains(&current.id) {
                return Err(Error::Cycle);
            }
            if path.len() >= MAX_DEPTH {
                return Err(Error::DepthLimit);
            }
            path.push(current.id);
            charge(&mut report.expanded_property_bytes, current.property_bytes)?;
            let Some(parent) = current.based_on else {
                break;
            };
            current = styles
                .binary_search_by_key(&parent, |s| s.id)
                .ok()
                .and_then(|i| styles.get(i))
                .ok_or(Error::MissingTarget)?;
            if current.kind != start.kind {
                return Err(Error::KindMismatch);
            }
        }
        report.max_depth = report.max_depth.max(path.len());
    }
    Ok(report)
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;
    use proptest::test_runner::RngSeed;

    fn sheet(body: &str) -> String {
        format!("<w:styles xmlns:w='{W}'>{body}</w:styles>")
    }

    fn style(id: &str, content: &str) -> String {
        format!("<w:style w:styleId='{id}'>{content}</w:style>")
    }

    fn edge(id: &str, parent: &str) -> String {
        style(id, &format!("<w:basedOn w:val='{parent}'/>"))
    }

    #[test]
    fn charges_utf8_spans_defaults_and_overrides_without_following_next_or_link() {
        let defaults =
            "<w:docDefaults><w:rPrDefault><w:rPr><w:i/></w:rPr></w:rPrDefault></w:docDefaults>";
        let base = "<w:rPr><w:rFonts w:eastAsia='宋体'/><w:b/></w:rPr>";
        let own = "<w:rPr><w:b w:val='0'/></w:rPr><w:pPr><w:keepNext/></w:pPr>";
        let xml = sheet(&format!(
            "{defaults}<w:latentStyles/>
             <w:style w:styleId='A'><w:basedOn w:val='&#66;'/><w:next w:val='A'/><w:link w:val='C'/>{own}</w:style>
             <w:style w:styleId='B'><w:name w:val='Base > Body'/>{base}</w:style>
             <w:style w:styleId='C' w:type='character'><w:link w:val='A'/></w:style>"
        )).replace("xmlns:w", "xmlns:x").replace("w:", "x:");
        assert_eq!(
            validate(&format!("<?xml version='1.0'?>\n<!-- </x:styles> -->{xml}")),
            Ok(Report {
                styles: 3,
                max_depth: 2,
                expanded_property_bytes: 3 * defaults.len() + 2 * base.len() + own.len(),
            })
        );
        assert_eq!(validate(&sheet("")), Ok(Report::default()));
    }

    #[test]
    fn table_properties_count_nested_content_once() -> Result<()> {
        let groups = "<w:tblPr/><w:trPr/><w:tcPr/><w:tblStylePr w:type='firstRow'><w:tcPr><w:shd w:fill='123456'/></w:tcPr></w:tblStylePr>";
        let body = format!("<w:style w:type='table' w:styleId='T'>{groups}</w:style>");
        assert_eq!(
            validate(&sheet(&body))?.expanded_property_bytes,
            groups.len()
        );
        Ok(())
    }

    #[test]
    fn checks_every_component_and_compares_decoded_case_sensitive_ids() {
        for cycle in [
            edge("A", "&#65;"),
            edge("A", "B") + &edge("B", "C") + &edge("C", "B"),
        ] {
            assert_eq!(
                validate(&sheet(&(style("0", "") + &cycle))),
                Err(Error::Cycle)
            );
        }
        assert_eq!(
            validate(&sheet(&(style("A", "") + &style("&#65;", "")))),
            Err(Error::DuplicateId)
        );
        assert_eq!(
            validate(&sheet(&(style("A", "") + &edge("B", "a")))),
            Err(Error::MissingTarget)
        );
        let mixed = edge("A", "B") + "<w:style w:type='character' w:styleId='B'/>";
        assert_eq!(validate(&sheet(&mixed)), Err(Error::KindMismatch));
    }

    #[test]
    fn depth_includes_both_endpoints_in_any_order() -> Result<()> {
        let mut body = style("0", "");
        for i in 1..MAX_DEPTH {
            body = edge(&i.to_string(), &(i - 1).to_string()) + &body;
        }
        assert_eq!(validate(&sheet(&body))?.max_depth, MAX_DEPTH);
        let extra = edge("extra", &(MAX_DEPTH - 1).to_string());
        for xml in [format!("{extra}{body}"), format!("{body}{extra}")] {
            assert_eq!(validate(&sheet(&xml)), Err(Error::DepthLimit));
        }
        Ok(())
    }

    #[test]
    fn shared_parent_reaches_aggregate_limit_then_one_more_byte_fails() -> Result<()> {
        let group = |size: usize| {
            let tags = "<w:rPr><w:b/></w:rPr>";
            tags.replace(
                "<w:b/>",
                &format!("<w:b/>{}", " ".repeat(size - tags.len())),
            )
        };
        let common = MAX_EXPANDED_PROPERTY_BYTES / MAX_STYLES - 1;
        let remainder = MAX_EXPANDED_PROPERTY_BYTES - MAX_STYLES * common;
        let mut body = style("base", &group(common));
        for i in 2..MAX_STYLES {
            body.push_str(&edge(&i.to_string(), "base"));
        }
        let xml = |size| {
            let last = style("last", &format!("<w:basedOn w:val='base'/>{}", group(size)));
            sheet(&format!("{body}{last}"))
        };
        let report = validate(&xml(remainder))?;
        assert_eq!(report.styles, MAX_STYLES);
        assert_eq!(report.expanded_property_bytes, MAX_EXPANDED_PROPERTY_BYTES);
        assert_eq!(validate(&xml(remainder + 1)), Err(Error::ExpansionLimit));
        let mut total = 1;
        assert_eq!(charge(&mut total, usize::MAX), Err(Error::ExpansionLimit));
        assert_eq!(
            validate(&sheet(&(body + &style("x", "") + &style("y", "")))),
            Err(Error::StyleLimit)
        );
        Ok(())
    }

    #[test]
    fn byte_limits_apply_to_ids_references_and_opaque_attributes() -> Result<()> {
        let id = "é".repeat(MAX_STYLE_ID_BYTES / 2);
        validate(&sheet(&(style(&id, "") + &edge("A", &id))))?;
        let long = id + "x";
        for body in [style(&long, ""), edge("A", &long)] {
            assert_eq!(validate(&sheet(&body)), Err(Error::AttributeLimit));
        }
        let attr = |value: &str| {
            sheet(&format!(
                "<w:latentStyles><w:lsdException w:name='{value}'/></w:latentStyles>"
            ))
        };
        let value = "x".repeat(MAX_ATTRIBUTE_BYTES);
        validate(&attr(&value))?;
        assert_eq!(validate(&attr(&(value + "x"))), Err(Error::AttributeLimit));
        assert_eq!(
            validate(&attr(&"&#65;".repeat(MAX_ATTRIBUTE_BYTES / 5 + 1))),
            Err(Error::AttributeLimit)
        );
        Ok(())
    }

    #[test]
    fn rejects_literal_and_encoded_controls_everywhere() {
        for bad in [
            "\t", "\r", "\n", "\u{7f}", "&#x09;", "&#x85;", "\u{061c}", "\u{200f}", "&#x2028;",
            "\u{2029}", "&#x202e;", "\u{2066}", "&#x2069;",
        ] {
            let value = format!("a{bad}b");
            for body in [
                style(&value, ""),
                style(
                    "A",
                    &format!("<w:rPr><w:rFonts w:ascii='{value}'/></w:rPr>"),
                ),
                format!("<w:latentStyles xmlns:x='{value}'/>"),
            ] {
                assert!(validate(&sheet(&body)).is_err());
            }
        }
    }

    #[test]
    fn refuses_ambiguous_or_misplaced_inheritance() {
        for body in [
            "<w:style/>",
            "<w:style styleId='A'/>",
            "<w:style w:styleId=' A'/>",
            "<w:style w:styleId='&#xD800;'/>",
            "<w:style w:styleId='&#x110000;'/>",
            "<w:style w:styleId='A' w:basedOn='B'/>",
            "<w:style w:styleId='A' w:type='other'/>",
            "<w:docDefaults/><w:docDefaults/>",
            "<w:latentStyles><w:style w:styleId='A'/></w:latentStyles>",
            "<w:style w:styleId='A'><w:rPr><w:basedOn w:val='A'/></w:rPr></w:style>",
            "<w:style w:styleId='A'><w:basedOn w:val='A'/><w:basedOn w:val='B'/></w:style>",
            "<w:style w:styleId='A'><w:basedOn w:val='A'><w:b/></w:basedOn></w:style>",
            "<w:style w:styleId='A'><w:basedOn val='A'/></w:style>",
            "<w:style w:styleId='A'><w:basedOn w:val=''/></w:style>",
            "<w:style w:styleId='A'><w:basedOn xmlns:w='urn:other' w:val='A'/></w:style>",
            "<w:style xmlns:z='urn:other' w:styleId='A' z:styleId='B'/>",
        ] {
            assert!(validate(&sheet(body)).is_err());
        }
    }

    #[test]
    fn declaration_accepts_only_xml_whitespace_and_still_requires_version() {
        let xml = sheet("");
        for space in [" ", "\t", "\r", "\n", "\r\n\t "] {
            for bom in ["", "\u{feff}"] {
                let input = format!("{bom}<?xml{space}version='1.0'?>{xml}");
                assert_eq!(validate(&input), Ok(Report::default()));
            }
        }
        for bad in [
            "<?xmlversion='1.0'?>",
            "<?xml\u{a0}version='1.0'?>",
            "<?xml\t?>",
            "<?xml-stylesheet?>",
        ] {
            assert_eq!(validate(&format!("{bad}{xml}")), Err(Error::InvalidXml));
        }
    }

    #[test]
    fn scanner_and_parsed_tree_count_root_and_empty_leaf_at_depth_64_and_65() -> Result<()> {
        for (depth, expected) in [(64, Ok(())), (65, Err(Error::XmlLimit))] {
            // styles, docDefaults, nested properties and a self-closing leaf.
            let xml = sheet(&format!(
                "<w:docDefaults>{}<w:b/>{}</w:docDefaults>",
                "<w:rPr>".repeat(depth - 3),
                "</w:rPr>".repeat(depth - 3)
            ));
            assert_eq!(preflight(&xml).map(|_| ()), expected);
            assert_eq!(validate(&xml).map(|_| ()), expected);
            let doc = Document::parse(&xml).map_err(|_| Error::InvalidXml)?;
            let root = doc.root_element();
            assert_eq!(
                doc.descendants()
                    .try_for_each(|node| check_node(node, root)),
                expected
            );
        }
        Ok(())
    }

    #[test]
    fn comment_openers_cannot_supply_the_terminator_or_hide_excess_depth() {
        for incomplete in ["<!-->", "<!--->"] {
            assert_eq!(preflight(&sheet(incomplete)), Err(Error::InvalidXml));
        }
        assert!(validate(&sheet("<!-->-->")).is_ok());
        let open = "<w:rPr>".repeat(32);
        let close = "</w:rPr>".repeat(32);
        let xml = sheet(&format!(
            "{open}<!-->{close}-->{open}{close}<!-->{open}-->{close}"
        ));
        assert_eq!(preflight(&xml), Err(Error::XmlLimit));
        assert_eq!(validate(&xml), Err(Error::XmlLimit));
    }

    #[test]
    fn preflight_limits_parser_work_and_redacts_failures() {
        let deep =
            "<w:rPr><!-- </w:rPr> -->".repeat(MAX_XML_DEPTH) + &"</w:rPr>".repeat(MAX_XML_DEPTH);
        assert_eq!(validate(&sheet(&deep)), Err(Error::XmlLimit));
        assert_eq!(
            validate(&" ".repeat(MAX_XML_BYTES + 1)),
            Err(Error::XmlLimit)
        );
        assert_eq!(
            validate(&"=".repeat(MAX_ATTRIBUTES + 1)),
            Err(Error::XmlLimit)
        );
        for xml in [
            "<styles/>".into(),
            sheet("<?unsafe privateValue?>"),
            sheet("<w:style>privateValue</w:style>"),
            format!("<!DOCTYPE styles>{}", sheet("")),
            sheet("<w:style w:styleId='&privateValue;'/>"),
            sheet(&edge("A", "privateValue")),
            sheet(&edge("privateValue", "privateValue")),
        ] {
            let error = validate(&xml).unwrap_err();
            assert!(!format!("{error} {error:?}").contains("privateValue"));
            assert!(std::error::Error::source(&error).is_none());
        }
    }

    proptest! {
        #![proptest_config(ProptestConfig {
            cases: 256,
            max_shrink_iters: 1024,
            failure_persistence: None,
            rng_seed: RngSeed::Fixed(0x5E71_0713_00B0_0042),
            ..ProptestConfig::default()
        })]

        #[test]
        fn chain_charges_each_group_for_every_descendant(sizes in prop::collection::vec(0usize..32, 1..=MAX_DEPTH)) {
            let mut body = String::new();
            let mut expected = 0usize;
            for (i, size) in sizes.iter().enumerate() {
                let group = format!("<w:rPr>{}</w:rPr>", " ".repeat(*size));
                expected += (sizes.len() - i) * group.len();
                let parent = if i == 0 { String::new() } else { format!("<w:basedOn w:val='{}'/>", i - 1) };
                body.push_str(&style(&i.to_string(), &(parent + &group)));
            }
            prop_assert_eq!(validate(&sheet(&body)).map(|r| r.expanded_property_bytes), Ok(expected));
        }
    }
}
