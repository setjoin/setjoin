//! Read-only admission of one unpacked WordprocessingML numbering part.
//!
//! This profile requires one concrete list per abstract definition. Definitions
//! may appear after their uses. Levels may be sparse, but overrides must select
//! existing levels. Style indirection and picture bullets are unsupported.
//! Label rendering and counter references belong to [crate::numbering_list_plan].

#![forbid(unsafe_code)]

use std::collections::{HashMap, HashSet};

use roxmltree::{Document, Node, ParsingOptions};

use crate::package::WML_NS as W;
pub use crate::toc::MAX_XML_BYTES;

/// Includes the document element and self-closing leaves.
pub const MAX_XML_DEPTH: usize = 64;
/// Includes the synthetic document root, comments and text nodes.
pub const MAX_NODES: u32 = 262_144;
pub const MAX_LISTS: usize = 4096;
pub const MAX_LEVEL: usize = 8;

type Levels = [bool; MAX_LEVEL + 1];
type Result<T> = std::result::Result<T, Error>;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Report {
    /// Number of matched abstract definition and instance pairs.
    pub lists: usize,
    /// Declared levels, excluding replacements.
    pub levels: usize,
    pub overrides: usize,
    /// Largest zero-based index, or None for an empty numbering part.
    pub max_level: Option<usize>,
}

/// Diagnostics contain no XML, parser messages or document identifiers.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    Limit,
    InvalidXml,
    UnsupportedMarkup,
    InvalidNumber,
    DuplicateId,
    UnmatchedDefinition,
    InvalidLevel,
    InvalidOverride,
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "DOCX numbering guard error {self:?}")
    }
}

impl std::error::Error for Error {}

/// Validate the complete UTF-8 contents of word/numbering.xml.
/// Abstract IDs may be zero. Concrete ID zero means no numbering in Word.
pub fn validate(xml: &str) -> Result<Report> {
    let doc = parse(xml)?;
    let root = doc.root_element();
    if !root.has_tag_name((W, "numbering")) || root.attributes().len() != 0 {
        return Err(Error::UnsupportedMarkup);
    }

    let mut report = Report::default();
    let mut definitions = HashMap::new();
    let mut cleanup = false;
    for child in root.children().filter(Node::is_element) {
        match child.tag_name().name() {
            "abstractNum" => {
                if definitions.len() >= MAX_LISTS {
                    return Err(Error::Limit);
                }
                let id = number(child, "abstractNumId")?;
                let levels = definition(child, &mut report)?;
                definitions.try_reserve(1).map_err(|_| Error::Limit)?;
                if definitions.insert(id, levels).is_some() {
                    return Err(Error::DuplicateId);
                }
            }
            "num" => {}
            "numIdMacAtCleanup" if !cleanup => {
                numeric_leaf(child)?;
                cleanup = true;
            }
            _ => return Err(Error::UnsupportedMarkup),
        }
    }

    // Consume each definition once. A missing key also catches a second
    // instance sharing a definition, even if the total counts match.
    report.lists = definitions.len();
    let mut ids = HashSet::new();
    ids.try_reserve(report.lists).map_err(|_| Error::Limit)?;
    for list in root.children().filter(|n| n.has_tag_name((W, "num"))) {
        let id = number(list, "numId")?;
        if id == 0 {
            return Err(Error::InvalidNumber);
        }
        let mut children = list.children().filter(Node::is_element);
        let reference = children
            .next()
            .filter(|n| n.has_tag_name((W, "abstractNumId")))
            .ok_or(Error::UnmatchedDefinition)?;
        let levels = definitions
            .remove(&numeric_leaf(reference)?)
            .ok_or(Error::UnmatchedDefinition)?;
        if !ids.insert(id) {
            return Err(Error::DuplicateId);
        }
        let mut seen = Levels::default();
        for change in children {
            if !change.has_tag_name((W, "lvlOverride")) {
                return Err(Error::InvalidOverride);
            }
            let index = mark_level(change, &mut seen)?;
            if levels.get(index) != Some(&true) {
                return Err(Error::InvalidOverride);
            }
            check_override(change, index)?;
            report.overrides = report.overrides.checked_add(1).ok_or(Error::Limit)?;
        }
    }
    if !definitions.is_empty() {
        return Err(Error::UnmatchedDefinition);
    }
    Ok(report)
}

fn parse(xml: &str) -> Result<Document<'_>> {
    preflight(xml)?;
    let doc = Document::parse_with_options(
        xml,
        ParsingOptions {
            allow_dtd: false,
            nodes_limit: MAX_NODES,
            ..Default::default()
        },
    )
    .map_err(|e| match e {
        roxmltree::Error::NodesLimitReached => Error::Limit,
        _ => Error::InvalidXml,
    })?;
    check_nodes(&doc)?;
    Ok(doc)
}

// roxmltree reserves from raw delimiters and recursively parses elements.
// Consume the entire opener before looking for a terminator, so e.g. <!-->
// cannot expose apparent closing tags inside a comment.
fn preflight(xml: &str) -> Result<()> {
    if xml.len() > MAX_XML_BYTES
        || xml.matches('<').count() > MAX_NODES as usize
        || xml.matches('=').count() > 65_536
        || xml.matches("xmlns").count() > 128
    {
        return Err(Error::Limit);
    }
    if xml.chars().any(|c| !xml_space(c) && forbidden(c)) {
        return Err(Error::InvalidXml);
    }
    let mut rest = xml;
    let mut depth = 0usize;
    while let Some((_, tag)) = rest.split_once('<') {
        if let Some(comment) = tag.strip_prefix("!--") {
            rest = comment.split_once("-->").ok_or(Error::InvalidXml)?.1;
            continue;
        }
        if let Some(cdata) = tag.strip_prefix("![CDATA[") {
            rest = cdata.split_once("]]>").ok_or(Error::InvalidXml)?.1;
            continue;
        }
        if let Some(instruction) = tag.strip_prefix('?') {
            rest = instruction.split_once("?>").ok_or(Error::InvalidXml)?.1;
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
        if header.len() > 16_384 || header.matches('=').count() > 128 {
            return Err(Error::Limit);
        }
        if header.starts_with('/') {
            depth = depth.checked_sub(1).ok_or(Error::InvalidXml)?;
        } else if depth >= MAX_XML_DEPTH {
            return Err(Error::Limit);
        } else if !header.ends_with('/') {
            depth = depth.checked_add(1).ok_or(Error::Limit)?;
        }
    }
    if depth != 0 {
        return Err(Error::InvalidXml);
    }
    Ok(())
}

fn xml_space(c: char) -> bool {
    matches!(c, ' ' | '\r' | '\n' | '\t')
}

fn forbidden(c: char) -> bool {
    c.is_control()
        || matches!(c, '\u{061c}' | '\u{200e}' | '\u{200f}' | '\u{2028}'..='\u{202e}' | '\u{2066}'..='\u{206f}')
}

fn check_nodes(doc: &Document<'_>) -> Result<()> {
    for n in doc.descendants() {
        if n.is_pi() || (n.is_text() && n.text().is_some_and(|s| !s.chars().all(xml_space))) {
            return Err(Error::UnsupportedMarkup);
        }
        if !n.is_element() {
            continue;
        }
        // ancestors() includes the element itself. Ignore the synthetic root.
        if n.ancestors().filter(Node::is_element).count() > MAX_XML_DEPTH
            || n.tag_name().name().len() > 128
        {
            return Err(Error::Limit);
        }
        if n.tag_name().namespace() != Some(W) {
            return Err(Error::UnsupportedMarkup);
        }
        check_namespaces(n)?;
        for a in n.attributes() {
            if a.name().len() > 128 || a.value().len() > 4096 {
                return Err(Error::Limit);
            }
            // XML normalizes literal tabs and line breaks to spaces. Check
            // both the source and the decoded value (character references).
            let raw = doc
                .input_text()
                .get(a.range_value())
                .ok_or(Error::InvalidXml)?;
            if a.namespace() != Some(W)
                || raw.chars().any(char::is_control)
                || a.value().chars().any(forbidden)
            {
                return Err(Error::UnsupportedMarkup);
            }
        }
    }
    Ok(())
}

// Namespace declarations are separate from attributes. Check decoded URIs
// only at declaration sites to avoid rescanning them for every descendant.
fn check_namespaces(n: Node<'_, '_>) -> Result<()> {
    let header = n
        .document()
        .input_text()
        .get(n.range())
        .and_then(crate::model::tag_header)
        .ok_or(Error::InvalidXml)?;
    if !header.contains("xmlns") {
        return Ok(());
    }
    let mut default_seen = false;
    for ns in n.namespaces() {
        if ns.uri().len() > 4096 || ns.name().is_some_and(|s| s.len() > 128) {
            return Err(Error::Limit);
        }
        if ns.uri().chars().any(|c| forbidden(c) || c.is_whitespace()) {
            return Err(Error::UnsupportedMarkup);
        }
        match ns.name() {
            Some("xmlns") => return Err(Error::InvalidXml),
            Some(_) if ns.uri().is_empty() => return Err(Error::InvalidXml),
            None if default_seen => return Err(Error::InvalidXml),
            None => default_seen = true,
            _ => {}
        }
    }
    Ok(())
}

fn number(n: Node<'_, '_>, name: &str) -> Result<u32> {
    let value = n.attribute((W, name)).ok_or(Error::InvalidNumber)?;
    if n.attributes().len() != 1 || !value.bytes().all(|b| b.is_ascii_digit()) {
        return Err(Error::InvalidNumber);
    }
    value.parse().map_err(|_| Error::InvalidNumber)
}

fn numeric_leaf(n: Node<'_, '_>) -> Result<u32> {
    if n.first_element_child().is_some() {
        return Err(Error::UnsupportedMarkup);
    }
    number(n, "val")
}

fn level_index(n: Node<'_, '_>) -> Result<usize> {
    usize::try_from(number(n, "ilvl")?)
        .ok()
        .filter(|&index| index <= MAX_LEVEL)
        .ok_or(Error::InvalidLevel)
}

fn mark_level(n: Node<'_, '_>, seen: &mut Levels) -> Result<usize> {
    let index = level_index(n)?;
    let slot = seen.get_mut(index).ok_or(Error::InvalidLevel)?;
    if *slot {
        return Err(Error::InvalidLevel);
    }
    *slot = true;
    Ok(index)
}

fn definition(n: Node<'_, '_>, report: &mut Report) -> Result<Levels> {
    let mut levels = Levels::default();
    for child in n.children().filter(Node::is_element) {
        match child.tag_name().name() {
            "lvl" => {
                let index = mark_level(child, &mut levels)?;
                check_level(child, index)?;
                report.max_level = report.max_level.max(Some(index));
                report.levels = report.levels.checked_add(1).ok_or(Error::Limit)?;
            }
            "nsid" | "multiLevelType" | "tmpl" | "name" => {
                singleton(child)?;
                value_leaf(child)?;
            }
            _ => return Err(Error::UnsupportedMarkup),
        }
    }
    if !levels.contains(&true) {
        return Err(Error::InvalidLevel);
    }
    Ok(levels)
}

fn check_override(n: Node<'_, '_>, index: usize) -> Result<()> {
    let mut start = false;
    let mut replacement = false;
    for child in n.children().filter(Node::is_element) {
        match child.tag_name().name() {
            "startOverride" if !start => {
                numeric_leaf(child)?;
                start = true;
            }
            "lvl" if !replacement && level_index(child)? == index => {
                check_level(child, index)?;
                replacement = true;
            }
            _ => return Err(Error::InvalidOverride),
        }
    }
    if !start && !replacement {
        return Err(Error::InvalidOverride);
    }
    Ok(())
}

fn value_leaf(n: Node<'_, '_>) -> Result<()> {
    if n.first_element_child().is_some()
        || n.attributes().len() != 1
        || !n.has_attribute((W, "val"))
    {
        return Err(Error::UnsupportedMarkup);
    }
    Ok(())
}

// Only a fixed set of properties can occur once per definition or level.
fn singleton(n: Node<'_, '_>) -> Result<()> {
    if n.prev_siblings()
        .skip(1)
        .any(|p| p.has_tag_name(n.tag_name()))
    {
        return Err(Error::UnsupportedMarkup);
    }
    Ok(())
}

fn check_level(n: Node<'_, '_>, index: usize) -> Result<()> {
    for child in n.children().filter(Node::is_element) {
        singleton(child)?;
        match child.tag_name().name() {
            "start" => {
                numeric_leaf(child)?;
            }
            "lvlRestart" => {
                if usize::try_from(numeric_leaf(child)?).map_err(|_| Error::InvalidLevel)? > index {
                    return Err(Error::InvalidLevel);
                }
            }
            "numFmt" | "pStyle" | "suff" | "lvlText" | "lvlJc" => value_leaf(child)?,
            "pPr" | "rPr" => check_formatting(child)?,
            _ => return Err(Error::UnsupportedMarkup),
        }
    }
    Ok(())
}

// Permit common passive list formatting without treating it as an opaque
// subtree in which another list, reference or level could hide.
fn check_formatting(n: Node<'_, '_>) -> Result<()> {
    for item in n.descendants().filter(Node::is_element) {
        if !matches!(
            item.tag_name().name(),
            "pPr"
                | "rPr"
                | "tabs"
                | "tab"
                | "ind"
                | "spacing"
                | "jc"
                | "rFonts"
                | "b"
                | "i"
                | "u"
                | "color"
                | "sz"
                | "szCs"
                | "lang"
                | "highlight"
        ) || item
            .attributes()
            .any(|a| matches!(a.name(), "numId" | "abstractNumId" | "ilvl"))
        {
            return Err(Error::UnsupportedMarkup);
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;
    use proptest::test_runner::RngSeed;

    const BASE: &str = "<w:abstractNum w:abstractNumId='0'><w:lvl w:ilvl='0'/></w:abstractNum>";
    const LIST: &str = "<w:num w:numId='1'><w:abstractNumId w:val='0'/></w:num>";

    fn part(content: &str) -> String {
        format!("<w:numbering xmlns:w='{W}'>{content}</w:numbering>")
    }

    fn pair(levels: &str, changes: &str) -> String {
        part(&format!(
            "<w:abstractNum w:abstractNumId='0'>{levels}</w:abstractNum>
             <w:num w:numId='1'><w:abstractNumId w:val='0'/>{changes}</w:num>"
        ))
    }

    #[test]
    fn forward_references_alternate_prefixes_and_sparse_levels() {
        assert_eq!(validate(&part("")), Ok(Report::default()));
        let xml = part(&format!(
            "{LIST}
             <w:num w:numId='2'><w:abstractNumId w:val='9'/>
               <w:lvlOverride w:ilvl='8'><w:startOverride w:val='3'/>
                 <w:lvl w:ilvl='8'><w:lvlText w:val='%9.'/></w:lvl>
               </w:lvlOverride>
             </w:num>
             <w:abstractNum w:abstractNumId='9'>
               <w:multiLevelType w:val='multilevel'/>
               <w:lvl w:ilvl='8'><w:start w:val='1'/><w:numFmt w:val='decimal'/>
                 <w:pPr><w:tabs><w:tab w:val='num' w:pos='720'/></w:tabs></w:pPr>
                 <w:rPr><w:rFonts w:ascii='Example'/></w:rPr>
               </w:lvl>
             </w:abstractNum>
             {BASE}<w:numIdMacAtCleanup w:val='3'/>"
        ))
        .replace("w:", "x:")
        .replace("xmlns:w", "xmlns:x");
        assert_eq!(
            validate(&format!("<?xml version='1.0'?>{xml}")),
            Ok(Report {
                lists: 2,
                levels: 2,
                overrides: 1,
                max_level: Some(8)
            })
        );
    }

    #[test]
    fn every_definition_and_instance_must_match_exactly_once() {
        let other = BASE.replace("Id='0'", "Id='2'");
        let duplicate_id = LIST
            .replace("val='0'", "val='2'")
            .replace("Id='1'", "Id='01'");
        let shared = LIST.replace("Id='1'", "Id='2'");
        for content in [
            BASE.to_owned(),
            LIST.to_owned(),
            format!("{BASE}{LIST}{other}"),
            format!("{BASE}{LIST}{other}{shared}"),
            format!("{BASE}{LIST}{other}{duplicate_id}"),
            format!("{BASE}{LIST}{}", BASE.replace("Id='0'", "Id='00'")),
            format!("{BASE}{}", LIST.replace("val='0'", "val='9'")),
            format!("{BASE}<w:num w:numId='1'/>"),
            format!(
                "{BASE}{}",
                LIST.replace("</w:num>", "<w:abstractNumId w:val='0'/></w:num>")
            ),
        ] {
            assert!(validate(&part(&content)).is_err());
        }
    }

    #[test]
    fn ids_are_qualified_unsigned_decimals_and_instance_ids_are_positive() {
        let xml = part(&format!("{BASE}{LIST}"));
        for bad in ["", "-1", "+1", " 1", "1 ", "1.0", "4294967296", "１"] {
            for (field, value) in [("abstractNumId", 0), ("numId", 1), ("val", 0), ("ilvl", 0)] {
                let invalid =
                    xml.replace(&format!("{field}='{value}'"), &format!("{field}='{bad}'"));
                assert!(validate(&invalid).is_err());
            }
        }
        for bad in [
            xml.replace("w:numId='1'", "w:numId='00'"),
            xml.replace("w:numId=", "numId="),
            xml.replace("w:abstractNumId=", "abstractNumId="),
            xml.replace("w:val=", "xmlns:x='urn:other' x:val="),
            xml.replace("w:ilvl=", "ilvl="),
            xml.replace("w:val=", "val='1' w:val="),
        ] {
            assert!(validate(&bad).is_err());
        }
    }

    #[test]
    fn levels_are_unique_per_definition_and_overrides_match_existing_slots() {
        let levels: String = (0..=MAX_LEVEL)
            .map(|i| format!("<w:lvl w:ilvl='{i}'/>"))
            .collect();
        assert_eq!(validate(&pair(&levels, "")).unwrap().levels, 9);
        let base = "<w:lvl w:ilvl='0'/>";
        let change = "<w:lvlOverride w:ilvl='0'><w:startOverride w:val='1'/></w:lvlOverride>";
        for invalid in [
            "",
            "<w:lvl/>",
            "<w:lvl w:ilvl='9'/>",
            "<w:lvl w:ilvl='0'/><w:lvl w:ilvl='00'/>",
            "<w:lvl w:ilvl='0'><w:lvl w:ilvl='1'/></w:lvl>",
            "<w:lvl w:ilvl='0'><w:lvlRestart w:val='1'/></w:lvl>",
            "<w:lvl w:ilvl='0'><w:pPr><w:lvl w:ilvl='9'/></w:pPr></w:lvl>",
        ] {
            assert!(validate(&pair(invalid, "")).is_err());
        }
        for invalid in [
            change.repeat(2),
            change.replace("ilvl='0'", "ilvl='1'"),
            change.replace("ilvl='0'", "ilvl='9'"),
            change.replace("val='1'", "val='-1'"),
            "<w:lvlOverride w:ilvl='0'/>".into(),
            "<w:lvlOverride w:ilvl='0'><w:lvl w:ilvl='1'/></w:lvlOverride>".into(),
            "<w:lvlOverride w:ilvl='0'><w:lvl w:ilvl='9'/></w:lvlOverride>".into(),
            "<w:lvlOverride w:ilvl='0'><w:lvl w:ilvl='0'/><w:lvl w:ilvl='0'/></w:lvlOverride>"
                .into(),
        ] {
            assert!(validate(&pair(base, &invalid)).is_err());
        }
    }

    #[test]
    fn repeated_properties_and_ambiguous_namespace_declarations_are_refused() {
        for bad in [
            "<w:name w:val='a'/><w:name w:val='b'/><w:lvl w:ilvl='0'/>",
            "<w:lvl w:ilvl='1'><w:lvlRestart w:val='0'/><w:lvlRestart w:val='1'/></w:lvl>",
            "<w:lvl w:ilvl='0' xmlns:x='urn:&#x202e;'/>",
            "<w:lvl w:ilvl='0' xmlns='urn:a' xmlns='urn:b'/>",
            "<w:lvl w:ilvl='0' xmlns:xmlns='urn:reserved'/>",
        ] {
            assert!(validate(&pair(bad, "")).is_err());
        }
    }

    #[test]
    fn rejects_foreign_hidden_and_active_markup() {
        let xml = part(&format!("{BASE}{LIST}"));
        for bad in [
            xml.replace(W, "urn:other"),
            xml.replace("w:numbering", "w:document"),
            xml.replace("<w:num ", "<w:num xmlns:w='urn:other' "),
            xml.replace("<w:lvl ", "<w:numStyleLink w:val='x'/><w:lvl "),
            xml.replace("w:val='0'/>", "w:val='0'><w:num/></w:abstractNumId>"),
            format!("<!DOCTYPE numbering>{xml}"),
            part("<?run task?>"),
            part("<![CDATA[unexpected]]>"),
            part("<w:wrapper/>"),
            part("<w:num>"),
        ] {
            assert!(validate(&bad).is_err());
        }
    }

    #[test]
    fn unsafe_characters_are_refused_before_and_after_xml_normalization() {
        for bad in [
            "\t", "\r", "\n", "\u{7f}", "\u{85}", "\u{061c}", "\u{200e}", "\u{200f}", "\u{2028}",
            "\u{2029}", "\u{202e}", "\u{2066}", "\u{2069}", "&#9;", "&#13;", "&#x2028;",
            "&#x2029;", "&#x202e;", "&#x2067;",
        ] {
            let level = format!("<w:lvl w:ilvl='0'><w:lvlText w:val='a{bad}b'/></w:lvl>");
            assert!(validate(&pair(&level, "")).is_err());
        }
    }

    #[test]
    fn opening_delimiters_never_supply_terminators() {
        for fragment in ["<!-->", "<!--->", "<![CDATA[", "<?>"] {
            assert_eq!(preflight(&part(fragment)), Err(Error::InvalidXml));
        }
        assert!(validate(&part("<!-->--><!--->--><![CDATA[ ]]>")).is_ok());
        let open = "<w:pPr>".repeat(40);
        let close = "</w:pPr>".repeat(40);
        for (start, end) in [("<!-->", "-->"), ("<![CDATA[", "]]>"), ("<?p ", "?>")] {
            let xml = part(&format!(
                "{open}{start}{close}{end}{open}{close}{start}{open}{end}{close}"
            ));
            assert_eq!(preflight(&xml), Err(Error::Limit));
            assert_eq!(validate(&xml), Err(Error::Limit));
        }
    }

    #[test]
    fn scanner_and_tree_independently_count_root_and_empty_leaf() {
        for (depth, expected) in [
            (MAX_XML_DEPTH - 2, Ok(())),
            (MAX_XML_DEPTH - 1, Err(Error::Limit)),
        ] {
            let xml = part(&format!(
                "{}<w:b/>{}",
                "<w:pPr w:val='>'><!-- </w:pPr> -->".repeat(depth),
                "</w:pPr>".repeat(depth)
            ));
            assert_eq!(preflight(&xml), expected);
            let doc = Document::parse(&xml).unwrap();
            assert_eq!(check_nodes(&doc), expected);
        }
    }

    #[test]
    fn byte_and_node_limits_are_inclusive_and_count_non_elements() {
        let mut xml = part("");
        xml.push_str(&" ".repeat(MAX_XML_BYTES - xml.len()));
        assert!(validate(&xml).is_ok());
        xml.push(' ');
        assert_eq!(validate(&xml), Err(Error::Limit));

        // Each comment and its following whitespace contribute separate nodes.
        let pairs = "<!----> ".repeat((MAX_NODES as usize - 2) / 2);
        assert!(validate(&part(&pairs)).is_ok());
        let extra = part(&(pairs + "<!---->"));
        assert!(preflight(&extra).is_ok());
        assert_eq!(validate(&extra), Err(Error::Limit));
        for flood in [
            "<".repeat(MAX_NODES as usize + 1),
            "=".repeat(65_537),
            "xmlns".repeat(129),
        ] {
            assert_eq!(validate(&flood), Err(Error::Limit));
        }
    }

    #[test]
    fn list_budget_is_per_part() {
        let entry = |i: usize| {
            format!(
                "<w:abstractNum w:abstractNumId='{i}'><w:lvl w:ilvl='8'/></w:abstractNum>
             <w:num w:numId='{i}'><w:abstractNumId w:val='{i}'/></w:num>"
            )
        };
        let mut content: String = (1..=MAX_LISTS).map(entry).collect();
        assert_eq!(validate(&part(&content)).unwrap().lists, MAX_LISTS);
        content.push_str(&entry(MAX_LISTS + 1));
        assert_eq!(validate(&part(&content)), Err(Error::Limit));
    }

    #[test]
    fn errors_do_not_disclose_input() {
        for xml in [
            part("<w:privateMarker/>"),
            part("<w:abstractNum w:abstractNumId='privateMarker'/>"),
            part("<w:privateMarker>"),
            part("privateMarker"),
        ] {
            let error = validate(&xml).unwrap_err();
            assert!(!format!("{error} {error:?}").contains("privateMarker"));
            assert!(std::error::Error::source(&error).is_none());
        }
    }

    proptest! {
        #![proptest_config(ProptestConfig {
            cases: 256,
            max_shrink_iters: 1024,
            failure_persistence: None,
            rng_seed: RngSeed::Fixed(0x5E71_0044_0000_0004),
            ..ProptestConfig::default()
        })]

        #[test]
        fn decimal_aliases_do_not_create_new_levels(a in 0u8..12, b in 0u8..12) {
            let levels = format!("<w:lvl w:ilvl='{a}'/><w:lvl w:ilvl='0{b}'/>");
            prop_assert_eq!(validate(&pair(&levels, "")).is_ok(), a <= 8 && b <= 8 && a != b);
        }
    }
}
