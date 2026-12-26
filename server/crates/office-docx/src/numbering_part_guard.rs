//! Read-only validation of an unpacked WordprocessingML numbering part.
//!
//! Definitions can be unused, shared or referenced before declaration. Sparse
//! levels are allowed. Overrides must select an existing level. This guard
//! accepts passive formatting and rejects picture bullets, style indirection
//! and alternate content. It does not compute labels or resolve styles.

#![forbid(unsafe_code)]

use std::collections::{HashMap, HashSet};

use roxmltree::{Document, Node, ParsingOptions};

use crate::numbering_depth_cap::MAX_LISTS;
pub use crate::numbering_depth_cap::{
    MAX_LEVEL as MAX_ILVL, MAX_NODES, MAX_XML_BYTES, MAX_XML_DEPTH,
};
use crate::package::WML_NS as W;

pub const MAX_ABSTRACT_NUMS: usize = MAX_LISTS;
pub const MAX_NUMS: usize = MAX_LISTS;
/// A single part-wide budget for original and replacement w:lvl elements.
pub const MAX_LEVELS: usize = MAX_ABSTRACT_NUMS * (MAX_ILVL + 1);
/// Inclusive policy limit for both w:start and w:startOverride.
pub const MAX_START: u32 = 32_767;

const XML_S: [char; 4] = [' ', '\t', '\r', '\n'];
const MC: &str = "http://schemas.openxmlformats.org/markup-compatibility/2006";
const W15: &str = "http://schemas.microsoft.com/office/word/2012/wordml";
type Levels = [bool; MAX_ILVL + 1];
type Result<T> = std::result::Result<T, Error>;

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct Report {
    pub abstract_nums: usize,
    pub nums: usize,
    /// Includes replacement levels, but not start-only overrides.
    pub levels: usize,
    pub overrides: usize,
    /// Highest zero-based level index, or None for an empty part.
    pub max_ilvl: Option<usize>,
}

/// Input, identifiers and parser diagnostics never leave the guard.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    InvalidXml,
    Limit,
    UnsupportedMarkup,
    InvalidNumber,
    DuplicateId,
    InvalidReference,
    InvalidLevel,
    InvalidStart,
    InvalidOverride,
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "DOCX numbering part refused ({self:?})")
    }
}

impl std::error::Error for Error {}

/// Validate one complete UTF-8 word/numbering.xml. Abstract IDs are unsigned
/// decimals. Concrete IDs must be positive because zero cancels numbering.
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
        roxmltree::Error::NodesLimitReached => Error::Limit,
        _ => Error::InvalidXml,
    })?;
    check_nodes(&doc)?;
    let root = doc.root_element();
    if !root.has_tag_name((W, "numbering")) {
        return Err(Error::UnsupportedMarkup);
    }

    // Count before reserving. Collect every definition before resolving uses.
    let mut report = Report::default();
    let mut cleanup = false;
    for child in root.children().filter(Node::is_element) {
        match child.tag_name().name() {
            "abstractNum" => charge(&mut report.abstract_nums, MAX_ABSTRACT_NUMS)?,
            "num" => charge(&mut report.nums, MAX_NUMS)?,
            "numIdMacAtCleanup" if !cleanup => {
                numeric_leaf(child)?;
                cleanup = true;
            }
            _ => return Err(Error::UnsupportedMarkup),
        }
    }
    let mut definitions = HashMap::new();
    definitions
        .try_reserve(report.abstract_nums)
        .map_err(|_| Error::Limit)?;
    for node in root
        .children()
        .filter(|n| n.has_tag_name((W, "abstractNum")))
    {
        let id = number(node, "abstractNumId")?;
        let levels = definition(node, &mut report)?;
        if definitions.insert(id, levels).is_some() {
            return Err(Error::DuplicateId);
        }
    }

    let mut ids = HashSet::new();
    ids.try_reserve(report.nums).map_err(|_| Error::Limit)?;
    for node in root.children().filter(|n| n.has_tag_name((W, "num"))) {
        let id = number(node, "numId")?;
        if id == 0 {
            return Err(Error::InvalidNumber);
        }
        if !ids.insert(id) {
            return Err(Error::DuplicateId);
        }
        let mut children = node.children().filter(Node::is_element);
        let reference = children
            .next()
            .filter(|n| n.has_tag_name((W, "abstractNumId")))
            .ok_or(Error::InvalidReference)?;
        let levels = definitions
            .get(&numeric_leaf(reference)?)
            .ok_or(Error::InvalidReference)?;
        let mut seen = Levels::default();
        for change in children {
            if !change.has_tag_name((W, "lvlOverride")) {
                return Err(Error::InvalidOverride);
            }
            let index = mark_level(change, &mut seen)?;
            if levels.get(index) != Some(&true) {
                return Err(Error::InvalidOverride);
            }
            check_override(change, index, &mut report)?;
            charge(&mut report.overrides, MAX_NUMS * (MAX_ILVL + 1))?;
        }
    }
    Ok(report)
}

fn charge(count: &mut usize, limit: usize) -> Result<()> {
    *count = count
        .checked_add(1)
        .filter(|&n| n <= limit)
        .ok_or(Error::Limit)?;
    Ok(())
}

// roxmltree 0.21 only recognizes a literal space after "<?xml". Consume
// the declaration separately, allowing all XML 1.0 S and only UTF-8.
fn declaration(pi: &str) -> Result<()> {
    let mut rest = pi.strip_prefix("xml").ok_or(Error::UnsupportedMarkup)?;
    for name in ["version", "encoding", "standalone"] {
        let trimmed = rest.trim_start_matches(XML_S);
        if name != "version" && !trimmed.starts_with(name) {
            continue;
        }
        if trimmed.len() == rest.len() {
            return Err(Error::InvalidXml);
        }
        let mut value = trimmed
            .strip_prefix(name)
            .and_then(|s| s.trim_start_matches(XML_S).strip_prefix('='))
            .ok_or(Error::InvalidXml)?
            .trim_start_matches(XML_S)
            .chars();
        let quote = value
            .next()
            .filter(|c| matches!(c, '\'' | '"'))
            .ok_or(Error::InvalidXml)?;
        let (value, tail) = value.as_str().split_once(quote).ok_or(Error::InvalidXml)?;
        match name {
            "version" if value == "1.0" => {}
            "encoding" if value.eq_ignore_ascii_case("UTF-8") => {}
            "standalone" if matches!(value, "yes" | "no") => {}
            _ => return Err(Error::InvalidXml),
        }
        rest = tail;
    }
    if !rest.trim_start_matches(XML_S).is_empty() {
        return Err(Error::InvalidXml);
    }
    Ok(())
}

// Bound parser reservations and recursive descent before parsing. Opening
// delimiters must be consumed in full before searching for their terminators.
fn preflight(xml: &str) -> Result<&str> {
    if xml.len() > MAX_XML_BYTES
        || xml.matches('<').count() > MAX_NODES as usize
        || xml.matches('=').count() > 65_536
        || xml.matches("xmlns").count() > 128
    {
        return Err(Error::Limit);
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
            if rest.len() != xml.len() || !before.is_empty() {
                return Err(Error::UnsupportedMarkup);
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
        if header.len() > 16_384 || header.matches('=').count() > 128 {
            return Err(Error::Limit);
        }
        rest = tag
            .strip_prefix(header)
            .and_then(|s| s.strip_prefix('>'))
            .ok_or(Error::InvalidXml)?;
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
    Ok(content)
}

fn forbidden(c: char) -> bool {
    c.is_control()
        || matches!(c, '\u{ad}' | '\u{34f}' | '\u{61c}' | '\u{180e}'
        | '\u{200b}'..='\u{200f}' | '\u{2028}'..='\u{202e}' | '\u{2060}'..='\u{206f}'
        | '\u{feff}' | '\u{fffd}'..='\u{ffff}' | '\u{e0000}'..='\u{e007f}')
}

fn check_nodes(doc: &Document<'_>) -> Result<()> {
    let root = doc.root_element();
    for node in doc.descendants() {
        if node.is_pi()
            || (node.is_text()
                && node
                    .text()
                    .is_some_and(|s| !s.trim_matches(XML_S).is_empty()))
        {
            return Err(Error::UnsupportedMarkup);
        }
        if !node.is_element() {
            continue;
        }
        // ancestors() includes this element, even for a self-closing leaf.
        if node.ancestors().filter(Node::is_element).count() > MAX_XML_DEPTH
            || node.tag_name().name().len() > 128
        {
            return Err(Error::Limit);
        }
        if node.tag_name().namespace() != Some(W) {
            return Err(Error::UnsupportedMarkup);
        }
        // Namespace declarations are separate from attributes. Avoid checking
        // all inherited bindings at every descendant.
        let header = doc
            .input_text()
            .get(node.range())
            .and_then(crate::model::tag_header)
            .ok_or(Error::InvalidXml)?;
        if header.contains("xmlns") {
            let mut default_seen = false;
            for ns in node.namespaces() {
                if ns.name().is_some_and(|p| p.len() > 128 || p == "xmlns")
                    || ns.uri().is_empty()
                    || ns.uri().len() > 4096
                    || ns.uri().chars().any(|c| forbidden(c) || c.is_whitespace())
                    || (ns.name().is_none() && default_seen)
                {
                    return Err(Error::InvalidXml);
                }
                default_seen |= ns.name().is_none();
            }
        }
        for attr in node.attributes() {
            // Literal line breaks and tabs normalize to spaces. Inspect both
            // the source and the decoded value, including character references.
            let raw = doc
                .input_text()
                .get(attr.range_value())
                .ok_or(Error::InvalidXml)?;
            if attr.name().len() > 128 || raw.len() > 4096 {
                return Err(Error::Limit);
            }
            if raw.contains(['\t', '\r', '\n']) || attr.value().chars().any(forbidden) {
                return Err(Error::UnsupportedMarkup);
            }
            if node == root {
                if attr.namespace() != Some(MC)
                    || attr.name() != "Ignorable"
                    || attr
                        .value()
                        .split_ascii_whitespace()
                        .any(|p| matches!(root.lookup_namespace_uri(Some(p)), None | Some(W)))
                {
                    return Err(Error::UnsupportedMarkup);
                }
            } else if attr.namespace() != Some(W)
                && !(node.has_tag_name((W, "abstractNum"))
                    && attr.namespace() == Some(W15)
                    && attr.name() == "restartNumberingAfterBreak"
                    && matches!(attr.value(), "0" | "1" | "true" | "false" | "on" | "off"))
            {
                return Err(Error::UnsupportedMarkup);
            }
        }
    }
    Ok(())
}

fn number(node: Node<'_, '_>, name: &str) -> Result<u32> {
    for a in node.attributes() {
        if a.name() == name || a.namespace() == Some(W15) {
            continue;
        }
        if !node.has_tag_name((W, "lvl")) || !matches!(a.name(), "tplc" | "tentative") {
            return Err(Error::UnsupportedMarkup);
        }
    }
    node.attribute((W, name))
        .filter(|s| s.len() <= 10 && s.bytes().all(|b| b.is_ascii_digit()))
        .and_then(|s| s.parse().ok())
        .ok_or(Error::InvalidNumber)
}

fn numeric_leaf(node: Node<'_, '_>) -> Result<u32> {
    if node.first_element_child().is_some() {
        return Err(Error::UnsupportedMarkup);
    }
    number(node, "val")
}

fn check_start(node: Node<'_, '_>) -> Result<()> {
    if numeric_leaf(node)? > MAX_START {
        return Err(Error::InvalidStart);
    }
    Ok(())
}

fn index(node: Node<'_, '_>) -> Result<usize> {
    usize::try_from(number(node, "ilvl")?)
        .ok()
        .filter(|&i| i <= MAX_ILVL)
        .ok_or(Error::InvalidLevel)
}

fn mark_level(node: Node<'_, '_>, seen: &mut Levels) -> Result<usize> {
    let i = index(node)?;
    let slot = seen.get_mut(i).ok_or(Error::InvalidLevel)?;
    if *slot {
        return Err(Error::InvalidLevel);
    }
    *slot = true;
    Ok(i)
}

fn definition(node: Node<'_, '_>, report: &mut Report) -> Result<Levels> {
    let mut levels = Levels::default();
    for child in node.children().filter(Node::is_element) {
        match child.tag_name().name() {
            "lvl" => check_level(child, mark_level(child, &mut levels)?, report)?,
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

fn check_override(node: Node<'_, '_>, i: usize, report: &mut Report) -> Result<()> {
    let mut start = false;
    let mut replacement = false;
    for child in node.children().filter(Node::is_element) {
        match child.tag_name().name() {
            "startOverride" if !start && !replacement => {
                check_start(child)?;
                start = true;
            }
            "lvl" if !replacement && index(child)? == i => {
                check_level(child, i, report)?;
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

// Called only for a fixed set of single-valued properties in a definition
// or level, never across the unbounded sequence of definitions.
fn singleton(node: Node<'_, '_>) -> Result<()> {
    if node
        .prev_siblings()
        .skip(1)
        .any(|p| p.has_tag_name(node.tag_name()))
    {
        return Err(Error::UnsupportedMarkup);
    }
    Ok(())
}

fn value_leaf(node: Node<'_, '_>) -> Result<()> {
    let value = node.attribute((W, "val")).ok_or(Error::UnsupportedMarkup)?;
    if node.first_element_child().is_some()
        || node.attributes().len() != 1
        || (node.tag_name().name() != "lvlText" && !crate::model::is_attr_safe(value))
    {
        return Err(Error::UnsupportedMarkup);
    }
    Ok(())
}

fn check_level(node: Node<'_, '_>, i: usize, report: &mut Report) -> Result<()> {
    charge(&mut report.levels, MAX_LEVELS)?;
    report.max_ilvl = report.max_ilvl.max(Some(i));
    for child in node.children().filter(Node::is_element) {
        singleton(child)?;
        match child.tag_name().name() {
            "start" => check_start(child)?,
            "lvlRestart" => {
                if usize::try_from(numeric_leaf(child)?).map_err(|_| Error::InvalidLevel)? > i {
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

// No opaque subtrees in which another definition, level or reference could hide.
fn check_formatting(group: Node<'_, '_>) -> Result<()> {
    for node in group.descendants().filter(Node::is_element) {
        if node
            .attributes()
            .any(|a| matches!(a.name(), "ilvl" | "numId" | "abstractNumId"))
        {
            return Err(Error::UnsupportedMarkup);
        }
        if node == group {
            continue;
        }
        let parent = node.parent_element().ok_or(Error::UnsupportedMarkup)?;
        match (parent.tag_name().name(), node.tag_name().name()) {
            ("pPr", "tabs" | "ind" | "spacing" | "jc")
            | ("tabs", "tab")
            | (
                "rPr",
                "rFonts" | "b" | "i" | "u" | "color" | "sz" | "szCs" | "lang" | "highlight",
            ) => {}
            _ => return Err(Error::UnsupportedMarkup),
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
    const START: &str = "<w:lvlOverride w:ilvl='0'><w:startOverride w:val='0'/></w:lvlOverride>";

    fn part(children: &str) -> String {
        format!("<w:numbering xmlns:w='{W}'>{children}</w:numbering>")
    }

    fn pair(levels: &str, changes: &str) -> String {
        part(&format!(
            "<w:abstractNum w:abstractNumId='0'>{levels}</w:abstractNum>
             <w:num w:numId='1'><w:abstractNumId w:val='0'/>{changes}</w:num>"
        ))
    }

    #[test]
    fn counts_shared_forward_and_unused_definitions_and_replacements() {
        assert_eq!(validate(&part("")), Ok(Report::default()));
        let xml = format!(
            "<x:numbering xmlns:x='{W}' xmlns:mc='{MC}' xmlns:w15='{W15}' mc:Ignorable='w15'>
             <x:num x:numId='2'><x:abstractNumId x:val='02'/>
               <x:lvlOverride x:ilvl='8'><x:startOverride x:val='{MAX_START}'/>
                 <x:lvl x:ilvl='8'><x:start x:val='0'/></x:lvl>
               </x:lvlOverride>
             </x:num>
             <x:abstractNum x:abstractNumId='2' w15:restartNumberingAfterBreak='1'>
               <x:multiLevelType x:val='multilevel'/>
               <x:lvl x:ilvl='8' x:tplc='00112233'>
                 <x:start x:val='{MAX_START}'/><x:numFmt x:val='decimal'/>
                 <x:lvlRestart x:val='8'/><x:lvlText x:val='%9. >'/>
                 <x:pPr><x:tabs><x:tab x:val='num' x:pos='360'/></x:tabs></x:pPr>
                 <x:rPr><x:b/></x:rPr>
               </x:lvl>
             </x:abstractNum>
             <x:abstractNum x:abstractNumId='0'><x:lvl x:ilvl='0'/></x:abstractNum>
             <x:num x:numId='3'><x:abstractNumId x:val='2'/></x:num>
             <x:numIdMacAtCleanup x:val='4'/></x:numbering>"
        );
        assert_eq!(
            validate(&xml),
            Ok(Report {
                abstract_nums: 2,
                nums: 2,
                levels: 3,
                overrides: 1,
                max_ilvl: Some(8),
            })
        );
    }

    #[test]
    fn ids_and_references_are_unambiguous() {
        for body in [
            format!("{BASE}{}", BASE.replace("Id='0'", "Id='00'")),
            format!("{BASE}{LIST}{}", LIST.replace("Id='1'", "Id='01'")),
            format!("{BASE}{}", LIST.replace("Id='1'", "Id='0'")),
            format!("{BASE}{}", LIST.replace("val='0'", "val='2'")),
            format!("{BASE}<w:num w:numId='1'/>"),
            format!("{BASE}<w:num w:numId='1'><w:abstractNumId w:val='0'/><w:abstractNumId w:val='0'/></w:num>"),
            LIST.to_owned(),
        ] {
            assert!(validate(&part(&body)).is_err());
        }
        let xml = part(&format!("{BASE}{LIST}"));
        for bad in [
            "",
            " 1",
            "+1",
            "-1",
            "1.0",
            "１",
            "4294967296",
            "00000000000",
        ] {
            for field in ["abstractNumId='0'", "numId='1'", "ilvl='0'", "val='0'"] {
                let (name, _) = field.split_once('=').unwrap();
                assert!(validate(&xml.replace(field, &format!("{name}='{bad}'"))).is_err());
            }
        }
    }

    #[test]
    fn sparse_levels_and_overrides_must_identify_unique_existing_slots() {
        let level = "<w:lvl w:ilvl='0'/>";
        let report = validate(&pair(level, START)).unwrap();
        assert_eq!((report.levels, report.overrides), (1, 1));
        for invalid in [
            "",
            "<w:lvl/>",
            "<w:lvl w:ilvl='9'/>",
            "<w:lvl w:ilvl='0'/><w:lvl w:ilvl='00'/>",
            "<w:lvl w:ilvl='0'><w:lvl w:ilvl='1'/></w:lvl>",
            "<w:lvl w:ilvl='0'><w:lvlRestart w:val='1'/></w:lvl>",
            "<w:lvl w:ilvl='0'><w:start w:val='1'/><w:start w:val='2'/></w:lvl>",
        ] {
            assert!(validate(&pair(invalid, "")).is_err());
        }
        for change in [
            START.repeat(2),
            START.replace("ilvl='0'", "ilvl='1'"),
            START.replace("ilvl='0'", "ilvl='9'"),
            START.replace(
                "</w:lvlOverride>",
                "<w:startOverride w:val='1'/></w:lvlOverride>",
            ),
            "<w:lvlOverride w:ilvl='0'/>".into(),
            "<w:lvlOverride w:ilvl='0'><w:lvl w:ilvl='1'/></w:lvlOverride>".into(),
            "<w:lvlOverride w:ilvl='0'><w:lvl w:ilvl='0'/><w:lvl w:ilvl='0'/></w:lvlOverride>"
                .into(),
        ] {
            assert!(validate(&pair(level, &change)).is_err());
        }
    }

    #[test]
    fn bounds_all_start_values() {
        for bad in ["-1", "+1", "32768", "4294967295", "4294967296", "1 ", ""] {
            let level = format!("<w:lvl w:ilvl='0'><w:start w:val='{bad}'/></w:lvl>");
            let replacement = format!("<w:lvlOverride w:ilvl='0'>{level}</w:lvlOverride>");
            let change = START.replace("val='0'", &format!("val='{bad}'"));
            assert!(validate(&pair(&level, "")).is_err());
            for value in [replacement, change] {
                assert!(validate(&pair("<w:lvl w:ilvl='0'/>", &value)).is_err());
            }
        }
    }

    #[test]
    fn independent_part_limits_include_replacements() {
        let levels: String = (0..=MAX_ILVL)
            .map(|i| format!("<w:lvl w:ilvl='{i}'/>"))
            .collect();
        let defs: String = (0..MAX_ABSTRACT_NUMS)
            .map(|id| format!("<w:abstractNum w:abstractNumId='{id}'>{levels}</w:abstractNum>"))
            .collect();
        let report = validate(&part(&defs)).unwrap();
        assert_eq!(
            (report.abstract_nums, report.levels),
            (MAX_ABSTRACT_NUMS, MAX_LEVELS)
        );
        let extra = BASE.replace("Id='0'", &format!("Id='{MAX_ABSTRACT_NUMS}'"));
        assert_eq!(
            validate(&part(&format!("{defs}{extra}"))),
            Err(Error::Limit)
        );
        let replacement = LIST.replace(
            "</w:num>",
            "<w:lvlOverride w:ilvl='0'><w:lvl w:ilvl='0'/></w:lvlOverride></w:num>",
        );
        assert_eq!(
            validate(&part(&format!("{defs}{replacement}"))),
            Err(Error::Limit)
        );

        let mut nums = BASE.to_owned();
        for id in 1..=MAX_NUMS {
            nums.push_str(&LIST.replace("Id='1'", &format!("Id='{id}'")));
        }
        assert_eq!(validate(&part(&nums)).unwrap().nums, MAX_NUMS);
        nums.push_str(&LIST.replace("Id='1'", &format!("Id='{}'", MAX_NUMS + 1)));
        assert_eq!(validate(&part(&nums)), Err(Error::Limit));
    }

    #[test]
    fn declarations_use_xml_whitespace_and_require_utf8_xml_10() {
        let xml = part("<!-->--><![CDATA[ \t]]>");
        for space in XML_S {
            let decl = format!(
                "\u{feff}<?xml{space}version = '1.0'\nencoding=\"utf-8\" standalone='yes' ?>"
            );
            assert_eq!(validate(&format!("{decl}{xml}")), Ok(Report::default()));
        }
        for decl in [
            "<?xmlversion='1.0'?>",
            "<?xml version='1.1'?>",
            "<?xml version='1.0'encoding='UTF-8'?>",
            "<?xml version='1.0' encoding='UTF-16'?>",
            "<?xml version='1.0' standalone='maybe'?>",
            " <?xml version='1.0'?>",
            "<?xml version='1.0'?><?xml version='1.0'?>",
            "<?xml-stylesheet href='example'?>",
            "<!DOCTYPE numbering>",
        ] {
            assert!(validate(&format!("{decl}{xml}")).is_err());
        }
    }

    #[test]
    fn terminators_cannot_overlap_openers_or_hide_depth() {
        for fragment in ["<!-->", "<!--->", "<![CDATA[", "<?>"] {
            assert_eq!(preflight(&part(fragment)), Err(Error::InvalidXml));
        }
        let open = "<w:pPr>".repeat(40);
        let close = "</w:pPr>".repeat(40);
        for (start, end) in [("<!-->", "-->"), ("<![CDATA[", "]]>")] {
            let xml = part(&format!(
                "{open}{start}{close}{end}{open}{close}{start}{open}{end}{close}"
            ));
            assert_eq!(preflight(&xml), Err(Error::Limit));
        }
    }

    #[test]
    fn scanner_and_parsed_tree_independently_bound_root_through_empty_leaf() {
        for (depth, expected) in [
            (MAX_XML_DEPTH - 2, Ok(())),
            (MAX_XML_DEPTH - 1, Err(Error::Limit)),
        ] {
            let xml = part(&format!(
                "{}<w:b/>{}",
                "<w:pPr w:val='>'><!-- </w:pPr> -->".repeat(depth),
                "</w:pPr>".repeat(depth)
            ));
            assert_eq!(preflight(&xml).map(|_| ()), expected);
            assert_eq!(check_nodes(&Document::parse(&xml).unwrap()), expected);
        }
    }

    #[test]
    fn bounds_parser_work_before_admission() {
        let mut xml = part("");
        xml.push_str(&" ".repeat(MAX_XML_BYTES - xml.len()));
        assert!(validate(&xml).is_ok());
        xml.push(' ');
        assert_eq!(validate(&xml), Err(Error::Limit));
        for raw in [
            "<".repeat(MAX_NODES as usize + 1),
            "=".repeat(65_537),
            "xmlns".repeat(129),
            format!("<w:lvl {} />", " ".repeat(16_384)),
        ] {
            assert_eq!(preflight(&raw), Err(Error::Limit));
        }
        let comments = "<!----> ".repeat(MAX_NODES as usize / 2);
        assert_eq!(validate(&part(&comments)), Err(Error::Limit));
    }

    #[test]
    fn rejects_spoofed_or_hidden_markup_and_unsafe_metadata() {
        let xml = part(&format!("{BASE}{LIST}"));
        for bad in [
            xml.replace(W, "urn:wrong"),
            xml.replace("w:numbering", "w:document"),
            xml.replace("w:numId=", "numId="),
            xml.replace("w:val=", "xmlns:f='urn:other' f:val="),
            xml.replace("w:ilvl=", "ilvl="),
            xml.replace("<w:lvl ", "<w:lvl xmlns:w='urn:other' "),
            xml.replace("<w:lvl ", "<w:lvl xmlns:x='urn:&#x202e;' "),
            xml.replace("<w:lvl ", "<w:lvl xmlns='urn:a' xmlns='urn:b' "),
            xml.replace("<w:lvl ", "<w:numStyleLink w:val='s'/><w:lvl "),
            xml.replace(
                "<w:lvl w:ilvl='0'/>",
                "<w:lvl w:ilvl='0'><w:pPr><w:lvl w:ilvl='9'/></w:pPr></w:lvl>",
            ),
            part("<?run task?>"),
            part("<![CDATA[hidden]]>"),
            part("<w:wrapper/>"),
        ] {
            assert!(validate(&bad).is_err());
        }
        for bad in [
            "\t",
            "\r",
            "\n",
            "&#9;",
            "&#xAD;",
            "&#x34f;",
            "&#x61c;",
            "&#x180e;",
            "&#x200b;",
            "&#x2028;",
            "&#x2029;",
            "&#x202e;",
            "&#x2067;",
            "&#xfeff;",
            "&#xe0061;",
        ] {
            let level = format!("<w:lvl w:ilvl='0'><w:pStyle w:val='a{bad}b'/></w:lvl>");
            assert!(validate(&pair(&level, "")).is_err());
        }
    }

    #[test]
    fn errors_do_not_include_xml_or_identifiers() {
        for xml in [
            part("<w:privateMarker/>"),
            part("<w:num w:numId='privateMarker'/>"),
            part("<w:privateMarker></w:other>"),
            part("<w:num w:numId='1'><w:abstractNumId w:val='987654'/></w:num>"),
        ] {
            let err = validate(&xml).unwrap_err();
            let message = format!("{err} {err:?}");
            assert!(!message.contains("privateMarker") && !message.contains("987654"));
            assert!(std::error::Error::source(&err).is_none());
        }
    }

    proptest! {
        #![proptest_config(ProptestConfig {
            cases: 256,
            max_shrink_iters: 1024,
            failure_persistence: None,
            rng_seed: RngSeed::Fixed(0x5E71_0053_0000_0004),
            ..ProptestConfig::default()
        })]

        #[test]
        fn numeric_aliases_do_not_bypass_level_or_start_limits(a in 0u8..12, b in 0u8..12, start in any::<u16>()) {
            let levels = format!("<w:lvl w:ilvl='{a}'/><w:lvl w:ilvl='0{b}'><w:start w:val='{start}'/></w:lvl>");
            prop_assert_eq!(validate(&pair(&levels, "")).is_ok(), a <= 8 && b <= 8 && a != b && u32::from(start) <= MAX_START);
        }
    }
}
