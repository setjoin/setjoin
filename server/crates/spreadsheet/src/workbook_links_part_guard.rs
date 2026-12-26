//! Preflight the complete, uncompressed `xl/externalLinks/` inventory, including
//! unused parts and their relationship files, before a manual operation.
//! The caller owns ZIP admission, inventory completeness and the independent
//! workbook refresh flags. Rebuild policy and consent for each operation.
//! This guard never fetches a target, evaluates a cache or enables XLSX edits.

#![forbid(unsafe_code)]

use roxmltree::{Document, Node, ParsingOptions};

use crate::external_link_gate::{
    Entry, Inventory, RefreshFlags, MAX_APPROVALS, MAX_LINKS, MAX_TARGET_BYTES,
};
pub use crate::external_link_gate::{Policy, Source};
use crate::xml::{rel_id, start_tag_slice, MAIN_NS, REL_NS};
use crate::{validate_sheet_name, CellAddr, MAX_TEXT_UNITS};

const MAX_XML_DEPTH: usize = 16;
const MAX_XML_NODES: u32 = 100_000;
const MAX_PART_BYTES: usize = 2 * 1024 * 1024;
const LINK_TYPE: &str =
    "http://schemas.openxmlformats.org/officeDocument/2006/relationships/externalLinkPath";

/// Original ZIP member name and UTF-8 payload. Do not deduplicate entries.
#[derive(Clone, Copy)]
pub struct Part<'a> {
    pub name: &'a str,
    pub xml: &'a str,
}

/// Inclusive workbook totals. Each default can be lowered to a positive limit.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Limits {
    pub max_links: usize,
    pub max_xml_bytes: usize,
    pub max_cached_values: usize,
    pub max_cached_bytes: usize,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            max_links: MAX_LINKS,
            max_xml_bytes: 8 * 1024 * 1024,
            max_cached_values: 32_768,
            max_cached_bytes: 2 * 1024 * 1024,
        }
    }
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct Usage {
    pub links: usize,
    /// Includes the companion relationship documents.
    pub xml_bytes: usize,
    /// Charge every cached cell, including blanks.
    pub cached_values: usize,
    /// Decoded UTF-8 bytes across all value text and CDATA segments.
    pub cached_bytes: usize,
}

/// No parser diagnostics, target strings, identifiers or member names escape.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Refusal {
    InvalidLimits,
    BlockedByPolicy,
    TooManyLinks,
    XmlLimit,
    InvalidInventory,
    InvalidXml,
    UnsupportedLink,
    InvalidCache,
    TooManyCachedValues,
    CachedBytesExceeded,
}

use Refusal::*;

fn charge(total: &mut usize, amount: usize, max: usize, error: Refusal) -> Result<(), Refusal> {
    *total = total
        .checked_add(amount)
        .filter(|&n| n <= max)
        .ok_or(error)?;
    Ok(())
}

impl Limits {
    /// Pass all members in the link directory, including duplicates. Only
    /// canonical, paired externalBook parts with exactly trusted and consented
    /// HTTPS workbook targets can pass. DDE and OLE have no permitted mode.
    pub fn check(
        self,
        parts: &[Part<'_>],
        policy: Policy<'_>,
        consent: &[Source<'_>],
    ) -> Result<Usage, Refusal> {
        let hard = Self::default();
        for (value, max) in [
            (self.max_links, hard.max_links),
            (self.max_xml_bytes, hard.max_xml_bytes),
            (self.max_cached_values, hard.max_cached_values),
            (self.max_cached_bytes, hard.max_cached_bytes),
        ] {
            if !(1..=max).contains(&value) {
                return Err(InvalidLimits);
            }
        }
        if !parts.is_empty() && matches!(policy, Policy::BlockAll) {
            return Err(BlockedByPolicy);
        }
        if consent.len() > MAX_APPROVALS
            || matches!(policy, Policy::RequireConsent { trusted } if trusted.len() > MAX_APPROVALS)
        {
            return Err(BlockedByPolicy);
        }
        if parts.len() > self.max_links.checked_mul(2).ok_or(InvalidLimits)? {
            return Err(TooManyLinks);
        }

        let mut usage = Usage::default();
        let mut members = Vec::new();
        members
            .try_reserve_exact(parts.len())
            .map_err(|_| XmlLimit)?;
        for part in parts {
            if part.xml.len() > MAX_PART_BYTES {
                return Err(XmlLimit);
            }
            charge(
                &mut usage.xml_bytes,
                part.xml.len(),
                self.max_xml_bytes,
                XmlLimit,
            )?;
            let (number, is_rels) = member_key(part.name)?;
            if !is_rels {
                charge(&mut usage.links, 1, self.max_links, TooManyLinks)?;
            }
            members.push((number, is_rels, part.xml));
        }

        // A duplicate, orphan or unmatched suffix cannot form a unique pair.
        members.sort_unstable_by_key(|&(n, rels, _)| (n, rels));
        let mut previous = None;
        for pair in members.chunks(2) {
            let [(n, false, xml), (other, true, rels)] = pair else {
                return Err(InvalidInventory);
            };
            if n != other || previous == Some(n) {
                return Err(InvalidInventory);
            }
            previous = Some(n);
            let doc = parse(xml)?;
            let root = doc.root_element();
            container(root, MAIN_NS, "externalLink", &[])?;
            let book = only_child(root)?;
            if !book.has_tag_name((MAIN_NS, "externalBook")) || book.attributes().len() != 1 {
                return Err(UnsupportedLink);
            }
            let id = rel_id(book).ok_or(UnsupportedLink)?;
            check_relationship(rels, id, policy, consent)?;
            self.check_cache(book, &mut usage)?;
        }
        Ok(usage)
    }
}

fn member_key(name: &str) -> Result<(u32, bool), Refusal> {
    let tail = name
        .strip_prefix("xl/externalLinks/")
        .ok_or(InvalidInventory)?;
    let (stem, rels) = match tail.strip_prefix("_rels/") {
        Some(file) => (file.strip_suffix(".xml.rels"), true),
        None => (tail.strip_suffix(".xml"), false),
    };
    let digits = stem
        .and_then(|s| s.strip_prefix("externalLink"))
        .ok_or(InvalidInventory)?;
    if digits.len() > 10 || digits.starts_with('0') || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return Err(InvalidInventory);
    }
    Ok((digits.parse().map_err(|_| InvalidInventory)?, rels))
}

fn check_relationship(
    xml: &str,
    id: &str,
    policy: Policy<'_>,
    consent: &[Source<'_>],
) -> Result<(), Refusal> {
    let doc = parse(xml)?;
    let root = doc.root_element();
    container(root, REL_NS, "Relationships", &[])?;
    let rel = only_child(root)?;
    container(
        rel,
        REL_NS,
        "Relationship",
        &["Id", "Type", "TargetMode", "Target"],
    )?;
    if rel.children().any(|n| n.is_element())
        || id.len() > 64
        || !id.starts_with(|c: char| c.is_ascii_alphabetic() || c == '_')
        || !id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.'))
        || rel.attribute("Id") != Some(id)
        || rel.attribute("Type") != Some(LINK_TYPE)
        || rel.attribute("TargetMode") != Some("External")
    {
        return Err(UnsupportedLink);
    }
    let target = rel.attribute("Target").ok_or(UnsupportedLink)?;
    // The shared gate admits only literal ASCII HTTPS paths. Exclude IDNA
    // A-labels too, since this crate cannot verify their Unicode round trip.
    if target.len() > MAX_TARGET_BYTES
        || !target
            .strip_prefix("https://")
            .and_then(|s| s.split_once('/'))
            .is_some_and(|(host, _)| host.split('.').all(|label| !label.starts_with("xn--")))
    {
        return Err(UnsupportedLink);
    }
    let entry = Entry {
        source: Source::Workbook(target),
        refresh: RefreshFlags::default(),
    };
    policy
        .check(
            Inventory {
                complete: true,
                entries: &[entry],
            },
            consent,
        )
        .map_err(|_| BlockedByPolicy)
}

// roxmltree's unqualified attribute lookup also matches local names in
// foreign namespaces. Validate every attribute before reading any by name.
fn container(node: Node<'_, '_>, ns: &str, tag: &str, attrs: &[&str]) -> Result<(), Refusal> {
    if !node.has_tag_name((ns, tag))
        || node
            .attributes()
            .any(|a| a.namespace().is_some() || !attrs.contains(&a.name()))
    {
        return Err(UnsupportedLink);
    }
    Ok(())
}

fn only_child<'a, 'input>(node: Node<'a, 'input>) -> Result<Node<'a, 'input>, Refusal> {
    let mut children = node.children().filter(Node::is_element);
    let child = children.next().ok_or(UnsupportedLink)?;
    if children.next().is_some() {
        return Err(UnsupportedLink);
    }
    Ok(child)
}

fn sheet_count(names: Node<'_, '_>) -> Result<usize, Refusal> {
    container(names, MAIN_NS, "sheetNames", &[])?;
    let mut count = 0;
    for sheet in names.children().filter(Node::is_element) {
        container(sheet, MAIN_NS, "sheetName", &["val"])?;
        let name = sheet.attribute("val").ok_or(InvalidCache)?;
        if sheet.children().any(|n| n.is_element())
            || name.len() > 4 * 31
            || validate_sheet_name(name).is_err()
            || name.chars().any(|c| c == '|' || forbidden(c))
            // No second interpretation of SpreadsheetML _xHHHH_ escapes.
            || name.as_bytes().windows(7).any(|w| matches!(w,
                [b'_', b'x' | b'X', a, b, c, d, b'_']
                if [a,b,c,d].into_iter().all(u8::is_ascii_hexdigit)))
        {
            return Err(InvalidCache);
        }
        charge(&mut count, 1, 1024, InvalidCache)?;
    }
    if count == 0 {
        return Err(InvalidCache);
    }
    Ok(count)
}

fn index(node: Node<'_, '_>, attr: &str) -> Result<u32, Refusal> {
    let value = node.attribute(attr).ok_or(InvalidCache)?;
    if value.len() > 10 || !value.bytes().all(|b| b.is_ascii_digit()) {
        return Err(InvalidCache);
    }
    value.parse().map_err(|_| InvalidCache)
}

impl Limits {
    // Closed, formula-free subset. Defined names, compatibility wrappers
    // and extension lists could carry additional references.
    fn check_cache(self, book: Node<'_, '_>, usage: &mut Usage) -> Result<(), Refusal> {
        let mut children = book.children().filter(Node::is_element);
        let Some(names) = children.next() else {
            return Ok(());
        };
        let count = sheet_count(names)?;
        let Some(data) = children.next() else {
            return Ok(());
        };
        if children.next().is_some() {
            return Err(UnsupportedLink);
        }
        container(data, MAIN_NS, "sheetDataSet", &[])?;
        let mut last_sheet = None;
        for sheet in data.children().filter(Node::is_element) {
            container(sheet, MAIN_NS, "sheetData", &["sheetId"])?;
            let id = usize::try_from(index(sheet, "sheetId")?).map_err(|_| InvalidCache)?;
            if id >= count || last_sheet.is_some_and(|last| id <= last) {
                return Err(InvalidCache);
            }
            last_sheet = Some(id);
            let mut last_row = 0;
            for row in sheet.children().filter(Node::is_element) {
                container(row, MAIN_NS, "row", &["r"])?;
                let number = index(row, "r")?;
                if number <= last_row || number > CellAddr::MAX_ROW {
                    return Err(InvalidCache);
                }
                last_row = number;
                let mut column = 0;
                for cell in row.children().filter(Node::is_element) {
                    container(cell, MAIN_NS, "cell", &["r", "t"])?;
                    let addr = cell
                        .attribute("r")
                        .filter(|s| s.len() <= 10)
                        .ok_or(InvalidCache)?;
                    let addr = CellAddr::from_a1(addr).map_err(|_| InvalidCache)?;
                    if addr.row() != number || addr.column() <= column {
                        return Err(InvalidCache);
                    }
                    column = addr.column();
                    self.check_value(cell, usage)?;
                }
            }
        }
        Ok(())
    }

    fn check_value(self, cell: Node<'_, '_>, usage: &mut Usage) -> Result<(), Refusal> {
        charge(
            &mut usage.cached_values,
            1,
            self.max_cached_values,
            TooManyCachedValues,
        )?;
        if !matches!(
            cell.attribute("t"),
            None | Some("n" | "b" | "e" | "str" | "s")
        ) {
            return Err(InvalidCache);
        }
        if !cell.children().any(|n| n.is_element()) {
            return Ok(());
        }
        let value = only_child(cell)?;
        container(value, MAIN_NS, "v", &[])?;
        let mut units = 0;
        for child in value.children().filter(|n| !n.is_comment()) {
            let text = child
                .text()
                .filter(|_| child.is_text())
                .ok_or(InvalidCache)?;
            if text
                .chars()
                .any(|c| !matches!(c, '\t' | '\r' | '\n') && forbidden(c))
            {
                return Err(InvalidCache);
            }
            charge(
                &mut units,
                text.encode_utf16().count(),
                MAX_TEXT_UNITS,
                CachedBytesExceeded,
            )?;
            charge(
                &mut usage.cached_bytes,
                text.len(),
                self.max_cached_bytes,
                CachedBytesExceeded,
            )?;
        }
        Ok(())
    }
}

const XML_SPACE: [char; 4] = [' ', '\t', '\r', '\n'];

fn forbidden(c: char) -> bool {
    c.is_control()
        || matches!(c, '\u{00ad}' | '\u{034f}' | '\u{061c}' | '\u{115f}' | '\u{1160}'
            | '\u{180e}' | '\u{200b}'..='\u{200f}' | '\u{2028}'..='\u{202e}'
            | '\u{2060}'..='\u{206f}' | '\u{3164}' | '\u{fe00}'..='\u{fe0f}'
            | '\u{feff}' | '\u{ffa0}' | '\u{fffd}'..='\u{ffff}'
            | '\u{e0000}'..='\u{e007f}' | '\u{e0100}'..='\u{e0fff}')
}

fn check_header(mut header: &str) -> Result<(), Refusal> {
    if header.len() > 8192 {
        return Err(XmlLimit);
    }
    let mut remaining = 16usize;
    let mut default_seen = false;
    let mut xml_seen = false;
    while let Some((left, raw)) = header.split_once('=') {
        remaining = remaining.checked_sub(1).ok_or(XmlLimit)?;
        // roxmltree 0.21 treats any prefixed local name "xmlns" as a default
        // binding and does not enforce uniqueness for xmlns / xmlns:xml.
        match left.split_ascii_whitespace().next_back() {
            Some("xmlns") if !default_seen => default_seen = true,
            Some("xmlns:xml") if !xml_seen => xml_seen = true,
            Some("xmlns" | "xmlns:xml" | "xmlns:xmlns") => return Err(InvalidXml),
            Some(name) if name.ends_with(":xmlns") => return Err(InvalidXml),
            _ => {}
        }
        let quoted = raw.trim_start_matches(XML_SPACE);
        let quote = quoted
            .chars()
            .next()
            .filter(|c| matches!(c, '\'' | '"'))
            .ok_or(InvalidXml)?;
        let (value, tail) = quoted
            .strip_prefix(quote)
            .and_then(|s| s.split_once(quote))
            .ok_or(InvalidXml)?;
        if value.chars().any(forbidden) {
            return Err(InvalidXml);
        }
        header = tail;
    }
    Ok(())
}

// Consume the declaration separately. roxmltree only recognizes a literal
// space after "xml" and does not validate version or encoding values.
fn declaration(mut body: &str) -> Result<(), Refusal> {
    body = body.strip_prefix("xml").ok_or(InvalidXml)?;
    for key in ["version", "encoding", "standalone"] {
        let next = body.trim_start_matches(XML_SPACE);
        if key != "version" && !next.starts_with(key) {
            continue;
        }
        if next.len() == body.len() {
            return Err(InvalidXml);
        }
        let quoted = next
            .strip_prefix(key)
            .ok_or(InvalidXml)?
            .trim_start_matches(XML_SPACE)
            .strip_prefix('=')
            .ok_or(InvalidXml)?
            .trim_start_matches(XML_SPACE);
        let quote = quoted
            .chars()
            .next()
            .filter(|c| matches!(c, '\'' | '"'))
            .ok_or(InvalidXml)?;
        let (value, tail) = quoted
            .strip_prefix(quote)
            .and_then(|s| s.split_once(quote))
            .ok_or(InvalidXml)?;
        let valid = match key {
            "version" => value == "1.0",
            "encoding" => value.eq_ignore_ascii_case("UTF-8"),
            _ => matches!(value, "yes" | "no"),
        };
        if !valid {
            return Err(InvalidXml);
        }
        body = tail;
    }
    if !body.trim_matches(XML_SPACE).is_empty() {
        return Err(InvalidXml);
    }
    Ok(())
}

// Bound parser recursion and delimiter-based allocation before building a DOM.
// A terminator may never borrow any bytes from its opening delimiter.
fn preflight(xml: &str) -> Result<&str, Refusal> {
    if xml.len() > MAX_PART_BYTES
        || xml.matches('<').count() > MAX_XML_NODES as usize
        || xml.matches('=').count() > 100_000
        || xml.matches("xmlns").count() > 64
    {
        return Err(XmlLimit);
    }
    let xml = xml.strip_prefix('\u{feff}').unwrap_or(xml);
    if xml.chars().any(|c| !XML_SPACE.contains(&c) && forbidden(c)) {
        return Err(InvalidXml);
    }
    let mut document = xml;
    let mut rest = xml;
    let mut depth = 0usize;
    while let Some(start) = rest.find('<') {
        let tag = rest
            .get(start..)
            .and_then(|s| s.strip_prefix('<'))
            .ok_or(InvalidXml)?;
        let delimited = if let Some(body) = tag.strip_prefix("!--") {
            Some((body, "-->"))
        } else if let Some(body) = tag.strip_prefix("![CDATA[") {
            Some((body, "]]>"))
        } else {
            tag.strip_prefix('?').map(|body| (body, "?>"))
        };
        if let Some((body, end)) = delimited {
            let (content, tail) = body.split_once(end).ok_or(InvalidXml)?;
            if end == "?>" {
                if start != 0 || rest.len() != xml.len() {
                    return Err(InvalidXml);
                }
                declaration(content)?;
                document = tail;
            }
            rest = tail;
            continue;
        }
        if tag.starts_with('!') {
            return Err(InvalidXml);
        }
        let header = start_tag_slice(rest, start).ok_or(InvalidXml)?;
        check_header(header)?;
        rest = rest
            .get(start..)
            .and_then(|s| s.strip_prefix(header))
            .ok_or(InvalidXml)?;
        if header.starts_with("</") {
            depth = depth.checked_sub(1).ok_or(InvalidXml)?;
        } else if depth >= MAX_XML_DEPTH {
            return Err(XmlLimit);
        } else if !header.ends_with("/>") {
            depth = depth.checked_add(1).ok_or(XmlLimit)?;
        }
    }
    if depth != 0 || document.starts_with('\u{feff}') {
        return Err(InvalidXml);
    }
    Ok(document)
}

fn parse(xml: &str) -> Result<Document<'_>, Refusal> {
    let doc = Document::parse_with_options(
        preflight(xml)?,
        ParsingOptions {
            allow_dtd: false,
            nodes_limit: MAX_XML_NODES,
            entity_resolver: None,
        },
    )
    .map_err(|_| InvalidXml)?;
    check_tree(&doc)?;
    Ok(doc)
}

fn check_tree(doc: &Document<'_>) -> Result<(), Refusal> {
    for node in doc.descendants() {
        if node.is_element() {
            if node
                .ancestors()
                .filter(Node::is_element)
                .nth(MAX_XML_DEPTH)
                .is_some()
            {
                return Err(XmlLimit);
            }
            if start_tag_slice(doc.input_text(), node.range().start)
                .ok_or(InvalidXml)?
                .contains("xmlns")
            {
                for ns in node.namespaces() {
                    if ns.uri().is_empty()
                        || ns.name().is_some_and(|p| p == "xmlns" || p.len() > 128)
                        || ns.uri().chars().any(forbidden)
                    {
                        return Err(InvalidXml);
                    }
                }
            }
            for attr in node.attributes() {
                if attr.value().chars().any(forbidden) {
                    return Err(InvalidXml);
                }
            }
        }
        if node.is_pi()
            || (node.is_text()
                && !node
                    .parent_element()
                    .is_some_and(|p| p.has_tag_name((MAIN_NS, "v")))
                && node
                    .text()
                    .is_some_and(|s| !s.trim_matches(XML_SPACE).is_empty()))
        {
            return Err(InvalidXml);
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::xml::OFFICE_REL_NS;
    use proptest::prelude::*;
    use proptest::test_runner::RngSeed;

    const TARGET: &str = "https://books.example/Report.xlsx";
    const LINK: &str = "xl/externalLinks/externalLink1.xml";
    const RELS: &str = "xl/externalLinks/_rels/externalLink1.xml.rels";

    fn link(body: &str) -> String {
        format!("<externalLink xmlns='{MAIN_NS}' xmlns:r='{OFFICE_REL_NS}'>{body}</externalLink>")
    }

    fn book(cache: &str) -> String {
        link(&format!("<externalBook r:id='rId1'>{cache}</externalBook>"))
    }

    fn cache(cells: &str) -> String {
        book(&format!("<sheetNames><sheetName val='Data'/></sheetNames>\
            <sheetDataSet><sheetData sheetId='0'><row r='1'>{cells}</row></sheetData></sheetDataSet>"))
    }

    fn relationships(target: &str) -> String {
        format!(
            "<Relationships xmlns='{REL_NS}'><Relationship Id='rId1' Type='{LINK_TYPE}' \
            TargetMode='External' Target='{target}'/></Relationships>"
        )
    }

    fn pair<'a>(xml: &'a str, rels: &'a str) -> [Part<'a>; 2] {
        [
            Part { name: LINK, xml },
            Part {
                name: RELS,
                xml: rels,
            },
        ]
    }

    fn approved(limits: Limits, parts: &[Part<'_>], target: &str) -> Result<Usage, Refusal> {
        let sources = [Source::Workbook(target)];
        limits.check(
            parts,
            Policy::RequireConsent { trusted: &sources },
            &sources,
        )
    }

    fn check(xml: &str, rels: &str) -> Result<Usage, Refusal> {
        approved(Limits::default(), &pair(xml, rels), TARGET)
    }

    #[test]
    fn blocked_policy_refuses_presence_even_before_parsing() {
        let limits = Limits::default();
        let consent = [Source::Workbook(TARGET)];
        assert_eq!(
            limits.check(&[], Policy::default(), &[]),
            Ok(Usage::default())
        );
        let rels = relationships(TARGET);
        for xml in [
            book(""),
            link("<ddeLink/>"),
            link("<oleLink/>"),
            "<bad".into(),
        ] {
            assert_eq!(
                limits.check(&pair(&xml, &rels), Policy::BlockAll, &consent),
                Err(BlockedByPolicy)
            );
        }
        let xml = book("");
        let parts = pair(&xml, &rels);
        assert_eq!(
            limits.check(&parts, Policy::RequireConsent { trusted: &consent }, &[]),
            Err(BlockedByPolicy)
        );
        assert_eq!(
            limits.check(&parts, Policy::RequireConsent { trusted: &[] }, &consent),
            Err(BlockedByPolicy)
        );
        assert!(check(&xml, &rels).is_ok());
    }

    #[test]
    fn unsafe_sources_refused_even_with_exact_approval() {
        let xml = book("");
        for target in [
            r"\\server\share\private.xlsx",
            "//server/share/private.xlsx",
            "sMb://files.example/private.xlsx",
            "file:///private.xlsx",
            r"C:\private.xlsx",
            "app|topic!private",
            "http://files.example/private.xlsx",
            "https://xn--a.example/private.xlsx",
            "https://0x7f000001/private.xlsx",
            "https://files.example/%5cprivate.xlsx",
            "https://files.example/../private.xlsx",
            r"https://files.example/\private.xlsx",
            "https://files.example/private.xlsx?token",
        ] {
            let rels = relationships(target);
            for policy in [
                Policy::BlockAll,
                Policy::RequireConsent {
                    trusted: &[Source::Workbook(target)],
                },
            ] {
                let result = Limits::default().check(
                    &pair(&xml, &rels),
                    policy,
                    &[Source::Workbook(target)],
                );
                assert!(matches!(result, Err(BlockedByPolicy | UnsupportedLink)));
            }
        }
        let rels = relationships(TARGET);
        for body in [
            "<ddeLink/>",
            "<oleLink r:id='rId1'/>",
            "<externalBook id='rId1'/>",
            "<externalBook r:id='rId1'/><ddeLink/>",
            "<externalBook xmlns='foreign' r:id='rId1'/>",
            "<externalBook r:id='rId1'><definedNames/></externalBook>",
            "<extLst><oleLink/></extLst>",
        ] {
            assert!(check(&link(body), &rels).is_err());
        }
    }

    #[test]
    fn relationship_must_be_unique_external_and_bound_to_the_book() {
        let xml = book("");
        let rels = relationships(TARGET);
        for bad in [
            rels.replace("rId1", "other"),
            rels.replace("External", "Internal"),
            rels.replace(LINK_TYPE, "other"),
            rels.replace(REL_NS, "foreign"),
            rels.replace("Target=", "xmlns:x='foreign' x:Target="),
            rels.replace("</Relationships>", "<Relationship/></Relationships>"),
            relationships("&#x5c;&#x5c;server&#x5c;private.xlsx"),
            relationships("https://books.example/Other.xlsx"),
        ] {
            assert!(check(&xml, &bad).is_err());
        }
        assert_eq!(
            format!(
                "{:?}",
                check(&xml, &rels.replace("/>", " private='&hidden;'/>"))
            ),
            "Err(InvalidXml)"
        );
        assert_eq!(
            format!(
                "{:?}",
                check(&xml, &relationships(r"\\server\share\private.xlsx"))
            ),
            "Err(UnsupportedLink)"
        );
    }

    #[test]
    fn every_member_must_have_exactly_one_partner() {
        let xml = book("");
        let rels = relationships(TARGET);
        let [part, rel] = pair(&xml, &rels);
        for parts in [
            vec![part],
            vec![rel],
            vec![part, rel, part, rel],
            vec![part, part],
            vec![rel, rel],
        ] {
            assert_eq!(
                approved(Limits::default(), &parts, TARGET),
                Err(InvalidInventory)
            );
        }
        for name in [
            "xl/externalLinks/externalLink2.xml",
            "xl/externalLinks/externalLink01.xml",
            "xl/externalLinks/externalLink0.xml",
            "xl/externalLinks/externalLink4294967296.xml",
            "xl/externalLinks/../externalLink1.xml",
            "xl/externalLinks/externalLink1.xml\u{200b}",
        ] {
            assert_eq!(
                approved(Limits::default(), &[Part { name, ..part }, rel], TARGET),
                Err(InvalidInventory)
            );
        }
    }

    #[test]
    fn workbook_totals_include_blanks_relationships_and_split_text() {
        let xml = cache("<cell r='A1' t='str'><v>é<!--split--><![CDATA[<]]>&amp;&#13;\t\n</v></cell><cell r='B1'/>");
        let rels = relationships(TARGET);
        let [part, rel] = pair(&xml, &rels);
        let parts = [
            rel,
            Part {
                name: "xl/externalLinks/externalLink2.xml",
                ..part
            },
            part,
            Part {
                name: "xl/externalLinks/_rels/externalLink2.xml.rels",
                ..rel
            },
        ];
        let xml_bytes = 2 * (xml.len() + rels.len());
        let limits = Limits {
            max_links: 2,
            max_xml_bytes: xml_bytes,
            max_cached_values: 4,
            max_cached_bytes: 14,
        };
        assert_eq!(
            approved(limits, &parts, TARGET),
            Ok(Usage {
                links: 2,
                xml_bytes,
                cached_values: 4,
                cached_bytes: 14
            })
        );
        for (smaller, reason) in [
            (
                Limits {
                    max_links: 1,
                    ..limits
                },
                TooManyLinks,
            ),
            (
                Limits {
                    max_xml_bytes: xml_bytes - 1,
                    ..limits
                },
                XmlLimit,
            ),
            (
                Limits {
                    max_cached_values: 3,
                    ..limits
                },
                TooManyCachedValues,
            ),
            (
                Limits {
                    max_cached_bytes: 13,
                    ..limits
                },
                CachedBytesExceeded,
            ),
        ] {
            assert_eq!(approved(smaller, &parts, TARGET), Err(reason));
        }
    }

    #[test]
    fn invalid_limits_and_oversized_inputs_fail_closed() {
        let hard = Limits::default();
        for n in [0, usize::MAX] {
            for limits in [
                Limits {
                    max_links: n,
                    ..hard
                },
                Limits {
                    max_cached_values: n,
                    ..hard
                },
                Limits {
                    max_cached_bytes: n,
                    ..hard
                },
                Limits {
                    max_xml_bytes: n,
                    ..hard
                },
            ] {
                assert_eq!(
                    limits.check(&[], Policy::default(), &[]),
                    Err(InvalidLimits)
                );
            }
        }
        assert_eq!(check(&" ".repeat(MAX_PART_BYTES + 1), ""), Err(XmlLimit));
        let xml = cache(&format!(
            "<cell r='A1'><v>{}</v></cell>",
            "a".repeat(MAX_TEXT_UNITS + 1)
        ));
        assert_eq!(
            check(&xml, &relationships(TARGET)),
            Err(CachedBytesExceeded)
        );
        let mut total = usize::MAX;
        assert_eq!(charge(&mut total, 1, usize::MAX, XmlLimit), Err(XmlLimit));
    }

    #[test]
    fn no_hidden_markup_or_ambiguous_names() {
        let rels = relationships(TARGET);
        for cell in [
            "<cell r='A1'><v/><v/></cell>",
            "<cell r='A1'><v><v/></v></cell>",
            "<cell r='A1'><f/></cell>",
            "<cell r='A2'/>",
            "<cell r='XFE1'/>",
            "<cell r='A1' t='str'><v>bad&#127;</v></cell>",
            "<cell r='A1'/><cell r='A1'/>",
        ] {
            assert!(check(&cache(cell), &rels).is_err());
        }
        for c in [
            "\t",
            "&#10;",
            "\r",
            "\u{ad}",
            "\u{34f}",
            "\u{180e}",
            "\u{200b}",
            "\u{2028}",
            "\u{2029}",
            "\u{202e}",
            "\u{2066}",
            "\u{feff}",
            "\u{e0001}",
            "_x000A_",
            "|",
        ] {
            assert!(check(
                &cache("").replace("val='Data'", &format!("val='A{c}B'")),
                &rels
            )
            .is_err());
        }
    }

    #[test]
    fn parsed_depth_is_checked_independently_of_the_scanner() -> Result<(), Refusal> {
        for depth in [MAX_XML_DEPTH, MAX_XML_DEPTH + 1] {
            let xml = format!("{}{}", "<x>".repeat(depth), "</x>".repeat(depth));
            let doc = Document::parse(&xml).map_err(|_| InvalidXml)?;
            let expected = if depth > MAX_XML_DEPTH {
                Err(XmlLimit)
            } else {
                Ok(())
            };
            assert_eq!(check_tree(&doc), expected);
        }
        Ok(())
    }

    #[test]
    fn scanner_and_tree_agree_on_depth_and_xml_whitespace() {
        for separator in [" ", "\t", "\r", "\n", "\r\n"] {
            let decl = format!(
                "\u{feff}<?xml{separator}version='1.0' encoding=\"utf-8\" standalone='yes'?>"
            );
            assert!(check(
                &format!("{decl}{}", book("")),
                &format!("{decl}{}", relationships(TARGET))
            )
            .is_ok());
        }
        let nested = |n| {
            format!(
                "{}<!--></x>--><![CDATA[ ]]><x attr='>'/>{}",
                "<x>".repeat(n),
                "</x>".repeat(n)
            )
        };
        assert!(parse(&nested(MAX_XML_DEPTH - 1)).is_ok());
        assert!(matches!(parse(&nested(MAX_XML_DEPTH)), Err(XmlLimit)));
        for bad in [
            "<!-->",
            "<![CDATA[>",
            "<?>",
            "<?other ?>",
            "<!DOCTYPE x>",
            "<?xmlversion='1.0'?>",
            "<?xml version='1.0' encoding='UTF-16'?>",
            "<?xml version='1.1'?>",
            "<x a='>",
        ] {
            assert!(preflight(&format!("{bad}<x/>")).is_err());
        }
    }

    #[test]
    fn refuses_bad_namespaces_char_refs_and_hidden_chars() {
        for (xml, expected) in [
            (
                book("<sheetNames><sheetName val='A&#xd800;B'/></sheetNames>"),
                InvalidXml,
            ),
            (
                book("<sheetNames><sheetName val='A&#x110000;B'/></sheetNames>"),
                InvalidXml,
            ),
            (
                book("<sheetNames><sheetName val='Data' xmlns=''/></sheetNames>"),
                InvalidXml,
            ),
            (
                cache("<cell r='A1' t='str'><v>&#xd800;</v></cell>"),
                InvalidCache,
            ),
            (
                cache("<cell r='A1' t='str'><v>&#x110000;</v></cell>"),
                InvalidCache,
            ),
            (
                cache("<cell r='A1' t='str'><v>a\u{202e}\u{200b}\u{feff}b</v></cell>"),
                InvalidXml,
            ),
            (
                cache("<!-- \x7f\u{85}\u{202e}\u{200b}\u{feff}\u{e0061}\u{fffd} -->"),
                InvalidXml,
            ),
            (
                format!("<externalLink xmlns='{MAIN_NS}' xmlns='urn:spoof' xmlns:r='{OFFICE_REL_NS}'><externalBook r:id='rId1'/></externalLink>"),
                InvalidXml,
            ),
            (
                format!("<externalLink xmlns='{MAIN_NS}' xmlns:r='{OFFICE_REL_NS}' xmlns:xml='http://www.w3.org/XML/1998/namespace' xmlns:xml='http://www.w3.org/XML/1998/namespace'><externalBook r:id='rId1'/></externalLink>"),
                InvalidXml,
            ),
            (
                format!("<externalLink xmlns='{MAIN_NS}' xmlns:r='{OFFICE_REL_NS}' xmlns:xmlns='urn:spoof'><externalBook r:id='rId1'/></externalLink>"),
                InvalidXml,
            ),
            (
                format!("<externalLink xmlns='{MAIN_NS}' xmlns:r='{OFFICE_REL_NS}' r:xmlns='urn:spoof'><externalBook r:id='rId1'/></externalLink>"),
                InvalidXml,
            ),
            (
                format!("<externalLink xmlns='{MAIN_NS}' xmlns:r='{OFFICE_REL_NS}' xmlns:x=''><externalBook r:id='rId1'/></externalLink>"),
                InvalidXml,
            ),
            (
                format!("<externalLink xmlns='{MAIN_NS}' xmlns:r='{OFFICE_REL_NS}' xmlns:x='urn:&#x9;&#x202e;&#x200b;&#xd800;'><externalBook r:id='rId1'/></externalLink>"),
                InvalidXml,
            ),
        ] {
            assert_eq!(
                approved(Limits::default(), &pair(&xml, &relationships(TARGET)), TARGET),
                Err(expected),
                "{xml}"
            );
        }
    }

    proptest! {
        #![proptest_config(ProptestConfig {
            cases: 256, max_shrink_iters: 1024, failure_persistence: None,
            rng_seed: RngSeed::Fixed(0x5E71_0000_0056_0001), ..ProptestConfig::default()
        })]

        #[test]
        fn cached_byte_budget_tracks_decoded_utf8(text in "[a-zé中\\t\\n]{1,64}", cap in 1usize..128) {
            let xml = cache(&format!("<cell r='A1' t='str'><v>{text}</v></cell>"));
            let limits = Limits { max_cached_bytes: cap, ..Limits::default() };
            let result = approved(limits, &pair(&xml, &relationships(TARGET)), TARGET);
            let expected = if text.len() <= cap { Ok(text.len()) } else { Err(CachedBytesExceeded) };
            prop_assert_eq!(result.map(|usage| usage.cached_bytes), expected);
        }
    }
}
