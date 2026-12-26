//! Read-only metadata checks for Word insertions and deletions in one
//! document or review body. IDs share a numeric namespace across both kinds
//! and may appear in any order. For ordered submissions see
//! [crate::tracked_changes_guard]. Range and content checks belong to [crate::review].

#![forbid(unsafe_code)]

use std::collections::HashSet;

use roxmltree::{Document, Node, ParsingOptions};

use crate::package::WML_NS as W;
pub use crate::redline_review_gate::MAX_AUTHOR_BYTES;
use crate::review::{RevisionId, TimestampUtc};
pub use crate::toc::MAX_XML_BYTES;
pub use crate::tracked_changes::MAX_REVISIONS;
pub use crate::tracked_changes_guard::MAX_REVISION_DEPTH;

/// Includes the document element and self-closing leaves. Allows ordinary
/// paragraph and run markup around the deepest supported revision.
pub const MAX_XML_DEPTH: usize = 96;
const MAX_NODES: u32 = 262_144;

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Report {
    pub revisions: usize,
    /// Largest number of enclosing revisions, including the revision itself.
    pub max_depth: usize,
}

/// No input, identifiers, author names or underlying parser diagnostics.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    InvalidXml,
    XmlLimit,
    UnsupportedMarkup,
    RevisionLimit,
    DepthLimit,
    InvalidId,
    DuplicateId,
    InvalidAuthor,
    InvalidDate,
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "DOCX revision ID guard error {self:?}")
    }
}

impl std::error::Error for Error {}

/// Validate unpacked word/document.xml or a w:body fragment. Each w:ins
/// and w:del requires a decimal u32 ID, a single-line author and a UTC
/// ISO 8601 date-time (years 0001–9999, Z suffix, up to nine fractional digits).
pub fn validate(xml: &str) -> Result<Report, Error> {
    let content = preflight(xml)?;
    let doc = Document::parse_with_options(
        content,
        ParsingOptions {
            allow_dtd: false,
            nodes_limit: MAX_NODES,
            ..Default::default()
        },
    )
    .map_err(|_| Error::InvalidXml)?;
    inspect(&doc)
}

// roxmltree 0.21 recognizes only a literal space following "<?xml".
// Consume the UTF-8 declaration separately using XML 1.0 S throughout.
const XML_S: [char; 4] = [' ', '\t', '\r', '\n'];

fn declaration(instruction: &str) -> Result<(), Error> {
    let mut rest = instruction
        .strip_prefix("xml")
        .ok_or(Error::UnsupportedMarkup)?;
    for name in ["version", "encoding", "standalone"] {
        let trimmed = rest.trim_start_matches(XML_S);
        if name != "version" && !trimmed.starts_with(name) {
            continue;
        }
        if trimmed.len() == rest.len() {
            return Err(Error::InvalidXml);
        }
        let value = trimmed
            .strip_prefix(name)
            .and_then(|s| s.trim_start_matches(XML_S).strip_prefix('='))
            .ok_or(Error::InvalidXml)?
            .trim_start_matches(XML_S);
        let quote = value
            .chars()
            .next()
            .filter(|c| matches!(c, '\'' | '"'))
            .ok_or(Error::InvalidXml)?;
        let (value, tail) = value
            .strip_prefix(quote)
            .and_then(|s| s.split_once(quote))
            .ok_or(Error::InvalidXml)?;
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

// Bound roxmltree's delimiter-based reservations and recursive descent.
// Consume each opener before looking for its terminator so no byte overlaps.
fn preflight(xml: &str) -> Result<&str, Error> {
    if xml.len() > MAX_XML_BYTES
        || xml.matches('<').count() > MAX_NODES as usize
        || xml.matches('=').count() > 65_536
        || xml.matches("xmlns").count() > 128
    {
        return Err(Error::XmlLimit);
    }
    let xml = xml.strip_prefix('\u{feff}').unwrap_or(xml);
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
        rest = tag
            .strip_prefix(header)
            .and_then(|s| s.strip_prefix('>'))
            .ok_or(Error::InvalidXml)?;
        if header.len() > 16_384 || header.matches('=').count() > 128 {
            return Err(Error::XmlLimit);
        }
        if header.starts_with('/') {
            depth = depth.checked_sub(1).ok_or(Error::InvalidXml)?;
        } else if depth >= MAX_XML_DEPTH {
            return Err(Error::XmlLimit);
        } else if !header.ends_with('/') {
            depth = depth.checked_add(1).ok_or(Error::XmlLimit)?;
        }
    }
    if depth != 0 || content.starts_with('\u{feff}') {
        return Err(Error::InvalidXml);
    }
    Ok(content)
}

fn inspect(doc: &Document<'_>) -> Result<Report, Error> {
    let root = doc.root_element();
    let body = if root.has_tag_name((W, "document")) {
        let mut children = root.children().filter(Node::is_element);
        children
            .next()
            .filter(|n| n.has_tag_name((W, "body")) && children.next().is_none())
            .ok_or(Error::UnsupportedMarkup)?
    } else if root.has_tag_name((W, "body")) {
        root
    } else {
        return Err(Error::UnsupportedMarkup);
    };

    let mut ids = HashSet::new();
    let mut max_depth = 0;
    for node in doc.descendants().filter(Node::is_element) {
        // ancestors includes this element. Exclude the synthetic document root.
        if node.ancestors().filter(Node::is_element).count() > MAX_XML_DEPTH {
            return Err(Error::XmlLimit);
        }
        if node == root || node == body {
            continue;
        }
        let tag = node.tag_name();
        match tag.name() {
            "ins" | "del" if tag.namespace() == Some(W) => {}
            "ins" | "del" | "document" | "body" | "AlternateContent" | "altChunk" | "moveFrom"
            | "moveTo" | "conflictIns" | "conflictDel" | "cellIns" | "cellDel" | "cellMerge" => {
                return Err(Error::UnsupportedMarkup);
            }
            name if name.ends_with("Change")
                || name.starts_with("moveFromRange")
                || name.starts_with("moveToRange")
                || (name.starts_with("customXml") && name.contains("Range"))
                || node.has_attribute((W, "author")) =>
            {
                return Err(Error::UnsupportedMarkup)
            }
            _ => continue,
        }
        if ids.len() >= MAX_REVISIONS {
            return Err(Error::RevisionLimit);
        }
        let depth = node
            .ancestors()
            .filter(|n| matches!(n.tag_name().name(), "ins" | "del"))
            .count();
        if depth > MAX_REVISION_DEPTH {
            return Err(Error::DepthLimit);
        }
        let id = revision_id(node, doc.input_text())?;
        ids.try_reserve(1).map_err(|_| Error::RevisionLimit)?;
        if !ids.insert(id) {
            return Err(Error::DuplicateId);
        }
        max_depth = max_depth.max(depth);
    }
    Ok(Report {
        revisions: ids.len(),
        max_depth,
    })
}

fn revision_id(node: Node<'_, '_>, xml: &str) -> Result<RevisionId, Error> {
    let id = node
        .attribute((W, "id"))
        .filter(|s| s.len() <= 10 && s.bytes().all(|b| b.is_ascii_digit()))
        .and_then(|s| s.parse().ok())
        .ok_or(Error::InvalidId)?;
    let author = node
        .attribute_node((W, "author"))
        .ok_or(Error::InvalidAuthor)?;
    // XML normalizes literal whitespace. Check both source and decoded name.
    let raw = xml.get(author.range_value()).ok_or(Error::InvalidAuthor)?;
    let name = author.value();
    if raw.contains(['\t', '\r', '\n'])
        || name.is_empty()
        || name.len() > MAX_AUTHOR_BYTES
        || name.trim() != name
        || name.chars().any(forbidden)
    {
        return Err(Error::InvalidAuthor);
    }
    let date = node
        .attribute((W, "date"))
        .filter(|s| s.len() <= 30 && !s.starts_with("0000"))
        .ok_or(Error::InvalidDate)?;
    TimestampUtc::new(date).map_err(|_| Error::InvalidDate)?;
    if node.attributes().len() != 3 {
        return Err(Error::UnsupportedMarkup);
    }
    Ok(id)
}

fn forbidden(c: char) -> bool {
    c.is_control()
        || matches!(c, '\u{00ad}' | '\u{034f}' | '\u{061c}' | '\u{180e}'
            | '\u{200b}'..='\u{200f}' | '\u{2028}'..='\u{202e}' | '\u{2060}'..='\u{206f}'
            | '\u{feff}' | '\u{fffe}' | '\u{ffff}' | '\u{e0000}'..='\u{e007f}')
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;
    use proptest::test_runner::RngSeed;

    const DATE: &str = "2000-02-29T23:59:59.123456789Z";

    fn body(inner: &str) -> String {
        format!("<w:body xmlns:w='{W}'><w:p>{inner}</w:p></w:body>")
    }

    fn change(kind: &str, id: &str) -> String {
        format!("<w:{kind} w:id='{id}' w:author='A' w:date='{DATE}'/>")
    }

    #[test]
    fn accepts_unordered_ids_and_prefix_aliases_across_the_document() {
        let xml = format!(
            "<w:document xmlns:w='{W}' xmlns:a='{W}'><w:body>
             <w:p><a:ins w:id='4294967295' a:date='{DATE}' w:author='A &amp; 李'>
             <w:r><w:t>one\tline\r\nanother</w:t></w:r>
             <w:hyperlink><w:del a:id='0' a:author='B' w:date='{DATE}'>
             <w:r><w:delText>old</w:delText></w:r></w:del></w:hyperlink></a:ins></w:p>
             <w:p><w:commentRangeStart w:id='0'/>{}</w:p></w:body></w:document>",
            change("ins", "42")
        );
        assert_eq!(
            validate(&xml),
            Ok(Report {
                revisions: 3,
                max_depth: 2
            })
        );
        assert_eq!(validate(&body("")), Ok(Report::default()));
        assert_eq!(
            validate(&xml.replace("'42'", "'00'")),
            Err(Error::DuplicateId)
        );
        assert_eq!(
            validate(&xml.replace("'0'", "'4294967295'")),
            Err(Error::DuplicateId)
        );
    }

    #[test]
    fn requires_unambiguous_qualified_metadata_and_unsigned_decimal_ids() {
        for id in [
            "",
            "-1",
            "-0",
            "+1",
            " 1",
            "1 ",
            "1.0",
            "０",
            "4294967296",
            "00000000001",
        ] {
            assert_eq!(validate(&body(&change("ins", id))), Err(Error::InvalidId));
        }
        let valid = change("del", "1");
        for name in ["id", "author", "date"] {
            let key = format!("w:{name}=");
            for bad in [
                valid.replace(&key, &format!("{name}=")),
                valid.replace(&key, &format!("xmlns:x='urn:x' x:{name}=")),
                valid.replace(&key, &format!("{name}='other' {key}")),
                valid.replace(&key, &format!("xmlns:x='{W}' x:{name}='1' {key}")),
            ] {
                assert!(validate(&body(&bad)).is_err());
            }
        }
        for bad in [" w:id='1'", " w:author='A'", &format!(" w:date='{DATE}'")] {
            assert!(validate(&body(&valid.replace(bad, ""))).is_err());
        }
    }

    #[test]
    fn bounds_the_utc_calendar_and_fraction() {
        let check = |date: &str| validate(&body(&change("ins", "0").replace(DATE, date)));
        for date in ["0001-01-01T00:00:00Z", DATE, "9999-12-31T23:59:59.1Z"] {
            assert!(check(date).is_ok());
        }
        for date in [
            "",
            "0000-01-01T00:00:00Z",
            "10000-01-01T00:00:00Z",
            "1900-02-29T12:00:00Z",
            "2024-00-01T12:00:00Z",
            "2024-13-01T12:00:00Z",
            "2024-01-00T12:00:00Z",
            "2024-04-31T12:00:00Z",
            "2024-01-01T24:00:00Z",
            "2024-01-01T00:60:00Z",
            "2024-01-01T00:00:60Z",
            "2024-01-01T00:00:00.Z",
            "2024-01-01T00:00:00.1234567890Z",
            "2024-01-01T00:00:00+00:00",
            "2024-01-01T00:00:00",
            "2024-01-01",
        ] {
            assert_eq!(check(date), Err(Error::InvalidDate));
        }
    }

    #[test]
    fn checks_raw_and_decoded_authors_even_after_a_declaration() {
        let check = |name: &str| {
            let revision = change("ins", "1").replace("'A'", &format!("'{name}'"));
            validate(&format!("<?xml\nversion='1.0'?>{}", body(&revision)))
        };
        let full = "é".repeat(MAX_AUTHOR_BYTES / 2);
        assert!(check(&full).is_ok());
        assert_eq!(check(&format!("{full}a")), Err(Error::InvalidAuthor));
        for name in [
            "",
            " ",
            " A",
            "A ",
            "a\tb",
            "a\rb",
            "a\nb",
            "a&#10;b",
            "a&#x85;b",
            "a\u{ad}b",
            "a\u{34f}b",
            "a\u{61c}b",
            "a\u{180e}b",
            "a\u{200b}b",
            "a\u{2028}b",
            "a\u{2029}b",
            "a\u{202e}b",
            "a\u{2066}b",
            "a\u{feff}b",
            "a&#xE0001;b",
            "a\u{e007f}b",
        ] {
            assert_eq!(check(name), Err(Error::InvalidAuthor));
        }
    }

    #[test]
    fn rejects_wrong_roots_shadowing_and_unsupported_revision_kinds() {
        for xml in [
            "<body/>".to_owned(),
            format!("<w:document xmlns:w='{W}'><w:body/><w:body/></w:document>"),
            format!("<!DOCTYPE body>{}", body("")),
            body("<w:ins xmlns:w='urn:other'/>"),
            body("<del/>"),
            body("<w:moveFrom/>"),
            body("<w:rPrChange/>"),
            body("<w:customXmlInsRangeStart/>"),
            body("<w:body/>"),
            body("<w:p></w:r>"),
        ] {
            assert!(validate(&xml).is_err());
        }
    }

    #[test]
    fn accepts_only_a_leading_xml_declaration_with_xml_whitespace() {
        let xml = body(&change("ins", "0"));
        for space in [" ", "\t", "\r", "\n", "\r\n\t "] {
            let decl = format!(
                "\u{feff}<?xml{space}version = \"1.0\" encoding='utf-8' standalone='yes' ?>"
            );
            assert_eq!(validate(&format!("{decl}{xml}")).unwrap().revisions, 1);
        }
        for prefix in [
            "<?xml\u{a0}version='1.0'?>",
            "<?xmlversion='1.0'?>",
            "<?xml\n?>",
            "<?xml version='1.1'?>",
            "<?xml version='1.0'encoding='UTF-8'?>",
            "<?xml version='1.0'?><?xml\tversion='1.0'?>",
            "<?xml-stylesheet href='x'?>",
            " <?xml\nversion='1.0'?>",
            "<?target <w:ins/>?>",
        ] {
            assert!(validate(&format!("{prefix}{xml}")).is_err());
        }
        assert!(validate(&body("<?xml\tversion='1.0'?>")).is_err());
    }

    #[test]
    fn scanner_consumes_openers_before_terminators_and_ignores_fake_tags() {
        for incomplete in ["<!-->", "<!--->", "<![CDATA[]>", "<?>"] {
            assert_eq!(preflight(&body(incomplete)), Err(Error::InvalidXml));
        }
        let fake = "<!--><w:ins>--><w:t><![CDATA[</w:p><w:del/>]]></w:t>";
        assert_eq!(validate(&body(fake)), Ok(Report::default()));
        let open = "<w:p>".repeat(MAX_XML_DEPTH / 2);
        let close = "</w:p>".repeat(MAX_XML_DEPTH / 2);
        let hidden = body(&format!(
            "{open}<!-->{close}-->{open}{close}<!-->{open}-->{close}"
        ));
        assert_eq!(preflight(&hidden), Err(Error::XmlLimit));
        assert_eq!(validate(&body(&"<w:p>".repeat(4096))), Err(Error::XmlLimit));
    }

    #[test]
    fn both_depth_checks_count_root_and_empty_leaf() {
        for (depth, expected) in [
            (MAX_XML_DEPTH, Ok(Report::default())),
            (MAX_XML_DEPTH + 1, Err(Error::XmlLimit)),
        ] {
            let n = depth - 3;
            let xml = body(&format!(
                "{}<w:br/>{}",
                "<w:p w:val='>'><!-- </w:p> -->".repeat(n),
                "</w:p>".repeat(n)
            ));
            assert_eq!(preflight(&xml).map(|_| ()), expected.map(|_| ()));
            assert_eq!(inspect(&Document::parse(&xml).unwrap()), expected);
            assert_eq!(validate(&xml), expected);
        }
    }

    #[test]
    fn count_and_revision_depth_have_independent_inclusive_limits() {
        let mut siblings: String = (0..MAX_REVISIONS)
            .map(|id| change("ins", &id.to_string()))
            .collect();
        assert_eq!(validate(&body(&siblings)).unwrap().revisions, MAX_REVISIONS);
        siblings.push_str(&change("del", &MAX_REVISIONS.to_string()));
        assert_eq!(validate(&body(&siblings)), Err(Error::RevisionLimit));

        let nested = |depth| {
            let mut xml = String::new();
            for id in 0..depth {
                let kind = if id % 2 == 0 { "ins" } else { "del" };
                xml.push_str(&change(kind, &id.to_string()).replace("/>", ">"));
            }
            for id in (0..depth).rev() {
                xml.push_str(if id % 2 == 0 { "</w:ins>" } else { "</w:del>" });
            }
            body(&xml)
        };
        assert_eq!(
            validate(&nested(MAX_REVISION_DEPTH)).unwrap().max_depth,
            MAX_REVISION_DEPTH
        );
        assert_eq!(
            validate(&nested(MAX_REVISION_DEPTH + 1)),
            Err(Error::DepthLimit)
        );
    }

    #[test]
    fn bounds_bytes_and_raw_delimiters_before_parsing() {
        let mut xml = body("");
        xml.push_str(&" ".repeat(MAX_XML_BYTES - xml.len()));
        assert!(validate(&xml).is_ok());
        xml.push(' ');
        assert_eq!(validate(&xml), Err(Error::XmlLimit));
        for raw in [
            "<".repeat(MAX_NODES as usize + 1),
            "=".repeat(65_537),
            "xmlns".repeat(129),
            format!("<w:p {}/>", "w:v='>' ".repeat(129)),
            format!("<w:p w:v='{}'/>", "a".repeat(16_384)),
        ] {
            assert_eq!(validate(&body(&raw)), Err(Error::XmlLimit));
        }
    }

    #[test]
    fn diagnostics_do_not_expose_attribution_or_content() {
        let revision = format!(
            "<w:del w:id='1' w:author='private-author' w:date='{DATE}'>
             <w:r><w:delText>private-text</w:delText></w:r></w:del>"
        );
        for invalid in [
            revision.repeat(2),
            revision.replace(DATE, "private-date"),
            revision.replace("private-author", "private-author&#9;"),
            revision.replace("</w:del>", "</w:private-text>"),
        ] {
            let error = validate(&body(&invalid)).unwrap_err();
            assert!(!format!("{error} {error:?}").contains("private-"));
            assert!(std::error::Error::source(&error).is_none());
        }
    }

    proptest! {
        #![proptest_config(ProptestConfig {
            cases: 256,
            max_shrink_iters: 1024,
            failure_persistence: None,
            rng_seed: RngSeed::Fixed(0x5E71_0048_0000_0004),
            ..ProptestConfig::default()
        })]

        #[test]
        fn numeric_uniqueness_spans_kinds_and_paragraphs(id in 0u32..1_000_000_000) {
            let first = change("ins", &id.to_string());
            let last = change("del", &format!("&#48;{id}"));
            let xml = body(&format!("{first}</w:p><w:p>{last}"));
            prop_assert_eq!(validate(&xml), Err(Error::DuplicateId));
        }
    }
}
