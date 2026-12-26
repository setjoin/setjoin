//! Read-only bookmark admission for one unpacked WordprocessingML document.
//!
//! Ranges may overlap. Each numeric ID must have one start and one later end.
//! Names are ASCII identifiers, including hidden Word names such as `_Ref1`.
//! Field targets and dependencies are outside this check (see
//! [crate::bookmark_ref_integrity]).

#![forbid(unsafe_code)]

use std::borrow::Cow;
use std::collections::{HashMap, HashSet};

use roxmltree::{Document, Node, ParsingOptions};

pub use crate::captions::MAX_BOOKMARKS;
use crate::package::WML_NS as W;
pub use crate::toc::MAX_XML_BYTES;

pub const MAX_NAME_CHARS: usize = 40;
/// Includes the document element and any self-closing leaf.
pub const MAX_XML_DEPTH: usize = 64;
const MAX_NODES: u32 = 262_144;

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Report {
    pub bookmarks: usize,
}

/// Categories only. Never retain names, IDs, XML or parser diagnostics.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    XmlLimit,
    InvalidXml,
    InvalidMarkup,
    BookmarkLimit,
    InvalidId,
    InvalidName,
    DuplicateName,
    DuplicateStart,
    DuplicateEnd,
    OrphanEnd,
    MissingEnd,
    Allocation,
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "DOCX bookmark guard error {self:?}")
    }
}

impl std::error::Error for Error {}

type Result<T> = std::result::Result<T, Error>;

/// Check the complete word/document.xml and return only the count of pairs.
/// Names match `[A-Za-z_][A-Za-z0-9_]*` up to 40 characters, ignoring ASCII case
/// for uniqueness. IDs are decimal numbers in the range 0 through i32::MAX.
pub fn validate(document_xml: &str) -> Result<Report> {
    preflight(document_xml)?;
    let xml = normalize_declaration(document_xml)?;
    let doc = Document::parse_with_options(
        &xml,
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
    check_document(&doc)
}

// Bound roxmltree's delimiter-based reservations and recursive descent before
// parsing. A terminator cannot share bytes with its opener, even in bad XML.
fn preflight(xml: &str) -> Result<()> {
    if xml.len() > MAX_XML_BYTES
        || xml.matches('<').count() > MAX_NODES as usize
        || xml.matches('=').count() > 65_536
        || xml.matches("xmlns").count() > 128
    {
        return Err(Error::XmlLimit);
    }
    if xml.chars().any(forbidden_text) {
        return Err(Error::InvalidXml);
    }
    let mut rest = xml;
    let mut depth = 0usize;
    while let Some((_, tag)) = rest.split_once('<') {
        let delimited = if let Some(content) = tag.strip_prefix("!--") {
            Some((content, "-->"))
        } else if let Some(content) = tag.strip_prefix("![CDATA[") {
            Some((content, "]]>"))
        } else {
            tag.strip_prefix('?').map(|content| (content, "?>"))
        };
        if let Some((content, end)) = delimited {
            rest = content.split_once(end).ok_or(Error::InvalidXml)?.1;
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
    if depth != 0 {
        return Err(Error::InvalidXml);
    }
    Ok(())
}

// roxmltree 0.21 recognizes only a literal space after "<?xml". Normalize
// just the first XML S character so the parser still checks the declaration.
fn normalize_declaration(xml: &str) -> Result<Cow<'_, str>> {
    let start = xml.strip_prefix('\u{feff}').unwrap_or(xml);
    let Some(rest) = start
        .strip_prefix("<?xml")
        .and_then(|s| s.strip_prefix(['\t', '\r', '\n']))
    else {
        return Ok(Cow::Borrowed(xml));
    };
    let mut normalized = String::new();
    normalized
        .try_reserve_exact(start.len())
        .map_err(|_| Error::Allocation)?;
    normalized.push_str("<?xml ");
    normalized.push_str(rest);
    Ok(Cow::Owned(normalized))
}

fn forbidden(c: char) -> bool {
    c.is_control()
        || matches!(c, '\u{061c}' | '\u{200e}' | '\u{200f}' | '\u{2028}'..='\u{202e}' | '\u{2066}'..='\u{206f}')
}

fn forbidden_text(c: char) -> bool {
    !matches!(c, '\t' | '\r' | '\n') && forbidden(c)
}

fn check_document(doc: &Document<'_>) -> Result<Report> {
    let root = doc.root_element();
    let mut children = root.children().filter(Node::is_element);
    let body = children
        .next()
        .filter(|n| n.has_tag_name((W, "body")))
        .ok_or(Error::InvalidMarkup)?;
    if !root.has_tag_name((W, "document")) || children.next().is_some() {
        return Err(Error::InvalidMarkup);
    }

    let mut ranges = Bookmarks::default();
    for node in doc.descendants() {
        if node.is_pi()
            || (node.is_text() && node.text().is_some_and(|s| s.chars().any(forbidden_text)))
        {
            return Err(Error::InvalidMarkup);
        }
        if !node.is_element() {
            continue;
        }
        // ancestors includes the element itself. Exclude the synthetic root.
        if node
            .ancestors()
            .filter(Node::is_element)
            .nth(MAX_XML_DEPTH)
            .is_some()
            || node.tag_name().name().len() > 128
        {
            return Err(Error::XmlLimit);
        }
        for a in node.attributes() {
            if a.name().len() > 128 || a.value().len() > 4096 {
                return Err(Error::XmlLimit);
            }
            // XML normalizes literal attribute whitespace before decoding.
            let raw = doc
                .input_text()
                .get(a.range_value())
                .ok_or(Error::InvalidXml)?;
            if raw.contains(['\t', '\r', '\n']) || a.value().chars().any(forbidden) {
                return Err(Error::InvalidMarkup);
            }
        }
        match node.tag_name().name() {
            "document" if node != root => return Err(Error::InvalidMarkup),
            "body" if node != body => return Err(Error::InvalidMarkup),
            "bookmarkStart" | "bookmarkEnd" => ranges.marker(node)?,
            _ => {}
        }
    }
    if ranges.closed.values().any(|&closed| !closed) {
        return Err(Error::MissingEnd);
    }
    Ok(Report {
        bookmarks: ranges.closed.len(),
    })
}

#[derive(Default)]
struct Bookmarks {
    // Retain closed IDs so a second pair cannot reuse an earlier ID.
    closed: HashMap<i32, bool>,
    names: HashSet<String>,
}

impl Bookmarks {
    fn marker(&mut self, node: Node<'_, '_>) -> Result<()> {
        let start = node.has_tag_name((W, "bookmarkStart"));
        if node.tag_name().namespace() != Some(W)
            || node.has_children()
            || node.attributes().any(|a| {
                a.namespace() != Some(W) || !(a.name() == "id" || start && a.name() == "name")
            })
            || !node
                .ancestors()
                .skip(1)
                .filter(Node::is_element)
                .all(is_container)
        {
            return Err(Error::InvalidMarkup);
        }
        let id = node
            .attribute((W, "id"))
            .filter(|s| s.len() <= 10 && s.bytes().all(|b| b.is_ascii_digit()))
            .and_then(|s| s.parse::<i32>().ok())
            .ok_or(Error::InvalidId)?;
        if start {
            let name = node.attribute((W, "name")).ok_or(Error::InvalidName)?;
            return self.start(id, name);
        }
        let closed = self.closed.get_mut(&id).ok_or(Error::OrphanEnd)?;
        if *closed {
            return Err(Error::DuplicateEnd);
        }
        *closed = true;
        Ok(())
    }

    fn start(&mut self, id: i32, name: &str) -> Result<()> {
        // Every end consumes exactly one start, so this bounds both counts.
        if self.closed.len() >= MAX_BOOKMARKS {
            return Err(Error::BookmarkLimit);
        }
        if self.closed.contains_key(&id) {
            return Err(Error::DuplicateStart);
        }
        if name.len() > MAX_NAME_CHARS
            || !name.starts_with(|c: char| c.is_ascii_alphabetic() || c == '_')
            || !name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
        {
            return Err(Error::InvalidName);
        }
        self.closed.try_reserve(1).map_err(|_| Error::Allocation)?;
        self.names.try_reserve(1).map_err(|_| Error::Allocation)?;
        if !self.names.insert(name.to_ascii_lowercase()) {
            return Err(Error::DuplicateName);
        }
        self.closed.insert(id, false);
        Ok(())
    }
}

// Reject markers hidden in formatting, deleted content or foreign branches.
fn is_container(node: Node<'_, '_>) -> bool {
    let tag = node.tag_name();
    tag.namespace() == Some(W)
        && matches!(
            tag.name(),
            "document"
                | "body"
                | "p"
                | "tbl"
                | "tr"
                | "tc"
                | "hyperlink"
                | "sdt"
                | "sdtContent"
                | "smartTag"
                | "customXml"
                | "dir"
                | "bdo"
        )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn doc(body: &str) -> String {
        format!("<w:document xmlns:w='{W}'><w:body>{body}</w:body></w:document>")
    }

    fn check(content: &str) -> Result<Report> {
        validate(&doc(&format!("<w:p>{content}</w:p>")))
    }

    fn pair(id: usize, name: &str) -> String {
        format!("<w:bookmarkStart w:id='{id}' w:name='{name}'/><w:bookmarkEnd w:id='{id}'/>")
    }

    const START: &str = "<w:bookmarkStart w:id='0' w:name='_GoBack'/>";
    const END: &str = "<w:bookmarkEnd w:id='0'/>";

    #[test]
    fn pairs_by_numeric_id_across_paragraphs_and_prefixes() {
        assert_eq!(validate(&doc("")), Ok(Report::default()));
        let xml = doc(&format!(
            "<w:p>{START}<w:bookmarkStart w:id='01' w:name='A_1'/></w:p>
             <w:p>{END}<w:bookmarkEnd w:id='1'/>{}</w:p>",
            pair(2147483647, "_Ref9")
        ));
        let alias = xml.replace("w:", "a:").replace("xmlns:w", "xmlns:a");
        assert_eq!(validate(&alias), Ok(Report { bookmarks: 3 }));
        assert_eq!(
            check(&format!("{START}{}{END}", pair(2, "Nested"))),
            Ok(Report { bookmarks: 2 })
        );
    }

    #[test]
    fn each_start_requires_one_later_end_even_after_id_reuse() {
        assert_eq!(check(START), Err(Error::MissingEnd));
        assert_eq!(check(&format!("{END}{START}")), Err(Error::OrphanEnd));
        assert_eq!(
            check(&format!("{START}<w:bookmarkEnd w:id='1'/>")),
            Err(Error::OrphanEnd)
        );
        assert_eq!(
            check(&format!("{START}{END}{END}")),
            Err(Error::DuplicateEnd)
        );
        let alias = "<w:bookmarkStart w:id='00' w:name='Other'/>";
        for content in [
            format!("{START}{alias}{END}"),
            format!("{START}{END}{alias}{END}"),
        ] {
            assert_eq!(check(&content), Err(Error::DuplicateStart));
        }
    }

    #[test]
    fn rejects_malformed_ids_on_either_marker() {
        for id in [
            "",
            " 0",
            "0 ",
            "-0",
            "-1",
            "+0",
            "0.0",
            "０",
            "2147483648",
            "00000000000",
        ] {
            let bad_start = START.replace("'0'", &format!("'{id}'"));
            let bad_end = END.replace("'0'", &format!("'{id}'"));
            assert_eq!(check(&format!("{bad_start}{END}")), Err(Error::InvalidId));
            assert_eq!(check(&format!("{START}{bad_end}")), Err(Error::InvalidId));
        }
    }

    #[test]
    fn decoded_names_are_bounded_ascii_identifiers_unique_across_the_document() {
        let full = "A".repeat(MAX_NAME_CHARS);
        assert_eq!(check(&pair(0, &full)), Ok(Report { bookmarks: 1 }));
        assert_eq!(check(&pair(0, &(full + "x"))), Err(Error::InvalidName));
        for name in [
            "",
            "9x",
            "a b",
            "a-b",
            "a.b",
            "a:b",
            "é",
            "章",
            "x\t",
            "x\r",
            "x\n",
            "x&#9;",
            "x&#x2028;",
            "x&#x2029;",
            "x&#x202e;",
            "x&#x2066;",
        ] {
            assert!(check(&pair(0, name)).is_err());
        }
        for name in ["Ab_1", "aB_1", "&#65;b_1"] {
            let xml = doc(&format!(
                "<w:p>{}</w:p><w:p>{}</w:p>",
                pair(0, "Ab_1"),
                pair(1, name)
            ));
            assert_eq!(validate(&xml), Err(Error::DuplicateName));
        }
    }

    #[test]
    fn requires_unambiguous_document_and_empty_qualified_markers() {
        for xml in [
            "<broken".into(),
            format!("<!DOCTYPE w:document>{}", doc("")),
            format!("<w:document xmlns:w='{W}'/>"),
            doc("").replace(W, "urn:other"),
            doc("</w:body><w:body>"),
            doc("<w:body/>"),
            doc(&format!("<bookmarkStart id='0' name='A'/>{END}")),
            doc(&format!("<w:bookmarkStart id='0' w:name='A'/>{END}")),
            doc(&format!("<w:bookmarkStart w:id='0'/>{END}")),
            doc(&format!("{START}<w:bookmarkEnd/>")),
            doc(&format!("{START}<w:bookmarkEnd w:id='0' w:name='A'/>")),
            doc(&format!(
                "{START}<w:bookmarkEnd w:id='0'><w:p/></w:bookmarkEnd>"
            )),
            doc(&format!("<w:pPr>{START}</w:pPr>{END}")),
            doc(&format!("<x:p xmlns:x='urn:other'>{START}</x:p>{END}")),
            doc("<bookmarkEnd xmlns='urn:other'/>"),
        ] {
            assert!(validate(&xml).is_err());
        }
    }

    #[test]
    fn accepts_xml_s_after_declaration_target_and_refuses_other_instructions() {
        for space in [" ", "\t", "\r", "\n", "\r\n\t "] {
            for bom in ["", "\u{feff}"] {
                let xml = format!("{bom}<?xml{space}version='1.0'?>{}", doc(""));
                assert_eq!(validate(&xml), Ok(Report::default()));
            }
        }
        for prefix in [
            "<?xml\t?>",
            "<?xml\u{a0}version='1.0'?>",
            "<?xml-stylesheet data?>",
            "<?pi?>",
        ] {
            assert!(validate(&format!("{prefix}{}", doc(""))).is_err());
        }
        assert!(check("<?xml\nversion='1.0'?>").is_err());
    }

    #[test]
    fn delimiters_cannot_overlap_or_disguise_depth() {
        for fragment in ["<!-->", "<!--->", "<![CDATA[", "<?>"] {
            assert_eq!(preflight(fragment), Err(Error::InvalidXml));
        }
        let content = format!("<!-->{START}--><w:r><w:t><![CDATA[{END}]]></w:t></w:r>");
        assert_eq!(check(&content), Ok(Report::default()));
        let open = "<w:p>".repeat(40);
        let close = "</w:p>".repeat(40);
        for (prefix, suffix) in [
            ("<!-->", "-->"),
            ("<!--->", "-->"),
            ("<![CDATA[", "]]>"),
            ("<?p ", "?>"),
        ] {
            let xml = doc(&format!(
                "{open}{prefix}{close}{suffix}{open}{close}{prefix}{open}{suffix}{close}"
            ));
            assert_eq!(preflight(&xml), Err(Error::XmlLimit));
            assert_eq!(validate(&xml), Err(Error::XmlLimit));
        }
    }

    #[test]
    fn both_depth_checks_include_root_and_empty_leaf() {
        for (depth, expected) in [
            (MAX_XML_DEPTH, Ok(Report::default())),
            (MAX_XML_DEPTH + 1, Err(Error::XmlLimit)),
        ] {
            let xml = doc(&format!(
                "{}<w:r/>{}",
                "<w:p w:val='>'>".repeat(depth - 3),
                "</w:p>".repeat(depth - 3)
            ));
            assert_eq!(validate(&xml), expected);
            // Exercise the parsed tree check independently of the scanner.
            let parsed = Document::parse(&xml).unwrap();
            assert_eq!(check_document(&parsed), expected);
        }
    }

    #[test]
    fn caps_parser_work_and_counts_closed_ranges_toward_limit() {
        for xml in [
            " ".repeat(MAX_XML_BYTES + 1),
            "=".repeat(65_537),
            "xmlns".repeat(129),
        ] {
            assert_eq!(validate(&xml), Err(Error::XmlLimit));
        }
        let mut content: String = (0..MAX_BOOKMARKS)
            .map(|id| pair(id, &format!("A{id}")))
            .collect();
        assert_eq!(
            check(&content),
            Ok(Report {
                bookmarks: MAX_BOOKMARKS
            })
        );
        content += &pair(MAX_BOOKMARKS, "Extra");
        assert_eq!(check(&content), Err(Error::BookmarkLimit));
    }

    #[test]
    fn errors_never_include_input_or_parser_sources() {
        for content in [
            pair(12345678, "PrivateName!"),
            pair(12345678, "PrivateName") + &pair(1, "PrivateName"),
            "<w:PrivateName></w:other>".into(),
        ] {
            let error = check(&content).unwrap_err();
            for message in [error.to_string(), format!("{error:?}")] {
                assert!(!message.contains("PrivateName") && !message.contains("12345678"));
            }
            assert!(std::error::Error::source(&error).is_none());
        }
    }
}
