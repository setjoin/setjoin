//! Read-only guards for unpacked Word comments. [validate] checks the
//! definitions alone. [validate_parts] also verifies document ranges and
//! optional Word 2013 reply links. No package access or retained content.

#![forbid(unsafe_code)]

use std::collections::HashMap;

use roxmltree::{Document, Node, ParsingOptions};

pub use crate::comment_anchor_guard::{
    MAX_AUTHOR_BYTES, MAX_COMMENTS, MAX_XML_BYTES, MAX_XML_DEPTH,
};
pub use crate::comment_threads::{MAX_EXTENDED_BYTES, MAX_THREAD_DEPTH};
use crate::package::WML_NS as W;
use crate::review::{CommentId, TimestampUtc};

const W14: &str = "http://schemas.microsoft.com/office/word/2010/wordml";
const W15: &str = "http://schemas.microsoft.com/office/word/2012/wordml";
const MAX_NODES: u32 = 262_144;
pub const MAX_COMMENT_TEXT_BYTES: usize = 64 * 1024;
pub const MAX_TOTAL_TEXT_BYTES: usize = 1024 * 1024;

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Report {
    pub comments: usize,
    /// Decoded UTF-8 including paragraph separators, tabs and breaks.
    pub text_bytes: usize,
    /// Counts the root as level one. Without extensions all comments are roots.
    pub max_thread_depth: usize,
}

/// Never retain parser diagnostics, identifiers, attribution or body text.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    InvalidXml,
    XmlLimit,
    UnsupportedMarkup,
    CommentLimit,
    InvalidId,
    DuplicateId,
    InvalidAuthor,
    InvalidInitials,
    InvalidDate,
    InvalidText,
    TextLimit,
    InvalidThread,
    ThreadLimit,
    InvalidRange,
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "DOCX comments part error {self:?}")
    }
}

impl std::error::Error for Error {}

type Result<T> = std::result::Result<T, Error>;

/// Check word/comments.xml in isolation. The review profile requires a
/// decimal u32 ID, a nonempty author and an RFC 3339 UTC date per definition.
/// Initials are optional. Nested definitions and inline parent links are invalid.
pub fn validate(comments_xml: &str) -> Result<Report> {
    Ok(definitions(comments_xml)?.report)
}

/// Check word/document.xml (or a w:body fragment), word/comments.xml and,
/// if present, word/commentsExtended.xml. Each root needs exactly one start
/// followed by one end. Ranges may overlap. Replies inherit their root's
/// range. References, when present, must follow the corresponding range.
pub fn validate_parts(
    document_xml: &str,
    comments_xml: &str,
    comments_extended_xml: Option<&str>,
) -> Result<Report> {
    if document_xml.len() > MAX_XML_BYTES
        || comments_extended_xml.is_some_and(|xml| xml.len() > MAX_EXTENDED_BYTES)
    {
        return Err(Error::XmlLimit);
    }
    let mut inventory = definitions(comments_xml)?;
    if let Some(xml) = comments_extended_xml {
        inventory.link_threads(xml)?;
    }
    inventory.check_ranges(document_xml)?;
    Ok(inventory.report)
}

// roxmltree 0.21 recognizes only a literal space following "<?xml".
// Consume the UTF-8 declaration separately using XML 1.0 S throughout.
const XML_S: [char; 4] = [' ', '\t', '\r', '\n'];

fn declaration(instruction: &str) -> Result<()> {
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
fn preflight(xml: &str) -> Result<&str> {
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

fn forbidden(c: char) -> bool {
    c.is_control()
        || matches!(c, '\u{00ad}' | '\u{034f}' | '\u{061c}' | '\u{180e}'
            | '\u{200b}'..='\u{200f}' | '\u{2028}'..='\u{202e}' | '\u{2060}'..='\u{206f}'
            | '\u{feff}' | '\u{fffe}' | '\u{ffff}' | '\u{e0000}'..='\u{e007f}')
}

fn parse(xml: &str) -> Result<Document<'_>> {
    let doc = Document::parse_with_options(
        preflight(xml)?,
        ParsingOptions {
            allow_dtd: false,
            nodes_limit: MAX_NODES,
            ..Default::default()
        },
    )
    .map_err(|_| Error::InvalidXml)?;
    check_nodes(&doc)?;
    Ok(doc)
}

fn check_nodes(doc: &Document<'_>) -> Result<()> {
    for node in doc.descendants() {
        if node.is_pi() {
            return Err(Error::UnsupportedMarkup);
        }
        if node.is_text()
            && !node
                .parent_element()
                .is_some_and(|p| p.has_tag_name((W, "t")))
            && !node
                .text()
                .is_some_and(|s| s.trim_matches(XML_S).is_empty())
        {
            return Err(Error::UnsupportedMarkup);
        }
        if !node.is_element() {
            continue;
        }
        // ancestors() includes the element itself, even for empty leaves.
        if node.ancestors().filter(Node::is_element).count() > MAX_XML_DEPTH
            || node.tag_name().name().len() > 128
            || node
                .attributes()
                .any(|a| a.name().len() > 128 || a.value().len() > 4096)
        {
            return Err(Error::XmlLimit);
        }
    }
    Ok(())
}

fn comment_id(node: Node<'_, '_>) -> Result<CommentId> {
    node.attribute((W, "id"))
        .filter(|s| s.len() <= 10 && s.bytes().all(|b| b.is_ascii_digit()))
        .and_then(|s| s.parse().ok())
        .ok_or(Error::InvalidId)
}

fn paragraph_id(value: &str) -> Result<u32> {
    if value.len() != 8 || !value.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(Error::InvalidThread);
    }
    u32::from_str_radix(value, 16)
        .ok()
        .filter(|n| (1..=0x7fff_ffff).contains(n))
        .ok_or(Error::InvalidThread)
}

fn attribution(node: Node<'_, '_>) -> Result<()> {
    if node.attributes().any(|a| {
        a.namespace() != Some(W) || !matches!(a.name(), "id" | "author" | "initials" | "date")
    }) {
        return Err(Error::UnsupportedMarkup);
    }
    for (key, error) in [
        ("author", Error::InvalidAuthor),
        ("initials", Error::InvalidInitials),
    ] {
        let Some(attr) = node.attribute_node((W, key)) else {
            if key == "author" {
                return Err(error);
            }
            continue;
        };
        // Literal XML whitespace is normalized to spaces before value().
        let raw = node
            .document()
            .input_text()
            .get(attr.range_value())
            .ok_or(error)?;
        let name = attr.value();
        if raw.contains(['\t', '\r', '\n'])
            || name.is_empty()
            || name.len() > MAX_AUTHOR_BYTES
            || name.trim() != name
            || name.chars().any(forbidden)
        {
            return Err(error);
        }
    }
    let date = node
        .attribute((W, "date"))
        .filter(|s| s.len() <= 30 && !s.starts_with("0000"))
        .ok_or(Error::InvalidDate)?;
    TimestampUtc::new(date).map_err(|_| Error::InvalidDate)?;
    Ok(())
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Range {
    Absent,
    Started,
    Ended,
}

struct Comment {
    root: CommentId,
    range: Range,
    referenced: bool,
}

#[derive(Default)]
struct Inventory {
    comments: HashMap<CommentId, Comment>,
    by_paragraph: HashMap<u32, CommentId>,
    report: Report,
}

fn definitions(xml: &str) -> Result<Inventory> {
    let doc = parse(xml)?;
    let root = doc.root_element();
    if !root.has_tag_name((W, "comments")) {
        return Err(Error::UnsupportedMarkup);
    }
    let mut inventory = Inventory::default();
    for node in root.children().filter(Node::is_element) {
        if !node.has_tag_name((W, "comment")) {
            return Err(Error::UnsupportedMarkup);
        }
        if inventory.comments.len() >= MAX_COMMENTS {
            return Err(Error::CommentLimit);
        }
        let id = comment_id(node)?;
        attribution(node)?;
        let (bytes, para) = comment_body(node)?;
        inventory.report.text_bytes = inventory
            .report
            .text_bytes
            .checked_add(bytes)
            .filter(|&n| n <= MAX_TOTAL_TEXT_BYTES)
            .ok_or(Error::TextLimit)?;
        let comment = Comment {
            root: id,
            range: Range::Absent,
            referenced: false,
        };
        inventory
            .comments
            .try_reserve(1)
            .map_err(|_| Error::CommentLimit)?;
        if inventory.comments.insert(id, comment).is_some() {
            return Err(Error::DuplicateId);
        }
        if let Some(para) = para {
            inventory
                .by_paragraph
                .try_reserve(1)
                .map_err(|_| Error::CommentLimit)?;
            if inventory.by_paragraph.insert(para, id).is_some() {
                return Err(Error::InvalidThread);
            }
        }
    }
    inventory.report.comments = inventory.comments.len();
    inventory.report.max_thread_depth = usize::from(!inventory.comments.is_empty());
    Ok(inventory)
}

// Only the final paragraph can carry the thread key in the review profile.
// Sum every text node, including entity expansions and CDATA split by comments.
fn comment_body(comment: Node<'_, '_>) -> Result<(usize, Option<u32>)> {
    let mut bytes = 0usize;
    let mut seen_paragraph = false;
    let mut para = None;
    for node in comment.descendants().skip(1) {
        let parent = node.parent_element().ok_or(Error::UnsupportedMarkup)?;
        let cost = if node.is_text() && parent.has_tag_name((W, "t")) {
            let text = node.text().ok_or(Error::InvalidXml)?;
            if text
                .chars()
                .any(|c| !matches!(c, '\t' | '\r' | '\n') && forbidden(c))
            {
                return Err(Error::InvalidText);
            }
            text.len()
        } else if node.is_element() {
            let tag = node.tag_name();
            if tag.namespace() != Some(W) {
                return Err(Error::UnsupportedMarkup);
            }
            match (parent.tag_name().name(), tag.name()) {
                ("comment", "p") if para.is_none() => {
                    para = node
                        .attribute((W14, "paraId"))
                        .map(paragraph_id)
                        .transpose()?;
                    let separator = usize::from(seen_paragraph);
                    seen_paragraph = true;
                    separator
                }
                ("p", "r" | "pPr") | ("r", "rPr" | "t") => 0,
                ("r", "br" | "cr" | "tab") if !node.has_children() => 1,
                ("r", "annotationRef") if !node.has_children() => 0,
                ("pPr", "pStyle" | "jc" | "spacing" | "ind")
                | ("rPr", "rStyle" | "b" | "i" | "u" | "color" | "sz" | "rFonts" | "lang")
                    if !node.has_children() =>
                {
                    0
                }
                _ => return Err(Error::UnsupportedMarkup),
            }
        } else {
            continue;
        };
        bytes = bytes
            .checked_add(cost)
            .filter(|&n| n <= MAX_COMMENT_TEXT_BYTES)
            .ok_or(Error::TextLimit)?;
    }
    if !seen_paragraph {
        return Err(Error::UnsupportedMarkup);
    }
    Ok((bytes, para))
}

impl Inventory {
    fn link_threads(&mut self, xml: &str) -> Result<()> {
        let doc = parse(xml)?;
        let root = doc.root_element();
        if !root.has_tag_name((W15, "commentsEx")) || self.by_paragraph.len() != self.comments.len()
        {
            return Err(Error::InvalidThread);
        }
        let lookup = |raw: &str| {
            self.by_paragraph
                .get(&paragraph_id(raw)?)
                .copied()
                .ok_or(Error::InvalidThread)
        };
        let mut parents = HashMap::new();
        parents
            .try_reserve(self.comments.len())
            .map_err(|_| Error::CommentLimit)?;
        for node in root.children().filter(Node::is_element) {
            if parents.len() >= self.comments.len()
                || !node.has_tag_name((W15, "commentEx"))
                || node.has_children()
                || node.attributes().any(|a| {
                    a.namespace() != Some(W15)
                        || !matches!(a.name(), "paraId" | "paraIdParent" | "done")
                })
                || !matches!(node.attribute((W15, "done")), None | Some("0" | "1"))
            {
                return Err(Error::InvalidThread);
            }
            let id = lookup(
                node.attribute((W15, "paraId"))
                    .ok_or(Error::InvalidThread)?,
            )?;
            let parent = node
                .attribute((W15, "paraIdParent"))
                .map(lookup)
                .transpose()?;
            if parents.insert(id, parent).is_some() {
                return Err(Error::InvalidThread);
            }
        }
        // Resolve only after indexing all entries. Walking at most the depth
        // budget per definition also bounds cycles without recursion.
        for (&id, comment) in &mut self.comments {
            let mut current = id;
            let mut depth = 1usize;
            while let Some(&parent) = parents.get(&current).ok_or(Error::InvalidThread)?.as_ref() {
                if parent == id {
                    return Err(Error::InvalidThread);
                }
                depth = depth
                    .checked_add(1)
                    .filter(|&n| n <= MAX_THREAD_DEPTH)
                    .ok_or(Error::ThreadLimit)?;
                current = parent;
            }
            comment.root = current;
            self.report.max_thread_depth = self.report.max_thread_depth.max(depth);
        }
        Ok(())
    }

    fn check_ranges(&mut self, xml: &str) -> Result<()> {
        let doc = parse(xml)?;
        let root = doc.root_element();
        let body = if root.has_tag_name((W, "document")) {
            let mut children = root.children().filter(Node::is_element);
            children
                .next()
                .filter(|_| children.next().is_none())
                .ok_or(Error::UnsupportedMarkup)?
        } else {
            root
        };
        if !body.has_tag_name((W, "body")) {
            return Err(Error::UnsupportedMarkup);
        }
        for node in body.descendants().skip(1).filter(Node::is_element) {
            let tag = node.tag_name();
            if tag.namespace() != Some(W)
                || matches!(
                    tag.name(),
                    "document" | "body" | "comments" | "comment" | "altChunk" | "subDoc"
                )
            {
                return Err(Error::UnsupportedMarkup);
            }
            if !matches!(
                tag.name(),
                "commentRangeStart" | "commentRangeEnd" | "commentReference"
            ) {
                continue;
            }
            if node.has_children() || node.attributes().len() != 1 {
                return Err(Error::InvalidRange);
            }
            let id = comment_id(node)?;
            let parent = node.parent_element().ok_or(Error::InvalidRange)?;
            let owner = self.comments.get(&id).ok_or(Error::InvalidRange)?.root;
            if tag.name() == "commentReference" {
                if !parent.has_tag_name((W, "r"))
                    || !parent
                        .parent_element()
                        .is_some_and(|p| p.has_tag_name((W, "p")))
                    || self.comments.get(&owner).ok_or(Error::InvalidRange)?.range != Range::Ended
                {
                    return Err(Error::InvalidRange);
                }
                let comment = self.comments.get_mut(&id).ok_or(Error::InvalidRange)?;
                if comment.referenced {
                    return Err(Error::InvalidRange);
                }
                comment.referenced = true;
            } else {
                if owner != id || !parent.has_tag_name((W, "p")) {
                    return Err(Error::InvalidRange);
                }
                let comment = self.comments.get_mut(&id).ok_or(Error::InvalidRange)?;
                comment.range = match (tag.name(), comment.range) {
                    ("commentRangeStart", Range::Absent) => Range::Started,
                    ("commentRangeEnd", Range::Started) => Range::Ended,
                    _ => return Err(Error::InvalidRange),
                };
            }
        }
        if self
            .comments
            .iter()
            .any(|(&id, c)| id == c.root && c.range != Range::Ended)
        {
            return Err(Error::InvalidRange);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;
    use proptest::test_runner::RngSeed;

    const DATE: &str = "2000-02-29T23:59:59.123456789Z";
    const START: &str = "<w:commentRangeStart w:id='0'/>";
    const END: &str = "<w:commentRangeEnd w:id='0'/>";
    const REF: &str = "<w:r><w:commentReference w:id='0'/></w:r>";

    fn comments(inner: &str) -> String {
        format!("<w:comments xmlns:w='{W}' xmlns:w14='{W14}'>{inner}</w:comments>")
    }

    fn definition(id: &str, text: &str) -> String {
        format!(
            "<w:comment w:id='{id}' w:author='Reviewer' w:initials='AB' w:date='{DATE}'>\
                 <w:p><w:r><w:t>{text}</w:t></w:r></w:p></w:comment>"
        )
    }

    fn body(markup: &str) -> String {
        format!("<w:body xmlns:w='{W}'><w:p>{markup}</w:p></w:body>")
    }

    #[test]
    fn counts_decoded_multiline_text_across_nodes_and_runs() {
        assert_eq!(validate(&comments("")), Ok(Report::default()));
        let first = definition(
            "0",
            "é&amp;<!-- -->a<![CDATA[<b>]]>\t\n&#13;</w:t>\
            <w:tab/><w:br/><w:cr/></w:r></w:p><w:p><w:r><w:t>λ",
        );
        let xml = comments(&(first + &definition("4294967295", "字")))
            .replace("w:", "x:")
            .replace("xmlns:w=", "xmlns:x=");
        assert_eq!(
            validate(&xml),
            Ok(Report {
                comments: 2,
                text_bytes: "é&a<b>\t\n\r\t\n\r\nλ字".len(),
                max_thread_depth: 1,
            })
        );
    }

    #[test]
    fn rejects_wrong_namespaces_misplaced_markers_and_inline_threads() {
        let valid = comments(&definition("7", "ok"));
        for xml in [
            valid.replace(W, "urn:other"),
            valid.replace("w:id", "id"),
            valid.replace("w:author", "w14:author"),
            valid.replace("w:comment ", "w14:comment "),
            valid.replace("w:id", "w:parent='1' w:id"),
            valid.replace("<w:r>", "<w:commentRangeStart w:id='7'/><w:r>"),
            valid.replace("<w:p>", &format!("{}<w:p>", definition("1", "x"))),
            valid.replace("<w:t>", "<w:t><w:tab/>"),
            comments("stray"),
            comments("<w:p/>"),
        ] {
            assert!(validate(&xml).is_err());
        }
        for id in ["", "-1", "+1", " 1", "１", "4294967296", "00000000001"] {
            assert_eq!(
                validate(&comments(&definition(id, "x"))),
                Err(Error::InvalidId)
            );
        }
    }

    #[test]
    fn checks_raw_and_decoded_metadata_and_calendar_dates() {
        let xml = comments(&definition("1", "body"));
        for bad in [
            "\t",
            "\r",
            "\n",
            "&#x9;",
            "&#13;",
            "&#x7f;",
            "\u{85}",
            "&#xad;",
            "\u{034f}",
            "\u{061c}",
            "\u{180e}",
            "\u{200b}",
            "\u{200f}",
            "\u{2028}",
            "&#x2029;",
            "&#x202e;",
            "\u{2066}",
            "\u{feff}",
            "&#xe0001;",
            "\u{e007f}",
        ] {
            let name = format!("a{bad}b");
            assert_eq!(
                validate(&xml.replace("Reviewer", &name)),
                Err(Error::InvalidAuthor)
            );
            assert_eq!(
                validate(&xml.replace("AB", &name)),
                Err(Error::InvalidInitials)
            );
        }
        for bad in [
            "",
            " ",
            " leading",
            "trailing ",
            &"a".repeat(MAX_AUTHOR_BYTES + 1),
        ] {
            assert_eq!(
                validate(&xml.replace("Reviewer", bad)),
                Err(Error::InvalidAuthor)
            );
            assert_eq!(
                validate(&xml.replace("AB", bad)),
                Err(Error::InvalidInitials)
            );
        }
        let full = "é".repeat(MAX_AUTHOR_BYTES / 2);
        assert!(validate(
            &xml.replace("Reviewer", &full)
                .replace(" w:initials='AB'", "")
        )
        .is_ok());
        assert_eq!(
            validate(&xml.replace(" w:author='Reviewer'", "")),
            Err(Error::InvalidAuthor)
        );
        assert_eq!(
            validate(&xml.replace(&format!(" w:date='{DATE}'"), "")),
            Err(Error::InvalidDate)
        );
        for bad in [
            "",
            "0000-01-01T00:00:00Z",
            "1900-02-29T12:00:00Z",
            "2001-04-31T00:00:00Z",
            "2000-02-29T24:00:00Z",
            "2000-02-29T00:00:00+00:00",
            "2000-02-29T00:00:00.0000000000Z",
        ] {
            assert_eq!(validate(&xml.replace(DATE, bad)), Err(Error::InvalidDate));
        }
        assert_eq!(
            validate(&xml.replace("body", "&#x202e;")),
            Err(Error::InvalidText)
        );
    }

    #[test]
    fn independent_inclusive_count_and_utf8_budgets() {
        let mut defs: String = (0..MAX_COMMENTS)
            .map(|n| definition(&n.to_string(), "x"))
            .collect();
        assert_eq!(validate(&comments(&defs)).unwrap().comments, MAX_COMMENTS);
        defs.push_str(&definition(&MAX_COMMENTS.to_string(), "x"));
        assert_eq!(validate(&comments(&defs)), Err(Error::CommentLimit));

        let full = "é".repeat(MAX_COMMENT_TEXT_BYTES / 2);
        let over = format!("{full}</w:t></w:r><w:r><w:t>&amp;");
        assert_eq!(
            validate(&comments(&definition("1", &over))),
            Err(Error::TextLimit)
        );
        let mut total: String = (0..MAX_TOTAL_TEXT_BYTES / MAX_COMMENT_TEXT_BYTES)
            .map(|n| definition(&n.to_string(), &full))
            .collect();
        assert_eq!(
            validate(&comments(&total)).unwrap().text_bytes,
            MAX_TOTAL_TEXT_BYTES
        );
        total.push_str(&definition("1234", "a"));
        assert_eq!(validate(&comments(&total)), Err(Error::TextLimit));
    }

    #[test]
    fn ranges_are_paired_by_numeric_id_and_may_overlap() {
        let defs = comments(&(definition("00", "a") + &definition("1", "b")));
        let markers = format!(
            "{START}{}{END}{REF}</w:p><w:p>{}",
            START.replace('0', "1"),
            END.replace('0', "1")
        );
        let doc = format!("<w:document xmlns:w='{W}'>{}</w:document>", body(&markers));
        assert_eq!(validate_parts(&doc, &defs, None).unwrap().comments, 2);

        let defs = comments(&definition("0", "x"));
        let pair = format!("{START}{END}");
        for invalid in [
            String::new(),
            START.to_owned(),
            END.to_owned(),
            format!("{END}{START}"),
            pair.repeat(2),
            format!("{START}{pair}"),
            format!("{pair}{END}"),
            format!("{REF}{pair}"),
            format!("{pair}{REF}{REF}"),
            pair.replace('0', "1"),
            pair.replace("w:id", "id"),
            pair.replace("w:commentRangeEnd", "commentRangeEnd"),
            format!("<w:r>{pair}</w:r>"),
            format!("{pair}{}", REF.replace('0', "11")),
        ] {
            assert!(validate_parts(&body(&invalid), &defs, None).is_err());
        }
    }

    fn chain(count: usize) -> (String, String) {
        let mut defs = String::new();
        let mut ext = format!("<w15:commentsEx xmlns:w15='{W15}'>");
        for id in (0..count).rev() {
            let para = id + 10;
            defs.push_str(
                &definition(&id.to_string(), "reply")
                    .replace("<w:p>", &format!("<w:p w14:paraId='{para:08x}'>")),
            );
            ext.push_str(&format!("<w15:commentEx w15:paraId='{para:08X}'"));
            if id > 0 {
                ext.push_str(&format!(" w15:paraIdParent='{:08X}'", para - 1));
            }
            ext.push_str("/>");
        }
        ext.push_str("</w15:commentsEx>");
        (comments(&defs), ext)
    }

    #[test]
    fn reply_depth_uses_real_extension_links_in_any_order() {
        let doc = body(&format!("{START}{END}{REF}{}", REF.replace('0', "1")));
        let (defs, ext) = chain(MAX_THREAD_DEPTH);
        assert_eq!(
            validate_parts(&doc, &defs, Some(&ext))
                .unwrap()
                .max_thread_depth,
            MAX_THREAD_DEPTH
        );
        let (defs, ext) = chain(MAX_THREAD_DEPTH + 1);
        assert_eq!(
            validate_parts(&doc, &defs, Some(&ext)),
            Err(Error::ThreadLimit)
        );
        let (defs, ext) = chain(2);
        for invalid in [
            ext.replace("Parent='0000000A'", "Parent='0000000B'"),
            ext.replace("Parent='0000000A'", "Parent='0000000C'"),
            ext.replace("Id='0000000A'", "Id='0000000A' w15:paraIdParent='0000000B'"),
            ext.replace("Id='0000000A'", "Id='0000000B'"),
            ext.replace("<w15:commentEx w15:paraId='0000000A'/>", ""),
            ext.replace("w15:paraIdParent", "paraIdParent"),
        ] {
            assert_eq!(
                validate_parts(&doc, &defs, Some(&invalid)),
                Err(Error::InvalidThread)
            );
        }
        assert!(validate_parts(&doc, &defs, None).is_err());
        let reply_range = format!("{START}{END}").replace('0', "1");
        assert_eq!(
            validate_parts(
                &body(&format!("{START}{END}{reply_range}")),
                &defs,
                Some(&ext)
            ),
            Err(Error::InvalidRange)
        );
    }

    #[test]
    fn preflight_respects_delimiters_and_xml_declaration_whitespace() {
        let xml = comments(&definition("0", "<![CDATA[</w:t><w:p/>]]><!--><w:p>-->"));
        for space in [" ", "\t", "\r", "\n", "\r\n\t "] {
            let decl =
                format!("\u{feff}<?xml{space}version = '1.0' encoding='utf-8' standalone='yes'?>");
            assert!(validate(&format!("{decl}{xml}")).is_ok());
        }
        for bad in [
            "<?xml\u{a0}version='1.0'?>",
            "<?xml version='1.1'?>",
            "<?xml version='1.0'encoding='UTF-8'?>",
            "<?xml-stylesheet?>",
            "<!DOCTYPE comments>",
            " <?xml\nversion='1.0'?>",
        ] {
            assert!(validate(&format!("{bad}{xml}")).is_err());
        }
        for incomplete in ["<!-->", "<!--->", "<![CDATA[]>", "<?>"] {
            assert_eq!(preflight(&comments(incomplete)), Err(Error::InvalidXml));
        }
        let open = "<w:p>".repeat(MAX_XML_DEPTH / 2);
        let close = "</w:p>".repeat(MAX_XML_DEPTH / 2);
        let hidden = comments(&format!(
            "{open}<!-->{close}-->{open}{close}<!-->{open}-->{close}"
        ));
        assert_eq!(preflight(&hidden), Err(Error::XmlLimit));
        assert_eq!(validate(&"<w:p>".repeat(4096)), Err(Error::XmlLimit));
    }

    #[test]
    fn scanner_and_parsed_depth_include_empty_leaf_and_root() {
        for (depth, expected) in [
            (MAX_XML_DEPTH, Ok(())),
            (MAX_XML_DEPTH + 1, Err(Error::XmlLimit)),
        ] {
            let n = depth - 3;
            let xml = body(&format!(
                "{}<w:br/>{}",
                "<w:sdt w:val='>'>".repeat(n),
                "</w:sdt>".repeat(n)
            ));
            assert_eq!(preflight(&xml).map(|_| ()), expected);
            assert_eq!(check_nodes(&Document::parse(&xml).unwrap()), expected);
            assert_eq!(
                validate_parts(&xml, &comments(""), None).map(|_| ()),
                expected
            );
        }
    }

    #[test]
    fn bounds_raw_xml_before_parsing_each_part() {
        let mut xml = comments("");
        xml.push_str(&" ".repeat(MAX_XML_BYTES - xml.len()));
        assert_eq!(validate(&xml), Ok(Report::default()));
        xml.push(' ');
        assert_eq!(validate(&xml), Err(Error::XmlLimit));
        assert_eq!(validate_parts(&xml, "", None), Err(Error::XmlLimit));
        assert_eq!(
            validate_parts("", "", Some(&" ".repeat(MAX_EXTENDED_BYTES + 1))),
            Err(Error::XmlLimit)
        );
        for raw in [
            "<".repeat(MAX_NODES as usize + 1),
            "=".repeat(65_537),
            "xmlns".repeat(129),
            format!("<w:p {}/>", "w:x='>' ".repeat(129)),
            format!("<w:p w:x='{}'/>", "a".repeat(16_384)),
        ] {
            assert_eq!(validate(&comments(&raw)), Err(Error::XmlLimit));
        }
    }

    #[test]
    fn diagnostics_do_not_retain_input_or_parser_errors() {
        let def = definition("7", "private-text").replace("Reviewer", "private-author");
        for bad in [
            def.repeat(2),
            def.replace(DATE, "private-date"),
            def.replace("private-author", "private-author&#9;"),
            def.replace("</w:t>", "</w:private-text>"),
        ] {
            let error = validate(&comments(&bad)).unwrap_err();
            assert!(!format!("{error} {error:?}").contains("private-"));
            assert!(std::error::Error::source(&error).is_none());
        }
    }

    proptest! {
        #![proptest_config(ProptestConfig {
            cases: 256,
            max_shrink_iters: 1024,
            failure_persistence: None,
            rng_seed: RngSeed::Fixed(0x5E71_0054_0000_0007),
            ..ProptestConfig::default()
        })]

        #[test]
        fn numeric_aliases_are_duplicates(id in 0u32..1_000_000_000) {
            let first = definition(&id.to_string(), "a");
            let alias = definition(&format!("&#48;{id}"), "b");
            prop_assert_eq!(validate(&comments(&(first + &alias))), Err(Error::DuplicateId));
        }
    }
}
