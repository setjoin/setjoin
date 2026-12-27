//! Read-only integrity checks for one unpacked WordprocessingML document.
//!
//! This profile requires properly nested bookmark ranges. Each REF or PAGEREF
//! depends on a named bookmark, including forward references. Every enclosing
//! range acquires that dependency. One canonical `_GoBack` marker is allowed
//! for Word's cursor position, but it cannot be a field target.
//!
//! Both simple and run-split complex fields are supported. Nested fields,
//! bookmarks crossing field boundaries and other field commands are rejected.
//! Nothing is evaluated, fetched or written.

#![forbid(unsafe_code)]

use std::collections::BTreeMap;

use roxmltree::{Document, Node, NodeId, ParsingOptions};

pub use crate::captions::{MAX_BOOKMARKS, MAX_REFERENCES};
use crate::package::WML_NS as W;
pub use crate::toc::{MAX_INSTRUCTION_BYTES, MAX_XML_BYTES};

pub const MAX_BOOKMARK_DEPTH: usize = 32;
/// Maximum number of edges on a path between bookmarks.
pub const MAX_REFERENCE_DEPTH: usize = 32;
pub const MAX_TOTAL_INSTRUCTION_BYTES: usize = 1024 * 1024;
const MAX_NAME_CHARS: usize = 40;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    Invalid(&'static str),
    Limit(&'static str),
    DuplicateId(u32),
    DuplicateName,
    ReservedName,
    MismatchedEnd(u32),
    UnclosedBookmark(u32),
    MissingTarget,
    CircularReference,
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "DOCX bookmark error {self:?}")
    }
}

impl std::error::Error for Error {}

type Result<T> = std::result::Result<T, Error>;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Report {
    pub bookmarks: usize,
    /// Counts fields once, even outside bookmarks or inside multiple ranges.
    pub references: usize,
    pub max_reference_depth: usize,
}

/// Validate `word/document.xml` as a whole. No partial report is returned.
/// Names start with a letter or underscore and contain letters, numbers and
/// underscores. Matching uses Unicode lowercase keys. Supported switches
/// are `\h`, `\p` and `\* MERGEFORMAT`, each at most once.
pub fn validate(document_xml: &str) -> Result<Report> {
    let doc = parse(document_xml)?;
    let root = doc.root_element();
    let mut children = root.children().filter(Node::is_element);
    let body = children
        .next()
        .filter(|n| n.has_tag_name((W, "body")))
        .ok_or(Error::Invalid("missing body"))?;
    if !root.has_tag_name((W, "document")) || children.next().is_some() {
        return Err(Error::Invalid("document structure"));
    }

    let mut scan = Scan::default();
    for node in body.descendants().skip(1).filter(Node::is_element) {
        scan.visit(node)?;
    }
    scan.finish()
}

fn parse(xml: &str) -> Result<Document<'_>> {
    if xml.len() > MAX_XML_BYTES {
        return Err(Error::Limit("XML bytes"));
    }
    // Bound namespace expansion and attribute comparisons before tree construction.
    let mut namespaces = 0usize;
    for fragment in xml.split('<').skip(1) {
        let tag = crate::model::tag_header(fragment).unwrap_or(fragment);
        namespaces = namespaces
            .checked_add(tag.matches("xmlns").count())
            .ok_or(Error::Limit("namespaces"))?;
        if namespaces > 256 || tag.matches('=').count() > 128 {
            return Err(Error::Limit("XML attributes"));
        }
    }
    let doc = Document::parse_with_options(
        xml,
        ParsingOptions {
            allow_dtd: false,
            nodes_limit: 262_144,
            ..Default::default()
        },
    )
    .map_err(|e| match e {
        roxmltree::Error::NodesLimitReached => Error::Limit("XML nodes"),
        _ => Error::Invalid("XML"),
    })?;
    for n in doc.descendants() {
        if n.ancestors().nth(65).is_some()
            || n.tag_name().name().len() > 128
            || n.attributes()
                .any(|a| a.name().len() > 128 || a.value().len() > 4096)
        {
            return Err(Error::Limit("XML depth or token"));
        }
        if n.is_pi()
            || matches!(
                n.tag_name().name(),
                "AlternateContent"
                    | "altChunk"
                    | "subDoc"
                    | "object"
                    | "script"
                    | "control"
                    | "delInstrText"
                    | "ins"
                    | "del"
                    | "moveFrom"
                    | "moveTo"
                    | "txbxContent"
            )
        {
            return Err(Error::Invalid("unsupported markup"));
        }
    }
    Ok(doc)
}

fn name_key(name: &str) -> Result<String> {
    if name.len() > MAX_NAME_CHARS * 4 || name.chars().count() > MAX_NAME_CHARS {
        return Err(Error::Limit("bookmark name"));
    }
    if !name.starts_with(|c: char| c == '_' || c.is_alphabetic())
        || !name.chars().all(|c| c == '_' || c.is_alphanumeric())
    {
        return Err(Error::Invalid("bookmark name"));
    }
    Ok(name.to_lowercase())
}

fn bookmark_id(node: Node<'_, '_>) -> Result<u32> {
    node.attribute((W, "id"))
        .filter(|s| s.len() <= 10 && s.bytes().all(|b| b.is_ascii_digit()))
        .and_then(|s| s.parse().ok())
        .filter(|&id| id <= i32::MAX as u32)
        .ok_or(Error::Invalid("bookmark ID"))
}

fn target(code: &str) -> Result<String> {
    let mut words = code.split_ascii_whitespace();
    let command = words.next().ok_or(Error::Invalid("empty field"))?;
    if !command.eq_ignore_ascii_case("REF") && !command.eq_ignore_ascii_case("PAGEREF") {
        return Err(Error::Invalid("field command"));
    }
    let raw = words
        .next()
        .ok_or(Error::Invalid("missing field argument"))?;
    let name = match raw.strip_prefix('"') {
        Some(quoted) => quoted
            .strip_suffix('"')
            .ok_or(Error::Invalid("quoted target"))?,
        None => raw,
    };
    let key = name_key(name)?;
    if key == "_goback" {
        return Err(Error::ReservedName);
    }

    let (mut hyperlink, mut position, mut format) = (false, false, false);
    while let Some(word) = words.next() {
        if !hyperlink && word.eq_ignore_ascii_case(r"\h") {
            hyperlink = true;
        } else if !position && word.eq_ignore_ascii_case(r"\p") {
            position = true;
        } else if !format
            && word == r"\*"
            && words
                .next()
                .is_some_and(|s| s.eq_ignore_ascii_case("MERGEFORMAT"))
        {
            format = true;
        } else {
            return Err(Error::Invalid("field switch or argument"));
        }
    }
    Ok(key)
}

#[derive(Default)]
struct Vertex {
    targets: Vec<u32>,
    incoming: usize,
    depth: usize,
}

struct Field {
    container: NodeId,
    code: String,
    separated: bool,
}

#[derive(Default)]
struct Scan {
    names: BTreeMap<String, u32>,
    graph: BTreeMap<u32, Vertex>,
    open: Vec<u32>,
    field: Option<Field>,
    // Each field stores at most MAX_BOOKMARK_DEPTH source IDs.
    pending: Vec<(Vec<u32>, String)>,
    instruction_bytes: usize,
}

impl Scan {
    fn visit(&mut self, node: Node<'_, '_>) -> Result<()> {
        let tag = node.tag_name();
        match tag.name() {
            "body" | "document" => return Err(Error::Invalid("nested document")),
            "bookmarkStart" | "bookmarkEnd" | "fldSimple" | "fldChar" | "instrText" => {}
            _ => {
                if self.field.as_ref().is_some_and(|f| !f.separated)
                    && !node.has_tag_name((W, "r"))
                    && !node.ancestors().any(|a| a.has_tag_name((W, "rPr")))
                {
                    return Err(Error::Invalid("content in field instruction"));
                }
                return Ok(());
            }
        }
        if tag.namespace() != Some(W) {
            return Err(Error::Invalid("marker namespace"));
        }
        // A declaration in formatting, cached field output or foreign markup
        // must never satisfy a reference in the document's main story.
        let mut parents = node.ancestors().skip(1).filter(Node::is_element);
        if matches!(tag.name(), "fldChar" | "instrText")
            && !parents.next().is_some_and(|r| r.has_tag_name((W, "r")))
        {
            return Err(Error::Invalid("field run"));
        }
        for parent in parents {
            let tag = parent.tag_name();
            if tag.namespace() != Some(W)
                || !matches!(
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
            {
                return Err(Error::Invalid("bookmark or field placement"));
            }
        }
        match tag.name() {
            "fldChar" | "instrText" => self.complex(node),
            _ if self.field.is_some() => Err(Error::Invalid("overlapping field")),
            "fldSimple" => {
                check_attributes(node, &["instr", "dirty", "fldLock"])?;
                self.reference(
                    node.attribute((W, "instr"))
                        .ok_or(Error::Invalid("instruction"))?,
                )
            }
            _ => self.bookmark(node),
        }
    }

    fn bookmark(&mut self, node: Node<'_, '_>) -> Result<()> {
        if node.has_children() {
            return Err(Error::Invalid("bookmark content"));
        }
        let id = bookmark_id(node)?;
        if node.has_tag_name((W, "bookmarkEnd")) {
            check_attributes(node, &["id"])?;
            if self.open.pop() != Some(id) {
                return Err(Error::MismatchedEnd(id));
            }
            return Ok(());
        }

        check_attributes(node, &["id", "name"])?;
        if self.graph.len() >= MAX_BOOKMARKS {
            return Err(Error::Limit("bookmarks"));
        }
        if self.open.len() >= MAX_BOOKMARK_DEPTH {
            return Err(Error::Limit("bookmark depth"));
        }
        let name = node
            .attribute((W, "name"))
            .ok_or(Error::Invalid("bookmark name"))?;
        let key = name_key(name)?;
        if key == "_goback" && name != "_GoBack" {
            return Err(Error::ReservedName);
        }
        if self.graph.insert(id, Vertex::default()).is_some() {
            return Err(Error::DuplicateId(id));
        }
        if self.names.insert(key, id).is_some() {
            return Err(Error::DuplicateName);
        }
        self.open.push(id);
        Ok(())
    }

    fn reference(&mut self, code: &str) -> Result<()> {
        if self.pending.len() >= MAX_REFERENCES {
            return Err(Error::Limit("references"));
        }
        if code.len() > MAX_INSTRUCTION_BYTES {
            return Err(Error::Limit("instruction bytes"));
        }
        self.instruction_bytes = self
            .instruction_bytes
            .checked_add(code.len())
            .filter(|&len| len <= MAX_TOTAL_INSTRUCTION_BYTES)
            .ok_or(Error::Limit("total instruction bytes"))?;
        self.pending.push((self.open.clone(), target(code)?));
        Ok(())
    }

    fn complex(&mut self, node: Node<'_, '_>) -> Result<()> {
        let container = node
            .parent_element()
            .and_then(|r| r.parent_element())
            .ok_or(Error::Invalid("field run"))?
            .id();
        if self
            .field
            .as_ref()
            .is_some_and(|f| f.container != container)
        {
            return Err(Error::Invalid("field spans containers"));
        }
        if node.has_tag_name((W, "instrText")) {
            let field = self
                .field
                .as_mut()
                .filter(|f| !f.separated)
                .ok_or(Error::Invalid("unexpected instruction"))?;
            const XML_NS: &str = "http://www.w3.org/XML/1998/namespace";
            if node
                .attributes()
                .any(|a| a.namespace() != Some(XML_NS) || a.name() != "space")
            {
                return Err(Error::Invalid("instruction attribute"));
            }
            for child in node.children() {
                if !child.is_text() {
                    return Err(Error::Invalid("instruction content"));
                }
                let part = child.text().ok_or(Error::Invalid("instruction text"))?;
                if field
                    .code
                    .len()
                    .checked_add(part.len())
                    .is_none_or(|len| len > MAX_INSTRUCTION_BYTES)
                {
                    return Err(Error::Limit("instruction bytes"));
                }
                field.code.push_str(part);
            }
            return Ok(());
        }

        check_attributes(node, &["fldCharType", "dirty", "fldLock"])?;
        if node.has_children() {
            return Err(Error::Invalid("field marker content"));
        }
        match node.attribute((W, "fldCharType")) {
            Some("begin") if self.field.is_none() => {
                self.field = Some(Field {
                    container,
                    code: String::new(),
                    separated: false,
                });
            }
            Some("separate") => {
                self.field
                    .as_mut()
                    .filter(|f| !f.separated)
                    .ok_or(Error::Invalid("field separator"))?
                    .separated = true;
            }
            Some("end") => {
                let field = self.field.take().ok_or(Error::Invalid("field end"))?;
                self.reference(&field.code)?;
            }
            _ => return Err(Error::Invalid("field marker")),
        }
        Ok(())
    }

    fn finish(mut self) -> Result<Report> {
        if self.field.is_some() {
            return Err(Error::Invalid("unclosed field"));
        }
        if let Some(&id) = self.open.last() {
            return Err(Error::UnclosedBookmark(id));
        }
        let references = self.pending.len();
        for (sources, name) in self.pending {
            let &id = self.names.get(&name).ok_or(Error::MissingTarget)?;
            let target = self.graph.get_mut(&id).ok_or(Error::MissingTarget)?;
            target.incoming = target
                .incoming
                .checked_add(sources.len())
                .ok_or(Error::Limit("edges"))?;
            for source in sources {
                self.graph
                    .get_mut(&source)
                    .ok_or(Error::Invalid("source"))?
                    .targets
                    .push(id);
            }
        }
        Ok(Report {
            bookmarks: self.graph.len(),
            references,
            max_reference_depth: check_graph(self.graph)?,
        })
    }
}

fn check_attributes(node: Node<'_, '_>, allowed: &[&str]) -> Result<()> {
    if node
        .attributes()
        .any(|a| a.namespace() != Some(W) || !allowed.contains(&a.name()))
    {
        return Err(Error::Invalid("attribute"));
    }
    Ok(())
}

// Kahn's algorithm propagates the longest path through shared targets without
// recursion. Repeated references contribute equally to both sides of the count.
fn check_graph(mut graph: BTreeMap<u32, Vertex>) -> Result<usize> {
    let mut ready: Vec<_> = graph
        .iter()
        .filter_map(|(&id, v)| (v.incoming == 0).then_some(id))
        .collect();
    let mut longest = 0;
    while let Some(id) = ready.pop() {
        let v = graph.remove(&id).ok_or(Error::Invalid("source"))?;
        longest = longest.max(v.depth);
        for target in v.targets {
            let next = graph.get_mut(&target).ok_or(Error::MissingTarget)?;
            next.depth = next.depth.max(
                v.depth
                    .checked_add(1)
                    .ok_or(Error::Limit("reference depth"))?,
            );
            next.incoming = next.incoming.checked_sub(1).ok_or(Error::Invalid("edge"))?;
            if next.incoming == 0 {
                ready.push(target);
            }
        }
    }
    if !graph.is_empty() {
        return Err(Error::CircularReference);
    }
    if longest > MAX_REFERENCE_DEPTH {
        return Err(Error::Limit("reference depth"));
    }
    Ok(longest)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn doc(content: &str) -> String {
        format!(r#"<w:document xmlns:w="{W}"><w:body><w:p>{content}</w:p></w:body></w:document>"#)
    }

    fn check(content: &str) -> Result<Report> {
        validate(&doc(content))
    }

    fn start(id: usize, name: &str) -> String {
        format!(r#"<w:bookmarkStart w:id="{id}" w:name="{name}"/>"#)
    }

    fn end(id: usize) -> String {
        format!(r#"<w:bookmarkEnd w:id="{id}"/>"#)
    }

    fn mark(id: usize, name: &str, content: &str) -> String {
        start(id, name) + content + &end(id)
    }

    fn simple(code: &str) -> String {
        format!(r#"<w:fldSimple w:instr="{code}"/>"#)
    }

    const BEGIN: &str = r#"<w:r><w:fldChar w:fldCharType="begin"/></w:r>"#;
    const SEPARATE: &str = r#"<w:r><w:fldChar w:fldCharType="separate"/></w:r>"#;
    const END: &str = r#"<w:r><w:fldChar w:fldCharType="end"/></w:r>"#;

    fn instruction(text: &str) -> String {
        format!(r#"<w:r><w:instrText xml:space="preserve">{text}</w:instrText></w:r>"#)
    }

    #[test]
    fn forward_split_and_repeated_edges_share_a_target() {
        let code = instruction(" page") + &instruction(r#"REF "章_1" \h "#);
        let cached = "<w:r><w:t>REF Missing</w:t></w:r>";
        let first = mark(0, "Top", &format!("{BEGIN}{code}{SEPARATE}{cached}{END}"));
        let link = simple(r"ref _ref9 \P \* MERGEFORMAT");
        let second = mark(1, "章_1", &link.repeat(2));
        let xml = doc(&(simple("REF top") + &first + &second + &mark(9, "_Ref9", "")));
        assert_eq!(
            validate(&xml.replace("w:", "x:").replace("xmlns:w", "xmlns:x")),
            Ok(Report {
                bookmarks: 3,
                references: 4,
                max_reference_depth: 2
            })
        );
    }

    #[test]
    fn matching_is_nested_and_ids_are_document_wide_numbers() {
        assert_eq!(check(&end(1)), Err(Error::MismatchedEnd(1)));
        assert_eq!(check(&start(0, "a")), Err(Error::UnclosedBookmark(0)));
        assert_eq!(
            check(&(start(1, "a") + &start(2, "b") + &end(1) + &end(2))),
            Err(Error::MismatchedEnd(1))
        );
        let a = mark(1, "a", "");
        assert_eq!(check(&(a.clone() + &end(1))), Err(Error::MismatchedEnd(1)));
        assert_eq!(
            check(&(a.clone() + &mark(2, "A", ""))),
            Err(Error::DuplicateName)
        );
        let alias = r#"</w:p><w:p><w:bookmarkStart w:id="01" w:name="b"/>"#;
        assert_eq!(check(&(a + alias + &end(1))), Err(Error::DuplicateId(1)));
        for id in ["", "-1", "+1", " 1", "2147483648", "zero"] {
            assert!(check(&format!(
                r#"<w:bookmarkStart w:id="{id}" w:name="A"/><w:bookmarkEnd w:id="{id}"/>"#
            ))
            .is_err());
        }
    }

    #[test]
    fn reserved_cursor_and_name_rules() {
        let cursor = mark(0, "_GoBack", "");
        assert!(check(&cursor).is_ok());
        assert_eq!(
            check(&(cursor.clone() + &mark(1, "_GoBack", ""))),
            Err(Error::DuplicateName)
        );
        assert_eq!(
            check(&(cursor.clone() + &mark(1, "_gOBACK", ""))),
            Err(Error::ReservedName)
        );
        assert_eq!(
            check(&(cursor + &simple("PAGEREF _goback"))),
            Err(Error::ReservedName)
        );
        for name in ["", "9bad", "two words", "bad#name", r"x\h"] {
            assert!(check(&mark(1, name, "")).is_err());
        }
        assert!(check(&mark(1, &"章".repeat(MAX_NAME_CHARS), "")).is_ok());
        assert_eq!(
            check(&mark(1, &"章".repeat(MAX_NAME_CHARS + 1), "")),
            Err(Error::Limit("bookmark name"))
        );
    }

    #[test]
    fn missing_and_circular_references_include_outer_bookmarks() {
        assert_eq!(check(&simple("REF nowhere")), Err(Error::MissingTarget));
        assert_eq!(
            check(&mark(1, "A", &simple("REF a"))),
            Err(Error::CircularReference)
        );
        let nested = mark(1, "outer", &mark(2, "inner", &simple("REF B")));
        let back = mark(3, "B", &simple("PAGEREF outer"));
        assert_eq!(check(&(nested + &back)), Err(Error::CircularReference));
    }

    #[test]
    fn allowlist_applies_after_decoding_and_reassembly() {
        let anchor = mark(0, "A", "");
        for code in [
            "",
            "REF",
            "REF A extra",
            "REF &quot;A",
            "REF A&#92;h",
            r"REF A \h \H",
            r"REF A \d evil",
            r"REF A \* DDE",
            r"REF A \*",
            "PAGEREF A &#92;x",
            "INCLUDETEXT A",
            "DDEAUTO A",
            "HYPERLINK A",
        ] {
            assert!(check(&(anchor.clone() + &simple(code))).is_err(), "{code}");
        }
        let bad = instruction("REF A ") + &instruction(r"\") + &instruction("x");
        assert_eq!(
            check(&format!("{anchor}{BEGIN}{bad}{END}")),
            Err(Error::Invalid("field switch or argument"))
        );
    }

    #[test]
    fn complex_fields_require_unambiguous_boundaries() {
        let code = instruction("REF A");
        let anchor = mark(1, "A", "");
        assert!(check(&format!("{anchor}{BEGIN}{code}{END}")).is_ok());
        for bad in [
            code.clone(),
            END.into(),
            SEPARATE.into(),
            format!("{BEGIN}{code}"),
            format!("{BEGIN}{BEGIN}{code}{END}{END}"),
            format!("{BEGIN}{code}{SEPARATE}{SEPARATE}{END}"),
            format!("{BEGIN}{code}{SEPARATE}{code}{END}"),
            format!("{BEGIN}{code}</w:p><w:p>{END}"),
            format!("{BEGIN}{}{code}{END}", mark(2, "B", "")),
            format!("{BEGIN}{}{END}", simple("REF A")),
            format!(r#"<w:fldSimple w:instr="REF A">{BEGIN}{code}{END}</w:fldSimple>"#),
        ] {
            assert!(check(&format!("{anchor}{bad}")).is_err(), "{bad}");
        }
    }

    #[test]
    fn only_main_story_content_can_define_a_target() {
        let anchor = mark(1, "A", "");
        let field = simple("REF A");
        for hidden in [
            format!("<w:r><w:rPr>{anchor}</w:rPr></w:r>"),
            format!(r#"<x:p xmlns:x="urn:foreign">{anchor}</x:p>"#),
            format!(r#"<w:fldSimple w:instr="REF A">{anchor}</w:fldSimple>"#),
        ] {
            assert_eq!(
                check(&(hidden + &field)),
                Err(Error::Invalid("bookmark or field placement"))
            );
        }
        let body = format!(
            "{field}</w:p><w:tbl><w:tr><w:tc><w:p>{anchor}</w:p></w:tc></w:tr></w:tbl><w:p>"
        );
        assert!(check(&body).is_ok());
    }

    #[test]
    fn rejects_ambiguous_xml_and_spoofed_namespaces() {
        for xml in [
            "<broken".into(),
            format!("<!DOCTYPE w:document>{}", doc("")),
            doc("<?test value?>"),
            doc("</w:p></w:body><w:body><w:p>"),
            doc(r#"<bookmarkEnd id="1"/>"#),
            doc(r#"<x:fldSimple xmlns:x="urn:foreign" x:instr="REF missing"/>"#),
            doc(r#"<w:bookmarkStart id="1" w:name="A"/><w:bookmarkEnd w:id="1"/>"#),
            doc(r#"<w:fldSimple instr="REF missing"/>"#),
            doc("<w:delInstrText>REF missing</w:delInstrText>"),
            doc("<w:altChunk/>"),
        ] {
            assert!(validate(&xml).is_err(), "{xml}");
        }
    }

    #[test]
    fn independent_range_and_path_limits() {
        fn nested(n: usize) -> String {
            (0..n).fold(String::new(), |s, i| mark(i, &format!("A{i}"), &s))
        }
        fn chain(edges: usize) -> String {
            let mut s = mark(0, "T0", "");
            for i in 1..=edges {
                s += &mark(i, &format!("T{i}"), &simple(&format!("REF T{}", i - 1)));
            }
            s
        }
        assert!(check(&nested(MAX_BOOKMARK_DEPTH)).is_ok());
        assert_eq!(
            check(&nested(MAX_BOOKMARK_DEPTH + 1)),
            Err(Error::Limit("bookmark depth"))
        );
        assert_eq!(
            check(&chain(MAX_REFERENCE_DEPTH)).map(|r| r.max_reference_depth),
            Ok(MAX_REFERENCE_DEPTH)
        );
        assert_eq!(
            check(&chain(MAX_REFERENCE_DEPTH + 1)),
            Err(Error::Limit("reference depth"))
        );
    }

    #[test]
    fn bookmark_and_field_counts_are_inclusive() {
        let mut marks: String = (0..MAX_BOOKMARKS)
            .map(|i| mark(i, &format!("A{i}"), ""))
            .collect();
        assert_eq!(check(&marks).map(|r| r.bookmarks), Ok(MAX_BOOKMARKS));
        marks += &mark(MAX_BOOKMARKS, "extra", "");
        assert_eq!(check(&marks), Err(Error::Limit("bookmarks")));
        let field = simple("REF A");
        let fields = mark(0, "A", "") + &field.repeat(MAX_REFERENCES);
        assert_eq!(check(&fields).map(|r| r.references), Ok(MAX_REFERENCES));
        assert_eq!(check(&(fields + &field)), Err(Error::Limit("references")));
    }

    #[test]
    fn byte_limits_cover_split_and_cumulative_instructions() {
        let code = format!("{:width$}", "REF A", width = MAX_INSTRUCTION_BYTES);
        let anchor = mark(0, "A", "");
        let full = anchor.clone()
            + &simple(&code).repeat(MAX_TOTAL_INSTRUCTION_BYTES / MAX_INSTRUCTION_BYTES);
        assert!(check(&full).is_ok());
        assert_eq!(
            check(&(full + &simple("REF A"))),
            Err(Error::Limit("total instruction bytes"))
        );
        let split = instruction(&code) + &instruction(" ");
        assert_eq!(
            check(&format!("{anchor}{BEGIN}{split}{END}")),
            Err(Error::Limit("instruction bytes"))
        );
        assert_eq!(
            validate(&" ".repeat(MAX_XML_BYTES + 1)),
            Err(Error::Limit("XML bytes"))
        );
        assert_eq!(
            check(&("<w:x>".repeat(65) + &"</w:x>".repeat(65))),
            Err(Error::Limit("XML depth or token"))
        );
    }
}
