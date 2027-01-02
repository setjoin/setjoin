//! Read-only integrity checks on unpacked Word comment anchors.
//!
//! Each comment owns one range and one reference. Collapsed and overlapping
//! ranges are allowed. Replies sharing another comment's range require the
//! separate [crate::comment_threads] model. No package or relationship I/O.

#![forbid(unsafe_code)]

use std::borrow::Cow;
use std::collections::HashMap;

use roxmltree::{Document, Node, ParsingOptions};

use crate::package::WML_NS as W;
pub use crate::redline_review_gate::MAX_AUTHOR_BYTES;
use crate::review::CommentId;
pub use crate::toc::MAX_XML_BYTES;
pub use crate::tracked_changes::MAX_COMMENTS;

/// UTF-8 bytes per comment, including markup, metadata and all runs.
pub const MAX_COMMENT_BYTES: usize = 64 * 1024;
/// Includes the root element and any self-closing leaf.
pub const MAX_XML_DEPTH: usize = 64;
const MAX_NODES: u32 = 262_144;

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Counts {
    pub comments: usize,
}

/// Diagnostics never contain XML, identifiers, attribution or parser errors.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    Limit,
    InvalidXml,
    InvalidMarkup,
    InvalidId,
    DuplicateDefinition,
    MissingDefinition,
    OrphanDefinition,
    InvalidSequence,
    IncompleteAnchor,
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "DOCX comment anchor error {self:?}")
    }
}

impl std::error::Error for Error {}

type Result<T> = std::result::Result<T, Error>;

#[derive(Clone, Copy, PartialEq, Eq)]
enum Stage {
    Defined,
    Started,
    Ended,
    Referenced,
}

/// Validate word/document.xml and the complete optional word/comments.xml.
/// Pass None only for an absent comments part. Each part has its own
/// [MAX_XML_BYTES] budget. IDs are unsigned decimal u32 values, including zero.
/// Range markers and reference runs belong to paragraphs, including inside
/// tracked insertions and deletions. Each ID must occur in start, end,
/// reference order, independently of other IDs.
pub fn validate(document_xml: &str, comments_xml: Option<&str>) -> Result<Counts> {
    if document_xml.len() > MAX_XML_BYTES || comments_xml.is_some_and(|s| s.len() > MAX_XML_BYTES) {
        return Err(Error::Limit);
    }
    // Only definitions can allocate entries. Drop the comments tree before
    // parsing the document and retain completed entries to catch repeated IDs.
    let mut stages = match comments_xml {
        Some(xml) => definitions(xml)?,
        None => HashMap::new(),
    };
    check_anchors(document_xml, &mut stages)?;
    if stages.values().any(|s| *s == Stage::Defined) {
        return Err(Error::OrphanDefinition);
    }
    if stages.values().any(|s| *s != Stage::Referenced) {
        return Err(Error::IncompleteAnchor);
    }
    Ok(Counts {
        comments: stages.len(),
    })
}

fn definitions(xml: &str) -> Result<HashMap<CommentId, Stage>> {
    let mut stages = HashMap::new();
    let xml = normalize_declaration(xml)?;
    let comments = parse(&xml, "comments")?;
    for comment in comments.root_element().children().filter(Node::is_element) {
        if !comment.has_tag_name((W, "comment")) {
            return Err(Error::InvalidMarkup);
        }
        if stages.len() >= MAX_COMMENTS || comment.range().len() > MAX_COMMENT_BYTES {
            return Err(Error::Limit);
        }
        let id = comment_id(comment)?;
        for a in comment.attributes() {
            if a.namespace() != Some(W)
                || !matches!(a.name(), "id" | "author" | "date" | "initials")
            {
                return Err(Error::InvalidMarkup);
            }
            if matches!(a.name(), "author" | "initials") && a.value().len() > MAX_AUTHOR_BYTES {
                return Err(Error::Limit);
            }
        }
        if comment
            .descendants()
            .skip(1)
            .filter(Node::is_element)
            .any(|n| {
                matches!(
                    n.tag_name().name(),
                    "body"
                        | "comment"
                        | "commentRangeStart"
                        | "commentRangeEnd"
                        | "commentReference"
                )
            })
        {
            return Err(Error::InvalidMarkup);
        }
        stages.try_reserve(1).map_err(|_| Error::Limit)?;
        if stages.insert(id, Stage::Defined).is_some() {
            return Err(Error::DuplicateDefinition);
        }
    }
    Ok(stages)
}

// Review emits markers inside a revision when the comment covers only
// part of its text. Only text revision wrappers can intervene before w:p.
pub(super) fn paragraph_parent(parent: Node<'_, '_>) -> bool {
    parent
        .ancestors()
        .find(|n| !n.has_tag_name((W, "ins")) && !n.has_tag_name((W, "del")))
        .is_some_and(|p| p.has_tag_name((W, "p")))
}

pub(super) fn review_text(node: Node<'_, '_>) -> bool {
    if node.has_tag_name((W, "t")) {
        return true;
    }
    if !node.has_tag_name((W, "delText")) {
        return false;
    }
    // A nested insertion inside a deletion also uses w:delText. This
    // spelling is confined to deleted body runs, never comment bodies.
    let Some(run) = node.parent_element().filter(|r| r.has_tag_name((W, "r"))) else {
        return false;
    };
    run.ancestors()
        .skip(1)
        .find(|n| !n.has_tag_name((W, "ins")))
        .is_some_and(|n| {
            n.has_tag_name((W, "del"))
                && paragraph_parent(n)
                && n.ancestors().any(|a| a.has_tag_name((W, "body")))
        })
}

fn check_anchors(xml: &str, stages: &mut HashMap<CommentId, Stage>) -> Result<()> {
    let xml = normalize_declaration(xml)?;
    let document = parse(&xml, "document")?;
    let mut children = document.root_element().children().filter(Node::is_element);
    let body = children
        .next()
        .filter(|n| n.has_tag_name((W, "body")) && children.next().is_none())
        .ok_or(Error::InvalidMarkup)?;
    for node in body.descendants().skip(1).filter(Node::is_element) {
        let (before, after) = match node.tag_name().name() {
            "commentRangeStart" => (Stage::Defined, Stage::Started),
            "commentRangeEnd" => (Stage::Started, Stage::Ended),
            "commentReference" => (Stage::Ended, Stage::Referenced),
            "comment" | "body" => return Err(Error::InvalidMarkup),
            _ => continue,
        };
        let id = comment_id(node)?;
        if node.attributes().len() != 1 || node.has_children() {
            return Err(Error::InvalidMarkup);
        }
        let mut parent = node.parent_element().ok_or(Error::InvalidMarkup)?;
        if after == Stage::Referenced {
            if !parent.has_tag_name((W, "r")) {
                return Err(Error::InvalidMarkup);
            }
            parent = parent.parent_element().ok_or(Error::InvalidMarkup)?;
        }
        if !paragraph_parent(parent) {
            return Err(Error::InvalidMarkup);
        }
        let stage = stages.get_mut(&id).ok_or(Error::MissingDefinition)?;
        if *stage != before {
            return Err(Error::InvalidSequence);
        }
        *stage = after;
    }
    Ok(())
}

fn comment_id(node: Node<'_, '_>) -> Result<CommentId> {
    let raw = node.attribute((W, "id")).ok_or(Error::InvalidId)?;
    if raw.is_empty() || raw.len() > 10 || !raw.bytes().all(|b| b.is_ascii_digit()) {
        return Err(Error::InvalidId);
    }
    raw.parse().map_err(|_| Error::InvalidId)
}

// Bound the parser's delimiter-based reservations and recursive descent.
// Consume the whole opener first so its bytes cannot double as a terminator.
fn preflight(xml: &str) -> Result<()> {
    if xml.matches('<').count() > MAX_NODES as usize
        || xml.matches('=').count() > 65_536
        || xml.matches("xmlns").count() > 128
    {
        return Err(Error::Limit);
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

// roxmltree 0.21 recognizes only a literal space after "<?xml". Normalize
// the other XML 1.0 S bytes there, leaving declaration validation to the parser.
fn normalize_declaration(xml: &str) -> Result<Cow<'_, str>> {
    let Some(rest) = xml
        .strip_prefix('\u{feff}')
        .unwrap_or(xml)
        .strip_prefix("<?xml")
        .and_then(|s| s.strip_prefix(['\t', '\r', '\n']))
    else {
        return Ok(Cow::Borrowed(xml));
    };
    let mut normalized = String::new();
    normalized
        .try_reserve_exact(xml.len())
        .map_err(|_| Error::Limit)?;
    normalized.push_str("<?xml ");
    normalized.push_str(rest);
    Ok(Cow::Owned(normalized))
}

fn parse<'a>(xml: &'a str, root: &str) -> Result<Document<'a>> {
    preflight(xml)?;
    let doc = Document::parse_with_options(
        xml,
        ParsingOptions {
            allow_dtd: false,
            nodes_limit: MAX_NODES,
            ..Default::default()
        },
    )
    .map_err(|_| Error::InvalidXml)?;
    if !doc.root_element().has_tag_name((W, root)) {
        return Err(Error::InvalidMarkup);
    }
    check_nodes(&doc, xml)?;
    Ok(doc)
}

fn forbidden(c: char) -> bool {
    c.is_control()
        || matches!(c, '\u{ad}' | '\u{034f}' | '\u{061c}' | '\u{180e}' | '\u{200b}'..='\u{200f}'
            | '\u{2028}'..='\u{202e}' | '\u{2060}'..='\u{206f}'
            | '\u{feff}' | '\u{fffe}' | '\u{ffff}' | '\u{e0000}'..='\u{e007f}')
}

fn check_nodes(doc: &Document<'_>, xml: &str) -> Result<()> {
    for node in doc.descendants() {
        if node.is_pi() {
            return Err(Error::InvalidMarkup);
        }
        if node.is_text() || node.is_comment() {
            let text = node.text().ok_or(Error::InvalidXml)?;
            if node.is_comment() || node.parent_element().is_some_and(review_text) {
                if text.chars().any(forbidden) {
                    return Err(Error::InvalidMarkup);
                }
            } else if !text.chars().all(|c| matches!(c, ' ' | '\t' | '\n' | '\r')) {
                return Err(Error::InvalidMarkup);
            }
        }
        if !node.is_element() {
            continue;
        }
        // ancestors() includes this node. Ignore only the synthetic document root.
        if node.ancestors().filter(Node::is_element).count() > MAX_XML_DEPTH {
            return Err(Error::Limit);
        }
        let tag = node.tag_name();
        if tag.name().len() > 128 {
            return Err(Error::Limit);
        }
        if tag.namespace() != Some(W)
            || (node != doc.root_element() && matches!(tag.name(), "document" | "comments"))
            || matches!(
                tag.name(),
                "AlternateContent" | "altChunk" | "subDoc" | "object"
            )
            || (matches!(tag.name(), "t" | "delText") && node.children().any(|n| n.is_element()))
        {
            return Err(Error::InvalidMarkup);
        }
        for a in node.attributes() {
            if a.name().len() > 128 || a.value().len() > 4096 {
                return Err(Error::Limit);
            }
            // Literal tabs and line breaks are normalized by XML parsers.
            let raw = xml.get(a.range_value()).ok_or(Error::InvalidXml)?;
            if raw.contains(['\t', '\n', '\r']) || a.value().chars().any(forbidden) {
                return Err(Error::InvalidMarkup);
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;
    use proptest::test_runner::RngSeed;

    const START: &str = "<w:commentRangeStart w:id='7'/>";
    const END: &str = "<w:commentRangeEnd w:id='7'/>";
    const REFERENCE: &str = "<w:r><w:commentReference w:id='7'/></w:r>";
    const DEFINITION: &str = "<w:comment w:id='7'/>";

    fn document(markup: &str) -> String {
        format!("<w:document xmlns:w='{W}'><w:body><w:p>{markup}</w:p></w:body></w:document>")
    }

    fn comments(markup: &str) -> String {
        format!("<w:comments xmlns:w='{W}'>{markup}</w:comments>")
    }

    fn anchor(id: &str) -> String {
        format!("{START}{END}{REFERENCE}").replace("'7'", &format!("'{id}'"))
    }

    fn definition(text: &str) -> String {
        format!("<w:comment w:id='7' w:author='Reviewer'><w:p><w:r><w:t>{text}</w:t></w:r></w:p></w:comment>")
    }

    fn check(markup: &str, definitions: &str) -> Result<Counts> {
        validate(&document(markup), Some(&comments(definitions)))
    }

    #[test]
    fn empty_document_still_requires_valid_parts() {
        assert_eq!(validate(&document(""), None), Ok(Counts::default()));
        assert_eq!(check("", ""), Ok(Counts::default()));
        for xml in [
            "",
            "<document/>",
            &format!("<w:document xmlns:w='{W}'><w:body/><w:body/></w:document>"),
        ] {
            assert!(validate(xml, None).is_err());
        }
        for xml in ["", "<comments/>", &comments("<w:p/>"), &document("")] {
            assert!(validate(&document(""), Some(xml)).is_err());
        }
    }

    #[test]
    fn ids_are_numeric_and_independent_across_overlapping_ranges() {
        let markup = format!(
            "{START}<w:commentRangeStart w:id='0'/><w:r><w:t>text</w:t></w:r>\
             {END}{REFERENCE}</w:p><w:p><w:commentRangeEnd w:id='0'/>\
             <w:r><w:commentReference w:id='0'/></w:r>{}",
            anchor("4294967295")
        );
        let defs = format!(
            "<w:comment w:id='4294967295'/><w:comment w:id='0'/>{}",
            definition("A &amp; B").replace("'7'", "'07'")
        );
        let doc = document(&markup)
            .replace("w:", "x:")
            .replace("xmlns:w=", "xmlns:x=");
        assert_eq!(
            validate(&doc, Some(&comments(&defs))),
            Ok(Counts { comments: 3 })
        );
    }

    #[test]
    fn rejects_orphans_duplicates_and_each_incomplete_or_reordered_sequence() {
        let full = anchor("7");
        assert_eq!(
            validate(&document(&full), None),
            Err(Error::MissingDefinition)
        );
        assert_eq!(
            check(&full, "<w:comment w:id='8'/>"),
            Err(Error::MissingDefinition)
        );
        assert_eq!(check("", DEFINITION), Err(Error::OrphanDefinition));
        assert_eq!(
            check(&full, &format!("{DEFINITION}<w:comment w:id='07'/>")),
            Err(Error::DuplicateDefinition)
        );
        for marker in [START, END, REFERENCE] {
            assert!(check(&full.replace(marker, ""), DEFINITION).is_err());
            assert_eq!(
                check(&full.replace(marker, &marker.repeat(2)), DEFINITION),
                Err(Error::InvalidSequence)
            );
            assert!(check(&full.replace(marker, &marker.replace('7', "8")), DEFINITION).is_err());
        }
        for markup in [
            format!("{END}{START}{REFERENCE}"),
            format!("{START}{REFERENCE}{END}"),
            full.repeat(2),
        ] {
            assert_eq!(check(&markup, DEFINITION), Err(Error::InvalidSequence));
        }
    }

    #[test]
    fn requires_bounded_decimal_ids_and_correct_namespaces() {
        for id in [
            "",
            "-1",
            "+1",
            " 7",
            "7 ",
            "7.0",
            "７",
            "4294967296",
            "00000000007",
        ] {
            let def = format!("<w:comment w:id='{id}'/>");
            assert_eq!(check(&anchor(id), DEFINITION), Err(Error::InvalidId));
            assert_eq!(check(&anchor("7"), &def), Err(Error::InvalidId));
        }
        for attr in ["", "id='7'", "xmlns:f='urn:f' f:id='7'", "w:id='7' id='8'"] {
            assert!(check(&anchor("7").replace("w:id='7'", attr), DEFINITION).is_err());
            assert!(check(&anchor("7"), &DEFINITION.replace("w:id='7'", attr)).is_err());
        }
        assert!(check("<commentRangeStart id='7'/>", "").is_err());
        assert!(check(&anchor("7"), "<comment id='7'/>").is_err());
    }

    #[test]
    fn refuses_hidden_misplaced_and_nonempty_markers() {
        let full = anchor("7");
        for markup in [
            full.replace(REFERENCE, "<w:commentReference w:id='7'/>"),
            full.replace(START, &format!("<w:r>{START}</w:r>")),
            full.replace(
                END,
                "<w:commentRangeEnd w:id='7'><w:r/></w:commentRangeEnd>",
            ),
            format!("{full}{DEFINITION}"),
            format!("<w:body>{full}</w:body>"),
            format!("<w:t><![CDATA[{full}]]></w:t>"),
            format!("<!--{full}-->"),
        ] {
            assert!(check(&markup, DEFINITION).is_err());
        }
        for nested in [START, END, REFERENCE, DEFINITION, "<w:body/>"] {
            assert_eq!(
                check(&full, &format!("<w:comment w:id='7'>{nested}</w:comment>")),
                Err(Error::InvalidMarkup)
            );
        }
    }

    #[test]
    fn anchor_markers_must_be_empty_even_of_xml_comments() {
        for name in ["commentRangeStart", "commentRangeEnd", "commentReference"] {
            let marker = format!("<w:{name} w:id='7'/>");
            let empty = format!("<w:{name} w:id='7'></w:{name}>");
            let xml = anchor("7").replace(&marker, &empty);
            assert_eq!(check(&xml, DEFINITION), Ok(Counts { comments: 1 }));
            let hidden = empty.replace("><", "><!--hidden--><");
            assert_eq!(
                check(&xml.replace(&empty, &hidden), DEFINITION),
                Err(Error::InvalidMarkup)
            );
        }
    }

    #[test]
    fn rejects_literal_and_decoded_controls_in_text_and_metadata() {
        for bad in [
            "\n",
            "\t",
            "&#13;",
            "&#x7f;",
            "\u{85}",
            "&#x61c;",
            "\u{200f}",
            "\u{2028}",
            "&#x2029;",
            "\u{202e}",
            "&#x2066;",
            "&#x34f;",
            "&#x180e;",
            "&#xe0001;",
        ] {
            assert!(check(&anchor("7"), &definition(bad)).is_err());
            assert!(check(&anchor("7"), &definition("").replace("Reviewer", bad)).is_err());
            assert!(check(&format!("<w:r><w:t>{bad}</w:t></w:r>"), "").is_err());
        }
    }

    #[test]
    fn accepts_exact_count_and_rejects_one_more_even_if_unreferenced() {
        let mut markers = String::new();
        let mut defs = String::new();
        for id in 0..MAX_COMMENTS {
            markers.push_str(&anchor(&id.to_string()));
            defs.push_str(&format!("<w:comment w:id='{id}'/>"));
        }
        assert_eq!(
            check(&markers, &defs),
            Ok(Counts {
                comments: MAX_COMMENTS
            })
        );
        defs.push_str(&format!("<w:comment w:id='{MAX_COMMENTS}'/>"));
        assert_eq!(check(&markers, &defs), Err(Error::Limit));
    }

    #[test]
    fn limits_each_part_and_the_whole_comment_in_utf8_bytes() {
        let huge = " ".repeat(MAX_XML_BYTES + 1);
        assert_eq!(validate(&huge, None), Err(Error::Limit));
        assert_eq!(validate(&document(""), Some(&huge)), Err(Error::Limit));
        let full = anchor("7");
        let fill = "a".repeat(MAX_COMMENT_BYTES - definition("").len());
        assert_eq!(check(&full, &definition(&fill)), Ok(Counts { comments: 1 }));
        assert_eq!(
            check(&full, &definition(&fill.replacen('a', "é", 1))),
            Err(Error::Limit)
        );
        let author = "é".repeat(MAX_AUTHOR_BYTES / 2);
        assert!(check(&full, &definition("").replace("Reviewer", &author)).is_ok());
        assert_eq!(
            check(
                &full,
                &definition("").replace("Reviewer", &format!("{author}a"))
            ),
            Err(Error::Limit)
        );
    }

    #[test]
    fn declaration_accepts_xml_whitespace_only_at_the_start_of_each_part() {
        for space in [" ", "\t", "\n", "\r", "\r\n"] {
            let declaration = format!("<?xml{space}version='1.0'?>");
            let doc = format!("{declaration}{}", document(&anchor("7")));
            let defs = format!("\u{feff}{declaration}{}", comments(DEFINITION));
            assert_eq!(validate(&doc, Some(&defs)), Ok(Counts { comments: 1 }));
            assert!(check(&declaration, "").is_err());
        }
        for invalid in ["<?xml\t?>", "<?xml\u{a0}version='1.0'?>", "<?target data?>"] {
            assert!(validate(&format!("{invalid}{}", document("")), None).is_err());
        }
    }

    #[test]
    fn scanner_consumes_openers_before_searching_for_terminators() {
        for incomplete in ["<!-->", "<!--->", "<?>", "<![CDATA[", "<!DOCTYPE x>"] {
            assert_eq!(preflight(&document(incomplete)), Err(Error::InvalidXml));
        }
        assert!(check("<!-->--><w:r><w:t><![CDATA[</w:p>]]></w:t></w:r>", "").is_ok());
        assert!(check("<?target data?>", "").is_err());
        let open = "<w:p w:val='>'>".repeat(40);
        let close = "</w:p>".repeat(40);
        let hidden = format!("{open}<!-->{close}-->{open}{close}<!-->{open}-->{close}");
        assert_eq!(preflight(&document(&hidden)), Err(Error::Limit));
        assert_eq!(validate(&document(&hidden), None), Err(Error::Limit));
        assert_eq!(check("", &hidden), Err(Error::Limit));
    }

    #[test]
    fn parsed_depth_and_scanner_both_count_root_and_self_closing_leaf() {
        for (depth, expected) in [
            (MAX_XML_DEPTH, Ok(())),
            (MAX_XML_DEPTH + 1, Err(Error::Limit)),
        ] {
            let pairs = depth - 4;
            let xml = document(&format!(
                "{}<w:br/>{}",
                "<w:sdt>".repeat(pairs),
                "</w:sdt>".repeat(pairs)
            ));
            assert_eq!(preflight(&xml), expected);
            let tree = Document::parse(&xml).unwrap();
            assert_eq!(check_nodes(&tree, &xml), expected);
            assert_eq!(validate(&xml, None).map(|_| ()), expected);
        }
        let deep = "<w:p><!-- </w:p> --><![CDATA[</w:p>]]><?x </w:p>?>".repeat(4096);
        assert_eq!(validate(&document(&deep), None), Err(Error::Limit));
    }

    #[test]
    fn errors_never_expose_content_authors_ids_or_parser_sources() {
        for def in [
            "<w:comment w:id='123456' w:author='private'><w:p><w:r><w:t>confidential</w:t></w:r></w:p></w:comment>",
            "<w:comment w:id='private'/>",
            "<w:comment w:id='123456'></confidential>",
        ] {
            let error = check("", def).unwrap_err();
            let rendered = format!("{error} {error:?}");
            for secret in ["private", "123456", "confidential"] {
                assert!(!rendered.contains(secret));
            }
            assert!(std::error::Error::source(&error).is_none());
        }
    }

    proptest! {
        #![proptest_config(ProptestConfig {
            cases: 256,
            max_shrink_iters: 1024,
            failure_persistence: None,
            rng_seed: RngSeed::Fixed(0x5E71_0045_0000_0004),
            ..ProptestConfig::default()
        })]

        #[test]
        fn only_one_ordered_triple_completes_a_definition(ids in proptest::collection::vec(0u8..3, 0..8)) {
            let markup: String = ids.iter().map(|id| match id {
                0 => START,
                1 => END,
                _ => REFERENCE,
            }).collect();
            prop_assert_eq!(check(&markup, DEFINITION).is_ok(), ids == [0, 1, 2]);
        }
    }
}
