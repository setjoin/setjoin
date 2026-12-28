//! Deterministic OOXML fragment serialization and strict round-trip parsing
//! for comments (`w:comments` + `w15:commentsEx`) and tracked changes
//! (`w:ins`, `w:del`, `w:rPrChange`/`w:pPrChange`, and `w:moveFrom`/`w:moveTo`
//! with paired range markers).

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::sync::Arc;

use roxmltree::{Document as XmlDocument, Node, ParsingOptions};

use super::error::ReviewError;
use super::model::{Paragraph, ReviewDocument, Token};
use super::types::{
    validate_comment_body, validate_move_name, validate_text, Attribution, Author, Comment,
    Revision, RevisionDetail, RevisionKind, TimestampUtc,
};
use crate::package::WML_NS;

const XML_NS: &str = "http://www.w3.org/XML/1998/namespace";
const W14_NS: &str = "http://schemas.microsoft.com/office/word/2010/wordml";
const W15_NS: &str = "http://schemas.microsoft.com/office/word/2012/wordml";

/// Maximum nesting depth of `w:ins`/`w:del` wrappers accepted by the parser
/// and emitted by the serializer.
pub(super) const MAX_REVIEW_NESTING_DEPTH: usize = 64;

/// Maximum nesting depth of formatting property elements inside a `w:rPr`
/// or `w:pPr` snapshot.
pub(super) const MAX_PROPERTY_NESTING_DEPTH: usize = 32;

/// Maximum serialized byte length of a canonical formatting property
/// snapshot.
pub(super) const MAX_PROPERTY_XML_BYTES: usize = 64 * 1024;

/// Maximum cumulative number of inline character tokens accepted in one
/// document fragment. Bounds parser memory independently of XML node count.
pub(super) const MAX_DOCUMENT_TOKENS: usize = 1_000_000;

/// Maximum cumulative weighted revision-membership entries accepted in one
/// document fragment. Every character token contributes one entry for itself
/// plus one for each enclosing insertion, deletion, move-source or format
/// revision, so deep nesting cannot amplify parser memory without bound.
pub(super) const MAX_REVISION_MEMBERSHIP_ENTRIES: usize = 1_000_000;

/// Largest valid `[MS-DOCX]` comment paragraph id (`w14:paraId`), which must
/// be non-zero and use at most 31 bits.
const MAX_COMMENT_PARA_ID: u32 = 0x7FFF_FFFF;

fn parsing_options<'a>() -> ParsingOptions<'a> {
    ParsingOptions {
        allow_dtd: false,
        nodes_limit: 1_000_000,
        ..ParsingOptions::default()
    }
}

fn parse_xml_fragment<'a>(
    fragment: &'static str,
    xml: &'a str,
) -> Result<XmlDocument<'a>, ReviewError> {
    XmlDocument::parse_with_options(xml, parsing_options()).map_err(|error| {
        ReviewError::MalformedXml {
            fragment,
            detail: error.to_string(),
        }
    })
}

fn malformed(fragment: &'static str, detail: impl Into<String>) -> ReviewError {
    let detail = detail.into();
    match fragment {
        "comments" => ReviewError::MalformedComments(detail),
        "comments_extended" => ReviewError::MalformedCommentsExtended(detail),
        _ => ReviewError::MalformedDocument(detail),
    }
}

fn is_wml(node: Node<'_, '_>, name: &str) -> bool {
    node.tag_name().namespace() == Some(WML_NS) && node.tag_name().name() == name
}

fn is_ns(node: Node<'_, '_>, namespace: &str, name: &str) -> bool {
    node.tag_name().namespace() == Some(namespace) && node.tag_name().name() == name
}

fn check_top_level(document: &XmlDocument<'_>, fragment: &'static str) -> Result<(), ReviewError> {
    let mut elements = 0usize;
    for child in document.root().children() {
        if child.is_element() {
            elements += 1;
        } else if child.is_text() {
            if !child.text().unwrap_or("").trim().is_empty() {
                return Err(malformed(
                    fragment,
                    "non-whitespace text outside the root element",
                ));
            }
        } else {
            return Err(malformed(
                fragment,
                "unexpected XML node outside the root element",
            ));
        }
    }
    if elements != 1 {
        return Err(malformed(
            fragment,
            "fragment must contain exactly one root element",
        ));
    }
    Ok(())
}

fn check_attributes(
    node: Node<'_, '_>,
    fragment: &'static str,
    allowed_wml: &[&str],
    allow_xml_space: bool,
) -> Result<(), ReviewError> {
    for attribute in node.attributes() {
        let name = attribute.name();
        if allow_xml_space && attribute.namespace() == Some(XML_NS) && name == "space" {
            let value = attribute.value();
            if value != "preserve" && value != "default" {
                return Err(malformed(
                    fragment,
                    format!("invalid xml:space value {value:?}"),
                ));
            }
            continue;
        }
        let allowed = attribute.namespace() == Some(WML_NS) && allowed_wml.contains(&name);
        if !allowed {
            return Err(malformed(
                fragment,
                format!(
                    "unexpected attribute {name} on w:{}",
                    node.tag_name().name()
                ),
            ));
        }
    }
    Ok(())
}

fn required_wml_attr<'a>(
    node: Node<'a, '_>,
    fragment: &'static str,
    name: &str,
) -> Result<&'a str, ReviewError> {
    node.attribute((WML_NS, name)).ok_or_else(|| {
        malformed(
            fragment,
            format!("w:{} is missing w:{name}", node.tag_name().name()),
        )
    })
}

fn parse_u32(value: &str, fragment: &'static str, what: &str) -> Result<u32, ReviewError> {
    if value.is_empty() || !value.bytes().all(|byte| byte.is_ascii_digit()) {
        return Err(malformed(fragment, format!("invalid {what}: {value:?}")));
    }
    value
        .parse::<u32>()
        .map_err(|_| malformed(fragment, format!("invalid {what}: {value:?}")))
}

fn ensure_no_element_children(
    node: Node<'_, '_>,
    fragment: &'static str,
) -> Result<(), ReviewError> {
    for child in node.children() {
        if child.is_text() {
            if !child.text().unwrap_or("").trim().is_empty() {
                return Err(malformed(
                    fragment,
                    format!("unexpected text inside w:{}", node.tag_name().name()),
                ));
            }
        } else {
            return Err(malformed(
                fragment,
                format!("unexpected content inside w:{}", node.tag_name().name()),
            ));
        }
    }
    Ok(())
}

// Skip indentation only. Keep unexpected text, comments and processing
// instructions visible to the caller's element checks.
fn content_nodes<'a, 'i: 'a>(node: Node<'a, 'i>) -> impl Iterator<Item = Node<'a, 'i>> {
    node.children()
        .filter(|n| !n.is_text() || !n.text().unwrap_or("").trim().is_empty())
}

fn append_run_content(
    text: &mut String,
    node: Node<'_, '_>,
    fragment: &'static str,
    deleted: bool,
) -> Result<(), ReviewError> {
    if !node.is_element() {
        return Err(malformed(fragment, "unexpected XML node inside w:r"));
    }
    if node.tag_name().namespace() != Some(WML_NS) {
        return Err(ReviewError::UnsupportedElement(format!(
            "w:r/{} in namespace {:?}",
            node.tag_name().name(),
            node.tag_name().namespace()
        )));
    }
    match node.tag_name().name() {
        "t" | "delText" => {
            if is_wml(node, "delText") != deleted {
                return Err(malformed(
                    fragment,
                    if deleted {
                        "text inside w:del must use w:delText"
                    } else {
                        "w:delText outside w:del is not allowed"
                    },
                ));
            }
            check_attributes(node, fragment, &[], true)?;
            for child in node.children() {
                if !child.is_text() {
                    return Err(malformed(fragment, "unexpected content inside run text"));
                }
                text.push_str(child.text().unwrap_or(""));
            }
        }
        "tab" => {
            check_attributes(node, fragment, &[], false)?;
            ensure_no_element_children(node, fragment)?;
            text.push('\t');
        }
        "br" => {
            check_attributes(node, fragment, &["type"], false)?;
            if !matches!(
                node.attribute((WML_NS, "type")),
                None | Some("textWrapping")
            ) {
                return Err(malformed(fragment, "only manual line breaks are supported"));
            }
            ensure_no_element_children(node, fragment)?;
            text.push('\n');
        }
        "rPr" => return Err(malformed(fragment, "duplicate or misplaced w:rPr")),
        other => return Err(ReviewError::UnsupportedElement(format!("w:r/w:{other}"))),
    }
    Ok(())
}

fn escape_text(out: &mut String, text: &str) {
    for character in text.chars() {
        match character {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            _ => out.push(character),
        }
    }
}

fn escape_attribute(out: &mut String, text: &str) {
    for character in text.chars() {
        match character {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&apos;"),
            _ => out.push(character),
        }
    }
}

fn append_property_capped(
    out: &mut String,
    text: &str,
    fragment: &'static str,
) -> Result<(), ReviewError> {
    if out.len().saturating_add(text.len()) > MAX_PROPERTY_XML_BYTES {
        return Err(malformed(
            fragment,
            format!(
                "formatting property XML exceeds the maximum size of {MAX_PROPERTY_XML_BYTES} bytes"
            ),
        ));
    }
    out.push_str(text);
    Ok(())
}

fn escape_attribute_capped(
    out: &mut String,
    text: &str,
    fragment: &'static str,
) -> Result<(), ReviewError> {
    for character in text.chars() {
        let escaped = match character {
            '&' => Some("&amp;"),
            '<' => Some("&lt;"),
            '>' => Some("&gt;"),
            '"' => Some("&quot;"),
            '\'' => Some("&apos;"),
            '\t' => Some("&#x9;"),
            '\n' => Some("&#xA;"),
            '\r' => Some("&#xD;"),
            _ => None,
        };
        if let Some(escaped) = escaped {
            append_property_capped(out, escaped, fragment)?;
        } else {
            let mut buffer = [0u8; 4];
            append_property_capped(out, character.encode_utf8(&mut buffer), fragment)?;
        }
    }
    Ok(())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PropertyKind {
    Run,
    Paragraph,
}

impl PropertyKind {
    fn wrapper(self) -> &'static str {
        match self {
            Self::Run => "rPr",
            Self::Paragraph => "pPr",
        }
    }

    fn change(self) -> &'static str {
        match self {
            Self::Run => "rPrChange",
            Self::Paragraph => "pPrChange",
        }
    }
}

struct ParsedFormatChange {
    id: u32,
    author: Author,
    timestamp: TimestampUtc,
    previous: String,
}

#[derive(Default)]
struct ParsedProperties {
    current: String,
    change: Option<ParsedFormatChange>,
}

fn forbidden_property_child(name: &str) -> bool {
    matches!(
        name,
        "rPrChange"
            | "pPrChange"
            | "ins"
            | "del"
            | "moveFrom"
            | "moveTo"
            | "moveFromRangeStart"
            | "moveFromRangeEnd"
            | "moveToRangeStart"
            | "moveToRangeEnd"
            | "commentRangeStart"
            | "commentRangeEnd"
            | "commentReference"
    )
}

fn canonical_property_element(
    node: Node<'_, '_>,
    fragment: &'static str,
    depth: usize,
    out: &mut String,
) -> Result<(), ReviewError> {
    if depth >= MAX_PROPERTY_NESTING_DEPTH {
        return Err(malformed(
            fragment,
            format!(
                "formatting property nesting exceeds the maximum depth of {MAX_PROPERTY_NESTING_DEPTH}"
            ),
        ));
    }
    if node.tag_name().namespace() != Some(WML_NS) {
        return Err(malformed(
            fragment,
            format!(
                "unsupported property element {} in foreign namespace",
                node.tag_name().name()
            ),
        ));
    }
    let name = node.tag_name().name();
    if forbidden_property_child(name) {
        return Err(malformed(
            fragment,
            format!("w:{name} is not allowed inside a formatting property snapshot"),
        ));
    }
    let mut attributes: Vec<(&str, &str)> = Vec::new();
    for attribute in node.attributes() {
        if attribute.namespace() != Some(WML_NS) {
            return Err(malformed(
                fragment,
                format!(
                    "unexpected attribute {} on w:{name} in formatting properties",
                    attribute.name()
                ),
            ));
        }
        attributes.push((attribute.name(), attribute.value()));
    }
    attributes.sort_by(|left, right| left.0.cmp(right.0));
    append_property_capped(out, "<w:", fragment)?;
    append_property_capped(out, name, fragment)?;
    for (attribute_name, value) in attributes {
        append_property_capped(out, " w:", fragment)?;
        append_property_capped(out, attribute_name, fragment)?;
        append_property_capped(out, "=\"", fragment)?;
        escape_attribute_capped(out, value, fragment)?;
        append_property_capped(out, "\"", fragment)?;
    }
    let mut opened = false;
    for child in node.children() {
        if child.is_text() {
            if !child.text().unwrap_or("").trim().is_empty() {
                return Err(malformed(
                    fragment,
                    format!("unexpected text inside formatting property w:{name}"),
                ));
            }
            continue;
        }
        if !child.is_element() {
            return Err(malformed(
                fragment,
                format!("unexpected XML node inside formatting property w:{name}"),
            ));
        }
        if !opened {
            append_property_capped(out, ">", fragment)?;
            opened = true;
        }
        canonical_property_element(child, fragment, depth + 1, out)?;
    }
    if opened {
        append_property_capped(out, "</w:", fragment)?;
        append_property_capped(out, name, fragment)?;
        append_property_capped(out, ">", fragment)?;
    } else {
        append_property_capped(out, "/>", fragment)?;
    }
    Ok(())
}

fn canonical_property_children(
    wrapper: Node<'_, '_>,
    fragment: &'static str,
) -> Result<String, ReviewError> {
    let mut out = String::new();
    for child in wrapper.children() {
        if child.is_text() {
            if !child.text().unwrap_or("").trim().is_empty() {
                return Err(malformed(
                    fragment,
                    format!("unexpected text inside w:{}", wrapper.tag_name().name()),
                ));
            }
            continue;
        }
        if !child.is_element() {
            return Err(malformed(
                fragment,
                format!("unexpected XML node inside w:{}", wrapper.tag_name().name()),
            ));
        }
        canonical_property_element(child, fragment, 0, &mut out)?;
    }
    Ok(out)
}

fn parse_property_change_node(
    node: Node<'_, '_>,
    fragment: &'static str,
    kind: PropertyKind,
) -> Result<ParsedFormatChange, ReviewError> {
    let change_name = kind.change();
    check_attributes(node, fragment, &["id", "author", "date"], false)?;
    let id = parse_u32(
        required_wml_attr(node, fragment, "id")?,
        fragment,
        &format!("w:id in w:{change_name}"),
    )?;
    let author = Author::new(required_wml_attr(node, fragment, "author")?)?;
    let timestamp = TimestampUtc::new(required_wml_attr(node, fragment, "date")?)?;
    let mut wrapper: Option<Node<'_, '_>> = None;
    for child in node.children() {
        if child.is_text() {
            if !child.text().unwrap_or("").trim().is_empty() {
                return Err(malformed(
                    fragment,
                    format!("unexpected text inside w:{change_name}"),
                ));
            }
            continue;
        }
        if !child.is_element() {
            return Err(malformed(
                fragment,
                format!("unexpected XML node inside w:{change_name}"),
            ));
        }
        if wrapper.is_some() {
            return Err(malformed(
                fragment,
                format!(
                    "w:{change_name} must contain exactly one w:{} snapshot",
                    kind.wrapper()
                ),
            ));
        }
        if !is_wml(child, kind.wrapper()) {
            return Err(malformed(
                fragment,
                format!(
                    "w:{change_name} must contain a w:{} snapshot, found w:{}",
                    kind.wrapper(),
                    child.tag_name().name()
                ),
            ));
        }
        wrapper = Some(child);
    }
    let Some(wrapper) = wrapper else {
        return Err(malformed(
            fragment,
            format!(
                "w:{change_name} is missing its previous w:{} snapshot",
                kind.wrapper()
            ),
        ));
    };
    check_attributes(wrapper, fragment, &[], false)?;
    let previous = canonical_property_children(wrapper, fragment)?;
    Ok(ParsedFormatChange {
        id,
        author,
        timestamp,
        previous,
    })
}

fn parse_properties_node(
    node: Node<'_, '_>,
    fragment: &'static str,
    kind: PropertyKind,
) -> Result<ParsedProperties, ReviewError> {
    if !is_wml(node, kind.wrapper()) {
        return Err(malformed(
            fragment,
            format!(
                "expected w:{}, found w:{}",
                kind.wrapper(),
                node.tag_name().name()
            ),
        ));
    }
    check_attributes(node, fragment, &[], false)?;
    let mut current = String::new();
    let mut change: Option<ParsedFormatChange> = None;
    let mut saw_change = false;
    for child in node.children() {
        if child.is_text() {
            if !child.text().unwrap_or("").trim().is_empty() {
                return Err(malformed(
                    fragment,
                    format!("unexpected text inside w:{}", kind.wrapper()),
                ));
            }
            continue;
        }
        if !child.is_element() {
            return Err(malformed(
                fragment,
                format!("unexpected XML node inside w:{}", kind.wrapper()),
            ));
        }
        if child.tag_name().namespace() != Some(WML_NS) {
            return Err(malformed(
                fragment,
                format!(
                    "unsupported element {} inside w:{}",
                    child.tag_name().name(),
                    kind.wrapper()
                ),
            ));
        }
        let local = child.tag_name().name();
        if local == kind.change() {
            if saw_change {
                return Err(malformed(
                    fragment,
                    format!("duplicate w:{local} inside w:{}", kind.wrapper()),
                ));
            }
            change = Some(parse_property_change_node(child, fragment, kind)?);
            saw_change = true;
            continue;
        }
        if saw_change {
            return Err(malformed(
                fragment,
                format!(
                    "w:{} must be the last child of w:{}",
                    kind.change(),
                    kind.wrapper()
                ),
            ));
        }
        if forbidden_property_child(local) {
            return Err(malformed(
                fragment,
                format!("w:{local} is not allowed inside w:{}", kind.wrapper()),
            ));
        }
        canonical_property_element(child, fragment, 0, &mut current)?;
    }
    Ok(ParsedProperties { current, change })
}

fn normalize_properties(kind: PropertyKind, inner_xml: &str) -> Result<String, ReviewError> {
    if inner_xml.len() > MAX_PROPERTY_XML_BYTES {
        return Err(ReviewError::InvalidFormatting(format!(
            "formatting property XML exceeds the maximum size of {MAX_PROPERTY_XML_BYTES} bytes"
        )));
    }
    let mut xml = String::new();
    xml.push_str("<w:");
    xml.push_str(kind.wrapper());
    xml.push_str(" xmlns:w=\"");
    xml.push_str(WML_NS);
    xml.push_str("\">");
    xml.push_str(inner_xml);
    xml.push_str("</w:");
    xml.push_str(kind.wrapper());
    xml.push('>');
    let document = XmlDocument::parse_with_options(&xml, parsing_options()).map_err(|error| {
        ReviewError::InvalidFormatting(format!("malformed w:{} XML: {error}", kind.wrapper()))
    })?;
    let root = document.root_element();
    if !is_wml(root, kind.wrapper()) {
        return Err(ReviewError::InvalidFormatting(format!(
            "expected w:{} root",
            kind.wrapper()
        )));
    }
    if let Err(error) = check_attributes(root, "document", &[], false) {
        return Err(ReviewError::InvalidFormatting(error.to_string()));
    }
    canonical_property_children(root, "document")
        .map_err(|error| ReviewError::InvalidFormatting(error.to_string()))
}

pub(super) fn normalize_run_properties(inner_xml: &str) -> Result<String, ReviewError> {
    normalize_properties(PropertyKind::Run, inner_xml)
}

pub(super) fn normalize_paragraph_properties(inner_xml: &str) -> Result<String, ReviewError> {
    normalize_properties(PropertyKind::Paragraph, inner_xml)
}

#[derive(Debug, Clone)]
struct MarkerEvent {
    comment_id: u32,
    paragraph: usize,
    offset: usize,
    order: usize,
    start: bool,
}

#[derive(Debug, Clone)]
struct ReferenceEvent {
    comment_id: u32,
    paragraph: usize,
    offset: usize,
    order: usize,
}

struct ParsedDocumentParts {
    paragraphs: Vec<Paragraph>,
    revisions: BTreeMap<u32, Revision>,
    markers: Vec<MarkerEvent>,
    references: Vec<ReferenceEvent>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum MoveSide {
    From,
    To,
}

#[derive(Debug, Clone)]
struct MoveContentInfo {
    id: u32,
    author: Author,
    timestamp: TimestampUtc,
}

struct OpenMoveRange {
    side: MoveSide,
    marker_id: u32,
    name: String,
    author: Author,
    timestamp: TimestampUtc,
    content: Option<MoveContentInfo>,
}

struct CompletedMoveRange {
    side: MoveSide,
    name: String,
    author: Author,
    timestamp: TimestampUtc,
    content: MoveContentInfo,
}

#[derive(Default)]
struct ParagraphMoveState {
    open: Option<OpenMoveRange>,
}

#[derive(Default)]
struct MoveGroup {
    from: Option<CompletedMoveRange>,
    to: Option<CompletedMoveRange>,
}

#[derive(Default)]
struct DocBuilder {
    revisions: BTreeMap<u32, Revision>,
    markers: Vec<MarkerEvent>,
    references: Vec<ReferenceEvent>,
    order: usize,
    total_tokens: usize,
    revision_membership_entries: usize,
    used_annotation_ids: BTreeSet<u32>,
    move_range_start_ids: BTreeSet<u32>,
    interned_run_properties: BTreeSet<Arc<str>>,
    completed_move_ranges: Vec<CompletedMoveRange>,
}

#[derive(Default)]
struct ActiveRevisions {
    insertions: Vec<u32>,
    deletions: Vec<u32>,
    move_sources: Vec<u32>,
    depth: usize,
    move_depth: usize,
}

impl DocBuilder {
    fn next_order(&mut self) -> usize {
        let order = self.order;
        self.order = self.order.saturating_add(1);
        order
    }

    fn register_annotation_id(&mut self, id: u32) -> Result<(), ReviewError> {
        if self.used_annotation_ids.insert(id) {
            Ok(())
        } else {
            Err(ReviewError::DuplicateRevisionId(id))
        }
    }

    fn parse_children<'a, 'i>(
        &mut self,
        parent: Node<'a, 'i>,
        paragraph_index: usize,
        tokens: &mut Vec<Token>,
        char_count: &mut usize,
        active: &mut ActiveRevisions,
        move_state: &mut ParagraphMoveState,
    ) -> Result<(), ReviewError> {
        for child in parent.children() {
            if child.is_text() {
                if !child.text().unwrap_or("").trim().is_empty() {
                    return Err(malformed(
                        "document",
                        "non-whitespace text where inline content is expected",
                    ));
                }
                continue;
            }
            if !child.is_element() {
                return Err(malformed(
                    "document",
                    "unexpected XML node in document fragment",
                ));
            }
            self.parse_element(
                child,
                paragraph_index,
                tokens,
                char_count,
                active,
                move_state,
            )?;
        }
        Ok(())
    }

    fn parse_element<'a, 'i>(
        &mut self,
        child: Node<'a, 'i>,
        paragraph_index: usize,
        tokens: &mut Vec<Token>,
        char_count: &mut usize,
        active: &mut ActiveRevisions,
        move_state: &mut ParagraphMoveState,
    ) -> Result<(), ReviewError> {
        if child.tag_name().namespace() != Some(WML_NS) {
            return Err(ReviewError::UnsupportedElement(format!(
                "{} in namespace {:?}",
                child.tag_name().name(),
                child.tag_name().namespace()
            )));
        }
        let local = child.tag_name().name();
        if move_state.open.is_some()
            && active.move_depth == 0
            && !matches!(
                local,
                "moveFrom"
                    | "moveTo"
                    | "moveFromRangeStart"
                    | "moveToRangeStart"
                    | "moveFromRangeEnd"
                    | "moveToRangeEnd"
            )
        {
            return Err(malformed(
                "document",
                format!("w:{local} is not allowed inside a move range outside w:moveFrom/w:moveTo"),
            ));
        }
        match local {
            "ins" | "del" => {
                if active.move_depth > 0 {
                    return Err(malformed(
                        "document",
                        format!("w:{local} is not allowed inside a move revision"),
                    ));
                }
                if active.depth >= MAX_REVIEW_NESTING_DEPTH {
                    return Err(ReviewError::RevisionNestingTooDeep {
                        limit: MAX_REVIEW_NESTING_DEPTH,
                    });
                }
                let kind = if local == "ins" {
                    RevisionKind::Insert
                } else {
                    RevisionKind::Delete
                };
                check_attributes(child, "document", &["id", "author", "date"], false)?;
                let id = parse_u32(
                    required_wml_attr(child, "document", "id")?,
                    "document",
                    "w:id in revision",
                )?;
                let author = Author::new(required_wml_attr(child, "document", "author")?)?;
                let timestamp = TimestampUtc::new(required_wml_attr(child, "document", "date")?)?;
                self.register_annotation_id(id)?;
                self.revisions.insert(
                    id,
                    Revision::new(Attribution::new(id, author, timestamp), kind),
                );
                let before = *char_count;
                if kind == RevisionKind::Insert {
                    active.insertions.push(id);
                } else {
                    active.deletions.push(id);
                }
                active.depth += 1;
                let result = self.parse_children(
                    child,
                    paragraph_index,
                    tokens,
                    char_count,
                    active,
                    move_state,
                );
                active.depth -= 1;
                if kind == RevisionKind::Insert {
                    active.insertions.pop();
                } else {
                    active.deletions.pop();
                }
                result?;
                if *char_count == before {
                    return Err(ReviewError::EmptyRevision(id));
                }
            }
            "moveFrom" | "moveTo" => {
                if active.depth > 0 || active.move_depth > 0 {
                    return Err(malformed(
                        "document",
                        format!(
                            "w:{local} must not be nested inside another revision or move range"
                        ),
                    ));
                }
                let side = if local == "moveFrom" {
                    MoveSide::From
                } else {
                    MoveSide::To
                };
                check_attributes(child, "document", &["id", "author", "date"], false)?;
                let id = parse_u32(
                    required_wml_attr(child, "document", "id")?,
                    "document",
                    "w:id in move revision",
                )?;
                let author = Author::new(required_wml_attr(child, "document", "author")?)?;
                let timestamp = TimestampUtc::new(required_wml_attr(child, "document", "date")?)?;
                self.register_annotation_id(id)?;
                let Some(open) = move_state.open.as_ref() else {
                    return Err(ReviewError::UnpairedMoveRange(format!(
                        "w:{local} is not enclosed by its move range markers"
                    )));
                };
                if open.side != side {
                    return Err(ReviewError::UnpairedMoveRange(format!(
                        "w:{local} does not match the enclosing move range side"
                    )));
                }
                if open.content.is_some() {
                    return Err(ReviewError::UnpairedMoveRange(format!(
                        "move range {:?} contains multiple w:{local} elements",
                        open.name
                    )));
                }
                let before = *char_count;
                active.move_depth += 1;
                if side == MoveSide::From {
                    active.move_sources.push(id);
                } else {
                    active.insertions.push(id);
                }
                let result = self.parse_children(
                    child,
                    paragraph_index,
                    tokens,
                    char_count,
                    active,
                    move_state,
                );
                if side == MoveSide::From {
                    active.move_sources.pop();
                } else {
                    active.insertions.pop();
                }
                active.move_depth -= 1;
                result?;
                if *char_count == before {
                    return Err(ReviewError::EmptyRevision(id));
                }
                if let Some(open) = move_state.open.as_mut() {
                    open.content = Some(MoveContentInfo {
                        id,
                        author,
                        timestamp,
                    });
                }
            }
            "r" => {
                check_attributes(child, "document", &[], false)?;
                let mut content = content_nodes(child).peekable();
                let properties = content.next_if(|n| is_wml(*n, "rPr"));
                let first = content
                    .next()
                    .ok_or_else(|| malformed("document", "empty w:r element"))?;
                if is_wml(first, "commentReference") {
                    if content.next().is_some() {
                        return Err(malformed("document", "mixed w:commentReference run"));
                    }
                    if let Some(properties) = properties {
                        check_reference_style(properties, "document")?;
                    }
                    check_attributes(first, "document", &["id"], false)?;
                    let id = parse_u32(
                        required_wml_attr(first, "document", "id")?,
                        "document",
                        "w:id in commentReference",
                    )?;
                    ensure_no_element_children(first, "document")?;
                    let order = self.next_order();
                    self.references.push(ReferenceEvent {
                        comment_id: id,
                        paragraph: paragraph_index,
                        offset: *char_count,
                        order,
                    });
                    return Ok(());
                }

                let ParsedProperties {
                    current: run_props,
                    change: run_change,
                } = properties
                    .map(|n| parse_properties_node(n, "document", PropertyKind::Run))
                    .transpose()?
                    .unwrap_or_default();
                let mut run_formats = BTreeSet::new();
                if let Some(change) = run_change {
                    if active.move_depth > 0 {
                        return Err(malformed(
                            "document",
                            "formatting changes inside move revisions are not supported",
                        ));
                    }
                    let ParsedFormatChange {
                        id,
                        author,
                        timestamp,
                        previous,
                    } = change;
                    self.register_annotation_id(id)?;
                    self.revisions.insert(
                        id,
                        Revision::new_format_run(Attribution::new(id, author, timestamp), previous),
                    );
                    run_formats.insert(id);
                }
                // A control is one character with the run's full revision membership.
                // Check the combined budget before expanding any of the run into tokens.
                let mut text = String::new();
                for part in std::iter::once(first).chain(content) {
                    append_run_content(&mut text, part, "document", !active.deletions.is_empty())?;
                }
                validate_text(&text)?;
                let incoming_chars = text.chars().count();
                if self.total_tokens.saturating_add(incoming_chars) > MAX_DOCUMENT_TOKENS {
                    return Err(malformed(
                        "document",
                        format!(
                            "document exceeds the maximum of {MAX_DOCUMENT_TOKENS} inline character tokens"
                        ),
                    ));
                }
                let memberships_per_char = 1usize
                    .saturating_add(active.insertions.len())
                    .saturating_add(active.deletions.len())
                    .saturating_add(active.move_sources.len())
                    .saturating_add(run_formats.len());
                let incoming_entries = incoming_chars.saturating_mul(memberships_per_char);
                if self
                    .revision_membership_entries
                    .saturating_add(incoming_entries)
                    > MAX_REVISION_MEMBERSHIP_ENTRIES
                {
                    return Err(malformed(
                        "document",
                        format!(
                            "document exceeds the maximum of {MAX_REVISION_MEMBERSHIP_ENTRIES} weighted revision membership entries"
                        ),
                    ));
                }
                self.total_tokens = self.total_tokens.saturating_add(incoming_chars);
                self.revision_membership_entries = self
                    .revision_membership_entries
                    .saturating_add(incoming_entries);
                let insertions: BTreeSet<u32> = active.insertions.iter().copied().collect();
                let deletions: BTreeSet<u32> = active
                    .deletions
                    .iter()
                    .chain(active.move_sources.iter())
                    .copied()
                    .collect();
                let properties: Arc<str> =
                    if let Some(existing) = self.interned_run_properties.get(run_props.as_str()) {
                        Arc::clone(existing)
                    } else {
                        let shared: Arc<str> = Arc::from(run_props);
                        self.interned_run_properties.insert(Arc::clone(&shared));
                        shared
                    };
                for ch in text.chars() {
                    tokens.push(Token::Char {
                        ch,
                        insertions: insertions.clone(),
                        deletions: deletions.clone(),
                        formats: run_formats.clone(),
                        properties: Arc::clone(&properties),
                    });
                    *char_count += 1;
                }
            }
            "commentRangeStart" | "commentRangeEnd" => {
                check_attributes(child, "document", &["id"], false)?;
                let id = parse_u32(
                    required_wml_attr(child, "document", "id")?,
                    "document",
                    "w:id in comment range marker",
                )?;
                ensure_no_element_children(child, "document")?;
                let is_start = local == "commentRangeStart";
                let order = self.next_order();
                self.markers.push(MarkerEvent {
                    comment_id: id,
                    paragraph: paragraph_index,
                    offset: *char_count,
                    order,
                    start: is_start,
                });
                tokens.push(if is_start {
                    Token::CommentStart(id)
                } else {
                    Token::CommentEnd(id)
                });
            }
            "moveFromRangeStart" | "moveToRangeStart" => {
                if active.depth > 0 || active.move_depth > 0 {
                    return Err(malformed(
                        "document",
                        "move range markers must not be nested inside revisions",
                    ));
                }
                if move_state.open.is_some() {
                    return Err(ReviewError::UnpairedMoveRange(
                        "nested or overlapping move range markers".to_string(),
                    ));
                }
                let side = if local == "moveFromRangeStart" {
                    MoveSide::From
                } else {
                    MoveSide::To
                };
                check_attributes(child, "document", &["id", "name", "author", "date"], false)?;
                let marker_id = parse_u32(
                    required_wml_attr(child, "document", "id")?,
                    "document",
                    "w:id in move range start",
                )?;
                let name = required_wml_attr(child, "document", "name")?;
                validate_move_name(name)
                    .map_err(|error| malformed("document", error.to_string()))?;
                let author = Author::new(required_wml_attr(child, "document", "author")?)?;
                let timestamp = TimestampUtc::new(required_wml_attr(child, "document", "date")?)?;
                ensure_no_element_children(child, "document")?;
                if !self.move_range_start_ids.insert(marker_id) {
                    return Err(ReviewError::DuplicateMoveRangeId(marker_id));
                }
                move_state.open = Some(OpenMoveRange {
                    side,
                    marker_id,
                    name: name.to_string(),
                    author,
                    timestamp,
                    content: None,
                });
            }
            "moveFromRangeEnd" | "moveToRangeEnd" => {
                if active.depth > 0 || active.move_depth > 0 {
                    return Err(malformed(
                        "document",
                        "move range markers must not be nested inside revisions",
                    ));
                }
                let side = if local == "moveFromRangeEnd" {
                    MoveSide::From
                } else {
                    MoveSide::To
                };
                check_attributes(child, "document", &["id"], false)?;
                let marker_id = parse_u32(
                    required_wml_attr(child, "document", "id")?,
                    "document",
                    "w:id in move range end",
                )?;
                ensure_no_element_children(child, "document")?;
                let Some(open) = move_state.open.take() else {
                    return Err(ReviewError::UnpairedMoveRange(format!(
                        "w:{local} has no matching range start"
                    )));
                };
                if open.side != side || open.marker_id != marker_id {
                    return Err(ReviewError::UnpairedMoveRange(format!(
                        "w:{local} id {marker_id} does not match the open move range"
                    )));
                }
                let Some(content) = open.content else {
                    return Err(ReviewError::UnpairedMoveRange(format!(
                        "move range {:?} is missing its move element",
                        open.name
                    )));
                };
                self.completed_move_ranges.push(CompletedMoveRange {
                    side,
                    name: open.name,
                    author: open.author,
                    timestamp: open.timestamp,
                    content,
                });
            }
            "pPr" => {
                return Err(malformed(
                    "document",
                    "w:pPr must be the first child of w:p",
                ));
            }
            other => {
                return Err(ReviewError::UnsupportedElement(format!("w:{other}")));
            }
        }
        Ok(())
    }

    fn finish_moves(&mut self, paragraphs: &mut [Paragraph]) -> Result<(), ReviewError> {
        let mut groups: BTreeMap<String, MoveGroup> = BTreeMap::new();
        for range in std::mem::take(&mut self.completed_move_ranges) {
            let group = groups.entry(range.name.clone()).or_default();
            let slot = match range.side {
                MoveSide::From => &mut group.from,
                MoveSide::To => &mut group.to,
            };
            if slot.is_some() {
                return Err(ReviewError::UnpairedMoveRange(format!(
                    "multiple move ranges share name {:?}",
                    range.name
                )));
            }
            *slot = Some(range);
        }
        let mut remap: BTreeMap<u32, u32> = BTreeMap::new();
        for (name, group) in groups {
            let Some(from) = group.from else {
                return Err(ReviewError::UnpairedMoveRange(format!(
                    "move range {name:?} is missing w:moveFrom"
                )));
            };
            let Some(to) = group.to else {
                return Err(ReviewError::UnpairedMoveRange(format!(
                    "move range {name:?} is missing w:moveTo"
                )));
            };
            if from.content.author != to.content.author
                || from.content.timestamp != to.content.timestamp
                || from.author != from.content.author
                || from.timestamp != from.content.timestamp
                || to.author != to.content.author
                || to.timestamp != to.content.timestamp
            {
                return Err(ReviewError::MoveAttributionMismatch {
                    id: from.content.id,
                });
            }
            self.revisions.insert(
                from.content.id,
                Revision::new_move(
                    Attribution::new(from.content.id, from.content.author, from.content.timestamp),
                    from.name,
                ),
            );
            if remap.insert(to.content.id, from.content.id).is_some() {
                return Err(ReviewError::InvalidFormatting(
                    "duplicate moveTo revision id".to_string(),
                ));
            }
        }
        for paragraph in paragraphs {
            for token in &mut paragraph.tokens {
                if let Token::Char { insertions, .. } = token {
                    let mut replacement: Option<(u32, u32)> = None;
                    for &candidate in insertions.iter() {
                        if let Some(&from_id) = remap.get(&candidate) {
                            replacement = Some((candidate, from_id));
                            break;
                        }
                    }
                    if let Some((to_id, from_id)) = replacement {
                        insertions.remove(&to_id);
                        if !insertions.insert(from_id) {
                            return Err(ReviewError::InvalidFormatting(
                                "move destination collides with another revision id".to_string(),
                            ));
                        }
                    }
                }
            }
        }
        Ok(())
    }
}

fn parse_document_fragment(xml: &str) -> Result<ParsedDocumentParts, ReviewError> {
    let document = parse_xml_fragment("document", xml)?;
    check_top_level(&document, "document")?;
    let root = document.root_element();
    if !is_wml(root, "body") {
        return Err(malformed(
            "document",
            format!(
                "root element must be w:body, found w:{}",
                root.tag_name().name()
            ),
        ));
    }
    check_attributes(root, "document", &[], false)?;
    let mut builder = DocBuilder::default();
    let mut paragraphs = Vec::new();
    for child in root.children() {
        if child.is_text() {
            if !child.text().unwrap_or("").trim().is_empty() {
                return Err(malformed(
                    "document",
                    "non-whitespace text directly under w:body",
                ));
            }
            continue;
        }
        if !child.is_element() {
            return Err(malformed(
                "document",
                "unexpected XML node directly under w:body",
            ));
        }
        if !is_wml(child, "p") {
            return Err(ReviewError::UnsupportedElement(format!(
                "w:body/{}",
                child.tag_name().name()
            )));
        }
        check_attributes(child, "document", &[], false)?;
        let mut tokens = Vec::new();
        let mut char_count = 0usize;
        let mut active = ActiveRevisions::default();
        let mut move_state = ParagraphMoveState::default();
        let paragraph_index = paragraphs.len();
        let mut ppr = String::new();
        let mut ppr_change = None;
        let mut saw_ppr = false;
        let mut saw_content = false;
        for paragraph_child in child.children() {
            if paragraph_child.is_text() {
                if !paragraph_child.text().unwrap_or("").trim().is_empty() {
                    return Err(malformed(
                        "document",
                        "non-whitespace text where paragraph content is expected",
                    ));
                }
                continue;
            }
            if !paragraph_child.is_element() {
                return Err(malformed("document", "unexpected XML node inside w:p"));
            }
            if !saw_content && is_wml(paragraph_child, "pPr") {
                if saw_ppr {
                    return Err(malformed("document", "duplicate w:pPr inside w:p"));
                }
                saw_ppr = true;
                let parsed =
                    parse_properties_node(paragraph_child, "document", PropertyKind::Paragraph)?;
                ppr = parsed.current;
                if let Some(change) = parsed.change {
                    let ParsedFormatChange {
                        id,
                        author,
                        timestamp,
                        previous,
                    } = change;
                    builder.register_annotation_id(id)?;
                    builder.revisions.insert(
                        id,
                        Revision::new_format_paragraph(
                            Attribution::new(id, author, timestamp),
                            previous,
                        ),
                    );
                    ppr_change = Some(id);
                }
                continue;
            }
            saw_content = true;
            builder.parse_element(
                paragraph_child,
                paragraph_index,
                &mut tokens,
                &mut char_count,
                &mut active,
                &mut move_state,
            )?;
        }
        if let Some(open) = move_state.open {
            return Err(ReviewError::UnpairedMoveRange(format!(
                "move range {:?} is not closed before the end of its paragraph",
                open.name
            )));
        }
        paragraphs.push(Paragraph {
            tokens,
            ppr,
            ppr_change,
        });
    }
    builder.finish_moves(&mut paragraphs)?;
    Ok(ParsedDocumentParts {
        paragraphs,
        revisions: builder.revisions,
        markers: builder.markers,
        references: builder.references,
    })
}

// The model stores plain comment bodies. Only discard known presentation
// markup, never a revision, field, relationship or extra reference.
fn check_reference_style(node: Node<'_, '_>, fragment: &'static str) -> Result<(), ReviewError> {
    check_attributes(node, fragment, &[], false)?;
    let mut children = content_nodes(node);
    let Some(style) = children.next() else {
        return Err(malformed(fragment, "missing comment reference style"));
    };
    if !is_wml(style, "rStyle")
        || style.attribute((WML_NS, "val")) != Some("CommentReference")
        || children.next().is_some()
    {
        return Err(malformed(
            fragment,
            "unexpected comment reference properties",
        ));
    }
    check_attributes(style, fragment, &["val"], false)?;
    ensure_no_element_children(style, fragment)
}

fn check_comment_properties(node: Node<'_, '_>, kind: PropertyKind) -> Result<(), ReviewError> {
    check_attributes(node, "comments", &[], false)?;
    if node.range().len() > MAX_PROPERTY_XML_BYTES {
        return Err(malformed(
            "comments",
            "comment properties exceed size limit",
        ));
    }
    for property in content_nodes(node) {
        if property.tag_name().namespace() != Some(WML_NS) {
            return Err(malformed("comments", "invalid comment property"));
        }
        let allowed: &[&str] = match (kind, property.tag_name().name()) {
            (PropertyKind::Paragraph, "pStyle" | "jc")
            | (PropertyKind::Run, "rStyle" | "b" | "i" | "sz") => &["val"],
            (PropertyKind::Paragraph, "spacing") => &[
                "before",
                "beforeLines",
                "beforeAutospacing",
                "after",
                "afterLines",
                "afterAutospacing",
                "line",
                "lineRule",
            ],
            (PropertyKind::Paragraph, "ind") => &[
                "left",
                "leftChars",
                "right",
                "rightChars",
                "start",
                "startChars",
                "end",
                "endChars",
                "hanging",
                "hangingChars",
                "firstLine",
                "firstLineChars",
            ],
            (PropertyKind::Run, "u") => &["val", "color", "themeColor", "themeTint", "themeShade"],
            (PropertyKind::Run, "color") => &["val", "themeColor", "themeTint", "themeShade"],
            (PropertyKind::Run, "lang") => &["val", "eastAsia", "bidi"],
            (PropertyKind::Run, "rFonts") => &[
                "hint",
                "ascii",
                "hAnsi",
                "eastAsia",
                "cs",
                "asciiTheme",
                "hAnsiTheme",
                "eastAsiaTheme",
                "cstheme",
            ],
            _ => return Err(malformed("comments", "unsupported comment property")),
        };
        check_attributes(property, "comments", allowed, false)?;
        ensure_no_element_children(property, "comments")?;
    }
    Ok(())
}

fn parse_comment_paragraph(
    node: Node<'_, '_>,
    first_paragraph: bool,
) -> Result<(String, Option<String>), ReviewError> {
    let mut para_id: Option<String> = None;
    for attribute in node.attributes() {
        if attribute.namespace() == Some(W14_NS) && attribute.name() == "paraId" {
            let normalized = validate_comment_para_id(attribute.value())?;
            if para_id.replace(normalized).is_some() {
                return Err(malformed(
                    "comments",
                    "comment w:p carries multiple w14:paraId attributes",
                ));
            }
            continue;
        }
        return Err(malformed(
            "comments",
            format!("unexpected attribute {} on comment w:p", attribute.name()),
        ));
    }
    let mut runs = content_nodes(node).peekable();
    if let Some(properties) = runs.next_if(|n| is_wml(*n, "pPr")) {
        check_comment_properties(properties, PropertyKind::Paragraph)?;
    }
    let mut line = String::new();
    let mut saw_text_run = false;
    for (index, run) in runs.enumerate() {
        if !is_wml(run, "r") {
            return Err(malformed("comments", "expected w:r in comment paragraph"));
        }
        check_attributes(run, "comments", &[], false)?;
        let mut content = content_nodes(run).peekable();
        let properties = content.next_if(|n| is_wml(*n, "rPr"));
        let first = content
            .next()
            .ok_or_else(|| malformed("comments", "empty comment run"))?;
        if is_wml(first, "annotationRef") {
            if !first_paragraph || index != 0 || content.next().is_some() {
                return Err(malformed(
                    "comments",
                    "misplaced or mixed w:annotationRef run",
                ));
            }
            if let Some(properties) = properties {
                check_reference_style(properties, "comments")?;
            }
            check_attributes(first, "comments", &[], false)?;
            ensure_no_element_children(first, "comments")?;
            continue;
        }
        if let Some(properties) = properties {
            check_comment_properties(properties, PropertyKind::Run)?;
        }
        for part in std::iter::once(first).chain(content) {
            append_run_content(&mut line, part, "comments", false)?;
        }
        saw_text_run = true;
    }
    if !saw_text_run {
        return Err(malformed(
            "comments",
            "comment paragraph is missing a text run",
        ));
    }
    Ok((line, para_id))
}

fn validate_comment_para_id(value: &str) -> Result<String, ReviewError> {
    if value.len() != 8 || !value.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return Err(ReviewError::InvalidCommentParaId(value.to_string()));
    }
    let parsed = u32::from_str_radix(value, 16)
        .map_err(|_| ReviewError::InvalidCommentParaId(value.to_string()))?;
    if parsed == 0 || parsed > MAX_COMMENT_PARA_ID {
        return Err(ReviewError::InvalidCommentParaId(value.to_string()));
    }
    Ok(value.to_ascii_uppercase())
}

struct ParsedComments {
    comments: BTreeMap<u32, Comment>,
    comment_by_para: BTreeMap<String, u32>,
}

fn parse_comments_fragment(xml: &str) -> Result<ParsedComments, ReviewError> {
    let document = parse_xml_fragment("comments", xml)?;
    check_top_level(&document, "comments")?;
    let root = document.root_element();
    if !is_wml(root, "comments") {
        return Err(malformed(
            "comments",
            format!(
                "root element must be w:comments, found w:{}",
                root.tag_name().name()
            ),
        ));
    }
    check_attributes(root, "comments", &[], false)?;
    let mut comments = BTreeMap::new();
    let mut comment_by_para = BTreeMap::new();
    let mut used_paras = BTreeSet::new();
    for child in root.children() {
        if child.is_text() {
            if !child.text().unwrap_or("").trim().is_empty() {
                return Err(malformed(
                    "comments",
                    "non-whitespace text directly under w:comments",
                ));
            }
            continue;
        }
        if !child.is_element() {
            return Err(malformed(
                "comments",
                "unexpected XML node directly under w:comments",
            ));
        }
        if !is_wml(child, "comment") {
            return Err(ReviewError::UnsupportedElement(format!(
                "w:comments/{}",
                child.tag_name().name()
            )));
        }
        if child.attribute((WML_NS, "parent")).is_some() {
            return Err(ReviewError::NonStandardCommentAttribute(
                "w:parent".to_string(),
            ));
        }
        if child.attribute((WML_NS, "resolved")).is_some() {
            return Err(ReviewError::NonStandardCommentAttribute(
                "w:resolved".to_string(),
            ));
        }
        check_attributes(
            child,
            "comments",
            &["id", "author", "date", "initials"],
            false,
        )?;
        if let Some(initials) = child.attribute((WML_NS, "initials")) {
            if initials.len() > crate::comments_part_guard::MAX_AUTHOR_BYTES
                || initials.chars().any(char::is_control)
            {
                return Err(malformed("comments", "invalid comment initials"));
            }
        }
        let id = parse_u32(
            required_wml_attr(child, "comments", "id")?,
            "comments",
            "w:id in comment",
        )?;
        let author = Author::new(required_wml_attr(child, "comments", "author")?)?;
        let timestamp = TimestampUtc::new(required_wml_attr(child, "comments", "date")?)?;
        let mut lines = Vec::new();
        let mut comment_para_id: Option<String> = None;
        for paragraph in child.children() {
            if paragraph.is_text() {
                if !paragraph.text().unwrap_or("").trim().is_empty() {
                    return Err(malformed(
                        "comments",
                        "non-whitespace text directly inside w:comment",
                    ));
                }
                continue;
            }
            if !paragraph.is_element() {
                return Err(malformed(
                    "comments",
                    "unexpected XML node directly inside w:comment",
                ));
            }
            if !is_wml(paragraph, "p") {
                return Err(ReviewError::UnsupportedElement(format!(
                    "w:comment/{}",
                    paragraph.tag_name().name()
                )));
            }
            let (line, para_id) = parse_comment_paragraph(paragraph, lines.is_empty())?;
            if let Some(para_id) = &para_id {
                if !used_paras.insert(para_id.clone()) {
                    return Err(ReviewError::DuplicateCommentParaId(para_id.clone()));
                }
            }
            // Every ID must be unique, but only the final paragraph can link
            // to commentEx. A missing final ID must clear any earlier one.
            comment_para_id = para_id;
            lines.push(line);
        }
        if lines.is_empty() {
            return Err(malformed(
                "comments",
                "w:comment must contain at least one w:p",
            ));
        }
        let body = lines.join("\n");
        validate_comment_body(&body)?;
        let comment = Comment::new(Attribution::new(id, author, timestamp), body, None, false);
        if comments.insert(id, comment).is_some() {
            return Err(ReviewError::DuplicateCommentId(id));
        }
        if let Some(para_id) = comment_para_id {
            comment_by_para.insert(para_id, id);
        }
    }
    Ok(ParsedComments {
        comments,
        comment_by_para,
    })
}

fn parse_comments_extended(xml: &str, parsed: &mut ParsedComments) -> Result<(), ReviewError> {
    if xml.trim().is_empty() {
        return Ok(());
    }
    let document = parse_xml_fragment("comments_extended", xml)?;
    check_top_level(&document, "comments_extended")?;
    let root = document.root_element();
    if !is_ns(root, W15_NS, "commentsEx") {
        return Err(malformed(
            "comments_extended",
            format!(
                "root element must be w15:commentsEx in namespace {W15_NS}, found {{{:?}}}{}",
                root.tag_name().namespace(),
                root.tag_name().name()
            ),
        ));
    }
    if let Some(attribute) = root.attributes().next() {
        return Err(malformed(
            "comments_extended",
            format!(
                "unexpected attribute {} on w15:commentsEx",
                attribute.name()
            ),
        ));
    }
    let mut seen_ex_para_ids: BTreeSet<String> = BTreeSet::new();
    for child in root.children() {
        if child.is_text() {
            if !child.text().unwrap_or("").trim().is_empty() {
                return Err(malformed(
                    "comments_extended",
                    "non-whitespace text directly under w15:commentsEx",
                ));
            }
            continue;
        }
        if !child.is_element() {
            return Err(malformed(
                "comments_extended",
                "unexpected XML node directly under w15:commentsEx",
            ));
        }
        if !is_ns(child, W15_NS, "commentEx") {
            return Err(ReviewError::UnsupportedElement(format!(
                "w15:commentsEx/{{{:?}}}{}",
                child.tag_name().namespace(),
                child.tag_name().name()
            )));
        }
        let mut para_id_raw: Option<&str> = None;
        let mut parent_para_id_raw: Option<&str> = None;
        let mut done_raw: Option<&str> = None;
        for attribute in child.attributes() {
            let name = attribute.name();
            if attribute.namespace() != Some(W15_NS)
                || !matches!(name, "paraId" | "paraIdParent" | "done")
            {
                return Err(malformed(
                    "comments_extended",
                    format!("unexpected attribute {name} on w15:commentEx"),
                ));
            }
            match name {
                "paraId" => para_id_raw = Some(attribute.value()),
                "paraIdParent" => parent_para_id_raw = Some(attribute.value()),
                "done" => done_raw = Some(attribute.value()),
                _ => {}
            }
        }
        let Some(para_id_raw) = para_id_raw else {
            return Err(malformed(
                "comments_extended",
                "w15:commentEx is missing w15:paraId",
            ));
        };
        let para_id = validate_comment_para_id(para_id_raw)?;
        let done = match done_raw {
            Some("0") => false,
            Some("1") => true,
            Some(other) => {
                return Err(malformed(
                    "comments_extended",
                    format!("w15:done must be \"0\" or \"1\", found {other:?}"),
                ));
            }
            None => false,
        };
        let parent_para_id = match parent_para_id_raw {
            Some(value) => Some(validate_comment_para_id(value)?),
            None => None,
        };
        ensure_no_element_children(child, "comments_extended")?;
        if !seen_ex_para_ids.insert(para_id.clone()) {
            return Err(ReviewError::DuplicateCommentParaId(para_id));
        }
        let Some(&comment_id) = parsed.comment_by_para.get(&para_id) else {
            return Err(ReviewError::UnknownCommentParaId(para_id));
        };
        let parent_id = match parent_para_id {
            Some(parent) => {
                let Some(&parent_id) = parsed.comment_by_para.get(&parent) else {
                    return Err(ReviewError::DanglingCommentExParent {
                        para_id,
                        parent_para_id: parent,
                    });
                };
                Some(parent_id)
            }
            None => None,
        };
        let Some(comment) = parsed.comments.get_mut(&comment_id) else {
            return Err(ReviewError::UnknownCommentParaId(para_id));
        };
        comment.parent = parent_id;
        comment.resolved = done;
    }
    Ok(())
}

fn resolve_comment_thread_root(
    comments: &BTreeMap<u32, Comment>,
    comment_id: u32,
    cache: &mut HashMap<u32, u32>,
) -> Result<u32, ReviewError> {
    if let Some(&root) = cache.get(&comment_id) {
        return Ok(root);
    }
    let mut path = Vec::new();
    let mut visited = BTreeSet::new();
    let mut cursor = comment_id;
    let root = loop {
        if let Some(&known) = cache.get(&cursor) {
            break known;
        }
        if !visited.insert(cursor) {
            return Err(ReviewError::CommentCycle(comment_id));
        }
        let Some(current) = comments.get(&cursor) else {
            return Err(ReviewError::UnknownCommentReference(cursor));
        };
        match current.parent {
            None => break cursor,
            Some(parent) => {
                path.push(cursor);
                cursor = parent;
            }
        }
    };
    for node in path {
        cache.insert(node, root);
    }
    cache.insert(comment_id, root);
    Ok(root)
}

fn validate_reference_events(
    comments: &BTreeMap<u32, Comment>,
    markers: &[MarkerEvent],
    references: &[ReferenceEvent],
) -> Result<(), ReviewError> {
    let mut by_id: BTreeMap<u32, Vec<&ReferenceEvent>> = BTreeMap::new();
    for reference in references {
        if !comments.contains_key(&reference.comment_id) {
            return Err(ReviewError::UnknownCommentReference(reference.comment_id));
        }
        by_id
            .entry(reference.comment_id)
            .or_default()
            .push(reference);
    }
    let mut end_by_root: HashMap<u32, &MarkerEvent> = HashMap::new();
    for marker in markers {
        if marker.start {
            continue;
        }
        end_by_root.entry(marker.comment_id).or_insert(marker);
    }
    let mut roots: HashMap<u32, u32> = HashMap::new();
    for &id in comments.keys() {
        let Some(references) = by_id.get(&id) else {
            return Err(ReviewError::MissingCommentReference(id));
        };
        if references.len() > 1 {
            return Err(ReviewError::DuplicateCommentReference(id));
        }
        let Some(reference) = references.first() else {
            return Err(ReviewError::MissingCommentReference(id));
        };
        let root = resolve_comment_thread_root(comments, id, &mut roots)?;
        let end = end_by_root
            .get(&root)
            .ok_or(ReviewError::MissingCommentRangeEnd(root))?;
        if reference.paragraph != end.paragraph
            || reference.offset != end.offset
            || reference.order <= end.order
        {
            return Err(ReviewError::CommentReferenceMisplaced(id));
        }
    }
    Ok(())
}

pub(super) fn parse_ooxml(
    document_xml: &str,
    comments_xml: &str,
    comments_extended_xml: &str,
) -> Result<ReviewDocument, ReviewError> {
    let mut parsed_comments = parse_comments_fragment(comments_xml)?;
    parse_comments_extended(comments_extended_xml, &mut parsed_comments)?;
    let parts = parse_document_fragment(document_xml)?;
    let ParsedDocumentParts {
        paragraphs,
        revisions,
        markers,
        references,
    } = parts;
    let document = ReviewDocument {
        paragraphs,
        revisions,
        comments: parsed_comments.comments,
    };
    document.validate()?;
    validate_reference_events(&document.comments, &markers, &references)?;
    Ok(document)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RevSide {
    Single,
    MoveFrom,
    MoveTo,
}

struct RevNode {
    id: u32,
    kind: RevisionKind,
    side: RevSide,
    start: usize,
    end: usize,
    children: Vec<usize>,
}

struct MoveAux {
    to_id: u32,
    from_range_id: u32,
    to_range_id: u32,
}

fn node_rank(kind: RevisionKind, side: RevSide) -> u8 {
    match (kind, side) {
        (RevisionKind::Insert, _) => 0,
        (RevisionKind::Delete, _) => 1,
        (RevisionKind::Move, RevSide::MoveFrom) => 2,
        (RevisionKind::Move, RevSide::MoveTo) => 3,
        _ => 4,
    }
}

fn emit_revision_open(out: &mut String, revision: &Revision) -> Result<(), ReviewError> {
    let tag = match revision.kind() {
        RevisionKind::Insert => "<w:ins",
        RevisionKind::Delete => "<w:del",
        _ => return Err(ReviewError::WrongRevisionKind { id: revision.id() }),
    };
    out.push_str(tag);
    out.push_str(" w:id=\"");
    out.push_str(&revision.id().to_string());
    out.push_str("\" w:author=\"");
    escape_attribute(out, revision.author().as_str());
    out.push_str("\" w:date=\"");
    escape_attribute(out, revision.timestamp_utc().as_str());
    out.push_str("\">");
    Ok(())
}

fn emit_revision_close(out: &mut String, revision: &Revision) -> Result<(), ReviewError> {
    let tag = match revision.kind() {
        RevisionKind::Insert => "</w:ins>",
        RevisionKind::Delete => "</w:del>",
        _ => return Err(ReviewError::WrongRevisionKind { id: revision.id() }),
    };
    out.push_str(tag);
    Ok(())
}

fn emit_move_range_start(out: &mut String, element: &str, range_id: u32, revision: &Revision) {
    out.push_str("<w:");
    out.push_str(element);
    out.push_str("RangeStart w:id=\"");
    out.push_str(&range_id.to_string());
    out.push('"');
    if let Some(name) = revision.move_name() {
        out.push_str(" w:name=\"");
        escape_attribute(out, name);
        out.push('"');
    }
    out.push_str(" w:author=\"");
    escape_attribute(out, revision.author().as_str());
    out.push_str("\" w:date=\"");
    escape_attribute(out, revision.timestamp_utc().as_str());
    out.push_str("\"/>");
}

fn emit_move_open(out: &mut String, element: &str, id: u32, revision: &Revision) {
    out.push_str("<w:");
    out.push_str(element);
    out.push_str(" w:id=\"");
    out.push_str(&id.to_string());
    out.push_str("\" w:author=\"");
    escape_attribute(out, revision.author().as_str());
    out.push_str("\" w:date=\"");
    escape_attribute(out, revision.timestamp_utc().as_str());
    out.push_str("\">");
}

fn emit_move_close(out: &mut String, element: &str, range_id: u32) {
    out.push_str("</w:");
    out.push_str(element);
    out.push_str("><w:");
    out.push_str(element);
    out.push_str("RangeEnd w:id=\"");
    out.push_str(&range_id.to_string());
    out.push_str("\"/>");
}

fn emit_change(
    out: &mut String,
    element: &str,
    change_id: u32,
    revision: &Revision,
    previous: &str,
) {
    out.push_str("<w:");
    out.push_str(element);
    out.push_str(" w:id=\"");
    out.push_str(&change_id.to_string());
    out.push_str("\" w:author=\"");
    escape_attribute(out, revision.author().as_str());
    out.push_str("\" w:date=\"");
    escape_attribute(out, revision.timestamp_utc().as_str());
    out.push_str("\"><w:");
    out.push_str(if element == "rPrChange" { "rPr" } else { "pPr" });
    out.push('>');
    out.push_str(previous);
    out.push_str("</w:");
    out.push_str(if element == "rPrChange" { "rPr" } else { "pPr" });
    out.push_str("></w:");
    out.push_str(element);
    out.push('>');
}

fn emit_run(
    out: &mut String,
    text: &str,
    deleted: bool,
    properties: &str,
    format_change: Option<(u32, &Revision, &str)>,
) {
    out.push_str("<w:r>");
    if let Some((change_id, revision, previous)) = format_change {
        out.push_str("<w:rPr>");
        out.push_str(properties);
        emit_change(out, "rPrChange", change_id, revision, previous);
        out.push_str("</w:rPr>");
    } else if !properties.is_empty() {
        out.push_str("<w:rPr>");
        out.push_str(properties);
        out.push_str("</w:rPr>");
    }
    // Keep all pieces in one run so a format revision is emitted exactly once.
    let (open, close) = if deleted {
        ("<w:delText xml:space=\"preserve\">", "</w:delText>")
    } else {
        ("<w:t xml:space=\"preserve\">", "</w:t>")
    };
    let mut start = 0;
    for (index, control) in text.match_indices(['\t', '\n']) {
        if start < index {
            out.push_str(open);
            escape_text(out, &text[start..index]);
            out.push_str(close);
        }
        out.push_str(if control == "\t" {
            "<w:tab/>"
        } else {
            "<w:br/>"
        });
        start = index + control.len();
    }
    if start < text.len() || text.is_empty() {
        out.push_str(open);
        escape_text(out, &text[start..]);
        out.push_str(close);
    }
    out.push_str("</w:r>");
}

fn emit_comment_start(out: &mut String, id: u32) {
    out.push_str("<w:commentRangeStart w:id=\"");
    out.push_str(&id.to_string());
    out.push_str("\"/>");
}

fn emit_comment_reference(out: &mut String, id: u32) {
    out.push_str("<w:r><w:commentReference w:id=\"");
    out.push_str(&id.to_string());
    out.push_str("\"/></w:r>");
}

fn emit_comment_end(out: &mut String, id: u32, reply_ids: &[u32]) {
    out.push_str("<w:commentRangeEnd w:id=\"");
    out.push_str(&id.to_string());
    out.push_str("\"/>");
    emit_comment_reference(out, id);
    for &reply_id in reply_ids {
        emit_comment_reference(out, reply_id);
    }
}

fn comment_thread_root_cached(
    comments: &BTreeMap<u32, Comment>,
    comment_id: u32,
    cache: &mut HashMap<u32, Option<u32>>,
) -> Option<u32> {
    if let Some(&cached) = cache.get(&comment_id) {
        return cached;
    }
    let mut path = Vec::new();
    let mut visited = BTreeSet::new();
    let mut cursor = comment_id;
    let root = loop {
        if let Some(&cached) = cache.get(&cursor) {
            break cached;
        }
        if !visited.insert(cursor) {
            break None;
        }
        path.push(cursor);
        let Some(comment) = comments.get(&cursor) else {
            break None;
        };
        match comment.parent_id() {
            Some(parent) => cursor = parent,
            None => break Some(cursor),
        }
    };
    for node in path {
        cache.insert(node, root);
    }
    cache.insert(comment_id, root);
    root
}

fn replies_by_thread_root(comments: &BTreeMap<u32, Comment>) -> BTreeMap<u32, Vec<u32>> {
    let mut cache: HashMap<u32, Option<u32>> = HashMap::new();
    let mut replies: BTreeMap<u32, Vec<u32>> = BTreeMap::new();
    for &id in comments.keys() {
        if let Some(root) = comment_thread_root_cached(comments, id, &mut cache) {
            if root != id {
                replies.entry(root).or_default().push(id);
            }
        }
    }
    replies
}

#[derive(Debug)]
struct AuxIdAllocator {
    used: BTreeSet<u32>,
    cursor: u64,
}

impl AuxIdAllocator {
    fn new(used: BTreeSet<u32>) -> Self {
        Self { used, cursor: 1 }
    }

    fn allocate(&mut self) -> Result<u32, ReviewError> {
        loop {
            let Ok(candidate) = u32::try_from(self.cursor) else {
                return Err(ReviewError::RevisionIdSpaceExhausted);
            };
            self.cursor += 1;
            if self.used.insert(candidate) {
                return Ok(candidate);
            }
        }
    }
}

struct SpanContext<'a> {
    tokens: &'a [Token],
    nodes: &'a [RevNode],
    revisions: &'a BTreeMap<u32, Revision>,
    move_aux: &'a BTreeMap<u32, MoveAux>,
    replies: &'a BTreeMap<u32, Vec<u32>>,
}

impl SpanContext<'_> {
    #[allow(clippy::too_many_arguments)]
    fn emit(
        &self,
        lo: usize,
        hi_exclusive: usize,
        children: &[usize],
        active_deleted: bool,
        depth: usize,
        emitted_format_ids: &mut BTreeSet<u32>,
        out: &mut String,
    ) -> Result<(), ReviewError> {
        let mut index = lo;
        let mut child_cursor = 0usize;
        while index < hi_exclusive {
            if let Some(&child_index) = children.get(child_cursor) {
                let Some(child) = self.nodes.get(child_index) else {
                    return Err(ReviewError::MalformedDocument(
                        "invalid revision node index while serializing".to_string(),
                    ));
                };
                if child.start < index {
                    return Err(ReviewError::MalformedDocument(
                        "overlapping revision spans while serializing".to_string(),
                    ));
                }
                if child.start == index {
                    if depth >= MAX_REVIEW_NESTING_DEPTH {
                        return Err(ReviewError::RevisionNestingTooDeep {
                            limit: MAX_REVIEW_NESTING_DEPTH,
                        });
                    }
                    let revision = self
                        .revisions
                        .get(&child.id)
                        .ok_or(ReviewError::RevisionNotFound(child.id))?;
                    match (child.kind, child.side) {
                        (RevisionKind::Move, RevSide::MoveFrom) => {
                            let aux = self.move_aux.get(&child.id).ok_or_else(|| {
                                ReviewError::MalformedDocument(
                                    "missing move auxiliary ids while serializing".to_string(),
                                )
                            })?;
                            emit_move_range_start(out, "moveFrom", aux.from_range_id, revision);
                            emit_move_open(out, "moveFrom", revision.id(), revision);
                            self.emit(
                                child.start,
                                child.end + 1,
                                &child.children,
                                false,
                                depth + 1,
                                emitted_format_ids,
                                out,
                            )?;
                            emit_move_close(out, "moveFrom", aux.from_range_id);
                        }
                        (RevisionKind::Move, RevSide::MoveTo) => {
                            let aux = self.move_aux.get(&child.id).ok_or_else(|| {
                                ReviewError::MalformedDocument(
                                    "missing move auxiliary ids while serializing".to_string(),
                                )
                            })?;
                            emit_move_range_start(out, "moveTo", aux.to_range_id, revision);
                            emit_move_open(out, "moveTo", aux.to_id, revision);
                            self.emit(
                                child.start,
                                child.end + 1,
                                &child.children,
                                false,
                                depth + 1,
                                emitted_format_ids,
                                out,
                            )?;
                            emit_move_close(out, "moveTo", aux.to_range_id);
                        }
                        (_, RevSide::Single) => {
                            let deleted = active_deleted || child.kind == RevisionKind::Delete;
                            emit_revision_open(out, revision)?;
                            self.emit(
                                child.start,
                                child.end + 1,
                                &child.children,
                                deleted,
                                depth + 1,
                                emitted_format_ids,
                                out,
                            )?;
                            emit_revision_close(out, revision)?;
                        }
                        _ => {
                            return Err(ReviewError::MalformedDocument(
                                "inconsistent revision side while serializing".to_string(),
                            ));
                        }
                    }
                    index = child.end + 1;
                    child_cursor += 1;
                    continue;
                }
            }
            let next_child_start = match children.get(child_cursor) {
                Some(&child_index) => match self.nodes.get(child_index) {
                    Some(child) => child.start,
                    None => {
                        return Err(ReviewError::MalformedDocument(
                            "invalid revision node index while serializing".to_string(),
                        ));
                    }
                },
                None => hi_exclusive,
            };
            let limit = next_child_start.min(hi_exclusive);
            let Some(token) = self.tokens.get(index) else {
                return Err(ReviewError::MalformedDocument(
                    "token index out of range while serializing".to_string(),
                ));
            };
            match token {
                Token::Char {
                    formats,
                    properties,
                    ..
                } => {
                    if formats.len() > 1 {
                        let mut ids = formats.iter().copied();
                        let first = ids.next().ok_or_else(|| {
                            ReviewError::MalformedDocument(
                                "missing stacked format revision id".to_string(),
                            )
                        })?;
                        let second = ids.next().ok_or_else(|| {
                            ReviewError::MalformedDocument(
                                "missing stacked format revision id".to_string(),
                            )
                        })?;
                        return Err(ReviewError::OverlappingRevisions {
                            first: first.min(second),
                            second: first.max(second),
                        });
                    }
                    let first_formats = formats.clone();
                    let mut current_properties = Arc::clone(properties);
                    let format_change = if let Some(&format_id) = first_formats.iter().next() {
                        let revision = self
                            .revisions
                            .get(&format_id)
                            .ok_or(ReviewError::RevisionNotFound(format_id))?;
                        let previous = match revision.detail() {
                            RevisionDetail::FormatRun { previous } => previous.as_str(),
                            _ => return Err(ReviewError::WrongRevisionKind { id: format_id }),
                        };
                        if !emitted_format_ids.insert(format_id) {
                            return Err(ReviewError::MalformedDocument(format!(
                                "format revision {format_id} cannot be emitted more than once"
                            )));
                        }
                        Some((format_id, revision, previous))
                    } else {
                        None
                    };
                    let mut text = String::new();
                    while index < limit {
                        match self.tokens.get(index) {
                            Some(Token::Char {
                                ch,
                                formats,
                                properties,
                                ..
                            }) if *formats == first_formats => {
                                if !Arc::ptr_eq(properties, &current_properties) {
                                    if properties.as_ref() != current_properties.as_ref() {
                                        break;
                                    }
                                    current_properties = Arc::clone(properties);
                                }
                                text.push(*ch);
                                index += 1;
                            }
                            _ => break,
                        }
                    }
                    if text.is_empty() {
                        return Err(ReviewError::MalformedDocument(
                            "expected text token while serializing".to_string(),
                        ));
                    }
                    emit_run(
                        out,
                        &text,
                        active_deleted,
                        current_properties.as_ref(),
                        format_change,
                    );
                }
                Token::CommentStart(id) => {
                    emit_comment_start(out, *id);
                    index += 1;
                }
                Token::CommentEnd(id) => {
                    let reply_ids = self.replies.get(id).map(Vec::as_slice).unwrap_or(&[]);
                    emit_comment_end(out, *id, reply_ids);
                    index += 1;
                }
            }
        }
        if child_cursor != children.len() {
            return Err(ReviewError::MalformedDocument(
                "unconsumed revision node while serializing".to_string(),
            ));
        }
        Ok(())
    }
}

fn serialize_paragraph(
    document: &ReviewDocument,
    paragraph: &Paragraph,
    move_aux: &BTreeMap<u32, MoveAux>,
    replies: &BTreeMap<u32, Vec<u32>>,
    emitted_format_ids: &mut BTreeSet<u32>,
    out: &mut String,
) -> Result<(), ReviewError> {
    out.push_str("<w:p>");
    if !paragraph.ppr.is_empty() || paragraph.ppr_change.is_some() {
        out.push_str("<w:pPr>");
        out.push_str(&paragraph.ppr);
        if let Some(id) = paragraph.ppr_change {
            let revision = document
                .revisions
                .get(&id)
                .ok_or(ReviewError::RevisionNotFound(id))?;
            let previous = match revision.detail() {
                RevisionDetail::FormatParagraph { previous } => previous.as_str(),
                _ => return Err(ReviewError::WrongRevisionKind { id }),
            };
            emit_change(out, "pPrChange", id, revision, previous);
        }
        out.push_str("</w:pPr>");
    }
    let mut spans: BTreeMap<(u32, u8), (usize, usize)> = BTreeMap::new();
    for (token_index, token) in paragraph.tokens.iter().enumerate() {
        if let Token::Char {
            insertions,
            deletions,
            ..
        } = token
        {
            for id in insertions {
                let Some(revision) = document.revisions.get(id) else {
                    return Err(ReviewError::RevisionNotFound(*id));
                };
                let side_key = match revision.kind() {
                    RevisionKind::Insert => 0u8,
                    RevisionKind::Move => 2u8,
                    _ => return Err(ReviewError::WrongRevisionKind { id: *id }),
                };
                update_span(&mut spans, *id, side_key, token_index);
            }
            for id in deletions {
                let Some(revision) = document.revisions.get(id) else {
                    return Err(ReviewError::RevisionNotFound(*id));
                };
                let side_key = match revision.kind() {
                    RevisionKind::Delete => 0u8,
                    RevisionKind::Move => 1u8,
                    _ => return Err(ReviewError::WrongRevisionKind { id: *id }),
                };
                update_span(&mut spans, *id, side_key, token_index);
            }
        }
    }
    let mut nodes: Vec<RevNode> = Vec::with_capacity(spans.len());
    for ((id, side_key), (start, end)) in spans {
        let revision = document
            .revisions
            .get(&id)
            .ok_or(ReviewError::RevisionNotFound(id))?;
        let side = match side_key {
            0 => RevSide::Single,
            1 => RevSide::MoveFrom,
            _ => RevSide::MoveTo,
        };
        nodes.push(RevNode {
            id,
            kind: revision.kind(),
            side,
            start,
            end,
            children: Vec::new(),
        });
    }
    let mut order: Vec<usize> = (0..nodes.len()).collect();
    order.sort_by_key(|&index| {
        let Some(node) = nodes.get(index) else {
            return (usize::MAX, std::cmp::Reverse(0usize), 0u8, 0u32);
        };
        (
            node.start,
            std::cmp::Reverse(node.end),
            node_rank(node.kind, node.side),
            node.id,
        )
    });
    let mut roots = Vec::new();
    let mut stack: Vec<usize> = Vec::new();
    for index in order {
        let (start, end, id) = match nodes.get(index) {
            Some(node) => (node.start, node.end, node.id),
            None => continue,
        };
        while let Some(&top) = stack.last() {
            match nodes.get(top) {
                Some(node) if node.end < start => {
                    stack.pop();
                }
                Some(_) => break,
                None => {
                    stack.pop();
                }
            }
        }
        if let Some(&parent) = stack.last() {
            let (parent_start, parent_end, parent_id) = match nodes.get(parent) {
                Some(node) => (node.start, node.end, node.id),
                None => (0, 0, 0),
            };
            if !(parent_start <= start && end <= parent_end) {
                return Err(ReviewError::OverlappingRevisions {
                    first: parent_id,
                    second: id,
                });
            }
            if let Some(node) = nodes.get_mut(parent) {
                node.children.push(index);
            }
        } else {
            roots.push(index);
        }
        stack.push(index);
    }
    let context = SpanContext {
        tokens: &paragraph.tokens,
        nodes: &nodes,
        revisions: &document.revisions,
        move_aux,
        replies,
    };
    context.emit(
        0,
        paragraph.tokens.len(),
        &roots,
        false,
        0,
        emitted_format_ids,
        out,
    )?;
    out.push_str("</w:p>");
    Ok(())
}

fn update_span(
    spans: &mut BTreeMap<(u32, u8), (usize, usize)>,
    id: u32,
    side_key: u8,
    token_index: usize,
) {
    match spans.get_mut(&(id, side_key)) {
        Some((start, end)) => {
            if token_index < *start {
                *start = token_index;
            }
            if token_index > *end {
                *end = token_index;
            }
        }
        None => {
            spans.insert((id, side_key), (token_index, token_index));
        }
    }
}

pub(super) fn serialize_document(document: &ReviewDocument) -> Result<String, ReviewError> {
    let mut used: BTreeSet<u32> = document.revisions.keys().copied().collect();
    used.extend(document.comments.keys().copied());
    let mut allocator = AuxIdAllocator::new(used);
    let mut move_aux: BTreeMap<u32, MoveAux> = BTreeMap::new();
    for (&id, revision) in &document.revisions {
        if revision.kind() != RevisionKind::Move {
            continue;
        }
        let to_id = allocator.allocate()?;
        let from_range_id = allocator.allocate()?;
        let to_range_id = allocator.allocate()?;
        move_aux.insert(
            id,
            MoveAux {
                to_id,
                from_range_id,
                to_range_id,
            },
        );
    }
    let mut out = String::new();
    out.push_str("<w:body xmlns:w=\"");
    out.push_str(WML_NS);
    out.push_str("\">");
    let replies = replies_by_thread_root(&document.comments);
    let mut emitted_format_ids = BTreeSet::new();
    for paragraph in &document.paragraphs {
        serialize_paragraph(
            document,
            paragraph,
            &move_aux,
            &replies,
            &mut emitted_format_ids,
            &mut out,
        )?;
    }
    out.push_str("</w:body>");
    Ok(out)
}

fn comment_para_ids(
    comments: &BTreeMap<u32, Comment>,
) -> Result<BTreeMap<u32, String>, ReviewError> {
    if comments.len() > MAX_COMMENT_PARA_ID as usize {
        return Err(ReviewError::InvalidCommentParaId(
            "comment paraId space exhausted".to_string(),
        ));
    }
    let mut para_ids = BTreeMap::new();
    for (index, comment) in comments.values().enumerate() {
        let para_id = u32::try_from(index + 1).map_err(|_| {
            ReviewError::InvalidCommentParaId("comment paraId space exhausted".to_string())
        })?;
        para_ids.insert(comment.id(), format!("{para_id:08X}"));
    }
    Ok(para_ids)
}

fn para_id_for(para_ids: &BTreeMap<u32, String>, comment_id: u32) -> Result<&str, ReviewError> {
    para_ids
        .get(&comment_id)
        .map(String::as_str)
        .ok_or_else(|| {
            ReviewError::MalformedComments(format!(
                "missing paraId assignment for comment {comment_id}"
            ))
        })
}

pub(super) fn serialize_comments(document: &ReviewDocument) -> Result<String, ReviewError> {
    let para_ids = comment_para_ids(&document.comments)?;
    let mut out = String::new();
    out.push_str("<w:comments xmlns:w=\"");
    out.push_str(WML_NS);
    out.push_str("\" xmlns:w14=\"");
    out.push_str(W14_NS);
    out.push_str("\">");
    for comment in document.comments.values() {
        out.push_str("<w:comment w:id=\"");
        out.push_str(&comment.id().to_string());
        out.push_str("\" w:author=\"");
        escape_attribute(&mut out, comment.author().as_str());
        out.push_str("\" w:date=\"");
        escape_attribute(&mut out, comment.timestamp_utc().as_str());
        out.push_str("\">");
        let para_id = para_id_for(&para_ids, comment.id())?;
        let lines: Vec<&str> = comment.body().split('\n').collect();
        let last_index = lines.len().saturating_sub(1);
        for (index, line) in lines.iter().enumerate() {
            if index == last_index {
                out.push_str("<w:p w14:paraId=\"");
                out.push_str(para_id);
                out.push_str("\">");
            } else {
                out.push_str("<w:p>");
            }
            emit_run(&mut out, line, false, "", None);
            out.push_str("</w:p>");
        }
        out.push_str("</w:comment>");
    }
    out.push_str("</w:comments>");
    Ok(out)
}

pub(super) fn serialize_comments_extended(
    document: &ReviewDocument,
) -> Result<String, ReviewError> {
    let para_ids = comment_para_ids(&document.comments)?;
    let mut out = String::new();
    out.push_str("<w15:commentsEx xmlns:w15=\"");
    out.push_str(W15_NS);
    out.push_str("\">");
    for comment in document.comments.values() {
        out.push_str("<w15:commentEx w15:paraId=\"");
        out.push_str(para_id_for(&para_ids, comment.id())?);
        out.push('"');
        if let Some(parent) = comment.parent_id() {
            out.push_str(" w15:paraIdParent=\"");
            out.push_str(para_id_for(&para_ids, parent)?);
            out.push('"');
        }
        out.push_str(" w15:done=\"");
        out.push_str(if comment.is_resolved() { "1" } else { "0" });
        out.push_str("\"/>");
    }
    out.push_str("</w15:commentsEx>");
    Ok(out)
}

#[cfg(test)]
mod word_review_tests {
    use super::*;
    use crate::comment_threads::CommentThreads;
    use crate::review::OoxmlFragments;

    const ATTRS: &str = r#"w:author="Sam" w:date="2024-10-01T09:00:00Z""#;
    const REFERENCE_STYLE: &str = r#"<w:rPr><w:rStyle w:val="CommentReference"/></w:rPr>"#;

    fn parse_body(inline: &str) -> Result<ReviewDocument, ReviewError> {
        ReviewDocument::from_ooxml(
            &format!(r#"<w:body xmlns:w="{WML_NS}"><w:p>{inline}</w:p></w:body>"#),
            &format!(r#"<w:comments xmlns:w="{WML_NS}"/>"#),
        )
    }

    #[test]
    fn controls_keep_text_revision_membership_and_run_formatting() -> Result<(), ReviewError> {
        let document = parse_body(&format!(
            r#"<w:ins w:id="1" {ATTRS}><w:r><w:t>A</w:t><w:tab/><w:t>B</w:t><w:br/><w:t>C</w:t></w:r></w:ins>
            <w:del w:id="2" {ATTRS}><w:r><w:rPr><w:b/><w:rPrChange w:id="3" {ATTRS}><w:rPr/></w:rPrChange></w:rPr>
            <w:delText>D</w:delText><w:tab/><w:delText>E</w:delText><w:br w:type="textWrapping"/><w:delText>F</w:delText></w:r></w:del>"#
        ))?;
        assert_eq!(document.accepted_text(), "A\tB\nC");
        assert_eq!(document.rejected_text(), "D\tE\nF");
        let parts = document.to_ooxml_fragments()?;
        assert_eq!(parts.document_xml.matches("<w:rPrChange ").count(), 1);
        assert!(parts.document_xml.contains(
            r#"A</w:t><w:tab/><w:t xml:space="preserve">B</w:t><w:br/><w:t xml:space="preserve">C"#
        ));
        assert!(parts.document_xml.contains(
            r#"D</w:delText><w:tab/><w:delText xml:space="preserve">E</w:delText><w:br/><w:delText xml:space="preserve">F"#
        ));
        assert_eq!(ReviewDocument::from_ooxml_fragments(&parts)?, document);
        Ok(())
    }

    #[test]
    fn inserted_controls_survive_acceptance_and_xml_escaping() -> Result<(), ReviewError> {
        let mut document = ReviewDocument::from_text("")?;
        let text = "\t é&<\n\t> \n";
        document.track_insertion(
            0,
            0,
            text,
            Attribution::parse(1, "Sam", "2024-10-01T09:00:00Z")?,
        )?;
        let parts = document.to_ooxml_fragments()?;
        assert!(!parts.document_xml.contains(['\t', '\n']));
        assert!(parts
            .document_xml
            .contains("é&amp;&lt;</w:t><w:br/><w:tab/>"));
        let mut parsed = ReviewDocument::from_ooxml_fragments(&parts)?;
        assert_eq!(parsed, document);
        parsed.accept_all();
        assert_eq!(parsed.raw_text(), text);
        assert_eq!(
            ReviewDocument::from_ooxml_fragments(&parsed.to_ooxml_fragments()?)?,
            parsed
        );
        Ok(())
    }

    #[test]
    fn controls_can_stand_alone_but_cannot_mask_invalid_content() -> Result<(), ReviewError> {
        let document = parse_body(&format!(
            r#"<w:ins w:id="1" {ATTRS}><w:r><w:tab/></w:r><w:r><w:br/></w:r></w:ins>"#
        ))?;
        assert_eq!(document.accepted_text(), "\t\n");
        let parts = document.to_ooxml_fragments()?;
        assert!(parts.document_xml.contains("<w:r><w:tab/><w:br/></w:r>"));
        assert_eq!(ReviewDocument::from_ooxml_fragments(&parts)?, document);
        for invalid in [
            r#"<w:br w:type="page"/>"#,
            r#"<w:br w:type="column"/>"#,
            r#"<w:tab w:val="1"/>"#,
            "<w:br><w:t>hidden</w:t></w:br>",
            "<w:delText>wrong</w:delText>",
            "<w:rPr/>",
            r#"<w:commentReference w:id="1"/>"#,
        ] {
            assert!(parse_body(&format!("<w:r><w:t>A</w:t><w:tab/>{invalid}</w:r>")).is_err());
        }
        Ok(())
    }

    fn styled_thread() -> OoxmlFragments {
        OoxmlFragments::new_with_comments_extended(
            format!(
                r#"<w:body xmlns:w="{WML_NS}"><w:p>
                <w:commentRangeStart w:id="0"/><w:r><w:t>delivery</w:t></w:r><w:commentRangeEnd w:id="0"/>
                <w:r>{REFERENCE_STYLE}<w:commentReference w:id="0"/></w:r>
                <w:r>{REFERENCE_STYLE}<w:commentReference w:id="1"/></w:r></w:p></w:body>"#
            ),
            format!(
                r#"<w:comments xmlns:w="{WML_NS}" xmlns:w14="{W14_NS}">
                <w:comment w:id="0" {ATTRS} w:initials="S">
                <w:p w14:paraId="0000000A"><w:pPr><w:pStyle w:val="CommentText"/></w:pPr>
                <w:r>{REFERENCE_STYLE}<w:annotationRef/></w:r>
                <w:r><w:rPr><w:b/></w:rPr><w:t xml:space="preserve">Confirm </w:t></w:r>
                <w:r><w:rPr><w:i/></w:rPr><w:t>timing?</w:t></w:r></w:p>
                <w:p w14:paraId="0000000B"><w:r><w:t>Friday?</w:t></w:r></w:p></w:comment>
                <w:comment w:id="1" {ATTRS}><w:p w14:paraId="0000000C"><w:r><w:t>Yes.</w:t></w:r></w:p></w:comment>
                </w:comments>"#
            ),
            format!(
                r#"<w15:commentsEx xmlns:w15="{W15_NS}">
                <w15:commentEx w15:paraId="0000000B" w15:done="1"/>
                <w15:commentEx w15:paraId="0000000C" w15:paraIdParent="0000000B" w15:done="1"/>
                </w15:commentsEx>"#
            ),
        )
    }

    #[test]
    fn styled_thread_links_to_final_paragraph() -> Result<(), Box<dyn std::error::Error>> {
        let parts = styled_thread();
        let document = ReviewDocument::from_ooxml_fragments(&parts)?;
        assert_eq!(document.comment_anchor_text(1)?, "delivery");
        assert_eq!(
            document.comment(0).map(Comment::body),
            Some("Confirm timing?\nFriday?")
        );
        assert_eq!(document.comment(1).map(Comment::body), Some("Yes."));
        let threads = CommentThreads::from_ooxml_fragments(&parts)?;
        assert_eq!(threads.link(0)?.para_id, 0xB);
        assert_eq!(threads.link(1)?.parent_id, Some(0));
        assert!(threads.is_resolved(0)? && threads.is_resolved(1)?);
        assert_eq!(
            ReviewDocument::from_ooxml_fragments(&document.to_ooxml_fragments()?)?,
            document
        );
        Ok(())
    }

    #[test]
    fn earlier_paragraph_ids_are_checked_but_never_thread_keys() {
        let mut parts = styled_thread();
        parts.comments_extended_xml = parts.comments_extended_xml.replace(
            r#"w15:paraIdParent="0000000B""#,
            r#"w15:paraIdParent="0000000A""#,
        );
        assert!(matches!(
            ReviewDocument::from_ooxml_fragments(&parts),
            Err(ReviewError::DanglingCommentExParent { .. })
        ));
        let mut parts = styled_thread();
        parts.comments_extended_xml = parts.comments_extended_xml.replace("0000000B", "0000000A");
        assert!(matches!(
            ReviewDocument::from_ooxml_fragments(&parts),
            Err(ReviewError::UnknownCommentParaId(_))
        ));
        parts.comments_xml = parts.comments_xml.replace(r#" w14:paraId="0000000B""#, "");
        assert!(matches!(
            ReviewDocument::from_ooxml_fragments(&parts),
            Err(ReviewError::UnknownCommentParaId(_))
        ));
        let mut parts = styled_thread();
        parts.comments_xml = parts.comments_xml.replace("0000000A", "0000000c");
        assert!(matches!(
            ReviewDocument::from_ooxml_fragments(&parts),
            Err(ReviewError::DuplicateCommentParaId(_))
        ));
    }

    #[test]
    fn comment_presentation_cannot_hide_extra_content_or_revisions() {
        let mut parts = styled_thread();
        parts.document_xml = parts
            .document_xml
            .replace(REFERENCE_STYLE, "<w:rPr><w:rPrChange/></w:rPr>");
        assert!(ReviewDocument::from_ooxml_fragments(&parts).is_err());
        for (from, to) in [
            ("<w:annotationRef/>", "<w:annotationRef/><w:t>extra</w:t>"),
            ("<w:b/>", "<w:rPrChange/>"),
            ("<w:b/>", "<w:ins/>"),
            ("<w:pPr>", "<w:pPr><w:pPrChange/>"),
        ] {
            let mut parts = styled_thread();
            parts.comments_xml = parts.comments_xml.replace(from, to);
            assert!(ReviewDocument::from_ooxml_fragments(&parts).is_err());
        }
    }
}
