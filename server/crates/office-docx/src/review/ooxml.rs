//! Deterministic OOXML fragment serialization and strict round-trip parsing
//! for comments plus `w:ins`/`w:del`.

use std::collections::{BTreeMap, BTreeSet};

use roxmltree::{Document as XmlDocument, Node, ParsingOptions};

use super::error::ReviewError;
use super::model::{Paragraph, ReviewDocument, Token};
use super::types::{
    validate_comment_body, validate_text, Attribution, Author, Comment, Revision, RevisionKind,
    TimestampUtc,
};
use crate::package::WML_NS;

const XML_NS: &str = "http://www.w3.org/XML/1998/namespace";

/// Maximum nesting depth of `w:ins`/`w:del` wrappers accepted by the parser
/// and emitted by the serializer.
pub(super) const MAX_REVIEW_NESTING_DEPTH: usize = 64;

fn parse_xml_fragment<'a>(
    fragment: &'static str,
    xml: &'a str,
) -> Result<XmlDocument<'a>, ReviewError> {
    let options = ParsingOptions {
        allow_dtd: false,
        nodes_limit: 1_000_000,
        ..ParsingOptions::default()
    };
    XmlDocument::parse_with_options(xml, options).map_err(|error| ReviewError::MalformedXml {
        fragment,
        detail: error.to_string(),
    })
}

fn malformed(fragment: &'static str, detail: impl Into<String>) -> ReviewError {
    match fragment {
        "comments" => ReviewError::MalformedComments(detail.into()),
        _ => ReviewError::MalformedDocument(detail.into()),
    }
}

fn is_wml(node: Node<'_, '_>, name: &str) -> bool {
    node.tag_name().namespace() == Some(WML_NS) && node.tag_name().name() == name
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

fn parse_text_only(node: Node<'_, '_>, fragment: &'static str) -> Result<String, ReviewError> {
    let mut text = String::new();
    for child in node.children() {
        if child.is_text() {
            if let Some(value) = child.text() {
                text.push_str(value);
            }
        } else {
            return Err(malformed(
                fragment,
                format!("unexpected content inside w:{}", node.tag_name().name()),
            ));
        }
    }
    Ok(text)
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

#[derive(Default)]
struct DocBuilder {
    revisions: BTreeMap<u32, Revision>,
    markers: Vec<MarkerEvent>,
    references: Vec<ReferenceEvent>,
    order: usize,
}

#[derive(Default)]
struct ActiveRevisions {
    insertions: Vec<u32>,
    deletions: Vec<u32>,
    depth: usize,
}

impl DocBuilder {
    fn next_order(&mut self) -> usize {
        let order = self.order;
        self.order = self.order.saturating_add(1);
        order
    }

    fn parse_children<'a, 'i>(
        &mut self,
        parent: Node<'a, 'i>,
        paragraph_index: usize,
        tokens: &mut Vec<Token>,
        char_count: &mut usize,
        active: &mut ActiveRevisions,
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
            if child.tag_name().namespace() != Some(WML_NS) {
                return Err(ReviewError::UnsupportedElement(format!(
                    "{} in namespace {:?}",
                    child.tag_name().name(),
                    child.tag_name().namespace()
                )));
            }
            let local = child.tag_name().name();
            match local {
                "ins" | "del" => {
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
                    let timestamp =
                        TimestampUtc::new(required_wml_attr(child, "document", "date")?)?;
                    if self.revisions.contains_key(&id) {
                        return Err(ReviewError::DuplicateRevisionId(id));
                    }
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
                    let result =
                        self.parse_children(child, paragraph_index, tokens, char_count, active);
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
                "r" => {
                    check_attributes(child, "document", &[], false)?;
                    let mut saw_content = false;
                    for run_child in child.children() {
                        if run_child.is_text() {
                            if !run_child.text().unwrap_or("").trim().is_empty() {
                                return Err(malformed(
                                    "document",
                                    "non-whitespace text directly inside w:r",
                                ));
                            }
                            continue;
                        }
                        if !run_child.is_element() {
                            return Err(malformed("document", "unexpected XML node inside w:r"));
                        }
                        if saw_content {
                            return Err(malformed(
                                "document",
                                "w:r contains multiple content elements",
                            ));
                        }
                        saw_content = true;
                        if run_child.tag_name().namespace() != Some(WML_NS) {
                            return Err(ReviewError::UnsupportedElement(format!(
                                "w:r/{} in namespace {:?}",
                                run_child.tag_name().name(),
                                run_child.tag_name().namespace()
                            )));
                        }
                        match run_child.tag_name().name() {
                            "t" | "delText" => {
                                let is_del_text = run_child.tag_name().name() == "delText";
                                let expect_del_text = !active.deletions.is_empty();
                                if is_del_text != expect_del_text {
                                    return Err(malformed(
                                        "document",
                                        if expect_del_text {
                                            "text inside w:del must use w:delText"
                                        } else {
                                            "w:delText outside w:del is not allowed"
                                        },
                                    ));
                                }
                                check_attributes(run_child, "document", &[], true)?;
                                let text = parse_text_only(run_child, "document")?;
                                validate_text(&text)?;
                                let insertions: BTreeSet<u32> =
                                    active.insertions.iter().copied().collect();
                                let deletions: BTreeSet<u32> =
                                    active.deletions.iter().copied().collect();
                                for ch in text.chars() {
                                    tokens.push(Token::Char {
                                        ch,
                                        insertions: insertions.clone(),
                                        deletions: deletions.clone(),
                                    });
                                    *char_count += 1;
                                }
                            }
                            "commentReference" => {
                                check_attributes(run_child, "document", &["id"], false)?;
                                let id = parse_u32(
                                    required_wml_attr(run_child, "document", "id")?,
                                    "document",
                                    "w:id in commentReference",
                                )?;
                                ensure_no_element_children(run_child, "document")?;
                                let order = self.next_order();
                                self.references.push(ReferenceEvent {
                                    comment_id: id,
                                    paragraph: paragraph_index,
                                    offset: *char_count,
                                    order,
                                });
                            }
                            other => {
                                return Err(ReviewError::UnsupportedElement(format!(
                                    "w:r/w:{other}"
                                )));
                            }
                        }
                    }
                    if !saw_content {
                        return Err(malformed("document", "empty w:r element"));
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
                other => {
                    return Err(ReviewError::UnsupportedElement(format!("w:{other}")));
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
        let paragraph_index = paragraphs.len();
        builder.parse_children(
            child,
            paragraph_index,
            &mut tokens,
            &mut char_count,
            &mut active,
        )?;
        paragraphs.push(Paragraph { tokens });
    }
    Ok(ParsedDocumentParts {
        paragraphs,
        revisions: builder.revisions,
        markers: builder.markers,
        references: builder.references,
    })
}

fn parse_comment_paragraph(node: Node<'_, '_>) -> Result<String, ReviewError> {
    check_attributes(node, "comments", &[], false)?;
    let mut run: Option<Node<'_, '_>> = None;
    for child in node.children() {
        if child.is_text() {
            if !child.text().unwrap_or("").trim().is_empty() {
                return Err(malformed(
                    "comments",
                    "non-whitespace text directly inside comment w:p",
                ));
            }
            continue;
        }
        if !child.is_element() {
            return Err(malformed(
                "comments",
                "unexpected XML node inside comment w:p",
            ));
        }
        if !is_wml(child, "r") {
            return Err(ReviewError::UnsupportedElement(format!(
                "w:comment/w:p/{}",
                child.tag_name().name()
            )));
        }
        if run.is_some() {
            return Err(malformed(
                "comments",
                "comment paragraph contains multiple w:r elements",
            ));
        }
        run = Some(child);
    }
    let Some(run_node) = run else {
        return Err(malformed("comments", "comment paragraph is missing w:r"));
    };
    check_attributes(run_node, "comments", &[], false)?;
    let mut text_node: Option<Node<'_, '_>> = None;
    for child in run_node.children() {
        if child.is_text() {
            if !child.text().unwrap_or("").trim().is_empty() {
                return Err(malformed(
                    "comments",
                    "non-whitespace text directly inside comment w:r",
                ));
            }
            continue;
        }
        if !child.is_element() {
            return Err(malformed(
                "comments",
                "unexpected XML node inside comment w:r",
            ));
        }
        if !is_wml(child, "t") {
            return Err(ReviewError::UnsupportedElement(format!(
                "w:comment/w:r/{}",
                child.tag_name().name()
            )));
        }
        if text_node.is_some() {
            return Err(malformed(
                "comments",
                "comment run contains multiple w:t elements",
            ));
        }
        text_node = Some(child);
    }
    let Some(text) = text_node else {
        return Err(malformed("comments", "comment run is missing w:t"));
    };
    check_attributes(text, "comments", &[], true)?;
    let value = parse_text_only(text, "comments")?;
    validate_text(&value)?;
    Ok(value)
}

fn parse_comments_fragment(xml: &str) -> Result<BTreeMap<u32, Comment>, ReviewError> {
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
        check_attributes(
            child,
            "comments",
            &["id", "author", "date", "parent", "resolved"],
            false,
        )?;
        let id = parse_u32(
            required_wml_attr(child, "comments", "id")?,
            "comments",
            "w:id in comment",
        )?;
        let author = Author::new(required_wml_attr(child, "comments", "author")?)?;
        let timestamp = TimestampUtc::new(required_wml_attr(child, "comments", "date")?)?;
        let parent = match child.attribute((WML_NS, "parent")) {
            Some(value) => Some(parse_u32(value, "comments", "w:parent in comment")?),
            None => None,
        };
        let resolved = match child.attribute((WML_NS, "resolved")) {
            Some("true") => true,
            Some("false") => false,
            Some(_) => {
                return Err(malformed("comments", "w:resolved must be true or false"));
            }
            None => false,
        };
        let mut lines = Vec::new();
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
            lines.push(parse_comment_paragraph(paragraph)?);
        }
        if lines.is_empty() {
            return Err(malformed(
                "comments",
                "w:comment must contain at least one w:p",
            ));
        }
        let body = lines.join("\n");
        validate_comment_body(&body)?;
        let comment = Comment::new(
            Attribution::new(id, author, timestamp),
            body,
            parent,
            resolved,
        );
        if comments.insert(id, comment).is_some() {
            return Err(ReviewError::DuplicateCommentId(id));
        }
    }
    Ok(comments)
}

fn validate_reference_events(
    comments: &BTreeMap<u32, Comment>,
    markers: &[MarkerEvent],
    references: &[ReferenceEvent],
) -> Result<(), ReviewError> {
    let mut by_id: BTreeMap<u32, Vec<&ReferenceEvent>> = BTreeMap::new();
    for reference in references {
        match comments.get(&reference.comment_id) {
            None => return Err(ReviewError::UnknownCommentReference(reference.comment_id)),
            Some(comment) if comment.parent.is_some() => {
                return Err(ReviewError::UnexpectedCommentReference(
                    reference.comment_id,
                ));
            }
            Some(_) => {}
        }
        by_id
            .entry(reference.comment_id)
            .or_default()
            .push(reference);
    }
    for (&id, comment) in comments {
        if comment.parent.is_some() {
            if by_id.contains_key(&id) {
                return Err(ReviewError::UnexpectedCommentReference(id));
            }
            continue;
        }
        let Some(references) = by_id.get(&id) else {
            return Err(ReviewError::MissingCommentReference(id));
        };
        if references.len() > 1 {
            return Err(ReviewError::DuplicateCommentReference(id));
        }
        let Some(reference) = references.first() else {
            return Err(ReviewError::MissingCommentReference(id));
        };
        let end = markers
            .iter()
            .find(|marker| marker.comment_id == id && !marker.start)
            .ok_or(ReviewError::MissingCommentRangeEnd(id))?;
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
) -> Result<ReviewDocument, ReviewError> {
    let comments = parse_comments_fragment(comments_xml)?;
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
        comments,
    };
    document.validate()?;
    validate_reference_events(&document.comments, &markers, &references)?;
    Ok(document)
}

struct RevNode {
    id: u32,
    kind: RevisionKind,
    start: usize,
    end: usize,
    children: Vec<usize>,
}

fn kind_rank(kind: RevisionKind) -> u8 {
    match kind {
        RevisionKind::Insert => 0,
        RevisionKind::Delete => 1,
    }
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

fn emit_revision_open(out: &mut String, revision: &Revision) {
    out.push_str(match revision.kind() {
        RevisionKind::Insert => "<w:ins",
        RevisionKind::Delete => "<w:del",
    });
    out.push_str(" w:id=\"");
    out.push_str(&revision.id().to_string());
    out.push_str("\" w:author=\"");
    escape_attribute(out, revision.author().as_str());
    out.push_str("\" w:date=\"");
    escape_attribute(out, revision.timestamp_utc().as_str());
    out.push_str("\">");
}

fn emit_revision_close(out: &mut String, revision: &Revision) {
    out.push_str(match revision.kind() {
        RevisionKind::Insert => "</w:ins>",
        RevisionKind::Delete => "</w:del>",
    });
}

fn emit_run(out: &mut String, text: &str, deleted: bool) {
    out.push_str("<w:r>");
    out.push_str(if deleted {
        "<w:delText xml:space=\"preserve\">"
    } else {
        "<w:t xml:space=\"preserve\">"
    });
    escape_text(out, text);
    out.push_str(if deleted {
        "</w:delText></w:r>"
    } else {
        "</w:t></w:r>"
    });
}

fn emit_comment_start(out: &mut String, id: u32) {
    out.push_str("<w:commentRangeStart w:id=\"");
    out.push_str(&id.to_string());
    out.push_str("\"/>");
}

fn emit_comment_end(out: &mut String, id: u32) {
    out.push_str("<w:commentRangeEnd w:id=\"");
    out.push_str(&id.to_string());
    out.push_str("\"/><w:r><w:commentReference w:id=\"");
    out.push_str(&id.to_string());
    out.push_str("\"/></w:r>");
}

struct SpanContext<'a> {
    tokens: &'a [Token],
    nodes: &'a [RevNode],
    revisions: &'a BTreeMap<u32, Revision>,
}

impl SpanContext<'_> {
    fn emit(
        &self,
        lo: usize,
        hi_exclusive: usize,
        children: &[usize],
        active_deleted: bool,
        depth: usize,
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
                    let deleted = active_deleted || child.kind == RevisionKind::Delete;
                    emit_revision_open(out, revision);
                    self.emit(
                        child.start,
                        child.end + 1,
                        &child.children,
                        deleted,
                        depth + 1,
                        out,
                    )?;
                    emit_revision_close(out, revision);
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
                Token::Char { .. } => {
                    let mut text = String::new();
                    while index < limit {
                        match self.tokens.get(index) {
                            Some(Token::Char { ch, .. }) => {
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
                    emit_run(out, &text, active_deleted);
                }
                Token::CommentStart(id) => {
                    emit_comment_start(out, *id);
                    index += 1;
                }
                Token::CommentEnd(id) => {
                    emit_comment_end(out, *id);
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
    out: &mut String,
) -> Result<(), ReviewError> {
    out.push_str("<w:p>");
    let mut spans: BTreeMap<u32, (usize, usize)> = BTreeMap::new();
    for (token_index, token) in paragraph.tokens.iter().enumerate() {
        if let Token::Char {
            insertions,
            deletions,
            ..
        } = token
        {
            for id in insertions.iter().chain(deletions.iter()) {
                match spans.get_mut(id) {
                    Some((start, end)) => {
                        if token_index < *start {
                            *start = token_index;
                        }
                        if token_index > *end {
                            *end = token_index;
                        }
                    }
                    None => {
                        spans.insert(*id, (token_index, token_index));
                    }
                }
            }
        }
    }
    let mut nodes: Vec<RevNode> = Vec::with_capacity(spans.len());
    for (id, (start, end)) in spans {
        let revision = document
            .revisions
            .get(&id)
            .ok_or(ReviewError::RevisionNotFound(id))?;
        nodes.push(RevNode {
            id,
            kind: revision.kind(),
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
            kind_rank(node.kind),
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
    };
    context.emit(0, paragraph.tokens.len(), &roots, false, 0, out)?;
    out.push_str("</w:p>");
    Ok(())
}

pub(super) fn serialize_document(document: &ReviewDocument) -> Result<String, ReviewError> {
    let mut out = String::new();
    out.push_str("<w:body xmlns:w=\"");
    out.push_str(WML_NS);
    out.push_str("\">");
    for paragraph in &document.paragraphs {
        serialize_paragraph(document, paragraph, &mut out)?;
    }
    out.push_str("</w:body>");
    Ok(out)
}

pub(super) fn serialize_comments(document: &ReviewDocument) -> String {
    let mut out = String::new();
    out.push_str("<w:comments xmlns:w=\"");
    out.push_str(WML_NS);
    out.push_str("\">");
    for comment in document.comments.values() {
        out.push_str("<w:comment w:id=\"");
        out.push_str(&comment.id().to_string());
        out.push_str("\" w:author=\"");
        escape_attribute(&mut out, comment.author().as_str());
        out.push_str("\" w:date=\"");
        escape_attribute(&mut out, comment.timestamp_utc().as_str());
        out.push('"');
        if let Some(parent) = comment.parent_id() {
            out.push_str(" w:parent=\"");
            out.push_str(&parent.to_string());
            out.push('"');
        }
        out.push_str(" w:resolved=\"");
        out.push_str(if comment.is_resolved() {
            "true"
        } else {
            "false"
        });
        out.push_str("\">");
        for line in comment.body().split('\n') {
            out.push_str("<w:p><w:r><w:t xml:space=\"preserve\">");
            escape_text(&mut out, line);
            out.push_str("</w:t></w:r></w:p>");
        }
        out.push_str("</w:comment>");
    }
    out.push_str("</w:comments>");
    out
}
