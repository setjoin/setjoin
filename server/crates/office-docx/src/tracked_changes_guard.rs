//! Read-only attribution checks for a WordprocessingML document or review body.
//!
//! This admission profile requires strictly increasing IDs in XML start-tag
//! order, including across paragraphs and nested insertions and deletions.
//! This is stricter than the edit order in [crate::tracked_changes]. It checks
//! metadata only. Content and range validation remain with [crate::review].
//! Each revision must have exactly the qualified ID, author and date attributes.
//! IDs are unsigned decimal u32 values, including zero. Dates use UTC with a
//! trailing Z and up to nine fractional digits. No clock or ID history is read.

#![forbid(unsafe_code)]

use roxmltree::{Document, Node, ParsingOptions};

use crate::package::WML_NS as W;
pub use crate::redline_review_gate::MAX_AUTHOR_BYTES;
use crate::review::{RevisionId, TimestampUtc};
pub use crate::toc::MAX_XML_BYTES;
pub use crate::tracked_changes::MAX_REVISIONS;

/// Includes the outermost revision, matching the review fragment parser.
pub const MAX_REVISION_DEPTH: usize = 64;
const MAX_XML_DEPTH: usize = 96;
const MAX_NODES: u32 = 262_144;

/// Returned only after the entire input passes. No author names or body text.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Report {
    pub revisions: usize,
    pub max_depth: usize,
    pub last_revision_id: Option<RevisionId>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    InvalidXml,
    XmlLimit,
    UnsupportedMarkup,
    RevisionLimit,
    DepthLimit,
    InvalidId,
    NonIncreasingId,
    InvalidAuthor,
    InvalidDate,
    InvalidActor,
    ActorMismatch,
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "DOCX tracked changes error {self:?}")
    }
}

impl std::error::Error for Error {}

/// Inspect an import with potentially multiple authors. This does not
/// authenticate anyone. Use [validate_submission] for a single actor's edits.
pub fn validate(xml: &str) -> Result<Report, Error> {
    inspect(xml, None)
}

/// The caller supplies the authenticated display name from trusted context.
/// Every decoded author must match it exactly, including case and spacing.
/// An invalid actor fails even when the submission contains no revisions.
pub fn validate_submission(xml: &str, actor: &str) -> Result<Report, Error> {
    if !valid_name(actor) {
        return Err(Error::InvalidActor);
    }
    inspect(xml, Some(actor))
}

fn valid_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= MAX_AUTHOR_BYTES
        && name.trim() == name
        && !name.chars().any(|c| {
            c.is_control()
                || matches!(c, '\u{ad}' | '\u{061c}' | '\u{200b}'..='\u{200f}'
                    | '\u{2028}'..='\u{202e}' | '\u{2060}'..='\u{206f}'
                    | '\u{feff}' | '\u{fffe}' | '\u{ffff}')
        })
}

// roxmltree reserves from raw delimiter counts and descends recursively.
// Bound both before parsing, even if the input is malformed. Ignore apparent
// tags in comments, CDATA and processing instructions when measuring depth.
fn preflight(xml: &str) -> Result<(), Error> {
    if xml.len() > MAX_XML_BYTES
        || xml.matches('<').count() > MAX_NODES as usize
        || xml.matches('=').count() > 65_536
        || xml.matches("xmlns").count() > 128
    {
        return Err(Error::XmlLimit);
    }
    let mut rest = xml;
    let mut depth = 0usize;
    while let Some((_, tag)) = rest.split_once('<') {
        // Opening delimiters cannot also supply bytes of the terminator.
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
        if header.matches('=').count() > 128 {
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

fn inspect(xml: &str, actor: Option<&str>) -> Result<Report, Error> {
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

    let mut report = Report::default();
    for node in doc.descendants() {
        if node.is_pi() {
            return Err(Error::UnsupportedMarkup);
        }
        if !node.is_element() || node == root || node == body {
            continue;
        }
        let tag = node.tag_name();
        match tag.name() {
            "ins" | "del" if tag.namespace() == Some(W) => {
                report.record(node, xml, actor)?;
            }
            "ins" | "del" | "document" | "body" | "AlternateContent" | "altChunk" | "moveFrom"
            | "moveTo" | "conflictIns" | "conflictDel" | "cellIns" | "cellDel" | "cellMerge" => {
                return Err(Error::UnsupportedMarkup)
            }
            "moveFromRangeStart"
            | "moveFromRangeEnd"
            | "moveToRangeStart"
            | "moveToRangeEnd"
            | "customXmlInsRangeStart"
            | "customXmlInsRangeEnd"
            | "customXmlDelRangeStart"
            | "customXmlDelRangeEnd"
            | "customXmlMoveFromRangeStart"
            | "customXmlMoveFromRangeEnd"
            | "customXmlMoveToRangeStart"
            | "customXmlMoveToRangeEnd"
            | "customXmlConflictInsertionRangeStart"
            | "customXmlConflictInsertionRangeEnd"
            | "customXmlConflictDeletionRangeStart"
            | "customXmlConflictDeletionRangeEnd" => return Err(Error::UnsupportedMarkup),
            name if name.ends_with("Change") || node.has_attribute((W, "author")) => {
                return Err(Error::UnsupportedMarkup);
            }
            _ => {}
        }
    }
    Ok(report)
}

impl Report {
    fn record(&mut self, node: Node<'_, '_>, xml: &str, actor: Option<&str>) -> Result<(), Error> {
        if self.revisions >= MAX_REVISIONS {
            return Err(Error::RevisionLimit);
        }
        // ancestors() includes this node. Only revision wrappers count.
        let depth = node
            .ancestors()
            .filter(|n| matches!(n.tag_name().name(), "ins" | "del"))
            .count();
        if depth > MAX_REVISION_DEPTH {
            return Err(Error::DepthLimit);
        }
        let id = node
            .attribute((W, "id"))
            .filter(|s| s.len() <= 10 && s.bytes().all(|b| b.is_ascii_digit()))
            .and_then(|s| s.parse::<RevisionId>().ok())
            .ok_or(Error::InvalidId)?;
        // One high-water mark also excludes non-adjacent and cross-kind reuse.
        if self.last_revision_id.is_some_and(|last| id <= last) {
            return Err(Error::NonIncreasingId);
        }
        let author = node
            .attribute_node((W, "author"))
            .ok_or(Error::InvalidAuthor)?;
        // XML normalizes literal attribute whitespace to spaces. Check the
        // source too, so a tab or line break cannot become an actor match.
        let raw = xml.get(author.range_value()).ok_or(Error::InvalidAuthor)?;
        if raw.contains(['\r', '\n', '\t']) || !valid_name(author.value()) {
            return Err(Error::InvalidAuthor);
        }
        if actor.is_some_and(|expected| expected != author.value()) {
            return Err(Error::ActorMismatch);
        }
        let date = node
            .attribute((W, "date"))
            .filter(|s| s.len() <= 30 && !s.starts_with("0000"))
            .ok_or(Error::InvalidDate)?;
        TimestampUtc::new(date).map_err(|_| Error::InvalidDate)?;
        // Require exactly the three qualified attributes. Ambiguous aliases
        // and additional sources of attribution are outside this profile.
        if node.attributes().len() != 3 {
            return Err(Error::UnsupportedMarkup);
        }
        self.revisions = self.revisions.checked_add(1).ok_or(Error::RevisionLimit)?;
        self.max_depth = self.max_depth.max(depth);
        self.last_revision_id = Some(id);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const DATE: &str = "2000-02-29T23:59:59.123456789Z";

    fn body(content: &str) -> String {
        format!(r#"<w:body xmlns:w="{W}"><w:p>{content}</w:p></w:body>"#)
    }

    fn revision(kind: &str, id: &str, author: &str, date: &str) -> String {
        let text = if kind == "del" { "delText" } else { "t" };
        format!(
            r#"<w:{kind} w:id="{id}" w:author="{author}" w:date="{date}"><w:r><w:{text}>x</w:{text}></w:r></w:{kind}>"#
        )
    }

    #[test]
    fn accepts_review_fragments_and_qualified_document_with_aliases() {
        let mut changes = crate::tracked_changes::TrackedChanges::from_text("base").unwrap();
        let author = crate::review::Attribution::parse(0, "A & 李", DATE).unwrap();
        changes.track_insertion(0, 0, "new", author).unwrap();
        let fragment = changes.to_ooxml_fragments().unwrap().document_xml;
        let expected = Report {
            revisions: 1,
            max_depth: 1,
            last_revision_id: Some(0),
        };
        assert_eq!(validate_submission(&fragment, "A & 李"), Ok(expected));
        let xml = format!(
            r#"<?xml version="1.0"?><a:document xmlns:a="{W}" xmlns:b="{W}">
            <a:body><a:p><a:commentRangeStart a:id="0"/>
            <b:ins a:id="0" b:author="A &amp; 李" a:date="{DATE}">
            <a:r><a:t>new</a:t></a:r></b:ins></a:p></a:body></a:document>"#
        );
        assert_eq!(validate_submission(&xml, "A & 李"), Ok(expected));
        assert_eq!(validate(&body("")), Ok(Report::default()));
    }

    #[test]
    fn one_numeric_sequence_spans_kinds_paragraphs_and_nesting() {
        let first = revision("ins", "9", "A", DATE);
        let second = revision("del", "10", "B", DATE);
        let pair = format!("{first}</w:p><w:p>{second}");
        let last = revision("ins", "4294967295", "A", DATE);
        assert_eq!(
            validate(&body(&format!("{pair}{last}"))),
            Ok(Report {
                revisions: 3,
                max_depth: 1,
                last_revision_id: Some(u32::MAX)
            })
        );
        for bad in ["9", "09", "8"] {
            let next = revision("del", bad, "B", DATE);
            assert_eq!(
                validate(&body(&format!("{first}{next}"))),
                Err(Error::NonIncreasingId)
            );
        }
        assert_eq!(
            validate(&body(&format!("{pair}{first}"))),
            Err(Error::NonIncreasingId)
        );
        let nested = format!(r#"<w:del w:id="10" w:author="A" w:date="{DATE}">{first}</w:del>"#);
        assert_eq!(validate(&body(&nested)), Err(Error::NonIncreasingId));
        for bad in ["", "+1", "-1", " 2", "2 ", "2.0", "４", "4294967296"] {
            assert_eq!(
                validate(&body(&revision("ins", bad, "A", DATE))),
                Err(Error::InvalidId)
            );
        }
    }

    #[test]
    fn authenticated_submissions_require_an_exact_match_on_every_revision() {
        let first = revision("ins", "0", "Anna", DATE);
        for other in ["anna", "Ann\u{0430}", "Anna B", "Ann&#x41;"] {
            let second = revision("del", "1", other, DATE);
            let xml = body(&format!("{first}{second}"));
            assert!(validate(&xml).is_ok());
            assert_eq!(validate_submission(&xml, "Anna"), Err(Error::ActorMismatch));
        }
        for actor in ["", "  ", " Anna", "Anna ", "A\nB", "A\u{2067}B"] {
            assert_eq!(
                validate_submission(&body(""), actor),
                Err(Error::InvalidActor)
            );
        }
    }

    #[test]
    fn rejects_raw_and_encoded_controls_and_bounds_utf8_names() {
        let name = "é".repeat(MAX_AUTHOR_BYTES / 2);
        let xml = body(&revision("ins", "1", &name, DATE));
        assert!(validate_submission(&xml, &name).is_ok());
        let long = format!("{name}a");
        assert_eq!(validate_submission(&xml, &long), Err(Error::InvalidActor));
        for bad in [
            "",
            " ",
            " A",
            "A ",
            "A\tB",
            "A\nB",
            "A\rB",
            "A&#9;B",
            "A&#x85;B",
            "A\u{7f}B",
            "A\u{061c}B",
            "A\u{200e}B",
            "A\u{200f}B",
            "A\u{2028}B",
            "A&#x202e;B",
            "A\u{2066}B",
            "A\u{2069}B",
            "A\u{feff}B",
            &long,
        ] {
            let xml = body(&revision("del", "1", bad, DATE));
            assert_eq!(validate_submission(&xml, "A B"), Err(Error::InvalidAuthor));
        }
    }

    #[test]
    fn requires_a_real_utc_calendar_instant() {
        for good in [DATE, "2024-02-29T00:00:00Z", "2026-01-01T01:02:03.4Z"] {
            assert!(validate(&body(&revision("del", "1", "A", good))).is_ok());
        }
        for bad in [
            "",
            "0000-01-01T00:00:00Z",
            "1900-02-29T00:00:00Z",
            "2026-04-31T00:00:00Z",
            "2026-01-01T24:00:00Z",
            "2026-01-01T00:60:00Z",
            "2026-01-01T00:00:60Z",
            "2026-01-01T00:00:00.1234567890Z",
            "2026-01-01T00:00:00+00:00",
            "2026-01-01T00:00:00",
            "2026-01-01",
        ] {
            assert_eq!(
                validate(&body(&revision("ins", "1", "A", bad))),
                Err(Error::InvalidDate)
            );
        }
    }

    #[test]
    fn refuses_missing_ambiguous_and_unsupported_markup() {
        let good = revision("ins", "1", "A", DATE);
        for attr in ["id", "author", "date"] {
            let unqualified = good.replace(&format!("w:{attr}="), &format!("{attr}="));
            assert!(validate(&body(&unqualified)).is_err());
            let duplicate = good.replace("<w:ins ", &format!(r#"<w:ins w:{attr}="x" "#));
            assert!(validate(&body(&duplicate)).is_err());
        }
        for content in [
            r#"<w:ins w:id="1" w:author="A"/>"#,
            r#"<w:del w:id="1" w:date="2024-01-01T00:00:00Z"/>"#,
            r#"<w:ins w:author="A" w:date="2024-01-01T00:00:00Z"/>"#,
            r#"<w:ins xmlns:w="urn:other"/>"#,
            "<del/>",
            "<w:moveFrom/>",
            "<w:rPrChange/>",
            "<w:ins>",
            "<w:body/>",
            &good.replace("<w:ins ", r#"<w:ins author="B" "#),
        ] {
            assert!(validate(&body(content)).is_err());
        }
        for xml in [
            "<body/>".to_owned(),
            format!(r#"<w:document xmlns:w="{W}"><w:body/><w:body/></w:document>"#),
            format!("<!DOCTYPE body>{}", body("")),
            format!("{}{}", body(""), body("")),
        ] {
            assert!(validate(&xml).is_err());
        }
    }

    #[test]
    fn revision_range_markers_are_unsupported_even_without_an_author() {
        for kind in [
            "moveFrom",
            "moveTo",
            "customXmlIns",
            "customXmlDel",
            "customXmlMoveFrom",
            "customXmlMoveTo",
            "customXmlConflictInsertion",
            "customXmlConflictDeletion",
        ] {
            for edge in ["Start", "End"] {
                let marker = format!(r#"<w:{kind}Range{edge} w:id="1"/>"#);
                assert_eq!(validate(&body(&marker)), Err(Error::UnsupportedMarkup));
            }
        }
    }

    #[test]
    fn preflight_requires_distinct_opening_and_closing_delimiters() {
        for incomplete in ["<!-->", "<!--->", "<?>"] {
            assert_eq!(preflight(&body(incomplete)), Err(Error::InvalidXml));
        }
        let comment = body("<!--><w:ins>-->");
        assert_eq!(validate(&comment), Ok(Report::default()));
        assert_eq!(preflight(&body("<?target <w:ins>?>")), Ok(()));
    }

    #[test]
    fn count_and_depth_are_inclusive_and_independent() {
        let mut siblings = String::new();
        for id in 0..MAX_REVISIONS {
            siblings.push_str(&revision("ins", &id.to_string(), "A", DATE));
        }
        assert_eq!(validate(&body(&siblings)).unwrap().revisions, MAX_REVISIONS);
        siblings.push_str(&revision("del", &MAX_REVISIONS.to_string(), "A", DATE));
        assert_eq!(validate(&body(&siblings)), Err(Error::RevisionLimit));

        let nested = |depth| {
            let mut xml = String::new();
            for id in 0..depth {
                xml.push_str(&format!(
                    r#"<w:ins w:id="{id}" w:author="A" w:date="{DATE}">"#
                ));
            }
            xml.push_str("<w:r><w:t>x</w:t></w:r>");
            xml.push_str(&"</w:ins>".repeat(depth));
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
    fn bounds_xml_before_recursive_parsing() {
        let text = r#"<w:r w:val=">"><w:t><![CDATA[<w:del/>]]></w:t></w:r><!--<w:ins/>-->"#;
        assert_eq!(validate(&body(text)), Ok(Report::default()));
        let deep = "<w:p><!--</w:p>--><![CDATA[</w:p>]]>".repeat(MAX_XML_DEPTH);
        assert_eq!(validate(&body(&deep)), Err(Error::XmlLimit));
        assert_eq!(
            validate(&" ".repeat(MAX_XML_BYTES + 1)),
            Err(Error::XmlLimit)
        );
        assert_eq!(validate(&"<".repeat(262_145)), Err(Error::XmlLimit));
        assert_eq!(validate(&"=".repeat(65_537)), Err(Error::XmlLimit));
    }

    proptest::proptest! {
        #![proptest_config(proptest::test_runner::Config {
            cases: 256,
            max_shrink_iters: 1024,
            failure_persistence: None,
            rng_seed: proptest::test_runner::RngSeed::Fixed(0x5E71_0713_00B0_0194),
            ..Default::default()
        })]

        #[test]
        fn nested_submission_checks_both_order_and_actor(
            outer in 0u32..=u32::MAX,
            inner in 0u32..=u32::MAX,
            same_actor in proptest::bool::ANY,
        ) {
            let name = if same_actor { "A" } else { "B" };
            let deletion = revision("del", &inner.to_string(), name, DATE);
            let xml = body(&format!(
                r#"<w:ins w:id="{outer}" w:author="A" w:date="{DATE}">{deletion}</w:ins>"#
            ));
            proptest::prop_assert_eq!(validate_submission(&xml, "A").is_ok(), outer < inner && same_actor);
        }
    }
}
