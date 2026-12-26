//! Read-only checks on resolved WordprocessingML parts. Each positive ID must
//! occur once in a body run and once in the corresponding note part. The two
//! kinds have independent ID spaces and share the reference and byte limits.
//! Optional -1 (separator) and 0 (continuation separator) records are unique
//! per kind and cannot be referenced. Display markers do not create edges.
//!
//! Accepts a single document body, run-level references and direct note
//! definitions. Foreign elements, explicit relationships, DTDs and processing
//! instructions are refused. Each part is checked for excessive nesting both
//! before and after parsing. No ZIP access, field evaluation or editing.

#![forbid(unsafe_code)]

use std::collections::HashSet;

use roxmltree::{Document, Node, ParsingOptions};

pub use crate::footnote_integrity_guard::{
    Counts, Error, NoteKind, MAX_NOTE_BYTES, MAX_NOTE_REFERENCES, MAX_TOTAL_BYTES,
};
use crate::package::WML_NS as W;
pub use crate::toc::MAX_XML_BYTES;
use NoteKind::{Endnote, Footnote};

/// Includes the document element and self-closing leaves.
pub const MAX_XML_DEPTH: usize = 64;
const MAX_NODES: u32 = 262_144;
const XML: &str = "http://www.w3.org/XML/1998/namespace";

type Result<T> = std::result::Result<T, Error>;

/// Supply a complete document and use `None` only for absent parts.
/// Counts exclude separators. A failure discloses neither text nor IDs.
pub fn validate(
    document_xml: &str,
    footnotes_xml: Option<&str>,
    endnotes_xml: Option<&str>,
) -> Result<Counts> {
    let mut remaining = MAX_TOTAL_BYTES;
    for xml in std::iter::once(document_xml)
        .chain(footnotes_xml)
        .chain(endnotes_xml)
    {
        if xml.len() > MAX_XML_BYTES {
            return Err(Error::Limit);
        }
        remaining = remaining.checked_sub(xml.len()).ok_or(Error::Limit)?;
    }

    let anchors = references(document_xml)?;
    let mut notes = Ids::default();
    if let Some(xml) = footnotes_xml {
        definitions(xml, Footnote, &mut notes)?;
    }
    if let Some(xml) = endnotes_xml {
        definitions(xml, Endnote, &mut notes)?;
    }
    // Report missing targets before orphans, even for a cross-kind mismatch.
    for kind in [Footnote, Endnote] {
        if !anchors.get(kind).is_subset(notes.get(kind)) {
            return Err(Error::MissingDefinition(kind));
        }
    }
    for kind in [Footnote, Endnote] {
        if anchors.get(kind).len() != notes.get(kind).len() {
            return Err(Error::OrphanDefinition(kind));
        }
    }
    Ok(Counts {
        footnotes: anchors.footnotes.len(),
        endnotes: anchors.endnotes.len(),
    })
}

#[derive(Default)]
struct Ids {
    footnotes: HashSet<i32>,
    endnotes: HashSet<i32>,
}

impl Ids {
    fn get(&self, kind: NoteKind) -> &HashSet<i32> {
        match kind {
            Footnote => &self.footnotes,
            Endnote => &self.endnotes,
        }
    }

    fn insert(&mut self, kind: NoteKind, id: i32, duplicate: Error) -> Result<()> {
        let total = self
            .footnotes
            .len()
            .checked_add(self.endnotes.len())
            .ok_or(Error::Limit)?;
        if total >= MAX_NOTE_REFERENCES {
            return Err(Error::Limit);
        }
        let ids = match kind {
            Footnote => &mut self.footnotes,
            Endnote => &mut self.endnotes,
        };
        ids.try_reserve(1).map_err(|_| Error::Limit)?;
        if !ids.insert(id) {
            return Err(duplicate);
        }
        Ok(())
    }
}

// roxmltree reserves from raw delimiter counts and recursively parses tags.
// Limit both costs even on malformed XML. Never reuse an opener's bytes as
// part of its terminator, or fake closing tags in a comment can lower depth.
fn preflight(xml: &str) -> Result<()> {
    if xml.len() > MAX_XML_BYTES
        || xml.matches('<').count() > MAX_NODES as usize
        || xml.matches('=').count() > 65_536
        || xml.matches("xmlns").count() > 128
    {
        return Err(Error::Limit);
    }
    let mut depth = 0usize;
    let mut rest = xml;
    while let Some((_, tag)) = rest.split_once('<') {
        let delimited = if let Some(comment) = tag.strip_prefix("!--") {
            Some((comment, "-->"))
        } else if let Some(cdata) = tag.strip_prefix("![CDATA[") {
            Some((cdata, "]]>"))
        } else {
            tag.strip_prefix('?').map(|pi| (pi, "?>"))
        };
        if let Some((content, end)) = delimited {
            rest = content.split_once(end).ok_or(Error::InvalidMarkup)?.1;
            continue;
        }
        if tag.starts_with('!') {
            return Err(Error::InvalidMarkup);
        }
        let header = crate::model::tag_header(tag).ok_or(Error::InvalidMarkup)?;
        rest = tag
            .strip_prefix(header)
            .and_then(|s| s.strip_prefix('>'))
            .ok_or(Error::InvalidMarkup)?;
        if header.len() > 16_384 || header.matches('=').count() > 128 {
            return Err(Error::Limit);
        }
        if header.starts_with('/') {
            depth = depth.checked_sub(1).ok_or(Error::InvalidMarkup)?;
        } else if depth >= MAX_XML_DEPTH {
            return Err(Error::Limit);
        } else if !header.ends_with('/') {
            depth = depth.checked_add(1).ok_or(Error::Limit)?;
        }
    }
    if depth != 0 {
        return Err(Error::InvalidMarkup);
    }
    Ok(())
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
    .map_err(|_| Error::InvalidMarkup)?;
    if !doc.root_element().has_tag_name((W, root)) {
        return Err(Error::InvalidMarkup);
    }
    check_nodes(&doc)?;
    Ok(doc)
}

fn unsafe_char(c: char) -> bool {
    c.is_control()
        || matches!(c, '\u{ad}' | '\u{061c}' | '\u{200b}'..='\u{200f}'
            | '\u{2028}'..='\u{202e}' | '\u{2060}'..='\u{206f}'
            | '\u{feff}' | '\u{fffe}' | '\u{ffff}')
}

fn check_text(node: Node<'_, '_>) -> Result<()> {
    let text = node.text().ok_or(Error::InvalidMarkup)?;
    let content = node.is_comment()
        || node
            .parent_element()
            .is_some_and(|p| p.has_tag_name((W, "t")));
    // Only XML whitespace can appear between elements.
    if text.chars().any(|c| match c {
        ' ' | '\t' | '\r' | '\n' => false,
        _ => !content || unsafe_char(c),
    }) {
        return Err(Error::InvalidMarkup);
    }
    Ok(())
}

fn check_nodes(doc: &Document<'_>) -> Result<()> {
    for node in doc.descendants() {
        if node.is_pi() {
            return Err(Error::InvalidMarkup);
        }
        if node.is_text() || node.is_comment() {
            check_text(node)?;
        }
        if !node.is_element() {
            continue;
        }
        // ancestors includes this element, but the synthetic root is not an element.
        let tag = node.tag_name();
        if node.ancestors().filter(Node::is_element).count() > MAX_XML_DEPTH
            || tag.name().len() > 128
        {
            return Err(Error::Limit);
        }
        if tag.namespace() != Some(W)
            || matches!(
                tag.name(),
                "AlternateContent"
                    | "altChunk"
                    | "attachedTemplate"
                    | "control"
                    | "object"
                    | "subDoc"
                    | "Relationship"
                    | "Relationships"
            )
            || (tag.name() == "t" && node.children().any(|n| n.is_element()))
        {
            return Err(Error::InvalidMarkup);
        }
        for attr in node.attributes() {
            if attr.name().len() > 128 || attr.value().len() > 4096 {
                return Err(Error::Limit);
            }
            // Literal whitespace can already have been normalized to spaces.
            let raw = doc
                .input_text()
                .get(attr.range_value())
                .ok_or(Error::InvalidMarkup)?;
            if raw.contains(['\t', '\r', '\n']) || attr.value().chars().any(unsafe_char) {
                return Err(Error::InvalidMarkup);
            }
            match (attr.namespace(), attr.name()) {
                (Some(XML), "space") if matches!(attr.value(), "preserve" | "default") => {}
                (_, "Target" | "TargetMode" | "href" | "src" | "relid" | "embed" | "link") => {
                    return Err(Error::UnsafeRelationship);
                }
                (_, "id") if tag.name() == "hyperlink" => return Err(Error::UnsafeRelationship),
                (Some(W), _) => {}
                _ => return Err(Error::UnsafeRelationship),
            }
        }
    }
    Ok(())
}

fn note_id(node: Node<'_, '_>, kind: NoteKind) -> Result<i32> {
    node.attribute((W, "id"))
        .and_then(|value| value.parse::<i32>().ok())
        .filter(|&id| id >= -1)
        .ok_or(Error::InvalidId(kind))
}

fn run_leaf(node: Node<'_, '_>) -> bool {
    node.parent_element()
        .is_some_and(|p| p.has_tag_name((W, "r")))
        && !node.children().any(|n| n.is_element())
}

fn references(xml: &str) -> Result<Ids> {
    let doc = parse(xml, "document")?;
    let mut children = doc.root_element().children().filter(Node::is_element);
    let body = children
        .next()
        .filter(|n| n.has_tag_name((W, "body")))
        .ok_or(Error::InvalidMarkup)?;
    if children.next().is_some() {
        return Err(Error::InvalidMarkup);
    }
    let mut anchors = Ids::default();
    for node in body.descendants().skip(1).filter(Node::is_element) {
        let kind = match node.tag_name().name() {
            "footnoteReference" => Footnote,
            "endnoteReference" => Endnote,
            "document"
            | "body"
            | "footnotes"
            | "endnotes"
            | "footnote"
            | "endnote"
            | "footnoteRef"
            | "endnoteRef"
            | "separator"
            | "continuationSeparator" => {
                return Err(Error::InvalidMarkup);
            }
            _ => continue,
        };
        if !run_leaf(node)
            || node.attributes().any(|attr| match attr.name() {
                "id" => false,
                "customMarkFollows" => {
                    !matches!(attr.value(), "1" | "0" | "true" | "false" | "on" | "off")
                }
                _ => true,
            })
        {
            return Err(Error::InvalidMarkup);
        }
        let id = note_id(node, kind)?;
        if id <= 0 {
            return Err(Error::ReservedReference(kind));
        }
        anchors.insert(kind, id, Error::DuplicateReference(kind))?;
    }
    Ok(anchors)
}

fn definitions(xml: &str, kind: NoteKind, notes: &mut Ids) -> Result<()> {
    let (root, name, marker) = match kind {
        Footnote => ("footnotes", "footnote", "footnoteRef"),
        Endnote => ("endnotes", "endnote", "endnoteRef"),
    };
    let doc = parse(xml, root)?;
    let mut separator = false;
    let mut continuation = false;
    for note in doc.root_element().children().filter(Node::is_element) {
        if !note.has_tag_name((W, name))
            || note
                .attributes()
                .any(|a| !matches!(a.name(), "id" | "type"))
        {
            return Err(Error::InvalidMarkup);
        }
        if note.range().len() > MAX_NOTE_BYTES {
            return Err(Error::Limit);
        }
        let id = note_id(note, kind)?;
        let (expected, seen) = match id {
            -1 => ("separator", Some(&mut separator)),
            0 => ("continuationSeparator", Some(&mut continuation)),
            _ => ("normal", None),
        };
        if note.attribute((W, "type")).unwrap_or("normal") != expected {
            return Err(Error::InvalidType(kind));
        }
        let expected_marker = if let Some(seen) = seen {
            if *seen {
                return Err(Error::DuplicateDefinition(kind));
            }
            *seen = true;
            expected
        } else {
            notes.insert(kind, id, Error::DuplicateDefinition(kind))?;
            marker
        };
        check_note(note, kind, expected_marker)?;
    }
    Ok(())
}

fn check_note(note: Node<'_, '_>, kind: NoteKind, marker: &str) -> Result<()> {
    let mut marked = false;
    for child in note.descendants().skip(1).filter(Node::is_element) {
        match child.tag_name().name() {
            "footnoteReference" | "endnoteReference" => return Err(Error::NestedReference(kind)),
            "document" | "body" | "footnotes" | "endnotes" | "footnote" | "endnote" => {
                return Err(Error::InvalidMarkup);
            }
            "footnoteRef" | "endnoteRef" | "separator" | "continuationSeparator" => {
                if marked
                    || child.tag_name().name() != marker
                    || !run_leaf(child)
                    || child.attributes().len() != 0
                {
                    return Err(Error::InvalidMarkup);
                }
                marked = true;
            }
            _ => {}
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;
    use proptest::test_runner::RngSeed;

    const ANCHOR: &str = "<w:footnoteReference w:id='7'/>";
    const NOTE: &str = "<w:footnote w:id='7'/>";
    const SEPARATOR: &str = "<w:footnote w:type='separator' w:id='-1'><w:p><w:r><w:separator/></w:r></w:p></w:footnote>";

    fn document(run: &str) -> String {
        format!(
            "<w:document xmlns:w='{W}'><w:body><w:p><w:r>{run}</w:r></w:p></w:body></w:document>"
        )
    }

    fn feet(notes: &str) -> String {
        format!("<w:footnotes xmlns:w='{W}'>{notes}</w:footnotes>")
    }

    fn ends(notes: &str) -> String {
        format!("<w:endnotes xmlns:w='{W}'>{notes}</w:endnotes>")
    }

    fn note(run: &str) -> String {
        format!("<w:footnote w:id='7'><w:p><w:r>{run}</w:r></w:p></w:footnote>")
    }

    #[test]
    fn exact_matches_ignore_order_markers_and_typed_separators() {
        assert_eq!(validate(&document(""), None, None), Ok(Counts::default()));
        let doc = document(&format!(
            "{ANCHOR}<w:endnoteReference w:id='07'/><w:footnoteReference w:id='2147483647' w:customMarkFollows='1'/>"
        ));
        let foot = feet(&format!(
            "{SEPARATOR}<w:footnote w:id='0' w:type='continuationSeparator'/>
             <w:footnote w:id='2147483647' w:type='normal'/>{}",
            note("<w:footnoteRef/><w:t xml:space='preserve'> 文\tA\r\nB</w:t>")
        ));
        let end = format!(
            "<x:endnotes xmlns:x='{W}'><x:endnote x:id='-1' x:type='separator'/>
             <x:endnote x:id='0' x:type='continuationSeparator'><x:p><x:r><x:continuationSeparator/></x:r></x:p></x:endnote>
             <x:endnote x:id='7'><x:p><x:r><x:endnoteRef/></x:r></x:p></x:endnote></x:endnotes>"
        );
        assert_eq!(
            validate(&doc, Some(&foot), Some(&end)),
            Ok(Counts {
                footnotes: 2,
                endnotes: 1
            })
        );
        assert_eq!(
            validate(&document(""), Some(&feet(SEPARATOR)), None),
            Ok(Counts::default())
        );
    }

    #[test]
    fn matching_counts_do_not_excuse_mismatches_or_duplicates() {
        let doc = document(ANCHOR);
        let end = ends("<w:endnote w:id='7'/>");
        for result in [
            validate(&doc, None, None),
            validate(&doc, None, Some(&end)),
            validate(&doc, Some(&feet("<w:footnote w:id='8'/>")), None),
        ] {
            assert_eq!(result, Err(Error::MissingDefinition(Footnote)));
        }
        assert_eq!(
            validate(&doc, Some(&feet(NOTE)), Some(&end)),
            Err(Error::OrphanDefinition(Endnote))
        );
        let dup = document("<w:endnoteReference w:id='7'/><w:endnoteReference w:id='&#48;7'/>");
        assert_eq!(
            validate(&dup, None, Some(&end)),
            Err(Error::DuplicateReference(Endnote))
        );
        for pair in [
            format!("{NOTE}<w:footnote w:id='07'/>"),
            SEPARATOR.repeat(2),
            "<w:footnote w:id='0' w:type='continuationSeparator'/>".repeat(2),
        ] {
            assert_eq!(
                validate(&doc, Some(&feet(&pair)), None),
                Err(Error::DuplicateDefinition(Footnote))
            );
        }
    }

    #[test]
    fn reserved_ids_and_types_are_paired_and_never_targets() {
        for id in ["-1", "0", "-0", "00"] {
            for (name, kind) in [("footnote", Footnote), ("endnote", Endnote)] {
                let doc = document(&format!("<w:{name}Reference w:id='{id}'/>"));
                assert_eq!(
                    validate(&doc, None, None),
                    Err(Error::ReservedReference(kind))
                );
            }
        }
        for attrs in [
            "w:id='-1'",
            "w:id='0' w:type='normal'",
            "w:id='0' w:type='separator'",
            "w:id='-1' w:type='continuationSeparator'",
            "w:id='1' w:type='separator'",
            "w:id='1' w:type='continuationNotice'",
        ] {
            let xml = ends(&format!("<w:endnote {attrs}/>"));
            assert_eq!(
                validate(&document(""), None, Some(&xml)),
                Err(Error::InvalidType(Endnote))
            );
        }
    }

    #[test]
    fn requires_qualified_in_range_ids_and_unambiguous_placement() {
        for attr in [
            "",
            "id='7'",
            "w:id='-2'",
            "w:id='2147483648'",
            "w:id='7.0'",
            "w:id=' 7'",
            "w:id='7' id='7'",
            "w:id='7' w:id='7'",
        ] {
            let doc = document(&format!("<w:footnoteReference {attr}/>"));
            let notes = feet(&format!("<w:footnote {attr}/>"));
            assert!(validate(&doc, Some(&feet(NOTE)), None).is_err());
            assert!(validate(&document(ANCHOR), Some(&notes), None).is_err());
        }
        for doc in [
            document(ANCHOR).replace(W, "urn:foreign"),
            document(ANCHOR)
                .replace("<w:r>", "<w:p>")
                .replace("</w:r>", "</w:p>"),
            document(ANCHOR).replace("</w:body>", "</w:body><w:body/>"),
            document("<w:footnoteReference w:id='7'><w:t>text</w:t></w:footnoteReference>"),
            document("<w:footnoteReference xmlns:w='urn:foreign' w:id='7'/>"),
            document("<w:footnoteReference w:id='7' xmlns:r='urn:other' r:id='7'/>"),
        ] {
            assert!(validate(&doc, Some(&feet(NOTE)), None).is_err());
        }
        assert!(validate(&document(""), Some(&ends("")), None).is_err());
        assert!(validate(&document(""), None, Some("<broken")).is_err());
        assert!(validate(&document(NOTE), None, None).is_err());
    }

    #[test]
    fn notes_and_separators_cannot_hide_references_or_wrong_markers() {
        for edge in [ANCHOR, "<w:endnoteReference w:id='7'/>"] {
            for nested in [note(edge), SEPARATOR.replace("<w:separator/>", edge)] {
                assert_eq!(
                    validate(&document(ANCHOR), Some(&feet(&nested)), None),
                    Err(Error::NestedReference(Footnote))
                );
            }
        }
        for bad in [
            NOTE,
            "<w:endnoteRef/>",
            "<w:separator/>",
            "<w:footnoteRef w:id='7'/>",
            "<w:footnoteRef/><w:footnoteRef/>",
        ] {
            assert_eq!(
                validate(&document(ANCHOR), Some(&feet(&note(bad))), None),
                Err(Error::InvalidMarkup)
            );
        }
    }

    #[test]
    fn delimiters_must_not_overlap_or_change_depth() {
        for incomplete in ["<!-->", "<!--->", "<?>", "<![CDATA[>"] {
            assert_eq!(preflight(incomplete), Err(Error::InvalidMarkup));
        }
        assert_eq!(preflight("<?pi </w:p>?>"), Ok(()));
        let doc = document(
            "<!--></w:p>--><!--->--><w:t w:val='>'><![CDATA[</w:r><w:footnoteReference/>]]></w:t>",
        );
        assert_eq!(validate(&doc, None, None), Ok(Counts::default()));
        for xml in [
            document("<?pi </w:p>?>"),
            format!("<!DOCTYPE document>{doc}"),
        ] {
            assert_eq!(validate(&xml, None, None), Err(Error::InvalidMarkup));
        }
        let open = "<w:p>".repeat(40);
        let close = "</w:p>".repeat(40);
        for prefix in ["<!-->", "<!--->"] {
            let attack = format!("{open}{prefix}{close}-->{open}{close}{prefix}{open}-->{close}");
            assert_eq!(preflight(&attack), Err(Error::Limit));
            assert_eq!(validate(&document(&attack), None, None), Err(Error::Limit));
            assert_eq!(
                validate(&doc, Some(&feet(&attack)), None),
                Err(Error::Limit)
            );
            assert_eq!(
                validate(&doc, None, Some(&ends(&attack))),
                Err(Error::Limit)
            );
        }
    }

    #[test]
    fn parsed_depth_includes_root_and_empty_leaf() -> std::result::Result<(), roxmltree::Error> {
        // The document helper already wraps four levels around the run content.
        for (n, expected) in [
            (MAX_XML_DEPTH - 5, Ok(())),
            (MAX_XML_DEPTH - 4, Err(Error::Limit)),
        ] {
            let xml = document(&format!(
                "{}<w:br/>{}",
                "<w:p>".repeat(n),
                "</w:p>".repeat(n)
            ));
            assert_eq!(preflight(&xml), expected);
            assert_eq!(check_nodes(&Document::parse(&xml)?), expected);
            assert_eq!(validate(&xml, None, None).map(|_| ()), expected);
        }
        Ok(())
    }

    #[test]
    fn each_side_has_one_shared_inclusive_count_limit() {
        let refs: String = (1..MAX_NOTE_REFERENCES)
            .map(|id| format!("<w:footnoteReference w:id='{id}'/>"))
            .collect();
        let defs: String = (1..MAX_NOTE_REFERENCES)
            .map(|id| format!("<w:footnote w:id='{id}'/>"))
            .collect();
        let doc = document(&format!("{refs}<w:endnoteReference w:id='1'/>"));
        let foot = feet(&format!("{SEPARATOR}{defs}"));
        let end = ends("<w:endnote w:id='1'/>");
        assert_eq!(
            validate(&doc, Some(&foot), Some(&end)),
            Ok(Counts {
                footnotes: MAX_NOTE_REFERENCES - 1,
                endnotes: 1
            })
        );
        let extra = doc.replace("</w:r>", "<w:endnoteReference w:id='2'/></w:r>");
        assert_eq!(validate(&extra, None, None), Err(Error::Limit));
        let extra = ends("<w:endnote w:id='1'/><w:endnote w:id='2'/>");
        assert_eq!(
            validate(&document(""), Some(&foot), Some(&extra)),
            Err(Error::Limit)
        );
    }

    #[test]
    fn bounds_part_aggregate_header_and_definition_bytes() {
        let mut part = " ".repeat(MAX_XML_BYTES);
        assert_eq!(validate(&part, Some(&part), Some("x")), Err(Error::Limit));
        part.push(' ');
        assert_eq!(validate(&part, None, None), Err(Error::Limit));
        assert_eq!(
            preflight(&format!("<w:t {}/>", "a='>' ".repeat(129))),
            Err(Error::Limit)
        );
        let size = MAX_NOTE_BYTES - note("<w:t>文</w:t>").len();
        let make = |n| feet(&note(&format!("<w:t>文{}</w:t>", "x".repeat(n))));
        assert!(validate(&document(ANCHOR), Some(&make(size)), None).is_ok());
        assert_eq!(
            validate(&document(ANCHOR), Some(&make(size + 1)), None),
            Err(Error::Limit)
        );
    }

    #[test]
    fn rejects_raw_and_decoded_controls_without_echoing_input() {
        for bad in [
            "&#x7f;", "\u{85}", "&#x61c;", "\u{200f}", "\u{2028}", "&#x2029;", "&#x202e;",
            "\u{2067}",
        ] {
            let xml = feet(&note(&format!("<w:t>a{bad}b</w:t>")));
            assert_eq!(
                validate(&document(ANCHOR), Some(&xml), None),
                Err(Error::InvalidMarkup)
            );
        }
        for bad in ["\n", "\t", "\r", "&#9;", "&#x202e;"] {
            let doc = document(&format!("<w:t w:val='a{bad}b'/>"));
            assert_eq!(validate(&doc, None, None), Err(Error::InvalidMarkup));
        }
        for xml in [
            feet(&note("<w:t>private-note</w:t>")),
            feet("<w:footnote w:id='private-note'/>"),
            feet("<w:footnote w:id='123456789'><w:private-note></w:footnote>"),
        ] {
            let error = validate(&document(""), Some(&xml), None).unwrap_err();
            let message = format!("{error} {error:?}");
            assert!(!message.contains("private-note") && !message.contains("123456789"));
            assert!(std::error::Error::source(&error).is_none());
        }
    }

    proptest! {
        #![proptest_config(ProptestConfig {
            cases: 256,
            max_shrink_iters: 1024,
            failure_persistence: None,
            rng_seed: RngSeed::Fixed(0x5E71_0046_0000_0004),
            ..ProptestConfig::default()
        })]

        #[test]
        fn only_a_permutation_of_distinct_ids_succeeds(
            ids in proptest::collection::vec(1i32..=32, 1..16),
        ) {
            let anchors: String = ids.iter()
                .map(|id| format!("<w:endnoteReference w:id='{id}'/>")).collect();
            let doc = document(&anchors);
            let definitions: Vec<_> = ids.iter().rev()
                .map(|id| format!("<w:endnote w:id='0{id}'/>")).collect();
            let unique = ids.iter().collect::<HashSet<_>>().len() == ids.len();
            prop_assert_eq!(validate(&doc, None, Some(&ends(&definitions.concat()))).is_ok(), unique);
            let missing: String = definitions.into_iter().skip(1).collect();
            prop_assert!(validate(&doc, None, Some(&ends(&missing))).is_err());
        }
    }
}
