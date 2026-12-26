//! Read-only integrity checks on unpacked WordprocessingML parts.
//!
//! A positive ID names exactly one body anchor and one definition in its own
//! note kind. A note may display its own marker but cannot point to any note.
//! Optional separator records require explicit types and never count as notes.
//! No ZIP access, target fetching, field evaluation or XML rewriting occurs.
//!
//! This subset accepts WordprocessingML elements with a single document body
//! and run-level anchors. Foreign elements and alternate content are refused.
//! Both kinds share the 8,192-anchor budget. Each part is subject to the
//! default [crate::Limits] document byte cap and a depth limit of 64 elements.

#![forbid(unsafe_code)]

use std::collections::BTreeSet;

use roxmltree::{Document, Node, ParsingOptions};

use crate::package::{PACKAGE_RELS_NS, WML_NS as W};
pub use crate::references::NoteKind;
pub use crate::toc_footnote_plan::MAX_NOTE_REFERENCES;
use NoteKind::{Endnote, Footnote};

const REL: &str = "http://schemas.openxmlformats.org/officeDocument/2006/relationships";

/// UTF-8 bytes of a single definition, including its tags and formatting.
pub const MAX_NOTE_BYTES: usize = 64 * 1024;
/// Combined UTF-8 budget across all supplied parts, including relationships.
pub const MAX_TOTAL_BYTES: usize = 16 * 1024 * 1024;
/// Applied separately to each relationship part.
pub const MAX_RELATIONSHIPS: usize = 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    Limit(&'static str),
    Invalid(&'static str),
    InvalidId(NoteKind),
    ReservedReference(NoteKind, i32),
    InvalidType(NoteKind, i32),
    DuplicateReference(NoteKind, i32),
    DuplicateDefinition(NoteKind, i32),
    MissingDefinition(NoteKind, i32),
    OrphanDefinition(NoteKind, i32),
    NestedReference(NoteKind, i32),
    UnsafeRelationship,
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "DOCX note integrity error {self:?}")
    }
}

impl std::error::Error for Error {}

type Result<T> = std::result::Result<T, Error>;
type Ids = BTreeSet<(NoteKind, i32)>;

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Counts {
    pub footnotes: usize,
    pub endnotes: usize,
}

/// Complete .rels XML for the document and each note part, scoped by source.
/// Use None for absent note relationship parts.
#[derive(Debug, Clone, Copy)]
pub struct Relationships<'a> {
    pub document: &'a str,
    pub footnotes: Option<&'a str>,
    pub endnotes: Option<&'a str>,
}

/// Validate already resolved XML parts. No explicit relationship references
/// are accepted here. Use [validate_with_relationships] to check OPC bindings.
pub fn validate(
    document_xml: &str,
    footnotes_xml: Option<&str>,
    endnotes_xml: Option<&str>,
) -> Result<Counts> {
    check(document_xml, footnotes_xml, endnotes_xml, None)
}

/// Also require exactly one internal document relationship per supplied note
/// part. Check every target, including unused ones. Targets must have plain
/// ASCII paths under word/, with footnotes.xml and endnotes.xml directly in
/// that directory. Other internal links are checked for containment and ID
/// resolution only, without opening the target.
pub fn validate_with_relationships(
    document_xml: &str,
    footnotes_xml: Option<&str>,
    endnotes_xml: Option<&str>,
    relationships: Relationships<'_>,
) -> Result<Counts> {
    check(
        document_xml,
        footnotes_xml,
        endnotes_xml,
        Some(relationships),
    )
}

fn check(
    document: &str,
    footnotes: Option<&str>,
    endnotes: Option<&str>,
    rels: Option<Relationships<'_>>,
) -> Result<Counts> {
    let document_rels = rels.map(|r| r.document);
    let footnote_rels = rels.and_then(|r| r.footnotes);
    let endnote_rels = rels.and_then(|r| r.endnotes);
    let mut remaining = MAX_TOTAL_BYTES;
    for xml in [
        Some(document),
        footnotes,
        endnotes,
        document_rels,
        footnote_rels,
        endnote_rels,
    ]
    .into_iter()
    .flatten()
    {
        if xml.len() > crate::Limits::default().max_document_xml_bytes {
            return Err(Error::Limit("part bytes"));
        }
        remaining = remaining
            .checked_sub(xml.len())
            .ok_or(Error::Limit("total bytes"))?;
    }

    let mut expected = BTreeSet::new();
    if footnotes.is_some() {
        expected.insert(Footnote);
    }
    if endnotes.is_some() {
        expected.insert(Endnote);
    }
    let links = match document_rels {
        Some(xml) => relationships(xml, expected)?,
        None => BTreeSet::new(),
    };
    let anchors = references(document, &links)?;
    let mut definitions = Ids::new();
    for (kind, part, links) in [
        (Footnote, footnotes, footnote_rels),
        (Endnote, endnotes, endnote_rels),
    ] {
        let Some(xml) = part else {
            if links.is_some() {
                return Err(Error::Invalid("orphan relationship part"));
            }
            continue;
        };
        // No relationship originating in a note may bind another note part.
        let links = match links {
            Some(xml) => relationships(xml, BTreeSet::new())?,
            None => BTreeSet::new(),
        };
        collect_definitions(xml, kind, &links, &mut definitions)?;
    }
    if let Some(&(kind, id)) = anchors.difference(&definitions).next() {
        return Err(Error::MissingDefinition(kind, id));
    }
    if let Some(&(kind, id)) = definitions.difference(&anchors).next() {
        return Err(Error::OrphanDefinition(kind, id));
    }
    Ok(Counts {
        footnotes: anchors.iter().filter(|(kind, _)| *kind == Footnote).count(),
        endnotes: anchors.iter().filter(|(kind, _)| *kind == Endnote).count(),
    })
}

fn note_id(node: Node<'_, '_>, kind: NoteKind) -> Result<i32> {
    if node
        .attributes()
        .any(|a| matches!(a.name(), "id" | "type") && a.namespace() != Some(W))
    {
        return Err(Error::InvalidId(kind));
    }
    node.attribute((W, "id"))
        .and_then(|s| s.parse::<i32>().ok())
        .filter(|&id| id >= -1)
        .ok_or(Error::InvalidId(kind))
}

fn empty(node: Node<'_, '_>) -> bool {
    !node
        .children()
        .any(|n| n.is_element() || (n.is_text() && n.text().is_some_and(|s| !s.trim().is_empty())))
}

fn in_run(node: Node<'_, '_>) -> bool {
    node.parent_element()
        .is_some_and(|p| p.has_tag_name((W, "r")))
}

fn references(xml: &str, links: &BTreeSet<String>) -> Result<Ids> {
    let doc = word_part(xml, "document", links)?;
    let root = doc.root_element();
    let mut children = root.children().filter(Node::is_element);
    let body = children
        .next()
        .filter(|n| n.has_tag_name((W, "body")))
        .ok_or(Error::Invalid("missing body"))?;
    if children.next().is_some() {
        return Err(Error::Invalid("document children"));
    }
    let mut anchors = Ids::new();
    for n in body.descendants().skip(1).filter(Node::is_element) {
        let kind = match n.tag_name().name() {
            "footnoteReference" => Footnote,
            "endnoteReference" => Endnote,
            "body"
            | "document"
            | "footnotes"
            | "endnotes"
            | "footnote"
            | "endnote"
            | "footnoteRef"
            | "endnoteRef"
            | "separator"
            | "continuationSeparator" => {
                return Err(Error::Invalid("misplaced note or body"));
            }
            _ => continue,
        };
        if !in_run(n)
            || !empty(n)
            || n.attributes().any(|a| {
                a.namespace() != Some(W) || !matches!(a.name(), "id" | "customMarkFollows")
            })
        {
            return Err(Error::Invalid("note reference"));
        }
        let id = note_id(n, kind)?;
        if id <= 0 {
            return Err(Error::ReservedReference(kind, id));
        }
        if anchors.len() >= MAX_NOTE_REFERENCES {
            return Err(Error::Limit("references"));
        }
        if !anchors.insert((kind, id)) {
            return Err(Error::DuplicateReference(kind, id));
        }
    }
    Ok(anchors)
}

fn collect_definitions(
    xml: &str,
    kind: NoteKind,
    links: &BTreeSet<String>,
    definitions: &mut Ids,
) -> Result<()> {
    let (root, name, marker) = match kind {
        Footnote => ("footnotes", "footnote", "footnoteRef"),
        Endnote => ("endnotes", "endnote", "endnoteRef"),
    };
    let doc = word_part(xml, root, links)?;
    let mut separators = BTreeSet::new();
    for note in doc.root_element().children().filter(Node::is_element) {
        if !note.has_tag_name((W, name)) {
            return Err(Error::Invalid("note element"));
        }
        if note.range().len() > MAX_NOTE_BYTES {
            return Err(Error::Limit("note bytes"));
        }
        let id = note_id(note, kind)?;
        let expected = match id {
            -1 => "separator",
            0 => "continuationSeparator",
            _ => "normal",
        };
        if note.attribute((W, "type")).unwrap_or("normal") != expected {
            return Err(Error::InvalidType(kind, id));
        }
        let unique = if id <= 0 {
            separators.insert(id)
        } else {
            if definitions.len() >= MAX_NOTE_REFERENCES {
                return Err(Error::Limit("definitions"));
            }
            definitions.insert((kind, id))
        };
        if !unique {
            return Err(Error::DuplicateDefinition(kind, id));
        }

        let expected_marker = if id <= 0 { expected } else { marker };
        let mut marked = false;
        for child in note.descendants().skip(1).filter(Node::is_element) {
            match child.tag_name().name() {
                "footnoteReference" | "endnoteReference" => {
                    return Err(Error::NestedReference(kind, id));
                }
                "document" | "body" | "footnotes" | "endnotes" | "footnote" | "endnote" => {
                    return Err(Error::Invalid("nested definition"));
                }
                "footnoteRef" | "endnoteRef" | "separator" | "continuationSeparator" => {
                    if marked
                        || child.tag_name().name() != expected_marker
                        || !in_run(child)
                        || !empty(child)
                        || child.attributes().len() != 0
                    {
                        return Err(Error::Invalid("note marker"));
                    }
                    marked = true;
                }
                _ => {}
            }
        }
    }
    Ok(())
}

// roxmltree descends recursively and reserves capacity from raw '<' and '='
// counts. Bound both before parsing, including on malformed input. Comments,
// CDATA and processing instructions must not hide or simulate closing tags.
fn preflight(xml: &str) -> Result<()> {
    if xml.matches('<').count() > 262_144 || xml.matches('=').count() > 262_144 {
        return Err(Error::Limit("XML tokens"));
    }
    let mut rest = xml;
    let mut depth = 0usize;
    let mut namespaces = 0usize;
    while let Some((_, tag)) = rest.split_once('<') {
        let terminator = if tag.starts_with("!--") {
            Some("-->")
        } else if tag.starts_with("![CDATA[") {
            Some("]]>")
        } else if tag.starts_with('?') {
            Some("?>")
        } else {
            None
        };
        if let Some(end) = terminator {
            rest = tag.split_once(end).ok_or(Error::Invalid("XML"))?.1;
            continue;
        }
        if tag.starts_with('!') {
            return Err(Error::Invalid("XML declaration"));
        }
        let header = crate::model::tag_header(tag).ok_or(Error::Invalid("XML"))?;
        rest = tag
            .strip_prefix(header)
            .and_then(|s| s.strip_prefix('>'))
            .ok_or(Error::Invalid("XML"))?;
        namespaces = namespaces
            .checked_add(header.matches("xmlns").count())
            .ok_or(Error::Limit("namespaces"))?;
        if namespaces > 128 || header.matches('=').count() > 128 {
            return Err(Error::Limit("XML attributes"));
        }
        if header.starts_with('/') {
            depth = depth.checked_sub(1).ok_or(Error::Invalid("XML"))?;
        } else {
            if depth >= 64 {
                return Err(Error::Limit("XML depth"));
            }
            if !header.ends_with('/') {
                depth = depth.checked_add(1).ok_or(Error::Limit("XML depth"))?;
            }
        }
    }
    Ok(())
}

fn parse<'a>(xml: &'a str, namespace: &str, root: &str) -> Result<Document<'a>> {
    preflight(xml)?;
    let doc = Document::parse_with_options(
        xml,
        ParsingOptions {
            allow_dtd: false,
            nodes_limit: 262_144,
            ..Default::default()
        },
    )
    .map_err(|_| Error::Invalid("XML"))?;
    let element = doc.root_element();
    if !element.has_tag_name((namespace, root)) {
        return Err(Error::Invalid("part root"));
    }
    for n in doc.descendants() {
        if n.is_pi()
            || (n.is_text()
                && n.parent_element() == Some(element)
                && n.text().is_some_and(|s| !s.trim().is_empty()))
        {
            return Err(Error::Invalid("XML content"));
        }
        if n.tag_name().name().len() > 128
            || n.attributes()
                .any(|a| a.name().len() > 128 || a.value().len() > 4096)
        {
            return Err(Error::Limit("XML token length"));
        }
    }
    Ok(doc)
}

fn word_part<'a>(xml: &'a str, root: &str, links: &BTreeSet<String>) -> Result<Document<'a>> {
    let doc = parse(xml, W, root)?;
    for n in doc.descendants().filter(Node::is_element) {
        let tag = n.tag_name();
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
        {
            return Err(Error::Invalid("unsupported Word markup"));
        }
        for a in n.attributes() {
            if a.namespace() == Some(REL) {
                if !matches!(a.name(), "id" | "embed" | "link") || !links.contains(a.value()) {
                    return Err(Error::UnsafeRelationship);
                }
            } else if a.namespace()
                == Some("http://purl.oclc.org/ooxml/officeDocument/relationships")
                || matches!(
                    a.name(),
                    "Target" | "TargetMode" | "href" | "src" | "relid" | "embed" | "link"
                )
                || (a.name() == "id" && (a.namespace() != Some(W) || tag.name() == "hyperlink"))
            {
                return Err(Error::UnsafeRelationship);
            }
        }
    }
    Ok(doc)
}

// All three sources live directly under word/. Admit only plain package
// components, so no URI decoding or dot-segment resolution is necessary.
fn target_path(target: &str) -> Result<&str> {
    let path = target.strip_prefix("/word/").unwrap_or(target);
    if path.split('/').any(|part| {
        part.is_empty()
            || part.ends_with('.')
            || !part
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
    }) {
        return Err(Error::UnsafeRelationship);
    }
    Ok(path)
}

fn relationships(xml: &str, mut expected: BTreeSet<NoteKind>) -> Result<BTreeSet<String>> {
    let doc = parse(xml, PACKAGE_RELS_NS, "Relationships")?;
    let root = doc.root_element();
    if root.attributes().len() != 0 {
        return Err(Error::Invalid("relationship root"));
    }
    let mut ids = BTreeSet::new();
    let mut explicit = BTreeSet::new();
    for n in root.children().filter(Node::is_element) {
        if ids.len() >= MAX_RELATIONSHIPS {
            return Err(Error::Limit("relationships"));
        }
        let mode = n.attribute("TargetMode");
        if !n.has_tag_name((PACKAGE_RELS_NS, "Relationship"))
            || !empty(n)
            || mode.is_some_and(|value| value != "Internal")
            || n.attributes().len() != if mode.is_some() { 4 } else { 3 }
        {
            return Err(Error::UnsafeRelationship);
        }
        let id = n.attribute("Id").ok_or(Error::Invalid("relationship ID"))?;
        if id.len() > 128
            || !id.starts_with(|c: char| c.is_ascii_alphabetic() || c == '_')
            || !id
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
            || !ids.insert(id)
        {
            return Err(Error::Invalid("relationship ID"));
        }
        let ty = n
            .attribute("Type")
            .and_then(|s| s.strip_prefix(REL))
            .and_then(|s| s.strip_prefix('/'))
            .filter(|s| !s.is_empty() && s.bytes().all(|b| b.is_ascii_alphanumeric()))
            .ok_or(Error::UnsafeRelationship)?;
        let path = target_path(n.attribute("Target").ok_or(Error::UnsafeRelationship)?)?;
        let kind = match (ty, path) {
            ("footnotes", "footnotes.xml") => Footnote,
            ("endnotes", "endnotes.xml") => Endnote,
            ("footnotes" | "endnotes", _) => return Err(Error::UnsafeRelationship),
            _ if path.eq_ignore_ascii_case("footnotes.xml")
                || path.eq_ignore_ascii_case("endnotes.xml") =>
            {
                return Err(Error::UnsafeRelationship);
            }
            _ => {
                explicit.insert(id.to_owned());
                continue;
            }
        };
        if !expected.remove(&kind) {
            return Err(Error::Invalid("unexpected note relationship"));
        }
    }
    if !expected.is_empty() {
        return Err(Error::Invalid("missing note relationship"));
    }
    Ok(explicit)
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;
    use proptest::test_runner::RngSeed;

    const ANCHOR: &str = "<w:footnoteReference w:id='7'/>";
    const NOTE: &str = "<w:footnote w:id='7'/>";
    const SEPARATOR: &str = "<w:footnote w:id='-1' w:type='separator'><w:p><w:r><w:separator/></w:r></w:p></w:footnote>";

    fn document(content: &str) -> String {
        format!("<w:document xmlns:w='{W}'><w:body><w:p><w:r>{content}</w:r></w:p></w:body></w:document>")
    }

    fn feet(content: &str) -> String {
        format!("<w:footnotes xmlns:w='{W}'>{content}</w:footnotes>")
    }

    fn ends(content: &str) -> String {
        format!("<x:endnotes xmlns:x='{W}'>{content}</x:endnotes>")
    }

    fn note(content: &str) -> String {
        feet(&format!(
            "<w:footnote w:id='7'><w:p><w:r>{content}</w:r></w:p></w:footnote>"
        ))
    }

    #[test]
    fn sparse_ids_are_local_to_each_kind_and_markers_are_not_edges() -> Result<()> {
        assert_eq!(validate(&document(""), None, None)?, Counts::default());
        let refs = document(&format!(
            "{ANCHOR}<w:endnoteReference w:id='7'/><w:footnoteReference w:id='100'/>"
        ));
        let foot = feet(&format!("{SEPARATOR}<w:footnote w:id='100' w:type='normal'/>
            <w:footnote w:id='0' w:type='continuationSeparator'><w:p><w:r><w:continuationSeparator/></w:r></w:p></w:footnote>
            <w:footnote w:id='7'><w:p><w:r><w:footnoteRef/><w:t>文</w:t></w:r></w:p></w:footnote>"));
        let end = ends("<x:endnote x:id='7'><x:p><x:r><x:endnoteRef/></x:r></x:p></x:endnote>");
        assert_eq!(
            validate(&refs, Some(&foot), Some(&end))?,
            Counts {
                footnotes: 2,
                endnotes: 1
            }
        );
        Ok(())
    }

    #[test]
    fn rejects_duplicates_missing_and_unreferenced_definitions() {
        let doc = document(ANCHOR);
        let foot = feet(NOTE);
        assert_eq!(
            validate(&doc, None, None),
            Err(Error::MissingDefinition(Footnote, 7))
        );
        assert_eq!(
            validate(&doc, None, Some(&ends("<x:endnote x:id='7'/>"))),
            Err(Error::MissingDefinition(Footnote, 7))
        );
        assert_eq!(
            validate(&document(""), None, Some(&ends("<x:endnote x:id='7'/>"))),
            Err(Error::OrphanDefinition(Endnote, 7))
        );
        assert_eq!(
            validate(
                &document(&format!("{ANCHOR}<w:footnoteReference w:id='07'/>")),
                Some(&foot),
                None
            ),
            Err(Error::DuplicateReference(Footnote, 7))
        );
        assert_eq!(
            validate(&doc, Some(&feet(&NOTE.repeat(2))), None),
            Err(Error::DuplicateDefinition(Footnote, 7))
        );
        assert_eq!(
            validate(&document(""), Some(&feet(&SEPARATOR.repeat(2))), None),
            Err(Error::DuplicateDefinition(Footnote, -1))
        );
    }

    #[test]
    fn reserved_ids_require_exact_types_and_cannot_be_referenced() {
        for id in [-1, 0] {
            let doc = document(&format!("<w:endnoteReference w:id='{id}'/>"));
            assert_eq!(
                validate(&doc, None, None),
                Err(Error::ReservedReference(Endnote, id))
            );
        }
        for (id, attrs) in [
            (-1, ""),
            (0, ""),
            (0, "w:type='separator'"),
            (-1, "w:type='continuationSeparator'"),
            (7, "w:type='separator'"),
            (7, "w:type='continuationNotice'"),
        ] {
            let xml = feet(&format!("<w:footnote w:id='{id}' {attrs}/>"));
            assert_eq!(
                validate(&document(""), Some(&xml), None),
                Err(Error::InvalidType(Footnote, id))
            );
        }
    }

    #[test]
    fn refuses_recursive_edges_even_inside_separators_and_mismatched_markers() {
        for edge in [ANCHOR, "<w:endnoteReference w:id='8'/>"] {
            let nested = note(&format!(
                "<w:sdt><w:sdtContent>{edge}</w:sdtContent></w:sdt>"
            ));
            assert_eq!(
                validate(&document(ANCHOR), Some(&nested), None),
                Err(Error::NestedReference(Footnote, 7))
            );
            let separator = SEPARATOR.replace("<w:separator/>", edge);
            assert_eq!(
                validate(&document(""), Some(&feet(&separator)), None),
                Err(Error::NestedReference(Footnote, -1))
            );
            let end = ends(&format!(
                "<x:endnote x:id='8' xmlns:w='{W}'>{edge}</x:endnote>"
            ));
            assert_eq!(
                validate(&document(""), None, Some(&end)),
                Err(Error::NestedReference(Endnote, 8))
            );
        }
        for bad in [
            "<w:endnoteRef/>",
            "<w:separator/>",
            "<w:footnoteRef w:id='7'/>",
            "<w:footnoteRef/><w:footnoteRef/>",
            NOTE,
        ] {
            assert!(validate(&document(ANCHOR), Some(&note(bad)), None).is_err());
        }
    }

    #[test]
    fn rejects_invalid_ids_namespaces_and_placement() {
        for attr in [
            "",
            "id='7'",
            "w:id='-2'",
            "w:id='2147483648'",
            "w:id=''",
            "w:id=' 7'",
            "w:id='7.0'",
        ] {
            let refs = document(&format!("<w:footnoteReference {attr}/>"));
            let defs = feet(&format!("<w:footnote {attr}/>"));
            assert!(validate(&refs, Some(&feet(NOTE)), None).is_err());
            assert!(validate(&document(ANCHOR), Some(&defs), None).is_err());
        }
        for doc in [
            document("<q:footnoteReference xmlns:q='urn:other' q:id='7'/>"),
            document("<w:footnoteRef/>"),
            document(NOTE),
            document("").replace("</w:body>", "</w:body><w:body/>"),
            document("").replace(
                "</w:body>",
                "</w:body><w:r><w:footnoteReference w:id='7'/></w:r>",
            ),
            document("").replace("<w:r>", "<w:footnoteReference w:id='7'/><w:r>"),
            document("").replace(W, "urn:other"),
            document("<?fetch resource?>"),
            format!("<!DOCTYPE document>{}", document("")),
            "<w:document".to_string(),
        ] {
            assert!(validate(&doc, None, None).is_err());
        }
        assert!(validate(&document(""), Some(&ends("")), None).is_err());
    }

    fn rels(entries: &str) -> String {
        format!("<Relationships xmlns='{PACKAGE_RELS_NS}'>{entries}</Relationships>")
    }

    fn link(id: &str, ty: &str, target: &str) -> String {
        format!("<Relationship Id='{id}' Type='{REL}/{ty}' Target='{target}'/>")
    }

    fn with_links(foot: &str, document_rels: &str, note_rels: Option<&str>) -> Result<Counts> {
        validate_with_relationships(
            &document(ANCHOR),
            Some(foot),
            None,
            Relationships {
                document: document_rels,
                footnotes: note_rels,
                endnotes: None,
            },
        )
    }

    #[test]
    fn explicit_links_are_scoped_and_note_bindings_are_implicit() -> Result<()> {
        let foot = note(&format!("<w:hyperlink xmlns:r='{REL}' r:id='r1'/>"));
        let binding = link("r1", "footnotes", "/word/footnotes.xml");
        let internal =
            link("r1", "hyperlink", "other.xml").replace("/>", " TargetMode='Internal'/>");
        assert_eq!(
            with_links(&foot, &rels(&binding), Some(&rels(&internal)))?.footnotes,
            1
        );
        assert_eq!(
            validate(&document(ANCHOR), Some(&foot), None),
            Err(Error::UnsafeRelationship)
        );
        assert_eq!(
            with_links(&foot, &rels(&binding), None),
            Err(Error::UnsafeRelationship)
        );
        assert!(with_links(&foot, &rels(&binding), Some(&rels(&binding))).is_err());
        for bad in [
            String::new(),
            binding.repeat(2),
            binding.replace("footnotes.xml", "endnotes.xml"),
            binding.replace("/footnotes'", "/styles'"),
            binding.clone() + &link("r2", "footnotes", "footnotes.xml"),
            binding.clone() + &internal,
        ] {
            assert!(with_links(&feet(NOTE), &rels(&bad), None).is_err());
        }
        Ok(())
    }

    #[test]
    fn document_bindings_and_note_relationship_parts_must_match_the_inventory() -> Result<()> {
        let doc = document(&format!("{ANCHOR}<w:endnoteReference w:id='7'/>"));
        let foot = feet(NOTE);
        let end = ends("<x:endnote x:id='7'/>");
        let bindings = rels(&format!(
            "{}{}",
            link("f", "footnotes", "footnotes.xml"),
            link("e", "endnotes", "/word/endnotes.xml")
        ));
        let empty = rels("");
        let links = Relationships {
            document: &bindings,
            footnotes: None,
            endnotes: Some(&empty),
        };
        assert_eq!(
            validate_with_relationships(&doc, Some(&foot), Some(&end), links)?,
            Counts {
                footnotes: 1,
                endnotes: 1
            }
        );
        let external = rels(&link("e", "image", "../outside.png"));
        assert_eq!(
            validate_with_relationships(
                &doc,
                Some(&foot),
                Some(&end),
                Relationships {
                    endnotes: Some(&external),
                    ..links
                }
            ),
            Err(Error::UnsafeRelationship)
        );
        assert_eq!(
            validate_with_relationships(
                &document(""),
                None,
                None,
                Relationships {
                    document: &empty,
                    ..links
                }
            ),
            Err(Error::Invalid("orphan relationship part"))
        );
        Ok(())
    }

    #[test]
    fn refuses_external_or_ambiguous_targets_even_on_unused_links() {
        let binding = link("r1", "footnotes", "footnotes.xml");
        let external = binding.replace("/>", " TargetMode='External'/>");
        assert_eq!(
            with_links(&feet(NOTE), &rels(&external), None),
            Err(Error::UnsafeRelationship)
        );
        for target in [
            "https://example.invalid/x",
            "//example.invalid",
            "file:bad",
            "../bad",
            "a/../b",
            "a\\b",
            "/other.xml",
            "a%2fb",
            "a?b",
            "a#b",
            "a//b",
            "&#46;./bad",
            "",
        ] {
            let bad = link("r2", "image", target);
            assert_eq!(
                with_links(&feet(NOTE), &rels(&binding), Some(&rels(&bad))),
                Err(Error::UnsafeRelationship)
            );
            assert_eq!(
                with_links(&feet(NOTE), &rels(&format!("{binding}{bad}")), None),
                Err(Error::UnsafeRelationship)
            );
        }
    }

    #[test]
    fn shared_count_budget_applies_to_both_sides_independently() -> Result<()> {
        let refs: String = (1..MAX_NOTE_REFERENCES)
            .map(|id| format!("<w:footnoteReference w:id='{id}'/>"))
            .collect();
        let defs: String = (1..MAX_NOTE_REFERENCES)
            .map(|id| format!("<w:footnote w:id='{id}'/>"))
            .collect();
        let full = document(&format!("{refs}<w:endnoteReference w:id='1'/>"));
        let foot = feet(&format!("{SEPARATOR}{defs}"));
        let end = ends("<x:endnote x:id='1'/>");
        assert_eq!(
            validate(&full, Some(&foot), Some(&end))?,
            Counts {
                footnotes: MAX_NOTE_REFERENCES - 1,
                endnotes: 1
            }
        );
        let extra = full.replace("</w:r>", "<w:endnoteReference w:id='2'/></w:r>");
        assert_eq!(
            validate(&extra, None, None),
            Err(Error::Limit("references"))
        );
        let end = ends("<x:endnote x:id='1'/><x:endnote x:id='2'/>");
        assert_eq!(
            validate(&full, Some(&foot), Some(&end)),
            Err(Error::Limit("definitions"))
        );
        Ok(())
    }

    #[test]
    fn limits_raw_utf8_bytes_before_parsing_or_returning_counts() -> Result<()> {
        let overhead = note("<w:t>文</w:t>").len() - feet("").len();
        let make = |n| note(&format!("<w:t>文{}</w:t>", "x".repeat(n)));
        let size = MAX_NOTE_BYTES - overhead;
        assert_eq!(
            validate(&document(ANCHOR), Some(&make(size)), None)?.footnotes,
            1
        );
        assert_eq!(
            validate(&document(ANCHOR), Some(&make(size + 1)), None),
            Err(Error::Limit("note bytes"))
        );
        let mut big = " ".repeat(crate::Limits::default().max_document_xml_bytes);
        assert_eq!(
            validate(&big, Some(&big), Some("x")),
            Err(Error::Limit("total bytes"))
        );
        big.push('x');
        assert_eq!(validate(&big, None, None), Err(Error::Limit("part bytes")));
        Ok(())
    }

    #[test]
    fn preflight_accounts_for_quoted_delimiters_comments_and_cdata() -> Result<()> {
        let doc =
            document("<w:t w:val='>'><!-- </w:t> --><![CDATA[<w:footnoteReference/>]]></w:t>");
        assert_eq!(validate(&doc, None, None)?, Counts::default());
        let deep = document(&"<w:p><!-- </w:p> -->".repeat(5000));
        assert_eq!(validate(&deep, None, None), Err(Error::Limit("XML depth")));
        let attrs = document(&format!("<w:t {} />", "w:a='>' ".repeat(129)));
        assert_eq!(
            validate(&attrs, None, None),
            Err(Error::Limit("XML attributes"))
        );
        let entries: String = (0..=MAX_RELATIONSHIPS)
            .map(|i| link(&format!("r{i}"), "image", "media/a.png"))
            .collect();
        assert_eq!(
            relationships(&rels(&entries), BTreeSet::new()),
            Err(Error::Limit("relationships"))
        );
        Ok(())
    }

    proptest! {
        #![proptest_config(ProptestConfig {
            cases: 256,
            max_shrink_iters: 1024,
            failure_persistence: None,
            rng_seed: RngSeed::Fixed(0x5E71_001F_0000_0031),
            ..ProptestConfig::default()
        })]

        #[test]
        fn only_an_exact_positive_match_resolves(id in 1..=i32::MAX, other in 1..=i32::MAX) {
            let doc = document(&format!("<w:endnoteReference w:id='{id}'/>"));
            for candidate in [id, other] {
                let xml = ends(&format!("<x:endnote x:id='{candidate}'/>"));
                prop_assert_eq!(validate(&doc, None, Some(&xml)).is_ok(), candidate == id);
            }
        }
    }
}
