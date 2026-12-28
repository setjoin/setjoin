//! Pure operations on unpacked WordprocessingML parts. The outline proposes
//! bookmark targets. Note reindexing returns independent XML copies and a
//! reading-order mapping. Neither operation opens or writes a DOCX package.

#![forbid(unsafe_code)]

use std::collections::{BTreeMap, BTreeSet};
use std::ops::Range;

use roxmltree::{Document, Node};

use crate::package::{parse_xml, DOCUMENT_PART, WML_NS as W};
pub use crate::references::NoteKind;
use crate::toc::{MAX_HEADINGS, MAX_INSTRUCTION_BYTES, MAX_XML_BYTES};

/// Combined anchor budget, consistent with the references editor.
pub const MAX_NOTE_REFERENCES: usize = 8_192;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Error {
    Xml(crate::OpenError),
    Invalid(&'static str),
    Limit(&'static str),
    MissingId(NoteKind),
    InvalidId(NoteKind),
    ReservedReference(NoteKind, i32),
    DuplicateReference(NoteKind, i32),
    DuplicateDefinition(NoteKind, i32),
    MissingDefinition(NoteKind, i32),
    OrphanDefinition(NoteKind, i32),
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "DOCX outline or note error {self:?}")
    }
}

impl std::error::Error for Error {}

fn part<'a>(xml: &'a str, path: &str, root: &str) -> Result<Document<'a>, Error> {
    if xml.len() > MAX_XML_BYTES {
        return Err(Error::Limit("XML bytes"));
    }
    let doc = parse_xml(path, xml).map_err(Error::Xml)?;
    if !doc.root_element().has_tag_name((W, root)) {
        return Err(Error::Invalid("part root"));
    }
    if doc.descendants().any(|n| n.ancestors().nth(64).is_some()) {
        return Err(Error::Limit("XML depth"));
    }
    Ok(doc)
}

fn body<'a, 'i>(doc: &'a Document<'i>) -> Result<Node<'a, 'i>, Error> {
    let mut bodies = doc
        .root_element()
        .children()
        .filter(|n| n.has_tag_name((W, "body")));
    let body = bodies.next().ok_or(Error::Invalid("missing body"))?;
    if bodies.next().is_some() {
        return Err(Error::Invalid("duplicate body"));
    }
    Ok(body)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TocOptions {
    /// Include levels 1 through this depth (1..=9).
    pub max_depth: u8,
    /// Exceeding the smaller of this limit and 10,000 fails the whole outline.
    pub max_entries: usize,
}

impl Default for TocOptions {
    fn default() -> Self {
        Self {
            max_depth: 9,
            max_entries: MAX_HEADINGS,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TocEntry {
    /// Zero-based paragraph index in body XML order, including non-headings.
    pub paragraph: usize,
    pub level: u8,
    pub text: String,
    pub section_number: String,
    pub bookmark_id: u32,
    pub anchor: String,
}

fn heading_level(p: Node<'_, '_>) -> Option<u8> {
    let props = p.children().find(|n| n.has_tag_name((W, "pPr")))?;
    let style = props.children().find(|n| n.has_tag_name((W, "pStyle")))?;
    let value = style.attribute((W, "val"))?.trim();
    let (prefix, suffix) = value.split_at_checked("Heading".len())?;
    if !prefix.eq_ignore_ascii_case("Heading") {
        return None;
    }
    match suffix.trim().as_bytes() {
        [digit @ b'1'..=b'9'] => digit.checked_sub(b'0'),
        _ => None,
    }
}

fn excluded(n: Node<'_, '_>) -> bool {
    n.tag_name().namespace() == Some(W)
        && matches!(n.tag_name().name(), "del" | "moveFrom" | "txbxContent")
}

fn heading_text(p: Node<'_, '_>) -> String {
    let mut text = String::new();
    for n in p.descendants().filter(|n| {
        n.tag_name().namespace() == Some(W)
            && n.parent().is_some_and(|r| r.has_tag_name((W, "r")))
            && !n
                .ancestors()
                .take_while(|a| *a != p)
                .any(|a| excluded(a) || a.has_tag_name((W, "p")))
    }) {
        match n.tag_name().name() {
            "t" => {
                for chunk in n.children().filter(Node::is_text) {
                    text.push_str(chunk.text().unwrap_or_default());
                }
            }
            "tab" | "br" | "cr" => text.push(' '),
            _ => {}
        }
    }
    text.trim().replace(['\r', '\n', '\t'], " ")
}

fn advance(counters: &mut [u32; 9], level: u8) -> Result<String, Error> {
    let (path, deeper) = counters
        .split_at_mut_checked(usize::from(level))
        .ok_or(Error::Invalid("heading level"))?;
    let current = path.last_mut().ok_or(Error::Invalid("heading level"))?;
    *current = current
        .checked_add(1)
        .ok_or(Error::Limit("section number"))?;
    deeper.fill(0);
    Ok(path
        .iter()
        .map(u32::to_string)
        .collect::<Vec<_>>()
        .join("."))
}

fn reserve_field_target(code: &str, names: &mut BTreeSet<String>) {
    let mut words = code
        .split_whitespace()
        .map(|word| word.trim_matches('"'))
        .filter(|word| !word.is_empty());
    let command = words.next().unwrap_or_default();
    let target = if command.eq_ignore_ascii_case("PAGEREF") {
        words.next()
    } else if command.eq_ignore_ascii_case("HYPERLINK") {
        // A local bookmark can follow an address and the \l switch.
        let address = words.clone().next();
        if words.any(|word| word.eq_ignore_ascii_case(r"\l")) {
            words.next()
        } else {
            address
        }
    } else {
        None
    };
    if let Some(target) = target {
        let name = target.strip_prefix('#').unwrap_or(target);
        names.insert(name.to_ascii_lowercase());
    }
}

/// Extract nonempty Heading1 through Heading9 paragraphs (spaces and ASCII
/// case variations accepted). A skipped level has a zero component, e.g.
/// Heading1 followed by Heading3 gives 1 and 1.0.1. New bookmark pairs avoid
/// existing IDs, bookmark names, hyperlinks and field targets, including later ones.
pub fn build_outline(document_xml: &str, options: TocOptions) -> Result<Vec<TocEntry>, Error> {
    if !(1..=9).contains(&options.max_depth) {
        return Err(Error::Invalid("max depth"));
    }
    let doc = part(document_xml, DOCUMENT_PART, "document")?;
    let body = body(&doc)?;
    let mut ids = BTreeSet::new();
    let mut names = BTreeSet::new();
    let mut instruction = String::new();
    let mut in_field = false;
    for n in doc
        .descendants()
        .filter(|n| n.tag_name().namespace() == Some(W))
    {
        let name = match n.tag_name().name() {
            "bookmarkStart" | "bookmarkEnd" => {
                if let Some(id) = n
                    .attribute((W, "id"))
                    .and_then(|s| s.trim().parse::<u32>().ok())
                {
                    ids.insert(id);
                }
                n.attribute((W, "name"))
            }
            "hyperlink" => n.attribute((W, "anchor")),
            "fldSimple" => {
                if let Some(code) = n.attribute((W, "instr")) {
                    if code.len() > MAX_INSTRUCTION_BYTES {
                        return Err(Error::Limit("instruction"));
                    }
                    reserve_field_target(code, &mut names);
                }
                None
            }
            "fldChar" => {
                reserve_field_target(&instruction, &mut names);
                instruction.clear();
                in_field = n.attribute((W, "fldCharType")) == Some("begin");
                None
            }
            "instrText" => {
                // Word can split one instruction across multiple runs.
                for part in n.children().filter(Node::is_text).filter_map(|t| t.text()) {
                    if instruction
                        .len()
                        .checked_add(part.len())
                        .is_none_or(|len| len > MAX_INSTRUCTION_BYTES)
                    {
                        return Err(Error::Limit("instruction"));
                    }
                    instruction.push_str(part);
                }
                if !in_field {
                    reserve_field_target(&instruction, &mut names);
                    instruction.clear();
                }
                None
            }
            _ => None,
        };
        if let Some(name) = name {
            names.insert(name.trim().to_ascii_lowercase());
        }
    }
    reserve_field_target(&instruction, &mut names);

    let mut entries = Vec::new();
    let mut counters = [0; 9];
    let mut next = 0u32;
    for (paragraph, p) in body
        .descendants()
        .filter(|n| n.has_tag_name((W, "p")))
        .enumerate()
    {
        let Some(level) = heading_level(p) else {
            continue;
        };
        if level > options.max_depth || p.ancestors().any(excluded) {
            continue;
        }
        let text = heading_text(p);
        if text.is_empty() {
            continue;
        }
        if entries.len() >= options.max_entries.min(MAX_HEADINGS) {
            return Err(Error::Limit("TOC entries"));
        }
        loop {
            next = next.checked_add(1).ok_or(Error::Limit("bookmark ID"))?;
            if !ids.contains(&next) && !names.contains(&format!("_toc{next}")) {
                break;
            }
        }
        entries.push(TocEntry {
            paragraph,
            level,
            text,
            section_number: advance(&mut counters, level)?,
            bookmark_id: next,
            anchor: format!("_Toc{next}"),
        });
    }
    Ok(entries)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NoteAssignment {
    pub kind: NoteKind,
    pub old_id: i32,
    pub new_id: i32,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReindexedNotes {
    pub document_xml: String,
    pub footnotes_xml: Option<String>,
    pub endnotes_xml: Option<String>,
    /// Body reference order, excluding separators.
    pub assignments: Vec<NoteAssignment>,
}

type IdMap = BTreeMap<(NoteKind, i32), i32>;
type Change = (Range<usize>, i32);

fn note_id(n: Node<'_, '_>, kind: NoteKind) -> Result<(i32, Range<usize>), Error> {
    let attr = n.attribute_node((W, "id")).ok_or(Error::MissingId(kind))?;
    let id = attr
        .value()
        .parse::<i32>()
        .map_err(|_| Error::InvalidId(kind))?;
    let range = attr.range_value();
    // The XML library bounds stored attribute prefix and whitespace lengths.
    if id < -1 || n.document().input_text().get(range.clone()) != Some(attr.value()) {
        return Err(Error::InvalidId(kind));
    }
    Ok((id, range))
}

// Apply in source order against original offsets so swaps cannot cascade.
fn rewrite(xml: &str, changes: Vec<Change>) -> Result<String, Error> {
    let mut result = String::with_capacity(xml.len());
    let mut cursor = 0;
    for (range, id) in changes {
        result.push_str(
            xml.get(cursor..range.start)
                .ok_or(Error::Invalid("ID range"))?,
        );
        result.push_str(&id.to_string());
        cursor = range.end;
    }
    result.push_str(xml.get(cursor..).ok_or(Error::Invalid("ID range"))?);
    if result.len() > MAX_XML_BYTES {
        return Err(Error::Limit("XML bytes"));
    }
    Ok(result)
}

fn definitions(xml: &str, kind: NoteKind, pending: &mut IdMap) -> Result<String, Error> {
    let (path, root, name) = match kind {
        NoteKind::Footnote => ("word/footnotes.xml", "footnotes", "footnote"),
        NoteKind::Endnote => ("word/endnotes.xml", "endnotes", "endnote"),
    };
    let doc = part(xml, path, root)?;
    let mut seen = BTreeSet::new();
    let mut changes = Vec::new();
    for n in doc.root_element().children().filter(Node::is_element) {
        if !n.has_tag_name((W, name)) {
            return Err(Error::Invalid("note element"));
        }
        // A note's own marker is footnoteRef/endnoteRef. A nested reference
        // would point at an old ID after the body and definitions are updated.
        if n.descendants().any(|child| {
            child.has_tag_name((W, "footnoteReference"))
                || child.has_tag_name((W, "endnoteReference"))
        }) {
            return Err(Error::Invalid("nested note reference"));
        }
        let (id, range) = note_id(n, kind)?;
        if !seen.insert(id) {
            return Err(Error::DuplicateDefinition(kind, id));
        }
        let expected_type = match id {
            -1 => "separator",
            0 => "continuationSeparator",
            _ => "normal",
        };
        if n.attribute((W, "type"))
            .is_some_and(|ty| ty != expected_type)
        {
            return Err(Error::Invalid("note type"));
        }
        if id <= 0 {
            continue;
        }
        let new_id = pending
            .remove(&(kind, id))
            .ok_or(Error::OrphanDefinition(kind, id))?;
        if new_id != id {
            changes.push((range, new_id));
        }
    }
    rewrite(xml, changes)
}

/// Validate one definition per reference and vice versa, then number each
/// kind independently from 1 in body order. Pass None for absent parts.
/// Only w:id values change. Definitions stay in place, including optional
/// separator (-1) and continuation separator (0) records. Any error rejects
/// the whole plan and leaves all input parts untouched.
pub fn reindex_notes(
    document_xml: &str,
    footnotes_xml: Option<&str>,
    endnotes_xml: Option<&str>,
) -> Result<ReindexedNotes, Error> {
    let doc = part(document_xml, DOCUMENT_PART, "document")?;
    let mut pending = IdMap::new();
    let mut assignments = Vec::new();
    let mut changes = Vec::new();
    let mut foot = 0i32;
    let mut end = 0i32;
    for n in body(&doc)?
        .descendants()
        .filter(|n| n.tag_name().namespace() == Some(W))
    {
        let (kind, counter) = match n.tag_name().name() {
            "footnoteReference" => (NoteKind::Footnote, &mut foot),
            "endnoteReference" => (NoteKind::Endnote, &mut end),
            _ => continue,
        };
        let (id, range) = note_id(n, kind)?;
        if id <= 0 {
            return Err(Error::ReservedReference(kind, id));
        }
        if assignments.len() >= MAX_NOTE_REFERENCES {
            return Err(Error::Limit("note references"));
        }
        let new_id = counter.checked_add(1).ok_or(Error::Limit("note number"))?;
        if pending.insert((kind, id), new_id).is_some() {
            return Err(Error::DuplicateReference(kind, id));
        }
        *counter = new_id;
        assignments.push(NoteAssignment {
            kind,
            old_id: id,
            new_id,
        });
        if new_id != id {
            changes.push((range, new_id));
        }
    }
    let footnotes_xml = footnotes_xml
        .map(|xml| definitions(xml, NoteKind::Footnote, &mut pending))
        .transpose()?;
    let endnotes_xml = endnotes_xml
        .map(|xml| definitions(xml, NoteKind::Endnote, &mut pending))
        .transpose()?;
    if let Some(&(kind, id)) = pending.keys().next() {
        return Err(Error::MissingDefinition(kind, id));
    }
    Ok(ReindexedNotes {
        document_xml: rewrite(document_xml, changes)?,
        footnotes_xml,
        endnotes_xml,
        assignments,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use NoteKind::{Endnote, Footnote};

    fn document(body: &str) -> String {
        format!(r#"<w:document xmlns:w="{W}"><w:body>{body}</w:body></w:document>"#)
    }

    fn heading(style: &str, text: &str) -> String {
        format!(
            r#"<w:p><w:pPr><w:pStyle w:val="{style}"/></w:pPr><w:r><w:t>{text}</w:t></w:r></w:p>"#
        )
    }

    #[test]
    fn hierarchy_resets_and_skips_empty_or_unrelated_paragraphs() -> Result<(), Error> {
        let body = [
            heading("Normal", "Body"),
            heading("Heading 1", "First"),
            heading("Heading2", "Sub"),
            heading("Heading 3", "Detail"),
            heading("Heading 1", "  "),
            heading("HEADING2", "Sub"),
            heading("Heading10", "No"),
            heading("Heading01", "No"),
            heading("Heading1", "Second"),
            heading("Heading3", "Jump"),
        ]
        .concat();
        let entries = build_outline(&document(&body), TocOptions::default())?;
        let numbers: Vec<_> = entries
            .iter()
            .map(|e| (e.paragraph, e.section_number.as_str()))
            .collect();
        assert_eq!(
            numbers,
            [
                (1, "1"),
                (2, "1.1"),
                (3, "1.1.1"),
                (5, "1.2"),
                (8, "2"),
                (9, "2.0.1")
            ]
        );
        Ok(())
    }

    #[test]
    fn nested_headings_keep_their_own_text() -> Result<(), Error> {
        let xml = document(&format!(
            r#"<w:p><w:pPr><w:pStyle w:val="Heading1"/></w:pPr>
                <w:r><w:t>Before</w:t></w:r>
                {}
                <w:r><w:t> After</w:t></w:r>
            </w:p>"#,
            heading("Heading2", "Inner")
        ));
        let entries = build_outline(&xml, TocOptions::default())?;
        let texts: Vec<_> = entries.iter().map(|e| e.text.as_str()).collect();
        assert_eq!(texts, ["Before After", "Inner"]);
        Ok(())
    }

    #[test]
    fn namespace_runs_and_later_bookmarks_are_respected() -> Result<(), Error> {
        let xml = document(&format!(r#"
            <w:p><w:pPr><w:pStyle w:val="Heading1"/></w:pPr>
              <w:r><w:t> A &amp; </w:t></w:r>
              <w:hyperlink w:anchor="_Toc3"><w:r><w:t>東京</w:t><w:tab/><w:t>B</w:t></w:r></w:hyperlink>
              <w:del><w:r><w:t>deleted</w:t></w:r></w:del>
              <w:r><w:instrText>field</w:instrText></w:r>
            </w:p>
            {}
            <w:p><w:bookmarkStart w:id="1" w:name="_TOC2"/><w:bookmarkEnd w:id="1"/></w:p>"#,
            heading("Heading 1", "A &amp; 東京 B")
        )).replace("w:", "x:").replace("xmlns:w", "xmlns:x");
        let entries = build_outline(&xml, TocOptions::default())?;
        assert_eq!(entries, build_outline(&xml, TocOptions::default())?);
        let targets: Vec<_> = entries
            .iter()
            .map(|e| (e.text.as_str(), e.bookmark_id, e.anchor.as_str()))
            .collect();
        assert_eq!(
            targets,
            [("A & 東京 B", 4, "_Toc4"), ("A & 東京 B", 5, "_Toc5")]
        );
        Ok(())
    }

    #[test]
    fn outline_reserves_padded_names_and_later_field_targets() -> Result<(), Error> {
        let xml = document(&format!(
            r#"{}<w:p>
                <w:bookmarkStart w:id="20" w:name=" _TOC1 "/><w:bookmarkEnd w:id="20"/>
                <w:hyperlink w:anchor="  _Toc2 "/>
                <w:r><w:instrText> pageref "_ToC3" \h </w:instrText></w:r>
                <w:r><w:fldChar w:fldCharType="begin"/></w:r>
                <w:r><w:instrText> HYPERLINK \l "_To</w:instrText></w:r>
                <w:r><w:instrText>c4" </w:instrText></w:r>
                <w:r><w:fldChar w:fldCharType="end"/></w:r>
                <w:r><w:instrText> hyperlink "file.docx" \L _TOC5 </w:instrText></w:r>
                <w:r><w:instrText> HYPERLINK &quot;#_Toc6&quot; </w:instrText></w:r>
                <w:r><w:instrText> REF _Toc7 </w:instrText></w:r>
            </w:p>"#,
            heading("Heading1", "Title")
        ));
        let entries = build_outline(&xml, TocOptions::default())?;
        assert_eq!(entries.first().map(|e| e.anchor.as_str()), Some("_Toc7"));
        Ok(())
    }

    #[test]
    fn outline_reserves_dangling_simple_field_targets() -> Result<(), Error> {
        for code in [
            " PAGEREF _Toc1 ",
            r#"pageref &quot;_TOC1&quot; \h"#,
            r#"HYPERLINK \l _Toc1"#,
        ] {
            let xml = document(&format!(
                r#"{}<w:p><w:fldSimple w:instr="{code}"/></w:p>"#,
                heading("Heading1", "Title")
            ));
            let entries = build_outline(&xml, TocOptions::default())?;
            assert_eq!(entries.len(), 1);
            assert_eq!(entries[0].bookmark_id, 2);
            assert_eq!(entries[0].anchor, "_Toc2");
        }
        Ok(())
    }

    #[test]
    fn simple_field_instruction_limit_counts_bytes() -> Result<(), Error> {
        let field = |width: usize| {
            document(&format!(
                r#"<w:p><w:fldSimple w:instr="{:<width$}"/></w:p>{}"#,
                "PAGEREF _Toc1",
                heading("Heading1", "Title")
            ))
        };
        let entries = build_outline(&field(MAX_INSTRUCTION_BYTES), TocOptions::default())?;
        assert_eq!(entries[0].anchor, "_Toc2");
        assert_eq!(
            build_outline(&field(MAX_INSTRUCTION_BYTES + 1), TocOptions::default()),
            Err(Error::Limit("instruction"))
        );
        Ok(())
    }

    #[test]
    fn instruction_limit_counts_all_runs_of_a_field() -> Result<(), Error> {
        let field = |suffix: &str| {
            document(&format!(
                r#"{}<w:p><w:r><w:fldChar w:fldCharType="begin"/></w:r>
                    <w:r><w:instrText>{:<width$}</w:instrText></w:r>
                    <w:r><w:instrText>{suffix}</w:instrText></w:r>
                    <w:r><w:fldChar w:fldCharType="end"/></w:r></w:p>"#,
                heading("Heading1", "Title"),
                "PAGEREF",
                width = MAX_INSTRUCTION_BYTES.saturating_sub("_Toc1".len()),
            ))
        };
        let entries = build_outline(&field("_Toc1"), TocOptions::default())?;
        assert_eq!(entries.first().map(|e| e.anchor.as_str()), Some("_Toc2"));
        assert_eq!(
            build_outline(&field("_Toc12"), TocOptions::default()),
            Err(Error::Limit("instruction"))
        );
        Ok(())
    }

    #[test]
    fn depth_filter_precedes_entry_limit() -> Result<(), Error> {
        let body: String = (1..=9)
            .map(|i| heading(&format!("Heading{i}"), "Title"))
            .collect();
        let xml = document(&body);
        let all = build_outline(&xml, TocOptions::default())?;
        assert_eq!(all.len(), 9);
        assert_eq!(
            all.last().map(|e| e.section_number.as_str()),
            Some("1.1.1.1.1.1.1.1.1")
        );
        let options = TocOptions {
            max_depth: 2,
            max_entries: 2,
        };
        assert_eq!(build_outline(&xml, options)?.len(), 2);
        assert_eq!(
            build_outline(
                &xml,
                TocOptions {
                    max_depth: 3,
                    ..options
                }
            ),
            Err(Error::Limit("TOC entries"))
        );
        for max_depth in [0, 10] {
            assert_eq!(
                build_outline(
                    &xml,
                    TocOptions {
                        max_depth,
                        ..options
                    }
                ),
                Err(Error::Invalid("max depth"))
            );
        }
        Ok(())
    }

    fn references(markers: &str) -> String {
        document(&format!("<w:p><w:r>{markers}</w:r></w:p>"))
    }

    fn footnotes(notes: &str) -> String {
        format!(r#"<w:footnotes xmlns:w="{W}">{notes}</w:footnotes>"#)
    }

    #[test]
    fn interleaved_kinds_swaps_and_separators_round_trip() -> Result<(), Error> {
        let refs = |a, b, c| {
            references(&format!(
                "<w:footnoteReference w:id='{a}'/><w:endnoteReference w:id='{b}'/>\
                 <w:footnoteReference w:id='{c}'/>"
            ))
        };
        let feet = |a, b| {
            footnotes(&format!(
                r#"<w:footnote w:id="-1" w:type="separator"/>
            <w:footnote w:id="{a}"><w:p><w:r><w:t>note 1</w:t></w:r></w:p></w:footnote>
            <w:footnote w:type="continuationSeparator" w:id="0"/>
            <w:footnote w:id="{b}"/>"#
            ))
        };
        let ends = |id| {
            format!(
                r#"<x:endnotes xmlns:x="{W}"><x:endnote x:id="-1"/><x:endnote x:id="0"/><x:endnote x:id="{id}"/></x:endnotes>"#
            )
        };
        let plan = reindex_notes(&refs(2, 2, 1), Some(&feet(1, 2)), Some(&ends(2)))?;
        assert_eq!(plan.document_xml, refs(1, 1, 2));
        assert_eq!(plan.footnotes_xml, Some(feet(2, 1)));
        assert_eq!(plan.endnotes_xml, Some(ends(1)));
        let order: Vec<_> = plan
            .assignments
            .iter()
            .map(|a| (a.kind, a.old_id, a.new_id))
            .collect();
        assert_eq!(order, [(Footnote, 2, 1), (Endnote, 2, 1), (Footnote, 1, 2)]);

        let again = reindex_notes(
            &plan.document_xml,
            plan.footnotes_xml.as_deref(),
            plan.endnotes_xml.as_deref(),
        )?;
        assert_eq!(again.document_xml, plan.document_xml);
        assert_eq!(again.footnotes_xml, plan.footnotes_xml);
        assert_eq!(again.endnotes_xml, plan.endnotes_xml);
        assert!(again.assignments.iter().all(|a| a.old_id == a.new_id));
        Ok(())
    }

    #[test]
    fn sparse_ids_are_independent_of_xml_order_and_width() -> Result<(), Error> {
        let doc =
            references("<w:footnoteReference w:id='2147483647'/><w:footnoteReference w:id='42'/>");
        let notes = footnotes("<w:footnote w:id='42'/><w:footnote w:id='2147483647'/>");
        let plan = reindex_notes(&doc, Some(&notes), None)?;
        assert_eq!(
            plan.document_xml,
            references("<w:footnoteReference w:id='1'/><w:footnoteReference w:id='2'/>")
        );
        assert_eq!(
            plan.footnotes_xml,
            Some(footnotes("<w:footnote w:id='2'/><w:footnote w:id='1'/>"))
        );
        assert_eq!(plan.endnotes_xml, None);
        Ok(())
    }

    #[test]
    fn rejects_missing_or_duplicate_links_in_both_directions() {
        let marker = "<w:footnoteReference w:id='8'/>";
        let note = "<w:footnote w:id='8'/>";
        let doc = references(marker);
        let notes = footnotes(note);
        assert_eq!(
            reindex_notes(&doc, None, None),
            Err(Error::MissingDefinition(Footnote, 8))
        );
        assert_eq!(
            reindex_notes(&document(""), Some(&notes), None),
            Err(Error::OrphanDefinition(Footnote, 8))
        );
        assert_eq!(
            reindex_notes(&references(&marker.repeat(2)), Some(&notes), None),
            Err(Error::DuplicateReference(Footnote, 8))
        );
        assert_eq!(
            reindex_notes(&doc, Some(&footnotes(&note.repeat(2))), None),
            Err(Error::DuplicateDefinition(Footnote, 8))
        );
        let end = references("<w:endnoteReference w:id='8'/>");
        assert_eq!(
            reindex_notes(&end, None, None),
            Err(Error::MissingDefinition(Endnote, 8))
        );
    }

    #[test]
    fn reserved_duplicate_invalid_and_absent_ids_are_rejected() {
        for id in [-1, 0] {
            let doc = references(&format!("<w:endnoteReference w:id='{id}'/>"));
            assert_eq!(
                reindex_notes(&doc, None, None),
                Err(Error::ReservedReference(Endnote, id))
            );
            let notes = footnotes(&format!("<w:footnote w:id='{id}'/>").repeat(2));
            assert_eq!(
                reindex_notes(&document(""), Some(&notes), None),
                Err(Error::DuplicateDefinition(Footnote, id))
            );
        }
        for id in ["-2", "2147483648", "not-a-number"] {
            let doc = references(&format!("<w:footnoteReference w:id='{id}'/>"));
            assert_eq!(
                reindex_notes(&doc, None, None),
                Err(Error::InvalidId(Footnote))
            );
        }
        assert_eq!(
            reindex_notes(&references("<w:endnoteReference/>"), None, None),
            Err(Error::MissingId(Endnote))
        );
        let missing = footnotes("<w:footnote/>");
        assert_eq!(
            reindex_notes(&document(""), Some(&missing), None),
            Err(Error::MissingId(Footnote))
        );
    }

    #[test]
    fn own_note_marker_is_preserved_but_nested_references_are_invalid() -> Result<(), Error> {
        let doc = references("<w:footnoteReference w:id='7'/>");
        let notes = |id, marker| {
            footnotes(&format!(
                "<w:footnote w:id='{id}'><w:p><w:r>{marker}</w:r></w:p></w:footnote>"
            ))
        };
        let plan = reindex_notes(&doc, Some(&notes(7, "<w:footnoteRef/>")), None)?;
        assert_eq!(plan.footnotes_xml, Some(notes(1, "<w:footnoteRef/>")));
        let nested = notes(7, "<w:endnoteReference w:id='7'/>");
        assert_eq!(
            reindex_notes(&doc, Some(&nested), None),
            Err(Error::Invalid("nested note reference"))
        );
        Ok(())
    }

    #[test]
    fn requires_well_formed_parts_and_one_body() {
        for xml in ["<document/>", "<w:document", &document("</w:body><w:body>")] {
            assert!(build_outline(xml, TocOptions::default()).is_err());
            assert!(reindex_notes(xml, None, None).is_err());
        }
        assert!(reindex_notes(&document(""), None, Some(&footnotes(""))).is_err());
    }
}
