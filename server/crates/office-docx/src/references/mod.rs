//! B07 editable Word references. Open a DOCX with [ReferenceDocument::open].
//! Paragraphs are direct body paragraphs in XML order, starting at zero.
//! Notes and citations are indexed in reading order. Refresh indices after edits.
//! Each edit works on a private copy of the affected XML parts. An untouched
//! document saves byte-for-byte. No file, runtime or native Word integration.
//!
//! This slice supports continuous numbering, one Word source store in
//! customXml/item1.xml, single-paragraph simple or complex citation fields,
//! and a single bibliography field with line-separated results. Formatting
//! uses compact author/title/year templates. Pagination belongs to B02.
//! Each reference part is capped at 8 MiB, 160,000 XML nodes and depth 64.
//! There are at most 8,192 anchors and fields together, 8,192 citation tags
//! (including grouped occurrences), and 8,192 sources. Each note can contain
//! 64 KiB of text. Unresolved tags stay in the field and in [MissingSource].

#![forbid(unsafe_code)]

mod body;
mod notes;
mod opc;
mod sources;
mod xml;

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use crate::package::{is_false_value, DOCUMENT_PART, WML_NS as W};
use body::Body;
use opc::{get, put, Parts};
use xml::{parse, patch, push, run_content, Patch};

pub use notes::{Note, NoteKind};
pub use sources::{CitationStyle, Source};

type Result<T> = std::result::Result<T, ReferenceError>;

#[derive(Debug)]
pub enum ReferenceError {
    Open(crate::OpenError),
    Zip(zip::result::ZipError),
    Io(std::io::Error),
    Invalid(&'static str),
    Unsupported(&'static str),
    Index,
    Limit,
}

impl From<zip::result::ZipError> for ReferenceError {
    fn from(error: zip::result::ZipError) -> Self {
        Self::Zip(error)
    }
}
impl From<std::io::Error> for ReferenceError {
    fn from(error: std::io::Error) -> Self {
        Self::Io(error)
    }
}
impl fmt::Display for ReferenceError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Open(e) => e.fmt(f),
            Self::Zip(e) => e.fmt(f),
            Self::Io(e) => e.fmt(f),
            Self::Invalid(what) => write!(f, "Invalid DOCX {what}"),
            Self::Unsupported(what) => write!(f, "Unsupported DOCX {what}"),
            Self::Index => f.write_str("Unknown reference, source or paragraph"),
            Self::Limit => f.write_str("DOCX reference resource limit exceeded"),
        }
    }
}
impl std::error::Error for ReferenceError {}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Citation {
    pub paragraph: usize,
    pub source_id: String,
    pub display: String,
}

/// One diagnostic per unresolved tag occurrence, including repeated tags.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MissingSource {
    pub citation: usize,
    pub paragraph: usize,
    pub source_id: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BibliographyEntry {
    pub source_id: String,
    pub display: String,
}

#[derive(Default)]
struct Snapshot {
    notes: Vec<Note>,
    style: CitationStyle,
    sources: BTreeMap<String, Source>,
    citations: Vec<Citation>,
    bibliography: Vec<BibliographyEntry>,
    diagnostics: Vec<MissingSource>,
}

// Body::scan starts a simple field at fldSimple and a complex field at
// the run containing its begin marker. Match those offsets in one pass.
fn locked_field_starts(xml: &str) -> Result<BTreeSet<usize>> {
    let doc = parse(xml, W, "document")?;
    let mut locked = BTreeSet::new();
    for node in doc.descendants().filter(|n| {
        n.attribute((W, "fldLock"))
            .is_some_and(|value| !is_false_value(value))
    }) {
        if node.has_tag_name((W, "fldSimple")) {
            locked.insert(node.range().start);
        } else if node.has_tag_name((W, "fldChar"))
            && node.attribute((W, "fldCharType")) == Some("begin")
        {
            let run = node.parent().ok_or(ReferenceError::Invalid("field run"))?;
            locked.insert(run.range().start);
        }
    }
    Ok(locked)
}

impl Snapshot {
    fn fields(
        &mut self,
        body: &Body,
        xml: &str,
        update: bool,
        edits: &mut Vec<Patch>,
    ) -> Result<()> {
        let locked = if update && !body.fields.is_empty() {
            locked_field_starts(xml)?
        } else {
            BTreeSet::new()
        };
        // Locked citations still contribute to numbering and diagnostics.
        let refresh = |field: &body::Field| update && !locked.contains(&field.range.start);
        let mut labels = BTreeMap::new();
        let mut bibliography = None;
        let mut remaining = xml::MAX_XML;
        for field in &body.fields {
            if field.tags.is_empty() {
                if bibliography.replace(field).is_some() {
                    return Err(ReferenceError::Unsupported("multiple bibliographies"));
                }
                continue;
            }
            let mut result = String::new();
            for tag in &field.tags {
                let id = &tag.id;
                let citation = self.citations.len();
                let display = if let Some(source) = self.sources.get(id) {
                    let next = labels.len() + 1;
                    labels
                        .entry(id)
                        .or_insert_with(|| {
                            let (label, display) = self.style.format(source, next);
                            self.bibliography.push(BibliographyEntry {
                                source_id: id.clone(),
                                display,
                            });
                            label
                        })
                        .clone()
                } else {
                    self.diagnostics.push(MissingSource {
                        citation,
                        paragraph: field.paragraph,
                        source_id: id.clone(),
                    });
                    format!("[Missing source: {id}]")
                };
                if !result.is_empty() {
                    result.push_str("; ");
                }
                remaining = remaining
                    .checked_sub(display.len())
                    .ok_or(ReferenceError::Limit)?;
                result.push_str(&display);
                self.citations.push(Citation {
                    paragraph: field.paragraph,
                    source_id: id.clone(),
                    display,
                });
            }
            if refresh(field) {
                cache(field, &[&result], edits, &mut remaining)?;
            }
        }
        if self.style != CitationStyle::Ieee {
            self.bibliography.sort_by_key(|entry| {
                let s = &self.sources[&entry.source_id];
                (&s.author, &s.year, &s.title, &s.id)
            });
        }
        if let Some(field) = bibliography.filter(|field| refresh(field)) {
            let lines: Vec<_> = self
                .bibliography
                .iter()
                .map(|e| e.display.as_str())
                .collect();
            cache(field, &lines, edits, &mut remaining)?;
        }
        Ok(())
    }

    fn build(parts: &mut Parts, prior: Option<&[Note]>, refresh_fields: bool) -> Result<Self> {
        let body = Body::scan(get(parts, DOCUMENT_PART)?)?;
        let mut edits = Vec::new();
        let mut removed = BTreeSet::new();
        if let Some(previous) = prior {
            removed.extend(previous.iter().map(|n| (n.kind, n.id)));
            for anchor in &body.anchors {
                removed.remove(&(anchor.kind, anchor.id));
            }
        }
        let notes = notes::resolve(parts, &body, &removed, prior.is_some(), &mut edits)?;
        let (style, sources) = sources::read(parts)?;
        let mut snapshot = Self {
            notes,
            style,
            sources,
            ..Default::default()
        };
        let xml = get(parts, DOCUMENT_PART)?;
        snapshot.fields(&body, xml, refresh_fields, &mut edits)?;
        if !edits.is_empty() {
            edit_body(parts, edits)?;
            // Reapply the same parsing limits to the rendered result.
            Body::scan(get(parts, DOCUMENT_PART)?)?;
        }
        Ok(snapshot)
    }
}

fn cache(
    field: &body::Field,
    lines: &[&str],
    edits: &mut Vec<Patch>,
    remaining: &mut usize,
) -> Result<()> {
    let mut run = String::new();
    let mut slots = field.text_slots.iter();
    let first = slots.next();
    if first.is_none() {
        run.push_str(&format!(r#"<w:r xmlns:w="{W}">"#));
    }
    for (i, line) in lines.iter().enumerate() {
        if i > 0 {
            push(&mut run, &run_content("\n")?)?;
        }
        push(&mut run, &run_content(line)?)?;
    }
    if lines.is_empty() {
        push(&mut run, &run_content("")?)?;
    }
    if first.is_none() {
        push(&mut run, "</w:r>")?;
    }
    *remaining = remaining
        .checked_sub(run.len())
        .ok_or(ReferenceError::Limit)?;
    if !field.closing.is_empty() {
        // Originally self-closing fldSimple, expanded by replace_contents.
        let at = field
            .closing
            .rfind("</")
            .ok_or(ReferenceError::Invalid("field close"))?;
        run = patch(&field.closing, vec![(at..at, run)])?;
    }
    if let Some(first) = first {
        edits.push((first.clone(), run));
        edits.extend(slots.map(|slot| (slot.clone(), String::new())));
    } else if field.closing.is_empty() {
        let at = field.result.end;
        edits.push((at..at, run));
    } else {
        edits.push((field.result.clone(), run));
    }
    Ok(())
}

fn edit_body(parts: &mut Parts, edits: Vec<Patch>) -> Result<()> {
    let xml = patch(get(parts, DOCUMENT_PART)?, edits)?;
    put(parts, DOCUMENT_PART, xml);
    Ok(())
}

// Match by decimal ID across wrappers, including alternate prefixes and
// leading zeroes. A paragraph inside an unrelated span can still be deleted.
fn check_bookmark_deletion(
    body: roxmltree::Node<'_, '_>,
    paragraph: roxmltree::Node<'_, '_>,
) -> Result<()> {
    let marker = |n: &roxmltree::Node<'_, '_>| {
        n.has_tag_name((W, "bookmarkStart")) || n.has_tag_name((W, "bookmarkEnd"))
    };
    let id = |n: roxmltree::Node<'_, '_>| {
        n.attribute((W, "id"))
            .and_then(|v| v.trim().parse::<i64>().ok())
    };
    let mut starts = BTreeSet::new();
    let mut open = BTreeSet::new();
    for n in paragraph.descendants().filter(marker) {
        let key = id(n).ok_or(ReferenceError::Invalid("bookmark id"))?;
        if n.has_tag_name((W, "bookmarkStart")) {
            if !starts.insert(key) {
                return Err(ReferenceError::Invalid("duplicate bookmark start"));
            }
            open.insert(key);
        } else if !open.remove(&key) {
            return Err(ReferenceError::Unsupported("deleting a partial bookmark"));
        }
    }
    if !open.is_empty() {
        return Err(ReferenceError::Unsupported("deleting a partial bookmark"));
    }
    // A contained pair with a reused ID elsewhere is ambiguous.
    let range = paragraph.range();
    if !starts.is_empty()
        && body.descendants().filter(marker).any(|n| {
            !range.contains(&n.range().start) && id(n).is_some_and(|key| starts.contains(&key))
        })
    {
        return Err(ReferenceError::Invalid("duplicate bookmark id"));
    }
    Ok(())
}

/// In-memory, independent-copy DOCX editor. No edits are committed on error.
pub struct ReferenceDocument {
    original: Vec<u8>,
    initial: Parts,
    parts: Parts,
    state: Snapshot,
}

impl ReferenceDocument {
    pub fn open(bytes: &[u8]) -> Result<Self> {
        let mut parts = opc::open(bytes)?;
        let state = Snapshot::build(&mut parts, None, false)?;
        Ok(Self {
            original: bytes.to_vec(),
            initial: parts.clone(),
            parts,
            state,
        })
    }

    pub fn save(&self) -> Result<Vec<u8>> {
        opc::save(&self.original, &self.initial, self.parts.clone())
    }

    pub fn notes(&self) -> &[Note] {
        &self.state.notes
    }
    pub fn sources(&self) -> &BTreeMap<String, Source> {
        &self.state.sources
    }
    pub fn citations(&self) -> &[Citation] {
        &self.state.citations
    }
    pub fn style(&self) -> CitationStyle {
        self.state.style
    }
    pub fn bibliography(&self) -> &[BibliographyEntry] {
        &self.state.bibliography
    }
    pub fn diagnostics(&self) -> &[MissingSource] {
        &self.state.diagnostics
    }

    fn apply(
        &mut self,
        refresh_fields: bool,
        change: impl FnOnce(&mut Parts) -> Result<()>,
    ) -> Result<()> {
        let mut parts = self.parts.clone();
        change(&mut parts)?;
        let state = Snapshot::build(&mut parts, Some(self.notes()), refresh_fields)?;
        self.parts = parts;
        self.state = state;
        Ok(())
    }

    /// Recompute both note sequences and regenerate unlocked reference field results.
    pub fn update_all(&mut self) -> Result<()> {
        self.apply(true, |_| Ok(()))
    }

    /// Append a note marker to a paragraph, creating its part if necessary.
    pub fn insert_note(&mut self, paragraph: usize, kind: NoteKind, text: &str) -> Result<()> {
        self.apply(false, |parts| {
            let id = notes::add(parts, kind, text)?;
            let insert = body::insert(get(parts, DOCUMENT_PART)?, paragraph, kind.marker(id))?;
            edit_body(parts, vec![insert])
        })
    }

    /// Replace the complete text of a note with one direct paragraph.
    pub fn set_note_text(&mut self, index: usize, text: &str) -> Result<()> {
        let note = self
            .notes()
            .get(index)
            .ok_or(ReferenceError::Index)?
            .clone();
        self.apply(false, |parts| notes::edit(parts, &note, text))
    }

    pub fn move_note(&mut self, index: usize, paragraph: usize) -> Result<()> {
        self.apply(false, |parts| {
            let xml = get(parts, DOCUMENT_PART)?;
            let body = Body::scan(xml)?;
            let a = body.anchors.get(index).ok_or(ReferenceError::Index)?;
            let edits = body::move_marker(xml, a, paragraph)?;
            edit_body(parts, edits)
        })
    }

    pub fn delete_note(&mut self, index: usize) -> Result<()> {
        self.apply(false, |parts| {
            let body = Body::scan(get(parts, DOCUMENT_PART)?)?;
            let a = body.anchors.get(index).ok_or(ReferenceError::Index)?;
            edit_body(parts, vec![(a.remove.clone(), String::new())])
        })
    }

    /// Move a paragraph to its final zero-based index across page or section breaks.
    pub fn move_paragraph(&mut self, from: usize, to: usize) -> Result<()> {
        self.apply(true, |parts| {
            let xml = get(parts, DOCUMENT_PART)?;
            let moved = body::move_paragraph(xml, &Body::scan(xml)?, from, to)?;
            put(parts, DOCUMENT_PART, moved);
            Ok(())
        })
    }

    /// Delete a body paragraph unless it contains a section boundary or
    /// would leave one end of a bookmark behind.
    pub fn delete_paragraph(&mut self, paragraph: usize) -> Result<()> {
        self.apply(true, |parts| {
            let doc = parse(get(parts, DOCUMENT_PART)?, W, "document")?;
            let body = doc
                .root_element()
                .children()
                .find(|n| n.has_tag_name((W, "body")))
                .ok_or(ReferenceError::Invalid("body"))?;
            let p = body
                .children()
                .filter(|n| n.has_tag_name((W, "p")))
                .nth(paragraph)
                .ok_or(ReferenceError::Index)?;
            if p.descendants().any(|n| n.has_tag_name((W, "sectPr"))) {
                return Err(ReferenceError::Unsupported("deleting a section boundary"));
            }
            check_bookmark_deletion(body, p)?;
            edit_body(parts, vec![(p.range(), String::new())])
        })
    }

    pub fn set_style(&mut self, style: CitationStyle) -> Result<()> {
        self.apply(true, |parts| sources::style(parts, style))
    }

    pub fn upsert_source(&mut self, source: &Source) -> Result<()> {
        self.apply(true, |parts| {
            sources::change(parts, &source.id, Some(source))
        })
    }

    /// Retain every referencing field and report its unresolved tag.
    pub fn remove_source(&mut self, id: &str) -> Result<()> {
        self.apply(true, |parts| sources::change(parts, id, None))
    }

    pub fn insert_citation(&mut self, paragraph: usize, id: &str) -> Result<()> {
        sources::check_tag(id)?;
        self.apply(true, |parts| {
            let mut tag = String::new();
            crate::model::push_escaped_attr(&mut tag, id);
            let field =
                format!(r#"<w:fldSimple xmlns:w="{W}" w:instr=" CITATION {tag} "></w:fldSimple>"#);
            let insert = body::insert(get(parts, DOCUMENT_PART)?, paragraph, field)?;
            edit_body(parts, vec![insert])
        })
    }

    /// Retarget one citation, including a single member of a grouped field.
    pub fn set_citation_source(&mut self, index: usize, id: &str) -> Result<()> {
        self.apply(true, |parts| {
            let edits = body::edit_citation(get(parts, DOCUMENT_PART)?, index, Some(id))?;
            edit_body(parts, edits)
        })
    }

    pub fn delete_citation(&mut self, index: usize) -> Result<()> {
        self.apply(true, |parts| {
            let edits = body::edit_citation(get(parts, DOCUMENT_PART)?, index, None)?;
            edit_body(parts, edits)
        })
    }

    /// Add a bibliography before the final section properties, or refresh it if unlocked.
    pub fn insert_bibliography(&mut self) -> Result<()> {
        self.apply(true, |parts| {
            let xml = get(parts, DOCUMENT_PART)?;
            if Body::scan(xml)?.fields.iter().any(|f| f.tags.is_empty()) {
                return Ok(());
            }
            let doc = parse(xml, W, "document")?;
            let body = doc
                .root_element()
                .children()
                .find(|n| n.has_tag_name((W, "body")))
                .ok_or(ReferenceError::Invalid("body"))?;
            let markup = format!(
                r#"<w:p xmlns:w="{W}"><w:fldSimple w:instr=" BIBLIOGRAPHY "></w:fldSimple></w:p>"#
            );
            let edit =
                if let Some(section) = body.children().find(|n| n.has_tag_name((W, "sectPr"))) {
                    let at = section.range().start;
                    (at..at, markup)
                } else {
                    xml::append(xml, body, markup)?
                };
            edit_body(parts, vec![edit])
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn document(body: &str) -> Result<ReferenceDocument> {
        let mut parts = Parts::new();
        put(
            &mut parts,
            DOCUMENT_PART,
            format!(
                r#"<w:document xmlns:w="{W}" xmlns:x="{W}"><w:body>{body}</w:body></w:document>"#
            ),
        );
        let state = Snapshot::build(&mut parts, None, false)?;
        Ok(ReferenceDocument {
            original: Vec::new(),
            initial: parts.clone(),
            parts,
            state,
        })
    }

    #[test]
    fn refresh_preserves_locked_results_but_still_resolves_their_sources() -> Result<()> {
        for (simple, complex) in [
            ("CITATION a", "BIBLIOGRAPHY"),
            ("BIBLIOGRAPHY", "CITATION a"),
        ] {
            let locked = format!(
                r#"<w:fldSimple w:instr="{simple}" w:fldLock="1">
                    <w:r><w:t>Manual</w:t><w:tab/><w:t>result</w:t></w:r>
                </w:fldSimple>
                <w:r><w:rPr><w:b/></w:rPr><x:fldChar x:fldCharType="begin" x:fldLock="on"/></w:r>
                <w:r><w:instrText>{complex}</w:instrText></w:r>
                <w:r><w:fldChar w:fldCharType="separate"/></w:r>
                <w:r><w:t>Retained</w:t></w:r>
                <w:r><w:fldChar w:fldCharType="end"/></w:r>"#
            );
            let mut doc = document(&format!(
                r#"<w:p>{locked}<w:fldSimple w:instr="CITATION b" w:fldLock="0"/></w:p>"#
            ))?;
            doc.update_all()?;
            let xml = get(&doc.parts, DOCUMENT_PART)?;
            assert!(xml.contains(&locked));
            assert!(xml.contains("[Missing source: b]"));
            assert_eq!(doc.diagnostics().len(), 2);

            doc.upsert_source(&Source {
                id: "a".into(),
                author: "Li".into(),
                title: "Atlas".into(),
                year: "2025".into(),
            })?;
            assert!(get(&doc.parts, DOCUMENT_PART)?.contains(&locked));
            assert_eq!(doc.bibliography()[0].source_id, "a");
            assert_eq!(doc.diagnostics().len(), 1);

            let unlocked = get(&doc.parts, DOCUMENT_PART)?
                .replace(r#"w:fldLock="1""#, r#"w:fldLock="false""#)
                .replace(r#"x:fldLock="on""#, r#"x:fldLock="off""#);
            put(&mut doc.parts, DOCUMENT_PART, unlocked);
            doc.update_all()?;
            let xml = get(&doc.parts, DOCUMENT_PART)?;
            assert!(xml.contains("(Li, 2025)"));
            assert!(xml.contains("Li. (2025). Atlas."));
            assert!(!xml.contains("Manual") && !xml.contains("Retained"));
        }
        Ok(())
    }

    #[test]
    fn paragraph_deletion_rejects_section_boundaries_atomically() -> Result<()> {
        let boundary = r#"<w:p><w:pPr><x:sectPr><w:pgSz w:w="12240" w:h="15840"/>
            <w:pgNumType w:start="7"/></x:sectPr></w:pPr><w:r><w:t>First</w:t></w:r></w:p>"#;
        let mut doc = document(&format!(
            "{boundary}<w:p><w:r><w:t>Second</w:t></w:r></w:p><w:sectPr/>"
        ))?;
        assert!(matches!(
            doc.delete_paragraph(0),
            Err(ReferenceError::Unsupported("deleting a section boundary"))
        ));
        assert_eq!(doc.parts, doc.initial);
        doc.delete_paragraph(1)?;
        let xml = get(&doc.parts, DOCUMENT_PART)?;
        assert!(xml.contains(&format!("{boundary}<w:sectPr/>")));
        assert!(!xml.contains("Second"));
        Ok(())
    }
}
