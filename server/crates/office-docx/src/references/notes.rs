use std::collections::{BTreeMap, BTreeSet};

use roxmltree::Node;

use super::body::{note_id, Body};
use super::opc::{self, get, put, Parts};
use super::xml::{append, parse, patch, run_content, Patch, MAX_ITEMS};
use super::{ReferenceError as Error, Result};
use crate::package::WML_NS as W;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum NoteKind {
    Footnote,
    Endnote,
}

impl NoteKind {
    fn part(self) -> &'static str {
        match self {
            Self::Footnote => opc::FOOT,
            Self::Endnote => opc::END,
        }
    }

    fn name(self) -> &'static str {
        match self {
            Self::Footnote => "footnote",
            Self::Endnote => "endnote",
        }
    }

    pub(super) fn marker(self, id: i32) -> String {
        let name = self.name();
        format!(
            r#"<w:r xmlns:w="{W}"><w:rPr><w:vertAlign w:val="superscript"/></w:rPr><w:{name}Reference w:id="{id}"/></w:r>"#
        )
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Note {
    pub kind: NoteKind,
    /// Current XML identifier. Imported IDs can be sparse before the first update.
    pub id: i32,
    /// One-based reading order, counted separately for footnotes and endnotes.
    pub number: usize,
    pub paragraph: usize,
    pub text: String,
}

fn note_text(n: Node<'_, '_>) -> Result<String> {
    let mut text = String::new();
    let mut first = true;
    for node in n
        .descendants()
        .filter(|n| n.tag_name().namespace() == Some(W))
    {
        match node.tag_name().name() {
            "p" if first => first = false,
            "p" => text.push('\n'),
            "br" | "cr" if super::body::run_text(&node) => text.push('\n'),
            "tab" if super::body::run_text(&node) => text.push('\t'),
            "t" if super::body::run_text(&node) => text.push_str(node.text().unwrap_or_default()),
            "fldSimple" | "instrText" | "footnoteReference" | "endnoteReference" => {
                return Err(Error::Unsupported("nested note or field"))
            }
            _ => {}
        }
    }
    if text.len() > 64 * 1024 {
        return Err(Error::Limit);
    }
    Ok(text)
}

/// Resolve by original id before applying any permutation. Each slot receives
/// the entire corresponding raw note, including its formatting and extensions.
pub(super) fn resolve(
    parts: &mut Parts,
    body: &Body,
    removed: &BTreeSet<(NoteKind, i32)>,
    update: bool,
    edits: &mut Vec<Patch>,
) -> Result<Vec<Note>> {
    let mut notes = BTreeMap::new();
    for kind in [NoteKind::Footnote, NoteKind::Endnote] {
        let mut anchors = body.anchors.iter().filter(|a| a.kind == kind).peekable();
        let Some(xml) = parts.get(kind.part()) else {
            if anchors.peek().is_some() {
                return Err(Error::Invalid("missing note part"));
            }
            continue;
        };
        let doc = parse(xml, W, &format!("{}s", kind.name()))?;
        let mut by_id = BTreeMap::new();
        let mut slots = Vec::new();
        let mut changes = Vec::new();
        let mut seen = BTreeSet::new();
        for node in doc.root_element().children().filter(Node::is_element) {
            if !node.has_tag_name((W, kind.name())) {
                return Err(Error::Invalid("note element"));
            }
            let (id, value) = note_id(node)?;
            if id < -1 || !seen.insert(id) {
                return Err(Error::Invalid("duplicate or invalid note id"));
            }
            if matches!(id, -1 | 0) {
                continue;
            }
            if seen.len() > MAX_ITEMS + 2 {
                return Err(Error::Limit);
            }
            if node.attribute((W, "type")).is_some_and(|ty| ty != "normal") {
                return Err(Error::Unsupported("nonstandard separator id"));
            }
            if removed.contains(&(kind, id)) {
                changes.push((node.range(), String::new()));
            } else {
                slots.push(node.range());
                by_id.insert(id, (node, value));
            }
        }
        let mut ordered = Vec::new();
        for anchor in anchors {
            let (node, value) = by_id
                .remove(&anchor.id)
                .ok_or(Error::Invalid("missing or repeated note reference"))?;
            let number = ordered.len() + 1;
            notes.insert(
                (kind, anchor.id),
                Note {
                    kind,
                    paragraph: anchor.paragraph,
                    number,
                    text: note_text(node)?,
                    id: if update { number as i32 } else { anchor.id },
                },
            );
            ordered.push((node, value));
            if update && anchor.id != number as i32 {
                edits.push((anchor.value.clone(), number.to_string()));
            }
        }
        if update {
            // Preserve unanchored imported bodies after the active sequence.
            ordered.extend(by_id.into_values());
            for (index, (slot, (node, value))) in slots.into_iter().zip(ordered).enumerate() {
                let range = node.range();
                let raw = &xml[range.clone()];
                let local = value.start - range.start..value.end - range.start;
                changes.push((slot, patch(raw, vec![(local, (index + 1).to_string())])?));
            }
            let new_xml = patch(xml, changes)?;
            put(parts, kind.part(), new_xml);
        }
    }
    body.anchors
        .iter()
        .map(|a| {
            notes
                .remove(&(a.kind, a.id))
                .ok_or(Error::Invalid("note order"))
        })
        .collect()
}

fn text_run(text: &str) -> Result<String> {
    Ok(format!(
        r#"<w:r xmlns:w="{W}">{}</w:r>"#,
        run_content(text)?
    ))
}

pub(super) fn add(parts: &mut Parts, kind: NoteKind, text: &str) -> Result<i32> {
    let name = kind.name();
    let empty = format!(
        r#"<w:{name}s xmlns:w="{W}"><w:{name} w:type="separator" w:id="-1"><w:p><w:r><w:separator/></w:r></w:p></w:{name}><w:{name} w:type="continuationSeparator" w:id="0"><w:p><w:r><w:continuationSeparator/></w:r></w:p></w:{name}></w:{name}s>"#
    );
    let xml = parts.get(kind.part()).map_or(empty.as_str(), AsRef::as_ref);
    let doc = parse(xml, W, &format!("{name}s"))?;
    let root = doc.root_element();
    let mut ids = BTreeSet::new();
    for node in root.children().filter(Node::is_element) {
        ids.insert(note_id(node)?.0);
    }
    let id = (1..=MAX_ITEMS as i32)
        .find(|id| !ids.contains(id))
        .ok_or(Error::Limit)?;
    let run = text_run(text)?;
    let markup = format!(
        r#"<w:{name} xmlns:w="{W}" w:id="{id}"><w:p><w:r><w:rPr><w:vertAlign w:val="superscript"/></w:rPr><w:{name}Ref/></w:r>{run}</w:p></w:{name}>"#
    );
    let new_xml = patch(xml, vec![append(xml, root, markup)?])?;
    put(parts, kind.part(), new_xml);
    Ok(id)
}

pub(super) fn edit(parts: &mut Parts, note: &Note, text: &str) -> Result<()> {
    let kind = note.kind;
    let xml = get(parts, kind.part())?;
    let doc = parse(xml, W, &format!("{}s", kind.name()))?;
    let node = doc
        .root_element()
        .children()
        .find(|n| note_id(*n).is_ok_and(|(id, _)| id == note.id))
        .ok_or(Error::Index)?;
    // note_text projects the whole note, including table cells and wrapped
    // paragraphs. Only edit when one direct paragraph owns every text slot.
    let mut paragraphs = node.descendants().filter(|n| n.has_tag_name((W, "p")));
    let p = paragraphs.next().ok_or(Error::Invalid("note paragraph"))?;
    if p.parent() != Some(node) || paragraphs.next().is_some() {
        return Err(Error::Unsupported("multi-paragraph note replacement"));
    }
    let range = p.range();
    if node.descendants().any(|n| {
        n.has_tag_name((W, "tbl"))
            || (super::body::run_text(&n) && !range.contains(&n.range().start))
    }) {
        return Err(Error::Unsupported("nested note replacement"));
    }
    let mut edits = Vec::new();
    let mut slots = p.descendants().filter(super::body::run_text);
    if let Some(first) = slots.next() {
        edits.push((first.range(), run_content(text)?));
        edits.extend(slots.map(|n| (n.range(), String::new())));
    } else {
        edits.push(append(xml, p, text_run(text)?)?);
    }
    let new_xml = patch(xml, edits)?;
    put(parts, kind.part(), new_xml);
    Ok(())
}
