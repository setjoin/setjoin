use std::ops::Range;

use roxmltree::Node;

use super::xml::{append, parse, patch, Patch, MAX_ITEMS};
use super::{NoteKind, ReferenceError as Error, Result};
use crate::package::WML_NS as W;

pub(super) struct Anchor {
    pub kind: NoteKind,
    pub id: i32,
    pub value: Range<usize>,
    pub remove: Range<usize>,
    pub paragraph: usize,
}

pub(super) struct Field {
    pub tags: Vec<Tag>, // Empty only for BIBLIOGRAPHY.
    pub paragraph: usize,
    pub range: Range<usize>,
    pub result: Range<usize>,
    pub closing: String,
    pub text_slots: Vec<Range<usize>>,
}

pub(super) struct Tag {
    pub id: String,
    token: Range<usize>,
    switch: Option<Range<usize>>,
}

pub(super) fn run_text(n: &Node<'_, '_>) -> bool {
    n.tag_name().namespace() == Some(W)
        && matches!(n.tag_name().name(), "t" | "tab" | "br" | "cr")
        && n.parent().is_some_and(|r| r.has_tag_name((W, "r")))
}

#[derive(Default)]
pub(super) struct Body {
    pub paragraphs: Vec<Range<usize>>,
    pub anchors: Vec<Anchor>,
    pub fields: Vec<Field>,
}

pub(super) fn note_id(node: Node<'_, '_>) -> Result<(i32, Range<usize>)> {
    let attr = node
        .attribute_node((W, "id"))
        .ok_or(Error::Invalid("note id"))?;
    let id = attr
        .value()
        .parse()
        .map_err(|_| Error::Invalid("note id"))?;
    let range = attr.range_value();
    if node.document().input_text().get(range.clone()) != Some(attr.value()) {
        return Err(Error::Invalid("note id range"));
    }
    Ok((id, range))
}

fn run_whitespace(node: Node<'_, '_>) -> bool {
    node.is_text() && node.text().is_none_or(|s| s.trim().is_empty())
}

/// Moves and deletions share one contiguous span. Never guess where a custom
/// mark ends if it shares a text element with other characters.
fn marker_range(reference: Node<'_, '_>) -> Result<Range<usize>> {
    match reference.attribute((W, "customMarkFollows")) {
        None | Some("0" | "false" | "off") => return Ok(reference.range()),
        Some("1" | "true" | "on") => {}
        _ => return Err(Error::Invalid("custom note mark flag")),
    }
    let mark = reference
        .next_siblings()
        .skip(1)
        .find(|n| !run_whitespace(*n))
        .ok_or(Error::Invalid("missing custom note mark"))?;
    let text = mark.has_tag_name((W, "t"))
        && mark.children().all(|n| n.is_text())
        && mark.text().is_some_and(|s| s.chars().count() == 1);
    let symbol = mark.has_tag_name((W, "sym"))
        && !mark.has_children()
        && mark.attribute((W, "char")).is_some_and(|s| !s.is_empty());
    if !text && !symbol {
        return Err(Error::Unsupported("custom note mark"));
    }
    Ok(reference.range().start..mark.range().end)
}

fn paragraph_index(node: Node<'_, '_>, paragraphs: &[Range<usize>]) -> Result<usize> {
    let start = node.range().start;
    let index = paragraphs.partition_point(|p| p.end <= start);
    if !paragraphs.get(index).is_some_and(|p| p.contains(&start)) {
        return Err(Error::Unsupported("reference outside a body paragraph"));
    }
    Ok(index)
}

impl Body {
    pub fn scan(xml: &str) -> Result<Self> {
        let doc = parse(xml, W, "document")?;
        let root = doc.root_element();
        let mut bodies = root.children().filter(|n| n.has_tag_name((W, "body")));
        let body = bodies.next().ok_or(Error::Invalid("body"))?;
        if bodies.next().is_some() {
            return Err(Error::Invalid("multiple bodies"));
        }
        let mut out = Self::default();
        for p in body.children().filter(|n| n.has_tag_name((W, "p"))) {
            out.paragraphs.push(p.range());
        }
        let mut complex = None;
        let mut simple_end = 0;
        let mut remaining_tags = MAX_ITEMS;
        for n in body
            .descendants()
            .filter(|n| n.tag_name().namespace() == Some(W))
        {
            let name = n.tag_name().name();
            match name {
                "footnoteReference" | "endnoteReference" => {
                    if complex.is_some() || n.range().start < simple_end {
                        return Err(Error::Unsupported("note inside a field"));
                    }
                    let kind = if name == "footnoteReference" {
                        NoteKind::Footnote
                    } else {
                        NoteKind::Endnote
                    };
                    let (id, value) = note_id(n)?;
                    if id <= 0 {
                        return Err(Error::Invalid("reserved note reference"));
                    }
                    let run = n
                        .parent()
                        .filter(|r| r.has_tag_name((W, "r")))
                        .ok_or(Error::Invalid("note run"))?;
                    out.anchors.push(Anchor {
                        kind,
                        id,
                        value,
                        remove: marker_range(n)?,
                        paragraph: paragraph_index(run, &out.paragraphs)?,
                    });
                }
                "fldSimple" => {
                    if complex.is_some() || n.range().start < simple_end {
                        return Err(Error::Unsupported("nested fields"));
                    }
                    simple_end = n.range().end;
                    let code = n
                        .attribute((W, "instr"))
                        .ok_or(Error::Invalid("field instruction"))?;
                    if let Some(tags) = instruction(code, &mut remaining_tags)? {
                        let (result, closing) =
                            super::xml::replace_contents(xml, n, String::new())?;
                        out.fields.push(Field {
                            tags,
                            paragraph: paragraph_index(n, &out.paragraphs)?,
                            range: n.range(),
                            result,
                            closing,
                            text_slots: Vec::new(),
                        });
                    }
                }
                "fldChar" => {
                    if n.range().start < simple_end {
                        return Err(Error::Unsupported("nested fields"));
                    }
                    let run = n
                        .parent()
                        .filter(|r| r.has_tag_name((W, "r")))
                        .ok_or(Error::Invalid("field run"))?;
                    if run
                        .children()
                        .filter(Node::is_element)
                        .any(|child| child != n && !child.has_tag_name((W, "rPr")))
                    {
                        return Err(Error::Unsupported("field delimiter sharing a run"));
                    }
                    match n.attribute((W, "fldCharType")) {
                        Some("begin") if complex.is_none() => {
                            complex = Some((run.range().start, String::new(), None))
                        }
                        Some("separate") => {
                            let (_, _, separator) =
                                complex.as_mut().ok_or(Error::Invalid("field separator"))?;
                            if separator.replace(run.range().end).is_some() {
                                return Err(Error::Invalid("field separator"));
                            }
                        }
                        Some("end") => {
                            let (start, code, separator) =
                                complex.take().ok_or(Error::Invalid("field end"))?;
                            if let Some(tags) = instruction(&code, &mut remaining_tags)? {
                                let paragraph = paragraph_index(n, &out.paragraphs)?;
                                if start < out.paragraphs[paragraph].start {
                                    return Err(Error::Unsupported("multi-paragraph field"));
                                }
                                let result = separator
                                    .ok_or(Error::Invalid("missing field separator"))?
                                    ..run.range().start;
                                if result.start > result.end {
                                    return Err(Error::Invalid("field result"));
                                }
                                out.fields.push(Field {
                                    tags,
                                    paragraph,
                                    range: start..run.range().end,
                                    result,
                                    closing: String::new(),
                                    text_slots: Vec::new(),
                                });
                            }
                        }
                        _ => return Err(Error::Unsupported("nested or malformed field")),
                    }
                }
                "instrText" => {
                    if let Some((_, code, None)) = &mut complex {
                        code.push_str(n.text().unwrap_or_default());
                    } else {
                        return Err(Error::Invalid("field code"));
                    }
                }
                _ => {}
            }
            if out.anchors.len() + out.fields.len() > MAX_ITEMS {
                return Err(Error::Limit);
            }
        }
        if complex.is_some() {
            return Err(Error::Invalid("unterminated field"));
        }
        // Field results are disjoint and ordered. Keep runs and their properties,
        // bookmarks and comments intact when replacing the cached text.
        let mut slots = body
            .descendants()
            .filter(run_text)
            .map(|n| n.range())
            .peekable();
        for field in &mut out.fields {
            while slots.peek().is_some_and(|s| s.start < field.result.end) {
                if let Some(slot) = slots.next().filter(|s| s.start >= field.result.start) {
                    field.text_slots.push(slot);
                }
            }
        }
        Ok(out)
    }
}

pub(super) fn insert(xml: &str, paragraph: usize, markup: String) -> Result<Patch> {
    let doc = parse(xml, W, "document")?;
    let p = doc
        .root_element()
        .children()
        .find(|n| n.has_tag_name((W, "body")))
        .and_then(|body| {
            body.children()
                .filter(|n| n.has_tag_name((W, "p")))
                .nth(paragraph)
        })
        .ok_or(Error::Index)?;
    append(xml, p, markup)
}

/// Keep the original marker, its run properties and any custom attributes.
/// When sharing a run with text, move the reference and its mark together.
pub(super) fn move_marker(xml: &str, a: &Anchor, paragraph: usize) -> Result<Vec<Patch>> {
    let doc = parse(xml, W, "document")?;
    let marker = doc
        .descendants()
        .find(|n| n.is_element() && n.range().start == a.remove.start)
        .ok_or(Error::Index)?;
    if marker_range(marker)? != a.remove {
        return Err(Error::Index);
    }
    let run = marker.parent().ok_or(Error::Invalid("marker run"))?;
    let dest = doc
        .root_element()
        .children()
        .find(|n| n.has_tag_name((W, "body")))
        .and_then(|body| {
            body.children()
                .filter(|n| n.has_tag_name((W, "p")))
                .nth(paragraph)
        })
        .ok_or(Error::Index)?;
    let parent = run.parent().ok_or(Error::Invalid("marker parent"))?;
    if parent
        .namespaces()
        .any(|ns| dest.lookup_namespace_uri(ns.name()) != Some(ns.uri()))
        || parent.default_namespace() != dest.default_namespace()
    {
        return Err(Error::Unsupported("conflicting marker namespace bindings"));
    }
    let (remove, markup) = if run.children().all(|child| {
        a.remove.contains(&child.range().start)
            || child.has_tag_name((W, "rPr"))
            || run_whitespace(child)
    }) {
        (run.range(), xml[run.range()].to_owned())
    } else {
        let (open, name) =
            crate::model::opening_tag(&xml[run.range()]).ok_or(Error::Invalid("marker run"))?;
        let props = run
            .children()
            .find(|n| n.has_tag_name((W, "rPr")))
            .map_or("", |n| &xml[n.range()]);
        (
            a.remove.clone(),
            format!("{open}{props}{}</{name}>", &xml[a.remove.clone()]),
        )
    };
    Ok(vec![(remove, String::new()), append(xml, dest, markup)?])
}

pub(super) fn move_paragraph(xml: &str, body: &Body, from: usize, to: usize) -> Result<String> {
    let source = body.paragraphs.get(from).ok_or(Error::Index)?.clone();
    let dest = body.paragraphs.get(to).ok_or(Error::Index)?;
    let doc = parse(xml, W, "document")?;
    if doc
        .descendants()
        .any(|n| n.has_tag_name((W, "sectPr")) && source.contains(&n.range().start))
    {
        return Err(Error::Unsupported("moving a section boundary"));
    }
    let at = if from < to { dest.end } else { dest.start };
    // Moving both endpoints together is fine. Moving one past its partner
    // would put the end before the start, even across different wrappers.
    if from != to {
        let crossed = if from < to {
            source.end..at
        } else {
            at..source.start
        };
        let mut moved = std::collections::BTreeSet::new();
        for n in doc.descendants().filter(super::bookmark_marker) {
            if source.contains(&n.range().start) {
                moved.insert(super::bookmark_id(n).ok_or(Error::Invalid("bookmark id"))?);
            }
        }
        if !moved.is_empty()
            && doc.descendants().filter(super::bookmark_marker).any(|n| {
                crossed.contains(&n.range().start)
                    && super::bookmark_id(n).is_some_and(|id| moved.contains(&id))
            })
        {
            return Err(Error::Unsupported("moving across a bookmark endpoint"));
        }
    }
    patch(
        xml,
        vec![
            (at..at, xml[source.clone()].to_owned()),
            (source, String::new()),
        ],
    )
}

fn instruction(code: &str, remaining: &mut usize) -> Result<Option<Vec<Tag>>> {
    let mut offset = 0;
    let mut words = code.split_inclusive(char::is_whitespace).filter_map(|s| {
        let start = offset;
        offset += s.len();
        let word = s.trim_end();
        (!word.is_empty()).then_some((word, start..start + word.len()))
    });
    let Some((command, _)) = words.next() else {
        return Ok(None);
    };
    if command.eq_ignore_ascii_case("BIBLIOGRAPHY") {
        return Ok(Some(Vec::new()));
    }
    if !command.eq_ignore_ascii_case("CITATION") {
        return Ok(None);
    }
    if code.len() > 4096 {
        return Err(Error::Limit);
    }
    let mut tag = |s: Option<(&str, Range<usize>)>, switch| -> Result<Tag> {
        *remaining = remaining.checked_sub(1).ok_or(Error::Limit)?;
        let (raw, token) = s.ok_or(Error::Invalid("missing citation tag"))?;
        let id = raw
            .strip_prefix('"')
            .and_then(|s| s.strip_suffix('"'))
            .unwrap_or(raw);
        super::sources::check_tag(id)?;
        Ok(Tag {
            id: id.to_owned(),
            token,
            switch,
        })
    };
    let mut tags = vec![tag(words.next(), None)?];
    while let Some((word, range)) = words.next() {
        if word.eq_ignore_ascii_case(r"\m") {
            tags.push(tag(words.next(), Some(range))?);
        }
    }
    Ok(Some(tags))
}

/// Change just one occurrence. Removing the primary source promotes the first
/// additional tag while retaining the field's other switches.
pub(super) fn edit_citation(
    xml: &str,
    index: usize,
    replacement: Option<&str>,
) -> Result<Vec<Patch>> {
    let body = Body::scan(xml)?;
    let mut offset = 0;
    let field = body
        .fields
        .iter()
        .find(|field| {
            if index < offset + field.tags.len() {
                return true;
            }
            offset += field.tags.len();
            false
        })
        .ok_or(Error::Index)?;
    let tag = field.tags.get(index - offset).ok_or(Error::Index)?;
    let doc = parse(xml, W, "document")?;
    let mut changes = Vec::new();
    if let Some(id) = replacement {
        super::sources::check_tag(id)?;
        changes.push((tag.token.clone(), id.to_owned()));
    } else if let Some(switch) = &tag.switch {
        changes.push((switch.start..tag.token.end, String::new()));
    } else if let Some(next) = field.tags.get(1) {
        let switch = next
            .switch
            .as_ref()
            .ok_or(Error::Invalid("citation switch"))?;
        changes.push((tag.token.clone(), next.id.clone()));
        changes.push((switch.start..next.token.end, String::new()));
    } else {
        super::check_bookmark_deletion(doc.root_element(), field.range.clone())?;
        return Ok(vec![(field.range.clone(), String::new())]);
    }
    let mut nodes = doc
        .descendants()
        .filter(|n| n.is_element() && field.range.contains(&n.range().start));
    let first = nodes.next().ok_or(Error::Invalid("citation"))?;
    if first.has_tag_name((W, "fldSimple")) {
        let attr = first
            .attribute_node((W, "instr"))
            .ok_or(Error::Invalid("field instruction"))?;
        let mut escaped = String::new();
        crate::model::push_escaped_attr(&mut escaped, &patch(attr.value(), changes)?);
        return Ok(vec![(attr.range_value(), escaped)]);
    }
    let codes: Vec<_> = nodes.filter(|n| n.has_tag_name((W, "instrText"))).collect();
    let code: String = codes.iter().filter_map(Node::text).collect();
    let mut text = super::xml::escaped(&patch(&code, changes)?);
    codes
        .into_iter()
        .map(|n| super::xml::replace_contents(xml, n, std::mem::take(&mut text)))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::package::DOCUMENT_PART;
    use crate::references::{opc, ReferenceDocument, Snapshot};

    fn document(body: &str) -> String {
        format!(r#"<w:document xmlns:w="{W}"><w:body>{body}</w:body></w:document>"#)
    }

    #[test]
    fn custom_marks_move_and_delete_with_their_references() -> Result<()> {
        for (name, part, flag, mark) in [
            ("footnote", opc::FOOT, "1", "<w:t>*</w:t>"),
            (
                "endnote",
                opc::END,
                "true",
                r#" <w:t xml:space="preserve">&#x2020;</w:t>"#,
            ),
            (
                "footnote",
                opc::FOOT,
                "on",
                r#"<w:sym w:font="Symbol" w:char="F02A"/>"#,
            ),
        ] {
            let props = "<w:rPr><w:i/></w:rPr>";
            let marker = |id: i32| {
                format!(r#"<w:{name}Reference w:id="{id}" w:customMarkFollows="{flag}"/>{mark}"#)
            };
            let mut parts = opc::Parts::new();
            opc::put(
                &mut parts,
                DOCUMENT_PART,
                document(&format!(
                    "<w:p><w:r>{props}<w:t>left</w:t>{}<w:t>right</w:t></w:r></w:p><w:p/>",
                    marker(7)
                )),
            );
            opc::put(
                &mut parts,
                part,
                format!(r#"<w:{name}s xmlns:w="{W}"><w:{name} w:id="7"/></w:{name}s>"#),
            );
            let state = Snapshot::build(&mut parts, None, false)?;
            let mut doc = ReferenceDocument {
                original: Vec::new(),
                initial: parts.clone(),
                parts,
                state,
            };
            doc.move_note(0, 1)?;
            let source = format!("<w:p><w:r>{props}<w:t>left</w:t><w:t>right</w:t></w:r></w:p>");
            assert_eq!(
                opc::get(&doc.parts, DOCUMENT_PART)?,
                document(&format!(
                    "{source}<w:p><w:r>{props}{}</w:r></w:p>",
                    marker(1)
                ))
            );
            doc.delete_note(0)?;
            let xml = opc::get(&doc.parts, DOCUMENT_PART)?;
            assert!(xml.contains(&source));
            assert!(!xml.contains(mark.trim()) && !xml.contains("customMarkFollows"));
            assert!(doc.notes().is_empty());
        }
        Ok(())
    }

    #[test]
    fn ordinary_references_leave_following_text_alone() -> Result<()> {
        for flag in [
            "",
            r#" w:customMarkFollows="off""#,
            r#" w:customMarkFollows="0""#,
        ] {
            let reference = format!(r#"<w:footnoteReference w:id="7"{flag}/>"#);
            let xml = document(&format!("<w:p><w:r>{reference}<w:t>*</w:t></w:r></w:p>"));
            let body = Body::scan(&xml)?;
            assert_eq!(&xml[body.anchors[0].remove.clone()], reference);
        }
        Ok(())
    }

    #[test]
    fn custom_marks_never_consume_ambiguous_text_or_cross_runs() {
        for tail in [
            "<w:t>*prose</w:t>",
            "<w:tab/><w:t>*</w:t>",
            "</w:r><w:r><w:t>*</w:t>",
        ] {
            let xml = document(&format!(
                r#"<w:p><w:r><w:endnoteReference w:id="7" w:customMarkFollows="1"/>{tail}</w:r></w:p>"#
            ));
            assert!(Body::scan(&xml).is_err());
        }
    }
}
