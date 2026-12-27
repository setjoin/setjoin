use super::*;
use crate::model::{push_escaped_attr, push_escaped_text};

#[derive(Default)]
struct Pending {
    start: usize,
    depth: usize,
    instruction: String,
    separated: bool,
    locked: bool,
    dirty: bool,
    page_ref: String,
    entries: Vec<Entry>,
}

fn flag(n: Node<'_, '_>, key: &str) -> bool {
    attr(n, key).is_some_and(|v| !package::is_false_value(v))
}

pub(super) fn locked_marker(n: Node<'_, '_>) -> bool {
    n.has_tag_name((WML_NS, "fldChar"))
        && (flag(n, "fldLock")
            || child(n, "fldLock")
                .is_some_and(|lock| attr(lock, "val").is_none_or(|v| !package::is_false_value(v))))
}

fn append(code: &mut String, n: Node<'_, '_>) -> Result<()> {
    for part in n.children().filter(Node::is_text).filter_map(|t| t.text()) {
        if code.len() + part.len() > MAX_INSTRUCTION_BYTES {
            return Err(Error::Limit("instruction"));
        }
        code.push_str(part);
    }
    Ok(())
}

fn entry(p: Node<'_, '_>, paragraph: usize, reference: &str) -> Result<Option<Entry>> {
    let text = source::text(p);
    let link = child(p, "hyperlink");
    if text.is_empty() && link.is_none() && reference.is_empty() {
        return Ok(None);
    }
    let page_ref = if reference.is_empty() {
        None
    } else {
        let mut words = reference.split_whitespace();
        if !words
            .next()
            .is_some_and(|w| w.eq_ignore_ascii_case("PAGEREF"))
        {
            return Err(invalid(p, "unsupported nested field"));
        }
        words.next().map(|w| w.trim_matches('"').to_owned())
    };
    let (title, page) = text.rsplit_once('\t').unwrap_or((&text, ""));
    let level = child(p, "pPr")
        .and_then(|pr| val(pr, "pStyle"))
        .and_then(|s| s.strip_prefix("TOC"))
        .and_then(|n| n.trim().parse().ok())
        .filter(|n| (1..=9).contains(n));
    Ok(Some(Entry {
        paragraph,
        text: title.to_owned(),
        level,
        page_number: page.trim().parse().ok(),
        hyperlink: link.and_then(|l| attr(l, "anchor")).map(str::to_owned),
        page_ref,
    }))
}

/// Only complete, dedicated TOC paragraph ranges may be replaced. A lock
/// anywhere in the range (including a nested PAGEREF) protects the whole TOC.
pub(super) fn scan(paragraphs: &[Node<'_, '_>]) -> Result<Vec<Field>> {
    let mut fields = Vec::new();
    let mut pending = Pending::default();
    let mut count = 0;
    for (i, &p) in paragraphs.iter().enumerate() {
        let mut closed = false;
        let mut outside = false;
        pending.page_ref.clear();
        for n in p
            .descendants()
            .filter(|n| n.tag_name().namespace() == Some(WML_NS))
        {
            match n.tag_name().name() {
                "fldChar" => {
                    match attr(n, "fldCharType") {
                        Some("begin") if pending.depth == 0 && !outside && !closed => {
                            pending.start = i;
                            pending.depth = 1;
                            pending.dirty = flag(n, "dirty");
                        }
                        Some("begin") if pending.depth == 1 && pending.separated => {
                            pending.depth = 2
                        }
                        Some("separate") if pending.depth == 1 && !pending.separated => {
                            pending.separated = true
                        }
                        Some("separate") if pending.depth == 2 => {}
                        Some("end") if pending.depth == 2 => pending.depth = 1,
                        Some("end") if pending.depth == 1 => {
                            pending.depth = 0;
                            closed = true;
                        }
                        _ => return Err(invalid(n, "unbalanced or overlapping field")),
                    }
                    pending.locked |= locked_marker(n);
                }
                "instrText" => match pending.depth {
                    1 if !pending.separated => append(&mut pending.instruction, n)?,
                    2 => append(&mut pending.page_ref, n)?,
                    _ => return Err(invalid(n, "unexpected field instruction")),
                },
                "tab"
                    if !n
                        .parent()
                        .is_some_and(|parent| parent.has_tag_name((WML_NS, "r"))) => {}
                "t" | "tab" | "br" | "cr" | "hyperlink" | "bookmarkStart" | "bookmarkEnd"
                | "sectPr" => {
                    if pending.depth == 0 {
                        outside = true;
                    } else if !pending.separated
                        || matches!(
                            n.tag_name().name(),
                            "sectPr" | "bookmarkStart" | "bookmarkEnd"
                        )
                    {
                        return Err(invalid(n, "content inside TOC"));
                    }
                }
                _ => {}
            }
        }
        if pending.depth == 0 && !closed {
            continue;
        }
        if outside
            || pending.depth == 2
            || p.parent() != paragraphs[pending.start].parent()
            || (i > pending.start && p.prev_sibling_element() != Some(paragraphs[i - 1]))
        {
            return Err(invalid(
                p,
                "field must occupy consecutive dedicated paragraphs",
            ));
        }
        if pending.separated {
            if let Some(item) = entry(p, i, &pending.page_ref)? {
                count += 1;
                if count > MAX_ENTRIES {
                    return Err(Error::Limit("entries"));
                }
                pending.entries.push(item);
            }
        }
        if closed {
            if fields.len() >= MAX_FIELDS {
                return Err(Error::Limit("fields"));
            }
            fields.push(Field {
                instruction: Instruction::parse(&pending.instruction)?,
                locked: pending.locked,
                dirty: pending.dirty,
                paragraphs: pending.start..i + 1,
                entries: pending.entries,
            });
            pending = Pending::default();
        }
    }
    if pending.depth != 0 {
        return Err(invalid(paragraphs[pending.start], "unterminated field"));
    }
    Ok(fields)
}

pub(super) fn render(instruction: &Instruction, entries: &[(u8, &Heading)]) -> Result<String> {
    let mut out = String::new();
    for i in 0..entries.len().max(1) {
        out.push_str(&format!("<w:p xmlns:w=\"{WML_NS}\">"));
        if let Some((level, _)) = entries.get(i) {
            out.push_str(&format!("<w:pPr><w:pStyle w:val=\"TOC{level}\"/></w:pPr>"));
        }
        if i == 0 {
            out.push_str(r#"<w:r><w:fldChar w:fldCharType="begin" w:dirty="0"/></w:r><w:r><w:instrText xml:space="preserve">"#);
            push_escaped_text(&mut out, &instruction.code);
            out.push_str(r#"</w:instrText></w:r><w:r><w:fldChar w:fldCharType="separate"/></w:r>"#);
        }
        if let Some((_, heading)) = entries.get(i) {
            let anchor = heading.bookmark.as_deref().ok_or(Error::Instruction)?;
            if instruction.hyperlinks {
                out.push_str("<w:hyperlink w:anchor=\"");
                push_escaped_attr(&mut out, anchor);
                out.push_str("\">");
            }
            out.push_str(r#"<w:r><w:t xml:space="preserve">"#);
            push_escaped_text(&mut out, &heading.text);
            out.push_str(r#"</w:t><w:tab/></w:r><w:r><w:fldChar w:fldCharType="begin"/></w:r><w:r><w:instrText xml:space="preserve"> PAGEREF "#);
            push_escaped_text(&mut out, anchor);
            if instruction.hyperlinks {
                out.push_str(" \\h");
            }
            out.push_str(r#" </w:instrText></w:r><w:r><w:fldChar w:fldCharType="separate"/></w:r><w:r><w:t>"#);
            out.push_str(&heading.page_number.to_string());
            out.push_str(r#"</w:t></w:r><w:r><w:fldChar w:fldCharType="end"/></w:r>"#);
            if instruction.hyperlinks {
                out.push_str("</w:hyperlink>");
            }
        }
        if i + 1 >= entries.len() {
            out.push_str(r#"<w:r><w:fldChar w:fldCharType="end"/></w:r>"#);
        }
        out.push_str("</w:p>");
        if out.len() > MAX_XML_BYTES {
            return Err(Error::Limit("rendered XML"));
        }
    }
    Ok(out)
}
