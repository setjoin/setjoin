use super::*;
use crate::model::{push_escaped_attr, push_escaped_text};

#[derive(Default)]
struct Pending {
    start: usize,
    depth: usize,
    instruction: String,
    separated: bool,
    preserve: bool,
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

// These outer fields keep their original XML and cached text. Classify only
// after joining all instruction runs, never by a prefix or a TOC parse error.
fn preserve_outer(code: &str) -> bool {
    let Some(name) = code.split_whitespace().next() else {
        return false;
    };
    ["DATE", "REF", "SEQ"]
        .iter()
        .any(|kind| name.eq_ignore_ascii_case(kind))
        && !code
            .chars()
            .any(|c| c.is_control() && !matches!(c, '\t' | '\n'))
}

pub(super) fn visible_link(node: Node<'_, '_>, hidden: &source::HiddenRuns) -> bool {
    node.has_tag_name((WML_NS, "hyperlink"))
        && node.children().any(|run| {
            run.has_tag_name((WML_NS, "r"))
                && !hidden.contains(&run.range().start)
                && run.children().any(|n| {
                    n.tag_name().namespace() == Some(WML_NS)
                        && matches!(n.tag_name().name(), "t" | "tab" | "br" | "cr")
                })
        })
}

fn entry(
    p: Node<'_, '_>,
    paragraph: usize,
    reference: &str,
    hidden: &source::HiddenRuns,
) -> Result<Option<Entry>> {
    let text = source::text(p, hidden);
    let link = p.children().find(|node| visible_link(*node, hidden));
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
pub(super) fn scan(paragraphs: &[Node<'_, '_>], hidden: &source::HiddenRuns) -> Result<Vec<Field>> {
    let mut fields = Vec::new();
    let mut pending = Pending::default();
    let mut count = 0;
    for (i, &p) in paragraphs.iter().enumerate() {
        if pending.depth != 0
            && (p.parent() != paragraphs[pending.start].parent()
                || p.prev_sibling_element() != Some(paragraphs[i - 1]))
        {
            return Err(invalid(
                p,
                "field must occupy consecutive dedicated paragraphs",
            ));
        }
        let mut closed = false;
        let mut outside = false;
        // A nested PAGEREF must open and close in this paragraph. Its
        // optional result separator is independent of the outer TOC's.
        let mut page_separated = false;
        pending.page_ref.clear();
        for n in p
            .descendants()
            .filter(|n| n.tag_name().namespace() == Some(WML_NS))
        {
            match n.tag_name().name() {
                "fldChar" => {
                    let marker = attr(n, "fldCharType");
                    if pending.depth == 1
                        && !pending.separated
                        && matches!(marker, Some("separate" | "end"))
                    {
                        pending.preserve = preserve_outer(&pending.instruction);
                    }
                    match marker {
                        Some("begin") if pending.depth == 0 && !closed => {
                            pending.start = i;
                            pending.depth = 1;
                            pending.dirty = flag(n, "dirty");
                        }
                        Some("begin") if pending.depth == 1 && pending.separated => {
                            // Never append a sibling instruction to a PAGEREF.
                            if pending.preserve || !pending.page_ref.is_empty() {
                                return Err(invalid(n, "unsupported nested field"));
                            }
                            pending.depth = 2;
                        }
                        Some("separate") if pending.depth == 1 && !pending.separated => {
                            pending.separated = true
                        }
                        Some("separate") if pending.depth == 2 && !page_separated => {
                            page_separated = true
                        }
                        Some("end") if pending.depth == 2 && !pending.page_ref.is_empty() => {
                            pending.depth = 1
                        }
                        Some("end") if pending.depth == 1 && pending.preserve => {
                            // A later TOC must never replace this paragraph, even
                            // if the preserved field has no visible result.
                            outside = true;
                            pending = Pending::default();
                            continue;
                        }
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
                    2 if !page_separated => append(&mut pending.page_ref, n)?,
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
                        || (pending.depth == 2 && !page_separated)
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
        if (pending.depth == 0 && !closed) || pending.preserve {
            continue;
        }
        if outside || pending.depth == 2 {
            return Err(invalid(
                p,
                "field must occupy consecutive dedicated paragraphs",
            ));
        }
        if pending.separated {
            if let Some(item) = entry(p, i, &pending.page_ref, hidden)? {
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

#[cfg(test)]
mod tests {
    use super::*;

    fn input(body: &str) -> Input {
        Input {
            xml: format!("<w:document xmlns:w='{WML_NS}'><w:body>{body}</w:body></w:document>"),
            styles: source::Styles::default(),
        }
    }

    fn field(code: &str, cached: &str) -> String {
        format!(
            "<w:r><w:fldChar w:fldCharType='begin'/></w:r>\
             <w:r><w:instrText>{code}</w:instrText></w:r>\
             <w:r><w:fldChar w:fldCharType='separate'/></w:r>{cached}\
             <w:r><w:fldChar w:fldCharType='end'/></w:r>"
        )
    }

    #[test]
    fn refresh_preserves_standalone_and_inline_fields_and_their_caches() -> Result<()> {
        let date = field(
            r#" dA</w:instrText></w:r><w:r><w:instrText>Te \@ "yyyy" "#,
            "<w:r><w:t>2025</w:t></w:r>",
        )
        .replace("'begin'", "'begin' w:fldLock='1' w:dirty='1'");
        let toc = field(" TOC ", "<w:r><w:t>Old</w:t></w:r>");
        let reference = field(r"REF Target \h", "<w:r><w:t>Appendix</w:t></w:r>");
        let sequence = field(r"SEQ Figure \* ARABIC", "<w:r><w:t>7</w:t></w:r>");
        let inline = format!(
            "<w:p><w:r><w:t>See </w:t></w:r>{reference}<w:r><w:t> Fig. </w:t></w:r>{sequence}</w:p>"
        );
        let mut doc = input(&format!(
            "<w:p>{date}</w:p><w:p>{toc}</w:p>{inline}\
             <w:p><w:pPr><w:pStyle w:val='Heading1'/></w:pPr><w:r><w:t>New</w:t></w:r></w:p>"
        ));
        let engine = Engine::default();
        let (before, _) = engine.pass(&doc, false)?;
        assert_eq!(before.fields.len(), 1);
        let field = &before.fields[0];
        assert_eq!(field.paragraphs, 1..2);
        assert!(!field.locked && !field.dirty);
        assert_eq!(field.entries[0].text, "Old");

        doc.xml = engine.pass(&doc, true)?.1;
        assert!(doc.xml.contains(&date));
        assert!(doc.xml.contains(&inline));
        let (after, next) = engine.pass(&doc, true)?;
        assert_eq!(next, doc.xml);
        assert_eq!(after.fields.len(), 1);
        assert_eq!(after.fields[0].entries[0].text, "New");
        assert!(after.diagnostics.is_empty());
        Ok(())
    }

    #[test]
    fn nested_page_instructions_cannot_cross_the_result_separator() -> Result<()> {
        let engine = Engine::default();
        let separator = "<w:r><w:fldChar w:fldCharType='separate'/></w:r>";
        let result = "<w:r><w:t>1</w:t></w:r>";
        let page = field("PAGEREF Target", result);
        let wrap = |nested: &str| input(&format!("<w:p>{}</w:p>", field("TOC", nested)));
        for bad in [
            field("", result),
            field("PAGEREF Target", separator),
            field("PAGEREF", "<w:r><w:instrText> Target</w:instrText></w:r>"),
            page.replace(separator, &format!("{result}{separator}")),
        ] {
            let doc = wrap(&bad);
            for write in [false, true] {
                assert!(matches!(
                    engine.pass(&doc, write),
                    Err(Error::Invalid { .. })
                ));
            }
        }
        let uncached = field("PAGEREF Target", "").replace(separator, "");
        for valid in [page, uncached] {
            let (report, _) = engine.pass(&wrap(&valid), false)?;
            assert_eq!(
                report.fields[0].entries[0].page_ref.as_deref(),
                Some("Target")
            );
        }
        Ok(())
    }

    #[test]
    fn unrelated_fields_cannot_be_replaced_with_a_toc_or_hide_invalid_markup() {
        let engine = Engine::default();
        let date = field("DATE", "");
        let toc = field("TOC", "");
        let page = field("PAGEREF Target ", "<w:r><w:t>1</w:t></w:r>");
        for runs in [
            format!("{date}{toc}"),
            format!("{toc}{date}"),
            field("TOC", &date),
            field("TOC", &format!("{page}{date}")),
            field("DATE", &toc),
            field("DATEVALUE", ""),
            field(r"TOC \x", ""),
            date.replace("<w:r><w:fldChar w:fldCharType='end'/></w:r>", ""),
        ] {
            let doc = input(&format!("<w:p>{runs}</w:p>"));
            assert!(engine.pass(&doc, true).is_err(), "{runs}");
        }
    }
}
