//! All edits use ranges in one validated UTF-8 part. Never search XML by tag spelling.
use std::ops::Range;

use roxmltree::{Document, Node, ParsingOptions};

use super::{ReferenceError as Error, Result};
use crate::model::{opening_tag, push_escaped_text};

pub(super) const MAX_XML: usize = 8 * 1024 * 1024;
pub(super) const MAX_ITEMS: usize = 8192;
pub(super) type Patch = (Range<usize>, String);

pub(super) fn parse<'a>(xml: &'a str, ns: &str, root: &str) -> Result<Document<'a>> {
    if xml.len() > MAX_XML {
        return Err(Error::Limit);
    }
    let doc = Document::parse_with_options(
        xml,
        ParsingOptions {
            allow_dtd: false,
            nodes_limit: 160_000,
            ..Default::default()
        },
    )
    .map_err(|_| Error::Invalid("XML"))?;
    if !doc.root_element().has_tag_name((ns, root)) {
        return Err(Error::Invalid("part root"));
    }
    for n in doc.descendants().filter(Node::is_element) {
        if n.ancestors().nth(64).is_some() || n.attributes().len() > 128 {
            return Err(Error::Limit);
        }
        if n.tag_name().namespace() == Some(crate::package::WML_NS) {
            let name = n.tag_name().name();
            if matches!(name, "ins" | "del" | "moveFrom" | "moveTo") || name.ends_with("Change") {
                return Err(Error::Unsupported("tracked revisions"));
            }
        }
    }
    Ok(doc)
}

pub(super) fn escaped(value: &str) -> String {
    let mut out = String::new();
    push_escaped_text(&mut out, value);
    out
}

/// Self-contained run children also work inside imported runs using another
/// prefix. Use the same newline normalization and whitespace rules as B01.
pub(super) fn run_content(text: &str) -> Result<String> {
    use crate::model::{parse_edit_text, RunItem};
    use crate::package::WML_NS as W;
    if text.len() > 64 * 1024 {
        return Err(Error::Limit);
    }
    let mut out = String::new();
    for item in parse_edit_text(text).map_err(|_| Error::Invalid("note or field text"))? {
        match item {
            RunItem::Text(s) => push(
                &mut out,
                &format!(
                    r#"<w:t xmlns:w="{W}" xml:space="preserve">{}</w:t>"#,
                    escaped(&s)
                ),
            )?,
            RunItem::Break => push(&mut out, &format!(r#"<w:br xmlns:w="{W}"/>"#))?,
            RunItem::Tab => push(&mut out, &format!(r#"<w:tab xmlns:w="{W}"/>"#))?,
        }
    }
    if out.is_empty() {
        out = format!(r#"<w:t xmlns:w="{W}"/>"#);
    }
    Ok(out)
}

pub(super) fn check_text(value: &str, max: usize) -> Result<()> {
    if value.len() > max {
        return Err(Error::Limit);
    }
    if value
        .chars()
        .any(|c| c < ' ' || matches!(c, '\u{fffe}' | '\u{ffff}'))
    {
        return Err(Error::Invalid("single-line XML text"));
    }
    Ok(())
}

pub(super) fn push(out: &mut String, value: &str) -> Result<()> {
    if value.len() > MAX_XML.saturating_sub(out.len()) {
        return Err(Error::Limit);
    }
    out.push_str(value);
    Ok(())
}

pub(super) fn patch(xml: &str, mut edits: Vec<Patch>) -> Result<String> {
    edits.sort_by_key(|(range, _)| range.start);
    let mut out = String::new();
    let mut cursor = 0;
    for (range, replacement) in edits {
        push(
            &mut out,
            xml.get(cursor..range.start)
                .ok_or(Error::Invalid("overlapping edits"))?,
        )?;
        push(&mut out, &replacement)?;
        cursor = range.end;
    }
    push(
        &mut out,
        xml.get(cursor..).ok_or(Error::Invalid("edit range"))?,
    )?;
    Ok(out)
}

/// Preserve attributes, namespace bindings, comments and unrelated siblings.
pub(super) fn append(xml: &str, parent: Node<'_, '_>, child: String) -> Result<Patch> {
    let range = parent.range();
    let raw = &xml[range.clone()];
    if raw.ends_with("/>") {
        let (open, name) = opening_tag(raw).ok_or(Error::Invalid("opening tag"))?;
        Ok((range, format!("{open}{child}</{name}>")))
    } else {
        let end = range.start + raw.rfind("</").ok_or(Error::Invalid("closing tag"))?;
        Ok((end..end, child))
    }
}

pub(super) fn replace_contents(xml: &str, n: Node<'_, '_>, value: String) -> Result<Patch> {
    let (range, replacement) = append(xml, n, value)?;
    if range.is_empty() {
        let (open, _) = opening_tag(&xml[n.range()]).ok_or(Error::Invalid("opening tag"))?;
        return Ok((n.range().start + open.len()..range.end, replacement));
    }
    Ok((range, replacement))
}
