//! Narrow text interchange. No source markup, relationship or embedded part
//! is copied into a generated DOCX.

use std::io::{Cursor, Write};

use roxmltree::Node;
use zip::{write::SimpleFileOptions, CompressionMethod, DateTime, ZipWriter};

use super::{ExchangeError, Finding, Inspection, MAX_DEPTH};
use crate::{model::parse_edit_text, package::WML_NS, Document, Run};

const MAX_TEXT: usize = 256 * 1024;
const MAX_PARAGRAPHS: usize = 4096;
const OFFICE: &str = "urn:oasis:names:tc:opendocument:xmlns:office:1.0";
pub(super) const TEXT: &str = "urn:oasis:names:tc:opendocument:xmlns:text:1.0";

fn paragraph(info: &mut Inspection, value: String) -> Result<(), ExchangeError> {
    if info.paragraphs.len() >= MAX_PARAGRAPHS {
        return Err(ExchangeError::LimitExceeded);
    }
    info.breaks += value.matches(['\t', '\n', '\r']).count();
    if info.breaks > 8192 {
        return Err(ExchangeError::LimitExceeded);
    }
    info.paragraphs.push(value);
    Ok(())
}

pub(super) fn odt(
    doc: &roxmltree::Document<'_>,
    info: &mut Inspection,
) -> Result<(), ExchangeError> {
    let root = doc.root_element();
    let mut bodies = root.children().filter(|n| n.has_tag_name((OFFICE, "body")));
    let body = bodies.next().ok_or(ExchangeError::InvalidDocument)?;
    let mut children = body.children().filter(Node::is_element);
    let text = children.next().ok_or(ExchangeError::InvalidDocument)?;
    if !root.has_tag_name((OFFICE, "document-content"))
        || bodies.next().is_some()
        || !text.has_tag_name((OFFICE, "text"))
        || children.next().is_some()
    {
        return Err(ExchangeError::InvalidDocument);
    }
    let mut remaining = MAX_TEXT;
    for p in text.children() {
        if p.is_comment() || (p.is_text() && p.text().is_some_and(|s| s.trim().is_empty())) {
            continue;
        }
        if !p.has_tag_name((TEXT, "p")) && !p.has_tag_name((TEXT, "h")) {
            info.findings.insert(Finding::UnsupportedStructure);
            return Ok(());
        }
        let mut value = String::new();
        // Defer a single separator across spans and comments so paragraph
        // edges lose ordinary XML whitespace but retain explicit text:s.
        let mut pending_space = false;
        for node in p.descendants().skip(1) {
            if node.is_comment() || node.has_tag_name((TEXT, "span")) {
                continue;
            }
            if node.is_text() {
                let raw = node.text().unwrap_or_default();
                // Charge decoded bytes before collapsing whitespace.
                remaining = remaining
                    .checked_sub(raw.len())
                    .ok_or(ExchangeError::LimitExceeded)?;
                for ch in raw.chars() {
                    if matches!(ch, ' ' | '\t' | '\r' | '\n') {
                        pending_space = !value.is_empty();
                        continue;
                    }
                    if std::mem::take(&mut pending_space) {
                        value.push(' ');
                    }
                    value.push(ch);
                }
                continue;
            }
            let (ch, count) = if node.has_tag_name((TEXT, "tab")) {
                ('\t', 1)
            } else if node.has_tag_name((TEXT, "line-break")) {
                ('\n', 1)
            } else if node.has_tag_name((TEXT, "s")) {
                let count = node
                    .attribute((TEXT, "c"))
                    .unwrap_or("1")
                    .parse::<usize>()
                    .map_err(|_| ExchangeError::InvalidDocument)?;
                (' ', count)
            } else {
                info.findings.insert(Finding::UnsupportedStructure);
                return Ok(());
            };
            if count == 0 || count > remaining {
                return Err(ExchangeError::LimitExceeded);
            }
            if std::mem::take(&mut pending_space) {
                value.push(' ');
            }
            value.extend(std::iter::repeat_n(ch, count));
            remaining -= count;
        }
        paragraph(info, value)?;
    }
    Ok(())
}

pub(super) fn rtf(bytes: &[u8], info: &mut Inspection) -> Result<(), ExchangeError> {
    if bytes.len() > MAX_TEXT {
        return Err(ExchangeError::LimitExceeded);
    }
    if !bytes.is_ascii() {
        return Err(ExchangeError::InvalidRtf);
    }
    let raw = std::str::from_utf8(bytes).map_err(|_| ExchangeError::InvalidRtf)?;
    let mut input = raw
        .trim_end()
        .strip_prefix(r"{\rtf1")
        .ok_or(ExchangeError::InvalidRtf)?;
    if input.starts_with(|c: char| c.is_ascii_digit()) {
        return Err(ExchangeError::InvalidRtf);
    }
    input = input.strip_prefix(' ').unwrap_or(input);
    let mut depth = 1;
    let mut fonts = None;
    let mut value = String::new();
    while let Some(&byte) = input.as_bytes().first() {
        input = &input[1..]; // ASCII was checked above.
        match byte {
            b'{' => {
                depth += 1;
                if depth > MAX_DEPTH {
                    return Err(ExchangeError::LimitExceeded);
                }
            }
            b'}' => {
                if fonts == Some(depth) {
                    fonts = None;
                }
                depth -= 1;
                if depth == 0 {
                    if !input.is_empty() {
                        return Err(ExchangeError::InvalidRtf);
                    }
                    if !value.is_empty() || info.paragraphs.is_empty() {
                        paragraph(info, value)?;
                    }
                    if info.fields && raw.to_ascii_lowercase().contains("dde") {
                        info.findings.insert(Finding::Dde);
                    }
                    return Ok(());
                }
            }
            b'\\' => {
                let symbol = input
                    .as_bytes()
                    .first()
                    .copied()
                    .ok_or(ExchangeError::InvalidRtf)?;
                if !symbol.is_ascii_alphabetic() {
                    input = &input[1..];
                    if matches!(symbol, b'\\' | b'{' | b'}') {
                        if fonts.is_none() {
                            value.push(char::from(symbol));
                        }
                    } else {
                        info.findings.insert(Finding::UnsupportedStructure);
                    }
                    continue;
                }
                let rest = input.trim_start_matches(|c: char| c.is_ascii_alphabetic());
                let word = input[..input.len() - rest.len()].to_ascii_lowercase();
                let parameter = rest;
                let rest = rest
                    .strip_prefix('-')
                    .unwrap_or(rest)
                    .trim_start_matches(|c: char| c.is_ascii_digit());
                let parameter = &parameter[..parameter.len() - rest.len()];
                input = rest.strip_prefix(' ').unwrap_or(rest);
                match word.as_str() {
                    "ansi" | "ansicpg" | "pard" | "plain" | "b" | "i" | "ul" | "fs" => {}
                    "uc" if parameter == "1" => {}
                    // Accept only an unambiguous single '?' fallback. Never
                    // consume a group delimiter or control as fallback text.
                    "u" if input.starts_with('?') => {
                        input = &input[1..];
                        let unit = parameter
                            .parse::<i16>()
                            .map_err(|_| ExchangeError::InvalidRtf)?;
                        match char::from_u32(u32::from(unit as u16)) {
                            Some(c) if !c.is_control() && !matches!(c, '\u{fffe}' | '\u{ffff}') => {
                                if fonts.is_none() {
                                    value.push(c);
                                }
                            }
                            _ => {
                                info.findings.insert(Finding::UnsupportedStructure);
                            }
                        }
                    }
                    "fonttbl" if depth > 1 => {
                        info.fonts = true;
                        fonts.get_or_insert(depth);
                    }
                    "f" | "deff" => info.fonts = true,
                    "par" if fonts.is_none() => paragraph(info, std::mem::take(&mut value))?,
                    "line" if fonts.is_none() => value.push('\n'),
                    "tab" if fonts.is_none() => value.push('\t'),
                    "field" | "fldinst" | "fldrslt" => {
                        info.fields = true;
                        info.findings.insert(Finding::UnsupportedStructure);
                    }
                    "object" | "objdata" => {
                        info.findings.insert(Finding::EmbeddedObject);
                    }
                    "template" => {
                        info.findings.insert(Finding::ExternalTemplate);
                    }
                    "formprot"
                    | "readprot"
                    | "protlevel"
                    | "enforceprot"
                    | "annotprot"
                    | "revprot"
                    | "protect"
                    | "readonlyrecommended"
                    | "passwordhash" => {
                        info.findings.insert(Finding::EditingRestriction);
                    }
                    "macros" | "macro" | "vba" => {
                        info.findings.insert(Finding::MacroEnabled);
                    }
                    "dde" | "ddeauto" => {
                        info.findings.insert(Finding::Dde);
                    }
                    "froman" | "fswiss" | "fmodern" | "fcharset" | "fnil" | "fprq"
                        if fonts.is_some() => {}
                    _ => {
                        info.findings.insert(Finding::UnsupportedStructure);
                    }
                }
            }
            b'\r' | b'\n' => {}
            0..=31 | 127 => return Err(ExchangeError::InvalidRtf),
            _ if fonts.is_none() => value.push(char::from(byte)),
            _ => {}
        }
    }
    Err(ExchangeError::InvalidRtf)
}

const TYPES: &str = r#"<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">
<Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>
<Override PartName="/word/document.xml" ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml"/>
</Types>"#;
const RELS: &str = r#"<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">
<Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="word/document.xml"/>
</Relationships>"#;

pub(super) fn to_docx(paragraphs: &[String]) -> Result<Document, ExchangeError> {
    let mut xml = format!(r#"<w:document xmlns:w="{WML_NS}"><w:body>"#);
    for value in paragraphs {
        let items = parse_edit_text(value).map_err(|_| ExchangeError::InvalidDocument)?;
        xml.push_str("<w:p>");
        xml.push_str(&Run::new_unstyled("w", items).render("w"));
        xml.push_str("</w:p>");
    }
    xml.push_str("</w:body></w:document>");

    let mut writer = ZipWriter::new(Cursor::new(Vec::new()));
    let stamp = DateTime::from_date_and_time(2024, 6, 15, 0, 0, 0)
        .map_err(|_| ExchangeError::InvalidPackage)?;
    let options = SimpleFileOptions::default()
        .compression_method(CompressionMethod::Stored)
        .last_modified_time(stamp);
    for (name, part) in [
        ("[Content_Types].xml", TYPES),
        ("_rels/.rels", RELS),
        ("word/document.xml", xml.as_str()),
    ] {
        writer
            .start_file(name, options)
            .map_err(|_| ExchangeError::InvalidPackage)?;
        writer
            .write_all(part.as_bytes())
            .map_err(|_| ExchangeError::InvalidPackage)?;
    }
    let bytes = writer
        .finish()
        .map_err(|_| ExchangeError::InvalidPackage)?
        .into_inner();
    Document::open(&bytes).map_err(|_| ExchangeError::InvalidDocument)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn read_odt(body: &str) -> Result<Inspection, ExchangeError> {
        let xml = format!(
            r#"<o:document-content xmlns:o="{OFFICE}" xmlns:t="{TEXT}">
                <o:body><o:text>{body}</o:text></o:body>
            </o:document-content>"#
        );
        let doc = roxmltree::Document::parse(&xml).unwrap();
        let mut info = Inspection::default();
        odt(&doc, &mut info)?;
        assert!(info.findings.is_empty());
        Ok(info)
    }

    #[test]
    fn odt_collapses_xml_whitespace_across_inline_boundaries() {
        let info = read_odt(concat!(
            "<t:p>A   B</t:p>",
            "<t:p>\n  <t:span>A</t:span>\n  <!-- gap -->\t<t:span>B</t:span>\n</t:p>",
            "<t:h>  A<t:span>B</t:span>&#13;C\u{a0}\u{a0}D  </t:h>",
            "<t:p> \t\n </t:p>",
        ))
        .unwrap();
        assert_eq!(info.breaks, 0);
        let doc = to_docx(&info.paragraphs).unwrap();
        let paragraphs = doc.paragraphs().unwrap();
        assert_eq!(paragraphs[0].text(), "A B");
        assert_eq!(paragraphs[1].text(), "A B");
        assert_eq!(paragraphs[2].text(), "AB C\u{a0}\u{a0}D");
        assert_eq!(paragraphs[3].text(), "");
    }

    #[test]
    fn odt_keeps_explicit_spaces_tabs_and_line_breaks() {
        let body = "<t:p><t:s/>A   <t:s t:c='2'/>B<t:tab/>C<t:line-break/>D<t:s/></t:p>";
        let info = read_odt(body).unwrap();
        assert_eq!(info.breaks, 2);
        let doc = to_docx(&info.paragraphs).unwrap();
        assert_eq!(doc.paragraphs().unwrap()[0].text(), " A   B\tC\nD ");
    }

    #[test]
    fn odt_collapsed_whitespace_still_counts_toward_the_text_limit() {
        let body = format!("<t:p>{}<t:s/></t:p>", " ".repeat(MAX_TEXT));
        assert!(matches!(read_odt(&body), Err(ExchangeError::LimitExceeded)));
    }
}
