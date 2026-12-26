//! Read-only section admission for unpacked UTF-8 WordprocessingML.
//! Paragraph-level section breaks end sections. The final section may omit
//! its properties. Only WordprocessingML elements are admitted.
//! Geometry uses the declared physical axes and the pagination engine's A4
//! and one-inch defaults for omitted page size and body margins.
//! Header and footer slots are unique per section. Every explicit reference
//! counts against the shared part budget, including repeated IDs. Relationship
//! targets and part ownership belong to [crate::header_footer_guard].

#![forbid(unsafe_code)]

use roxmltree::{Document, Node, ParsingOptions};

pub use crate::header_footer_guard::{
    MAX_PARTS as MAX_HEADER_FOOTER_REFS, MAX_SECTIONS, MAX_XML_BYTES, MAX_XML_DEPTH,
};
use crate::package::WML_NS as W;
use crate::pagination::{Margins, PageDimensions};

const REL: &str = "http://schemas.openxmlformats.org/officeDocument/2006/relationships";
const MAX_NODES: u32 = 262_144;
const XML_S: [char; 4] = [' ', '\t', '\r', '\n'];
/// Word's column limit, including explicitly sized columns.
pub const MAX_COLUMNS: usize = 45;
/// Admit paper edges between one and 22 inches, inclusive.
pub const MIN_PAGE_TWIPS: i32 = 1_440;
pub const MAX_PAGE_TWIPS: i32 = 31_680;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Report {
    /// Includes the last section even when its properties are implicit.
    pub sections: usize,
    /// Number of actual w:sectPr elements.
    pub explicit_sections: usize,
    pub max_columns: usize,
    pub header_references: usize,
    pub footer_references: usize,
}

/// Only fixed categories cross the boundary, including on XML parser errors.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    Limit,
    InvalidXml,
    InvalidSection,
    InvalidPageSize,
    InvalidMargins,
    InvalidColumns,
    InvalidReference,
    UnsupportedMarkup,
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "DOCX section guard error {self:?}")
    }
}

impl std::error::Error for Error {}

type Result<T> = std::result::Result<T, Error>;

/// Validate one word/document.xml. No partial counts are returned on failure.
pub fn validate(document_xml: &str) -> Result<Report> {
    let doc = Document::parse_with_options(
        preflight(document_xml)?,
        ParsingOptions {
            allow_dtd: false,
            nodes_limit: MAX_NODES,
            ..Default::default()
        },
    )
    .map_err(|_| Error::InvalidXml)?;
    inspect(&doc)
}

// roxmltree 0.21 only recognizes a literal space after "<?xml". Consume
// a single leading declaration with XML 1.0 S, without copying the part.
fn declaration(instruction: &str) -> Result<()> {
    let mut rest = instruction.strip_prefix("xml").ok_or(Error::InvalidXml)?;
    for key in ["version", "encoding", "standalone"] {
        let Some(after) = rest.trim_start_matches(XML_S).strip_prefix(key) else {
            if key == "version" {
                return Err(Error::InvalidXml);
            }
            continue;
        };
        if !rest.starts_with(XML_S) {
            return Err(Error::InvalidXml);
        }
        let quoted = after
            .trim_start_matches(XML_S)
            .strip_prefix('=')
            .ok_or(Error::InvalidXml)?
            .trim_start_matches(XML_S);
        let quote = quoted
            .chars()
            .next()
            .filter(|c| matches!(c, '\'' | '"'))
            .ok_or(Error::InvalidXml)?;
        let (value, tail) = quoted
            .strip_prefix(quote)
            .and_then(|s| s.split_once(quote))
            .ok_or(Error::InvalidXml)?;
        match key {
            "version" if value == "1.0" => {}
            "encoding" if value.eq_ignore_ascii_case("utf-8") => {}
            "standalone" if matches!(value, "yes" | "no") => {}
            _ => return Err(Error::InvalidXml),
        }
        rest = tail;
    }
    if !rest.trim_start_matches(XML_S).is_empty() {
        return Err(Error::InvalidXml);
    }
    Ok(())
}

// Bound parser reservations and recursive descent even on malformed input.
// Never let bytes of an opening delimiter participate in the terminator.
fn preflight(xml: &str) -> Result<&str> {
    if xml.len() > MAX_XML_BYTES
        || xml.matches('<').count() > MAX_NODES as usize
        || xml.matches('=').count() > 65_536
        || xml.matches("xmlns").count() > 128
    {
        return Err(Error::Limit);
    }
    let xml = xml.strip_prefix('\u{feff}').unwrap_or(xml);
    let mut content = xml;
    let mut rest = xml;
    let mut depth = 0usize;
    while let Some((before, tag)) = rest.split_once('<') {
        if let Some(comment) = tag.strip_prefix("!--") {
            rest = comment.split_once("-->").ok_or(Error::InvalidXml)?.1;
            continue;
        }
        if let Some(cdata) = tag.strip_prefix("![CDATA[") {
            rest = cdata.split_once("]]>").ok_or(Error::InvalidXml)?.1;
            continue;
        }
        if let Some(instruction) = tag.strip_prefix('?') {
            let (fields, tail) = instruction.split_once("?>").ok_or(Error::InvalidXml)?;
            if rest.len() != xml.len() || !before.is_empty() {
                return Err(Error::InvalidXml);
            }
            declaration(fields)?;
            content = tail;
            rest = tail;
            continue;
        }
        if tag.starts_with('!') {
            return Err(Error::InvalidXml);
        }
        let header = crate::model::tag_header(tag).ok_or(Error::InvalidXml)?;
        if header.len() > 16_384 || header.matches('=').count() > 128 {
            return Err(Error::Limit);
        }
        rest = tag
            .strip_prefix(header)
            .and_then(|s| s.strip_prefix('>'))
            .ok_or(Error::InvalidXml)?;
        if header.starts_with('/') {
            depth = depth.checked_sub(1).ok_or(Error::InvalidXml)?;
        } else if depth >= MAX_XML_DEPTH {
            return Err(Error::Limit);
        } else if !header.ends_with('/') {
            depth = depth.checked_add(1).ok_or(Error::Limit)?;
        }
    }
    if depth != 0 || content.starts_with('\u{feff}') {
        return Err(Error::InvalidXml);
    }
    Ok(content)
}

fn inspect(doc: &Document<'_>) -> Result<Report> {
    let root = doc.root_element();
    let mut children = root.children().filter(Node::is_element);
    let body = children
        .next()
        .filter(|n| n.has_tag_name((W, "body")) && children.next().is_none())
        .ok_or(Error::InvalidSection)?;
    if !root.has_tag_name((W, "document")) {
        return Err(Error::InvalidSection);
    }
    let mut report = Report {
        sections: 1,
        explicit_sections: 0,
        max_columns: 1,
        header_references: 0,
        footer_references: 0,
    };
    for n in doc.descendants() {
        if n.is_pi() {
            return Err(Error::InvalidXml);
        }
        if !n.is_element() {
            if n.is_text()
                && n.text().is_some_and(|s| !s.trim_matches(XML_S).is_empty())
                && !n.parent_element().is_some_and(|p| {
                    matches!(
                        p.tag_name().name(),
                        "t" | "delText" | "instrText" | "delInstrText"
                    )
                })
            {
                return Err(Error::InvalidSection);
            }
            continue;
        }
        // Includes this element and excludes the synthetic document root.
        if n.ancestors().filter(Node::is_element).count() > MAX_XML_DEPTH
            || n.tag_name().name().len() > 128
            || n.attributes()
                .any(|a| a.name().len() > 128 || a.value().len() > 4096)
        {
            return Err(Error::Limit);
        }
        if n.tag_name().namespace() != Some(W) {
            return Err(Error::UnsupportedMarkup);
        }
        if n == root || n == body {
            continue;
        }
        let parent = n.parent_element().ok_or(Error::InvalidSection)?;
        match n.tag_name().name() {
            "document" | "body" | "sectPrChange" | "altChunk" | "subDoc" => {
                return Err(Error::UnsupportedMarkup)
            }
            "sectPr" => {
                if parent == body {
                    if n.next_sibling_element().is_some() {
                        return Err(Error::InvalidSection);
                    }
                } else {
                    paragraph_break(parent, body)?;
                    report.sections = report.sections.checked_add(1).ok_or(Error::Limit)?;
                    if report.sections > MAX_SECTIONS {
                        return Err(Error::Limit);
                    }
                }
                report.explicit_sections = report
                    .explicit_sections
                    .checked_add(1)
                    .ok_or(Error::Limit)?;
                check_section(n, &mut report)?;
            }
            "pgSz" | "pgMar" | "cols" | "headerReference" | "footerReference" | "titlePg"
            | "pgNumType" | "docGrid"
                if !parent.has_tag_name((W, "sectPr")) =>
            {
                return Err(Error::InvalidSection)
            }
            "col" if !parent.has_tag_name((W, "cols")) => return Err(Error::InvalidColumns),
            _ => {}
        }
    }
    Ok(report)
}

fn paragraph_break(properties: Node<'_, '_>, body: Node<'_, '_>) -> Result<()> {
    let p = properties.parent_element().ok_or(Error::InvalidSection)?;
    if !properties.has_tag_name((W, "pPr"))
        || !p.has_tag_name((W, "p"))
        || p.parent_element() != Some(body)
        || p.first_element_child() != Some(properties)
        || p.children().filter(|n| n.has_tag_name((W, "pPr"))).count() != 1
        || properties
            .children()
            .filter(|n| n.has_tag_name((W, "sectPr")))
            .count()
            != 1
    {
        return Err(Error::InvalidSection);
    }
    Ok(())
}

fn attributes(n: Node<'_, '_>, allowed: &[&str]) -> Result<()> {
    if n.attributes()
        .any(|a| a.namespace() != Some(W) || !allowed.contains(&a.name()))
    {
        return Err(Error::UnsupportedMarkup);
    }
    Ok(())
}

fn number(value: &str, error: Error) -> Result<i32> {
    if !value.bytes().all(|b| b.is_ascii_digit()) {
        return Err(error);
    }
    value.parse().map_err(|_| error)
}

fn flag(n: Node<'_, '_>, key: &str, default: bool) -> Result<bool> {
    match n.attribute((W, key)) {
        None => Ok(default),
        Some("1" | "true" | "on") => Ok(true),
        Some("0" | "false" | "off") => Ok(false),
        _ => Err(Error::InvalidSection),
    }
}

fn check_section(section: Node<'_, '_>, report: &mut Report) -> Result<()> {
    attributes(section, &["rsidR", "rsidRPr", "rsidDel", "rsidSect"])?;
    if section
        .attributes()
        .any(|a| a.value().len() != 8 || !a.value().bytes().all(|b| b.is_ascii_hexdigit()))
    {
        return Err(Error::InvalidSection);
    }
    let mut page = PageDimensions::A4_PORTRAIT;
    let mut margins = None;
    let mut columns = None;
    let mut headers = 0u8;
    let mut footers = 0u8;
    for n in section.children().filter(Node::is_element) {
        let name = n.tag_name().name();
        if name != "cols" && n.first_element_child().is_some() {
            return Err(Error::InvalidSection);
        }
        // Only the six reference slots may repeat an element name.
        if !matches!(name, "headerReference" | "footerReference")
            && n.prev_siblings().skip(1).any(|p| p.has_tag_name((W, name)))
        {
            return Err(Error::InvalidSection);
        }
        match name {
            "headerReference" => reference(n, &mut headers, &mut report.header_references)?,
            "footerReference" => reference(n, &mut footers, &mut report.footer_references)?,
            "pgSz" => page = page_size(n)?,
            "pgMar" => margins = Some(n),
            "cols" => columns = Some(n),
            "type" => {
                attributes(n, &["val"])?;
                if !matches!(
                    n.attribute((W, "val")),
                    Some("continuous" | "nextPage" | "evenPage" | "oddPage" | "nextColumn")
                ) {
                    return Err(Error::InvalidSection);
                }
            }
            "titlePg" => {
                attributes(n, &["val"])?;
                flag(n, "val", true)?;
            }
            "pgNumType" => {
                attributes(n, &["fmt", "start"])?;
                // Numbering formats are opaque here, but must be single tokens.
                if n.attribute((W, "fmt")).is_some_and(|s| {
                    s.is_empty() || s.len() > 64 || !s.bytes().all(|b| b.is_ascii_alphanumeric())
                }) {
                    return Err(Error::InvalidSection);
                }
                if let Some(start) = n.attribute((W, "start")) {
                    number(start, Error::InvalidSection)?;
                }
            }
            "docGrid" => {
                attributes(n, &["type", "linePitch"])?;
                if !matches!(
                    n.attribute((W, "type")),
                    None | Some("default" | "lines" | "linesAndChars" | "snapToChars")
                ) {
                    return Err(Error::InvalidSection);
                }
                if let Some(pitch) = n.attribute((W, "linePitch")) {
                    number(pitch, Error::InvalidSection)?;
                }
            }
            _ => return Err(Error::UnsupportedMarkup),
        }
    }
    if report
        .header_references
        .checked_add(report.footer_references)
        .ok_or(Error::Limit)?
        > MAX_HEADER_FOOTER_REFS
    {
        return Err(Error::Limit);
    }
    // Resolve once, so a late pgSz cannot bypass the margin and column checks.
    let width = body_width(page, margins)?;
    if let Some(cols) = columns {
        report.max_columns = report.max_columns.max(check_columns(cols, width)?);
    }
    Ok(())
}

fn reference(n: Node<'_, '_>, slots: &mut u8, count: &mut usize) -> Result<()> {
    let bit = match n.attribute((W, "type")) {
        Some("default") => 1,
        Some("first") => 2,
        Some("even") => 4,
        _ => return Err(Error::InvalidReference),
    };
    let id = n.attribute((REL, "id")).ok_or(Error::InvalidReference)?;
    if n.attributes().len() != 2
        || *slots & bit != 0
        || id.len() > 128
        || !id.starts_with(|c: char| c.is_ascii_alphabetic() || c == '_')
        || !id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.'))
    {
        return Err(Error::InvalidReference);
    }
    *count = count.checked_add(1).ok_or(Error::Limit)?;
    *slots |= bit;
    Ok(())
}

fn page_size(n: Node<'_, '_>) -> Result<PageDimensions> {
    attributes(n, &["w", "h", "orient", "code"])?;
    if !matches!(
        n.attribute((W, "orient")),
        None | Some("landscape" | "portrait")
    ) {
        return Err(Error::InvalidPageSize);
    }
    if let Some(code) = n.attribute((W, "code")) {
        number(code, Error::InvalidPageSize)?;
    }
    let edge = |name| {
        let raw = n.attribute((W, name)).ok_or(Error::InvalidPageSize)?;
        let value = number(raw, Error::InvalidPageSize)?;
        if !(MIN_PAGE_TWIPS..=MAX_PAGE_TWIPS).contains(&value) {
            return Err(Error::InvalidPageSize);
        }
        Ok(value)
    };
    Ok(PageDimensions::new(edge("w")?, edge("h")?))
}

fn body_width(page: PageDimensions, margins: Option<Node<'_, '_>>) -> Result<i32> {
    let mut edges = Margins::default();
    let (mut header, mut footer, mut gutter) = (0, 0, 0);
    if let Some(n) = margins {
        for a in n.attributes() {
            let target = match (a.namespace(), a.name()) {
                (Some(W), "left") => &mut edges.left_twips,
                (Some(W), "right") => &mut edges.right_twips,
                (Some(W), "top") => &mut edges.top_twips,
                (Some(W), "bottom") => &mut edges.bottom_twips,
                (Some(W), "header") => &mut header,
                (Some(W), "footer") => &mut footer,
                (Some(W), "gutter") => &mut gutter,
                _ => return Err(Error::InvalidMargins),
            };
            *target = number(a.value(), Error::InvalidMargins)?;
        }
    }
    let vertical = edges
        .top_twips
        .max(header)
        .checked_add(edges.bottom_twips.max(footer))
        .ok_or(Error::InvalidMargins)?;
    if vertical >= page.height_twips {
        return Err(Error::InvalidMargins);
    }
    page.width_twips
        .checked_sub(edges.left_twips)
        .and_then(|x| x.checked_sub(edges.right_twips))
        .and_then(|x| x.checked_sub(gutter))
        .filter(|&x| x > 0)
        .ok_or(Error::InvalidMargins)
}

fn check_columns(n: Node<'_, '_>, width: i32) -> Result<usize> {
    attributes(n, &["num", "equalWidth", "space", "sep"])?;
    let count = number(
        n.attribute((W, "num")).unwrap_or("1"),
        Error::InvalidColumns,
    )?;
    let total = usize::try_from(count).map_err(|_| Error::InvalidColumns)?;
    if !(1..=MAX_COLUMNS).contains(&total) {
        return Err(Error::InvalidColumns);
    }
    flag(n, "sep", false)?;
    let space = |col: Node<'_, '_>| {
        let gap = number(
            col.attribute((W, "space")).unwrap_or("0"),
            Error::InvalidColumns,
        )?;
        if gap >= width {
            return Err(Error::InvalidColumns);
        }
        Ok(gap)
    };
    let gap = space(n)?;
    let mut children = n.children().filter(Node::is_element);
    if flag(n, "equalWidth", true)? {
        // At least one twip of text per column after reserving all gaps.
        let needed = count
            .checked_sub(1)
            .and_then(|gaps| gaps.checked_mul(gap))
            .and_then(|space| space.checked_add(count))
            .ok_or(Error::InvalidColumns)?;
        if children.next().is_some() || needed > width {
            return Err(Error::InvalidColumns);
        }
    } else {
        let mut remaining = width;
        for _ in 0..total {
            let col = children.next().ok_or(Error::InvalidColumns)?;
            if !col.has_tag_name((W, "col")) || col.first_element_child().is_some() {
                return Err(Error::InvalidColumns);
            }
            attributes(col, &["w", "space"])?;
            let size = number(
                col.attribute((W, "w")).ok_or(Error::InvalidColumns)?,
                Error::InvalidColumns,
            )?;
            let gap = space(col)?;
            remaining = remaining
                .checked_sub(size)
                .and_then(|x| x.checked_sub(gap))
                .filter(|&x| size > 0 && x >= 0)
                .ok_or(Error::InvalidColumns)?;
        }
        if children.next().is_some() {
            return Err(Error::InvalidColumns);
        }
    }
    Ok(total)
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;
    use proptest::test_runner::RngSeed;

    const PAGE: &str = "<w:pgSz w:w='6000' w:h='8000'/>";
    const HEADER: &str = "<w:headerReference w:type='default' r:id='rId1'/>";

    fn document(body: &str) -> String {
        format!("<w:document xmlns:w='{W}' xmlns:r='{REL}'><w:body>{body}</w:body></w:document>")
    }

    fn paragraph(properties: &str) -> String {
        format!("<w:p><w:pPr><w:sectPr>{properties}</w:sectPr></w:pPr></w:p>")
    }

    fn check(properties: &str) -> Result<Report> {
        validate(&document(&format!("<w:sectPr>{properties}</w:sectPr>")))
    }

    #[test]
    fn counts_breaks_and_one_explicit_or_implicit_last_section() {
        let empty = Report {
            sections: 1,
            explicit_sections: 0,
            max_columns: 1,
            header_references: 0,
            footer_references: 0,
        };
        assert_eq!(validate(&document("")), Ok(empty));
        let first = paragraph("<w:type w:val='continuous'/><w:cols w:num='3'/>");
        let two = Report {
            sections: 2,
            explicit_sections: 1,
            max_columns: 3,
            ..empty
        };
        assert_eq!(validate(&document(&first)), Ok(two));
        let xml = document(&format!(
            "{first}<w:p><w:r><w:t>line\tone\r\ntwo</w:t></w:r></w:p>\
             <w:sectPr w:rsidSect='00000001'>{HEADER}<w:pgSz w:w='11906' w:h='16838'/>\
             <w:pgMar w:top='1440' w:right='1800' w:bottom='1440' w:left='1800' \
             w:header='720' w:footer='720' w:gutter='0'/><w:cols w:space='425'/>\
             <w:titlePg/><w:docGrid w:linePitch='312'/></w:sectPr><!--end-->"
        ))
        .replace("w:", "x:")
        .replace("xmlns:w", "xmlns:x");
        assert_eq!(
            validate(&xml),
            Ok(Report {
                explicit_sections: 2,
                header_references: 1,
                ..two
            })
        );
    }

    #[test]
    fn section_and_reference_budgets_are_inclusive_and_document_wide() {
        let breaks = paragraph("").repeat(MAX_SECTIONS - 1);
        assert_eq!(validate(&document(&breaks)).unwrap().sections, MAX_SECTIONS);
        assert_eq!(
            validate(&document(&format!("{breaks}<w:sectPr/>")))
                .unwrap()
                .explicit_sections,
            MAX_SECTIONS
        );
        assert_eq!(
            validate(&document(&(breaks + &paragraph("")))),
            Err(Error::Limit)
        );

        let refs = paragraph(HEADER).repeat(MAX_HEADER_FOOTER_REFS);
        assert_eq!(
            validate(&document(&refs)).unwrap().header_references,
            MAX_HEADER_FOOTER_REFS
        );
        let footer = "<w:sectPr><w:footerReference w:type='even' r:id='f'/></w:sectPr>";
        assert_eq!(validate(&document(&(refs + footer))), Err(Error::Limit));
    }

    #[test]
    fn refuses_misplaced_shadowed_or_duplicated_properties() {
        for body in [
            "<w:body/>",
            "<w:sectPr/><w:sectPr/>",
            "<w:sectPr/><w:p/>",
            "<w:p><w:sectPr/></w:p>",
            "<w:p><w:r/><w:pPr><w:sectPr/></w:pPr></w:p>",
            "<w:p><w:pPr><w:sectPr/></w:pPr><w:pPr/></w:p>",
            "<w:p><w:pPr><w:sectPr/><w:sectPr/></w:pPr></w:p>",
            "<w:tc><w:p><w:pPr><w:sectPr/></w:pPr></w:p></w:tc>",
            "<w:sectPr><w:sectPrChange><w:sectPr/></w:sectPrChange></w:sectPr>",
            "<w:sectPr xmlns:w='urn:shadow'/>",
            "<w:pgSz/>",
            "<w:pgMar/>",
            "<w:cols/>",
            "<w:col/>",
            HEADER,
        ] {
            assert!(validate(&document(body)).is_err(), "{body}");
        }
        for props in [
            format!("{PAGE}{PAGE}"),
            "<w:pgMar/><w:pgMar/>".into(),
            "<w:cols/><w:cols/>".into(),
            "<w:pgMar><w:pgSz/></w:pgMar>".into(),
            "<w:pgMar left='0'/>".into(),
            "<w:pgSz w:w='6000' w:h='8000' r:w='1'/>".into(),
            "<w:pgSz xmlns:w='urn:fake' w:w='6000' w:h='8000'/>".into(),
            "<w:type w:val='unknown'/>".into(),
            "unexpected text".into(),
        ] {
            assert!(check(&props).is_err(), "{props}");
        }
        for xml in [
            "<w:document xmlns:w='W'/>",
            "<w:body xmlns:w='W'/>",
            "<w:document xmlns:w='W'><w:body/><w:body/></w:document>",
        ] {
            assert!(validate(&xml.replace("'W'", &format!("'{W}'"))).is_err());
        }
    }

    #[test]
    fn section_identifiers_and_format_tokens_reject_hidden_characters() {
        assert!(
            check("<w:pgNumType w:fmt='upperRoman' w:start='1'/><w:docGrid w:type='lines'/>")
                .is_ok()
        );
        for body in [
            "<w:sectPr w:rsidR='0000&#xAD;00'/>",
            "<w:sectPr w:rsidSect='0000000Z'/>",
            "<w:sectPr><w:pgNumType w:fmt='dec&#x202E;imal'/></w:sectPr>",
            "<w:sectPr><w:docGrid w:type='lines&#xA;'/></w:sectPr>",
        ] {
            assert_eq!(validate(&document(body)), Err(Error::InvalidSection));
        }
    }

    #[test]
    fn page_edges_and_margins_require_decimal_twips_and_positive_body_area() {
        let zero = "<w:pgMar w:top='0' w:bottom='0' w:left='0' w:right='0'/>";
        assert!(check(&format!(
            "<w:pgSz w:w='{MAX_PAGE_TWIPS}' w:h='{MIN_PAGE_TWIPS}' w:orient='landscape'/>{zero}"
        ))
        .is_ok());
        for value in [
            "",
            "-1",
            "0",
            "1439",
            "31681",
            "+4000",
            "4000 ",
            "4.0",
            "2147483648",
        ] {
            for edge in ["6000", "8000"] {
                assert_eq!(
                    check(&PAGE.replace(edge, value)),
                    Err(Error::InvalidPageSize)
                );
            }
        }
        for invalid in [
            "<w:pgSz/>",
            "<w:pgSz w:w='6000'/>",
            "<w:pgSz w:w='6000' w:h='8000' w:orient='wide'/>",
        ] {
            assert_eq!(check(invalid), Err(Error::InvalidPageSize));
        }
        for bad in [
            "w:top='-1'",
            "w:left='1.0'",
            "w:bottom='8000'",
            "w:right='6000'",
            "w:header='8000'",
            "w:footer='8000'",
            "w:gutter='6000'",
            "w:top='4000' w:bottom='4000'",
            "w:left='3000' w:right='2999' w:gutter='1'",
            "w:header='7000' w:footer='1000'",
            "w:top='2147483647' w:bottom='1'",
            "w:left='2147483647' w:right='2147483647'",
            "w:top='9999999999999'",
        ] {
            assert_eq!(
                check(&format!("<w:pgMar {bad}/>{PAGE}")),
                Err(Error::InvalidMargins),
                "{bad}"
            );
        }
        assert_eq!(
            check("<w:pgMar w:left='11906'/>"),
            Err(Error::InvalidMargins)
        );
        assert!(check(&format!(
            "{PAGE}<w:pgMar w:left='3000' w:right='2999' w:top='4000' w:bottom='3999'/>"
        ))
        .is_ok());
    }

    #[test]
    fn declared_and_explicit_columns_must_match_and_fit() {
        assert_eq!(
            check(&format!("<w:cols w:num='{MAX_COLUMNS}'/>"))
                .unwrap()
                .max_columns,
            MAX_COLUMNS
        );
        let explicit = "<w:cols w:num='2' w:equalWidth='0' w:sep='true'><w:col w:w='1500' w:space='120'/><w:col w:w='1500'/></w:cols>";
        assert_eq!(check(&format!("{explicit}{PAGE}")).unwrap().max_columns, 2);
        for bad in [
            "<w:cols w:num='0'/>".into(),
            "<w:cols w:num='46'/>".into(),
            "<w:cols w:num='2' w:space='3119'/>".into(),
            "<w:cols w:num='1' w:space='-1'/>".into(),
            explicit.replace("1500", "1501"),
            explicit.replace("1500", "0"),
            explicit.replace("num='2'", "num='3'"),
            explicit.replace("num='2'", "num='1'"),
            explicit.replace("equalWidth='0'", "equalWidth='1'"),
            explicit.replace("w:col ", "w:other "),
        ] {
            assert!(check(&format!("{bad}{PAGE}")).is_err(), "{bad}");
        }
    }

    #[test]
    fn six_distinct_slots_require_exact_qualified_attributes_and_safe_ids() {
        let mut refs = String::new();
        for kind in ["header", "footer"] {
            for slot in ["default", "even", "first"] {
                refs.push_str(&format!(
                    "<w:{kind}Reference w:type='{slot}' r:id='{kind}_{slot}'/>"
                ));
            }
        }
        let report = check(&refs).unwrap();
        assert_eq!((report.header_references, report.footer_references), (3, 3));
        assert_eq!(check(&(refs + HEADER)), Err(Error::InvalidReference));
        for bad in [
            HEADER.replace("default", "odd"),
            HEADER.replace("r:id", "w:id"),
            HEADER.replace("w:type", "type"),
            HEADER.replace("rId1", ""),
            HEADER.replace("rId1", "1bad"),
            HEADER.replace("rId1", "a&#x200B;b"),
            HEADER.replace("rId1", "a&#xE0001;b"),
            HEADER.replace("rId1", "a&#xA;b"),
            HEADER.replace("rId1", &"a".repeat(129)),
            HEADER.replace("/>", " w:val='v'/>"),
        ] {
            assert_eq!(check(&bad), Err(Error::InvalidReference));
        }
    }

    #[test]
    fn declaration_accepts_xml_s_only_in_a_leading_xml_declaration() {
        for space in [" ", "\t", "\r", "\n", "\r\n\t "] {
            let decl =
                format!("<?xml{space}version = '1.0'\nencoding=\"UTF-8\" standalone='yes'?>");
            for bom in ["", "\u{feff}"] {
                assert!(validate(&format!("{bom}{decl}{}", document(""))).is_ok());
            }
            assert!(validate(&document(&decl)).is_err());
        }
        for prefix in [
            "<?xml\u{a0}version='1.0'?>",
            "<?xml\t?>",
            "<?xml version='1.1'?>",
            "<?xml version='1.0'encoding='UTF-8'?>",
            "<?xml version='1.0' encoding='UTF-16'?>",
            " <?xml version='1.0'?>",
            "<?xml version='1.0'?><?xml\nversion='1.0'?>",
            "<?go now?>",
            "<!DOCTYPE document>",
            "\u{feff}\u{feff}",
        ] {
            assert_eq!(
                validate(&format!("{prefix}{}", document(""))),
                Err(Error::InvalidXml)
            );
        }
    }

    #[test]
    fn preflight_consumes_openers_and_ignores_fake_tags() {
        for bad in ["<!-->", "<!--->", "<![CDATA[>", "<?>"] {
            assert_eq!(preflight(bad), Err(Error::InvalidXml));
        }
        let fake = document("<!--><w:sectPr/>--><w:p w:val='>'><w:r><w:t><![CDATA[</w:p><w:sectPr/>]]></w:t></w:r></w:p>");
        assert_eq!(validate(&fake).unwrap().explicit_sections, 0);
        let open = "<w:p>".repeat(60);
        let close = "</w:p>".repeat(60);
        let hidden = document(&format!(
            "{open}<!-->{close}-->{open}{close}<!-->{open}-->{close}"
        ));
        assert_eq!(preflight(&hidden), Err(Error::Limit));
        assert_eq!(
            validate(&document(&"<w:p>".repeat(4096))),
            Err(Error::Limit)
        );
    }

    #[test]
    fn scanner_and_parsed_tree_independently_count_root_and_empty_leaf() {
        for depth in [MAX_XML_DEPTH, MAX_XML_DEPTH + 1] {
            let body = format!(
                "{}<w:br/>{}",
                "<w:p>".repeat(depth - 3),
                "</w:p>".repeat(depth - 3)
            );
            let xml = document(&body);
            let parsed = Document::parse(&xml).unwrap();
            if depth == MAX_XML_DEPTH {
                assert!(inspect(&parsed).is_ok());
                assert!(validate(&xml).is_ok());
            } else {
                assert_eq!(preflight(&xml), Err(Error::Limit));
                assert_eq!(inspect(&parsed), Err(Error::Limit));
            }
        }
    }

    #[test]
    fn parser_budgets_are_checked_before_parsing() {
        let mut xml = document("");
        xml.push_str(&" ".repeat(MAX_XML_BYTES - xml.len()));
        assert!(validate(&xml).is_ok());
        xml.push(' ');
        assert_eq!(validate(&xml), Err(Error::Limit));
        for big in [
            "<".repeat(MAX_NODES as usize + 1),
            "=".repeat(65_537),
            "xmlns".repeat(129),
            format!("<w:p {}/>", "w:a='>' ".repeat(129)),
        ] {
            assert_eq!(validate(&big), Err(Error::Limit));
        }
    }

    #[test]
    fn diagnostics_are_content_free() {
        for result in [
            validate("<sensitive>"),
            check("<w:pgMar w:top='sensitive'/>"),
            check("<w:sensitive/>"),
            check(&HEADER.replace("rId1", "sensitive!")),
        ] {
            let error = result.unwrap_err();
            assert!(!format!("{error} {error:?}").contains("sensitive"));
            assert!(std::error::Error::source(&error).is_none());
        }
    }

    proptest! {
        #![proptest_config(ProptestConfig {
            cases: 256,
            max_shrink_iters: 1024,
            failure_persistence: None,
            rng_seed: RngSeed::Fixed(0x5E71_0052_0000_0004),
            ..ProptestConfig::default()
        })]

        #[test]
        fn horizontal_margins_and_gutter_leave_positive_width(
            left in 0u32..7000, right in 0u32..7000, gutter in 0u32..2000,
        ) {
            let props = format!("{PAGE}<w:pgMar w:left='{left}' w:right='{right}' w:gutter='{gutter}'/>");
            prop_assert_eq!(check(&props).is_ok(), left + right + gutter < 6000);
        }
    }
}
