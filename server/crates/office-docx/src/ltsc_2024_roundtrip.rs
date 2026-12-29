//! B13 offline relay review specimen for Word LTSC 2024 (16.0.17932).
//! Checks the fixture contract only, without attesting native application behavior.

#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use std::io::{Cursor, Write};

use roxmltree::Node;
use zip::{write::SimpleFileOptions, CompressionMethod, DateTime, ZipWriter};

use crate::comment_threads::{CommentAnchor, CommentThreads, OoxmlFragments};
use crate::export_pdf::{export_layout_pdf, PdfExportOptions, PdfExportResult, PdfPageSelection};
use crate::package::{
    checked_archive, parse_xml, DecompressionBudget, CONTENT_TYPES_NS, CONTENT_TYPES_PART,
    DOCUMENT_PART, DOCUMENT_RELS_PART, NORMAL_DOCUMENT_TYPE, OFFICE_DOCUMENT_REL, PACKAGE_RELS_NS,
    PACKAGE_RELS_PART, WML_NS,
};
use crate::pagination::{
    HeaderFooterBinding, HeaderFooterContent, LayoutDocument, LayoutParagraph, LayoutRun, Margins,
    Section,
};
use crate::review::ReviewDocument;
use crate::{revision_id_guard, Limits};

pub const WORD_BUILD: &str = "16.0.17932";
const COMMENTS: &str = "word/comments.xml";
const EXTENDED: &str = "word/commentsExtended.xml";
const HEADER: &str = "word/header1.xml";
const FOOTER: &str = "word/footer1.xml";
const REL: &str = "http://schemas.openxmlformats.org/officeDocument/2006/relationships";
const MIME: &str = "application/vnd.openxmlformats-officedocument.wordprocessingml";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    Package,
    InvalidPart(&'static str),
    Revisions,
    Review,
    Pagination,
}

type Parts = BTreeMap<&'static str, String>;

fn specimen() -> Parts {
    let types = format!(
        r#"<Types xmlns="{CONTENT_TYPES_NS}">
<Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>
<Default Extension="xml" ContentType="application/xml"/>
<Override PartName="/{DOCUMENT_PART}" ContentType="{NORMAL_DOCUMENT_TYPE}"/>
<Override PartName="/{COMMENTS}" ContentType="{MIME}.comments+xml"/>
<Override PartName="/{EXTENDED}" ContentType="{MIME}.commentsExtended+xml"/>
<Override PartName="/{HEADER}" ContentType="{MIME}.header+xml"/>
<Override PartName="/{FOOTER}" ContentType="{MIME}.footer+xml"/>
</Types>"#
    );
    let root = format!(
        r#"<Relationships xmlns="{PACKAGE_RELS_NS}">
<Relationship Id="rId1" Type="{OFFICE_DOCUMENT_REL}" Target="{DOCUMENT_PART}"/>
</Relationships>"#
    );
    let rels = format!(
        r#"<Relationships xmlns="{PACKAGE_RELS_NS}">
<Relationship Id="rId1" Type="{REL}/comments" Target="comments.xml"/>
<Relationship Id="rId2" Type="http://schemas.microsoft.com/office/2011/relationships/commentsExtended" Target="commentsExtended.xml"/>
<Relationship Id="rId3" Type="{REL}/header" Target="header1.xml"/>
<Relationship Id="rId4" Type="{REL}/footer" Target="footer1.xml"/>
</Relationships>"#
    );
    let document = format!(
        r#"<w:document xmlns:w="{WML_NS}" xmlns:r="{REL}"><w:body>
<w:p>
<w:r><w:t xml:space="preserve">Review </w:t></w:r>
<w:commentRangeStart w:id="0"/><w:r><w:t>delivery</w:t></w:r><w:commentRangeEnd w:id="0"/>
<w:r><w:commentReference w:id="0"/></w:r><w:r><w:commentReference w:id="1"/></w:r>
<w:r><w:t xml:space="preserve"> on </w:t></w:r>
<w:del w:id="10" w:author="Alex" w:date="2024-10-01T09:00:00Z"><w:r><w:delText>Monday</w:delText></w:r></w:del>
<w:ins w:id="11" w:author="Alex" w:date="2024-10-01T09:01:00Z"><w:r><w:t>Friday</w:t></w:r></w:ins>
</w:p>
<w:p><w:pPr><w:pageBreakBefore/></w:pPr><w:r><w:rPr><w:b/></w:rPr><w:t>Handoff</w:t></w:r></w:p>
<w:tbl><w:tblPr><w:tblW w:w="9360" w:type="dxa"/></w:tblPr>
<w:tblGrid><w:gridCol w:w="4680"/><w:gridCol w:w="4680"/></w:tblGrid>
<w:tr><w:tc><w:p><w:r><w:t>Owner</w:t></w:r></w:p></w:tc><w:tc><w:p><w:r><w:t>Day</w:t></w:r></w:p></w:tc></w:tr>
<w:tr><w:tc><w:p><w:r><w:t>Alex</w:t></w:r></w:p></w:tc><w:tc><w:p><w:r><w:t>Friday</w:t></w:r></w:p></w:tc></w:tr>
</w:tbl>
<w:sectPr><w:headerReference w:type="default" r:id="rId3"/><w:footerReference w:type="default" r:id="rId4"/>
<w:pgSz w:w="12240" w:h="15840"/><w:pgMar w:top="1440" w:right="1440" w:bottom="1440" w:left="1440" w:header="720" w:footer="720" w:gutter="0"/></w:sectPr>
</w:body></w:document>"#
    );
    let comments = format!(
        r#"<w:comments xmlns:w="{WML_NS}" xmlns:w14="http://schemas.microsoft.com/office/word/2010/wordml">
<w:comment w:id="0" w:author="Sam" w:date="2024-10-01T09:02:00Z"><w:p w14:paraId="00000001"><w:r><w:t>Confirm timing?</w:t></w:r></w:p></w:comment>
<w:comment w:id="1" w:author="Alex" w:date="2024-10-01T09:03:00Z"><w:p w14:paraId="00000002"><w:r><w:t>Confirmed.</w:t></w:r></w:p></w:comment>
</w:comments>"#
    );
    let extended = r#"<w15:commentsEx xmlns:w15="http://schemas.microsoft.com/office/word/2012/wordml">
<w15:commentEx w15:paraId="00000001" w15:done="0"/>
<w15:commentEx w15:paraId="00000002" w15:paraIdParent="00000001" w15:done="0"/>
</w15:commentsEx>"#;
    let story = |tag: &str, text: &str| {
        format!(r#"<w:{tag} xmlns:w="{WML_NS}"><w:p><w:r><w:t>{text}</w:t></w:r></w:p></w:{tag}>"#)
    };
    Parts::from([
        (CONTENT_TYPES_PART, types),
        (PACKAGE_RELS_PART, root),
        (DOCUMENT_RELS_PART, rels),
        (DOCUMENT_PART, document),
        (COMMENTS, comments),
        (EXTENDED, extended.into()),
        (HEADER, story("hdr", "Relay review")),
        (FOOTER, story("ftr", "Internal draft")),
    ])
}

/// Build a reproducible DOCX with fixed ZIP metadata, authors and timestamps.
pub fn relay_review_fixture() -> Result<Vec<u8>, Error> {
    let mut zip = ZipWriter::new(Cursor::new(Vec::new()));
    let options = SimpleFileOptions::default()
        .compression_method(CompressionMethod::Stored)
        .last_modified_time(
            DateTime::from_date_and_time(2024, 10, 1, 9, 4, 0).map_err(|_| Error::Package)?,
        );
    for (name, xml) in specimen() {
        zip.start_file(name, options).map_err(|_| Error::Package)?;
        zip.write_all(xml.as_bytes()).map_err(|_| Error::Package)?;
    }
    Ok(zip.finish().map_err(|_| Error::Package)?.into_inner())
}

// Compare expanded names, unordered attributes and ordered content. The trusted
// specimen bounds recursion. Whitespace in text runs remains significant.
fn matches_node(expected: Node<'_, '_>, actual: Node<'_, '_>) -> bool {
    if expected.node_type() != actual.node_type() {
        return false;
    }
    if expected.is_text() {
        return expected.text() == actual.text();
    }
    if expected.tag_name() != actual.tag_name()
        || expected.attributes().len() != actual.attributes().len()
        || expected.attributes().any(|a| {
            a.namespace().map_or_else(
                || actual.attribute(a.name()),
                |ns| actual.attribute((ns, a.name())),
            ) != Some(a.value())
        })
    {
        return false;
    }
    let significant = |n: &Node<'_, '_>| {
        n.is_element()
            || (n.is_text()
                && (matches!(expected.tag_name().name(), "t" | "delText")
                    || !n.text().unwrap_or_default().trim().is_empty()))
    };
    // OPC declarations form sets. Equal cardinality and a match for every
    // distinct specimen entry also rule out duplicate or omitted mappings.
    if matches!(
        expected.tag_name().namespace(),
        Some(CONTENT_TYPES_NS | PACKAGE_RELS_NS)
    ) && matches!(expected.tag_name().name(), "Types" | "Relationships")
    {
        return expected.children().filter(significant).count()
            == actual.children().filter(significant).count()
            && expected.children().filter(significant).all(|child| {
                actual
                    .children()
                    .filter(significant)
                    .any(|other| matches_node(child, other))
            });
    }
    let mut children = actual.children().filter(significant);
    for child in expected.children().filter(significant) {
        if !children
            .next()
            .is_some_and(|other| matches_node(child, other))
        {
            return false;
        }
    }
    children.next().is_none()
}

/// Verify a returned package and produce its clean two-page print proof.
/// This closed fixture permits repacking and XML formatting changes, but
/// deliberately rejects additional parts, changed IDs and altered run boundaries.
pub fn verify_roundtrip(bytes: &[u8]) -> Result<PdfExportResult, Error> {
    let limits = Limits {
        max_entries: 8,
        max_total_uncompressed_bytes: 512 * 1024,
        ..Limits::default()
    };
    let (mut archive, _) = checked_archive(bytes, &limits).map_err(|_| Error::Package)?;
    let mut budget = DecompressionBudget::new(limits.max_total_uncompressed_bytes);
    let mut parts = Parts::new();
    for (name, expected) in specimen() {
        let invalid = Error::InvalidPart(name);
        let raw = budget
            .read_part(&mut archive, name, 64 * 1024)
            .map_err(|_| invalid)?
            .ok_or(invalid)?;
        let xml = String::from_utf8(raw).map_err(|_| invalid)?;
        if name == DOCUMENT_PART
            && revision_id_guard::validate(&xml)
                .map_err(|_| Error::Revisions)?
                .revisions
                != 2
        {
            return Err(Error::Revisions);
        }
        let reference = parse_xml(name, &expected).map_err(|_| invalid)?;
        let actual = parse_xml(name, &xml).map_err(|_| invalid)?;
        if !matches_node(reference.root_element(), actual.root_element()) {
            return Err(invalid);
        }
        parts.insert(name, xml);
    }
    let doc = parse_xml(DOCUMENT_PART, &parts[DOCUMENT_PART]).map_err(|_| Error::Package)?;
    let mut paras = doc.descendants().filter(|n| n.has_tag_name((WML_NS, "p")));
    let first = paras.next().ok_or(Error::Review)?;
    let heading = paras.next().ok_or(Error::Pagination)?;
    // The review parser owns body fragments, not tables or section properties.
    let mut namespaces = String::new();
    for ns in first.namespaces().filter(|ns| ns.uri() == WML_NS) {
        match ns.name() {
            Some("w") => {}
            Some(prefix) => namespaces.push_str(&format!(r#" xmlns:{prefix}="{WML_NS}""#)),
            None => namespaces.push_str(&format!(r#" xmlns="{WML_NS}""#)),
        }
    }
    let body = format!(
        r#"<w:body xmlns:w="{WML_NS}"{namespaces}>{}</w:body>"#,
        &parts[DOCUMENT_PART][first.range()]
    );
    let fragments =
        OoxmlFragments::new_with_comments_extended(body, &parts[COMMENTS], &parts[EXTENDED]);
    let threads = CommentThreads::from_ooxml_fragments(&fragments).map_err(|_| Error::Review)?;
    let mut review = ReviewDocument::from_ooxml_fragments(&fragments).map_err(|_| Error::Review)?;
    let saved = review.to_ooxml_fragments().map_err(|_| Error::Review)?;
    if threads.anchor(0).map_err(|_| Error::Review)?
        != (CommentAnchor {
            paragraph: 0,
            start: 7,
            end: 15,
        })
        || threads.link(1).map_err(|_| Error::Review)?.parent_id != Some(0)
        || CommentThreads::from_ooxml_fragments(&saved).map_err(|_| Error::Review)? != threads
    {
        return Err(Error::Review);
    }
    review.accept_all();
    let accepted = review.raw_paragraph_text(0).map_err(|_| Error::Review)?;
    if accepted != "Review delivery on Friday" {
        return Err(Error::Review);
    }
    print_proof(&parts, accepted, heading, doc.root_element())
}

fn text_of(node: Node<'_, '_>) -> String {
    node.descendants()
        .filter(|n| n.has_tag_name((WML_NS, "t")))
        .filter_map(|n| n.text())
        .collect()
}

// Section geometry is pinned by the XML comparison. Project each table row
// onto one line for pagination, without claiming table-border fidelity.
fn print_proof(
    parts: &Parts,
    accepted: String,
    heading: Node<'_, '_>,
    root: Node<'_, '_>,
) -> Result<PdfExportResult, Error> {
    let story = |part: &'static str| {
        let xml = parse_xml(part, &parts[part]).map_err(|_| Error::InvalidPart(part))?;
        Ok(HeaderFooterBinding::new()
            .with_odd(HeaderFooterContent::text(text_of(xml.root_element()))))
    };
    let section = Section::letter()
        .with_margins(Margins::all(1440))
        .with_header_footer_distances(720, 720)
        .with_headers(story(HEADER)?)
        .with_footers(story(FOOTER)?);
    let mut layout = LayoutDocument::new(section);
    layout.append_paragraph(LayoutParagraph::text(accepted));
    let page_break = heading
        .descendants()
        .any(|n| n.has_tag_name((WML_NS, "pageBreakBefore")));
    // The specimen comparison pins a single directly formatted heading run.
    let properties = heading
        .descendants()
        .find(|n| n.has_tag_name((WML_NS, "rPr")))
        .ok_or(Error::InvalidPart(DOCUMENT_PART))?;
    let (style, _) = crate::wordml::parse_run_properties(properties)
        .map_err(|_| Error::InvalidPart(DOCUMENT_PART))?;
    let run = LayoutRun::new(text_of(heading), style);
    layout.append_paragraph(LayoutParagraph::new(vec![run]).with_page_break_before(page_break));
    for row in root
        .descendants()
        .filter(|n| n.has_tag_name((WML_NS, "tr")))
    {
        let cells = row
            .children()
            .filter(|n| n.has_tag_name((WML_NS, "tc")))
            .map(text_of)
            .collect::<Vec<_>>();
        layout.append_paragraph(LayoutParagraph::text(cells.join(" | ")));
    }
    let mut options = PdfExportOptions::default();
    let all = export_layout_pdf(&layout, &options).map_err(|_| Error::Pagination)?;
    options.page_selection = PdfPageSelection::parse("2").map_err(|_| Error::Pagination)?;
    let last = export_layout_pdf(&layout, &options).map_err(|_| Error::Pagination)?;
    let pdf = String::from_utf8_lossy(&all.bytes);
    let selected = String::from_utf8_lossy(&last.bytes);
    if all.total_pages != 2
        || all.exported_pages != [1, 2]
        || last.total_pages != 2
        || last.exported_pages != [2]
        || pdf.matches("/MediaBox [0 0 612.000 792.000]").count() != 2
        || pdf.matches("Relay review").count() != 2
        || pdf.matches("Internal draft").count() != 2
        || !pdf.contains("Review delivery on Friday")
        || pdf.contains("Monday")
        || pdf.contains("Confirm timing?")
        || !selected.contains("Handoff")
        || selected.contains("delivery")
        || !selected.contains("Alex | Friday")
        || !selected.contains("Relay review")
        || !selected.contains("Internal draft")
    {
        return Err(Error::Pagination);
    }
    Ok(all)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn changed(part: &'static str, before: &str, after: &str) -> Vec<u8> {
        let xml = &specimen()[part];
        assert!(xml.contains(before));
        crate::save::rewrite_part(
            &relay_review_fixture().unwrap(),
            part,
            xml.replacen(before, after, 1).as_bytes(),
            &Limits::default(),
        )
        .unwrap()
    }

    #[test]
    fn deterministic_repacked_review_and_print() {
        let fixture = relay_review_fixture().unwrap();
        assert_eq!(fixture, relay_review_fixture().unwrap());
        let proof = verify_roundtrip(&fixture).unwrap();
        assert_eq!(proof.exported_pages, [1, 2]);
        let repacked = changed(DOCUMENT_PART, "<w:body>", "<w:body>  \n");
        assert_ne!(fixture, repacked);
        assert_eq!(proof, verify_roundtrip(&repacked).unwrap());
        let parts = specimen();
        let lines: Vec<_> = parts[DOCUMENT_RELS_PART].lines().collect();
        let reordered = changed(
            DOCUMENT_RELS_PART,
            &lines[1..3].join("\n"),
            &format!("{}\n{}", lines[2], lines[1]),
        );
        assert_eq!(proof, verify_roundtrip(&reordered).unwrap());
    }

    #[test]
    fn rejects_moved_dangling_and_detached_comments() {
        for (part, old, new) in [
            (
                DOCUMENT_PART,
                r#"<w:commentRangeStart w:id="0"/><w:r><w:t>delivery</w:t></w:r>"#,
                r#"<w:r><w:t>delivery</w:t></w:r><w:commentRangeStart w:id="0"/>"#,
            ),
            (DOCUMENT_PART, r#"<w:commentRangeEnd w:id="0"/>"#, ""),
            (
                DOCUMENT_PART,
                r#"commentReference w:id="1""#,
                r#"commentReference w:id="8""#,
            ),
            (EXTENDED, r#"w15:paraIdParent="00000001""#, ""),
        ] {
            assert_eq!(
                verify_roundtrip(&changed(part, old, new)),
                Err(Error::InvalidPart(part))
            );
        }
    }

    #[test]
    fn rejects_broken_revision_ids() {
        for id in ["10", "-1", "bad"] {
            assert_eq!(
                verify_roundtrip(&changed(
                    DOCUMENT_PART,
                    r#"w:id="11""#,
                    &format!(r#"w:id="{id}""#)
                )),
                Err(Error::Revisions)
            );
        }
    }

    #[test]
    fn every_override_is_required() {
        let parts = specimen();
        let overrides = parts[CONTENT_TYPES_PART]
            .lines()
            .filter(|l| l.starts_with("<Override"))
            .collect::<Vec<_>>();
        assert_eq!(overrides.len(), 5);
        for line in overrides {
            assert_eq!(
                verify_roundtrip(&changed(CONTENT_TYPES_PART, line, "")),
                Err(Error::InvalidPart(CONTENT_TYPES_PART))
            );
        }
    }

    #[test]
    fn rejects_run_table_story_relationship_and_print_changes() {
        for (part, old, new) in [
            (DOCUMENT_PART, "<w:b/>", ""),
            (DOCUMENT_PART, "Monday", "Tuesday"),
            (DOCUMENT_PART, "<w:pageBreakBefore/>", ""),
            (DOCUMENT_PART, "12240", "11906"),
            (DOCUMENT_PART, r#"<w:gridCol w:w="4680"/>"#, ""),
            (HEADER, "Relay", "Other"),
            (FOOTER, "draft", "final"),
            (DOCUMENT_RELS_PART, "header1.xml", "footer1.xml"),
        ] {
            assert_eq!(
                verify_roundtrip(&changed(part, old, new)),
                Err(Error::InvalidPart(part))
            );
        }
    }
}
