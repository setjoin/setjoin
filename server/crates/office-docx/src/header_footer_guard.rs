//! Strict, read-only admission of unpacked Word header and footer parts.
//!
//! Unlike [crate::header_footer_sections], each explicit reference must own
//! one relationship and one distinct part. Inherited slots consume nothing.
//! This accepts a passive WordprocessingML subset. Fields, hyperlinks, objects,
//! foreign markup and secondary relationships are outside the subset.
//! No ZIP access, target resolution outside the inventory or rendering occurs.

#![forbid(unsafe_code)]

use std::collections::{BTreeMap, BTreeSet};

use roxmltree::{Document, Node, ParsingOptions};

pub use crate::header_footer_sections::{MAX_PARTS, MAX_RELATIONSHIPS, MAX_SECTIONS};
use crate::package::{DOCUMENT_REL_TYPES, PACKAGE_RELS_NS, WML_NS as W};
pub use crate::toc::MAX_XML_BYTES;

const REL: &str = "http://schemas.openxmlformats.org/officeDocument/2006/relationships";
const XML: &str = "http://www.w3.org/XML/1998/namespace";
const MAX_NODES: u32 = 262_144;
/// Combined UTF-8 bytes of the document, relationships and all supplied parts.
pub const MAX_TOTAL_BYTES: usize = 16 * 1024 * 1024;
/// Element depth including the root and any self-closing leaf.
pub const MAX_XML_DEPTH: usize = 64;

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Counts {
    pub headers: usize,
    pub footers: usize,
}

/// No parser diagnostics, part names, targets or document identifiers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    Limit,
    InvalidXml,
    UnsupportedMarkup,
    InvalidPart,
    InvalidRelationship,
    InvalidSection,
    InvalidReference,
    DuplicateSlot,
    UnmatchedPart,
    UnmatchedRelationship,
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "DOCX header/footer guard error {self:?}")
    }
}

impl std::error::Error for Error {}

type Result<T> = std::result::Result<T, Error>;

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Kind {
    Header,
    Footer,
}

/// Supply word/document.xml, its complete optional .rels XML and all
/// (package name, XML) pairs for headers and footers, e.g. word/header1.xml.
/// Include any secondary relationship files in the inventory so they are
/// refused. Only standard internal formatting links may accompany the links
/// being checked. Their contents remain outside this guard.
pub fn validate(
    document_xml: &str,
    relationships_xml: Option<&str>,
    parts: &[(&str, &str)],
) -> Result<Counts> {
    if parts.len() > MAX_PARTS {
        return Err(Error::Limit);
    }
    let mut remaining = MAX_TOTAL_BYTES;
    for xml in std::iter::once(document_xml)
        .chain(relationships_xml)
        .chain(parts.iter().map(|&(_, xml)| xml))
    {
        if xml.len() > MAX_XML_BYTES {
            return Err(Error::Limit);
        }
        remaining = remaining.checked_sub(xml.len()).ok_or(Error::Limit)?;
    }

    let mut inventory = BTreeMap::new();
    let mut counts = Counts::default();
    for &(name, xml) in parts {
        if name.len() > 128 {
            return Err(Error::Limit);
        }
        let file = name.strip_prefix("word/").ok_or(Error::InvalidPart)?;
        let stem = file.strip_suffix(".xml").ok_or(Error::InvalidPart)?;
        let digits = |s: &str| !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit());
        let (kind, root, count) = if stem.strip_prefix("header").is_some_and(digits) {
            (Kind::Header, "hdr", &mut counts.headers)
        } else if stem.strip_prefix("footer").is_some_and(digits) {
            (Kind::Footer, "ftr", &mut counts.footers)
        } else {
            return Err(Error::InvalidPart);
        };
        if inventory.insert(file, kind).is_some() {
            return Err(Error::InvalidPart);
        }
        word_part(xml, root)?;
        *count = count.checked_add(1).ok_or(Error::Limit)?;
    }

    // Consume each edge once. Leftovers at either boundary are orphans.
    let mut links = match relationships_xml {
        Some(xml) => relationships(xml, &mut inventory)?,
        None => BTreeMap::new(),
    };
    if !inventory.is_empty() {
        return Err(Error::UnmatchedPart);
    }
    let document = word_part(document_xml, "document")?;
    sections(&document, &mut links)?;
    if !links.is_empty() {
        return Err(Error::UnmatchedRelationship);
    }
    Ok(counts)
}

// roxmltree reserves space based on raw delimiters and descends recursively.
// Check the depth before parsing. Quoted '>', comments, CDATA and processing
// instructions cannot be allowed to simulate closing tags.
fn preflight(xml: &str) -> Result<()> {
    if xml.matches('<').count() > MAX_NODES as usize
        || xml.matches('=').count() > 65_536
        || xml.matches("xmlns").count() > 128
    {
        return Err(Error::Limit);
    }
    let mut rest = xml;
    let mut depth = 0usize;
    while let Some((_, tag)) = rest.split_once('<') {
        // Opening delimiters cannot also supply bytes of the terminator.
        if let Some(comment) = tag.strip_prefix("!--") {
            rest = comment.split_once("-->").ok_or(Error::InvalidXml)?.1;
            continue;
        }
        if let Some(cdata) = tag.strip_prefix("![CDATA[") {
            rest = cdata.split_once("]]>").ok_or(Error::InvalidXml)?.1;
            continue;
        }
        if let Some(instruction) = tag.strip_prefix('?') {
            rest = instruction.split_once("?>").ok_or(Error::InvalidXml)?.1;
            continue;
        }
        if tag.starts_with('!') {
            return Err(Error::InvalidXml);
        }
        let header = crate::model::tag_header(tag).ok_or(Error::InvalidXml)?;
        rest = tag
            .strip_prefix(header)
            .and_then(|s| s.strip_prefix('>'))
            .ok_or(Error::InvalidXml)?;
        if header.len() > 16_384 || header.matches('=').count() > 128 {
            return Err(Error::Limit);
        }
        if header.starts_with('/') {
            depth = depth.checked_sub(1).ok_or(Error::InvalidXml)?;
        } else if depth >= MAX_XML_DEPTH {
            return Err(Error::Limit);
        } else if !header.ends_with('/') {
            depth = depth.checked_add(1).ok_or(Error::Limit)?;
        }
    }
    if depth != 0 {
        return Err(Error::InvalidXml);
    }
    Ok(())
}

fn parse<'a>(xml: &'a str, namespace: &str, root: &str) -> Result<Document<'a>> {
    preflight(xml)?;
    let doc = Document::parse_with_options(
        xml,
        ParsingOptions {
            allow_dtd: false,
            nodes_limit: MAX_NODES,
            ..Default::default()
        },
    )
    .map_err(|_| Error::InvalidXml)?;
    if !doc.root_element().has_tag_name((namespace, root)) {
        return Err(Error::InvalidPart);
    }
    check_nodes(&doc)?;
    Ok(doc)
}

fn check_nodes(doc: &Document<'_>) -> Result<()> {
    for n in doc.descendants() {
        if n.is_pi() {
            return Err(Error::UnsupportedMarkup);
        }
        // ancestors() includes the element itself. Exclude the synthetic document root.
        if n.is_element() && n.ancestors().filter(Node::is_element).count() > MAX_XML_DEPTH {
            return Err(Error::Limit);
        }
        if n.tag_name().name().len() > 128
            || n.attributes()
                .any(|a| a.name().len() > 128 || a.value().len() > 4096)
        {
            return Err(Error::Limit);
        }
        if n.is_text()
            && n.text().is_some_and(|s| !s.trim().is_empty())
            && !n.parent_element().is_some_and(|p| p.has_tag_name((W, "t")))
        {
            return Err(Error::InvalidXml);
        }
    }
    Ok(())
}

fn word_part<'a>(xml: &'a str, root: &str) -> Result<Document<'a>> {
    let doc = parse(xml, W, root)?;
    let document = root == "document";
    for n in doc.descendants().filter(Node::is_element) {
        let tag = n.tag_name();
        if tag.namespace() != Some(W) {
            return Err(Error::UnsupportedMarkup);
        }
        // Reference attributes are checked as an exact pair in check_section.
        if matches!(tag.name(), "headerReference" | "footerReference") {
            if !document
                || !n
                    .parent_element()
                    .is_some_and(|p| p.has_tag_name((W, "sectPr")))
            {
                return Err(Error::InvalidReference);
            }
            continue;
        }
        if n != doc.root_element() {
            match tag.name() {
                "body" if document && n.parent_element() == Some(doc.root_element()) => {}
                "sectPr" if document => {}
                "titlePg"
                    if document
                        && n.parent_element()
                            .is_some_and(|p| p.has_tag_name((W, "sectPr"))) => {}
                "pgSz" | "pgMar" | "pgNumType" | "type" | "cols" | "col" | "docGrid" | "p"
                | "pPr" | "pStyle" | "jc" | "ind" | "spacing" | "tabs" | "tab" | "keepNext"
                | "keepLines" | "pageBreakBefore" | "widowControl" | "numPr" | "ilvl" | "numId"
                | "r" | "rPr" | "rStyle" | "rFonts" | "b" | "i" | "u" | "strike" | "color"
                | "highlight" | "sz" | "szCs" | "lang" | "t" | "br" | "cr" | "tbl" | "tblPr"
                | "tblStyle" | "tblW" | "tblGrid" | "gridCol" | "tr" | "trPr" | "tc" | "tcPr"
                | "tcW" => {}
                _ => return Err(Error::UnsupportedMarkup),
            }
        }
        for a in n.attributes() {
            match (a.namespace(), a.name()) {
                (Some(XML), "space") if matches!(a.value(), "default" | "preserve") => {}
                (
                    Some(W),
                    "val" | "type" | "w" | "h" | "orient" | "top" | "bottom" | "left" | "right"
                    | "header" | "footer" | "gutter" | "fmt" | "start" | "num" | "space"
                    | "linePitch" | "line" | "lineRule" | "before" | "after" | "pos" | "leader"
                    | "firstLine" | "hanging" | "ascii" | "hAnsi" | "eastAsia" | "cs" | "bidi"
                    | "rsidR" | "rsidRPr" | "rsidRDefault" | "rsidP" | "rsidSect",
                ) => {}
                _ => return Err(Error::UnsupportedMarkup),
            }
        }
    }
    Ok(doc)
}

fn relationships(
    xml: &str,
    inventory: &mut BTreeMap<&str, Kind>,
) -> Result<BTreeMap<String, Kind>> {
    let doc = parse(xml, PACKAGE_RELS_NS, "Relationships")?;
    let root = doc.root_element();
    if root.attributes().len() != 0 {
        return Err(Error::InvalidRelationship);
    }
    let mut seen = BTreeSet::new();
    let mut links = BTreeMap::new();
    for n in root.children().filter(Node::is_element) {
        if seen.len() >= MAX_RELATIONSHIPS {
            return Err(Error::Limit);
        }
        let mode = n.attribute("TargetMode");
        if !n.has_tag_name((PACKAGE_RELS_NS, "Relationship"))
            || n.children().any(|c| c.is_element())
            || n.attributes().any(|a| a.namespace().is_some())
            || n.attributes().len() != if mode.is_some() { 4 } else { 3 }
            || mode.is_some_and(|value| value != "Internal")
        {
            return Err(Error::InvalidRelationship);
        }
        let id = n.attribute("Id").ok_or(Error::InvalidRelationship)?;
        if id.len() > 128
            || !id.starts_with(|c: char| c.is_ascii_alphabetic() || c == '_')
            || !id
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.'))
            || !seen.insert(id)
        {
            return Err(Error::InvalidRelationship);
        }

        // Compare decoded targets against exact filenames. No URL decoding,
        // path cleanup, traversal or aliases other than the package-root form.
        let target = n.attribute("Target").ok_or(Error::InvalidRelationship)?;
        let file = target.strip_prefix("/word/").unwrap_or(target);
        let ty = n.attribute("Type").ok_or(Error::InvalidRelationship)?;
        let kind = ty.strip_prefix(REL).and_then(|s| s.strip_prefix('/'));
        let expected = match kind {
            Some("header") => Kind::Header,
            Some("footer") => Kind::Footer,
            Some(name) if DOCUMENT_REL_TYPES.contains(&ty) => {
                let valid = if name == "theme" {
                    file == "theme/theme1.xml"
                } else {
                    file.strip_suffix(".xml") == Some(name)
                };
                if !valid {
                    return Err(Error::InvalidRelationship);
                }
                continue;
            }
            _ => return Err(Error::InvalidRelationship),
        };
        if inventory.remove(file) != Some(expected) {
            return Err(Error::UnmatchedPart);
        }
        links.insert(id.to_owned(), expected);
    }
    Ok(links)
}

fn sections(doc: &Document<'_>, links: &mut BTreeMap<String, Kind>) -> Result<()> {
    let mut children = doc.root_element().children().filter(Node::is_element);
    let body = children
        .next()
        .filter(|n| n.has_tag_name((W, "body")) && children.next().is_none())
        .ok_or(Error::InvalidSection)?;
    // Each paragraph break adds one section to the (possibly implicit) last.
    let mut count = 1usize;
    for section in body.descendants().filter(|n| n.has_tag_name((W, "sectPr"))) {
        let parent = section.parent_element().ok_or(Error::InvalidSection)?;
        if parent == body {
            if section.next_sibling_element().is_some() {
                return Err(Error::InvalidSection);
            }
        } else {
            let p = parent.parent_element().ok_or(Error::InvalidSection)?;
            if !parent.has_tag_name((W, "pPr"))
                || !p.has_tag_name((W, "p"))
                || p.parent_element() != Some(body)
                || p.children().filter(|n| n.has_tag_name((W, "pPr"))).count() != 1
                || parent
                    .children()
                    .filter(|n| n.has_tag_name((W, "sectPr")))
                    .count()
                    != 1
            {
                return Err(Error::InvalidSection);
            }
            count = count.checked_add(1).ok_or(Error::Limit)?;
            if count > MAX_SECTIONS {
                return Err(Error::Limit);
            }
        }
        check_section(section, links)?;
    }
    Ok(())
}

fn check_section(section: Node<'_, '_>, links: &mut BTreeMap<String, Kind>) -> Result<()> {
    let mut slots = BTreeSet::new();
    let mut title_page = false;
    for n in section.children().filter(Node::is_element) {
        let kind = match n.tag_name().name() {
            "headerReference" => Kind::Header,
            "footerReference" => Kind::Footer,
            "titlePg" => {
                let val = n.attribute((W, "val"));
                if title_page
                    || n.attributes().len() != usize::from(val.is_some())
                    || n.children().any(|c| c.is_element())
                    || !matches!(
                        val,
                        None | Some("true" | "on" | "1" | "false" | "off" | "0")
                    )
                {
                    return Err(Error::InvalidSection);
                }
                title_page = true;
                continue;
            }
            _ => continue,
        };
        let slot = n.attribute((W, "type")).ok_or(Error::InvalidReference)?;
        let id = n.attribute((REL, "id")).ok_or(Error::InvalidReference)?;
        if !matches!(slot, "default" | "first" | "even")
            || n.attributes().len() != 2
            || n.children().any(|c| c.is_element())
        {
            return Err(Error::InvalidReference);
        }
        if !slots.insert((kind, slot)) {
            return Err(Error::DuplicateSlot);
        }
        if links.remove(id) != Some(kind) {
            return Err(Error::UnmatchedRelationship);
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;
    use proptest::test_runner::RngSeed;

    const H: &str = "word/header1.xml";
    const REF: &str = "<w:headerReference w:type='default' r:id='h'/>";

    fn document(body: &str) -> String {
        format!("<w:document xmlns:w='{W}' xmlns:r='{REL}'><w:body>{body}</w:body></w:document>")
    }

    fn section(content: &str) -> String {
        format!("<w:sectPr>{content}</w:sectPr>")
    }

    fn paragraph(content: &str) -> String {
        format!("<w:p><w:pPr>{}</w:pPr></w:p>", section(content))
    }

    fn rels(content: &str) -> String {
        format!("<Relationships xmlns='{PACKAGE_RELS_NS}'>{content}</Relationships>")
    }

    fn link(id: &str, kind: &str, target: &str) -> String {
        format!("<Relationship Id='{id}' Type='{REL}/{kind}' Target='{target}'/>")
    }

    fn header(content: &str) -> String {
        format!("<w:hdr xmlns:w='{W}' xmlns:r='{REL}'>{content}</w:hdr>")
    }

    fn single(xml: &str) -> Result<Counts> {
        validate(
            &document(&section(REF)),
            Some(&rels(&link("h", "header", "header1.xml"))),
            &[(H, xml)],
        )
    }

    #[test]
    fn all_six_slots_are_independent_and_omissions_inherit() {
        assert_eq!(validate(&document(""), None, &[]), Ok(Counts::default()));
        let mut refs = String::new();
        let mut links = link("s", "styles", "styles.xml");
        let mut parts = Vec::new();
        for (kind, root) in [("header", "hdr"), ("footer", "ftr")] {
            for (i, slot) in ["first", "default", "even"].into_iter().enumerate() {
                let id = format!("{kind}{i}");
                refs.push_str(&format!("<w:{kind}Reference w:type='{slot}' r:id='{id}'/>"));
                links.push_str(&link(&id, kind, &format!("/word/{id}.xml")));
                parts.push((
                    format!("word/{id}.xml"),
                    format!("<{root} xmlns='{W}'><p/></{root}>"),
                ));
            }
        }
        let body = paragraph(&refs) + &paragraph("") + &section(REF);
        let doc = document(&body)
            .replace("w:", "x:")
            .replace("xmlns:w", "xmlns:x");
        links.push_str(
            &link("h", "header", "header4.xml").replace("/>", " TargetMode='Internal'/>"),
        );
        parts.push(("word/header4.xml".into(), header("<w:p/>")));
        let parts: Vec<_> = parts
            .iter()
            .map(|(n, x)| (n.as_str(), x.as_str()))
            .collect();
        assert_eq!(
            validate(&doc, Some(&rels(&links)), &parts),
            Ok(Counts {
                headers: 4,
                footers: 3
            })
        );
    }

    #[test]
    fn each_explicit_reference_consumes_a_unique_relationship_and_part() {
        let doc = document(&section(REF));
        let h = header("");
        let parts = [(H, h.as_str())];
        let first = link("h", "header", "header1.xml");
        let edges = rels(&first);
        assert_eq!(validate(&doc, None, &[]), Err(Error::UnmatchedRelationship));
        assert_eq!(validate(&doc, Some(&edges), &[]), Err(Error::UnmatchedPart));
        assert_eq!(
            validate(&document(""), None, &parts),
            Err(Error::UnmatchedPart)
        );
        assert_eq!(
            validate(&document(""), Some(&edges), &parts),
            Err(Error::UnmatchedRelationship)
        );
        assert_eq!(
            validate(&doc, Some(&edges), &[(H, &h), (H, &h)]),
            Err(Error::InvalidPart)
        );
        for body in [
            paragraph(REF) + &section(REF),
            section(&(REF.to_owned() + &REF.replace("default", "even"))),
        ] {
            assert_eq!(
                validate(&document(&body), Some(&edges), &parts),
                Err(Error::UnmatchedRelationship)
            );
        }
        let alias = first.clone() + &link("other", "header", "/word/header1.xml");
        assert_eq!(
            validate(&doc, Some(&rels(&alias)), &parts),
            Err(Error::UnmatchedPart)
        );
        let same_id = first.clone() + &link("h", "settings", "settings.xml");
        assert_eq!(
            validate(&doc, Some(&rels(&same_id)), &parts),
            Err(Error::InvalidRelationship)
        );
        let duplicate = section(&(REF.to_owned() + &REF.replace("'h'", "'other'")));
        let two = first + &link("other", "header", "header2.xml");
        assert_eq!(
            validate(
                &document(&duplicate),
                Some(&rels(&two)),
                &[(H, &h), ("word/header2.xml", &h)]
            ),
            Err(Error::DuplicateSlot)
        );
    }

    #[test]
    fn exact_qualified_references_and_section_placement_are_required() {
        let h = header("");
        let edges = rels(&link("h", "header", "header1.xml"));
        for body in [
            REF.to_owned(),
            format!("<w:p>{}</w:p>", section(REF)),
            section(REF) + "<w:p/>",
            section(&REF.replace("default", "odd")),
            section(&REF.replace("default", "First")),
            section(&REF.replace("w:type", "type")),
            section(&REF.replace("r:id", "w:id")),
            section(&REF.replace("w:header", "r:header")),
            section(&REF.replace("headerReference", "footerReference")),
            section(&REF.replace("/>", " w:val='extra'/>")),
            section(&REF.replace("/>", "><w:p/></w:headerReference>")),
        ] {
            assert!(validate(&document(&body), Some(&edges), &[(H, &h)]).is_err());
        }
        assert!(single(&h.replace("hdr", "ftr")).is_err());
        assert!(single(&header(&section(REF))).is_err());
        assert!(single(&header(REF)).is_err());
        assert!(validate(
            &document(&section(REF)),
            Some(&rels(&link("h", "footer", "header1.xml"))),
            &[(H, &h)]
        )
        .is_err());
    }

    #[test]
    fn external_or_active_relationships_are_refused_even_when_unused() {
        let doc = document(&section(REF));
        let good = link("h", "header", "header1.xml");
        for target in [
            "https://example.invalid/header1.xml",
            "//example.invalid/header1.xml",
            "/header1.xml",
            "../word/header1.xml",
            "header1.xml#frag",
            "header1.xml?query",
            "header%31.xml",
            "header1.xml ",
            "word\\header1.xml",
        ] {
            let edges = rels(&link("h", "header", target));
            assert!(validate(&doc, Some(&edges), &[(H, &header(""))]).is_err());
        }
        let passive = link("unused", "settings", "settings.xml");
        for bad in [
            passive.replace("/>", " TargetMode='External'/>"),
            passive.replace("settings.xml", "https://example.invalid"),
            passive.replace("Target=", "xmlns:x='urn:other' x:Target="),
            link("unused", "oleObject", "embeddings/item.bin"),
            link("unused", "package", "settings.xml"),
            link("unused", "hyperlink", "settings.xml"),
            link("unused", "aFChunk", "settings.xml"),
        ] {
            let edges = rels(&(good.clone() + &bad));
            assert_eq!(
                validate(&doc, Some(&edges), &[(H, &header(""))]),
                Err(Error::InvalidRelationship)
            );
        }
        assert!(validate(
            &doc,
            Some(&rels(&good)),
            &[(H, &header("")), ("word/_rels/header1.xml.rels", &rels(""))]
        )
        .is_err());
    }

    #[test]
    fn only_inert_text_and_formatting_survive() {
        let text = "<w:p><w:r><w:t xml:space='preserve'> https://example.invalid &amp; &lt;w:object/&gt; </w:t></w:r></w:p>";
        assert_eq!(
            single(&header(text)),
            Ok(Counts {
                headers: 1,
                footers: 0
            })
        );
        for bad in [
            "<w:hyperlink/>",
            "<w:object/>",
            "<w:control/>",
            "<w:altChunk/>",
            "<w:fldSimple w:instr='HYPERLINK'/>",
            "<w:instrText>LINK</w:instrText>",
            "<w:binData/>",
            "<w:p r:embed='e'/>",
            "<w:p r:id='e'/>",
            "<w:p r:link='e'/>",
            "<w:r w:href='e'/>",
            "<w:p xml:base='e'/>",
            "<w:p xmlns:x='urn:x' x:id='e'/>",
            "<x:OLEObject xmlns:x='urn:objects'/>",
            "<w:p><w:pict/></w:p>",
            "<w:p><w:drawing/></w:p>",
            "<?run action?>",
        ] {
            assert!(single(&header(bad)).is_err());
            assert!(validate(&document(bad), None, &[]).is_err());
        }
        assert!(single(&format!("<!DOCTYPE hdr>{}", header(""))).is_err());
        assert!(single(&header("<w:p>")).is_err());
    }

    #[test]
    fn terminators_cannot_overlap_opening_delimiters() {
        for incomplete in ["<!-->", "<!--->", "<?>"] {
            assert_eq!(preflight(&header(incomplete)), Err(Error::InvalidXml));
        }
        assert!(single(&header("<!-->--><!--->-->")).is_ok());
    }

    #[test]
    fn fake_tags_in_comments_cannot_reset_depth() {
        let open = "<w:p>".repeat(60);
        let close = "</w:p>".repeat(60);
        // The second comment balances the fake closing tags for a vulnerable scanner.
        let xml = header(&format!(
            "{open}<!-->{close}-->{open}{close}<!-->{open}-->{close}"
        ));
        assert_eq!(preflight(&xml), Err(Error::Limit));
        assert_eq!(single(&xml), Err(Error::Limit));
    }

    #[test]
    fn parsed_depth_counts_the_root_and_empty_leaf_independently_of_preflight() {
        for (n, expected) in [
            (MAX_XML_DEPTH - 2, Ok(())),
            (MAX_XML_DEPTH - 1, Err(Error::Limit)),
        ] {
            let xml = header(&format!(
                "{}<w:br/>{}",
                "<w:p>".repeat(n),
                "</w:p>".repeat(n)
            ));
            let doc = Document::parse(&xml).unwrap();
            assert_eq!(check_nodes(&doc), expected);
        }
    }

    #[test]
    fn depth_is_bounded_before_parsing_and_includes_empty_leaves() {
        let nested = |n| {
            header(&format!(
                "{}<w:t><![CDATA[</w:p>]]></w:t><w:br/>{}",
                "<w:p w:val='>'><!-- </w:p> -->".repeat(n),
                "</w:p>".repeat(n)
            ))
        };
        assert!(single(&nested(MAX_XML_DEPTH - 2)).is_ok());
        assert_eq!(single(&nested(MAX_XML_DEPTH - 1)), Err(Error::Limit));
        let deep = "<w:p><!-- </w:p> --><![CDATA[</w:p>]]>".repeat(4096);
        assert_eq!(single(&header(&deep)), Err(Error::Limit));
        assert_eq!(validate(&document(&deep), None, &[]), Err(Error::Limit));
        assert_eq!(
            validate(&document(""), Some(&rels(&deep)), &[]),
            Err(Error::Limit)
        );
        assert_eq!(
            single(&header(&format!("<w:p {}/>", "w:a='>' ".repeat(129)))),
            Err(Error::Limit)
        );
    }

    #[test]
    fn independent_inventory_and_byte_limits_are_inclusive() {
        let doc = document(&section(REF));
        let links = rels(&link("h", "header", "header1.xml"));
        let mut h = header("");
        h.push_str(&" ".repeat(MAX_XML_BYTES - h.len()));
        assert!(single(&h).is_ok());
        let mut padded = doc;
        padded.push_str(&" ".repeat(MAX_TOTAL_BYTES - h.len() - links.len() - padded.len()));
        assert!(validate(&padded, Some(&links), &[(H, &h)]).is_ok());
        padded.push(' ');
        assert_eq!(
            validate(&padded, Some(&links), &[(H, &h)]),
            Err(Error::Limit)
        );
        h.push(' ');
        assert_eq!(single(&h), Err(Error::Limit));
        assert_eq!(
            validate(&document(""), None, &vec![(H, ""); MAX_PARTS + 1]),
            Err(Error::Limit)
        );
        let many: String = (0..=MAX_RELATIONSHIPS)
            .map(|i| link(&format!("r{i}"), "styles", "styles.xml"))
            .collect();
        assert_eq!(
            validate(&document(""), Some(&rels(&many)), &[]),
            Err(Error::Limit)
        );
        let mut body = paragraph("").repeat(MAX_SECTIONS - 1);
        assert!(validate(&document(&body), None, &[]).is_ok());
        body.push_str(&paragraph(""));
        assert_eq!(validate(&document(&body), None, &[]), Err(Error::Limit));
    }

    #[test]
    fn errors_never_reproduce_inputs() {
        let doc = document(&section(&REF.replace("'h'", "'sensitive'")));
        for result in [
            validate(&doc, None, &[]),
            validate(&doc, Some(&rels(&link("h", "header", "sensitive"))), &[]),
            validate(&doc, None, &[("word/sensitive.xml", "")]),
            single(&header("<w:sensitive/>")),
            single("<sensitive>"),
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
            rng_seed: RngSeed::Fixed(0x5E71_0040_0000_0004),
            ..ProptestConfig::default()
        })]

        #[test]
        fn distinct_slots_cannot_share_a_part(a in 1u16..100, b in 1u16..100) {
            let first = format!("header{a}.xml");
            let second = format!("header{b}.xml");
            let links = link("h", "header", &first) + &link("f", "header", &format!("/word/{second}"));
            let refs = REF.to_owned() + &REF.replace("default", "first").replace("'h'", "'f'");
            let doc = document(&section(&refs));
            let h = header("<w:p/>");
            let name = format!("word/{first}");
            let other = format!("word/{second}");
            let mut parts = vec![(name.as_str(), h.as_str())];
            if a != b {
                parts.push((other.as_str(), h.as_str()));
            }
            prop_assert_eq!(validate(&doc, Some(&rels(&links)), &parts).is_ok(), a != b);
        }
    }
}
