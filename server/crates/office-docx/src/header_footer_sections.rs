//! Read-only header and footer resolution on unpacked WordprocessingML parts.
//! Section order is the only inheritance edge. Each section copies the six
//! bindings of its predecessor before applying explicit references, including
//! bindings hidden by the current page flags. Parts are leaves, so neither
//! section inheritance nor part lookup can follow a cycle. Header/footer
//! parts with secondary relationship references are outside this subset.
//!
//! This inspects bindings only. It never renders fields, opens a ZIP, fetches
//! a relationship target or changes the package editor's admission rules.

#![forbid(unsafe_code)]

use std::collections::{BTreeMap, BTreeSet};

use roxmltree::{Document, Node, ParsingOptions};

use crate::package::{PACKAGE_RELS_NS, WML_NS as W};

const REL: &str = "http://schemas.openxmlformats.org/officeDocument/2006/relationships";

/// Includes the final section, even when its properties are implicit.
pub const MAX_SECTIONS: usize = 4096;
/// Combined header and footer part count.
pub const MAX_PARTS: usize = 512;
pub const MAX_RELATIONSHIPS: usize = 1024;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Error {
    Limit(&'static str),
    Invalid(&'static str),
    UnsafeXml,
    MissingRelationship(String),
    MissingPart(String),
    OrphanRelationship(String),
    OrphanPart(String),
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "DOCX header/footer error {self:?}")
    }
}

impl std::error::Error for Error {}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Binding {
    pub relationship_id: String,
    pub part_name: String,
    /// Zero-based section that last explicitly set this slot.
    pub source_section: usize,
}

/// An unbound header or footer renders blank.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PageBindings {
    pub header: Option<Binding>,
    pub footer: Option<Binding>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Section {
    pub title_page: bool,
    pub even_and_odd_headers: bool,
    pub default: PageBindings,
    pub first: PageBindings,
    pub even: PageBindings,
}

impl Section {
    /// Section pages are one-based. Displayed numbering can restart at zero.
    /// A distinct first page takes precedence over even parity.
    pub fn for_page(&self, section_page: u32, displayed_page: u32) -> Result<&PageBindings, Error> {
        if section_page == 0 {
            return Err(Error::Invalid("page number"));
        }
        if self.title_page && section_page == 1 {
            Ok(&self.first)
        } else if self.even_and_odd_headers && displayed_page.is_multiple_of(2) {
            Ok(&self.even)
        } else {
            Ok(&self.default)
        }
    }
}

/// Resolve document sections in order. Supply the document XML, optional
/// settings and document relationships XML, and the complete inventory of
/// (package name, XML) pairs for headers and footers only. Names follow the
/// template editor's `word/header1.xml` or `word/footer1.xml` convention.
///
/// Explicit references are checked even for disabled variants. A part may be
/// shared, but every supplied part and every header/footer relationship must
/// be used. Other internal document relationships are never traversed.
pub fn resolve(
    document_xml: &str,
    settings_xml: Option<&str>,
    relationships_xml: Option<&str>,
    parts: &[(&str, &str)],
) -> Result<Vec<Section>, Error> {
    if parts.len() > MAX_PARTS {
        return Err(Error::Limit("parts"));
    }
    let limits = crate::Limits::default();
    let mut remaining = limits.max_total_uncompressed_bytes;
    for xml in std::iter::once(document_xml)
        .chain(settings_xml)
        .chain(relationships_xml)
        .chain(parts.iter().map(|&(_, xml)| xml))
    {
        if xml.len() > limits.max_document_xml_bytes {
            return Err(Error::Limit("XML bytes"));
        }
        remaining = remaining
            .checked_sub(xml.len())
            .ok_or(Error::Limit("total XML bytes"))?;
    }

    let mut inventory = BTreeSet::new();
    for &(name, xml) in parts {
        let kind = part_kind(name).ok_or(Error::Invalid("part name"))?;
        if !inventory.insert(name) {
            return Err(Error::Invalid("duplicate part"));
        }
        parse(xml, if kind == "header" { "hdr" } else { "ftr" })?;
    }
    let mut links = match relationships_xml {
        Some(xml) => relationships(xml, &inventory, settings_xml.is_some())?,
        None => BTreeMap::new(),
    };
    for link in links.values() {
        inventory.remove(link.name.as_str());
    }
    if let Some(name) = inventory.first() {
        return Err(Error::OrphanPart((*name).into()));
    }

    let even = match settings_xml {
        Some(xml) => flag(parse(xml, "settings")?.root_element(), "evenAndOddHeaders")?,
        None => false,
    };
    let doc = parse(document_xml, "document")?;
    let sections = resolve_sections(&doc, even, &mut links)?;
    if let Some((id, _)) = links.iter().find(|(_, link)| !link.used) {
        return Err(Error::OrphanRelationship(id.clone()));
    }
    Ok(sections)
}

fn resolve_sections(
    doc: &Document<'_>,
    even: bool,
    links: &mut BTreeMap<String, Link>,
) -> Result<Vec<Section>, Error> {
    let body = child(doc.root_element(), "body")?.ok_or(Error::Invalid("missing body"))?;
    let tail = child(body, "sectPr")?;
    if tail.is_some_and(|n| n.next_sibling_element().is_some()) {
        return Err(Error::Invalid("final section"));
    }

    let mut sections = Vec::new();
    let mut current = Section {
        even_and_odd_headers: even,
        ..Section::default()
    };
    for node in doc.descendants().filter(|n| n.has_tag_name((W, "sectPr"))) {
        if Some(node) != tail {
            check_break(node, body)?;
        }
        if sections.len() >= MAX_SECTIONS {
            return Err(Error::Limit("sections"));
        }
        current.apply_properties(node, sections.len(), links)?;
        sections.push(current.clone());
    }
    if tail.is_none() {
        if sections.len() >= MAX_SECTIONS {
            return Err(Error::Limit("sections"));
        }
        current.title_page = false;
        sections.push(current);
    }
    Ok(sections)
}

impl Section {
    fn apply_properties(
        &mut self,
        node: Node<'_, '_>,
        index: usize,
        links: &mut BTreeMap<String, Link>,
    ) -> Result<(), Error> {
        self.title_page = flag(node, "titlePg")?;
        for reference in node.children().filter(Node::is_element) {
            let kind = match reference.tag_name().name() {
                "headerReference" => "header",
                "footerReference" => "footer",
                _ => continue,
            };
            let page = match reference.attribute((W, "type")) {
                Some("default") => &mut self.default,
                Some("first") => &mut self.first,
                Some("even") => &mut self.even,
                _ => return Err(Error::Invalid("reference type")),
            };
            let slot = if kind == "header" {
                &mut page.header
            } else {
                &mut page.footer
            };
            if slot.as_ref().is_some_and(|b| b.source_section == index) {
                return Err(Error::Invalid("duplicate binding"));
            }
            let id = identifier(reference.attribute((REL, "id")))?;
            let link = links
                .get_mut(id)
                .ok_or_else(|| Error::MissingRelationship(id.into()))?;
            if link.kind != kind || reference.attributes().len() != 2 || !empty(reference) {
                return Err(Error::Invalid("reference"));
            }
            link.used = true;
            *slot = Some(Binding {
                relationship_id: id.into(),
                part_name: link.name.clone(),
                source_section: index,
            });
        }
        Ok(())
    }
}

fn check_break(node: Node<'_, '_>, body: Node<'_, '_>) -> Result<(), Error> {
    let pr = node
        .parent_element()
        .filter(|n| n.has_tag_name((W, "pPr")))
        .ok_or(Error::Invalid("section placement"))?;
    let p = pr
        .parent_element()
        .filter(|n| n.has_tag_name((W, "p")))
        .ok_or(Error::Invalid("section paragraph"))?;
    if p.parent_element() != Some(body)
        || child(p, "pPr")? != Some(pr)
        || child(pr, "sectPr")? != Some(node)
    {
        return Err(Error::Invalid("section break"));
    }
    Ok(())
}

fn child<'a, 'i>(parent: Node<'a, 'i>, name: &'static str) -> Result<Option<Node<'a, 'i>>, Error> {
    let mut nodes = parent.children().filter(|n| n.has_tag_name((W, name)));
    let first = nodes.next();
    if nodes.next().is_some() {
        return Err(Error::Invalid(name));
    }
    Ok(first)
}

fn empty(node: Node<'_, '_>) -> bool {
    node.children()
        .all(|n| n.is_comment() || (n.is_text() && n.text().is_some_and(|s| s.trim().is_empty())))
}

fn flag(parent: Node<'_, '_>, name: &'static str) -> Result<bool, Error> {
    let Some(n) = child(parent, name)? else {
        return Ok(false);
    };
    let value = n.attribute((W, "val"));
    if !empty(n) || n.attributes().len() != usize::from(value.is_some()) {
        return Err(Error::Invalid(name));
    }
    match value {
        None | Some("true" | "on" | "1") => Ok(true),
        Some("false" | "off" | "0") => Ok(false),
        _ => Err(Error::Invalid(name)),
    }
}

fn part_kind(name: &str) -> Option<&'static str> {
    if name.len() > 128 {
        return None;
    }
    let stem = name.strip_prefix("word/")?.strip_suffix(".xml")?;
    ["header", "footer"].into_iter().find(|kind| {
        stem.strip_prefix(kind)
            .is_some_and(|s| !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit()))
    })
}

fn identifier(value: Option<&str>) -> Result<&str, Error> {
    let id = value.ok_or(Error::Invalid("relationship ID"))?;
    if id.len() > 128
        || !id.starts_with(|c: char| c.is_ascii_alphabetic() || c == '_')
        || !id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'-'))
    {
        return Err(Error::Invalid("relationship ID"));
    }
    Ok(id)
}

struct Link {
    name: String,
    kind: &'static str,
    used: bool,
}

fn relationships(
    xml: &str,
    parts: &BTreeSet<&str>,
    has_settings: bool,
) -> Result<BTreeMap<String, Link>, Error> {
    let doc = parse(xml, "Relationships")?;
    let mut seen = BTreeSet::new();
    let mut links = BTreeMap::new();
    for n in doc.root_element().children().filter(Node::is_element) {
        if seen.len() >= MAX_RELATIONSHIPS {
            return Err(Error::Limit("relationships"));
        }
        let id = identifier(n.attribute("Id"))?;
        let mode = n.attribute("TargetMode");
        if !seen.insert(id)
            || !n.has_tag_name((PACKAGE_RELS_NS, "Relationship"))
            || !empty(n)
            || mode.is_some_and(|m| m != "Internal")
            || n.attributes().len() != if mode.is_some() { 4 } else { 3 }
        {
            return Err(Error::Invalid("relationship"));
        }
        let rel = n
            .attribute("Type")
            .filter(|s| !s.is_empty())
            .ok_or(Error::Invalid("relationship type"))?;
        let target = n.attribute("Target").ok_or(Error::Invalid("target"))?;
        let path = target.strip_prefix('/').unwrap_or(target);
        if path.contains(['\\', ':', '?', '#', '%'])
            || path.chars().any(char::is_whitespace)
            || path.split('/').any(|s| matches!(s, "" | "." | ".."))
        {
            return Err(Error::Invalid("target"));
        }
        let name = if target.starts_with('/') {
            path.to_owned()
        } else {
            format!("word/{path}")
        };
        let kind = rel.strip_prefix(REL).and_then(|s| s.strip_prefix('/'));
        if kind == Some("settings") && (!has_settings || name != "word/settings.xml") {
            return Err(Error::Invalid("settings relationship"));
        }
        let Some(expected) = part_kind(&name) else {
            if matches!(kind, Some("header" | "footer")) {
                return Err(Error::Invalid("header/footer target"));
            }
            continue;
        };
        if kind != Some(expected) {
            return Err(Error::Invalid("relationship type"));
        }
        if !parts.contains(name.as_str()) {
            return Err(Error::MissingPart(name));
        }
        links.insert(
            id.to_owned(),
            Link {
                name,
                kind: expected,
                used: false,
            },
        );
    }
    Ok(links)
}

fn parse<'a>(xml: &'a str, root: &str) -> Result<Document<'a>, Error> {
    // As in style_cascade, bound namespace expansion and attribute comparisons
    // before constructing the tree. Values can contain a quoted '>'.
    let mut namespaces = 0usize;
    for fragment in xml.split('<').skip(1) {
        let tag = crate::model::tag_header(fragment).unwrap_or(fragment);
        namespaces = namespaces
            .checked_add(tag.matches("xmlns").count())
            .ok_or(Error::Limit("namespaces"))?;
        if namespaces > 256 || tag.matches('=').count() > 128 {
            return Err(Error::Limit("XML attributes"));
        }
    }
    let doc = Document::parse_with_options(
        xml,
        ParsingOptions {
            allow_dtd: false,
            nodes_limit: 262_144,
            ..Default::default()
        },
    )
    .map_err(|_| Error::Invalid("XML"))?;
    let ns = if root == "Relationships" {
        PACKAGE_RELS_NS
    } else {
        W
    };
    if !doc.root_element().has_tag_name((ns, root)) {
        return Err(Error::Invalid("part root"));
    }
    for n in doc.descendants() {
        if n.ancestors().nth(65).is_some()
            || n.attributes()
                .any(|a| a.value().len() > 4096 || a.name().len() > 128)
            || n.tag_name().name().len() > 128
        {
            return Err(Error::Limit("XML depth or token"));
        }
        if n.is_pi()
            || matches!(
                n.tag_name().name(),
                "AlternateContent"
                    | "altChunk"
                    | "attachedTemplate"
                    | "binData"
                    | "control"
                    | "sectPrChange"
                    | "object"
                    | "OLEObject"
                    | "script"
                    | "subDoc"
            )
            || (matches!(root, "hdr" | "ftr") && n.attributes().any(|a| a.namespace() == Some(REL)))
        {
            return Err(Error::UnsafeXml);
        }
        // Reject misplaced or namespace-spoofed declarations instead of
        // treating a broken explicit override as an omitted one.
        let valid = match n.tag_name().name() {
            "body" => root == "document" && n.parent_element() == Some(doc.root_element()),
            "sectPr" => root == "document",
            "titlePg" | "headerReference" | "footerReference" => {
                root == "document"
                    && n.parent_element()
                        .is_some_and(|p| p.has_tag_name((W, "sectPr")))
            }
            "evenAndOddHeaders" => {
                root == "settings" && n.parent_element() == Some(doc.root_element())
            }
            _ => continue,
        };
        if !valid || n.tag_name().namespace() != Some(W) {
            return Err(Error::Invalid("declaration placement or namespace"));
        }
    }
    Ok(doc)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn doc(body: &str) -> String {
        format!(r#"<w:document xmlns:w="{W}" xmlns:r="{REL}"><w:body>{body}</w:body></w:document>"#)
    }

    fn settings(content: &str) -> String {
        format!(r#"<w:settings xmlns:w="{W}">{content}</w:settings>"#)
    }

    fn section(content: &str) -> String {
        format!("<w:sectPr>{content}</w:sectPr>")
    }

    fn paragraph(content: &str) -> String {
        format!("<w:p><w:pPr>{}</w:pPr></w:p>", section(content))
    }

    fn reference(kind: &str, variant: &str, id: &str) -> String {
        format!(r#"<w:{kind}Reference w:type="{variant}" r:id="{id}"/>"#)
    }

    fn rel(id: &str, kind: &str, target: &str) -> String {
        format!(r#"<Relationship Id="{id}" Type="{REL}/{kind}" Target="{target}"/>"#)
    }

    fn rels(content: &str) -> String {
        format!(r#"<Relationships xmlns="{PACKAGE_RELS_NS}">{content}</Relationships>"#)
    }

    fn header() -> String {
        format!(r#"<hdr xmlns="{W}"><p/></hdr>"#)
    }

    const H: &str = "word/header1.xml";
    const F: &str = "word/footer1.xml";

    #[test]
    fn six_independent_chains_survive_disabled_first_and_local_overrides() {
        let h = header();
        let f = format!(r#"<w:ftr xmlns:w="{W}"><w:p/></w:ftr>"#);
        let mut links = String::new();
        let mut initial = String::new();
        for variant in ["default", "first", "even"] {
            let hid = format!("h{variant}");
            let fid = format!("f{variant}");
            links.push_str(&rel(&hid, "header", "header1.xml"));
            links.push_str(&rel(&fid, "footer", "/word/footer1.xml"));
            initial.push_str(&reference("header", variant, &hid));
            initial.push_str(&reference("footer", variant, &fid));
        }
        links.push_str(&rel("new", "header", "header2.xml"));
        let body = paragraph(&initial)
            + &paragraph(&reference("header", "default", "new"))
            + &paragraph("")
            + &section("<w:titlePg/>");
        let s = resolve(
            &doc(&body),
            Some(&settings("<w:evenAndOddHeaders/>")),
            Some(&rels(&links)),
            &[(H, &h), (F, &f), ("word/header2.xml", &h)],
        )
        .unwrap();
        assert_eq!(s.len(), 4);
        assert_eq!(s[0].for_page(1, 0), Ok(&s[0].even));
        assert_eq!(s[0].for_page(1, 2), Ok(&s[0].even));
        let last = &s[3];
        assert_eq!(last.for_page(1, 0), Ok(&last.first));
        assert_eq!(last.for_page(1, 2), Ok(&last.first));
        assert_eq!(last.for_page(2, 4), Ok(&last.even));
        assert_eq!(last.for_page(2, 3), Ok(&last.default));
        for (page, hid, fid, source) in [
            (&last.first, "hfirst", "ffirst", 0),
            (&last.even, "heven", "feven", 0),
            (&last.default, "new", "fdefault", 1),
        ] {
            let header = page.header.as_ref().unwrap();
            let footer = page.footer.as_ref().unwrap();
            assert_eq!(header.relationship_id, hid);
            assert_eq!(header.source_section, source);
            assert_eq!(footer.relationship_id, fid);
            assert_eq!(footer.source_section, 0);
            assert_eq!(footer.part_name, F);
        }
    }

    #[test]
    fn enabled_missing_slots_are_blank_and_implicit_tail_resets_title_page() {
        assert_eq!(
            resolve(&doc(""), None, None, &[]),
            Ok(vec![Section::default()])
        );
        let document = doc(&paragraph(
            &(reference("header", "default", "h") + "<w:titlePg w:val='on'/>"),
        ));
        let relationships = rels(&rel("h", "header", "header1.xml"));
        for (val, enabled) in [
            ("1", true),
            ("true", true),
            ("0", false),
            ("false", false),
            ("off", false),
        ] {
            let flags = settings(&format!("<w:evenAndOddHeaders w:val='{val}'/>"));
            let s = resolve(
                &document,
                Some(&flags),
                Some(&relationships),
                &[(H, &header())],
            )
            .unwrap();
            assert_eq!(s.len(), 2);
            assert_eq!(s[0].for_page(1, 1), Ok(&PageBindings::default()));
            assert_eq!(
                s[1].for_page(1, 1)
                    .unwrap()
                    .header
                    .as_ref()
                    .unwrap()
                    .part_name,
                H
            );
            assert_eq!(s[1].for_page(2, 2).unwrap().header.is_none(), enabled);
            assert!(s[1].for_page(0, 1).is_err());
            assert!(s[1].for_page(0, 0).is_err());
            let zero = if enabled { &s[1].even } else { &s[1].default };
            assert_eq!(s[1].for_page(1, 0), Ok(zero));
        }
    }

    #[test]
    fn broken_explicit_references_never_inherit_or_disappear() {
        let links = rels(&rel("h", "header", "header1.xml"));
        let good = reference("header", "default", "h");
        let h = header();
        for variant in ["default", "first", "even"] {
            let body = paragraph(&good) + &section(&reference("header", variant, "gone"));
            assert_eq!(
                resolve(&doc(&body), None, Some(&links), &[(H, &h)]),
                Err(Error::MissingRelationship("gone".into()))
            );
        }
        assert_eq!(
            resolve(&doc(&section(&good)), None, Some(&links), &[]),
            Err(Error::MissingPart(H.into()))
        );
        assert_eq!(
            resolve(&doc(""), None, None, &[(H, &h)]),
            Err(Error::OrphanPart(H.into()))
        );
        assert_eq!(
            resolve(&doc(""), None, Some(&links), &[(H, &h)]),
            Err(Error::OrphanRelationship("h".into()))
        );
        for bad in [
            good.repeat(2),
            reference("footer", "first", "h"),
            reference("header", "odd", "h"),
            good.replace("r:id", "id"),
            good.replace("w:type", "type"),
            good.replace("w:header", "r:header"),
        ] {
            assert!(resolve(&doc(&section(&bad)), None, Some(&links), &[(H, &h)]).is_err());
        }
    }

    #[test]
    fn rejects_ambiguous_external_and_recursive_targets() {
        let document = doc(&section(&reference("header", "default", "h")));
        let good = rel("h", "header", "header1.xml");
        let h = header();
        for bad in [
            good.repeat(2),
            good.replace("/>", " TargetMode='External'/>"),
            rel("h", "footer", "header1.xml"),
            rel("h", "header", "document.xml"),
            rel("h", "header", "../word/header1.xml"),
            rel("h", "header", "https://example.invalid/header1.xml"),
        ] {
            assert!(resolve(&document, None, Some(&rels(&bad)), &[(H, &h)]).is_err());
        }
        let links = rels(&good);
        let recursive = format!(
            r#"<w:hdr xmlns:w="{W}" xmlns:r="{REL}"><w:headerReference w:type="default" r:id="h"/></w:hdr>"#
        );
        for xml in [
            recursive,
            h.replace("hdr", "ftr"),
            format!("<?run x?>{h}"),
            format!("<!DOCTYPE hdr>{h}"),
        ] {
            assert!(resolve(&document, None, Some(&links), &[(H, &xml)]).is_err());
        }
        assert!(resolve(&document, None, Some(&links), &[(H, &h), (H, &h)]).is_err());
    }

    #[test]
    fn rejects_ambiguous_structure_and_invalid_switches() {
        for body in [
            "<w:sectPr/><w:p/>",
            "<w:p><w:sectPr/></w:p>",
            "<w:p><w:pPr><w:sectPr/><w:sectPr/></w:pPr></w:p>",
            "<w:sectPr><w:titlePg/><w:titlePg/></w:sectPr>",
            "<w:sectPr><w:titlePg val='false'/></w:sectPr>",
            "<w:sectPr><w:titlePg w:val='maybe'/></w:sectPr>",
            "<w:headerReference/>",
            "<w:sectPr><w:sectPrChange><w:sectPr/></w:sectPrChange></w:sectPr>",
        ] {
            assert!(resolve(&doc(body), None, None, &[]).is_err());
        }
        assert!(resolve(
            &doc(""),
            Some(&settings("<w:evenAndOddHeaders/> <w:evenAndOddHeaders/>")),
            None,
            &[]
        )
        .is_err());
        assert!(resolve("<broken", None, None, &[]).is_err());
    }

    #[test]
    fn disabled_switches_select_default_without_erasing_explicit_bindings() {
        let content = reference("header", "first", "h")
            + &reference("header", "even", "h")
            + "<w:titlePg w:val='0'/>";
        let document = doc(&section(&content))
            .replace("w:", "x:")
            .replace("xmlns:w", "xmlns:x");
        let links = rels(&rel("h", "header", "header1.xml"));
        let s = resolve(&document, None, Some(&links), &[(H, &header())]).unwrap();
        assert!(s[0].first.header.is_some());
        assert!(s[0].even.header.is_some());
        assert_eq!(s[0].for_page(1, 2), Ok(&PageBindings::default()));
    }

    #[test]
    fn rejects_excess_relationships_and_aggregate_xml_bytes() {
        let mut xml = String::new();
        for i in 0..=MAX_RELATIONSHIPS {
            xml.push_str(&rel(&format!("r{i}"), "image", "media/image.png"));
        }
        assert_eq!(
            resolve(&doc(""), None, Some(&rels(&xml)), &[]),
            Err(Error::Limit("relationships"))
        );
        let limits = crate::Limits::default();
        let large = " ".repeat(limits.max_document_xml_bytes);
        let parts = vec![(H, large.as_str()); limits.max_total_uncompressed_bytes / large.len()];
        assert_eq!(
            resolve(&doc(""), None, None, &parts),
            Err(Error::Limit("total XML bytes"))
        );
    }

    #[test]
    fn bounds_long_chains_including_the_implicit_section() {
        let link = rels(&rel("h", "header", "header1.xml"));
        let mut body = paragraph(&reference("header", "default", "h"))
            + &paragraph("").repeat(MAX_SECTIONS - 2);
        let h = header();
        let s = resolve(&doc(&body), None, Some(&link), &[(H, &h)]).unwrap();
        assert_eq!(s.len(), MAX_SECTIONS);
        assert_eq!(
            s.last()
                .unwrap()
                .default
                .header
                .as_ref()
                .unwrap()
                .source_section,
            0
        );
        body.push_str(&paragraph(""));
        assert_eq!(
            resolve(&doc(&body), None, Some(&link), &[(H, &h)]),
            Err(Error::Limit("sections"))
        );
        assert_eq!(
            resolve(&doc(""), None, None, &vec![(H, h.as_str()); MAX_PARTS + 1]),
            Err(Error::Limit("parts"))
        );
        let deep = "<w:p>".repeat(65) + &"</w:p>".repeat(65);
        assert!(matches!(
            resolve(&doc(&deep), None, None, &[]),
            Err(Error::Limit(_))
        ));
        let large = " ".repeat(crate::Limits::default().max_document_xml_bytes + 1);
        assert_eq!(
            resolve(&large, None, None, &[]),
            Err(Error::Limit("XML bytes"))
        );
    }
}
