//! Read-only admission of embedded Word body pictures and their relationships.
//! Accepts a passive WordprocessingML subset with the [crate::flow] picture
//! path and raster file extensions. Other drawing kinds and VML are refused.
//! The caller supplies the complete, unpacked inventory. No ZIP access, image
//! decoding, fetching, rendering or document editing takes place.

#![forbid(unsafe_code)]

use std::collections::{HashMap, HashSet};

use roxmltree::{Document, Node, ParsingOptions};

pub use crate::header_footer_guard::{MAX_RELATIONSHIPS, MAX_XML_DEPTH};
use crate::package::{DOCUMENT_REL_TYPES, PACKAGE_RELS_NS, WML_NS as W};
pub use crate::toc::MAX_XML_BYTES;

const R: &str = "http://schemas.openxmlformats.org/officeDocument/2006/relationships";
const WP: &str = "http://schemas.openxmlformats.org/drawingml/2006/wordprocessingDrawing";
const A: &str = "http://schemas.openxmlformats.org/drawingml/2006/main";
const PIC: &str = "http://schemas.openxmlformats.org/drawingml/2006/picture";
const XML: &str = "http://www.w3.org/XML/1998/namespace";
const SPACE: [char; 4] = [' ', '\t', '\r', '\n'];
const MAX_NODES: u32 = 262_144;

pub const MAX_DRAWINGS: usize = crate::flow::MAX_IMAGES;
pub const MAX_IMAGE_RELATIONSHIPS: usize = crate::flow::MAX_IMAGES;
pub const MAX_MEDIA_PARTS: usize = crate::flow::MAX_IMAGES;
pub const MAX_MEDIA_PART_BYTES: usize = 16 * 1024 * 1024;
pub const MAX_MEDIA_BYTES: usize = 32 * 1024 * 1024;

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Counts {
    pub drawings: usize,
    pub image_relationships: usize,
    pub media_parts: usize,
    pub media_bytes: usize,
}

/// Fixed codes only, including for malformed XML and missing targets.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    Limit,
    InvalidXml,
    UnsupportedMarkup,
    InvalidDrawing,
    InvalidRelationship,
    InvalidMedia,
    UnmatchedRelationship,
    UnmatchedMedia,
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "DOCX drawing relationship error {self:?}")
    }
}

impl std::error::Error for Error {}

type Result<T> = std::result::Result<T, Error>;

/// Supply word/document.xml, its complete optional relationships XML and
/// (package name, uncompressed bytes) pairs for all word/media parts.
/// Each inline or anchored picture uses one image ID. Repeated uses and
/// shared targets charge a part once. Every image ID and part must be used.
/// Standard internal formatting relationships may accompany the pictures.
pub fn validate(
    document_xml: &str,
    relationships_xml: Option<&str>,
    media: &[(&str, &[u8])],
) -> Result<Counts> {
    if media.len() > MAX_MEDIA_PARTS
        || document_xml.len() > MAX_XML_BYTES
        || relationships_xml.is_some_and(|xml| xml.len() > MAX_XML_BYTES)
    {
        return Err(Error::Limit);
    }
    let mut inventory = HashMap::new();
    inventory
        .try_reserve(media.len())
        .map_err(|_| Error::Limit)?;
    let mut media_bytes = 0usize;
    for &(name, bytes) in media {
        if name.len() > 256 || bytes.len() > MAX_MEDIA_PART_BYTES {
            return Err(Error::Limit);
        }
        media_bytes = media_bytes
            .checked_add(bytes.len())
            .filter(|&n| n <= MAX_MEDIA_BYTES)
            .ok_or(Error::Limit)?;
        let file = name
            .strip_prefix("word/media/")
            .ok_or(Error::InvalidMedia)?;
        // OPC names differing only by ASCII case are aliases. References must
        // still use the inventory's exact spelling.
        if bytes.is_empty()
            || !raster_name(file)
            || inventory
                .insert(file.to_ascii_lowercase(), (file, false))
                .is_some()
        {
            return Err(Error::InvalidMedia);
        }
    }

    let doc = parse(document_xml, W, "document")?;
    let (drawings, mut ids) = pictures(&doc)?;
    let image_relationships = ids.len();
    if let Some(xml) = relationships_xml {
        relationships(xml, &mut ids, &mut inventory)?;
    }
    if !ids.is_empty() {
        return Err(Error::UnmatchedRelationship);
    }
    if inventory.values().any(|&(_, used)| !used) {
        return Err(Error::UnmatchedMedia);
    }
    Ok(Counts {
        drawings,
        image_relationships,
        media_parts: inventory.len(),
        media_bytes,
    })
}

fn raster_name(file: &str) -> bool {
    let Some((stem, ext)) = file.rsplit_once('.') else {
        return false;
    };
    !stem.is_empty()
        && !file.starts_with('.')
        && !file.contains("..")
        && stem
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.'))
        && ["png", "jpg", "jpeg", "gif", "bmp", "tif", "tiff"]
            .iter()
            .any(|s| ext.eq_ignore_ascii_case(s))
}

fn valid_id(id: &str) -> bool {
    id.len() <= 128
        && id.starts_with(|c: char| c.is_ascii_alphabetic() || c == '_')
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.'))
}

fn relationships(
    xml: &str,
    ids: &mut HashSet<&str>,
    inventory: &mut HashMap<String, (&str, bool)>,
) -> Result<()> {
    let doc = parse(xml, PACKAGE_RELS_NS, "Relationships")?;
    let root = doc.root_element();
    if root.attributes().len() != 0 {
        return Err(Error::InvalidRelationship);
    }
    let mut seen = HashSet::new();
    for edge in root.children().filter(Node::is_element) {
        if seen.len() >= MAX_RELATIONSHIPS {
            return Err(Error::Limit);
        }
        let mode = edge.attribute("TargetMode");
        if !edge.has_tag_name((PACKAGE_RELS_NS, "Relationship"))
            || edge.children().any(|n| n.is_element())
            || edge.attributes().any(|a| a.namespace().is_some())
            || edge.attributes().len() != if mode.is_some() { 4 } else { 3 }
            || mode.is_some_and(|m| m != "Internal")
        {
            return Err(Error::InvalidRelationship);
        }
        let id = edge.attribute("Id").ok_or(Error::InvalidRelationship)?;
        let ty = edge.attribute("Type").ok_or(Error::InvalidRelationship)?;
        let target = edge.attribute("Target").ok_or(Error::InvalidRelationship)?;
        seen.try_reserve(1).map_err(|_| Error::Limit)?;
        if !valid_id(id) || !seen.insert(id) {
            return Err(Error::InvalidRelationship);
        }

        // Only exact relative and package-root spellings. Never join, URL
        // decode or normalize a path supplied by the document.
        let path = target.strip_prefix("/word/").unwrap_or(target);
        let kind = ty.strip_prefix(R).and_then(|s| s.strip_prefix('/'));
        if DOCUMENT_REL_TYPES.contains(&ty) {
            let valid = match kind {
                Some("theme") => path == "theme/theme1.xml",
                Some(name) => path.strip_suffix(".xml") == Some(name),
                None => false,
            };
            if !valid {
                return Err(Error::InvalidRelationship);
            }
            continue;
        }
        if kind != Some("image") {
            return Err(Error::InvalidRelationship);
        }
        let file = path
            .strip_prefix("media/")
            .filter(|s| raster_name(s))
            .ok_or(Error::InvalidRelationship)?;
        let (_, used) = inventory
            .get_mut(&file.to_ascii_lowercase())
            .filter(|(actual, _)| *actual == file)
            .ok_or(Error::UnmatchedMedia)?;
        if !ids.remove(id) {
            return Err(Error::UnmatchedRelationship);
        }
        *used = true;
    }
    Ok(())
}

fn pictures<'a>(doc: &'a Document<'_>) -> Result<(usize, HashSet<&'a str>)> {
    let root = doc.root_element();
    let mut children = root.children().filter(Node::is_element);
    let body = children
        .next()
        .filter(|n| n.has_tag_name((W, "body")))
        .ok_or(Error::UnsupportedMarkup)?;
    if children.next().is_some() {
        return Err(Error::UnsupportedMarkup);
    }
    let mut ids = HashSet::new();
    let mut drawings = 0usize;
    for n in doc.descendants().filter(Node::is_element) {
        let tag = n.tag_name();
        let inside = n
            .ancestors()
            .skip(1)
            .any(|p| p.has_tag_name((W, "drawing")));
        if inside {
            check_picture_markup(n)?;
            continue;
        }
        if tag.namespace() != Some(W) {
            return Err(Error::UnsupportedMarkup);
        }
        match tag.name() {
            "document" if n == root => {}
            "body" if n == body => {}
            "drawing" | "p" | "pPr" | "pStyle" | "jc" | "ind" | "spacing" | "tabs" | "tab"
            | "keepNext" | "keepLines" | "pageBreakBefore" | "widowControl" | "numPr" | "ilvl"
            | "numId" | "r" | "rPr" | "rStyle" | "rFonts" | "b" | "i" | "u" | "strike"
            | "color" | "highlight" | "sz" | "szCs" | "lang" | "t" | "br" | "cr" | "tbl"
            | "tblPr" | "tblStyle" | "tblW" | "tblGrid" | "gridCol" | "tr" | "trPr" | "tc"
            | "tcPr" | "tcW" | "gridSpan" | "vMerge" | "tblHeader" | "cantSplit" | "sectPr"
            | "pgSz" | "pgMar" | "pgNumType" | "type" | "cols" | "col" | "docGrid" => {}
            _ => return Err(Error::UnsupportedMarkup),
        }
        for attr in n.attributes() {
            match (attr.namespace(), attr.name()) {
                (Some(XML), "space") if matches!(attr.value(), "preserve" | "default") => {}
                (Some(W), name) if !target_attribute(name) => {}
                _ => return Err(Error::UnsupportedMarkup),
            }
        }
        if n.has_tag_name((W, "drawing")) {
            drawings = drawings
                .checked_add(1)
                .filter(|&d| d <= MAX_DRAWINGS)
                .ok_or(Error::Limit)?;
            let id = picture_id(n)?;
            if !ids.contains(id) {
                if ids.len() >= MAX_IMAGE_RELATIONSHIPS {
                    return Err(Error::Limit);
                }
                ids.try_reserve(1).map_err(|_| Error::Limit)?;
                ids.insert(id);
            }
        }
    }
    Ok((drawings, ids))
}

fn target_attribute(name: &str) -> bool {
    matches!(
        name,
        "link" | "embed" | "href" | "src" | "relid" | "Target" | "TargetMode"
    )
}

fn check_picture_markup(n: Node<'_, '_>) -> Result<()> {
    let tag = n.tag_name();
    match (tag.namespace(), tag.name()) {
        (Some(WP), "inline" | "anchor")
            if n.parent_element()
                .is_some_and(|p| p.has_tag_name((W, "drawing"))) => {}
        (
            Some(WP),
            "extent" | "docPr" | "cNvGraphicFramePr" | "effectExtent" | "simplePos" | "positionH"
            | "positionV" | "posOffset" | "align" | "wrapSquare" | "wrapTight" | "wrapNone"
            | "wrapTopAndBottom" | "wrapPolygon" | "start" | "lineTo",
        ) => {}
        (Some(PIC), "pic" | "nvPicPr" | "cNvPr" | "cNvPicPr" | "blipFill" | "spPr") => {}
        (
            Some(A),
            "graphic" | "graphicData" | "blip" | "stretch" | "fillRect" | "srcRect" | "xfrm"
            | "off" | "ext" | "prstGeom" | "avLst" | "graphicFrameLocks" | "picLocks" | "noFill"
            | "ln",
        ) => {}
        _ => return Err(Error::UnsupportedMarkup),
    }
    for attr in n.attributes() {
        match (attr.namespace(), attr.name()) {
            (Some(R), "embed") if n.has_tag_name((A, "blip")) => {}
            (None, "cstate") if n.has_tag_name((A, "blip")) => {}
            _ if n.has_tag_name((A, "blip")) => return Err(Error::InvalidDrawing),
            (None, "uri") if n.has_tag_name((A, "graphicData")) && attr.value() == PIC => {}
            (None, name) if name != "uri" && !target_attribute(name) => {}
            _ => return Err(Error::InvalidDrawing),
        }
    }
    Ok(())
}

// Each structural tag occurs exactly once in the entire drawing, as a direct
// child of the preceding one. This also catches off-path or nested blips.
fn picture_id<'a>(drawing: Node<'a, '_>) -> Result<&'a str> {
    let run = drawing
        .parent_element()
        .filter(|n| n.has_tag_name((W, "r")))
        .ok_or(Error::InvalidDrawing)?;
    if !run
        .parent_element()
        .is_some_and(|p| p.has_tag_name((W, "p")))
    {
        return Err(Error::InvalidDrawing);
    }
    let mut objects = drawing.children().filter(Node::is_element);
    let object = objects.next().ok_or(Error::InvalidDrawing)?;
    if objects.next().is_some()
        || !(object.has_tag_name((WP, "inline")) || object.has_tag_name((WP, "anchor")))
    {
        return Err(Error::InvalidDrawing);
    }
    let mut current = object;
    for tag in [
        (A, "graphic"),
        (A, "graphicData"),
        (PIC, "pic"),
        (PIC, "blipFill"),
        (A, "blip"),
    ] {
        let mut matches = drawing.descendants().filter(|n| n.has_tag_name(tag));
        let parent = current;
        current = matches.next().ok_or(Error::InvalidDrawing)?;
        if current.parent_element() != Some(parent)
            || matches.next().is_some()
            || (tag == (A, "graphicData") && current.attribute("uri") != Some(PIC))
        {
            return Err(Error::InvalidDrawing);
        }
    }
    current
        .attribute((R, "embed"))
        .filter(|s| valid_id(s))
        .ok_or(Error::InvalidDrawing)
}

// roxmltree 0.21 recognizes only a literal space after "<?xml". Consume
// exactly one leading XML 1.0 declaration with any XML S separator, without
// turning a malformed declaration or arbitrary PI into ignored content.
fn declaration(mut fields: &str) -> Result<()> {
    fields = fields.strip_prefix("xml").ok_or(Error::InvalidXml)?;
    for key in ["version", "encoding", "standalone"] {
        let Some(after) = fields.trim_start_matches(SPACE).strip_prefix(key) else {
            if key == "version" {
                return Err(Error::InvalidXml);
            }
            continue;
        };
        if !fields.starts_with(SPACE) {
            return Err(Error::InvalidXml);
        }
        let value = after
            .trim_start_matches(SPACE)
            .strip_prefix('=')
            .ok_or(Error::InvalidXml)?
            .trim_start_matches(SPACE);
        let quote = value
            .chars()
            .next()
            .filter(|c| matches!(c, '\'' | '"'))
            .ok_or(Error::InvalidXml)?;
        let (value, tail) = value
            .strip_prefix(quote)
            .and_then(|s| s.split_once(quote))
            .ok_or(Error::InvalidXml)?;
        let valid = match key {
            "version" => value == "1.0",
            "encoding" => value.eq_ignore_ascii_case("utf-8"),
            _ => matches!(value, "yes" | "no"),
        };
        if !valid {
            return Err(Error::InvalidXml);
        }
        fields = tail;
    }
    if !fields.trim_start_matches(SPACE).is_empty() {
        return Err(Error::InvalidXml);
    }
    Ok(())
}

// Bound roxmltree's delimiter-based reservations and recursive descent even
// for malformed XML. An opener must never double as part of its terminator.
fn preflight(xml: &str) -> Result<&str> {
    if xml.len() > MAX_XML_BYTES
        || xml.matches('<').count() > MAX_NODES as usize
        || xml.matches('=').count() > 65_536
        || xml.matches("xmlns").count() > 128
    {
        return Err(Error::Limit);
    }
    let xml = xml.strip_prefix('\u{feff}').unwrap_or(xml);
    let mut body = xml;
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
        if let Some(pi) = tag.strip_prefix('?') {
            let (fields, tail) = pi.split_once("?>").ok_or(Error::InvalidXml)?;
            if rest.len() != xml.len() || !before.is_empty() {
                return Err(Error::InvalidXml);
            }
            declaration(fields)?;
            body = tail;
            rest = tail;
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
    if depth != 0 || body.starts_with('\u{feff}') {
        return Err(Error::InvalidXml);
    }
    Ok(body)
}

fn parse<'a>(xml: &'a str, ns: &str, root: &str) -> Result<Document<'a>> {
    let doc = Document::parse_with_options(
        preflight(xml)?,
        ParsingOptions {
            allow_dtd: false,
            nodes_limit: MAX_NODES,
            ..Default::default()
        },
    )
    .map_err(|_| Error::InvalidXml)?;
    if !doc.root_element().has_tag_name((ns, root)) {
        return Err(Error::UnsupportedMarkup);
    }
    check_nodes(&doc)?;
    Ok(doc)
}

fn unsafe_char(c: char) -> bool {
    c.is_control()
        || matches!(c,
        '\u{ad}' | '\u{34f}' | '\u{61c}' | '\u{180e}' | '\u{200b}'..='\u{200f}'
        | '\u{2028}'..='\u{202e}' | '\u{2060}'..='\u{206f}' | '\u{feff}'
        | '\u{fffd}'..='\u{ffff}' | '\u{e0000}'..='\u{e007f}')
}

fn check_nodes(doc: &Document<'_>) -> Result<()> {
    for n in doc.descendants() {
        if n.is_pi() {
            return Err(Error::InvalidXml);
        }
        if n.is_text() {
            let content = n.parent_element().is_some_and(|p| {
                p.has_tag_name((W, "t"))
                    || p.has_tag_name((WP, "posOffset"))
                    || p.has_tag_name((WP, "align"))
            });
            if n.text().is_some_and(|s| {
                s.chars()
                    .any(|c| !SPACE.contains(&c) && (!content || unsafe_char(c)))
            }) {
                return Err(Error::UnsupportedMarkup);
            }
        }
        if !n.is_element() {
            continue;
        }
        // ancestors() includes this element, and the synthetic root is excluded.
        if n.ancestors().filter(Node::is_element).count() > MAX_XML_DEPTH
            || n.tag_name().name().len() > 128
        {
            return Err(Error::Limit);
        }
        for attr in n.attributes() {
            if attr.name().len() > 128 || attr.value().len() > 4096 {
                return Err(Error::Limit);
            }
            // Literal XML whitespace can already have normalized to a space.
            let raw = doc
                .input_text()
                .get(attr.range_value())
                .ok_or(Error::InvalidXml)?;
            if raw.contains(['\t', '\r', '\n'])
                || attr.name().chars().any(unsafe_char)
                || attr.value().chars().any(unsafe_char)
            {
                return Err(Error::UnsupportedMarkup);
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;
    use proptest::test_runner::RngSeed;

    const MEDIA: (&str, &[u8]) = ("word/media/logo.png", b"image");
    const TARGET: &str = "media/logo.png";

    fn document(body: &str) -> String {
        format!(
            "<w:document xmlns:w='{W}' xmlns:r='{R}' xmlns:wp='{WP}' xmlns:a='{A}' \
            xmlns:pic='{PIC}'><w:body>{body}</w:body></w:document>"
        )
    }

    fn picture(id: &str) -> String {
        format!(
            "<w:p><w:r><w:drawing><wp:inline><wp:docPr id='1' name='Logo'/>\
            <a:graphic><a:graphicData uri='{PIC}'><pic:pic><pic:blipFill>\
            <a:blip r:embed='{id}'/><a:stretch><a:fillRect/></a:stretch>\
            </pic:blipFill></pic:pic></a:graphicData></a:graphic>\
            </wp:inline></w:drawing></w:r></w:p>"
        )
    }

    fn rels(edges: &str) -> String {
        format!("<Relationships xmlns='{PACKAGE_RELS_NS}'>{edges}</Relationships>")
    }

    fn image(id: &str, target: &str) -> String {
        format!("<Relationship Id='{id}' Type='{R}/image' Target='{target}'/>")
    }

    fn single(body: &str, edges: &str) -> Result<Counts> {
        validate(&document(body), Some(&rels(edges)), &[MEDIA])
    }

    #[test]
    fn repeated_embeds_and_shared_targets_charge_media_once() {
        assert_eq!(validate(&document(""), None, &[]), Ok(Counts::default()));
        let anchor = picture("r1").replace("inline", "anchor");
        let text = "<w:p><w:r><w:t xml:space='preserve'>Hi\t\r\n</w:t></w:r></w:p>";
        let body = picture("r1") + text + &anchor + &picture("r2");
        let doc = document(&body)
            .replace("r:embed", "x:embed")
            .replace("xmlns:r=", "xmlns:x=");
        let style = format!("<Relationship Id='s' Type='{R}/styles' Target='styles.xml'/>");
        let edges = style
            + &image("r1", TARGET)
            + &image("r2", "/word/media/logo.png").replace("/>", " TargetMode='Internal'/>");
        assert_eq!(
            validate(&doc, Some(&rels(&edges)), &[MEDIA]),
            Ok(Counts {
                drawings: 3,
                image_relationships: 2,
                media_parts: 1,
                media_bytes: 5,
            })
        );
    }

    #[test]
    fn rejects_external_ambiguous_and_traversing_targets_even_if_unused() {
        let good = image("r1", TARGET);
        for target in [
            "file:///secret.png",
            "http://example.invalid/secret.png",
            "HTTPS://example.invalid/logo.png",
            "//example.invalid/logo.png",
            "C:\\media\\logo.png",
            "../word/media/logo.png",
            "/word/../word/media/logo.png",
            "media/../media/logo.png",
            "media/&#46;&#46;/logo.png",
            "media/%2E%2e/logo.png",
            "media/..\\logo.png",
            "media//logo.png",
            "media/./logo.png",
            "media/lo%67o.png",
            "media/logo.png?x",
            "media/logo.png#x",
            "media/logo.png ",
            "media/logo.svg",
            "media/logo.png:stream",
            "media/lo&#x200B;go.png",
        ] {
            assert!(single(&picture("r1"), &image("r1", target)).is_err());
            assert!(single(&picture("r1"), &(good.clone() + &image("extra", target))).is_err());
        }
        for bad in [
            good.replace("/>", " TargetMode='External'/>"),
            good.replace("/>", " TargetMode='Exter&#110;al'/>"),
            good.replace("/>", " TargetMode='internal'/>"),
            good.replace("/>", " xml:base='file:///secret'/>"),
            good.replace("Target=", "xmlns:x='urn:x' x:Target="),
            good.replace("/image'", "/oleObject'"),
            good.replace("/image'", "/hyperlink'"),
            good.replace(R, "urn:fake"),
            good.replace("/>", "><Relationship/></Relationship>"),
        ] {
            assert_eq!(
                single(&picture("r1"), &bad),
                Err(Error::InvalidRelationship)
            );
        }
        let passive = format!(
            "<Relationship Id='s' Type='{R}/styles' Target='styles.xml' TargetMode='External'/>"
        );
        assert_eq!(
            single(&picture("r1"), &(good + &passive)),
            Err(Error::InvalidRelationship)
        );
    }

    #[test]
    fn bindings_are_complete_and_unambiguous() {
        let doc = document(&picture("r1"));
        let edge = image("r1", TARGET);
        let links = rels(&edge);
        assert_eq!(
            validate(&doc, None, &[MEDIA]),
            Err(Error::UnmatchedRelationship)
        );
        assert_eq!(
            validate(&doc, Some(&links), &[]),
            Err(Error::UnmatchedMedia)
        );
        assert_eq!(single("", &edge), Err(Error::UnmatchedRelationship));
        assert_eq!(
            single(&picture("r2"), &edge),
            Err(Error::UnmatchedRelationship)
        );
        assert_eq!(
            single(&picture("r1"), &edge.repeat(2)),
            Err(Error::InvalidRelationship)
        );
        let style = format!("<Relationship Id='r1' Type='{R}/styles' Target='styles.xml'/>");
        assert_eq!(
            single(&picture("r1"), &(edge.clone() + &style)),
            Err(Error::InvalidRelationship)
        );
        for extra in [
            MEDIA,
            ("word/media/LOGO.png", b"x"),
            ("word/media/other.gif", b"x"),
            ("word/media/../logo.png", b"x"),
            ("word/media/empty.jpg", b""),
        ] {
            assert!(validate(&doc, Some(&links), &[MEDIA, extra]).is_err());
        }
        for id in [
            "",
            "1a",
            "a b",
            "../a",
            "a&#x34f;",
            "a&#xe0061;",
            "a&#x202e;",
            "a:b",
        ] {
            assert!(single(&picture(id), &image(id, TARGET)).is_err());
        }
    }

    #[test]
    fn only_one_qualified_embed_on_the_picture_path() {
        let body = picture("r1");
        let edge = image("r1", TARGET);
        for bad in [
            body.replace("r:embed", "r:link"),
            body.replace("r:embed", "r:link='r1' r:embed"),
            body.replace("r:embed", "id='r1' r:embed"),
            body.replace("r:embed", "embed"),
            body.replace("r:embed", "xmlns:x='urn:x' x:embed"),
            body.replace("a:blip ", "w:blip "),
            body.replace("wp:inline", "a:inline"),
            body.replace("pic:blipFill", "pic:spPr"),
            body.replace("<wp:docPr", "<a:blip r:embed='r1'/><wp:docPr"),
            body.replace("<wp:docPr", "<wp:anchor/><wp:docPr"),
            body.replace("<wp:docPr", "<pic:pic/><wp:docPr"),
            body.replace("<w:r>", "<w:r r:embed='r1'>"),
            body.replace("<w:r>", "<w:r xml:base='file:///secret'>"),
            body.replace("Logo", "L\to"),
            body.replace("Logo", "L&#x180e;o"),
            body.replace(PIC, "urn:fake"),
            format!("{body}<a:blip r:embed='r1'/>"),
            format!("{body}<w:pict/>"),
            format!("{body}<w:object/>"),
            format!("{body}<w:unknown/>"),
            format!("{body}<w:drawing/>"),
        ] {
            assert!(single(&bad, &edge).is_err());
        }
    }

    #[test]
    fn only_leading_xml_declarations_with_xml_space_are_allowed() {
        for space in [" ", "\t", "\r", "\n", "\r\n\t "] {
            let decl = format!(
                "\u{feff}<?xml{space}version = '1.0' encoding=\"utf-8\" standalone='yes'?>"
            );
            let doc = decl.clone()
                + &document(
                    "<!-->--><!--->--><w:p><w:r><w:t><![CDATA[</w:p><a:blip/>]]></w:t></w:r></w:p>",
                );
            let links = decl + &rels("");
            assert_eq!(validate(&doc, Some(&links), &[]), Ok(Counts::default()));
        }
        for bad in [
            "<?xml?>",
            "<?xml\u{a0}version='1.0'?>",
            "<?xml version='1.0'encoding='utf-8'?>",
            "<?xml version='1.1'?>",
            "<?xml version='1.0' encoding='UTF-16'?>",
            "<?xml-stylesheet?>",
            " <?xml version='1.0'?>",
            "<?xml version='1.0'?><?xml version='1.0'?>",
            "<!DOCTYPE document>",
            "<?run x?>",
            "<!-->",
            "<!--->",
            "<![CDATA[",
            "<?>",
        ] {
            assert_eq!(
                validate(&format!("{bad}{}", document("")), None, &[]),
                Err(Error::InvalidXml)
            );
            assert_eq!(
                validate(&document(""), Some(&format!("{bad}{}", rels(""))), &[]),
                Err(Error::InvalidXml)
            );
        }
    }

    #[test]
    fn fake_closers_cannot_hide_depth_in_either_part() {
        let open = "<w:p>".repeat(48);
        let close = "</w:p>".repeat(48);
        for (start, end) in [("<!-->", "-->"), ("<!--->", "-->"), ("<![CDATA[", "]]>")] {
            let deep = format!("{open}{start}{close}{end}{open}{close}{start}{open}{end}{close}");
            assert_eq!(preflight(&document(&deep)), Err(Error::Limit));
            assert_eq!(validate(&document(&deep), None, &[]), Err(Error::Limit));
            assert_eq!(
                validate(&document(""), Some(&rels(&deep)), &[]),
                Err(Error::Limit)
            );
        }
    }

    #[test]
    fn parsed_depth_and_scanner_count_root_and_empty_leaf() {
        for (levels, expected) in [
            (MAX_XML_DEPTH - 3, Ok(())),
            (MAX_XML_DEPTH - 2, Err(Error::Limit)),
        ] {
            let doc = document(&format!(
                "{}<w:br/>{}",
                "<w:p w:val='>'><!--</w:p>-->".repeat(levels),
                "</w:p>".repeat(levels)
            ));
            assert_eq!(preflight(&doc).map(|_| ()), expected);
            assert_eq!(check_nodes(&Document::parse(&doc).unwrap()), expected);
            assert_eq!(validate(&doc, None, &[]).map(|_| ()), expected);
        }
    }

    #[test]
    fn bytes_and_part_budgets_are_inclusive() {
        let doc = document(&(picture("a") + &picture("b")));
        let links = rels(&(image("a", TARGET) + &image("b", "media/other.jpg")));
        let bytes = vec![0; MAX_MEDIA_PART_BYTES + 1];
        let part = &bytes[..MAX_MEDIA_PART_BYTES];
        let a = (MEDIA.0, part);
        let b = ("word/media/other.jpg", part);
        assert_eq!(
            validate(&doc, Some(&links), &[a, b]).unwrap().media_bytes,
            MAX_MEDIA_BYTES
        );
        assert_eq!(
            validate(&doc, Some(&links), &[a, b, ("word/media/x.gif", b"x")]),
            Err(Error::Limit)
        );
        assert_eq!(
            validate(&doc, Some(&links), &[(MEDIA.0, &bytes), b]),
            Err(Error::Limit)
        );
        assert_eq!(
            validate(&doc, Some(&links), &vec![MEDIA; MAX_MEDIA_PARTS + 1]),
            Err(Error::Limit)
        );
        let mut xml = document("");
        xml.push_str(&" ".repeat(MAX_XML_BYTES - xml.len()));
        assert!(validate(&xml, None, &[]).is_ok());
        xml.push(' ');
        assert_eq!(validate(&xml, None, &[]), Err(Error::Limit));
        assert_eq!(validate(&document(""), Some(&xml), &[]), Err(Error::Limit));
    }

    #[test]
    fn every_distinct_media_part_can_be_bound_at_the_limit() {
        let mut body = String::new();
        let mut edges = String::new();
        let mut names = Vec::new();
        for i in 0..MAX_MEDIA_PARTS {
            let id = format!("rId{i}");
            let target = format!("media/image{i}.PNG");
            body.push_str(&picture(&id));
            edges.push_str(&image(&id, &target));
            names.push(format!("word/{target}"));
        }
        let parts: Vec<_> = names.iter().map(|s| (s.as_str(), MEDIA.1)).collect();
        assert_eq!(
            validate(&document(&body), Some(&rels(&edges)), &parts),
            Ok(Counts {
                drawings: MAX_MEDIA_PARTS,
                image_relationships: MAX_MEDIA_PARTS,
                media_parts: MAX_MEDIA_PARTS,
                media_bytes: MAX_MEDIA_PARTS * MEDIA.1.len(),
            })
        );
    }

    #[test]
    fn repeated_drawings_and_unique_relationships_are_bounded() {
        let body = picture("r").repeat(MAX_DRAWINGS);
        let edge = image("r", TARGET);
        assert_eq!(single(&body, &edge).unwrap().drawings, MAX_DRAWINGS);
        assert_eq!(single(&(body + &picture("r")), &edge), Err(Error::Limit));
        let mut body = String::new();
        let mut edges = String::new();
        for i in 0..MAX_IMAGE_RELATIONSHIPS {
            let id = format!("r{i}");
            body.push_str(&picture(&id));
            edges.push_str(&image(&id, TARGET));
        }
        assert_eq!(
            single(&body, &edges).unwrap().image_relationships,
            MAX_IMAGE_RELATIONSHIPS
        );
        for i in MAX_IMAGE_RELATIONSHIPS..=MAX_RELATIONSHIPS {
            if i == MAX_RELATIONSHIPS {
                assert!(single(&body, &edges).is_ok());
            }
            edges.push_str(&format!(
                "<Relationship Id='r{i}' Type='{R}/styles' Target='styles.xml'/>"
            ));
        }
        assert_eq!(single(&body, &edges), Err(Error::Limit));
    }

    #[test]
    fn diagnostics_never_disclose_inputs() {
        for result in [
            single(
                &picture("private"),
                &image("private", "http://private.invalid/private.png"),
            ),
            single(&picture("private"), &image("private", "media/private.png")),
            validate("<private>", None, &[]),
            validate(
                &document(""),
                None,
                &[("word/media/private.png", b"private")],
            ),
        ] {
            let error = result.unwrap_err();
            let message = format!("{error} {error:?}");
            assert!(!message.contains("private") && !message.contains(['/', '\\', ':']));
            assert!(std::error::Error::source(&error).is_none());
        }
    }

    proptest! {
        #![proptest_config(ProptestConfig {
            cases: 256,
            max_shrink_iters: 1024,
            failure_persistence: None,
            rng_seed: RngSeed::Fixed(0x5E71_0049_0000_0004),
            ..ProptestConfig::default()
        })]

        #[test]
        fn only_the_exact_target_binds(prefix in "[./%a-z:]{0,16}") {
            let edge = image("r", &format!("media/{prefix}logo.png"));
            prop_assert_eq!(single(&picture("r"), &edge).is_ok(), prefix.is_empty());
        }
    }
}
