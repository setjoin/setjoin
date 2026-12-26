//! Read-only admission of unpacked Word font tables. No ZIP access, fetching,
//! font installation or rendering. The obfuscation check identifies a font
//! signature only. It does not certify the font for use by a renderer.

#![forbid(unsafe_code)]

use std::collections::{HashMap, HashSet};

use roxmltree::{Document, Node, ParsingOptions};

use crate::package::{PACKAGE_RELS_NS as P, WML_NS as W};
pub use crate::styles_part_guard::{
    MAX_ATTRIBUTES, MAX_ATTRIBUTE_BYTES, MAX_XML_BYTES, MAX_XML_DEPTH,
};

pub const MAX_FONTS: usize = 1024;
pub const MAX_FONT_NAME_BYTES: usize = 256;
pub const MAX_EMBEDDED_FONTS: usize = 256;
pub const MAX_EMBEDDED_FONT_BYTES: usize = 8 * 1024 * 1024;
pub const MAX_EMBEDDED_BYTES: usize = 32 * 1024 * 1024;

const MAX_NODES: u32 = 262_144;
const XML_S: [char; 4] = [' ', '\t', '\r', '\n'];
const MC: &str = "http://schemas.openxmlformats.org/markup-compatibility/2006";
const R: &str = "http://schemas.openxmlformats.org/officeDocument/2006/relationships";
const FONT_REL: &str = "http://schemas.openxmlformats.org/officeDocument/2006/relationships/font";

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct Report {
    pub fonts: usize,
    /// Unique embedded parts. Shared targets are charged once.
    pub embedded_fonts: usize,
    pub embedded_bytes: usize,
}

/// No names, keys, paths, relationship IDs or underlying parser diagnostics.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    InvalidXml,
    InvalidMarkup,
    InvalidName,
    DuplicateName,
    InvalidFontKey,
    InvalidRelationship,
    InvalidFontPart,
    XmlLimit,
    FontLimit,
    EmbeddedLimit,
    Allocation,
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "DOCX font table refused ({self:?})")
    }
}

impl std::error::Error for Error {}

type Result<T> = std::result::Result<T, Error>;
type FontKey = [u8; 16];

/// Check a standalone UTF-8 font table. Any embed requires supporting parts
/// and must go through [validate_with_embeddings].
pub fn validate(xml: &str) -> Result<Report> {
    validate_with_embeddings(xml, None, &[])
}

/// Supply the complete word/_rels/fontTable.xml.rels (if present) and all
/// (package path, uncompressed bytes) pairs under word/fonts/. Every supplied
/// relationship and part must be used. Never trust declared ZIP sizes alone.
pub fn validate_with_embeddings(
    xml: &str,
    relationships_xml: Option<&str>,
    parts: &[(&str, &[u8])],
) -> Result<Report> {
    if xml.len() > MAX_XML_BYTES || relationships_xml.is_some_and(|s| s.len() > MAX_XML_BYTES) {
        return Err(Error::XmlLimit);
    }
    if parts.len() > MAX_EMBEDDED_FONTS {
        return Err(Error::EmbeddedLimit);
    }
    let mut embedded_bytes = 0usize;
    let mut inventory = HashMap::new();
    inventory
        .try_reserve(parts.len())
        .map_err(|_| Error::Allocation)?;
    for &(path, bytes) in parts {
        if bytes.len() > MAX_EMBEDDED_FONT_BYTES {
            return Err(Error::EmbeddedLimit);
        }
        embedded_bytes = embedded_bytes
            .checked_add(bytes.len())
            .filter(|&sum| sum <= MAX_EMBEDDED_BYTES)
            .ok_or(Error::EmbeddedLimit)?;
        let file = path
            .strip_prefix("word/fonts/")
            .ok_or(Error::InvalidFontPart)?;
        if !valid_file(file)
            || bytes.len() < 32
            || inventory
                .insert(
                    file.to_ascii_lowercase(),
                    Part {
                        file,
                        bytes,
                        key: None,
                    },
                )
                .is_some()
        {
            return Err(Error::InvalidFontPart);
        }
    }

    let doc = parse(xml)?;
    let mut keys = HashMap::new();
    let fonts = read_fonts(doc.root_element(), &mut keys)?;
    if let Some(rels) = relationships_xml {
        check_relationships(&parse(rels)?, &mut keys, &mut inventory)?;
    }
    if !keys.is_empty() {
        return Err(Error::InvalidRelationship);
    }
    if inventory.values().any(|part| part.key.is_none()) {
        return Err(Error::InvalidFontPart);
    }
    Ok(Report {
        fonts,
        embedded_fonts: parts.len(),
        embedded_bytes,
    })
}

fn parse(xml: &str) -> Result<Document<'_>> {
    let doc = Document::parse_with_options(
        preflight(xml)?,
        ParsingOptions {
            allow_dtd: false,
            nodes_limit: MAX_NODES,
            ..Default::default()
        },
    )
    .map_err(|e| match e {
        roxmltree::Error::NodesLimitReached => Error::XmlLimit,
        _ => Error::InvalidXml,
    })?;
    check_nodes(&doc)?;
    Ok(doc)
}

fn forbidden(c: char) -> bool {
    c.is_control()
        || matches!(c, '\u{ad}' | '\u{34f}' | '\u{61c}' | '\u{180e}'
            | '\u{200b}'..='\u{200f}' | '\u{2028}'..='\u{202e}' | '\u{2060}'..='\u{206f}'
            | '\u{feff}' | '\u{fffd}'..='\u{ffff}' | '\u{e0000}'..='\u{e007f}')
}

fn quoted(input: &str) -> Result<(&str, &str)> {
    let mut chars = input.trim_start_matches(XML_S).chars();
    let quote = chars
        .next()
        .filter(|c| matches!(c, '\'' | '"'))
        .ok_or(Error::InvalidXml)?;
    chars.as_str().split_once(quote).ok_or(Error::InvalidXml)
}

// roxmltree 0.21 only recognizes "<?xml " with a literal space. Consume
// the declaration separately so every XML 1.0 S separator works.
fn declaration(pi: &str) -> Result<()> {
    let mut rest = pi.strip_prefix("xml").ok_or(Error::InvalidXml)?;
    for key in ["version", "encoding", "standalone"] {
        let field = rest.trim_start_matches(XML_S);
        if key != "version" && !field.starts_with(key) {
            continue;
        }
        if field.len() == rest.len() {
            return Err(Error::InvalidXml);
        }
        let raw = field
            .strip_prefix(key)
            .and_then(|s| s.trim_start_matches(XML_S).strip_prefix('='))
            .ok_or(Error::InvalidXml)?;
        let (value, tail) = quoted(raw)?;
        match key {
            "version" if value == "1.0" => {}
            "encoding" if value.eq_ignore_ascii_case("UTF-8") => {}
            "standalone" if matches!(value, "yes" | "no") => {}
            _ => return Err(Error::InvalidXml),
        }
        rest = tail;
    }
    if !rest.trim_matches(XML_S).is_empty() {
        return Err(Error::InvalidXml);
    }
    Ok(())
}

// Literal tabs and line breaks would be normalized to spaces before the
// decoded attribute checks. Include namespace declarations in these limits.
fn check_header(mut header: &str) -> Result<()> {
    if header.len() > 16_384 {
        return Err(Error::XmlLimit);
    }
    let mut remaining = 128usize;
    let mut default_seen = false;
    let mut xml_seen = false;
    while let Some((left, raw)) = header.split_once('=') {
        remaining = remaining.checked_sub(1).ok_or(Error::XmlLimit)?;
        // roxmltree 0.21 treats even a prefixed local name "xmlns" as a
        // default binding and does not enforce uniqueness for these two.
        match left.split_ascii_whitespace().next_back() {
            Some("xmlns") if !default_seen => default_seen = true,
            Some("xmlns:xml") if !xml_seen => xml_seen = true,
            Some("xmlns" | "xmlns:xml" | "xmlns:xmlns") => return Err(Error::InvalidXml),
            Some(name) if name.ends_with(":xmlns") => return Err(Error::InvalidXml),
            _ => {}
        }
        let (value, tail) = quoted(raw)?;
        if value.len() > MAX_ATTRIBUTE_BYTES {
            return Err(Error::XmlLimit);
        }
        if value.contains(['\t', '\r', '\n']) {
            return Err(Error::InvalidXml);
        }
        header = tail;
    }
    Ok(())
}

// Bound delimiter-based reservations and recursive descent before parsing.
// An opener must never contribute bytes to its own closing delimiter.
fn preflight(xml: &str) -> Result<&str> {
    if xml.len() > MAX_XML_BYTES
        || xml.matches('<').count() > MAX_NODES as usize
        || xml.matches('=').count() > MAX_ATTRIBUTES
        || xml.matches("xmlns").count() > 256
    {
        return Err(Error::XmlLimit);
    }
    let xml = xml.strip_prefix('\u{feff}').unwrap_or(xml);
    if xml.chars().any(|c| !XML_S.contains(&c) && forbidden(c)) {
        return Err(Error::InvalidXml);
    }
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
            let (pi, tail) = instruction.split_once("?>").ok_or(Error::InvalidXml)?;
            if !before.is_empty() || rest.len() != xml.len() {
                return Err(Error::InvalidXml);
            }
            declaration(pi)?;
            content = tail;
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
        check_header(header)?;
        if header.starts_with('/') {
            depth = depth.checked_sub(1).ok_or(Error::InvalidXml)?;
        } else if depth >= MAX_XML_DEPTH {
            return Err(Error::XmlLimit);
        } else if !header.ends_with('/') {
            depth = depth.checked_add(1).ok_or(Error::XmlLimit)?;
        }
    }
    if depth != 0 {
        return Err(Error::InvalidXml);
    }
    Ok(content)
}

fn check_nodes(doc: &Document<'_>) -> Result<()> {
    for node in doc.descendants() {
        if node.is_pi()
            || (node.is_text()
                && node
                    .text()
                    .is_some_and(|s| !s.trim_matches(XML_S).is_empty()))
        {
            return Err(Error::InvalidMarkup);
        }
        if !node.is_element() {
            continue;
        }
        // Count this element, including empty leaves, but skip the synthetic root.
        if node.ancestors().filter(Node::is_element).count() > MAX_XML_DEPTH {
            return Err(Error::XmlLimit);
        }
        if node.attributes().any(|a| a.value().chars().any(forbidden)) {
            return Err(Error::InvalidMarkup);
        }
        // Namespace declarations are separate from attributes. Only walk
        // inherited bindings at elements where a declaration can occur.
        let source = doc
            .input_text()
            .get(node.range())
            .ok_or(Error::InvalidXml)?;
        if crate::model::tag_header(source)
            .ok_or(Error::InvalidXml)?
            .contains("xmlns")
            && node.namespaces().any(|ns| {
                ns.name().is_some_and(|prefix| prefix.len() > 128)
                    || ns.uri().is_empty()
                    || ns.uri().chars().any(forbidden)
            })
        {
            return Err(Error::InvalidMarkup);
        }
    }
    Ok(())
}

fn check_name(name: &str) -> Result<()> {
    if name.len() > MAX_FONT_NAME_BYTES
        || !crate::model::is_attr_safe(name)
        || name.contains([':', '/', '\\'])
        || name.chars().any(forbidden)
    {
        return Err(Error::InvalidName);
    }
    Ok(())
}

fn read_fonts<'a>(root: Node<'a, '_>, keys: &mut HashMap<&'a str, FontKey>) -> Result<usize> {
    if !root.has_tag_name((W, "fonts")) {
        return Err(Error::InvalidMarkup);
    }
    for attr in root.attributes() {
        if attr.namespace() != Some(MC)
            || attr.name() != "Ignorable"
            || attr.value().trim().is_empty()
        {
            return Err(Error::InvalidMarkup);
        }
        for prefix in attr.value().split_ascii_whitespace() {
            if matches!(
                root.lookup_namespace_uri(Some(prefix)),
                None | Some(W | R | MC)
            ) {
                return Err(Error::InvalidMarkup);
            }
        }
    }
    let mut names = HashSet::new();
    for font in root.children().filter(Node::is_element) {
        if names.len() >= MAX_FONTS {
            return Err(Error::FontLimit);
        }
        if !font.has_tag_name((W, "font")) || font.attributes().len() != 1 {
            return Err(Error::InvalidMarkup);
        }
        let name = font.attribute((W, "name")).ok_or(Error::InvalidName)?;
        check_name(name)?;
        names.try_reserve(1).map_err(|_| Error::Allocation)?;
        if !names.insert(name.to_ascii_lowercase()) {
            return Err(Error::DuplicateName);
        }
        read_properties(font, keys)?;
    }
    Ok(names.len())
}

fn read_properties<'a>(font: Node<'a, '_>, keys: &mut HashMap<&'a str, FontKey>) -> Result<()> {
    // CT_Font properties are singletons, including each of the four faces.
    let mut seen = [""; 11];
    for (index, prop) in font.children().filter(Node::is_element).enumerate() {
        let tag = prop.tag_name();
        let name = tag.name();
        if tag.namespace() != Some(W)
            || prop.children().any(|n| n.is_element())
            || seen.contains(&name)
        {
            return Err(Error::InvalidMarkup);
        }
        match name {
            "embedRegular" | "embedBold" | "embedItalic" | "embedBoldItalic" => {
                read_embed(prop, keys)?;
            }
            "sig" => {
                let fields = ["usb0", "usb1", "usb2", "usb3", "csb0", "csb1"];
                if prop.attributes().len() != fields.len()
                    || !fields
                        .iter()
                        .all(|&field| prop.attribute((W, field)).is_some_and(|s| hex(s, 8)))
                {
                    return Err(Error::InvalidMarkup);
                }
            }
            "notTrueType" if prop.attributes().len() == 0 => {}
            _ => {
                let value = prop.attribute((W, "val")).ok_or(Error::InvalidMarkup)?;
                if prop.attributes().len() != 1 {
                    return Err(Error::InvalidMarkup);
                }
                match name {
                    "altName" => check_name(value)?,
                    "panose1" if hex(value, 20) => {}
                    "charset" if hex(value, 2) => {}
                    "family"
                        if matches!(
                            value,
                            "auto" | "roman" | "swiss" | "modern" | "script" | "decorative"
                        ) => {}
                    "pitch" if matches!(value, "default" | "fixed" | "variable") => {}
                    "notTrueType" if on_off(value) => {}
                    _ => return Err(Error::InvalidMarkup),
                }
            }
        }
        *seen.get_mut(index).ok_or(Error::InvalidMarkup)? = name;
    }
    Ok(())
}

fn hex(s: &str, len: usize) -> bool {
    s.len() == len && s.bytes().all(|b| b.is_ascii_hexdigit())
}

fn on_off(value: &str) -> bool {
    matches!(value, "true" | "false" | "1" | "0" | "on" | "off")
}

fn read_embed<'a>(prop: Node<'a, '_>, keys: &mut HashMap<&'a str, FontKey>) -> Result<()> {
    let id = prop
        .attribute((R, "id"))
        .ok_or(Error::InvalidRelationship)?;
    let subset = prop.attribute((W, "subsetted"));
    if prop.attributes().len() != if subset.is_some() { 3 } else { 2 }
        || subset.is_some_and(|v| !on_off(v))
        || id.len() > 128
        || !id.starts_with(|c: char| c.is_ascii_alphabetic() || c == '_')
        || !id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.'))
    {
        return Err(Error::InvalidRelationship);
    }
    let key = font_key(
        prop.attribute((W, "fontKey"))
            .ok_or(Error::InvalidFontKey)?,
    )?;
    if let Some(previous) = keys.get(id) {
        if previous != &key {
            return Err(Error::InvalidFontKey);
        }
    } else {
        if keys.len() >= MAX_EMBEDDED_FONTS {
            return Err(Error::EmbeddedLimit);
        }
        keys.try_reserve(1).map_err(|_| Error::Allocation)?;
        keys.insert(id, key);
    }
    Ok(())
}

// OOXML uses the GUID's textual hex octets in reverse order, repeated twice
// across the first 32 bytes. A nil GUID would leave the font unobfuscated.
fn font_key(value: &str) -> Result<FontKey> {
    let guid = value
        .strip_prefix('{')
        .and_then(|s| s.strip_suffix('}'))
        .ok_or(Error::InvalidFontKey)?;
    let mut groups = guid.split('-');
    let mut key = [0u8; 16];
    let mut output = key.iter_mut().rev();
    for width in [8, 4, 4, 4, 12] {
        let group = groups
            .next()
            .filter(|s| hex(s, width))
            .ok_or(Error::InvalidFontKey)?;
        for pair in group.as_bytes().as_chunks::<2>().0 {
            let digits = std::str::from_utf8(pair).map_err(|_| Error::InvalidFontKey)?;
            *output.next().ok_or(Error::InvalidFontKey)? =
                u8::from_str_radix(digits, 16).map_err(|_| Error::InvalidFontKey)?;
        }
    }
    if groups.next().is_some() || key == [0; 16] {
        return Err(Error::InvalidFontKey);
    }
    Ok(key)
}

struct Part<'a> {
    file: &'a str,
    bytes: &'a [u8],
    key: Option<FontKey>,
}

fn valid_file(file: &str) -> bool {
    file.len() <= 256
        && file.strip_suffix(".odttf").is_some_and(|stem| {
            !stem.is_empty()
                && !stem.starts_with('.')
                && !stem.contains("..")
                && stem
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.'))
        })
}

fn check_relationships(
    doc: &Document<'_>,
    keys: &mut HashMap<&str, FontKey>,
    inventory: &mut HashMap<String, Part<'_>>,
) -> Result<()> {
    let root = doc.root_element();
    if !root.has_tag_name((P, "Relationships")) || root.attributes().len() != 0 {
        return Err(Error::InvalidRelationship);
    }
    for edge in root.children().filter(Node::is_element) {
        let mode = edge.attribute("TargetMode");
        if !edge.has_tag_name((P, "Relationship"))
            || edge.children().any(|n| n.is_element())
            || edge.attributes().any(|a| a.namespace().is_some())
            || edge.attributes().len() != if mode.is_some() { 4 } else { 3 }
            || mode.is_some_and(|m| m != "Internal")
            || edge.attribute("Type") != Some(FONT_REL)
        {
            return Err(Error::InvalidRelationship);
        }
        let id = edge.attribute("Id").ok_or(Error::InvalidRelationship)?;
        let key = keys.remove(id).ok_or(Error::InvalidRelationship)?;
        // No URI normalization, percent decoding or traversal. Require an
        // exact match even though case aliases collide in the OPC inventory.
        let target = edge.attribute("Target").ok_or(Error::InvalidRelationship)?;
        let file = target
            .strip_prefix("fonts/")
            .or_else(|| target.strip_prefix("/word/fonts/"))
            .filter(|s| valid_file(s))
            .ok_or(Error::InvalidRelationship)?;
        let part = inventory
            .get_mut(&file.to_ascii_lowercase())
            .filter(|p| p.file == file)
            .ok_or(Error::InvalidFontPart)?;
        if part.key.is_some_and(|previous| previous != key) {
            return Err(Error::InvalidFontKey);
        }
        let mut signature = [0u8; 4];
        for (out, (&byte, mask)) in signature.iter_mut().zip(part.bytes.iter().zip(key)) {
            *out = byte ^ mask;
        }
        if !matches!(
            &signature,
            b"\x00\x01\x00\x00" | b"OTTO" | b"true" | b"ttcf"
        ) {
            return Err(Error::InvalidFontPart);
        }
        part.key = Some(key);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;
    use proptest::test_runner::RngSeed;

    const KEY: &str = "{00112233-4455-6677-8899-aAbBcCdDeEfF}";
    const PATH: &str = "word/fonts/f.odttf";
    const TARGET: &str = "fonts/f.odttf";

    fn table(body: &str) -> String {
        format!("<w:fonts xmlns:w='{W}' xmlns:r='{R}'>{body}</w:fonts>")
    }

    fn font(name: &str, props: &str) -> String {
        format!("<w:font w:name='{name}'>{props}</w:font>")
    }

    fn embed(face: &str, id: &str, key: &str) -> String {
        format!("<w:embed{face} r:id='{id}' w:fontKey='{key}' w:subsetted='true'/>")
    }

    fn edge(id: &str, target: &str) -> String {
        format!("<Relationship Id='{id}' Type='{FONT_REL}' Target='{target}'/>")
    }

    fn rels(edges: &str) -> String {
        format!("<Relationships xmlns='{P}'>{edges}</Relationships>")
    }

    fn payload() -> [u8; 32] {
        // TrueType 00 01 00 00 masked by FF EE DD CC.
        let mut bytes = [0u8; 32];
        bytes[..4].copy_from_slice(&[0xff, 0xef, 0xdd, 0xcc]);
        bytes
    }

    #[test]
    fn accepts_standard_metadata_and_decoded_names_with_alias_prefixes() {
        let props = "<w:altName w:val='示例'/><w:panose1 w:val='02020603050405020304'/>
            <w:charset w:val='00'/><w:family w:val='roman'/><w:notTrueType/>
            <w:pitch w:val='variable'/>
            <w:sig w:usb0='FFFFFFFF' w:usb1='00000000' w:usb2='00000000'
             w:usb3='00000000' w:csb0='00000000' w:csb1='00000000'/>";
        let xml = table(&font("A &amp; B > C", props))
            .replace("xmlns:w", "xmlns:x")
            .replace("w:", "x:")
            .replace(
                "<x:fonts",
                &format!("<x:fonts xmlns:mc='{MC}' xmlns:y='urn:extra' mc:Ignorable='y'"),
            );
        assert_eq!(
            validate(&xml),
            Ok(Report {
                fonts: 1,
                ..Report::default()
            })
        );
        assert_eq!(validate(&table("")), Ok(Report::default()));
    }

    #[test]
    fn font_count_and_utf8_name_bytes_are_inclusive() -> Result<()> {
        let mut body = String::new();
        for i in 0..MAX_FONTS {
            body.push_str(&font(&format!("face{i}"), ""));
        }
        assert_eq!(validate(&table(&body))?.fonts, MAX_FONTS);
        body.push_str(&font("extra", ""));
        assert_eq!(validate(&table(&body)), Err(Error::FontLimit));
        let name = "é".repeat(MAX_FONT_NAME_BYTES / 2);
        validate(&table(&font(&name, "")))?;
        assert_eq!(
            validate(&table(&font(&(name + "x"), ""))),
            Err(Error::InvalidName)
        );
        assert_eq!(
            validate(&table(&(font("Alpha", "") + &font("&#97;lpha", "")))),
            Err(Error::DuplicateName)
        );
        Ok(())
    }

    #[test]
    fn rejects_hidden_characters_in_primary_and_alternate_names() {
        for c in [
            '\t',
            '\r',
            '\n',
            '\u{7f}',
            '\u{85}',
            '\u{ad}',
            '\u{34f}',
            '\u{61c}',
            '\u{180e}',
            '\u{200b}',
            '\u{200f}',
            '\u{2028}',
            '\u{2029}',
            '\u{202e}',
            '\u{2066}',
            '\u{feff}',
            '\u{e0001}',
            '\u{e007f}',
        ] {
            for name in [format!("a{c}b"), format!("a&#x{:x};b", c as u32)] {
                assert!(validate(&table(&font(&name, ""))).is_err());
                assert!(
                    validate(&table(&font("ok", &format!("<w:altName w:val='{name}'/>")))).is_err()
                );
            }
        }
        for name in [
            "",
            " x",
            "x ",
            "https&#58;//invalid",
            "file:font",
            r"\\host\font",
        ] {
            assert!(validate(&table(&font(name, ""))).is_err());
        }
    }

    #[test]
    fn rejects_spoofed_namespaces_nested_fonts_and_active_markup() {
        for body in [
            "<font name='A'/>",
            "<w:font name='A'/>",
            "<w:font w:name='A' r:link='rId1'/>",
            "<w:font w:name='A' xmlns:w='urn:foreign'/>",
            "<w:font w:name='A'><w:font w:name='B'/></w:font>",
            "<w:font w:name='A'><w:pitch w:val='fixed'><w:embedBold/></w:pitch></w:font>",
            "<w:font w:name='A'><w:altName w:val='X'/><w:altName w:val='Y'/></w:font>",
            "<w:font w:name='A'><w:family w:val='https://example.invalid'/></w:font>",
            "<w:font w:name='A'><w:fontUrl w:val='https://example.invalid'/></w:font>",
            "<w:font w:name='A'><w:embedBold w:href='file:font'/></w:font>",
            "unexpected",
            "<![CDATA[non-whitespace]]>",
            "<?unsafe?>",
        ] {
            assert!(validate(&table(body)).is_err());
        }
        assert!(validate(&format!("<w:font xmlns:w='{W}'/>")).is_err());
    }

    #[test]
    fn refuses_ambiguous_or_invalid_namespace_bindings() {
        for attrs in [
            "xmlns='urn:a' xmlns='urn:b'",
            "w:xmlns='urn:other'",
            "xmlns:xmlns='urn:other'",
            "xmlns:x=''",
            "xmlns:x='urn:bad&#x200b;'",
        ] {
            assert!(validate(&format!("<w:fonts xmlns:w='{W}' {attrs}/>")).is_err());
            assert!(validate(&table(&format!("<w:font w:name='A' {attrs}/>"))).is_err());
        }
    }

    #[test]
    fn requires_canonical_non_nil_guid_and_matching_obfuscated_signature() {
        assert_eq!(
            font_key(KEY),
            Ok([
                0xff, 0xee, 0xdd, 0xcc, 0xbb, 0xaa, 0x99, 0x88, 0x77, 0x66, 0x55, 0x44, 0x33, 0x22,
                0x11, 0
            ])
        );
        for bad in [
            "",
            "00112233-4455-6677-8899-AABBCCDDEEFF",
            "{00000000-0000-0000-0000-000000000000}",
            "{00112233-4455-6677-8899-AABBCCDDEEFG}",
            "{00112233445566778899AABBCCDDEEFF}",
            "{0011223-34455-6677-8899-AABBCCDDEEFF}",
            "{00112233-4455-6677-8899-AABBCCDDEEFF-}",
        ] {
            let xml = table(&font("A", &embed("Regular", "f1", bad)));
            assert_eq!(validate(&xml), Err(Error::InvalidFontKey));
        }
        let xml = table(&font("A", &embed("Regular", "f1", KEY)));
        let rel = rels(&edge("f1", TARGET));
        assert_eq!(validate(&xml), Err(Error::InvalidRelationship));
        let mut plain = [0; 32];
        plain[..4].copy_from_slice(b"OTTO");
        for bytes in [&payload()[..31], &plain, &[0; 32]] {
            assert_eq!(
                validate_with_embeddings(&xml, Some(&rel), &[(PATH, bytes)]),
                Err(Error::InvalidFontPart)
            );
        }
    }

    #[test]
    fn binds_all_four_faces_and_charges_shared_parts_once() {
        let mut props = String::new();
        for face in ["Regular", "Bold", "Italic", "BoldItalic"] {
            props.push_str(&embed(face, face, KEY));
        }
        let edges = edge("Regular", TARGET)
            + &edge("Bold", TARGET)
            + &edge("Italic", TARGET)
            + &edge("BoldItalic", "/word/fonts/f.odttf");
        let rel = rels(&edges);
        let verify = |props: &str| {
            validate_with_embeddings(&table(&font("A", props)), Some(&rel), &[(PATH, &payload())])
        };
        assert_eq!(
            verify(&props),
            Ok(Report {
                fonts: 1,
                embedded_fonts: 1,
                embedded_bytes: 32
            })
        );
        assert_eq!(
            verify(&(props.clone() + &embed("Italic", "Italic", KEY))),
            Err(Error::InvalidMarkup)
        );
        assert_eq!(
            verify(&props.replacen("00112233", "11112233", 1)),
            Err(Error::InvalidFontKey)
        );
        assert!(verify(&props.replace("r:id=", "w:id=")).is_err());
        assert!(verify(&props.replace("w:fontKey=", "r:fontKey=")).is_err());
        assert!(verify(&props.replace("r:id='Bold'", "r:id='https://example.invalid'")).is_err());
    }

    #[test]
    fn rejects_external_missing_duplicate_and_unused_relationships_or_parts() {
        let xml = table(&font("A", &embed("Bold", "f1", KEY)));
        let verify =
            |edges: &str| validate_with_embeddings(&xml, Some(&rels(edges)), &[(PATH, &payload())]);
        for target in [
            "https://example.invalid/f.odttf",
            "file:///f.odttf",
            "//example.invalid/f.odttf",
            "fonts/../f.odttf",
            "fonts/%2ef.odttf",
            "fonts/f.odttf#x",
            "fonts/f.ttf",
            "fonts/F.odttf",
            "fonts/a/f.odttf",
            r"fonts\f.odttf",
        ] {
            assert!(verify(&edge("f1", target)).is_err());
        }
        let good = edge("f1", TARGET);
        for edges in [
            String::new(),
            edge("other", TARGET),
            good.repeat(2),
            good.clone() + &edge("other", TARGET),
            good.replace("/>", " TargetMode='External'/>"),
            good.replace(FONT_REL, "urn:other"),
            good.clone() + "<?unsafe?>",
        ] {
            assert!(verify(&edges).is_err());
        }
        let rel = rels(&good);
        assert!(validate_with_embeddings(&xml, Some(&rel), &[]).is_err());
        for path in ["word/fonts/F.odttf", "word/fonts/extra.odttf", PATH] {
            assert!(validate_with_embeddings(
                &xml,
                Some(&rel),
                &[(PATH, &payload()), (path, &payload())]
            )
            .is_err());
        }
    }

    #[test]
    fn enforces_individual_and_aggregate_uncompressed_limits() -> Result<()> {
        let mut bytes = vec![0; MAX_EMBEDDED_FONT_BYTES + 1];
        bytes[..32].copy_from_slice(&payload());
        let mut entries = Vec::new();
        let mut body = String::new();
        let mut edges = String::new();
        let paths: Vec<_> = (0..MAX_EMBEDDED_BYTES / MAX_EMBEDDED_FONT_BYTES)
            .map(|i| format!("word/fonts/f{i}.odttf"))
            .collect();
        for (i, path) in paths.iter().enumerate() {
            let id = format!("f{i}");
            entries.push((path.as_str(), &bytes[..MAX_EMBEDDED_FONT_BYTES]));
            body.push_str(&font(&id, &embed("Bold", &id, KEY)));
            edges.push_str(&edge(&id, &format!("fonts/{id}.odttf")));
        }
        let xml = table(&body);
        let rel = rels(&edges);
        let report = validate_with_embeddings(&xml, Some(&rel), &entries)?;
        assert_eq!(report.embedded_bytes, MAX_EMBEDDED_BYTES);
        entries.push((PATH, &bytes[..32]));
        assert_eq!(
            validate_with_embeddings(&xml, Some(&rel), &entries),
            Err(Error::EmbeddedLimit)
        );
        assert_eq!(
            validate_with_embeddings(&xml, None, &[(PATH, &bytes)]),
            Err(Error::EmbeddedLimit)
        );
        assert_eq!(
            validate_with_embeddings(
                &xml,
                None,
                &vec![(PATH, &bytes[..32]); MAX_EMBEDDED_FONTS + 1]
            ),
            Err(Error::EmbeddedLimit)
        );
        Ok(())
    }

    #[test]
    fn accepts_only_a_leading_xml_10_declaration_with_xml_s() {
        for sep in [" ", "\t", "\r", "\n", "\r\n\t "] {
            let prefix = format!(
                "\u{feff}<?xml{sep}version = '1.0'{sep}encoding=\"UTF-8\" standalone='yes'?>"
            );
            assert_eq!(validate(&(prefix + &table(""))), Ok(Report::default()));
        }
        for prefix in [
            "<?xmlversion='1.0'?>",
            "<?xml\u{a0}version='1.0'?>",
            " <?xml version='1.0'?>",
            "<?xml version='1.0' encoding='UTF-16'?>",
            "<?xml version='1.0'?><?xml version='1.0'?>",
            "<?xml-stylesheet?>",
            "<?unsafe?>",
            "<!DOCTYPE fonts [<!ENTITY a 'b'>]>",
        ] {
            assert_eq!(
                validate(&format!("{prefix}{}", table(""))),
                Err(Error::InvalidXml)
            );
            assert_eq!(
                validate_with_embeddings(&table(""), Some(&format!("{prefix}{}", rels(""))), &[]),
                Err(Error::InvalidXml)
            );
        }
    }

    #[test]
    fn openers_cannot_close_themselves_or_hide_depth() {
        for bad in ["<!-->", "<!--->", "<?>", "<![CDATA[>"] {
            assert_eq!(preflight(&table(bad)), Err(Error::InvalidXml));
        }
        assert!(validate(&table("<!-->--><!--->--><![CDATA[ \t]]>")).is_ok());
        let open = "<x>".repeat(MAX_XML_DEPTH / 2);
        let close = "</x>".repeat(MAX_XML_DEPTH / 2);
        for (begin, end) in [("<!-->", "-->"), ("<![CDATA[", "]]>")] {
            let xml = table(&format!(
                "{open}{begin}{close}{end}{open}{close}{begin}{open}{end}{close}"
            ));
            assert_eq!(preflight(&xml), Err(Error::XmlLimit));
            assert_eq!(validate(&xml), Err(Error::XmlLimit));
        }
    }

    #[test]
    fn scanner_and_tree_independently_bound_root_and_empty_leaf() {
        for (depth, expected) in [
            (MAX_XML_DEPTH, Ok(())),
            (MAX_XML_DEPTH + 1, Err(Error::XmlLimit)),
        ] {
            let xml = table(&format!(
                "{}<x/>{}",
                "<x a='>'><!-- </x> -->".repeat(depth - 2),
                "</x>".repeat(depth - 2)
            ));
            assert_eq!(preflight(&xml).map(|_| ()), expected);
            assert_eq!(check_nodes(&Document::parse(&xml).unwrap()), expected);
        }
        for xml in [
            " ".repeat(MAX_XML_BYTES + 1),
            "<".repeat(MAX_NODES as usize + 1),
            "=".repeat(MAX_ATTRIBUTES + 1),
            table(&font(&"x".repeat(MAX_ATTRIBUTE_BYTES + 1), "")),
        ] {
            assert_eq!(validate(&xml), Err(Error::XmlLimit));
        }
    }

    #[test]
    fn errors_never_expose_names_ids_keys_or_parser_messages() {
        for xml in [
            table("<w:privateFace>"),
            table(&font(
                "privateFace",
                &embed("Bold", "privateId", "privateKey"),
            )),
            table(&font("privateFace", &embed("Bold", "privateId", KEY))),
            table(&font(" privateFace", "")),
            table(&font("privateFace", "").repeat(2)),
        ] {
            let err = validate(&xml).unwrap_err();
            let message = format!("{err:?} {err}");
            for secret in ["privateFace", "privateId", "privateKey", KEY] {
                assert!(!message.contains(secret));
            }
            assert!(std::error::Error::source(&err).is_none());
        }
    }

    proptest! {
        #![proptest_config(ProptestConfig {
            cases: 256,
            max_shrink_iters: 1024,
            failure_persistence: None,
            rng_seed: RngSeed::Fixed(0x5e71_0713_00b0_0056),
            ..ProptestConfig::default()
        })]

        #[test]
        fn guid_text_decodes_in_reverse_octet_order(key in any::<[u8; 16]>()) {
            let mut guid = String::from("{");
            for (i, byte) in key.iter().enumerate() {
                if matches!(i, 4 | 6 | 8 | 10) {
                    guid.push('-');
                }
                guid.push_str(&format!("{byte:02X}"));
            }
            guid.push('}');
            let mut reversed = key;
            reversed.reverse();
            let expected = if key == [0; 16] { Err(Error::InvalidFontKey) } else { Ok(reversed) };
            prop_assert_eq!(font_key(&guid), expected);
        }
    }
}
