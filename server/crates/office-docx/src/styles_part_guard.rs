//! Read-only admission of one unpacked UTF-8 `word/styles.xml`.
//!
//! As in [crate::style_cascade_guard], all reference paths must be bounded
//! and acyclic, including self-next and reciprocal links. Only basedOn
//! inherits. Formatting is opaque and is never expanded or resolved here.

#![forbid(unsafe_code)]

use roxmltree::{Document, Node, ParsingOptions};

use crate::package::WML_NS as W;
use crate::style_cascade::Kind;
pub use crate::style_cascade_guard::{
    MAX_ATTRIBUTES, MAX_ATTRIBUTE_BYTES, MAX_DEPTH, MAX_STYLES, MAX_STYLE_ID_BYTES, MAX_XML_BYTES,
};

/// Includes the root and self-closing leaves.
pub const MAX_XML_DEPTH: usize = 64;
const MAX_NODES: u32 = 262_144;
const XML_S: [char; 4] = [' ', '\t', '\r', '\n'];
const MC: &str = "http://schemas.openxmlformats.org/markup-compatibility/2006";

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct Report {
    pub styles: usize,
    /// Number of styles on the longest basedOn path, counting both endpoints.
    pub max_inheritance_depth: usize,
    /// As above, following basedOn, next and link together.
    pub max_reference_depth: usize,
}

/// Contains no input, style names, IDs or underlying parser diagnostics.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    InvalidXml,
    InvalidMarkup,
    InvalidId,
    DuplicateId,
    MissingTarget,
    KindMismatch,
    Cycle,
    XmlLimit,
    StyleLimit,
    DepthLimit,
    Allocation,
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "DOCX styles part refused ({self:?})")
    }
}

impl std::error::Error for Error {}

type Result<T> = std::result::Result<T, Error>;

/// Check every definition, including unused styles and forward references.
/// IDs are case-sensitive and compared after XML decoding.
pub fn validate(xml: &str) -> Result<Report> {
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
    let mut styles = read_styles(doc.root_element())?;
    check_paths(&mut styles)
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
    while let Some((_, raw)) = header.split_once('=') {
        remaining = remaining.checked_sub(1).ok_or(Error::XmlLimit)?;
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
    let root = doc.root_element();
    if !root.has_tag_name((W, "styles")) {
        return Err(Error::InvalidMarkup);
    }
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
        // ancestors includes this element. Exclude the synthetic document root.
        if node.ancestors().filter(Node::is_element).count() > MAX_XML_DEPTH {
            return Err(Error::XmlLimit);
        }
        let tag = node.tag_name();
        if tag.namespace() != Some(W) || tag.name().len() > 128 {
            return Err(Error::InvalidMarkup);
        }
        let parent = node.parent_element();
        match tag.name() {
            "styles" if node != root => return Err(Error::InvalidMarkup),
            "style" | "docDefaults" | "latentStyles" if parent != Some(root) => {
                return Err(Error::InvalidMarkup)
            }
            "basedOn" | "next" | "link"
                if !parent.is_some_and(|p| p.has_tag_name((W, "style"))) =>
            {
                return Err(Error::InvalidMarkup)
            }
            _ => {}
        }
        check_attributes(node, root)?;
    }
    Ok(())
}

fn check_attributes(node: Node<'_, '_>, root: Node<'_, '_>) -> Result<()> {
    // Only inspect inherited bindings where a namespace can change.
    let source = node
        .document()
        .input_text()
        .get(node.range())
        .ok_or(Error::InvalidXml)?;
    if crate::model::tag_header(source)
        .ok_or(Error::InvalidXml)?
        .contains("xmlns")
    {
        let mut default_seen = false;
        for ns in node.namespaces() {
            if ns.name().is_some_and(|p| p.len() > 128 || p == "xmlns")
                || ns.uri().is_empty()
                || ns.uri().chars().any(forbidden)
                || (ns.name().is_none() && default_seen)
            {
                return Err(Error::InvalidMarkup);
            }
            default_seen |= ns.name().is_none();
        }
    }
    for attr in node.attributes() {
        if attr.name().len() > 128 || attr.value().len() > MAX_ATTRIBUTE_BYTES {
            return Err(Error::XmlLimit);
        }
        if attr.value().chars().any(forbidden) {
            return Err(Error::InvalidMarkup);
        }
        if node == root && attr.namespace() == Some(MC) && attr.name() == "Ignorable" {
            for prefix in attr.value().split_ascii_whitespace() {
                if matches!(root.lookup_namespace_uri(Some(prefix)), None | Some(W)) {
                    return Err(Error::InvalidMarkup);
                }
            }
        } else if node == root || attr.namespace() != Some(W) {
            return Err(Error::InvalidMarkup);
        }
    }
    Ok(())
}

#[derive(Clone, Copy, Default)]
struct Depths {
    inheritance: usize,
    references: usize,
}

struct Style<'a> {
    id: &'a str,
    kind: Kind,
    based_on: Option<&'a str>,
    next: Option<&'a str>,
    link: Option<&'a str>,
    depths: Option<Depths>,
}

fn identifier(id: &str) -> Result<&str> {
    if id.len() > MAX_STYLE_ID_BYTES || !crate::model::is_attr_safe(id) {
        return Err(Error::InvalidId);
    }
    Ok(id)
}

fn read_styles<'a>(root: Node<'a, '_>) -> Result<Vec<Style<'a>>> {
    let count = root
        .children()
        .filter(|n| n.has_tag_name((W, "style")))
        .count();
    if count > MAX_STYLES {
        return Err(Error::StyleLimit);
    }
    let mut styles = Vec::new();
    styles
        .try_reserve_exact(count)
        .map_err(|_| Error::Allocation)?;
    let (mut defaults, mut latent) = (false, false);
    let mut default_kinds = std::collections::BTreeSet::new();
    for node in root.children().filter(Node::is_element) {
        match node.tag_name().name() {
            "docDefaults" if !defaults => defaults = true,
            "latentStyles" if !latent => latent = true,
            "style" => {
                let style = read_style(node)?;
                if matches!(node.attribute((W, "default")), Some("1" | "true" | "on"))
                    && !default_kinds.insert(style.kind)
                {
                    return Err(Error::InvalidMarkup);
                }
                styles.push(style);
            }
            _ => return Err(Error::InvalidMarkup),
        }
    }
    styles.sort_unstable_by_key(|s| s.id);
    if styles
        .windows(2)
        .any(|pair| matches!(pair, [a, b] if a.id == b.id))
    {
        return Err(Error::DuplicateId);
    }
    Ok(styles)
}

fn read_style<'a>(node: Node<'a, '_>) -> Result<Style<'a>> {
    for attr in node.attributes() {
        match attr.name() {
            "styleId" | "type" => {}
            "default" | "customStyle"
                if matches!(attr.value(), "1" | "true" | "on" | "0" | "false" | "off") => {}
            _ => return Err(Error::InvalidMarkup),
        }
    }
    let kind = match node.attribute((W, "type")) {
        None | Some("paragraph") => Kind::Paragraph,
        Some("character") => Kind::Character,
        Some("numbering") => Kind::Numbering,
        Some("table") => Kind::Table,
        _ => return Err(Error::InvalidMarkup),
    };
    let mut style = Style {
        id: identifier(node.attribute((W, "styleId")).ok_or(Error::InvalidId)?)?,
        kind,
        based_on: None,
        next: None,
        link: None,
        depths: None,
    };
    let mut named = false;
    for child in node.children().filter(Node::is_element) {
        let slot = match child.tag_name().name() {
            "basedOn" => &mut style.based_on,
            "next" => &mut style.next,
            "link" => &mut style.link,
            "name" if !named => {
                named = true;
                if !crate::model::is_attr_safe(leaf_value(child)?) {
                    return Err(Error::InvalidMarkup);
                }
                continue;
            }
            "pPr" | "rPr" | "tblPr" | "trPr" | "tcPr" | "tblStylePr" => continue,
            "aliases" | "autoRedefine" | "hidden" | "uiPriority" | "semiHidden"
            | "unhideWhenUsed" | "qFormat" | "locked" | "personal" | "personalCompose"
            | "personalReply" | "rsid"
                if !child.children().any(|c| c.is_element()) =>
            {
                continue
            }
            _ => return Err(Error::InvalidMarkup),
        };
        if slot.is_some() {
            return Err(Error::InvalidMarkup);
        }
        *slot = Some(identifier(leaf_value(child)?)?);
    }
    Ok(style)
}

fn leaf_value<'a>(node: Node<'a, '_>) -> Result<&'a str> {
    if node.attributes().len() != 1 || node.children().any(|n| n.is_element()) {
        return Err(Error::InvalidMarkup);
    }
    node.attribute((W, "val")).ok_or(Error::InvalidMarkup)
}

enum Relation {
    BasedOn,
    Next,
    Link,
}

fn extend(depth: usize) -> Result<usize> {
    depth
        .checked_add(1)
        .filter(|&n| n <= MAX_DEPTH)
        .ok_or(Error::DepthLimit)
}

// Iterative postorder DFS. The active stack detects back edges. Cache each
// completed suffix so a shared ancestor neither hides depth nor multiplies work.
fn check_paths(styles: &mut [Style<'_>]) -> Result<Report> {
    let mut report = Report {
        styles: styles.len(),
        ..Report::default()
    };
    let mut stack = Vec::new();
    stack
        .try_reserve_exact(MAX_DEPTH)
        .map_err(|_| Error::Allocation)?;
    for start in 0..styles.len() {
        stack.push(start);
        'visit: while let Some(&index) = stack.last() {
            let style = styles.get(index).ok_or(Error::MissingTarget)?;
            if style.depths.is_some() {
                stack.pop();
                continue;
            }
            let mut depths = Depths::default();
            for (relation, target) in [
                (Relation::BasedOn, style.based_on),
                (Relation::Next, style.next),
                (Relation::Link, style.link),
            ] {
                let Some(id) = target else { continue };
                let i = styles
                    .binary_search_by_key(&id, |s| s.id)
                    .map_err(|_| Error::MissingTarget)?;
                let other = styles.get(i).ok_or(Error::MissingTarget)?;
                if stack.contains(&i) {
                    return Err(Error::Cycle);
                }
                let valid = match relation {
                    Relation::BasedOn => style.kind == other.kind,
                    Relation::Next => {
                        style.kind == Kind::Paragraph && other.kind == Kind::Paragraph
                    }
                    Relation::Link => matches!(
                        (style.kind, other.kind),
                        (Kind::Paragraph, Kind::Character) | (Kind::Character, Kind::Paragraph)
                    ),
                };
                if !valid {
                    return Err(Error::KindMismatch);
                }
                let Some(suffix) = other.depths else {
                    if stack.len() >= MAX_DEPTH {
                        return Err(Error::DepthLimit);
                    }
                    stack.push(i);
                    continue 'visit;
                };
                depths.references = depths.references.max(suffix.references);
                if matches!(relation, Relation::BasedOn) {
                    depths.inheritance = suffix.inheritance;
                }
            }
            depths.references = extend(depths.references)?;
            depths.inheritance = extend(depths.inheritance)?;
            report.max_reference_depth = report.max_reference_depth.max(depths.references);
            report.max_inheritance_depth = report.max_inheritance_depth.max(depths.inheritance);
            styles.get_mut(index).ok_or(Error::MissingTarget)?.depths = Some(depths);
            stack.pop();
        }
    }
    Ok(report)
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;
    use proptest::test_runner::RngSeed;

    fn sheet(body: &str) -> String {
        format!("<w:styles xmlns:w='{W}'>{body}</w:styles>")
    }

    fn style(id: &str, children: &str) -> String {
        format!("<w:style w:styleId='{id}'>{children}</w:style>")
    }

    fn edge(id: &str, relation: &str, target: &str) -> String {
        style(id, &format!("<w:{relation} w:val='{target}'/>"))
    }

    #[test]
    fn forward_diamond_distinguishes_inheritance_and_references() {
        let xml = sheet(
            "<w:docDefaults/><w:latentStyles/>
             <w:style w:styleId='A' w:default='1'>
               <w:name w:val='Title > body'/><w:basedOn w:val='B'/>
               <w:next w:val='C'/><w:link w:val='D'/><w:rPr><w:b/></w:rPr>
             </w:style>
             <w:style w:styleId='B'><w:basedOn w:val='b'/></w:style>
             <w:style w:styleId='C'><w:basedOn w:val='&#66;'/></w:style>
             <w:style w:styleId='D' w:type='character'/>
             <w:style w:styleId='b'/>",
        )
        .replace("xmlns:w", "xmlns:x")
        .replace("w:", "x:");
        assert_eq!(
            validate(&xml),
            Ok(Report {
                styles: 5,
                max_inheritance_depth: 3,
                max_reference_depth: 4,
            })
        );
        assert_eq!(validate(&sheet("")), Ok(Report::default()));
    }

    #[test]
    fn detects_unused_self_reciprocal_and_mixed_cycles() {
        for cycle in [
            edge("A", "basedOn", "A"),
            edge("A", "next", "A"),
            edge("A", "basedOn", "B") + &edge("B", "basedOn", "&#65;"),
            edge("A", "next", "B") + &edge("B", "next", "A"),
            edge("A", "link", "B")
                + "<w:style w:type='character' w:styleId='B'><w:link w:val='A'/></w:style>",
            edge("A", "basedOn", "B")
                + &edge("B", "next", "C")
                + &edge("C", "link", "D")
                + "<w:style w:type='character' w:styleId='D'><w:link w:val='A'/></w:style>",
        ] {
            assert_eq!(
                validate(&sheet(&(style("0", "") + &cycle))),
                Err(Error::Cycle)
            );
        }
    }

    #[test]
    fn rejects_duplicate_ids_missing_targets_and_wrong_kinds() {
        let pair = style("A", "") + &style("&#65;", "");
        assert_eq!(validate(&sheet(&pair)), Err(Error::DuplicateId));
        for relation in ["basedOn", "next", "link"] {
            assert_eq!(
                validate(&sheet(&edge("A", relation, "Missing"))),
                Err(Error::MissingTarget)
            );
            let wrong = edge("A", relation, "B") + "<w:style w:styleId='B' w:type='table'/>";
            assert_eq!(validate(&sheet(&wrong)), Err(Error::KindMismatch));
            let repeated = format!("<w:{relation} w:val='B'/>").repeat(2);
            assert_eq!(
                validate(&sheet(&style("A", &repeated))),
                Err(Error::InvalidMarkup)
            );
        }
    }

    #[test]
    fn caps_active_stack_and_previously_completed_suffixes() -> Result<()> {
        for relation in ["basedOn", "next"] {
            for root_first in [false, true] {
                let id = |i: usize| format!("{:03}", if root_first { i } else { MAX_DEPTH - i });
                let mut body = style(&id(0), "");
                for i in 1..MAX_DEPTH {
                    body.push_str(&edge(&id(i), relation, &id(i - 1)));
                }
                let report = validate(&sheet(&body))?;
                assert_eq!(report.max_reference_depth, MAX_DEPTH);
                assert_eq!(
                    report.max_inheritance_depth,
                    if relation == "basedOn" { MAX_DEPTH } else { 1 }
                );
                body.push_str(&edge(&id(MAX_DEPTH), relation, &id(MAX_DEPTH - 1)));
                assert_eq!(validate(&sheet(&body)), Err(Error::DepthLimit));
            }
        }
        Ok(())
    }

    #[test]
    fn style_count_and_utf8_id_limit_are_inclusive() -> Result<()> {
        let mut body = String::new();
        for i in 0..MAX_STYLES {
            body.push_str(&style(&i.to_string(), ""));
        }
        assert_eq!(validate(&sheet(&body))?.styles, MAX_STYLES);
        body.push_str(&style("extra", ""));
        assert_eq!(validate(&sheet(&body)), Err(Error::StyleLimit));

        let id = "é".repeat(MAX_STYLE_ID_BYTES / 2);
        validate(&sheet(&(style(&id, "") + &edge("A", "next", &id))))?;
        let long = id + "x";
        for body in [style(&long, ""), edge("A", "next", &long)] {
            assert_eq!(validate(&sheet(&body)), Err(Error::InvalidId));
        }
        Ok(())
    }

    #[test]
    fn rejects_ambiguous_structure_and_namespaces() {
        for body in [
            "<w:style/>",
            "<w:style styleId='A'/>",
            "<w:style w:styleId=' A'/>",
            "<w:style w:styleId='A' w:type='unknown'/>",
            "<w:style w:styleId='A' w:basedOn='B'/>",
            "<w:style w:styleId='A'><w:link val='B'/></w:style>",
            "<w:style w:styleId='A'><w:next w:val='A'><w:b/></w:next></w:style>",
            "<w:style w:styleId='A'><w:rPr><w:basedOn w:val='A'/></w:rPr></w:style>",
            "<w:style w:styleId='A'><w:next xmlns:w='urn:other' w:val='A'/></w:style>",
            "<w:style w:styleId='A' xmlns:f='urn:other' f:styleId='B'/>",
            "<w:docDefaults><w:style w:styleId='A'/></w:docDefaults>",
            "<w:docDefaults/><w:docDefaults/>",
            "<w:latentStyles/><w:latentStyles/>",
            "<w:style w:styleId='A' w:default='on'/><w:style w:styleId='B' w:default='1'/>",
            "<w:styles/>",
            "non-whitespace",
            "<?unsafe?>",
        ] {
            assert!(validate(&sheet(body)).is_err());
        }
    }

    #[test]
    fn rejects_invisible_characters_before_and_after_decoding() {
        for bad in [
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
            for text in [format!("a{bad}b"), format!("a&#x{:x};b", bad as u32)] {
                assert!(validate(&sheet(&style(&text, ""))).is_err());
                assert!(validate(&sheet(&edge("A", "name", &text))).is_err());
                assert!(matches!(
                    validate(&sheet(&edge("A", "basedOn", &text))),
                    Err(Error::InvalidMarkup | Error::InvalidXml | Error::InvalidId)
                ));
            }
        }
    }

    #[test]
    fn only_a_leading_utf8_declaration_with_xml_s_is_admitted() {
        let xml = sheet("");
        for s in [" ", "\t", "\r", "\n", "\r\n\t "] {
            for bom in ["", "\u{feff}"] {
                let header = format!(
                    "{bom}<?xml{s}version = '1.0'{s}encoding=\"utf-8\"{s}standalone='yes'?>"
                );
                assert_eq!(validate(&(header + &xml)), Ok(Report::default()));
            }
        }
        for bad in [
            "<?xmlversion='1.0'?>",
            "<?xml\u{a0}version='1.0'?>",
            "<?xml\t?>",
            " <?xml version='1.0'?>",
            "<?xml version='1.0'encoding='UTF-8'?>",
            "<?xml version='1.0' encoding='utf-16'?>",
            "<?xml version='1.0'?><?xml version='1.0'?>",
            "<?xml-stylesheet?>",
            "<!DOCTYPE styles>",
        ] {
            assert_eq!(validate(&format!("{bad}{xml}")), Err(Error::InvalidXml));
        }
    }

    #[test]
    fn openers_cannot_terminate_themselves_or_hide_nesting() {
        for incomplete in ["<!-->", "<!--->", "<?>", "<![CDATA[>"] {
            assert_eq!(preflight(&sheet(incomplete)), Err(Error::InvalidXml));
        }
        assert!(validate(&sheet("<!-->--><!--->--><![CDATA[ \t]]>")).is_ok());
        let open = "<w:rPr>".repeat(MAX_XML_DEPTH / 2);
        let close = "</w:rPr>".repeat(MAX_XML_DEPTH / 2);
        for (begin, end) in [("<!-->", "-->"), ("<![CDATA[", "]]>")] {
            let xml = sheet(&format!(
                "{open}{begin}{close}{end}{open}{close}{begin}{open}{end}{close}"
            ));
            assert_eq!(preflight(&xml), Err(Error::XmlLimit));
            assert_eq!(validate(&xml), Err(Error::XmlLimit));
        }
    }

    #[test]
    fn scanner_and_tree_independently_count_root_and_empty_leaf() {
        for (depth, expected) in [
            (MAX_XML_DEPTH, Ok(())),
            (MAX_XML_DEPTH + 1, Err(Error::XmlLimit)),
        ] {
            let xml = sheet(&format!(
                "<w:docDefaults>{}<w:b/>{}</w:docDefaults>",
                "<w:rPr w:val='>'><!-- </w:rPr> -->".repeat(depth - 3),
                "</w:rPr>".repeat(depth - 3),
            ));
            assert_eq!(preflight(&xml).map(|_| ()), expected);
            assert_eq!(check_nodes(&Document::parse(&xml).unwrap()), expected);
            assert_eq!(validate(&xml).map(|_| ()), expected);
        }
    }

    #[test]
    fn bounds_parser_work_and_redacts_all_errors() {
        for xml in [
            " ".repeat(MAX_XML_BYTES + 1),
            "=".repeat(MAX_ATTRIBUTES + 1),
            "<".repeat(MAX_NODES as usize + 1),
            sheet(&edge("A", "name", &"x".repeat(MAX_ATTRIBUTE_BYTES + 1))),
            sheet(&format!("<w:rPr {}/>", "w:a='>' ".repeat(129))),
        ] {
            assert_eq!(validate(&xml), Err(Error::XmlLimit));
        }
        for xml in [
            "<privateStyle/>".to_owned(),
            sheet("<w:privateStyle>"),
            sheet(&style("&privateStyle;", "")),
            sheet(&edge("privateStyle", "next", "privateStyle")),
            sheet(&style(
                "A",
                "<w:name w:val='privateStyle'/><w:link w:val='secretId'/>",
            )),
        ] {
            let error = validate(&xml).unwrap_err();
            let message = format!("{error:?} {error}");
            assert!(!message.contains("privateStyle") && !message.contains("secretId"));
            assert!(std::error::Error::source(&error).is_none());
        }
    }

    proptest! {
        #![proptest_config(ProptestConfig {
            cases: 256,
            max_shrink_iters: 1024,
            failure_persistence: None,
            rng_seed: RngSeed::Fixed(0x5e71_0713_00b0_0051),
            ..ProptestConfig::default()
        })]

        #[test]
        fn mixed_chains_close_only_on_a_back_edge(edges in prop::collection::vec(any::<bool>(), 0..MAX_DEPTH)) {
            let mut body = String::new();
            let (mut run, mut longest) = (1, 1);
            for (i, parent) in edges.iter().enumerate() {
                let relation = if *parent { "basedOn" } else { "next" };
                body.push_str(&edge(&i.to_string(), relation, &(i + 1).to_string()));
                run = if *parent { run + 1 } else { 1 };
                longest = longest.max(run);
            }
            let last = edges.len().to_string();
            let valid = sheet(&(body.clone() + &style(&last, "")));
            prop_assert_eq!(validate(&valid), Ok(Report {
                styles: edges.len() + 1,
                max_reference_depth: edges.len() + 1,
                max_inheritance_depth: longest,
            }));
            prop_assert_eq!(validate(&sheet(&(body + &edge(&last, "next", "0")))), Err(Error::Cycle));
        }
    }
}
