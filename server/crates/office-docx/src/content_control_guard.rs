//! Read-only admission of WordprocessingML content controls in one unpacked
//! document or body. This does not grant package edit rights or resolve stores.
//! The profile requires WordprocessingML elements, text in `w:t`, and one
//! `w:sdtPr` with a signed 32-bit ID followed by optional `w:sdtEndPr` and
//! required `w:sdtContent`. Unsupported control properties fail closed.
//!
//! Bindings must name a braced GUID and an absolute child path. Only ASCII
//! names, optional positive u16 positions, a final attribute and explicit
//! URN prefix mappings are supported. No XPath execution, I/O or XML rewriting.

#![forbid(unsafe_code)]

use std::collections::HashMap;
use std::ops::Range;

use roxmltree::{Document, Node, ParsingOptions};

use crate::package::WML_NS as W;
pub use crate::toc::MAX_XML_BYTES;

pub const MAX_CONTROLS: usize = 4096;
/// Includes the outermost control. Ordinary XML elements do not count.
pub const MAX_CONTROL_DEPTH: usize = 16;
pub const MAX_XPATH_BYTES: usize = 1024;
pub const MAX_XPATH_STEPS: usize = 32;
const MAX_XML_DEPTH: usize = 64;
const MAX_NODES: u32 = 262_144;
const MAX_PREFIXES: usize = 8;

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Report {
    pub controls: usize,
    pub max_depth: usize,
    pub bindings: usize,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Edit {
    /// Replace everything inside the target, including any nested controls.
    ReplaceContent,
    /// Unwrap the target, leaving all of its contents in place.
    RemoveControl,
    /// Delete both the target and its contents.
    DeleteControl,
}

/// Categories only. Never retain the parser error, XML, IDs or binding values.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    XmlLimit,
    InvalidXml,
    InvalidMarkup,
    ControlLimit,
    DepthLimit,
    InvalidId,
    DuplicateId,
    InvalidBinding,
    InvalidXPath,
    InvalidLock,
    MissingControl,
    Locked,
    Allocation,
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "DOCX content control error {self:?}")
    }
}

impl std::error::Error for Error {}

type Result<T> = std::result::Result<T, Error>;

/// Validate the whole part. Locked controls are valid for inspection.
pub fn validate(xml: &str) -> Result<Report> {
    inspect(xml, None)
}

/// Check one operation against the original, complete part. A missing target,
/// ambiguous ID or invalid control anywhere in the part denies the edit.
pub fn validate_edit(xml: &str, id: i32, edit: Edit) -> Result<Report> {
    inspect(xml, Some((id, edit)))
}

struct Control {
    span: Range<usize>,
    wrapper_locked: bool,
    content_locked: bool,
}

fn check_edit(controls: &HashMap<i32, Control>, id: i32, edit: Edit) -> Result<()> {
    let target = controls.get(&id).ok_or(Error::MissingControl)?;
    if (target.wrapper_locked && edit != Edit::ReplaceContent)
        || (target.content_locked && edit != Edit::RemoveControl)
    {
        return Err(Error::Locked);
    }

    // XML element spans are disjoint or nested. An ancestor owns the entire
    // target as content. Replacing a subtree also deletes all its wrappers.
    for (&other_id, other) in controls {
        if other_id == id {
            continue;
        }
        if other.span.contains(&target.span.start) && other.content_locked {
            return Err(Error::Locked);
        }
        if edit != Edit::RemoveControl
            && target.span.contains(&other.span.start)
            && (other.wrapper_locked || other.content_locked)
        {
            return Err(Error::Locked);
        }
    }
    Ok(())
}

// roxmltree reserves by raw delimiter counts and recursively parses elements.
// Bound those costs before building the tree, including for malformed input.
fn preflight(xml: &str) -> Result<()> {
    if xml.len() > MAX_XML_BYTES
        || xml.matches('<').count() > MAX_NODES as usize
        || xml.matches('=').count() > 65_536
        || xml.matches("xmlns").count() > 256
    {
        return Err(Error::XmlLimit);
    }
    let mut depth = 0usize;
    let mut rest = xml;
    while let Some((_, tag)) = rest.split_once('<') {
        // A terminator must not reuse bytes from the opener (e.g. <!-->).
        let delimited = if let Some(content) = tag.strip_prefix("!--") {
            Some((content, "-->"))
        } else if let Some(content) = tag.strip_prefix("![CDATA[") {
            Some((content, "]]>"))
        } else {
            tag.strip_prefix('?').map(|content| (content, "?>"))
        };
        if let Some((content, end)) = delimited {
            rest = content.split_once(end).ok_or(Error::InvalidXml)?.1;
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
            return Err(Error::XmlLimit);
        }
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
    Ok(())
}

fn unsafe_char(c: char) -> bool {
    c.is_control()
        || matches!(c, '\u{ad}' | '\u{061c}' | '\u{200b}'..='\u{200f}'
        | '\u{2028}'..='\u{202e}' | '\u{2060}'..='\u{206f}'
        | '\u{feff}' | '\u{fffe}' | '\u{ffff}')
}

fn check_node(node: Node<'_, '_>, xml: &str) -> Result<()> {
    if node.is_pi() {
        return Err(Error::InvalidMarkup);
    }
    if node.is_text() {
        let text = node.text().ok_or(Error::InvalidMarkup)?;
        if node
            .parent_element()
            .is_some_and(|p| p.has_tag_name((W, "t")))
        {
            if text.chars().any(unsafe_char) {
                return Err(Error::InvalidMarkup);
            }
        } else if !text.chars().all(|c| matches!(c, ' ' | '\n' | '\r' | '\t')) {
            return Err(Error::InvalidMarkup);
        }
    }
    if !node.is_element() {
        return Ok(());
    }
    // ancestors() includes this element. Exclude the synthetic document root.
    if node
        .ancestors()
        .filter(Node::is_element)
        .nth(MAX_XML_DEPTH)
        .is_some()
    {
        return Err(Error::XmlLimit);
    }
    let tag = node.tag_name();
    if tag.namespace() != Some(W)
        || (matches!(tag.name(), "sdt" | "sdtPr" | "sdtContent" | "sdtEndPr")
            && node.attributes().len() != 0)
    {
        return Err(Error::InvalidMarkup);
    }
    for a in node.attributes() {
        if a.value().len() > 4096 || a.name().len() > 128 {
            return Err(Error::XmlLimit);
        }
        // XML normalizes literal attribute whitespace before exposing values.
        let raw = xml.get(a.range_value()).ok_or(Error::InvalidXml)?;
        if raw.contains(['\t', '\r', '\n'])
            || a.value().chars().any(unsafe_char)
            || matches!(a.name(), "lock" | "dataBinding")
            || (matches!(a.name(), "storeItemID" | "xpath" | "prefixMappings")
                && tag.name() != "dataBinding")
        {
            return Err(Error::InvalidMarkup);
        }
    }
    Ok(())
}

fn inspect(xml: &str, edit: Option<(i32, Edit)>) -> Result<Report> {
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
    let root = doc.root_element();
    let body = if root.has_tag_name((W, "document")) {
        let mut children = root.children().filter(Node::is_element);
        children
            .next()
            .filter(|n| n.has_tag_name((W, "body")) && children.next().is_none())
            .ok_or(Error::InvalidMarkup)?
    } else if root.has_tag_name((W, "body")) {
        root
    } else {
        return Err(Error::InvalidMarkup);
    };

    let mut controls = HashMap::new();
    let mut report = Report::default();
    for node in doc.descendants() {
        check_node(node, xml)?;
        if !node.is_element() || node == root || node == body {
            continue;
        }
        let parent = node.parent_element().ok_or(Error::InvalidMarkup)?;
        match node.tag_name().name() {
            "sdt" => {
                if controls.len() >= MAX_CONTROLS {
                    return Err(Error::ControlLimit);
                }
                let depth = control_depth(node)?;
                let (id, control, bound) = read_control(node)?;
                controls.try_reserve(1).map_err(|_| Error::Allocation)?;
                if controls.insert(id, control).is_some() {
                    return Err(Error::DuplicateId);
                }
                report.max_depth = report.max_depth.max(depth);
                if bound {
                    report.bindings = report.bindings.checked_add(1).ok_or(Error::ControlLimit)?;
                }
            }
            "sdtPr" | "sdtEndPr" | "sdtContent" if !parent.has_tag_name((W, "sdt")) => {
                return Err(Error::InvalidMarkup);
            }
            "lock" | "dataBinding" | "id" if !parent.has_tag_name((W, "sdtPr")) => {
                return Err(Error::InvalidMarkup);
            }
            "document" | "body" | "AlternateContent" | "altChunk" | "subDoc" => {
                return Err(Error::InvalidMarkup);
            }
            _ => {}
        }
    }
    if let Some((id, operation)) = edit {
        check_edit(&controls, id, operation)?;
    }
    report.controls = controls.len();
    Ok(report)
}

fn control_depth(node: Node<'_, '_>) -> Result<usize> {
    let mut depth = 1usize;
    for ancestor in node.ancestors().skip(1).filter(Node::is_element) {
        match ancestor.tag_name().name() {
            "sdt" => {
                depth = depth.checked_add(1).ok_or(Error::DepthLimit)?;
                if depth > MAX_CONTROL_DEPTH {
                    return Err(Error::DepthLimit);
                }
            }
            "document" | "body" | "sdtContent" | "p" | "tbl" | "tr" | "tc" => {}
            _ => return Err(Error::InvalidMarkup),
        }
    }
    Ok(depth)
}

fn read_control(node: Node<'_, '_>) -> Result<(i32, Control, bool)> {
    let mut children = node.children().filter(Node::is_element);
    let properties = children
        .next()
        .filter(|n| n.has_tag_name((W, "sdtPr")))
        .ok_or(Error::InvalidMarkup)?;
    let mut content = children.next();
    if content.is_some_and(|n| n.has_tag_name((W, "sdtEndPr"))) {
        content = children.next();
    }
    if !content.is_some_and(|n| n.has_tag_name((W, "sdtContent"))) || children.next().is_some() {
        return Err(Error::InvalidMarkup);
    }

    let mut id = None;
    let mut lock = None;
    let mut bound = false;
    for property in properties.children().filter(Node::is_element) {
        match property.tag_name().name() {
            "id" => {
                if id.is_some() {
                    return Err(Error::InvalidId);
                }
                id = Some(
                    value(property)
                        .filter(|s| s.len() <= 11)
                        .and_then(|s| s.parse::<i32>().ok())
                        .ok_or(Error::InvalidId)?,
                );
            }
            "lock" => {
                if lock.is_some() {
                    return Err(Error::InvalidLock);
                }
                lock = Some(value(property).ok_or(Error::InvalidLock)?);
            }
            "dataBinding" => {
                if bound {
                    return Err(Error::InvalidBinding);
                }
                check_binding(property)?;
                bound = true;
            }
            "alias" | "tag" | "text" | "richText" | "rPr" | "placeholder" | "showingPlcHdr" => {}
            _ => return Err(Error::InvalidMarkup),
        }
    }
    let (wrapper_locked, content_locked) = match lock {
        None | Some("unlocked") => (false, false),
        Some("sdtLocked") => (true, false),
        Some("contentLocked") => (false, true),
        Some("sdtContentLocked") => (true, true),
        _ => return Err(Error::InvalidLock),
    };
    let control = Control {
        span: node.range(),
        wrapper_locked,
        content_locked,
    };
    Ok((id.ok_or(Error::InvalidId)?, control, bound))
}

fn value<'a>(node: Node<'a, '_>) -> Option<&'a str> {
    if node.attributes().len() != 1 || node.has_children() {
        return None;
    }
    node.attribute((W, "val"))
}

fn check_binding(node: Node<'_, '_>) -> Result<()> {
    if node.has_children()
        || node.attributes().any(|a| {
            a.namespace() != Some(W)
                || !matches!(a.name(), "storeItemID" | "xpath" | "prefixMappings")
        })
    {
        return Err(Error::InvalidBinding);
    }
    let store = node
        .attribute((W, "storeItemID"))
        .ok_or(Error::InvalidBinding)?;
    if store.len() != 38
        || !store.bytes().enumerate().all(|(i, b)| match i {
            0 => b == b'{',
            37 => b == b'}',
            9 | 14 | 19 | 24 => b == b'-',
            _ => b.is_ascii_hexdigit(),
        })
    {
        return Err(Error::InvalidBinding);
    }

    let mut prefixes = Vec::new();
    if let Some(mappings) = node.attribute((W, "prefixMappings")) {
        prefixes
            .try_reserve(MAX_PREFIXES)
            .map_err(|_| Error::Allocation)?;
        for mapping in mappings.split(' ').filter(|s| !s.is_empty()) {
            let (prefix, quoted) = mapping
                .strip_prefix("xmlns:")
                .and_then(|s| s.split_once('='))
                .ok_or(Error::InvalidBinding)?;
            let uri = quoted
                .strip_prefix('\'')
                .and_then(|s| s.strip_suffix('\''))
                .or_else(|| quoted.strip_prefix('"').and_then(|s| s.strip_suffix('"')))
                .and_then(|s| s.strip_prefix("urn:"))
                .ok_or(Error::InvalidBinding)?;
            if prefixes.len() >= MAX_PREFIXES
                || !name(prefix)
                || prefixes.contains(&prefix)
                || prefix
                    .get(..3)
                    .is_some_and(|s| s.eq_ignore_ascii_case("xml"))
                || !uri.split(':').all(name)
            {
                return Err(Error::InvalidBinding);
            }
            prefixes.push(prefix);
        }
    }
    let path = node.attribute((W, "xpath")).ok_or(Error::InvalidXPath)?;
    check_path(path, &prefixes)
}

fn name(s: &str) -> bool {
    s.len() <= 128
        && s.starts_with(|c: char| c.is_ascii_alphabetic() || c == '_')
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.'))
}

fn check_path(path: &str, prefixes: &[&str]) -> Result<()> {
    if path.len() > MAX_XPATH_BYTES {
        return Err(Error::InvalidXPath);
    }
    let mut steps = path
        .strip_prefix('/')
        .ok_or(Error::InvalidXPath)?
        .split('/')
        .enumerate()
        .peekable();
    while let Some((i, step)) = steps.next() {
        if i >= MAX_XPATH_STEPS {
            return Err(Error::InvalidXPath);
        }
        let key = if let Some(attribute) = step.strip_prefix('@') {
            if i == 0 || steps.peek().is_some() {
                return Err(Error::InvalidXPath);
            }
            attribute
        } else if let Some((key, index)) = step.split_once('[') {
            let index = index.strip_suffix(']').ok_or(Error::InvalidXPath)?;
            if index.len() > 5
                || !index.bytes().all(|b| b.is_ascii_digit())
                || !matches!(index.parse::<u16>(), Ok(1..))
            {
                return Err(Error::InvalidXPath);
            }
            key
        } else {
            step
        };
        let local = if let Some((prefix, local)) = key.split_once(':') {
            if !prefixes.contains(&prefix) {
                return Err(Error::InvalidXPath);
            }
            local
        } else {
            key
        };
        if !name(local) {
            return Err(Error::InvalidXPath);
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;
    use proptest::test_runner::RngSeed;
    use Edit::{DeleteControl, RemoveControl, ReplaceContent};

    const STORE: &str = "{01234567-89AB-CDEF-0123-456789abcdef}";

    fn body(children: &str) -> String {
        format!("<w:body xmlns:w='{W}'>{children}</w:body>")
    }

    fn control(id: &str, properties: &str, content: &str) -> String {
        format!(
            "<w:sdt><w:sdtPr><w:id w:val='{id}'/>{properties}</w:sdtPr>\
             <w:sdtContent>{content}</w:sdtContent></w:sdt>"
        )
    }

    fn bound(path: &str, extra: &str) -> String {
        let binding =
            format!(r#"<w:dataBinding w:storeItemID="{STORE}" w:xpath="{path}" {extra}/>"#);
        body(&control("1", &binding, ""))
    }

    #[test]
    fn accepts_qualified_aliases_and_local_bindings() {
        assert_eq!(validate(&body("")), Ok(Report::default()));
        let child = control("0", "<w:text/>", "<w:r><w:t>Example &amp; more</w:t></w:r>");
        let pr = format!(
            r#"<w:alias w:val="Example"/><w:tag w:val="tag"/>
            <w:dataBinding w:storeItemID="{STORE}" w:xpath="/p:doc[1]/p:line[2]/@code"
                w:prefixMappings="xmlns:p='urn:example:items' "/>"#
        );
        let outer = control("-2147483648", &pr, &format!("<w:p>{child}</w:p>"))
            .replace("<w:sdtContent>", "<w:sdtEndPr/><w:sdtContent>")
            .replace("w:", "a:");
        let xml = format!(
            "<?xml version='1.0'?><w:document xmlns:w='{W}' xmlns:a='{W}'>
            <w:body><!-- <w:sdt/> -->{outer}</w:body></w:document>"
        );
        assert_eq!(
            validate(&xml),
            Ok(Report {
                controls: 2,
                max_depth: 2,
                bindings: 1
            })
        );
        assert!(validate(&bound("/root/line[65535]", "")).is_ok());
    }

    #[test]
    fn control_budgets_are_independent_and_inclusive() {
        let mut nested = String::new();
        for i in 0..MAX_CONTROL_DEPTH {
            nested = control(&i.to_string(), "", &nested);
        }
        assert_eq!(
            validate(&body(&nested)).unwrap().max_depth,
            MAX_CONTROL_DEPTH
        );
        assert_eq!(
            validate(&body(&control("-1", "", &nested))),
            Err(Error::DepthLimit)
        );

        let mut siblings: String = (0..MAX_CONTROLS)
            .map(|i| control(&i.to_string(), "", ""))
            .collect();
        assert_eq!(
            validate(&body(&siblings)),
            Ok(Report {
                controls: MAX_CONTROLS,
                max_depth: 1,
                bindings: 0,
            })
        );
        siblings.push_str(&control("-1", "", ""));
        assert_eq!(validate(&body(&siblings)), Err(Error::ControlLimit));
    }

    #[test]
    fn numeric_ids_are_unique_across_the_entire_edit_scope() {
        for id in ["", " ", "1.5", "2147483648", "-2147483649", "1a"] {
            assert_eq!(validate(&body(&control(id, "", ""))), Err(Error::InvalidId));
        }
        let first = control("7", "", "");
        let nested = control("8", "", &control("007", "", ""));
        assert_eq!(
            validate_edit(&body(&format!("{first}{nested}")), 7, ReplaceContent),
            Err(Error::DuplicateId)
        );
        assert_eq!(
            validate_edit(&body(""), 7, RemoveControl),
            Err(Error::MissingControl)
        );
        let malformed = control("8", "<w:dataBinding/>", "");
        assert_eq!(
            validate_edit(&body(&format!("{first}{malformed}")), 7, ReplaceContent),
            Err(Error::InvalidBinding)
        );
    }

    #[test]
    fn refuses_ambiguous_or_misplaced_metadata_and_foreign_elements() {
        let good = control("1", "", "");
        for xml in [
            body("<w:sdt/>"),
            body("<w:sdtPr><w:id w:val='1'/></w:sdtPr>"),
            body("<w:dataBinding/>"),
            body("<w:lock w:val='contentLocked'/>"),
            body(&good.replace("<w:id w:val='1'/>", "")),
            body(&good.replace("w:val", "val")),
            body(&good.replace("w:val", "val='2' w:val")),
            body(&good.replace("<w:sdtPr>", "<w:sdtPr/><w:sdtPr>")),
            body(&good.replace("<w:sdtContent>", "<w:sdtContent/><w:sdtContent>")),
            body(&good.replace("<w:sdtContent></w:sdtContent>", "")),
            body(&control("1", "<w:id w:val='2'/>", "")),
            body(&control("1", "<w:lock/>", "")),
            body(&control("1", "<w:lock w:val='unknown'/>", "")),
            body(&control(
                "1",
                "<w:lock w:val='unlocked'/><w:lock w:val='sdtLocked'/>",
                "",
            )),
            body(&control("1", "", "<w:lock w:val='sdtLocked'/>")),
            body(&control(
                "1",
                "<w:lock xmlns:w='urn:other' w:val='unlocked'/>",
                "",
            )),
            body(&control("1", "<w:rPr><w:dataBinding/></w:rPr>", "")),
            body("<w:sdt xmlns:w='urn:other'/>"),
            body("<w:body/>"),
            format!("<w:document xmlns:w='{W}'><w:body/><w:body/></w:document>"),
            "<body/>".to_owned(),
        ] {
            assert!(validate(&xml).is_err());
        }
    }

    #[test]
    fn no_external_store_mapping_or_alternative_binding_source() {
        let valid = bound("/a", "");
        for source in [
            "https://example.invalid",
            "hTTp&#58;//example.invalid",
            "file:///x",
            "//example.invalid/share",
            r"\\example.invalid\share",
            "data:text/plain,x",
            "urn:example://host",
            "relative.xml",
            "{01234567-89AB-CDEF-0123-456789abcdeg}",
        ] {
            assert!(validate(&valid.replace(STORE, source)).is_err());
            assert!(validate(&bound(
                "/a",
                &format!(r#"w:prefixMappings="xmlns:p='{source}'""#)
            ))
            .is_err());
        }
        for extra in [
            r#"w:href="https://example.invalid""#,
            r#"xmlns:r="urn:rels" r:id="rId1""#,
            r#"w:prefixMappings="xmlns:p='urn:a' xmlns:p='urn:b'""#,
            "xpath='/other'",
        ] {
            assert_eq!(validate(&bound("/a", extra)), Err(Error::InvalidBinding));
        }
        assert!(validate(&valid.replace("w:storeItemID", "storeItemID")).is_err());
        assert!(validate(&valid.replace("</w:sdtPr>", "<w:dataBinding/></w:sdtPr>")).is_err());
    }

    #[test]
    fn xpath_is_a_bounded_child_path() {
        for path in [
            "",
            "/",
            "a",
            "/a/",
            "//a",
            "/a//b",
            "/a/../b",
            "/a/*",
            "/a/child::b",
            "/a|/b",
            "/a[1][2]",
            "/a[0]",
            "/a[-1]",
            "/a[65536]",
            "/a[1+1]",
            "/a[position()]",
            "/a/text()",
            "/a[x='y']",
            "/a/@id/b",
            "/@id",
            "/x:a",
            "/a/$v",
            "/a&#47;&#47;b",
            "document('https://example.invalid')",
            "/a/doc('x')",
        ] {
            assert_eq!(validate(&bound(path, "")), Err(Error::InvalidXPath));
        }
        let steps = "/a".repeat(MAX_XPATH_STEPS);
        let bytes = format!("/{}", "a".repeat(127)).repeat(8);
        assert_eq!(bytes.len(), MAX_XPATH_BYTES);
        for path in [&steps, &bytes] {
            assert!(validate(&bound(path, "")).is_ok());
            assert_eq!(
                validate(&bound(&format!("{path}/a"), "")),
                Err(Error::InvalidXPath)
            );
        }
    }

    #[test]
    fn wrapper_and_content_protection_are_independent() {
        for (lock, replace, remove, delete) in [
            ("unlocked", true, true, true),
            ("sdtLocked", true, false, false),
            ("contentLocked", false, true, false),
            ("sdtContentLocked", false, false, false),
        ] {
            let xml = body(&control("-7", &format!("<w:lock w:val='{lock}'/>"), ""));
            let report = validate(&xml).unwrap();
            for (op, allowed) in [
                (ReplaceContent, replace),
                (RemoveControl, remove),
                (DeleteControl, delete),
            ] {
                let expected = if allowed {
                    Ok(report)
                } else {
                    Err(Error::Locked)
                };
                assert_eq!(validate_edit(&xml, -7, op), expected);
            }
        }
    }

    #[test]
    fn edits_respect_ancestors_and_protected_descendants_but_not_siblings() {
        let content = "<w:lock w:val='contentLocked'/>";
        let wrapper = "<w:lock w:val='sdtLocked'/>";
        let inner = control("2", "", "");
        let outer = control("1", content, &inner);
        let sibling = control("3", "", "");
        let xml = body(&format!("{outer}{sibling}"));
        for op in [ReplaceContent, RemoveControl, DeleteControl] {
            assert_eq!(validate_edit(&xml, 2, op), Err(Error::Locked));
            assert!(validate_edit(&xml, 3, op).is_ok());
            assert!(validate_edit(&body(&control("1", wrapper, &inner)), 2, op).is_ok());
        }
        for lock in [content, wrapper] {
            let xml = body(&control("1", "", &control("2", lock, "")));
            assert_eq!(validate_edit(&xml, 1, ReplaceContent), Err(Error::Locked));
            assert_eq!(validate_edit(&xml, 1, DeleteControl), Err(Error::Locked));
            assert!(validate_edit(&xml, 1, RemoveControl).is_ok());
        }
    }

    proptest! {
        #![proptest_config(ProptestConfig {
            cases: 256,
            max_shrink_iters: 1024,
            failure_persistence: None,
            rng_seed: RngSeed::Fixed(0x5E71_0713_0041_0004),
            ..ProptestConfig::default()
        })]

        #[test]
        fn a_lock_at_any_depth_protects_the_whole_affected_range(
            depth in 1..=MAX_CONTROL_DEPTH, lock_at in 1..=MAX_CONTROL_DEPTH,
            target in 1..=MAX_CONTROL_DEPTH, content_lock in any::<bool>(),
        ) {
            let mut nested = String::new();
            for level in (1..=depth).rev() {
                let property = match (level == lock_at, content_lock) {
                    (false, _) => "",
                    (true, true) => "<w:lock w:val='contentLocked'/>",
                    (true, false) => "<w:lock w:val='sdtLocked'/>",
                };
                nested = control(&level.to_string(), property, &nested);
            }
            let xml = body(&nested);
            let report = validate(&xml).unwrap();
            for edit in [RemoveControl, ReplaceContent, DeleteControl] {
                let expected = if target > depth {
                    Err(Error::MissingControl)
                } else if lock_at > depth {
                    Ok(report)
                } else {
                    let protected = match edit {
                        RemoveControl => if content_lock { target > lock_at } else { target == lock_at },
                        ReplaceContent => content_lock || target < lock_at,
                        DeleteControl => content_lock || target <= lock_at,
                    };
                    if protected { Err(Error::Locked) } else { Ok(report) }
                };
                prop_assert_eq!(validate_edit(&xml, target as i32, edit), expected);
            }
        }
    }

    #[test]
    fn rejects_normalized_controls_and_decoded_bidi_characters() {
        for bad in [
            "\t", "\r", "\n", "&#9;", "&#x7f;", "&#x85;", "&#x61c;", "\u{200f}", "\u{2028}",
            "\u{2029}", "&#x202e;", "&#x2067;",
        ] {
            let alias = format!("<w:alias w:val='a{bad}b'/>");
            assert!(validate(&body(&control("1", &alias, ""))).is_err());
            assert!(validate(&body(&format!("<w:p><w:r><w:t>a{bad}b</w:t></w:r></w:p>"))).is_err());
        }
    }

    #[test]
    fn comment_openers_cannot_hide_excessive_xml_depth() {
        let open = "<w:p>".repeat(60);
        let close = "</w:p>".repeat(60);
        for prefix in ["<!-->", "<!--->"] {
            // The second comment balances the fake closes for a scanner
            // that incorrectly treats both opening delimiters as terminators.
            let xml = body(&format!(
                "{open}{prefix}{close}-->\
                 <w:p><w:p><w:p><w:r/></w:p></w:p></w:p>\
                 {prefix}{open}-->{close}"
            ));
            assert_eq!(preflight(&xml), Err(Error::XmlLimit));
            assert_eq!(validate(&xml), Err(Error::XmlLimit));
        }
    }

    #[test]
    fn preflight_requires_non_overlapping_terminators() {
        for xml in ["<!-->", "<!--->", "<?>"] {
            assert_eq!(preflight(xml), Err(Error::InvalidXml));
        }
        assert_eq!(
            preflight("<!--></w:p>--><![CDATA[</w:p>]]><?pi </w:p>?>"),
            Ok(())
        );
    }

    #[test]
    fn parsed_element_depth_counts_the_root_and_empty_elements() {
        let open = "<w:p>".repeat(MAX_XML_DEPTH - 2);
        let close = "</w:p>".repeat(MAX_XML_DEPTH - 2);
        let at_limit = body(&format!("{open}<w:r/>{close}"));
        assert_eq!(validate(&at_limit), Ok(Report::default()));

        // Exercise the tree check independently of preflight.
        let over_limit = body(&format!("{open}<w:p><w:r/></w:p>{close}"));
        let doc = Document::parse(&over_limit).unwrap();
        let run = doc
            .descendants()
            .find(|n| n.has_tag_name((W, "r")))
            .unwrap();
        assert_eq!(check_node(run, &over_limit), Err(Error::XmlLimit));
    }

    #[test]
    fn bounds_parser_work_and_redacts_all_diagnostics() {
        let nested = format!(
            "{}{}",
            "<w:p>".repeat(MAX_XML_DEPTH),
            "</w:p>".repeat(MAX_XML_DEPTH)
        );
        for xml in [
            body(&nested),
            " ".repeat(MAX_XML_BYTES + 1),
            "=".repeat(65_537),
        ] {
            assert_eq!(validate(&xml), Err(Error::XmlLimit));
        }
        for xml in [
            format!("<!DOCTYPE body>{}", body("")),
            body("<?private data?>"),
            body("<w:private></w:other>"),
            bound("/private//a", ""),
            body(&control(
                "123456789",
                "<w:lock w:val='private'/>",
                "<w:t>private</w:t>",
            )),
        ] {
            let error = validate(&xml).unwrap_err();
            for message in [error.to_string(), format!("{error:?}")] {
                assert!(!message.contains("private") && !message.contains("123456789"));
            }
            assert!(std::error::Error::source(&error).is_none());
        }
    }
}
