//! Small, bounded XML reading helpers around `roxmltree`, plus byte-range
//! splices that leave every untouched byte in a part exactly as it was.
use std::ops::Range;

use roxmltree::{Document, Node, NodeType, ParsingOptions};

use crate::archive::Entries;
use crate::model::{ro, ReadOnlyCode, ReadOnlyReason};

pub(crate) const PM_NS: &str = "http://schemas.openxmlformats.org/presentationml/2006/main";
pub(crate) const A_NS: &str = "http://schemas.openxmlformats.org/drawingml/2006/main";
pub(crate) const R_NS: &str = "http://schemas.openxmlformats.org/officeDocument/2006/relationships";
pub(crate) const P14_NS: &str = "http://schemas.microsoft.com/office/powerpoint/2010/main";
pub(crate) const P15_NS: &str = "http://schemas.microsoft.com/office/powerpoint/2012/main";
pub(crate) const P159_NS: &str = "http://schemas.microsoft.com/office/powerpoint/2015/09/main";
pub(crate) const MC_NS: &str = "http://schemas.openxmlformats.org/markup-compatibility/2006";
pub(crate) const PKG_REL_NS: &str = "http://schemas.openxmlformats.org/package/2006/relationships";
pub(crate) const CT_NS: &str = "http://schemas.openxmlformats.org/package/2006/content-types";
pub(crate) const XML_NS: &str = "http://www.w3.org/XML/1998/namespace";
pub(crate) const SECTION_EXT_URI: &str = "{521415D9-36F7-43E2-AB2F-B90AF26B5E84}";

pub(crate) const MAX_XML_BYTES: usize = 16 * 1024 * 1024;
pub(crate) const MAX_XML_NODES: u32 = 250_000;
pub(crate) const MAX_XML_DEPTH: usize = 64;

pub(crate) fn valid_drawing_transform(x: i64, y: i64, cx: i64, cy: i64) -> bool {
    let coordinate = -27_273_042_329_600..=27_273_042_316_900;
    let extent = 0..=27_273_042_316_900;
    coordinate.contains(&x)
        && coordinate.contains(&y)
        && extent.contains(&cx)
        && extent.contains(&cy)
}

/// Read a required part's raw bytes.
pub(crate) fn part_bytes<'a>(entries: &'a Entries, part: &str) -> Result<&'a [u8], ReadOnlyReason> {
    entries.get(part).map(Vec::as_slice).ok_or_else(|| {
        ro(
            ReadOnlyCode::MissingPart,
            format!("required part {part} is missing"),
        )
    })
}

/// Read a required XML part as UTF-8 text.
pub(crate) fn part_text<'a>(entries: &'a Entries, part: &str) -> Result<&'a str, ReadOnlyReason> {
    let bytes = part_bytes(entries, part)?;
    std::str::from_utf8(bytes).map_err(|_| {
        ro(
            ReadOnlyCode::UnsupportedEncoding,
            format!("{part} is not UTF-8"),
        )
    })
}

/// Parse a part with DTDs disabled, node/depth caps, and no comments or
/// processing instructions. The returned document borrows `text`; every
/// `Node::range()` is a byte range in that same string, which is what the
/// splice helpers below use.
pub(crate) fn parse_xml<'a>(part: &str, text: &'a str) -> Result<Document<'a>, ReadOnlyReason> {
    if text.len() > MAX_XML_BYTES {
        return Err(ro(
            ReadOnlyCode::LimitExceeded,
            format!(
                "{part} is {} bytes; XML limit is {MAX_XML_BYTES}",
                text.len()
            ),
        ));
    }
    let options = ParsingOptions {
        allow_dtd: false,
        nodes_limit: MAX_XML_NODES,
        entity_resolver: None,
    };
    let doc = Document::parse_with_options(text, options)
        .map_err(|error| ro(ReadOnlyCode::MalformedXml, format!("{part}: {error}")))?;
    for node in doc.descendants() {
        match node.node_type() {
            NodeType::Comment | NodeType::PI => {
                return Err(ro(
                    ReadOnlyCode::UnsupportedMarkup,
                    format!("{part}: comments and processing instructions are outside the slice"),
                ));
            }
            NodeType::Element => {
                let depth = node.ancestors().filter(Node::is_element).count();
                if depth > MAX_XML_DEPTH {
                    return Err(ro(
                        ReadOnlyCode::LimitExceeded,
                        format!("{part}: XML nests deeper than {MAX_XML_DEPTH} elements"),
                    ));
                }
            }
            _ => {}
        }
    }
    Ok(doc)
}

pub(crate) fn is_el(node: Node<'_, '_>, namespace: &str, local: &str) -> bool {
    node.is_element()
        && node.tag_name().name() == local
        && node.tag_name().namespace() == Some(namespace)
}

pub(crate) fn element_children<'a, 'input>(node: Node<'a, 'input>) -> Vec<Node<'a, 'input>> {
    node.children().filter(|child| child.is_element()).collect()
}

pub(crate) fn child<'a, 'input>(
    node: Node<'a, 'input>,
    namespace: &str,
    local: &str,
) -> Option<Node<'a, 'input>> {
    node.children()
        .find(|candidate| is_el(*candidate, namespace, local))
}

pub(crate) fn children_named<'a, 'input>(
    node: Node<'a, 'input>,
    namespace: &str,
    local: &str,
) -> Vec<Node<'a, 'input>> {
    node.children()
        .filter(|candidate| is_el(*candidate, namespace, local))
        .collect()
}

/// True when the element has a direct text child with non-whitespace content.
/// Element-only containers use this to refuse mixed content rather than
/// silently dropping it.
pub(crate) fn has_non_whitespace_text(node: Node<'_, '_>) -> bool {
    node.children()
        .filter(Node::is_text)
        .filter_map(|child| child.text())
        .any(|text| !text.trim_matches([' ', '\t', '\r', '\n']).is_empty())
}

/// Human-readable element name for read-only diagnostics.
pub(crate) fn element_label(node: Node<'_, '_>) -> String {
    let local = node.tag_name().name();
    match node.tag_name().namespace() {
        Some(ns) if ns == PM_NS => format!("p:{local}"),
        Some(ns) if ns == A_NS => format!("a:{local}"),
        Some(ns) if ns == P14_NS => format!("p14:{local}"),
        Some(ns) if ns == P15_NS => format!("p15:{local}"),
        Some(ns) if ns == P159_NS => format!("p159:{local}"),
        Some(ns) if ns == MC_NS => format!("mc:{local}"),
        Some(ns) => format!("{{{ns}}}{local}"),
        None => local.to_owned(),
    }
}

/// Insert `replacement` in place of `xml[start..end]`. Ranges come from
/// `roxmltree` and therefore must be on character boundaries of `xml`.
pub(crate) fn splice(xml: &str, start: usize, end: usize, replacement: &str) -> Option<String> {
    if start > end || end > xml.len() || !xml.is_char_boundary(start) || !xml.is_char_boundary(end)
    {
        return None;
    }
    let mut out = String::with_capacity(xml.len() - (end - start) + replacement.len());
    out.push_str(xml.get(..start)?);
    out.push_str(replacement);
    out.push_str(xml.get(end..)?);
    Some(out)
}

/// Index of the first `>` that is not inside a quoted attribute value.
pub(crate) fn find_unquoted_gt(raw: &str) -> Option<usize> {
    let mut quote: Option<u8> = None;
    for (index, byte) in raw.bytes().enumerate() {
        match quote {
            Some(active) => {
                if byte == active {
                    quote = None;
                }
            }
            None => match byte {
                b'\'' | b'"' => quote = Some(byte),
                b'>' => return Some(index),
                _ => {}
            },
        }
    }
    None
}

pub(crate) fn qname_of(raw: &str) -> Option<&str> {
    let body = raw.strip_prefix('<')?;
    let end = body
        .find(|c: char| c.is_whitespace() || c == '/' || c == '>')
        .unwrap_or(body.len());
    let name = body.get(..end)?;
    if name.is_empty() || name.contains('<') {
        return None;
    }
    Some(name)
}

fn is_self_closing_start(raw: &str, open_end: usize) -> bool {
    raw.get(..open_end)
        .is_some_and(|open| open.trim_end().ends_with('/'))
}

/// Replace the content between an element's start and closing tags while
/// leaving its start tag, attributes, prefix and closing tag untouched.
pub(crate) fn replace_element_inner(xml: &str, range: Range<usize>, inner: &str) -> Option<String> {
    let raw = xml.get(range.clone())?;
    let open_end = find_unquoted_gt(raw)?;
    let qname = qname_of(raw)?;
    let replacement = if is_self_closing_start(raw, open_end) {
        let open = raw.get(..open_end)?.trim_end();
        let open = open.strip_suffix('/').unwrap_or(open).trim_end();
        format!("{open}>{inner}</{qname}>")
    } else {
        let close = raw.rfind("</")?;
        let prefix = raw.get(..=open_end)?;
        let suffix = raw.get(close..)?;
        format!("{prefix}{inner}{suffix}")
    };
    splice(xml, range.start, range.end, &replacement)
}

/// Append one child element markup to an element, expanding a self-closing
/// outer tag when necessary. Existing inner bytes are kept.
pub(crate) fn append_child_markup(xml: &str, range: Range<usize>, child: &str) -> Option<String> {
    let raw = xml.get(range.clone())?;
    let open_end = find_unquoted_gt(raw)?;
    let existing = if is_self_closing_start(raw, open_end) {
        ""
    } else {
        let close = raw.rfind("</")?;
        raw.get(open_end + 1..close)?
    };
    let inner = if existing.trim().is_empty() {
        format!("\n{child}\n")
    } else {
        format!("{existing}\n{child}\n")
    };
    replace_element_inner(xml, range, &inner)
}

/// Replace all child content of an element with the supplied element markups,
/// one per line. Used for the ordered slide list and section slide lists.
pub(crate) fn replace_children(
    xml: &str,
    range: Range<usize>,
    children: &[String],
) -> Option<String> {
    let inner = children.join("\n");
    replace_element_inner(xml, range, &inner)
}

/// Insert an attribute into an element's start tag. Callers pass complete
/// `name="value"` markup without the leading space.
pub(crate) fn insert_attr(xml: &str, range: Range<usize>, attr: &str) -> Option<String> {
    let raw = xml.get(range.clone())?;
    let open_end = find_unquoted_gt(raw)?;
    let relative = if is_self_closing_start(raw, open_end) {
        raw.get(..open_end)?.trim_end().len().checked_sub(1)?
    } else {
        open_end
    };
    let at = range.start.checked_add(relative)?;
    splice(xml, at, at, &format!(" {attr}"))
}

/// Characters admitted by XML 1.0 text. Control characters outside tab/LF/CR
/// cannot be represented even as numeric character references.
pub(crate) fn xml_valid_text(text: &str) -> bool {
    text.chars().all(|c| {
        c == '\t'
            || c == '\n'
            || c == '\r'
            || ('\u{20}'..='\u{D7FF}').contains(&c)
            || ('\u{E000}'..='\u{FFFD}').contains(&c)
            || ('\u{10000}'..='\u{10FFFF}').contains(&c)
    })
}

/// Escape text for an XML element body. `>` is escaped as well so that
/// `]]>` cannot appear; CR is a character reference so XML end-of-line
/// normalization cannot silently turn it into LF.
pub(crate) fn xml_escape_text(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for c in text.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '\r' => out.push_str("&#13;"),
            other => out.push(other),
        }
    }
    out
}

/// Escape an XML attribute value delimited by double quotes.
pub(crate) fn xml_escape_attr(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for c in value.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&apos;"),
            other => out.push(other),
        }
    }
    out
}

/// Whether `xml:space="preserve"` is needed for this text.
pub(crate) fn text_needs_preserve(text: &str) -> bool {
    text.chars().next().is_some_and(char::is_whitespace)
        || text.chars().last().is_some_and(char::is_whitespace)
        || text.chars().any(|c| matches!(c, '\n' | '\t' | '\r'))
}
