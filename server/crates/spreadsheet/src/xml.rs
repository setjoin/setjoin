//! Small XML helpers shared by the reader, writer and style table.
//!
//! Parsing is strict (no DTD, bounded node count) through `roxmltree`. Writing
//! only edits values we generate ourselves; preserved fragments are emitted
//! verbatim from the parsed input.

use roxmltree::{Document, Node, ParsingOptions};

use crate::error::{Error, Result};

pub(crate) const MAIN_NS: &str = "http://schemas.openxmlformats.org/spreadsheetml/2006/main";
pub(crate) const OFFICE_REL_NS: &str =
    "http://schemas.openxmlformats.org/officeDocument/2006/relationships";
pub(crate) const REL_NS: &str = "http://schemas.openxmlformats.org/package/2006/relationships";
pub(crate) const CONTENT_TYPES_NS: &str =
    "http://schemas.openxmlformats.org/package/2006/content-types";
pub(crate) const XML_NS: &str = "http://www.w3.org/XML/1998/namespace";

/// Parse one XML part with DTDs rejected and a bounded node count.
pub(crate) fn parse_xml<'a>(text: &'a str, context: &str) -> Result<Document<'a>> {
    let options = ParsingOptions {
        allow_dtd: false,
        nodes_limit: 8_000_000,
        entity_resolver: None,
    };
    Document::parse_with_options(text, options)
        .map_err(|error| Error::Invalid(format!("{context}: malformed XML: {error}")))
}

/// Escape text content for XML 1.0. Carriage returns become a character
/// reference so XML line-ending normalisation cannot silently change text.
pub(crate) fn escape_text(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for character in value.chars() {
        match character {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '\r' => out.push_str("&#13;"),
            other => out.push(other),
        }
    }
    out
}

/// Escape a double-quoted attribute value.
pub(crate) fn escape_attr(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for character in value.chars() {
        match character {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\n' => out.push_str("&#10;"),
            '\r' => out.push_str("&#13;"),
            '\t' => out.push_str("&#9;"),
            other => out.push(other),
        }
    }
    out
}

/// Find an unprefixed attribute in a raw start tag, returning the span that
/// includes its leading whitespace through the closing quote.
fn attr_span(start_tag: &str, name: &str) -> Option<(usize, usize)> {
    let bytes = start_tag.as_bytes();
    if bytes.first() != Some(&b'<') {
        return None;
    }
    let mut index = 1;
    while index < bytes.len()
        && !bytes[index].is_ascii_whitespace()
        && bytes[index] != b'>'
        && bytes[index] != b'/'
    {
        index += 1;
    }
    loop {
        let whitespace_start = index;
        while index < bytes.len() && bytes[index].is_ascii_whitespace() {
            index += 1;
        }
        if index >= bytes.len() || bytes[index] == b'>' {
            return None;
        }
        if bytes[index] == b'/' && index + 1 < bytes.len() && bytes[index + 1] == b'>' {
            return None;
        }
        let name_start = index;
        while index < bytes.len()
            && !bytes[index].is_ascii_whitespace()
            && bytes[index] != b'='
            && bytes[index] != b'>'
            && bytes[index] != b'/'
        {
            index += 1;
        }
        let candidate = start_tag.get(name_start..index)?;
        while index < bytes.len() && bytes[index].is_ascii_whitespace() {
            index += 1;
        }
        if index >= bytes.len() || bytes[index] != b'=' {
            return None;
        }
        index += 1;
        while index < bytes.len() && bytes[index].is_ascii_whitespace() {
            index += 1;
        }
        let quote = *bytes.get(index)?;
        if quote != b'"' && quote != b'\'' {
            return None;
        }
        index += 1;
        while index < bytes.len() && bytes[index] != quote {
            index += 1;
        }
        if index >= bytes.len() {
            return None;
        }
        index += 1;
        if candidate == name {
            return Some((whitespace_start, index));
        }
    }
}

/// Set (or append) an unprefixed attribute on a raw start tag.
pub(crate) fn set_attr(start_tag: &str, name: &str, value: &str) -> String {
    let escaped = escape_attr(value);
    let replacement = format!(" {name}=\"{escaped}\"");
    if let Some((start, end)) = attr_span(start_tag, name) {
        let mut out = String::with_capacity(start_tag.len() + replacement.len());
        out.push_str(&start_tag[..start]);
        out.push_str(&replacement);
        out.push_str(&start_tag[end..]);
        return out;
    }
    let close = if start_tag.ends_with("/>") {
        start_tag.len().saturating_sub(2)
    } else {
        start_tag.len().saturating_sub(1)
    };
    let before = start_tag.get(..close).unwrap_or(start_tag).trim_end();
    let after = start_tag.get(close..).unwrap_or("");
    format!("{before}{replacement}{after}")
}

/// Remove an unprefixed attribute from a raw start tag, if present.
pub(crate) fn remove_attr(start_tag: &str, name: &str) -> String {
    match attr_span(start_tag, name) {
        Some((start, end)) => {
            let mut out = String::with_capacity(start_tag.len());
            out.push_str(&start_tag[..start]);
            out.push_str(&start_tag[end..]);
            out
        }
        None => start_tag.to_owned(),
    }
}

/// The raw start tag beginning at `start` (inclusive of `>`).
pub(crate) fn start_tag_slice(xml: &str, start: usize) -> Option<&str> {
    let bytes = xml.as_bytes();
    if bytes.get(start) != Some(&b'<') {
        return None;
    }
    let mut index = start + 1;
    let mut quote: Option<u8> = None;
    while index < bytes.len() {
        let byte = bytes[index];
        match quote {
            Some(active) => {
                if byte == active {
                    quote = None;
                }
            }
            None => {
                if byte == b'"' || byte == b'\'' {
                    quote = Some(byte);
                } else if byte == b'>' {
                    return xml.get(start..=index);
                }
            }
        }
        index += 1;
    }
    None
}

/// Value of an unprefixed attribute (namespace declarations are not exposed
/// by `attributes()`).
pub(crate) fn attr_value<'a, 'input>(node: Node<'a, 'input>, name: &str) -> Option<&'a str> {
    node.attributes()
        .find(|attribute| attribute.name() == name && attribute.namespace().is_none())
        .map(|attribute| attribute.value())
}

/// Value of a relationship-id attribute in the Office relationship namespace.
pub(crate) fn rel_id<'a, 'input>(node: Node<'a, 'input>) -> Option<&'a str> {
    node.attributes()
        .find(|attribute| attribute.name() == "id" && attribute.namespace() == Some(OFFICE_REL_NS))
        .map(|attribute| attribute.value())
}

/// Direct text content of a leaf element. Nested elements are outside the
/// supported profile and are rejected; comments and processing instructions
/// do not contribute content and are ignored.
pub(crate) fn leaf_text(node: Node<'_, '_>, context: &str) -> Result<String> {
    let mut out = String::new();
    for child in node.children() {
        if child.is_text() {
            if let Some(text) = child.text() {
                out.push_str(text);
            }
        } else if child.is_element() {
            return Err(Error::Unsupported(format!(
                "{context}: nested element <{}> is not supported",
                child.tag_name().name()
            )));
        }
    }
    Ok(out)
}

/// Name of the first unprefixed attribute not in `allowed`, if any.
pub(crate) fn unexpected_unqualified_attr(node: Node<'_, '_>, allowed: &[&str]) -> Option<String> {
    node.attributes()
        .find(|attribute| attribute.namespace().is_none() && !allowed.contains(&attribute.name()))
        .map(|attribute| attribute.name().to_owned())
}

/// Remove an unprefixed attribute from every start tag named `element` in a
/// raw XML fragment. Used to drop `tabSelected` from a copied `sheetViews`.
pub(crate) fn strip_attr_in_elements(raw: &str, element: &str, attribute: &str) -> String {
    let mut output = String::with_capacity(raw.len());
    let mut index = 0usize;
    while index < raw.len() {
        let Some(relative) = raw[index..].find('<') else {
            output.push_str(&raw[index..]);
            break;
        };
        let tag_start = index + relative;
        output.push_str(&raw[index..tag_start]);
        let Some(start_tag) = start_tag_slice(raw, tag_start) else {
            output.push_str(&raw[tag_start..]);
            break;
        };
        let name: String = start_tag
            .trim_start_matches('<')
            .chars()
            .take_while(|character| {
                !character.is_whitespace() && *character != '>' && *character != '/'
            })
            .collect();
        if name == element {
            output.push_str(&remove_attr(start_tag, attribute));
        } else {
            output.push_str(start_tag);
        }
        index = tag_start + start_tag.len();
    }
    output
}

/// True when any attribute uses the Office relationship namespace. Preserved
/// fragments with relationship ids would dangle because this slice rejects
/// worksheet relationship parts.
pub(crate) fn has_relationship_attr(node: Node<'_, '_>) -> bool {
    node.attributes()
        .any(|attribute| attribute.namespace() == Some(OFFICE_REL_NS))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn attr_editing_handles_double_and_single_quotes() {
        let tag = "<xf numFmtId='0' fontId=\"0\" xfId=\"0\">";
        let updated = set_attr(tag, "numFmtId", "14");
        assert_eq!(updated, "<xf numFmtId=\"14\" fontId=\"0\" xfId=\"0\">");
        let added = set_attr(&updated, "applyNumberFormat", "1");
        assert_eq!(
            added,
            "<xf numFmtId=\"14\" fontId=\"0\" xfId=\"0\" applyNumberFormat=\"1\">"
        );
        let removed = remove_attr(&added, "applyNumberFormat");
        assert_eq!(removed, "<xf numFmtId=\"14\" fontId=\"0\" xfId=\"0\">");
        let self_closing = set_attr("<xf numFmtId=\"0\"/>", "applyFont", "1");
        assert_eq!(self_closing, "<xf numFmtId=\"0\" applyFont=\"1\"/>");
    }

    #[test]
    fn escaping_preserves_text_round_trip_through_xml() {
        let text = " Café & <tag> \"quoted\"\r\n中文\t";
        let xml = format!("<t xml:space=\"preserve\">{}</t>", escape_text(text));
        let document = parse_xml(&xml, "test");
        assert!(document.is_ok());
        if let Ok(document) = document {
            let root = document.root_element();
            assert_eq!(leaf_text(root, "test").unwrap_or_default(), text);
        }
    }

    #[test]
    fn escape_attr_escapes_every_special_character() {
        assert_eq!(
            escape_attr("&<>\"\n\r\tplain"),
            "&amp;&lt;&gt;&quot;&#10;&#13;&#9;plain"
        );
        assert_eq!(escape_text("&<>\r"), "&amp;&lt;&gt;&#13;");
    }

    #[test]
    fn attr_span_reports_malformed_tags_and_supports_whitespace() {
        assert_eq!(attr_span("no-tag", "x"), None);
        assert_eq!(attr_span("", "x"), None);
        assert_eq!(attr_span("<xf foo>", "foo"), None);
        assert_eq!(attr_span("<xf foo=bar>", "foo"), None);
        assert_eq!(attr_span("<xf foo=\"unterminated", "foo"), None);
        assert_eq!(
            attr_span("<xf foo = \"1\">", "foo"),
            Some((3, 13)),
            "whitespace around = is part of the attribute span"
        );
        assert_eq!(set_attr("<xf foo = \"1\">", "foo", "2"), "<xf foo=\"2\">");
        assert_eq!(remove_attr("<xf foo = '1'></xf>", "foo"), "<xf></xf>");
        assert_eq!(remove_attr("no-tag", "x"), "no-tag");
    }

    #[test]
    fn start_tag_slice_rejects_non_tags_and_unterminated_tags() {
        assert_eq!(start_tag_slice("abc", 0), None);
        assert_eq!(start_tag_slice("", 0), None);
        assert_eq!(start_tag_slice("<abc", 0), None);
        assert_eq!(start_tag_slice("<abc>", 0), Some("<abc>"));
        assert_eq!(
            start_tag_slice("<x a=\">\" b='<'>", 0),
            Some("<x a=\">\" b='<'>")
        );
    }

    #[test]
    fn leaf_text_rejects_nested_elements() {
        let document = parse_xml("<a><b/>text</a>", "test").expect("valid xml");
        let error =
            leaf_text(document.root_element(), "ctx").expect_err("nested element must be rejected");
        assert!(error.is_unsupported());
        assert_eq!(
            error.to_string(),
            "unsupported spreadsheet content (keep the original): ctx: nested element <b> is not supported"
        );
        let document = parse_xml("<a>plain<!--c--><?pi x?></a>", "test").expect("valid xml");
        assert_eq!(
            leaf_text(document.root_element(), "ctx").expect("text"),
            "plain"
        );
    }

    #[test]
    fn strip_attr_in_elements_handles_non_tags_and_unterminated_tags() {
        assert_eq!(
            strip_attr_in_elements("plain text", "row", "ht"),
            "plain text"
        );
        assert_eq!(
            strip_attr_in_elements("prefix <row", "row", "ht"),
            "prefix <row"
        );
        assert_eq!(
            strip_attr_in_elements(
                "<sheetViews><sheetView tabSelected=\"1\"/></sheetViews>",
                "sheetView",
                "tabSelected"
            ),
            "<sheetViews><sheetView/></sheetViews>"
        );
    }
}
