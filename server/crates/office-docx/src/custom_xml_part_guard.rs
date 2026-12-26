//! Read-only admission of unpacked UTF-8 Word custom XML data parts.
//!
//! Each item uses one explicit namespace, either a simple URN as in the
//! content-control binding profile or Word's bibliography namespace. No
//! schema, relationship, XPath or URI is resolved. This does not enable
//! package editing or validate the separate item properties parts.

#![forbid(unsafe_code)]

use roxmltree::{Document, Node, ParsingOptions};

pub use crate::styles_part_guard::{MAX_ATTRIBUTE_BYTES, MAX_XML_DEPTH};

pub const MAX_PARTS: usize = 64;
pub const MAX_XML_BYTES: usize = 1024 * 1024;
pub const MAX_TOTAL_BYTES: usize = 4 * MAX_XML_BYTES;
/// Combined limits across the inventory.
pub const MAX_ELEMENTS: usize = 32_768;
pub const MAX_ATTRIBUTES: usize = 65_536;
const MAX_NODES: u32 = 131_072;
const MAX_NAMESPACES: usize = 128;
const MAX_NAME_BYTES: usize = 128;
const XML_S: [char; 4] = [' ', '\t', '\r', '\n'];
const XML: &str = "http://www.w3.org/XML/1998/namespace";
const BIBLIOGRAPHY: &str = "http://schemas.openxmlformats.org/officeDocument/2006/bibliography";

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct Report {
    pub parts: usize,
    pub total_bytes: usize,
    pub elements: usize,
    /// Ordinary attributes only. Namespace declarations have a separate cap.
    pub attributes: usize,
    /// Counts the root and empty leaves.
    pub max_depth: usize,
}

/// Categories only. Never expose entry names, XML or parser diagnostics.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    PartLimit,
    InvalidPart,
    DuplicatePart,
    XmlLimit,
    InvalidXml,
    InvalidNamespace,
    UnsafeContent,
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "DOCX custom XML part refused ({self:?})")
    }
}

impl std::error::Error for Error {}

type Result<T> = std::result::Result<T, Error>;

/// Supply the complete set of (package name, XML) data items. Only canonical
/// customXml/itemN.xml names with positive decimal N are accepted. An empty
/// inventory is valid. No partial report is returned on refusal.
pub fn validate(parts: &[(&str, &str)]) -> Result<Report> {
    if parts.len() > MAX_PARTS {
        return Err(Error::PartLimit);
    }
    let mut report = Report {
        parts: parts.len(),
        ..Report::default()
    };
    for &(name, xml) in parts {
        if name.len() > MAX_NAME_BYTES || xml.len() > MAX_XML_BYTES {
            return Err(Error::XmlLimit);
        }
        report.total_bytes = charge(report.total_bytes, xml.len(), MAX_TOTAL_BYTES)?;
    }
    // At most 64 short names. Compare them directly without allocating keys.
    for (index, &(name, _)) in parts.iter().enumerate() {
        let number = name
            .strip_prefix("customXml/item")
            .and_then(|s| s.strip_suffix(".xml"))
            .ok_or(Error::InvalidPart)?;
        if number.is_empty()
            || number.starts_with('0')
            || !number.bytes().all(|b| b.is_ascii_digit())
        {
            return Err(Error::InvalidPart);
        }
        if parts.iter().take(index).any(|&(other, _)| other == name) {
            return Err(Error::DuplicatePart);
        }
    }
    for &(_, xml) in parts {
        let doc = Document::parse_with_options(
            preflight(xml, report)?,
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
        check_nodes(&doc, &mut report)?;
    }
    Ok(report)
}

fn charge(current: usize, extra: usize, limit: usize) -> Result<usize> {
    current
        .checked_add(extra)
        .filter(|&n| n <= limit)
        .ok_or(Error::XmlLimit)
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

// roxmltree 0.21 recognizes only a literal space after "<?xml". Validate
// and remove exactly one leading XML 1.0 declaration, accepting all XML S.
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

// Inspect literal attribute whitespace before XML normalization. Bound the
// parser's per-element duplicate checks, including namespace declarations.
fn check_header(header: &str, attributes: &mut usize, namespaces: &mut usize) -> Result<()> {
    if header.len() > 16_384 {
        return Err(Error::XmlLimit);
    }
    let mut rest = header.split_once(XML_S).map_or("", |(_, tail)| tail);
    let mut remaining = 128usize;
    let mut default_seen = false;
    while let Some((key, raw)) = rest.split_once('=') {
        remaining = remaining.checked_sub(1).ok_or(Error::XmlLimit)?;
        let (value, tail) = quoted(raw)?;
        if value.len() > MAX_ATTRIBUTE_BYTES {
            return Err(Error::XmlLimit);
        }
        if value.contains(['\t', '\r', '\n']) {
            return Err(Error::InvalidXml);
        }
        // roxmltree omits explicit xml bindings and may retain two defaults.
        let name = key.trim_matches(XML_S);
        if name == "xmlns:xml" || (name == "xmlns" && default_seen) {
            return Err(Error::InvalidNamespace);
        }
        default_seen |= name == "xmlns";
        if name == "xmlns" || name.starts_with("xmlns:") {
            *namespaces = charge(*namespaces, 1, MAX_NAMESPACES)?;
        } else {
            *attributes = charge(*attributes, 1, MAX_ATTRIBUTES)?;
        }
        rest = tail;
    }
    Ok(())
}

// Charge a copy of the inventory counts before parsing. Only the tree walk
// contributes to the returned report.
fn preflight(xml: &str, mut used: Report) -> Result<&str> {
    // roxmltree estimates allocations from raw delimiters before tokenizing.
    if xml.len() > MAX_XML_BYTES
        || xml.matches('<').count() > MAX_NODES as usize
        || xml.matches('=').count() > MAX_NODES as usize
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
    let mut namespaces = 0;
    while let Some((before, tag)) = rest.split_once('<') {
        // No opener may supply bytes to its own terminator.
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
        check_header(header, &mut used.attributes, &mut namespaces)?;
        if header.starts_with('/') {
            depth = depth.checked_sub(1).ok_or(Error::InvalidXml)?;
        } else {
            used.elements = charge(used.elements, 1, MAX_ELEMENTS)?;
            let next = charge(depth, 1, MAX_XML_DEPTH)?;
            if !header.ends_with('/') {
                depth = next;
            }
        }
    }
    if depth != 0 {
        return Err(Error::InvalidXml);
    }
    Ok(content)
}

fn admitted_namespace(uri: &str) -> bool {
    uri == BIBLIOGRAPHY
        || (uri.len() <= 256
            && uri.strip_prefix("urn:").is_some_and(|urn| {
                urn.split(':').all(|part| {
                    !part.is_empty()
                        && part
                            .bytes()
                            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
                })
            }))
}

fn check_nodes(doc: &Document<'_>, report: &mut Report) -> Result<()> {
    let namespace = doc
        .root_element()
        .tag_name()
        .namespace()
        .filter(|uri| admitted_namespace(uri))
        .ok_or(Error::InvalidNamespace)?;
    let mut text = ValueScanner::default();
    for node in doc.descendants() {
        if node.is_pi() {
            return Err(Error::InvalidXml);
        }
        if node.is_text() {
            text.check(node.text().ok_or(Error::InvalidXml)?, true)?;
        }
        if !node.is_element() {
            continue;
        }
        // Count actual elements independently of the preflight, excluding
        // only the synthetic document root. ancestors() includes this node.
        let depth = node.ancestors().filter(Node::is_element).count();
        if depth > MAX_XML_DEPTH {
            return Err(Error::XmlLimit);
        }
        report.max_depth = report.max_depth.max(depth);
        report.elements = charge(report.elements, 1, MAX_ELEMENTS)?;
        report.attributes = charge(report.attributes, node.attributes().len(), MAX_ATTRIBUTES)?;
        let tag = node.tag_name();
        if tag.namespace() != Some(namespace)
            || node.namespaces().any(|ns| {
                ns.uri() != namespace
                    || ns.name().is_some_and(|p| {
                        p.len() > MAX_NAME_BYTES
                            || p.get(..3).is_some_and(|s| s.eq_ignore_ascii_case("xml"))
                    })
            })
        {
            return Err(Error::InvalidNamespace);
        }
        if tag.name().len() > MAX_NAME_BYTES {
            return Err(Error::XmlLimit);
        }
        if tag.name().eq_ignore_ascii_case("script") {
            return Err(Error::UnsafeContent);
        }
        for attr in node.attributes() {
            if attr.name().len() > MAX_NAME_BYTES || attr.value().len() > MAX_ATTRIBUTE_BYTES {
                return Err(Error::XmlLimit);
            }
            if attr.name().eq_ignore_ascii_case("schemaLocation")
                || attr
                    .name()
                    .eq_ignore_ascii_case("noNamespaceSchemaLocation")
                || attr.name().eq_ignore_ascii_case("script")
            {
                return Err(Error::UnsafeContent);
            }
            match attr.namespace() {
                None => {}
                Some(uri) if uri == namespace => {}
                Some(XML) if matches!(attr.name(), "space" | "lang") => {}
                _ => return Err(Error::InvalidNamespace),
            }
            ValueScanner::default().check(attr.value(), false)?;
        }
    }
    Ok(())
}

// A character can continue one scheme and start another across whitespace
// or text nodes. Start only at token boundaries to allow labels like "metadata:".
const SCHEMES: [&str; 4] = ["javascript:", "vbscript:", "script:", "data:"];

#[derive(Default)]
struct ValueScanner {
    pending: [&'static str; SCHEMES.len()],
}

impl ValueScanner {
    fn check(&mut self, value: &str, multiline: bool) -> Result<()> {
        let mut boundary = true;
        for c in value.chars() {
            if forbidden(c) && !(multiline && XML_S.contains(&c)) {
                return Err(Error::UnsafeContent);
            }
            if c.is_whitespace() {
                boundary = true;
                continue;
            }
            let c = c.to_ascii_lowercase();
            for (pending, scheme) in self.pending.iter_mut().zip(SCHEMES) {
                *pending = match pending.strip_prefix(c) {
                    Some("") => return Err(Error::UnsafeContent),
                    Some(tail) => tail,
                    None if boundary => scheme.strip_prefix(c).unwrap_or_default(),
                    None => "",
                };
            }
            boundary = !c.is_ascii_alphanumeric();
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;
    use proptest::test_runner::RngSeed;

    const FIRST: &str = "customXml/item1.xml";
    const SECOND: &str = "customXml/item2.xml";
    const EMPTY: &str = "<r xmlns='urn:example'/>";

    fn item(body: &str) -> String {
        format!("<r xmlns='urn:example'>{body}</r>")
    }

    fn one(xml: &str) -> Result<Report> {
        validate(&[(FIRST, xml)])
    }

    #[test]
    fn reports_only_aggregate_counts() {
        assert_eq!(validate(&[]), Ok(Report::default()));
        let first = item("<name xml:lang='zh'>张\t三\r\n&amp; 李</name><n a='a=b > c'/>");
        let second =
            format!("<b:Sources xmlns:b='{BIBLIOGRAPHY}'><b:Source b:id='1'/></b:Sources>");
        assert_eq!(
            validate(&[(SECOND, &second), (FIRST, &first)]),
            Ok(Report {
                parts: 2,
                total_bytes: first.len() + second.len(),
                elements: 5,
                attributes: 3,
                max_depth: 2,
            })
        );
    }

    #[test]
    fn rejects_noncanonical_and_duplicate_parts_before_parsing() {
        for name in [
            "customXml/item.xml",
            "customXml/item0.xml",
            "customXml/item01.xml",
            "/customXml/item1.xml",
            "customXml/../item1.xml",
            "customXml/itemProps1.xml",
            "customxml/item1.xml",
            "customXml/item1.XML",
            "customXml\\item1.xml",
            "customXml/item%31.xml",
            "customXml/item１.xml",
            "customXml/item1.xml\0",
        ] {
            assert_eq!(validate(&[(name, EMPTY)]), Err(Error::InvalidPart));
        }
        assert_eq!(
            validate(&[(FIRST, ""), (FIRST, EMPTY)]),
            Err(Error::DuplicatePart)
        );
    }

    #[test]
    fn inventory_and_utf8_byte_caps_are_inclusive() -> Result<()> {
        let names: Vec<_> = (1..=MAX_PARTS)
            .map(|i| format!("customXml/item{i}.xml"))
            .collect();
        let mut parts: Vec<_> = names.iter().map(|n| (n.as_str(), EMPTY)).collect();
        assert_eq!(validate(&parts)?.parts, MAX_PARTS);
        parts.push((FIRST, EMPTY));
        assert_eq!(validate(&parts), Err(Error::PartLimit));

        let full = format!("{}{}", EMPTY, " ".repeat(MAX_XML_BYTES - EMPTY.len()));
        let mut items: Vec<_> = names
            .iter()
            .take(MAX_TOTAL_BYTES / MAX_XML_BYTES)
            .map(|n| (n.as_str(), full.as_str()))
            .collect();
        assert_eq!(validate(&items)?.total_bytes, MAX_TOTAL_BYTES);
        items.push(("customXml/item999.xml", EMPTY));
        assert_eq!(validate(&items), Err(Error::XmlLimit));
        assert_eq!(
            one(&item(&"é".repeat(MAX_XML_BYTES / 2))),
            Err(Error::XmlLimit)
        );
        Ok(())
    }

    #[test]
    fn caps_elements_attributes_and_parser_reservations() -> Result<()> {
        let many = item(&"<e/>".repeat(MAX_ELEMENTS - 1));
        assert_eq!(one(&many)?.elements, MAX_ELEMENTS);
        assert_eq!(
            validate(&[(FIRST, &many), (SECOND, EMPTY)]),
            Err(Error::XmlLimit)
        );

        let fields: String = (0..128).map(|i| format!(" a{i}=''")).collect();
        let attrs = item(&format!("<e{fields}/>").repeat(MAX_ATTRIBUTES / 128));
        assert_eq!(one(&attrs)?.attributes, MAX_ATTRIBUTES);
        assert_eq!(
            validate(&[(FIRST, &attrs), (SECOND, &item("<e a=''/>"))]),
            Err(Error::XmlLimit)
        );
        let value = "x".repeat(MAX_ATTRIBUTE_BYTES);
        one(&item(&format!("<e a='{value}'/>")))?;
        for xml in [
            item(&format!("<e{fields} extra=''/>")),
            item(&format!("<e a='{value}x'/>")),
            "<".repeat(MAX_NODES as usize + 1),
            "=".repeat(MAX_NODES as usize + 1),
            item(&"<e xmlns='urn:example'/>".repeat(MAX_NAMESPACES)),
        ] {
            assert_eq!(one(&xml), Err(Error::XmlLimit));
        }
        Ok(())
    }

    #[test]
    fn admits_only_one_leading_xml_10_utf8_declaration() {
        for s in [" ", "\t", "\r", "\n", "\r\n\t "] {
            for bom in ["", "\u{feff}"] {
                let xml = format!(
                    "{bom}<?xml{s}version = '1.0'{s}encoding=\"utf-8\"{s}standalone='no'?>{EMPTY}"
                );
                assert!(one(&xml).is_ok());
            }
        }
        for prefix in [
            "<?xmlversion='1.0'?>",
            "<?xml\u{a0}version='1.0'?>",
            "<?xml version='1.1'?>",
            " <?xml version='1.0'?>",
            "<?xml version='1.0'encoding='utf-8'?>",
            "<?xml version='1.0' encoding='UTF-16'?>",
            "<?xml version='1.0'?><?xml version='1.0'?>",
            "<?xml-stylesheet href='other.xsl'?>",
            "<?target?>",
            "<!DOCTYPE r>",
            "<!DOCTYPE r SYSTEM 'https://example.invalid/a'>",
            "<!DOCTYPE r [<!ENTITY x SYSTEM 'file:///private'>]>",
            "<!DOCTYPE r [<!ENTITY x 'payload'>]>",
        ] {
            assert_eq!(one(&format!("{prefix}{EMPTY}")), Err(Error::InvalidXml));
        }
        for content in [
            "&unknown;",
            "<?xml version='1.0'?>",
            "<?target?>",
            "<!ENTITY x 'a'>",
        ] {
            assert_eq!(one(&item(content)), Err(Error::InvalidXml));
        }
        assert_eq!(one(&format!("{EMPTY}<?target?>")), Err(Error::InvalidXml));
    }

    #[test]
    fn opener_bytes_cannot_close_a_delimiter_or_hide_nesting() {
        for incomplete in ["<!-->", "<!--->", "<?>", "<![CDATA[>"] {
            assert_eq!(
                preflight(&item(incomplete), Report::default()),
                Err(Error::InvalidXml)
            );
        }
        assert!(one(&item("<!-->--><!--->--><![CDATA[</r><?literal?>]]>")).is_ok());
        let open = "<e>".repeat(MAX_XML_DEPTH / 2);
        let close = "</e>".repeat(MAX_XML_DEPTH / 2);
        for (start, end) in [("<!-->", "-->"), ("<![CDATA[", "]]>")] {
            let xml = item(&format!(
                "{open}{start}{close}{end}{open}{close}{start}{open}{end}{close}"
            ));
            assert_eq!(preflight(&xml, Report::default()), Err(Error::XmlLimit));
            assert_eq!(one(&xml), Err(Error::XmlLimit));
        }
    }

    #[test]
    fn scanner_and_tree_independently_count_empty_leaves() {
        for (depth, expected) in [
            (MAX_XML_DEPTH, Ok(())),
            (MAX_XML_DEPTH + 1, Err(Error::XmlLimit)),
        ] {
            let xml = item(&format!(
                "{}<leaf/>{}",
                "<e a='/> >'><!-- </e> -->".repeat(depth - 2),
                "</e>".repeat(depth - 2)
            ));
            assert_eq!(preflight(&xml, Report::default()).map(|_| ()), expected);
            let doc = Document::parse(&xml).unwrap();
            assert_eq!(check_nodes(&doc, &mut Report::default()), expected);
            assert_eq!(one(&xml).map(|r| r.max_depth), expected.map(|()| depth));
        }
    }

    #[test]
    fn refuses_missing_shadowed_unused_and_active_namespaces() {
        for xml in [
            "<r/>", "<r xmlns=''/>", "<r xmlns='relative'/>", "<r xmlns='javascript:private'/>",
            "<r xmlns='urn:a' xmlns='urn:a'/>", "<r xmlns='urn:a' xmlns:x='urn:b'/>",
            "<r xmlns='urn:a'><x xmlns=''/></r>", "<r xmlns='urn:a'><x xmlns='urn:b'/></r>",
            "<r xmlns='urn:a' xmlns:xmlfoo='urn:a'/>",
            "<r xmlns='urn:a' xmlns:f='urn:b' f:name='n'/>",
            "<r xmlns='urn:a' xmlns:i='http://www.w3.org/2001/XInclude'><i:include href='x'/></r>",
            "<r xmlns='urn:a' xmlns:x='http://www.w3.org/2001/XMLSchema-instance' x:schemaLocation='urn:a https://example.invalid'/>",
            "<r xmlns='urn:a' xmlns:z='urn:a' z:noNamespaceSchemaLocation='other.xsd'/>",
            "<r xmlns='urn:a' schemaLocation='file:///private'/>",
            "<r xmlns='urn:a' xml:base='https://example.invalid'/>",
        ] {
            assert!(one(xml).is_err());
        }
    }

    #[test]
    fn rejects_decoded_schemes_and_invisible_metadata() {
        assert!(one(&item("Metadata: 123 <e a='transcript: safe'/>")).is_ok());
        for body in [
            "<sCrIpT/>",
            "<e a='JaVa&#x53;cript&#58;private'/>",
            "<e a=' d a t a :text/plain,x'/>",
            "java<!-- split -->script:private",
            r#"<e a="ja vbscript:private"/>"#,
            "ja vbscript:private",
            "ja<!-- -->vbscript:private",
            "<lang>ja</lang><url>vbscript:private</url>",
            "vb<![CDATA[ScRiPt:]]>private",
            "ja\tva\r\nscript:private",
            "da<e/>ta:private",
            "label<e>data:private</e>",
            "link = Script:private",
            "<![CDATA[data:text/html,private]]>",
        ] {
            assert_eq!(one(&item(body)), Err(Error::UnsafeContent));
        }
        for c in [
            '\t',
            '\r',
            '\n',
            '\u{7f}',
            '\u{ad}',
            '\u{34f}',
            '\u{180e}',
            '\u{200b}',
            '\u{2028}',
            '\u{2029}',
            '\u{202e}',
            '\u{2066}',
            '\u{feff}',
            '\u{e0061}',
        ] {
            for value in [c.to_string(), format!("&#x{:x};", c as u32)] {
                assert!(one(&item(&format!("<x id='a{value}b'/>"))).is_err());
            }
            assert!(one(&item(&format!("<a{c}b/>"))).is_err());
        }
    }

    #[test]
    fn errors_never_carry_names_or_payloads() {
        for (name, xml) in [
            ("customXml/private.xml", EMPTY),
            (FIRST, "<private>"),
            (FIRST, "<private xmlns='secret'/>"),
            (FIRST, "<r xmlns='urn:a'>&secret;</r>"),
            (FIRST, "<r xmlns='urn:a'>data:secret</r>"),
        ] {
            let error = validate(&[(name, xml)]).unwrap_err();
            let message = format!("{error:?} {error}");
            assert!(!message.contains("private") && !message.contains("secret"));
            assert!(std::error::Error::source(&error).is_none());
        }
    }

    proptest! {
        #![proptest_config(ProptestConfig {
            cases: 256,
            max_shrink_iters: 1024,
            failure_persistence: None,
            rng_seed: RngSeed::Fixed(0x5e71_0713_00b0_0055),
            ..ProptestConfig::default()
        })]

        #[test]
        fn admitted_markup_has_bounded_parsed_depth(
            depth in 2..=MAX_XML_DEPTH + 2,
            noise in prop::collection::vec(prop_oneof![
                Just("<!--> </e> -->"), Just("<![CDATA[</e>]]>"), Just("<!-- <e> -->")
            ], 0..8)
        ) {
            let xml = item(&format!("{}{}<leaf/>{}", "<e>".repeat(depth - 2), noise.concat(), "</e>".repeat(depth - 2)));
            let result = one(&xml).map(|r| r.max_depth);
            prop_assert_eq!(result, if depth <= MAX_XML_DEPTH { Ok(depth) } else { Err(Error::XmlLimit) });
        }
    }
}
