//! Read-only preflight of one complete UTF-8 `xl/sharedStrings.xml` part.
//! Rich runs are measured here even though the workbook editor refuses them.
//! Checking references against actual worksheet cells remains the caller's job.

#![forbid(unsafe_code)]

use roxmltree::{Document, Node, ParsingOptions};

use crate::xml::{start_tag_slice, MAIN_NS, XML_NS};
use crate::{LimitProfile, MAX_TEXT_UNITS};

pub const MAX_XML_BYTES: usize = 16 * 1024 * 1024;
/// Includes the document element and self-closing leaves.
pub const MAX_XML_DEPTH: usize = 64;
const MAX_NODES: u32 = 524_288;
const XML_S: [char; 4] = [' ', '\t', '\n', '\r'];

/// Inclusive limits. Callers may lower each default to a positive value.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SharedStringsBudgetCap {
    pub max_items: usize,
    pub max_runs_per_item: usize,
    pub max_total_runs: usize,
    pub max_string_bytes: usize,
    pub max_total_bytes: usize,
}

impl Default for SharedStringsBudgetCap {
    fn default() -> Self {
        Self {
            max_items: 65_536,
            max_runs_per_item: 1_024,
            max_total_runs: 65_536,
            // At most three UTF-8 bytes per UTF-16 code unit.
            max_string_bytes: 3 * MAX_TEXT_UNITS,
            max_total_bytes: 8 * 1024 * 1024,
        }
    }
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct SharedStringsUsage {
    /// Declared occurrences, including repeated references, if supplied.
    pub count: Option<usize>,
    /// Observed table slots, including empty strings.
    pub items: usize,
    pub rich_runs: usize,
    /// Decoded text across all slots, charged once per slot.
    pub utf8_bytes: usize,
}

/// No input text or parser diagnostics are retained.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    InvalidLimits,
    XmlLimit,
    InvalidXml,
    InvalidMarkup,
    InvalidCount,
    ItemLimit,
    RunLimit,
    InvalidText,
    StringLimit,
    TotalBytes,
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "shared string table refused ({self:?})")
    }
}

impl std::error::Error for Error {}

type Result<T> = std::result::Result<T, Error>;

/// Validate with the default hard limits.
pub fn validate(xml: &str) -> Result<SharedStringsUsage> {
    SharedStringsBudgetCap::default().validate(xml)
}

impl SharedStringsBudgetCap {
    /// The two optional count attributes must occur together. Neither drives
    /// allocation. Each slot is charged independently of its text or formatting.
    pub fn validate(self, xml: &str) -> Result<SharedStringsUsage> {
        let hard = Self::default();
        if !(1..=hard.max_items).contains(&self.max_items)
            || !(1..=hard.max_runs_per_item).contains(&self.max_runs_per_item)
            || !(1..=hard.max_total_runs).contains(&self.max_total_runs)
            || !(1..=hard.max_string_bytes).contains(&self.max_string_bytes)
            || !(1..=hard.max_total_bytes).contains(&self.max_total_bytes)
        {
            return Err(Error::InvalidLimits);
        }
        let doc = parse(xml)?;
        let root = doc.root_element();
        if !root.has_tag_name((MAIN_NS, "sst"))
            || root
                .attributes()
                .any(|a| a.namespace().is_some() || !matches!(a.name(), "count" | "uniqueCount"))
        {
            return Err(Error::InvalidMarkup);
        }
        let count = root.attribute("count").map(decimal).transpose()?;
        let unique = root.attribute("uniqueCount").map(decimal).transpose()?;
        match (count, unique) {
            (None, None) => {}
            (Some(n), Some(u))
                if u <= n
                    && (u == 0) == (n == 0)
                    && n <= LimitProfile::EXCEL_LTSC_2024.max_cells =>
            {
                if u > self.max_items {
                    return Err(Error::ItemLimit);
                }
            }
            _ => return Err(Error::InvalidCount),
        }

        let mut usage = SharedStringsUsage {
            count,
            ..Default::default()
        };
        for item in root.children().filter(Node::is_element) {
            if !item.has_tag_name("si") || item.attributes().len() != 0 {
                return Err(Error::InvalidMarkup);
            }
            charge(&mut usage.items, 1, self.max_items, Error::ItemLimit)?;
            self.check_item(item, &mut usage)?;
        }
        if unique.is_some_and(|n| n != usage.items) {
            return Err(Error::InvalidCount);
        }
        Ok(usage)
    }

    fn check_item(self, item: Node<'_, '_>, usage: &mut SharedStringsUsage) -> Result<()> {
        let mut plain = false;
        let mut runs = 0;
        let mut bytes = 0;
        let mut units = 0;
        for child in item.children().filter(Node::is_element) {
            let text = match child.tag_name().name() {
                "t" if !plain && runs == 0 => {
                    plain = true;
                    child
                }
                "r" if !plain && child.attributes().len() == 0 => {
                    charge(&mut runs, 1, self.max_runs_per_item, Error::RunLimit)?;
                    charge(
                        &mut usage.rich_runs,
                        1,
                        self.max_total_runs,
                        Error::RunLimit,
                    )?;
                    run_text(child)?
                }
                _ => return Err(Error::InvalidMarkup),
            };
            if text.attributes().any(|a| {
                a.namespace() != Some(XML_NS)
                    || a.name() != "space"
                    || !matches!(a.value(), "default" | "preserve")
            }) {
                return Err(Error::InvalidMarkup);
            }
            // Comments can split a single <t> into multiple text nodes.
            for part in text.children() {
                if part.is_element() {
                    return Err(Error::InvalidMarkup);
                }
                if part.is_text() {
                    let value = part.text().ok_or(Error::InvalidText)?;
                    // roxmltree also emits U+FFFD for out-of-range numeric
                    // references. Refuse ambiguous replacement text.
                    if value
                        .chars()
                        .any(|c| (c.is_control() && !XML_S.contains(&c)) || c == '\u{fffd}')
                    {
                        return Err(Error::InvalidText);
                    }
                    charge(
                        &mut bytes,
                        value.len(),
                        self.max_string_bytes,
                        Error::StringLimit,
                    )?;
                    charge(
                        &mut units,
                        value.encode_utf16().count(),
                        MAX_TEXT_UNITS,
                        Error::StringLimit,
                    )?;
                    charge(
                        &mut usage.utf8_bytes,
                        value.len(),
                        self.max_total_bytes,
                        Error::TotalBytes,
                    )?;
                }
            }
        }
        Ok(())
    }
}

fn decimal(value: &str) -> Result<usize> {
    if value.len() > 10 || !value.bytes().all(|b| b.is_ascii_digit()) {
        return Err(Error::InvalidCount);
    }
    value.parse::<usize>().map_err(|_| Error::InvalidCount)
}

fn charge(total: &mut usize, amount: usize, limit: usize, error: Error) -> Result<()> {
    *total = total
        .checked_add(amount)
        .filter(|&n| n <= limit)
        .ok_or(error)?;
    Ok(())
}

// An optional formatting block may precede the single text leaf. Keep the
// formatting values opaque, but do not allow nested runs or hidden text.
fn run_text<'a, 'input>(run: Node<'a, 'input>) -> Result<Node<'a, 'input>> {
    let mut children = run.children().filter(Node::is_element);
    let mut text = children.next().ok_or(Error::InvalidMarkup)?;
    if text.has_tag_name("rPr") && text.attributes().len() == 0 {
        for prop in text.children().filter(Node::is_element) {
            let color = prop.has_tag_name("color");
            if !matches!(
                prop.tag_name().name(),
                "rFont"
                    | "charset"
                    | "family"
                    | "b"
                    | "i"
                    | "strike"
                    | "outline"
                    | "shadow"
                    | "condense"
                    | "extend"
                    | "color"
                    | "sz"
                    | "u"
                    | "vertAlign"
                    | "scheme"
            ) || prop.children().any(|n| n.is_element())
                || prop.attributes().any(|a| {
                    a.namespace().is_some()
                        || if color {
                            !matches!(a.name(), "auto" | "indexed" | "rgb" | "theme" | "tint")
                        } else {
                            a.name() != "val"
                        }
                })
            {
                return Err(Error::InvalidMarkup);
            }
        }
        text = children.next().ok_or(Error::InvalidMarkup)?;
    }
    if !text.has_tag_name("t") || children.next().is_some() {
        return Err(Error::InvalidMarkup);
    }
    Ok(text)
}

fn parse(xml: &str) -> Result<Document<'_>> {
    let doc = Document::parse_with_options(
        preflight(xml)?,
        ParsingOptions {
            allow_dtd: false,
            nodes_limit: MAX_NODES,
            entity_resolver: None,
        },
    )
    .map_err(|e| match e {
        roxmltree::Error::NodesLimitReached => Error::XmlLimit,
        _ => Error::InvalidXml,
    })?;
    check_tree(&doc)?;
    Ok(doc)
}

fn check_tree(doc: &Document<'_>) -> Result<()> {
    for node in doc.descendants() {
        if node.is_element() {
            // ancestors includes this node. The synthetic root is not an element.
            if node.ancestors().filter(Node::is_element).count() > MAX_XML_DEPTH {
                return Err(Error::XmlLimit);
            }
            if node.tag_name().namespace() != Some(MAIN_NS)
                || node
                    .attributes()
                    .any(|a| a.value().chars().any(unsafe_metadata))
            {
                return Err(Error::InvalidMarkup);
            }
            // Namespace declarations are separate from attributes. Inspect
            // decoded bindings only at declaration sites, not for every child.
            let header =
                start_tag_slice(doc.input_text(), node.range().start).ok_or(Error::InvalidXml)?;
            if header.contains("xmlns") {
                let mut default_seen = false;
                for ns in node.namespaces() {
                    if ns
                        .uri()
                        .chars()
                        .any(|c| c.is_whitespace() || unsafe_metadata(c))
                        || ns.name() == Some("xmlns")
                        || (ns.name().is_some() && ns.uri().is_empty())
                        || (ns.name().is_none() && default_seen)
                    {
                        return Err(Error::InvalidXml);
                    }
                    default_seen |= ns.name().is_none();
                }
            }
        } else if node.is_pi()
            || (node.is_text()
                && !node.parent_element().is_some_and(|p| p.has_tag_name("t"))
                && node
                    .text()
                    .is_some_and(|s| !s.trim_matches(XML_S).is_empty()))
        {
            return Err(Error::InvalidMarkup);
        }
    }
    Ok(())
}

fn unsafe_metadata(c: char) -> bool {
    c.is_control()
        || matches!(c, '\u{ad}' | '\u{34f}' | '\u{61c}' | '\u{180e}'
        | '\u{200b}'..='\u{200f}' | '\u{2028}'..='\u{202e}' | '\u{2060}'..='\u{206f}'
        | '\u{feff}' | '\u{fffd}' | '\u{e0000}'..='\u{e007f}')
}

// roxmltree 0.21 reserves from literal delimiters before enforcing nodes_limit,
// and recurses while parsing. Bound both before handing over any input.
fn preflight(xml: &str) -> Result<&str> {
    if xml.len() > MAX_XML_BYTES
        || xml.matches('<').count() > MAX_NODES as usize
        || xml.matches('=').count() > 131_072
    {
        return Err(Error::XmlLimit);
    }
    let xml = xml.strip_prefix('\u{feff}').unwrap_or(xml);
    let mut content = xml;
    let mut rest = xml;
    let mut depth = 0usize;
    let mut bindings = 0;
    while let Some((before, tag)) = rest.split_once('<') {
        // Never let a byte of the opener supply part of its own terminator.
        if let Some(comment) = tag.strip_prefix("!--") {
            rest = comment.split_once("-->").ok_or(Error::InvalidXml)?.1;
        } else if let Some(data) = tag.strip_prefix("![CDATA[") {
            rest = data.split_once("]]>").ok_or(Error::InvalidXml)?.1;
        } else if let Some(instruction) = tag.strip_prefix('?') {
            let (pi, tail) = instruction.split_once("?>").ok_or(Error::InvalidXml)?;
            if rest.len() != xml.len() || !before.is_empty() {
                return Err(Error::InvalidXml);
            }
            declaration(pi)?;
            content = tail;
            rest = tail;
        } else {
            if tag.starts_with('!') {
                return Err(Error::InvalidXml);
            }
            let (header, tail) = tag_header(tag)?;
            rest = tail;
            charge(
                &mut bindings,
                header.matches("xmlns").count(),
                128,
                Error::XmlLimit,
            )?;
            if header.starts_with('/') {
                depth = depth.checked_sub(1).ok_or(Error::InvalidXml)?;
            } else if depth >= MAX_XML_DEPTH {
                return Err(Error::XmlLimit);
            } else if !header.ends_with('/') {
                depth = depth.checked_add(1).ok_or(Error::XmlLimit)?;
            }
        }
    }
    // The parser would silently consume another BOM after our prefix removal.
    if depth != 0 || content.starts_with('\u{feff}') {
        return Err(Error::InvalidXml);
    }
    Ok(content)
}

fn tag_header(tag: &str) -> Result<(&str, &str)> {
    let mut quote = None;
    for (offset, c) in tag.char_indices() {
        if offset > 4096 {
            return Err(Error::XmlLimit);
        }
        // Check literal controls before XML attribute whitespace normalization.
        if c == '<' || (unsafe_metadata(c) && (quote.is_some() || !XML_S.contains(&c))) {
            return Err(Error::InvalidXml);
        }
        match (quote, c) {
            (None, '>') => {
                let (header, rest) = tag.split_at_checked(offset).ok_or(Error::InvalidXml)?;
                if header.matches('=').count() > 32 {
                    return Err(Error::XmlLimit);
                }
                return Ok((header, rest.strip_prefix('>').ok_or(Error::InvalidXml)?));
            }
            (None, '"' | '\'') => quote = Some(c),
            (Some(q), _) if c == q => quote = None,
            _ => {}
        }
    }
    Err(Error::InvalidXml)
}

// roxmltree 0.21 recognizes only a literal space after "<?xml". Consume the
// declaration separately, accepting all four XML 1.0 whitespace characters.
fn declaration(pi: &str) -> Result<()> {
    let mut rest = pi.strip_prefix("xml").ok_or(Error::InvalidXml)?;
    for name in ["version", "encoding", "standalone"] {
        let field = rest.trim_start_matches(XML_S);
        if name != "version" && !field.starts_with(name) {
            continue;
        }
        if field.len() == rest.len() {
            return Err(Error::InvalidXml);
        }
        let mut raw = field
            .strip_prefix(name)
            .and_then(|s| s.trim_start_matches(XML_S).strip_prefix('='))
            .ok_or(Error::InvalidXml)?
            .trim_start_matches(XML_S)
            .chars();
        let quote = raw
            .next()
            .filter(|q| matches!(q, '"' | '\''))
            .ok_or(Error::InvalidXml)?;
        let (value, tail) = raw.as_str().split_once(quote).ok_or(Error::InvalidXml)?;
        match name {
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

#[cfg(test)]
mod tests {
    use super::*;

    fn table(attrs: &str, body: &str) -> String {
        format!("<sst xmlns='{MAIN_NS}' {attrs}>{body}</sst>")
    }

    #[test]
    fn counts_slots_and_charges_decoded_text_once() -> Result<()> {
        let xml = table(
            "count='10' uniqueCount='3'",
            concat!(
                "<si/><si><t xml:space='preserve'> \t&#13;\n&amp;<!-- split -->字</t></si>",
                "<si><r><rPr><b/><color rgb='FF000000'/><rFont val='A>B'/></rPr>",
                "<t><![CDATA[<x>]]></t></r><r><t>&#x1F600;</t></r></si>"
            ),
        );
        assert_eq!(
            validate(&xml)?,
            SharedStringsUsage {
                count: Some(10),
                items: 3,
                rich_runs: 2,
                utf8_bytes: " \t\r\n&字<x>😀".len(),
            }
        );
        assert_eq!(validate(&table("", ""))?, SharedStringsUsage::default());
        assert_eq!(
            validate(&table("count='0' uniqueCount='0'", ""))?.count,
            Some(0)
        );
        Ok(())
    }

    #[test]
    fn refuses_forged_incomplete_and_unbounded_counts() {
        for attrs in [
            "count='1'",
            "uniqueCount='1'",
            "count='1' uniqueCount='2'",
            "count='3' uniqueCount='2'",
            "count='0' uniqueCount='0'",
            "count='1000001' uniqueCount='1'",
            "count='999999999999999999999999' uniqueCount='1'",
            "count='1' uniqueCount='+1'",
            "count='1' uniqueCount=' 1'",
            "count='' uniqueCount='1'",
            "count='1' uniqueCount='1' uniqueCount='1'",
            "xmlns:x='urn:other' count='1' x:uniqueCount='1'",
        ] {
            assert!(validate(&table(attrs, "<si/>")).is_err());
        }
        assert_eq!(
            validate(&table("count='2' uniqueCount='1'", "<si/><si/>")),
            Err(Error::InvalidCount)
        );
        assert_eq!(
            validate(&table("count='1' uniqueCount='0'", "")),
            Err(Error::InvalidCount)
        );
        assert_eq!(
            validate(&table("count='1000000' uniqueCount='1000000'", "")),
            Err(Error::ItemLimit)
        );
    }

    #[test]
    fn budgets_are_inclusive_and_independent_of_declarations() -> Result<()> {
        let cap = SharedStringsBudgetCap {
            max_items: 2,
            max_runs_per_item: 2,
            max_total_runs: 3,
            max_string_bytes: 5,
            max_total_bytes: 8,
        };
        let xml = table(
            "",
            concat!(
                "<si><r><t>é</t></r><r><t>字</t></r></si>",
                "<si><r><t>a<!-- -->bc</t></r></si>"
            ),
        );
        assert_eq!(cap.validate(&xml)?.utf8_bytes, 8);
        for (strict, error) in [
            (
                SharedStringsBudgetCap {
                    max_items: 1,
                    ..cap
                },
                Error::ItemLimit,
            ),
            (
                SharedStringsBudgetCap {
                    max_runs_per_item: 1,
                    ..cap
                },
                Error::RunLimit,
            ),
            (
                SharedStringsBudgetCap {
                    max_total_runs: 2,
                    ..cap
                },
                Error::RunLimit,
            ),
            (
                SharedStringsBudgetCap {
                    max_string_bytes: 4,
                    ..cap
                },
                Error::StringLimit,
            ),
            (
                SharedStringsBudgetCap {
                    max_total_bytes: 7,
                    ..cap
                },
                Error::TotalBytes,
            ),
        ] {
            assert_eq!(strict.validate(&xml), Err(error));
        }
        let empty_runs = "<r><t/></r>".repeat(3);
        assert_eq!(
            cap.validate(&table("", &format!("<si>{empty_runs}</si>"))),
            Err(Error::RunLimit)
        );
        Ok(())
    }

    #[test]
    fn invalid_policies_fail_before_parsing_and_overflow_is_rejected() {
        let cap = SharedStringsBudgetCap::default();
        for n in [0, usize::MAX] {
            for invalid in [
                SharedStringsBudgetCap {
                    max_items: n,
                    ..cap
                },
                SharedStringsBudgetCap {
                    max_runs_per_item: n,
                    ..cap
                },
                SharedStringsBudgetCap {
                    max_total_runs: n,
                    ..cap
                },
                SharedStringsBudgetCap {
                    max_string_bytes: n,
                    ..cap
                },
                SharedStringsBudgetCap {
                    max_total_bytes: n,
                    ..cap
                },
            ] {
                assert_eq!(invalid.validate(""), Err(Error::InvalidLimits));
            }
        }
        let mut total = usize::MAX;
        assert_eq!(
            charge(&mut total, 1, usize::MAX, Error::TotalBytes),
            Err(Error::TotalBytes)
        );
        assert_eq!(total, usize::MAX);
    }

    #[test]
    fn excel_limit_counts_surrogate_pairs_across_runs() -> Result<()> {
        let prefix = "x".repeat(MAX_TEXT_UNITS - 2);
        let xml = |tail: &str| {
            table(
                "",
                &format!("<si><r><t>{prefix}</t></r><r><t>😀{tail}</t></r></si>"),
            )
        };
        assert_eq!(validate(&xml(""))?.utf8_bytes, prefix.len() + 4);
        assert_eq!(validate(&xml("x")), Err(Error::StringLimit));
        let full = "字".repeat(MAX_TEXT_UNITS);
        assert_eq!(
            validate(&table("", &format!("<si><t>{full}</t></si>")))?.utf8_bytes,
            full.len()
        );
        Ok(())
    }

    #[test]
    fn rejects_hidden_items_runs_and_unbudgeted_text() {
        for body in [
            "<si xmlns='urn:foreign'/>",
            "<si><si/></si>",
            "<r><t/></r>",
            "<si>text</si>",
            "<si><t/><t/></si>",
            "<si><t/><r><t/></r></si>",
            "<si><r/><t/></si>",
            "<si><r><t/><t/></r></si>",
            "<si><r><rPr/></r></si>",
            "<si><r><rPr><t/></rPr><t/></r></si>",
            "<si><t><r/></t></si>",
            "<si><rPh><t/></rPh></si>",
            "<si><t xml:space='other'/></si>",
            "<si><r><rPr><rFont val='a&#9;b'/></rPr><t/></r></si>",
            "<si><r><rPr><rFont val='a\nb'/></rPr><t/></r></si>",
            "<si><r><rPr><rFont val='a&#x202E;b'/></rPr><t/></r></si>",
        ] {
            assert!(validate(&table("", body)).is_err());
        }
        assert!(validate("<sst><si/></sst>").is_err());
        assert!(validate(&format!("<other xmlns='{MAIN_NS}'/>")).is_err());
        assert!(validate(&table("xmlns='urn:duplicate'", "")).is_err());
        assert!(validate(&table("xmlns:x='urn:bad&#9;uri'", "")).is_err());
    }

    #[test]
    fn errors_never_echo_inputs_or_parser_diagnostics() {
        for fragment in [
            "private\u{1}",
            "private\u{7f}",
            "private&#x85;",
            "private&#x1f;",
            "private&#x110000;",
            "private<![CDATA[\u{9f}]]>",
            "&private;",
            "</private>",
            "<private/>",
        ] {
            let err = validate(&table("", &format!("<si><t>{fragment}</t></si>"))).unwrap_err();
            assert!(!format!("{err} {err:?}").contains("private"));
            assert!(std::error::Error::source(&err).is_none());
        }
    }

    #[test]
    fn accepts_xml_space_in_declarations_and_prefixed_elements() -> Result<()> {
        for separator in [" ", "\t", "\n", "\r", "\r\n\t "] {
            let xml = format!(
                "\u{feff}<?xml{separator}version = '1.0'\nencoding=\"utf-8\" standalone='yes'?>\
                 <x:sst xmlns:x='{MAIN_NS}'><x:si><x:t>ok</x:t></x:si></x:sst>"
            );
            assert_eq!(validate(&xml)?.utf8_bytes, 2);
        }
        Ok(())
    }

    #[test]
    fn rejects_malformed_declarations_dtd_and_unterminated_sections() {
        for prefix in [
            "<?xmlversion='1.0'?>",
            "<?xml\tversion='1.1'?>",
            "<?xml version='1.0' encoding='utf-16'?>",
            "<?xml?>",
            "\u{feff}\u{feff}",
            "<?xml version='1.0'?>\u{feff}",
            " <?xml version='1.0'?>",
            "<?xml version='1.0'?><?xml version='1.0'?>",
            "<?other?>",
            "<!DOCTYPE sst [<!ENTITY bad 'text'>]>",
            "<!ENTITY bad 'text'>",
            "<!-->",
            "<![CDATA[",
            "<?>",
        ] {
            assert!(validate(&format!("{prefix}{}", table("", ""))).is_err());
        }
        assert!(validate(&table("", "<si><t>missing</si></t>")).is_err());
    }

    #[test]
    fn scanner_and_parsed_tree_independently_bound_element_depth() -> Result<()> {
        // The first '>' after '<!--' belongs to the comment. The apparent
        // closing tag and CDATA markup must never reduce the depth counter.
        let nested = |depth| {
            format!(
                "<sst xmlns='{MAIN_NS}'>{}<!--></a>--><![CDATA[ ]]><b/>{}</sst>",
                "<a>".repeat(depth - 2),
                "</a>".repeat(depth - 2)
            )
        };
        let exact = nested(MAX_XML_DEPTH);
        parse(&exact)?;
        let over = nested(MAX_XML_DEPTH + 1);
        assert_eq!(preflight(&over), Err(Error::XmlLimit));
        let doc = Document::parse(&over).map_err(|_| Error::InvalidXml)?;
        assert_eq!(check_tree(&doc), Err(Error::XmlLimit));
        let opaque = table("", "<si><t><!--></t>--><![CDATA[</t><si>]]></t></si>");
        assert_eq!(validate(&opaque)?.utf8_bytes, "</t><si>".len());
        Ok(())
    }

    #[test]
    fn bounds_parser_reservations_before_xml_processing() {
        for input in [
            " ".repeat(MAX_XML_BYTES + 1),
            "<".repeat(MAX_NODES as usize + 1),
            "=".repeat(131_073),
            format!("<a x='{}'/>", "x".repeat(4097)),
        ] {
            assert_eq!(preflight(&input), Err(Error::XmlLimit));
        }
    }
}
