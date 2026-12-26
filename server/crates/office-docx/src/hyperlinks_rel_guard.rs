//! Read-only admission of a complete unpacked Word document relationship part.
//! Only hyperlinks may be external. The standard internal formatting links
//! may coexist with them. No package resolution, fetching or editing occurs.

#![forbid(unsafe_code)]

use std::collections::HashSet;

use roxmltree::{Document, Node, ParsingOptions};

pub use crate::header_footer_guard::{MAX_RELATIONSHIPS, MAX_XML_BYTES, MAX_XML_DEPTH};
pub use crate::hyperlink_scheme_guard::MAX_TARGET_BYTES;
use crate::hyperlink_scheme_guard::{validate_hyperlink_target, HyperlinkScheme};
use crate::package::{DOCUMENT_REL_TYPES, PACKAGE_RELS_NS};

const HYPERLINK: &str =
    "http://schemas.openxmlformats.org/officeDocument/2006/relationships/hyperlink";
const STRICT_HYPERLINK: &str = "http://purl.oclc.org/ooxml/officeDocument/relationships/hyperlink";
const MAX_NODES: u32 = 16_384;
const XML_SPACE: [char; 4] = [' ', '\t', '\r', '\n'];

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Policy {
    /// Plain HTTP requires explicit opt-in.
    pub allow_http: bool,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Report {
    /// Includes internal formatting relationships.
    pub relationships: usize,
    pub https: usize,
    pub mailto: usize,
    pub http: usize,
}

/// Categories only. Never retain target text, IDs or parser diagnostics.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    Limit,
    InvalidXml,
    InvalidRelationship,
    DuplicateId,
    InvalidTargetMode,
    InvalidTarget,
    HttpDisabled,
    Allocation,
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "DOCX hyperlink relationship refused ({self:?})")
    }
}

impl std::error::Error for Error {}

type Result<T> = std::result::Result<T, Error>;

/// Check word/_rels/document.xml.rels including unused entries. Hyperlinks
/// require explicit External mode and a dotted ASCII DNS name. The target
/// syntax and mail headers follow [crate::hyperlink_scheme_guard].
pub fn validate(relationships_xml: &str, policy: Policy) -> Result<Report> {
    let xml = preflight(relationships_xml)?;
    let doc = Document::parse_with_options(
        xml,
        ParsingOptions {
            allow_dtd: false,
            nodes_limit: MAX_NODES,
            ..Default::default()
        },
    )
    .map_err(|e| match e {
        roxmltree::Error::NodesLimitReached => Error::Limit,
        _ => Error::InvalidXml,
    })?;
    check_nodes(&doc)?;
    let root = doc.root_element();
    if !root.has_tag_name((PACKAGE_RELS_NS, "Relationships")) || root.attributes().len() != 0 {
        return Err(Error::InvalidRelationship);
    }
    let mut ids = HashSet::new();
    let mut report = Report::default();
    for rel in root.children().filter(Node::is_element) {
        if ids.len() >= MAX_RELATIONSHIPS {
            return Err(Error::Limit);
        }
        let mode = rel.attribute("TargetMode");
        if !rel.has_tag_name((PACKAGE_RELS_NS, "Relationship"))
            || rel.children().any(|n| n.is_element())
            || rel.attributes().any(|a| a.namespace().is_some())
            || rel.attributes().len() != if mode.is_some() { 4 } else { 3 }
        {
            return Err(Error::InvalidRelationship);
        }
        let id = rel.attribute("Id").ok_or(Error::InvalidRelationship)?;
        if id.len() > 128
            || !id.starts_with(|c: char| c.is_ascii_alphabetic() || c == '_')
            || !id
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.'))
        {
            return Err(Error::InvalidRelationship);
        }
        ids.try_reserve(1).map_err(|_| Error::Allocation)?;
        if !ids.insert(id) {
            return Err(Error::DuplicateId);
        }
        let ty = rel.attribute("Type").ok_or(Error::InvalidRelationship)?;
        let target = rel.attribute("Target").ok_or(Error::InvalidRelationship)?;
        if target.len() > MAX_TARGET_BYTES {
            return Err(Error::Limit);
        }
        if matches!(ty, HYPERLINK | STRICT_HYPERLINK) {
            if mode != Some("External") {
                return Err(Error::InvalidTargetMode);
            }
            let count = match hyperlink(target, policy)? {
                HyperlinkScheme::Https => &mut report.https,
                HyperlinkScheme::Mailto => &mut report.mailto,
                HyperlinkScheme::Http => &mut report.http,
            };
            *count = count.checked_add(1).ok_or(Error::Limit)?;
        } else {
            check_formatting_link(ty, target, mode)?;
        }
    }
    report.relationships = ids.len();
    Ok(report)
}

fn check_formatting_link(ty: &str, target: &str, mode: Option<&str>) -> Result<()> {
    if !DOCUMENT_REL_TYPES.contains(&ty) {
        return Err(Error::InvalidRelationship);
    }
    if !matches!(mode, None | Some("Internal")) {
        return Err(Error::InvalidTargetMode);
    }
    let file = target.strip_prefix("/word/").unwrap_or(target);
    let (_, name) = ty.rsplit_once('/').ok_or(Error::InvalidRelationship)?;
    let valid = if name == "theme" {
        file == "theme/theme1.xml"
    } else {
        file.strip_suffix(".xml") == Some(name)
    };
    if !valid {
        return Err(Error::InvalidTarget);
    }
    Ok(())
}

fn hyperlink(target: &str, policy: Policy) -> Result<HyperlinkScheme> {
    // roxmltree can replace out-of-range numeric character references.
    if target.contains(['\u{fffd}', '\u{fffe}', '\u{ffff}']) {
        return Err(Error::InvalidTarget);
    }
    let scheme = validate_hyperlink_target(target).map_err(|_| Error::InvalidTarget)?;
    if scheme == HyperlinkScheme::Http && !policy.allow_http {
        return Err(Error::HttpDisabled);
    }
    // The shared guard already requires dotted ASCII domains without IDN
    // labels for mail. Web authorities additionally admit canonical IPs.
    // Require the named suffix here too, without decoding the authority.
    if scheme != HyperlinkScheme::Mailto {
        let host = target
            .split_once("://")
            .and_then(|(_, rest)| rest.split([':', '/', '?', '#']).next())
            .ok_or(Error::InvalidTarget)?;
        if !host.rsplit_once('.').is_some_and(|(_, suffix)| {
            suffix.len() >= 2 && suffix.bytes().all(|b| b.is_ascii_alphabetic())
        }) {
            return Err(Error::InvalidTarget);
        }
    }
    Ok(scheme)
}

// Bound delimiter-based reservations and recursive descent before parsing.
// Opening bytes must never participate in a closing delimiter.
fn preflight(xml: &str) -> Result<&str> {
    if xml.len() > MAX_XML_BYTES
        || xml.matches('<').count() > MAX_NODES as usize
        || xml.matches('=').count() > 65_536
        || xml.matches("xmlns").count() > 128
    {
        return Err(Error::Limit);
    }
    let start = xml.strip_prefix('\u{feff}').unwrap_or(xml);
    let mut body = start;
    let mut rest = start;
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
            if rest.len() != start.len() || !before.is_empty() {
                return Err(Error::InvalidXml);
            }
            check_declaration(pi)?;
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
        if header.len() > 16_384 || header.matches(['"', '\'']).count() > 128 {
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

// roxmltree 0.21 only recognizes a literal space after "<?xml". Consume a
// complete XML 1.0 UTF-8 declaration using XML S without copying the part.
fn check_declaration(pi: &str) -> Result<()> {
    let mut rest = pi.strip_prefix("xml").ok_or(Error::InvalidXml)?;
    for key in ["version", "encoding", "standalone"] {
        let field = rest.trim_start_matches(XML_SPACE);
        let Some(after) = field.strip_prefix(key) else {
            if key == "version" {
                return Err(Error::InvalidXml);
            }
            continue;
        };
        if field.len() == rest.len() {
            return Err(Error::InvalidXml);
        }
        let mut quoted = after
            .trim_start_matches(XML_SPACE)
            .strip_prefix('=')
            .ok_or(Error::InvalidXml)?
            .trim_start_matches(XML_SPACE)
            .chars();
        let quote = quoted
            .next()
            .filter(|c| matches!(c, '"' | '\''))
            .ok_or(Error::InvalidXml)?;
        let (value, tail) = quoted.as_str().split_once(quote).ok_or(Error::InvalidXml)?;
        match key {
            "version" if value == "1.0" => {}
            "encoding" if value.eq_ignore_ascii_case("UTF-8") => {}
            "standalone" if matches!(value, "yes" | "no") => {}
            _ => return Err(Error::InvalidXml),
        }
        rest = tail;
    }
    if !rest.trim_start_matches(XML_SPACE).is_empty() {
        return Err(Error::InvalidXml);
    }
    Ok(())
}

fn check_nodes(doc: &Document<'_>) -> Result<()> {
    for node in doc.descendants() {
        // ancestors includes the current element and the synthetic document root.
        if node.is_element() && node.ancestors().filter(Node::is_element).count() > MAX_XML_DEPTH {
            return Err(Error::Limit);
        }
        if node.is_pi()
            || (node.is_text()
                && node
                    .text()
                    .is_some_and(|s| !s.trim_matches(XML_SPACE).is_empty()))
        {
            return Err(Error::InvalidRelationship);
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;
    use proptest::test_runner::RngSeed;

    const WEB: &str = "https://docs.example.test/";

    fn rels(content: &str) -> String {
        format!("<Relationships xmlns='{PACKAGE_RELS_NS}'>{content}</Relationships>")
    }

    fn link(id: &str, target: &str) -> String {
        format!(
            "<Relationship Id='{id}' Type='{HYPERLINK}' TargetMode='External' Target='{target}'/>"
        )
    }

    fn check(content: &str) -> Result<Report> {
        validate(&rels(content), Policy::default())
    }

    #[test]
    fn counts_decoded_links_and_exact_internal_companions() {
        assert_eq!(check(""), Ok(Report::default()));
        let style = link("s", "/word/styles.xml")
            .replace("/hyperlink", "/styles")
            .replace("TargetMode='External'", "");
        let theme = link("t", "theme/theme1.xml")
            .replace("/hyperlink", "/theme")
            .replace("External", "Internal");
        let web = link("R", "HtTpS://docs.example.test:443/文?x=1&amp;y=2#top");
        let mail = link("r", "mailto:A+b@example.test?subject=A%20B&amp;body=ok")
            .replace(HYPERLINK, STRICT_HYPERLINK);
        assert_eq!(
            check(&format!("{style}{web}{theme}{mail}")),
            Ok(Report {
                relationships: 4,
                https: 1,
                mailto: 1,
                http: 0,
            })
        );
    }

    #[test]
    fn http_requires_explicit_opt_in_after_xml_decoding() {
        let xml = rels(&link("h", "Ht&#x54;p://example.test:8080/a"));
        assert_eq!(validate(&xml, Policy::default()), Err(Error::HttpDisabled));
        assert_eq!(
            validate(&xml, Policy { allow_http: true }),
            Ok(Report {
                relationships: 1,
                http: 1,
                ..Report::default()
            })
        );
    }

    #[test]
    fn rejects_non_dns_hosts_across_schemes_even_when_http_is_enabled() {
        for host in [
            "localhost",
            "example..test",
            "example.test.",
            "192.0.2.1",
            "192.0.2.1:443",
            "[2001:db8::1]",
            "[::ffff:192.0.2.1]",
            "0xc0000201",
            "0xc0.0x00.0x02.0x01",
            "0300.0.2.1",
            "192.513",
            "3221225985",
            "xn--a.test",
            "XN--bcher-kva.test",
            "user@example.test",
            "%65xample.test",
        ] {
            for prefix in ["https://", "http://", "mailto:a@"] {
                let xml = rels(&link("h", &format!("{prefix}{host}")));
                assert_eq!(
                    validate(&xml, Policy { allow_http: true }),
                    Err(Error::InvalidTarget)
                );
            }
        }
    }

    #[test]
    fn refuses_unsafe_or_ambiguous_targets_even_after_a_valid_link() {
        for target in [
            "",
            "#bookmark",
            "//example.test",
            "java&#x73;cript:alert(1)",
            "file:///example",
            "data:text/plain,hello",
            "ftp://example.test/",
            "https://user&#64;example.test/",
            "https://example.test:0/",
            "https://example.test/a&#9;b",
            "https://example.test/a\nb",
            "https://example.test/&#x202e;",
            "https://example.test/%E2%80%8B",
            "https://example.test/%250d",
            "mailto:a@example.test?bcc=b@example.test",
            "mailto:a@example.test?subject=hello%0d%0aBcc:b@example.test",
        ] {
            assert_eq!(
                check(&(link("ok", WEB) + &link("bad", target))),
                Err(Error::InvalidTarget)
            );
        }
    }

    #[test]
    fn relationship_type_mode_and_path_are_exact() {
        let valid = link("h", WEB);
        for mode in ["", "Internal", "external", "External "] {
            assert_eq!(
                check(&valid.replace("External", mode)),
                Err(Error::InvalidTargetMode)
            );
        }
        assert_eq!(
            check(&valid.replace("TargetMode='External'", "")),
            Err(Error::InvalidTargetMode)
        );
        let style = valid.replace("/hyperlink", "/styles");
        for bad in [
            valid.replace(HYPERLINK, "urn:other/hyperlink"),
            valid.replace("/hyperlink", "/Hyperlink"),
            valid.replace("/hyperlink", "/image"),
            style.replace(WEB, "styles.xml"),
            style.replace("External", "Internal"),
            style
                .replace("External", "Internal")
                .replace(WEB, "../styles.xml"),
        ] {
            assert!(check(&bad).is_err());
        }
    }

    #[test]
    fn rejects_ambiguous_ids_namespaces_and_markup() {
        let valid = link("r1", WEB);
        assert_eq!(
            check(&(valid.clone() + &link("r&#49;", WEB))),
            Err(Error::DuplicateId)
        );
        for id in ["", "1", "a:b", "a&#9;b", "r\u{ad}", "r\u{e0001}"] {
            assert_eq!(check(&link(id, WEB)), Err(Error::InvalidRelationship));
        }
        for bad in [
            rels("").replace(PACKAGE_RELS_NS, "urn:other"),
            rels("").replace("<Relationships ", "<Relationships Id='x' "),
            rels(&valid.replace(" Id=", " xmlns='urn:other' Id=")),
            rels(&valid.replace(" Id=", " xmlns:x='urn:x' x:Id=")),
            rels(&valid.replace(" Id=", " Other='x' Id=")),
            rels(&valid.replace(" Id=", " Id='x' Id=")),
            rels(&valid.replace("/>", "><x/></Relationship>")),
            rels(&format!("<wrapper>{valid}</wrapper>")),
            rels("<![CDATA[unexpected]]>"),
            rels("<?process ignore?>"),
            format!("<!DOCTYPE Relationships>{}", rels("")),
        ] {
            assert!(validate(&bad, Policy::default()).is_err());
        }
    }

    #[test]
    fn declaration_accepts_all_xml_s_and_only_a_leading_utf8_declaration() {
        for space in [" ", "\t", "\r", "\n", "\r\n\t "] {
            for bom in ["", "\u{feff}"] {
                let xml = format!(
                    "{bom}<?xml{space}version = '1.0' encoding=\"utf-8\" standalone='yes'?>{}",
                    rels("")
                );
                assert_eq!(validate(&xml, Policy::default()), Ok(Report::default()));
            }
        }
        for bad in [
            "<?xmlversion='1.0'?>",
            "<?xml\u{a0}version='1.0'?>",
            "<?xml\t?>",
            "<?xml version='1.0'encoding='UTF-8'?>",
            "<?xml version='1.0' encoding='UTF-16'?>",
            " <?xml version='1.0'?>",
            "<?xml version='1.0'?><?xml version='1.0'?>",
        ] {
            assert_eq!(
                validate(&format!("{bad}{}", rels("")), Policy::default()),
                Err(Error::InvalidXml)
            );
        }
    }

    #[test]
    fn delimiters_cannot_overlap_or_disguise_depth() {
        for incomplete in ["<!-->", "<!--->", "<![CDATA[>", "<?>"] {
            assert_eq!(preflight(&rels(incomplete)), Err(Error::InvalidXml));
        }
        assert_eq!(check("<!-->--><![CDATA[ \t]]>"), Ok(Report::default()));
        let open = "<x>".repeat(MAX_XML_DEPTH / 2);
        let close = "</x>".repeat(MAX_XML_DEPTH / 2);
        let disguised = rels(&format!(
            "{open}<!-->{close}-->{open}{close}<!-->{open}-->{close}"
        ));
        assert_eq!(preflight(&disguised), Err(Error::Limit));
        let quoted = "<x attr='>'><![CDATA[</x>]]><!-- </x> --></x>";
        assert_eq!(preflight(quoted), Ok(quoted));
    }

    #[test]
    fn scanner_and_parsed_tree_count_root_and_empty_leaf() -> Result<()> {
        for (depth, expected) in [
            (MAX_XML_DEPTH, Ok(())),
            (MAX_XML_DEPTH + 1, Err(Error::Limit)),
        ] {
            let xml = format!(
                "{}<leaf/>{}",
                "<x>".repeat(depth - 1),
                "</x>".repeat(depth - 1)
            );
            assert_eq!(preflight(&xml).map(|_| ()), expected);
            let doc = Document::parse(&xml).map_err(|_| Error::InvalidXml)?;
            assert_eq!(check_nodes(&doc), expected);
        }
        Ok(())
    }

    #[test]
    fn enforces_inclusive_byte_and_relationship_limits() {
        let target = format!("{WEB}{}", "x".repeat(MAX_TARGET_BYTES - WEB.len()));
        assert!(check(&link("r", &target)).is_ok());
        assert_eq!(check(&link("r", &format!("{target}x"))), Err(Error::Limit));
        let mut content = String::new();
        for i in 0..MAX_RELATIONSHIPS {
            content.push_str(&link(&format!("r{i}"), WEB));
        }
        assert_eq!(check(&content).map(|r| r.https), Ok(MAX_RELATIONSHIPS));
        content.push_str(&link("extra", WEB));
        assert_eq!(check(&content), Err(Error::Limit));
        assert_eq!(preflight(&" ".repeat(MAX_XML_BYTES + 1)), Err(Error::Limit));
    }

    #[test]
    fn errors_do_not_retain_targets_or_parser_diagnostics() {
        for xml in [
            rels(&link("r", "https://sensitive@example.test/")),
            rels(&link("r", "http://sensitive.test/")),
            rels(&link("r", "https://sensitive.test/?x=&unknown;")),
        ] {
            let error = validate(&xml, Policy::default()).unwrap_err();
            let message = format!("{error} {error:?}");
            assert!(!message.contains("sensitive"));
            assert!(!message.contains("://"));
            assert!(std::error::Error::source(&error).is_none());
        }
    }

    proptest! {
        #![proptest_config(ProptestConfig {
            cases: 256,
            max_shrink_iters: 1024,
            failure_persistence: None,
            rng_seed: RngSeed::Fixed(0x5e71_0050_0000_0004),
            ..ProptestConfig::default()
        })]

        #[test]
        fn ip_literals_are_never_web_hosts(addr in any::<u32>()) {
            for host in [std::net::Ipv4Addr::from(addr).to_string(), format!("0x{addr:x}")] {
                let content = link("r", &format!("https://{host}/example.test"));
                prop_assert_eq!(check(&content), Err(Error::InvalidTarget));
            }
        }
    }
}
