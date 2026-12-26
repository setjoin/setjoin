//! Read-only admission for one unpacked UTF-8 `word/settings.xml`.
//!
//! Only the settings below are supported. Without a relationship part no
//! template or mail merge source can be proven local, so neither is admitted.
//! Protection metadata is checked for shape and cost only. Success grants no
//! editing rights and does not authenticate a password or open a package.

#![forbid(unsafe_code)]

use roxmltree::{Document, Node, ParsingOptions};

use crate::package::WML_NS as W;

pub const MAX_XML_BYTES: usize = 1024 * 1024;
/// Count the root and self-closing leaves.
pub const MAX_XML_DEPTH: usize = 32;
const MAX_NODES: u32 = 16_384;
const MAX_ATTRIBUTES: usize = 8_192;
const MAX_ATTRIBUTE_BYTES: usize = 1024;
const XML_S: [char; 4] = [' ', '\t', '\r', '\n'];
const MC: &str = "http://schemas.openxmlformats.org/markup-compatibility/2006";

pub const MIN_ZOOM_PERCENT: u32 = 10;
pub const MAX_ZOOM_PERCENT: u32 = 500;
/// Word's maximum page width in twentieths of a point.
pub const MAX_TAB_STOP_TWIPS: u32 = 31_680;
pub const MIN_SPIN_COUNT: u32 = 100_000;
pub const MAX_SPIN_COUNT: u32 = 1_000_000;

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct Report {
    pub zoom_percent: Option<u32>,
    pub default_tab_stop_twips: Option<u32>,
    /// Presence of writeProtection, including recommendation-only settings.
    pub write_protection: bool,
    pub document_protection_enforced: bool,
    pub read_only_recommended: bool,
    pub track_revisions: bool,
}

/// Fixed categories only. Parser diagnostics can contain private data.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    XmlLimit,
    InvalidXml,
    InvalidMarkup,
    AttachedTemplate,
    MailMerge,
    InvalidProtection,
    InvalidZoom,
    InvalidTabStop,
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "DOCX settings part refused ({self:?})")
    }
}

impl std::error::Error for Error {}

type Result<T> = std::result::Result<T, Error>;

/// Validate a complete settings part. Absent layout values stay unspecified.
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
    read_settings(doc.root_element())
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

// roxmltree 0.21 recognizes only a literal space after "<?xml". Consume
// exactly one leading UTF-8 declaration using XML 1.0 S throughout.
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

// Include namespace declarations and reject literal whitespace that the
// parser would normalize to spaces before we inspect decoded values.
fn check_header(mut header: &str) -> Result<()> {
    if header.len() > 16_384 {
        return Err(Error::XmlLimit);
    }
    let mut remaining = 64usize;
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

// Bound parser reservations and recursive descent. Consume each opener
// before searching for its end so the delimiters cannot overlap.
fn preflight(xml: &str) -> Result<&str> {
    if xml.len() > MAX_XML_BYTES
        || xml.matches('<').count() > MAX_NODES as usize
        || xml.matches('=').count() > MAX_ATTRIBUTES
        || xml.matches("xmlns").count() > 128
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
        check_header(header)?;
        rest = tag
            .strip_prefix(header)
            .and_then(|s| s.strip_prefix('>'))
            .ok_or(Error::InvalidXml)?;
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
    if !root.has_tag_name((W, "settings")) {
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
        // ancestors includes this node, but the document root is synthetic.
        if node.ancestors().filter(Node::is_element).count() > MAX_XML_DEPTH {
            return Err(Error::XmlLimit);
        }
        if node.tag_name().namespace() != Some(W) {
            return Err(Error::InvalidMarkup);
        }
        match node.tag_name().name() {
            "attachedTemplate" | "linkStyles" => return Err(Error::AttachedTemplate),
            "mailMerge" | "dataSource" | "headerSource" | "odso" | "connectString" | "query" => {
                return Err(Error::MailMerge)
            }
            _ => {}
        }
        check_attributes(node, root)?;
    }
    Ok(())
}

fn check_attributes(node: Node<'_, '_>, root: Node<'_, '_>) -> Result<()> {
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
        if attr.value().chars().any(forbidden) {
            return Err(Error::InvalidMarkup);
        }
        if node == root && attr.namespace() == Some(MC) && attr.name() == "Ignorable" {
            if attr.value().trim().is_empty() {
                return Err(Error::InvalidMarkup);
            }
            for prefix in attr.value().split_ascii_whitespace() {
                if matches!(root.lookup_namespace_uri(Some(prefix)), None | Some(W | MC)) {
                    return Err(Error::InvalidMarkup);
                }
            }
        } else if node == root || attr.namespace() != Some(W) {
            return Err(Error::InvalidMarkup);
        }
    }
    Ok(())
}

fn decimal(value: &str, min: u32, max: u32, error: Error) -> Result<u32> {
    if !value.bytes().all(|b| b.is_ascii_digit()) {
        return Err(error);
    }
    value
        .parse::<u32>()
        .ok()
        .filter(|n| (min..=max).contains(n))
        .ok_or(error)
}

fn on_off(value: &str) -> Result<bool> {
    match value {
        "1" | "on" | "true" => Ok(true),
        "0" | "off" | "false" => Ok(false),
        _ => Err(Error::InvalidMarkup),
    }
}

fn flag(node: Node<'_, '_>) -> Result<bool> {
    let value = node.attribute((W, "val"));
    if node.attributes().len() != usize::from(value.is_some()) {
        return Err(Error::InvalidMarkup);
    }
    value.map_or(Ok(true), on_off)
}

fn read_settings(root: Node<'_, '_>) -> Result<Report> {
    let mut report = Report::default();
    // All supported settings are singleton leaves. The allowlist bounds the set.
    let mut seen = std::collections::BTreeSet::new();
    for node in root.children().filter(Node::is_element) {
        let name = node.tag_name().name();
        if !seen.insert(name) || node.children().any(|n| n.is_element()) {
            return Err(Error::InvalidMarkup);
        }
        let val = node.attribute((W, "val"));
        match name {
            "zoom" => {
                if node
                    .attributes()
                    .any(|a| !matches!(a.name(), "val" | "percent"))
                    || !matches!(
                        val,
                        None | Some("none" | "fullPage" | "bestFit" | "textFit")
                    )
                {
                    return Err(Error::InvalidZoom);
                }
                report.zoom_percent = Some(decimal(
                    node.attribute((W, "percent")).ok_or(Error::InvalidZoom)?,
                    MIN_ZOOM_PERCENT,
                    MAX_ZOOM_PERCENT,
                    Error::InvalidZoom,
                )?);
            }
            "defaultTabStop" => {
                if node.attributes().len() != 1 {
                    return Err(Error::InvalidTabStop);
                }
                report.default_tab_stop_twips = Some(decimal(
                    val.ok_or(Error::InvalidTabStop)?,
                    1,
                    MAX_TAB_STOP_TWIPS,
                    Error::InvalidTabStop,
                )?);
            }
            "writeProtection" | "documentProtection" => protection(node, &mut report)?,
            "trackRevisions" => report.track_revisions = flag(node)?,
            "readOnlyRecommended" => report.read_only_recommended |= flag(node)?,
            "view"
                if node.attributes().len() == 1
                    && matches!(
                        val,
                        Some("none" | "print" | "outline" | "masterPages" | "normal" | "web")
                    ) => {}
            "evenAndOddHeaders"
            | "mirrorMargins"
            | "displayBackgroundShape"
            | "doNotTrackMoves"
            | "doNotTrackFormatting"
            | "doNotUseMarginsForDrawingGridOrigin"
            | "doNotCompressPictures"
            | "autoHyphenation"
            | "hideSpellingErrors"
            | "hideGrammaticalErrors"
            | "printFormsData"
            | "printFractionalCharacterWidth" => {
                flag(node)?;
            }
            "updateFields" if !flag(node)? => {}
            _ => return Err(Error::InvalidMarkup),
        }
    }
    Ok(report)
}

// Keep the named and numeric algorithm vocabularies disjoint. Any attribute
// outside the non-password settings requires a complete, supported verifier.
fn protection(node: Node<'_, '_>, report: &mut Report) -> Result<()> {
    let write = node.has_tag_name((W, "writeProtection"));
    let named = node.has_attribute((W, "algorithmName"));
    let mut has_verifier = false;
    let mut enforced = true;
    for attr in node.attributes() {
        let value = attr.value();
        match attr.name() {
            "recommended" if write => report.read_only_recommended |= on_off(value)?,
            "enforcement" if !write => enforced = on_off(value)?,
            "formatting" if !write => {
                on_off(value)?;
            }
            "edit"
                if !write
                    && matches!(
                        value,
                        "none" | "readOnly" | "comments" | "trackedChanges" | "forms"
                    ) => {}
            "algorithmName" | "hashValue" | "saltValue" | "spinCount" if named => {
                has_verifier = true
            }
            "cryptAlgorithmSid" | "hash" | "salt" | "cryptSpinCount" if !named => {
                has_verifier = true
            }
            "cryptProviderType" if !named && value == "rsaAES" => has_verifier = true,
            "cryptAlgorithmClass" if !named && value == "hash" => has_verifier = true,
            "cryptAlgorithmType" if !named && value == "typeAny" => has_verifier = true,
            _ => return Err(Error::InvalidProtection),
        }
    }
    if has_verifier {
        let required = |name| node.attribute((W, name)).ok_or(Error::InvalidProtection);
        let (algorithm, hash, salt, spins) = if named {
            ("algorithmName", "hashValue", "saltValue", "spinCount")
        } else {
            ("cryptAlgorithmSid", "hash", "salt", "cryptSpinCount")
        };
        let digest_bytes = match (named, required(algorithm)?) {
            (true, "SHA-256") | (false, "12") => 32,
            (true, "SHA-384") | (false, "13") => 48,
            (true, "SHA-512") | (false, "14") => 64,
            _ => return Err(Error::InvalidProtection),
        };
        decimal(
            required(spins)?,
            MIN_SPIN_COUNT,
            MAX_SPIN_COUNT,
            Error::InvalidProtection,
        )?;
        if !base64_shape(required(hash)?, digest_bytes) || !base64_shape(required(salt)?, 16) {
            return Err(Error::InvalidProtection);
        }
    }
    if write {
        report.write_protection = true;
    } else {
        report.document_protection_enforced = enforced;
    }
    Ok(())
}

// Check canonical Base64 lengths, alphabet and unused bits without allocating
// or retaining a decoded salt or digest.
fn base64_shape(value: &str, bytes: usize) -> bool {
    let data = value.trim_end_matches('=');
    let padding_ok = match bytes {
        16 => value.len() == 24 && data.len() == 22 && data.ends_with(['A', 'Q', 'g', 'w']),
        32 => {
            value.len() == 44
                && data.len() == 43
                && data.ends_with([
                    'A', 'E', 'I', 'M', 'Q', 'U', 'Y', 'c', 'g', 'k', 'o', 's', 'w', '0', '4', '8',
                ])
        }
        48 => value.len() == 64 && data.len() == 64,
        64 => value.len() == 88 && data.len() == 86 && data.ends_with(['A', 'Q', 'g', 'w']),
        _ => false,
    };
    padding_ok
        && data
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/'))
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;
    use proptest::test_runner::RngSeed;

    fn settings(body: &str) -> String {
        format!("<w:settings xmlns:w='{W}' xmlns:r='http://schemas.openxmlformats.org/officeDocument/2006/relationships'>{body}</w:settings>")
    }

    #[test]
    fn accepts_only_explicit_values_and_resolves_prefixes() {
        assert_eq!(validate(&settings("")), Ok(Report::default()));
        let xml = format!(
            "<settings xmlns='{W}' xmlns:x='{W}' xmlns:mc='{MC}' xmlns:ext='urn:extension' mc:Ignorable='ext'>
                <view x:val='print'/><zoom x:val='bestFit' x:percent='1&#48;0'/>
                <defaultTabStop x:val='420'/><evenAndOddHeaders/>
                <writeProtection x:recommended='on'/><readOnlyRecommended x:val='0'/>
                <documentProtection x:edit='readOnly' x:enforcement='false'/>
                <trackRevisions/><updateFields x:val='off'/>
             </settings>"
        );
        assert_eq!(
            validate(&xml),
            Ok(Report {
                zoom_percent: Some(100),
                default_tab_stop_twips: Some(420),
                write_protection: true,
                document_protection_enforced: false,
                read_only_recommended: true,
                track_revisions: true,
            })
        );
    }

    #[test]
    fn refuses_templates_and_merge_sources_even_if_nested_or_unresolved() {
        for body in [
            "<w:attachedTemplate r:id='rId1'/>",
            "<w:attachedTemplate w:val='file:///privateTemplate'/>",
            "<w:linkStyles/>",
            "<w:compat><w:attachedTemplate/></w:compat>",
        ] {
            assert_eq!(validate(&settings(body)), Err(Error::AttachedTemplate));
        }
        for body in [
            "<w:mailMerge/>",
            "<w:mailMerge><w:dataSource r:id='rId2'/></w:mailMerge>",
            "<w:mailMerge><w:connectString w:val='https://example.invalid/merge'/></w:mailMerge>",
            "<w:headerSource r:id='rId3'/>",
            "<w:odso><w:src r:id='rId4'/></w:odso>",
            "<w:query w:val='privateQuery'/>",
        ] {
            assert_eq!(validate(&settings(body)), Err(Error::MailMerge));
        }
    }

    #[test]
    fn no_namespace_or_structure_bypasses() {
        for body in [
            "<w:zoom percent='100'/>",
            "<w:zoom r:percent='100'/>",
            "<w:zoom w:percent='100' r:id='rId1'/>",
            "<w:attachedTemplate xmlns:w='urn:fake'/>",
            "<w:settings/>",
            "<w:unknown/>",
            "<w:updateFields/>",
            "<w:trackRevisions w:val='yes'/>",
            "<w:trackRevisions><w:zoom w:percent='100'/></w:trackRevisions>",
            "<w:zoom w:percent='100'/><w:zoom w:percent='90'/>",
            "<w:defaultTabStop w:val='420'/><w:defaultTabStop w:val='420'/>",
            "<w:writeProtection/><w:writeProtection/>",
            "<w:trackRevisions w:val='on' w:val='off'/>",
            "privateText",
            "<![CDATA[privateText]]>",
        ] {
            assert!(validate(&settings(body)).is_err());
        }
        for xml in [
            "<settings/>".to_owned(),
            format!("<w:document xmlns:w='{W}'/>"),
            format!("<w:settings xmlns:w='{W}' xmlns:mc='{MC}' mc:Ignorable='w'/>"),
            format!("<w:settings xmlns:w='{W}' xmlns:mc='{MC}'><mc:AlternateContent><mc:Fallback><w:mailMerge/></mc:Fallback></mc:AlternateContent></w:settings>"),
        ] {
            assert!(validate(&xml).is_err());
        }
    }

    #[test]
    fn rejects_malformed_and_out_of_range_layout() {
        for value in [
            "",
            "0",
            "-1",
            "+100",
            "100%",
            "1.5",
            " 100",
            "100 ",
            "4294967296",
            "1&#x9;0",
        ] {
            for (tag, attr) in [("zoom", "percent"), ("defaultTabStop", "val")] {
                assert!(validate(&settings(&format!("<w:{tag} w:{attr}='{value}'/>"))).is_err());
            }
        }
        for zoom in [
            "",
            "w:percent='9'",
            "w:percent='501'",
            "w:val='bestFit'",
            "w:val='fit' w:percent='100'",
        ] {
            assert_eq!(
                validate(&settings(&format!("<w:zoom {zoom}/>"))),
                Err(Error::InvalidZoom)
            );
        }
        for tab in ["", "w:val='31681'", "w:val='720' w:percent='10'"] {
            assert_eq!(
                validate(&settings(&format!("<w:defaultTabStop {tab}/>"))),
                Err(Error::InvalidTabStop)
            );
        }
        for (zoom, tab) in [(10, 1), (500, 31680)] {
            let xml = settings(&format!(
                "<w:zoom w:percent='{zoom}'/><w:defaultTabStop w:val='{tab}'/>"
            ));
            assert_eq!(
                validate(&xml),
                Ok(Report {
                    zoom_percent: Some(zoom),
                    default_tab_stop_twips: Some(tab),
                    ..Report::default()
                })
            );
        }
    }

    fn named_verifier() -> String {
        format!(
            "w:algorithmName='SHA-512' w:spinCount='100000' w:saltValue='{}==' w:hashValue='{}=='",
            "Q".repeat(22),
            "g".repeat(86)
        )
    }

    #[test]
    fn accepts_only_complete_sha2_verifiers_or_passwordless_flags() -> Result<()> {
        let named = named_verifier();
        let numeric = format!("w:cryptProviderType='rsaAES' w:cryptAlgorithmClass='hash' w:cryptAlgorithmType='typeAny'
            w:cryptAlgorithmSid='12' w:cryptSpinCount='1000000' w:salt='{}==' w:hash='{}='",
            "Q".repeat(22), "E".repeat(43));
        for attrs in [
            String::new(),
            named,
            numeric.clone(),
            numeric
                .replace("Sid='12'", "Sid='13'")
                .replace(&("E".repeat(43) + "="), &"Q".repeat(64)),
        ] {
            let report = validate(&settings(&format!(
                "<w:writeProtection {attrs}/><w:documentProtection w:edit='readOnly' {attrs}/>"
            )))?;
            assert!(report.write_protection && report.document_protection_enforced);
        }
        Ok(())
    }

    #[test]
    fn weak_mixed_and_partial_passwords_fail_even_when_disabled() {
        let named = named_verifier();
        for attrs in [
            "w:password='ABCD'".to_owned(),
            "w:hash='ABCD'".to_owned(),
            "w:cryptAlgorithmSid='4' w:cryptSpinCount='100000' w:hash='ABCD' w:salt='ABCD'"
                .to_owned(),
            named.replace("SHA-512", "SHA-1"),
            named.replace("100000", "99999"),
            named.replace("100000", "1000001"),
            named.replace("w:spinCount='100000'", ""),
            named.replace("hashValue", "hash"),
            named.replace("Q==", "B=="),
            named.replace("g==", "!=="),
            named.replace("SHA-512", "SHA-256"),
            format!("{named} w:password='ABCD'"),
            format!("{named} w:cryptAlgorithmSid='14'"),
        ] {
            for tag in [
                "writeProtection w:recommended='0'",
                "documentProtection w:enforcement='0'",
            ] {
                assert_eq!(
                    validate(&settings(&format!("<w:{tag} {attrs}/>"))),
                    Err(Error::InvalidProtection)
                );
            }
        }
    }

    #[test]
    fn only_leading_xml_10_declaration_with_xml_s_is_admitted() {
        for s in [" ", "\t", "\r", "\n", "\r\n\t "] {
            for bom in ["", "\u{feff}"] {
                let header = format!(
                    "{bom}<?xml{s}version = '1.0'{s}encoding=\"utf-8\"{s}standalone='yes'?>"
                );
                assert_eq!(validate(&(header + &settings(""))), Ok(Report::default()));
            }
        }
        for bad in [
            "<?xmlversion='1.0'?>",
            "<?xml\u{a0}version='1.0'?>",
            "<?xml version='1.1'?>",
            "<?xml version='1.0'encoding='UTF-8'?>",
            "<?xml version='1.0' encoding='utf-16'?>",
            " <?xml version='1.0'?>",
            "<?xml version='1.0'?><?xml version='1.0'?>",
            "<?xml-stylesheet href='privateTemplate'?>",
            "<?pi?>",
            "<!DOCTYPE settings [<!ENTITY ext SYSTEM 'file:///privateTemplate'>]>",
        ] {
            assert_eq!(
                validate(&format!("{bad}{}", settings(""))),
                Err(Error::InvalidXml)
            );
        }
        assert!(validate(&settings("<?pi?>")).is_err());
        assert!(validate(&(settings("") + "<?pi?>")).is_err());
    }

    #[test]
    fn overlapping_delimiters_cannot_hide_nesting() {
        for incomplete in ["<!-->", "<!--->", "<?>", "<![CDATA[>"] {
            assert_eq!(preflight(&settings(incomplete)), Err(Error::InvalidXml));
        }
        assert!(validate(&settings("<!-->--><!--->--><![CDATA[ \t]]>")).is_ok());
        let open = "<w:x>".repeat(MAX_XML_DEPTH / 2);
        let close = "</w:x>".repeat(MAX_XML_DEPTH / 2);
        for (begin, end) in [("<!-->", "-->"), ("<![CDATA[", "]]>")] {
            let xml = settings(&format!(
                "{open}{begin}{close}{end}{open}{close}{begin}{open}{end}{close}"
            ));
            assert_eq!(preflight(&xml), Err(Error::XmlLimit));
            assert_eq!(validate(&xml), Err(Error::XmlLimit));
        }
    }

    #[test]
    fn scanner_and_tree_count_the_root_and_empty_leaf_independently() {
        for (depth, expected) in [
            (MAX_XML_DEPTH, Ok(())),
            (MAX_XML_DEPTH + 1, Err(Error::XmlLimit)),
        ] {
            let xml = settings(&format!(
                "{}<w:x/>{}",
                "<w:x w:val='>'><!-- </w:x> -->".repeat(depth - 2),
                "</w:x>".repeat(depth - 2)
            ));
            assert_eq!(preflight(&xml).map(|_| ()), expected);
            assert_eq!(check_nodes(&Document::parse(&xml).unwrap()), expected);
        }
    }

    #[test]
    fn rejects_literal_and_decoded_invisibles() {
        for c in [
            '\t',
            '\n',
            '\r',
            '\u{ad}',
            '\u{34f}',
            '\u{61c}',
            '\u{180e}',
            '\u{200b}',
            '\u{2028}',
            '\u{2029}',
            '\u{202e}',
            '\u{2066}',
            '\u{feff}',
            '\u{e0001}',
            '\u{e007f}',
        ] {
            for separator in [c.to_string(), format!("&#x{:x};", c as u32)] {
                let xml = format!("<w:settings xmlns:w='{W}' xmlns:mc='{MC}' xmlns:x='urn:x' xmlns:y='urn:y' mc:Ignorable='x{separator}y'/>");
                assert!(validate(&xml).is_err());
            }
        }
    }

    #[test]
    fn bounds_work_and_never_exposes_input_in_errors() {
        for xml in [
            " ".repeat(MAX_XML_BYTES + 1),
            "<".repeat(MAX_NODES as usize + 1),
            "=".repeat(MAX_ATTRIBUTES + 1),
            settings(&format!(
                "<w:zoom w:percent='{}'/>",
                "1".repeat(MAX_ATTRIBUTE_BYTES + 1)
            )),
            settings(&format!("<w:zoom {}/>", "w:a='>' ".repeat(65))),
        ] {
            assert_eq!(validate(&xml), Err(Error::XmlLimit));
        }
        for xml in [
            settings("<w:privateText>"),
            settings("&privateText;"),
            settings("<w:attachedTemplate w:val='file:///privateText'/>"),
            settings("<w:writeProtection w:password='privateText'/>"),
            settings("<w:mailMerge><w:query w:val='privateText'/></w:mailMerge>"),
        ] {
            let error = validate(&xml).unwrap_err();
            let message = format!("{error:?} {error}");
            assert!(!message.contains("privateText") && !message.contains("file:"));
            assert!(std::error::Error::source(&error).is_none());
        }
    }

    #[test]
    fn refuses_duplicate_xml_and_prefixed_xmlns_and_invalid_char_refs() {
        for (bad, expected) in [
            (
                format!("<w:settings xmlns:w='{W}' xmlns:xml='http://www.w3.org/XML/1998/namespace' xmlns:xml='http://www.w3.org/XML/1998/namespace'/>"),
                Error::InvalidXml,
            ),
            (
                format!("<w:settings xmlns:w='{W}' w:xmlns='urn:spoof'/>"),
                Error::InvalidXml,
            ),
            (
                settings("<w:zoom w:percent='100' w:xmlns='urn:spoof'/>"),
                Error::InvalidXml,
            ),
            (
                settings("<w:defaultTabStop w:val='&#xd800;'/>"),
                Error::InvalidMarkup,
            ),
            (
                settings("<w:defaultTabStop w:val='&#x110000;'/>"),
                Error::InvalidMarkup,
            ),
            (
                format!("<w:settings xmlns:w='{W}' xmlns:x=''/>"),
                Error::InvalidMarkup,
            ),
            (
                format!("<w:settings xmlns:w='{W}' xmlns=''/>"),
                Error::InvalidMarkup,
            ),
            (
                format!("<w:settings xmlns:w='{W}' xmlns:xmlns='urn:spoof'/>"),
                Error::InvalidXml,
            ),
            (settings("<!-- \u{202e}hidden -->"), Error::InvalidXml),
        ] {
            assert_eq!(validate(&bad), Err(expected), "{bad}");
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
        fn numeric_settings_are_never_clamped(zoom in 0u32..600, tab in 0u32..40000) {
            let xml = settings(&format!("<w:zoom w:percent='{zoom}'/><w:defaultTabStop w:val='{tab}'/>"));
            let result = validate(&xml);
            if (10..=500).contains(&zoom) && (1..=31_680).contains(&tab) {
                prop_assert_eq!(result, Ok(Report {
                    zoom_percent: Some(zoom), default_tab_stop_twips: Some(tab), ..Report::default()
                }));
            } else {
                prop_assert!(result.is_err());
            }
        }
    }
}
