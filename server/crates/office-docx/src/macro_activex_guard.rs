//! In-memory DOCX manifest preflight. Inspect every ZIP name and every OPC
//! declaration, including relationships outside the main document's graph.
//! Only manifest XML is inflated. Success says nothing about body markup,
//! binary payloads or the safety of opening the original in a native editor.
//! No target is fetched and no package data is returned in diagnostics.
//! Only ordinary OOXML hyperlinks may be external. All other relationships
//! must resolve locally, and alternative format imports are always refused.

#![forbid(unsafe_code)]

use std::collections::BTreeSet;

use roxmltree::{Document, Node, ParsingOptions};

use crate::package::{
    self, CONTENT_TYPES_NS, CONTENT_TYPES_PART, DOCUMENT_PART, NORMAL_DOCUMENT_TYPE,
    OFFICE_DOCUMENT_REL, PACKAGE_RELS_NS, PACKAGE_RELS_PART,
};
use crate::{Limits, OpenError};

const MAX_MANIFEST_BYTES: usize = 1024 * 1024;
const MAX_TOTAL_MANIFEST_BYTES: usize = 4 * MAX_MANIFEST_BYTES;
const RELS_TYPE: &str = "application/vnd.openxmlformats-package.relationships+xml";
const HYPERLINK_REL_TYPES: &[&str] = &[
    "http://schemas.openxmlformats.org/officeDocument/2006/relationships/hyperlink",
    "http://purl.oclc.org/ooxml/officeDocument/relationships/hyperlink",
];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    InvalidPackage,
    InvalidManifest,
    Limit,
    Vba,
    MacroEnabled,
    ActiveX,
    EmbeddedObject,
    ExternalTemplate,
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "DOCX manifest refused ({self:?})")
    }
}

impl std::error::Error for Error {}

type Result<T> = std::result::Result<T, Error>;

fn package_error(error: OpenError) -> Error {
    match error {
        OpenError::PackageTooLarge { .. }
        | OpenError::TooManyEntries { .. }
        | OpenError::TotalUncompressedTooLarge { .. }
        | OpenError::PartTooLarge { .. } => Error::Limit,
        _ => Error::InvalidPackage,
    }
}

/// Apply the default [Limits] to the archive and a separate 1 MiB per part,
/// 4 MiB combined budget to the content types and relationship XML.
/// Refuse on the first violation, without a partial verdict.
pub fn inspect(bytes: &[u8]) -> Result<()> {
    let limits = Limits::default();
    let mut archive = package::open_archive(bytes, &limits).map_err(package_error)?;
    if archive.offset() != 0 || archive.validate_header_consistency().is_err() {
        return Err(Error::InvalidPackage);
    }

    let mut remaining = limits.max_total_uncompressed_bytes;
    let mut names = BTreeSet::new();
    let mut manifests = Vec::new();
    for index in 0..archive.len() {
        let entry = archive
            .by_index_raw(index)
            .map_err(|_| Error::InvalidPackage)?;
        let name = entry.name().map_err(|_| Error::InvalidPackage)?;
        if !entry.is_file() || entry.encrypted() || name.as_bytes() != entry.name_raw() {
            return Err(Error::InvalidPackage);
        }
        let size = usize::try_from(entry.size()).map_err(|_| Error::Limit)?;
        remaining = remaining.checked_sub(size).ok_or(Error::Limit)?;
        let lower = part_name(&name)?;
        if name == CONTENT_TYPES_PART || lower.ends_with(".rels") {
            if size > MAX_MANIFEST_BYTES {
                return Err(Error::Limit);
            }
            manifests.push((name.into_owned(), size));
        } else if lower.eq_ignore_ascii_case(CONTENT_TYPES_PART)
            || lower.split('/').any(|segment| segment == "_rels")
        {
            return Err(Error::InvalidManifest);
        }
        if !names.insert(lower) {
            return Err(Error::InvalidPackage);
        }
    }
    if !names.contains(&CONTENT_TYPES_PART.to_ascii_lowercase())
        || !names.contains(PACKAGE_RELS_PART)
        || !names.contains(DOCUMENT_PART)
    {
        return Err(Error::InvalidPackage);
    }

    let mut budget = package::DecompressionBudget::new(MAX_TOTAL_MANIFEST_BYTES);
    for (part, size) in manifests {
        let data = budget
            .read_part(&mut archive, &part, size)
            .map_err(package_error)?
            .filter(|data| data.len() == size)
            .ok_or(Error::InvalidPackage)?;
        let xml = std::str::from_utf8(&data).map_err(|_| Error::InvalidManifest)?;
        let doc = parse(xml)?;
        if part == CONTENT_TYPES_PART {
            content_types(doc.root_element(), &names)?;
        } else {
            relationships(&part, doc.root_element(), &names)?;
        }
    }
    Ok(())
}

// Reject URI aliases instead of decoding a name differently from the ZIP reader.
fn part_name(name: &str) -> Result<String> {
    if name.len() > 512
        || name.contains(['\\', ':', '?', '#', '%'])
        || name.chars().any(|c| c.is_control() || c.is_whitespace())
        || name.split('/').any(|s| s.is_empty() || s.ends_with('.'))
    {
        return Err(Error::InvalidPackage);
    }
    let lower = name.to_ascii_lowercase();
    check_active(&lower)?;
    Ok(lower)
}

// Check independent signals. An innocuous part name cannot override a VBA
// declaration, and an unused part must not depend on having a relationship.
fn check_active(lower: &str) -> Result<()> {
    if package::vba_part(lower) || lower.contains(".vba") {
        return Err(Error::Vba);
    }
    if lower.contains("macroenabled") || lower.ends_with(".docm") || lower.ends_with(".dotm") {
        return Err(Error::MacroEnabled);
    }
    if lower.contains("activex") || lower.ends_with("/control") {
        return Err(Error::ActiveX);
    }
    if lower.contains("oleobject")
        || lower.split('/').any(|s| s == "embeddings")
        || lower.ends_with("/package")
        || lower.ends_with("/afchunk")
    {
        return Err(Error::EmbeddedObject);
    }
    Ok(())
}

// Bound recursion before roxmltree parses the document. OPC manifests have
// only a root and its declarations. Exclude comments, CDATA, DTDs and PIs
// that could contain literal angle brackets and obscure the nesting count.
fn check_xml_limits(xml: &str) -> Result<()> {
    if xml.matches("xmlns").count() > 32 {
        return Err(Error::Limit);
    }
    let mut depth = 0usize;
    for fragment in xml.split('<').skip(1) {
        if fragment.starts_with('!') {
            return Err(Error::InvalidManifest);
        }
        if fragment.starts_with('?') {
            if !fragment.starts_with("?xml") || !fragment.contains("?>") {
                return Err(Error::InvalidManifest);
            }
            continue;
        }
        let header = crate::model::tag_header(fragment).ok_or(Error::InvalidManifest)?;
        if header.len() > 16_384 || header.matches('=').count() > 64 {
            return Err(Error::Limit);
        }
        if header.starts_with('/') {
            depth = depth.checked_sub(1).ok_or(Error::InvalidManifest)?;
        } else if depth >= 2 {
            return Err(Error::InvalidManifest);
        } else if !header.ends_with('/') {
            depth = depth.checked_add(1).ok_or(Error::Limit)?;
        }
    }
    Ok(())
}

fn parse(xml: &str) -> Result<Document<'_>> {
    check_xml_limits(xml)?;
    let doc = Document::parse_with_options(
        xml,
        ParsingOptions {
            allow_dtd: false,
            nodes_limit: 16_384,
            ..Default::default()
        },
    )
    .map_err(|_| Error::InvalidManifest)?;
    if doc.root_element().attributes().len() != 0
        || doc.descendants().any(|n| {
            n.is_pi()
                || (n.is_text() && n.text().is_some_and(|s| !s.trim().is_empty()))
                || n.attributes()
                    .any(|a| a.namespace().is_some() || a.value().len() > 4096)
        })
    {
        return Err(Error::InvalidManifest);
    }
    Ok(doc)
}

fn required<'a>(node: Node<'a, '_>, key: &str) -> Result<&'a str> {
    node.attribute(key)
        .filter(|s| !s.is_empty() && !s.chars().any(|c| c.is_control() || c.is_whitespace()))
        .ok_or(Error::InvalidManifest)
}

fn valid_mime(mime: &str) -> bool {
    let Some((top, sub)) = mime.split_once('/') else {
        return false;
    };
    [top, sub].into_iter().all(|token| {
        !token.is_empty()
            && token
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b".+-_".contains(&b))
    })
}

fn content_types(root: Node<'_, '_>, names: &BTreeSet<String>) -> Result<()> {
    if !root.has_tag_name((CONTENT_TYPES_NS, "Types")) {
        return Err(Error::InvalidManifest);
    }
    let mut defaults = BTreeSet::new();
    let mut overrides = BTreeSet::new();
    for child in root.children().filter(Node::is_element) {
        let mime = required(child, "ContentType")?.to_ascii_lowercase();
        check_active(&mime)?;
        if child.attributes().len() != 2 || !valid_mime(&mime) {
            return Err(Error::InvalidManifest);
        }
        let is_rels = if child.has_tag_name((CONTENT_TYPES_NS, "Default")) {
            let ext = required(child, "Extension")?.to_ascii_lowercase();
            if matches!(ext.as_str(), "docm" | "dotm") {
                return Err(Error::MacroEnabled);
            }
            let rels = ext == "rels";
            if !ext.bytes().all(|b| b.is_ascii_alphanumeric()) || !defaults.insert(ext) {
                return Err(Error::InvalidManifest);
            }
            rels
        } else if child.has_tag_name((CONTENT_TYPES_NS, "Override")) {
            let part = required(child, "PartName")?
                .strip_prefix('/')
                .ok_or(Error::InvalidManifest)?;
            let key = part_name(part).map_err(|err| match err {
                Error::InvalidPackage => Error::InvalidManifest,
                other => other,
            })?;
            let rels = key.ends_with(".rels");
            if (key == DOCUMENT_PART && mime != NORMAL_DOCUMENT_TYPE) || !overrides.insert(key) {
                return Err(Error::InvalidManifest);
            }
            rels
        } else {
            return Err(Error::InvalidManifest);
        };
        if is_rels != (mime == RELS_TYPE) {
            return Err(Error::InvalidManifest);
        }
    }
    if !overrides.contains(DOCUMENT_PART)
        || names.iter().any(|name| {
            !name.eq_ignore_ascii_case(CONTENT_TYPES_PART)
                && !overrides.contains(name)
                && !name
                    .rsplit_once('.')
                    .is_some_and(|(_, ext)| defaults.contains(ext))
        })
    {
        return Err(Error::InvalidManifest);
    }
    Ok(())
}

fn relationships(part: &str, root: Node<'_, '_>, names: &BTreeSet<String>) -> Result<()> {
    if !root.has_tag_name((PACKAGE_RELS_NS, "Relationships")) {
        return Err(Error::InvalidManifest);
    }
    let (dir, file) = package::relationship_source(part).ok_or(Error::InvalidManifest)?;
    let mut ids = BTreeSet::new();
    let mut main = false;
    for rel in root.children().filter(Node::is_element) {
        let id = required(rel, "Id")?;
        let ty = required(rel, "Type")?;
        let target = required(rel, "Target")?;
        let mode = rel.attribute("TargetMode");
        let expected_attributes = if mode.is_some() { 4 } else { 3 };
        if !rel.has_tag_name((PACKAGE_RELS_NS, "Relationship"))
            || rel.attributes().len() != expected_attributes
            || !ids.insert(id)
            || !ty.contains(':')
            || ty.contains('%')
        {
            return Err(Error::InvalidManifest);
        }
        let lower = ty.to_ascii_lowercase();
        check_active(&lower)?;
        let external = mode.is_some_and(|m| m.eq_ignore_ascii_case("External"));
        if !external && mode.is_some_and(|m| !m.eq_ignore_ascii_case("Internal")) {
            return Err(Error::InvalidManifest);
        }
        // A missing or misleading TargetMode cannot turn a URL or UNC path
        // into an internal template. Require a resolved package member.
        let local = if external || target.starts_with("//") || target.contains(['%', '?']) {
            None
        } else {
            package::resolve_relationship_target(part, target)
                .map(|s| s.to_ascii_lowercase())
                .filter(|key| names.contains(key))
        };
        if local.is_none() {
            if lower.contains("attachedtemplate") {
                return Err(Error::ExternalTemplate);
            }
            if !external || !HYPERLINK_REL_TYPES.contains(&ty) {
                return Err(Error::InvalidManifest);
            }
        }
        if ty.eq_ignore_ascii_case(OFFICE_DOCUMENT_REL) {
            if part != PACKAGE_RELS_PART || main || local.as_deref() != Some(DOCUMENT_PART) {
                return Err(Error::InvalidManifest);
            }
            main = true;
        }
    }
    if part == PACKAGE_RELS_PART {
        if !main {
            return Err(Error::InvalidManifest);
        }
    } else {
        let source = if dir.is_empty() {
            file.to_owned()
        } else {
            format!("{dir}/{file}")
        };
        if !names.contains(&source.to_ascii_lowercase()) {
            return Err(Error::InvalidManifest);
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;
    use proptest::test_runner::RngSeed;
    use std::io::{Cursor, Write};
    use zip::write::SimpleFileOptions;
    use zip::ZipWriter;

    const SETTINGS_RELS: &str = "word/_rels/settings.xml.rels";
    const TRANSITIONAL: &str =
        "http://schemas.openxmlformats.org/officeDocument/2006/relationships";
    const STRICT: &str = "http://purl.oclc.org/ooxml/officeDocument/relationships";

    fn types(extra: &str) -> String {
        format!(
            r#"<?xml version="1.0" encoding="UTF-8"?>
            <Types xmlns="{CONTENT_TYPES_NS}">
                <Default Extension="rels" ContentType="{RELS_TYPE}"/>
                <Default Extension="xml" ContentType="application/xml"/>
                <Override PartName="/word/document.xml" ContentType="{NORMAL_DOCUMENT_TYPE}"/>
                {extra}
            </Types>"#
        )
    }

    fn rels(inner: &str) -> String {
        format!(r#"<Relationships xmlns="{PACKAGE_RELS_NS}">{inner}</Relationships>"#)
    }

    fn root_rels() -> String {
        rels(&format!(
            r#"<Relationship Id="main" Type="{OFFICE_DOCUMENT_REL}" Target="word/document.xml"/>"#
        ))
    }

    fn package(types: &str, root: &str, extra: &[(&str, &str)]) -> Vec<u8> {
        let mut writer = ZipWriter::new(Cursor::new(Vec::new()));
        let parts = [
            (CONTENT_TYPES_PART, types),
            (PACKAGE_RELS_PART, root),
            (
                DOCUMENT_PART,
                "<document>vbaProject.bin and activeX</document>",
            ),
            (package::SETTINGS_PART, "<settings/>"),
        ];
        for (name, text) in parts.into_iter().chain(extra.iter().copied()) {
            writer
                .start_file(name, SimpleFileOptions::default())
                .expect("fixture entry");
            writer.write_all(text.as_bytes()).expect("fixture contents");
        }
        writer.finish().expect("fixture ZIP").into_inner()
    }

    fn scan(extra: &[(&str, &str)]) -> Result<()> {
        inspect(&package(&types(""), &root_rels(), extra))
    }

    #[test]
    fn inert_text_and_local_templates_are_allowed() {
        assert_eq!(scan(&[]), Ok(()));
        let links =
            rels(r#"<Relationship Id="b" Type="urn:test/attachedTemplate" Target="local.xml"/>"#);
        assert_eq!(
            scan(&[(SETTINGS_RELS, &links), ("word/local.xml", "")]),
            Ok(())
        );
    }

    #[test]
    fn only_ooxml_hyperlinks_can_be_external() {
        let external = |ty: &str| {
            let links = rels(&format!(
                r#"<Relationship Id="a" Type="{ty}" TargetMode="External" Target="https://example.invalid/"/>"#
            ));
            scan(&[(package::DOCUMENT_RELS_PART, &links)])
        };
        for ns in [TRANSITIONAL, STRICT] {
            assert_eq!(external(&format!("{ns}/hyperlink")), Ok(()));
            for kind in [
                "frame",
                "subDocument",
                "mailMergeSource",
                "image",
                "Hyperlink",
            ] {
                let ty = format!("{ns}/{kind}");
                assert_eq!(external(&ty), Err(Error::InvalidManifest), "{ty}");
            }
            assert_eq!(
                external(&format!("{ns}/aFChunk")),
                Err(Error::EmbeddedObject)
            );
        }
        assert_eq!(external("urn:test/hyperlink"), Err(Error::InvalidManifest));
    }

    #[test]
    fn internal_afchunk_is_refused_outside_embeddings() {
        for (ext, mime) in [
            ("doc", "application/msword"),
            ("rtf", "application/rtf"),
            ("mht", "message/rfc822"),
            ("html", "text/html"),
            ("bin", "application/octet-stream"),
        ] {
            let manifest = types(&format!(
                r#"<Default Extension="{ext}" ContentType="{mime}"/>"#
            ));
            let part = format!("word/chunk.{ext}");
            for (ns, mode) in [(TRANSITIONAL, ""), (STRICT, r#"TargetMode="Internal""#)] {
                let links = rels(&format!(
                    r#"<Relationship Id="a" Type="{ns}/aFChunk" Target="chunk.{ext}" {mode}/>"#
                ));
                let parts = [(package::DOCUMENT_RELS_PART, links.as_str()), (&part, "")];
                assert_eq!(
                    inspect(&package(&manifest, &root_rels(), &parts)),
                    Err(Error::EmbeddedObject),
                    "{ns} {part}"
                );
            }
        }
    }

    #[test]
    fn unreferenced_parts_are_checked_case_insensitively() {
        for (part, expected) in [
            ("word/vbaProject.bin", Error::Vba),
            ("Word/VbaDATA.Xml", Error::Vba),
            ("word/activeX/activeX1.bin", Error::ActiveX),
            ("custom/AcTIVEX/item.xml", Error::ActiveX),
            ("word/embeddings/item.xlsx", Error::EmbeddedObject),
            ("word/OLEObject1.bin", Error::EmbeddedObject),
            ("word/nested.DoCm", Error::MacroEnabled),
        ] {
            assert_eq!(scan(&[(part, "")]), Err(expected));
        }
    }

    #[test]
    fn malformed_override_paths_are_manifest_errors_without_masking_active_parts() {
        for (path, expected) in [
            ("/word/../item.xml", Error::InvalidManifest),
            ("/word//item.xml", Error::InvalidManifest),
            ("/word/%69tem.xml", Error::InvalidManifest),
            ("/word/activeX/item.xml", Error::ActiveX),
        ] {
            let manifest = types(&format!(
                r#"<Override PartName="{path}" ContentType="application/xml"/>"#
            ));
            assert_eq!(
                inspect(&package(&manifest, &root_rels(), &[])),
                Err(expected)
            );
        }
    }

    #[test]
    fn defaults_overrides_and_main_type_are_independent_signals() {
        let docm = types("").replace(
            NORMAL_DOCUMENT_TYPE,
            "application/vnd.ms-word.document.macroEnabled.main+xml",
        );
        assert_eq!(
            inspect(&package(&docm, &root_rels(), &[])),
            Err(Error::MacroEnabled)
        );
        for (mime, expected) in [
            (
                "application/vnd.ms-word.template.macroEnabledTemplate.main+xml",
                Error::MacroEnabled,
            ),
            ("application/vnd.ms-office.vbaProject", Error::Vba),
            ("application/vnd.ms-word.vbaData+xml", Error::Vba),
            ("application/vnd.ms-office.act&#x69;veX+xml", Error::ActiveX),
            (
                "application/vnd.openxmlformats-officedocument.oleObject",
                Error::EmbeddedObject,
            ),
        ] {
            for decl in [
                format!(r#"<Default Extension="bin" ContentType="{mime}"/>"#),
                format!(r#"<Override PartName="/word/item.xml" ContentType="{mime}"/>"#),
            ] {
                assert_eq!(
                    inspect(&package(&types(&decl), &root_rels(), &[])),
                    Err(expected)
                );
            }
        }
        let hidden = types(
            r#"<Override PartName="/unused/vbaProject.bin" ContentType="application/octet-stream"/>"#,
        );
        assert_eq!(
            inspect(&package(&hidden, &root_rels(), &[])),
            Err(Error::Vba)
        );
    }

    #[test]
    fn active_relationships_are_refused_even_with_innocuous_targets() {
        for (kind, expected) in [
            ("vbaProject", Error::Vba),
            ("wordVbaData", Error::Vba),
            ("activeXControlBinary", Error::ActiveX),
            ("control", Error::ActiveX),
            ("oleObject", Error::EmbeddedObject),
            ("package", Error::EmbeddedObject),
        ] {
            let links = rels(&format!(
                r#"<Relationship Id="x" Type="urn:test/{kind}" Target="document.xml"/>"#
            ));
            assert_eq!(scan(&[(SETTINGS_RELS, &links)]), Err(expected));
        }
    }

    #[test]
    fn external_template_refusal_never_echoes_target_or_entry() {
        for (target, mode) in [
            ("private.dotx", r#"TargetMode="ExTeRnAl""#),
            ("https://example.invalid/private.dotx", ""),
            ("file:///private.dotx", r#"TargetMode="Internal""#),
            ("//example.invalid/private", ""),
            (r"\\example.invalid\private", ""),
            ("missing.xml", ""),
        ] {
            let links = rels(&format!(
                r#"<Relationship Id="private" Type="urn:test/att&#97;chedTEMPLATE" Target="{target}" {mode}/>"#
            ));
            let err = scan(&[("word/_rels/private.xml.rels", &links)]).unwrap_err();
            assert_eq!(err, Error::ExternalTemplate);
            assert!(!format!("{err} {err:?}").contains("private"));
        }
    }

    #[test]
    fn malformed_missing_or_ambiguous_metadata_is_refused() {
        assert_eq!(inspect(b"invalid"), Err(Error::InvalidPackage));
        for part in [
            "word/../item.xml",
            "word//item.xml",
            "word/%76baData.xml",
            "WORD/document.xml",
        ] {
            assert!(scan(&[(part, "")]).is_err());
        }
        let link = r#"<Relationship Id="a" Type="urn:test/styles" Target="document.xml"/>"#;
        for xml in [
            "<Relationships/>".to_owned(),
            format!(
                "<!DOCTYPE Relationships [<!ENTITY x 'hidden'>]>{}",
                rels("")
            ),
            rels("<Relationship/>"),
            rels(&link.repeat(2)),
            rels(&format!("<wrapper>{link}</wrapper>")),
            rels(
                r#"<Relationship Id="a" Type="urn:test/styles" Target="document.xml" TargetMode="unknown"/>"#,
            ),
        ] {
            assert_eq!(scan(&[(SETTINGS_RELS, &xml)]), Err(Error::InvalidManifest));
        }
        assert!(inspect(&package(&types(""), &rels(""), &[])).is_err());
        assert_eq!(
            scan(&[("word/_rels/missing.xml.rels", &rels(""))]),
            Err(Error::InvalidManifest)
        );
        for xml in [
            String::new(),
            types("").replace(NORMAL_DOCUMENT_TYPE, "application/xml"),
            types(r#"<Default Extension="XML" ContentType="text/plain"/>"#),
        ] {
            assert!(inspect(&package(&xml, &root_rels(), &[])).is_err());
        }
    }

    #[test]
    fn nesting_is_bounded_before_recursive_xml_parsing() {
        let deep = rels(&"<x>".repeat(10_000));
        assert_eq!(check_xml_limits(&deep), Err(Error::InvalidManifest));
        assert_eq!(scan(&[(SETTINGS_RELS, &deep)]), Err(Error::InvalidManifest));
        let flat = rels(
            r#"<Relationship Id="a" Type="urn:test/styles" Target="document.xml"></Relationship>"#,
        );
        assert_eq!(scan(&[(SETTINGS_RELS, &flat)]), Ok(()));
    }

    #[test]
    fn entry_and_xml_limits_reject_instead_of_truncating() {
        let names: Vec<_> = (0..Limits::default().max_entries)
            .map(|i| format!("word/item{i}.xml"))
            .collect();
        let mut parts: Vec<_> = names.iter().map(|s| (s.as_str(), "")).collect();
        assert_eq!(scan(&parts), Err(Error::Limit));
        parts.truncate(Limits::default().max_entries - 4);
        assert_eq!(scan(&parts), Ok(()));
        *parts.last_mut().expect("last entry") = ("word/vbaData.xml", "");
        assert_eq!(scan(&parts), Err(Error::Vba));

        let mut xml = rels("");
        xml.push_str(&" ".repeat(MAX_MANIFEST_BYTES - xml.len()));
        assert_eq!(scan(&[(SETTINGS_RELS, &xml)]), Ok(()));
        assert_eq!(
            scan(&[
                (SETTINGS_RELS, &xml),
                ("word/_rels/a.xml.rels", &xml),
                ("word/_rels/b.xml.rels", &xml),
                ("word/_rels/c.xml.rels", &xml),
                ("word/a.xml", ""),
                ("word/b.xml", ""),
                ("word/c.xml", ""),
            ]),
            Err(Error::Limit)
        );
        xml.push(' ');
        assert_eq!(scan(&[(SETTINGS_RELS, &xml)]), Err(Error::Limit));
    }

    proptest! {
        #![proptest_config(ProptestConfig {
            cases: 256,
            max_shrink_iters: 1024,
            failure_persistence: None,
            rng_seed: RngSeed::Fixed(0x444f_4358_4755_4152),
            ..ProptestConfig::default()
        })]

        #[test]
        fn arbitrary_prefixes_cannot_hide_vba(prefix in ".{0,64}") {
            let name = format!("{prefix}/vbaProject.bin");
            prop_assert!(part_name(&name).is_err());
        }
    }
}
