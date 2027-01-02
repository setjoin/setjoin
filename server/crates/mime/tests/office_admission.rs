//! Synthetic OOXML/Office admission fixtures for `P01` (#992). No real user
//! files, credentials, services or original Office applications are used.

use std::io::{Cursor, Write};

use serde_json::Value;
use setjoin_mime::office::{
    assess_office_open, assess_office_open_with_limits, ActiveContentKind, AdmissionOutcome,
    AdmissionReason, ContainerKind, FallbackPath, Integrity, OfficeFamily, OfficePreflightLimits,
    OfficePreflightReport, OfficePreflightRequest, OoxmlVersion, OriginalLocator, PermissionFacts,
    PermissionState, ProtectionKind, PREFLIGHT_CONTRACT,
};
use sha2::{Digest, Sha256};
use zip::write::SimpleFileOptions;
use zip::{CompressionMethod, ZipArchive, ZipWriter};

const WORD_CT: &str =
    "application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml";
const WORD_SETTINGS_CT: &str =
    "application/vnd.openxmlformats-officedocument.wordprocessingml.settings+xml";
const CUSTOM_PROPS_CT: &str = "application/vnd.openxmlformats-officedocument.custom-properties+xml";
const SHEET_CT: &str = "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet.main+xml";
const PPT_CT: &str =
    "application/vnd.openxmlformats-officedocument.presentationml.presentation.main+xml";
const WORKSHEET_CT: &str =
    "application/vnd.openxmlformats-officedocument.spreadsheetml.worksheet+xml";
const CHARTSHEET_CT: &str =
    "application/vnd.openxmlformats-officedocument.spreadsheetml.chartsheet+xml";
const DIALOGSHEET_CT: &str =
    "application/vnd.openxmlformats-officedocument.spreadsheetml.dialogsheet+xml";
const MACROSHEET_CT: &str = "application/vnd.ms-excel.macrosheet+xml";
const WEBEXT_CT: &str = "application/vnd.ms-office.webextension+xml";
const TASKPANE_CT: &str = "application/vnd.ms-office.taskpane+xml";
const CUSTOMUI_CT: &str = "application/vnd.ms-office.customUI14+xml";
const WORD_NS: &str = "http://schemas.openxmlformats.org/wordprocessingml/2006/main";
const WORD_STRICT_NS: &str = "http://purl.oclc.org/ooxml/wordprocessingml/main";
const SHEET_NS: &str = "http://schemas.openxmlformats.org/spreadsheetml/2006/main";
const SHEET_STRICT_NS: &str = "http://purl.oclc.org/ooxml/spreadsheetml/main";
const PPT_NS: &str = "http://schemas.openxmlformats.org/presentationml/2006/main";
const PPT_STRICT_NS: &str = "http://purl.oclc.org/ooxml/presentationml/main";
const REL_NS: &str = "http://schemas.openxmlformats.org/officeDocument/2006/relationships";
const PKG_REL_NS: &str = "http://schemas.openxmlformats.org/package/2006/relationships";
const CT_NS: &str = "http://schemas.openxmlformats.org/package/2006/content-types";

type Report = OfficePreflightReport;

// ── Fixture builders ───────────────────────────────────────────────────────

fn sha256_hex(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    digest.iter().map(|byte| format!("{byte:02x}")).collect()
}

fn zip(entries: &[(String, Vec<u8>)]) -> Vec<u8> {
    let mut cursor = Cursor::new(Vec::new());
    {
        let mut writer = ZipWriter::new(&mut cursor);
        let options = SimpleFileOptions::default().compression_method(CompressionMethod::Deflated);
        for (name, data) in entries {
            writer.start_file(name, options).expect("start_file");
            writer.write_all(data).expect("write");
        }
        writer.finish().expect("finish");
    }
    cursor.into_inner()
}

/// Minimal stored-entry ZIP writer for names that `zip::ZipWriter` refuses
/// (path traversal and duplicate names). Used only to prove those metadata
/// checks, never to produce a valid OOXML package.
fn raw_stored_zip(entries: &[(&str, &[u8])]) -> Vec<u8> {
    use flate2::Crc;

    let mut out: Vec<u8> = Vec::new();
    let mut central: Vec<u8> = Vec::new();
    for (name, data) in entries {
        let name_bytes = name.as_bytes();
        let offset = out.len() as u32;
        let mut crc = Crc::new();
        crc.update(data);
        let crc = crc.sum();
        let size = data.len() as u32;

        out.extend_from_slice(b"PK\x03\x04");
        out.extend_from_slice(&20u16.to_le_bytes());
        out.extend_from_slice(&0x0800u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&crc.to_le_bytes());
        out.extend_from_slice(&size.to_le_bytes());
        out.extend_from_slice(&size.to_le_bytes());
        out.extend_from_slice(&(name_bytes.len() as u16).to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(name_bytes);
        out.extend_from_slice(data);

        central.extend_from_slice(b"PK\x01\x02");
        central.extend_from_slice(&20u16.to_le_bytes());
        central.extend_from_slice(&20u16.to_le_bytes());
        central.extend_from_slice(&0x0800u16.to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes());
        central.extend_from_slice(&crc.to_le_bytes());
        central.extend_from_slice(&size.to_le_bytes());
        central.extend_from_slice(&size.to_le_bytes());
        central.extend_from_slice(&(name_bytes.len() as u16).to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes());
        central.extend_from_slice(&0u32.to_le_bytes());
        central.extend_from_slice(&offset.to_le_bytes());
        central.extend_from_slice(name_bytes);
    }
    let central_offset = out.len() as u32;
    let central_size = central.len() as u32;
    out.extend_from_slice(&central);
    out.extend_from_slice(b"PK\x05\x06");
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&(entries.len() as u16).to_le_bytes());
    out.extend_from_slice(&(entries.len() as u16).to_le_bytes());
    out.extend_from_slice(&central_size.to_le_bytes());
    out.extend_from_slice(&central_offset.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out
}

fn corrupt_entry_payload(zip_bytes: &mut [u8], name: &str) -> bool {
    let needle = name.as_bytes();
    let mut position = 0;
    while let Some(found) = zip_bytes[position..]
        .windows(4)
        .position(|window| window == b"PK\x03\x04")
    {
        let start = position + found;
        if start + 30 > zip_bytes.len() {
            return false;
        }
        let name_len = u16::from_le_bytes([zip_bytes[start + 26], zip_bytes[start + 27]]) as usize;
        let extra_len = u16::from_le_bytes([zip_bytes[start + 28], zip_bytes[start + 29]]) as usize;
        let name_start = start + 30;
        let name_end = name_start + name_len;
        if name_end <= zip_bytes.len() && &zip_bytes[name_start..name_end] == needle {
            let data_start = name_end + extra_len;
            if data_start < zip_bytes.len() {
                zip_bytes[data_start] ^= 0xFF;
                return true;
            }
        }
        position = start + 4;
    }
    false
}

fn mark_central_entry_encrypted(zip_bytes: &mut [u8], name: &str) -> bool {
    let needle = name.as_bytes();
    let mut position = 0;
    while let Some(found) = zip_bytes[position..]
        .windows(4)
        .position(|window| window == b"PK\x01\x02")
    {
        let start = position + found;
        if start + 46 > zip_bytes.len() {
            return false;
        }
        let name_len = u16::from_le_bytes([zip_bytes[start + 28], zip_bytes[start + 29]]) as usize;
        let name_start = start + 46;
        let name_end = name_start + name_len;
        if name_end <= zip_bytes.len() && &zip_bytes[name_start..name_end] == needle {
            let flags = u16::from_le_bytes([zip_bytes[start + 8], zip_bytes[start + 9]]) | 0x0001;
            let encoded = flags.to_le_bytes();
            zip_bytes[start + 8] = encoded[0];
            zip_bytes[start + 9] = encoded[1];
            return true;
        }
        position = start + 4;
    }
    false
}

fn zip_entry_count(bytes: &[u8]) -> usize {
    ZipArchive::new(Cursor::new(bytes))
        .expect("valid ZIP archive")
        .len()
}

fn zip_uncompressed_total(bytes: &[u8]) -> u64 {
    let mut archive = ZipArchive::new(Cursor::new(bytes)).expect("valid ZIP archive");
    (0..archive.len())
        .map(|index| archive.by_index_raw(index).expect("raw ZIP entry").size())
        .sum()
}

fn docx_with_repeated_body(repeat: usize) -> Vec<u8> {
    let xml = format!(
        r#"<?xml version="1.0"?><w:document xmlns:w="{WORD_NS}"><w:body><w:p><w:r><w:t>{}</w:t></w:r></w:p></w:body></w:document>"#,
        "A".repeat(repeat)
    );
    docx_with_main(xml.as_bytes())
}

fn content_types(overrides: &[(&str, &str)]) -> Vec<u8> {
    content_types_with_defaults(overrides, &[])
}

fn content_types_with_defaults(overrides: &[(&str, &str)], defaults: &[(&str, &str)]) -> Vec<u8> {
    let mut xml = format!(
        r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?><Types xmlns="{CT_NS}">"#
    );
    for (extension, content_type) in defaults {
        xml.push_str(&format!(
            r#"<Default Extension="{extension}" ContentType="{content_type}"/>"#
        ));
    }
    for (part, content_type) in overrides {
        xml.push_str(&format!(
            r#"<Override PartName="/{part}" ContentType="{content_type}"/>"#
        ));
    }
    xml.push_str("</Types>");
    xml.into_bytes()
}

fn root_rels(target: &str) -> Vec<u8> {
    format!(
        r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?><Relationships xmlns="{PKG_REL_NS}"><Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="{target}"/></Relationships>"#
    )
    .into_bytes()
}

fn package(
    main_part: &str,
    main_content_type: &str,
    main_xml: &[u8],
    extra: &[(&str, &[u8])],
) -> Vec<u8> {
    let mut entries: Vec<(String, Vec<u8>)> = vec![
        (
            "[Content_Types].xml".to_owned(),
            content_types(&[(main_part, main_content_type)]),
        ),
        ("_rels/.rels".to_owned(), root_rels(main_part)),
        (main_part.to_owned(), main_xml.to_vec()),
    ];
    for (name, data) in extra {
        entries.push(((*name).to_owned(), data.to_vec()));
    }
    zip(&entries)
}

fn word_document() -> Vec<u8> {
    format!(
        r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?><w:document xmlns:w="{WORD_NS}"><w:body><w:p><w:r><w:t>Synthetic quarterly report</w:t></w:r></w:p></w:body></w:document>"#
    )
    .into_bytes()
}

fn strict_document() -> Vec<u8> {
    format!(
        r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?><w:document xmlns:w="{WORD_STRICT_NS}"><w:body><w:p><w:r><w:t>Strict synthetic report</w:t></w:r></w:p></w:body></w:document>"#
    )
    .into_bytes()
}

fn workbook() -> Vec<u8> {
    format!(
        r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?><workbook xmlns="{SHEET_NS}" xmlns:r="{REL_NS}"><sheets><sheet name="Sheet1" sheetId="1" r:id="rId1"/></sheets></workbook>"#
    )
    .into_bytes()
}

fn presentation() -> Vec<u8> {
    format!(
        r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?><p:presentation xmlns:p="{PPT_NS}" xmlns:a="http://schemas.openxmlformats.org/drawingml/2006/main" xmlns:r="{REL_NS}"><p:sldIdLst/></p:presentation>"#
    )
    .into_bytes()
}

fn docx_with(extra: &[(&str, &[u8])]) -> Vec<u8> {
    package("word/document.xml", WORD_CT, &word_document(), extra)
}

fn docx_with_main(main_xml: &[u8]) -> Vec<u8> {
    package("word/document.xml", WORD_CT, main_xml, &[])
}

fn docx_with_content_type(content_type: &str) -> Vec<u8> {
    package("word/document.xml", content_type, &word_document(), &[])
}

fn xlsx_with(extra: &[(&str, &[u8])]) -> Vec<u8> {
    package("xl/workbook.xml", SHEET_CT, &workbook(), extra)
}

fn xlsx_with_main(main_xml: &[u8]) -> Vec<u8> {
    package("xl/workbook.xml", SHEET_CT, main_xml, &[])
}

fn pptx_with(extra: &[(&str, &[u8])]) -> Vec<u8> {
    package("ppt/presentation.xml", PPT_CT, &presentation(), extra)
}

fn pptx_with_main(main_xml: &[u8]) -> Vec<u8> {
    package("ppt/presentation.xml", PPT_CT, main_xml, &[])
}

fn docx_with_settings(settings_inner: &str) -> Vec<u8> {
    let settings = format!(
        r#"<?xml version="1.0"?><w:settings xmlns:w="{WORD_NS}">{settings_inner}</w:settings>"#
    )
    .into_bytes();
    docx_with(&[("word/settings.xml", settings.as_slice())])
}

fn odp_like(mimetype: &str, encrypted: bool) -> Vec<u8> {
    let manifest = if encrypted {
        r#"<?xml version="1.0"?><manifest:manifest xmlns:manifest="urn:oasis:names:tc:opendocument:xmlns:manifest:1.0"><manifest:file-entry manifest:full-path="content.xml" manifest:media-type="text/xml"><manifest:encryption-data manifest:checksum-type="SHA256"/> </manifest:file-entry></manifest:manifest>"#.to_owned()
    } else {
        r#"<?xml version="1.0"?><manifest:manifest xmlns:manifest="urn:oasis:names:tc:opendocument:xmlns:manifest:1.0"><manifest:file-entry manifest:full-path="content.xml" manifest:media-type="text/xml"/></manifest:manifest>"#.to_owned()
    };
    zip(&[
        ("mimetype".to_owned(), mimetype.as_bytes().to_vec()),
        (
            "content.xml".to_owned(),
            br#"<office:document-content xmlns:office="urn:oasis:names:tc:opendocument:xmlns:office:1.0"/>"#.to_vec(),
        ),
        (
            "META-INF/manifest.xml".to_owned(),
            manifest.into_bytes(),
        ),
    ])
}

fn external_relationship(relationship_type: &str, target: &str) -> Vec<u8> {
    format!(
        r#"<?xml version="1.0"?><Relationships xmlns="{PKG_REL_NS}"><Relationship Id="rId9" Type="{relationship_type}" Target="{target}" TargetMode="External"/></Relationships>"#
    )
    .into_bytes()
}

fn internal_relationship(relationship_type: &str, target: &str) -> Vec<u8> {
    format!(
        r#"<?xml version="1.0"?><Relationships xmlns="{PKG_REL_NS}"><Relationship Id="rId9" Type="{relationship_type}" Target="{target}"/></Relationships>"#
    )
    .into_bytes()
}

// ── Request helpers ────────────────────────────────────────────────────────

fn all_allowed() -> PermissionFacts {
    PermissionFacts {
        read: PermissionState::Allowed,
        download: PermissionState::Allowed,
        edit: PermissionState::Allowed,
    }
}

fn permissions(
    read: PermissionState,
    download: PermissionState,
    edit: PermissionState,
) -> PermissionFacts {
    PermissionFacts {
        read,
        download,
        edit,
    }
}

fn run_full(
    name: &str,
    declared_mime: Option<&str>,
    declared_size: Option<u64>,
    expected_sha: &str,
    bytes: &[u8],
    permissions: PermissionFacts,
) -> Report {
    let original = OriginalLocator {
        space_id: 7,
        node_id: 42,
        version_id: 9,
        content_sha256: expected_sha.to_owned(),
    };
    let request = OfficePreflightRequest {
        original: &original,
        display_name: name,
        declared_mime,
        declared_size,
        bytes,
        permissions,
    };
    assess_office_open(&request)
}

fn run_with(
    name: &str,
    declared_mime: Option<&str>,
    bytes: &[u8],
    permissions: PermissionFacts,
) -> Report {
    run_full(
        name,
        declared_mime,
        Some(bytes.len() as u64),
        &sha256_hex(bytes),
        bytes,
        permissions,
    )
}

fn run(name: &str, bytes: &[u8]) -> Report {
    run_with(name, None, bytes, all_allowed())
}

fn run_with_original(
    original: &OriginalLocator,
    name: &str,
    bytes: &[u8],
    permissions: PermissionFacts,
) -> Report {
    let request = OfficePreflightRequest {
        original,
        display_name: name,
        declared_mime: None,
        declared_size: Some(bytes.len() as u64),
        bytes,
        permissions,
    };
    assess_office_open(&request)
}

fn run_limited(
    name: &str,
    bytes: &[u8],
    permissions: PermissionFacts,
    limits: &OfficePreflightLimits,
) -> Report {
    let original = OriginalLocator {
        space_id: 7,
        node_id: 42,
        version_id: 9,
        content_sha256: sha256_hex(bytes),
    };
    let request = OfficePreflightRequest {
        original: &original,
        display_name: name,
        declared_mime: None,
        declared_size: None,
        bytes,
        permissions,
    };
    assess_office_open_with_limits(&request, limits)
}

fn assert_blocked(report: &Report, reason: AdmissionReason) {
    assert_eq!(report.outcome, AdmissionOutcome::Blocked, "{report:?}");
    assert!(
        report.reasons.contains(&reason),
        "expected {reason:?} in {:?}",
        report.reasons
    );
    assert!(!report.writeback.permitted, "{report:?}");
    assert!(!report.writeback.overwrite_original, "{report:?}");
    assert!(report.fallbacks.is_empty(), "{report:?}");
}

fn assert_external(report: &Report, reason: AdmissionReason) {
    assert_eq!(
        report.outcome,
        AdmissionOutcome::ExternalRequired,
        "{report:?}"
    );
    assert!(
        report.reasons.contains(&reason),
        "expected {reason:?} in {:?}",
        report.reasons
    );
    assert!(!report.writeback.permitted, "{report:?}");
    assert!(!report.writeback.overwrite_original, "{report:?}");
}

// ── Valid OOXML and report contract ────────────────────────────────────────

#[test]
fn valid_docx_xlsx_pptx_are_editable_and_echo_the_original() {
    for (name, bytes, family) in [
        ("quarterly.docx", docx_with(&[]), OfficeFamily::Word),
        ("budget.xlsx", xlsx_with(&[]), OfficeFamily::Sheet),
        ("roadmap.pptx", pptx_with(&[]), OfficeFamily::Presentation),
    ] {
        let expected = sha256_hex(&bytes);
        let report = run(name, &bytes);
        assert_eq!(report.contract, PREFLIGHT_CONTRACT);
        assert_eq!(report.outcome, AdmissionOutcome::Editable, "{report:?}");
        assert_eq!(report.integrity, Integrity::Verified);
        assert_eq!(report.format.container, ContainerKind::Ooxml);
        assert_eq!(report.format.family, Some(family));
        assert_eq!(
            report.format.ooxml_version,
            Some(OoxmlVersion::Transitional)
        );
        assert!(report.format.main_part.is_some());
        assert!(report.format.content_type.is_some());
        assert_eq!(report.declared_family, Some(family));
        assert_eq!(report.actual_bytes, bytes.len() as u64);
        assert_eq!(report.actual_sha256.as_deref(), Some(expected.as_str()));
        assert_eq!(report.declared_size, Some(bytes.len() as u64));
        assert!(report.protection.is_empty(), "{report:?}");
        assert!(report.active_content.is_empty(), "{report:?}");
        assert!(report.reasons.is_empty(), "{report:?}");
        assert!(report.fallbacks.is_empty(), "{report:?}");
        assert!(report.writeback.permitted);
        assert!(!report.writeback.overwrite_original);
        assert_eq!(report.writeback.base_version_id, 9);
        assert_eq!(report.original.space_id, 7);
        assert_eq!(report.original.node_id, 42);
        assert_eq!(report.original.version_id, 9);
        assert_eq!(report.original.content_sha256, expected);
        assert_eq!(report.permissions, all_allowed());
    }
}

#[test]
fn report_is_json_ready_deterministic_and_never_mutates_the_input() {
    let bytes = docx_with(&[]);
    let untouched = bytes.clone();
    let first = run("report.docx", &bytes);
    let second = run("report.docx", &bytes);
    assert_eq!(first, second);
    assert_eq!(bytes, untouched);

    let value: Value = serde_json::to_value(&first).expect("serializable report");
    assert_eq!(value["contract"], PREFLIGHT_CONTRACT);
    assert_eq!(value["outcome"], "editable");
    assert_eq!(value["integrity"], "verified");
    assert_eq!(value["format"]["container"], "ooxml");
    assert_eq!(value["format"]["ooxmlVersion"], "transitional");
    assert_eq!(value["format"]["family"], "word");
    assert_eq!(
        value["actualSha256"].as_str(),
        Some(sha256_hex(&bytes).as_str())
    );
    assert_eq!(value["writeback"]["permitted"], true);
    assert_eq!(value["writeback"]["overwriteOriginal"], false);
    assert_eq!(value["writeback"]["baseVersionId"], 9);
    assert_eq!(value["original"]["versionId"], 9);
    assert_eq!(value["original"]["contentSha256"], sha256_hex(&bytes));
    assert_eq!(value["permissions"]["download"], "allowed");
    assert_eq!(value["declaredFamily"], "word");
}

#[test]
fn only_the_namespace_bound_to_the_root_identifies_the_format() {
    for xml in [
        format!(r#"<w:document xmlns:w="urn:other" label="{WORD_NS}"/>"#),
        format!(r#"<document xmlns:x="{WORD_NS}"/>"#),
    ] {
        assert_external(
            &run("wrong.docx", &docx_with_main(xml.as_bytes())),
            AdmissionReason::UnsupportedOoxmlVersion,
        );
    }
    let valid = format!(r#"<document xmlns="{WORD_NS}" xmlns:s="{SHEET_NS}"><body/></document>"#);
    assert_eq!(
        run("valid.docx", &docx_with_main(valid.as_bytes())).outcome,
        AdmissionOutcome::Editable
    );
    for suffix in ["<second/>", "trailing data", "<![CDATA[text]]>"] {
        let bytes = docx_with_main(format!("{valid}{suffix}").as_bytes());
        assert_blocked(&run("broken.docx", &bytes), AdmissionReason::InvalidXml);
    }
}

#[test]
fn main_part_requires_an_exact_media_type_before_parameters() {
    let valid = docx_with_content_type(&format!("{}; charset=utf-8", WORD_CT.to_uppercase()));
    assert_eq!(
        run("valid.docx", &valid).outcome,
        AdmissionOutcome::Editable
    );
    for content_type in [
        "application/vnd.openxmlformats-officedocument.wordprocessingml.header+xml; charset=utf-8",
        "application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml.extra",
        "application/xml; type=application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml",
    ] {
        let bytes = docx_with_content_type(content_type);
        assert_blocked(&run("wrong.docx", &bytes), AdmissionReason::ContentTypeMismatch);
    }
}

#[test]
fn xml_declaration_is_only_allowed_once_at_the_start() {
    let decl = r#"<?xml version="1.0"?>"#;
    let root = format!(r#"<document xmlns="{WORD_NS}"><body/></document>"#);
    let valid = docx_with_main(format!("{decl}{root}").as_bytes());
    assert_eq!(
        run("valid.docx", &valid).outcome,
        AdmissionOutcome::Editable
    );
    for xml in [
        format!("<?xml?>{root}"),
        format!("<?xml encoding='UTF-8'?>{root}"),
        format!("<?xml version='bad'?>{root}"),
        format!("<?xml version='1.0'encoding='UTF-8'?>{root}"),
        format!("<?xml version='1.0' standalone='maybe'?>{root}"),
        format!("<?xml version='1.0' version='1.1'?>{root}"),
        format!("{root}{decl}"),
        format!("{decl}{decl}{root}"),
        format!("<!--comment-->{decl}{root}"),
        format!(" {decl}{root}"),
        root.replace("<body/>", decl),
    ] {
        let bytes = docx_with_main(xml.as_bytes());
        assert_blocked(&run("broken.docx", &bytes), AdmissionReason::InvalidXml);
    }
}

#[test]
fn custom_properties_require_one_well_formed_xml_document() {
    for xml in [
        "<Properties/><Properties/>",
        "<Properties/><?xml version='1.0'?>",
        "<Properties/>trailing",
        "<Properties/>\x0c",
        "<?xml?><Properties/>",
    ] {
        let bytes = docx_with(&[("docProps/custom.xml", xml.as_bytes())]);
        assert_blocked(&run("broken.docx", &bytes), AdmissionReason::InvalidXml);
    }
}

#[test]
fn invalid_xml_characters_cannot_clear_mark_as_final() {
    for value in [
        b"tr\xffue".as_slice(),
        b"<![CDATA[tr\xffue]]>",
        b"tr\0ue",
        "tr\u{ffff}ue".as_bytes(),
    ] {
        let xml = [
            br#"<Properties><property name="_MarkAsFinal"><bool>"#.as_slice(),
            value,
            b"</bool></property></Properties>",
        ]
        .concat();
        let bytes = docx_with(&[("docProps/custom.xml", &xml)]);
        assert_blocked(&run("broken.docx", &bytes), AdmissionReason::InvalidXml);
    }
}

#[test]
fn word_fields_in_main_and_secondary_parts_never_activate() {
    let main = format!(
        r#"<w:document xmlns:w="{WORD_NS}"><w:body><w:fldSimple w:instr="DDEAUTO synthetic"/></w:body></w:document>"#
    );
    let header = format!(
        r#"<w:hdr xmlns:w="{WORD_NS}"><w:r><w:instrText>DD</w:instrText></w:r><w:r><w:instrText>E synthetic</w:instrText></w:r></w:hdr>"#
    );
    let outside = "parts/header.xml";
    let types = content_types(&[
        ("word/document.xml", WORD_CT),
        (outside, "application/vnd.openxmlformats-officedocument.wordprocessingml.header+xml ; charset=utf-8"),
    ]);
    for (part, bytes) in [
        (
            outside,
            zip(&[
                ("[Content_Types].xml".to_owned(), types),
                ("_rels/.rels".to_owned(), root_rels("word/document.xml")),
                ("word/document.xml".to_owned(), word_document()),
                (outside.to_owned(), header.as_bytes().to_vec()),
            ]),
        ),
        ("word/document.xml", docx_with_main(main.as_bytes())),
        (
            "word/header1.xml",
            docx_with(&[("word/header1.xml", header.as_bytes())]),
        ),
    ] {
        let report = run("field.docx", &bytes);
        assert_external(&report, AdmissionReason::ActiveContentPresent);
        assert_eq!(report.active_content.len(), 1);
        assert_eq!(report.active_content[0].kind, ActiveContentKind::WordField);
        assert_eq!(report.active_content[0].evidence, part);
        assert_eq!(report.original.content_sha256, sha256_hex(&bytes));
    }
}

#[test]
fn strict_ooxml_namespace_is_recognized_as_strict() {
    let bytes = docx_with_main(&strict_document());
    let report = run("strict.docx", &bytes);
    assert_eq!(report.outcome, AdmissionOutcome::Editable, "{report:?}");
    assert_eq!(report.format.family, Some(OfficeFamily::Word));
    assert_eq!(report.format.ooxml_version, Some(OoxmlVersion::Strict));
}

#[test]
fn strict_sheet_and_presentation_namespaces_are_recognized() {
    let workbook = format!(
        r#"<?xml version="1.0"?><workbook xmlns="{SHEET_STRICT_NS}"><sheets><sheet name="Sheet1" sheetId="1"/></sheets></workbook>"#
    );
    let report = run("strict.xlsx", &xlsx_with_main(workbook.as_bytes()));
    assert_eq!(report.outcome, AdmissionOutcome::Editable, "{report:?}");
    assert_eq!(report.format.family, Some(OfficeFamily::Sheet));
    assert_eq!(report.format.ooxml_version, Some(OoxmlVersion::Strict));

    let presentation = format!(
        r#"<?xml version="1.0"?><p:presentation xmlns:p="{PPT_STRICT_NS}"><p:sldIdLst/></p:presentation>"#
    );
    let report = run("strict.pptx", &pptx_with_main(presentation.as_bytes()));
    assert_eq!(report.outcome, AdmissionOutcome::Editable, "{report:?}");
    assert_eq!(report.format.family, Some(OfficeFamily::Presentation));
    assert_eq!(report.format.ooxml_version, Some(OoxmlVersion::Strict));
}

// ── Permission facts (caller-supplied; never invented) ─────────────────────

#[test]
fn permission_facts_are_applied_without_inventing_authority() {
    let bytes = docx_with(&[]);

    let read_only = run_with(
        "report.docx",
        None,
        &bytes,
        permissions(
            PermissionState::Allowed,
            PermissionState::Allowed,
            PermissionState::Denied,
        ),
    );
    assert_eq!(
        read_only.outcome,
        AdmissionOutcome::ReadOnly,
        "{read_only:?}"
    );
    assert_eq!(
        read_only.reasons,
        vec![AdmissionReason::EditPermissionDenied]
    );
    assert_eq!(
        read_only.fallbacks,
        vec![
            FallbackPath::ViewReadOnly,
            FallbackPath::DownloadOriginal,
            FallbackPath::OpenExternally
        ]
    );
    assert!(!read_only.writeback.permitted);

    let edit_unknown = run_with(
        "report.docx",
        None,
        &bytes,
        permissions(
            PermissionState::Allowed,
            PermissionState::Allowed,
            PermissionState::Unknown,
        ),
    );
    assert_eq!(edit_unknown.outcome, AdmissionOutcome::ReadOnly);
    assert_eq!(
        edit_unknown.reasons,
        vec![AdmissionReason::EditPermissionUnknown]
    );

    let read_unknown = run_with(
        "report.docx",
        None,
        &bytes,
        permissions(
            PermissionState::Unknown,
            PermissionState::Allowed,
            PermissionState::Allowed,
        ),
    );
    assert_blocked(&read_unknown, AdmissionReason::ReadPermissionUnknown);
    assert_eq!(read_unknown.integrity, Integrity::NotInspected);
    assert_eq!(read_unknown.actual_sha256, None);

    let read_denied = run_with(
        "report.docx",
        None,
        &bytes,
        permissions(
            PermissionState::Denied,
            PermissionState::Allowed,
            PermissionState::Allowed,
        ),
    );
    assert_blocked(&read_denied, AdmissionReason::ReadPermissionDenied);
    assert_eq!(read_denied.integrity, Integrity::NotInspected);

    let defaults = run_with("report.docx", None, &bytes, PermissionFacts::default());
    assert_blocked(&defaults, AdmissionReason::ReadPermissionUnknown);

    let no_download = run_with(
        "report.docx",
        None,
        &bytes,
        permissions(
            PermissionState::Allowed,
            PermissionState::Denied,
            PermissionState::Denied,
        ),
    );
    assert_eq!(no_download.outcome, AdmissionOutcome::ReadOnly);
    assert_eq!(no_download.fallbacks, vec![FallbackPath::ViewReadOnly]);

    let edit_allowed_without_download = run_with(
        "report.docx",
        None,
        &bytes,
        permissions(
            PermissionState::Allowed,
            PermissionState::Denied,
            PermissionState::Allowed,
        ),
    );
    assert_eq!(
        edit_allowed_without_download.outcome,
        AdmissionOutcome::Editable
    );
    assert!(edit_allowed_without_download.fallbacks.is_empty());
    assert!(edit_allowed_without_download.writeback.permitted);
}

#[test]
fn read_only_reasons_keep_protection_and_permission_causes_together() {
    let protected =
        docx_with_settings(r#"<w:documentProtection w:edit="readOnly" w:enforcement="1"/>"#);

    let denied = run_with(
        "protected-denied.docx",
        None,
        &protected,
        permissions(
            PermissionState::Allowed,
            PermissionState::Allowed,
            PermissionState::Denied,
        ),
    );
    assert_eq!(denied.outcome, AdmissionOutcome::ReadOnly, "{denied:?}");
    assert_eq!(
        denied.reasons,
        vec![
            AdmissionReason::ProtectionPresent,
            AdmissionReason::EditPermissionDenied
        ]
    );
    assert_eq!(denied.protection.len(), 1);
    assert_eq!(denied.protection[0].kind, ProtectionKind::EditRestricted);
    assert_eq!(denied.protection[0].part, "word/settings.xml");
    assert_eq!(
        denied.fallbacks,
        vec![
            FallbackPath::ViewReadOnly,
            FallbackPath::DownloadOriginal,
            FallbackPath::OpenExternally
        ]
    );
    assert!(!denied.writeback.permitted);
    assert!(!denied.writeback.overwrite_original);
    assert_eq!(denied.writeback.base_version_id, 9);

    let unknown = run_with(
        "protected-unknown.docx",
        None,
        &protected,
        permissions(
            PermissionState::Allowed,
            PermissionState::Unknown,
            PermissionState::Unknown,
        ),
    );
    assert_eq!(unknown.outcome, AdmissionOutcome::ReadOnly);
    assert_eq!(
        unknown.reasons,
        vec![
            AdmissionReason::ProtectionPresent,
            AdmissionReason::EditPermissionUnknown
        ]
    );
    assert_eq!(unknown.fallbacks, vec![FallbackPath::ViewReadOnly]);
}

#[test]
fn fallback_paths_follow_download_authority_and_keep_unknown_explicit() {
    let protected =
        docx_with_settings(r#"<w:documentProtection w:edit="readOnly" w:enforcement="1"/>"#);
    let report = run_with(
        "protected-unknown-download.docx",
        None,
        &protected,
        permissions(
            PermissionState::Allowed,
            PermissionState::Unknown,
            PermissionState::Denied,
        ),
    );
    assert_eq!(report.outcome, AdmissionOutcome::ReadOnly);
    assert_eq!(report.fallbacks, vec![FallbackPath::ViewReadOnly]);
    assert_eq!(
        report.reasons,
        vec![
            AdmissionReason::ProtectionPresent,
            AdmissionReason::EditPermissionDenied
        ]
    );
    assert!(!report.reasons.iter().any(|reason| matches!(
        reason,
        AdmissionReason::DownloadPermissionDenied | AdmissionReason::DownloadPermissionUnknown
    )));

    let macro_doc = docx_with(&[("word/vbaProject.bin", b"synthetic-macro-bytes")]);
    let report = run_with(
        "macro-unknown-download.docx",
        None,
        &macro_doc,
        permissions(
            PermissionState::Allowed,
            PermissionState::Unknown,
            PermissionState::Allowed,
        ),
    );
    assert_external(&report, AdmissionReason::ActiveContentPresent);
    assert!(report.fallbacks.is_empty(), "{report:?}");
    assert_eq!(
        report
            .reasons
            .iter()
            .filter(|reason| **reason == AdmissionReason::DownloadPermissionUnknown)
            .count(),
        1
    );

    let docx = docx_with(&[]);
    let report = run_full(
        "digest-blocked.docx",
        None,
        Some(docx.len() as u64),
        &"0".repeat(64),
        &docx,
        all_allowed(),
    );
    assert_blocked(&report, AdmissionReason::ContentDigestMismatch);
    assert!(report.fallbacks.is_empty());
}

// ── Extension / MIME / content cross-checks ─────────────────────────────────

#[test]
fn extension_and_declared_format_mismatches_are_blocked() {
    let docx = docx_with(&[]);
    let xlsx = xlsx_with(&[]);

    let spoofed_name = run("report.xlsx", &docx);
    assert_blocked(&spoofed_name, AdmissionReason::FormatMismatch);
    assert_eq!(spoofed_name.declared_family, Some(OfficeFamily::Sheet));
    assert_eq!(spoofed_name.format.family, Some(OfficeFamily::Word));

    assert_blocked(&run("report.docx", &xlsx), AdmissionReason::FormatMismatch);
    assert_blocked(&run("report.bin", &docx), AdmissionReason::FormatMismatch);

    let wrong_mime = run_with(
        "report.docx",
        Some("application/vnd.openxmlformats-officedocument.spreadsheetml.sheet"),
        &docx,
        all_allowed(),
    );
    assert_blocked(&wrong_mime, AdmissionReason::FormatMismatch);

    let plain_text_mime = run_with("report.docx", Some("text/plain"), &docx, all_allowed());
    assert_blocked(&plain_text_mime, AdmissionReason::FormatMismatch);

    let generic_mime = run_with(
        "report.docx",
        Some("application/octet-stream"),
        &docx,
        all_allowed(),
    );
    assert_eq!(
        generic_mime.outcome,
        AdmissionOutcome::Editable,
        "{generic_mime:?}"
    );

    let matching_mime = run_with(
        "report.docx",
        Some("application/vnd.openxmlformats-officedocument.wordprocessingml.document"),
        &docx,
        all_allowed(),
    );
    assert_eq!(
        matching_mime.outcome,
        AdmissionOutcome::Editable,
        "{matching_mime:?}"
    );
}

#[test]
fn declared_mime_requires_an_exact_package_type_before_parameters() {
    let docx = docx_with(&[]);
    for mime in [
        "",
        " \t ",
        "; charset=utf-8",
        "application/vnd.openxmlformats-officedocument.wordprocessingml.header+xml",
        "application/vnd.openxmlformats-officedocument.wordprocessingml.document.extra; x=y",
        "application/x-ms-word",
    ] {
        let report = run_with("report.docx", Some(mime), &docx, all_allowed());
        assert_blocked(&report, AdmissionReason::FormatMismatch);
    }
    let mime = "Application/vnd.openxmlformats-officedocument.wordprocessingml.document; x=y";
    let report = run_with("report.docx", Some(mime), &docx, all_allowed());
    assert_eq!(report.outcome, AdmissionOutcome::Editable);
}

#[test]
fn declared_mime_shape_must_match_the_detected_container() {
    let docx = docx_with(&[]);
    let xlsx = xlsx_with(&[]);
    let odt = odp_like("application/vnd.oasis.opendocument.text", false);
    let mut legacy_ole = vec![0xD0, 0xCF, 0x11, 0xE0, 0xA1, 0xB1, 0x1A, 0xE1];
    legacy_ole.extend_from_slice(&[0, 0, 0, 0]);

    let mismatches: [(&str, &str, &[u8]); 9] = [
        ("report.docx", "application/rtf", docx.as_slice()),
        ("report.docx", "application/msword", docx.as_slice()),
        (
            "report.docx",
            "application/vnd.oasis.opendocument.text",
            docx.as_slice(),
        ),
        ("report.xlsx", "text/csv", xlsx.as_slice()),
        ("report.xlsx", "application/vnd.ms-excel", xlsx.as_slice()),
        (
            "report.xlsx",
            "application/vnd.oasis.opendocument.spreadsheet",
            xlsx.as_slice(),
        ),
        ("memo.odt", "application/msword", odt.as_slice()),
        ("legacy.doc", "text/rtf", legacy_ole.as_slice()),
        ("legacy.xls", "text/csv", legacy_ole.as_slice()),
    ];
    for (name, mime, bytes) in mismatches {
        let report = run_with(name, Some(mime), bytes, all_allowed());
        assert_blocked(&report, AdmissionReason::FormatMismatch);
        assert_eq!(report.declared_mime.as_deref(), Some(mime), "{report:?}");
    }
}

#[test]
fn legacy_mime_aliases_remain_compatible_with_rtf_csv_and_legacy_files() {
    let rtf = b"{\\rtf1\\ansi Synthetic RTF}";
    let report = run_with("legacy.doc", Some("application/msword"), rtf, all_allowed());
    assert_external(&report, AdmissionReason::RtfRequiresExternalApplication);

    let report = run_with(
        "data.csv",
        Some("application/vnd.ms-excel"),
        b"name,count\nalpha,1\n",
        all_allowed(),
    );
    assert_external(&report, AdmissionReason::CsvRequiresExternalApplication);

    let mut legacy_ole = vec![0xD0, 0xCF, 0x11, 0xE0, 0xA1, 0xB1, 0x1A, 0xE1];
    legacy_ole.extend_from_slice(&[0, 0, 0, 0]);
    let report = run_with(
        "legacy.xls",
        Some("application/vnd.ms-excel"),
        &legacy_ole,
        all_allowed(),
    );
    assert_external(
        &report,
        AdmissionReason::LegacyBinaryRequiresExternalApplication,
    );
}

#[test]
fn macro_enabled_declared_mime_matches_macro_enabled_ooxml() {
    let macro_doc =
        docx_with_content_type("application/vnd.ms-word.document.macroEnabled.main+xml");
    let report = run_with(
        "macro.docm",
        Some("application/vnd.ms-word.document.macroEnabled.12"),
        &macro_doc,
        all_allowed(),
    );
    assert_external(&report, AdmissionReason::ActiveContentPresent);
    assert!(!report.reasons.contains(&AdmissionReason::FormatMismatch));
}

// ── Active content ──────────────────────────────────────────────────────────

#[test]
fn macros_and_active_parts_are_external_required_never_editable() {
    let macro_docx = docx_with(&[("word/vbaProject.bin", b"synthetic-macro-bytes")]);
    let report = run("macro.docx", &macro_docx);
    assert_external(&report, AdmissionReason::ActiveContentPresent);
    assert_eq!(report.integrity, Integrity::Verified);
    assert!(report
        .active_content
        .iter()
        .any(|finding| finding.kind == ActiveContentKind::Macro));
    assert_eq!(
        report.fallbacks,
        vec![FallbackPath::DownloadOriginal, FallbackPath::OpenExternally]
    );

    let macro_enabled_type =
        docx_with_content_type("application/vnd.ms-word.document.macroEnabled.main+xml");
    let report = run("macro-type.docx", &macro_enabled_type);
    assert_external(&report, AdmissionReason::ActiveContentPresent);
    assert!(report
        .active_content
        .iter()
        .any(|finding| finding.kind == ActiveContentKind::MacroEnabledPackage));

    let macro_name = run("report.docm", &docx_with(&[]));
    assert_external(&macro_name, AdmissionReason::ActiveContentPresent);
    assert!(macro_name
        .active_content
        .iter()
        .any(|finding| finding.kind == ActiveContentKind::MacroEnabledName));

    let external_link_xlsx = xlsx_with(&[(
        "xl/externalLinks/externalLink1.xml",
        br#"<externalLink xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"/>"#,
    )]);
    let report = run("links.xlsx", &external_link_xlsx);
    assert_external(&report, AdmissionReason::ActiveContentPresent);
    assert!(report
        .active_content
        .iter()
        .any(|finding| finding.kind == ActiveContentKind::ExternalReference));

    let activex_docx = docx_with(&[("word/activeX/activeX1.bin", b"synthetic-activex")]);
    let report = run("activex.docx", &activex_docx);
    assert_external(&report, AdmissionReason::ActiveContentPresent);
    assert!(report
        .active_content
        .iter()
        .any(|finding| finding.kind == ActiveContentKind::ActiveX));

    let embedding_pptx = pptx_with(&[("ppt/embeddings/oleObject1.bin", b"synthetic-ole")]);
    let report = run("embedded.pptx", &embedding_pptx);
    assert_external(&report, AdmissionReason::ActiveContentPresent);
    assert!(report
        .active_content
        .iter()
        .any(|finding| finding.kind == ActiveContentKind::OleEmbedding));

    let alt_chunk_xml = format!(
        r#"<?xml version="1.0"?><w:document xmlns:w="{WORD_NS}" xmlns:r="{REL_NS}"><w:body><w:altChunk r:id="rId9"/></w:body></w:document>"#
    );
    let report = run("altchunk.docx", &docx_with_main(alt_chunk_xml.as_bytes()));
    assert_external(&report, AdmissionReason::ActiveContentPresent);
    assert!(report
        .active_content
        .iter()
        .any(|finding| finding.kind == ActiveContentKind::AltChunk));

    let attached_template = external_relationship(
        "http://schemas.openxmlformats.org/officeDocument/2006/relationships/attachedTemplate",
        "https://example.invalid/template.dotm",
    );
    let report = run(
        "attached.docx",
        &docx_with(&[("word/_rels/document.xml.rels", attached_template.as_slice())]),
    );
    assert_external(&report, AdmissionReason::ActiveContentPresent);
    assert!(report
        .active_content
        .iter()
        .any(|finding| finding.kind == ActiveContentKind::ExternalReference));
}

#[test]
fn macro_extension_evidence_names_the_actual_extension() {
    for (name, bytes, expected_extension) in [
        ("report.docm", docx_with(&[]), "docm"),
        ("report.dotm", docx_with(&[]), "dotm"),
        ("report.xlsm", xlsx_with(&[]), "xlsm"),
        ("report.xltm", xlsx_with(&[]), "xltm"),
        ("report.pptm", pptx_with(&[]), "pptm"),
        ("report.potm", pptx_with(&[]), "potm"),
        ("report.ppsm", pptx_with(&[]), "ppsm"),
    ] {
        let report = run(name, &bytes);
        assert_external(&report, AdmissionReason::ActiveContentPresent);
        let finding = report
            .active_content
            .iter()
            .find(|finding| finding.kind == ActiveContentKind::MacroEnabledName)
            .unwrap_or_else(|| panic!("missing macro extension finding for {name}: {report:?}"));
        assert_eq!(
            finding.evidence,
            format!("extension: .{expected_extension}"),
            "{name}"
        );
    }
}

#[test]
fn internal_active_relationships_are_detected_on_nonstandard_parts() {
    let ole_ct = content_types_with_defaults(
        &[("word/document.xml", WORD_CT)],
        &[("bin", "application/octet-stream")],
    );
    let ole_rel = internal_relationship(
        "http://schemas.openxmlformats.org/officeDocument/2006/relationships/oleObject",
        "customPayload.bin",
    );
    let ole_docx = zip(&[
        ("[Content_Types].xml".to_owned(), ole_ct),
        ("_rels/.rels".to_owned(), root_rels("word/document.xml")),
        ("word/document.xml".to_owned(), word_document()),
        ("word/_rels/document.xml.rels".to_owned(), ole_rel),
        (
            "word/customPayload.bin".to_owned(),
            b"synthetic-ole".to_vec(),
        ),
    ]);
    let report = run("custom-ole.docx", &ole_docx);
    assert_external(&report, AdmissionReason::ActiveContentPresent);
    let finding = report
        .active_content
        .iter()
        .find(|finding| finding.kind == ActiveContentKind::OleEmbedding)
        .unwrap_or_else(|| panic!("missing internal oleObject finding: {report:?}"));
    assert!(
        finding.evidence.contains("word/_rels/document.xml.rels"),
        "{finding:?}"
    );

    let settings = format!(
        r#"<?xml version="1.0"?><w:settings xmlns:w="{WORD_NS}" xmlns:r="{REL_NS}"><w:attachedTemplate r:id="rId1"/></w:settings>"#
    );
    let template_ct = content_types_with_defaults(
        &[("word/document.xml", WORD_CT)],
        &[("bin", "application/octet-stream")],
    );
    let template_rel = internal_relationship(
        "http://schemas.openxmlformats.org/officeDocument/2006/relationships/attachedTemplate",
        "attachedTemplate.bin",
    );
    let template_docx = zip(&[
        ("[Content_Types].xml".to_owned(), template_ct),
        ("_rels/.rels".to_owned(), root_rels("word/document.xml")),
        ("word/document.xml".to_owned(), word_document()),
        ("word/settings.xml".to_owned(), settings.into_bytes()),
        ("word/_rels/settings.xml.rels".to_owned(), template_rel),
        (
            "word/attachedTemplate.bin".to_owned(),
            b"synthetic-template".to_vec(),
        ),
    ]);
    let report = run("embedded-template.docx", &template_docx);
    assert_external(&report, AdmissionReason::ActiveContentPresent);
    let finding = report
        .active_content
        .iter()
        .find(|finding| finding.kind == ActiveContentKind::ExternalReference)
        .unwrap_or_else(|| panic!("missing attachedTemplate finding: {report:?}"));
    assert!(
        finding.evidence.contains("word/_rels/settings.xml.rels"),
        "{finding:?}"
    );

    let activex_ct = content_types_with_defaults(
        &[("xl/workbook.xml", SHEET_CT)],
        &[("bin", "application/octet-stream")],
    );
    let activex_rel = internal_relationship(
        "http://schemas.openxmlformats.org/officeDocument/2006/relationships/activeXControlBinary",
        "control.bin",
    );
    let activex_xlsx = zip(&[
        ("[Content_Types].xml".to_owned(), activex_ct),
        ("_rels/.rels".to_owned(), root_rels("xl/workbook.xml")),
        ("xl/workbook.xml".to_owned(), workbook()),
        ("xl/_rels/workbook.xml.rels".to_owned(), activex_rel),
        ("xl/control.bin".to_owned(), b"synthetic-activex".to_vec()),
    ]);
    let report = run("custom-activex.xlsx", &activex_xlsx);
    assert_external(&report, AdmissionReason::ActiveContentPresent);
    let finding = report
        .active_content
        .iter()
        .find(|finding| finding.kind == ActiveContentKind::ActiveX)
        .unwrap_or_else(|| panic!("missing internal activeX finding: {report:?}"));
    assert!(
        finding.evidence.contains("xl/_rels/workbook.xml.rels"),
        "{finding:?}"
    );
}

#[test]
fn secondary_word_part_alt_chunk_and_control_relationships_are_active() {
    let header_with_chunk = format!(
        r#"<?xml version="1.0"?><w:hdr xmlns:w="{WORD_NS}" xmlns:r="{REL_NS}"><w:p><w:r><w:t>Header</w:t></w:r></w:p><w:altChunk r:id="rId1"/></w:hdr>"#
    );
    let chunk_rel = internal_relationship(
        "http://schemas.openxmlformats.org/officeDocument/2006/relationships/aFChunk",
        "chunk.html",
    );
    let alt_chunk = docx_with(&[
        ("word/header1.xml", header_with_chunk.as_bytes()),
        ("word/_rels/header1.xml.rels", chunk_rel.as_slice()),
        (
            "word/chunk.html",
            b"<html><body>synthetic chunk</body></html>".as_slice(),
        ),
    ]);
    let report = run("header-altchunk.docx", &alt_chunk);
    assert_external(&report, AdmissionReason::ActiveContentPresent);
    assert!(
        report
            .active_content
            .iter()
            .any(|finding| finding.kind == ActiveContentKind::AltChunk
                && finding.evidence.contains("header1.xml.rels")),
        "{report:?}"
    );

    let header_plain = format!(
        r#"<?xml version="1.0"?><w:hdr xmlns:w="{WORD_NS}" xmlns:r="{REL_NS}"><w:p><w:r><w:t>Header</w:t></w:r></w:p></w:hdr>"#
    );
    let control_rel = internal_relationship(
        "http://schemas.openxmlformats.org/officeDocument/2006/relationships/control",
        "control1.bin",
    );
    let control = docx_with(&[
        ("word/header1.xml", header_plain.as_bytes()),
        ("word/_rels/header1.xml.rels", control_rel.as_slice()),
        ("word/control1.bin", b"synthetic-control".as_slice()),
    ]);
    let report = run("header-control.docx", &control);
    assert_external(&report, AdmissionReason::ActiveContentPresent);
    assert!(
        report
            .active_content
            .iter()
            .any(|finding| finding.kind == ActiveContentKind::ActiveX
                && finding.evidence.contains("header1.xml.rels")),
        "{report:?}"
    );
}

#[test]
fn template_and_slideshow_extensions_are_never_editable() {
    for (name, bytes, family) in [
        ("template.dotx", docx_with(&[]), OfficeFamily::Word),
        ("template.xltx", xlsx_with(&[]), OfficeFamily::Sheet),
        ("template.potx", pptx_with(&[]), OfficeFamily::Presentation),
        ("slideshow.ppsx", pptx_with(&[]), OfficeFamily::Presentation),
    ] {
        let report = run(name, &bytes);
        assert_eq!(
            report.outcome,
            AdmissionOutcome::ExternalRequired,
            "{name}: {report:?}"
        );
        assert!(
            report
                .reasons
                .contains(&AdmissionReason::UnsupportedOoxmlVariant),
            "{name}: {report:?}"
        );
        assert_eq!(report.format.family, Some(family), "{name}");
        assert!(!report.writeback.permitted, "{name}");
    }
}

#[test]
fn macro_sheet_content_type_and_web_extension_parts_are_active() {
    let macrosheet_ct = content_types(&[
        ("xl/workbook.xml", SHEET_CT),
        ("xl/custom/sheet1.xml", MACROSHEET_CT),
    ]);
    let macrosheet_xlsx = zip(&[
        ("[Content_Types].xml".to_owned(), macrosheet_ct),
        ("_rels/.rels".to_owned(), root_rels("xl/workbook.xml")),
        ("xl/workbook.xml".to_owned(), workbook()),
        (
            "xl/custom/sheet1.xml".to_owned(),
            format!(r#"<macrosheet xmlns="{SHEET_NS}"/>"#).into_bytes(),
        ),
    ]);
    let report = run("macro-sheet.xlsx", &macrosheet_xlsx);
    assert_external(&report, AdmissionReason::ActiveContentPresent);
    let finding = report
        .active_content
        .iter()
        .find(|finding| finding.kind == ActiveContentKind::Macro)
        .unwrap_or_else(|| panic!("missing macrosheet finding: {report:?}"));
    assert!(
        finding.evidence.to_ascii_lowercase().contains("macrosheet"),
        "{finding:?}"
    );

    let webext_docx = docx_with(&[(
        "webextensions/webextension1.xml",
        br#"<webextension xmlns="http://schemas.microsoft.com/office/webextensions/webextension/2010/11"/>"#,
    )]);
    let report = run("web-extension.docx", &webext_docx);
    assert_external(&report, AdmissionReason::ActiveContentPresent);
    assert!(
        report
            .active_content
            .iter()
            .any(|finding| finding.kind == ActiveContentKind::WebExtension
                && finding.evidence.contains("webextension1.xml")),
        "{report:?}"
    );

    let taskpane_ct = content_types(&[
        ("xl/workbook.xml", SHEET_CT),
        ("xl/custom/taskpane1.xml", TASKPANE_CT),
    ]);
    let taskpane_xlsx = zip(&[
        ("[Content_Types].xml".to_owned(), taskpane_ct),
        ("_rels/.rels".to_owned(), root_rels("xl/workbook.xml")),
        ("xl/workbook.xml".to_owned(), workbook()),
        (
            "xl/custom/taskpane1.xml".to_owned(),
            b"<taskpane/>".to_vec(),
        ),
    ]);
    let report = run("taskpane.xlsx", &taskpane_xlsx);
    assert_external(&report, AdmissionReason::ActiveContentPresent);
    assert!(
        report
            .active_content
            .iter()
            .any(|finding| finding.kind == ActiveContentKind::WebExtension),
        "{report:?}"
    );

    let webext_ct = content_types(&[
        ("xl/workbook.xml", SHEET_CT),
        ("xl/custom/addin.xml", WEBEXT_CT),
    ]);
    let webext_xlsx = zip(&[
        ("[Content_Types].xml".to_owned(), webext_ct),
        ("_rels/.rels".to_owned(), root_rels("xl/workbook.xml")),
        ("xl/workbook.xml".to_owned(), workbook()),
        (
            "xl/custom/addin.xml".to_owned(),
            b"<webextension/>".to_vec(),
        ),
    ]);
    let report = run("webextension-type.xlsx", &webext_xlsx);
    assert_external(&report, AdmissionReason::ActiveContentPresent);
    assert!(
        report
            .active_content
            .iter()
            .any(|finding| finding.kind == ActiveContentKind::WebExtension),
        "{report:?}"
    );
}

#[test]
fn custom_ui_parts_and_relationships_are_active_content() {
    let custom_ui_docx = docx_with(&[("customUI/customUI14.xml", b"<mso14:customUI/>")]);
    let report = run("custom-ui.docx", &custom_ui_docx);
    assert_external(&report, AdmissionReason::ActiveContentPresent);
    assert!(
        report
            .active_content
            .iter()
            .any(|finding| finding.kind == ActiveContentKind::CustomUi
                && finding.evidence.contains("customUI14.xml")),
        "{report:?}"
    );

    let ribbon_ct = content_types(&[
        ("xl/workbook.xml", SHEET_CT),
        ("xl/custom/ribbon.xml", CUSTOMUI_CT),
    ]);
    let ribbon_xlsx = zip(&[
        ("[Content_Types].xml".to_owned(), ribbon_ct),
        ("_rels/.rels".to_owned(), root_rels("xl/workbook.xml")),
        ("xl/workbook.xml".to_owned(), workbook()),
        ("xl/custom/ribbon.xml".to_owned(), b"<customUI/>".to_vec()),
    ]);
    let report = run("custom-ui-type.xlsx", &ribbon_xlsx);
    assert_external(&report, AdmissionReason::ActiveContentPresent);
    assert!(
        report
            .active_content
            .iter()
            .any(|finding| finding.kind == ActiveContentKind::CustomUi),
        "{report:?}"
    );

    let custom_ui_rel = internal_relationship(
        "http://schemas.microsoft.com/office/2006/relationships/ui/extensibility",
        "ribbon/custom.xml",
    );
    let custom_ui_rel_docx = docx_with(&[
        ("word/_rels/document.xml.rels", custom_ui_rel.as_slice()),
        ("word/ribbon/custom.xml", b"<customUI/>"),
    ]);
    let report = run("custom-ui-rel.docx", &custom_ui_rel_docx);
    assert_external(&report, AdmissionReason::ActiveContentPresent);
    assert!(
        report
            .active_content
            .iter()
            .any(|finding| finding.kind == ActiveContentKind::CustomUi
                && finding.evidence.contains("document.xml.rels")),
        "{report:?}"
    );
}

#[test]
fn active_content_dominates_read_only_and_keeps_protection_evidence() {
    let settings = format!(
        r#"<?xml version="1.0"?><w:settings xmlns:w="{WORD_NS}"><w:documentProtection w:edit="readOnly" w:enforcement="1"/></w:settings>"#
    );
    let bytes = docx_with(&[
        ("word/settings.xml", settings.as_bytes()),
        ("word/vbaProject.bin", b"synthetic-macro-bytes"),
    ]);
    let report = run("macro-protected.docx", &bytes);
    assert_external(&report, AdmissionReason::ActiveContentPresent);
    assert_eq!(report.integrity, Integrity::Verified);
    assert!(!report.reasons.contains(&AdmissionReason::ProtectionPresent));
    assert!(report
        .protection
        .iter()
        .any(|finding| finding.kind == ProtectionKind::EditRestricted));
    assert!(report
        .active_content
        .iter()
        .any(|finding| finding.kind == ActiveContentKind::Macro));
    assert!(!report.writeback.permitted);
    assert_eq!(
        report.fallbacks,
        vec![FallbackPath::DownloadOriginal, FallbackPath::OpenExternally]
    );
}

#[test]
fn internal_relationships_cannot_target_external_locations() {
    let assess = |target: &str, mode: &str| {
        let rels = format!(
            r#"<Relationships xmlns="{PKG_REL_NS}">
                <Relationship Id="rId1" Type="{REL_NS}/hyperlink" Target="{target}" {mode}/>
            </Relationships>"#
        );
        let bytes = docx_with(&[("word/_rels/document.xml.rels", rels.as_bytes())]);
        run("links.docx", &bytes)
    };
    for mode in ["", r#"TargetMode="Internal""#] {
        for target in [
            "https://example.invalid/reference",
            "mailto&#58;user@example.invalid",
            "//example.invalid/reference",
            r"\\example.invalid\reference",
        ] {
            assert_blocked(&assess(target, mode), AdmissionReason::InvalidXml);
        }
        assert_eq!(
            assess("document.xml#section:1", mode).outcome,
            AdmissionOutcome::Editable
        );
    }
}

#[test]
fn passive_external_relationships_require_a_recognized_type_uri() {
    let assess = |kind: &str| {
        let rels = external_relationship(kind, "https://example.invalid/reference");
        let bytes = docx_with(&[("word/_rels/document.xml.rels", &rels)]);
        run("links.docx", &bytes)
    };
    for kind in [
        "http://purl.oclc.org/ooxml/officeDocument/relationships/hyperlink",
        "http://schemas.openxmlformats.org/officeDocument/2006/relationships/image",
        "http://schemas.microsoft.com/office/2007/relationships/media",
    ] {
        assert_eq!(assess(kind).outcome, AdmissionOutcome::Editable);
    }
    for kind in [
        "urn:unrelated/hyperlink",
        "https://example.invalid/image",
        "http://schemas.openxmlformats.org/officeDocument/2006/relationships/Hyperlink",
    ] {
        let report = assess(kind);
        assert_external(&report, AdmissionReason::ActiveContentPresent);
        assert!(report
            .active_content
            .iter()
            .any(|finding| finding.kind == ActiveContentKind::ExternalReference));
    }
}

#[test]
fn passive_external_hyperlinks_do_not_make_a_file_active() {
    let hyperlink = external_relationship(
        "http://schemas.openxmlformats.org/officeDocument/2006/relationships/hyperlink",
        "https://example.invalid/reference",
    );
    let bytes = docx_with(&[("word/_rels/document.xml.rels", hyperlink.as_slice())]);
    let report = run("links.docx", &bytes);
    assert_eq!(report.outcome, AdmissionOutcome::Editable, "{report:?}");
    assert!(report.active_content.is_empty());
}

// ── Encryption ──────────────────────────────────────────────────────────────

#[test]
fn encrypted_office_containers_require_external_handling() {
    let mut encrypted_ole = vec![0xD0, 0xCF, 0x11, 0xE0, 0xA1, 0xB1, 0x1A, 0xE1];
    encrypted_ole.extend_from_slice(b"E\0n\0c\0r\0y\0p\0t\0e\0d\0P\0a\0c\0k\0a\0g\0e\0");
    let report = run("secret.docx", &encrypted_ole);
    assert_external(&report, AdmissionReason::Encrypted);
    assert_eq!(report.integrity, Integrity::Encrypted);
    assert_eq!(report.format.container, ContainerKind::Ole2Encrypted);
    assert!(report.active_content.is_empty());
    assert_eq!(
        report.fallbacks,
        vec![FallbackPath::DownloadOriginal, FallbackPath::OpenExternally]
    );

    let mut encrypted_zip = vec![b'P', b'K', 3, 4, 0x14, 0, 0x01, 0];
    encrypted_zip.extend_from_slice(&[0u8; 32]);
    let report = run("secret.docx", &encrypted_zip);
    assert_external(&report, AdmissionReason::Encrypted);
    assert_eq!(report.integrity, Integrity::Encrypted);
    assert_eq!(report.format.container, ContainerKind::Zip);

    let no_download = run_with(
        "secret.docx",
        None,
        &encrypted_ole,
        permissions(
            PermissionState::Allowed,
            PermissionState::Denied,
            PermissionState::Allowed,
        ),
    );
    assert_external(&no_download, AdmissionReason::Encrypted);
    assert!(no_download.fallbacks.is_empty());
    assert!(no_download
        .reasons
        .contains(&AdmissionReason::DownloadPermissionDenied));
}

#[test]
fn zip_central_directory_and_ascii_ole2_encryption_markers_are_blocked() {
    let mut bytes = docx_with(&[]);
    assert!(mark_central_entry_encrypted(
        &mut bytes,
        "word/document.xml"
    ));
    let report = run("central-encrypted.docx", &bytes);
    assert_external(&report, AdmissionReason::Encrypted);
    assert_eq!(report.integrity, Integrity::Encrypted);
    assert_eq!(report.format.container, ContainerKind::Zip);
    assert!(!report.writeback.permitted);

    let mut ascii_ole = vec![0xD0, 0xCF, 0x11, 0xE0, 0xA1, 0xB1, 0x1A, 0xE1];
    ascii_ole.extend_from_slice(b"EncryptionInfo");
    let report = run("ascii-encrypted.xlsx", &ascii_ole);
    assert_external(&report, AdmissionReason::Encrypted);
    assert_eq!(report.integrity, Integrity::Encrypted);
    assert_eq!(report.format.container, ContainerKind::Ole2Encrypted);
}

// ── Protection ──────────────────────────────────────────────────────────────

#[test]
fn enforced_and_recommended_protection_is_read_only_and_keeps_the_original() {
    let enforced =
        docx_with_settings(r#"<w:documentProtection w:edit="readOnly" w:enforcement="1"/>"#);
    let report = run("protected.docx", &enforced);
    assert_eq!(report.outcome, AdmissionOutcome::ReadOnly, "{report:?}");
    assert_eq!(report.integrity, Integrity::Verified);
    assert_eq!(report.reasons, vec![AdmissionReason::ProtectionPresent]);
    assert!(report
        .protection
        .iter()
        .any(|finding| finding.kind == ProtectionKind::EditRestricted
            && finding.part == "word/settings.xml"));
    assert!(!report.writeback.permitted);
    assert_eq!(
        report.fallbacks,
        vec![
            FallbackPath::ViewReadOnly,
            FallbackPath::DownloadOriginal,
            FallbackPath::OpenExternally
        ]
    );

    let unenforced =
        docx_with_settings(r#"<w:documentProtection w:edit="readOnly" w:enforcement="0"/>"#);
    assert_eq!(
        run("unprotected.docx", &unenforced).outcome,
        AdmissionOutcome::Editable
    );

    let recommended = docx_with_settings(r#"<w:writeProtection w:recommended="1"/>"#);
    let report = run("recommended.docx", &recommended);
    assert_eq!(report.outcome, AdmissionOutcome::ReadOnly);
    assert!(report
        .protection
        .iter()
        .any(|finding| finding.kind == ProtectionKind::ReadOnlyRecommended));

    let password = docx_with_settings(r#"<w:writeProtection w:hash="synthetic-hash"/>"#);
    let report = run("password.docx", &password);
    assert_eq!(report.outcome, AdmissionOutcome::ReadOnly);
    assert!(report
        .protection
        .iter()
        .any(|finding| finding.kind == ProtectionKind::PasswordToModify));

    let workbook_xml = format!(
        r#"<?xml version="1.0"?><workbook xmlns="{SHEET_NS}"><fileSharing readOnlyRecommended="1"/><sheets><sheet name="Sheet1" sheetId="1"/></sheets></workbook>"#
    );
    let report = run("recommended.xlsx", &xlsx_with_main(workbook_xml.as_bytes()));
    assert_eq!(report.outcome, AdmissionOutcome::ReadOnly);
    assert!(report
        .protection
        .iter()
        .any(|finding| finding.kind == ProtectionKind::ReadOnlyRecommended));

    let locked_structure = format!(
        r#"<?xml version="1.0"?><workbook xmlns="{SHEET_NS}"><workbookProtection lockStructure="1"/><sheets><sheet name="Sheet1" sheetId="1"/></sheets></workbook>"#
    );
    let report = run("locked.xlsx", &xlsx_with_main(locked_structure.as_bytes()));
    assert_eq!(report.outcome, AdmissionOutcome::ReadOnly);
    assert!(report
        .protection
        .iter()
        .any(|finding| finding.kind == ProtectionKind::WorkbookStructureLocked));

    let sheet_xml = format!(
        r#"<?xml version="1.0"?><worksheet xmlns="{SHEET_NS}"><sheetData/><sheetProtection sheet="1" objects="1"/></worksheet>"#
    );
    let report = run(
        "protected-sheet.xlsx",
        &xlsx_with(&[("xl/worksheets/sheet1.xml", sheet_xml.as_bytes())]),
    );
    assert_eq!(report.outcome, AdmissionOutcome::ReadOnly);
    assert!(report
        .protection
        .iter()
        .any(|finding| finding.kind == ProtectionKind::SheetProtected
            && finding.part == "xl/worksheets/sheet1.xml"));

    let ppt_main = format!(
        r#"<?xml version="1.0"?><p:presentation xmlns:p="{PPT_NS}"><p:modifyVerifier cryptProviderType="rsaAES"/></p:presentation>"#
    );
    let report = run("protected.pptx", &pptx_with_main(ppt_main.as_bytes()));
    assert_eq!(report.outcome, AdmissionOutcome::ReadOnly);
    assert!(report
        .protection
        .iter()
        .any(|finding| finding.kind == ProtectionKind::PasswordToModify));

    let custom_props = r#"<?xml version="1.0"?><Properties xmlns="http://schemas.openxmlformats.org/officeDocument/2006/custom-properties" xmlns:vt="http://schemas.openxmlformats.org/officeDocument/2006/docPropsVTypes"><property fmtid="{D5CDD505-2E9C-101B-9397-08002B2CF9AE}" pid="2" name="_MarkAsFinal"><vt:bool>true</vt:bool></property></Properties>"#;
    let report = run(
        "final.docx",
        &docx_with(&[("docProps/custom.xml", custom_props.as_bytes())]),
    );
    assert_eq!(report.outcome, AdmissionOutcome::ReadOnly);
    assert!(report
        .protection
        .iter()
        .any(|finding| finding.kind == ProtectionKind::MarkedAsFinal));
}

#[test]
fn namespace_declarations_cannot_mask_word_protection() {
    let bytes = docx_with_settings(
        r#"<w:documentProtection xmlns:enforcement="urn:example" w:enforcement="1"/>"#,
    );
    let report = run("protected.docx", &bytes);
    assert_eq!(report.outcome, AdmissionOutcome::ReadOnly);
    assert!(report
        .protection
        .iter()
        .any(|finding| finding.kind == ProtectionKind::EditRestricted));
    assert!(!report.writeback.permitted);
}

#[test]
fn ambiguous_protection_attributes_are_blocked_in_either_order() {
    for attributes in [
        r#"x:enforcement="0" w:enforcement="1""#,
        r#"w:enforcement="1" x:enforcement="0""#,
    ] {
        let bytes = docx_with_settings(&format!(
            r#"<w:documentProtection xmlns:x="urn:example" {attributes}/>"#
        ));
        assert_blocked(&run("ambiguous.docx", &bytes), AdmissionReason::InvalidXml);
    }
}

#[test]
fn protected_chart_and_dialog_sheets_are_read_only() {
    let chart = format!(
        r#"<?xml version="1.0"?><chartsheet xmlns="{SHEET_NS}"><sheetProtection content="1"/></chartsheet>"#
    );
    let report = run(
        "protected-chart.xlsx",
        &xlsx_with(&[("xl/chartsheets/sheet1.xml", chart.as_bytes())]),
    );
    assert_eq!(report.outcome, AdmissionOutcome::ReadOnly, "{report:?}");
    assert_eq!(report.reasons, vec![AdmissionReason::ProtectionPresent]);
    assert!(
        report
            .protection
            .iter()
            .any(|finding| finding.kind == ProtectionKind::SheetProtected
                && finding.part == "xl/chartsheets/sheet1.xml"),
        "{report:?}"
    );
    assert!(!report.writeback.permitted);

    let dialog = format!(
        r#"<?xml version="1.0"?><dialogsheet xmlns="{SHEET_NS}"><sheetProtection sheet="1"/></dialogsheet>"#
    );
    let report = run(
        "protected-dialog.xlsx",
        &xlsx_with(&[("xl/dialogsheets/sheet1.xml", dialog.as_bytes())]),
    );
    assert_eq!(report.outcome, AdmissionOutcome::ReadOnly, "{report:?}");
    assert!(
        report
            .protection
            .iter()
            .any(|finding| finding.kind == ProtectionKind::SheetProtected
                && finding.part == "xl/dialogsheets/sheet1.xml"),
        "{report:?}"
    );
}

#[test]
fn sheet_protection_is_found_by_content_type_outside_standard_folders() {
    let worksheet_ct = content_types(&[
        ("xl/workbook.xml", SHEET_CT),
        ("xl/custom/worksheet.xml", WORKSHEET_CT),
    ]);
    let worksheet_package = zip(&[
        ("[Content_Types].xml".to_owned(), worksheet_ct),
        ("_rels/.rels".to_owned(), root_rels("xl/workbook.xml")),
        ("xl/workbook.xml".to_owned(), workbook()),
        (
            "xl/custom/worksheet.xml".to_owned(),
            format!(
                r#"<worksheet xmlns="{SHEET_NS}"><sheetData/><sheetProtection sheet="1"/></worksheet>"#
            )
            .into_bytes(),
        ),
    ]);
    let report = run("protected-custom-worksheet.xlsx", &worksheet_package);
    assert_eq!(report.outcome, AdmissionOutcome::ReadOnly, "{report:?}");
    assert!(
        report
            .protection
            .iter()
            .any(|finding| finding.kind == ProtectionKind::SheetProtected
                && finding.part == "xl/custom/worksheet.xml"),
        "{report:?}"
    );

    let secondary_ct = content_types(&[
        ("xl/workbook.xml", SHEET_CT),
        ("xl/custom/chart.xml", CHARTSHEET_CT),
        ("xl/custom/dialog.xml", DIALOGSHEET_CT),
    ]);
    let secondary_package = zip(&[
        ("[Content_Types].xml".to_owned(), secondary_ct),
        ("_rels/.rels".to_owned(), root_rels("xl/workbook.xml")),
        ("xl/workbook.xml".to_owned(), workbook()),
        (
            "xl/custom/chart.xml".to_owned(),
            format!(
                r#"<chartsheet xmlns="{SHEET_NS}"><sheetProtection content="1"/></chartsheet>"#
            )
            .into_bytes(),
        ),
        (
            "xl/custom/dialog.xml".to_owned(),
            format!(
                r#"<dialogsheet xmlns="{SHEET_NS}"><sheetProtection sheet="1"/></dialogsheet>"#
            )
            .into_bytes(),
        ),
    ]);
    let report = run("protected-custom-secondary.xlsx", &secondary_package);
    assert_eq!(report.outcome, AdmissionOutcome::ReadOnly, "{report:?}");
    for part in ["xl/custom/chart.xml", "xl/custom/dialog.xml"] {
        assert!(
            report
                .protection
                .iter()
                .any(|finding| finding.kind == ProtectionKind::SheetProtected
                    && finding.part == part),
            "missing {part}: {report:?}"
        );
    }
}

#[test]
fn word_protection_and_mark_as_final_are_found_outside_conventional_part_paths() {
    let settings = format!(
        r#"<?xml version="1.0"?><w:settings xmlns:w="{WORD_NS}"><w:documentProtection w:edit="readOnly" w:enforcement="1"/></w:settings>"#
    );
    let settings_ct = content_types(&[
        ("word/document.xml", WORD_CT),
        ("word/custom/settings2.xml", WORD_SETTINGS_CT),
    ]);
    let settings_package = zip(&[
        ("[Content_Types].xml".to_owned(), settings_ct),
        ("_rels/.rels".to_owned(), root_rels("word/document.xml")),
        ("word/document.xml".to_owned(), word_document()),
        (
            "word/custom/settings2.xml".to_owned(),
            settings.into_bytes(),
        ),
    ]);
    let report = run("custom-settings.docx", &settings_package);
    assert_eq!(report.outcome, AdmissionOutcome::ReadOnly, "{report:?}");
    assert!(
        report
            .protection
            .iter()
            .any(|finding| finding.kind == ProtectionKind::EditRestricted
                && finding.part == "word/custom/settings2.xml"),
        "{report:?}"
    );

    let custom_props = r#"<?xml version="1.0"?><Properties xmlns="http://schemas.openxmlformats.org/officeDocument/2006/custom-properties" xmlns:vt="http://schemas.openxmlformats.org/officeDocument/2006/docPropsVTypes"><property fmtid="{D5CDD505-2E9C-101B-9397-08002B2CF9AE}" pid="2" name="_MarkAsFinal"><vt:bool>true</vt:bool></property></Properties>"#;
    let custom_ct = content_types(&[
        ("word/document.xml", WORD_CT),
        ("docProps/custom-final.xml", CUSTOM_PROPS_CT),
    ]);
    let custom_package = zip(&[
        ("[Content_Types].xml".to_owned(), custom_ct),
        ("_rels/.rels".to_owned(), root_rels("word/document.xml")),
        ("word/document.xml".to_owned(), word_document()),
        (
            "docProps/custom-final.xml".to_owned(),
            custom_props.as_bytes().to_vec(),
        ),
    ]);
    let report = run("custom-props.docx", &custom_package);
    assert_eq!(report.outcome, AdmissionOutcome::ReadOnly, "{report:?}");
    assert!(
        report
            .protection
            .iter()
            .any(|finding| finding.kind == ProtectionKind::MarkedAsFinal
                && finding.part == "docProps/custom-final.xml"),
        "{report:?}"
    );
}

#[test]
fn protection_carriers_follow_iso_29500_schema() {
    // ISO/IEC 29500-1 §17.15.1.95 CT_WriteProtection uses `w:recommended`
    // (and AG_Password `w:hashValue`); retain defensive detection of the
    // standalone `w:readOnlyRecommended` marker with CT_OnOff default-true
    // semantics when `w:val` is omitted.
    let recommended = docx_with_settings(r#"<w:writeProtection w:recommended="1"/>"#);
    let report = run("write-protection-recommended.docx", &recommended);
    assert_eq!(report.outcome, AdmissionOutcome::ReadOnly, "{report:?}");
    assert!(
        report
            .protection
            .iter()
            .any(|finding| finding.kind == ProtectionKind::ReadOnlyRecommended),
        "{report:?}"
    );

    let recommended_off = docx_with_settings(r#"<w:writeProtection w:recommended="0"/>"#);
    assert_eq!(
        run("write-protection-off.docx", &recommended_off).outcome,
        AdmissionOutcome::Editable
    );

    let standalone = docx_with_settings(r#"<w:readOnlyRecommended/>"#);
    let report = run("standalone-readonly.docx", &standalone);
    assert_eq!(report.outcome, AdmissionOutcome::ReadOnly, "{report:?}");
    assert!(
        report
            .protection
            .iter()
            .any(|finding| finding.kind == ProtectionKind::ReadOnlyRecommended),
        "{report:?}"
    );

    let standalone_off = docx_with_settings(r#"<w:readOnlyRecommended w:val="0"/>"#);
    assert_eq!(
        run("standalone-off.docx", &standalone_off).outcome,
        AdmissionOutcome::Editable
    );

    let modern_hash = docx_with_settings(r#"<w:writeProtection w:hashValue="c3ludGhldGlj"/>"#);
    let report = run("write-protection-hashvalue.docx", &modern_hash);
    assert_eq!(report.outcome, AdmissionOutcome::ReadOnly, "{report:?}");
    assert!(
        report
            .protection
            .iter()
            .any(|finding| finding.kind == ProtectionKind::PasswordToModify),
        "{report:?}"
    );

    // ISO/IEC 29500-1 §18.2.9 CT_FileSharing: legacy reservationPassword and
    // modern hashValue both protect modification.
    for attr in [
        r#"reservationPassword="ABCD""#,
        r#"hashValue="synthetic-hash-value""#,
    ] {
        let workbook_xml = format!(
            r#"<?xml version="1.0"?><workbook xmlns="{SHEET_NS}"><fileSharing {attr}/><sheets><sheet name="Sheet1" sheetId="1"/></sheets></workbook>"#
        );
        let report = run(
            "file-sharing-password.xlsx",
            &xlsx_with_main(workbook_xml.as_bytes()),
        );
        assert_eq!(
            report.outcome,
            AdmissionOutcome::ReadOnly,
            "{attr}: {report:?}"
        );
        assert!(
            report
                .protection
                .iter()
                .any(|finding| finding.kind == ProtectionKind::PasswordToModify),
            "{attr}: {report:?}"
        );
    }

    // ISO/IEC 29500-1 §18.2.32 CT_WorkbookProtection: window/revision locks
    // and revision password hashes all protect the workbook.
    for attr in [
        r#"lockWindows="1""#,
        r#"lockRevision="1""#,
        r#"revisionsPassword="ABCD""#,
        r#"revisionsHashValue="synthetic-revision-hash""#,
    ] {
        let workbook_xml = format!(
            r#"<?xml version="1.0"?><workbook xmlns="{SHEET_NS}"><workbookProtection {attr}/><sheets><sheet name="Sheet1" sheetId="1"/></sheets></workbook>"#
        );
        let report = run(
            "workbook-protection.xlsx",
            &xlsx_with_main(workbook_xml.as_bytes()),
        );
        assert_eq!(
            report.outcome,
            AdmissionOutcome::ReadOnly,
            "{attr}: {report:?}"
        );
        assert!(
            report
                .protection
                .iter()
                .any(|finding| finding.kind == ProtectionKind::WorkbookStructureLocked),
            "{attr}: {report:?}"
        );
    }

    // ISO/IEC 29500-1 §18.3.1.36 CT_SheetProtection: objects/password hashes
    // protect a sheet even when `sheet="0"`.
    for attr in [
        r#"sheet="0" objects="1""#,
        r#"sheet="0" password="ABCD""#,
        r#"sheet="0" hashValue="synthetic-sheet-hash""#,
    ] {
        let sheet_xml = format!(
            r#"<?xml version="1.0"?><worksheet xmlns="{SHEET_NS}"><sheetData/><sheetProtection {attr}/></worksheet>"#
        );
        let report = run(
            "sheet-protection.xlsx",
            &xlsx_with(&[("xl/worksheets/sheet1.xml", sheet_xml.as_bytes())]),
        );
        assert_eq!(
            report.outcome,
            AdmissionOutcome::ReadOnly,
            "{attr}: {report:?}"
        );
        assert!(
            report
                .protection
                .iter()
                .any(|finding| finding.kind == ProtectionKind::SheetProtected),
            "{attr}: {report:?}"
        );
    }

    let unprotected_sheet = format!(
        r#"<?xml version="1.0"?><worksheet xmlns="{SHEET_NS}"><sheetData/><sheetProtection sheet="0"/></worksheet>"#
    );
    let report = run(
        "unprotected-sheet.xlsx",
        &xlsx_with(&[("xl/worksheets/sheet1.xml", unprotected_sheet.as_bytes())]),
    );
    assert_eq!(report.outcome, AdmissionOutcome::Editable, "{report:?}");
}

#[test]
fn self_closing_mark_as_final_property_does_not_leak_state() {
    let standalone = r#"<?xml version="1.0"?><Properties xmlns="http://schemas.openxmlformats.org/officeDocument/2006/custom-properties" xmlns:vt="http://schemas.openxmlformats.org/officeDocument/2006/docPropsVTypes"><property fmtid="{D5CDD505-2E9C-101B-9397-08002B2CF9AE}" pid="2" name="_MarkAsFinal"/></Properties>"#;
    let report = run(
        "self-closing-final.docx",
        &docx_with(&[("docProps/custom.xml", standalone.as_bytes())]),
    );
    assert_eq!(report.outcome, AdmissionOutcome::Editable, "{report:?}");
    assert!(report.protection.is_empty(), "{report:?}");

    // A self-closing `_MarkAsFinal` property must not make a later unrelated
    // boolean appear to belong to it.
    let leaked = r#"<?xml version="1.0"?><Properties xmlns="http://schemas.openxmlformats.org/officeDocument/2006/custom-properties" xmlns:vt="http://schemas.openxmlformats.org/officeDocument/2006/docPropsVTypes"><property fmtid="{D5CDD505-2E9C-101B-9397-08002B2CF9AE}" pid="2" name="_MarkAsFinal"/><vt:bool>true</vt:bool></Properties>"#;
    let report = run(
        "self-closing-leak.docx",
        &docx_with(&[("docProps/custom.xml", leaked.as_bytes())]),
    );
    assert_eq!(report.outcome, AdmissionOutcome::Editable, "{report:?}");
    assert!(report.protection.is_empty(), "{report:?}");
}

#[test]
fn xml_entity_smuggling_in_attributes_and_bool_text_is_resolved() {
    // Each numeric entity decodes to a character that the detector depends
    // on; every attribute consumer must unescape before classifying.
    let ole_rels = internal_relationship(
        "http://schemas.openxmlformats.org/officeDocument/2006/relationships/&#111;leObject",
        "payload.bin",
    );
    let report = run(
        "entity-ole.docx",
        &docx_with(&[
            ("word/_rels/document.xml.rels", ole_rels.as_slice()),
            ("word/payload.bin", b"synthetic-ole".as_slice()),
        ]),
    );
    assert_external(&report, AdmissionReason::ActiveContentPresent);
    assert!(
        report
            .active_content
            .iter()
            .any(|finding| finding.kind == ActiveContentKind::OleEmbedding),
        "{report:?}"
    );

    let vba_rels = internal_relationship(
        "http://schemas.openxmlformats.org/officeDocument/2006/relationships/&#118;baProject",
        "payload.bin",
    );
    let report = run(
        "entity-vba-rel.docx",
        &docx_with(&[
            ("word/_rels/document.xml.rels", vba_rels.as_slice()),
            ("word/payload.bin", b"synthetic-vba".as_slice()),
        ]),
    );
    assert_external(&report, AdmissionReason::ActiveContentPresent);
    assert!(
        report
            .active_content
            .iter()
            .any(|finding| finding.kind == ActiveContentKind::Macro),
        "{report:?}"
    );

    let vba_ct = format!(
        r#"<?xml version="1.0"?><Types xmlns="{CT_NS}"><Override PartName="/word/document.xml" ContentType="{WORD_CT}"/><Override PartName="/word/payload.bin" ContentType="application/vnd.ms-office.&#118;baProject"/></Types>"#
    );
    let vba_ct_package = zip(&[
        ("[Content_Types].xml".to_owned(), vba_ct.into_bytes()),
        ("_rels/.rels".to_owned(), root_rels("word/document.xml")),
        ("word/document.xml".to_owned(), word_document()),
        ("word/payload.bin".to_owned(), b"synthetic-vba".to_vec()),
    ]);
    let report = run("entity-vba-ct.docx", &vba_ct_package);
    assert_external(&report, AdmissionReason::ActiveContentPresent);
    assert!(
        report
            .active_content
            .iter()
            .any(|finding| finding.kind == ActiveContentKind::Macro),
        "{report:?}"
    );

    let encoded_external = format!(
        r#"<?xml version="1.0"?><Relationships xmlns="{PKG_REL_NS}"><Relationship Id="rId9" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/customThing" Target="https://example.invalid/adapter" TargetMode="&#69;xternal"/></Relationships>"#
    );
    let report = run(
        "entity-external.docx",
        &docx_with(&[("word/_rels/document.xml.rels", encoded_external.as_bytes())]),
    );
    assert_external(&report, AdmissionReason::ActiveContentPresent);
    assert!(
        report
            .active_content
            .iter()
            .any(|finding| finding.kind == ActiveContentKind::ExternalReference),
        "{report:?}"
    );

    let enforced =
        docx_with_settings(r#"<w:documentProtection w:edit="readOnly" w:enforcement="&#49;"/>"#);
    let report = run("entity-enforcement.docx", &enforced);
    assert_eq!(report.outcome, AdmissionOutcome::ReadOnly, "{report:?}");
    assert!(
        report
            .protection
            .iter()
            .any(|finding| finding.kind == ProtectionKind::EditRestricted),
        "{report:?}"
    );

    let sheet_xml = format!(
        r#"<?xml version="1.0"?><worksheet xmlns="{SHEET_NS}"><sheetData/><sheetProtection sheet="&#49;"/></worksheet>"#
    );
    let report = run(
        "entity-sheet.xlsx",
        &xlsx_with(&[("xl/worksheets/sheet1.xml", sheet_xml.as_bytes())]),
    );
    assert_eq!(report.outcome, AdmissionOutcome::ReadOnly, "{report:?}");
    assert!(
        report
            .protection
            .iter()
            .any(|finding| finding.kind == ProtectionKind::SheetProtected),
        "{report:?}"
    );

    let encoded_name = r#"<?xml version="1.0"?><Properties xmlns="http://schemas.openxmlformats.org/officeDocument/2006/custom-properties" xmlns:vt="http://schemas.openxmlformats.org/officeDocument/2006/docPropsVTypes"><property fmtid="{D5CDD505-2E9C-101B-9397-08002B2CF9AE}" pid="2" name="&#95;MarkAsFinal"><vt:bool>true</vt:bool></property></Properties>"#;
    let report = run(
        "entity-property-name.docx",
        &docx_with(&[("docProps/custom.xml", encoded_name.as_bytes())]),
    );
    assert_eq!(report.outcome, AdmissionOutcome::ReadOnly, "{report:?}");
    assert!(
        report
            .protection
            .iter()
            .any(|finding| finding.kind == ProtectionKind::MarkedAsFinal),
        "{report:?}"
    );

    let encoded_bool = r#"<?xml version="1.0"?><Properties xmlns="http://schemas.openxmlformats.org/officeDocument/2006/custom-properties" xmlns:vt="http://schemas.openxmlformats.org/officeDocument/2006/docPropsVTypes"><property fmtid="{D5CDD505-2E9C-101B-9397-08002B2CF9AE}" pid="2" name="_MarkAsFinal"><vt:bool>&#116;rue</vt:bool></property></Properties>"#;
    let report = run(
        "entity-property-bool.docx",
        &docx_with(&[("docProps/custom.xml", encoded_bool.as_bytes())]),
    );
    assert_eq!(report.outcome, AdmissionOutcome::ReadOnly, "{report:?}");
    assert_eq!(report.integrity, Integrity::Verified);
    assert!(
        report
            .protection
            .iter()
            .any(|finding| finding.kind == ProtectionKind::MarkedAsFinal),
        "{report:?}"
    );
}

#[test]
fn ordinary_word_elements_require_well_formed_attributes() {
    let assess = |body: &str| {
        let xml =
            format!(r#"<w:document xmlns:w="{WORD_NS}"><w:body>{body}</w:body></w:document>"#);
        run("attributes.docx", &docx_with_main(xml.as_bytes()))
    };
    assert_eq!(
        assess(r#"<w:p label="a &lt; b &amp; c"/>"#).outcome,
        AdmissionOutcome::Editable
    );
    for body in [
        r#"<w:p label="&bogus;"/>"#,
        r#"<w:p label="a < b"></w:p>"#,
        r#"<w:p label="one" label="two"/>"#,
    ] {
        assert_blocked(&assess(body), AdmissionReason::InvalidXml);
    }
}

#[test]
fn malformed_xml_entities_fail_closed_as_invalid_xml() {
    let bad_attribute =
        docx_with_settings(r#"<w:documentProtection w:edit="readOnly" w:enforcement="&bogus;"/>"#);
    let report = run("bad-entity-attr.docx", &bad_attribute);
    assert_blocked(&report, AdmissionReason::InvalidXml);

    let bad_bool = r#"<?xml version="1.0"?><Properties xmlns="http://schemas.openxmlformats.org/officeDocument/2006/custom-properties" xmlns:vt="http://schemas.openxmlformats.org/officeDocument/2006/docPropsVTypes"><property fmtid="{D5CDD505-2E9C-101B-9397-08002B2CF9AE}" pid="2" name="_MarkAsFinal"><vt:bool>&bogus;</vt:bool></property></Properties>"#;
    let report = run(
        "bad-entity-bool.docx",
        &docx_with(&[("docProps/custom.xml", bad_bool.as_bytes())]),
    );
    assert_blocked(&report, AdmissionReason::InvalidXml);
}

// ── Corruption / structural mismatch ────────────────────────────────────────

#[test]
fn corrupt_truncated_and_structurally_invalid_containers_are_blocked() {
    let report = run("broken.docx", b"not a zip or an office container");
    assert_blocked(&report, AdmissionReason::FormatMismatch);
    assert_eq!(report.integrity, Integrity::Corrupt);

    let mut truncated = docx_with(&[]);
    truncated.truncate(truncated.len() - 10);
    assert_blocked(
        &run("truncated.docx", &truncated),
        AdmissionReason::ZipCorrupt,
    );

    let missing_content_types = zip(&[
        ("_rels/.rels".to_owned(), root_rels("word/document.xml")),
        ("word/document.xml".to_owned(), word_document()),
    ]);
    assert_blocked(
        &run("missing-types.docx", &missing_content_types),
        AdmissionReason::MissingRequiredPart,
    );

    let missing_rels = zip(&[
        (
            "[Content_Types].xml".to_owned(),
            content_types(&[("word/document.xml", WORD_CT)]),
        ),
        ("word/document.xml".to_owned(), word_document()),
    ]);
    assert_blocked(
        &run("missing-rels.docx", &missing_rels),
        AdmissionReason::MissingRequiredPart,
    );

    let missing_main = zip(&[
        (
            "[Content_Types].xml".to_owned(),
            content_types(&[("word/document.xml", WORD_CT)]),
        ),
        ("_rels/.rels".to_owned(), root_rels("word/document.xml")),
    ]);
    assert_blocked(
        &run("missing-main.docx", &missing_main),
        AdmissionReason::MissingRequiredPart,
    );

    let malformed_content_types = zip(&[
        (
            "[Content_Types].xml".to_owned(),
            b"<Types><Override".to_vec(),
        ),
        ("_rels/.rels".to_owned(), root_rels("word/document.xml")),
        ("word/document.xml".to_owned(), word_document()),
    ]);
    assert_blocked(
        &run("bad-types.docx", &malformed_content_types),
        AdmissionReason::InvalidXml,
    );

    assert_blocked(
        &run("bad-main.docx", &docx_with_main(b"<w:document")),
        AdmissionReason::InvalidXml,
    );

    let unclosed_main = format!(r#"<w:document xmlns:w="{WORD_NS}"><w:body><w:p>"#);
    assert_blocked(
        &run("unclosed.docx", &docx_with_main(unclosed_main.as_bytes())),
        AdmissionReason::InvalidXml,
    );

    let wrong_content_type = package("word/document.xml", SHEET_CT, &word_document(), &[]);
    assert_blocked(
        &run("wrong-type.docx", &wrong_content_type),
        AdmissionReason::ContentTypeMismatch,
    );

    let wrong_root = format!(r#"<w:workbook xmlns:w="{WORD_NS}"/>"#);
    assert_blocked(
        &run("wrong-root.docx", &docx_with_main(wrong_root.as_bytes())),
        AdmissionReason::CorruptContent,
    );

    let unknown_version = docx_with_main(br#"<w:document xmlns:w="urn:setjoin:unknown-wordml"/>"#);
    let report = run("unknown-version.docx", &unknown_version);
    assert_external(&report, AdmissionReason::UnsupportedOoxmlVersion);
    assert_eq!(report.integrity, Integrity::Unsupported);

    let template_type = docx_with_content_type(
        "application/vnd.openxmlformats-officedocument.wordprocessingml.template.main+xml",
    );
    let report = run("template.docx", &template_type);
    assert_external(&report, AdmissionReason::UnsupportedOoxmlVariant);
    assert_eq!(report.integrity, Integrity::Unsupported);
}

#[test]
fn malformed_secondary_xml_and_duplicate_content_type_overrides_are_blocked() {
    let bad_rels = docx_with(&[(
        "word/_rels/document.xml.rels",
        b"<Relationships><Relationship".as_slice(),
    )]);
    assert_blocked(
        &run("bad-rels.docx", &bad_rels),
        AdmissionReason::InvalidXml,
    );

    let bad_settings = docx_with(&[("word/settings.xml", b"<w:settings".as_slice())]);
    assert_blocked(
        &run("bad-settings.docx", &bad_settings),
        AdmissionReason::InvalidXml,
    );

    let bad_custom = docx_with(&[("docProps/custom.xml", b"<Properties><property".as_slice())]);
    assert_blocked(
        &run("bad-custom.docx", &bad_custom),
        AdmissionReason::InvalidXml,
    );

    let bad_sheet = xlsx_with(&[(
        "xl/worksheets/sheet1.xml",
        b"<worksheet><sheetProtection".as_slice(),
    )]);
    assert_blocked(
        &run("bad-sheet.xlsx", &bad_sheet),
        AdmissionReason::InvalidXml,
    );

    let duplicate_types = format!(
        r#"<?xml version="1.0"?><Types xmlns="{CT_NS}"><Override PartName="/word/document.xml" ContentType="{WORD_CT}"/><Override PartName="/word/document.xml" ContentType="{WORD_CT}"/></Types>"#
    );
    let duplicate_package = zip(&[
        (
            "[Content_Types].xml".to_owned(),
            duplicate_types.into_bytes(),
        ),
        ("_rels/.rels".to_owned(), root_rels("word/document.xml")),
        ("word/document.xml".to_owned(), word_document()),
    ]);
    assert_blocked(
        &run("duplicate-types.docx", &duplicate_package),
        AdmissionReason::InvalidXml,
    );
}

#[test]
fn duplicate_content_type_defaults_cannot_hide_active_content() {
    let active = ("bin", "application/vnd.ms-office.vbaProject");
    let generic = ("BIN", "application/octet-stream");
    for defaults in [[active, generic], [generic, active], [generic, generic]] {
        let types = content_types_with_defaults(&[("word/document.xml", WORD_CT)], &defaults);
        let bytes = zip(&[
            ("[Content_Types].xml".to_owned(), types),
            ("_rels/.rels".to_owned(), root_rels("word/document.xml")),
            ("word/document.xml".to_owned(), word_document()),
            ("word/payload.bin".to_owned(), b"synthetic".to_vec()),
        ]);
        assert_blocked(&run("defaults.docx", &bytes), AdmissionReason::InvalidXml);
    }
}

#[test]
fn opc_content_types_require_bound_names_and_direct_entries() {
    let assess = |types: &str| {
        let bytes = zip(&[
            ("[Content_Types].xml".to_owned(), types.as_bytes().to_vec()),
            ("_rels/.rels".to_owned(), root_rels("word/document.xml")),
            ("word/document.xml".to_owned(), word_document()),
        ]);
        run("types.docx", &bytes)
    };
    let mapping = format!(r#"PartName="/word/document.xml" ContentType="{WORD_CT}""#);
    let valid = format!(
        r#"<c:Types xmlns:c="{CT_NS}" xmlns:m="{CT_NS}"><m:Override {mapping}></m:Override></c:Types>"#
    );
    assert_eq!(assess(&valid).outcome, AdmissionOutcome::Editable);
    for types in [
        format!(r#"<Types xmlns="{CT_NS}">unexpected<Override {mapping}/></Types>"#),
        format!(r#"<Types xmlns="{CT_NS}"><Override {mapping}>&#65;</Override></Types>"#),
        format!(r#"<Types><Override {mapping}/></Types>"#),
        format!(r#"<x:Types xmlns:x="urn:other" xmlns="{CT_NS}"><Override {mapping}/></x:Types>"#),
        format!(r#"<Types xmlns="{CT_NS}"><Override xmlns="" {mapping}/></Types>"#),
        format!(r#"<Types xmlns="{CT_NS}"><x:Override {mapping}/></Types>"#),
        format!(r#"<Types xmlns="{CT_NS}"><Wrapper><Override {mapping}/></Wrapper></Types>"#),
        format!(
            r#"<Types xmlns="{CT_NS}"><Default xmlns="urn:other" Extension="xml" ContentType="{WORD_CT}"/></Types>"#
        ),
        format!(
            r#"<Types xmlns="{CT_NS}"><Default Extension="bin" ContentType="application/octet-stream"><Override {mapping}/></Default></Types>"#
        ),
    ] {
        assert_blocked(&assess(&types), AdmissionReason::InvalidXml);
    }
}

#[test]
fn opc_relationships_require_bound_names_and_direct_entries_in_every_part() {
    let assess = |rels: &str| {
        let bytes = zip(&[
            (
                "[Content_Types].xml".to_owned(),
                content_types(&[("word/document.xml", WORD_CT)]),
            ),
            ("_rels/.rels".to_owned(), rels.as_bytes().to_vec()),
            ("word/document.xml".to_owned(), word_document()),
        ]);
        run("root.docx", &bytes)
    };
    let link = format!(r#"Id="r1" Type="{REL_NS}/officeDocument" Target="word/document.xml""#);
    let valid = format!(
        r#"<r:Relationships xmlns:r="{PKG_REL_NS}"><Relationship xmlns="{PKG_REL_NS}" {link}/></r:Relationships>"#
    );
    assert_eq!(assess(&valid).outcome, AdmissionOutcome::Editable);
    for rels in [
        format!(
            r#"<Relationships xmlns="{PKG_REL_NS}"><Relationship {link}><![CDATA[text]]></Relationship></Relationships>"#
        ),
        "<Relationships/>".to_owned(),
        format!(r#"<Relationships xmlns="{REL_NS}"><Relationship {link}/></Relationships>"#),
        format!(
            r#"<Relationships xmlns="{PKG_REL_NS}"><Wrapper><Relationship {link}/></Wrapper></Relationships>"#
        ),
        format!(
            r#"<r:Relationships xmlns:r="{PKG_REL_NS}"><r:Relationship xmlns:r="urn:other" {link}/></r:Relationships>"#
        ),
        format!(
            r#"<Relationships xmlns="{PKG_REL_NS}"><Relationship Id="r2" Type="{REL_NS}/image" Target="a.png"><Relationship {link}></Relationship></Relationship></Relationships>"#
        ),
    ] {
        assert_blocked(&assess(&rels), AdmissionReason::InvalidXml);
        let bytes = docx_with(&[("word/_rels/document.xml.rels", rels.as_bytes())]);
        assert_blocked(&run("secondary.docx", &bytes), AdmissionReason::InvalidXml);
    }
}

#[test]
fn content_type_attributes_must_be_unqualified_and_case_sensitive() {
    for mapping in [
        format!(r#"<Override x:PartName="/word/document.xml" ContentType="{WORD_CT}"/>"#),
        format!(r#"<Override PartName="/word/document.xml" contentType="{WORD_CT}"/>"#),
        format!(r#"<Default x:Extension="xml" ContentType="{WORD_CT}"/>"#),
    ] {
        let types = format!(r#"<Types xmlns="{CT_NS}" xmlns:x="urn:other">{mapping}</Types>"#);
        let bytes = zip(&[
            ("[Content_Types].xml".to_owned(), types.into_bytes()),
            ("_rels/.rels".to_owned(), root_rels("word/document.xml")),
            ("word/document.xml".to_owned(), word_document()),
        ]);
        assert_blocked(&run("types.docx", &bytes), AdmissionReason::InvalidXml);
    }
}

#[test]
fn content_type_overrides_require_absolute_part_names() {
    for part in [
        "word/document.xml",
        "//word/document.xml",
        "/word//document.xml",
        "/word/./document.xml",
        "/word/../document.xml",
    ] {
        let types = format!(
            r#"<Types xmlns="{CT_NS}"><Override PartName="{part}" ContentType="{WORD_CT}"/></Types>"#
        );
        let bytes = zip(&[
            ("[Content_Types].xml".to_owned(), types.into_bytes()),
            ("_rels/.rels".to_owned(), root_rels("word/document.xml")),
            ("word/document.xml".to_owned(), word_document()),
        ]);
        assert_blocked(&run("override.docx", &bytes), AdmissionReason::InvalidXml);
    }
}

#[test]
fn main_part_requires_one_recognized_internal_office_relationship() {
    let assess = |links: &str, main: Vec<u8>| {
        let rels = format!(r#"<Relationships xmlns="{PKG_REL_NS}">{links}</Relationships>"#);
        let bytes = zip(&[
            (
                "[Content_Types].xml".to_owned(),
                content_types(&[("word/document.xml", WORD_CT)]),
            ),
            ("_rels/.rels".to_owned(), rels.into_bytes()),
            ("word/document.xml".to_owned(), main),
        ]);
        run("main.docx", &bytes)
    };
    let link = |id: u8, namespace: &str, mode: &str| {
        format!(
            r#"<Relationship Id="rId{id}" Type="{namespace}/officeDocument" Target="word/document.xml" TargetMode="{mode}"/>"#
        )
    };
    let strict = "http://purl.oclc.org/ooxml/officeDocument/relationships";
    assert_eq!(
        assess(&link(1, strict, "Internal"), strict_document()).outcome,
        AdmissionOutcome::Editable
    );
    assert_blocked(
        &assess(&link(1, "urn:unrelated", "Internal"), word_document()),
        AdmissionReason::MissingRequiredPart,
    );
    assert_blocked(
        &assess(&link(1, REL_NS, "Unknown"), word_document()),
        AdmissionReason::InvalidXml,
    );
    let wrong_target =
        link(1, REL_NS, "Internal").replace("Target=", r#"xmlns:x="urn:other" x:Target="#);
    assert_blocked(
        &assess(&wrong_target, word_document()),
        AdmissionReason::InvalidXml,
    );
    let duplicate = link(1, REL_NS, "Internal") + &link(2, REL_NS, "Internal");
    assert_blocked(
        &assess(&duplicate, word_document()),
        AdmissionReason::InvalidXml,
    );
    let conflicting_id = link(1, REL_NS, "Internal")
        + &format!(
            r#"<Relationship Id="rId1" Type="{REL_NS}/hyperlink" Target="https://example.invalid/" TargetMode="External"/>"#
        );
    assert_blocked(
        &assess(&conflicting_id, word_document()),
        AdmissionReason::InvalidXml,
    );
}

#[test]
fn relationships_require_complete_fields_and_unique_ids_per_part() {
    let assess = |second: &str| {
        let rels = format!(
            r#"<Relationships xmlns="{PKG_REL_NS}">
                <Relationship Id="rId1" Type="{REL_NS}/hyperlink" Target="https://example.invalid/a" TargetMode="External"/>
                <Relationship {second}/>
            </Relationships>"#
        );
        let bytes = docx_with(&[("word/_rels/document.xml.rels", rels.as_bytes())]);
        run("links.docx", &bytes)
    };
    let link = format!(
        r#"Id="rId2" Type="{REL_NS}/hyperlink" Target="https://example.invalid/b" TargetMode="External""#
    );
    // The package root also uses rId1. IDs are local to each relationships part.
    assert_eq!(assess(&link).outcome, AdmissionOutcome::Editable);
    for invalid in [
        link.replace("rId2", "rId1"),
        link.replace("rId2", "rId&#49;"),
        link.replace("Id=", "id="),
        link.replace("Type=", r#"xmlns:x="urn:other" x:Type="#),
        link.replace("Target=", "target="),
        link.replace("TargetMode=", r#"xmlns:x="urn:other" x:TargetMode="#),
        link.replace(r#"Id="rId2""#, ""),
        link.replace("rId2", " "),
        link.replace(&format!(r#"Type="{REL_NS}/hyperlink""#), ""),
        link.replace(r#"Target="https://example.invalid/b""#, ""),
        link.replace("External", "Unknown"),
    ] {
        assert_blocked(&assess(&invalid), AdmissionReason::InvalidXml);
    }
}

#[test]
fn main_part_target_edges_and_empty_zip_fail_closed() {
    let assess = |target: &str| {
        let bytes = zip(&[
            (
                "[Content_Types].xml".to_owned(),
                content_types(&[("word/document.xml", WORD_CT)]),
            ),
            ("_rels/.rels".to_owned(), root_rels(target)),
            ("word/document.xml".to_owned(), word_document()),
        ]);
        run("target.docx", &bytes)
    };
    for target in ["/word/document.xml", "./word/document.xml"] {
        assert_eq!(assess(target).outcome, AdmissionOutcome::Editable);
    }
    for target in [
        "../word/document.xml",
        "//word/document.xml",
        "word//document.xml",
        "word/document.xml/",
        "word/document.xml/.",
    ] {
        assert_blocked(&assess(target), AdmissionReason::CorruptContent);
    }

    let external_only = format!(
        r#"<?xml version="1.0"?><Relationships xmlns="{PKG_REL_NS}"><Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="https://example.invalid/document.xml" TargetMode="External"/></Relationships>"#
    );
    let external_package = zip(&[
        (
            "[Content_Types].xml".to_owned(),
            content_types(&[("word/document.xml", WORD_CT)]),
        ),
        ("_rels/.rels".to_owned(), external_only.into_bytes()),
        ("word/document.xml".to_owned(), word_document()),
    ]);
    assert_blocked(
        &run("external-main.docx", &external_package),
        AdmissionReason::MissingRequiredPart,
    );

    let empty_zip = b"PK\x05\x06\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0";
    assert_eq!(empty_zip.len(), 22);
    assert_blocked(
        &run("empty.docx", empty_zip),
        AdmissionReason::MissingRequiredPart,
    );
}

// ── Bounds ──────────────────────────────────────────────────────────────────

#[test]
fn zip_part_aliases_cannot_duplicate_the_main_document() {
    let types = content_types(&[("word/document.xml", WORD_CT)]);
    let rels = root_rels("word/document.xml");
    let main = word_document();
    let assess = |name: &str, data: &[u8]| {
        let bytes = raw_stored_zip(&[
            ("[Content_Types].xml", &types),
            ("_rels/.rels", &rels),
            ("word/document.xml", &main),
            (name, data),
        ]);
        run("parts.docx", &bytes)
    };
    assert_eq!(assess("word/", b"").outcome, AdmissionOutcome::Editable);
    for alias in [
        "word/./document.xml",
        "word//document.xml",
        "./word/document.xml",
    ] {
        assert_blocked(
            &assess(alias, b"<other/>"),
            AdmissionReason::ZipUnsafeEntryName,
        );
    }
}

#[test]
fn size_and_zip_bounds_fail_closed_without_large_inputs() {
    let docx = docx_with(&[]);

    let limits = OfficePreflightLimits {
        max_input_bytes: docx.len() - 1,
        ..OfficePreflightLimits::default()
    };
    let report = run_limited("large.docx", &docx, all_allowed(), &limits);
    assert_external(&report, AdmissionReason::InputTooLarge);
    assert_eq!(report.integrity, Integrity::LimitExceeded);
    assert_eq!(report.actual_sha256, None);
    assert_eq!(
        report.fallbacks,
        vec![FallbackPath::DownloadOriginal, FallbackPath::OpenExternally]
    );

    let limits = OfficePreflightLimits {
        max_zip_entries: 2,
        ..OfficePreflightLimits::default()
    };
    let report = run_limited("many-entries.docx", &docx, all_allowed(), &limits);
    assert_blocked(&report, AdmissionReason::ZipTooManyEntries);
    assert_eq!(report.integrity, Integrity::LimitExceeded);

    let limits = OfficePreflightLimits {
        max_zip_decompressed_bytes: 64,
        ..OfficePreflightLimits::default()
    };
    let report = run_limited("too-big.docx", &docx, all_allowed(), &limits);
    assert_blocked(&report, AdmissionReason::ZipDecompressedLimitExceeded);
    assert_eq!(report.integrity, Integrity::LimitExceeded);

    let bomb_xml = format!(
        r#"<?xml version="1.0"?><w:document xmlns:w="{WORD_NS}"><w:body><w:p><w:r><w:t>{}</w:t></w:r></w:p></w:body></w:document>"#,
        "A".repeat(512 * 1024)
    );
    let bomb = docx_with_main(bomb_xml.as_bytes());
    let report = run("bomb.docx", &bomb);
    assert_blocked(&report, AdmissionReason::ZipCompressionRatioExceeded);
    assert_eq!(report.integrity, Integrity::LimitExceeded);

    let content_types_xml = content_types(&[("word/document.xml", WORD_CT)]);
    let rels_xml = root_rels("word/document.xml");
    let document_xml = word_document();
    let unsafe_name = raw_stored_zip(&[
        ("[Content_Types].xml", content_types_xml.as_slice()),
        ("_rels/.rels", rels_xml.as_slice()),
        ("word/document.xml", document_xml.as_slice()),
        ("../escape.txt", b"not allowed".as_slice()),
    ]);
    assert_blocked(
        &run("unsafe-name.docx", &unsafe_name),
        AdmissionReason::ZipUnsafeEntryName,
    );

    let duplicate_xml = raw_stored_zip(&[
        ("[Content_Types].xml", content_types_xml.as_slice()),
        ("_rels/.rels", rels_xml.as_slice()),
        ("word/document.xml", b"first".as_slice()),
        ("word/document.xml", b"second".as_slice()),
    ]);
    assert_blocked(
        &run("duplicate.docx", &duplicate_xml),
        AdmissionReason::ZipDuplicateEntry,
    );

    let case_duplicate_xml = raw_stored_zip(&[
        ("[Content_Types].xml", content_types_xml.as_slice()),
        ("_rels/.rels", rels_xml.as_slice()),
        ("word/document.xml", b"first".as_slice()),
        ("WORD/DOCUMENT.XML", b"second".as_slice()),
    ]);
    assert_blocked(
        &run("case-duplicate.docx", &case_duplicate_xml),
        AdmissionReason::ZipDuplicateEntry,
    );

    let mut fake_eocd = b"PK\x03\x04\x14\x00\x00\x00".to_vec();
    fake_eocd.extend_from_slice(&[0u8; 24]);
    fake_eocd.extend_from_slice(b"PK\x05\x06");
    fake_eocd.extend_from_slice(&0u16.to_le_bytes());
    fake_eocd.extend_from_slice(&0u16.to_le_bytes());
    fake_eocd.extend_from_slice(&300u16.to_le_bytes());
    fake_eocd.extend_from_slice(&300u16.to_le_bytes());
    fake_eocd.extend_from_slice(&0u32.to_le_bytes());
    fake_eocd.extend_from_slice(&0u32.to_le_bytes());
    fake_eocd.extend_from_slice(&0u16.to_le_bytes());
    assert_blocked(
        &run("many.docx", &fake_eocd),
        AdmissionReason::ZipTooManyEntries,
    );
}

#[test]
fn size_bounds_are_inclusive_and_ratio_threshold_is_bounded() {
    let docx = docx_with(&[]);
    let limits = OfficePreflightLimits {
        max_input_bytes: docx.len(),
        ..OfficePreflightLimits::default()
    };
    assert_eq!(
        run_limited("exact-input.docx", &docx, all_allowed(), &limits).outcome,
        AdmissionOutcome::Editable
    );

    let limits = OfficePreflightLimits {
        max_zip_entries: zip_entry_count(&docx),
        ..OfficePreflightLimits::default()
    };
    assert_eq!(
        run_limited("exact-entries.docx", &docx, all_allowed(), &limits).outcome,
        AdmissionOutcome::Editable
    );

    let total = zip_uncompressed_total(&docx);
    let limits = OfficePreflightLimits {
        max_zip_decompressed_bytes: total,
        ..OfficePreflightLimits::default()
    };
    assert_eq!(
        run_limited("exact-decompressed.docx", &docx, all_allowed(), &limits).outcome,
        AdmissionOutcome::Editable
    );
    let limits = OfficePreflightLimits {
        max_zip_decompressed_bytes: total - 1,
        ..OfficePreflightLimits::default()
    };
    assert_blocked(
        &run_limited("one-byte-short.docx", &docx, all_allowed(), &limits),
        AdmissionReason::ZipDecompressedLimitExceeded,
    );

    let under_threshold = docx_with_repeated_body(40 * 1024);
    let report = run("under-threshold.docx", &under_threshold);
    assert_eq!(report.outcome, AdmissionOutcome::Editable, "{report:?}");

    let over_threshold = docx_with_repeated_body(70 * 1024);
    let report = run("over-threshold.docx", &over_threshold);
    assert_blocked(&report, AdmissionReason::ZipCompressionRatioExceeded);

    let bomb = docx_with_repeated_body(512 * 1024);
    let limits = OfficePreflightLimits {
        max_zip_compression_ratio: 10_000,
        ..OfficePreflightLimits::default()
    };
    assert_eq!(
        run_limited("ratio-allowed.docx", &bomb, all_allowed(), &limits).outcome,
        AdmissionOutcome::Editable
    );
}

#[test]
fn zip_eocd_must_end_at_the_exact_input_length() {
    let mut fake_eocd = b"PK\x03\x04\x14\x00\x00\x00".to_vec();
    fake_eocd.extend_from_slice(&[0u8; 24]);
    fake_eocd.extend_from_slice(b"PK\x05\x06");
    fake_eocd.extend_from_slice(&0u16.to_le_bytes());
    fake_eocd.extend_from_slice(&0u16.to_le_bytes());
    fake_eocd.extend_from_slice(&300u16.to_le_bytes());
    fake_eocd.extend_from_slice(&300u16.to_le_bytes());
    fake_eocd.extend_from_slice(&0u32.to_le_bytes());
    fake_eocd.extend_from_slice(&0u32.to_le_bytes());
    fake_eocd.extend_from_slice(&0u16.to_le_bytes());
    // Trailing bytes mean the declared EOCD comment length does not reach EOF;
    // the entry-count pre-scan must not trust this sentinel.
    fake_eocd.push(b'X');
    let report = run("trailing-eocd.docx", &fake_eocd);
    assert_blocked(&report, AdmissionReason::ZipCorrupt);
    assert_eq!(report.integrity, Integrity::Corrupt);
}

#[test]
fn corruption_in_a_secondary_part_is_detected_by_full_entry_verification() {
    let mut bytes = docx_with(&[(
        "docProps/core.xml",
        br#"<cp:coreProperties xmlns:cp="http://schemas.openxmlformats.org/package/2006/metadata/core-properties"/>"#,
    )]);
    assert!(corrupt_entry_payload(&mut bytes, "docProps/core.xml"));
    let report = run("corrupt-secondary.docx", &bytes);
    assert_blocked(&report, AdmissionReason::CorruptContent);
    assert_eq!(report.integrity, Integrity::Corrupt);
}

// ── Identity binding ────────────────────────────────────────────────────────

#[test]
fn identity_mismatches_block_before_content_is_trusted() {
    let docx = docx_with(&[]);
    let good = sha256_hex(&docx);
    let wrong = "0".repeat(64);

    let digest_mismatch = run_full(
        "report.docx",
        None,
        Some(docx.len() as u64),
        &wrong,
        &docx,
        all_allowed(),
    );
    assert_blocked(&digest_mismatch, AdmissionReason::ContentDigestMismatch);
    assert_eq!(digest_mismatch.integrity, Integrity::IdentityMismatch);
    assert_eq!(
        digest_mismatch.actual_sha256.as_deref(),
        Some(good.as_str())
    );

    let invalid_digest = run_full(
        "report.docx",
        None,
        Some(docx.len() as u64),
        "not-a-sha256",
        &docx,
        all_allowed(),
    );
    assert_blocked(&invalid_digest, AdmissionReason::InvalidOriginalDigest);
    assert_eq!(invalid_digest.integrity, Integrity::IdentityMismatch);
    assert_eq!(invalid_digest.actual_sha256, None);

    let size_mismatch = run_full(
        "report.docx",
        None,
        Some(docx.len() as u64 + 1),
        &good,
        &docx,
        all_allowed(),
    );
    assert_blocked(&size_mismatch, AdmissionReason::DeclaredSizeMismatch);
    assert_eq!(size_mismatch.integrity, Integrity::IdentityMismatch);
    assert_eq!(size_mismatch.actual_sha256, None);

    let uppercase_digest = run_full(
        "report.docx",
        None,
        Some(docx.len() as u64),
        &good.to_uppercase(),
        &docx,
        all_allowed(),
    );
    assert_eq!(uppercase_digest.outcome, AdmissionOutcome::Editable);
}

#[test]
fn original_locator_coordinates_and_digest_format_are_validated() {
    let docx = docx_with(&[]);
    let good = sha256_hex(&docx);

    for (space_id, node_id, version_id) in [(0, 42, 9), (7, 0, 9), (7, 42, 0), (-1, 42, 9)] {
        let original = OriginalLocator {
            space_id,
            node_id,
            version_id,
            content_sha256: good.clone(),
        };
        let report = run_with_original(&original, "report.docx", &docx, all_allowed());
        assert_blocked(&report, AdmissionReason::InvalidOriginalLocator);
        assert_eq!(report.integrity, Integrity::IdentityMismatch);
        assert_eq!(report.original, original);
        assert_eq!(report.writeback.base_version_id, version_id);
        assert_eq!(report.actual_sha256, None);
    }

    for padded in [format!(" {good}"), format!("{good} "), format!("{good}\n")] {
        let report = run_full(
            "report.docx",
            None,
            Some(docx.len() as u64),
            &padded,
            &docx,
            all_allowed(),
        );
        assert_blocked(&report, AdmissionReason::InvalidOriginalDigest);
        assert_eq!(report.integrity, Integrity::IdentityMismatch);
        assert_eq!(report.original.content_sha256, padded);
        assert_eq!(report.actual_sha256, None);
    }
}

#[test]
fn invalid_digest_format_is_reported_before_input_size_limit() {
    let docx = docx_with(&[]);
    let original = OriginalLocator {
        space_id: 7,
        node_id: 42,
        version_id: 9,
        content_sha256: "not-a-sha256".to_owned(),
    };
    let limits = OfficePreflightLimits {
        max_input_bytes: docx.len() - 1,
        ..OfficePreflightLimits::default()
    };
    let request = OfficePreflightRequest {
        original: &original,
        display_name: "oversized-bad-digest.docx",
        declared_mime: None,
        declared_size: Some(docx.len() as u64),
        bytes: &docx,
        permissions: all_allowed(),
    };
    let report = assess_office_open_with_limits(&request, &limits);
    assert_blocked(&report, AdmissionReason::InvalidOriginalDigest);
    assert_eq!(report.integrity, Integrity::IdentityMismatch);
    assert_eq!(report.actual_sha256, None);
    assert!(!report.reasons.contains(&AdmissionReason::InputTooLarge));
}

#[test]
fn preflight_decisions_keep_one_original_and_save_base_across_retries() {
    use AdmissionOutcome::{Blocked, Editable, ExternalRequired, ReadOnly};
    use AdmissionReason::{DownloadPermissionDenied, InputTooLarge};
    use PermissionState::{Allowed, Denied, Unknown};

    let bytes = docx_with(&[]);
    let digest = sha256_hex(&bytes);
    let original = OriginalLocator {
        space_id: 17,
        node_id: 23,
        version_id: 57,
        content_sha256: digest.to_ascii_uppercase(),
    };
    let inspect = |input: &[u8], facts, max_input_bytes, expected| {
        let report = assess_office_open_with_limits(
            &OfficePreflightRequest {
                original: &original,
                display_name: "proposal.docx",
                declared_mime: None,
                declared_size: Some(bytes.len() as u64),
                bytes: input,
                permissions: facts,
            },
            &OfficePreflightLimits {
                max_input_bytes,
                ..OfficePreflightLimits::default()
            },
        );
        assert_eq!(report.outcome, expected, "{report:?}");
        assert_eq!(report.original, original);
        assert_eq!(report.permissions, facts);
        assert_eq!(report.writeback.base_version_id, original.version_id);
        assert!(!report.writeback.overwrite_original);
        assert_eq!(report.writeback.permitted, expected == Editable);
        report
    };

    let limit = bytes.len();
    let mut changed = bytes.clone();
    changed[0] ^= 1;
    for (read, reason) in [
        (Denied, AdmissionReason::ReadPermissionDenied),
        (Unknown, AdmissionReason::ReadPermissionUnknown),
    ] {
        // Read refusal takes precedence even over the external size fallback.
        let facts = permissions(read, Allowed, Allowed);
        let denied = inspect(&changed, facts, limit - 1, Blocked);
        assert_eq!(denied.integrity, Integrity::NotInspected);
        assert_eq!(denied.reasons, [reason]);
        assert_eq!(denied.actual_sha256, None);
        assert!(denied.fallbacks.is_empty());
    }

    let rejected = inspect(&changed, all_allowed(), limit, Blocked);
    assert_eq!(rejected.integrity, Integrity::IdentityMismatch);
    assert_eq!(rejected.reasons, [AdmissionReason::ContentDigestMismatch]);
    assert_eq!(rejected.actual_sha256, Some(sha256_hex(&changed)));
    assert!(rejected.fallbacks.is_empty());

    let no_download = permissions(Allowed, Denied, Allowed);
    let external = inspect(&bytes, no_download, limit - 1, ExternalRequired);
    assert_eq!(external.integrity, Integrity::LimitExceeded);
    assert_eq!(external.actual_sha256, None);
    assert_eq!(external.reasons, [InputTooLarge, DownloadPermissionDenied]);
    assert!(external.fallbacks.is_empty());

    let read_only = permissions(Allowed, Unknown, Unknown);
    let view = inspect(&bytes, read_only, limit, ReadOnly);
    assert_eq!(view.integrity, Integrity::Verified);
    assert_eq!(view.actual_sha256.as_ref(), Some(&digest));
    assert_eq!(view.reasons, [AdmissionReason::EditPermissionUnknown]);
    assert_eq!(view.fallbacks, [FallbackPath::ViewReadOnly]);

    let writable = permissions(Allowed, Unknown, Allowed);
    let edit = inspect(&bytes, writable, limit, Editable);
    assert_eq!(edit.integrity, Integrity::Verified);
    assert_eq!(edit.actual_sha256, Some(digest));
    assert!(edit.reasons.is_empty());
    assert!(edit.fallbacks.is_empty());
}

#[test]
fn original_locator_is_echoed_for_every_outcome_and_writeback_stays_bound() {
    let protected =
        docx_with_settings(r#"<w:documentProtection w:edit="readOnly" w:enforcement="1"/>"#);
    let macro_doc = docx_with(&[("word/vbaProject.bin", b"synthetic-macro-bytes")]);
    let mut encrypted = vec![0xD0, 0xCF, 0x11, 0xE0, 0xA1, 0xB1, 0x1A, 0xE1];
    encrypted.extend_from_slice(b"EncryptedPackage");

    let cases: [(&str, Vec<u8>, AdmissionOutcome); 6] = [
        ("editable.docx", docx_with(&[]), AdmissionOutcome::Editable),
        ("protected.docx", protected, AdmissionOutcome::ReadOnly),
        ("macro.docx", macro_doc, AdmissionOutcome::ExternalRequired),
        (
            "encrypted.docx",
            encrypted,
            AdmissionOutcome::ExternalRequired,
        ),
        (
            "broken.docx",
            b"not an office container".to_vec(),
            AdmissionOutcome::Blocked,
        ),
        (
            "data.csv",
            b"name,count\nalpha,1\n".to_vec(),
            AdmissionOutcome::ExternalRequired,
        ),
    ];
    for (name, bytes, expected) in cases {
        let original = OriginalLocator {
            space_id: 17,
            node_id: 23,
            version_id: 31,
            content_sha256: sha256_hex(&bytes),
        };
        let report = run_with_original(&original, name, &bytes, all_allowed());
        assert_eq!(report.outcome, expected, "{name}: {report:?}");
        assert_eq!(report.original, original, "{name}");
        assert_eq!(report.writeback.base_version_id, 31, "{name}");
        assert!(!report.writeback.overwrite_original, "{name}");
        assert_eq!(
            report.writeback.permitted,
            expected == AdmissionOutcome::Editable,
            "{name}"
        );
    }

    let wrong = "0".repeat(64);
    let original = OriginalLocator {
        space_id: 17,
        node_id: 23,
        version_id: 31,
        content_sha256: wrong.clone(),
    };
    let docx = docx_with(&[]);
    let report = run_with_original(&original, "digest-mismatch.docx", &docx, all_allowed());
    assert_blocked(&report, AdmissionReason::ContentDigestMismatch);
    assert_eq!(report.original.content_sha256, wrong);
    assert_eq!(
        report.actual_sha256.as_deref(),
        Some(sha256_hex(&docx).as_str())
    );
    assert_eq!(report.writeback.base_version_id, 31);
}

// ── Unsupported Office families and non-Office containers ───────────────────

#[test]
fn unsupported_office_families_are_reported_external_required() {
    let rtf = b"{\\rtf1\\ansi Synthetic RTF}";
    let report = run("note.rtf", rtf);
    assert_external(&report, AdmissionReason::RtfRequiresExternalApplication);
    assert_eq!(report.integrity, Integrity::Unsupported);
    assert_eq!(report.format.container, ContainerKind::Rtf);
    assert_eq!(report.format.family, Some(OfficeFamily::Word));
    assert_eq!(
        report.fallbacks,
        vec![FallbackPath::DownloadOriginal, FallbackPath::OpenExternally]
    );

    // A .doc is allowed to hold RTF text in the wild; it still needs an
    // external application and remains non-editable here.
    let report = run("legacy.doc", rtf);
    assert_external(&report, AdmissionReason::RtfRequiresExternalApplication);

    let csv = b"name,count\nalpha,1\n";
    let report = run("data.csv", csv);
    assert_external(&report, AdmissionReason::CsvRequiresExternalApplication);
    assert_eq!(report.format.container, ContainerKind::Csv);
    assert_eq!(report.format.family, Some(OfficeFamily::Sheet));

    assert_blocked(&run("data.xlsx", csv), AdmissionReason::FormatMismatch);
    assert_blocked(
        &run("note.docx", b"{\\rtf1\\ansi Synthetic RTF}"),
        AdmissionReason::FormatMismatch,
    );

    let legacy_ole = vec![0xD0, 0xCF, 0x11, 0xE0, 0xA1, 0xB1, 0x1A, 0xE1, 0, 0, 0, 0];
    let report = run("legacy.doc", &legacy_ole);
    assert_external(
        &report,
        AdmissionReason::LegacyBinaryRequiresExternalApplication,
    );
    assert_eq!(report.integrity, Integrity::Unsupported);
    assert_eq!(report.format.container, ContainerKind::Ole2);
    assert_blocked(
        &run("fake.docx", &legacy_ole),
        AdmissionReason::FormatMismatch,
    );

    let odt = odp_like("application/vnd.oasis.opendocument.text", false);
    let report = run("memo.odt", &odt);
    assert_external(
        &report,
        AdmissionReason::OpenDocumentRequiresExternalApplication,
    );
    assert_eq!(report.format.container, ContainerKind::OpenDocument);
    assert_eq!(report.format.family, Some(OfficeFamily::Word));
    assert_eq!(report.integrity, Integrity::Unsupported);

    let wrong_odf_family = odp_like("application/vnd.oasis.opendocument.spreadsheet", false);
    assert_blocked(
        &run("memo.odt", &wrong_odf_family),
        AdmissionReason::FormatMismatch,
    );
    let encrypted_odf = odp_like("application/vnd.oasis.opendocument.text", true);
    let report = run("secret.odt", &encrypted_odf);
    assert_external(&report, AdmissionReason::Encrypted);
    assert_eq!(report.integrity, Integrity::Encrypted);
    assert_eq!(report.format.container, ContainerKind::OpenDocument);

    assert_blocked(
        &run("fake.odt", &docx_with(&[])),
        AdmissionReason::FormatMismatch,
    );
    assert_blocked(&run("fake.docx", &odt), AdmissionReason::FormatMismatch);

    let plain_zip = zip(&[("hello.txt".to_owned(), b"hello".to_vec())]);
    let report = run("archive.zip", &plain_zip);
    assert_external(&report, AdmissionReason::UnsupportedFormat);
    assert_eq!(report.format.container, ContainerKind::Zip);

    let unknown_text = run("notes.bin", b"just some text");
    assert_external(&unknown_text, AdmissionReason::UnsupportedFormat);
    assert_eq!(unknown_text.format.container, ContainerKind::Text);
}
