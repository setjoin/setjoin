//! Synthetic in-memory fixtures only. The native Word comparison is separate.
#![forbid(unsafe_code)]

use std::io::{Cursor, Write};

use setjoin_office_docx::{
    exchange::{
        plan, verify_copy, Disposition, ExchangeError, Fidelity, Finding, Format, Output, Policy,
        Preview, Receipt,
    },
    Document, Limits, Paragraph,
};
use zip::{write::SimpleFileOptions, CompressionMethod, DateTime, ZipArchive, ZipWriter};

const TYPES: &str = r#"<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">
<Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>
<Override PartName="/word/document.xml" ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml"/>
</Types>"#;
const RELS: &str = r#"<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">
<Relationship Id="r1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="word/document.xml"/>
</Relationships>"#;
const WML: &str = "http://schemas.openxmlformats.org/wordprocessingml/2006/main";
const MIME: &[u8] = b"application/vnd.oasis.opendocument.text";
const CFB: &[u8] = b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1";

fn zip(parts: &[(&str, &[u8])]) -> Vec<u8> {
    let mut writer = ZipWriter::new(Cursor::new(Vec::new()));
    let opts = SimpleFileOptions::default()
        .compression_method(CompressionMethod::Deflated)
        .last_modified_time(DateTime::from_date_and_time(2024, 6, 15, 0, 0, 0).unwrap());
    for &(name, part) in parts {
        writer.start_file(name, opts).unwrap();
        writer.write_all(part).unwrap();
    }
    writer.finish().unwrap().into_inner()
}

fn word(body: &str, extra: &[(&str, &[u8])]) -> Vec<u8> {
    let xml = format!(r#"<w:document xmlns:w="{WML}"><w:body>{body}</w:body></w:document>"#);
    let mut parts = vec![
        ("[Content_Types].xml", TYPES.as_bytes()),
        ("_rels/.rels", RELS.as_bytes()),
        ("word/document.xml", xml.as_bytes()),
    ];
    parts.extend_from_slice(extra);
    zip(&parts)
}

fn odt(body: &str, extra: &[(&str, &[u8])]) -> Vec<u8> {
    let xml = format!(
        r#"<o:document-content xmlns:o="urn:oasis:names:tc:opendocument:xmlns:office:1.0"
        xmlns:t="urn:oasis:names:tc:opendocument:xmlns:text:1.0">
        <o:body><o:text>
        <!-- synthetic -->{body}
        </o:text></o:body></o:document-content>"#
    );
    let mut parts = vec![("mimetype", MIME), ("content.xml", xml.as_bytes())];
    parts.extend_from_slice(extra);
    zip(&parts)
}

fn preserve(original: &[u8]) -> Receipt {
    let snapshot = original.to_vec();
    let (receipt, output) = plan(original)
        .unwrap()
        .execute(Disposition::PreserveOriginal)
        .unwrap();
    assert_eq!(receipt.applied, Policy::OpaqueOriginal);
    assert_eq!(receipt.copy_sha256, None);
    assert!(
        matches!(output, Output::Preserved(bytes) if bytes == snapshot && std::ptr::eq(bytes, original))
    );
    assert_eq!(original, snapshot);
    receipt
}

fn blocked(original: &[u8], format: Format, findings: &[Finding]) -> Preview {
    let expected = preserve(original).source;
    assert_eq!(expected.format, format);
    for finding in findings {
        assert!(
            expected.findings.contains(finding),
            "missing {finding:?} in {expected:?}"
        );
    }
    for choice in [Disposition::Import, Disposition::ConvertToCopy] {
        let action = plan(original).unwrap();
        assert_eq!(action.preview(), &expected);
        assert_eq!(action.preview().policy(choice), Policy::Refused);
        let (receipt, output) = action.execute(choice).unwrap();
        assert!(matches!(output, Output::Refused));
        assert_eq!(receipt.source, expected);
        assert_eq!(receipt.requested, choice);
        assert_eq!(receipt.applied, Policy::Refused);
        assert_eq!(receipt.copy_sha256, None);
        assert!(!verify_copy(original, original, &receipt));
    }
    expected
}

fn convert(original: &[u8]) -> (Receipt, Vec<u8>) {
    let before = original.to_vec();
    let action = plan(original).unwrap();
    let preview = action.preview().clone();
    let (receipt, output) = action.execute(Disposition::ConvertToCopy).unwrap();
    let Output::Converted(copy) = output else {
        panic!("conversion refused: {receipt:?}")
    };
    assert_eq!(receipt.source, preview);
    assert_eq!(receipt.requested, Disposition::ConvertToCopy);
    assert_eq!(
        receipt.source.original_id,
        format!("sha256:{}", receipt.source.original_sha256)
    );
    assert_eq!(receipt.copy_sha256.as_deref().unwrap().len(), 64);
    assert!(verify_copy(original, &copy, &receipt));
    assert_eq!(original, before);
    assert_ne!(copy.as_ptr(), original.as_ptr());
    (receipt, copy)
}

fn exchange(original: &[u8], format: Format, fonts: Fidelity, expected: &[&str]) {
    let before = original.to_vec();
    let preserved = preserve(original);
    assert_eq!(preserved.source.format, format);
    assert_eq!(preserved.source.fonts, fonts);
    assert_eq!(preserved.source.fields, Fidelity::NotDetected);
    assert_eq!(preserved.source.content_controls, Fidelity::NotDetected);
    assert!(preserved.source.findings.is_empty());
    let (receipt, copy) = convert(original);
    assert_eq!(receipt.source, preserved.source);
    if format == Format::Docx {
        assert_eq!(receipt.applied, Policy::ExactDocx);
        assert_eq!(
            receipt.copy_sha256.as_ref(),
            Some(&receipt.source.original_sha256)
        );
        assert_eq!(copy, original);
    } else {
        assert_eq!(receipt.applied, Policy::PlainTextToDocx);
        assert_ne!(copy, original);
        let mut archive = ZipArchive::new(Cursor::new(&copy)).unwrap();
        assert_eq!(archive.len(), 3);
        let part = archive.by_name("word/document.xml").unwrap();
        let date = part.last_modified().unwrap();
        assert_eq!((date.year(), date.month(), date.day()), (2024, 6, 15));
    }
    let reopened = Document::open(&copy).unwrap();
    let paragraphs = reopened
        .paragraphs()
        .unwrap()
        .iter()
        .map(Paragraph::text)
        .collect::<Vec<_>>();
    assert_eq!(paragraphs, expected);
    let (imported, output) = plan(original)
        .unwrap()
        .execute(Disposition::Import)
        .unwrap();
    assert_eq!(imported.copy_sha256, None);
    assert_eq!(imported.applied, receipt.applied);
    let Output::Imported(mut doc) = output else {
        panic!("missing model")
    };
    assert_eq!(doc.save().unwrap(), copy);
    doc.set_paragraph_text(0, "changed independently").unwrap();
    assert_ne!(doc.save().unwrap(), copy);
    assert_eq!(original, before);
}

#[test]
fn docx_retains_fonts_and_immutable_independent_copy() {
    let bytes = word(
        r#"<w:p><w:r><w:rPr><w:rFonts w:ascii="Cambria"/></w:rPr><w:t>2024-06-15</w:t></w:r></w:p>"#,
        &[],
    );
    exchange(&bytes, Format::Docx, Fidelity::Retained, &["2024-06-15"]);
    blocked(
        &word("<w:tbl/>", &[]),
        Format::Docx,
        &[Finding::UnsupportedStructure],
    );
}

#[test]
fn rtf_and_odt_regenerate_only_inert_text() {
    exchange(
        b"{\\rtf1\\ansi\\deff0{\\fonttbl{\\f0\\froman Times;}}\n\\f0 A \\b B\\b0\\tab \\{x\\}\\\\\\line <&>\\par second\\par}",
        Format::Rtf, Fidelity::Dropped, &["A B\t{x}\\\n<&>", "second"],
    );
    exchange(
        &odt(
            r#"<t:h>标题</t:h><t:p>A<t:s t:c="2"/><t:span>B<!--x-->&amp;</t:span><t:tab/><t:line-break/>C</t:p><t:p/>"#,
            &[("styles.xml", b"<styles><font-face/></styles>")],
        ),
        Format::Odt,
        Fidelity::Dropped,
        &["标题", "A  B&\t\nC", ""],
    );
}

#[test]
fn metadata_dates_and_unicode_text_are_inert_but_fields_and_templates_are_not() {
    let date = br#"<meta xmlns:dc="http://purl.org/dc/elements/1.1/"><dc:date>2024-06-15</dc:date></meta>"#;
    exchange(
        &odt("<t:p>中文</t:p>", &[("meta.xml", date)]),
        Format::Odt,
        Fidelity::NotDetected,
        &["中文"],
    );
    exchange(
        br"{\rtf1\ansi\uc1\u20013?\u25991?}",
        Format::Rtf,
        Fidelity::NotDetected,
        &["中文"],
    );
    blocked(
        br"{\rtf1\u-10240?}",
        Format::Rtf,
        &[Finding::UnsupportedStructure],
    );
    let template = br#"<meta><template href="https://example.invalid/"/></meta>"#;
    let preview = blocked(
        &odt(
            "<t:p><t:date>2024-06-15</t:date></t:p>",
            &[("meta.xml", template)],
        ),
        Format::Odt,
        &[Finding::ExternalTemplate],
    );
    assert_eq!(preview.fields, Fidelity::OriginalOnly);
}

#[test]
fn verification_recomputes_provenance_and_rejects_relabelled_copies() {
    let bytes = br"{\rtf1 example}";
    let (receipt, copy) = convert(bytes);
    assert_eq!(
        receipt.source.original_sha256,
        "17dd5be1870ea11d7c8449478781b9e1c0f79fa3507c83310da03020f51473e2"
    );
    assert_eq!(convert(bytes), (receipt.clone(), copy.clone()));
    let other = br"{\rtf1 changed}";
    let (second, different) = convert(other);
    assert!(!verify_copy(other, &copy, &receipt));
    assert!(!verify_copy(bytes, &different, &receipt));
    assert!(!verify_copy(bytes, &copy, &preserve(bytes)));
    let mut tampered = receipt.clone();
    tampered.copy_sha256 = second.copy_sha256;
    assert!(!verify_copy(bytes, &different, &tampered));
    let mut tampered = receipt.clone();
    tampered.source.original_id.push('x');
    assert!(!verify_copy(bytes, &copy, &tampered));
    tampered = receipt.clone();
    tampered.source.format = Format::Docm;
    assert!(!verify_copy(bytes, &copy, &tampered));
    tampered = receipt;
    tampered.applied = Policy::ExactDocx;
    assert!(!verify_copy(bytes, &copy, &tampered));
}

#[test]
fn compound_stream_markers_are_opaque_and_do_not_override_irm() {
    for (streams, format, findings) in [
        (
            "WordDocument\0Table\0Macros\0VBA",
            Format::BinaryDoc,
            vec![Finding::OpaqueBinary, Finding::Vba, Finding::MacroEnabled],
        ),
        (
            "EncryptionInfo",
            Format::EncryptedPackage,
            vec![Finding::Encrypted],
        ),
        (
            "EncryptedPackage\0WordDocument",
            Format::EncryptedPackage,
            vec![Finding::Encrypted],
        ),
        (
            "DRMEncryptedDataSpace\0EncryptedPackage",
            Format::RightsManaged,
            vec![Finding::Encrypted, Finding::RightsManaged],
        ),
    ] {
        let wide: Vec<_> = streams.encode_utf16().flat_map(u16::to_le_bytes).collect();
        for payload in [streams.as_bytes(), &wide] {
            let preview = blocked(&[CFB, payload].concat(), format, &findings);
            assert_eq!(preview.fonts, Fidelity::Unknown);
            assert_eq!(preview.fields, Fidelity::Unknown);
            assert_eq!(preview.content_controls, Fidelity::Unknown);
        }
    }
    assert_eq!(plan(CFB).err(), Some(ExchangeError::UnknownFormat));
}

#[test]
fn signatures_and_protection_block_both_mutating_choices() {
    for (name, content, finding) in [
        ("_xmlsignatures/sig1.xml", "opaque", Finding::Signature),
        (
            "custom/any.rels",
            r#"<rels><rel Type="urn:digital-&#115;ignature/origin"/></rels>"#,
            Finding::Signature,
        ),
        (
            "word/settings.xml",
            r#"<s><documentProtection enforcement="1"/></s>"#,
            Finding::EditingRestriction,
        ),
        (
            "elsewhere.xml",
            "<settings><writeProtection/></settings>",
            Finding::EditingRestriction,
        ),
        ("any.xml", "<Signature/>", Finding::Signature),
    ] {
        blocked(
            &word("<w:p/>", &[(name, content.as_bytes())]),
            Format::Docx,
            &[finding],
        );
    }
    blocked(
        &word("", &[("DRMEncryptedDataSpace", b"")]),
        Format::RightsManaged,
        &[Finding::RightsManaged],
    );
    blocked(
        &word("", &[("EncryptedPackage", b"")]),
        Format::EncryptedPackage,
        &[Finding::Encrypted],
    );
}

#[test]
fn macro_declaration_vba_activex_templates_and_split_field_instructions() {
    let types = TYPES.replace(
        "openxmlformats-officedocument.wordprocessingml.document",
        "ms-word.document.macroEnabled",
    );
    let body = format!(r#"<w:document xmlns:w="{WML}"><w:body/></w:document>"#);
    blocked(
        &zip(&[
            ("[Content_Types].xml", types.as_bytes()),
            ("word/document.xml", body.as_bytes()),
        ]),
        Format::Docm,
        &[Finding::MacroEnabled],
    );
    let payload = word(
        r#"<w:sdt><w:r><w:rPr><w:rFonts/></w:rPr><w:instrText>D</w:instrText></w:r>
        <w:r><w:instrText>D&#69;AUTO</w:instrText></w:r></w:sdt>"#,
        &[
            ("word/vbaProject.bin", b"opaque"),
            ("word/activeX/activeX1.bin", b"opaque"),
            (
                "word/_rels/settings.xml.rels",
                br#"<rels><rel TargetMode="External" Type="urn:attachedTemplate"/></rels>"#,
            ),
            ("_xmlsignatures/origin.sigs", b""),
        ],
    );
    let p = blocked(
        &payload,
        Format::Docm,
        &[
            Finding::Dde,
            Finding::Signature,
            Finding::ActiveX,
            Finding::ExternalTemplate,
            Finding::ExternalLink,
            Finding::Vba,
        ],
    );
    assert_eq!(
        (p.fields, p.content_controls, p.fonts),
        (
            Fidelity::OriginalOnly,
            Fidelity::OriginalOnly,
            Fidelity::OriginalOnly
        )
    );
    blocked(
        &word(r#"<w:fldSimple w:instr="DDE"/> "#, &[]),
        Format::Docx,
        &[Finding::Dde],
    );
    blocked(
        &word("<w:control/>", &[]),
        Format::Docx,
        &[Finding::ActiveX],
    );
}

#[test]
fn open_format_risks_and_unsupported_structures_do_not_flatten() {
    let encrypted = zip(&[
        ("mimetype", MIME),
        ("content.xml", b"\xff\xff"),
        (
            "META-INF/manifest.xml",
            b"<manifest><encryption-data/></manifest>",
        ),
    ]);
    blocked(&encrypted, Format::Odt, &[Finding::Encrypted]);
    blocked(
        &odt("<t:p/>", &[("META-INF/documentsignatures.xml", b"opaque")]),
        Format::Odt,
        &[Finding::Signature],
    );
    blocked(
        &odt(
            r#"<t:p t:protected="true" t:font-name="Test"><t:dde-connection/><t:script/></t:p>"#,
            &[("Basic/test", b"")],
        ),
        Format::Odt,
        &[Finding::Dde, Finding::EditingRestriction, Finding::Script],
    );
    for markup in [
        "<t:p><t:unknown/></t:p>",
        "<table/>",
        "<t:p><t:page-number/></t:p>",
    ] {
        blocked(
            &odt(markup, &[]),
            Format::Odt,
            &[Finding::UnsupportedStructure],
        );
    }
    let preview = blocked(
        br"{\rtf1{\field{\*\fldinst DDEAUTO}{\fldrslt value}}}",
        Format::Rtf,
        &[Finding::Dde],
    );
    assert_eq!(preview.fields, Fidelity::OriginalOnly);
    blocked(
        br"{\rtf1\object\template\macro\formprot\dde\unknown}",
        Format::Rtf,
        &[
            Finding::EmbeddedObject,
            Finding::ExternalTemplate,
            Finding::MacroEnabled,
            Finding::EditingRestriction,
            Finding::Dde,
            Finding::UnsupportedStructure,
        ],
    );
}

fn rejected(bytes: &[u8], error: ExchangeError) {
    assert!(!error.to_string().is_empty());
    assert_eq!(plan(bytes).err(), Some(error), "{error}");
}

#[test]
fn malformed_and_over_budget_rtf_produce_no_output() {
    use ExchangeError::*;
    for bytes in [
        b"{\\rtf1".as_slice(),
        b"{\\rtf2}",
        b"{\\rtf11}",
        b"{\\rtf1\\",
        b"{\\rtf1 x}junk",
        b"{\\rtf1 \x01}",
        b"{\\rtf1 \xff}",
    ] {
        rejected(bytes, InvalidRtf);
    }
    for fragment in [
        "{".repeat(64),
        "a".repeat(256 * 1024),
        r"\par ".repeat(4097),
        r"\line ".repeat(8193),
    ] {
        rejected(format!(r"{{\rtf1 {fragment}}}").as_bytes(), LimitExceeded);
    }
    rejected(b"not a document", UnknownFormat);
    let large = vec![0; Limits::default().max_package_bytes + 1];
    rejected(&large, LimitExceeded);
    let bytes = br"{\rtf1 test}";
    assert!(!verify_copy(bytes, &large, &preserve(bytes)));
}

#[test]
fn no_xml_entities_unbounded_depth_or_unbounded_expansion() {
    use ExchangeError::*;
    for xml in [
        "<!DOCTYPE x [<!ENTITY a 'no'>]><x>&a;</x>".to_owned(),
        "<broken>".into(),
        format!("<x>{}</x>", "<a/>".repeat(100_001)),
    ] {
        rejected(&zip(&[("word/document.xml", xml.as_bytes())]), InvalidXml);
    }
    for xml in [
        format!("{}{}", "<a>".repeat(65), "</a>".repeat(65)),
        format!("<a>{}</a>", "xmlns".repeat(257)),
    ] {
        rejected(
            &zip(&[("word/document.xml", xml.as_bytes())]),
            LimitExceeded,
        );
    }
    for count in ["0", "262145"] {
        rejected(
            &odt(&format!(r#"<t:p><t:s t:c="{count}"/></t:p>"#), &[]),
            LimitExceeded,
        );
    }
    rejected(&odt("<t:p><t:s t:c='many'/></t:p>", &[]), InvalidDocument);
    rejected(
        &odt(&format!("<t:p>{}</t:p>", "x".repeat(262145)), &[]),
        LimitExceeded,
    );
    let multiple = br#"<o:document-content xmlns:o="urn:oasis:names:tc:opendocument:xmlns:office:1.0"><o:body><o:text/></o:body><o:body/></o:document-content>"#;
    rejected(
        &zip(&[("mimetype", MIME), ("content.xml", multiple)]),
        InvalidDocument,
    );
    rejected(&zip(&[("word/document.xml", b"<doc/>")]), InvalidDocument);
}

fn offset(data: &[u8], signature: &[u8]) -> usize {
    data.windows(signature.len())
        .position(|w| w == signature)
        .unwrap()
}

#[test]
fn zip_limits_duplicates_encryption_and_forged_sizes() {
    use ExchangeError::*;
    rejected(b"PK\x03\x04", InvalidPackage);
    rejected(&zip(&[("a", b"")]), UnknownFormat);
    rejected(&zip(&[("mimetype", b"other")]), UnknownFormat);
    rejected(
        &zip(&[("mimetype", MIME), ("word/document.xml", b"")]),
        UnknownFormat,
    );
    rejected(&zip(&[("mimetype", MIME)]), InvalidPackage);
    rejected(&zip(&[("../bad", b"")]), InvalidPackage);
    rejected(&zip(&[("a", b""), ("A", b"")]), InvalidPackage);
    let mut duplicate = zip(&[("a", b""), ("b", b"")]);
    let pos = duplicate
        .windows(4)
        .rposition(|w| w == b"PK\x01\x02")
        .unwrap();
    duplicate[pos + 46] = b'a';
    rejected(&duplicate, InvalidPackage);

    let bytes = zip(&[("word/document.xml", b"<x/>")]);
    let mut too_many = bytes.clone();
    let end = offset(&bytes, b"PK\x05\x06");
    too_many[end + 10..end + 12].copy_from_slice(&513u16.to_le_bytes());
    rejected(&too_many, LimitExceeded);
    let central = offset(&bytes, b"PK\x01\x02");
    for (size, error) in [
        (1u32, InvalidPackage),
        (8_388_609, LimitExceeded),
        (67_108_865, LimitExceeded),
    ] {
        let mut forged = bytes.clone();
        forged[22..26].copy_from_slice(&size.to_le_bytes());
        forged[central + 24..central + 28].copy_from_slice(&size.to_le_bytes());
        rejected(&forged, error);
    }
    let mut encrypted = bytes;
    encrypted[6] |= 1;
    encrypted[central + 8] |= 1;
    blocked(&encrypted, Format::EncryptedPackage, &[Finding::Encrypted]);
}
