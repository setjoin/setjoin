//! B16 (#1027) exchange decisions and copy provenance for synthetic in-memory documents.

mod support;

use std::collections::BTreeSet;

use setjoin_office_docx::exchange::{
    plan, verify_copy, Disposition, ExchangeError, Fidelity, Finding, Format, Output, Policy,
    Preview, Receipt,
};
use setjoin_office_docx::{Document, RunStyle};

const ODT_MIME: &[u8] = b"application/vnd.oasis.opendocument.text";

fn odt(body: &str) -> Vec<u8> {
    let xml = format!(
        r#"<o:document-content xmlns:o="urn:oasis:names:tc:opendocument:xmlns:office:1.0"
            xmlns:t="urn:oasis:names:tc:opendocument:xmlns:text:1.0">
            <o:body><o:text>{body}</o:text></o:body>
        </o:document-content>"#
    );
    support::raw_stored_zip(&[
        ("mimetype".into(), ODT_MIME.to_vec()),
        ("content.xml".into(), xml.into_bytes()),
        (
            "styles.xml".into(),
            br#"<styles><font-face name="Delta"/></styles>"#.to_vec(),
        ),
    ])
}

fn preserve_only(bytes: &[u8], format: Format, findings: &[Finding]) -> Preview {
    let action = plan(bytes).unwrap();
    let preview = action.preview().clone();
    assert_eq!(preview.format, format);
    assert_eq!(
        preview.findings,
        BTreeSet::from_iter(findings.iter().copied())
    );
    assert_eq!(
        preview.original_id,
        format!("sha256:{}", preview.original_sha256)
    );
    assert_eq!(
        preview.policy(Disposition::PreserveOriginal),
        Policy::OpaqueOriginal
    );
    let (receipt, output) = action.execute(Disposition::PreserveOriginal).unwrap();
    let Output::Preserved(original) = output else {
        panic!("expected the borrowed original for {format:?}")
    };
    assert!(std::ptr::eq(original, bytes));
    assert_eq!(receipt.source, preview);
    assert_eq!(receipt.requested, Disposition::PreserveOriginal);
    assert_eq!(receipt.applied, Policy::OpaqueOriginal);
    assert_eq!(receipt.copy_sha256, None);

    for choice in [Disposition::Import, Disposition::ConvertToCopy] {
        assert_eq!(preview.policy(choice), Policy::Refused);
        let (receipt, output) = plan(bytes).unwrap().execute(choice).unwrap();
        assert!(matches!(output, Output::Refused));
        assert_eq!(receipt.source, preview);
        assert_eq!(receipt.requested, choice);
        assert_eq!(receipt.applied, Policy::Refused);
        assert_eq!(receipt.copy_sha256, None);
        assert!(!verify_copy(bytes, original, &receipt));
    }
    preview
}

fn text_copy(source: &[u8], format: Format) -> (Receipt, Vec<u8>) {
    let action = plan(source).unwrap();
    let preview = action.preview().clone();
    assert_eq!(preview.format, format);
    assert!(preview.findings.is_empty());
    assert_eq!(preview.fonts, Fidelity::Dropped);
    assert_eq!(preview.fields, Fidelity::NotDetected);
    assert_eq!(preview.content_controls, Fidelity::NotDetected);
    assert_eq!(preview.policy(Disposition::Import), Policy::PlainTextToDocx);
    assert_eq!(
        preview.policy(Disposition::ConvertToCopy),
        Policy::PlainTextToDocx
    );
    let (receipt, output) = action.execute(Disposition::ConvertToCopy).unwrap();
    let Output::Converted(copy) = output else {
        panic!("expected a DOCX copy for {format:?}")
    };
    assert_eq!(receipt.source, preview);
    assert_eq!(receipt.requested, Disposition::ConvertToCopy);
    assert_eq!(receipt.applied, Policy::PlainTextToDocx);
    assert!(verify_copy(source, &copy, &receipt));
    let native = plan(&copy).unwrap();
    assert_eq!(native.preview().format, Format::Docx);
    assert_eq!(native.preview().fonts, Fidelity::NotDetected);
    assert_eq!(
        native.preview().policy(Disposition::Import),
        Policy::ExactDocx
    );
    assert_eq!(
        receipt.copy_sha256.as_ref(),
        Some(&native.preview().original_sha256)
    );

    let (import, output) = plan(source).unwrap().execute(Disposition::Import).unwrap();
    let Output::Imported(mut model) = output else {
        panic!("expected an editable model for {format:?}")
    };
    assert_eq!(import.source, preview);
    assert_eq!(import.requested, Disposition::Import);
    assert_eq!(import.applied, Policy::PlainTextToDocx);
    assert_eq!(import.copy_sha256, None);
    assert_eq!(model.save().unwrap(), copy);
    model.set_paragraph_text(1, "amended").unwrap();
    let edited = model.save().unwrap();
    assert_eq!(
        support::paragraph_texts(&Document::open(&edited).unwrap()),
        ["中！", "amended", " A & <B>\t\nend  "]
    );
    assert!(!verify_copy(source, &edited, &receipt));
    assert!(!verify_copy(source, &copy, &import));
    (receipt, copy)
}

#[test]
fn equivalent_rtf_and_odt_share_plain_text_copy_but_cannot_swap_receipts() {
    let rtf = concat!(
        r"{\rtf1\ansi\uc1{\fonttbl{\f0\fnil Delta;}}",
        r"\f0\b\u20013?\u-255?\b0\par\par  A & <B>\tab\line end  }"
    );
    let open_text = odt(concat!(
        "<t:h>中！</t:h><t:p/><t:p><t:s/><t:span>A &amp; &lt;B&gt;</t:span>",
        r#"<t:tab/><t:line-break/>end<t:s t:c="2"/></t:p>"#
    ));
    let (legacy, copy) = text_copy(rtf.as_bytes(), Format::Rtf);
    let (open, other) = text_copy(&open_text, Format::Odt);
    assert_eq!(copy, other);
    assert_eq!(legacy.copy_sha256, open.copy_sha256);
    assert_ne!(legacy.source.original_id, open.source.original_id);
    assert!(!verify_copy(rtf.as_bytes(), &copy, &open));
    assert!(!verify_copy(&open_text, &copy, &legacy));

    // Changing only the discarded font name leaves even the format and fidelity unchanged.
    let alternate = rtf.replace("Delta", "Gamma");
    let (other_font, same_copy) = text_copy(alternate.as_bytes(), Format::Rtf);
    assert_eq!(same_copy, copy);
    assert_ne!(
        legacy.source.original_sha256,
        other_font.source.original_sha256
    );
    assert!(!verify_copy(rtf.as_bytes(), &copy, &other_font));

    let doc = Document::open(&copy).unwrap();
    assert_eq!(
        support::paragraph_texts(&doc),
        ["中！", "", " A & <B>\t\nend  "]
    );
    assert_eq!(
        doc.paragraphs().unwrap()[0].runs()[0].style(),
        &RunStyle::default()
    );
    assert_eq!(
        support::unzip(&copy).into_keys().collect::<Vec<_>>(),
        ["[Content_Types].xml", "_rels/.rels", "word/document.xml"]
    );
}

#[test]
fn binary_word_streams_accumulate_findings_as_protection_takes_precedence() {
    let mut bytes = b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1".to_vec();
    let mut findings = vec![Finding::OpaqueBinary];
    for (stream, format, extra) in [
        ("WordDocument", Format::BinaryDoc, None),
        (
            "DigitalSignature",
            Format::BinaryDoc,
            Some(Finding::Signature),
        ),
        (
            "EncryptionInfo",
            Format::EncryptedPackage,
            Some(Finding::Encrypted),
        ),
        (
            "DRMEncryptedDataSpace",
            Format::RightsManaged,
            Some(Finding::RightsManaged),
        ),
        ("VBA", Format::RightsManaged, Some(Finding::Vba)),
    ] {
        bytes.extend(stream.encode_utf16().flat_map(u16::to_le_bytes));
        bytes.extend([0, 0]);
        findings.extend(extra);
        let preview = preserve_only(&bytes, format, &findings);
        assert_eq!(preview.fonts, Fidelity::Unknown);
        assert_eq!(preview.fields, Fidelity::Unknown);
        assert_eq!(preview.content_controls, Fidelity::Unknown);
    }
}

#[test]
fn only_explicitly_disabled_document_protection_allows_exact_exchange() {
    let body = "<w:p><w:r><w:t>Draft</w:t></w:r></w:p>";
    let clean = support::package_with_body(body);
    let (receipt, output) = plan(&clean)
        .unwrap()
        .execute(Disposition::ConvertToCopy)
        .unwrap();
    assert_eq!(receipt.source.fonts, Fidelity::Retained);
    assert_eq!(receipt.applied, Policy::ExactDocx);
    assert!(matches!(output, Output::Converted(copy) if copy == clean));

    let with_settings = |marker: &str| {
        let settings = support::settings_xml(marker);
        support::package_with_parts(body, &[("word/settings.xml", settings.as_bytes())])
    };
    let disabled = with_settings(r#"<w:documentProtection w:edit="readOnly" w:enforcement="0"/>"#);
    assert!(Document::open(&disabled).unwrap().is_editable());
    let action = plan(&disabled).unwrap();
    assert_eq!(
        action.preview().policy(Disposition::Import),
        Policy::ExactDocx
    );
    let (disabled_receipt, output) = action.execute(Disposition::ConvertToCopy).unwrap();
    assert_eq!(disabled_receipt.applied, Policy::ExactDocx);
    assert!(matches!(output, Output::Converted(copy) if copy == disabled));
    assert!(!verify_copy(&disabled, &clean, &receipt));

    for (marker, editable) in [
        (r#"<w:readOnlyRecommended w:val="off"/>"#, true),
        (r#"<w:documentProtection w:enforcement="1"/>"#, false),
        ("<w:documentProtection/>", false),
    ] {
        let bytes = with_settings(marker);
        assert_eq!(Document::open(&bytes).unwrap().is_editable(), editable);
        let preview = preserve_only(&bytes, Format::Docx, &[Finding::EditingRestriction]);
        assert_eq!(preview.fonts, Fidelity::OriginalOnly);
        assert!(!verify_copy(&bytes, &clean, &receipt));
    }
}

#[test]
fn rtf_restrictions_alone_block_conversion_even_after_readable_text() {
    for marker in [
        r"\readprot0",
        r"\annotprot",
        r"\revprot",
        r"\enforceprot0",
        r"\readonlyrecommended",
    ] {
        let rtf = format!(r"{{\rtf1\f0 Draft{{{marker}}}}}");
        let preview = preserve_only(rtf.as_bytes(), Format::Rtf, &[Finding::EditingRestriction]);
        assert_eq!(preview.fonts, Fidelity::OriginalOnly);
        assert_eq!(preview.fields, Fidelity::NotDetected);
    }
}

#[test]
fn signed_macro_document_reports_restrictions_fields_and_controls_together() {
    let settings = support::settings_xml("<w:writeProtection/>");
    let bytes = support::package_with_parts(
        r#"<w:sdt><w:sdtContent><w:p><w:fldSimple w:instr="PAGE"/></w:p></w:sdtContent></w:sdt>"#,
        &[
            ("word/settings.xml", settings.as_bytes()),
            ("word/vbaProject.bin", b"opaque"),
            ("word/vbaProjectSignature.bin", b"opaque"),
        ],
    );
    let preview = preserve_only(
        &bytes,
        Format::Docm,
        &[
            Finding::Vba,
            Finding::Signature,
            Finding::EditingRestriction,
            Finding::UnsupportedStructure,
        ],
    );
    assert_eq!(preview.fonts, Fidelity::OriginalOnly);
    assert_eq!(preview.fields, Fidelity::OriginalOnly);
    assert_eq!(preview.content_controls, Fidelity::OriginalOnly);
}

#[test]
fn odt_protected_section_keeps_field_evidence_and_blocks_partial_import() {
    let bytes = odt(concat!(
        "<t:p>Visible introduction</t:p>",
        r#"<t:section t:name="terms" t:protected="true">"#,
        "<t:p><t:variable-get t:name=\"amount\">42</t:variable-get></t:p></t:section>"
    ));
    let preview = preserve_only(
        &bytes,
        Format::Odt,
        &[Finding::EditingRestriction, Finding::UnsupportedStructure],
    );
    assert_eq!(preview.fonts, Fidelity::OriginalOnly);
    assert_eq!(preview.fields, Fidelity::OriginalOnly);
    assert_eq!(preview.content_controls, Fidelity::NotDetected);
}

#[test]
fn odt_manifest_prevents_parsing_an_opaque_body_without_losing_signature_evidence() {
    let mut parts = vec![
        ("mimetype".into(), ODT_MIME.to_vec()),
        ("content.xml".into(), vec![0xff, 0xfe]),
        ("META-INF/documentsignatures.xml".into(), b"opaque".to_vec()),
    ];
    assert_eq!(
        plan(&support::raw_stored_zip(&parts)).err(),
        Some(ExchangeError::InvalidXml)
    );
    parts.push((
        "META-INF/manifest.xml".into(),
        br#"<m:manifest xmlns:m="urn:oasis:names:tc:opendocument:xmlns:manifest:1.0">
            <m:file-entry m:full-path="content.xml"><m:encryption-data/></m:file-entry>
        </m:manifest>"#
            .to_vec(),
    ));
    let bytes = support::raw_stored_zip(&parts);
    let preview = preserve_only(
        &bytes,
        Format::Odt,
        &[Finding::Encrypted, Finding::Signature],
    );
    assert_eq!(preview.fonts, Fidelity::Unknown);
    assert_eq!(preview.fields, Fidelity::Unknown);
    assert_eq!(preview.content_controls, Fidelity::Unknown);
}
