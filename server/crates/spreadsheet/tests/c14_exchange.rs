//! Synthetic, in-memory metadata only. No native application is invoked.
#![forbid(unsafe_code)]

mod support;

use std::collections::BTreeMap;

use setjoin_spreadsheet::exchange::{inspect, Format, Protection, Risk, MAX_BYTES};
use setjoin_spreadsheet::{Error, Workbook};
use support::{
    add_part, forge_uncompressed_size_zero, remove_part, replace_part_text, xlsx_entries, zip_bytes,
};

const BOOK: &str = "xl/workbook.xml";
const SHEET: &str = "xl/worksheets/sheet1.xml";
const TYPES: &str = "[Content_Types].xml";
const MAIN: &str = "http://schemas.openxmlformats.org/spreadsheetml/2006/main";
const MIME: &str = "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet.main+xml";
const XLSM: &str = "application/vnd.ms-excel.sheet.macroEnabled.main+xml";
const XLSB: &str = "application/vnd.ms-excel.sheet.binary.macroEnabled.main";
const ODS: &[u8] = b"application/vnd.oasis.opendocument.spreadsheet";

fn clean() -> Vec<u8> {
    Workbook::new().to_bytes().unwrap()
}

fn protected() -> Vec<u8> {
    let mut model = Workbook::new();
    model.add_sheet("Secret").unwrap();
    model.add_sheet("Quiet").unwrap();
    let mut parts = xlsx_entries(&model.to_bytes().unwrap());
    parts.insert(BOOK.into(), format!(r#"<workbook xmlns="{MAIN}" xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships">
        <fileSharing readOnlyRecommended="1" reservationPassword="CAFE"/>
        <workbookProtection lockStructure="true" lockWindows="0" lockRevision="1" workbookPassword="ABCD"/>
        <sheets>
          <sheet name="Sheet1" sheetId="1" r:id="rId1"/>
          <sheet name="Secret" sheetId="2" state="veryHidden" r:id="rId2"/>
          <sheet name="Quiet" sheetId="3" state="hidden" r:id="rId3"/>
        </sheets>
        <definedNames><definedName name="Limit" hidden="true" localSheetId="0">42</definedName></definedNames>
        </workbook>"#).into_bytes());
    parts.insert(SHEET.into(), format!(r#"<worksheet xmlns="{MAIN}">
        <sheetFormatPr zeroHeight="1"/>
        <cols><col min="3" max="7" hidden="1"/></cols>
        <sheetData><row r="9" hidden="on"/></sheetData>
        <sheetProtection sheet="1" objects="1" sort="0" selectUnlockedCells="false" password="BEEF"/>
        </worksheet>"#).into_bytes());
    zip_bytes(&parts, false)
}

fn must_preserve(bytes: &[u8], risks: &[Risk]) {
    let source = inspect(bytes).unwrap();
    let plan = source.plan(Format::Xlsx);
    for risk in risks {
        assert!(
            plan.source_risks.contains(risk),
            "{risk:?} missing in {plan:?}"
        );
    }
    assert!(!plan.permits_verification());
    assert!(source
        .verify_copy(Format::Xlsx, &clean())
        .unwrap()
        .verified_copy()
        .is_none());
    assert!(source.verify_original(bytes));
    assert_eq!(source.original(), bytes);
}

#[test]
fn receipt_is_sha256_of_raw_input_even_for_unknown_or_broken_files() {
    let receipt = inspect(b"abc").unwrap();
    assert_eq!(
        receipt.inspection().sha256,
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
    );
    assert_eq!(receipt.inspection().byte_len, 3);
    assert!(!receipt.verify_original(b"abd"));
    must_preserve(b"abc", &[Risk::UnknownFormat]);
    must_preserve(b"PK incomplete", &[Risk::Malformed]);
    assert!(matches!(
        inspect(&vec![0; MAX_BYTES + 1]),
        Err(Error::LimitExceeded(_))
    ));
}

#[test]
fn only_member_identical_xlsx_repackaging_can_pass() {
    for bytes in [
        clean(),
        protected(),
        include_bytes!("fixtures/handcrafted_shared_strings.xlsx").to_vec(),
    ] {
        let before = bytes.clone();
        let source = inspect(&bytes).unwrap();
        assert_eq!(source.inspection().format, Format::Xlsx);
        assert_eq!(source.inspection(), inspect(&before).unwrap().inspection());
        assert!(
            source.plan(Format::Xlsx).permits_verification(),
            "{:?}",
            source.inspection()
        );
        let copy = zip_bytes(&xlsx_entries(&bytes), true);
        let verified = source.verify_copy(Format::Xlsx, &copy).unwrap();
        assert_eq!(verified.verified_copy(), Some(copy.as_slice()));
        assert!(verified.changed_parts.is_empty());
        for target in [
            Format::Xls,
            Format::Xlsb,
            Format::Xlsm,
            Format::Ods,
            Format::Encrypted,
            Format::Unknown,
        ] {
            let plan = source.plan(target);
            assert!(plan.cross_format);
            assert!(!plan.permits_verification());
            assert_eq!(plan.boundaries_at_risk, source.inspection().boundaries);
            assert!(source
                .verify_copy(target, &copy)
                .unwrap()
                .verified_copy()
                .is_none());
        }
        assert!(source.verify_original(&before));
        assert_eq!(source.original(), before);
    }
}

#[test]
fn read_only_hidden_and_lock_boundaries_are_independently_enforced() {
    let original = protected();
    let exchange = inspect(&original).unwrap();
    let protections = &exchange.inspection().boundaries;
    assert_eq!(protections.len(), 9);
    let has = |check: fn(&Protection) -> bool| protections.iter().any(|b| check(&b.protection));
    assert!(has(|p| matches!(
        p,
        Protection::FileSharing {
            read_only_recommended: true,
            ..
        }
    )));
    assert!(has(
        |p| matches!(p, Protection::Workbook(s) if s.flags["lockStructure"] && !s.flags["lockWindows"])
    ));
    assert!(has(
        |p| matches!(p, Protection::Sheet(s) if s.flags["sheet"] && !s.flags["sort"])
    ));
    assert!(has(|p| matches!(
        p,
        Protection::HiddenSheet {
            sheet_id: 2,
            very_hidden: true,
            ..
        }
    )));
    assert!(has(|p| matches!(
        p,
        Protection::HiddenSheet {
            sheet_id: 3,
            very_hidden: false,
            ..
        }
    )));
    assert!(has(|p| matches!(
        p,
        Protection::HiddenColumns { first: 3, last: 7 }
    )));
    assert!(has(|p| matches!(p, Protection::HiddenRow(9))));
    assert!(has(
        |p| matches!(p, Protection::HiddenName { name, local_sheet_id: Some(0) } if name == "Limit")
    ));
    assert!(has(|p| matches!(p, Protection::DefaultRowsHidden)));
    let debug = format!("{protections:?}");
    for verifier in ["CAFE", "ABCD", "BEEF"] {
        assert!(!debug.contains(verifier));
    }
    for (part, old, new) in [
        (
            BOOK,
            "readOnlyRecommended=\"1\"",
            "readOnlyRecommended=\"0\"",
        ),
        (BOOK, "lockStructure=\"true\"", "lockStructure=\"false\""),
        (BOOK, "ABCD", "DCBA"),
        (BOOK, "veryHidden", "hidden"),
        (BOOK, "state=\"hidden\"", "state=\"visible\""),
        (BOOK, "hidden=\"true\"", "hidden=\"false\""),
        (BOOK, "localSheetId=\"0\"", "localSheetId=\"1\""),
        (SHEET, "sheet=\"1\"", "sheet=\"0\""),
        (SHEET, "objects=\"1\"", "objects=\"0\""),
        (SHEET, "BEEF", "FEED"),
        (SHEET, "zeroHeight=\"1\"", "zeroHeight=\"0\""),
        (SHEET, "max=\"7\"", "max=\"6\""),
        (SHEET, "hidden=\"on\"", "hidden=\"off\""),
        (SHEET, "r=\"9\"", "r=\"10\""),
    ] {
        let candidate = replace_part_text(&original, part, |s| s.replace(old, new));
        let result = exchange.verify_copy(Format::Xlsx, &candidate).unwrap();
        assert!(result.verified_copy().is_none(), "{old}");
        assert_eq!(result.missing_or_changed.len(), 1, "{old}");
        assert!(result.changed_parts.contains(part));
    }
    let stripped = clean();
    let result = exchange.verify_copy(Format::Xlsx, &stripped).unwrap();
    assert_eq!(result.missing_or_changed, *protections);
    assert!(result.verified_copy().is_none());
    assert!(exchange.verify_original(&original));
}

#[test]
fn range_acl_and_extent_are_bound_even_if_the_name_is_unchanged() {
    let original = protected();
    let ranges = replace_part_text(&original, SHEET, |s| {
        s.replace(
            "</worksheet>",
            r#"<protectedRanges>
        <protectedRange name="Finance" sqref="C3:C7 E3" securityDescriptor="private-acl"/>
        <protectedRange name="Team" sqref="A1" password="DDDD"/>
        </protectedRanges></worksheet>"#,
        )
    });
    must_preserve(&ranges, &[Risk::UnsupportedEditRange]);
    let source = inspect(&ranges).unwrap();
    assert!(source
        .inspection()
        .boundaries
        .iter()
        .any(|b| matches!(&b.protection,
        Protection::EditRange { name, sqref, .. } if name == "Finance" && sqref == "C3:C7 E3")));
    assert!(!format!("{:?}", source.inspection()).contains("private-acl"));
    for (old, new) in [
        ("C3:C7", "C3:C99"),
        ("private-acl", "other"),
        ("DDDD", "FFFF"),
    ] {
        let candidate = replace_part_text(&ranges, SHEET, |s| s.replace(old, new));
        let result = source.verify_copy(Format::Xlsx, &candidate).unwrap();
        assert!(result.verified_copy().is_none());
        assert_eq!(result.missing_or_changed.len(), 1);
        assert_eq!(result.added_or_changed.len(), 1);
    }
    let removed = source.verify_copy(Format::Xlsx, &original).unwrap();
    assert_eq!(removed.missing_or_changed.len(), 2);
    assert!(removed.verified_copy().is_none());
    assert!(source
        .verify_copy(Format::Xlsx, &ranges)
        .unwrap()
        .verified_copy()
        .is_none());
}

#[test]
fn member_deltas_refuse_invisible_loss_and_relationship_remapping() {
    let bytes = protected();
    let source = inspect(&bytes).unwrap();
    for candidate in [
        replace_part_text(&bytes, "xl/_rels/workbook.xml.rels", |s| {
            s.replace("sheet1.xml", "sheet2.xml")
        }),
        remove_part(&bytes, "xl/styles.xml"),
        add_part(&bytes, "custom.xml", b"<metadata/>"),
        add_part(&bytes, "xl/vbaProject.bin", b"opaque"),
    ] {
        let checked = source.verify_copy(Format::Xlsx, &candidate).unwrap();
        assert!(checked.missing_or_changed.is_empty());
        assert_eq!(checked.changed_parts.len(), 1);
        assert!(checked.verified_copy().is_none());
    }
}

#[test]
fn distinguishes_binary_macro_open_and_conflicting_packages() {
    let xlsm = replace_part_text(&clean(), TYPES, |s| s.replace(MIME, XLSM));
    assert_eq!(inspect(&xlsm).unwrap().inspection().format, Format::Xlsm);
    must_preserve(&xlsm, &[Risk::MacroEnabled]);
    let mut binary = xlsx_entries(&replace_part_text(&clean(), TYPES, |s| {
        s.replace(MIME, XLSB)
            .replace("workbook.xml", "workbook.bin")
    }));
    binary.remove(BOOK);
    binary.insert("xl/workbook.bin".into(), vec![0x83, 1, 0]);
    binary.insert("xl/vbaProject.bin".into(), vec![0]);
    let xlsb = replace_part_text(&zip_bytes(&binary, false), "_rels/.rels", |s| {
        s.replace("workbook.xml", "workbook.bin")
    });
    assert_eq!(inspect(&xlsb).unwrap().inspection().format, Format::Xlsb);
    must_preserve(&xlsb, &[Risk::BinaryWorkbook, Risk::Vba]);
    must_preserve(
        &add_part(&xlsb, BOOK, b"<workbook/>"),
        &[Risk::ConflictingFormats],
    );
    must_preserve(
        &replace_part_text(&clean(), TYPES, |s| s.replace(MIME, XLSB)),
        &[Risk::Malformed, Risk::UnknownFormat],
    );
    must_preserve(&remove_part(&clean(), TYPES), &[Risk::UnknownFormat]);
    let ods = zip_bytes(&BTreeMap::from([
        ("mimetype".into(), ODS.to_vec()),
        ("content.xml".into(), br#"<office:document-content xmlns:office="urn:oasis:names:tc:opendocument:xmlns:office:1.0"><office:body><office:spreadsheet/></office:body></office:document-content>"#.to_vec()),
        ("META-INF/documentsignatures.xml".into(), b"<document-signatures/>".to_vec()),
    ]), true);
    assert_eq!(inspect(&ods).unwrap().inspection().format, Format::Ods);
    must_preserve(&ods, &[Risk::OpenDocument, Risk::DigitalSignature]);
    must_preserve(
        &add_part(&clean(), "mimetype", ODS),
        &[Risk::ConflictingFormats],
    );
    let source = inspect(&xlsm).unwrap();
    let check = source.verify_copy(Format::Ods, &ods).unwrap();
    assert!(check.plan.cross_format);
    assert!(check.candidate.risks.contains(&Risk::DigitalSignature));
    assert!(check.verified_copy().is_none());
}

#[test]
fn only_the_exact_ods_media_type_is_recognized() {
    let bytes = add_part(&clean(), "mimetype", b"\0opaque\xff");
    must_preserve(&bytes, &[Risk::OpaquePart]);
    let source = inspect(&bytes).unwrap();
    assert_eq!(source.inspection().format, Format::Xlsx);
    assert!(source
        .verify_copy(Format::Xlsx, &bytes)
        .unwrap()
        .verified_copy()
        .is_none());
}

#[test]
fn macro_mime_evidence_survives_conflicting_and_unsupported_declarations() {
    let bytes = clean();
    for (path, risk) in [
        ("/xl/Workbook.xml", Risk::ConflictingFormats),
        ("xl/Workbook.xml", Risk::Malformed),
        ("xl/workbook.bin", Risk::Malformed),
    ] {
        let extra = format!(r#"<Override PartName="{path}" ContentType="{XLSM}"/></Types>"#);
        let dual = replace_part_text(&bytes, TYPES, |s| s.replace("</Types>", &extra));
        must_preserve(&dual, &[risk, Risk::MacroEnabled]);
    }
    let default = replace_part_text(&bytes, TYPES, |s| {
        s.replace(
            "</Types>",
            &format!(r#"<Default Extension="xml" ContentType="{XLSM}"/></Types>"#),
        )
    });
    must_preserve(&default, &[Risk::MacroEnabled]);
    for mime in [
        "application/vnd.ms-excel.template.macroEnabled.main+xml",
        "application/vnd.ms-excel.addin.macroEnabled.main+xml",
    ] {
        let unsupported = replace_part_text(&bytes, TYPES, |s| s.replace(MIME, mime));
        must_preserve(&unsupported, &[Risk::MacroEnabled, Risk::Malformed]);
    }
}

#[test]
fn active_content_diagnostics_are_cumulative_and_inert() {
    for (path, risk) in [
        ("xl/VbaProject.BIN", Risk::Vba),
        ("xl/macrosheets/sheet4.xml", Risk::Xlm),
        ("xl/activeX/activeX1.bin", Risk::ActiveX),
        ("xl/externalLinks/externalLink1.xml", Risk::ExternalLink),
        ("xl/connections.xml", Risk::ExternalLink),
        ("_xmlsignatures/sig1.xml", Risk::DigitalSignature),
        ("xl/vbaProjectSignature.bin", Risk::DigitalSignature),
        ("xl/embeddings/item.bin", Risk::EmbeddedObject),
        ("xl/unknown.bin", Risk::OpaquePart),
    ] {
        let bytes = add_part(&clean(), path, b"<opaque/>");
        must_preserve(&bytes, &[risk]);
    }
    let bytes = add_part(&clean(), "xl/more.xml", br#"<root>
        <Relationship TargetMode="External" Target="https://example.invalid" Type="digital-signature"/>
        <ddeLink/><externalBook/><oleObject/><ocx/><macrosheet/><Signature/>
        <definedName vbProcedure="1"/><definedName xlm="true"/>
        <f>service&#124;topic!item</f><f>[1]Sheet!A1</f><f>EXEC("inert")</f>
        <cell formula="DDE(0)"/>
        </root>"#);
    must_preserve(
        &bytes,
        &[
            Risk::Vba,
            Risk::Xlm,
            Risk::Dde,
            Risk::ActiveX,
            Risk::DigitalSignature,
            Risk::ExternalLink,
            Risk::EmbeddedObject,
        ],
    );
    for (formula, risk) in [
        ("topic&#124;name!ref", Risk::Dde),
        ("[Book.xls]Sheet!A1", Risk::ExternalLink),
        ("EXEC(0)", Risk::Xlm),
        ("_xlfn.WebService(0)", Risk::ExternalLink),
        ("RTD(0)", Risk::ExternalLink),
        ("register.id(0)", Risk::Xlm),
    ] {
        must_preserve(
            &add_part(
                &clean(),
                "xl/formula.xml",
                format!("<f>{formula}</f>").as_bytes(),
            ),
            &[risk],
        );
    }
    for tag in ["connection", "queryTable", "webPr"] {
        must_preserve(
            &add_part(&clean(), "data.xml", format!("<{tag}/>").as_bytes()),
            &[Risk::ExternalLink],
        );
    }
    let plain = add_part(
        &clean(),
        "note.xml",
        b"<t>vbaProject.bin topic|name!ref</t>",
    );
    assert!(inspect(&plain).unwrap().inspection().risks.is_empty());
}

/// Small synthetic compound-file directory, no active streams.
fn ole(names: &[&str], size: usize) -> Vec<u8> {
    let mut bytes = vec![0; size * 3];
    bytes[..8].copy_from_slice(b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1");
    bytes[26] = if size == 512 { 3 } else { 4 };
    bytes[28..32].copy_from_slice(&[0xfe, 0xff, size.trailing_zeros() as u8, 0]);
    bytes[32] = 6;
    bytes[44] = 1;
    bytes[76] = 1;
    bytes[2 * size..2 * size + 4].copy_from_slice(&0xffff_fffe_u32.to_le_bytes());
    bytes[2 * size + 4..2 * size + 8].copy_from_slice(&0xffff_fffd_u32.to_le_bytes());
    for (i, name) in std::iter::once(&"Root Entry")
        .chain(names.iter())
        .enumerate()
    {
        let start = size + 128 * i;
        let text: Vec<_> = name.encode_utf16().flat_map(u16::to_le_bytes).collect();
        bytes[start..start + text.len()].copy_from_slice(&text);
        bytes[start + 64] = (text.len() + 2) as u8;
        bytes[start + 66] = if i == 0 { 5 } else { 2 };
    }
    bytes
}

#[test]
fn compound_directory_and_biff_classification_are_bounded() {
    must_preserve(
        &ole(&["Workbook", "\x05DigitalSignatureEx"], 512),
        &[Risk::LegacyBinary, Risk::DigitalSignature],
    );
    for size in [512, 4096] {
        let xls = ole(&["Workbook", "_VBA_PROJECT_CUR"], size);
        assert_eq!(inspect(&xls).unwrap().inspection().format, Format::Xls);
        must_preserve(&xls, &[Risk::Vba, Risk::LegacyBinary]);
        let encrypted = ole(
            &["EncryptedPackage", "EncryptionInfo", "DRMTransform"],
            size,
        );
        assert_eq!(
            inspect(&encrypted).unwrap().inspection().format,
            Format::Encrypted
        );
        must_preserve(
            &encrypted,
            &[
                Risk::EncryptionInfo,
                Risk::EncryptedPackage,
                Risk::RightsManagement,
            ],
        );
    }
    must_preserve(&ole(&["WordDocument"], 512), &[Risk::UnknownFormat]);
    let mut cycle = ole(&["Book"], 512);
    cycle[1024..1028].fill(0);
    must_preserve(&cycle, &[Risk::Malformed]);
    cycle[512 + 128 + 64] = 65;
    must_preserve(&cycle, &[Risk::Malformed]);
    must_preserve(&cycle[..12], &[Risk::Malformed]);
    must_preserve(&cycle[..64], &[Risk::Malformed]);

    let bof = [9, 8, 4, 0, 0, 6, 5, 0];
    let eof = [10, 0, 0, 0];
    for (visibility, kind, risk) in [
        (1, 6, Risk::Vba),
        (2, 1, Risk::Xlm),
        (1, 0, Risk::LegacyBinary),
    ] {
        let sheet = [0x85, 0, 6, 0, 0, 0, 0, 0, visibility, kind];
        must_preserve(
            &[&bof[..], &sheet, &eof].concat(),
            &[risk, Risk::UnsupportedProtection],
        );
    }
    let biff = [
        &bof[..],
        &[
            0xd3, 0, 0, 0, 0x85, 0, 6, 0, 0, 0, 0, 0, 0, 1, 0x12, 0, 0, 0,
        ],
        &eof,
    ]
    .concat();
    assert_eq!(inspect(&biff).unwrap().inspection().format, Format::Xls);
    must_preserve(
        &biff,
        &[
            Risk::LegacyBinary,
            Risk::Xlm,
            Risk::Vba,
            Risk::UnsupportedProtection,
        ],
    );
    must_preserve(
        &[&bof[..], &[0x2f, 0, 2, 0, 0, 0]].concat(),
        &[Risk::EncryptionInfo],
    );
    must_preserve(&bof, &[Risk::Malformed]);
    must_preserve(&[9, 8, 1, 0, 0], &[Risk::Malformed]);
    must_preserve(
        &[&bof[..], &vec![0; 4 * 65_536]].concat(),
        &[Risk::LimitExceeded],
    );
}

#[test]
fn encrypted_packages_and_irm_never_request_passwords_or_release_copies() {
    let wrapped = zip_bytes(
        &BTreeMap::from([
            ("EncryptedPackage".into(), vec![0xff]),
            ("EncryptionInfo".into(), vec![1]),
            ("IRM".into(), vec![2]),
        ]),
        false,
    );
    let exchange = inspect(&wrapped).unwrap();
    assert_eq!(exchange.inspection().format, Format::Encrypted);
    let signed = add_part(&clean(), "_xmlsignatures/sig1.xml", b"<Signature/>");
    let delta = exchange.verify_copy(Format::Xlsx, &signed).unwrap();
    assert_eq!(delta.plan.source_sha256, exchange.inspection().sha256);
    assert!(delta.missing_risks().any(|r| r == Risk::EncryptedPackage));
    assert!(delta.added_risks().any(|r| r == Risk::DigitalSignature));
    assert!(delta.verified_copy().is_none());
    let unsigned = clean();
    let stripped = inspect(&signed)
        .unwrap()
        .verify_copy(Format::Xlsx, &unsigned)
        .unwrap();
    assert!(stripped
        .missing_risks()
        .any(|r| r == Risk::DigitalSignature));
    assert!(stripped.verified_copy().is_none());
    must_preserve(
        &wrapped,
        &[
            Risk::EncryptedPackage,
            Risk::EncryptionInfo,
            Risk::RightsManagement,
        ],
    );
    let xml = add_part(
        &clean(),
        "info.xml",
        b"<root><IRM/><EncryptedPackage/><EncryptionInfo/></root>",
    );
    must_preserve(
        &xml,
        &[
            Risk::EncryptedPackage,
            Risk::EncryptionInfo,
            Risk::RightsManagement,
        ],
    );

    let mut encrypted_entry = zip_bytes(&BTreeMap::from([("payload".into(), vec![0; 24])]), true);
    let central = encrypted_entry
        .windows(4)
        .position(|sig| sig == b"PK\x01\x02")
        .unwrap();
    encrypted_entry[6] |= 1;
    encrypted_entry[central + 8] |= 1;
    must_preserve(&encrypted_entry, &[Risk::EncryptedEntry]);
}

#[test]
fn xml_preallocation_limits_precede_dom_parsing() {
    const SIZE: usize = 8 * 1024 * 1024;
    for pattern in [b"<".as_slice(), b"<="] {
        let data = pattern.repeat(SIZE / pattern.len());
        let zip = zip_bytes(&BTreeMap::from([("data.xml".into(), data)]), false);
        assert!(zip.len() < 16 * 1024);
        let source = inspect(&zip).unwrap();
        let risks = &source.inspection().risks;
        assert!(risks.contains(&Risk::LimitExceeded));
        assert!(!risks.contains(&Risk::Malformed));
        assert!(!source.plan(Format::Xlsx).permits_verification());
    }
    let text = |count| {
        add_part(
            &clean(),
            "data.xml",
            format!("<a>{}</a>", "=".repeat(count)).as_bytes(),
        )
    };
    assert!(inspect(&text(257)).unwrap().inspection().risks.is_empty());
    must_preserve(&text(500_001), &[Risk::LimitExceeded]);

    // Document node, root and children use the entire shared node budget.
    let full = format!("<a>{}</a>", "<b/>".repeat(249_998));
    let zip = zip_bytes(
        &BTreeMap::from([
            ("a.xml".into(), full.into_bytes()),
            ("b.xml".into(), b"<b/>".to_vec()),
        ]),
        false,
    );
    must_preserve(&zip, &[Risk::LimitExceeded]);
}

#[test]
fn malformed_ambiguous_and_excessive_inputs_fail_closed() {
    for xml in ["<!DOCTYPE a [<!ENTITY foo 'x'>]><a>&foo;</a>", "<broken>"] {
        must_preserve(
            &add_part(&clean(), "more.xml", xml.as_bytes()),
            &[Risk::Malformed],
        );
    }
    for xml in [
        "<sheet state='maybe'/>",
        "<workbookView visibility='hidden'/>",
        "<workbookView visibility='veryHidden'/>",
        "<DocSecurity>4</DocSecurity>",
        "<row hidden='sometimes' r='8'/>",
        "<col min='9' max='1' hidden='1'/>",
        "<row r='1048577' hidden='true'/>",
        "<sheetProtection sheet='1'/>",
        "<protectedRange name='Team'/>",
    ] {
        must_preserve(
            &add_part(&clean(), "more.xml", xml.as_bytes()),
            &[Risk::UnsupportedProtection],
        );
    }
    let dup = replace_part_text(&clean(), TYPES, |s| {
        s.replace(
            "</Types>",
            &format!(r#"<Override PartName="/xl/workbook.xml" ContentType="{MIME}"/></Types>"#),
        )
    });
    must_preserve(&dup, &[Risk::ConflictingFormats]);
    for path in ["xl/WORKBOOK.xml", "../part", "xl/./part", "xl//part"] {
        must_preserve(&add_part(&clean(), path, b"<t/>"), &[Risk::Malformed]);
    }
    must_preserve(
        &forge_uncompressed_size_zero(&clean(), BOOK),
        &[Risk::Malformed],
    );
    for xml in [
        format!("{}{}", "<a>".repeat(65), "</a>".repeat(65)),
        format!("<a>{}</a>", "<b/>".repeat(250_001)),
        format!("<a>{}</a>", "xmlns".repeat(129)),
        format!("<a first='>' extra='{}'/>", "=".repeat(257)),
        format!(
            r#"<a xmlns="{MAIN}">{}</a>"#,
            (1..=16_385)
                .map(|r| format!("<row hidden='1' r='{r}'/>"))
                .collect::<String>()
        ),
    ] {
        must_preserve(
            &add_part(&clean(), "more.xml", xml.as_bytes()),
            &[Risk::LimitExceeded],
        );
    }
    let many = (0..513).map(|i| (format!("{i}.bin"), vec![])).collect();
    must_preserve(&zip_bytes(&many, true), &[Risk::LimitExceeded]);
    must_preserve(
        &add_part(&clean(), "large", &vec![0; 8 * 1024 * 1024 + 1]),
        &[Risk::LimitExceeded],
    );
}

#[test]
fn rejects_ambiguous_or_missing_main_relationships_and_unsupported_metadata() {
    let bytes = clean();
    must_preserve(&remove_part(&bytes, "_rels/.rels"), &[Risk::Malformed]);
    must_preserve(
        &remove_part(&bytes, "xl/_rels/workbook.xml.rels"),
        &[Risk::Malformed],
    );
    let duplicate = replace_part_text(&bytes, "_rels/.rels", |text| {
        text.replace("</Relationships>",
        r#"<Relationship Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Id="rId8" Target="/xl/workbook.xml"/></Relationships>"#)
    });
    must_preserve(&duplicate, &[Risk::ConflictingFormats]);
    let oversized = format!(
        r#"<sheetProtection xmlns="{MAIN}" extra="{}"/>"#,
        "x".repeat(65536)
    );
    must_preserve(
        &add_part(&bytes, "sheet.xml", oversized.as_bytes()),
        &[Risk::UnsupportedProtection],
    );
    let script = add_part(
        &bytes,
        "foreign.xml",
        br#"<root><script/><table visibility="collapse"/></root>"#,
    );
    must_preserve(&script, &[Risk::MacroEnabled, Risk::UnsupportedProtection]);
    must_preserve(&[9, 8, 4, 0, 0, 6, 0x40, 0, 10, 0, 0, 0], &[Risk::Xlm]);
}
