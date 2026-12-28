//! C14 (#1030) checks both sides of the legacy scan and protection limits.

mod support;

use std::collections::BTreeSet;
use std::fmt::Write;

use setjoin_spreadsheet::exchange::{inspect, Boundary, Format, Protection, Risk, MAX_BYTES};
use setjoin_spreadsheet::{Error, Workbook};
use support::{replace_part_text, xlsx_entries, zip_bytes};

const BOF: &[u8] = &[9, 8, 4, 0, 0, 6, 5, 0];
const EOF: &[u8] = &[10, 0, 0, 0];
const BOOK: &str = "xl/workbook.xml";
const FIRST: &str = "xl/worksheets/sheet1.xml";
const SECOND: &str = "xl/worksheets/sheet2.xml";

#[test]
fn biff_eof_must_fit_inside_the_record_budget() {
    // Reserve records 65,535 and 65,536 for WRITEPROT and EOF.
    let mut bytes = BOF.to_vec();
    bytes.extend([0x0c_u8, 0, 2, 0, 1, 0].repeat(65_536 - 3)); // CALCCOUNT
    bytes.extend_from_slice(&[0x86, 0, 0, 0]);
    bytes.extend_from_slice(EOF);
    let source = inspect(&bytes).unwrap();
    let plan = source.plan(Format::Xls);
    assert_eq!(plan.source, Format::Xls);
    assert!(!plan.cross_format);
    assert_eq!(
        plan.source_risks,
        BTreeSet::from([Risk::LegacyBinary, Risk::UnsupportedProtection])
    );
    assert!(!plan.permits_verification());

    // OBPROJ is still visible in the last slot, but EOF is now out of reach.
    let mut longer = bytes[..bytes.len() - EOF.len()].to_vec();
    longer.extend_from_slice(&[0xd3, 0, 0, 0]);
    longer.extend_from_slice(EOF);
    let check = source.verify_copy(Format::Xls, &longer).unwrap();
    assert_eq!(check.candidate.format, Format::Xls);
    assert_eq!(check.missing_risks().next(), None);
    assert_eq!(
        check.added_risks().collect::<BTreeSet<_>>(),
        BTreeSet::from([Risk::LimitExceeded, Risk::Vba])
    );
    assert!(check.verified_copy().is_none());
    assert!(source.verify_original(&bytes));
    assert!(!source.verify_original(&longer));
}

#[test]
fn filepass_stops_biff_parsing_but_the_byte_limit_covers_the_entire_input() {
    let prefix = [BOF, &[0x2f, 0, 2, 0, 0, 0]].concat();
    let source = inspect(&prefix).unwrap();
    let mut bytes = prefix.clone();
    bytes.extend_from_slice(&[0xd3, 0, 0, 0, 0x86, 0, 0, 0]);
    bytes.resize(MAX_BYTES + 1, 0);

    let at_limit = source
        .verify_copy(Format::Xls, &bytes[..MAX_BYTES])
        .unwrap();
    assert_eq!(at_limit.candidate.byte_len, 16 * 1024 * 1024);
    assert_eq!(at_limit.candidate.format, Format::Xls);
    assert_eq!(
        at_limit.candidate.risks,
        BTreeSet::from([Risk::LegacyBinary, Risk::EncryptionInfo])
    );
    assert_ne!(at_limit.candidate.sha256, at_limit.plan.source_sha256);
    assert!(at_limit.verified_copy().is_none());
    assert!(matches!(inspect(&bytes), Err(Error::LimitExceeded(_))));
    assert!(matches!(
        source.verify_copy(Format::Xls, &bytes),
        Err(Error::LimitExceeded(_))
    ));
    assert!(source.verify_original(&prefix));
}

// Synthetic OLE v4 directory chain. Sector zero holds the FAT, followed by
// consecutive directory sectors. Only the last one carries encryption evidence.
fn compound_file(sectors: usize) -> Vec<u8> {
    const SIZE: usize = 4096;
    let mut bytes = vec![0; (sectors + 2) * SIZE];
    bytes[..8].copy_from_slice(b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1");
    bytes[26..34].copy_from_slice(&[4, 0, 0xfe, 0xff, 12, 0, 6, 0]);
    bytes[40..44].copy_from_slice(&(sectors as u32).to_le_bytes());
    bytes[44] = 1; // One FAT sector, at index zero in the header DIFAT.
    bytes[48] = 1; // First directory sector.
    bytes[SIZE..SIZE + 4].copy_from_slice(&0xffff_fffd_u32.to_le_bytes());
    for id in 1..=sectors {
        let next = if id == sectors {
            0xffff_fffe
        } else {
            id as u32 + 1
        };
        let offset = SIZE + id * 4;
        bytes[offset..offset + 4].copy_from_slice(&next.to_le_bytes());
    }
    for (offset, kind, name) in [
        (2 * SIZE, 5, "Root Entry"),
        (2 * SIZE + 128, 2, "Workbook"),
        ((sectors + 1) * SIZE, 2, "EncryptionInfo"),
    ] {
        let text: Vec<_> = name.encode_utf16().flat_map(u16::to_le_bytes).collect();
        bytes[offset..offset + text.len()].copy_from_slice(&text);
        bytes[offset + 64] = (text.len() + 2) as u8;
        bytes[offset + 66] = kind;
    }
    bytes
}

#[test]
fn ole_directory_limit_retains_early_findings_without_reading_sector_129() {
    let bytes = compound_file(128);
    let source = inspect(&bytes).unwrap();
    assert_eq!(source.inspection().format, Format::Encrypted);
    assert_eq!(
        source.inspection().risks,
        BTreeSet::from([Risk::LegacyBinary, Risk::EncryptionInfo])
    );
    let longer = compound_file(129);
    let check = source.verify_copy(Format::Xlsx, &longer).unwrap();
    assert!(check.plan.cross_format);
    assert_eq!(
        check.candidate.risks,
        BTreeSet::from([Risk::LegacyBinary, Risk::LimitExceeded])
    );
    assert_eq!(
        check.missing_risks().collect::<Vec<_>>(),
        [Risk::EncryptionInfo]
    );
    assert_eq!(
        check.added_risks().collect::<Vec<_>>(),
        [Risk::LimitExceeded]
    );
    assert!(check.verified_copy().is_none());
    assert_eq!(source.original(), bytes);
}

fn locked_workbook(size: usize) -> Vec<u8> {
    let start = r#"<workbookProtection lockStructure="1""#;
    let padding = " ".repeat(size - start.len() - "/>".len());
    replace_part_text(&Workbook::new().to_bytes().unwrap(), BOOK, |xml| {
        xml.replace("<sheets>", &format!("{start}{padding}/><sheets>"))
    })
}

#[test]
fn a_valid_xlsx_lock_cannot_replace_legacy_protection() {
    let bytes = [BOF, &[0x12, 0, 2, 0, 1, 0], EOF].concat(); // PROTECT
    let source = inspect(&bytes).unwrap();
    let proposed = locked_workbook(64);
    let check = source.verify_copy(Format::Xlsx, &proposed).unwrap();
    assert_eq!(check.plan.source, Format::Xls);
    assert!(check.plan.cross_format);
    assert!(!check.plan.permits_verification());
    assert_eq!(check.candidate.format, Format::Xlsx);
    assert!(check.candidate.risks.is_empty());
    assert_eq!(
        check.missing_risks().collect::<BTreeSet<_>>(),
        BTreeSet::from([Risk::LegacyBinary, Risk::UnsupportedProtection])
    );
    assert_eq!(check.added_or_changed.len(), 1);
    let added = check.added_or_changed.first().unwrap();
    assert_eq!(added.part, BOOK);
    assert!(matches!(&added.protection, Protection::Workbook(s) if s.flags["lockStructure"]));
    assert!(check.verified_copy().is_none());
    assert!(source.verify_original(&bytes));
}

#[test]
fn protection_element_limit_allows_lossless_repacking_but_never_editing() {
    const LIMIT: usize = 64 * 1024;
    let bytes = locked_workbook(LIMIT);
    assert!(matches!(
        Workbook::from_bytes(&bytes),
        Err(Error::Unsupported(_))
    ));
    let source = inspect(&bytes).unwrap();
    let plan = source.plan(Format::Xlsx);
    assert!(plan.permits_verification());
    assert_eq!(plan.boundaries_at_risk.len(), 1);
    let lock = plan.boundaries_at_risk.first().unwrap();
    assert_eq!(lock.part, BOOK);
    assert!(matches!(&lock.protection, Protection::Workbook(s) if s.flags["lockStructure"]));

    let stored = zip_bytes(&xlsx_entries(&bytes), true);
    assert!(!source.verify_original(&stored));
    let approved = source.verify_copy(Format::Xlsx, &stored).unwrap();
    assert_eq!(approved.verified_copy(), Some(stored.as_slice()));
    assert_eq!(approved.candidate.boundaries, plan.boundaries_at_risk);

    // Even a single whitespace change alters the complete element fingerprint.
    let shorter = locked_workbook(LIMIT - 1);
    let changed = source.verify_copy(Format::Xlsx, &shorter).unwrap();
    assert!(changed.candidate.risks.is_empty());
    assert_eq!(changed.changed_parts, BTreeSet::from([BOOK.to_owned()]));
    assert_eq!(changed.missing_or_changed, plan.boundaries_at_risk);
    assert_eq!(changed.added_or_changed.len(), 1);
    assert!(changed.verified_copy().is_none());

    let larger = locked_workbook(LIMIT + 1);
    let refused = source.verify_copy(Format::Xlsx, &larger).unwrap();
    assert_eq!(refused.candidate.format, Format::Xlsx);
    assert_eq!(
        refused.candidate.risks,
        BTreeSet::from([Risk::UnsupportedProtection])
    );
    assert_eq!(refused.missing_or_changed, plan.boundaries_at_risk);
    assert!(refused.added_or_changed.is_empty());
    assert!(refused.verified_copy().is_none());
    assert!(source.verify_original(&bytes));
}

#[test]
fn hidden_row_budget_is_shared_across_sheets_and_partial_matches_are_refused() {
    const LIMIT: usize = 16_384;
    let mut workbook = Workbook::new();
    workbook.add_sheet("Review").unwrap();
    let mut rows = String::new();
    for row in 1..LIMIT {
        write!(rows, r#"<row r="{row}" hidden="1"/>"#).unwrap();
    }
    let first = replace_part_text(&workbook.to_bytes().unwrap(), FIRST, |xml| {
        xml.replace("<sheetData/>", &format!("<sheetData>{rows}</sheetData>"))
    });
    let bytes = replace_part_text(&first, SECOND, |xml| {
        xml.replace(
            "<sheetData/>",
            r#"<sheetData><row r="1" hidden="1"/></sheetData>"#,
        )
    });
    let source = inspect(&bytes).unwrap();
    let plan = source.plan(Format::Xlsx);
    assert!(plan.permits_verification());
    assert_eq!(plan.boundaries_at_risk.len(), LIMIT);
    for part in [FIRST, SECOND] {
        assert!(plan.boundaries_at_risk.contains(&Boundary {
            part: part.into(),
            protection: Protection::HiddenRow(1),
        }));
    }

    let extra = replace_part_text(&bytes, SECOND, |xml| {
        xml.replace("</sheetData>", r#"<row r="2" hidden="1"/></sheetData>"#)
    });
    let check = source.verify_copy(Format::Xlsx, &extra).unwrap();
    assert_eq!(
        check.candidate.risks,
        BTreeSet::from([Risk::UnknownFormat, Risk::LimitExceeded])
    );
    assert_eq!(check.candidate.boundaries, plan.boundaries_at_risk);
    assert!(check.missing_or_changed.is_empty());
    assert!(check.added_or_changed.is_empty());
    assert_eq!(check.changed_parts, BTreeSet::from([SECOND.to_owned()]));
    assert!(check.verified_copy().is_none());
    assert!(source.verify_original(&bytes));
}
