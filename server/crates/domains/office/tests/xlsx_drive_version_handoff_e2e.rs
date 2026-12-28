//! P10 (#1067) exercises the in-memory Drive head with real XLSX exports.

use setjoin_contracts::ids::{ActorId, Digest, NodeId, SpaceId, VersionId};
use setjoin_office::xlsx_drive_handoff_guard::{
    DriveHead, FileScope, FormulaCache, Handoff, Refusal, WriteGrant,
};
use setjoin_office::xlsx_handoff::CONTENT_TYPE;
use setjoin_spreadsheet::{CalcMode, CellAddr, CellValue, Workbook};
use sha2::{Digest as _, Sha256};

const SOURCE: &[u8] = include_bytes!("../../../spreadsheet/tests/fixtures/openpyxl_workbook.xlsx");
const ORIGINAL: &str = "'Data Set'!B2*2";
const REVISED: &str = "'Data Set'!$B$2*3";

fn addr(a1: &str) -> CellAddr {
    CellAddr::from_a1(a1).unwrap()
}

fn version(id: i64) -> VersionId {
    VersionId::new(id).unwrap()
}

fn grant(actor: i64) -> WriteGrant {
    WriteGrant {
        file: FileScope {
            tenant_id: 1,
            space_id: SpaceId::new(2).unwrap(),
            file_node_id: NodeId::new(3).unwrap(),
        },
        actor_id: ActorId::new(actor).unwrap(),
        epoch: 4,
    }
}

fn handoff(
    grant: WriteGrant,
    base_version_id: VersionId,
    bytes: &[u8],
    formula_cache: FormulaCache,
) -> Handoff<'static> {
    Handoff {
        grant,
        base_version_id,
        filename: "Rates.xlsx",
        content_type: CONTENT_TYPE,
        sha256: Digest(Sha256::digest(bytes).into()),
        byte_len: bytes.len(),
        formula_cache,
    }
}

fn revise_formula(source: &[u8]) -> Vec<u8> {
    let mut book = Workbook::from_bytes(source).unwrap();
    book.set_formula(0, addr("B5"), REVISED).unwrap();
    book.recalculate().unwrap();
    book.to_bytes().unwrap()
}

fn assert_export(bytes: &[u8], rate: f64, formula: &str, total: f64) {
    let book = Workbook::from_bytes(bytes).unwrap();
    assert_eq!(book.sheets()[0].name(), "Summary");
    assert_eq!(book.sheets()[1].name(), "Data Set");
    assert_eq!(
        book.defined_name("Rate").unwrap().as_deref(),
        Some("'Data Set'!$B$2")
    );
    assert_eq!(
        book.cell(1, addr("B2")).unwrap().value,
        CellValue::Number(rate)
    );
    for (a1, text, expected) in [("A5", "Rate*2", rate * 2.0), ("B5", formula, total)] {
        let cell = book.cell(0, addr(a1)).unwrap();
        assert_eq!(cell.formula.as_deref(), Some(text));
        assert_eq!(cell.cached, Some(CellValue::Number(expected)));
        assert_eq!(
            book.evaluate_cell(0, addr(a1)).unwrap(),
            CellValue::Number(expected)
        );
    }
}

#[test]
fn stale_writer_must_reapply_its_formula_to_the_accepted_version() {
    let base = version(10);
    let mut head = DriveHead::new(grant(5).file, base).unwrap();
    let mut book = Workbook::from_bytes(SOURCE).unwrap();
    book.set_cell_value(1, addr("B2"), CellValue::Number(12.5))
        .unwrap();
    book.recalculate().unwrap();
    let rates = book.to_bytes().unwrap();
    let first = handoff(grant(5), base, &rates, FormulaCache::Fresh);

    // Both writers opened the original. The second export is valid for its own base.
    let competing = revise_formula(SOURCE);
    let second = handoff(grant(6), base, &competing, FormulaCache::Fresh);
    assert_export(&competing, 10.5, REVISED, 31.5);

    let accepted = head
        .validate_and_advance(Some(grant(5)), version(13), first, &rates)
        .unwrap();
    assert_eq!(accepted.version_id(), version(13));
    assert_eq!(head.version_id(), accepted.version_id());
    assert_eq!(
        head.validate_and_advance(Some(grant(6)), version(14), second, &competing)
            .err(),
        Some(Refusal::BaseConflict)
    );
    assert_eq!(head.version_id(), version(13));

    // Reopen the winner so the revised formula uses the new rate.
    let merged = revise_formula(accepted.bytes());
    let retry = handoff(
        grant(6),
        accepted.version_id(),
        &merged,
        FormulaCache::Fresh,
    );
    let saved = head
        .validate_and_advance(Some(grant(6)), version(17), retry, &merged)
        .unwrap();
    assert_eq!(head.version_id(), version(17));
    assert_eq!(saved.version_id(), head.version_id());
    assert_eq!(saved.handoff(), &retry);
    assert_eq!(saved.bytes(), merged);
    assert_export(saved.bytes(), 12.5, REVISED, 37.5);

    assert_eq!(accepted.version_id(), version(13));
    assert_eq!(accepted.handoff(), &first);
    assert_eq!(accepted.bytes(), rates);
    assert_export(accepted.bytes(), 12.5, ORIGINAL, 25.0);
}

#[test]
fn current_base_preserves_a_stale_display_cache_until_recalculation() {
    let mut book = Workbook::from_bytes(SOURCE).unwrap();
    book.set_calc_mode(CalcMode::Manual).unwrap();
    book.recalculate().unwrap();
    book.set_cell_value(1, addr("B2"), CellValue::Number(18.0))
        .unwrap();
    let total = addr("B5");
    assert!(book.is_stale(0, total));
    let bytes = book.to_bytes().unwrap();
    let edit = handoff(grant(5), version(20), &bytes, FormulaCache::Stale);
    let mut head = DriveHead::new(grant(5).file, version(20)).unwrap();
    let saved = head
        .validate_and_advance(Some(grant(5)), version(21), edit, &bytes)
        .unwrap();
    assert_eq!(head.version_id(), version(21));
    assert_eq!(saved.handoff().formula_cache, FormulaCache::Stale);
    assert_eq!(saved.bytes(), bytes);

    let mut reopened = Workbook::from_bytes(saved.bytes()).unwrap();
    assert_eq!(reopened.calc_mode(), CalcMode::Manual);
    assert!(reopened.is_stale(0, total));
    let cell = reopened.cell(0, total).unwrap();
    assert_eq!(cell.formula.as_deref(), Some(ORIGINAL));
    assert_eq!(cell.cached, Some(CellValue::Number(21.0)));
    assert_eq!(
        reopened.evaluate_cell(0, total).unwrap(),
        CellValue::Number(36.0)
    );
    reopened.recalculate().unwrap();
    assert!(!reopened.is_stale(0, total));
    let refreshed = reopened.to_bytes().unwrap();
    let fresh = handoff(
        grant(5),
        saved.version_id(),
        &refreshed,
        FormulaCache::Fresh,
    );

    // Keep the new length and base so only the prior export's digest is wrong.
    let mismatched = Handoff {
        sha256: saved.handoff().sha256,
        ..fresh
    };
    assert_eq!(
        head.validate_and_advance(Some(grant(5)), version(22), mismatched, &refreshed)
            .err(),
        Some(Refusal::DigestMismatch)
    );
    assert_eq!(head.version_id(), version(21));
    let corrected = head
        .validate_and_advance(Some(grant(5)), version(23), fresh, &refreshed)
        .unwrap();
    assert_eq!(head.version_id(), version(23));
    assert_eq!(corrected.handoff(), &fresh);
    assert_export(corrected.bytes(), 18.0, ORIGINAL, 36.0);
}
