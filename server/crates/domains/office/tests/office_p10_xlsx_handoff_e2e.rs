//! P10 (#1067) checks prepared XLSX exports against a shared in-memory Drive head.

use setjoin_contracts::ids::{ActorId, Digest, NodeId, SpaceId, VersionId};
use setjoin_office::xlsx_drive_handoff_guard::{
    DriveHead, FileScope, FormulaCache, Handoff, ImmutableVersion, Refusal, WriteGrant,
};
use setjoin_office::xlsx_handoff::CONTENT_TYPE;
use setjoin_spreadsheet::{CalcMode, CellAddr, CellValue, Workbook};
use sha2::{Digest as _, Sha256};

const QUOTE: &str = r#"IF(A1,STOCKHISTORY("SYNTH",43000),42)"#;

fn addr(cell: &str) -> CellAddr {
    CellAddr::from_a1(cell).unwrap()
}

fn quotes() -> Workbook {
    let mut book = Workbook::with_sheet_name("Quotes").unwrap();
    book.set_calc_mode(CalcMode::Manual).unwrap();
    book.set_cell_value(0, addr("A1"), CellValue::Boolean(false))
        .unwrap();
    book.set_formula(0, addr("B1"), QUOTE).unwrap();
    book.set_formula(0, addr("C1"), "IF(A1,1,0)").unwrap();
    assert_eq!(book.recalculate().unwrap().recalculated, 2);
    book
}

fn version(id: i64) -> VersionId {
    VersionId::new(id).unwrap()
}

fn grant() -> WriteGrant {
    WriteGrant {
        file: FileScope {
            tenant_id: 11,
            space_id: SpaceId::new(12).unwrap(),
            file_node_id: NodeId::new(13).unwrap(),
        },
        actor_id: ActorId::new(14).unwrap(),
        epoch: 15,
    }
}

fn pin(base: VersionId, bytes: &[u8], formula_cache: FormulaCache) -> Handoff<'static> {
    Handoff {
        grant: grant(),
        base_version_id: base,
        filename: "Daily.Quotes.XlSx",
        content_type: CONTENT_TYPE,
        sha256: Digest(Sha256::digest(bytes).into()),
        byte_len: bytes.len(),
        formula_cache,
    }
}

fn save<'a>(
    head: &mut DriveHead,
    id: i64,
    edit: Handoff<'a>,
    bytes: &'a [u8],
) -> ImmutableVersion<'a> {
    let saved = head
        .validate_and_advance(Some(grant()), version(id), edit, bytes)
        .unwrap();
    assert_eq!(head.version_id(), version(id));
    assert_eq!(saved.version_id(), version(id));
    assert_eq!(saved.handoff(), &edit);
    assert_eq!(saved.bytes(), bytes);
    saved
}

fn refuse(
    head: &mut DriveHead,
    live: Option<WriteGrant>,
    id: i64,
    edit: Handoff<'_>,
    bytes: &[u8],
    expected: Refusal,
) {
    let before = head.version_id();
    let result = head.validate_and_advance(live, version(id), edit, bytes);
    assert_eq!(result.err(), Some(expected));
    assert_eq!(head.version_id(), before);
}

#[test]
fn immutable_versions_distinguish_fresh_stale_and_omitted_formula_caches() {
    let mut head = DriveHead::new(grant().file, version(20)).unwrap();
    let original = quotes().to_bytes().unwrap();
    let fresh = pin(version(20), &original, FormulaCache::Fresh);
    let first = save(&mut head, 23, fresh, &original);

    // Manual mode keeps the last local quote visible after switching to the provider.
    let mut book = Workbook::from_bytes(first.bytes()).unwrap();
    assert_eq!(book.calc_mode(), CalcMode::Manual);
    let quote = addr("B1");
    book.recalculate().unwrap();
    assert!(!book.is_stale(0, quote));
    book.set_cell_value(0, addr("A1"), CellValue::Boolean(true))
        .unwrap();
    assert!(book.is_stale(0, quote));
    let pending = book.to_bytes().unwrap();
    let stale = pin(first.version_id(), &pending, FormulaCache::Stale);
    let second = save(&mut head, 29, stale, &pending);

    let mut book = Workbook::from_bytes(second.bytes()).unwrap();
    let blocked = CellValue::Error("#BLOCKED!".into());
    assert_eq!(
        book.cell(0, quote).unwrap().cached,
        Some(CellValue::Number(42.0))
    );
    assert_eq!(book.evaluate_cell(0, quote).unwrap(), blocked);
    book.recalculate().unwrap();
    assert_eq!(book.effective_value(0, quote), Some(&blocked));

    // The XLSX writer omits the extended error cache but keeps the numeric control.
    let recalculated = book.to_bytes().unwrap();
    let unknown = pin(second.version_id(), &recalculated, FormulaCache::Unknown);
    let third = save(&mut head, 31, unknown, &recalculated);
    let mut reopened = Workbook::from_bytes(third.bytes()).unwrap();
    let cell = reopened.cell(0, quote).unwrap();
    assert_eq!(cell.formula.as_deref(), Some(QUOTE));
    assert_eq!(cell.cached, None);
    assert_eq!(
        reopened.effective_value(0, addr("C1")),
        Some(&CellValue::Number(1.0))
    );
    reopened.recalculate().unwrap();
    assert_eq!(reopened.effective_value(0, quote), Some(&blocked));

    assert_eq!(first.handoff(), &fresh);
    assert_eq!(second.handoff(), &stale);
    let prior = Workbook::from_bytes(first.bytes()).unwrap();
    assert_eq!(
        prior.cell(0, addr("A1")).unwrap().value,
        CellValue::Boolean(false)
    );
    assert_eq!(
        prior.effective_value(0, quote),
        Some(&CellValue::Number(42.0))
    );
    assert_eq!(
        prior.evaluate_cell(0, quote).unwrap(),
        CellValue::Number(42.0)
    );
}

#[test]
fn matching_bytes_cannot_cross_files_or_outlive_a_write_grant() {
    let bytes = quotes().to_bytes().unwrap();
    let edit = pin(version(40), &bytes, FormulaCache::Fresh);
    let live = grant();
    let file = live.file;
    let mut head = DriveHead::new(file, version(40)).unwrap();
    for other in [
        FileScope {
            tenant_id: 21,
            ..file
        },
        FileScope {
            space_id: SpaceId::new(22).unwrap(),
            ..file
        },
        FileScope {
            file_node_id: NodeId::new(23).unwrap(),
            ..file
        },
    ] {
        let foreign = WriteGrant {
            file: other,
            ..live
        };
        let misplaced = Handoff {
            grant: foreign,
            ..edit
        };
        // Even a valid grant for the other file cannot move this head.
        refuse(
            &mut head,
            Some(foreign),
            41,
            misplaced,
            &bytes,
            Refusal::WrongScope,
        );
        refuse(
            &mut head,
            Some(foreign),
            41,
            edit,
            &bytes,
            Refusal::GrantMismatch,
        );
    }

    let renewed = WriteGrant {
        epoch: live.epoch + 1,
        ..live
    };
    let colleague = WriteGrant {
        actor_id: ActorId::new(24).unwrap(),
        ..live
    };
    for current in [None, Some(colleague), Some(renewed)] {
        refuse(&mut head, current, 41, edit, &bytes, Refusal::GrantMismatch);
    }
    let refreshed = Handoff {
        grant: renewed,
        ..edit
    };
    let accepted = head
        .validate_and_advance(Some(renewed), version(41), refreshed, &bytes)
        .unwrap();
    assert_eq!(accepted.handoff(), &refreshed);
    assert_eq!(head.version_id(), version(41));

    // A separately authorized writer still has the original base.
    let colleague = WriteGrant {
        epoch: renewed.epoch,
        ..colleague
    };
    let competing = Handoff {
        grant: colleague,
        ..edit
    };
    refuse(
        &mut head,
        Some(colleague),
        42,
        competing,
        &bytes,
        Refusal::BaseConflict,
    );
    assert_eq!(accepted.version_id(), version(41));
    assert_eq!(accepted.bytes(), bytes);
}

#[test]
fn rejected_versions_names_and_payloads_leave_the_original_export_retryable() {
    let bytes = quotes().to_bytes().unwrap();
    let edit = pin(version(50), &bytes, FormulaCache::Fresh);
    let mut head = DriveHead::new(grant().file, version(50)).unwrap();
    let mut reject = |id, candidate, payload: &[u8], reason| {
        refuse(&mut head, Some(grant()), id, candidate, payload, reason);
    };

    for id in [49, 50] {
        reject(id, edit, &bytes, Refusal::NonIncreasingVersion);
    }
    let future = Handoff {
        base_version_id: version(51),
        ..edit
    };
    reject(53, future, &bytes, Refusal::BaseConflict);

    for filename in [
        " .xlsx",
        "quotes.xlsx.bak",
        "quotes.xlsx ",
        "sub/quotes.xlsx",
        r"sub\quotes.xlsx",
        "q\0.xlsx",
    ] {
        reject(
            53,
            Handoff { filename, ..edit },
            &bytes,
            Refusal::WrongFormat,
        );
    }
    let wrong_mime = Handoff {
        content_type: "application/zip",
        ..edit
    };
    reject(53, wrong_mime, &bytes, Refusal::WrongFormat);

    let empty = pin(version(50), &[], FormulaCache::Unknown);
    reject(53, empty, &[], Refusal::LengthMismatch);
    let wrong_size = Handoff {
        byte_len: bytes.len() + 1,
        ..edit
    };
    reject(53, wrong_size, &bytes, Refusal::LengthMismatch);
    let mut changed = bytes.clone();
    let middle = changed.len() / 2;
    changed[middle] ^= 1;
    reject(53, edit, &changed, Refusal::DigestMismatch);

    let saved = save(&mut head, 53, edit, &bytes);
    let reopened = Workbook::from_bytes(saved.bytes()).unwrap();
    assert_eq!(
        reopened.cell(0, addr("B1")).unwrap().formula.as_deref(),
        Some(QUOTE)
    );
}
