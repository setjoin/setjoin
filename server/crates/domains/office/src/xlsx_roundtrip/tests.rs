use super::*;
use crate::{coauthor::DocumentId, token_hash_bytes, xlsx_handoff::CONTENT_TYPE};
use serde_json::json;
use setjoin_contracts::ids::{Generation, MailboxId, NodeId, SpaceId};
use setjoin_spreadsheet::ExcelDate;

fn scope() -> WorkbookId {
    WorkbookId {
        tenant_id: 1,
        document: DocumentId {
            account_id: MailboxId::new(2).unwrap(),
            space_id: SpaceId::new(3).unwrap(),
            node_id: NodeId::new(4).unwrap(),
            epoch: Generation(5),
        },
    }
}

fn launch(bytes: &[u8], actor: i64, version: i64) -> Launch {
    Launch(json!({
        "launchId":"60000000-0000-4000-8000-000000000001",
        "sessionId":"60000000-0000-4000-8000-000000000002",
        "actorUserId":actor, "fileNodeId":4, "spaceId":3, "versionId":version,
        "contentSha256":token_hash_bytes(bytes), "size":bytes.len(),
        "name":"plans.xlsx", "contentType":CONTENT_TYPE, "canWrite":true, "aclMode":"legacy"
    }))
}

fn batch<'a>(changes: &'a [Change<'a>]) -> Batch<'a> {
    Batch {
        workbook: scope(),
        actor: ActorId::new(17).unwrap(),
        base: VersionId::new(42).unwrap(),
        changes,
    }
}

fn stage(bytes: &[u8], changes: &[Change<'_>]) -> Result<Prepared, Error> {
    prepare(scope(), &launch(bytes, 17, 42), bytes, batch(changes))
}

fn addr(a1: &str) -> CellAddr {
    CellAddr::from_a1(a1).unwrap()
}

fn cell(sheet_id: u32, a1: &str) -> Cell {
    Cell {
        sheet_id,
        address: addr(a1),
    }
}

fn sample() -> Workbook {
    let mut book = Workbook::with_sheet_name("O'Brien").unwrap();
    book.add_sheet("Rates").unwrap();
    book.set_cell_value(0, addr("A1"), CellValue::Number(7.0))
        .unwrap();
    book.set_cell_value(1, addr("A1"), CellValue::Number(2.0))
        .unwrap();
    book.set_formula(0, addr("B1"), "'O''Brien'!$A$1+A1+Rates!A1")
        .unwrap();
    book.set_formula(1, addr("B1"), "'O''Brien'!A1").unwrap();
    book.set_defined_name("SourceAmount", "'O''Brien'!$A$1")
        .unwrap();
    book.set_scoped_defined_name("LocalAmount", "'O''Brien'!$A$1", Some(0))
        .unwrap();
    book
}

#[test]
fn colleague_edits_by_id_after_insert_copy_and_move() {
    let original = sample().to_bytes().unwrap();
    let format = CellFormat::number_format("0.00%").with_bold();
    let date = CellValue::Date(ExcelDate::from_ymd(2024, 2, 29).unwrap());
    let code = CellValue::Text("000123".into());
    let saved = stage(
        &original,
        &[
            Change::Activate(2),
            Change::Value(cell(1, "A2"), &date),
            Change::Value(cell(1, "A3"), &code),
            Change::Value(cell(1, "A4"), &CellValue::Empty),
            Change::Format(cell(1, "A4"), &format),
            Change::Insert {
                at: 0,
                name: "Cover",
            },
            Change::Copy {
                source: 1,
                name: "Plan B",
            },
            Change::Move { sheet_id: 4, to: 0 },
            Change::Formula(cell(3, "A1"), "'Plan B'!B1+Rates!B1"),
        ],
    )
    .unwrap();

    let first = Workbook::from_bytes(saved.bytes()).unwrap();
    assert_eq!(
        first.evaluate_cell(1, addr("A1")).unwrap(),
        CellValue::Number(23.0)
    );
    let mut colleague = launch(saved.bytes(), 18, 43);
    colleague.0["launchId"] = json!("60000000-0000-4000-8000-000000000003");
    colleague.0["sessionId"] = json!("60000000-0000-4000-8000-000000000004");
    let second = prepare(
        scope(),
        &colleague,
        saved.bytes(),
        Batch {
            actor: ActorId::new(18).unwrap(),
            base: VersionId::new(43).unwrap(),
            ..batch(&[Change::Value(cell(1, "A1"), &CellValue::Number(11.0))])
        },
    )
    .unwrap();
    let mut book = Workbook::from_bytes(second.bytes()).unwrap();
    book.recalculate().unwrap();
    let order: Vec<_> = book
        .sheets()
        .iter()
        .map(|s| (s.sheet_id(), s.name()))
        .collect();
    assert_eq!(
        order,
        [(4, "Plan B"), (3, "Cover"), (1, "O'Brien"), (2, "Rates")]
    );
    assert_eq!(book.active_sheet_index(), 3);
    assert_eq!(
        book.cell(0, addr("B1")).unwrap().formula.as_deref(),
        Some("'Plan B'!$A$1+A1+Rates!A1")
    );
    assert_eq!(
        book.defined_name("SourceAmount").unwrap().as_deref(),
        Some("'O''Brien'!$A$1")
    );
    for (index, target) in [(0, "'Plan B'!$A$1"), (2, "'O''Brien'!$A$1")] {
        assert_eq!(
            book.defined_name_in_scope("LocalAmount", Some(index))
                .unwrap()
                .as_deref(),
            Some(target)
        );
        assert_eq!(book.cell(index, addr("A2")).unwrap().value, date);
        assert_eq!(book.cell(index, addr("A3")).unwrap().value, code);
        assert_eq!(
            book.cell(index, addr("A4")).unwrap().value,
            CellValue::Empty
        );
        let blank = book.cell_format(index, addr("A4")).unwrap();
        assert!(blank.bold);
        assert_eq!(blank.number_format, "0.00%");
    }
    for (index, address, result) in [
        (0, "A1", 7.0),
        (0, "B1", 16.0),
        (1, "A1", 27.0),
        (2, "B1", 24.0),
        (3, "B1", 11.0),
    ] {
        assert_eq!(
            book.effective_value(index, addr(address)),
            Some(&CellValue::Number(result))
        );
    }
}

#[test]
fn date_epoch_and_empty_text_survive_a_copy() {
    let original = Workbook::with_date1904().to_bytes().unwrap();
    let date = CellValue::Date(ExcelDate::from_workbook_serial(1.5, true).unwrap());
    let text = CellValue::Text(String::new());
    let saved = stage(
        &original,
        &[
            Change::Value(cell(1, "A1"), &date),
            Change::Value(cell(1, "A2"), &text),
            Change::Copy {
                source: 1,
                name: "Archive",
            },
            Change::Move { sheet_id: 1, to: 1 },
        ],
    )
    .unwrap();
    let book = Workbook::from_bytes(saved.bytes()).unwrap();
    assert!(book.date1904());
    assert_eq!(book.active_sheet().unwrap().sheet_id(), 1);
    assert_eq!(book.cell(0, addr("A1")).unwrap().value, date);
    assert_eq!(book.cell(0, addr("A2")).unwrap().value, text);
    assert!(book.cell(0, addr("A3")).is_none());
}

#[test]
fn scope_and_source_must_match_before_planning() {
    let original = Workbook::new().to_bytes().unwrap();
    let changes = [Change::Activate(1)];
    let projection = launch(&original, 17, 42);
    let mut other = scope();
    other.document.epoch = Generation(6);
    for current in [
        other,
        WorkbookId {
            tenant_id: 9,
            ..scope()
        },
    ] {
        assert!(matches!(
            prepare(current, &projection, &original, batch(&changes)),
            Err(Error::WrongScope)
        ));
    }
    for key in ["actorUserId", "spaceId", "fileNodeId", "versionId"] {
        let mut wrong = launch(&original, 17, 42);
        wrong.0[key] = json!(99);
        assert!(matches!(
            prepare(scope(), &wrong, &original, batch(&changes)),
            Err(Error::WrongScope)
        ));
    }
    let invalid = WorkbookId {
        tenant_id: 0,
        ..scope()
    };
    assert!(matches!(
        prepare(
            invalid,
            &projection,
            &original,
            Batch {
                workbook: invalid,
                ..batch(&changes)
            }
        ),
        Err(Error::WrongScope)
    ));
    let mut stale = launch(&original, 17, 42);
    stale.0["contentSha256"] = json!(token_hash_bytes(b"other"));
    assert!(matches!(
        prepare(scope(), &stale, &original, batch(&changes)),
        Err(Error::Handoff(Refusal::SourceMismatch))
    ));
}

#[test]
fn refused_last_change_cannot_publish_the_valid_prefix() {
    let original = sample().to_bytes().unwrap();
    let digest = token_hash_bytes(&original);
    let replacement = CellValue::Number(19.0);
    let first = Change::Value(cell(1, "A1"), &replacement);
    assert!(stage(&original, &[first]).is_ok());
    for bad in [
        Change::Activate(0),
        Change::Copy {
            source: 99,
            name: "Lost",
        },
        Change::Insert {
            at: 0,
            name: "rAtEs",
        },
        Change::Move {
            sheet_id: 1,
            to: usize::MAX,
        },
        Change::Formula(cell(1, "B1"), "Missing!A1"),
        Change::Formula(cell(1, "B1"), "1/0"),
    ] {
        assert!(stage(&original, &[first, bad]).is_err());
    }
    assert_eq!(digest, token_hash_bytes(&original));
    let retry = stage(&original, &[Change::Activate(2)]).unwrap();
    let book = Workbook::from_bytes(retry.bytes()).unwrap();
    assert_eq!(
        book.cell(0, addr("A1")).unwrap().value,
        CellValue::Number(7.0)
    );
}

#[test]
fn an_unused_unresolved_name_blocks_the_batch() {
    let mut book = Workbook::new();
    book.set_defined_name("Unused", "MissingRate").unwrap();
    assert_eq!(check_names(&book), Err(Error::UnsafeObject));
    let original = book.to_bytes().unwrap();
    assert!(stage(
        &original,
        &[Change::Insert {
            at: 0,
            name: "Cover"
        }]
    )
    .is_err());
}

#[test]
fn malformed_packages_and_unverified_objects_never_yield_a_payload() {
    use setjoin_spreadsheet::collab::{LegacyNote, Message};
    let changes = [Change::Activate(1)];
    assert!(matches!(
        stage(b"broken", &changes),
        Err(Error::Handoff(Refusal::InvalidPackage))
    ));
    let mut book = Workbook::new();
    book.add_sheet("Notes").unwrap();
    let body = Message {
        author: "Reviewer".into(),
        timestamp: "2024-02-29".into(),
        text: "Keep this note".into(),
    };
    book.set_legacy_note(1, addr("B2"), Some(LegacyNote { body }))
        .unwrap();
    let bytes = book.to_bytes().unwrap();
    assert!(matches!(stage(&bytes, &changes), Err(Error::UnsafeObject)));
}

#[test]
fn bounded_changes_reject_nonfinite_or_oversized_inputs() {
    let bytes = Workbook::new().to_bytes().unwrap();
    let too_many = [Change::Activate(1); MAX_CHANGES + 1];
    for changes in [&[], too_many.as_slice()] {
        assert!(matches!(stage(&bytes, changes), Err(Error::InvalidBatch)));
    }
    for n in [f64::NAN, f64::INFINITY, f64::NEG_INFINITY] {
        let value = CellValue::Number(n);
        let format = CellFormat::general().with_font_size(n);
        for change in [
            Change::Value(cell(1, "A1"), &value),
            Change::Format(cell(1, "A1"), &format),
        ] {
            assert!(matches!(stage(&bytes, &[change]), Err(Error::InvalidBatch)));
        }
    }
    let long = "x".repeat(MAX_FORMULA_BYTES + 1);
    let text = CellValue::Text("😀".repeat(16_384));
    for change in [
        Change::Formula(cell(1, "A1"), &long),
        Change::Insert { at: 1, name: &long },
        Change::Value(cell(1, "A1"), &text),
    ] {
        assert!(matches!(
            stage(&bytes, &[change]),
            Err(Error::Handoff(Refusal::Limit))
        ));
    }
}

#[test]
fn equal_results_cannot_mask_changed_dependencies_or_scope() {
    let mut book = sample();
    let expected = Structure::capture(&book).unwrap();
    book.set_formula(0, addr("B1"), "A1+A1+Rates!A1").unwrap();
    assert_eq!(expected.verify(&book), Err(Error::Drift));
    let expected = Structure::capture(&book).unwrap();
    book.set_scoped_defined_name("LocalAmount", "Rates!A1", Some(0))
        .unwrap();
    assert_eq!(expected.verify(&book), Err(Error::Drift));
}
