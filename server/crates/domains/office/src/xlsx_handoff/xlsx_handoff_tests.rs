use super::*;
use setjoin_spreadsheet::ExcelDate;
use std::io::{Read, Write};
use zip::{write::SimpleFileOptions, ZipWriter};

fn a1() -> CellAddr {
    CellAddr::from_a1("A1").unwrap()
}

fn sample() -> Vec<u8> {
    let mut w = Workbook::with_sheet_name("Input data").unwrap();
    w.add_sheet("Summary").unwrap();
    w.set_cell_value(0, a1(), CellValue::Number(7.0)).unwrap();
    for (i, value) in [
        CellValue::Date(ExcelDate::from_ymd(2024, 6, 15).unwrap()),
        CellValue::Text("2024-06-15".into()),
        CellValue::Boolean(true),
        CellValue::Text("000123".into()),
        CellValue::Empty,
    ]
    .into_iter()
    .enumerate()
    {
        w.set_cell_value(0, CellAddr::new(i as u32 + 2, 1).unwrap(), value)
            .unwrap();
    }
    w.set_formula(1, a1(), "'Input data'!A1*2").unwrap();
    w.recalculate().unwrap();
    w.to_bytes().unwrap()
}

fn launch(bytes: &[u8]) -> Launch {
    Launch(json!({
        "launchId":"60000000-0000-4000-8000-000000000001",
        "sessionId":"60000000-0000-4000-8000-000000000002",
        "actorUserId":17, "fileNodeId":9, "spaceId":3, "versionId":42,
        "contentSha256":token_hash_bytes(bytes), "size":bytes.len(),
        "name":"june.XLSX", "contentType":CONTENT_TYPE, "canWrite":true, "aclMode":"legacy"
    }))
}

fn rewrite(bytes: &[u8], part: &str, from: &str, to: &str) -> Vec<u8> {
    let mut input = ZipArchive::new(Cursor::new(bytes)).unwrap();
    let mut output = ZipWriter::new(Cursor::new(Vec::new()));
    let mut found = false;
    for i in 0..input.len() {
        let mut file = input.by_index(i).unwrap();
        let name = file.name().unwrap().into_owned();
        let mut xml = String::new();
        file.read_to_string(&mut xml).unwrap();
        if name == part {
            assert!(xml.contains(from));
            xml = xml.replace(from, to);
            found = true;
        }
        output.start_file(name, SimpleFileOptions::DEFAULT).unwrap();
        output.write_all(xml.as_bytes()).unwrap();
    }
    if !found {
        assert!(from.is_empty());
        output.start_file(part, SimpleFileOptions::DEFAULT).unwrap();
        output.write_all(to.as_bytes()).unwrap();
    }
    output.finish().unwrap().into_inner()
}

#[test]
fn cross_sheet_recalculation_ignores_forged_cache_and_preserves_types() {
    let bytes = rewrite(
        &sample(),
        "xl/worksheets/sheet2.xml",
        "<v>14</v>",
        "<v>999</v>",
    );
    let p = launch(&bytes);
    let mut edit = Edit::open(&p, 42, &bytes).unwrap();
    assert_eq!(edit.pin().source_content_sha256, token_hash_bytes(&bytes));
    assert_eq!(edit.pin().actor_user_id.get(), 17);
    assert_eq!(edit.pin().expected_base_version_id, 42);
    assert_eq!(edit.pin().launch_id, p["launchId"]);
    assert_eq!(edit.pin().session_id, p["sessionId"]);
    assert_eq!(
        edit.pin().sheets,
        json!({"sheetCount":2,"sheets":[
            {"sheetId":1,"name":"Input data"},{"sheetId":2,"name":"Summary"}
        ]})
    );
    assert_eq!(
        edit.workbook().effective_value(1, a1()),
        Some(&CellValue::Number(14.0))
    );
    edit.set_value(0, a1(), CellValue::Number(11.0)).unwrap();
    assert_eq!(
        edit.workbook().effective_value(1, a1()),
        Some(&CellValue::Number(22.0))
    );
    let first = edit.prepare().unwrap();
    assert_eq!(first.bytes(), edit.prepare().unwrap().bytes());
    let manifest: Value = serde_json::from_str(&first.manifest).unwrap();
    assert_eq!(
        manifest,
        json!([{"size":first.bytes().len(),"sha256":token_hash_bytes(first.bytes()),"xlsx":edit.pin().sheets}])
    );
    let mut next = launch(first.bytes());
    next.0["versionId"] = json!(43);
    let mut reopened = Edit::open(&next, 43, first.bytes()).unwrap();
    assert_eq!(reopened.pin().sheets, edit.pin().sheets);
    assert_eq!(
        reopened
            .workbook()
            .cell(1, a1())
            .unwrap()
            .formula
            .as_deref(),
        Some("'Input data'!A1*2")
    );
    assert_eq!(
        reopened.workbook().evaluate_cell(1, a1()).unwrap(),
        CellValue::Number(22.0)
    );
    assert!(reopened.workbook().sheets()[0]
        .cells()
        .eq(edit.workbook().sheets()[0].cells()));
    reopened.set_formula(1, a1(), "='Input data'!A1+4").unwrap();
    let second = reopened.prepare().unwrap();
    assert_ne!(second.sha, first.sha);
    assert_eq!(
        Workbook::from_bytes(second.bytes())
            .unwrap()
            .evaluate_cell(1, a1())
            .unwrap(),
        CellValue::Number(15.0)
    );
    assert_eq!(p["contentSha256"], token_hash_bytes(&bytes));
}

#[test]
fn structural_edits_keep_the_source_pin_and_publish_the_reopened_sheet_order() {
    let bytes = sample();
    let mut edit = Edit::open(&launch(&bytes), 42, &bytes).unwrap();
    let source = edit.pin().clone();
    let blank = CellAddr::from_a1("B2").unwrap();
    let format = CellFormat::general()
        .with_bold()
        .with_number_format("0.00%");
    edit.set_format(0, blank, &format).unwrap();
    edit.set_active_sheet(1).unwrap();
    assert_eq!(edit.insert_sheet(0, "Cover").unwrap(), 0);
    assert_eq!(edit.copy_sheet(1, Some("Backup")).unwrap(), 2);
    assert_eq!(edit.move_sheet(3, 1).unwrap(), 1);
    assert_eq!(edit.pin(), &source);
    let saved = edit.prepare().unwrap();
    let expected = json!({"sheetCount":4,"sheets":[
        {"sheetId":3,"name":"Cover"},{"sheetId":2,"name":"Summary"},
        {"sheetId":1,"name":"Input data"},{"sheetId":4,"name":"Backup"}
    ]});
    let manifest: Value = serde_json::from_str(&saved.manifest).unwrap();
    assert_eq!(manifest[0]["xlsx"], expected);
    let receipt = saved
        .receipt(json!({"versionId":43,"conflict":false,"branchId":null,
            "responseClass":"accepted","replayed":false}))
        .unwrap();
    assert_eq!(receipt.sheets, expected);
    let mut next = launch(saved.bytes());
    next.0["versionId"] = json!(43);
    next.0["actorUserId"] = json!(18);
    let mut colleague = Edit::open(&next, 43, saved.bytes()).unwrap();
    assert_eq!(colleague.pin().sheets, expected);
    assert_eq!(colleague.workbook().active_sheet_index(), 1);
    assert!(colleague.workbook().sheets()[3]
        .cells()
        .eq(edit.workbook().sheets()[2].cells()));
    let copied = colleague.workbook().cell_format(3, blank).unwrap();
    assert!(copied.bold);
    assert_eq!(copied.number_format, "0.00%");
    assert_eq!(
        colleague.workbook().cell(3, blank).unwrap().value,
        CellValue::Empty
    );
    colleague
        .set_value(2, a1(), CellValue::Number(11.0))
        .unwrap();
    let second = colleague.prepare().unwrap();
    let book = Workbook::from_bytes(second.bytes()).unwrap();
    assert_eq!(
        book.evaluate_cell(1, a1()).unwrap(),
        CellValue::Number(22.0)
    );
    assert_eq!(book.cell(3, a1()).unwrap().value, CellValue::Number(7.0));
}

fn revenue_book() -> Workbook {
    let mut book = Workbook::with_sheet_name("Data").unwrap();
    book.add_sheet("Report").unwrap();
    book.add_sheet("Plain").unwrap();
    for (addr, value) in [
        ("A1", CellValue::Text("Region".into())),
        ("B1", CellValue::Text("Sales".into())),
        ("A2", CellValue::Text("East".into())),
        ("B2", CellValue::Number(7.0)),
    ] {
        book.set_cell_value(0, CellAddr::from_a1(addr).unwrap(), value)
            .unwrap();
    }
    book.add_table(
        0,
        "Revenue",
        a1(),
        CellAddr::from_a1("B2").unwrap(),
        1,
        0,
        false,
    )
    .unwrap();
    book
}

#[test]
fn copying_a_pivot_report_with_its_chart_elsewhere_is_atomic() {
    use setjoin_spreadsheet::{
        charts::{ChartDefinition, ChartSource},
        pivot::{PivotDefinition, PivotSource},
        TotalsRowFunction::Sum,
    };

    let mut book = revenue_book();
    let mut pivot = PivotDefinition::new(
        "Totals",
        PivotSource::Table("Revenue".into()),
        "Report",
        a1(),
    );
    pivot.rows.push("Region".into());
    pivot.values.push(("Sales".into(), Sum));
    book.add_pivot(pivot).unwrap();
    book.add_chart(ChartDefinition::new(
        "By region",
        "Plain",
        a1(),
        ChartSource::Pivot("Totals".into()),
    ))
    .unwrap();
    book.recalculate().unwrap();
    let bytes = book.to_bytes().unwrap();
    let mut edit = Edit::open(&launch(&bytes), 42, &bytes).unwrap();
    let good = edit.workbook().to_bytes().unwrap();
    assert!(edit.workbook().pivot("Totals").is_some());
    assert_eq!(edit.copy_sheet(1, None), Err(Refusal::Unfaithful));
    assert_eq!(edit.workbook().to_bytes().unwrap(), good);
    let revision = edit.workbook().pivot("Totals").unwrap().version();
    let first = edit.prepare().unwrap();
    assert_eq!(first.sheets, edit.pin().sheets);
    assert_eq!(edit.workbook().pivot("Totals").unwrap().version(), revision);
    assert_eq!(edit.prepare().unwrap().bytes(), first.bytes());
}

#[test]
fn copying_a_table_or_chart_sheet_is_atomic() {
    use setjoin_spreadsheet::charts::{
        ChartDefinition, ChartRange, ChartSeries, ChartSource, SeriesName,
    };

    let mut book = revenue_book();
    book.add_chart(ChartDefinition::new(
        "Sales",
        "Report",
        a1(),
        ChartSource::Ranges(vec![ChartSeries {
            name: SeriesName::Cell(ChartRange::parse("Data!B1").unwrap()),
            categories: ChartRange::parse("Data!A2").unwrap(),
            values: ChartRange::parse("Data!B2").unwrap(),
        }]),
    ))
    .unwrap();
    book.recalculate().unwrap();
    let bytes = book.to_bytes().unwrap();
    let mut edit = Edit::open(&launch(&bytes), 42, &bytes).unwrap();
    assert_eq!(edit.copy_sheet(2, Some("Another")), Ok(3));
    let good = edit.prepare().unwrap();
    for source in [0, 1] {
        assert_eq!(edit.copy_sheet(source, None), Err(Refusal::Unfaithful));
        assert_eq!(edit.prepare().unwrap().bytes(), good.bytes());
    }
}

#[test]
fn oversized_format_inputs_and_style_part_leave_the_previous_version_intact() {
    let bytes = sample();
    let mut edit = Edit::open(&launch(&bytes), 42, &bytes).unwrap();
    let good = edit.prepare().unwrap();
    for format in [
        CellFormat::general().with_font_name("a".repeat(MAX_FONT_NAME_BYTES + 1)),
        CellFormat::number_format("0".repeat(MAX_NUMBER_FORMAT_BYTES + 1)),
    ] {
        assert_eq!(edit.set_format(0, a1(), &format), Err(Refusal::Limit));
        assert_eq!(edit.prepare().unwrap().bytes(), good.bytes());
    }

    let padded = fill_style_part(&bytes);
    let mut edit = Edit::open(&launch(&padded), 42, &padded).unwrap();
    let good = edit.prepare().unwrap();
    let format = CellFormat::general().with_font_name("New Font");
    assert_eq!(edit.set_format(0, a1(), &format), Err(Refusal::Limit));
    assert_eq!(edit.prepare().unwrap().bytes(), good.bytes());
}

fn fill_style_part(bytes: &[u8]) -> Vec<u8> {
    let part = "xl/styles.xml";
    let mut archive = ZipArchive::new(Cursor::new(&bytes)).unwrap();
    let size = archive.by_name(part).unwrap().size() as usize;
    let end = "</styleSheet>";
    rewrite(
        bytes,
        part,
        end,
        &(" ".repeat(LIMITS.max_part_bytes - size) + end),
    )
}

#[test]
fn value_derived_styles_cannot_overflow_the_style_part() {
    let mut book = Workbook::with_sheet_name("Data").unwrap();
    book.set_cell_value(0, a1(), CellValue::Number(7.0))
        .unwrap();
    let bytes = fill_style_part(&book.to_bytes().unwrap());
    let mut edit = Edit::open(&launch(&bytes), 42, &bytes).unwrap();
    edit.set_value(0, a1(), CellValue::Number(8.0)).unwrap();
    let good = edit.prepare().unwrap();
    let date = CellValue::Date(ExcelDate::from_ymd(2024, 6, 15).unwrap());
    assert_eq!(edit.set_value(0, a1(), date), Err(Refusal::Limit));
    assert_eq!(edit.prepare().unwrap().bytes(), good.bytes());
}

#[test]
fn rejected_sheet_changes_leave_the_last_good_version_intact() {
    let bytes = sample();
    let mut edit = Edit::open(&launch(&bytes), 42, &bytes).unwrap();
    edit.move_sheet(0, 1).unwrap();
    let good = edit.prepare().unwrap();
    assert!(edit.copy_sheet(1, Some("Summary")).is_err());
    assert!(edit.insert_sheet(3, "Missing").is_err());
    assert!(edit.move_sheet(0, 2).is_err());
    assert!(edit.set_active_sheet(2).is_err());
    assert_eq!(edit.prepare().unwrap().bytes(), good.bytes());
    edit.workbook.move_sheet(1, 0).unwrap();
    assert_eq!(edit.insert_sheet(0, "Cover"), Err(Refusal::Unfaithful));
    assert_eq!(edit.prepare().err(), Some(Refusal::Unfaithful));
}

#[test]
fn authentic_projection_must_match_pin_and_exact_original_bytes() {
    let bytes = sample();
    for (key, value, reason) in [
        ("canWrite", json!(false), Refusal::InvalidLaunch),
        ("versionId", json!(41), Refusal::InvalidLaunch),
        ("actorUserId", json!(0), Refusal::InvalidLaunch),
        ("sessionId", json!("bad"), Refusal::InvalidLaunch),
        ("launchId", Value::Null, Refusal::InvalidLaunch),
        ("fileNodeId", json!(-1), Refusal::InvalidLaunch),
        ("spaceId", Value::Null, Refusal::InvalidLaunch),
        ("aclMode", json!("acl"), Refusal::InvalidLaunch),
        ("aclMode", json!("unknown"), Refusal::InvalidLaunch),
        ("size", json!(1), Refusal::SourceMismatch),
        (
            "contentSha256",
            json!("0".repeat(64)),
            Refusal::SourceMismatch,
        ),
        ("name", json!("bad.xlsm"), Refusal::WrongFormat),
        ("name", json!(".xlsx"), Refusal::WrongFormat),
        ("name", json!(" .xlsx"), Refusal::WrongFormat),
        ("name", json!("../book.xlsx"), Refusal::WrongFormat),
        ("name", json!(r"sub\book.xlsx"), Refusal::WrongFormat),
        ("name", json!("book\0.xlsx"), Refusal::WrongFormat),
        (
            "contentType",
            json!("application/octet-stream"),
            Refusal::WrongFormat,
        ),
    ] {
        let mut p = launch(&bytes);
        p.0[key] = value;
        assert_eq!(Edit::open(&p, 42, &bytes).err(), Some(reason), "{key}");
    }
    let mut p = launch(&bytes);
    p.0["aclMode"] = json!("acl");
    p.0["aclEpoch"] = json!(0);
    assert_eq!(Edit::open(&p, 42, &bytes).unwrap().pin().acl_epoch, Some(0));
}

#[test]
fn reject_unknown_macro_protected_and_corrupt_packages_before_edit() {
    let bytes = sample();
    for bad in [
        rewrite(&bytes, "xl/vbaProject.bin", "", "macro"),
        rewrite(&bytes, "xl/unknown.xml", "", "<unknown/>"),
        rewrite(
            &bytes,
            "xl/worksheets/sheet1.xml",
            "</worksheet>",
            "<sheetProtection sheet=\"1\"/></worksheet>",
        ),
        rewrite(
            &bytes,
            "xl/workbook.xml",
            "</workbook>",
            "<workbookProtection lockStructure=\"1\"/></workbook>",
        ),
        rewrite(&bytes, "xl/workbook.xml", "</workbook>", ""),
        rewrite(
            &bytes,
            "xl/worksheets/sheet2.xml",
            "'Input data'!A1*2",
            "UNKNOWN_FUNCTION(1)",
        ),
        bytes[..bytes.len() / 2].to_vec(),
        Vec::new(),
    ] {
        let original = bad.clone();
        assert!(Edit::open(&launch(&bad), 42, &bad).is_err());
        assert_eq!(bad, original);
    }
}

#[test]
fn rejects_zip64_directory_even_when_classic_counts_match() {
    let mut bytes = sample();
    let end = bytes.split_off(bytes.len() - 22);
    let count = u16::from_le_bytes([end[10], end[11]]);
    let size = u32::from_le_bytes(end[12..16].try_into().unwrap());
    let offset = u32::from_le_bytes(end[16..20].try_into().unwrap());
    let record = bytes.len() as u64;
    bytes.extend_from_slice(b"PK\x06\x06");
    bytes.extend_from_slice(&44u64.to_le_bytes());
    bytes.extend_from_slice(&[45, 0, 45, 0]);
    bytes.extend_from_slice(&[0; 8]);
    for value in [u64::from(count), count.into(), size.into(), offset.into()] {
        bytes.extend_from_slice(&value.to_le_bytes());
    }
    bytes.extend_from_slice(b"PK\x06\x07");
    bytes.extend_from_slice(&0u32.to_le_bytes());
    bytes.extend_from_slice(&record.to_le_bytes());
    bytes.extend_from_slice(&1u32.to_le_bytes());
    bytes.extend_from_slice(&end);

    let archive = ZipArchive::new(Cursor::new(&bytes)).unwrap();
    assert_eq!(archive.len(), usize::from(count));
    assert_eq!(archive.offset(), 0);
    assert_eq!(read(&bytes).err(), Some(Refusal::InvalidPackage));
}

#[test]
fn enforce_package_directory_expansion_and_sheet_limits() {
    let bytes = sample();
    let big = vec![0; LIMITS.max_package_bytes + 1];
    assert_eq!(
        Edit::open(&launch(&bytes), 42, &big).err(),
        Some(Refusal::Limit)
    );
    assert_eq!(read(&big).err(), Some(Refusal::Limit));
    let mut zip = ZipWriter::new(Cursor::new(Vec::new()));
    for i in 0..=LIMITS.max_entries {
        zip.start_file(i.to_string(), SimpleFileOptions::DEFAULT)
            .unwrap();
    }
    assert_eq!(
        read(&zip.finish().unwrap().into_inner()).err(),
        Some(Refusal::Limit)
    );
    let expanded = rewrite(
        &bytes,
        "xl/unknown.xml",
        "",
        &"a".repeat(LIMITS.max_part_bytes + 1),
    );
    assert!(matches!(read(&expanded), Err(Refusal::Limit)));
    let mut w = Workbook::new();
    for i in 1..LIMITS.max_sheets {
        w.add_sheet(&format!("t{i}")).unwrap();
    }
    let full = w.to_bytes().unwrap();
    let mut edit = Edit::open(&launch(&full), 42, &full).unwrap();
    assert_eq!(edit.copy_sheet(0, None), Err(Refusal::Limit));
    assert_eq!(edit.workbook().sheet_count(), LIMITS.max_sheets);
    edit.prepare().unwrap();
    w.add_sheet("Overflow").unwrap();
    assert_eq!(
        checked_bytes(&mut w, &Value::Null).err(),
        Some(Refusal::Limit)
    );
    assert!(read(&w.to_bytes().unwrap()).is_err());
}

#[test]
fn shared_strings_reduce_the_cell_budget_before_expansion() {
    let mut book = Workbook::new();
    book.set_cell_value(0, a1(), CellValue::Text("界".repeat(32_000)))
        .unwrap();
    for row in 2..=720 {
        book.set_cell_value(0, CellAddr::new(row, 1).unwrap(), CellValue::Number(1.0))
            .unwrap();
    }
    let bytes = book.to_bytes().unwrap();
    assert!(matches!(
        read(&bytes),
        Err(Refusal::Engine(Error::LimitExceeded(_)))
    ));
}

#[test]
fn formula_crossing_the_shared_string_cell_budget_preserves_the_last_save() {
    let mut book = Workbook::new();
    let text = CellValue::Text("界".repeat(setjoin_spreadsheet::MAX_TEXT_UNITS));
    book.set_cell_value(0, a1(), text).unwrap();
    // 682 cells fit the 64 MiB budget at 98,301 bytes per shared string.
    for row in 2..=682 {
        book.set_cell_value(0, CellAddr::new(row, 1).unwrap(), CellValue::Number(1.0))
            .unwrap();
    }
    let bytes = book.to_bytes().unwrap();
    let mut edit = Edit::open(&launch(&bytes), 42, &bytes).unwrap();
    edit.set_formula(0, CellAddr::new(682, 1).unwrap(), "1+1")
        .unwrap();
    let good = edit.prepare().unwrap();
    let extra = CellAddr::new(683, 1).unwrap();
    assert!(matches!(
        edit.set_formula(0, extra, "1+1"),
        Err(Refusal::Engine(Error::LimitExceeded(_)))
    ));
    assert!(edit.workbook().cell(0, extra).is_none());
    assert_eq!(edit.prepare().unwrap().bytes(), good.bytes());
}

#[test]
fn recalculated_text_counts_toward_the_workbook_limit_before_adopting_an_edit() {
    let mut book = Workbook::new();
    let text = CellValue::Text("界".repeat(32_000));
    book.set_cell_value(0, a1(), text.clone()).unwrap();
    let bytes = book.to_bytes().unwrap();
    let mut edit = Edit::open(&launch(&bytes), 42, &bytes).unwrap();
    // Each reference adds another 96,000 bytes of expanded text.
    for row in 2..=43 {
        edit.set_formula(0, CellAddr::new(row, 1).unwrap(), "A1")
            .unwrap();
    }
    let last = CellAddr::new(43, 1).unwrap();
    let extra = CellAddr::new(44, 1).unwrap();
    assert_eq!(edit.set_formula(0, extra, "A1"), Err(Refusal::Limit));
    assert!(edit.workbook().cell(0, extra).is_none());
    assert_eq!(edit.workbook().effective_value(0, last), Some(&text));
}

#[test]
fn local_header_cannot_hide_another_part_and_large_edits_are_atomic() {
    let mut bytes = sample();
    // First local file name starts at offset 30. Leave the directory intact.
    bytes[30] = b'!';
    assert_eq!(read(&bytes).err(), Some(Refusal::InvalidPackage));
    let bytes = sample();
    let mut edit = Edit::open(&launch(&bytes), 42, &bytes).unwrap();
    let unchanged = edit.prepare().unwrap();
    assert_eq!(
        edit.set_value(0, a1(), CellValue::Text("z".repeat(LIMITS.max_part_bytes))),
        Err(Refusal::Limit)
    );
    assert_eq!(unchanged.bytes(), edit.prepare().unwrap().bytes());
}

#[test]
fn refuse_changed_sheet_order_ids_and_uncomputable_edits() {
    let bytes = sample();
    let mut edit = Edit::open(&launch(&bytes), 42, &bytes).unwrap();
    edit.workbook.move_sheet(0, 1).unwrap();
    assert_eq!(edit.prepare().err(), Some(Refusal::Unfaithful));
    edit.workbook.move_sheet(1, 0).unwrap();
    edit.pin.sheets["sheets"][0]["sheetId"] = json!(99);
    assert_eq!(edit.prepare().err(), Some(Refusal::Unfaithful));
    let mut edit = Edit::open(&launch(&bytes), 42, &bytes).unwrap();
    assert!(edit.set_formula(1, a1(), "Missing!A1").is_err());
    assert!(edit
        .set_value(0, a1(), CellValue::Number(f64::NAN))
        .is_err());
    for formula in ["A1", "NOT_A_FUNCTION(1)", "1+"] {
        assert_eq!(
            edit.set_formula(1, a1(), formula),
            Err(Refusal::FormulaError)
        );
        assert_eq!(
            edit.workbook().effective_value(1, a1()),
            Some(&CellValue::Number(14.0))
        );
    }
}

#[test]
fn only_complete_consistent_reducer_receipts_are_admitted() {
    let bytes = sample();
    let saved = Edit::open(&launch(&bytes), 42, &bytes)
        .unwrap()
        .prepare()
        .unwrap();
    let reply = json!({"versionId":43,"conflict":true,"branchId":7,"responseClass":"branched","replayed":false});
    let receipt = saved.receipt(reply.clone()).unwrap();
    for id in [41, 42] {
        let mut stale = reply.clone();
        stale["versionId"] = json!(id);
        assert!(saved.receipt(stale.clone()).is_err());
        stale["replayed"] = json!(true);
        assert!(saved.receipt(stale).is_err());
    }
    assert_eq!(receipt.branch_id, Some(7));
    assert_eq!(receipt.content_sha256, token_hash_bytes(saved.bytes()));
    assert_eq!(receipt.size, saved.bytes().len());
    let mut inconsistent = reply.clone();
    inconsistent["conflict"] = json!(false);
    inconsistent["responseClass"] = json!("accepted");
    assert!(saved.receipt(inconsistent.clone()).is_err());
    inconsistent["replayed"] = json!(true);
    inconsistent
        .as_object_mut()
        .unwrap()
        .remove("responseClass");
    assert!(saved.receipt(inconsistent).is_err());
    let replay = saved
        .receipt(json!({"versionId":43,"conflict":false,"branchId":null,"replayed":true}))
        .unwrap();
    assert!(replay.replayed);
    let mut replay = reply.clone();
    replay["replayed"] = json!(true);
    assert!(saved.receipt(replay.clone()).unwrap().replayed);
    replay["responseClass"] = json!("accepted");
    assert!(saved.receipt(replay.clone()).is_err());
    replay["responseClass"] = Value::Null;
    assert!(saved.receipt(replay).is_err());
    for field in [
        "versionId",
        "branchId",
        "conflict",
        "replayed",
        "responseClass",
    ] {
        let mut bad = reply.clone();
        bad.as_object_mut().unwrap().remove(field);
        assert!(saved.receipt(bad).is_err());
    }
    let mut bad = reply;
    bad["branchId"] = Value::Null;
    assert!(saved.receipt(bad).is_err());
}
