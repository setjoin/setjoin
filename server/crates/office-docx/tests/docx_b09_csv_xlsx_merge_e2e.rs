//! B09 (#1026) follows escaped source cells through preview and DOCX readback.

mod support;

use std::collections::BTreeMap;

use setjoin_office_docx::mail_merge::{
    parse_csv, parse_xlsx, CsvOptions, DataVersion, FieldMapping, FormulaPolicy, FormulaStatus,
    MailMergeError, MergeMapping, PreviewOutcome, RowDiagnostic, TableLimits, XlsxOptions,
};
use setjoin_office_docx::{
    compute_data_table_content_sha256, generate_batch, BatchGenerationConfig, BatchRowError,
    BatchRowStatus, Document, MailMergeTemplate,
};

const CSV: &str = "Email,Code,Note\r\n\
    ada@example.org,0017,\"林, \"\"A&B\"\"\n<w:br/> &lt; {{code}}\"\r\n\
    ben@example.org,,discard\r\n\
    cy@example.org,42,\r\n";
const NOTE: &str = "林, \"A&B\"\n<w:br/> &lt; {{code}}";

fn workbook() -> Vec<u8> {
    let book = r#"<workbook xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"
        xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships">
        <sheets><sheet name="Guests" sheetId="1" r:id="rId1"/></sheets>
    </workbook>"#;
    let rels = r#"<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">
        <Relationship Id="rId1" Target="worksheets/guests.xml"
            Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet"/>
    </Relationships>"#;
    let sheet = r#"<worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">
        <sheetData>
            <row r="1">
                <c t="inlineStr"><is><t>Email</t></is></c>
                <c t="inlineStr"><is><t>Code</t></is></c>
                <c t="inlineStr"><is><t>Note</t></is></c>
            </row>
            <row r="2">
                <c t="inlineStr"><is><t>ada@example.org</t></is></c>
                <c t="inlineStr"><is><t>0017</t></is></c>
                <c t="inlineStr"><is>
                    <r><t>林, &quot;A&amp;B&quot;&#10;&lt;w:br/&gt; &amp;lt; {{co</t></r>
                    <r><t>de}}</t></r>
                </is></c>
            </row>
            <row r="3">
                <c t="inlineStr"><is><t>ben@example.org</t></is></c>
                <c r="C3" t="inlineStr"><is><t>discard</t></is></c>
            </row>
            <row r="4">
                <c t="inlineStr"><is><t>cy@example.org</t></is></c>
                <c><f>40+2</f><v>42</v></c>
            </row>
        </sheetData>
    </worksheet>"#;
    support::build_parts(&[
        ("xl/workbook.xml".into(), book.as_bytes().to_vec()),
        (
            "xl/_rels/workbook.xml.rels".into(),
            rels.as_bytes().to_vec(),
        ),
        ("xl/worksheets/guests.xml".into(), sheet.as_bytes().to_vec()),
    ])
}

fn mapping() -> MergeMapping {
    MergeMapping::new(
        "Pass {{code}} [{{note}}]",
        "Email",
        vec![
            FieldMapping::new("code", "Code", true),
            FieldMapping::new("note", "Note", false),
        ],
    )
    .expect("guest mapping")
}

#[test]
fn escaped_cells_survive_one_substitution_and_docx_reopen_for_each_source() {
    let bytes = workbook();
    let csv = parse_csv(CSV.as_bytes(), &CsvOptions::default()).expect("guest CSV");
    let xlsx = parse_xlsx(&bytes, &XlsxOptions::new("guests")).expect("guest sheet");
    assert_eq!(csv.version, DataVersion::from_bytes(CSV.as_bytes()));
    assert_eq!(xlsx.version, DataVersion::from_bytes(&bytes));
    assert_eq!(xlsx.sheet.as_deref(), Some("Guests"));

    let package =
        support::package_with_body("<w:p><w:r><w:t>Pass {{code}} [{{note}}]</w:t></w:r></w:p>");
    let template = MailMergeTemplate::from_docx_bytes(&package).expect("pass template");
    let mapping = mapping();
    for table in [&csv, &xlsx] {
        let missing = RowDiagnostic::MissingRequiredValue {
            field: "code".into(),
            column: "Code".into(),
        };
        assert_eq!(
            mapping.preview_record(table, &table.rows[1]),
            PreviewOutcome::Blocked {
                row: 3,
                diagnostics: vec![missing.clone()],
            }
        );
        let valid = mapping.render_valid_records(table);
        assert_eq!(valid.len(), 2);
        assert_eq!(valid[0].fields["note"], NOTE);
        assert_eq!(valid[0].rendered, format!("Pass 0017 [{NOTE}]"));
        assert_eq!(valid[1].fields["note"], "");
        assert_eq!(valid[1].rendered, "Pass 42 []");

        let mut config = BatchGenerationConfig::new("Pass {{code}}", mapping.clone());
        config.expected_source_content_sha256 = compute_data_table_content_sha256(table);
        let batch = generate_batch(&template, table, &config, &BTreeMap::new()).expect("merge");
        let [first, blocked, last] = batch.rows.as_slice() else {
            panic!("expected one result per guest");
        };
        assert_eq!(blocked.row_index, 3);
        assert_eq!(blocked.status, BatchRowStatus::Failed);
        assert_eq!(blocked.errors, [BatchRowError::PreviewDiagnostic(missing)]);
        assert!(blocked.item.is_none());
        assert!(!batch.artifact_digests.contains_key(&3));

        for (preview, result, row, email) in [
            (&valid[0], first, 2, "ada@example.org"),
            (&valid[1], last, 4, "cy@example.org"),
        ] {
            assert_eq!(preview.row_index, row);
            assert_eq!(preview.data_version, table.version);
            assert_eq!(preview.recipient, email);
            assert_eq!(result.row_index, row);
            assert_eq!(
                result.status,
                BatchRowStatus::Generated,
                "{:?}",
                result.errors
            );
            let item = result.item.as_ref().expect("recipient copy");
            assert_eq!(item.draft.recipient_email, email);
            assert_eq!(item.draft.body_text, preview.rendered);
            let reopened = Document::open(&item.docx.bytes).expect("reopen merged DOCX");
            assert_eq!(
                support::paragraph_texts(&reopened),
                [preview.rendered.as_str()]
            );
        }
    }
}

#[test]
fn input_limits_charge_the_escaped_csv_and_the_whole_workbook() {
    let bytes = workbook();
    let mut csv = CsvOptions::default();
    csv.limits.max_input_bytes = CSV.len();
    let mut xlsx = XlsxOptions::new("Guests");
    xlsx.limits.max_input_bytes = bytes.len();
    let guests = parse_csv(CSV.as_bytes(), &csv).expect("exact CSV size");
    let sheet = parse_xlsx(&bytes, &xlsx).expect("exact ZIP size");
    assert_eq!(guests.rows[0], sheet.rows[0]);

    csv.limits.max_input_bytes -= 1;
    xlsx.limits.max_input_bytes -= 1;
    assert_eq!(
        parse_csv(CSV.as_bytes(), &csv),
        Err(MailMergeError::InputTooLarge {
            bytes: CSV.len(),
            limit: CSV.len() - 1,
        })
    );
    assert_eq!(
        parse_xlsx(&bytes, &xlsx),
        Err(MailMergeError::PackageTooLarge {
            bytes: bytes.len(),
            limit: bytes.len() - 1,
        })
    );
}

#[test]
fn both_readers_bound_decoded_utf8_cells_and_logical_records() {
    let bytes = workbook();
    let exact = TableLimits {
        max_rows: 3,
        max_columns: 3,
        max_cell_bytes: NOTE.len(),
        ..TableLimits::default()
    };
    let mut csv = CsvOptions {
        limits: exact.clone(),
        ..CsvOptions::default()
    };
    let mut xlsx = XlsxOptions::new("Guests");
    xlsx.limits = exact.clone();
    for table in [
        parse_csv(CSV.as_bytes(), &csv).expect("CSV at limits"),
        parse_xlsx(&bytes, &xlsx).expect("XLSX at limits"),
    ] {
        assert_eq!(table.rows.len(), 3);
        assert_eq!(table.rows[0].cells[2].display_text().as_deref(), Some(NOTE));
    }

    for (limits, error) in [
        (
            TableLimits {
                max_cell_bytes: NOTE.len() - 1,
                ..exact.clone()
            },
            MailMergeError::CellTooLarge {
                row: 2,
                column: 3,
                bytes: NOTE.len(),
                limit: NOTE.len() - 1,
            },
        ),
        (
            TableLimits {
                max_rows: 2,
                ..exact.clone()
            },
            MailMergeError::TooManyRows { rows: 3, limit: 2 },
        ),
        (
            TableLimits {
                max_columns: 2,
                ..exact
            },
            MailMergeError::TooManyColumns {
                columns: 3,
                limit: 2,
            },
        ),
    ] {
        csv.limits = limits.clone();
        xlsx.limits = limits;
        assert_eq!(parse_csv(CSV.as_bytes(), &csv), Err(error.clone()));
        assert_eq!(parse_xlsx(&bytes, &xlsx), Err(error));
    }
}

#[test]
fn requiring_confirmation_blocks_the_cached_code_even_under_the_same_source_version() {
    let bytes = workbook();
    let mut options = XlsxOptions::new("Guests");
    let fresh = parse_xlsx(&bytes, &options).expect("fresh cache");
    options.formula_policy = FormulaPolicy::RequireConfirmation;
    let strict = parse_xlsx(&bytes, &options).expect("strict policy");
    assert_eq!(fresh.version, strict.version);
    assert_eq!(
        fresh.rows[2].cells[1].formula,
        FormulaStatus::ConfirmedValue {
            formula: "40+2".into(),
            value: "42".into(),
        }
    );
    let mapping = mapping();
    assert_eq!(
        mapping.preview_record(&strict, &fresh.rows[2]),
        PreviewOutcome::Blocked {
            row: 4,
            diagnostics: vec![RowDiagnostic::ForeignRow { row_index: 4 }],
        }
    );
    let PreviewOutcome::Blocked { row, diagnostics } =
        mapping.preview_record(&strict, &strict.rows[2])
    else {
        panic!("an unconfirmed code must block the pass");
    };
    assert_eq!(row, 4);
    assert!(matches!(
        diagnostics.as_slice(),
        [RowDiagnostic::UnconfirmedFormula { column, formula, .. }]
            if column == "Code" && formula == "40+2"
    ));
    let valid = mapping.render_valid_records(&strict);
    assert_eq!(valid.len(), 1);
    assert_eq!(valid[0].recipient, "ada@example.org");
}

#[test]
fn one_extra_recipient_byte_crosses_the_preview_budget_after_quote_decoding() {
    const LIMIT: usize = 512 * 1024;
    // One snapshot entry (64 bytes), key and recipient, then one stored value
    // and fifteen substitutions. The first row fills the budget exactly.
    let quotes = (LIMIT - 64 - "q".len() - "ada@example.org".len()) / 16;
    let escaped = "\"\"".repeat(quotes);
    let csv = format!(
        "Email,Note\nada@example.org,\"{escaped}\"\nbert@example.org,\"{escaped}\"\ncy@example.org,x\n"
    );
    let table = parse_csv(csv.as_bytes(), &CsvOptions::default()).expect("quoted values");
    let mapping = MergeMapping::new(
        "{{q}}".repeat(15),
        "Email",
        vec![FieldMapping::new("q", "Note", true)],
    )
    .expect("repeated field");
    let outcomes = mapping.preview_batch(&table);
    assert_eq!(outcomes.len(), 3);
    let PreviewOutcome::Preview(first) = &outcomes[0] else {
        panic!("the exact limit must render");
    };
    assert_eq!(first.rendered, "\"".repeat(quotes * 15));
    assert_eq!(
        outcomes[1],
        PreviewOutcome::Blocked {
            row: 3,
            diagnostics: vec![RowDiagnostic::OutputBudgetExceeded {
                bytes: LIMIT + 1,
                limit: LIMIT,
            }],
        }
    );
    let PreviewOutcome::Preview(last) = &outcomes[2] else {
        panic!("the next recipient must still render");
    };
    assert_eq!(last.rendered, "x".repeat(15));
}
