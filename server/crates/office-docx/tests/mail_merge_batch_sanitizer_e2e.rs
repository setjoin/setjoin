//! In-memory CSV, Word field evaluation, static letters and bounded generation.

mod support;

use std::collections::BTreeMap;

use setjoin_office_docx::mail_merge_eval::{self as eval, Record};
use setjoin_office_docx::mail_merge_sanitizer::{
    sanitize_csv_cell, sanitize_value, Error, MailMergePlan, MAX_BATCH_BYTES, MAX_DOCUMENT_BYTES,
    MAX_FIELDS, MAX_RECIPIENTS, MAX_VALUE_BYTES,
};
use setjoin_office_docx::{
    compute_data_table_content_sha256, generate_batch, parse_csv, BatchError,
    BatchGenerationConfig, BatchRowError, BatchRowStatus, CsvOptions, DataTable, Document,
    FieldMapping, FormulaStatus, MailMergeTemplate, MergeMapping,
};

const NAME: &str = r#"<w:fldSimple w:instr="MERGEFIELD Name"/>"#;

fn csv(input: &str) -> DataTable {
    parse_csv(input.as_bytes(), &CsvOptions::default()).expect("valid fixture CSV")
}

fn paragraph(fields: &str) -> String {
    support::wrap_document(&format!("<w:p>{fields}</w:p>"))
}

#[test]
fn word_fields_evaluate_isolated_preview_snapshots_in_source_order() {
    let table = csv("Email,Name,Qty\na@example.test,A&B {NEXT},0010\nb@example.test,Lee,-2.5\n");
    let mapping = MergeMapping::new(
        "{{Name}} {{Qty}}",
        "Email",
        vec![
            FieldMapping::new("Name", "Name", true),
            FieldMapping::new("Qty", "Qty", true),
        ],
    )
    .expect("preview mapping");
    let records: Vec<Record> = mapping
        .render_valid_records(&table)
        .into_iter()
        .map(|preview| preview.fields)
        .collect();
    assert_eq!(records.len(), 2);

    let xml = paragraph(
        r#"<w:fldSimple w:instr='IF {MERGEFIELD Qty} &gt;= 10 "Hi {MERGEFIELD Name}" {NEXT}'>
             <w:r><w:t>stale</w:t></w:r>
           </w:fldSimple>
           <w:fldSimple w:instr="NEXT"/>
           <w:fldSimple w:instr="MERGEFIELD Name"/>
           <w:fldSimple w:instr="MERGEFIELD Qty"/>"#,
    );
    let fields = eval::parse_ooxml(&xml).expect("Word fields");
    let result = eval::evaluate(&fields, &records, 0).expect("two recipients");
    assert_eq!(result.results, ["Hi A&amp;B {NEXT}", "", "Lee", "-2.5"]);
    assert_eq!(result.record_index, 1);
    assert_eq!(
        eval::evaluate(&fields, &records, 1),
        Err(eval::Error::NoRecord)
    );
    assert_eq!(MailMergePlan::parse(&xml).unwrap_err(), Error::InvalidField);
}

#[test]
fn injected_instructions_are_rejected_even_in_cached_results() {
    let split = paragraph(
        r#"<w:r><w:fldChar w:fldCharType="begin"/><w:instrText>INCL&#85;</w:instrText></w:r>
           <w:r><w:instrText>DETEXT Name</w:instrText><w:fldChar w:fldCharType="end"/></w:r>"#,
    );
    let cached = paragraph(
        r#"<w:fldSimple w:instr="MERGEFIELD Name">
             <w:r><w:fldChar w:fldCharType="begin"/><w:instrText>NEXT</w:instrText>
             <w:fldChar w:fldCharType="end"/></w:r>
           </w:fldSimple>"#,
    );
    for (xml, expected) in [
        (split, eval::Error::UnknownField),
        (cached, eval::Error::InvalidInstruction),
    ] {
        assert_eq!(eval::parse_ooxml(&xml), Err(expected));
        assert_eq!(MailMergePlan::parse(&xml).unwrap_err(), Error::InvalidField);
    }
}

#[test]
fn formula_prefixes_are_neutralized_once_and_markup_reopens_as_text() {
    let xml = paragraph(
        r#"<w:r><w:fldChar w:fldCharType="begin"/><w:instrText>MERGE</w:instrText></w:r>
           <w:r><w:instrText>FIELD Name</w:instrText><w:fldChar w:fldCharType="separate"/>
           <w:t>stale</w:t><w:fldChar w:fldCharType="end"/></w:r>"#,
    );
    let plan = MailMergePlan::parse(&xml).expect("split field");
    let fields = eval::parse_ooxml(&xml).expect("same field for evaluation");
    let input = "Name\n=1+2\n +SUM(A1)\n-2+3\n@A1\n\u{202e}\t\u{200b}＝1\n\u{200d}＠A1\n\
                 </w:t><w:fldSimple w:instr='NEXT'/> & {NEXT}\n";
    let table = csv(input);
    let letters = plan.expand(&table).expect("literal CSV");
    let expected = [
        "'=1+2",
        "' +SUM(A1)",
        "'-2+3",
        "'@A1",
        "'＝1",
        "'\u{200d}＠A1",
        "</w:t><w:fldSimple w:instr='NEXT'/> & {NEXT}",
    ];
    assert_eq!(letters.len(), expected.len());
    for (xml, text) in letters.iter().zip(expected) {
        assert_eq!(eval::parse_ooxml(xml), Ok(vec![]));
        let bytes = support::package_with_parts("", &[("word/document.xml", xml.as_bytes())]);
        let document = Document::open(&bytes).expect("static DOCX");
        assert_eq!(support::paragraph_texts(&document), [text]);
    }

    // Compare the four ASCII formula prefixes before and after neutralization.
    for (row, text) in table.rows.iter().zip(expected).take(4) {
        let raw = row.cells[0].display_text().expect("formula-like literal");
        let clean = sanitize_value(&raw).expect("sanitized cell");
        assert_eq!(clean, text);
        let record = Record::from([("Name".into(), raw)]);
        assert!(eval::evaluate(&fields, &[record], 0).is_err());
        let literal = Record::from([("Name".into(), clean)]);
        let result = eval::evaluate(&fields, &[literal], 0).expect("neutralized literal");
        assert_eq!(result.results, [text.replace('\'', "&apos;")]);
    }
}

#[test]
fn sanitized_csv_respects_generation_limits() -> Result<(), Box<dyn std::error::Error>> {
    let cell = sanitize_csv_cell(" \u{202e}=SUM(1,2) & \"{{Name}}\"")?;
    let table = csv(&format!(
        "Email,Name\na@example.test,{cell}\nb@example.test,Lee\n"
    ));
    let mapping = MergeMapping::new(
        "{{Name}}",
        "Email",
        vec![FieldMapping::new("Name", "Name", true)],
    )?;
    let template = MailMergeTemplate::from_docx_bytes(&support::package_with_body(
        "<w:p><w:r><w:t>{{Name}}</w:t></w:r></w:p>",
    ))?;
    let mut config = BatchGenerationConfig::new("Notice", mapping);
    config.expected_source_content_sha256 = compute_data_table_content_sha256(&table);
    let drafts = BTreeMap::new();
    config.limits.max_rows = 1;
    assert!(matches!(
        generate_batch(&template, &table, &config, &drafts),
        Err(BatchError::RowCountExceeded { rows: 2, limit: 1 })
    ));

    config.limits.max_rows = 2;
    let batch = generate_batch(&template, &table, &config, &drafts)?;
    assert_eq!(batch.generated_count(), 2);
    for (row, text) in batch.rows.iter().zip(["' =SUM(1,2) & \"{{Name}}\"", "Lee"]) {
        let item = row.item.as_ref().expect("generated recipient");
        assert_eq!(item.draft.body_text, text);
        assert_eq!(
            support::paragraph_texts(&Document::open(&item.docx.bytes)?),
            [text]
        );
    }

    let first = batch.rows[0].item.as_ref().expect("first recipient");
    let budget = first.docx.bytes.len()
        + first.pdf.bytes.len()
        + first.draft.subject.len()
        + first.draft.body_text.len();
    config.limits.max_total_batch_bytes = budget;
    let limited = generate_batch(&template, &table, &config, &drafts)?;
    assert_eq!(limited.total_output_bytes, budget);
    assert_eq!(limited.rows[0].status, BatchRowStatus::Generated);
    assert_eq!(limited.rows[1].status, BatchRowStatus::Failed);
    assert!(limited.rows[1].item.is_none());
    assert_eq!(
        limited.rows[1].errors,
        [BatchRowError::OutputBudgetExceeded {
            bytes: budget,
            limit: budget
        }]
    );
    Ok(())
}

#[test]
fn a_late_nonliteral_cell_rejects_the_whole_static_batch_even_when_unmapped() {
    let plan = MailMergePlan::parse(&paragraph(NAME)).expect("name field");
    let mut table = csv("Name,Other\nA,1\nB,2\n");
    assert_eq!(plan.expand(&table).expect("literal rows").len(), 2);
    for status in [
        FormulaStatus::ConfirmedValue {
            formula: "1+1".into(),
            value: "2".into(),
        },
        FormulaStatus::UnconfirmedFormula {
            formula: "1+1".into(),
            reason: "stale".into(),
        },
        FormulaStatus::FormulaError {
            formula: "1/0".into(),
            code: "#DIV/0!".into(),
        },
    ] {
        table.rows[1].cells[1].formula = status;
        assert_eq!(plan.expand(&table), Err(Error::InvalidTable));
    }
}

#[test]
fn recipient_cap_and_formula_prefix_cost_are_enforced_after_csv_admission() {
    let plan = MailMergePlan::parse(&paragraph(NAME)).expect("name field");
    let mut options = CsvOptions::default();
    options.limits.max_rows = MAX_RECIPIENTS + 1;
    let input = format!("Name\n{}", "A\n".repeat(MAX_RECIPIENTS + 1));
    let mut table = parse_csv(input.as_bytes(), &options).expect("larger reader limit");
    assert_eq!(plan.expand(&table), Err(Error::Limit("recipients")));
    table.rows.pop();
    assert_eq!(plan.expand(&table).expect("at cap").len(), MAX_RECIPIENTS);

    let at_limit = format!("Name\n={}", "x".repeat(MAX_VALUE_BYTES - 2));
    assert!(plan.expand(&csv(&at_limit)).is_ok());
    assert_eq!(
        plan.expand(&csv(&format!("{at_limit}x"))),
        Err(Error::Limit("cell"))
    );
}

#[test]
fn escaped_repeated_fields_count_toward_exact_document_and_batch_limits() {
    let repeated = NAME.repeat(MAX_FIELDS - 1);
    let fields = format!(r#"{repeated}<w:fldSimple w:instr="MERGEFIELD Tail"/>"#);
    let plan = MailMergePlan::parse(&paragraph(&fields)).expect("at field cap");
    assert_eq!(plan.fields().len(), MAX_FIELDS);
    assert_eq!(
        MailMergePlan::parse(&paragraph(&format!("{fields}{NAME}"))).unwrap_err(),
        Error::Limit("fields")
    );

    // Measure the static wrapper once. Each ampersand costs five bytes per
    // occurrence, and the single Tail field lets us add exactly one byte.
    let header = "Name,Tail\n";
    let wrapper = plan.expand(&csv("Name,Tail\n,\n")).expect("empty cells")[0].len();
    let row = |size: usize| {
        let payload = size - wrapper;
        let cost = "&amp;".len() * (MAX_FIELDS - 1);
        format!(
            "{},{}",
            "&".repeat(payload / cost),
            "x".repeat(payload % cost)
        )
    };
    let full = format!("{header}{}", row(MAX_DOCUMENT_BYTES));
    assert_eq!(
        plan.expand(&csv(&full)).expect("full document")[0].len(),
        MAX_DOCUMENT_BYTES
    );
    assert_eq!(
        plan.expand(&csv(&format!("{full}x"))),
        Err(Error::Limit("document"))
    );

    // Leave room in every document so only the aggregate limit can trip.
    let size = MAX_DOCUMENT_BYTES / 2;
    let rows = vec![row(size); MAX_BATCH_BYTES / size];
    let batch = format!("{header}{}", rows.join("\n"));
    let bytes: usize = plan
        .expand(&csv(&batch))
        .expect("full batch")
        .iter()
        .map(String::len)
        .sum();
    assert_eq!(bytes, MAX_BATCH_BYTES);
    assert_eq!(
        plan.expand(&csv(&format!("{batch}x"))),
        Err(Error::Limit("batch"))
    );
}
