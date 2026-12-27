use super::*;
use std::io::{Cursor, Write};
use zip::{write::SimpleFileOptions, ZipWriter};

const TEMPLATE: &str = "{{who}} | {{id}} | {{date}} | {{note}}";
const CSV: &str = "email,姓名,编号,日期,备注\n\
    a@example.test,张三,00123,2024-06-15,甲\n\
    b@example.test,张三,00002,2024-06-16,\n\
    A@example.test,李四,00003,2024-06-17,乙\n\
    bad-address,,00004,2024-06-18,\n\
    ,王五,00005,2024-06-19,\n\
    z@example.test,赵六,00006,2024-06-20,{{who}}\n";

fn grant(bytes: &[u8]) -> PreviewGrant {
    PreviewGrant {
        scope: Scope {
            tenant: NonZeroU64::MIN,
            actor: ActorId::new(2).unwrap(),
            mailbox: MailboxId::new(3).unwrap(),
            sender: NonZeroU64::new(4).unwrap(),
            merge_id: NonZeroU64::new(5).unwrap(),
        },
        revision: NonZeroU64::MIN,
        policy: MergePolicy {
            policy: ApprovalPolicy::DualReview,
            version: 1,
        },
        attachment_version: DataVersion::from_bytes(b"[]"),
        template_version: DataVersion::from_bytes(TEMPLATE.as_bytes()),
        data_version: DataVersion::from_bytes(bytes),
        source: Source::Csv {
            encoding: SourceEncoding::Utf8,
            delimiter: b',',
        },
        headers: ["email", "姓名", "编号", "日期", "备注"]
            .map(String::from)
            .into(),
        recipient_column: "email".into(),
        fields: vec![
            FieldMapping::new("who", "姓名", true),
            FieldMapping::new("id", "编号", true),
            FieldMapping::new("date", "日期", true),
            FieldMapping::new("note", "备注", false),
        ],
    }
}

fn access(grant: &PreviewGrant) -> Access<'_> {
    Access {
        active: grant.scope,
        grant: Some(grant),
    }
}

fn ready<'a>(plan: &'a PreviewPlan, expected: &PreviewGrant, row: usize) -> &'a RecipientPreview {
    let Record::Ready {
        grant,
        preview,
        body_sha256,
        source_content_sha256,
    } = plan.select(access(expected), row).unwrap()
    else {
        panic!("unexpected blocked row {row}");
    };
    assert!(grant == expected);
    assert_eq!(preview.row_index, row);
    assert_eq!(preview.data_version, expected.data_version);
    assert_eq!(body_sha256, crate::token_hash(&preview.rendered));
    assert_eq!(source_content_sha256, plan.source_content_sha256);
    preview
}

fn blocked<'a>(plan: &'a PreviewPlan, grant: &PreviewGrant, index: usize) -> &'a [RowDiagnostic] {
    let Record::Blocked { row, diagnostics } = plan.select(access(grant), index).unwrap() else {
        panic!("unexpected preview for row {index}");
    };
    assert_eq!(row, index);
    diagnostics
}

#[test]
fn jumping_between_records_keeps_batch_diagnostics_and_fresh_fields() {
    let g = grant(CSV.as_bytes());
    let plan = PreviewPlan::open(access(&g), TEMPLATE, CSV.as_bytes()).unwrap();
    assert!(matches!(
        blocked(&plan, &g, 4),
        [RowDiagnostic::DuplicateRecipient { first_row: 2, .. }]
    ));
    assert!(matches!(
        blocked(&plan, &g, 5),
        [RowDiagnostic::InvalidEmailAddress { .. }, RowDiagnostic::MissingRequiredValue { field, .. }]
            if field == "who"
    ));
    assert!(matches!(
        blocked(&plan, &g, 6),
        [RowDiagnostic::MissingRequiredValue { column, .. }] if column == "email"
    ));
    let last = ready(&plan, &g, 7);
    assert_eq!(last.rendered, "赵六 | 00006 | 2024-06-20 | {{who}}");
    let first = ready(&plan, &g, 2);
    assert_eq!(first.rendered, "张三 | 00123 | 2024-06-15 | 甲");
    let second = ready(&plan, &g, 3);
    assert_eq!(second.recipient, "b@example.test");
    assert_eq!(second.rendered, "张三 | 00002 | 2024-06-16 | ");
    assert_eq!(second.fields["note"], "");
    assert_eq!(first, ready(&plan, &g, 2));
    assert!(matches!(plan.select(access(&g), 1), Err(Error::UnknownRow)));
}

fn workbook(extra_cell: &str) -> Vec<u8> {
    let ns = "http://schemas.openxmlformats.org/spreadsheetml/2006/main";
    let rel = "http://schemas.openxmlformats.org/officeDocument/2006/relationships";
    let book = format!(
        r#"<workbook xmlns="{ns}" xmlns:r="{rel}"><sheets>
        <sheet name="Data" sheetId="1" r:id="r1"/></sheets></workbook>"#
    );
    let rels = format!(
        r#"<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">
        <Relationship Id="r1" Type="{rel}/worksheet" Target="worksheets/data.xml"/>
        <Relationship Id="r2" Type="{rel}/styles" Target="styles.xml"/></Relationships>"#
    );
    let styles = format!(
        r#"<styleSheet xmlns="{ns}"><cellXfs count="2"><xf numFmtId="0"/>
        <xf numFmtId="14"/></cellXfs></styleSheet>"#
    );
    let sheet = format!(
        r#"<worksheet xmlns="{ns}"><sheetData>
        <row r="1"><c t="str"><v>email</v></c><c t="str"><v>姓名</v></c>
        <c t="str"><v>编号</v></c><c t="str"><v>日期</v></c><c t="str"><v>备注</v></c></row>
        <row r="2"><c t="str"><v>a@example.test</v></c><c t="str"><v>张三</v></c>
        <c t="str"><v>00123</v></c><c s="1"><v>45458</v></c><c t="str"><v>甲</v></c></row>
        <row r="8"><c t="str"><v>b@example.test</v></c><c t="str"><v>张三</v></c>
        <c t="str"><v>00002</v></c><c s="1"><v>45459</v></c>{extra_cell}</row>
        </sheetData></worksheet>"#
    );
    let mut zip = ZipWriter::new(Cursor::new(Vec::new()));
    for (name, xml) in [
        ("xl/workbook.xml", book),
        ("xl/_rels/workbook.xml.rels", rels),
        ("xl/styles.xml", styles),
        ("xl/worksheets/data.xml", sheet),
    ] {
        zip.start_file(name, SimpleFileOptions::default()).unwrap();
        zip.write_all(xml.as_bytes()).unwrap();
    }
    zip.finish().unwrap().into_inner()
}

fn xlsx(bytes: &[u8]) -> PreviewGrant {
    PreviewGrant {
        source: Source::Xlsx {
            sheet: "Data".into(),
            formula_policy: FormulaPolicy::RequireConfirmation,
        },
        ..grant(bytes)
    }
}

#[test]
fn same_csv_and_sparse_sheet_values_have_distinct_provenance() {
    let bytes = workbook("");
    let g = xlsx(&bytes);
    let plan = PreviewPlan::open(access(&g), TEMPLATE, &bytes).unwrap();
    assert!(plan.row_numbers(access(&g)).unwrap().eq([2, 8]));
    assert!(matches!(plan.select(access(&g), 3), Err(Error::UnknownRow)));
    let csv = grant(CSV.as_bytes());
    let other = PreviewPlan::open(access(&csv), TEMPLATE, CSV.as_bytes()).unwrap();
    for (sheet_row, csv_row) in [(2, 2), (8, 3)] {
        let left = ready(&plan, &g, sheet_row);
        let right = ready(&other, &csv, csv_row);
        assert_eq!(left.fields, right.fields);
        assert_eq!(left.recipient, right.recipient);
        assert_eq!(left.rendered, right.rendered);
        assert_ne!(left.data_version, right.data_version);
    }
    let table = parse_xlsx(&bytes, &XlsxOptions::new("Data")).unwrap();
    assert_eq!(
        plan.source_content_sha256,
        compute_data_table_content_sha256(&table)
    );
    assert_ne!(plan.source_content_sha256, other.source_content_sha256);
    for (sheet, error) in [
        ("", Error::InvalidSelection),
        ("Missing", Error::Reader("missing_sheet")),
        ("data", Error::InvalidSource),
    ] {
        let mut changed = g.clone();
        changed.source = Source::Xlsx {
            sheet: sheet.into(),
            formula_policy: FormulaPolicy::RequireConfirmation,
        };
        assert_eq!(
            PreviewPlan::open(access(&changed), TEMPLATE, &bytes).err(),
            Some(error)
        );
    }
}

#[test]
fn cache_policy_is_pinned_and_unconfirmed_results_never_render() {
    let bytes = workbook("<c><f>1+1</f><v>2</v></c>");
    let mut g = xlsx(&bytes);
    let plan = PreviewPlan::open(access(&g), TEMPLATE, &bytes).unwrap();
    assert!(matches!(
        blocked(&plan, &g, 8),
        [RowDiagnostic::UnconfirmedFormula { column, .. }] if column == "备注"
    ));
    assert_eq!(ready(&plan, &g, 2).recipient, "a@example.test");
    g.source = Source::Xlsx {
        sheet: "Data".into(),
        formula_policy: FormulaPolicy::AcceptFreshCachedValues,
    };
    assert!(matches!(
        plan.select(access(&g), 8),
        Err(Error::SelectionChanged)
    ));
    let fresh = PreviewPlan::open(access(&g), TEMPLATE, &bytes).unwrap();
    assert_eq!(ready(&fresh, &g, 8).fields["note"], "2");
    let stale = workbook(r#"<c><f ca="1">1+1</f><v>2</v></c>"#);
    g.data_version = DataVersion::from_bytes(&stale);
    let plan = PreviewPlan::open(access(&g), TEMPLATE, &stale).unwrap();
    assert!(matches!(
        blocked(&plan, &g, 8),
        [RowDiagnostic::UnconfirmedFormula { .. }]
    ));
    for value in ["NaN", "inf", "1e999"] {
        let bad = workbook(&format!("<c><v>{value}</v></c>"));
        assert!(matches!(
            PreviewPlan::open(access(&xlsx(&bad)), TEMPLATE, &bad),
            Err(Error::Reader("invalid_xlsx"))
        ));
    }
}

#[test]
fn denied_or_foreign_access_cannot_probe_even_the_row_numbers() {
    let g = grant(CSV.as_bytes());
    let plan = PreviewPlan::open(access(&g), TEMPLATE, CSV.as_bytes()).unwrap();
    let denied = |caller| {
        assert!(matches!(
            PreviewPlan::open(caller, "", &[]),
            Err(Error::Denied)
        ));
        assert!(matches!(plan.row_numbers(caller), Err(Error::Denied)));
        assert!(matches!(plan.select(caller, 99), Err(Error::Denied)));
    };
    denied(Access {
        active: g.scope,
        grant: None,
    });
    for active in [
        Scope {
            tenant: NonZeroU64::MAX,
            ..g.scope
        },
        Scope {
            actor: ActorId::new(7).unwrap(),
            ..g.scope
        },
        Scope {
            mailbox: MailboxId::new(8).unwrap(),
            ..g.scope
        },
        Scope {
            sender: NonZeroU64::MAX,
            ..g.scope
        },
        Scope {
            merge_id: NonZeroU64::MAX,
            ..g.scope
        },
    ] {
        denied(Access {
            active,
            grant: Some(&g),
        });
        let other = PreviewGrant {
            scope: active,
            ..g.clone()
        };
        assert!(matches!(
            plan.select(access(&other), 2),
            Err(Error::SelectionChanged)
        ));
    }
    let mut invalid = g.clone();
    invalid.policy.policy = ApprovalPolicy::Unknown;
    denied(access(&invalid));
    let mut unversioned = g.clone();
    unversioned.policy.version = 0;
    denied(access(&unversioned));
}

#[test]
fn changing_any_preview_input_invalidates_existing_records() {
    let g = grant(CSV.as_bytes());
    let plan = PreviewPlan::open(access(&g), TEMPLATE, CSV.as_bytes()).unwrap();
    let changes: &[fn(&mut PreviewGrant)] = &[
        |g| g.revision = NonZeroU64::MAX,
        |g| g.policy.version = 2,
        |g| g.policy.policy = ApprovalPolicy::SelfConfirm,
        |g| g.attachment_version = DataVersion::from_bytes(b"changed manifest"),
        |g| g.template_version = DataVersion::from_bytes(b"other template"),
        |g| g.data_version = DataVersion::from_bytes(b"other file"),
        |g| g.headers.swap(0, 1),
        |g| g.recipient_column = "other".into(),
        |g| g.fields[0].column = "编号".into(),
        |g| g.fields[0].required = false,
        |g| {
            g.source = Source::Csv {
                encoding: SourceEncoding::Utf8,
                delimiter: b';',
            }
        },
    ];
    for change in changes {
        let mut changed = g.clone();
        change(&mut changed);
        assert!(matches!(
            plan.select(access(&changed), 2),
            Err(Error::SelectionChanged)
        ));
        assert!(matches!(
            plan.row_numbers(access(&changed)),
            Err(Error::SelectionChanged)
        ));
    }
}

#[test]
fn explicit_encoding_delimiter_headers_and_byte_versions_must_match() {
    let text = format!("\u{feff}{}", CSV.replace(',', ";"));
    let bytes = text.as_bytes();
    let mut g = grant(bytes);
    assert!(matches!(
        PreviewPlan::open(access(&g), TEMPLATE, bytes),
        Err(Error::Reader("invalid_encoding"))
    ));
    g.source = Source::Csv {
        encoding: SourceEncoding::Utf8Bom,
        delimiter: b';',
    };
    let plan = PreviewPlan::open(access(&g), TEMPLATE, bytes).unwrap();
    assert_eq!(ready(&plan, &g, 2).fields["id"], "00123");
    assert!(matches!(
        PreviewPlan::open(access(&g), TEMPLATE, CSV.as_bytes()),
        Err(Error::VersionMismatch)
    ));
    assert!(matches!(
        PreviewPlan::open(access(&g), "Hi {{who}}", bytes),
        Err(Error::VersionMismatch)
    ));
    g.headers.swap(1, 2);
    assert!(matches!(
        PreviewPlan::open(access(&g), TEMPLATE, bytes),
        Err(Error::HeaderMismatch)
    ));
    for (bad, code) in [
        (b"email,EMAIL\na,b".as_slice(), "duplicate_header"),
        (b"email\n\xff".as_slice(), "invalid_encoding"),
    ] {
        assert_eq!(
            PreviewPlan::open(access(&grant(bad)), TEMPLATE, bad).err(),
            Some(Error::Reader(code))
        );
    }
}

#[test]
fn bounded_before_render_and_invalid_mappings_do_not_leak_partial_results() {
    let g = grant(CSV.as_bytes());
    let open =
        |selection: &PreviewGrant| PreviewPlan::open(access(selection), TEMPLATE, CSV.as_bytes());
    let mut invalid = g.clone();
    invalid.fields.push(g.fields[0].clone());
    assert!(matches!(open(&invalid), Err(Error::InvalidMapping)));
    invalid.fields = vec![g.fields[0].clone(); MAX_COLUMNS + 1];
    assert!(matches!(open(&invalid), Err(Error::InvalidSelection)));
    invalid = g.clone();
    invalid.headers[0] = "x".repeat(MAX_NAME_BYTES + 1);
    assert!(matches!(open(&invalid), Err(Error::InvalidSelection)));
    let mut missing = g.clone();
    missing.fields.pop();
    let plan = open(&missing).unwrap();
    assert!(matches!(
        blocked(&plan, &missing, 2),
        [RowDiagnostic::MissingPlaceholderField { placeholder, .. }] if placeholder == "note"
    ));
    for template in [
        "{{who}}".repeat(MAX_SUBSTITUTIONS + 1),
        "x".repeat(MAX_TEMPLATE_BYTES + 1),
    ] {
        assert!(matches!(
            PreviewPlan::open(access(&g), &template, CSV.as_bytes()),
            Err(Error::InvalidMapping)
        ));
    }
    let headers = "email,姓名,编号,日期,备注\n";
    assert!(matches!(
        PreviewPlan::open(
            access(&grant(headers.as_bytes())),
            TEMPLATE,
            headers.as_bytes()
        ),
        Err(Error::EmptyTable)
    ));
    let over = format!(
        "{headers}{}",
        "a@example.test,b,c,d,e\n".repeat(MAX_ROWS + 1)
    );
    assert!(matches!(
        PreviewPlan::open(access(&grant(over.as_bytes())), TEMPLATE, over.as_bytes()),
        Err(Error::Reader("too_many_rows"))
    ));
}
