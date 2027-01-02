use super::*;
use setjoin_spreadsheet::print_pdf::{ColumnKind, ImportWarningKind};

const CSV: &[u8] = b"\xef\xbb\xbfLeft;Code;Private;When;Note;Right\r\n\
    Outside;001;Secret;2024-02-29;=1+2;Edge\r\n\
    Outside;002;Secret;2024-03-01;Hidden;Edge\r\n\
    Outside;003;Secret;2024-03-02;\"OK;done\";Edge\r\n\
    Outside;004;Secret;2024-03-03;Below;Edge\r\n";

fn scope() -> Scope {
    Scope {
        tenant: NonZeroU64::MIN,
        actor: ActorId::new(2).unwrap(),
        space: SpaceId::new(3).unwrap(),
        file: NodeId::new(4).unwrap(),
    }
}

fn source(bytes: &[u8]) -> Source {
    Source {
        scope: scope(),
        version: VersionId::new(71).unwrap(),
        csv_sha256: Digest(Sha256::digest(bytes).into()),
        hidden_rows: vec![],
        hidden_columns: vec![],
    }
}

fn snapshot() -> Source {
    Source {
        hidden_rows: vec![3],
        hidden_columns: vec![3],
        ..source(CSV)
    }
}

fn import() -> Import {
    use ColumnType::{Auto, Date, Text};
    Import {
        delimiter: b';',
        encoding: SourceEncoding::Utf8Bom,
        columns: vec![Text, Auto, Text, Date, Auto, Text],
    }
}

fn layout() -> Layout {
    Layout {
        area: CellRange::parse("B1:E4").unwrap(),
        header_template: "Report {page}/{pages}".into(),
        row_breaks: vec![4],
        expected_pages: 2,
    }
}

fn preview(slot: &ReportSlot) -> Preview {
    slot.preview(snapshot(), CSV, import()).unwrap()
}

fn occurrences(pdf: &[u8], text: &str) -> usize {
    pdf.windows(text.len())
        .filter(|w| *w == text.as_bytes())
        .count()
}

#[test]
fn preview_preserves_codes_dates_and_unexpected_formulas_as_reviewed() {
    let preview = preview(&ReportSlot::new(scope()));
    let csv = preview.csv();
    assert_eq!(csv.encoding, SourceEncoding::Utf8Bom);
    assert_eq!(csv.delimiter, b';');
    assert_eq!(csv.columns[1].leading_zeros_preserved, 4);
    assert_eq!(csv.columns[3].inferred, ColumnKind::Date);
    assert_eq!(csv.columns[4].formula_text_cells, 1);
    assert_eq!(
        csv.warnings[0].kind,
        ImportWarningKind::FormulaInjectionDisabled
    );
    assert_eq!((csv.warnings[0].row, csv.warnings[0].column), (2, 5));
    assert_eq!(csv.rows[0].cells[4].value, CellValue::Text("=1+2".into()));
    assert!(csv.rows[0].cells[4].formula.is_none());
    assert_eq!(csv.rows[2].cells[4].raw, "OK;done");
}

#[test]
fn compacted_area_repeats_only_visible_headers_and_binds_both_digests() {
    let preview = preview(&ReportSlot::new(scope()));
    let report = preview.prepare(layout()).unwrap();
    let pdf = report.pdf();
    assert!(pdf.starts_with(b"%PDF-1.4"));
    // The engine writes one uncompressed content stream per page.
    let text = String::from_utf8_lossy(pdf);
    let mut pages = text.split("\nstream\n").skip(1);
    for expected in [
        ["(001)", "(2024-02-29)", "(=1+2)", "(Report 1/2)"],
        ["(003)", "(2024-03-02)", "(OK;done)", "(Report 2/2)"],
    ] {
        let page = pages.next().unwrap().split_once("\nendstream").unwrap().0;
        for name in ["(Code)", "(When)", "(Note)"] {
            assert_eq!(page.matches(name).count(), 1, "{name}");
        }
        for value in expected {
            assert!(page.contains(value), "{value}");
            assert_eq!(occurrences(pdf, value), 1, "{value}");
        }
    }
    assert!(pages.next().is_none());
    for secret in [
        "Private",
        "Secret",
        "Hidden",
        "(002)",
        "2024-03-01",
        "Outside",
        "Edge",
        "Below",
        "Left",
        "Right",
        "(004)",
    ] {
        assert_eq!(occurrences(pdf, secret), 0, "{secret}");
    }
    let binding = format!(
        "setjoin-source-sha256:{:x};setjoin-source-revision:71",
        Sha256::digest(CSV)
    );
    assert_eq!(occurrences(pdf, &binding), 1);
    assert_eq!(
        report.review().pdf_sha256,
        Digest(Sha256::digest(pdf).into())
    );
    assert_eq!(pdf, preview.prepare(layout()).unwrap().pdf());
}

#[test]
fn utf16_import_only_requires_printable_glyphs_for_visible_cells() {
    let bytes: Vec<_> = "\u{feff}Code\tRemark\n0007\t明细"
        .encode_utf16()
        .flat_map(u16::to_le_bytes)
        .collect();
    let options = Import {
        delimiter: b'\t',
        encoding: SourceEncoding::Utf16Le,
        columns: vec![ColumnType::Text; 2],
    };
    let layout = Layout {
        area: CellRange::parse("A1:B2").unwrap(),
        row_breaks: vec![],
        expected_pages: 1,
        ..layout()
    };
    let slot = ReportSlot::new(scope());
    let mut live = source(&bytes);
    live.hidden_columns.push(2);
    let preview = slot.preview(live.clone(), &bytes, options.clone()).unwrap();
    let report = preview.prepare(layout.clone()).unwrap();
    assert_eq!(occurrences(report.pdf(), "(0007)"), 1);
    assert_eq!(occurrences(report.pdf(), "Remark"), 0);
    live.hidden_columns.clear();
    let visible = slot.preview(live, &bytes, options).unwrap();
    assert_eq!(visible.prepare(layout).err(), Some(Refusal::RenderFailed));
}

#[test]
fn import_refuses_changed_bytes_wrong_settings_and_excess_work() {
    let slot = ReportSlot::new(scope());
    assert_eq!(
        slot.preview(snapshot(), b"other", import()).err(),
        Some(Refusal::SourceMismatch)
    );
    for bad in [
        Import {
            encoding: SourceEncoding::Utf8,
            ..import()
        },
        Import {
            delimiter: b',',
            ..import()
        },
        Import {
            columns: vec![ColumnType::Auto; 7],
            ..import()
        },
    ] {
        assert_eq!(
            slot.preview(snapshot(), CSV, bad).err(),
            Some(Refusal::InvalidImport)
        );
    }
    let number = Import {
        delimiter: b',',
        encoding: SourceEncoding::Utf8,
        columns: vec![ColumnType::Number],
    };
    for text in [
        "n\nNaN",
        "n\n-inf",
        "n\n1e500",
        "n\n1,2",
        "n\n",
        "n\n=42",
        &format!("n\n{}", "1".repeat(257)),
        &format!("n\n{}", "1\n".repeat(256)),
    ] {
        let bytes = text.as_bytes();
        assert_eq!(
            slot.preview(source(bytes), bytes, number.clone()).err(),
            Some(Refusal::InvalidImport)
        );
    }
    let invalid_date = Import {
        columns: vec![ColumnType::Date],
        ..number
    };
    let bytes = b"day\n2023-02-29";
    assert_eq!(
        slot.preview(source(bytes), bytes, invalid_date).err(),
        Some(Refusal::InvalidImport)
    );
    let wide = Import {
        columns: vec![ColumnType::Auto; 33],
        ..import()
    };
    assert_eq!(
        slot.preview(snapshot(), CSV, wide).err(),
        Some(Refusal::Limit)
    );
    assert_eq!(
        slot.preview(snapshot(), &vec![0; 1_048_577], import())
            .err(),
        Some(Refusal::Limit)
    );
}

#[test]
fn invalid_visibility_area_or_break_never_falls_back_to_the_used_range() {
    let slot = ReportSlot::new(scope());
    for hidden_rows in [vec![0], vec![3, 3], vec![3, 2], vec![6]] {
        let src = Source {
            hidden_rows,
            ..snapshot()
        };
        assert_eq!(
            slot.preview(src, CSV, import()).err(),
            Some(Refusal::InvalidVisibility)
        );
    }
    for hidden_rows in [vec![1], vec![2, 3, 4]] {
        let src = Source {
            hidden_rows,
            ..snapshot()
        };
        let result = slot.preview(src, CSV, import()).unwrap().prepare(layout());
        assert_eq!(result.err(), Some(Refusal::InvalidVisibility));
    }
    let preview = preview(&slot);
    for range in ["B2:E4", "B1:G4", "B1:E6", "B1:E3"] {
        let bad = Layout {
            area: CellRange::parse(range).unwrap(),
            ..layout()
        };
        assert_eq!(preview.prepare(bad).err(), Some(Refusal::InvalidLayout));
    }
    for row_breaks in [vec![1], vec![2], vec![3], vec![5], vec![4, 4]] {
        let bad = Layout {
            row_breaks,
            ..layout()
        };
        assert_eq!(preview.prepare(bad).err(), Some(Refusal::InvalidLayout));
    }
    let hidden = Layout {
        area: CellRange::parse("C1:C4").unwrap(),
        ..layout()
    };
    assert_eq!(
        preview.prepare(hidden).err(),
        Some(Refusal::InvalidVisibility)
    );
    let wrong = Layout {
        expected_pages: 3,
        ..layout()
    };
    assert_eq!(preview.prepare(wrong).err(), Some(Refusal::PageMismatch));
}

#[test]
fn empty_visible_detail_keeps_prior_report_and_allows_retry() {
    let bytes = b"\xef\xbb\xbfItem,Units,Extra\r\n\
        Alpha,,EdgeA\r\n\
        Masked,Seven,EdgeB\r\n\
        Beta,,EdgeC\r\n";
    let live = Source {
        hidden_rows: vec![3],
        ..source(bytes)
    };
    let options = Import {
        delimiter: b',',
        encoding: SourceEncoding::Utf8Bom,
        columns: vec![ColumnType::Text; 3],
    };
    let single_page = |range: &str| Layout {
        area: CellRange::parse(range).unwrap(),
        header_template: "Report {page}/{pages}".into(),
        row_breaks: vec![],
        expected_pages: 1,
    };
    let mut slot = ReportSlot::new(scope());
    let initial = slot.preview(live.clone(), bytes, options.clone()).unwrap();
    let report = initial.prepare(single_page("A1:A4")).unwrap();
    let prior_review = report.review().clone();
    let prior_pdf = report.pdf().to_vec();
    assert_eq!(prior_review.generation, 1);
    assert_eq!(occurrences(&prior_pdf, "(Alpha)"), 1);
    assert_eq!(occurrences(&prior_pdf, "(Beta)"), 1);
    slot.publish(&live, &prior_review, report).unwrap();

    // Units is visible, but its only nonempty detail is in hidden row 3.
    let next = slot.preview(live.clone(), bytes, options).unwrap();
    assert_eq!(
        next.prepare(single_page("B1:B4")).err(),
        Some(Refusal::InvalidLayout)
    );
    let current = slot.current().unwrap();
    assert_eq!(current.review(), &prior_review);
    assert_eq!(current.pdf(), prior_pdf);

    let retry = next.prepare(single_page("A1:B4")).unwrap();
    let approval = retry.review().clone();
    let pdf = retry.pdf().to_vec();
    assert_eq!(approval.generation, 2);
    for visible in ["(Item)", "(Units)", "(Alpha)", "(Beta)"] {
        assert_eq!(occurrences(&pdf, visible), 1, "{visible}");
    }
    for excluded in ["Masked", "Seven", "Extra", "EdgeA", "EdgeB", "EdgeC"] {
        assert_eq!(occurrences(&pdf, excluded), 0, "{excluded}");
    }
    slot.publish(&live, &approval, retry).unwrap();
    let current = slot.current().unwrap();
    assert_eq!(current.review(), &approval);
    assert_eq!(current.pdf(), pdf);
}

#[test]
fn cross_scope_preview_and_publication_are_denied_even_with_identical_bytes() {
    let original = ReportSlot::new(scope());
    let preview = preview(&original);
    for other in [
        Scope {
            tenant: NonZeroU64::new(9).unwrap(),
            ..scope()
        },
        Scope {
            actor: ActorId::new(9).unwrap(),
            ..scope()
        },
        Scope {
            space: SpaceId::new(9).unwrap(),
            ..scope()
        },
        Scope {
            file: NodeId::new(9).unwrap(),
            ..scope()
        },
    ] {
        let mut slot = ReportSlot::new(other);
        assert_eq!(
            slot.preview(snapshot(), CSV, import()).err(),
            Some(Refusal::WrongScope)
        );
        let report = preview.prepare(layout()).unwrap();
        let approval = report.review().clone();
        let live = Source {
            scope: other,
            ..snapshot()
        };
        assert_eq!(
            slot.publish(&live, &approval, report),
            Err(Refusal::WrongScope)
        );
        assert!(slot.current().is_none());
    }
}

#[test]
fn failed_render_stale_source_changed_review_and_racing_approval_keep_prior_report() {
    let mut slot = ReportSlot::new(scope());
    let initial = preview(&slot);
    let report = initial.prepare(layout()).unwrap();
    let prior = report.pdf().to_vec();
    let approval = report.review().clone();
    slot.publish(&snapshot(), &approval, report).unwrap();

    let competing = initial.prepare(layout()).unwrap();
    assert_eq!(
        slot.publish(&snapshot(), &approval, competing),
        Err(Refusal::ReportChanged)
    );
    let next = preview(&slot);
    let clipped = Layout {
        header_template: "W".repeat(100),
        ..layout()
    };
    assert_eq!(next.prepare(clipped).err(), Some(Refusal::RenderFailed));
    let changed = Layout {
        header_template: "New".into(),
        ..layout()
    };
    let staged = next.prepare(changed.clone()).unwrap();
    let approved = staged.review().clone();
    for live in [
        Source {
            version: VersionId::new(72).unwrap(),
            ..snapshot()
        },
        Source {
            csv_sha256: Digest([0; 32]),
            ..snapshot()
        },
        Source {
            hidden_rows: vec![2, 3],
            ..snapshot()
        },
    ] {
        let candidate = next.prepare(changed.clone()).unwrap();
        assert_eq!(
            slot.publish(&live, &approved, candidate),
            Err(Refusal::SourceMismatch)
        );
    }
    let mut forged = approved.clone();
    forged.pdf_sha256 = approval.pdf_sha256;
    assert_eq!(
        slot.publish(&snapshot(), &forged, staged),
        Err(Refusal::ApprovalMismatch)
    );
    let mut altered = approved.clone();
    altered.import.columns.clear();
    let candidate = next.prepare(changed.clone()).unwrap();
    assert_eq!(
        slot.publish(&snapshot(), &altered, candidate),
        Err(Refusal::ApprovalMismatch)
    );
    let current = slot.current().unwrap();
    assert_eq!(current.review(), &approval);
    assert_eq!(current.pdf(), prior);
    slot.publish(&snapshot(), &approved, next.prepare(changed).unwrap())
        .unwrap();
    assert_eq!(slot.current().unwrap().review(), &approved);
}
