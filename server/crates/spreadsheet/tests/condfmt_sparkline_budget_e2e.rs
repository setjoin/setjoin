//! Exercise worksheet formatting and render budgets against an in-memory XLSX report.

mod support;

use setjoin_spreadsheet::conditional_format::{
    Evaluator, RangeRule, RangeRuleKind, MAX_CF_RULES_PER_SHEET, MAX_RANGE_CELLS,
};
use setjoin_spreadsheet::shared_strings_budget_cap::{
    Error as StringError, SharedStringsBudgetCap, SharedStringsUsage,
};
use setjoin_spreadsheet::sparkline_budget_guard::{
    validate_sparkline_groups, SparklineBudget, SparklineGroup, MAX_REFERENCED_CELLS,
};
use setjoin_spreadsheet::sparkline_data_plan::{
    plan_sparkline, EmptyCellMode, SparklineKind, SparklinePoint, MAX_POINTS_PER_GROUP,
    MAX_POINTS_PER_SPARKLINE,
};
use setjoin_spreadsheet::{
    CellValue, CfRuleKind, CfStyle, ConditionalFormatRule, Error, Result, Rgb, Workbook,
};
use support::{a1, replace_part, xlsx_entries};

const STRINGS: &str = "xl/sharedStrings.xml";

fn report() -> Result<Workbook> {
    let mut book = Workbook::with_sheet_name("Daily data")?;
    book.add_sheet("Summary")?;
    book.set_cell_value(0, a1("A1"), CellValue::Number(2.0))?;
    book.set_cell_value(0, a1("A2"), CellValue::Number(4.0))?;
    book.set_formula(0, a1("A3"), "=A1+A2")?;
    for (cell, label) in [("B1", "Hold"), ("B2", "R&D\u{2713}"), ("B3", "Hold")] {
        book.set_cell_value(0, a1(cell), CellValue::Text(label.into()))?;
    }
    book.add_conditional_format(
        0,
        ConditionalFormatRule::new(
            vec![(a1("A1"), a1("A3"))],
            1,
            true,
            CfRuleKind::Expression {
                formula: r#"=B1="Hold""#.into(),
            },
            CfStyle {
                bold: Some(true),
                ..CfStyle::default()
            },
        ),
    )?;
    Ok(book)
}

fn data_bar(end: &str) -> RangeRule {
    RangeRule {
        range: (a1("A1"), a1(end)),
        priority: 2,
        stop_if_true: false,
        kind: RangeRuleKind::DataBar {
            color: Rgb::new(0, 100, 200),
            bounds: None,
        },
        style: CfStyle::default(),
    }
}

#[test]
fn shared_labels_control_bars_without_removing_sparkline_points_after_reopen() -> Result<()> {
    let bytes = report()?.to_bytes()?;
    let entries = xlsx_entries(&bytes);
    let xml = std::str::from_utf8(&entries[STRINGS]).expect("UTF-8 shared strings");
    // The repeated label occupies one slot. The ampersand costs one decoded byte.
    let cap = SharedStringsBudgetCap {
        max_items: 2,
        max_string_bytes: 6,
        max_total_bytes: 10,
        ..SharedStringsBudgetCap::default()
    };
    assert_eq!(
        cap.validate(xml),
        Ok(SharedStringsUsage {
            count: Some(3),
            items: 2,
            rich_runs: 0,
            utf8_bytes: 10,
        })
    );
    for (strict, error) in [
        (
            SharedStringsBudgetCap {
                max_items: 1,
                ..cap
            },
            StringError::ItemLimit,
        ),
        (
            SharedStringsBudgetCap {
                max_string_bytes: 5,
                ..cap
            },
            StringError::StringLimit,
        ),
        (
            SharedStringsBudgetCap {
                max_total_bytes: 9,
                ..cap
            },
            StringError::TotalBytes,
        ),
    ] {
        assert_eq!(strict.validate(xml), Err(error));
    }

    let book = Workbook::from_bytes(&bytes)?;
    let group = SparklineGroup {
        sheet: 1,
        sources: &["'Daily data'!$A$1:$A$3"],
        date_axis: None,
        colors: &["0064C8"],
        axis: None,
    };
    let budget = validate_sparkline_groups(&book, &[group])?;
    assert_eq!(
        budget,
        SparklineBudget {
            groups: 1,
            series: 1,
            referenced_cells: 3
        }
    );

    let bars = [data_bar("A3")];
    let mut evaluator = Evaluator::new(&book, 0, &bars)?;
    for cell in ["A1", "A3"] {
        let held = evaluator.evaluate(a1(cell))?;
        assert_eq!(held.stopped_at_rule, Some(1));
        assert_eq!(held.resolved_style.bold, Some(true));
        assert_eq!(held.data_bar, None);
    }
    let middle = evaluator.evaluate(a1("A2"))?;
    assert_eq!(middle.stopped_at_rule, None);
    assert_eq!(middle.data_bar.map(|bar| bar.ratio), Some(0.5));

    let values = [
        book.evaluate_cell(0, a1("A1"))?,
        book.evaluate_cell(0, a1("A2"))?,
        book.evaluate_cell(0, a1("A3"))?,
    ];
    let line = plan_sparkline(SparklineKind::Line, EmptyCellMode::Gap, &values)?;
    assert_eq!(line.points.len(), budget.referenced_cells);
    assert_eq!(line.points, [2.0, 4.0, 6.0].map(SparklinePoint::Number));
    Ok(())
}

#[test]
fn stored_and_extra_rules_share_a_cap_and_identical_ranges_count_once() -> Result<()> {
    let book = Workbook::from_bytes(&report()?.to_bytes()?)?;
    let full = data_bar(&format!("A{MAX_RANGE_CELLS}"));
    let mut rules = vec![full.clone(); MAX_CF_RULES_PER_SHEET - 1];
    // Construction checks the entire rectangle, including blanks, without scanning it.
    Evaluator::new(&book, 0, &rules)?;
    rules.push(full);
    assert!(matches!(
        Evaluator::new(&book, 0, &rules),
        Err(Error::LimitExceeded(reason)) if reason == "too many conditional formatting rules"
    ));
    // A distinct one-cell rectangle costs another position even inside the first.
    rules.truncate(1);
    rules.push(data_bar("A1"));
    assert!(matches!(
        Evaluator::new(&book, 0, &rules),
        Err(Error::LimitExceeded(reason)) if reason == "conditional format range cells"
    ));
    assert_eq!(book.conditional_formats(0).len(), 1);
    Ok(())
}

#[test]
fn shared_dates_and_repeated_sources_consume_the_full_workbook_budget() -> Result<()> {
    let book = Workbook::new();
    // Each of two identical series pays for both the values and the date axis.
    let rows = MAX_POINTS_PER_GROUP / 4;
    let source = format!("A1:A{rows}");
    let dates = format!("B1:B{rows}");
    let group = SparklineGroup {
        sheet: 0,
        sources: &[&source, &source],
        date_axis: Some(&dates),
        colors: &[],
        axis: None,
    };
    let mut groups = vec![group; MAX_REFERENCED_CELLS / MAX_POINTS_PER_GROUP];
    let budget = validate_sparkline_groups(&book, &groups)?;
    assert_eq!(budget.referenced_cells, MAX_REFERENCED_CELLS);
    assert_eq!(budget.series, groups.len() * 2);
    groups.push(SparklineGroup {
        sources: &["A1"],
        date_axis: None,
        ..group
    });
    assert!(matches!(
        validate_sparkline_groups(&book, &groups),
        Err(Error::LimitExceeded(reason)) if reason == "sparkline workbook positions"
    ));
    let full = format!("A1:A{MAX_POINTS_PER_SPARKLINE}");
    let pair = SparklineGroup {
        sources: &[&full, &full],
        date_axis: None,
        ..group
    };
    assert_eq!(
        validate_sparkline_groups(&book, &[pair])?.referenced_cells,
        MAX_POINTS_PER_GROUP
    );
    let extra = SparklineGroup {
        sources: &[&full, &full, "A1"],
        ..pair
    };
    assert!(matches!(
        validate_sparkline_groups(&book, &[extra]),
        Err(Error::LimitExceeded(reason)) if reason == "sparkline group positions"
    ));
    let over = format!("A1:A{}", MAX_POINTS_PER_SPARKLINE + 1);
    let long = SparklineGroup {
        sources: &[&over],
        ..pair
    };
    assert!(matches!(
        validate_sparkline_groups(&book, &[long]),
        Err(Error::LimitExceeded(reason)) if reason == "sparkline source positions"
    ));
    Ok(())
}

#[test]
fn rich_runs_are_budgeted_even_when_the_editor_refuses_the_package() -> Result<()> {
    let xml = concat!(
        r#"<sst xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" count="3" uniqueCount="2">"#,
        "<si><r><t>Ho</t></r><r><t>ld</t></r></si>",
        "<si><r><t>R&amp;D&#x2713;</t></r></si></sst>"
    );
    let cap = SharedStringsBudgetCap {
        max_runs_per_item: 2,
        max_total_runs: 3,
        ..SharedStringsBudgetCap::default()
    };
    assert_eq!(cap.validate(xml).map(|usage| usage.rich_runs), Ok(3));
    for strict in [
        SharedStringsBudgetCap {
            max_runs_per_item: 1,
            ..cap
        },
        SharedStringsBudgetCap {
            max_total_runs: 2,
            ..cap
        },
    ] {
        assert_eq!(strict.validate(xml), Err(StringError::RunLimit));
    }
    let bytes = replace_part(&report()?.to_bytes()?, STRINGS, xml.as_bytes());
    assert!(matches!(
        Workbook::from_bytes(&bytes),
        Err(Error::Unsupported(_))
    ));
    Ok(())
}
