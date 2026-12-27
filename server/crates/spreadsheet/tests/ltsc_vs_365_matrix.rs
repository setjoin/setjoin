//! Compare recorded LTSC probes with the C15 catalogs and local XLSX behavior.
#![forbid(unsafe_code)]

mod support;

use setjoin_spreadsheet::compat_365::{
    Classification::{AddedIn365, LtscBaseline},
    LTSC_2024, MICROSOFT_365,
};
use setjoin_spreadsheet::ltsc_2024_oracle::{BASELINE, NAME_ERRORS, SPECIAL_ERRORS};
use setjoin_spreadsheet::{CellAddr, CellValue, Result, Workbook};
use support::a1;
use CellValue::{Boolean, Error, Number as N, Text};

fn check_grid(book: &Workbook, formula: &str, cols: usize, values: &[CellValue]) -> Result<()> {
    let spill = book
        .spill_range(0, a1("D1"))
        .map(|r| (r.rows as usize, r.cols as usize));
    let expected = (values.len() > 1).then_some((values.len() / cols, cols));
    assert_eq!(spill, expected, "{formula}");
    for (i, value) in values.iter().enumerate() {
        let addr = CellAddr::new(1 + (i / cols) as u32, 4 + (i % cols) as u32)?;
        assert_eq!(
            book.effective_value(0, addr),
            Some(value),
            "{formula} at {addr}"
        );
    }
    Ok(())
}

fn round_trip(formula: &str, cols: usize, values: &[CellValue]) -> Result<()> {
    let mut book = Workbook::new();
    book.set_cell_value(0, a1("A1"), N(2.0))?;
    book.set_cell_value(0, a1("A2"), N(4.0))?;
    book.set_formula(0, a1("D1"), formula)?;
    book.recalculate()?;
    check_grid(&book, formula, cols, values)?;

    let mut reopened = Workbook::from_bytes(&book.to_bytes()?)?;
    let anchor = reopened.cell(0, a1("D1")).expect("missing formula anchor");
    assert_eq!(anchor.formula.as_deref(), Some(formula));
    // Extended errors can be omitted from XLSX caches. Rebuild the whole grid.
    reopened.recalculate()?;
    check_grid(&reopened, formula, cols, values)
}

#[test]
fn ltsc_name_errors_split_between_365_additions_and_unlisted_names() -> Result<()> {
    let blank = Text(String::new());
    let blocked = [Error("#BLOCKED!".into())];
    let additions: &[(&str, usize, &[CellValue])] = &[
        ("GROUPBY", 2, &[N(2.), N(2.), N(4.), N(4.)]),
        (
            "PIVOTBY",
            3,
            &[
                blank.clone(),
                N(2.),
                N(4.),
                N(2.),
                N(2.),
                blank.clone(),
                N(4.),
                blank,
                N(4.),
            ],
        ),
        ("PERCENTOF", 1, &[N(0.5)]),
        ("TRIMRANGE", 1, &[N(2.), N(4.)]),
        ("REGEXTEST", 1, &[Boolean(true)]),
        ("REGEXEXTRACT", 2, &[Text("1".into()), Text("2".into())]),
        ("REGEXREPLACE", 1, &[Text("1a".into())]),
        ("TRANSLATE", 1, &blocked),
        ("DETECTLANGUAGE", 1, &blocked),
    ];
    let unlisted = ["COPILOT", "PYTHON"];
    assert_eq!(NAME_ERRORS.len(), additions.len() + unlisted.len());
    for &(name, cols, values) in additions {
        assert!(NAME_ERRORS.contains(&name), "{name}");
        assert_eq!(LTSC_2024.lookup(name), None, "{name}");
        let row = MICROSOFT_365.lookup(name).expect(name);
        assert_eq!(row.class, AddedIn365, "{name}");
        round_trip(row.formula, cols, values)?;
    }
    for name in unlisted {
        assert!(NAME_ERRORS.contains(&name), "{name}");
        assert_eq!(LTSC_2024.lookup(name), None, "{name}");
        assert_eq!(MICROSOFT_365.lookup(name), None, "{name}");
        round_trip(&format!("{name}(A1)"), 1, &[Error("#NAME?".into())])?;
    }
    Ok(())
}

#[test]
fn recognized_ltsc_errors_keep_their_distinct_offline_results() -> Result<()> {
    for (name, observation) in [
        ("STOCKHISTORY", "cloud blocked error"),
        ("IMAGE", "#BUSY!"),
        ("FIELDVALUE", "#FIELD!"),
    ] {
        assert!(SPECIAL_ERRORS.contains(&(name, observation)), "{name}");
        assert!(
            !BASELINE.contains(&name) && !NAME_ERRORS.contains(&name),
            "{name}"
        );
    }

    let stock = MICROSOFT_365.lookup("STOCKHISTORY").unwrap();
    assert_eq!(stock.class, AddedIn365);
    assert_eq!(LTSC_2024.lookup("STOCKHISTORY"), None);
    round_trip(stock.formula, 1, &[Error("#BLOCKED!".into())])?;

    assert_eq!(LTSC_2024.lookup("IMAGE"), None);
    assert_eq!(MICROSOFT_365.lookup("IMAGE"), None);
    round_trip(
        r#"IMAGE("https://example.org/item.png")"#,
        1,
        &[Error("#BLOCKED!".into())],
    )?;

    let field = LTSC_2024.lookup("FIELDVALUE").unwrap();
    assert_eq!(field.class, LtscBaseline);
    assert_eq!(MICROSOFT_365.lookup("FIELDVALUE"), None);
    round_trip(field.formula, 1, &[Error("#FIELD!".into())])
}
