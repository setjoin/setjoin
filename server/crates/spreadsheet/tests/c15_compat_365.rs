//! Synthetic Setjoin observations only. No native Excel or live services.
#![forbid(unsafe_code)]

mod support;

use std::collections::BTreeSet;

use setjoin_spreadsheet::compat_365::{load, Catalog, Classification::*, LTSC_2024, MICROSOFT_365};
use setjoin_spreadsheet::{CellAddr, CellValue, Result, Workbook};
use support::a1;
use CellValue::{Boolean, Number as N};

fn text(s: &str) -> CellValue {
    CellValue::Text(s.into())
}

fn error(s: &str) -> CellValue {
    CellValue::Error(s.into())
}

#[test]
fn named_targets_do_not_fall_back_or_infer_aliases() {
    assert_eq!(load("Excel LTSC 2024 Windows 2408"), Some(&LTSC_2024));
    assert_eq!(
        load("Excel Microsoft 365 Windows Current Channel 2508 (19127.20264)"),
        Some(&MICROSOFT_365)
    );
    for unknown in ["", "latest", "365", "Insider", "19127.20265"] {
        assert_eq!(load(unknown), None);
    }

    let mut formulas = BTreeSet::new();
    for catalog in [&LTSC_2024, &MICROSOFT_365] {
        let mut names = BTreeSet::new();
        for row in catalog.entries {
            assert!(!row.requires.license.is_empty());
            assert!(!row.requires.availability.is_empty());
            assert!(!row.boundary.is_empty());
            assert!(formulas.insert(row.formula_sha256()), "{}", row.name);
            for name in std::iter::once(row.name).chain(row.aliases.iter().copied()) {
                assert!(names.insert(name.to_ascii_uppercase()));
                assert_eq!(catalog.lookup(&name.to_ascii_lowercase()), Some(row));
            }
        }
        for unknown in [
            "_xlfn._xlfn.REGEXTEST",
            "_xlfn._xlws.REGEXTEST",
            "_xlfn.LEN",
            "_xlpm.LAMBDA",
            "TRIMRANGE()",
            "UNKNOWN",
        ] {
            assert_eq!(catalog.lookup(unknown), None);
        }
    }
    let filter = LTSC_2024.lookup("FILTER").unwrap();
    assert_eq!(LTSC_2024.lookup("_xlfn._xlws.filter"), Some(filter));
    assert_eq!(MICROSOFT_365.lookup("MAP"), None);
}

#[test]
fn delta_categories_and_service_requirements_are_explicit() {
    let names = |class| {
        MICROSOFT_365
            .by_class(class)
            .map(|row| row.name)
            .collect::<Vec<_>>()
    };
    assert_eq!(
        names(AddedIn365),
        [
            "TRIMRANGE",
            "GROUPBY",
            "PIVOTBY",
            "PERCENTOF",
            "REGEXTEST",
            "REGEXEXTRACT",
            "REGEXREPLACE",
            "DETECTLANGUAGE",
            "TRANSLATE",
            "STOCKHISTORY",
        ]
    );
    assert_eq!(
        names(ChangedBehavior),
        ["XLOOKUP", "XMATCH", "LEN", "MID", "FIND", "SEARCH", "REPLACE"]
    );
    assert_eq!(names(PreviewOnly), ["FORMATNUMBER"]);
    assert!(names(LtscBaseline).is_empty());

    for row in MICROSOFT_365.entries {
        let baseline = LTSC_2024.lookup(row.name);
        assert_eq!(baseline.is_some(), row.class == ChangedBehavior);
        match row.name {
            "TRANSLATE" | "DETECTLANGUAGE" => {
                assert!(row.requires.service.unwrap().contains("Translator"));
            }
            "STOCKHISTORY" => {
                assert!(row.requires.service.unwrap().contains("stock"));
                assert!(row.requires.license.contains("financial"));
            }
            "FORMATNUMBER" => assert!(row.requires.availability.contains("Insider")),
            _ => assert_eq!(row.requires.service, None),
        }
    }
}

fn sample(formula: &str) -> Result<Workbook> {
    let mut book = Workbook::new();
    book.set_cell_value(0, a1("A1"), N(2.))?;
    book.set_cell_value(0, a1("A2"), N(4.))?;
    book.set_formula(0, a1("D1"), formula)?;
    book.recalculate()?;
    Ok(book)
}

fn check_grid(book: &Workbook, formula: &str, cols: usize, values: &[CellValue]) -> Result<()> {
    let shape = book
        .spill_range(0, a1("D1"))
        .map(|r| (r.rows as usize, r.cols as usize));
    let expected = (values.len() > 1).then_some((values.len() / cols, cols));
    assert_eq!(shape, expected, "{formula}");
    for (i, value) in values.iter().enumerate() {
        let addr = CellAddr::new(1 + (i / cols) as u32, 4 + (i % cols) as u32)?;
        let actual = book.effective_value(0, addr);
        assert_eq!(actual, Some(value), "{formula} at {addr}");
    }
    Ok(())
}

fn check_samples(catalog: &Catalog, cases: &[(&str, usize, &[CellValue])]) -> Result<()> {
    assert_eq!(catalog.entries.len(), cases.len());
    for (row, &(name, cols, values)) in catalog.entries.iter().zip(cases) {
        assert_eq!(row.name, name);
        check_grid(&sample(row.formula)?, row.formula, cols, values)?;
        for &alias in row.aliases {
            let formula = row.formula.replacen(name, alias, 1);
            check_grid(&sample(&formula)?, &formula, cols, values)?;
        }
    }
    Ok(())
}

#[test]
fn frozen_ltsc_controls_have_their_own_results() -> Result<()> {
    for row in LTSC_2024.entries {
        assert_eq!(row.class, LtscBaseline);
        assert_eq!(row.requires.service, None);
        assert_eq!(row.requires.license, "Office LTSC 2024");
    }
    check_samples(
        &LTSC_2024,
        &[
            ("FIELDVALUE", 1, &[error("#FIELD!")]),
            ("SEQUENCE", 1, &[N(1.), N(2.)]),
            ("FILTER", 1, &[N(2.), N(4.)]),
            ("SORT", 1, &[N(4.), N(2.)]),
            ("UNIQUE", 1, &[N(2.), N(4.)]),
            ("TAKE", 1, &[N(4.)]),
            ("HSTACK", 2, &[N(2.), N(2.), N(4.), error("#N/A")]),
            ("VSTACK", 1, &[N(4.), N(2.)]),
            ("LET", 1, &[N(4.)]),
            ("LAMBDA", 1, &[N(3.)]),
            ("MAP", 1, &[N(3.), N(5.)]),
            ("BYROW", 1, &[N(2.), N(4.)]),
            ("TEXTBEFORE", 1, &[text("a")]),
            ("TEXTAFTER", 1, &[text("b")]),
            ("TEXTSPLIT", 2, &[text("a"), text("b")]),
            ("XLOOKUP", 1, &[N(4.)]),
            ("XMATCH", 1, &[N(2.)]),
            ("LEN", 1, &[N(2.)]),
            ("MID", 1, &[text("b")]),
            ("FIND", 1, &[N(2.)]),
            ("SEARCH", 1, &[N(2.)]),
            ("REPLACE", 1, &[text("ax")]),
        ],
    )
}

#[test]
fn delta_samples_preserve_local_types_spills_and_refusals() -> Result<()> {
    check_samples(
        &MICROSOFT_365,
        &[
            ("TRIMRANGE", 1, &[N(2.), N(4.)]),
            ("GROUPBY", 2, &[N(2.), N(2.), N(4.), N(4.)]),
            (
                "PIVOTBY",
                3,
                &[
                    text(""),
                    N(2.),
                    N(4.),
                    N(2.),
                    N(2.),
                    text(""),
                    N(4.),
                    text(""),
                    N(4.),
                ],
            ),
            ("PERCENTOF", 1, &[N(0.5)]),
            ("REGEXTEST", 1, &[Boolean(true)]),
            ("REGEXEXTRACT", 2, &[text("1"), text("2")]),
            ("REGEXREPLACE", 1, &[text("1a")]),
            ("DETECTLANGUAGE", 1, &[error("#BLOCKED!")]),
            ("TRANSLATE", 1, &[error("#BLOCKED!")]),
            ("STOCKHISTORY", 1, &[error("#BLOCKED!")]),
            ("XLOOKUP", 1, &[error("#VALUE!")]),
            ("XMATCH", 1, &[error("#VALUE!")]),
            ("LEN", 1, &[N(2.)]),
            ("MID", 1, &[error("#VALUE!")]),
            ("FIND", 1, &[N(3.)]),
            ("SEARCH", 1, &[N(3.)]),
            ("REPLACE", 1, &[text("yx")]),
            ("FORMATNUMBER", 1, &[text("2.0")]),
        ],
    )
}

#[test]
fn source_edits_are_isolated_across_calculation_and_reopen() -> Result<()> {
    let control = LTSC_2024.lookup("SEQUENCE").unwrap();
    let delta = MICROSOFT_365.lookup("TRIMRANGE").unwrap();
    let baseline = sample(control.formula)?;
    let mut book = sample(delta.formula)?;
    book.set_cell_value(0, a1("A3"), N(0.))?;
    book.recalculate_incremental()?;
    let expanded = [N(2.), N(4.), N(0.)];
    check_grid(&book, delta.formula, 1, &expanded)?;
    book.recalculate()?;
    check_grid(&book, delta.formula, 1, &expanded)?;
    let mut reopened = Workbook::from_bytes(&book.to_bytes()?)?;
    reopened.recalculate()?;
    check_grid(&reopened, delta.formula, 1, &expanded)?;
    check_grid(&baseline, control.formula, 1, &[N(1.), N(2.)])
}

#[test]
fn syntax_limits_empty_arrays_and_missing_permissions_stay_distinct() -> Result<()> {
    for (formula, expected) in [
        ("TRIMRANGE(A3:A4)", "#CALC!"),
        ("PERCENTOF(1,0)", "#DIV/0!"),
        ("MAP(A1:A2,LAMBDA(x,{1,2}))", "#CALC!"),
        (r#"REGEXTEST("a","(?=a)")"#, "#VALUE!"),
        (r#"REGEXEXTRACT("a","z")"#, "#N/A"),
        (r#"FORMATNUMBER(1,"0.0","de-DE")"#, "#VALUE!"),
        (r#"DETECTLANGUAGE("")"#, "#VALUE!"),
        (r#"TRANSLATE("hello")"#, "#BLOCKED!"),
    ] {
        check_grid(&sample(formula)?, formula, 1, &[error(expected)])?;
    }
    Ok(())
}
