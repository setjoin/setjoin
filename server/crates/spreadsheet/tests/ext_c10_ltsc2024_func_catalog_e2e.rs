//! C10 (#995). Check the recorded LTSC sample and local worksheet behavior.
//! These synthetic inputs establish neither full Excel coverage nor native parity.

use std::collections::BTreeSet;

use setjoin_spreadsheet::{
    calculation_guard::{
        lookup, preflight, Access, CallCounts, Compatibility, Refusal, Request, Scope,
        Status::{Partial, Unsupported, Unverified, Verified},
    },
    compat_365::{
        load,
        Classification::{AddedIn365, LtscBaseline},
        LTSC_2024, MICROSOFT_365,
    },
    is_supported_error,
    ltsc_2024_oracle::{BASELINE, LTSC_2024_VERIFIED_BUILD, NAME_ERRORS, SPECIAL_ERRORS},
    sheet_protection_policy::ServerAcl,
    CalcMode, CellAddr, CellValue,
    CellValue::{Boolean, Number, Text},
    IterationSettings, Result, Workbook,
};

fn error(literal: &str) -> CellValue {
    CellValue::Error(literal.into())
}

fn function(formula: &str) -> &str {
    formula.split_once('(').expect("worksheet call").0
}

// The anchor is checked separately. These are the row-major followers for
// the successful LTSC probes, including their registered OOXML spellings.
fn check_baseline_spill(book: &Workbook, anchor: CellAddr, formula: &str) {
    let spelling = function(formula);
    let name = LTSC_2024.lookup(spelling).map_or(spelling, |row| row.name);
    if !BASELINE.contains(&name) {
        return;
    }
    let spill = book.spill_range(0, anchor);
    let (rows, cols, followers) = match name {
        "SORT" | "SORTBY" | "VSTACK" => (2, 1, vec![Number(2.0)]),
        "UNIQUE" | "BYROW" | "TOCOL" => (2, 1, vec![Number(4.0)]),
        "SEQUENCE" => (2, 1, vec![Number(8.0)]),
        "MAP" => (2, 1, vec![Number(5.0)]),
        "SCAN" => (2, 1, vec![Number(11.0)]),
        "MAKEARRAY" => (2, 2, vec![Number(12.0), Number(21.0), Number(22.0)]),
        "HSTACK" => (1, 2, vec![Number(2.0)]),
        "TOROW" | "WRAPROWS" | "WRAPCOLS" => (1, 2, vec![Number(4.0)]),
        "EXPAND" => (2, 2, vec![Number(0.0), Number(4.0), Number(0.0)]),
        "TEXTSPLIT" => (1, 2, vec![Text("b".into())]),
        _ => {
            if let Some(range) = spill {
                assert_eq!((range.rows, range.cols), (1, 1), "{formula}");
            }
            return;
        }
    };
    let range = spill.expect(formula);
    assert_eq!((range.rows, range.cols), (rows, cols), "{formula}");
    let cells = range.ghost_cells();
    assert_eq!(cells.len(), followers.len(), "{formula}");
    for (addr, expected) in cells.into_iter().zip(&followers) {
        assert_eq!(book.spill_anchor_of(0, addr), Some(anchor), "{formula}");
        assert_eq!(
            book.effective_value(0, addr),
            Some(expected),
            "{formula} at {addr}"
        );
    }
}

// A1:A2 contains 2 and 4. Leave room below each anchor for array results.
fn check_anchors(cases: &[(String, CellValue)]) -> Result<()> {
    let mut book = Workbook::new();
    book.set_cell_value(0, CellAddr::new(1, 1)?, Number(2.0))?;
    book.set_cell_value(0, CellAddr::new(2, 1)?, Number(4.0))?;
    let anchor = |i: usize| CellAddr::new(1 + 4 * i as u32, 4);
    for (i, (formula, _)) in cases.iter().enumerate() {
        book.set_formula(0, anchor(i)?, formula)?;
    }
    for pass in 0..2 {
        if pass == 1 {
            book = Workbook::from_bytes(&book.to_bytes()?)?;
        }
        let report = book.recalculate()?;
        assert!(!report.has_cycles());
        assert_eq!(report.recalculated, cases.len());
        for (i, (formula, expected)) in cases.iter().enumerate() {
            let addr = anchor(i)?;
            let cell = book.cell(0, addr).expect("formula anchor");
            assert_eq!(cell.formula.as_deref(), Some(formula.as_str()));
            // Only the four financial observations have six-decimal precision.
            let actual = match (function(formula), cell.cached.as_ref().expect(formula)) {
                ("XIRR" | "RATE" | "NPV" | "IRR", Number(n)) => Number((n * 1e6).round() / 1e6),
                (_, value) => value.clone(),
            };
            assert_eq!(&actual, expected, "pass {pass}, {formula}");
            check_baseline_spill(&book, addr, formula);
        }
    }
    Ok(())
}

#[test]
fn every_successful_probe_dispatches_and_recalculates_after_reopen() -> Result<()> {
    assert_eq!(LTSC_2024_VERIFIED_BUILD, "16.0.17932");
    let probes = [
        ("XLOOKUP(4,A1:A2,A1:A2)", Number(4.0)),
        ("XMATCH(4,A1:A2)", Number(2.0)),
        ("FILTER(A1:A2,A1:A2>2)", Number(4.0)),
        ("SORT(A1:A2,1,-1)", Number(4.0)),
        ("SORTBY(A1:A2,A1:A2,-1)", Number(4.0)),
        ("UNIQUE(A1:A2)", Number(2.0)),
        ("SEQUENCE(2,1,7)", Number(7.0)),
        ("RANDARRAY(1,1,7,7,TRUE)", Number(7.0)),
        ("LET(x,A1,x+x)", Number(4.0)),
        ("LAMBDA(x,x+1)(A1)", Number(3.0)),
        ("MAP(A1:A2,LAMBDA(x,x+1))", Number(3.0)),
        ("REDUCE(0,A1:A2,LAMBDA(acc,v,acc+v))", Number(6.0)),
        ("SCAN(5,A1:A2,LAMBDA(acc,v,acc+v))", Number(7.0)),
        ("MAKEARRAY(2,2,LAMBDA(r,c,r*10+c))", Number(11.0)),
        ("BYROW(A1:A2,LAMBDA(x,SUM(x)))", Number(2.0)),
        ("BYCOL(A1:A2,LAMBDA(x,SUM(x)))", Number(6.0)),
        ("VSTACK(A2,A1)", Number(4.0)),
        ("HSTACK(A2,A1)", Number(4.0)),
        ("TOCOL({2,4})", Number(2.0)),
        ("TOROW(A1:A2)", Number(2.0)),
        ("WRAPROWS(A1:A2,2)", Number(2.0)),
        ("WRAPCOLS(A1:A2,1)", Number(2.0)),
        ("TAKE(A1:A2,-1)", Number(4.0)),
        ("CHOOSEROWS(A1:A2,2)", Number(4.0)),
        ("CHOOSECOLS({2,4},2)", Number(4.0)),
        ("EXPAND(A1:A2,2,2,0)", Number(2.0)),
        (r#"TEXTBEFORE("a:b",":")"#, Text("a".into())),
        (r#"TEXTAFTER("a:b",":")"#, Text("b".into())),
        (r#"TEXTSPLIT("a:b",":")"#, Text("a".into())),
        ("VALUETOTEXT(FALSE)", Text("FALSE".into())),
        ("ARRAYTOTEXT({2,4})", Text("2, 4".into())),
        ("IFS(FALSE,1,TRUE,2)", Number(2.0)),
        ("SWITCH(A1,2,4,0)", Number(4.0)),
        (r#"CONCAT("a","b")"#, Text("ab".into())),
        (r#"TEXTJOIN("-",TRUE,"a","b")"#, Text("a-b".into())),
        ("FORECAST.ETS(4,{1,2,3},{1,2,3})", Number(4.0)),
        ("XIRR({-100,110},{45292,45658})", Number(0.099714)),
        ("RATE(10,-125,1000)", Number(0.042775)),
        ("NPV(10%,100,100)", Number(173.553719)),
        ("IRR({-100,60,60})", Number(0.130662)),
        ("INDEX(A1:A2,2)", Number(4.0)),
        ("MATCH(4,A1:A2,0)", Number(2.0)),
        ("OFFSET(A1,1,0)", Number(4.0)),
        (r#"INDIRECT("A2")"#, Number(4.0)),
    ];
    let mut names = BTreeSet::new();
    let mut cases = Vec::new();
    for (formula, expected) in probes {
        let name = function(formula);
        assert!(names.insert(name) && BASELINE.contains(&name), "{name}");
        let entry = lookup(name);
        assert!(entry.recognized, "{name}");
        assert_eq!(
            (entry.native_probe, entry.parity),
            (Verified, Partial),
            "{name}"
        );
        cases.push((formula.to_owned(), expected.clone()));
        if let Some(control) = LTSC_2024.lookup(name) {
            for &alias in control.aliases {
                let spelling = alias.to_ascii_lowercase();
                assert_eq!(lookup(&spelling), entry, "{alias}");
                cases.push((formula.replacen(name, &spelling, 1), expected.clone()));
            }
        }
    }
    assert_eq!(names.len(), BASELINE.len());
    check_anchors(&cases)
}

#[test]
fn ltsc_controls_have_exact_aliases_and_exclude_additions_and_previews() {
    let catalog = load("Excel LTSC 2024 Windows 2408").expect("LTSC target");
    assert_eq!(load(LTSC_2024_VERIFIED_BUILD), None);
    let controls = [
        "FIELDVALUE",
        "SEQUENCE",
        "FILTER",
        "SORT",
        "UNIQUE",
        "TAKE",
        "HSTACK",
        "VSTACK",
        "LET",
        "LAMBDA",
        "MAP",
        "BYROW",
        "TEXTBEFORE",
        "TEXTAFTER",
        "TEXTSPLIT",
        "XLOOKUP",
        "XMATCH",
        "LEN",
        "MID",
        "FIND",
        "SEARCH",
        "REPLACE",
    ];
    assert_eq!(catalog.entries.len(), controls.len());
    for name in controls {
        let row = catalog.lookup(&name.to_ascii_lowercase()).expect(name);
        assert_eq!(row.name, name);
        assert_eq!(row.class, LtscBaseline);
        assert!(lookup(name).recognized, "{name}");
        let aliases = match name {
            "LEN" | "MID" | "FIND" | "SEARCH" | "REPLACE" => vec![],
            "FILTER" | "SORT" => vec![format!("_xlfn.{name}"), format!("_xlfn._xlws.{name}")],
            _ => vec![format!("_xlfn.{name}")],
        };
        assert_eq!(row.aliases.len(), aliases.len(), "{name}");
        for alias in aliases {
            assert_eq!(catalog.lookup(&alias), Some(row), "{alias}");
            assert_eq!(lookup(&alias), lookup(name), "{alias}");
        }
    }
    for name in NAME_ERRORS
        .iter()
        .copied()
        .chain(["STOCKHISTORY", "FORMATNUMBER"])
    {
        assert_eq!(catalog.lookup(name), None);
        assert_eq!(catalog.lookup(&format!("_xlfn.{name}")), None);
    }
    for invalid in [
        "",
        " FILTER",
        "FILTER()",
        "FILTERED",
        "_xlws.FILTER",
        "_xlfn._xlws.UNIQUE",
        "_xlfn._xlfn.SORT",
        "_xlfn.PY",
        "_xlfn.COPILOT",
        "_xlpm.LAMBDA",
        "FORECASTETS",
        "FILTER\0",
        "ＦILTER",
    ] {
        assert_eq!(catalog.lookup(invalid), None);
        assert_eq!(
            lookup(invalid),
            Compatibility {
                recognized: false,
                native_probe: Unverified,
                parity: Unverified,
            },
            "{invalid:?}"
        );
    }
}

#[test]
fn name_errors_and_special_observations_remain_distinct_from_local_results() -> Result<()> {
    // The delta uses the same A1:A2 fixture. Its PIVOTBY corner is empty text.
    let additions = [
        ("GROUPBY", Number(2.0)),
        ("PIVOTBY", Text(String::new())),
        ("PERCENTOF", Number(0.5)),
        ("TRIMRANGE", Number(2.0)),
        ("REGEXTEST", Boolean(true)),
        ("REGEXEXTRACT", Text("1".into())),
        ("REGEXREPLACE", Text("1a".into())),
        ("TRANSLATE", error("#BLOCKED!")),
        ("DETECTLANGUAGE", error("#BLOCKED!")),
    ];
    let mut cases = Vec::new();
    assert_eq!(NAME_ERRORS.len(), additions.len() + 2);
    for (name, expected) in additions {
        assert!(NAME_ERRORS.contains(&name), "{name}");
        let entry = lookup(name);
        assert!(entry.recognized, "{name}");
        assert_eq!(
            (entry.native_probe, entry.parity),
            (Unsupported, Unsupported),
            "{name}"
        );
        let delta = MICROSOFT_365.lookup(name).expect(name);
        assert_eq!(delta.class, AddedIn365);
        assert_eq!(function(delta.formula), name);
        let alias = format!("_xlfn.{name}");
        assert_eq!(lookup(&alias), entry);
        cases.push((delta.formula.replacen(name, &alias, 1), expected));
    }
    for name in ["COPILOT", "PYTHON"] {
        assert!(NAME_ERRORS.contains(&name), "{name}");
        assert_eq!(
            lookup(name),
            Compatibility {
                recognized: false,
                native_probe: Unsupported,
                parity: Unsupported,
            }
        );
        cases.push((format!("{name}(1)"), error("#NAME?")));
    }
    let special = [
        (
            "FIELDVALUE",
            "#FIELD!",
            r#"_xlfn.FIELDVALUE(A1,"Name")"#,
            "#FIELD!",
        ),
        (
            "IMAGE",
            "#BUSY!",
            r#"IMAGE("https://example.org/item.png")"#,
            "#BLOCKED!",
        ),
        (
            "STOCKHISTORY",
            "cloud blocked error",
            r#"STOCKHISTORY("SYNTH",43000)"#,
            "#BLOCKED!",
        ),
        ("PY", "COM error", "PY(1)", "#NAME?"),
    ];
    assert_eq!(SPECIAL_ERRORS.len(), special.len());
    for (name, observation, formula, local) in special {
        assert!(SPECIAL_ERRORS.contains(&(name, observation)), "{name}");
        let entry = lookup(name);
        assert_eq!(entry.recognized, name != "PY");
        assert_eq!(entry.native_probe, Partial);
        assert_eq!(
            entry.parity,
            if name == "FIELDVALUE" {
                Partial
            } else {
                Unsupported
            }
        );
        assert_eq!(
            is_supported_error(observation),
            matches!(name, "FIELDVALUE" | "IMAGE")
        );
        cases.push((formula.into(), error(local)));
    }
    check_anchors(&cases)
}

#[test]
fn preflight_counts_even_unselected_probes_without_granting_parity() -> Result<()> {
    let mut book = Workbook::new();
    let names = BASELINE
        .iter()
        .chain(NAME_ERRORS)
        .copied()
        .chain(SPECIAL_ERRORS.iter().map(|&(name, _)| name));
    for (i, name) in names.enumerate() {
        let addr = CellAddr::new(i as u32 + 1, 1)?;
        book.set_formula(0, addr, &format!("IF(FALSE,{name}(1),0)"))?;
    }
    let scope = Scope {
        tenant_id: 1,
        owner_id: 2,
        workbook_id: 3,
        generation: 4,
    };
    let access = Access {
        actor_id: scope.owner_id,
        scope,
        acl: ServerAcl {
            read: true,
            edit: true,
        },
    };
    let request = Request {
        scope,
        mode: CalcMode::Manual,
        iteration: IterationSettings::default(),
        targets: &[],
    };
    let plan = preflight(&book, access, request).expect("inspect authored calls");
    assert_eq!(plan.explicit_cells, 59);
    // Each IF is unprobed. FIELDVALUE joins the 44 successful calls as partial.
    assert_eq!(
        plan.calls,
        CallCounts {
            verified: 0,
            partial: 45,
            unsupported: 14,
            unverified: 59,
        }
    );
    book.set_formula(0, CellAddr::new(60, 1)?, "_xlfn.XLOOKUP(")?;
    assert_eq!(
        preflight(&book, access, request),
        Err(Refusal::InvalidFormula)
    );
    Ok(())
}

#[test]
fn legacy_and_dotted_spellings_preserve_signatures_and_errors() -> Result<()> {
    let mut cases = Vec::new();
    for (legacy, modern, expected) in [
        ("STDEV(1,2,3)", "_xlfn.STDEV.S(1,2,3)", Number(1.0)),
        ("VARP(2,4)", "VAR.P(2,4)", Number(1.0)),
        ("STDEV(1)", "STDEV.S(1)", error("#DIV/0!")),
        (
            "PERCENTILE(A1:A2,2)",
            "PERCENTILE.INC(A1:A2,2)",
            error("#NUM!"),
        ),
        (r#"JIS("A")"#, r#"_xlfn.DBCS("A")"#, Text("Ａ".into())),
    ] {
        for formula in [legacy, modern] {
            let entry = lookup(function(formula));
            assert!(entry.recognized, "{formula}");
            assert_eq!((entry.native_probe, entry.parity), (Unverified, Unverified));
            cases.push((formula.to_owned(), expected.clone()));
        }
    }
    cases.push(("NORMSDIST(0,TRUE)".into(), error("#VALUE!")));
    cases.push(("NORM.S.DIST(0,TRUE)".into(), Number(0.5)));
    check_anchors(&cases)
}

#[test]
fn worksheet_error_types_survive_reopen_and_cache_rebuild() -> Result<()> {
    let literals = [
        "#NULL!",
        "#DIV/0!",
        "#VALUE!",
        "#REF!",
        "#NAME?",
        "#NUM!",
        "#N/A",
        "#GETTING_DATA",
        "#SPILL!",
        "#CALC!",
        "#FIELD!",
        "#BLOCKED!",
        "#UNKNOWN!",
        "#CONNECT!",
        "#BUSY!",
    ];
    let mut book = Workbook::new();
    for (row, literal) in (1..).zip(literals) {
        assert!(is_supported_error(literal));
        book.set_cell_value(0, CellAddr::new(row, 1)?, error(literal))?;
        for (col, name) in [(2, "N"), (3, "ERROR.TYPE"), (4, "ISERR"), (5, "ISNA")] {
            book.set_formula(0, CellAddr::new(row, col)?, &format!("{name}(A{row})"))?;
        }
    }
    let first = CellAddr::new(1, 1)?;
    for invalid in [
        "#CYCLE!",
        "#NAME!",
        "#n/a",
        "#VALUE! ",
        "COM error",
        "cloud blocked error",
    ] {
        assert!(!is_supported_error(invalid));
        assert!(book
            .set_cell_value(0, first, error(invalid))
            .expect_err(invalid)
            .is_unsupported());
        assert_eq!(book.effective_value(0, first), Some(&error("#NULL!")));
    }
    book.recalculate()?;
    let mut reopened = Workbook::from_bytes(&book.to_bytes()?)?;
    for (row, literal) in (1..).zip(literals) {
        assert_eq!(
            reopened.effective_value(0, CellAddr::new(row, 1)?),
            Some(&error(literal))
        );
        // Only the first seven errors are written as scalar formula caches.
        let cell = reopened.cell(0, CellAddr::new(row, 2)?).expect("N formula");
        assert_eq!(cell.cached, (row <= 7).then(|| error(literal)), "{literal}");
    }
    let report = reopened.recalculate_incremental()?;
    assert_eq!(report.recalculated, literals.len() * 4);
    for (row, literal) in (1..).zip(literals) {
        // X25 assigns code 9 to #SPILL! even though the XLSX writer
        // cannot represent it as a classic scalar formula cache.
        let code = match literal {
            "#SPILL!" => Number(9.0),
            _ if row <= 8 => Number(f64::from(row)),
            _ => error("#N/A"),
        };
        for (col, expected) in [
            (2, error(literal)),
            (3, code),
            (4, Boolean(literal != "#N/A")),
            (5, Boolean(literal == "#N/A")),
        ] {
            let addr = CellAddr::new(row, col)?;
            assert_eq!(
                reopened.effective_value(0, addr),
                Some(&expected),
                "{literal} at {addr}"
            );
        }
    }
    Ok(())
}
