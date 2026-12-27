//! C10 #995 / X32 #1174. Set SETJOIN_EXPORT_LTSC_XLSX to an absolute path
//! to save the verified package for Excel's CalculateFullRebuild.
//! Compare every populated cell exactly (including error type), except
//! Finance!B1:B5. Those observations round half away from zero to six
//! decimals (half-unit 0.0000005, no relative allowance).

#![forbid(unsafe_code)]

use setjoin_spreadsheet::{
    ltsc_2024_oracle::{BASELINE, LTSC_2024_VERIFIED_BUILD, SPECIAL_ERRORS},
    CellAddr, CellValue,
    CellValue::{Error, Number, Text},
    Workbook,
};

type Result = std::result::Result<(), Box<dyn std::error::Error>>;

enum Probe {
    Literal(CellValue),
    Exact(&'static str, CellValue),
    SixDecimals(&'static str, f64),
}

use Probe::*;

type Fixture = (&'static str, Vec<(&'static str, Probe)>);

fn fixtures() -> Vec<Fixture> {
    // I01 sales and totals with a fixed month, independent of the COM host clock.
    // The oracle records successful calls only for XLOOKUP, LET, LAMBDA and
    // TEXTSPLIT. Their expected values follow from these synthetic inputs.
    let data = vec![
        ("A1", Literal(Text("Region".into()))),
        ("B1", Literal(Text("Sales".into()))),
        ("C1", Literal(Text("Units".into()))),
        ("A2", Literal(Text("East".into()))),
        ("B2", Exact("C2*10.25", Number(30.75))),
        ("C2", Literal(Number(3.0))),
        ("A3", Literal(Text("West".into()))),
        ("B3", Exact("C3*5.5", Number(22.0))),
        ("C3", Literal(Number(4.0))),
    ];
    // The XLSX writer emits formula text verbatim. Include Excel's future
    // function and parameter prefixes and keep TEXTSPLIT scalar via INDEX.
    let report = vec![
        ("A1", Literal(Text("June 2024".into()))),
        ("A2", Literal(Text("Sales".into()))),
        ("B2", Exact("ROUND(SUM(Data!B2:B3),2)", Number(52.75))),
        ("A3", Literal(Text("East".into()))),
        (
            "B3",
            Exact("_xlfn.XLOOKUP(A3,Data!A2:A3,Data!B2:B3)", Number(30.75)),
        ),
        ("A4", Literal(Text("West".into()))),
        (
            "B4",
            Exact("_xlfn.LET(_xlpm.total,B2,_xlpm.total-B3)", Number(22.0)),
        ),
        ("A5", Literal(Text("Cents".into()))),
        (
            "B5",
            Exact(
                "_xlfn.LAMBDA(_xlpm.sales,_xlpm.sales*100)(B2)",
                Number(5275.0),
            ),
        ),
        ("A6", Literal(Text("Year".into()))),
        (
            "B6",
            Exact(r#"INDEX(_xlfn.TEXTSPLIT(A1," "),1,2)"#, Text("2024".into())),
        ),
    ];
    // Reconstruct the numeric observations using the inputs in ltsc_2024_oracle.
    let baseline = vec![
        ("A1", Literal(Number(1.0))),
        ("A2", Literal(Number(5.0))),
        ("A3", Literal(Number(3.0))),
        (
            "B1",
            Exact(r#"_xlfn.MAXIFS(A1:A3,A1:A3,"<5")"#, Number(3.0)),
        ),
        (
            "B2",
            Exact(r#"_xlfn.MINIFS(A1:A3,A1:A3,"<5")"#, Number(1.0)),
        ),
        ("B3", Exact(r#"SUMIFS(A1:A3,A1:A3,"<5")"#, Number(4.0))),
        ("B4", Exact(r#"COUNTIFS(A1:A3,"<5")"#, Number(2.0))),
        ("B5", Exact(r#"AVERAGEIFS(A1:A3,A1:A3,"<5")"#, Number(2.0))),
        ("B6", Exact("SUBTOTAL(9,A1:A3)", Number(9.0))),
        (
            "B7",
            Exact("_xlfn.FORECAST.ETS(4,{1,2,3},{1,2,3})", Number(4.0)),
        ),
        (
            "B8",
            Exact(r#"_xlfn.FIELDVALUE(42,"Name")"#, Error("#FIELD!".into())),
        ),
    ];
    let finance = vec![
        (
            "B1",
            SixDecimals("XIRR({-100,110},{45292,45658})", 0.099714),
        ),
        (
            "B2",
            SixDecimals("XNPV(10%,{-100,110},{45292,45658})", -0.026109),
        ),
        ("B3", SixDecimals("RATE(10,-125,1000)", 0.042775)),
        ("B4", SixDecimals("NPV(10%,100,100)", 173.553719)),
        ("B5", SixDecimals("IRR({-100,60,60})", 0.130662)),
    ];
    vec![
        ("Data", data),
        ("Report", report),
        ("Baseline", baseline),
        ("Finance", finance),
    ]
}

fn verify(book: &Workbook, sheets: &[Fixture], recalculated: bool) -> Result {
    assert_eq!(book.sheet_count(), sheets.len());
    for (index, (name, cases)) in sheets.iter().enumerate() {
        let sheet = &book.sheets()[index];
        assert_eq!(sheet.name(), *name);
        assert_eq!(sheet.cell_count(), cases.len(), "{name}");
        assert!(book.spill_ranges(index).is_empty(), "{name}");
        for (address, probe) in cases {
            let location = format!("{name}!{address}");
            let cell = sheet
                .cell(CellAddr::from_a1(address)?)
                .ok_or_else(|| format!("missing {location}"))?;
            let (formula, expected) = match probe {
                Literal(value) => {
                    assert_eq!(cell.formula, None, "{location}");
                    assert_eq!(&cell.value, value, "{location}");
                    continue;
                }
                Exact(formula, expected) => (formula, expected.clone()),
                SixDecimals(formula, expected) => (formula, Number(*expected)),
            };
            assert_eq!(cell.formula.as_deref(), Some(*formula), "{location}");
            if !recalculated && location == "Baseline!B8" {
                assert_eq!(cell.cached, None, "{location}");
                continue;
            }
            let actual = match (probe, &cell.cached) {
                (SixDecimals(..), Some(Number(value))) => Number((value * 1e6).round() / 1e6),
                (_, Some(value)) => value.clone(),
                _ => return Err(format!("missing result at {location}").into()),
            };
            assert_eq!(
                actual, expected,
                "{location} {formula} returned {:?}",
                cell.cached
            );
        }
    }
    Ok(())
}

#[test]
fn ltsc_2024_workbook_export() -> Result {
    assert_eq!(LTSC_2024_VERIFIED_BUILD, "16.0.17932");
    assert!(SPECIAL_ERRORS.contains(&("FIELDVALUE", "#FIELD!")));
    for function in ["XLOOKUP", "LET", "LAMBDA", "TEXTSPLIT"] {
        assert!(BASELINE.contains(&function), "{function}");
    }

    let sheets = fixtures();
    let mut book = Workbook::with_sheet_name(sheets[0].0)?;
    for (index, (name, cases)) in sheets.iter().enumerate() {
        if index != 0 {
            book.add_sheet(name)?;
        }
        for (address, probe) in cases {
            let addr = CellAddr::from_a1(address)?;
            match probe {
                Literal(value) => book.set_cell_value(index, addr, value.clone())?,
                Exact(formula, _) | SixDecimals(formula, _) => {
                    book.set_formula(index, addr, formula)?
                }
            }
        }
    }
    book.set_active_sheet(1)?;
    book.recalculate()?;
    let bytes = book.to_bytes()?;
    let mut reopened = Workbook::from_bytes(&bytes)?;
    verify(&reopened, &sheets, false)?;
    let report = reopened.recalculate()?;
    assert!(!report.has_cycles());
    assert_eq!(report.total_formulas, 20);
    assert_eq!(report.recalculated, report.total_formulas);
    verify(&reopened, &sheets, true)?;

    if let Some(path) = std::env::var_os("SETJOIN_EXPORT_LTSC_XLSX") {
        std::fs::write(path, bytes)?;
    }
    Ok(())
}
