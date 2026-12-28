//! X28 (#1102) offline formula availability across edits and XLSX round trips.

mod support;

use setjoin_spreadsheet::calculation_guard::{lookup, Status};
use setjoin_spreadsheet::formula_security_guard::{scan_workbook, Risk, Source};
use setjoin_spreadsheet::CellValue::{Boolean, Error, Number, Text};
use setjoin_spreadsheet::{CalcMode, CellLocation, CellValue, Result, Workbook};
use support::a1;

fn cached(book: &Workbook, address: &str, expected: &CellValue) {
    assert_eq!(
        book.effective_value(0, a1(address)),
        Some(expected),
        "{address}"
    );
}

#[test]
fn selecting_an_external_branch_invalidates_the_local_result() -> Result<()> {
    for (name, args, risk, literal) in [
        (
            "CALL",
            r#"("stub","entry","J")"#,
            Risk::NativeCall,
            "#VALUE!",
        ),
        (
            "REGISTER.ID",
            r#"("stub","entry","J")"#,
            Risk::RegisterId,
            "#VALUE!",
        ),
        ("RTD", r#"("stub",,"topic")"#, Risk::Rtd, "#N/A"),
        (
            "WEBSERVICE",
            r#"("https://offline.invalid/data")"#,
            Risk::WebService,
            "#VALUE!",
        ),
        (
            "IMAGE",
            r#"("https://offline.invalid/a.png")"#,
            Risk::ExternalReference,
            "#BLOCKED!",
        ),
        (
            "STOCKHISTORY",
            r#"("SYNTH",43000)"#,
            Risk::ExternalReference,
            "#BLOCKED!",
        ),
    ] {
        let alias = format!("_xlfn.{}", name.to_ascii_lowercase());
        let profile = lookup(name);
        assert!(profile.recognized, "{name}");
        assert_eq!(profile.parity, Status::Unsupported, "{name}");
        assert_eq!(lookup(&alias), profile, "{alias}");

        let mut book = Workbook::new();
        book.set_calc_mode(CalcMode::Manual)?;
        book.set_cell_value(0, a1("A1"), Boolean(false))?;
        let formula = format!("IF(A1,{alias}{args},42)");
        book.set_formula(0, a1("B1"), &formula)?;
        book.set_formula(0, a1("C1"), "IFNA(B1,7)")?;
        book.set_formula(0, a1("D1"), "1+1")?;
        assert_eq!(book.recalculate()?.recalculated, 3, "{name}");
        cached(&book, "B1", &Number(42.0));
        cached(&book, "C1", &Number(42.0));

        // The scanner must see the untaken call despite the successful cached result.
        let source = Source::Cell(CellLocation {
            sheet_index: 0,
            address: a1("B1"),
        });
        let scan = scan_workbook(&book);
        assert_eq!(scan.findings().len(), 1, "{name}");
        assert_eq!(scan.findings().get(&risk), Some(&source), "{name}");

        book.set_cell_value(0, a1("A1"), Boolean(true))?;
        let denied = Error(literal.into());
        assert!(book.is_stale(0, a1("B1")), "{name}");
        assert_eq!(book.evaluate_cell(0, a1("B1"))?, denied, "{name}");
        cached(&book, "B1", &Number(42.0));
        assert_eq!(book.recalculate_incremental()?.recalculated, 2, "{name}");
        assert!(book.dirty_cells()?.is_empty(), "{name}");
        cached(&book, "B1", &denied);
        let handled = if name == "RTD" {
            Number(7.0)
        } else {
            denied.clone()
        };
        cached(&book, "C1", &handled);

        let mut reopened = Workbook::from_bytes(&book.to_bytes()?)?;
        assert_eq!(scan_workbook(&reopened), scan, "{name}");
        if literal == "#BLOCKED!" {
            assert!(reopened.effective_value(0, a1("B1")).is_none(), "{name}");
            assert!(reopened.effective_value(0, a1("C1")).is_none(), "{name}");
            reopened.recalculate()?;
        }
        cached(&reopened, "B1", &denied);
        cached(&reopened, "C1", &handled);
        assert_eq!(reopened.evaluate_cell(0, a1("C1"))?, handled, "{name}");
    }
    Ok(())
}

#[test]
fn argument_errors_take_precedence_over_shape_checks_and_provider_refusals() -> Result<()> {
    let mut book = Workbook::new();
    book.set_cell_value(0, a1("A1"), Error("#REF!".into()))?;
    book.set_cell_value(0, a1("A2"), Error("#DIV/0!".into()))?;
    book.set_formula(
        0,
        a1("B1"),
        r#"IMAGE("https://offline.invalid/a.png",A1,A2)"#,
    )?;
    book.set_formula(0, a1("B2"), r#"STOCKHISTORY("SYNTH",A1,,A2)"#)?;
    book.recalculate()?;
    for addr in ["B1", "B2"] {
        cached(&book, addr, &Error("#REF!".into()));
    }

    book.set_cell_value(0, a1("A1"), Text("2024-01-01".into()))?;
    book.recalculate_incremental()?;
    for addr in ["B1", "B2"] {
        cached(&book, addr, &Error("#DIV/0!".into()));
    }
    // Code 3 requires image dimensions and exceeds the stock interval range.
    for (code, literal) in [(3.0, "#VALUE!"), (2.0, "#BLOCKED!")] {
        book.set_cell_value(0, a1("A2"), Number(code))?;
        book.recalculate_incremental()?;
        for addr in ["B1", "B2"] {
            cached(&book, addr, &Error(literal.into()));
        }
    }
    Ok(())
}

#[test]
fn local_xml_and_url_transforms_recover_after_a_rejected_document() -> Result<()> {
    let mut book = Workbook::new();
    book.set_cell_value(0, a1("A1"), Text("<r>A &amp; B</r>".into()))?;
    book.set_formula(0, a1("B1"), r#"_xlfn.FilterXml(A1,"/r")"#)?;
    book.set_formula(0, a1("C1"), "_xlfn.EncodeUrl(B1)")?;
    book.recalculate()?;
    assert!(scan_workbook(&book).is_clean());
    cached(&book, "B1", &Text("A & B".into()));
    cached(&book, "C1", &Text("A%20%26%20B".into()));

    let xml = r#"<!DOCTYPE r SYSTEM "https://offline.invalid/schema"><r>ignore</r>"#;
    book.set_cell_value(0, a1("A1"), Text(xml.into()))?;
    assert_eq!(book.recalculate_incremental()?.recalculated, 2);
    cached(&book, "B1", &Error("#VALUE!".into()));
    cached(&book, "C1", &Error("#VALUE!".into()));

    let mut reopened = Workbook::from_bytes(&book.to_bytes()?)?;
    cached(&reopened, "C1", &Error("#VALUE!".into()));
    reopened.set_cell_value(0, a1("A1"), Text("<r>café/1</r>".into()))?;
    reopened.recalculate_incremental()?;
    cached(&reopened, "B1", &Text("café/1".into()));
    cached(&reopened, "C1", &Text("caf%C3%A9%2F1".into()));
    Ok(())
}
