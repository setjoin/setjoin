//! X17 (#1091) continuous distributions across edits and XLSX round trips.

mod support;

use setjoin_spreadsheet::{CellValue, Result, Workbook};
use std::f64::consts::{LN_2, PI, TAU};
use support::a1;
use CellValue::{Boolean, Error, Number, Text};

fn cached<'a>(book: &'a Workbook, addr: &str) -> &'a CellValue {
    book.cell(0, a1(addr))
        .and_then(|cell| cell.cached.as_ref())
        .unwrap_or_else(|| panic!("missing formula cache at {addr}"))
}

fn check_number(book: &Workbook, addr: &str, expected: f64) {
    let value = cached(book, addr);
    let Number(actual) = value else {
        panic!("expected a number at {addr}, got {value:?}");
    };
    // A fixed absolute tolerance would accept zero for the entire lower tail.
    assert!(
        (actual - expected).abs() <= 1e-12 * expected.abs(),
        "{addr}: expected {expected:e}, got {actual:e}"
    );
}

fn reopen(book: &Workbook, formulas: &[(&str, &str)]) -> Result<Workbook> {
    let saved = Workbook::from_bytes(&book.to_bytes()?)?;
    for &(addr, formula) in formulas {
        let cell = saved.cell(0, a1(addr)).expect(addr);
        assert_eq!(cell.formula.as_deref(), Some(formula), "{addr}");
        assert_eq!(cached(&saved, addr), cached(book, addr), "{formula}");
        assert_eq!(
            &saved.evaluate_cell(0, a1(addr))?,
            cached(book, addr),
            "{formula}"
        );
    }
    Ok(saved)
}

#[test]
fn cross_sheet_quantiles_rescale_normal_and_lognormal_densities() -> Result<()> {
    let mut book = Workbook::new();
    let inputs = book.add_sheet("Inputs")?;
    let formulas = [
        ("A1", "_xlfn.norm.s.inv(Inputs!A1)"),
        ("A2", "NORM.INV(Inputs!A1,1,0.5)"),
        ("A3", "_xlfn.LOGNORM.INV(Inputs!A1,1,0.5)"),
        ("B1", "NORM.S.DIST(A1,TRUE)"),
        ("B2", "NORM.DIST(A2,1,0.5,TRUE)"),
        ("B3", "LOGNORM.DIST(A3,1,0.5,TRUE)"),
        ("C1", "NORM.S.DIST(A1,FALSE)"),
        ("C2", "NORM.DIST(A2,1,0.5,FALSE)"),
        ("C3", "LOGNORM.DIST(A3,1,0.5,FALSE)"),
        ("D1", "PHI(A1)"),
        ("D2", "GAUSS(A1)"),
        ("D3", "PHI(0)"),
    ];
    for (addr, formula) in formulas {
        book.set_formula(0, a1(addr), formula)?;
    }

    // Tabulated standard normal CDF values at -9 and +2.
    for (p, z, changed) in [
        (1.1285884059538405e-19, -9.0_f64, formulas.len()),
        (0.9772498680518208, 2.0, formulas.len() - 1),
    ] {
        book.set_cell_value(inputs, a1("A1"), Number(p))?;
        let report = book.recalculate_incremental()?;
        assert!(!report.has_cycles());
        assert_eq!(report.recalculated, changed); // D3 is independent of Inputs.

        let x = 1.0 + 0.5 * z;
        let density = (-0.5 * z * z).exp() / TAU.sqrt();
        check_number(&book, "A1", z);
        check_number(&book, "A2", x);
        check_number(&book, "A3", x.exp());
        for addr in ["B1", "B2", "B3"] {
            check_number(&book, addr, p);
        }
        check_number(&book, "C1", density);
        check_number(&book, "C2", density / 0.5);
        check_number(&book, "C3", density / (0.5 * x.exp()));
        check_number(&book, "D1", density);
        check_number(&book, "D2", p - 0.5);
        check_number(&book, "D3", 1.0 / TAU.sqrt());
        reopen(&book, &formulas)?;
    }
    Ok(())
}

#[test]
fn shared_flag_switches_bounded_and_positive_distributions_from_density_to_cdf() -> Result<()> {
    let mut book = Workbook::new();
    let decay = (-2.0_f64).exp();
    // Beta(2,1) on [2,6] has CDF t^2 and density 2t/4 at t = (3-2)/4.
    let cases = [
        ("B1", "BETA.DIST(3,2,1,A1,2,6)", 0.125, 0.0625),
        ("B2", "GAMMA.DIST(4,2,2,A1)", decay, 1.0 - 3.0 * decay),
        ("B3", "EXPON.DIST(4,0.5,A1)", 0.5 * decay, 1.0 - decay),
        (
            "B4",
            "WEIBULL.DIST(4,2,2,A1)",
            2.0 * decay * decay,
            1.0 - decay * decay,
        ),
    ];
    book.set_cell_value(0, a1("A1"), Number(0.0))?;
    for (addr, formula, _, _) in cases {
        book.set_formula(0, a1(addr), formula)?;
    }
    book.recalculate()?;
    for (addr, _, density, _) in cases {
        check_number(&book, addr, density);
    }
    book.set_cell_value(0, a1("A1"), Boolean(true))?;
    assert_eq!(book.recalculate_incremental()?.recalculated, cases.len());
    for (addr, _, _, cdf) in cases {
        check_number(&book, addr, cdf);
    }
    Ok(())
}

#[test]
fn inverse_errors_survive_save_and_clear_when_the_probability_is_repaired() -> Result<()> {
    let mut book = Workbook::new();
    let formulas = [
        ("B1", "NORM.S.INV(A1)"),
        ("B2", "NORM.INV(A1,4,3)"),
        ("B3", "LOGNORM.INV(A1,0,2)"),
        ("B4", "BETA.INV(A1,2,1,2,6)"),
        ("B5", "GAMMA.INV(A1,1,2)"),
        ("C1", "NORM.S.DIST(B1,TRUE)"),
        ("C2", "IFERROR(C1,-1)"),
    ];
    for (addr, formula) in formulas {
        book.set_formula(0, a1(addr), formula)?;
    }
    for (input, literal) in [
        (Number(0.0), "#NUM!"),
        (Number(1.0), "#NUM!"),
        (Text("invalid".into()), "#VALUE!"),
        (Error("#N/A".into()), "#N/A"),
    ] {
        book.set_cell_value(0, a1("A1"), input)?;
        assert_eq!(book.recalculate_incremental()?.recalculated, formulas.len());
        for addr in ["B1", "B2", "B3", "B4", "B5", "C1"] {
            assert_eq!(cached(&book, addr), &Error(literal.into()), "{addr}");
        }
        check_number(&book, "C2", -1.0);
    }

    let mut restored = reopen(&book, &formulas)?;
    restored.set_cell_value(0, a1("A1"), Number(0.5))?;
    restored.recalculate()?;
    check_number(&restored, "B1", 0.0);
    check_number(&restored, "B2", 4.0);
    check_number(&restored, "B3", 1.0);
    check_number(&restored, "B4", 2.0 + 4.0 * 0.5_f64.sqrt());
    check_number(&restored, "B5", 2.0 * LN_2);
    check_number(&restored, "C1", 0.5);
    check_number(&restored, "C2", 0.5);
    reopen(&restored, &formulas)?;
    Ok(())
}

#[test]
fn repairing_a_domain_error_refreshes_densities_gamma_and_fisher_transforms() -> Result<()> {
    let mut book = Workbook::new();
    let cases = [
        ("B1", "NORM.DIST(1,1,A1,FALSE)", 2.0 / TAU.sqrt()),
        ("B2", "LOGNORM.DIST(A1,-LN(2),2,FALSE)", 1.0 / TAU.sqrt()),
        ("B3", "GAMMA(A1)", PI.sqrt()),
        ("B4", "GAMMALN(A1)", 0.5 * PI.ln()),
        ("B5", "_xlfn.GAMMALN.PRECISE(A1)", 0.5 * PI.ln()),
        ("B6", "FISHER(A1)", 0.5 * 3.0_f64.ln()),
        ("B7", "FISHERINV(B6)", 0.5),
    ];
    book.set_cell_value(0, a1("A1"), Number(-1.0))?;
    for (addr, formula, _) in cases {
        book.set_formula(0, a1(addr), formula)?;
    }
    book.recalculate()?;
    for (addr, _, _) in cases {
        assert_eq!(cached(&book, addr), &Error("#NUM!".into()), "{addr}");
    }

    book.set_cell_value(0, a1("A1"), Number(0.5))?;
    assert_eq!(book.recalculate_incremental()?.recalculated, cases.len());
    for (addr, _, expected) in cases {
        check_number(&book, addr, expected);
    }
    Ok(())
}
