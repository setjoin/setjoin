//! X26 Stage A (#1100). Evaluate two decoded, rectangular ranges in memory.
//! The Office profile requires unique database headers. The spreadsheet engine
//! owns criteria compilation, record selection, aggregate and error semantics.
#![forbid(unsafe_code)]

use std::collections::BTreeSet;

pub use setjoin_spreadsheet::CellValue;
use setjoin_spreadsheet::{CellAddr, Error, Result, Workbook};

// All limits include headers. Bound dense grids even when most cells are empty.
pub const MAX_DATABASE_ROWS: usize = 4096;
pub const MAX_COLUMNS: usize = 128;
pub const MAX_DATABASE_CELLS: usize = 8192;
pub const MAX_CRITERIA_ROWS: usize = 256;
pub const MAX_CRITERIA_CELLS: usize = 4096;
pub const MAX_TEXT_BYTES: usize = 4 * 1024 * 1024;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DatabaseFunction {
    DSum,
    DAverage,
    DCount,
    DGet,
    DMin,
    DMax,
}

impl DatabaseFunction {
    fn name(self) -> &'static str {
        match self {
            Self::DSum => "DSUM",
            Self::DAverage => "DAVERAGE",
            Self::DCount => "DCOUNT",
            Self::DGet => "DGET",
            Self::DMin => "DMIN",
            Self::DMax => "DMAX",
        }
    }
}

/// Both ranges start with a header row followed by at least one data row.
/// The field is a case-insensitive label or a one-based integer. Repeated
/// criteria labels permit several bounds on one column. Tests within a row
/// are ANDed, rows are ORed, and each matching record contributes once.
///
/// Excel errors are cell values. Invalid literal values, resource limits and
/// engine failures are returned separately so they cannot verify as Excel errors.
pub fn evaluate(
    function: DatabaseFunction,
    database: &[Vec<CellValue>],
    field: &CellValue,
    criteria: &[Vec<CellValue>],
) -> Result<CellValue> {
    let mut bytes_left = MAX_TEXT_BYTES;
    check_input(field, &mut bytes_left)?;
    for (grid, rows, cells) in [
        (database, MAX_DATABASE_ROWS, MAX_DATABASE_CELLS),
        (criteria, MAX_CRITERIA_ROWS, MAX_CRITERIA_CELLS),
    ] {
        if grid.len() > rows {
            return Err(Error::LimitExceeded("X26 range rows".into()));
        }
        let width = grid.first().map_or(0, Vec::len);
        if width > MAX_COLUMNS || grid.len().saturating_mul(width) > cells {
            return Err(Error::LimitExceeded("X26 range dimensions".into()));
        }
        if grid.len() < 2 || width == 0 || grid.iter().any(|row| row.len() != width) {
            return Ok(CellValue::Error("#VALUE!".into()));
        }
        for cell in grid.iter().flatten() {
            check_input(cell, &mut bytes_left)?;
        }
    }

    // Ordinary worksheet formulas pick the first duplicate. Reject ambiguity
    // here even when a numeric field would bypass name lookup.
    let mut labels = BTreeSet::new();
    for header in database.first().into_iter().flatten() {
        let CellValue::Text(label) = header else {
            // The engine reports this header first, preserving its error code.
            break;
        };
        if label.trim().is_empty() || !labels.insert(label.to_lowercase()) {
            return Ok(CellValue::Error("#VALUE!".into()));
        }
    }

    // A1 and B1 are reserved for the literal field and the only formula.
    // Neither labels nor criteria ever become part of the formula source.
    let mut book = Workbook::with_sheet_name("Data")?;
    book.set_cell_value(0, CellAddr::new(1, 1)?, field.clone())?;
    let db_end = write_range(&mut book, 2, database)?;
    let start = db_end.row() + 1;
    let criteria_end = write_range(&mut book, start, criteria)?;
    let formula = format!(
        "{}(A2:{db_end},A1,A{start}:{criteria_end})",
        function.name()
    );
    let output = CellAddr::new(1, 2)?;
    book.set_formula(0, output, &formula)?;
    book.evaluate_cell(0, output)
}

/// Compare an independent observation exactly, including cell type and error code.
pub fn verify(
    function: DatabaseFunction,
    database: &[Vec<CellValue>],
    field: &CellValue,
    criteria: &[Vec<CellValue>],
    expected: &CellValue,
) -> Result<bool> {
    Ok(&evaluate(function, database, field, criteria)? == expected)
}

fn check_input(cell: &CellValue, remaining: &mut usize) -> Result<()> {
    match cell {
        CellValue::Number(n) if !n.is_finite() => {
            return Err(Error::Invalid("nonfinite X26 number".into()));
        }
        CellValue::Text(text) | CellValue::Error(text) => {
            *remaining = remaining
                .checked_sub(text.len())
                .ok_or_else(|| Error::LimitExceeded("X26 input text".into()))?;
        }
        _ => {}
    }
    Ok(())
}

fn write_range(book: &mut Workbook, start: u32, grid: &[Vec<CellValue>]) -> Result<CellAddr> {
    // The checked dimensions fit the sheet. Keep trailing blanks in the
    // range address even when the cells themselves need no storage.
    let mut end = CellAddr::new(start, 1)?;
    for (row, values) in (start..).zip(grid) {
        for (column, value) in (1..).zip(values) {
            end = CellAddr::new(row, column)?;
            if !value.is_empty() {
                book.set_cell_value(0, end, value.clone())?;
            }
        }
    }
    Ok(end)
}

#[cfg(test)]
mod tests {
    use super::*;
    use CellValue::{Boolean, Empty, Number, Text};
    use DatabaseFunction::*;

    fn text(s: &str) -> CellValue {
        Text(s.into())
    }

    fn error(s: &str) -> CellValue {
        CellValue::Error(s.into())
    }

    fn filter(test: CellValue) -> [Vec<CellValue>; 2] {
        [vec![text("item")], vec![test]]
    }

    fn sales() -> [Vec<CellValue>; 5] {
        [
            vec![text("Item"), text("Amount")],
            vec![text("Apple"), Number(2.0)],
            vec![text("Apples"), Number(4.0)],
            vec![text("Pear"), Number(8.0)],
            vec![text("Pear"), Number(16.0)],
        ]
    }

    #[test]
    fn intersects_columns_and_unions_rows_without_double_counting() {
        let criteria = [
            vec![text("ITEM"), text("amount"), text("Amount")],
            vec![text("ap"), Empty, Empty],
            vec![Empty, text(">=4"), text("<16")],
        ];
        for (function, expected) in [
            (DSum, 14.0),
            (DAverage, 14.0 / 3.0),
            (DCount, 3.0),
            (DMin, 2.0),
            (DMax, 8.0),
        ] {
            assert_eq!(
                evaluate(function, &sales(), &text("aMoUnT"), &criteria),
                Ok(Number(expected)),
                "{function:?}"
            );
        }
        // Two alternatives matching the same record still yield a unique DGET.
        let overlap = [
            vec![text("item")],
            vec![text("=APPLE")],
            vec![text("A?ple")],
        ];
        assert_eq!(
            evaluate(DGet, &sales(), &Number(2.0), &overlap),
            Ok(Number(2.0))
        );
    }

    #[test]
    fn field_errors_precede_criteria_and_match_count() {
        let all = filter(Empty);
        for field in [
            Empty,
            text("missing"),
            Number(0.0),
            Number(1.5),
            Number(3.0),
        ] {
            assert_eq!(evaluate(DGet, &sales(), &field, &all), Ok(error("#VALUE!")));
            assert_eq!(
                evaluate(DAverage, &sales(), &field, &filter(error("#REF!"))),
                Ok(error("#VALUE!"))
            );
        }
        let duplicate = [
            vec![text("Item"), text("ITEM")],
            vec![Number(1.0), Number(2.0)],
        ];
        for field in [text("item"), Number(2.0)] {
            assert_eq!(
                evaluate(DSum, &duplicate, &field, &all),
                Ok(error("#VALUE!"))
            );
        }
        let unknown = [vec![text("Other")], vec![Empty]];
        assert_eq!(
            evaluate(DSum, &sales(), &Number(2.0), &unknown),
            Ok(error("#VALUE!"))
        );
    }

    #[test]
    fn header_and_criteria_errors_keep_their_excel_codes() {
        let db = [
            vec![error("#REF!"), text("Item"), text("ITEM")],
            vec![Empty, Empty, Empty],
        ];
        assert_eq!(
            evaluate(DGet, &db, &text("missing"), &filter(Empty)),
            Ok(error("#REF!"))
        );
        assert_eq!(
            evaluate(DCount, &sales(), &Number(2.0), &filter(error("#N/A"))),
            Ok(error("#N/A"))
        );
    }

    #[test]
    fn no_match_and_no_numeric_targets() {
        let none = filter(text("Plum"));
        assert_eq!(
            evaluate(DGet, &sales(), &Number(1.0), &none),
            Ok(error("#VALUE!"))
        );
        for (field, criteria) in [(Number(2.0), none), (text("Item"), filter(Empty))] {
            for function in [DSum, DCount, DMin, DMax] {
                assert_eq!(
                    evaluate(function, &sales(), &field, &criteria),
                    Ok(Number(0.0))
                );
            }
            assert_eq!(
                evaluate(DAverage, &sales(), &field, &criteria),
                Ok(error("#DIV/0!"))
            );
        }
    }

    #[test]
    fn dget_counts_records_before_returning_a_typed_value_or_error() {
        let db = [
            vec![text("Item"), text("Value")],
            vec![text("A"), error("#N/A")],
            vec![text("AB"), Boolean(false)],
            vec![text("B"), text("123")],
            vec![text("C"), Empty],
            vec![text("D"), Number(-5.0)],
        ];
        let field = text("Value");
        for (test, expected) in [
            ("a", error("#NUM!")),
            ("=a", error("#N/A")),
            ("ab", Boolean(false)),
            ("B", text("123")),
            ("C", Number(0.0)),
        ] {
            assert_eq!(
                evaluate(DGet, &db, &field, &filter(text(test))),
                Ok(expected)
            );
        }
        assert_eq!(
            evaluate(DCount, &db, &field, &filter(Empty)),
            Ok(Number(1.0))
        );
        assert_eq!(
            evaluate(DSum, &db, &field, &filter(Empty)),
            Ok(error("#N/A"))
        );
        assert_eq!(
            evaluate(DAverage, &db, &field, &filter(text("<>A"))),
            Ok(Number(-5.0))
        );
    }

    #[test]
    fn blank_criteria_and_empty_records_keep_their_grid_positions() {
        let db = [vec![text("Item")], vec![Number(1.0)], vec![Empty]];
        let field = Number(1.0);
        let all = [vec![text("Item")], vec![text(">10")], vec![Empty]];
        assert_eq!(evaluate(DGet, &db, &field, &all), Ok(error("#NUM!")));
        assert_eq!(
            evaluate(DGet, &db, &field, &filter(text("="))),
            Ok(Number(0.0))
        );
        assert_eq!(
            evaluate(DGet, &db, &field, &filter(text("<>"))),
            Ok(Number(1.0))
        );
    }

    #[test]
    fn verification_compares_types_and_keeps_formula_like_text_literal() {
        let field = text("Total\",1)");
        let db = [
            vec![text("Item"), field.clone()],
            vec![text("A*"), text("=1+1")],
            vec![text("A1"), Number(2.0)],
        ];
        let escaped = filter(text("A~*"));
        assert_eq!(verify(DGet, &db, &field, &escaped, &text("=1+1")), Ok(true));
        assert_eq!(verify(DGet, &db, &field, &escaped, &Number(2.0)), Ok(false));
        assert_eq!(
            verify(DGet, &db, &field, &filter(Empty), &error("#NUM!")),
            Ok(true)
        );
        assert_eq!(
            verify(DGet, &db, &field, &filter(Empty), &text("#NUM!")),
            Ok(false)
        );
    }

    #[test]
    fn nonfinite_literals_are_refused_and_arithmetic_overflow_is_numeric_error() {
        let field = Number(1.0);
        for n in [f64::NAN, f64::INFINITY, f64::NEG_INFINITY] {
            let db = [vec![text("Item")], vec![Number(n)]];
            assert!(evaluate(DGet, &db, &field, &filter(Empty)).is_err());
        }
        let db = [
            vec![text("Item")],
            vec![Number(f64::MAX)],
            vec![Number(f64::MAX)],
        ];
        assert_eq!(
            evaluate(DSum, &db, &field, &filter(Empty)),
            Ok(error("#NUM!"))
        );
        assert_eq!(
            evaluate(DMax, &db, &field, &filter(Empty)),
            Ok(Number(f64::MAX))
        );
    }

    #[test]
    fn rejects_empty_header_only_and_ragged_grids() {
        let field = Number(1.0);
        for invalid in [
            vec![],
            vec![vec![], vec![]],
            vec![vec![text("Item")]],
            vec![vec![text("Item")], vec![Empty, Empty]],
        ] {
            assert_eq!(
                evaluate(DSum, &invalid, &field, &filter(Empty)),
                Ok(error("#VALUE!"))
            );
            assert_eq!(
                evaluate(DSum, &sales(), &field, &invalid),
                Ok(error("#VALUE!"))
            );
        }
    }

    #[test]
    fn includes_the_last_row_at_both_grid_limits() {
        let mut db = vec![vec![text("Item"), text("Amount")]];
        db.resize(MAX_DATABASE_ROWS - 1, vec![Empty, Empty]);
        db.push(vec![Boolean(true), Number(7.0)]);

        let width = MAX_CRITERIA_CELLS / MAX_CRITERIA_ROWS;
        let mut criteria = vec![vec![text("item"); width]];
        criteria.resize(MAX_CRITERIA_ROWS - 1, vec![Boolean(false); width]);
        criteria.push(vec![Boolean(true); width]);
        assert_eq!(
            evaluate(DGet, &db, &Number(2.0), &criteria),
            Ok(Number(7.0))
        );
    }

    #[test]
    fn limits_never_verify_as_worksheet_errors() {
        let field = Number(1.0);
        for (rows, cols) in [
            (MAX_DATABASE_ROWS + 1, 1),
            (2, MAX_COLUMNS + 1),
            (MAX_DATABASE_CELLS / MAX_COLUMNS + 1, MAX_COLUMNS),
        ] {
            let db = vec![vec![Empty; cols]; rows];
            assert!(matches!(
                verify(DSum, &db, &field, &filter(Empty), &error("#VALUE!")),
                Err(Error::LimitExceeded(_))
            ));
        }
        for (rows, cols) in [
            (MAX_CRITERIA_ROWS + 1, 1),
            (2, MAX_COLUMNS + 1),
            (MAX_CRITERIA_CELLS / MAX_COLUMNS + 1, MAX_COLUMNS),
        ] {
            let criteria = vec![vec![Empty; cols]; rows];
            assert!(matches!(
                evaluate(DSum, &sales(), &field, &criteria),
                Err(Error::LimitExceeded(_))
            ));
        }
        let large = filter(Text("x".repeat(MAX_TEXT_BYTES)));
        assert!(matches!(
            evaluate(DSum, &sales(), &field, &large),
            Err(Error::LimitExceeded(_))
        ));
    }
}
