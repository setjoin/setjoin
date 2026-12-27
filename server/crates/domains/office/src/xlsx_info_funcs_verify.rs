//! Independent X25 result checks for resolved Excel calls (#1099).
//! Only the supplied workbook can provide metadata. No formula parsing,
//! recalculation, active selection or host lookup occurs here.
#![forbid(unsafe_code)]

use std::borrow::Cow;

use setjoin_spreadsheet::{
    is_supported_error, CalcMode, CellAddr, CellLocation, CellValue, Workbook,
};
use CellValue::{Boolean, Date, Empty, Error, Number, Text};

#[derive(Debug, Clone, PartialEq)]
pub enum Argument {
    /// An evaluated scalar. Error-looking text stays text.
    Value(CellValue),
    Reference(CellLocation),
    /// Opposite corners on the same worksheet, in either order.
    Range {
        first: CellLocation,
        last: CellAddr,
    },
    /// A computed array needs only its shape classification for TYPE.
    Array,
}

/// Excel errors are ordinary results. These failures cannot be verified
/// as Excel errors, even if the observed result is itself an error.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VerifyError {
    UnknownFunction,
    InvalidValue,
    UnverifiedReference,
    RequiresScalar,
    Mismatch,
}

pub struct Verifier<'a> {
    pub workbook: &'a Workbook,
    /// Formula location for CELL calls with no explicit reference.
    pub caller: CellLocation,
}

impl Verifier<'_> {
    /// Compare the observed result by value and Excel type without coercion.
    pub fn verify(
        &self,
        name: &str,
        args: &[Argument],
        observed: &CellValue,
    ) -> Result<(), VerifyError> {
        if &self.evaluate(name, args)? == observed {
            Ok(())
        } else {
            Err(VerifyError::Mismatch)
        }
    }

    /// Check array predicates one element at a time. TYPE examines the
    /// whole array, and CELL uses the upper-left corner of a range.
    pub fn evaluate(&self, name: &str, args: &[Argument]) -> Result<CellValue, VerifyError> {
        if name.len() > "_xlfn.ERROR.TYPE".len() {
            return Err(VerifyError::UnknownFunction);
        }
        let name = name.to_ascii_uppercase();
        let name = name.strip_prefix("_XLFN.").unwrap_or(&name);
        let apply: fn(&CellValue) -> CellValue = match name {
            "CELL" => {
                return match args {
                    [key] => self.cell(key, None),
                    [key, target] => self.cell(key, Some(target)),
                    _ => Ok(value_error()),
                }
            }
            "INFO" => {
                return match args {
                    [key] => Ok(self.info(self.scalar(key)?.as_ref())),
                    _ => Ok(value_error()),
                }
            }
            "ISBLANK" => |v| Boolean(matches!(v, Empty)),
            "ISLOGICAL" => |v| Boolean(matches!(v, Boolean(_))),
            "ISNUMBER" => |v| Boolean(matches!(v, Number(_) | Date(_))),
            "ISTEXT" => |v| Boolean(matches!(v, Text(_))),
            "ISNONTEXT" => |v| Boolean(!matches!(v, Text(_))),
            "ISERR" => |v| Boolean(matches!(v, Error(e) if e != "#N/A")),
            "ISERROR" => |v| Boolean(matches!(v, Error(_))),
            "ISNA" => |v| Boolean(matches!(v, Error(e) if e == "#N/A")),
            "ERROR.TYPE" => error_type,
            "TYPE" => type_code,
            _ => return Err(VerifyError::UnknownFunction),
        };
        match args {
            [arg] => match self.scalar(arg) {
                Ok(value) => Ok(apply(value.as_ref())),
                Err(VerifyError::RequiresScalar) if name == "TYPE" => Ok(Number(64.0)),
                Err(error) => Err(error),
            },
            _ => Ok(value_error()),
        }
    }

    fn scalar<'a>(&'a self, arg: &'a Argument) -> Result<Cow<'a, CellValue>, VerifyError> {
        match arg {
            Argument::Value(Error(e)) if !is_supported_error(e) => Err(VerifyError::InvalidValue),
            Argument::Value(Number(n)) if !n.is_finite() => Err(VerifyError::InvalidValue),
            Argument::Value(value) => Ok(Cow::Borrowed(value)),
            Argument::Reference(loc) => self.read(*loc),
            Argument::Range { first, last }
                if first.address == *last || first.sheet_index >= self.workbook.sheet_count() =>
            {
                self.read(*first)
            }
            Argument::Range { .. } | Argument::Array => Err(VerifyError::RequiresScalar),
        }
    }

    fn read(&self, loc: CellLocation) -> Result<Cow<'_, CellValue>, VerifyError> {
        let CellLocation {
            sheet_index,
            address,
        } = loc;
        if sheet_index >= self.workbook.sheet_count() {
            return Ok(Cow::Owned(Error("#REF!".into())));
        }
        if self.workbook.is_stale(sheet_index, address)
            || self
                .workbook
                .last_recalc_report()
                .is_some_and(|r| r.cycle_cells.contains(&loc))
        {
            return Err(VerifyError::UnverifiedReference);
        }
        Ok(self
            .workbook
            .effective_value(sheet_index, address)
            .map_or(Cow::Owned(Empty), Cow::Borrowed))
    }

    fn info(&self, key: &CellValue) -> CellValue {
        match key {
            Error(_) => key.clone(),
            Text(s) if s.eq_ignore_ascii_case("numfile") => {
                Number(self.workbook.sheet_count() as f64)
            }
            Text(s) if s.eq_ignore_ascii_case("recalc") => {
                let mode = match self.workbook.calc_mode() {
                    CalcMode::Manual => "Manual",
                    CalcMode::Automatic | CalcMode::AutomaticExceptTables => "Automatic",
                };
                Text(mode.into())
            }
            _ => value_error(),
        }
    }

    fn cell(&self, key: &Argument, target: Option<&Argument>) -> Result<CellValue, VerifyError> {
        let key = match self.scalar(key)?.as_ref() {
            Text(s) if s.len() <= "filename".len() => s.to_ascii_lowercase(),
            Error(e) => return Ok(Error(e.clone())),
            _ => String::new(),
        };
        let loc = match target {
            None if key == "filename" => return Ok(Text(String::new())),
            None => self.caller,
            Some(Argument::Reference(loc)) => *loc,
            Some(Argument::Range { first, last }) => {
                let row = first.address.row().min(last.row());
                let col = first.address.column().min(last.column());
                CellLocation {
                    sheet_index: first.sheet_index,
                    address: CellAddr::new(row, col).map_err(|_| VerifyError::InvalidValue)?,
                }
            }
            Some(Argument::Value(Error(e))) if e == "#REF!" => return Ok(Error(e.clone())),
            Some(arg @ Argument::Value(_)) => return self.scalar(arg).map(|_| value_error()),
            Some(Argument::Array) => return Ok(value_error()),
        };
        let CellLocation {
            sheet_index,
            address,
        } = loc;
        if sheet_index >= self.workbook.sheet_count() {
            return Ok(Error("#REF!".into()));
        }
        Ok(match key.as_str() {
            "filename" => Text(String::new()),
            "address" => {
                let a1 = address.to_a1();
                let column = a1.trim_end_matches(|c: char| c.is_ascii_digit());
                Text(format!("${column}${}", address.row()))
            }
            "row" => Number(f64::from(address.row())),
            "col" => Number(f64::from(address.column())),
            "format" => {
                let format = self
                    .workbook
                    .cell_format(sheet_index, address)
                    .unwrap_or_default();
                Text(format_code(&format.number_format))
            }
            "contents" if target.is_some() => match self.read(loc)?.into_owned() {
                Empty => Number(0.0),
                Date(date) => Number(date.serial()),
                value => value,
            },
            "type" if target.is_some() => Text(
                match self.read(loc)?.as_ref() {
                    Empty => "b",
                    Text(_) => "l",
                    _ => "v",
                }
                .into(),
            ),
            _ => value_error(),
        })
    }
}

fn value_error() -> CellValue {
    Error("#VALUE!".into())
}

fn type_code(value: &CellValue) -> CellValue {
    Number(match value {
        Empty | Number(_) | Date(_) => 1.0,
        Text(_) => 2.0,
        Boolean(_) => 4.0,
        Error(_) => 16.0,
    })
}

fn error_type(value: &CellValue) -> CellValue {
    let Error(literal) = value else {
        return Error("#N/A".into());
    };
    Number(match literal.as_str() {
        "#NULL!" => 1.0,
        "#DIV/0!" => 2.0,
        "#VALUE!" => 3.0,
        "#REF!" => 4.0,
        "#NAME?" => 5.0,
        "#NUM!" => 6.0,
        "#N/A" => 7.0,
        "#GETTING_DATA" => 8.0,
        _ => return Error("#N/A".into()),
    })
}

/// Return only the X25 format classification, never the raw format string.
fn format_code(code: &str) -> String {
    let mut sections = code.split(';');
    let positive = sections
        .next()
        .unwrap_or_default()
        .trim_end_matches("_)")
        .trim_end();
    let base = match positive.to_ascii_lowercase().as_str() {
        "0" => "F0",
        "0.00" => "F2",
        "#,##0" => ",0",
        "#,##0.00" => ",2",
        "$#,##0" => "C0",
        "$#,##0.00" => "C2",
        "0%" => "P0",
        "0.00%" => "P2",
        "0.00e+00" => "S2",
        "d-mmm-yy" | "dd-mmm-yy" => "D1",
        "d-mmm" | "dd-mmm" => "D2",
        "mmm-yy" => "D3",
        "mm-dd-yy" | "m/d/yy" | "mm/dd/yy" | "m/d/yyyy" | "mm/dd/yyyy" | "yyyy-mm-dd"
        | "m/d/yy h:mm" => "D4",
        "mm/dd" => "D5",
        "h:mm:ss am/pm" => "D6",
        "h:mm am/pm" => "D7",
        "h:mm:ss" | "hh:mm:ss" => "D8",
        "h:mm" | "hh:mm" => "D9",
        _ => return "G".into(),
    };
    let negative = sections.next().unwrap_or_default();
    let mut result = base.to_owned();
    if negative.to_ascii_lowercase().contains("[red]") {
        result.push('-');
    }
    if negative.contains('(') {
        result.push_str("()");
    }
    result
}

#[cfg(test)]
mod tests {
    use super::*;
    use setjoin_spreadsheet::ExcelDate;
    use Argument::{Array, Range, Reference, Value};

    fn loc(sheet_index: usize, a1: &str) -> CellLocation {
        CellLocation {
            sheet_index,
            address: CellAddr::from_a1(a1).expect("fixture address"),
        }
    }

    fn verifier(workbook: &Workbook) -> Verifier<'_> {
        Verifier {
            workbook,
            caller: loc(0, "AA7"),
        }
    }

    fn key(s: &str) -> Argument {
        Value(Text(s.into()))
    }

    #[test]
    fn only_na_separates_iserr_from_iserror() {
        let book = Workbook::new();
        let check = verifier(&book);
        for (literal, code) in [
            ("#NULL!", 1.0),
            ("#DIV/0!", 2.0),
            ("#VALUE!", 3.0),
            ("#REF!", 4.0),
            ("#NAME?", 5.0),
            ("#NUM!", 6.0),
            ("#N/A", 7.0),
            ("#GETTING_DATA", 8.0),
        ] {
            let args = [Value(Error(literal.into()))];
            assert_eq!(
                check.evaluate("ERROR.TYPE", &args),
                Ok(Number(code)),
                "{literal}"
            );
            assert_eq!(
                check.evaluate("ISERR", &args),
                Ok(Boolean(literal != "#N/A"))
            );
            assert_eq!(check.evaluate("ISERROR", &args), Ok(Boolean(true)));
            assert_eq!(
                check.evaluate("ISNA", &args),
                Ok(Boolean(literal == "#N/A"))
            );
            assert_eq!(check.evaluate("TYPE", &args), Ok(Number(16.0)));
        }
        let newer = [Value(Error("#SPILL!".into()))];
        assert_eq!(check.evaluate("ISERR", &newer), Ok(Boolean(true)));
        assert_eq!(check.evaluate("ISERROR", &newer), Ok(Boolean(true)));
        assert_eq!(
            check.evaluate("ERROR.TYPE", &newer),
            Ok(Error("#N/A".into()))
        );
    }

    #[test]
    fn predicates_do_not_coerce_text_booleans_or_blank_cells() {
        let book = Workbook::new();
        let check = verifier(&book);
        let date = ExcelDate::from_serial(60.0).expect("serial");
        for (value, code, predicate) in [
            (Empty, 1.0, "ISBLANK"),
            (Number(0.0), 1.0, "ISNUMBER"),
            (Date(date), 1.0, "ISNUMBER"),
            (Boolean(false), 4.0, "ISLOGICAL"),
            (Text(String::new()), 2.0, "ISTEXT"),
            (Text("42".into()), 2.0, "ISTEXT"),
            (Text("TRUE".into()), 2.0, "ISTEXT"),
            (Text("#N/A".into()), 2.0, "ISTEXT"),
        ] {
            let args = [Value(value)];
            for name in [
                "ISBLANK",
                "ISLOGICAL",
                "ISNUMBER",
                "ISTEXT",
                "ISERR",
                "ISERROR",
                "ISNA",
            ] {
                assert_eq!(
                    check.evaluate(name, &args),
                    Ok(Boolean(name == predicate)),
                    "{name} {args:?}"
                );
            }
            assert_eq!(
                check.evaluate("ISNONTEXT", &args),
                Ok(Boolean(predicate != "ISTEXT"))
            );
            assert_eq!(
                check.evaluate("ERROR.TYPE", &args),
                Ok(Error("#N/A".into()))
            );
            assert_eq!(check.evaluate("TYPE", &args), Ok(Number(code)));
        }
        assert_eq!(check.evaluate("TYPE", &[Array]), Ok(Number(64.0)));
        assert_eq!(
            check.evaluate("ISNUMBER", &[Array]),
            Err(VerifyError::RequiresScalar)
        );
    }

    #[test]
    fn metadata_is_workbook_local_and_deny_by_default() {
        let mut book = Workbook::new();
        book.add_sheet("Private").expect("sheet");
        book.set_cell_value(0, loc(0, "A1").address, Text("Directory".into()))
            .expect("selector");
        for (mode, label) in [
            (CalcMode::Manual, "Manual"),
            (CalcMode::Automatic, "Automatic"),
            (CalcMode::AutomaticExceptTables, "Automatic"),
        ] {
            book.set_calc_mode(mode).expect("mode");
            let check = verifier(&book);
            assert_eq!(
                check.evaluate("INFO", &[key("ReCaLc")]),
                Ok(Text(label.into()))
            );
            assert_eq!(check.evaluate("info", &[key("NUMFILE")]), Ok(Number(2.0)));
        }
        let check = verifier(&book);
        for selector in [
            "directory",
            "OSVERSION",
            "system",
            "release",
            "origin",
            "memavail",
            "memused",
            "totmem",
            "machine",
            "username",
            "env",
            "PATH",
            "recalc ",
            "filename\0",
            "../",
        ] {
            for name in ["CELL", "INFO"] {
                assert_eq!(
                    check.evaluate(name, &[key(selector)]),
                    Ok(value_error()),
                    "{name} {selector}"
                );
            }
        }
        assert_eq!(
            check.evaluate("INFO", &[Reference(loc(0, "A1"))]),
            Ok(value_error())
        );
        assert_eq!(
            check.evaluate("CELL", &[key("FILENAME")]),
            Ok(Text(String::new()))
        );
        assert_eq!(
            check.evaluate("CELL", &[key("filename"), Reference(loc(1, "A1"))]),
            Ok(Text(String::new()))
        );
    }

    #[test]
    fn cell_uses_the_upper_left_corner_and_the_callers_coordinates() {
        let mut book = Workbook::new();
        book.add_sheet("Other").expect("sheet");
        let target = loc(1, "XFD1048576");
        book.set_number_format(1, target.address, "$#,##0.00_);[Red]($#,##0.00)")
            .expect("currency");
        let check = verifier(&book);
        let range = Range {
            first: loc(1, "D3"),
            last: loc(1, "B7").address,
        };
        assert_eq!(
            check.evaluate("TYPE", std::slice::from_ref(&range)),
            Ok(Number(64.0))
        );
        assert_eq!(
            check.evaluate("CELL", &[key("address"), range]),
            Ok(Text("$B$3".into()))
        );
        for (selector, expected) in [
            ("AdDrEsS", Text("$XFD$1048576".into())),
            ("row", Number(1_048_576.0)),
            ("col", Number(16_384.0)),
            ("format", Text("C2-()".into())),
            ("contents", Number(0.0)),
            ("type", Text("b".into())),
        ] {
            assert_eq!(
                check.evaluate("CELL", &[key(selector), Reference(target)]),
                Ok(expected)
            );
        }
        assert_eq!(
            check.evaluate("CELL", &[key("address")]),
            Ok(Text("$AA$7".into()))
        );
        for selector in ["contents", "type"] {
            assert_eq!(check.evaluate("CELL", &[key(selector)]), Ok(value_error()));
        }
        assert_eq!(format_code("0.00%"), "P2");
        assert_eq!(format_code("yyyy-mm-dd"), "D4");
        assert_eq!(format_code("private custom text;[Red](0)"), "G");
    }

    #[test]
    fn cell_contents_are_evaluated_values_and_type_is_a_label() {
        let mut book = Workbook::new();
        let date = ExcelDate::from_ymd(2000, 1, 1).expect("date");
        for (input, contents, label) in [
            (Text(String::new()), Text(String::new()), "l"),
            (Boolean(true), Boolean(true), "v"),
            (Date(date), Number(36526.0), "v"),
            (Error("#N/A".into()), Error("#N/A".into()), "v"),
        ] {
            let target = loc(0, "A1");
            book.set_cell_value(0, target.address, input)
                .expect("input");
            let check = verifier(&book);
            assert_eq!(
                check.evaluate("CELL", &[key("contents"), Reference(target)]),
                Ok(contents)
            );
            assert_eq!(
                check.evaluate("CELL", &[key("type"), Reference(target)]),
                Ok(Text(label.into()))
            );
        }
    }

    #[test]
    fn stale_and_circular_references_cannot_verify_as_excel_errors() {
        let mut book = Workbook::new();
        let target = loc(0, "A1");
        let args = [Reference(target)];
        book.set_formula(0, target.address, "NA()")
            .expect("formula");
        assert_eq!(
            verifier(&book).evaluate("ISERROR", &args),
            Err(VerifyError::UnverifiedReference)
        );
        book.recalculate().expect("calculate");
        let check = verifier(&book);
        assert_eq!(check.verify("_xlfn.isna", &args, &Boolean(true)), Ok(()));
        assert_eq!(check.evaluate("_xlfn.ERROR.TYPE", &args), Ok(Number(7.0)));
        assert_eq!(
            check.verify("ISERR", &args, &Boolean(true)),
            Err(VerifyError::Mismatch)
        );
        assert_eq!(
            check.verify("ISNA", &args, &Number(1.0)),
            Err(VerifyError::Mismatch)
        );
        book.set_formula(0, target.address, "A1+1").expect("cycle");
        assert!(book.recalculate().expect("calculate").has_cycles());
        assert_eq!(
            verifier(&book).evaluate("ISERROR", &args),
            Err(VerifyError::UnverifiedReference)
        );
    }

    #[test]
    fn malformed_calls_and_broken_references_are_distinct() {
        let book = Workbook::new();
        let check = verifier(&book);
        for name in ["TYPE", "ISERR", "ERROR.TYPE", "INFO", "CELL"] {
            assert_eq!(check.evaluate(name, &[]), Ok(value_error()));
            assert_eq!(
                check.evaluate(name, &[key("a"), key("b"), key("c")]),
                Ok(value_error())
            );
        }
        assert_eq!(
            check.evaluate("CELL", &[key("row"), key("A1")]),
            Ok(value_error())
        );
        let missing = Reference(loc(usize::MAX, "A1"));
        assert_eq!(
            check.evaluate("CELL", &[key("row"), missing]),
            Ok(Error("#REF!".into()))
        );
        for selector in [key("directory"), Value(Number(1.0))] {
            assert_eq!(
                check.evaluate("CELL", &[selector, Value(Error("#REF!".into()))]),
                Ok(Error("#REF!".into()))
            );
        }
        assert_eq!(
            check.evaluate("UNKNOWN", &[]),
            Err(VerifyError::UnknownFunction)
        );
        for bad in [Number(f64::NAN), Error("#CYCLE!".into())] {
            assert_eq!(
                check.evaluate("CELL", &[key("address"), Value(bad.clone())]),
                Err(VerifyError::InvalidValue)
            );
            assert_eq!(
                check.evaluate("ISERROR", &[Value(bad)]),
                Err(VerifyError::InvalidValue)
            );
        }
    }
}
