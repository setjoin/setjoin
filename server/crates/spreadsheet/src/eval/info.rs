//! Information functions consume evaluated arguments after the common
//! cycle and budget checks. Workbook metadata is the only context available.

use super::{
    apply_elementwise_unary, read_cell_value, value_work_units, CellAddr, CellLocation,
    EvalContext, Value, ERR_DIV0, ERR_NA, ERR_NAME, ERR_NUM, ERR_REF, ERR_SPILL, ERR_VALUE,
};
use crate::formula::render_column;

pub(crate) fn uses_sheet_layout(name: &str) -> bool {
    let name = name.to_ascii_uppercase();
    matches!(
        name.strip_prefix("_XLFN.").unwrap_or(&name),
        "SHEET" | "SHEETS" | "INFO"
    )
}

pub(super) fn evaluate(
    name: &str,
    args: Vec<Value>,
    sheet_index: usize,
    ctx: &mut EvalContext<'_>,
) -> Value {
    // Excel stores newer functions with the OOXML compatibility prefix.
    let name = name.strip_prefix("_XLFN.").unwrap_or(name);
    match name {
        "NA" if args.is_empty() => Value::error(ERR_NA),
        "SHEET" if args.is_empty() => Value::Number((sheet_index + 1) as f64),
        "SHEETS" if args.is_empty() => Value::Number(ctx.workbook.sheet_count() as f64),
        "CELL" if args.len() <= 2 => {
            let mut args = args.into_iter();
            let Some(key) = args.next() else {
                return Value::error(ERR_VALUE);
            };
            cell(key, args.next(), ctx)
        }
        "NA" | "CELL" => Value::error(ERR_VALUE),
        "INFO" | "ISREF" | "ISFORMULA" | "SHEET" | "SHEETS" | "TYPE" | "ERROR.TYPE" | "ISERR"
        | "ISERROR" | "ISNA" | "ISBLANK" | "ISLOGICAL" | "ISNONTEXT" | "ISNUMBER" | "ISTEXT"
        | "ISEVEN" | "ISODD" | "N" => {
            let Ok([arg]) = <[Value; 1]>::try_from(args) else {
                return Value::error(ERR_VALUE);
            };
            match name {
                "INFO" => info(arg, ctx),
                "ISREF" => Value::Bool(location(&arg).is_some()),
                // A missing argument selected by IF is not a blank cell.
                "ISBLANK" if matches!(arg, Value::Empty) => Value::Bool(ctx.lambdas.in_callback()),
                "ISFORMULA" | "SHEET" | "SHEETS" => sheet_attribute(name, arg, ctx),
                "TYPE" => Value::Number(match arg.dereference() {
                    Value::Empty | Value::Number(_) => 1.0,
                    Value::Text(_) => 2.0,
                    Value::Bool(_) => 4.0,
                    Value::Error(_) => 16.0,
                    Value::Range(_) | Value::RangeRef { .. } | Value::Array { .. } => 64.0,
                    Value::Lambda(_) | Value::Reference(..) => return Value::error(ERR_VALUE),
                }),
                _ => apply_elementwise_unary(arg, ctx, |v| scalar(name, v.dereference())),
            }
        }
        _ => Value::error(ERR_NAME),
    }
}

fn scalar(name: &str, value: Value) -> Value {
    match name {
        "ERROR.TYPE" => Value::Number(match value.error_literal() {
            Some("#NULL!") => 1.0,
            Some(ERR_DIV0) => 2.0,
            Some(ERR_VALUE) => 3.0,
            Some(ERR_REF) => 4.0,
            Some(ERR_NAME) => 5.0,
            Some(ERR_NUM) => 6.0,
            Some(ERR_NA) => 7.0,
            Some("#GETTING_DATA") => 8.0,
            Some(ERR_SPILL) => 9.0,
            _ => return Value::error(ERR_NA),
        }),
        "ISERR" => Value::Bool(value.error_literal().is_some_and(|error| error != ERR_NA)),
        "ISERROR" => Value::Bool(value.error_literal().is_some()),
        "ISNA" => Value::Bool(value.error_literal() == Some(ERR_NA)),
        "ISBLANK" => Value::Bool(matches!(value, Value::Empty)),
        "ISLOGICAL" => Value::Bool(matches!(value, Value::Bool(_))),
        "ISNONTEXT" => Value::Bool(!matches!(value, Value::Text(_))),
        "ISNUMBER" => Value::Bool(matches!(value, Value::Number(_))),
        "ISTEXT" => Value::Bool(matches!(value, Value::Text(_))),
        "ISEVEN" | "ISODD" => {
            if matches!(value, Value::Bool(_)) {
                return Value::error(ERR_VALUE);
            }
            match value.coerce_number() {
                Ok(number) => Value::Bool((number.trunc() % 2.0 == 0.0) == (name == "ISEVEN")),
                Err(error) => Value::Error(error),
            }
        }
        "N" => match value {
            Value::Number(_) | Value::Error(_) => value,
            Value::Bool(true) => Value::Number(1.0),
            _ => Value::Number(0.0),
        },
        _ => Value::error(ERR_NAME),
    }
}

/// Computed arrays can have an origin for implicit intersection, but only
/// actual references (including a live spill) identify workbook cells.
fn location(value: &Value) -> Option<CellLocation> {
    match value {
        Value::Reference(_, Some((sheet_index, address))) => Some(CellLocation {
            sheet_index: *sheet_index,
            address: *address,
        }),
        Value::RangeRef { origin, .. } => Some(CellLocation {
            sheet_index: origin.sheet,
            address: CellAddr::new(origin.row_start, origin.column_start).ok()?,
        }),
        _ => None,
    }
}

fn sheet_attribute(name: &str, arg: Value, ctx: &mut EvalContext<'_>) -> Value {
    if let Some(CellLocation {
        sheet_index,
        address,
    }) = location(&arg)
    {
        return match name {
            "SHEET" => Value::Number((sheet_index + 1) as f64),
            "SHEETS" => Value::Number(1.0),
            _ => Value::Bool(
                ctx.workbook
                    .cell(sheet_index, address)
                    .is_some_and(|cell| cell.formula.is_some()),
            ),
        };
    }
    match (name, arg) {
        ("SHEET", Value::Text(text)) => {
            // Bound case folding even for long computed strings.
            if text.chars().take(32).count() > 31 {
                return Value::error(ERR_NA);
            }
            if !ctx.charge(ctx.workbook.sheet_count()) {
                return Value::error(ERR_VALUE);
            }
            match ctx.workbook.sheet_index(&text) {
                Some(index) => Value::Number((index + 1) as f64),
                None => Value::error(ERR_NA),
            }
        }
        (_, Value::Error(error)) if error == ERR_REF || name == "SHEET" => Value::Error(error),
        ("SHEETS", _) => Value::error(ERR_REF),
        _ => Value::error(ERR_VALUE),
    }
}

fn cell(key: Value, reference: Option<Value>, ctx: &mut EvalContext<'_>) -> Value {
    let key = match key.coerce_text() {
        Ok(key) => key.to_ascii_lowercase(),
        Err(error) => return Value::Error(error),
    };
    let target = match &reference {
        Some(value) => match location(value) {
            Some(loc) => loc,
            None if value.error_literal() == Some(ERR_REF) => return Value::error(ERR_REF),
            None => return Value::error(ERR_VALUE),
        },
        None if key == "filename" => return Value::Text(String::new()),
        None => match ctx.current_cell {
            Some((sheet_index, address)) => CellLocation {
                sheet_index,
                address,
            },
            None => return Value::error(ERR_VALUE),
        },
    };
    let CellLocation {
        sheet_index,
        address,
    } = target;
    match key.as_str() {
        "address" => Value::Text(format!(
            "${}${}",
            render_column(address.column()),
            address.row()
        )),
        "row" => Value::Number(f64::from(address.row())),
        "col" => Value::Number(f64::from(address.column())),
        "filename" => Value::Text(String::new()),
        "format" => {
            let workbook = ctx.workbook;
            let style = workbook
                .cell(sheet_index, address)
                .and_then(|cell| cell.style)
                .unwrap_or(0);
            let code = workbook.styles.number_format(style).unwrap_or("General");
            if !ctx.charge_text(code) {
                return Value::error(ERR_VALUE);
            }
            Value::Text(format_code(code))
        }
        "contents" | "type" => {
            let value = match reference {
                Some(Value::Reference(value, _)) => *value,
                Some(Value::RangeRef { .. }) => {
                    // Sparse items can skip a blank upper-left cell.
                    let value = read_cell_value(ctx.workbook, ctx.overlay, sheet_index, address);
                    if !ctx.charge(value_work_units(&value)) {
                        return Value::error(ERR_VALUE);
                    }
                    value
                }
                _ => return Value::error(ERR_VALUE),
            };
            if key == "type" {
                let kind = match value {
                    Value::Empty => "b",
                    Value::Text(_) => "l",
                    _ => "v",
                };
                Value::Text(kind.to_owned())
            } else if value == Value::Empty {
                Value::Number(0.0)
            } else {
                value
            }
        }
        _ => Value::error(ERR_VALUE),
    }
}

fn format_code(code: &str) -> String {
    let lower = code.to_ascii_lowercase();
    let mut sections = lower.split(';');
    let positive = sections
        .next()
        .unwrap_or_default()
        .trim_end_matches("_)")
        .trim_end();
    let negative = sections.next().unwrap_or_default();
    let base = match positive {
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
        "mm-dd-yy" | "m/d/yy" | "mm/dd/yy" | "m/d/yyyy" | "mm/dd/yyyy" | "yyyy-mm-dd" => "D4",
        "m/d/yy h:mm" => "D4",
        "mm/dd" => "D5",
        "h:mm:ss am/pm" => "D6",
        "h:mm am/pm" => "D7",
        "h:mm:ss" | "hh:mm:ss" => "D8",
        "h:mm" | "hh:mm" => "D9",
        _ => return "G".to_owned(),
    };
    let mut result = base.to_owned();
    if negative.contains("[red]") {
        result.push('-');
    }
    if negative.contains('(') {
        result.push_str("()");
    }
    result
}

/// Deliberately closed allowlist. Never consult process or host metadata.
fn info(key: Value, ctx: &EvalContext<'_>) -> Value {
    let key = match key.coerce_text() {
        Ok(key) => key.to_ascii_lowercase(),
        Err(error) => return Value::Error(error),
    };
    match key.as_str() {
        "numfile" => Value::Number(ctx.workbook.sheet_count() as f64),
        "recalc" => {
            let manual = ctx.workbook.calc_mode() == crate::CalcMode::Manual;
            Value::Text(if manual { "Manual" } else { "Automatic" }.to_owned())
        }
        _ => Value::error(ERR_VALUE),
    }
}

#[cfg(test)]
mod tests {
    use crate::{CellAddr, CellValue, Result, Workbook};

    #[test]
    fn error_type_tracks_blocked_spill_and_recovery() -> Result<()> {
        let mut book = Workbook::new();
        let a1 = CellAddr::new(1, 1)?;
        let a2 = CellAddr::new(2, 1)?;
        let b1 = CellAddr::new(1, 2)?;
        book.set_cell_value(0, a2, CellValue::Number(99.0))?;
        book.set_formula(0, a1, "SEQUENCE(2)")?;
        book.set_formula(0, b1, "ERROR.TYPE(A1)")?;
        book.recalculate()?;
        assert_eq!(
            book.effective_value(0, a1),
            Some(&CellValue::Error("#SPILL!".into()))
        );
        assert_eq!(book.effective_value(0, b1), Some(&CellValue::Number(9.0)));

        book.clear_cell(0, a2)?;
        book.recalculate_incremental()?;
        assert_eq!(book.effective_value(0, a2), Some(&CellValue::Number(2.0)));
        assert_eq!(
            book.effective_value(0, b1),
            Some(&CellValue::Error("#N/A".into()))
        );
        Ok(())
    }
}
