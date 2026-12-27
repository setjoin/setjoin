//! Offline cube calls. Connection names and MDX are opaque workbook data.

use super::{Value, ERR_NA, ERR_NAME, ERR_VALUE};

pub(super) fn evaluate(name: &str, args: Vec<Value>) -> Value {
    let name = name.strip_prefix("_XLFN.").unwrap_or(name);
    let arity_ok = match name {
        "CUBEMEMBER" => (2..=3).contains(&args.len()),
        "CUBEMEMBERPROPERTY" => args.len() == 3,
        "CUBEKPIMEMBER" | "CUBERANKEDMEMBER" => (3..=4).contains(&args.len()),
        "CUBESET" => (2..=5).contains(&args.len()),
        "CUBESETCOUNT" => args.len() == 1,
        "CUBEVALUE" => !args.is_empty(),
        _ => return Value::error(ERR_NAME),
    };
    if !arity_ok {
        return Value::error(ERR_VALUE);
    }

    // evaluate_call has already checked every argument for internal cycles.
    // Preserve ordinary errors before rejecting types or the missing provider.
    if let Some(error) = args.iter().find_map(first_error) {
        return Value::error(error);
    }
    // No Value variant represents a resolved set. A caption is just text.
    if name == "CUBESETCOUNT" {
        return Value::error(ERR_VALUE);
    }

    let args: Vec<_> = args.into_iter().map(Value::dereference).collect();
    let Some((connection, rest)) = args.split_first() else {
        return Value::error(ERR_VALUE);
    };
    let valid = text(connection)
        && match (name, rest) {
            ("CUBEMEMBER", [member, ..]) => expression(member) && caption(rest.get(1)),
            ("CUBEMEMBERPROPERTY", [member, property]) => expression(member) && text(property),
            ("CUBEKPIMEMBER", [kpi, property, ..]) => {
                text(kpi) && integer(property, 1.0, 6.0) && caption(rest.get(2))
            }
            ("CUBERANKEDMEMBER", [set, rank, ..]) => {
                expression(set) && integer(rank, 1.0, f64::MAX) && caption(rest.get(2))
            }
            ("CUBESET", [set, ..]) => {
                expression(set) && caption(rest.get(1)) && sort(rest.get(2), rest.get(3))
            }
            ("CUBEVALUE", members) => members.iter().all(expression),
            _ => false,
        };
    Value::error(if valid { ERR_NA } else { ERR_VALUE })
}

fn first_error(value: &Value) -> Option<&str> {
    match value {
        Value::Range(items)
        | Value::RangeRef { items, .. }
        | Value::Array { values: items, .. } => items.iter().find_map(first_error),
        _ => value.error_literal(),
    }
}

fn text(value: &Value) -> bool {
    matches!(value, Value::Text(s) if !s.trim().is_empty())
}

fn expression(value: &Value) -> bool {
    // Check member tuples and sets without expanding sparse whole-column ranges.
    if let Value::RangeRef { origin, items, .. } = value {
        let rows = u64::from(origin.row_end - origin.row_start + 1);
        let cols = u64::from(origin.column_end - origin.column_start + 1);
        return items.len() as u64 == rows * cols && items.iter().all(text);
    }
    text(value)
}

fn caption(value: Option<&Value>) -> bool {
    matches!(value, None | Some(Value::Empty | Value::Text(_)))
}

fn integer(value: &Value, min: f64, max: f64) -> bool {
    matches!(value, Value::Number(n) if (min..=max).contains(n) && n.fract() == 0.0)
}

fn sort(order: Option<&Value>, by: Option<&Value>) -> bool {
    let requires_key = match order {
        None | Some(Value::Empty) => false,
        Some(value) if integer(value, 0.0, 6.0) => matches!(value, Value::Number(1.0 | 2.0)),
        _ => return false,
    };
    match by {
        None | Some(Value::Empty) => !requires_key,
        Some(key) => text(key),
    }
}
