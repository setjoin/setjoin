//! Compatibility functions whose signatures predate the dotted names.
mod distributions;
mod math;
mod samples;

use super::{
    collect_plain_numbers, materialize_value_to_array, EvalContext, Value, ERR_DIV0, ERR_NA,
    ERR_NAME, ERR_NUM, ERR_VALUE,
};

type Numeric = Result<f64, Value>;
fn num() -> Value {
    Value::error(ERR_NUM)
}
fn invalid() -> Value {
    Value::error(ERR_VALUE)
}
fn finite(x: f64) -> Numeric {
    if x.is_finite() {
        Ok(x)
    } else {
        Err(num())
    }
}
fn number(value: Value) -> Numeric {
    finite(value.coerce_number().map_err(Value::Error)?)
}

pub(super) fn evaluate(name: &str, args: Vec<Value>, ctx: &mut EvalContext<'_>) -> Value {
    let result = match name {
        "MODE" | "STDEV" | "STDEVP" | "VAR" | "VARP" | "PERCENTILE" | "PERCENTRANK"
        | "QUARTILE" | "RANK" | "COVAR" | "FTEST" | "CHITEST" | "TTEST" | "ZTEST" => {
            samples::calculate(name, args, ctx)
        }
        _ => distributions::calculate(name, args),
    };
    match result.and_then(finite) {
        Ok(n) => Value::Number(n),
        Err(value) => value,
    }
}

fn multiple(x: f64, step: f64, ceiling: bool) -> Numeric {
    if x == 0.0 {
        return Ok(0.0);
    }
    if step == 0.0 {
        return if ceiling {
            Ok(0.0)
        } else {
            Err(Value::error(ERR_DIV0))
        };
    }
    if x > 0.0 && step < 0.0 {
        return Err(num());
    }
    let q = finite(x / step)?;
    // Preserve decimal multiples such as 0.3/0.1 across binary conversion.
    if q.round() != 0.0 && (q - q.round()).abs() <= 2.0 * f64::EPSILON * q.abs() {
        return Ok(x);
    }
    Ok(step * if ceiling { q.ceil() } else { q.floor() })
}
