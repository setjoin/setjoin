//! Scalar trigonometric and hyperbolic worksheet functions (X03).

use crate::eval::Value;

const RECIPROCAL_LIMIT: f64 = (1 << 27) as f64;

pub(crate) enum Function {
    Unary(fn(f64) -> f64),
    Atan2,
}

/// Names arrive uppercased. Excel stores the eight newer functions with
/// an OOXML future-function prefix. Keep other prefixed names unknown.
pub(crate) fn lookup(name: &str) -> Option<Function> {
    let name = match name.strip_prefix("_XLFN.") {
        Some(n @ ("ACOT" | "ACOTH" | "COT" | "COTH" | "CSC" | "CSCH" | "SEC" | "SECH")) => n,
        _ => name,
    };
    let unary: fn(f64) -> f64 = match name {
        "ACOS" => f64::acos,
        "ACOSH" => f64::acosh,
        "ACOT" => |x| 1.0_f64.atan2(x),
        "ACOTH" => acoth,
        "ASIN" => f64::asin,
        "ASINH" => f64::asinh,
        "ATAN" => f64::atan,
        "ATAN2" => return Some(Function::Atan2),
        // The negative branch of atanh loses precision near -1 on Windows.
        "ATANH" => |x| x.abs().atanh().copysign(x),
        "COS" => f64::cos,
        "COSH" => f64::cosh,
        "COT" => |x| x.tan().recip(),
        "COTH" => |x| x.tanh().recip(),
        "CSC" => |x| x.sin().recip(),
        "CSCH" => csch,
        "DEGREES" => f64::to_degrees,
        "RADIANS" => f64::to_radians,
        "SEC" => |x| x.cos().recip(),
        "SECH" => sech,
        "SIN" => f64::sin,
        "SINH" => f64::sinh,
        "TAN" => f64::tan,
        "TANH" => f64::tanh,
        _ => return None,
    };
    Some(Function::Unary(unary))
}

impl Function {
    pub(crate) fn evaluate(
        self,
        name: &str,
        mut args: impl ExactSizeIterator<Item = Result<f64, String>>,
    ) -> Value {
        let Self::Unary(unary) = self else {
            return atan2(args);
        };
        if args.len() != 1 {
            return Value::Error("#VALUE!".into());
        }
        let x = match args.next() {
            Some(Ok(x)) if x.is_finite() => x,
            Some(Ok(_)) => return Value::Error("#NUM!".into()),
            Some(Err(error)) => return Value::Error(error),
            None => return Value::Error("#VALUE!".into()),
        };
        match name.strip_prefix("_XLFN.").unwrap_or(name) {
            "COT" | "COTH" | "CSC" | "CSCH" if x == 0.0 => Value::Error("#DIV/0!".into()),
            "COT" | "COTH" | "CSC" | "CSCH" | "SEC" | "SECH" if x.abs() >= RECIPROCAL_LIMIT => {
                Value::Error("#NUM!".into())
            }
            _ => finite(unary(x)),
        }
    }
}

fn atan2(mut args: impl ExactSizeIterator<Item = Result<f64, String>>) -> Value {
    if args.len() != 2 {
        return Value::Error("#VALUE!".into());
    }
    match (args.next(), args.next()) {
        (Some(Err(error)), _) | (_, Some(Err(error))) => Value::Error(error),
        (Some(Ok(x)), Some(Ok(y))) => {
            if !x.is_finite() || !y.is_finite() {
                return Value::Error("#NUM!".into());
            }
            if x == 0.0 && y == 0.0 {
                return Value::Error("#DIV/0!".into());
            }
            // Excel takes (x, y) and returns (-pi, pi], even for negative zero.
            let y = if y == 0.0 { 0.0 } else { y };
            finite(y.atan2(x))
        }
        _ => Value::Error("#VALUE!".into()),
    }
}

fn acoth(x: f64) -> f64 {
    if x.abs() <= 1.0 {
        return f64::NAN;
    }
    // Avoid cancellation for large x and rounding 1/x near the poles.
    (0.5 * (2.0 / (x.abs() - 1.0)).ln_1p()).copysign(x)
}

// Scale both fractions by exp(-|x|) so sinh/cosh cannot overflow before
// taking the reciprocal. exp_m1 also preserves the small CSCH denominator.
fn csch(x: f64) -> f64 {
    let t = -x.abs();
    (2.0 * t.exp() / -(2.0 * t).exp_m1()).copysign(x)
}

fn sech(x: f64) -> f64 {
    let t = (-x.abs()).exp();
    2.0 * t / (1.0 + t * t)
}

// Convert domain errors and overflow before an enclosing IFERROR sees them.
fn finite(result: f64) -> Value {
    if result.is_finite() {
        Value::Number(result)
    } else {
        Value::Error("#NUM!".into())
    }
}
