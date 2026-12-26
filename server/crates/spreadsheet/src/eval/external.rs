//! The two local transforms are the only successful operations here.
//! Disabled functions have no host, transport or provider interface.

use super::{CellValue, EvalContext, Value, ERR_NA, ERR_NAME, ERR_VALUE, MAX_TEXT_UNITS};

mod xpath;

fn canonical(name: &str) -> &str {
    name.strip_prefix("_XLFN.").unwrap_or(name)
}

fn blocked_error(name: &str) -> Option<&'static str> {
    match name {
        "CALL" | "REGISTER.ID" | "WEBSERVICE" => Some(ERR_VALUE),
        "RTD" => Some(ERR_NA),
        "IMAGE" | "STOCKHISTORY" | "DETECTLANGUAGE" | "TRANSLATE" => Some("#BLOCKED!"),
        _ => None,
    }
}

/// A clean save normally preserves imported caches. A successful display
/// value for a directly blocked call is impossible even before first calc.
/// Leave wrappers such as IFERROR alone and preserve propagated errors.
pub(crate) fn guard_imported_cache(formula: &str, value: CellValue) -> CellValue {
    if matches!(value, CellValue::Error(_)) {
        return value;
    }
    let start = formula
        .trim_start_matches(|c: char| c.is_whitespace() || matches!(c, '(' | '@' | '+' | '-'));
    let Some((name, _)) = start.split_once('(') else {
        return value;
    };
    match blocked_error(canonical(&name.trim().to_ascii_uppercase())) {
        Some(error) => CellValue::Error(error.to_owned()),
        None => value,
    }
}

pub(super) fn evaluate(name: &str, args: Vec<Value>, ctx: &mut EvalContext<'_>) -> Value {
    let name = canonical(name);
    if let Some(error) = blocked_error(name) {
        // evaluate_call already checked every argument for internal cycles.
        let args = match args
            .into_iter()
            .map(Value::scalar)
            .collect::<Result<Vec<_>, _>>()
        {
            Ok(args) => args,
            Err(error) => return Value::Error(error),
        };
        let valid = match name {
            "RTD" => (3..=255).contains(&args.len()),
            "IMAGE" => image_shape(&args),
            "STOCKHISTORY" => stock_shape(&args),
            // Invalid and blocked calls have the same #VALUE! result.
            _ => true,
        };
        return Value::error(if valid { error } else { ERR_VALUE });
    }

    let mut text = args.into_iter().map(Value::coerce_text);
    match name {
        "ENCODEURL" if text.len() == 1 => match text.next() {
            Some(Ok(input)) => encode_url(&input, ctx),
            Some(Err(error)) => Value::Error(error),
            None => Value::error(ERR_VALUE),
        },
        "FILTERXML" if text.len() == 2 => match (text.next(), text.next()) {
            (Some(Ok(xml)), Some(Ok(path))) => {
                xpath::filter(&xml, &path, ctx).unwrap_or_else(|| Value::error(ERR_VALUE))
            }
            (Some(Err(error)), _) | (_, Some(Err(error))) => Value::Error(error),
            _ => Value::error(ERR_VALUE),
        },
        "ENCODEURL" | "FILTERXML" => Value::error(ERR_VALUE),
        _ => Value::error(ERR_NAME),
    }
}

fn option_code(value: &Value, max: u8) -> bool {
    matches!(value, Value::Empty)
        || matches!(value, Value::Number(n) if n.fract() == 0.0 && (0.0..=f64::from(max)).contains(n))
}

fn image_shape(args: &[Value]) -> bool {
    let [Value::Text(source), ..] = args else {
        return false;
    };
    if args.len() > 5
        || !source
            .get(..8)
            .is_some_and(|s| s.eq_ignore_ascii_case("https://"))
        || source.len() == 8
        || source.contains(char::is_whitespace)
        || !matches!(args.get(1), None | Some(Value::Text(_) | Value::Empty))
        || args.get(2).is_some_and(|v| !option_code(v, 3))
    {
        return false;
    }
    let custom = matches!(args.get(2), Some(Value::Number(3.0)));
    let mut has_dimension = false;
    for dimension in args.iter().skip(3) {
        match dimension {
            Value::Empty => {}
            Value::Number(n) if *n > 0.0 && n.fract() == 0.0 => has_dimension = true,
            _ => return false,
        }
    }
    custom == has_dimension
}

fn stock_shape(args: &[Value]) -> bool {
    let [Value::Text(symbol), start, rest @ ..] = args else {
        return false;
    };
    let date = |v: &Value| {
        matches!(v, Value::Number(_)) || matches!(v, Value::Text(s) if !s.trim().is_empty())
    };
    !symbol.trim().is_empty()
        && date(start)
        && rest.len() <= 9
        && rest
            .first()
            .is_none_or(|v| matches!(v, Value::Empty) || date(v))
        && rest.iter().skip(1).take(2).all(|v| option_code(v, 2))
        && rest.iter().skip(3).all(|v| option_code(v, 5))
}

fn encode_url(input: &str, ctx: &mut EvalContext<'_>) -> Value {
    const HEX: &[u8] = b"0123456789ABCDEF";
    // ASCII output is at least one byte per input byte, so this also
    // bounds UTF-16 input units before computing the exact allocation.
    if input.len() > MAX_TEXT_UNITS || !ctx.charge_text(input) {
        return Value::error(ERR_VALUE);
    }
    let unreserved = |b: u8| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~');
    let len = input
        .bytes()
        .map(|b| if unreserved(b) { 1 } else { 3 })
        .sum::<usize>();
    if len > MAX_TEXT_UNITS || !ctx.charge(len) {
        return Value::error(ERR_VALUE);
    }
    let mut output = String::with_capacity(len);
    for b in input.bytes() {
        if unreserved(b) {
            output.push(char::from(b));
        } else {
            output.push('%');
            output.push(char::from(HEX[usize::from(b >> 4)]));
            output.push(char::from(HEX[usize::from(b & 15)]));
        }
    }
    Value::Text(output)
}
