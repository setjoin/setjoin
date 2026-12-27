//! X02 scalar transforms and the reference-aware PRODUCT aggregate.

use std::f64::consts::PI;
use std::vec::IntoIter;

use crate::eval::{collect_numbers, Value, ERR_DIV0, ERR_NAME, ERR_NUM, ERR_VALUE};

pub(crate) fn evaluate(name: &str, args: Vec<Value>) -> Value {
    // Excel stores newer worksheet functions with this OOXML prefix.
    let name = name.strip_prefix("_XLFN.").unwrap_or(name);
    if name == "PRODUCT" {
        return product(args);
    }
    calculate(name, args.into_iter()).unwrap_or_else(Value::Error)
}

fn required(args: &mut IntoIter<Value>) -> Result<Value, String> {
    args.next().ok_or_else(|| ERR_VALUE.to_owned())
}

fn number(args: &mut IntoIter<Value>) -> Result<f64, String> {
    required(args)?.coerce_number()
}

fn optional(args: &mut IntoIter<Value>, default: f64) -> Result<f64, String> {
    match args.next() {
        None | Some(Value::Empty) => Ok(default),
        Some(value) => value.coerce_number(),
    }
}

fn finite(value: f64) -> Result<Value, String> {
    if value.is_finite() {
        Ok(Value::Number(if value == 0.0 { 0.0 } else { value }))
    } else {
        Err(ERR_NUM.to_owned())
    }
}

fn calculate(name: &str, mut args: IntoIter<Value>) -> Result<Value, String> {
    // eval.rs has already checked every argument for cycles. Check counts
    // before operations that can return a domain error ahead of finite().
    let valid_arity = match name {
        "DECIMAL" | "MOD" | "QUOTIENT" | "POWER" => args.len() == 2,
        "EVEN" | "ODD" => args.len() == 1,
        "LOG" => (1..=2).contains(&args.len()),
        _ => true,
    };
    if !valid_arity {
        return Err(ERR_VALUE.to_owned());
    }
    let result = match name {
        "ABS" => number(&mut args)?.abs(),
        "ARABIC" => arabic(&required(&mut args)?.coerce_text()?)?,
        "BASE" => {
            let n = number(&mut args)?;
            let radix = number(&mut args)?.trunc();
            let width = optional(&mut args, 0.0)?;
            if args.len() != 0 {
                return Err(ERR_VALUE.to_owned());
            }
            return base(n, radix, width);
        }
        "CEILING.MATH" | "FLOOR.MATH" | "CEILING.PRECISE" | "FLOOR.PRECISE" | "ISO.CEILING" => {
            let n = number(&mut args)?;
            let step = optional(&mut args, 1.0)?.abs();
            let reverse = name.ends_with(".MATH") && optional(&mut args, 0.0)? != 0.0;
            let up = !name.starts_with("FLOOR") ^ (n < 0.0 && reverse);
            multiple(n, step, up)
        }
        "DECIMAL" => {
            let text = required(&mut args)?.coerce_text()?;
            decimal(&text, number(&mut args)?.trunc())?
        }
        "EVEN" | "ODD" => {
            let n = number(&mut args)?;
            let magnitude = n.abs().ceil();
            let increment = (magnitude % 2.0 == 1.0) != (name == "ODD");
            let rounded = magnitude + f64::from(increment);
            if increment && rounded % 2.0 == magnitude % 2.0 {
                return Err(ERR_NUM.to_owned());
            }
            if n < 0.0 {
                -rounded
            } else {
                rounded
            }
        }
        "EXP" => number(&mut args)?.exp(),
        "INT" => number(&mut args)?.floor(),
        "LN" => number(&mut args)?.ln(),
        "LOG" => {
            let n = number(&mut args)?;
            let base = optional(&mut args, 10.0)?;
            if n <= 0.0 || base <= 0.0 {
                return Err(ERR_NUM.to_owned());
            }
            if base == 1.0 {
                return Err(ERR_DIV0.to_owned());
            }
            if base == 10.0 {
                n.log10()
            } else {
                n.log(base)
            }
        }
        "LOG10" => number(&mut args)?.log10(),
        "MOD" | "QUOTIENT" => {
            let n = number(&mut args)?;
            let divisor = number(&mut args)?;
            if divisor == 0.0 {
                return Err(ERR_DIV0.to_owned());
            }
            let ratio = n / divisor;
            if !ratio.is_finite() {
                return Err(ERR_NUM.to_owned());
            }
            if decimal_multiple(n, divisor, ratio) {
                if name == "QUOTIENT" {
                    ratio.round()
                } else {
                    0.0
                }
            } else if name == "QUOTIENT" {
                ratio.trunc()
            } else {
                modulo(n, divisor)
            }
        }
        "PI" => PI,
        "POWER" => {
            let base = number(&mut args)?;
            let exponent = number(&mut args)?;
            if base == 0.0 && exponent < 0.0 {
                return Err(ERR_DIV0.to_owned());
            }
            if base == 0.0 && exponent == 0.0 {
                return Err(ERR_NUM.to_owned());
            }
            base.powf(exponent)
        }
        "ROMAN" => {
            let n = number(&mut args)?;
            let form = match args.next().map(Value::scalar).transpose()? {
                None | Some(Value::Empty | Value::Bool(true)) => 0.0,
                Some(Value::Bool(false)) => 4.0,
                Some(value) => value.coerce_number()?.trunc(),
            };
            if args.len() != 0 || !(0.0..4000.0).contains(&n) || !(0.0..=4.0).contains(&form) {
                return Err(ERR_VALUE.to_owned());
            }
            return Ok(Value::Text(roman(n as i32, form as usize)));
        }
        "SIGN" => {
            let n = number(&mut args)?;
            if n == 0.0 {
                0.0
            } else {
                n.signum()
            }
        }
        "SQRT" => number(&mut args)?.sqrt(),
        "SQRTPI" => (number(&mut args)? * PI).sqrt(),
        "TRUNC" => truncate(number(&mut args)?, optional(&mut args, 0.0)?.trunc()),
        _ => return Err(ERR_NAME.to_owned()),
    };
    if args.len() != 0 {
        return Err(ERR_VALUE.to_owned());
    }
    finite(result)
}

fn product(args: Vec<Value>) -> Value {
    if args.len() > 255 {
        return Value::Error(ERR_VALUE.to_owned());
    }
    let mut seen = false;
    let mut product = 1.0;
    for arg in args {
        if let Err(error) = collect_numbers(arg, &mut product, |acc, n| {
            seen = true;
            *acc *= n;
            Ok(())
        }) {
            return error;
        }
    }
    finite(if seen { product } else { 0.0 }).unwrap_or_else(Value::Error)
}

// Split the shortest round-trip decimal into coefficient * 10^exponent.
fn decimal_parts(value: f64) -> Option<(u128, i32)> {
    let text = format!("{:e}", value.abs());
    let (mantissa, exponent) = text.split_once('e')?;
    let digits = mantissa.replace('.', "");
    let scale = exponent.parse::<i32>().ok()? - (digits.len() as i32 - 1);
    Some((digits.parse().ok()?, scale))
}

// Division can miss a decimal multiple by one float (e.g. 0.3/0.1). Verify
// the candidate by exact decimal multiplication so adjacent inputs stay distinct.
fn decimal_multiple(n: f64, step: f64, ratio: f64) -> bool {
    let candidate = ratio.abs().round();
    if step.fract() == 0.0 || !(1.0..=9_007_199_254_740_992.0).contains(&candidate) {
        return false;
    }
    let Some((coefficient, mut exponent)) = decimal_parts(step) else {
        return false;
    };
    // At most 17 significant digits times a 53-bit integer fits in u128.
    let mut product = coefficient * candidate as u128;
    while product.is_multiple_of(10) {
        product /= 10;
        exponent += 1;
    }
    decimal_parts(n) == Some((product, exponent))
}

fn modulo(n: f64, divisor: f64) -> f64 {
    let remainder = n % divisor;
    if remainder != 0.0 && remainder.is_sign_negative() != divisor.is_sign_negative() {
        remainder + divisor
    } else {
        remainder
    }
}

fn multiple(n: f64, step: f64, up: bool) -> f64 {
    if step == 0.0 || n == 0.0 {
        return 0.0;
    }
    let ratio = n / step;
    // When only the quotient overflows, the step is too small to change
    // the represented input. A genuinely overflowing final product still fails.
    if !ratio.is_finite() || decimal_multiple(n, step, ratio) {
        return n;
    }
    if ratio == 0.0 {
        // Division underflow still has a direction.
        return if up == (n > 0.0) {
            step.copysign(n)
        } else {
            0.0
        };
    }
    let rounded = if up { ratio.ceil() } else { ratio.floor() };
    rounded * step
}

// Work on the shortest decimal representation. Scaling by 10^digits can
// overflow or drop the last retained digit (for example 0.29 * 100).
fn truncate(n: f64, digits: f64) -> f64 {
    if digits == 0.0 {
        return n.trunc();
    }
    if digits < -308.0 {
        return 0.0;
    }
    if digits >= 324.0 {
        return n;
    }
    let mut text = n.abs().to_string();
    let point = text.find('.').unwrap_or(text.len());
    if digits > 0.0 {
        text.truncate(point + 1 + digits as usize);
    } else {
        let keep = point.saturating_sub((-digits) as usize);
        if keep == 0 {
            return 0.0;
        }
        text.truncate(keep);
        text.extend(std::iter::repeat_n('0', point - keep));
    }
    text.parse::<f64>().unwrap_or(f64::NAN).copysign(n)
}

fn base(n: f64, radix: f64, width: f64) -> Result<Value, String> {
    if !(0.0..9_007_199_254_740_992.0).contains(&n)
        || !(2.0..=36.0).contains(&radix)
        || !(0.0..256.0).contains(&width)
    {
        return Err(ERR_NUM.to_owned());
    }
    let mut n = n as u64;
    let radix = radix as u64;
    let mut digits = String::new();
    loop {
        let digit = char::from_digit((n % radix) as u32, radix as u32).ok_or(ERR_NUM)?;
        digits.push(digit.to_ascii_uppercase());
        n /= radix;
        if n == 0 {
            break;
        }
    }
    let padding = (width as usize).saturating_sub(digits.len());
    digits.extend(std::iter::repeat_n('0', padding));
    Ok(Value::Text(digits.chars().rev().collect()))
}

fn decimal(text: &str, radix: f64) -> Result<f64, String> {
    if !(2.0..=36.0).contains(&radix) || text.len() > 255 {
        return Err(ERR_NUM.to_owned());
    }
    let mut value = 0.0;
    for ch in text.trim_start_matches(' ').chars() {
        let digit = ch.to_digit(radix as u32).ok_or(ERR_NUM)?;
        value = value * radix + f64::from(digit);
    }
    Ok(value)
}

const SYMBOLS: [(char, i32); 7] = [
    ('M', 1000),
    ('D', 500),
    ('C', 100),
    ('L', 50),
    ('X', 10),
    ('V', 5),
    ('I', 1),
];

fn roman(mut n: i32, form: usize) -> String {
    let mut result = String::new();
    for (i, &(symbol, value)) in SYMBOLS.iter().enumerate() {
        while n >= value {
            result.push(symbol);
            n -= value;
        }
        // Classic subtraction uses C before M/D, X before C/L and I
        // before X/V. Each higher form permits one smaller subtractor.
        let classic = (i / 2 + 1) * 2;
        let limit = (classic + form + 1).min(SYMBOLS.len());
        for &(prefix, amount) in SYMBOLS[..limit].iter().skip(classic).rev() {
            if n >= value - amount {
                result.push(prefix);
                result.push(symbol);
                n -= value - amount;
                break;
            }
        }
    }
    result
}

fn arabic(text: &str) -> Result<f64, String> {
    if text.encode_utf16().nth(255).is_some() {
        return Err(ERR_VALUE.to_owned());
    }
    let text = text.trim_matches(' ');
    if text.is_empty() {
        return Ok(0.0);
    }
    let (sign, digits) = match text.strip_prefix('-') {
        Some(rest) => (-1.0, rest),
        None => (1.0, text),
    };
    if digits.is_empty() {
        return Err(ERR_VALUE.to_owned());
    }
    let mut total = 0;
    // Subtract every symbol below the largest one to its right (IIV = 5-1-1).
    let mut largest = 0;
    for ch in digits.chars().rev() {
        let &(_, value) = SYMBOLS
            .iter()
            .find(|&&(c, _)| c == ch.to_ascii_uppercase())
            .ok_or(ERR_VALUE)?;
        total += if value < largest { -value } else { value };
        largest = largest.max(value);
    }
    Ok(sign * f64::from(total))
}
