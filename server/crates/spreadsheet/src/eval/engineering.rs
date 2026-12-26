//! Scalar engineering functions. The caller has already evaluated every argument
//! and checked for cycles and budget exhaustion.

mod units;

use super::{EvalContext, Value, ERR_NAME, ERR_NUM, ERR_VALUE};

pub(super) fn evaluate(name: &str, args: Vec<Value>) -> Result<Value, String> {
    // Excel stores the newer bit functions with this prefix in XLSX.
    let name = name.strip_prefix("_XLFN.").unwrap_or(name);
    match name {
        "CONVERT" => {
            let [number, from, to]: [Value; 3] = args.try_into().map_err(|_| ERR_VALUE)?;
            let number = number.coerce_number()?;
            units::convert(number, &from.coerce_text()?, &to.coerce_text()?).map(Value::Number)
        }
        "DELTA" | "GESTEP" => {
            if !(1..=2).contains(&args.len()) {
                return Err(ERR_VALUE.into());
            }
            let mut args = args.into_iter();
            let first = number(args.next().ok_or(ERR_VALUE)?)?;
            let second = number(args.next().unwrap_or(Value::Empty))?;
            let matches = if name == "DELTA" {
                first == second
            } else {
                first >= second
            };
            Ok(Value::Number(f64::from(matches)))
        }
        "BITAND" | "BITOR" | "BITXOR" | "BITLSHIFT" | "BITRSHIFT" => {
            let [left, right]: [Value; 2] = args.try_into().map_err(|_| ERR_VALUE)?;
            let left = operand(left)?;
            let result = match name {
                "BITAND" => left & operand(right)?,
                "BITOR" => left | operand(right)?,
                "BITXOR" => left ^ operand(right)?,
                _ => shift(left, number(right)?, name == "BITLSHIFT")?,
            };
            Ok(Value::Number(result as f64))
        }
        _ => {
            let (source, target) = name.split_once('2').ok_or(ERR_NAME)?;
            let (source, target) = (Base::parse(source)?, Base::parse(target)?);
            if source == target {
                return Err(ERR_NAME.into());
            }
            if args.len() > 2 || (target == Base::Decimal && args.len() != 1) {
                return Err(ERR_VALUE.into());
            }
            let mut args = args.into_iter();
            let value = source.decode(args.next().ok_or(ERR_VALUE)?)?;
            if target == Base::Decimal {
                return Ok(Value::Number(value as f64));
            }
            target.encode(value, args.next())
        }
    }
}

fn number(value: Value) -> Result<f64, String> {
    match value.scalar()? {
        Value::Bool(_) => Err(ERR_VALUE.into()),
        value => value.coerce_number(),
    }
}

const BIT_MAX: u64 = (1 << 48) - 1;

fn operand(value: Value) -> Result<u64, String> {
    let n = number(value)?;
    if n.fract() != 0.0 || !(0.0..=BIT_MAX as f64).contains(&n) {
        return Err(ERR_NUM.into());
    }
    Ok(n as u64)
}

fn shift(value: u64, count: f64, left: bool) -> Result<u64, String> {
    if count.fract() != 0.0 || count.abs() > 53.0 {
        return Err(ERR_NUM.into());
    }
    let bits = count.abs() as u32;
    if left == (count < 0.0) {
        return Ok(value >> bits);
    }
    // Check before shifting, since even a u64 can lose high bits here.
    if value > BIT_MAX >> bits {
        return Err(ERR_NUM.into());
    }
    Ok(value << bits)
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Base {
    Binary = 2,
    Octal = 8,
    Hex = 16,
    Decimal = 10,
}

impl Base {
    fn parse(name: &str) -> Result<Self, String> {
        match name {
            "BIN" => Ok(Self::Binary),
            "OCT" => Ok(Self::Octal),
            "HEX" => Ok(Self::Hex),
            "DEC" => Ok(Self::Decimal),
            _ => Err(ERR_NAME.into()),
        }
    }

    fn modulus(self) -> i64 {
        (self as i64).pow(10)
    }

    fn decode(self, input: Value) -> Result<i64, String> {
        if self == Self::Decimal {
            return Ok(number(input)?.trunc() as i64);
        }
        let digits = match input.scalar()? {
            Value::Empty => return Ok(0),
            value => value.coerce_text()?,
        };
        // from_str_radix accepts a leading sign, which isn't a digit.
        if digits.len() > 10 || digits.starts_with(['+', '-']) {
            return Err(ERR_NUM.into());
        }
        let raw = i64::from_str_radix(&digits, self as u32).map_err(|_| ERR_NUM)?;
        let modulus = self.modulus();
        Ok(if raw >= modulus / 2 {
            raw - modulus
        } else {
            raw
        })
    }

    fn encode(self, value: i64, places: Option<Value>) -> Result<Value, String> {
        let places = places.map(Value::scalar).transpose()?;
        let modulus = self.modulus();
        if !(-modulus / 2..modulus / 2).contains(&value) {
            return Err(ERR_NUM.into());
        }
        let width = match places {
            Some(arg) if value >= 0 => {
                let n = number(arg)?.trunc();
                if !(1.0..=10.0).contains(&n) {
                    return Err(ERR_NUM.into());
                }
                Some(n as usize)
            }
            _ => None,
        };
        let raw = value.rem_euclid(modulus);
        let pad = width.unwrap_or_default();
        let digits = match self {
            Self::Binary => format!("{raw:0pad$b}"),
            Self::Octal => format!("{raw:0pad$o}"),
            Self::Hex => format!("{raw:0pad$X}"),
            Self::Decimal => return Ok(Value::Number(value as f64)),
        };
        if width.is_some_and(|limit| digits.len() > limit) {
            return Err(ERR_NUM.into());
        }
        Ok(Value::Text(digits))
    }
}

mod bessel;
mod complex;

use complex::Complex;
use std::f64::consts::FRAC_2_SQRT_PI;

fn finite_number(x: f64) -> Result<Value, String> {
    if x.is_finite() {
        Ok(Value::Number(x))
    } else {
        Err(ERR_NUM.into())
    }
}

pub(super) fn evaluate_complex(
    name: &str,
    args: Vec<Value>,
    ctx: &mut EvalContext<'_>,
) -> Result<Value, String> {
    let name = name.strip_prefix("_XLFN.").unwrap_or(name);
    let mut args = args.into_iter();
    let count = args.len();
    let mut next = || args.next().ok_or_else(|| ERR_VALUE.to_owned());
    match name {
        "ERF" | "ERF.PRECISE" | "ERFC" | "ERFC.PRECISE" => {
            if count != 1 && !(name == "ERF" && count == 2) {
                return Err(ERR_VALUE.into());
            }
            let (erf, erfc) = error_functions(next()?.coerce_number()?);
            if count == 2 {
                finite_number(error_functions(next()?.coerce_number()?).0 - erf)
            } else if name.starts_with("ERFC") {
                finite_number(erfc)
            } else {
                finite_number(erf)
            }
        }
        "BESSELI" | "BESSELJ" | "BESSELK" | "BESSELY" => {
            if count != 2 {
                return Err(ERR_VALUE.into());
            }
            let x = next()?.coerce_number()?;
            let n = next()?.coerce_number()?;
            finite_number(bessel::evaluate(name, x, n, ctx)?)
        }
        "COMPLEX" => {
            if !(2..=3).contains(&count) {
                return Err(ERR_VALUE.into());
            }
            let re = next()?.coerce_number()?;
            let im = next()?.coerce_number()?;
            let unit = if count == 3 {
                match next()?.scalar()? {
                    Value::Empty => 'i',
                    Value::Text(s) if s == "i" => 'i',
                    Value::Text(s) if s == "j" => 'j',
                    _ => return Err(ERR_VALUE.into()),
                }
            } else {
                'i'
            };
            Complex { re, im }.format(unit)
        }
        "IMSUM" | "IMPRODUCT" => complex::aggregate(name, args, ctx),
        "IMSUB" | "IMDIV" | "IMPOWER" => {
            if count != 2 {
                return Err(ERR_VALUE.into());
            }
            let mut unit = None;
            let a = Complex::read(next()?, &mut unit, ctx)?;
            let result = if name == "IMPOWER" {
                a.power(next()?.coerce_number()?)?
            } else {
                let b = Complex::read(next()?, &mut unit, ctx)?;
                if name == "IMDIV" {
                    a.divide(b)?
                } else {
                    Complex {
                        re: a.re - b.re,
                        im: a.im - b.im,
                    }
                }
            };
            result.format(unit.unwrap_or('i'))
        }
        "IMABS" | "IMAGINARY" | "IMARGUMENT" | "IMCONJUGATE" | "IMREAL" | "IMEXP" | "IMLN"
        | "IMLOG10" | "IMLOG2" | "IMSQRT" | "IMCOS" | "IMCOSH" | "IMCOT" | "IMCSC" | "IMCSCH"
        | "IMSEC" | "IMSECH" | "IMSIN" | "IMSINH" | "IMTAN" => {
            if count != 1 {
                return Err(ERR_VALUE.into());
            }
            let mut unit = None;
            Complex::read(next()?, &mut unit, ctx)?.unary(name, unit.unwrap_or('i'))
        }
        _ => Err(ERR_NAME.into()),
    }
}

// P(1/2,x²) by its positive series, Q(1/2,x²) directly by the
// upper incomplete gamma continued fraction (modified Lentz iteration).
fn error_functions(x: f64) -> (f64, f64) {
    let a = x.abs();
    let (erf, erfc) = if a < 1.25 {
        let mut term = 1.0;
        let mut sum = term;
        for k in 1..=64 {
            term *= a * a / (k as f64 + 0.5);
            sum += term;
            if term < f64::EPSILON * sum {
                break;
            }
        }
        let p = FRAC_2_SQRT_PI * a * (-a * a).exp() * sum;
        (p, 1.0 - p)
    } else if a < 28.0 {
        let square = a * a;
        let mut b = square + 0.5;
        let mut c = 1e300;
        let mut d = b.recip();
        let mut fraction = d;
        for k in 1..=256 {
            let k = k as f64;
            let numerator = k * (0.5 - k);
            b += 2.0;
            c = b + numerator / c;
            d = (b + numerator * d).recip();
            let ratio = c * d;
            fraction *= ratio;
            if (ratio - 1.0).abs() <= 2.0 * f64::EPSILON {
                break;
            }
        }
        // Retain the low bits of x² in the exponential in the far tail.
        let correction = (-a).mul_add(a, square);
        let q = (0.5 * FRAC_2_SQRT_PI * a * fraction * correction.exp()) * (-square).exp();
        (1.0 - q, q)
    } else {
        (1.0, 0.0)
    };
    if x < 0.0 {
        (-erf, 2.0 - erfc)
    } else {
        (erf, erfc)
    }
}
