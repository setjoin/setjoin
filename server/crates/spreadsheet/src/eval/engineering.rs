//! Scalar engineering functions. The caller has already evaluated every argument
//! and checked for cycles and budget exhaustion.

mod units;

use super::{Value, ERR_NAME, ERR_NUM, ERR_VALUE};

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
