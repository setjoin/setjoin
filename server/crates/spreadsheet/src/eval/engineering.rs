//! X24 engineering formulas. Arguments have already passed through the
//! evaluator's ordinary dependency, cycle and error handling.
mod bessel;
mod complex;

use super::{EvalContext, Value, ERR_NAME, ERR_NUM, ERR_VALUE};
use complex::Complex;
use std::f64::consts::FRAC_2_SQRT_PI;

fn number(x: f64) -> Result<Value, String> {
    if x.is_finite() {
        Ok(Value::Number(x))
    } else {
        Err(ERR_NUM.into())
    }
}

pub(super) fn evaluate(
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
                number(error_functions(next()?.coerce_number()?).0 - erf)
            } else if name.starts_with("ERFC") {
                number(erfc)
            } else {
                number(erf)
            }
        }
        "BESSELI" | "BESSELJ" | "BESSELK" | "BESSELY" => {
            if count != 2 {
                return Err(ERR_VALUE.into());
            }
            let x = next()?.coerce_number()?;
            let n = next()?.coerce_number()?;
            number(bessel::evaluate(name, x, n, ctx)?)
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
