//! X02 Stage A (#1081). Independent reference results for already numeric
//! worksheet arguments. No workbook, formula parser or runtime state is needed.
#![forbid(unsafe_code)]

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MathError {
    Num,
    Div0,
    Value,
}

impl MathError {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Num => "#NUM!",
            Self::Div0 => "#DIV/0!",
            Self::Value => "#VALUE!",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MathFunction {
    Abs,
    Sign,
    Int,
    Trunc,
    Round,
    RoundUp,
    RoundDown,
    Mod,
    Quotient,
    Ln,
    Log,
    Log10,
    Exp,
    Power,
    Sqrt,
}

use MathError::{Div0, Num, Value};
use MathFunction::*;

impl MathFunction {
    /// TRUNC defaults to zero decimal places and LOG to base ten.
    /// Invalid argument counts produce #VALUE!.
    pub fn evaluate(self, args: &[f64]) -> Result<f64, MathError> {
        let valid_arity = match self {
            Abs | Sign | Int | Ln | Log10 | Exp | Sqrt => args.len() == 1,
            Round | RoundUp | RoundDown | Mod | Quotient | Power => args.len() == 2,
            Trunc | Log => (1..=2).contains(&args.len()),
        };
        if !valid_arity {
            return Err(Value);
        }
        if args.iter().any(|x| !x.is_finite()) {
            return Err(Num);
        }

        let result = match (self, args) {
            (Abs, &[x]) => x.abs(),
            (Sign, &[x]) => {
                if x == 0.0 {
                    0.0
                } else {
                    x.signum()
                }
            }
            (Int, &[x]) => x.floor(),
            (Trunc, &[x]) => x.trunc(),
            (Trunc | Round | RoundUp | RoundDown, &[x, digits]) => {
                round_decimal(self, x, digits.trunc())?
            }
            (Mod | Quotient, &[x, divisor]) => divide(self, x, divisor)?,
            (Ln, &[x]) => x.ln(),
            (Log | Log10, &[x]) => x.log10(),
            (Log, &[x, base]) => {
                if x <= 0.0 || base <= 0.0 {
                    return Err(Num);
                }
                if base == 1.0 {
                    return Err(Div0);
                }
                if base == 10.0 {
                    x.log10()
                } else {
                    x.log(base)
                }
            }
            (Exp, &[x]) => x.exp(),
            (Power, &[base, exponent]) => {
                if base == 0.0 && exponent < 0.0 {
                    return Err(Div0);
                }
                if (base == 0.0 && exponent == 0.0) || (base < 0.0 && exponent.fract() != 0.0) {
                    return Err(Num);
                }
                base.powf(exponent)
            }
            (Sqrt, &[x]) => x.sqrt(),
            _ => return Err(Value),
        };
        if !result.is_finite() {
            return Err(Num);
        }
        Ok(if result == 0.0 { 0.0 } else { result })
    }

    /// Compare an observed worksheet result using the X02 relative tolerance
    /// for logarithms, exponentials, powers and roots. Require canonical +0.
    pub fn verify(self, args: &[f64], observed: Result<f64, MathError>) -> bool {
        match (self.evaluate(args), observed) {
            (Err(expected), Err(actual)) => expected == actual,
            (Ok(expected), Ok(actual)) if actual.is_finite() => {
                if expected != 0.0 && matches!(self, Ln | Log | Log10 | Exp | Power | Sqrt) {
                    (actual - expected).abs() <= 2e-15 * expected.abs()
                } else {
                    actual.to_bits() == expected.to_bits()
                }
            }
            _ => false,
        }
    }
}

// Use the shortest round-trip decimal (at most 17 significant digits).
// Binary scaling alone can put 1.005 below a tie or 0.29 below 29 hundredths.
fn decimal_parts(x: f64) -> Result<(u128, i32), MathError> {
    let repr = format!("{:e}", x.abs());
    let (mantissa, exponent) = repr.split_once('e').ok_or(Num)?;
    let digits = mantissa.replace('.', "");
    let coefficient = digits.parse().map_err(|_| Num)?;
    let exponent = exponent.parse::<i32>().map_err(|_| Num)?;
    Ok((coefficient, exponent - (digits.len() as i32 - 1)))
}

fn round_decimal(mode: MathFunction, x: f64, digits: f64) -> Result<f64, MathError> {
    if mode == Trunc {
        if digits < -308.0 {
            return Ok(0.0);
        }
        if digits >= 324.0 {
            return Ok(x);
        }
    } else if !(-15.0..=15.0).contains(&digits) || !(x * 10_f64.powi(digits as i32)).is_finite() {
        return Err(Num);
    }

    let (coefficient, exponent) = decimal_parts(x)?;
    let places = -(digits as i32) - exponent;
    if places <= 0 {
        return Ok(x);
    }
    // Beyond 17 places every nonzero coefficient is below half a unit.
    let scale = 10_u128.pow(places.min(18) as u32);
    let remainder = coefficient % scale;
    let increment = match mode {
        Round => remainder >= scale / 2,
        RoundUp => remainder != 0,
        _ => false,
    };
    let units = coefficient / scale + u128::from(increment);
    let rounded = format!("{units}e{}", -(digits as i32))
        .parse::<f64>()
        .map_err(|_| Num)?;
    Ok(rounded.copysign(x))
}

fn divide(mode: MathFunction, x: f64, divisor: f64) -> Result<f64, MathError> {
    if divisor == 0.0 {
        return Err(Div0);
    }
    let ratio = x / divisor;
    if !ratio.is_finite() {
        return Err(Num);
    }

    // Recover decimal multiples such as 0.3 / 0.1 without snapping adjacent
    // floats to an integer. A 17-digit coefficient times 2^53 fits in u128.
    let candidate = ratio.round();
    if divisor.fract() != 0.0 && (1.0..=9_007_199_254_740_992.0).contains(&candidate.abs()) {
        let (step, mut exponent) = decimal_parts(divisor)?;
        let mut product = step * candidate.abs() as u128;
        while product.is_multiple_of(10) {
            product /= 10;
            exponent += 1;
        }
        if decimal_parts(x)? == (product, exponent) {
            return Ok(if mode == Mod { 0.0 } else { candidate });
        }
    }
    if mode == Quotient {
        return Ok(ratio.trunc());
    }
    // Excel MOD takes the divisor's sign. Using the remainder avoids losing
    // low bits to cancellation in x - divisor * floor(x / divisor).
    let remainder = x % divisor;
    if remainder != 0.0 && remainder.is_sign_negative() != divisor.is_sign_negative() {
        Ok(remainder + divisor)
    } else {
        Ok(remainder)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn magnitude_sign_floor_and_truncation() {
        assert_eq!(Abs.evaluate(&[-f64::MAX]), Ok(f64::MAX));
        assert_eq!(Sign.evaluate(&[-f64::MIN_POSITIVE]), Ok(-1.0));
        assert_eq!(Sign.evaluate(&[f64::from_bits(1)]), Ok(1.0));
        assert_eq!(Int.evaluate(&[-4.9]), Ok(-5.0));
        assert_eq!(Trunc.evaluate(&[-4.9]), Ok(-4.0));
        assert_eq!(Trunc.evaluate(&[-0.299, 2.9]), Ok(-0.29));
        assert_eq!(Trunc.evaluate(&[0.29, 2.0]), Ok(0.29));
        assert_eq!(Trunc.evaluate(&[-123.45, -1.0]), Ok(-120.0));
        assert_eq!(Trunc.evaluate(&[1e-300, 300.0]), Ok(1e-300));
        assert_eq!(Trunc.evaluate(&[f64::MAX, f64::MAX]), Ok(f64::MAX));
        assert_eq!(Trunc.evaluate(&[f64::MAX, -f64::MAX]), Ok(0.0));
    }

    #[test]
    fn rounding_respects_decimal_ties_direction_and_precision_limits() {
        for sign in [-1.0, 1.0] {
            assert_eq!(Round.evaluate(&[sign * 1.005, 2.0]), Ok(sign * 1.01));
            assert_eq!(
                Round.evaluate(&[sign * 1.005_f64.next_down(), 2.0]),
                Ok(sign)
            );
            assert_eq!(RoundUp.evaluate(&[sign * 1.001, 2.0]), Ok(sign * 1.01));
            assert_eq!(RoundDown.evaluate(&[sign * 1.009, 2.0]), Ok(sign));
        }
        for (mode, expected) in [(Round, -130.0), (RoundUp, -130.0), (RoundDown, -120.0)] {
            assert_eq!(mode.evaluate(&[-125.0, -1.9]), Ok(expected));
            assert_eq!(mode.evaluate(&[0.07, 2.0]), Ok(0.07));
            assert_eq!(mode.evaluate(&[1.0, 15.0]), Ok(1.0));
            assert_eq!(mode.evaluate(&[1e15, -15.0]), Ok(1e15));
            assert_eq!(mode.evaluate(&[1.0, 16.0]), Err(Num));
            assert_eq!(mode.evaluate(&[1.0, -16.0]), Err(Num));
            assert_eq!(mode.evaluate(&[f64::MAX, 1.0]), Err(Num));
        }
        assert_eq!(RoundUp.evaluate(&[-1e-300, 2.0]), Ok(-0.01));
    }

    #[test]
    fn modulo_follows_divisor_and_quotient_truncates() {
        for (x, divisor, remainder, quotient) in [
            (7.0, 3.0, 1.0, 2.0),
            (-7.0, 3.0, 2.0, -2.0),
            (7.0, -3.0, -2.0, -2.0),
            (-7.0, -3.0, -1.0, 2.0),
            (-0.5, 1.5, 1.0, 0.0),
            (0.3, -0.1, 0.0, -3.0),
            (-0.3, 0.1, 0.0, -3.0),
        ] {
            assert_eq!(Mod.evaluate(&[x, divisor]), Ok(remainder));
            assert_eq!(Quotient.evaluate(&[x, divisor]), Ok(quotient));
        }
        assert_eq!(Mod.evaluate(&[1e20, 3.0]), Ok(1.0));
        assert_eq!(Mod.evaluate(&[1.0 + f64::EPSILON, 0.5]), Ok(f64::EPSILON));
        assert_eq!(Quotient.evaluate(&[1.0_f64.next_down(), 0.5]), Ok(1.0));
        for function in [Mod, Quotient] {
            assert_eq!(function.evaluate(&[1.0, 0.0]), Err(Div0));
            assert_eq!(function.evaluate(&[0.0, -0.0]), Err(Div0));
            assert_eq!(function.evaluate(&[1e308, 1e-308]), Err(Num));
        }
    }

    #[test]
    fn logarithms_roots_and_powers_check_real_domains() {
        assert!(Ln.verify(&[std::f64::consts::E], Ok(1.0)));
        assert!(Log.verify(&[1000.0], Ok(3.0)));
        assert!(Log.verify(&[8.0, 2.0], Ok(3.0)));
        assert!(Log.verify(&[4.0, 0.5], Ok(-2.0)));
        assert!(Log10.verify(&[0.01], Ok(-2.0)));
        assert!(Exp.verify(&[1.0], Ok(std::f64::consts::E)));
        assert!(Power.verify(&[-2.0, -3.0], Ok(-0.125)));
        assert!(Power.verify(&[9.0, 0.5], Ok(3.0)));
        assert!(Sqrt.verify(&[2.0], Ok(std::f64::consts::SQRT_2)));
        for x in [0.0, -0.0, -1.0] {
            for function in [Ln, Log, Log10] {
                assert_eq!(function.evaluate(&[x]), Err(Num));
            }
            assert_eq!(Log.evaluate(&[x, 2.0]), Err(Num));
            assert_eq!(Log.evaluate(&[8.0, x]), Err(Num));
        }
        assert_eq!(Log.evaluate(&[8.0, 1.0]), Err(Div0));
        assert_eq!(Sqrt.evaluate(&[-1.0]), Err(Num));
        assert_eq!(Power.evaluate(&[-2.0, 0.5]), Err(Num));
        assert_eq!(Power.evaluate(&[-2.0, 2.0_f64.next_up()]), Err(Num));
        assert_eq!(Power.evaluate(&[0.0, 0.0]), Err(Num));
        assert_eq!(Power.evaluate(&[-0.0, -1.0]), Err(Div0));
        assert_eq!(Power.evaluate(&[1e200, 2.0]), Err(Num));
        assert_eq!(Exp.evaluate(&[1000.0]), Err(Num));
    }

    #[test]
    fn unary_arity_error_precedes_nonfinite_argument_error() {
        assert_eq!(Abs.evaluate(&[1.0, f64::NAN]), Err(Value));
    }

    #[test]
    fn binary_arity_error_precedes_nonfinite_argument_error() {
        assert_eq!(Mod.evaluate(&[f64::NAN]), Err(Value));
    }

    #[test]
    fn nonfinite_arguments_fail_even_when_the_operation_would_mask_them() {
        for x in [f64::NAN, f64::INFINITY, f64::NEG_INFINITY] {
            for function in [Abs, Sign, Int, Trunc, Ln, Log, Log10, Exp, Sqrt] {
                assert_eq!(function.evaluate(&[x]), Err(Num));
            }
            for function in [Trunc, Round, RoundUp, RoundDown, Mod, Quotient, Log, Power] {
                assert_eq!(function.evaluate(&[x, 0.0]), Err(Num));
                assert_eq!(function.evaluate(&[1.0, x]), Err(Num));
            }
            assert!(!Exp.verify(&[1000.0], Ok(x)));
        }
    }

    #[test]
    fn zero_results_have_positive_sign() {
        for function in [Abs, Sign, Int, Trunc, Sqrt] {
            assert!(function.verify(&[-0.0], Ok(0.0)));
        }
        for (function, args) in [
            (Round, [-0.1, 0.0]),
            (RoundUp, [-0.0, 2.0]),
            (RoundDown, [-0.1, 0.0]),
            (Trunc, [-0.1, 0.0]),
            (Power, [-0.0, 3.0]),
            (Mod, [-6.0, 3.0]),
            (Quotient, [-1.0, 3.0]),
            (Log, [1.0, 0.5]),
        ] {
            assert_eq!(function.evaluate(&args).map(f64::to_bits), Ok(0));
        }
        assert!(!Sign.verify(&[-0.0], Ok(-0.0)));
    }

    #[test]
    fn verification_distinguishes_errors_exact_values_and_relative_tolerance() {
        assert_eq!(Abs.evaluate(&[]), Err(Value));
        assert_eq!(Log10.evaluate(&[8.0, 2.0]), Err(Value));
        assert_eq!(Round.evaluate(&[1.0]), Err(Value));
        assert_eq!(Mod.evaluate(&[1.0, 0.0, 2.0]), Err(Value));
        assert_eq!(Value.as_str(), "#VALUE!");
        assert_eq!(Div0.as_str(), "#DIV/0!");
        assert_eq!(Num.as_str(), "#NUM!");
        assert!(Mod.verify(&[1.0, 0.0], Err(Div0)));
        assert!(!Mod.verify(&[1.0, 0.0], Err(Num)));
        assert!(!Abs.verify(&[-1.0], Ok(1.0 + f64::EPSILON)));
        assert!(Sqrt.verify(&[1.0], Ok(1.0 + f64::EPSILON)));
        assert!(!Sqrt.verify(&[1.0], Ok(1.0 + 1e-14)));
        assert!(!Ln.verify(&[1.0], Ok(f64::MIN_POSITIVE)));
        assert!(!Sqrt.verify(&[1.0], Ok(f64::NAN)));
    }
}
