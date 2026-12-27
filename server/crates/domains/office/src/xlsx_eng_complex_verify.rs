//! Independent scalar reference calculations for X24 engineering formulas.
//! Callers supply already resolved arguments. Complex results are worksheet
//! text and failures are the corresponding worksheet error literals.
#![forbid(unsafe_code)]

use std::f64::consts::FRAC_2_SQRT_PI;

const NUM: &str = "#NUM!";
const VALUE: &str = "#VALUE!";
const DIV_ZERO: &str = "#DIV/0!";

pub type MathResult<T> = Result<T, &'static str>;

fn finite(x: f64) -> MathResult<f64> {
    x.is_finite().then_some(x).ok_or(NUM)
}

fn component(text: &str) -> MathResult<f64> {
    finite(text.parse().map_err(|_| VALUE)?)
}

struct Complex {
    re: f64,
    im: f64,
    // An explicit unit survives cancellation during a multi-argument fold.
    unit: Option<char>,
}

impl Complex {
    fn parse(text: &str) -> MathResult<Self> {
        let Some(unit @ ('i' | 'j')) = text.chars().next_back() else {
            return Ok(Self {
                re: component(text)?,
                im: 0.0,
                unit: None,
            });
        };
        let body = text.strip_suffix(unit).ok_or(VALUE)?;
        // Ignore a leading sign and signs inside decimal exponents.
        let separator = body
            .bytes()
            .zip(body.bytes().skip(1))
            .position(|(prev, ch)| matches!(ch, b'+' | b'-') && !matches!(prev, b'e' | b'E'));
        let (re, imaginary) = match separator {
            Some(i) => {
                let (left, right) = body.split_at_checked(i + 1).ok_or(VALUE)?;
                (component(left)?, right)
            }
            None => (0.0, body),
        };
        let im = match imaginary {
            "" | "+" => 1.0,
            "-" => -1.0,
            _ => component(imaginary)?,
        };
        Ok(Self {
            re,
            im,
            unit: Some(unit),
        })
    }

    fn render(self) -> String {
        if self.im == 0.0 {
            return (self.re + 0.0).to_string();
        }
        let mut text = String::new();
        if self.re != 0.0 {
            text.push_str(&self.re.to_string());
            if self.im > 0.0 {
                text.push('+');
            }
        }
        match self.im {
            1.0 => {}
            -1.0 => text.push('-'),
            other => text.push_str(&other.to_string()),
        }
        text.push(self.unit.unwrap_or('i'));
        text
    }
}

/// COMPLEX defaults to `i` only when the suffix is omitted.
pub fn complex(real: f64, imaginary: f64, suffix: Option<&str>) -> MathResult<String> {
    let re = finite(real)?;
    let im = finite(imaginary)?;
    let unit = match suffix {
        None | Some("i") => 'i',
        Some("j") => 'j',
        _ => return Err(VALUE),
    };
    Ok(Complex {
        re,
        im,
        unit: Some(unit),
    }
    .render())
}

pub fn imreal(text: &str) -> MathResult<f64> {
    Ok(Complex::parse(text)?.re)
}

pub fn imaginary(text: &str) -> MathResult<f64> {
    Ok(Complex::parse(text)?.im)
}

pub fn imabs(text: &str) -> MathResult<f64> {
    let z = Complex::parse(text)?;
    finite(z.re.hypot(z.im))
}

/// Principal argument in radians. Signed zero on the negative real axis
/// selects positive pi. The origin has no argument.
pub fn imargument(text: &str) -> MathResult<f64> {
    let z = Complex::parse(text)?;
    if z.re == 0.0 && z.im == 0.0 {
        return Err(NUM);
    }
    finite((z.im + 0.0).atan2(z.re))
}

pub fn imconjugate(text: &str) -> MathResult<String> {
    let mut z = Complex::parse(text)?;
    z.im = -z.im;
    Ok(z.render())
}

enum Operation {
    Add,
    Subtract,
    Multiply,
    Divide,
}

fn divide(a: f64, b: f64, c: f64, d: f64) -> MathResult<(f64, f64)> {
    let scale = c.abs().max(d.abs());
    if scale == 0.0 {
        return Err(DIV_ZERO);
    }
    // Normalize before squaring, even for subnormal divisors. For large
    // quotients divide by the norm early to leave room for the addition.
    let (c, d) = (c / scale, d / scale);
    let norm = c * c + d * d;
    let (x, y) = (a / scale, b / scale);
    if x.abs().max(y.abs()) > f64::MAX / 2.0 {
        let (x, y) = ((a / norm) / scale, (b / norm) / scale);
        Ok((x * c + y * d, y * c - x * d))
    } else {
        Ok(((x * c + y * d) / norm, (y * c - x * d) / norm))
    }
}

fn arithmetic(inputs: &[&str], operation: Operation) -> MathResult<String> {
    if inputs.len() > 255 {
        return Err(VALUE);
    }
    let (first, rest) = inputs.split_first().ok_or(VALUE)?;
    let mut z = Complex::parse(first)?;
    for input in rest {
        let rhs = Complex::parse(input)?;
        if z.unit.is_some() && rhs.unit.is_some() && z.unit != rhs.unit {
            return Err(VALUE);
        }
        z.unit = z.unit.or(rhs.unit);
        let (a, b, c, d) = (z.re, z.im, rhs.re, rhs.im);
        let (re, im) = match operation {
            Operation::Add => (a + c, b + d),
            Operation::Subtract => (a - c, b - d),
            Operation::Multiply => (a * c - b * d, a * d + b * c),
            Operation::Divide => divide(a, b, c, d)?,
        };
        z.re = finite(re)?;
        z.im = finite(im)?;
    }
    Ok(z.render())
}

pub fn imsum(inputs: &[&str]) -> MathResult<String> {
    arithmetic(inputs, Operation::Add)
}

pub fn imsub(left: &str, right: &str) -> MathResult<String> {
    arithmetic(&[left, right], Operation::Subtract)
}

pub fn improduct(inputs: &[&str]) -> MathResult<String> {
    arithmetic(inputs, Operation::Multiply)
}

pub fn imdiv(left: &str, right: &str) -> MathResult<String> {
    arithmetic(&[left, right], Operation::Divide)
}

/// BESSELJ truncates nonnegative orders. The verifier admits orders through
/// 100,000 and |x| through 1024. Failure to converge returns #NUM!.
pub fn besselj(x: f64, order: f64) -> MathResult<f64> {
    let a = finite(x)?.abs();
    let order = finite(order)?;
    if order < 0.0 || order.trunc() > 100_000.0 || a > 1024.0 {
        return Err(NUM);
    }
    let n = order as u32;
    if a <= 8.0 {
        return bessel_series(x, n, 64);
    }

    // Large alternating terms destroy precision in the power series.
    // Require agreement at increasing truncation depths of the even-order
    // normalization series before accepting the backward recurrence.
    let start = n.max(a.ceil() as u32);
    // Near a zero in the oscillatory region only absolute agreement is
    // meaningful. Beyond the turning point retain relative accuracy for
    // small positive values that decay with increasing order.
    let floor = if f64::from(n) < a {
        8.0 * f64::EPSILON
    } else {
        0.0
    };
    let mut previous = normalized_j(a, n, start + 32)?;
    for extra in [64, 128, 256] {
        let current = normalized_j(a, n, start + extra)?;
        if (current - previous).abs() <= floor + 1e-13 * current.abs() {
            return Ok(if x < 0.0 && n % 2 == 1 {
                -current
            } else {
                current
            });
        }
        previous = current;
    }
    Err(NUM)
}

fn bessel_series(x: f64, n: u32, limit: u32) -> MathResult<f64> {
    // Start at (x/2)^n / n! without constructing either large factor.
    let half = 0.5 * x;
    let mut term = 1.0;
    for k in 1..=n {
        term *= half / f64::from(k);
        if term == 0.0 {
            return Ok(0.0);
        }
    }
    let mut sum = term;
    for k in 1..=limit {
        let k = f64::from(k);
        term *= -half * half / (k * (f64::from(n) + k));
        sum += term;
        if term.abs() <= f64::EPSILON * sum.abs() {
            return finite(sum);
        }
    }
    Err(NUM)
}

// Miller recurrence with arbitrary starting scale. Normalize using
// J_0(x) + 2 (J_2(x) + J_4(x) + ...) = 1.
fn normalized_j(x: f64, n: u32, depth: u32) -> MathResult<f64> {
    let (mut next, mut current) = (0.0, 1.0);
    let (mut even_sum, mut target) = (0.0, 0.0);
    for k in (1..=depth).rev() {
        if k == n {
            target = current;
        }
        if k.is_multiple_of(2) {
            even_sum += 2.0 * current;
        }
        (next, current) = (current, (2.0 * f64::from(k) / x) * current - next);
        if current.abs() > 1e100 {
            current *= 1e-100;
            next *= 1e-100;
            even_sum *= 1e-100;
            target *= 1e-100;
        }
    }
    if n == 0 {
        target = current;
    }
    finite(target / (current + even_sum))
}

/// ERF with a single limit.
pub fn erf(x: f64) -> MathResult<f64> {
    Ok(error_functions(x)?.0)
}

/// Two-limit ERF, retaining small differences in the tails.
pub fn erf_between(lower: f64, upper: f64) -> MathResult<f64> {
    if lower > 1.0 && upper > 1.0 {
        finite(erfc(lower)? - erfc(upper)?)
    } else if lower < -1.0 && upper < -1.0 {
        finite(erfc(-upper)? - erfc(-lower)?)
    } else {
        finite(erf(upper)? - erf(lower)?)
    }
}

pub fn erfc(x: f64) -> MathResult<f64> {
    Ok(error_functions(x)?.1)
}

fn error_functions(x: f64) -> MathResult<(f64, f64)> {
    let a = finite(x)?.abs();
    if a <= 1.0 {
        // Integrate the Taylor series of exp(-t²) from zero to x.
        let mut term = x;
        let mut sum = x;
        for k in 1..=64 {
            let k = f64::from(k);
            term *= -x * x / k;
            let update = term / (2.0 * k + 1.0);
            sum += update;
            if update.abs() <= f64::EPSILON * sum.abs() {
                let value = finite(FRAC_2_SQRT_PI * sum)?;
                return Ok((value, 1.0 - value));
            }
        }
        return Err(NUM);
    }
    // The positive tail rounds to zero before 28. Avoid squaring huge x.
    let tail = if a >= 28.0 { 0.0 } else { positive_erfc(a)? };
    if x < 0.0 {
        Ok((tail - 1.0, 2.0 - tail))
    } else {
        Ok((1.0 - tail, tail))
    }
}

// Laplace continued fraction for exp(-x²) / (sqrt(pi) erfc(x)).
// All partial denominators are x > 1 and numerators are k/2.
fn positive_erfc(x: f64) -> MathResult<f64> {
    let (mut c, mut d, mut fraction) = (x, 0.0, x);
    for k in 1..=256 {
        let numerator = 0.5 * f64::from(k);
        c = x + numerator / c;
        d = (x + numerator * d).recip();
        let ratio = c * d;
        fraction *= ratio;
        if (ratio - 1.0).abs() <= 2.0 * f64::EPSILON {
            let square = x * x;
            let residual = (-x).mul_add(x, square);
            return finite((0.5 * FRAC_2_SQRT_PI * residual.exp() / fraction) * (-square).exp());
        }
    }
    Err(NUM)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::f64::consts::{FRAC_PI_2, PI};

    fn close(result: MathResult<f64>, expected: f64) {
        let actual = result.expect("finite reference result");
        assert!(
            (actual - expected).abs() <= 2e-13 * expected.abs(),
            "{actual:e} vs {expected:e}"
        );
    }

    #[test]
    fn constructor_canonicalizes_units_and_signed_zero() {
        for (re, im, suffix, expected) in [
            (-0.0, -0.0, None, "0"),
            (3.0, -0.0, Some("j"), "3"),
            (0.0, 1.0, None, "i"),
            (-0.0, -1.0, Some("j"), "-j"),
            (-2.0, 1.0, Some("i"), "-2+i"),
            (4.0, -1.0, None, "4-i"),
            (-2.5, 0.125, Some("j"), "-2.5+0.125j"),
        ] {
            assert_eq!(complex(re, im, suffix).as_deref(), Ok(expected));
            assert_eq!(imreal(expected), Ok(re));
            assert_eq!(imaginary(expected), Ok(im));
        }
        for suffix in ["", "I", "J", "k", "ij", " i", "j "] {
            assert_eq!(complex(1.0, 0.0, Some(suffix)), Err("#VALUE!"));
        }
    }

    #[test]
    fn parses_exponents_and_uses_principal_argument() {
        assert_eq!(imreal("-2.5E-2+3e+1i"), Ok(-0.025));
        assert_eq!(imaginary("-2.5E-2+3e+1i"), Ok(30.0));
        assert_eq!(imaginary("+1e-3j"), Ok(0.001));
        assert_eq!(imconjugate(".25e+2-3.5E-1j").as_deref(), Ok("25+0.35j"));
        assert_eq!(imconjugate("+i").as_deref(), Ok("-i"));
        assert_eq!(imabs("-3+4j"), Ok(5.0));
        close(imabs("3e200-4e200i"), 5e200);
        close(imargument("-j"), -FRAC_PI_2);
        close(imargument("-3-4i"), -2.214297435588181);
        close(imargument("-2-0j"), PI);
        assert_eq!(imargument("0"), Err("#NUM!"));
    }

    #[test]
    fn rejects_malformed_text_and_conflicting_explicit_units() {
        for input in [
            "", "+", "-", "I", "-J", "1+2", "1 +2i", "1+2 i", "2j ", "1+-i", "2--j", "i3", "2ii",
            "2ij", "1e-i", "1e+2e3j", "3+4k", "π+i", "1−2i", "1\0j",
        ] {
            assert_eq!(imreal(input), Err("#VALUE!"), "{input:?}");
        }
        assert_eq!(imsum(&["j", "-j", "i"]), Err("#VALUE!"));
        assert_eq!(improduct(&["0i", "1+j"]), Err("#VALUE!"));
        assert_eq!(imsub("i", "j"), Err("#VALUE!"));
        assert_eq!(imdiv("j", "i"), Err("#VALUE!"));
    }

    #[test]
    fn folds_real_and_complex_operands_with_one_unit() {
        assert_eq!(imsum(&["2", "j", "3+2j"]).as_deref(), Ok("5+3j"));
        assert_eq!(imsub("2", "-j").as_deref(), Ok("2+j"));
        assert_eq!(improduct(&["1+i", "1-i", "2"]).as_deref(), Ok("4"));
        assert_eq!(improduct(&["2", "j", "1+j"]).as_deref(), Ok("-2+2j"));
        assert_eq!(improduct(&["+j"]).as_deref(), Ok("j"));
        assert_eq!(imsum(&["1"; 255]).as_deref(), Ok("255"));
        assert_eq!(imsum(&[]), Err("#VALUE!"));
        assert_eq!(improduct(&["1"; 256]), Err("#VALUE!"));
    }

    #[test]
    fn division_scales_both_large_and_tiny_divisors() {
        assert_eq!(imdiv("3+4j", "1-2j").as_deref(), Ok("-1+2j"));
        assert_eq!(imdiv("1e308+1e308i", "1e308-1e308i").as_deref(), Ok("i"));
        assert_eq!(
            imdiv("1e-310+1e-310j", "1e-310-1e-310j").as_deref(),
            Ok("j")
        );
        assert_eq!(imdiv("1e308+1e308i", "1+i"), complex(1e308, 0.0, None));
        for zero in ["0", "-0", "-0j", "0+0i"] {
            assert_eq!(imdiv("1", zero), Err("#DIV/0!"));
        }
    }

    #[test]
    fn rejects_nonfinite_operands_and_overflow() {
        for x in [f64::NAN, f64::INFINITY, f64::NEG_INFINITY] {
            assert_eq!(complex(x, 0.0, None), Err("#NUM!"));
            assert_eq!(complex(1.0, x, None), Err("#NUM!"));
            assert_eq!(besselj(x, 0.0), Err("#NUM!"));
            assert_eq!(besselj(1.0, x), Err("#NUM!"));
            assert_eq!(erf(x), Err("#NUM!"));
            assert_eq!(erfc(x), Err("#NUM!"));
            assert_eq!(erf_between(1.0, x), Err("#NUM!"));
        }
        for input in ["NaN", "-inf", "1+NaNi", "1e999j", "-1e999+2i"] {
            assert_eq!(imreal(input), Err("#NUM!"));
        }
        assert_eq!(imabs("1.7e308+1.7e308j"), Err("#NUM!"));
        assert_eq!(imsum(&["1e308", "1e308"]), Err("#NUM!"));
        assert_eq!(imsub("1e308i", "-1e308i"), Err("#NUM!"));
        assert_eq!(improduct(&["1e308", "2", "0"]), Err("#NUM!"));
        assert_eq!(imdiv("1", "1e-310"), Err("#NUM!"));
    }

    #[test]
    fn bessel_orders_parity_and_convergence() {
        assert_eq!(besselj(0.0, 0.0), Ok(1.0));
        assert_eq!(besselj(0.0, 2.0), Ok(0.0));
        assert_eq!(besselj(1.0, 100_000.0), Ok(0.0));
        close(besselj(1.0, 0.0), 0.7651976865579666);
        close(besselj(-1.0, 1.9), -0.4400505857449335);
        close(besselj(5.0, 80.0), 8.850072096706068e-88);
        close(besselj(8.0, 0.0), 0.1716508071375539);
        close(besselj(-10.0, 5.0), 0.23406152818679363);
        close(besselj(10.0, 200.0), 6.967530155393544e-236);
        close(besselj(100.0, 100.0), 0.09636667329586156);
        close(besselj(1024.0, 1024.0), 0.04437845012972833);
        let near_zero = besselj(172.0, 0.0).expect("convergence near a root");
        assert!((near_zero - 0.0001779214130996312).abs() < 1e-15);
        assert_eq!(besselj(1.0, -0.1), Err("#NUM!"));
        assert_eq!(besselj(0.0, 100_001.0), Err("#NUM!"));
        assert_eq!(besselj(1025.0, 0.0), Err("#NUM!"));
        assert_eq!(bessel_series(3.0, 0, 1), Err("#NUM!"));
    }

    #[test]
    fn error_functions_preserve_symmetry_intervals_and_small_tails() {
        assert_eq!(erf(0.0), Ok(0.0));
        assert_eq!(erfc(0.0), Ok(1.0));
        close(erf(1e-22), 1.1283791670955126e-22);
        close(erf(-0.5), -0.5204998778130465);
        close(erf(1.0), 0.8427007929497149);
        close(erfc(-2.0), 1.9953222650189528);
        close(erfc(1.25), 0.07709987174354177);
        close(erfc(8.0), 1.1224297172982926e-29);
        close(erfc(26.0), 5.663192408856143e-296);
        assert_eq!(erfc(f64::MAX), Ok(0.0));
        assert_eq!(erfc(-f64::MAX), Ok(2.0));
        close(erf_between(1.0, -1.0), -1.6854015858994298);
        close(erf_between(8.0, 9.0), 1.1224296759279753e-29);
        assert_eq!(erf_between(-9.0, -8.0), erf_between(8.0, 9.0));
    }
}
