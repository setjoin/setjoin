use super::{finite, invalid, math::*, multiple, num, number, Numeric, Value, ERR_NAME};

pub(super) fn calculate(name: &str, args: Vec<Value>) -> Numeric {
    let arity = match name {
        "NORMSDIST" | "NORMSINV" => 1..=1,
        "CEILING" | "FLOOR" | "CHIDIST" | "CHIINV" | "TINV" => 2..=2,
        "CRITBINOM" | "EXPONDIST" | "GAMMAINV" | "NEGBINOMDIST" | "POISSON" | "LOGINV"
        | "LOGNORMDIST" | "NORMINV" | "CONFIDENCE" | "FDIST" | "FINV" | "TDIST" => 3..=3,
        "BINOMDIST" | "GAMMADIST" | "HYPGEOMDIST" | "NORMDIST" | "WEIBULL" => 4..=4,
        "BETADIST" | "BETAINV" => 3..=5,
        _ => return Err(Value::error(ERR_NAME)),
    };
    if !arity.contains(&args.len()) {
        return Err(invalid());
    }
    let mut values = [0.0, 0.0, 0.0, 0.0, 1.0];
    for (i, arg) in args.into_iter().enumerate() {
        if i == 4 && matches!(arg, Value::Empty) {
            continue;
        }
        values[i] = number(arg)?;
    }
    let [x, a, b, c, d] = values;
    match name {
        "CEILING" | "FLOOR" => multiple(x, a, name == "CEILING"),
        "BETADIST" | "BETAINV" if a > 0.0 && b > 0.0 && c < d => {
            let width = finite(d - c)?;
            if name == "BETADIST" && (c..=d).contains(&x) {
                beta((x - c) / width, a, b)
            } else if name == "BETAINV" && probability(x) {
                if x == 0.0 {
                    return Ok(c);
                }
                if x == 1.0 {
                    return Ok(d);
                }
                if x <= 0.5 {
                    Ok(c + width * inverse(x, false, 1.0, |t| beta(t, a, b))?)
                } else {
                    Ok(d - width * inverse(1.0 - x, false, 1.0, |t| beta(t, b, a))?)
                }
            } else {
                Err(num())
            }
        }
        "BINOMDIST" if probability(b) => {
            let (k, n) = (count(x)?, count(a)?);
            if k > n {
                return Err(num());
            }
            if c != 0.0 {
                binomial_cdf(k, n, b)
            } else {
                mass(log_choose(n, k), b, k, n - k)
            }
        }
        "CRITBINOM" if a > 0.0 && a < 1.0 && b > 0.0 && b < 1.0 => {
            let mut lo = 0_u64;
            let mut hi = count(x)? as u64;
            for _ in 0..53 {
                if lo == hi {
                    break;
                }
                let mid = lo + (hi - lo) / 2;
                // Compare the smaller tail, especially when alpha is close to one.
                let reached = if b <= 0.5 {
                    binomial_cdf(mid as f64, x.trunc(), a)? >= b
                } else {
                    binomial_cdf(x.trunc() - mid as f64 - 1.0, x.trunc(), 1.0 - a)? <= 1.0 - b
                };
                if reached {
                    hi = mid;
                } else {
                    lo = mid + 1;
                }
            }
            Ok(lo as f64)
        }
        "EXPONDIST" if x >= 0.0 && a > 0.0 => Ok(if b == 0.0 {
            a * (-a * x).exp()
        } else {
            -(-a * x).exp_m1()
        }),
        "GAMMADIST" if x >= 0.0 && a > 0.0 && b > 0.0 => {
            if c != 0.0 {
                gamma(x / b, a, false)
            } else {
                density(x, a, b, false)
            }
        }
        "GAMMAINV" if probability(x) && x < 1.0 && a > 0.0 && b > 0.0 => {
            if x == 0.0 {
                return Ok(0.0);
            }
            let upper = x > 0.5;
            Ok(b * inverse(x.min(1.0 - x), upper, f64::MAX, |t| gamma(t, a, upper))?)
        }
        "HYPGEOMDIST" => {
            let (k, n, s, total) = (count(x)?, count(a)?, count(b)?, count(c)?);
            if n == 0.0 || s == 0.0 || n > total || s > total || k > n || k > s || n - k > total - s
            {
                return Err(num());
            }
            finite(log_choose(s, k) + log_choose(total - s, n - k) - log_choose(total, n))
                .map(|log| log.exp().min(1.0))
        }
        "NEGBINOMDIST" if probability(b) => {
            let (f, s) = (count(x)?, count(a)?);
            if s < 1.0 {
                return Err(num());
            }
            mass(log_choose(f + s - 1.0, f), b, s, f)
        }
        "POISSON" if a >= 0.0 => {
            let k = count(x)?;
            if a == 0.0 {
                Ok(if b != 0.0 || k == 0.0 { 1.0 } else { 0.0 })
            } else if b != 0.0 {
                gamma(a, k + 1.0, true)
            } else {
                Ok((k * a.ln() - a - log_gamma(k + 1.0)).exp())
            }
        }
        "NORMDIST" if b > 0.0 => {
            let z = (x - a) / b;
            if c != 0.0 {
                normal(z)
            } else {
                Ok(normal_pdf(z, b))
            }
        }
        "NORMINV" | "LOGINV" if b > 0.0 => {
            let q = a + b * normal_inv(x)?;
            Ok(if name == "LOGINV" { q.exp() } else { q })
        }
        "LOGNORMDIST" if b > 0.0 && x > 0.0 => normal((x.ln() - a) / b),
        "NORMSDIST" => normal(x),
        "NORMSINV" => normal_inv(x),
        "WEIBULL" if x >= 0.0 && a > 0.0 && b > 0.0 => {
            if c == 0.0 {
                density(x, a, b, true)
            } else {
                Ok(-(-(x / b).powf(a)).exp_m1())
            }
        }
        "CONFIDENCE" if x > 0.0 && x < 1.0 && a > 0.0 && b >= 1.0 => {
            Ok(-normal_inv(x * 0.5)? * (a / b.trunc().sqrt()))
        }
        "CHIDIST" if x >= 0.0 => gamma(x * 0.5, df(a)? * 0.5, true),
        "CHIINV" | "FINV" | "TINV" if x > 0.0 && x <= 1.0 => {
            let d1 = df(a)?;
            let d2 = if name == "FINV" { df(b)? } else { 1.0 };
            if x == 1.0 {
                return Ok(0.0);
            }
            inverse(x, true, f64::MAX, |t| match name {
                "CHIINV" => gamma(t * 0.5, d1 * 0.5, true),
                "FINV" => f_tail(t, d1, d2),
                _ => t_two_tail(t, d1),
            })
        }
        "FDIST" if x >= 0.0 => f_tail(x, df(a)?, df(b)?),
        "TDIST" if x >= 0.0 && matches!(b.trunc(), 1.0 | 2.0) => {
            Ok(0.5 * b.trunc() * t_two_tail(x, df(a)?)?)
        }
        _ => Err(num()),
    }
}

fn probability(x: f64) -> bool {
    (0.0..=1.0).contains(&x)
}

fn df(x: f64) -> Numeric {
    if (1.0..=1e10).contains(&x.trunc()) {
        Ok(x.trunc())
    } else {
        Err(num())
    }
}

// All intermediate count increments must still be distinguishable.
fn count(x: f64) -> Numeric {
    if x >= 0.0 && x.trunc() <= 9_007_199_254_740_991.0 {
        Ok(x.trunc())
    } else {
        Err(num())
    }
}

fn log_choose(n: f64, k: f64) -> f64 {
    let k = k.min(n - k);
    if k == 0.0 {
        0.0
    } else {
        -k.ln() - log_beta(k, n - k + 1.0)
    }
}

fn mass(log_coefficient: f64, p: f64, success: f64, failure: f64) -> Numeric {
    if p == 0.0 {
        return Ok(if success == 0.0 { 1.0 } else { 0.0 });
    }
    if p == 1.0 {
        return Ok(if failure == 0.0 { 1.0 } else { 0.0 });
    }
    finite(log_coefficient + success * p.ln() + failure * (-p).ln_1p())
        .map(|log| log.exp().min(1.0))
}

fn binomial_cdf(k: f64, n: f64, p: f64) -> Numeric {
    // Switch to incomplete beta before a power at the cutoff loses
    // precision or vanishes prior to multiplication by its coefficient.
    const MIN_POWER: f64 = 1e-290;
    if k == n || p == 0.0 {
        Ok(1.0)
    } else if n <= 53.0
        && p.powi(k as i32) >= MIN_POWER
        && (1.0 - p).powi((n - k) as i32) >= MIN_POWER
    {
        // Keep small, exactly representable binomial coefficients out of
        // log space. A one-ulp error at a CDF step can change CRITBINOM.
        let mut coefficient = 1_u64;
        let mut sum = 0.0;
        for i in 0..=k as u64 {
            sum += coefficient as f64 * p.powi(i as i32) * (1.0 - p).powi((n as u64 - i) as i32);
            coefficient = coefficient * (n as u64 - i) / (i + 1);
        }
        Ok(sum.min(1.0))
    } else if p >= 0.5 {
        beta(1.0 - p, n - k, k + 1.0)
    } else {
        beta_tail(p, k + 1.0, n - k, true)
    }
}

fn density(x: f64, shape: f64, scale: f64, weibull: bool) -> Numeric {
    if x == 0.0 {
        if shape < 1.0 {
            return Err(num());
        }
        return Ok(if shape == 1.0 { scale.recip() } else { 0.0 });
    }
    let log_ratio = x.ln() - scale.ln();
    let common = (shape - 1.0) * log_ratio - scale.ln();
    let log_pdf = if weibull {
        common + shape.ln() - (x / scale).powf(shape)
    } else {
        common - x / scale - log_gamma(shape)
    };
    Ok(log_pdf.exp())
}
