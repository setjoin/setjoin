//! Scalar Excel continuous distributions. The parser preserves OOXML spelling.
mod special;

use super::{EvalContext, Value, ERR_NAME, ERR_NUM, ERR_VALUE};
use special::{gamma, ln_gamma, phi, Special};

type Calc = Result<f64, String>;

pub(super) fn evaluate(name: &str, args: Vec<Value>, ctx: &mut EvalContext<'_>) -> Value {
    let mut args = Arguments(args.into_iter());
    let mut math = Special::default();
    let result = calculate(
        name.strip_prefix("_XLFN.").unwrap_or(name),
        &mut args,
        &mut math,
    );
    if math.iterations > 0 && !ctx.charge(math.iterations) {
        return Value::error(ERR_VALUE);
    }
    match result {
        Err(error) => Value::Error(error),
        Ok(_) if args.0.len() != 0 => Value::error(ERR_VALUE),
        Ok(number) if number.is_finite() => Value::Number(number),
        Ok(_) => Value::error(ERR_NUM),
    }
}

struct Arguments(std::vec::IntoIter<Value>);

impl Arguments {
    fn number(&mut self) -> Calc {
        self.0.next().ok_or(ERR_VALUE)?.coerce_number()
    }

    fn cumulative(&mut self) -> Result<bool, String> {
        self.0.next().ok_or(ERR_VALUE)?.coerce_bool()
    }

    fn bound(&mut self, default: f64) -> Calc {
        match self.0.next() {
            None | Some(Value::Empty) => Ok(default),
            Some(value) => value.coerce_number(),
        }
    }
}

fn require(valid: bool) -> Result<(), String> {
    valid.then_some(()).ok_or_else(|| ERR_NUM.to_owned())
}

fn probability(p: f64) -> Result<(), String> {
    require(p > 0.0 && p < 1.0)
}

fn calculate(name: &str, args: &mut Arguments, math: &mut Special) -> Calc {
    match name {
        "BETA.DIST" | "BETA.INV" => {
            let x = args.number()?;
            let a = args.number()?;
            let b = args.number()?;
            let inverse = name == "BETA.INV";
            let cumulative = !inverse && args.cumulative()?;
            let low = args.bound(0.0)?;
            let high = args.bound(1.0)?;
            let width = high - low;
            require(a > 0.0 && b > 0.0 && width > 0.0 && width.is_finite())?;
            if inverse {
                probability(x)?;
                // Reflect upper tails unless the distribution is so skewed
                // that even this quantile lies closer to the lower bound.
                if x > 0.5 && (a >= b || x > math.beta_cdf(0.5, a, b)?) {
                    Ok((-width).mul_add(math.beta_inv(1.0 - x, b, a)?, high))
                } else {
                    Ok(width.mul_add(math.beta_inv(x, a, b)?, low))
                }
            } else {
                require((low..=high).contains(&x))?;
                let t = (x - low) / width;
                if cumulative {
                    math.beta_cdf(t, a, b)
                } else {
                    Ok(special::beta_pdf(t, a, b) / width)
                }
            }
        }
        "GAMMA" => {
            let x = args.number()?;
            require(x > 0.0 || x.fract() != 0.0)?;
            Ok(gamma(x))
        }
        "GAMMALN" | "GAMMALN.PRECISE" => {
            let x = args.number()?;
            require(x > 0.0)?;
            Ok(ln_gamma(x))
        }
        "GAMMA.DIST" | "GAMMA.INV" | "WEIBULL.DIST" => {
            let x = args.number()?;
            let shape = args.number()?;
            let scale = args.number()?;
            let inverse = name == "GAMMA.INV";
            let cumulative = !inverse && args.cumulative()?;
            require(shape > 0.0 && scale > 0.0 && x >= 0.0)?;
            if inverse {
                probability(x)?;
                return Ok(scale * math.gamma_inv(x, shape)?);
            }
            let t = x / scale;
            if name == "WEIBULL.DIST" {
                let power = t.powf(shape);
                if cumulative {
                    return Ok(-(-power).exp_m1());
                }
                if power.is_infinite() {
                    return Ok(0.0);
                }
                if shape == 1.0 {
                    return Ok((-t).exp() / scale);
                }
                return Ok((shape.ln() - scale.ln() + (shape - 1.0) * t.ln() - power).exp());
            }
            if cumulative {
                math.gamma_ratio(shape, t, false)
            } else {
                Ok(special::gamma_pdf(t, shape) / scale)
            }
        }
        "NORM.DIST" | "LOGNORM.DIST" | "NORM.S.DIST" => {
            let x = args.number()?;
            let (mean, sd) = if name == "NORM.S.DIST" {
                (0.0, 1.0)
            } else {
                (args.number()?, args.number()?)
            };
            let cumulative = args.cumulative()?;
            let log = name == "LOGNORM.DIST";
            require(sd > 0.0 && (!log || x > 0.0))?;
            let z = ((if log { x.ln() } else { x }) - mean) / sd;
            if cumulative {
                math.normal_cdf(z)
            } else if log {
                Ok((-0.5 * z * z - special::LN_SQRT_TAU - sd.ln() - x.ln()).exp())
            } else {
                Ok(phi(z) / sd)
            }
        }
        "NORM.INV" | "LOGNORM.INV" | "NORM.S.INV" => {
            let p = args.number()?;
            let (mean, sd) = if name == "NORM.S.INV" {
                (0.0, 1.0)
            } else {
                (args.number()?, args.number()?)
            };
            probability(p)?;
            require(sd > 0.0)?;
            let quantile = sd.mul_add(math.normal_inv(p)?, mean);
            Ok(if name == "LOGNORM.INV" {
                quantile.exp()
            } else {
                quantile
            })
        }
        "PHI" => Ok(phi(args.number()?)),
        "GAUSS" => math.gauss(args.number()?),
        "EXPON.DIST" => {
            let x = args.number()?;
            let rate = args.number()?;
            let cumulative = args.cumulative()?;
            require(x >= 0.0 && rate > 0.0)?;
            let exponent = -rate * x;
            Ok(if cumulative {
                -exponent.exp_m1()
            } else {
                rate * exponent.exp()
            })
        }
        "FISHER" => {
            let x = args.number()?;
            require(x.abs() < 1.0)?;
            Ok(x.atanh())
        }
        "FISHERINV" => Ok(args.number()?.tanh()),
        _ => Err(ERR_NAME.to_owned()),
    }
}
