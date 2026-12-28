//! Rectangular complex values. An explicit suffix belongs to the formula
//! operands, not to the numeric representation (a real has no preference).
use super::{finite_number as number, EvalContext, Value, ERR_NUM, ERR_VALUE};

#[derive(Clone, Copy)]
pub(super) struct Complex {
    pub re: f64,
    pub im: f64,
}

const ONE: Complex = Complex { re: 1.0, im: 0.0 };
const ZERO: Complex = Complex { re: 0.0, im: 0.0 };

fn component(s: &str) -> Result<f64, String> {
    s.parse::<f64>()
        .ok()
        .filter(|n| n.is_finite())
        .ok_or_else(|| ERR_NUM.to_owned())
}

impl Complex {
    pub(super) fn read(
        value: Value,
        unit: &mut Option<char>,
        ctx: &mut EvalContext<'_>,
    ) -> Result<Self, String> {
        match value.scalar()? {
            Value::Number(re) => Ok(Self { re, im: 0.0 }),
            Value::Empty => Ok(ZERO),
            Value::Text(text) if ctx.charge_text(&text) => Self::parse(&text, unit),
            _ => Err(ERR_VALUE.into()),
        }
    }

    fn parse(text: &str, unit: &mut Option<char>) -> Result<Self, String> {
        let Some(suffix @ ('i' | 'j')) = text.chars().next_back() else {
            return Ok(Self {
                re: component(text)?,
                im: 0.0,
            });
        };
        let body = &text[..text.len() - 1];
        // A sign in a decimal exponent does not start an imaginary component.
        let split = body.bytes().enumerate().skip(1).find(|&(i, b)| {
            matches!(b, b'+' | b'-') && !matches!(body.as_bytes()[i - 1], b'e' | b'E')
        });
        let (re, imaginary) = if let Some((i, _)) = split {
            (component(&body[..i])?, &body[i..])
        } else {
            (0.0, body)
        };
        let im = match imaginary {
            "" | "+" => 1.0,
            "-" => -1.0,
            _ => component(imaginary)?,
        };
        if unit.is_some_and(|previous| previous != suffix) {
            return Err(ERR_VALUE.into());
        }
        *unit = Some(suffix);
        Ok(Self { re, im })
    }

    pub(super) fn format(self, unit: char) -> Result<Value, String> {
        if !self.re.is_finite() || !self.im.is_finite() {
            return Err(ERR_NUM.into());
        }
        // Other IM functions parse this text. Both components must survive
        // the round trip without the usual 15-digit display rounding.
        let mut text = if self.re != 0.0 {
            self.re.to_string()
        } else if self.im == 0.0 {
            "0".to_owned()
        } else {
            String::new()
        };
        if self.im != 0.0 {
            if self.im < 0.0 {
                text.push('-');
            } else if self.re != 0.0 {
                text.push('+');
            }
            if self.im.abs() != 1.0 {
                text.push_str(&self.im.abs().to_string());
            }
            text.push(unit);
        }
        Ok(Value::Text(text))
    }

    fn multiply(self, rhs: Self) -> Self {
        Self {
            re: self.re * rhs.re - self.im * rhs.im,
            im: self.re * rhs.im + self.im * rhs.re,
        }
    }

    pub(super) fn divide(self, rhs: Self) -> Result<Self, String> {
        // Normalize before forming the squared modulus, even for subnormals.
        let scale = rhs.re.abs().max(rhs.im.abs());
        if scale == 0.0 {
            return Err(ERR_NUM.into());
        }
        let (c, d) = (rhs.re / scale, rhs.im / scale);
        let norm = c * c + d * d;
        let (a, b) = (self.re / scale, self.im / scale);
        let quotient = if a.abs().max(b.abs()) > f64::MAX / 2.0 {
            Self {
                re: (self.re / norm) / scale,
                im: (self.im / norm) / scale,
            }
            .multiply(Self { re: c, im: -d })
        } else {
            Self {
                re: (a * c + b * d) / norm,
                im: (b * c - a * d) / norm,
            }
        };
        Ok(quotient)
    }

    fn argument(self) -> Result<f64, String> {
        if self.re == 0.0 && self.im == 0.0 {
            return Err(ERR_NUM.into());
        }
        // Canonicalize signed zero on the negative real branch cut.
        Ok((self.im + 0.0).atan2(self.re))
    }

    fn log_abs(self) -> f64 {
        let hi = self.re.abs().max(self.im.abs());
        let lo = self.re.abs().min(self.im.abs());
        if (0.5..=1.25).contains(&hi) {
            // Near the unit circle hypot can round to exactly one.
            0.5 * (hi.mul_add(hi, -1.0) + lo * lo).ln_1p()
        } else {
            hi.ln() + 0.5 * (lo / hi).powi(2).ln_1p()
        }
    }

    fn sqrt(self) -> Self {
        let scale = self.re.abs().max(self.im.abs());
        if scale == 0.0 {
            return ZERO;
        }
        let x = self.re.abs() / scale;
        let t = scale.sqrt() * (0.5 * (x + x.hypot(self.im / scale))).sqrt();
        if self.re < 0.0 {
            Self {
                re: self.im.abs() / (2.0 * t),
                im: t.copysign(self.im + 0.0),
            }
        } else {
            Self {
                re: t,
                im: self.im / (2.0 * t),
            }
        }
    }

    fn polar(radius: f64, angle: f64) -> Self {
        let (sin, cos) = angle.sin_cos();
        Self {
            re: radius * cos,
            im: radius * sin,
        }
    }

    pub(super) fn power(self, exponent: f64) -> Result<Self, String> {
        if self.re == 0.0 && self.im == 0.0 {
            return if exponent > 0.0 {
                Ok(ZERO)
            } else {
                Err(ERR_NUM.into())
            };
        }
        if exponent == 0.5 {
            return Ok(self.sqrt());
        }
        if exponent.fract() == 0.0 && exponent.abs() <= u32::MAX as f64 {
            let mut n = exponent.abs() as u32;
            let mut factor = if exponent < 0.0 {
                ONE.divide(self)?
            } else {
                self
            };
            let mut result = ONE;
            while n != 0 {
                if n & 1 == 1 {
                    result = result.multiply(factor);
                }
                n >>= 1;
                if n != 0 {
                    factor = factor.multiply(factor);
                }
            }
            return Ok(result);
        }
        Ok(Self::polar(
            (self.log_abs() * exponent).exp(),
            self.argument()? * exponent,
        ))
    }

    pub(super) fn unary(self, name: &str, unit: char) -> Result<Value, String> {
        let result = match name {
            "IMABS" => return number(self.re.hypot(self.im)),
            "IMREAL" => return number(self.re),
            "IMAGINARY" => return number(self.im),
            "IMARGUMENT" => return number(self.argument()?),
            "IMCONJUGATE" => Self {
                re: self.re,
                im: -self.im,
            },
            "IMSQRT" => self.sqrt(),
            "IMEXP" => Self::polar(self.re.exp(), self.im),
            "IMLN" | "IMLOG2" | "IMLOG10" => {
                let base = match name {
                    "IMLOG2" => std::f64::consts::LN_2,
                    "IMLOG10" => std::f64::consts::LN_10,
                    _ => 1.0,
                };
                let angle = self.argument()?;
                Self {
                    re: self.log_abs() / base,
                    im: angle / base,
                }
            }
            _ => self.trig(name)?,
        };
        result.format(unit)
    }

    fn trig(self, name: &str) -> Result<Self, String> {
        // cosh(z) = cos(iz), sinh(z) = -i sin(iz).
        let hyperbolic = matches!(name, "IMCOSH" | "IMSINH" | "IMCSCH" | "IMSECH");
        let (x, y) = if hyperbolic {
            (-self.im, self.re)
        } else {
            (self.re, self.im)
        };
        let (s, c) = x.sin_cos();
        let (sh, ch, scale) = if y.abs() > 350.0 {
            // The omitted exp(-2|y|) is below rounding precision. Keep the
            // common scale out of quotients, including at |y| > ln(MAX).
            (0.5_f64.copysign(y), 0.5, (-y.abs()).exp())
        } else {
            (y.sinh(), y.cosh(), 1.0)
        };
        let sin = if hyperbolic {
            Self {
                re: c * sh,
                im: -s * ch,
            }
        } else {
            Self {
                re: s * ch,
                im: c * sh,
            }
        };
        let cos = Self {
            re: c * ch,
            im: -s * sh,
        };
        if matches!(name, "IMSIN" | "IMSINH" | "IMCOS" | "IMCOSH") {
            let z = if matches!(name, "IMSIN" | "IMSINH") {
                sin
            } else {
                cos
            };
            return Ok(Self {
                re: z.re / scale,
                im: z.im / scale,
            });
        }
        let reciprocal = Self { re: scale, im: 0.0 };
        let (numerator, denominator, axis_factor) = match name {
            "IMTAN" => (sin, cos, c),
            "IMCOT" => (cos, sin, s),
            "IMCSC" | "IMCSCH" => (reciprocal, sin, s),
            _ => (reciprocal, cos, c),
        };
        // Account for rounding of multiples of pi/2 on the pole axis only.
        if y == 0.0 && x.abs() >= 1.0 && axis_factor.abs() <= 8.0 * f64::EPSILON {
            return Err(ERR_NUM.into());
        }
        numerator.divide(denominator)
    }
}

pub(super) fn aggregate(
    name: &str,
    args: std::vec::IntoIter<Value>,
    ctx: &mut EvalContext<'_>,
) -> Result<Value, String> {
    if !(1..=255).contains(&args.len()) {
        return Err(ERR_VALUE.into());
    }
    let product = name == "IMPRODUCT";
    let mut unit = None;
    let mut total = if product { ONE } else { ZERO };
    let mut include = |value| {
        let z = Complex::read(value, &mut unit, ctx)?;
        if product {
            total = total.multiply(z);
        } else {
            total.re += z.re;
            total.im += z.im;
        }
        Ok::<_, String>(())
    };
    for arg in args {
        match arg {
            Value::Range(items)
            | Value::RangeRef { items, .. }
            | Value::Array { values: items, .. } => {
                for item in items {
                    if !matches!(item, Value::Empty) {
                        include(item)?;
                    }
                }
            }
            _ => include(arg)?,
        }
    }
    total.format(unit.unwrap_or('i'))
}
