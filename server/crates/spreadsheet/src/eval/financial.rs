//! Scalar depreciation and fixed currency conversions (X22).

mod french;

use super::{EvalContext, Value, ERR_DIV0, ERR_NUM, ERR_VALUE};

pub(super) fn evaluate(name: &str, args: Vec<Value>, ctx: &mut EvalContext<'_>) -> Value {
    match calculate(name, Args(args.into_iter()), ctx) {
        Ok(number) if number.is_finite() => Value::Number(number),
        Ok(_) => Value::error(ERR_NUM),
        Err(literal) => Value::Error(literal),
    }
}

// Consume arguments in order. An omitted optional argument is Empty, whereas
// a reference to a blank cell still goes through normal scalar coercion.
struct Args(std::vec::IntoIter<Value>);

impl Args {
    fn required(&mut self) -> Result<Value, String> {
        self.0.next().ok_or_else(|| ERR_VALUE.to_owned())
    }

    fn number(&mut self) -> Result<f64, String> {
        self.required()?.coerce_number()
    }

    fn optional(&mut self) -> Result<Option<f64>, String> {
        match self.0.next() {
            None | Some(Value::Empty) => Ok(None),
            Some(value) => value.coerce_number().map(Some),
        }
    }

    fn optional_number(&mut self, default: f64) -> Result<f64, String> {
        Ok(self.optional()?.unwrap_or(default))
    }

    fn flag(&mut self) -> Result<bool, String> {
        self.0.next().map_or(Ok(false), Value::coerce_bool)
    }
}

fn calculate(name: &str, mut args: Args, ctx: &mut EvalContext<'_>) -> Result<f64, String> {
    match (name, args.0.len()) {
        ("DOLLARDE" | "DOLLARFR", 2) => dollar(args.number()?, args.number()?, name == "DOLLARDE"),
        ("EUROCONVERT", 3..=5) => euroconvert(args),
        ("AMORLINC" | "AMORDEGRC", 6..=7) => french::amortize(args, name == "AMORDEGRC", ctx),
        ("SLN", 3) => {
            let amount = args.number()? - args.number()?;
            let life = args.number()?;
            if life == 0.0 {
                return Err(ERR_DIV0.into());
            }
            Ok(amount / life)
        }
        ("SYD", 4) => {
            let amount = args.number()? - args.number()?;
            let life = args.number()?;
            let period = args.number()?;
            if life <= 0.0 || period <= 0.0 || period > life {
                return Err(ERR_NUM.into());
            }
            Ok(amount * ((life - period + 1.0) / life) * (2.0 / (life + 1.0)))
        }
        ("DB" | "DDB", 4..=5) | ("VDB", 5..=7) => {
            let asset = Asset {
                cost: args.number()?,
                salvage: args.number()?,
                life: args.number()?,
            };
            let period = args.number()?;
            match name {
                "DB" => asset.fixed(period.trunc(), args.optional_number(12.0)?.trunc()),
                "DDB" => asset.double(period, args.optional_number(2.0)?),
                _ => asset.variable(
                    period,
                    args.number()?,
                    args.optional_number(2.0)?,
                    args.flag()?,
                    ctx,
                ),
            }
        }
        _ => Err(ERR_VALUE.into()),
    }
}

struct Asset {
    cost: f64,
    salvage: f64,
    life: f64,
}

impl Asset {
    // Validate inside each calculation so all argument coercions happen first.
    fn validate(&self) -> Result<(), String> {
        if self.cost < 0.0 || self.salvage < 0.0 || self.life <= 0.0 {
            return Err(ERR_NUM.into());
        }
        Ok(())
    }

    fn fixed(&self, period: f64, months: f64) -> Result<f64, String> {
        self.validate()?;
        let last = self.life + if months < 12.0 { 1.0 } else { 0.0 };
        if !(1.0..=12.0).contains(&months) || period < 1.0 || period > last {
            return Err(ERR_NUM.into());
        }
        if self.cost == 0.0 {
            return Ok(0.0);
        }
        // Subtract in thousandths so a half-step near 1 (e.g. 1999/2000)
        // doesn't lose the tie to cancellation before rounding.
        let retention = (self.salvage / self.cost).powf(1.0 / self.life);
        let rate = (1000.0 - 1000.0 * retention).round() / 1000.0;
        let first = self.cost * rate * (months / 12.0);
        if period == 1.0 {
            return Ok(first);
        }
        let book = (self.cost - first) * (1.0 - rate).powf(period - 2.0);
        let share = if period > self.life {
            (12.0 - months) / 12.0
        } else {
            1.0
        };
        Ok(book * rate * share)
    }

    fn double(&self, period: f64, factor: f64) -> Result<f64, String> {
        self.validate()?;
        if period < 1.0 || period > self.life || factor <= 0.0 {
            return Err(ERR_NUM.into());
        }
        let rate = (factor / self.life).min(1.0);
        let book = self.cost * (1.0 - rate).powf(period - 1.0);
        Ok((book * rate).min(book - self.salvage).max(0.0))
    }

    fn variable(
        &self,
        start: f64,
        end: f64,
        factor: f64,
        no_switch: bool,
        ctx: &mut EvalContext<'_>,
    ) -> Result<f64, String> {
        self.validate()?;
        if start < 0.0 || end < start || end > self.life || factor <= 0.0 {
            return Err(ERR_NUM.into());
        }
        if start == end {
            return Ok(0.0);
        }
        let rate = (factor / self.life).min(1.0);
        let mut book = self.cost;
        let mut total = 0.0;
        let mut period = 0.0;
        while period < end && book > self.salvage {
            if !ctx.charge(1) {
                return Err(ERR_VALUE.into());
            }
            let remaining = book - self.salvage;
            let declining = (book * rate).min(remaining);
            let straight = remaining / (self.life - period);
            // Once straight-line wins, its rate in currency per period is constant.
            if !no_switch && straight > declining {
                return Ok(total + straight * (end - start.max(period)));
            }
            // Prorate only the requested interval, never the next period's opening book.
            let overlap = (period + 1.0).min(end) - period.max(start);
            total += declining * overlap.max(0.0);
            book -= declining;
            period += 1.0;
        }
        Ok(total)
    }
}

fn dollar(amount: f64, fraction: f64, to_decimal: bool) -> Result<f64, String> {
    if fraction < 0.0 {
        return Err(ERR_NUM.into());
    }
    let denominator = fraction.trunc();
    if denominator == 0.0 {
        return Err(ERR_DIV0.into());
    }
    // Scale only the signed fractional part. Form the ratio first so
    // very large denominations don't overflow the multiplication.
    let exponent = denominator.log10().ceil();
    let ratio = if exponent > 308.0 {
        1e308 / denominator * 10.0
    } else {
        10.0_f64.powf(exponent) / denominator
    };
    Ok(amount.trunc()
        + if to_decimal {
            amount.fract() * ratio
        } else {
            amount.fract() / ratio
        })
}

// Irrevocable units per EUR (EC 2866/98 as amended), and the target
// currency's transaction precision. Keep the complete published rates.
fn currency(code: &str) -> Result<(f64, i32), String> {
    Ok(match code.to_ascii_uppercase().as_str() {
        "EUR" => (1.0, 2),
        "DEM" => (1.95583, 2),
        "FRF" => (6.55957, 2),
        "ITL" => (1936.27, 0),
        "ESP" => (166.386, 0),
        "NLG" => (2.20371, 2),
        "BEF" | "LUF" => (40.3399, 0),
        "ATS" => (13.7603, 2),
        "PTE" => (200.482, 0),
        "FIM" => (5.94573, 2),
        "IEP" => (0.787564, 2),
        "GRD" => (340.750, 0),
        "SIT" => (239.640, 2),
        "CYP" => (0.585274, 2),
        "MTL" => (0.429300, 2),
        "SKK" => (30.1260, 2),
        "EEK" => (15.6466, 2),
        "LVL" => (0.702804, 2),
        "LTL" => (3.45280, 2),
        "HRK" => (7.53450, 2),
        _ => return Err(ERR_VALUE.into()),
    })
}

fn round_places(value: f64, places: i32) -> f64 {
    let scale = 10.0_f64.powi(places);
    let scaled = value * scale;
    if scaled.is_finite() {
        scaled.round() / scale
    } else {
        value
    }
}

fn euroconvert(mut args: Args) -> Result<f64, String> {
    let amount = args.number()?;
    let source = args.required()?.coerce_text()?;
    let target = args.required()?.coerce_text()?;
    let full = args.flag()?;
    let places = args.optional()?;
    let (from, _) = currency(&source)?;
    let (to, decimals) = currency(&target)?;
    if places.is_some_and(|digits| digits < 3.0 || digits.fract() != 0.0) {
        return Err(ERR_VALUE.into());
    }
    if source.eq_ignore_ascii_case(&target) {
        return Ok(amount);
    }
    let mut euros = amount / from;
    if from != 1.0 && to != 1.0 {
        if let Some(digits) = places {
            euros = round_places(euros, digits as i32);
        }
    }
    let result = euros * to;
    Ok(if full {
        result
    } else {
        round_places(result, decimals)
    })
}
