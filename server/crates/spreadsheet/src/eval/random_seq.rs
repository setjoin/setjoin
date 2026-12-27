//! X05 worksheet generators. Only the caller publishes live spills.
use std::hash::{BuildHasher, RandomState};

use super::{
    check_shape_boundary, CellLocation, EvalContext, Expr, Value, Workbook, ERR_NUM, ERR_SPILL,
    ERR_VALUE, MAX_SPILL_CELLS,
};

/// SplitMix64 for worksheet sampling, never security-sensitive randomness.
pub(crate) struct RandomStream(u64);

impl RandomStream {
    pub(crate) fn fresh_seed() -> u64 {
        RandomState::new().hash_one(0_u64)
    }

    pub(super) fn standalone(workbook: &Workbook) -> Self {
        Self(workbook.calc.random_seed.unwrap_or_else(Self::fresh_seed))
    }

    pub(super) fn for_cell(seed: u64, location: CellLocation) -> Self {
        // Zero-based grid coordinates occupy 20 row bits and 14 column bits.
        let cell = ((location.sheet_index as u64) << 34)
            | (u64::from(location.address.row() - 1) << 14)
            | u64::from(location.address.column() - 1);
        Self(Self::mix(Self::mix(seed) ^ cell))
    }

    fn mix(mut x: u64) -> u64 {
        x = (x ^ (x >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        x = (x ^ (x >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        x ^ (x >> 31)
    }

    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        Self::mix(self.0)
    }

    fn rand(&mut self) -> f64 {
        (self.next() >> 11) as f64 / (1_u64 << 53) as f64
    }

    fn between(ctx: &mut EvalContext<'_>, low: f64, high: f64) -> Result<f64, String> {
        IntegerRange::new(low.ceil(), high.floor())?.sample(ctx)
    }

    fn decimal(&mut self, min: f64, max: f64) -> f64 {
        if min == max {
            return min;
        }
        let u = self.rand();
        let width = max - min;
        let sample = if width.is_finite() {
            u.mul_add(width, min)
        } else {
            // Opposite signs can overflow the width even with finite bounds.
            (1.0 - u) * min + u * max
        };
        // Rounding can reach the excluded endpoint even when u < 1.
        sample.max(min).min(max.next_down())
    }
}

struct IntegerRange {
    low: i64,
    count: u64,
}

impl IntegerRange {
    fn new(low: f64, high: f64) -> Result<Self, String> {
        // Beyond this range adjacent integers would alias in CellValue::Number.
        const LIMIT: f64 = (1_u64 << 53) as f64;
        if low > high || low < -LIMIT || high > LIMIT || low.fract() != 0.0 || high.fract() != 0.0 {
            return Err(ERR_NUM.to_owned());
        }
        Ok(Self {
            low: low as i64,
            count: (high as i64 - low as i64 + 1) as u64,
        })
    }

    fn sample(&self, ctx: &mut EvalContext<'_>) -> Result<f64, String> {
        // Reject the incomplete residue block to avoid modulo bias.
        let threshold = self.count.wrapping_neg() % self.count;
        loop {
            let draw = ctx.random.next();
            if draw >= threshold {
                return Ok((self.low + (draw % self.count) as i64) as f64);
            }
            if !ctx.charge(1) {
                return Err(ERR_VALUE.to_owned());
            }
        }
    }
}

#[derive(Clone, Copy)]
pub(crate) enum Generator {
    Rand,
    Between,
    Array,
    Sequence,
}

impl Generator {
    pub(crate) fn parse(name: &str) -> Option<Self> {
        if name.eq_ignore_ascii_case("RAND") {
            Some(Self::Rand)
        } else if name.eq_ignore_ascii_case("RANDBETWEEN") {
            Some(Self::Between)
        } else if name.eq_ignore_ascii_case("RANDARRAY")
            || name.eq_ignore_ascii_case("_xlfn.RANDARRAY")
        {
            Some(Self::Array)
        } else if name.eq_ignore_ascii_case("SEQUENCE")
            || name.eq_ignore_ascii_case("_xlfn.SEQUENCE")
        {
            Some(Self::Sequence)
        } else {
            None
        }
    }

    pub(crate) fn is_volatile(self) -> bool {
        !matches!(self, Self::Sequence)
    }

    pub(super) fn evaluate(
        self,
        args: &[Expr],
        values: Vec<Value>,
        ctx: &mut EvalContext<'_>,
    ) -> Result<Value, String> {
        // Only an omitted slot gets a default. A reference to a blank cell
        // still goes through ordinary scalar coercion.
        let mut inputs = args
            .iter()
            .zip(values)
            .map(|(arg, value)| (!matches!(arg, Expr::Missing)).then_some(value));
        let mut next = || inputs.next().flatten();
        match self {
            Self::Rand if args.is_empty() => Ok(Value::Number(ctx.random.rand())),
            Self::Between if args.len() == 2 => {
                let low = number(next(), None)?;
                let high = number(next(), None)?;
                RandomStream::between(ctx, low, high).map(Value::Number)
            }
            Self::Sequence if (1..=4).contains(&args.len()) => {
                let rows = dimension(next(), None)?;
                let cols = dimension(next(), Some(1.0))?;
                let start = number(next(), Some(1.0))?;
                let step = number(next(), Some(1.0))?;
                generate(rows, cols, ctx, |index, _| {
                    let value = step.mul_add(index as f64, start);
                    if value.is_finite() {
                        Ok(value)
                    } else {
                        Err(ERR_NUM.to_owned())
                    }
                })
            }
            Self::Array if args.len() <= 5 => {
                let rows = dimension(next(), Some(1.0))?;
                let cols = dimension(next(), Some(1.0))?;
                let min = number(next(), Some(0.0))?;
                let max = number(next(), Some(1.0))?;
                let whole = next().map(Value::coerce_bool).transpose()?.unwrap_or(false);
                if min > max {
                    return Err(ERR_NUM.to_owned());
                }
                if whole {
                    let range = IntegerRange::new(min, max)?;
                    generate(rows, cols, ctx, |_, ctx| range.sample(ctx))
                } else {
                    generate(rows, cols, ctx, |_, ctx| Ok(ctx.random.decimal(min, max)))
                }
            }
            _ => Err(ERR_VALUE.to_owned()),
        }
    }
}

fn number(input: Option<Value>, default: Option<f64>) -> Result<f64, String> {
    let value = match input {
        Some(value) => value.coerce_number()?,
        None => default.ok_or_else(|| ERR_VALUE.to_owned())?,
    };
    if !value.is_finite() {
        return Err(ERR_NUM.to_owned());
    }
    Ok(value)
}

fn dimension(input: Option<Value>, default: Option<f64>) -> Result<u32, String> {
    let value = number(input, default)?;
    if value < 1.0 || value.fract() != 0.0 {
        return Err(ERR_VALUE.to_owned());
    }
    if value > f64::from(u32::MAX) {
        return Err(ERR_NUM.to_owned());
    }
    Ok(value as u32)
}

fn generate(
    rows: u32,
    cols: u32,
    ctx: &mut EvalContext<'_>,
    mut element: impl FnMut(usize, &mut EvalContext<'_>) -> Result<f64, String>,
) -> Result<Value, String> {
    let total = u64::from(rows) * u64::from(cols);
    if total > MAX_SPILL_CELLS as u64 {
        if check_shape_boundary(rows, cols, ctx) {
            return Err(ERR_SPILL.to_owned());
        }
        ctx.truncated = true;
        ctx.budget.mark_truncated();
        return Err(ERR_VALUE.to_owned());
    }
    let total = total as usize;
    if !ctx.charge(total) || !ctx.charge_range_elements(total) {
        return Err(ERR_VALUE.to_owned());
    }
    if total == 1 {
        return element(0, ctx).map(Value::Number);
    }
    let mut values = Vec::with_capacity(total);
    for index in 0..total {
        values.push(Value::Number(element(index, ctx)?));
    }
    Ok(Value::Array {
        rows: rows as usize,
        cols: cols as usize,
        values,
        origin: None,
    })
}
