//! X05 Stage A reference arrays for already decoded XLSX arguments.
//! The seed is the standalone formula stream seed, with no workbook state.
#![forbid(unsafe_code)]

use std::fmt;
use std::num::NonZeroU64;

/// Matches the spreadsheet engine's per-spill limit.
pub const MAX_CELLS: usize = 65_536;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ArrayError {
    /// Invalid dimension, numeric argument or integer interval.
    Value,
    /// The result exceeds the cell budget or cannot be represented.
    Calc,
}

impl fmt::Display for ArrayError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Value => "#VALUE!",
            Self::Calc => "#CALC!",
        })
    }
}

impl std::error::Error for ArrayError {}

#[derive(Debug, PartialEq)]
pub struct Array {
    rows: usize,
    cols: usize,
    values: Vec<f64>,
}

impl Array {
    /// Check the full shape and every cell in row-major order.
    pub fn verify(&self, rows: usize, cols: usize, values: &[f64]) -> bool {
        self.rows == rows && self.cols == cols && self.values.as_slice() == values
    }

    pub fn values(&self) -> &[f64] {
        &self.values
    }
}

fn generate(
    rows: usize,
    cols: usize,
    mut element: impl FnMut(usize) -> f64,
) -> Result<Array, ArrayError> {
    if rows == 0 || cols == 0 {
        return Err(ArrayError::Value);
    }
    let count = rows
        .checked_mul(cols)
        .filter(|&n| n <= MAX_CELLS)
        .ok_or(ArrayError::Calc)?;
    let mut values = Vec::new();
    values
        .try_reserve_exact(count)
        .map_err(|_| ArrayError::Calc)?;
    for index in 0..count {
        let value = element(index);
        if !value.is_finite() {
            return Err(ArrayError::Calc);
        }
        values.push(value);
    }
    Ok(Array { rows, cols, values })
}

/// SEQUENCE uses one fused operation per cell, including across row boundaries.
pub fn sequence(rows: usize, cols: usize, start: f64, step: f64) -> Result<Array, ArrayError> {
    if !start.is_finite() || !step.is_finite() {
        return Err(ArrayError::Value);
    }
    generate(rows, cols, |index| step.mul_add(index as f64, start))
}

/// RANDARRAY samples `[min, max)` for decimals and `[min, max]` for integers.
/// Equal bounds produce a constant array in either mode.
pub fn randarray(
    rows: usize,
    cols: usize,
    min: f64,
    max: f64,
    whole_number: bool,
    seed: u64,
) -> Result<Array, ArrayError> {
    if !min.is_finite() || !max.is_finite() || min > max {
        return Err(ArrayError::Value);
    }
    let mut random = SplitMix64(seed);
    if whole_number {
        // Every integer in this interval has a distinct binary64 value.
        const LIMIT: f64 = (1_u64 << 53) as f64;
        if min < -LIMIT || max > LIMIT || min.fract() != 0.0 || max.fract() != 0.0 {
            return Err(ArrayError::Value);
        }
        let low = min as i64;
        // The validated endpoints bound the inclusive width by 2^54 + 1.
        let width = NonZeroU64::new((max as i64 - low + 1) as u64).ok_or(ArrayError::Value)?;
        // Skip the incomplete residue block to keep all outcomes equiprobable.
        let threshold = width.get().wrapping_neg() % width;
        return generate(rows, cols, |_| loop {
            let draw = random.next();
            if draw >= threshold {
                break (low + (draw % width) as i64) as f64;
            }
        });
    }

    let width = max - min;
    generate(rows, cols, |_| {
        if min == max {
            return min;
        }
        let u = (random.next() >> 11) as f64 / (1_u64 << 53) as f64;
        let sample = if width.is_finite() {
            u.mul_add(width, min)
        } else {
            // Opposite finite endpoints can have an infinite difference.
            (1.0 - u) * min + u * max
        };
        // Rounding can otherwise include the upper endpoint.
        sample.max(min).min(max.next_down())
    })
}

/// Mirrors the spreadsheet engine's standalone X05 stream for fixture replay.
struct SplitMix64(u64);

impl SplitMix64 {
    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut x = self.0;
        x = (x ^ (x >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        x = (x ^ (x >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        x ^ (x >> 31)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sequence_checks_shape_length_and_row_major_values() -> Result<(), ArrayError> {
        let result = sequence(2, 3, 1.0, -0.5)?;
        let expected = [1.0, 0.5, 0.0, -0.5, -1.0, -1.5];
        assert!(result.verify(2, 3, &expected));
        assert!(!result.verify(3, 2, &expected));
        assert!(!result.verify(2, 3, &expected[..5]));
        assert!(!result.verify(2, 3, &[1.0, 0.5, 0.0, -0.5, -1.0, -1.0]));
        assert!(sequence(1, 2, 7.0, 0.0)?.verify(1, 2, &[7.0, 7.0]));
        Ok(())
    }

    #[test]
    fn both_generators_enforce_the_product_before_allocation() -> Result<(), ArrayError> {
        assert_eq!(
            sequence(256, 256, 1.0, 1.0)?.values().last(),
            Some(&65_536.0)
        );
        assert_eq!(
            randarray(1, MAX_CELLS, 0.0, 1.0, true, 0)?.values().len(),
            MAX_CELLS
        );
        for (rows, cols, error) in [
            (0, 1, ArrayError::Value),
            (1, 0, ArrayError::Value),
            (1, MAX_CELLS + 1, ArrayError::Calc),
            (257, 256, ArrayError::Calc),
            (usize::MAX / 2 + 1, 2, ArrayError::Calc),
        ] {
            assert_eq!(sequence(rows, cols, 1.0, 1.0), Err(error));
            assert_eq!(randarray(rows, cols, 1.0, 1.0, false, 0), Err(error));
        }
        Ok(())
    }

    #[test]
    fn invalid_arguments_and_non_finite_results_have_distinct_errors() {
        assert_eq!(ArrayError::Value.to_string(), "#VALUE!");
        assert_eq!(ArrayError::Calc.to_string(), "#CALC!");
        for bad in [f64::NAN, f64::INFINITY, f64::NEG_INFINITY] {
            assert_eq!(sequence(1, 1, bad, 0.0), Err(ArrayError::Value));
            assert_eq!(sequence(1, 1, 0.0, bad), Err(ArrayError::Value));
            assert_eq!(randarray(1, 1, bad, 1.0, false, 0), Err(ArrayError::Value));
            assert_eq!(randarray(1, 1, 0.0, bad, true, 0), Err(ArrayError::Value));
        }
        assert_eq!(sequence(2, 1, f64::MAX, f64::MAX), Err(ArrayError::Calc));
        for whole in [false, true] {
            assert_eq!(randarray(1, 1, 2.0, 1.0, whole, 0), Err(ArrayError::Value));
        }
    }

    #[test]
    fn decimal_stream_replays_from_zero_and_excludes_upper_bound() -> Result<(), ArrayError> {
        let result = randarray(1, 2, 0.0, 1.0, false, 0)?;
        assert!(result.verify(1, 2, &[0.8833108082136426, 0.43152799704850997]));
        assert_ne!(result, randarray(1, 2, 0.0, 1.0, false, 1)?);
        assert_eq!(result, randarray(1, 2, 0.0, 1.0, false, 0)?);
        assert!(randarray(1, 2, 1.0, 1.0_f64.next_up(), false, 0)?.verify(1, 2, &[1.0; 2]));
        assert!(randarray(2, 1, -3.5, -3.5, false, 0)?.verify(2, 1, &[-3.5; 2]));
        let wide = randarray(8, 8, -f64::MAX, f64::MAX, false, u64::MAX)?;
        assert!(wide
            .values()
            .iter()
            .all(|v| (-f64::MAX..f64::MAX).contains(v)));
        Ok(())
    }

    #[test]
    fn integer_stream_includes_both_bounds_and_rejects_biased_draws() -> Result<(), ArrayError> {
        let result = randarray(2, 3, -1.0, 1.0, true, 1)?;
        assert!(result.verify(2, 3, &[1.0, 0.0, -1.0, 1.0, -1.0, 1.0]));
        // First draw is zero, the one rejected residue for an interval of size three.
        let seed = 0x61c8_8646_80b5_83eb;
        assert!(randarray(1, 1, -1.0, 1.0, true, seed)?.verify(1, 1, &[0.0]));
        Ok(())
    }

    #[test]
    fn integer_mode_requires_exact_endpoints() -> Result<(), ArrayError> {
        let limit = (1_u64 << 53) as f64;
        for bound in [-limit, limit] {
            assert!(randarray(1, 2, bound, bound, true, 0)?.verify(1, 2, &[bound; 2]));
        }
        for (min, max) in [
            (-0.5, 1.0),
            (0.0, 1.5),
            (-limit - 2.0, 0.0),
            (0.0, limit + 2.0),
        ] {
            assert_eq!(randarray(1, 1, min, max, true, 0), Err(ArrayError::Value));
        }
        Ok(())
    }
}
