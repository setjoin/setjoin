use super::{bounded, finite, Failure::*, Result};
use crate::sum::CompensatedSum;

pub const MAX_SAMPLES: usize = 100_000;
pub const MAX_BINS: usize = 256;

#[derive(Debug, PartialEq)]
pub struct Summary {
    pub count: usize,
    pub mean: f64,
    pub population_variance: f64,
    pub min: f64,
    pub max: f64,
    pub median: f64,
    /// Inclusive upper bounds in caller order, then one overflow bucket.
    pub histogram: Vec<usize>,
}

/// Numeric observations only. Empty bounds put every value in one bucket.
pub fn describe(samples: &[f64], upper_bounds: &[f64]) -> Result<Summary> {
    bounded(samples.len(), MAX_SAMPLES)?;
    bounded(upper_bounds.len().saturating_add(1), MAX_BINS)?;
    if upper_bounds.iter().any(|n| !n.is_finite())
        || upper_bounds.windows(2).any(|pair| pair[0] >= pair[1])
    {
        return Err(InvalidModel("expected increasing finite histogram bounds"));
    }
    let mut sum = CompensatedSum::default();
    let mut histogram = vec![0; upper_bounds.len() + 1];
    for &sample in samples {
        sum.add(finite(sample)?);
        histogram[upper_bounds.partition_point(|&bound| bound < sample)] += 1;
    }
    let count = samples.len();
    let mean = finite(sum.total() / count as f64)?;
    let mut squares = CompensatedSum::default();
    for sample in samples {
        squares.add((sample - mean).powi(2));
    }
    let mut sorted = samples.to_vec();
    sorted.sort_unstable_by(f64::total_cmp);
    Ok(Summary {
        count,
        mean,
        population_variance: finite(squares.total() / count as f64)?,
        min: sorted[0],
        max: sorted[count - 1],
        median: sorted[(count - 1) / 2].midpoint(sorted[count / 2]),
        histogram,
    })
}
