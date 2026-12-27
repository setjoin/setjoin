//! Independent X19 Stage A checks for already-coerced scalar Excel arguments.
//! Counts above the verifier's work limit and invalid domains return `#NUM!`.
//! A cumulative request includes the specified count.
#![forbid(unsafe_code)]

const NUM: &str = "#NUM!";
const MAX_COUNT: u32 = 1_000_000;
type Number = Result<f64, &'static str>;

fn count(value: f64) -> Result<u32, &'static str> {
    // Reject negative fractions before truncation, then check the integer limit.
    if value >= 0.0 && value.trunc() <= f64::from(MAX_COUNT) {
        Ok(value as u32)
    } else {
        Err(NUM)
    }
}

fn probability(p: f64) -> Number {
    if (0.0..=1.0).contains(&p) {
        Ok(p)
    } else {
        Err(NUM)
    }
}

// A representable CDF can consist entirely of masses that individually
// round to zero. Scale before exponentiating those tails, leaving ample
// headroom for a million terms. Binary scaling is exact for normal masses.
const SCALE: f64 = (1_u64 << 60) as f64;

fn scaled_mass(log_mass: f64) -> f64 {
    if log_mass < -700.0 {
        (log_mass + SCALE.ln()).exp()
    } else {
        log_mass.exp() * SCALE
    }
}

// Accumulate from a fixed support endpoint so extending the range only
// appends nonnegative terms. Retain the running maximum in case a Kahan
// correction rounds down on a tiny term.
fn sum_scaled(indices: impl Iterator<Item = u32>, mass: impl Fn(u32) -> f64) -> f64 {
    let mut total = 0.0;
    let mut correction = 0.0;
    let mut peak = 0.0_f64;
    for i in indices {
        let adjusted = mass(i) - correction;
        let next = total + adjusted;
        correction = (next - total) - adjusted;
        total = next;
        peak = peak.max(total);
    }
    (peak / SCALE).min(1.0)
}

// Log Poisson mass is also a building block for the other three laws.
// For large k, combine Stirling's log Gamma(k+1) with the other terms
// before evaluation to avoid cancelling two numbers of order k log k.
fn log_poisson(k: u32, mean: f64) -> f64 {
    if k == 0 {
        return -mean;
    }
    let x = f64::from(k);
    if k < 16 {
        let factorial = (1..=k).map(f64::from).product::<f64>();
        return x * mean.ln() - mean - factorial.ln();
    }
    let z = 1.0 / (x * x);
    let remainder = (1.0 / 12.0
        + z * (-1.0 / 360.0 + z * (1.0 / 1260.0 + z * (-1.0 / 1680.0 + z / 1188.0))))
        / x;
    let delta = (mean - x) / x;
    let exponent = if delta.abs() < 0.5 {
        x * (delta.ln_1p() - delta)
    } else {
        x * (mean.ln() - x.ln()) + (x - mean)
    };
    exponent - 0.5 * (std::f64::consts::TAU * x).ln() - remainder
}

// Condition two independent Poisson counts on a total of n.
fn log_binomial(k: u32, n: u32, p: f64) -> f64 {
    let trials = f64::from(n);
    if k == 0 {
        return trials * (-p).ln_1p();
    }
    if k == n {
        return trials * p.ln();
    }
    log_poisson(k, trials * p) + log_poisson(n - k, trials * (1.0 - p)) - log_poisson(n, trials)
}

fn scaled_binomial_mass(k: u32, n: u32, p: f64) -> f64 {
    // Keep small dyadic quantile ties exact. At most 50 trials keeps the
    // coefficient products exact in f64, and these powers cannot underflow.
    if n <= 50 && (1e-5..=1.0 - 1e-5).contains(&p) {
        let mut choose = 1.0;
        for i in 1..=k.min(n - k) {
            choose = choose * f64::from(n + 1 - i) / f64::from(i);
        }
        return SCALE * choose * p.powi(k as i32) * (1.0 - p).powi((n - k) as i32);
    }
    scaled_mass(log_binomial(k, n, p))
}

fn binomial_cdf(k: u32, n: u32, p: f64) -> f64 {
    if k == n {
        return 1.0;
    }
    if p == 0.5 && 2 * k + 1 == n {
        return 0.5;
    }
    // Hoeffding bounds either omitted tail by exp(-800), below the
    // smallest f64. The endpoints depend only on n and p, never on k.
    let mean = f64::from(n) * p;
    let radius = 20.0 * f64::from(n).sqrt();
    let mass = |i| scaled_binomial_mass(i, n, p);
    // Switch at the mode, where the jump is at least 1/(n+1). Summing
    // the upper tail backwards preserves inverse thresholds near one.
    if k < (mean + p) as u32 {
        let start = (mean - radius).floor().max(0.0) as u32;
        sum_scaled(start..=k, mass)
    } else {
        let end = n.min((mean + radius).ceil() as u32);
        1.0 - sum_scaled((k + 1..=end).rev(), mass)
    }
}

/// `BINOM.DIST` for a count of successes in independent trials.
pub fn binom_dist(successes: f64, trials: f64, p: f64, cumulative: bool) -> Number {
    let k = count(successes)?;
    let n = count(trials)?;
    let p = probability(p)?;
    if k > n {
        return Err(NUM);
    }
    if p == 0.0 || p == 1.0 {
        let point = if p == 0.0 { 0 } else { n };
        return Ok(if k == point || (cumulative && k >= point) {
            1.0
        } else {
            0.0
        });
    }
    Ok(if cumulative {
        binomial_cdf(k, n, p)
    } else {
        scaled_binomial_mass(k, n, p) / SCALE
    })
}

/// `BINOM.INV` returns the first count whose inclusive CDF reaches alpha.
pub fn binom_inv(trials: f64, p: f64, alpha: f64) -> Number {
    let n = count(trials)?;
    if !(0.0 < p && p < 1.0 && 0.0 < alpha && alpha < 1.0) {
        return Err(NUM);
    }
    let (mut low, mut high) = (0, n);
    while low < high {
        let mid = low + (high - low) / 2;
        if binomial_cdf(mid, n, p) < alpha {
            low = mid + 1;
        } else {
            high = mid;
        }
    }
    Ok(f64::from(low))
}

/// `POISSON.DIST` for events with a nonnegative, untruncated mean.
pub fn poisson_dist(events: f64, mean: f64, cumulative: bool) -> Number {
    let k = count(events)?;
    if !mean.is_finite() || mean < 0.0 {
        return Err(NUM);
    }
    if mean == 0.0 {
        return Ok(if cumulative || k == 0 { 1.0 } else { 0.0 });
    }
    let start = if cumulative { 0 } else { k };
    Ok(sum_scaled(start..=k, |i| scaled_mass(log_poisson(i, mean))))
}

/// `HYPGEOM.DIST` for a sample drawn without replacement.
pub fn hypgeom_dist(
    sample_successes: f64,
    draws: f64,
    population_successes: f64,
    population: f64,
    cumulative: bool,
) -> Number {
    let k = count(sample_successes)?;
    let m = count(draws)?;
    let s = count(population_successes)?;
    let n = count(population)?;
    let lower = (m + s).saturating_sub(n);
    let upper = m.min(s);
    if m == 0 || s == 0 || m > n || s > n || !(lower..=upper).contains(&k) {
        return Err(NUM);
    }
    if lower == upper || (cumulative && k == upper) {
        return Ok(1.0);
    }
    // Condition binomial counts inside and outside the sample on s successes.
    let p = f64::from(s) / f64::from(n);
    let normalizer = log_binomial(s, n, p);
    let start = if cumulative { lower } else { k };
    Ok(sum_scaled(start..=k, |i| {
        scaled_mass(log_binomial(i, m, p) + log_binomial(s - i, n - m, p) - normalizer)
    }))
}

/// `NEGBINOM.DIST` counts failures before the requested success.
pub fn negbinom_dist(failures: f64, successes: f64, p: f64, cumulative: bool) -> Number {
    let f = count(failures)?;
    let s = count(successes)?;
    let p = probability(p)?;
    if s == 0 || s + f > MAX_COUNT {
        return Err(NUM);
    }
    if p == 0.0 || p == 1.0 {
        return Ok(if cumulative || f == 0 { p } else { 0.0 });
    }
    // The final trial is a success, preceded by exactly s-1 successes.
    let start = if cumulative { 0 } else { f };
    let log_p = p.ln();
    Ok(sum_scaled(start..=f, |i| {
        scaled_mass(log_binomial(s - 1, s - 1 + i, p) + log_p)
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn close(result: Number, expected: f64) {
        let actual = result.unwrap();
        assert!(
            (actual - expected).abs() <= 5e-12 * expected.abs(),
            "expected {expected:e}, got {actual:e}"
        );
    }

    #[test]
    fn counts_truncate_but_parameters_do_not() {
        close(binom_dist(2.9, 4.1, 0.5, false), 0.375);
        close(binom_dist(2.9, 4.1, 0.5, true), 0.6875);
        assert_eq!(binom_dist(3.9, 3.1, 0.5, true), Ok(1.0));
        assert_eq!(binom_inv(3.9, 0.5, 0.9), Ok(3.0));
        close(poisson_dist(4.9, 2.5, false), 0.13360188578108528);
        close(poisson_dist(4.9, 2.5, true), 0.8911780189141512);
        close(hypgeom_dist(2.9, 4.8, 3.9, 5.1, false), 0.6);
        close(hypgeom_dist(1.1, 2.9, 2.1, 4.8, true), 5.0 / 6.0);
        close(negbinom_dist(2.9, 2.8, 0.5, false), 0.1875);
        close(negbinom_dist(2.9, 2.8, 0.5, true), 0.6875);
    }

    #[test]
    fn point_masses_and_unreachable_successes() {
        assert_eq!(binom_dist(0.0, 0.0, 0.4, false), Ok(1.0));
        assert_eq!(binom_dist(0.0, 5.0, 0.0, false), Ok(1.0));
        assert_eq!(binom_dist(2.0, 5.0, 0.0, true), Ok(1.0));
        assert_eq!(binom_dist(4.0, 5.0, 1.0, true), Ok(0.0));
        assert_eq!(binom_dist(5.0, 5.0, 1.0, false), Ok(1.0));
        assert_eq!(poisson_dist(0.0, 0.0, false), Ok(1.0));
        assert_eq!(poisson_dist(1.0, 0.0, false), Ok(0.0));
        assert_eq!(poisson_dist(1.0, 0.0, true), Ok(1.0));
        assert_eq!(hypgeom_dist(3.0, 5.0, 3.0, 5.0, false), Ok(1.0));
        assert_eq!(hypgeom_dist(3.0, 4.0, 3.0, 5.0, true), Ok(1.0));
        assert_eq!(negbinom_dist(0.0, 3.0, 0.0, false), Ok(0.0));
        assert_eq!(negbinom_dist(9.0, 3.0, 0.0, true), Ok(0.0));
        assert_eq!(negbinom_dist(0.0, 3.0, 1.0, false), Ok(1.0));
        assert_eq!(negbinom_dist(1.0, 3.0, 1.0, false), Ok(0.0));
        assert_eq!(negbinom_dist(1.0, 3.0, 1.0, true), Ok(1.0));
    }

    #[test]
    fn inverse_uses_first_inclusive_crossing_without_epsilon() {
        assert_eq!(binom_inv(0.0, 0.5, 0.3), Ok(0.0));
        assert_eq!(binom_inv(4.0, 0.5, 0.0625), Ok(0.0));
        assert_eq!(binom_inv(4.0, 0.5, 0.6875), Ok(2.0));
        assert_eq!(binom_inv(4.0, 0.5, 0.6875_f64.next_up()), Ok(3.0));
        assert_eq!(binom_inv(999.0, 0.5, 0.5), Ok(499.0));
        assert_eq!(binom_inv(1000.0, 0.5, 1e-300), Ok(1.0));
        assert_eq!(binom_inv(1000.0, 0.5, 0.99), Ok(537.0));
        for p in [0.01, 0.37, 0.5, 0.99] {
            for alpha in [1e-16, 0.1, 0.5, 0.95, 1.0_f64.next_down()] {
                let k = binom_inv(256.0, p, alpha).unwrap();
                assert!(binom_dist(k, 256.0, p, true).unwrap() >= alpha);
                assert!(k == 0.0 || binom_dist(k - 1.0, 256.0, p, true).unwrap() < alpha);
            }
        }
    }

    #[test]
    fn large_counts_and_tiny_tails_match_x19_references() {
        close(binom_dist(25.0, 50.0, 1e-13, false), 1.2641060643743e-311);
        close(
            binom_dist(500_000.0, 1_000_000.0, 0.5, false),
            0.0007978843613317501,
        );
        close(binom_dist(500.0, 1000.0, 0.5, true), 0.5126125090891804);
        close(poisson_dist(1000.0, 1000.0, false), 0.012614611348721499);
        close(poisson_dist(1000.0, 1000.0, true), 0.5084093671685059);
        close(
            hypgeom_dist(250.0, 500.0, 500.0, 1000.0, false),
            0.05042481767316119,
        );
        close(
            hypgeom_dist(250.0, 500.0, 500.0, 1000.0, true),
            0.5252124088365806,
        );
        close(
            negbinom_dist(1000.0, 1000.0, 0.5, false),
            0.00891950557292716,
        );
        close(negbinom_dist(999.0, 1000.0, 0.5, true), 0.5);
        // Each (i+1) p² (1-p)^i rounds to zero, but the sum rounds to
        // 10,000 * 10,001 / 2 * p² at this precision.
        assert_eq!(negbinom_dist(9999.0, 2.0, 1e-164, true), Ok(5.0005e-321));
    }

    #[test]
    fn cdfs_are_bounded_and_monotone_through_both_tails() {
        fn check(lo: u32, hi: u32, cdf: impl Fn(f64) -> Number) {
            let mut previous = 0.0;
            for i in lo..=hi {
                let current = cdf(f64::from(i)).unwrap();
                assert!(
                    (previous..=1.0).contains(&current),
                    "at {i}: {previous} -> {current}"
                );
                previous = current;
            }
        }
        for p in [0.0, 0.001, 0.25, 0.5, 0.999, 1.0] {
            check(0, 151, |k| binom_dist(k, 151.0, p, true));
            check(0, 151, |k| negbinom_dist(k, 7.0, p, true));
        }
        check(0, 200, |k| poisson_dist(k, 60.5, true));
        check(20, 90, |k| hypgeom_dist(k, 130.0, 90.0, 200.0, true));
    }

    #[test]
    fn invalid_parameters_and_counts_return_num() {
        for bad in [
            -0.5,
            1_000_001.0,
            f64::INFINITY,
            f64::NEG_INFINITY,
            f64::NAN,
        ] {
            assert_eq!(binom_dist(bad, 1.0, 0.5, true), Err("#NUM!"));
            assert_eq!(binom_inv(bad, 0.5, 0.5), Err("#NUM!"));
            assert_eq!(poisson_dist(bad, 1.0, false), Err("#NUM!"));
            assert_eq!(hypgeom_dist(bad, 2.0, 2.0, 4.0, true), Err("#NUM!"));
            assert_eq!(negbinom_dist(bad, 2.0, 0.5, false), Err("#NUM!"));
            assert_eq!(binom_dist(0.0, 0.0, bad, true), Err("#NUM!"));
            assert_eq!(negbinom_dist(2.0, 3.0, bad, true), Err("#NUM!"));
            assert_eq!(binom_inv(3.0, bad, 0.5), Err("#NUM!"));
            assert_eq!(binom_inv(3.0, 0.5, bad), Err("#NUM!"));
        }
        for endpoint in [0.0, 1.0] {
            assert_eq!(binom_inv(0.0, endpoint, 0.5), Err("#NUM!"));
            assert_eq!(binom_inv(0.0, 0.5, endpoint), Err("#NUM!"));
        }
        for mean in [-0.1, f64::INFINITY, f64::NAN] {
            assert_eq!(poisson_dist(0.0, mean, true), Err("#NUM!"));
        }
        assert_eq!(binom_dist(3.0, 2.9, 1.0, true), Err("#NUM!"));
        assert_eq!(negbinom_dist(1.0, 0.9, 0.5, true), Err("#NUM!"));
        assert_eq!(negbinom_dist(1.0, 1_000_000.0, 0.5, true), Err("#NUM!"));
        for (k, m, s, n) in [
            (0.0, 0.9, 1.0, 2.0),
            (0.0, 1.0, 0.9, 2.0),
            (1.0, 4.0, 3.0, 5.0),
            (3.0, 2.0, 3.0, 5.0),
            (3.0, 3.0, 2.0, 5.0),
            (1.0, 6.0, 2.0, 5.0),
            (1.0, 1.0, 6.0, 5.0),
        ] {
            assert_eq!(hypgeom_dist(k, m, s, n, true), Err("#NUM!"));
        }
    }
}
