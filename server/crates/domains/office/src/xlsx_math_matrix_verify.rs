//! X04 Stage A (#1083). Independent checks on evaluated numeric arguments.
//! For singular inputs MDETERM returns zero and MINVERSE returns #NUM!.
#![forbid(unsafe_code)]

use std::fmt;

pub const MAX_MATRIX_DIM: usize = 64;
pub const MAX_SERIES_TERMS: usize = 65_536;
pub const MAX_ABS_EXPONENT: f64 = 1_000_000.0;
/// Relative to the original column after scaling each row by its largest entry.
pub const PIVOT_TOLERANCE: f64 = 1e-12;
/// Maximum absolute error in any entry of A times its proposed inverse.
pub const IDENTITY_TOLERANCE: f64 = 1e-12;

pub type Matrix = Vec<Vec<f64>>;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    Value,
    Num,
    Div0,
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Value => "#VALUE!",
            Self::Num => "#NUM!",
            Self::Div0 => "#DIV/0!",
        })
    }
}

impl std::error::Error for Error {}

fn finite(x: f64) -> Result<f64, Error> {
    x.is_finite().then_some(x).ok_or(Error::Num)
}

// Below 2^53 every integer and its predecessor are representable in binary64.
const INTEGER_LIMIT: u64 = 1 << 53;

fn natural(x: f64) -> Result<u64, Error> {
    if !(0.0..INTEGER_LIMIT as f64).contains(&x) {
        return Err(Error::Num);
    }
    Ok(x.trunc() as u64)
}

pub fn fact(n: f64) -> Result<f64, Error> {
    permut(n, n)
}

/// Ordered selections without replacement. Even 171! exceeds binary64.
pub fn permut(n: f64, k: f64) -> Result<f64, Error> {
    let (n, k) = (natural(n)?, natural(k)?);
    if k > n || k > 170 {
        return Err(Error::Num);
    }
    (0..k).try_fold(1.0, |product, i| finite(product * (n - i) as f64))
}

pub fn combin(n: f64, k: f64) -> Result<f64, Error> {
    binomial(natural(n)?, natural(k)?)
}

/// Unordered selections with replacement, including one empty selection.
pub fn combina(n: f64, k: f64) -> Result<f64, Error> {
    let (n, k) = (natural(n)?, natural(k)?);
    // Both operands are below 2^53, and k > 0 protects the subtraction.
    binomial(if k == 0 { n } else { n + k - 1 }, k)
}

fn binomial(n: u64, k: u64) -> Result<f64, Error> {
    if k > n || n >= INTEGER_LIMIT {
        return Err(Error::Num);
    }
    let k = k.min(n - k);
    // With n >= 2k the result is at least 2^k.
    if k >= 1024 {
        return Err(Error::Num);
    }
    let mut value = 1.0;
    for i in 1..=k {
        let factor = (n - k + i) as f64;
        // Divide first only when the temporary numerator would overflow.
        value = finite(if value > f64::MAX / factor {
            value * (factor / i as f64)
        } else {
            value * factor / i as f64
        })?;
    }
    Ok(value.round())
}

/// Sum `coefficient[i] * x^(n + i*m)` in row-major coefficient order.
pub fn seriessum(x: f64, n: f64, m: f64, coefficients: &[f64]) -> Result<f64, Error> {
    if coefficients.is_empty() || coefficients.len() > MAX_SERIES_TERMS {
        return Err(Error::Value);
    }
    finite(x)?;
    if finite(n)?.abs() > MAX_ABS_EXPONENT || finite(m)?.abs() > MAX_ABS_EXPONENT {
        return Err(Error::Num);
    }
    let mut sum = 0.0;
    for (i, &coefficient) in coefficients.iter().enumerate() {
        finite(coefficient)?;
        let exponent = n + i as f64 * m;
        if exponent.abs() > MAX_ABS_EXPONENT {
            return Err(Error::Num);
        }
        if x == 0.0 && exponent < 0.0 {
            return Err(Error::Div0);
        }
        sum = finite(sum + coefficient * x.powf(exponent))?;
    }
    Ok(sum)
}

fn shape(a: &[Vec<f64>]) -> Result<(usize, usize), Error> {
    let cols = a.first().ok_or(Error::Value)?.len();
    if cols == 0 {
        return Err(Error::Value);
    }
    Ok((a.len(), cols))
}

// Check compatibility before the size limit, and size before scanning or copying.
fn validate(a: &[Vec<f64>], cols: usize) -> Result<(), Error> {
    if a.len().max(cols) > MAX_MATRIX_DIM {
        return Err(Error::Num);
    }
    if a.iter().any(|row| row.len() != cols) {
        return Err(Error::Value);
    }
    if a.iter().flatten().any(|x| !x.is_finite()) {
        return Err(Error::Num);
    }
    Ok(())
}

pub fn mmult(left: &[Vec<f64>], right: &[Vec<f64>]) -> Result<Matrix, Error> {
    let (rows, inner) = shape(left)?;
    let (other, cols) = shape(right)?;
    if inner != other {
        return Err(Error::Value);
    }
    validate(left, inner)?;
    validate(right, cols)?;
    let mut product = vec![vec![0.0; cols]; rows];
    for (output, row) in product.iter_mut().zip(left) {
        for (&factor, rhs) in row.iter().zip(right) {
            for (cell, &value) in output.iter_mut().zip(rhs) {
                *cell = finite(*cell + factor * value)?;
            }
        }
    }
    Ok(product)
}

// P D^-1 A = L U, where D contains the original row scales. The lower
// triangle stores multipliers, with implicit unit diagonal.
struct Lu {
    rows: Matrix,
    order: Vec<usize>,
    scales: Vec<f64>,
    sign: f64,
}

fn swap_pivot<T>(items: &mut [T], k: usize, pivot: usize) -> Result<(), Error> {
    let [a, b] = items
        .get_disjoint_mut([k, pivot])
        .map_err(|_| Error::Value)?;
    std::mem::swap(a, b);
    Ok(())
}

impl Lu {
    // None denotes a singular matrix. Validation and arithmetic errors propagate.
    fn factor(a: &[Vec<f64>]) -> Result<Option<Self>, Error> {
        let (n, cols) = shape(a)?;
        if n != cols {
            return Err(Error::Value);
        }
        validate(a, n)?;
        // All rows, scales and the permutation have length n throughout elimination.
        let mut rows = a.to_vec();
        let mut order: Vec<_> = (0..n).collect();
        let mut sign = 1.0;
        let mut scales = Vec::with_capacity(n);
        let mut columns = vec![0.0_f64; n];
        // Normalize before elimination so proportional rows with very different
        // units cannot lose their multiplier to underflow.
        for row in &mut rows {
            let scale = row.iter().fold(0.0_f64, |s, x| s.max(x.abs()));
            if scale == 0.0 {
                return Ok(None);
            }
            scales.push(scale);
            for (column, x) in columns.iter_mut().zip(row) {
                *x /= scale;
                *column = column.max(x.abs());
            }
        }

        let mut small_pivot = false;
        for (k, column) in columns.into_iter().enumerate() {
            let mut pivot = k;
            let mut best = 0.0;
            for (r, row) in rows.iter().enumerate().skip(k) {
                let ratio = row.get(k).ok_or(Error::Value)?.abs();
                if ratio > best {
                    best = ratio;
                    pivot = r;
                }
            }
            if best <= f64::EPSILON * n as f64 * column {
                return Ok(None);
            }
            // A later pivot can still establish singularity under the X04 threshold.
            small_pivot |= best <= PIVOT_TOLERANCE * column;
            if pivot != k {
                swap_pivot(&mut rows, k, pivot)?;
                swap_pivot(&mut order, k, pivot)?;
                sign = -sign;
            }
            let (top, remaining) = rows.split_at_mut_checked(k + 1).ok_or(Error::Value)?;
            let diagonal = top.last().ok_or(Error::Value)?;
            let divisor = *diagonal.get(k).ok_or(Error::Value)?;
            for row in remaining {
                let entry = row.get_mut(k).ok_or(Error::Value)?;
                let factor = finite(*entry / divisor)?;
                *entry = factor;
                for (cell, &value) in row.iter_mut().zip(diagonal).skip(k + 1) {
                    *cell = finite(*cell - factor * value)?;
                }
            }
        }
        if small_pivot {
            return Err(Error::Num);
        }
        Ok(Some(Self {
            rows,
            order,
            scales,
            sign,
        }))
    }

    // Solve L Y = P, then U X = Y. Recover A^-1 = X D^-1.
    fn inverse(&self) -> Result<Matrix, Error> {
        let n = self.rows.len();
        let mut result = vec![vec![0.0; n]; n];
        let mut solution = Vec::with_capacity(n);
        for (col, &scale) in self.scales.iter().enumerate() {
            solution.clear();
            for (row, &origin) in self.rows.iter().zip(&self.order) {
                let mut x = if origin == col { 1.0 } else { 0.0 };
                for (&coefficient, &value) in row.iter().zip(&solution) {
                    x -= coefficient * value;
                }
                solution.push(finite(x)?);
            }
            for (i, row) in self.rows.iter().enumerate().rev() {
                let (head, solved) = solution.split_at_mut_checked(i + 1).ok_or(Error::Value)?;
                let x = head.last_mut().ok_or(Error::Value)?;
                for (&coefficient, &value) in row.iter().skip(i + 1).zip(solved.iter()) {
                    *x -= coefficient * value;
                }
                *x = finite(*x / row.get(i).ok_or(Error::Value)?)?;
            }
            for (row, &value) in result.iter_mut().zip(&solution) {
                *row.get_mut(col).ok_or(Error::Value)? = finite(value / scale)?;
            }
        }
        Ok(result)
    }
}

pub fn mdeterm(a: &[Vec<f64>]) -> Result<f64, Error> {
    let Some(lu) = Lu::factor(a)? else {
        return Ok(0.0);
    };
    // Balance small and large pivots so their order alone cannot overflow
    // or underflow a representable determinant.
    let mut pivots = lu.scales;
    for (i, row) in lu.rows.iter().enumerate() {
        pivots.push(*row.get(i).ok_or(Error::Value)?);
    }
    pivots.sort_by(|a, b| a.abs().total_cmp(&b.abs()));
    let mut pivots = pivots.into_iter();
    let mut det = lu.sign;
    while let Some(pivot) = if det.abs() < 1.0 {
        pivots.next_back()
    } else {
        pivots.next()
    } {
        det = finite(det * pivot)?;
    }
    Ok(det)
}

/// Return an inverse only after verifying its product against the original input.
pub fn minverse(a: &[Vec<f64>]) -> Result<Matrix, Error> {
    let inverse = Lu::factor(a)?.ok_or(Error::Num)?.inverse()?;
    let product = mmult(a, &inverse)?;
    for (i, row) in product.iter().enumerate() {
        for (j, &value) in row.iter().enumerate() {
            let expected = if i == j { 1.0 } else { 0.0 };
            if (value - expected).abs() > IDENTITY_TOLERANCE {
                return Err(Error::Num);
            }
        }
    }
    Ok(inverse)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn close(actual: f64, expected: f64) {
        assert!(
            (actual - expected).abs() <= 1e-12 * expected.abs().max(1.0),
            "got {actual}, expected {expected}"
        );
    }

    #[test]
    fn combinatorics_truncate_nonnegative_arguments() {
        assert_eq!(fact(0.0), Ok(1.0));
        assert_eq!(fact(5.9), Ok(120.0));
        assert_eq!(combin(5.8, 2.9), Ok(10.0));
        assert_eq!(combin(1_000_000.0, 999_998.0), Ok(499_999_500_000.0));
        assert_eq!(combina(0.0, 0.0), Ok(1.0));
        assert_eq!(combina(2.9, 4.1), Ok(5.0));
        assert_eq!(permut(0.0, 0.0), Ok(1.0));
        assert_eq!(permut(5.7, 3.4), Ok(60.0));
        assert_eq!(permut(1000.0, 2.0), Ok(999_000.0));
    }

    #[test]
    fn combinatorics_reject_invalid_domains_and_bound_work() {
        close(fact(170.0).unwrap(), 7.257415615307999e306);
        close(combin(1029.0, 514.0).unwrap(), 1.4298206864989018e308);
        for result in [
            fact(-0.1),
            fact(171.0),
            fact(f64::NAN),
            combin(3.0, 4.0),
            combin(1030.0, 515.0),
            combin(1e12, 1e6),
            combin(f64::INFINITY, 0.0),
            combina(0.0, 1.0),
            combina(3.0, -0.1),
            combina((INTEGER_LIMIT - 1) as f64, 2.0),
            permut(2.0, 3.0),
            permut(-0.5, 0.0),
            permut(1e15, 30.0),
        ] {
            assert_eq!(result, Err(Error::Num));
        }
    }

    #[test]
    fn series_uses_each_exponent_and_checks_the_power_domain() {
        assert_eq!(seriessum(2.0, 0.0, 1.0, &[1.0, 2.0, 3.0, 4.0]), Ok(49.0));
        assert_eq!(seriessum(4.0, -1.0, 0.5, &[4.0, 2.0, 1.0]), Ok(3.0));
        assert_eq!(seriessum(-2.0, 1.0, 2.0, &[1.0, 2.0]), Ok(-18.0));
        assert_eq!(seriessum(0.0, 1.0, -2.0, &[1.0, 1.0]), Err(Error::Div0));
        for result in [
            seriessum(-2.0, 0.5, 1.0, &[1.0]),
            seriessum(1e200, 2.0, 1.0, &[2.0]),
            seriessum(1.0, 0.0, 1.0, &[1e308, 1e308]),
            seriessum(f64::NAN, 0.0, 1.0, &[1.0]),
            seriessum(1.0, 0.0, 1.0, &[f64::INFINITY]),
        ] {
            assert_eq!(result, Err(Error::Num));
        }
    }

    #[test]
    fn series_caps_include_generated_exponents() {
        let terms = vec![1.0; MAX_SERIES_TERMS + 1];
        assert_eq!(seriessum(1.0, 0.0, 1.0, &[]), Err(Error::Value));
        assert_eq!(seriessum(1.0, 0.0, 1.0, &terms), Err(Error::Value));
        let cap = MAX_ABS_EXPONENT;
        assert_eq!(
            seriessum(1.0, cap, 0.0, &terms[..MAX_SERIES_TERMS]),
            Ok(MAX_SERIES_TERMS as f64)
        );
        for (start, step) in [(cap + 1.0, 0.0), (0.0, cap + 1.0), (cap, 1.0), (-cap, -1.0)] {
            assert_eq!(seriessum(1.0, start, step, &[1.0, 1.0]), Err(Error::Num));
        }
    }

    #[test]
    fn rectangular_products_and_invalid_shapes() {
        let a = [vec![1.0, 2.0], vec![3.0, 4.0]];
        let b = [vec![1.0, 2.0, 3.0], vec![4.0, 5.0, 6.0]];
        assert_eq!(
            mmult(&a, &b),
            Ok(vec![vec![9.0, 12.0, 15.0], vec![19.0, 26.0, 33.0]])
        );
        assert_eq!(mmult(&b, &a), Err(Error::Value));
        for bad in [
            vec![],
            vec![vec![]],
            b.to_vec(),
            vec![vec![1.0, 2.0], vec![3.0]],
        ] {
            assert_eq!(mdeterm(&bad), Err(Error::Value));
            assert_eq!(minverse(&bad), Err(Error::Value));
            assert_eq!(mmult(&bad, &a), Err(Error::Value));
        }
        assert_eq!(mmult(&a, &[vec![1.0], vec![]]), Err(Error::Value));
        assert_eq!(Error::Value.to_string(), "#VALUE!");
        assert_eq!(Error::Num.to_string(), "#NUM!");
    }

    #[test]
    fn matrix_bounds_apply_before_expansion() {
        let mut identity = vec![vec![0.0; MAX_MATRIX_DIM]; MAX_MATRIX_DIM];
        for (i, row) in identity.iter_mut().enumerate() {
            row[i] = 1.0;
        }
        assert_eq!(mdeterm(&identity), Ok(1.0));
        assert_eq!(minverse(&identity).unwrap(), identity);
        let size = MAX_MATRIX_DIM + 1;
        let large = vec![vec![1.0; size]; size];
        assert_eq!(minverse(&large), Err(Error::Num));
        assert_eq!(mdeterm(&large), Err(Error::Num));
        assert_eq!(mmult(&large, &large), Err(Error::Num));
        assert_eq!(mmult(&identity, &large), Err(Error::Value));
        assert_eq!(mmult(&[vec![1.0]], &[vec![1.0; size]]), Err(Error::Num));
    }

    #[test]
    fn row_swaps_preserve_determinant_sign_and_inverse_column_order() {
        let a = [vec![0.0, 2.0], vec![4.0, 1.0]];
        assert_eq!(mdeterm(&a), Ok(-8.0));
        assert_eq!(minverse(&a), Ok(vec![vec![-0.125, 0.25], vec![0.5, 0.0]]));
        let b = [
            vec![1.0, 2.0, 3.0],
            vec![0.0, 1.0, 4.0],
            vec![5.0, 6.0, 0.0],
        ];
        close(mdeterm(&b).unwrap(), 1.0);
        let product = mmult(&b, &minverse(&b).unwrap()).unwrap();
        for (i, row) in product.iter().enumerate() {
            for (j, &value) in row.iter().enumerate() {
                let expected = if i == j { 1.0 } else { 0.0 };
                assert!((value - expected).abs() <= IDENTITY_TOLERANCE);
            }
        }
    }

    #[test]
    fn scaled_pivots_distinguish_small_units_from_rank_loss() {
        assert_eq!(minverse(&[vec![1e-20]]), Ok(vec![vec![1e20]]));
        assert_eq!(mdeterm(&[vec![1.0, 1e20], vec![0.0, 2.0]]), Ok(2.0));
        for scale in [1e-100, 1.0, 1e100] {
            let a = [vec![scale, scale], vec![scale, scale * (1.0 + 1e-14)]];
            assert_eq!(mdeterm(&a), Err(Error::Num));
            assert_eq!(minverse(&a), Err(Error::Num));
        }
    }

    #[test]
    fn singular_matrices_have_zero_determinant_and_no_inverse() {
        for a in [
            vec![vec![0.0]],
            vec![vec![1.0, 2.0], vec![2.0, 4.0]],
            vec![vec![1e200, 1e200], vec![1e-200, 1e-200]],
            vec![
                vec![1.0, 2.0, 3.0],
                vec![4.0, 5.0, 6.0],
                vec![7.0, 8.0, 9.0],
            ],
            // The second pivot is small, but the third is zero.
            vec![
                vec![1.0, 1.0, 0.0],
                vec![1.0, 1.0 + 1e-14, 0.0],
                vec![1.0, 1.0, 0.0],
            ],
        ] {
            assert_eq!(mdeterm(&a), Ok(0.0));
            assert_eq!(minverse(&a), Err(Error::Num));
        }
    }

    #[test]
    fn determinant_balances_large_and_small_scales() {
        let a = [
            vec![1e200, 0.0, 0.0, 0.0],
            vec![0.0, 1e200, 0.0, 0.0],
            vec![0.0, 0.0, 1e-200, 0.0],
            vec![0.0, 0.0, 0.0, 1e-200],
        ];
        close(mdeterm(&a).unwrap(), 1.0);
    }

    #[test]
    fn inverse_requires_a_finite_accurate_product_even_when_pivots_pass() {
        let a = [vec![9e20, 2e20], vec![1.0, 1.0]];
        assert!(mdeterm(&a).is_ok());
        assert_eq!(minverse(&a), Err(Error::Num));
        let large = [vec![1e200, 0.0], vec![0.0, 1e200]];
        assert_eq!(mdeterm(&large), Err(Error::Num));
        assert!(minverse(&large).is_ok());
        assert_eq!(mmult(&large, &large), Err(Error::Num));
        assert_eq!(minverse(&[vec![1e-310]]), Err(Error::Num));
        for value in [f64::NAN, f64::INFINITY, f64::NEG_INFINITY] {
            let a = [vec![value]];
            assert_eq!(mmult(&a, &a), Err(Error::Num));
            assert_eq!(mdeterm(&a), Err(Error::Num));
            assert_eq!(minverse(&a), Err(Error::Num));
        }
    }
}
