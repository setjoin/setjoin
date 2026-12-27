//! In-memory X03 reference for individual worksheet calls (#1082, Stage A).
//! Inputs are already numeric. Angles are in radians unless explicitly converted.
#![forbid(unsafe_code)]

fn finite(value: f64) -> Result<f64, &'static str> {
    if value.is_finite() {
        Ok(value)
    } else {
        Err("#NUM!")
    }
}

/// Evaluate a canonical uppercase worksheet name with Excel argument order.
/// Unknown names yield `#NAME?` before argument checks. Wrong arity yields
/// `#VALUE!`. Domain checks use no tolerance.
pub fn evaluate(name: &str, args: &[f64]) -> Result<f64, &'static str> {
    if name == "ATAN2" {
        let &[x, y] = args else {
            return Err("#VALUE!");
        };
        finite(x)?;
        finite(y)?;
        if x == 0.0 && y == 0.0 {
            return Err("#DIV/0!");
        }
        // Excel uses (x, y) and returns +pi on the negative x-axis even for -0.
        let y = if y == 0.0 { 0.0 } else { y };
        return finite(y.atan2(x));
    }

    let unary: fn(f64) -> f64 = match name {
        "SIN" => f64::sin,
        "COS" => f64::cos,
        "TAN" => f64::tan,
        "ASIN" => f64::asin,
        "ACOS" => f64::acos,
        "ATAN" => f64::atan,
        "SINH" => f64::sinh,
        "COSH" => f64::cosh,
        "TANH" => f64::tanh,
        "ASINH" => f64::asinh,
        "ACOSH" => f64::acosh,
        // Preserve precision near -1 on Windows by using the positive branch.
        "ATANH" => |x| x.abs().atanh().copysign(x),
        "RADIANS" => f64::to_radians,
        "DEGREES" => f64::to_degrees,
        _ => return Err("#NAME?"),
    };
    let &[x] = args else {
        return Err("#VALUE!");
    };
    finite(x)?;
    match name {
        "ASIN" | "ACOS" if x.abs() > 1.0 => Err("#NUM!"),
        "ACOSH" if x < 1.0 => Err("#NUM!"),
        "ATANH" if x.abs() >= 1.0 => Err("#NUM!"),
        _ => finite(unary(x)),
    }
}

/// Check a supplied X03 reference result. Errors must match exactly. A finite
/// number may differ by at most `max(1e-15, 2e-14 * abs(expected))`.
pub fn verify(name: &str, args: &[f64], expected: Result<f64, &str>) -> bool {
    match (evaluate(name, args), expected) {
        (Ok(actual), Ok(expected)) => {
            expected.is_finite()
                && (actual - expected).abs() <= 1e-15_f64.max(2e-14 * expected.abs())
        }
        (Err(actual), Err(expected)) => actual == expected,
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::f64::consts::{FRAC_PI_2, FRAC_PI_3, FRAC_PI_4, FRAC_PI_6, PI};

    #[test]
    fn unary_reference_values() {
        for (name, x, expected) in [
            ("SIN", FRAC_PI_6, 0.5),
            ("COS", FRAC_PI_3, 0.5),
            ("TAN", -FRAC_PI_4, -1.0),
            ("ASIN", 0.5, FRAC_PI_6),
            ("ACOS", 0.5, FRAC_PI_3),
            ("ATAN", -1.0, -FRAC_PI_4),
            ("SINH", -1.0, -1.1752011936438014),
            ("COSH", -1.0, 1.5430806348152437),
            ("TANH", 1.0, 0.7615941559557649),
            ("ASINH", -1.0, -0.881373587019543),
            ("ACOSH", 2.0, 1.3169578969248166),
            ("ATANH", 0.5, 0.5493061443340549),
            ("RADIANS", -180.0, -PI),
            ("DEGREES", FRAC_PI_2, 90.0),
        ] {
            assert!(verify(name, &[x], Ok(expected)), "{name}({x})");
            assert_eq!(evaluate(name, &[]), Err("#VALUE!"));
            assert_eq!(evaluate(name, &[x, x]), Err("#VALUE!"));
        }
    }

    #[test]
    fn unknown_name_takes_precedence_over_arity() {
        assert_eq!(evaluate("UNKNOWN", &[]), Err("#NAME?"));
        assert_eq!(evaluate("UNKNOWN", &[1.0]), Err("#NAME?"));
        assert_eq!(evaluate("UNKNOWN", &[1.0, 2.0]), Err("#NAME?"));
    }

    #[test]
    fn unknown_name_takes_precedence_over_non_finite_argument() {
        assert_eq!(evaluate("UNKNOWN", &[f64::NAN]), Err("#NAME?"));
    }

    #[test]
    fn inverse_domains_distinguish_adjacent_floats() {
        for sign in [-1.0, 1.0] {
            let outside = sign * 1.0_f64.next_up();
            assert!(verify("ASIN", &[sign], Ok(sign * FRAC_PI_2)));
            assert_eq!(evaluate("ASIN", &[outside]), Err("#NUM!"));
            assert_eq!(evaluate("ACOS", &[outside]), Err("#NUM!"));
            assert_eq!(evaluate("ATANH", &[outside]), Err("#NUM!"));
            assert_eq!(evaluate("ATANH", &[sign]), Err("#NUM!"));
            let inside = sign * 1.0_f64.next_down();
            assert!(verify("ATANH", &[inside], Ok(sign * 18.714973875118524)));
        }
        assert!(verify("ACOS", &[-1.0], Ok(PI)));
        assert!(verify("ACOS", &[1.0], Ok(0.0)));
        assert!(verify("ACOSH", &[1.0], Ok(0.0)));
        assert_eq!(evaluate("ACOSH", &[1.0_f64.next_down()]), Err("#NUM!"));
    }

    #[test]
    fn atan2_uses_excel_coordinates_and_branch() {
        for (x, y, expected) in [
            (2.0, 1.0, 0.4636476090008061),
            (-1.0, 1.0, 3.0 * FRAC_PI_4),
            (-1.0, -1.0, -3.0 * FRAC_PI_4),
            (1.0, -1.0, -FRAC_PI_4),
            (0.0, 1.0, FRAC_PI_2),
            (0.0, -1.0, -FRAC_PI_2),
            (-1.0, -0.0, PI),
            (1.0, 0.0, 0.0),
        ] {
            assert!(verify("ATAN2", &[x, y], Ok(expected)), "ATAN2({x},{y})");
        }
        assert!(verify("ATAN2", &[0.0, 0.0], Err("#DIV/0!")));
        assert_eq!(evaluate("ATAN2", &[-0.0, -0.0]), Err("#DIV/0!"));
        assert_eq!(evaluate("ATAN2", &[1.0]), Err("#VALUE!"));
        assert_eq!(evaluate("ATAN2", &[1.0, 2.0, 3.0]), Err("#VALUE!"));
    }

    #[test]
    fn non_finite_arguments_and_overflow_are_numeric_errors() {
        for bad in [f64::INFINITY, f64::NEG_INFINITY, f64::NAN] {
            // ATAN and TANH can produce finite results from infinities.
            assert_eq!(evaluate("ATAN", &[bad]), Err("#NUM!"));
            assert_eq!(evaluate("TANH", &[bad]), Err("#NUM!"));
            assert_eq!(evaluate("ATAN2", &[bad, 1.0]), Err("#NUM!"));
            assert_eq!(evaluate("ATAN2", &[1.0, bad]), Err("#NUM!"));
            assert!(!verify("COS", &[0.0], Ok(bad)));
        }
        assert_eq!(evaluate("SINH", &[-1000.0]), Err("#NUM!"));
        assert_eq!(evaluate("COSH", &[1000.0]), Err("#NUM!"));
        assert_eq!(evaluate("DEGREES", &[f64::MAX]), Err("#NUM!"));
        assert!(verify("TANH", &[1000.0], Ok(1.0)));
    }

    #[test]
    fn tolerance_is_inclusive_and_applies_only_to_numbers() {
        assert!(verify("SIN", &[0.0], Ok(1e-15)));
        assert!(!verify("SIN", &[0.0], Ok(1e-15_f64.next_up())));
        assert!(verify("COS", &[0.0], Ok(1.0 + 90.0 * f64::EPSILON)));
        assert!(!verify("COS", &[0.0], Ok(1.0 + 91.0 * f64::EPSILON)));
        assert!(verify("DEGREES", &[-PI], Ok(-180.0 - 3e-12)));
        assert!(!verify("DEGREES", &[-PI], Ok(-180.0 - 4e-12)));
        assert!(!verify("ATAN2", &[0.0, 0.0], Err("#NUM!")));
        assert!(!verify("ASIN", &[2.0], Ok(0.0)));
        assert!(!verify("SIN", &[0.0], Err("#NUM!")));
    }
}
