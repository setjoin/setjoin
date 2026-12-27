//! X23 Stage A (#1097). Recompute a scalar result from resolved arguments,
//! independently of workbook evaluation, formula parsing and cached values.
#![forbid(unsafe_code)]

use setjoin_spreadsheet::CellValue;

const NUM: &str = "#NUM!";
const NA: &str = "#N/A";
const BIT_MAX: u64 = 0xFFFF_FFFF_FFFF;

/// Base inputs are digit strings. The optional argument is Excel's `places`.
#[derive(Clone, Copy, Debug)]
pub enum Call<'a> {
    Bin2Dec(&'a str),
    Hex2Bin(&'a str, Option<f64>),
    Oct2Hex(&'a str, Option<f64>),
    BitAnd(f64, f64),
    BitOr(f64, f64),
    BitXor(f64, f64),
    BitLShift(f64, f64),
    BitRShift(f64, f64),
    Convert(f64, &'a str, &'a str),
}

impl Call<'_> {
    /// All base and bit integers fit exactly in a worksheet number.
    pub fn evaluate(self) -> CellValue {
        use CellValue::{Number, Text};
        let result = match self {
            Self::Bin2Dec(s) => bin2dec(s).map(|n| Number(n as f64)),
            Self::Hex2Bin(s, places) => hex2bin(s, places).map(Text),
            Self::Oct2Hex(s, places) => oct2hex(s, places).map(Text),
            Self::BitAnd(a, b) => bitand(a, b).map(|n| Number(n as f64)),
            Self::BitOr(a, b) => bitor(a, b).map(|n| Number(n as f64)),
            Self::BitXor(a, b) => bitxor(a, b).map(|n| Number(n as f64)),
            Self::BitLShift(n, count) => bitlshift(n, count).map(|n| Number(n as f64)),
            Self::BitRShift(n, count) => bitrshift(n, count).map(|n| Number(n as f64)),
            Self::Convert(n, from, to) => convert(n, from, to).map(Number),
        };
        result.unwrap_or_else(|code| CellValue::Error(code.into()))
    }

    /// Compare types, errors, text and integers exactly. Use the X23 tolerance
    /// for CONVERT, preserving even tiny nonzero absolute temperatures.
    pub fn verify(self, observed: &CellValue) -> bool {
        let expected = self.evaluate();
        if let (Self::Convert(_, _, to), CellValue::Number(n), CellValue::Number(actual)) =
            (self, &expected, observed)
        {
            let absolute = resolve(to)
                .is_some_and(|unit| unit.dimension == Dimension::Temperature && unit.zero == 0.0);
            let scale = if absolute && *n != 0.0 {
                n.abs()
            } else {
                n.abs().max(1.0)
            };
            return (actual - n).abs() <= 1e-12 * scale;
        }
        &expected == observed
    }
}

// The sign bit belongs to the full ten-digit word, even for short inputs.
// Only these three radices are admitted by the public entry points.
fn decode(digits: &str, radix: u32) -> Result<i64, &'static str> {
    if !matches!(radix, 2 | 8 | 16)
        || !(1..=10).contains(&digits.len())
        || digits.starts_with(['+', '-'])
    {
        return Err(NUM);
    }
    let raw = i64::from_str_radix(digits, radix).map_err(|_| NUM)?;
    let modulus = i64::from(radix).checked_pow(10).ok_or(NUM)?;
    if raw >= modulus / 2 {
        raw.checked_sub(modulus).ok_or(NUM)
    } else {
        Ok(raw)
    }
}

pub fn bin2dec(digits: &str) -> Result<i64, &'static str> {
    decode(digits, 2)
}

fn padded(digits: String, places: Option<f64>) -> Result<String, &'static str> {
    let Some(width) = places.map(f64::trunc) else {
        return Ok(digits);
    };
    if !(digits.len() as f64..=10.0).contains(&width) {
        return Err(NUM);
    }
    Ok(format!("{digits:0>width$}", width = width as usize))
}

pub fn hex2bin(digits: &str, places: Option<f64>) -> Result<String, &'static str> {
    if places.is_some_and(|p| !p.is_finite()) {
        return Err(NUM);
    }
    match decode(digits, 16)? {
        n @ -512..=-1 => Ok(format!("{:b}", n & 0x3FF)),
        n @ 0..=511 => padded(format!("{n:b}"), places),
        _ => Err(NUM),
    }
}

pub fn oct2hex(digits: &str, places: Option<f64>) -> Result<String, &'static str> {
    if places.is_some_and(|p| !p.is_finite()) {
        return Err(NUM);
    }
    let n = decode(digits, 8)?;
    if n < 0 {
        // Extend the octal sign through the full 40-bit hexadecimal word.
        Ok(format!("{:X}", n & 0xFF_FFFF_FFFF))
    } else {
        padded(format!("{n:X}"), places)
    }
}

fn operand(n: f64) -> Result<u64, &'static str> {
    if n.fract() != 0.0 || !(0.0..=BIT_MAX as f64).contains(&n) {
        return Err(NUM);
    }
    Ok(n as u64)
}

pub fn bitand(a: f64, b: f64) -> Result<u64, &'static str> {
    Ok(operand(a)? & operand(b)?)
}

pub fn bitor(a: f64, b: f64) -> Result<u64, &'static str> {
    Ok(operand(a)? | operand(b)?)
}

pub fn bitxor(a: f64, b: f64) -> Result<u64, &'static str> {
    Ok(operand(a)? ^ operand(b)?)
}

pub fn bitlshift(n: f64, count: f64) -> Result<u64, &'static str> {
    let value = operand(n)?;
    if count.fract() != 0.0 || count.abs() > 53.0 {
        return Err(NUM);
    }
    let bits = count.abs() as u32;
    if count < 0.0 {
        return value.checked_shr(bits).ok_or(NUM);
    }
    // checked_shl alone only validates the count. Widen before shifting so
    // even the largest possible result (48 + 53 bits) retains every bit.
    let shifted = u128::from(value).checked_shl(bits).ok_or(NUM)?;
    if shifted > u128::from(BIT_MAX) {
        return Err(NUM);
    }
    u64::try_from(shifted).map_err(|_| NUM)
}

pub fn bitrshift(n: f64, count: f64) -> Result<u64, &'static str> {
    bitlshift(n, -count)
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Dimension {
    Length,
    Area,
    Volume,
    Mass,
    Time,
    Speed,
    Temperature,
    Pressure,
    Force,
    Energy,
    Power,
    Magnetism,
    Information,
}

struct Unit {
    dimension: Dimension,
    scale: f64,
    // Reading in this unit at the reference zero (absolute zero for temperature).
    zero: f64,
}

impl Dimension {
    fn unit(self, scale: f64) -> Unit {
        Unit {
            dimension: self,
            scale,
            zero: 0.0,
        }
    }
}

/// Resolve both case-sensitive symbols before accepting even an identity.
pub fn convert(number: f64, from: &str, to: &str) -> Result<f64, &'static str> {
    let from = resolve(from).ok_or(NA)?;
    let to = resolve(to).ok_or(NA)?;
    if from.dimension != to.dimension {
        return Err(NA);
    }
    let result = if from.scale == to.scale && from.zero == to.zero {
        number
    } else {
        (number - from.zero) * (from.scale / to.scale) + to.zero
    };
    result.is_finite().then_some(result).ok_or(NUM)
}

const INCH: f64 = 0.0254;
const FOOT: f64 = 0.3048;
const MILE: f64 = 1609.344;
const SURVEY_FOOT: f64 = 1200.0 / 3937.0;
const POUND: f64 = 453.59237; // grams
const LBF: f64 = 4.448_221_615_260_5;
const HP: f64 = 550.0 * FOOT * LBF;
const GALLON: f64 = 0.003_785_411_784;
const UK_GALLON: f64 = 0.004_546_09;

fn resolve(symbol: &str) -> Option<Unit> {
    use Dimension::*;
    // Whole symbols win over prefixes, e.g. "min" and "mmHg".
    Some(match symbol {
        "C" | "cel" => Unit {
            zero: -273.15,
            ..Temperature.unit(1.0)
        },
        "F" | "fah" => Unit {
            zero: -459.67,
            ..Temperature.unit(5.0 / 9.0)
        },
        "Rank" => Temperature.unit(5.0 / 9.0),
        "Reau" => Unit {
            zero: -218.52,
            ..Temperature.unit(1.25)
        },

        "survey_mi" => Length.unit(SURVEY_FOOT * 5280.0),
        "ell" => Length.unit(45.0 * INCH),
        "uk_acre" => Area.unit(43560.0 * FOOT.powi(2)),
        "us_acre" => Area.unit(43560.0 * SURVEY_FOOT.powi(2)),
        "ha" => Area.unit(10000.0),
        "Morgen" => Area.unit(2500.0),
        "tsp" => Volume.unit(GALLON / 768.0),
        "tspm" => Volume.unit(5e-6),
        "tbs" => Volume.unit(GALLON / 256.0),
        "oz" => Volume.unit(GALLON / 128.0),
        "cup" => Volume.unit(GALLON / 16.0),
        "pt" | "us_pt" => Volume.unit(GALLON / 8.0),
        "uk_pt" => Volume.unit(UK_GALLON / 8.0),
        "qt" => Volume.unit(GALLON / 4.0),
        "uk_qt" => Volume.unit(UK_GALLON / 4.0),
        "gal" => Volume.unit(GALLON),
        "uk_gal" => Volume.unit(UK_GALLON),
        "barrel" => Volume.unit(42.0 * GALLON),
        "bushel" => Volume.unit(2150.42 * INCH.powi(3)),

        "sg" => Mass.unit(POUND * 9.80665 / FOOT),
        "lbm" => Mass.unit(POUND),
        "ozm" => Mass.unit(POUND / 16.0),
        "grain" => Mass.unit(POUND / 7000.0),
        "cwt" | "shweight" => Mass.unit(100.0 * POUND),
        "uk_cwt" | "lcwt" | "hweight" => Mass.unit(112.0 * POUND),
        "stone" => Mass.unit(14.0 * POUND),
        "ton" => Mass.unit(2000.0 * POUND),
        "uk_ton" | "LTON" | "brton" => Mass.unit(2240.0 * POUND),

        "yr" => Time.unit(365.25 * 86400.0),
        "day" | "d" => Time.unit(86400.0),
        "hr" => Time.unit(3600.0),
        "min" | "mn" => Time.unit(60.0),
        "admkn" => Speed.unit(6080.0 * FOOT / 3600.0),
        "kn" => Speed.unit(1852.0 / 3600.0),
        "mph" => Speed.unit(0.44704),
        "psi" => Pressure.unit(LBF / INCH.powi(2)),
        "lbf" => Force.unit(LBF),
        "HPh" | "hh" => Energy.unit(HP * 3600.0),
        "flb" => Energy.unit(FOOT * LBF),
        "BTU" | "btu" => Energy.unit(1_055.055_852_62),
        "HP" | "h" => Power.unit(HP),
        "PS" => Power.unit(735.49875),
        _ => return scaled(symbol, 1.0).or_else(|| prefixed(symbol)),
    })
}

fn prefixed(symbol: &str) -> Option<Unit> {
    use Dimension::Information;
    // Try deca first, then allow deci as a fallback (e.g. "datm").
    if let Some(unit) = symbol.strip_prefix("da").and_then(|s| scaled(s, 10.0)) {
        return Some(unit);
    }
    if let Some((prefix, suffix @ ("bit" | "byte"))) = symbol.split_at_checked(2) {
        let power = match prefix {
            "ki" | "Ki" => 10,
            "Mi" => 20,
            "Gi" => 30,
            "Ti" => 40,
            "Pi" => 50,
            "Ei" => 60,
            "Zi" => 70,
            "Yi" => 80,
            _ => return None,
        };
        let bits = if suffix == "byte" { 8.0 } else { 1.0 };
        return Some(Information.unit(bits * 2.0_f64.powi(power)));
    }
    let (prefix, rest) = symbol.split_at_checked(1)?;
    let multiplier = match prefix {
        "Y" => 1e24,
        "Z" => 1e21,
        "E" => 1e18,
        "P" => 1e15,
        "T" => 1e12,
        "G" => 1e9,
        "M" => 1e6,
        "k" => 1e3,
        "h" => 1e2,
        "e" => 1e1,
        "d" => 1e-1,
        "c" => 1e-2,
        "m" => 1e-3,
        "u" => 1e-6,
        "n" => 1e-9,
        "p" => 1e-12,
        "f" => 1e-15,
        "a" => 1e-18,
        "z" => 1e-21,
        "y" => 1e-24,
        _ => return None,
    };
    scaled(rest, multiplier)
}

// Only one prefix is permitted. Never recurse into general symbol resolution.
fn scaled(symbol: &str, scale: f64) -> Option<Unit> {
    use Dimension::*;
    Some(match symbol {
        "K" | "kel" => Temperature.unit(scale),
        "ar" => Area.unit(scale * 100.0),
        "l" | "L" | "lt" => Volume.unit(scale * 1e-3),
        "pc" | "parsec" => Length.unit(scale * 3.085_677_581_491_367e16),
        "g" => Mass.unit(scale),
        "u" => Mass.unit(scale * 1.660_539_066_60e-24),
        "s" | "sec" => Time.unit(scale),
        "m/h" | "m/hr" => Speed.unit(scale / 3600.0),
        "m/s" | "m/sec" => Speed.unit(scale),
        "Pa" | "p" => Pressure.unit(scale),
        "atm" | "at" => Pressure.unit(scale * 101325.0),
        "mmHg" => Pressure.unit(scale * 133.322_387_415),
        "Torr" => Pressure.unit(scale * (101325.0 / 760.0)),
        "N" => Force.unit(scale),
        "dyn" | "dy" => Force.unit(scale * 1e-5),
        "pond" => Force.unit(scale * 0.00980665),
        "J" => Energy.unit(scale),
        "e" => Energy.unit(scale * 1e-7),
        "c" => Energy.unit(scale * 4.184),
        "cal" => Energy.unit(scale * 4.1868),
        "eV" | "ev" => Energy.unit(scale * 1.602_176_634e-19),
        "Wh" | "wh" => Energy.unit(scale * 3600.0),
        "W" | "w" => Power.unit(scale),
        "T" => Magnetism.unit(scale),
        "ga" => Magnetism.unit(scale * 1e-4),
        "bit" => Information.unit(scale),
        "byte" => Information.unit(scale * 8.0),
        _ => return length(symbol, scale),
    })
}

fn length(symbol: &str, scale: f64) -> Option<Unit> {
    let (base, dimension, power) = if let Some(s) = symbol.strip_suffix('2') {
        (s.strip_suffix('^').unwrap_or(s), Dimension::Area, 2)
    } else if let Some(s) = symbol.strip_suffix('3') {
        (s.strip_suffix('^').unwrap_or(s), Dimension::Volume, 3)
    } else {
        (symbol, Dimension::Length, 1)
    };
    let metres = match base {
        "m" => scale,
        "ang" => scale * 1e-10,
        "ly" => scale * 9_460_730_472_580_800.0,
        _ if scale != 1.0 => return None,
        "in" => INCH,
        "ft" => FOOT,
        "mi" => MILE,
        "Nmi" => 1852.0,
        "yd" => 3.0 * FOOT,
        "Pica" | "Picapt" => INCH / 72.0,
        "pica" => INCH / 6.0,
        _ => return None,
    };
    Some(dimension.unit(metres.powi(power)))
}

#[cfg(test)]
mod tests {
    use super::*;
    use CellValue::{Error, Number, Text};

    #[test]
    fn all_ten_bit_words_round_trip_through_signed_hex() {
        for raw in 0..1024_i64 {
            let signed = if raw < 512 { raw } else { raw - 1024 };
            let binary = format!("{raw:010b}");
            let hex = format!("{:X}", signed & 0xFF_FFFF_FFFF);
            assert_eq!(bin2dec(&binary), Ok(signed));
            assert_eq!(hex2bin(&hex, Some(10.0)), Ok(binary));
        }
        assert_eq!(bin2dec("111111111"), Ok(511));
        assert_eq!(hex2bin("200", None), Err(NUM));
        assert_eq!(hex2bin("FFFFFFFDFF", None), Err(NUM));
        assert_eq!(hex2bin("fffffffffe", Some(1.0)), Ok("1111111110".into()));
        assert_eq!(decode("8000000000", 16), Ok(-549_755_813_888));
        assert_eq!(decode("7FFFFFFFFF", 16), Ok(549_755_813_887));
    }

    #[test]
    fn octal_sign_extends_to_forty_bits_and_places_only_pads_unsigned_text() {
        assert_eq!(oct2hex("4000000000", Some(0.0)), Ok("FFE0000000".into()));
        assert_eq!(oct2hex("7777777777", None), Ok("FFFFFFFFFF".into()));
        assert_eq!(oct2hex("3777777777", None), Ok("1FFFFFFF".into()));
        assert_eq!(oct2hex("77", Some(4.9)), Ok("003F".into()));
        assert_eq!(hex2bin("0", Some(10.9)), Ok("0000000000".into()));
        assert_eq!(hex2bin("a", None), Ok("1010".into()));
        for places in [-1.0, 0.0, 1.0, 11.0, f64::NAN, f64::INFINITY] {
            assert_eq!(hex2bin("2", Some(places)), Err(NUM));
            assert_eq!(oct2hex("20", Some(places)), Err(NUM));
        }
    }

    #[test]
    fn negative_inputs_reject_non_finite_places() {
        for places in [f64::NAN, f64::INFINITY, f64::NEG_INFINITY] {
            assert_eq!(hex2bin("FFFFFFFFFF", Some(places)), Err(NUM));
            assert_eq!(oct2hex("7777777777", Some(places)), Err(NUM));
        }
    }

    #[test]
    fn malformed_and_overlong_digits_are_refused_before_conversion() {
        for s in [
            "",
            "00000000000",
            " 1",
            "1 ",
            "+1",
            "-1",
            "1.0",
            "0x1",
            "１",
        ] {
            assert_eq!(bin2dec(s), Err(NUM));
            assert_eq!(hex2bin(s, None), Err(NUM));
            assert_eq!(oct2hex(s, None), Err(NUM));
        }
        assert_eq!(bin2dec("102"), Err(NUM));
        assert_eq!(oct2hex("8", None), Err(NUM));
        assert_eq!(hex2bin("G", None), Err(NUM));
    }

    #[test]
    fn both_bit_operands_must_be_exact_unsigned_48_bit_integers() {
        let max = 281_474_976_710_655.0;
        assert!(Call::BitAnd(max, 10.0).verify(&Number(10.0)));
        assert!(Call::BitOr(max - 1.0, 1.0).verify(&Number(max)));
        assert!(Call::BitXor(max, max).verify(&Number(0.0)));
        assert_eq!(bitxor(12.0, 10.0), Ok(6));
        assert!(!Call::BitOr(max, 0.0).verify(&Number(max - 1.0)));
        for bad in [
            -1.0,
            0.5,
            max + 1.0,
            f64::INFINITY,
            f64::NEG_INFINITY,
            f64::NAN,
        ] {
            for op in [bitand, bitor, bitxor] {
                assert_eq!(op(bad, 0.0), Err(NUM));
                assert_eq!(op(0.0, bad), Err(NUM));
            }
            assert_eq!(bitlshift(bad, 0.0), Err(NUM));
            assert_eq!(bitrshift(bad, 53.0), Err(NUM));
        }
    }

    #[test]
    fn negative_counts_reverse_direction_and_overflow_never_wraps() {
        let high = 140_737_488_355_328.0;
        assert!(Call::BitLShift(1.0, 47.0).verify(&Number(high)));
        assert!(Call::BitRShift(1.0, -47.0).verify(&Number(high)));
        assert_eq!(bitlshift(11.0, -2.0), Ok(2));
        assert_eq!(bitrshift(7.0, 1.0), Ok(3));
        assert_eq!(bitrshift(BIT_MAX as f64, 0.0), Ok(BIT_MAX));
        assert_eq!(bitlshift(BIT_MAX as f64, -53.0), Ok(0));
        assert_eq!(bitrshift(BIT_MAX as f64, 53.0), Ok(0));
        assert_eq!(bitlshift(0.0, 53.0), Ok(0));
        assert_eq!(bitrshift(0.0, -53.0), Ok(0));
        assert_eq!(bitlshift(1.0, 48.0), Err(NUM));
        assert_eq!(bitrshift(1.0, -48.0), Err(NUM));
        assert_eq!(bitlshift(high, 53.0), Err(NUM));
        for count in [-54.0, 54.0, 1.5, -1.5, f64::NAN, f64::INFINITY] {
            assert_eq!(bitlshift(0.0, count), Err(NUM));
            assert_eq!(bitrshift(0.0, count), Err(NUM));
        }
    }

    #[test]
    fn conversions_preserve_dimensions_prefixes_and_affine_offsets() {
        for (input, from, to, expected) in [
            (1.0, "mi", "km", 1.609344),
            (1.0, "lbm", "kg", 0.45359237),
            (1.0, "min", "ms", 60000.0),
            (1.0, "km2", "ha", 100.0),
            (1.0, "cm^3", "mL", 1.0),
            (36.0, "km/hr", "m/s", 10.0),
            (1.0, "datm", "Pa", 10132.5),
            (1.0, "lbf", "N", 4.448_221_615_260_5),
            (1.0, "kWh", "J", 3_600_000.0),
            (1.0, "HP", "W", 745.699_871_582_270_2),
            (1.0, "T", "ga", 10000.0),
            (1.0, "Kibyte", "bit", 8192.0),
            (1.0, "dabyte", "bit", 80.0),
            (-40.0, "C", "F", -40.0),
            (0.0, "C", "F", 32.0),
            (100.0, "C", "K", 373.15),
            (212.0, "F", "K", 373.15),
            (0.0, "K", "F", -459.67),
            (1.0, "fK", "K", 1e-15),
        ] {
            assert!(
                Call::Convert(input, from, to).verify(&Number(expected)),
                "{from} to {to}"
            );
            assert!(
                Call::Convert(expected, to, from).verify(&Number(input)),
                "{to} to {from}"
            );
        }
        assert_eq!(convert(f64::MAX, "km", "km"), Ok(f64::MAX));
        assert_eq!(convert(f64::MAX, "km", "m"), Err(NUM));
        assert_eq!(convert(f64::NAN, "C", "C"), Err(NUM));
    }

    #[test]
    fn numeric_verification_allows_roundoff_but_rejects_lost_precision() {
        let distance = Call::Convert(1.0, "km", "m");
        assert!(distance.verify(&Number(1000.0 + 5e-10)));
        assert!(!distance.verify(&Number(1000.0 + 2e-9)));
        assert!(!distance.verify(&Number(f64::NAN)));
        assert!(!distance.verify(&Number(f64::INFINITY)));
        assert!(!Call::Convert(1.0, "fK", "K").verify(&Number(0.0)));
    }

    #[test]
    fn unknown_and_incompatible_units_are_na_even_for_zero() {
        for (from, to) in [
            ("m", "kg"),
            ("g", "m"),
            ("s", "m"),
            ("N", "J"),
            ("C", "c"),
            ("m2", "m3"),
            ("m/s", "m"),
            ("unknown", "unknown"),
            ("", ""),
            ("m ", "m"),
            ("Km", "m"),
            ("kmm", "m"),
            ("kft", "m"),
            ("Kig", "g"),
            ("m^^2", "m2"),
            ("°C", "F"),
        ] {
            assert_eq!(convert(0.0, from, to), Err(NA), "{from} to {to}");
        }
    }

    #[test]
    fn verification_distinguishes_numbers_text_and_error_literals() {
        assert!(Call::Bin2Dec("101").verify(&Number(5.0)));
        assert!(!Call::Bin2Dec("101").verify(&Text("5".into())));
        assert!(Call::Hex2Bin("5", Some(4.0)).verify(&Text("0101".into())));
        assert!(!Call::Hex2Bin("5", Some(4.0)).verify(&Text("101".into())));
        assert!(Call::Oct2Hex("17", None).verify(&Text("F".into())));
        assert!(Call::Bin2Dec("2").verify(&Error("#NUM!".into())));
        let invalid = Call::Convert(1.0, "m", "kg");
        assert!(invalid.verify(&Error("#N/A".into())));
        assert!(!invalid.verify(&Error("#NUM!".into())));
        assert!(!invalid.verify(&Text("#N/A".into())));
    }
}
