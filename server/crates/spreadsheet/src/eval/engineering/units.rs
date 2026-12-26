//! Excel CONVERT symbols. Resolve whole symbols before trying a single prefix.

use super::super::{ERR_NA, ERR_NUM};

#[derive(Clone, Copy, PartialEq, Eq)]
enum Dimension {
    Mass,
    Distance,
    Time,
    Pressure,
    Force,
    Energy,
    Power,
    Magnetism,
    Temperature,
    Volume,
    Area,
    Information,
    Speed,
}

struct Unit {
    dimension: Dimension,
    // One unit in the family's reference scale.
    factor: f64,
    // Reading corresponding to zero on the reference scale.
    origin: f64,
    // 0 forbids prefixes. Length prefixes on area/volume are squared/cubed.
    prefix_power: i32,
}

impl Dimension {
    fn unit(self, factor: f64) -> Unit {
        Unit {
            dimension: self,
            factor,
            origin: 0.0,
            prefix_power: 0,
        }
    }
}

impl Unit {
    fn prefixes(mut self, power: i32) -> Self {
        self.prefix_power = power;
        self
    }

    fn at_zero(mut self, origin: f64) -> Self {
        self.origin = origin;
        self
    }
}

pub(super) fn convert(number: f64, from: &str, to: &str) -> Result<f64, String> {
    let from = resolve(from).ok_or(ERR_NA)?;
    let to = resolve(to).ok_or(ERR_NA)?;
    if from.dimension != to.dimension {
        return Err(ERR_NA.into());
    }
    // Take the ratio first so even large values can convert to the same scale.
    let result = if from.factor == to.factor && from.origin == to.origin {
        number
    } else {
        (number - from.origin) * (from.factor / to.factor) + to.origin
    };
    if result.is_finite() {
        Ok(result)
    } else {
        Err(ERR_NUM.into())
    }
}

fn resolve(symbol: &str) -> Option<Unit> {
    if let Some(unit) = exact(symbol) {
        return Some(unit);
    }
    for &(prefix, multiplier) in BINARY {
        if let Some(unit) = symbol.strip_prefix(prefix).and_then(exact) {
            if unit.dimension == Dimension::Information {
                return Some(Dimension::Information.unit(unit.factor * multiplier));
            }
        }
    }
    for &(prefix, multiplier) in DECIMAL {
        if let Some(mut unit) = symbol.strip_prefix(prefix).and_then(exact) {
            if unit.prefix_power != 0 {
                let scale = multiplier.powi(unit.prefix_power);
                unit.factor *= scale;
                unit.origin /= scale;
                return Some(unit);
            }
        }
    }
    None
}

const BINARY: &[(&str, f64)] = &[
    ("ki", 1024.0),
    ("Ki", 1024.0),
    ("Mi", (1_u64 << 20) as f64),
    ("Gi", (1_u64 << 30) as f64),
    ("Ti", (1_u64 << 40) as f64),
    ("Pi", (1_u64 << 50) as f64),
    ("Ei", (1_u64 << 60) as f64),
    ("Zi", (1_u128 << 70) as f64),
    ("Yi", (1_u128 << 80) as f64),
];

const DECIMAL: &[(&str, f64)] = &[
    ("Y", 1e24),
    ("Z", 1e21),
    ("E", 1e18),
    ("P", 1e15),
    ("T", 1e12),
    ("G", 1e9),
    ("M", 1e6),
    ("k", 1e3),
    ("h", 1e2),
    ("da", 1e1),
    ("e", 1e1),
    ("d", 1e-1),
    ("c", 1e-2),
    ("m", 1e-3),
    ("u", 1e-6),
    ("n", 1e-9),
    ("p", 1e-12),
    ("f", 1e-15),
    ("a", 1e-18),
    ("z", 1e-21),
    ("y", 1e-24),
];

const INCH: f64 = 0.0254;
const FOOT: f64 = INCH * 12.0;
const MILE: f64 = FOOT * 5280.0;
const SURVEY_FOOT: f64 = 1200.0 / 3937.0;
const LIGHT_YEAR: f64 = 9_460_730_472_580_800.0;
const POUND: f64 = 453.59237;
const POUND_FORCE: f64 = POUND * 0.00980665;
const HORSEPOWER: f64 = 550.0 * FOOT * POUND_FORCE;
const GALLON: f64 = 231.0 * INCH * INCH * INCH;
const UK_GALLON: f64 = 0.00454609;

fn exact(symbol: &str) -> Option<Unit> {
    use Dimension::*;
    Some(match symbol {
        "g" => Mass.unit(1.0).prefixes(1),
        "sg" => Mass.unit(POUND * 9.80665 / FOOT),
        "lbm" => Mass.unit(POUND),
        "u" => Mass.unit(1.660_539_066_60e-24).prefixes(1),
        "ozm" => Mass.unit(POUND / 16.0),
        "grain" => Mass.unit(POUND / 7000.0),
        "cwt" | "shweight" => Mass.unit(100.0 * POUND),
        "uk_cwt" | "lcwt" | "hweight" => Mass.unit(112.0 * POUND),
        "stone" => Mass.unit(14.0 * POUND),
        "ton" => Mass.unit(2000.0 * POUND),
        "uk_ton" | "LTON" | "brton" => Mass.unit(2240.0 * POUND),

        "m" => Distance.unit(1.0).prefixes(1),
        "mi" => Distance.unit(MILE),
        "survey_mi" => Distance.unit(SURVEY_FOOT * 5280.0),
        "Nmi" => Distance.unit(1852.0),
        "in" => Distance.unit(INCH),
        "ft" => Distance.unit(FOOT),
        "yd" => Distance.unit(FOOT * 3.0),
        "ang" => Distance.unit(1e-10).prefixes(1),
        "ell" => Distance.unit(INCH * 45.0),
        "ly" => Distance.unit(LIGHT_YEAR).prefixes(1),
        "pc" | "parsec" => Distance.unit(3.085_677_581_491_367e16).prefixes(1),
        "Picapt" | "Pica" => Distance.unit(INCH / 72.0),
        "pica" => Distance.unit(INCH / 6.0),

        "yr" => Time.unit(365.25 * 86400.0),
        "day" | "d" => Time.unit(86400.0),
        "hr" => Time.unit(3600.0),
        "mn" | "min" => Time.unit(60.0),
        "sec" | "s" => Time.unit(1.0).prefixes(1),

        "Pa" | "p" => Pressure.unit(1.0).prefixes(1),
        "atm" | "at" => Pressure.unit(101325.0).prefixes(1),
        "mmHg" => Pressure.unit(133.322_387_415).prefixes(1),
        "psi" => Pressure.unit(POUND_FORCE / INCH.powi(2)),
        "Torr" => Pressure.unit(101325.0 / 760.0).prefixes(1),

        "N" => Force.unit(1.0).prefixes(1),
        "dyn" | "dy" => Force.unit(1e-5).prefixes(1),
        "lbf" => Force.unit(POUND_FORCE),
        "pond" => Force.unit(0.00980665).prefixes(1),

        "J" => Energy.unit(1.0).prefixes(1),
        "e" => Energy.unit(1e-7).prefixes(1),
        "c" => Energy.unit(4.184).prefixes(1),
        "cal" => Energy.unit(4.1868).prefixes(1),
        "eV" | "ev" => Energy.unit(1.602_176_634e-19).prefixes(1),
        "HPh" | "hh" => Energy.unit(HORSEPOWER * 3600.0),
        "Wh" | "wh" => Energy.unit(3600.0).prefixes(1),
        "flb" => Energy.unit(FOOT * POUND_FORCE),
        "BTU" | "btu" => Energy.unit(1_055.055_852_62),

        "HP" | "h" => Power.unit(HORSEPOWER),
        "PS" => Power.unit(735.49875),
        "W" | "w" => Power.unit(1.0).prefixes(1),
        "T" => Magnetism.unit(1.0).prefixes(1),
        "ga" => Magnetism.unit(1e-4).prefixes(1),

        // Absolute zero keeps tiny Kelvin and Rankine readings free of offset cancellation.
        "C" | "cel" => Temperature.unit(1.0).at_zero(-273.15),
        "F" | "fah" => Temperature.unit(5.0 / 9.0).at_zero(-459.67),
        "K" | "kel" => Temperature.unit(1.0).prefixes(1),
        "Rank" => Temperature.unit(5.0 / 9.0),
        "Reau" => Temperature.unit(1.25).at_zero(-218.52),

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
        "l" | "L" | "lt" => Volume.unit(1e-3).prefixes(1),
        "barrel" => Volume.unit(42.0 * GALLON),
        "bushel" => Volume.unit(2150.42 * INCH.powi(3)),

        "uk_acre" => Area.unit(43560.0 * FOOT.powi(2)),
        "us_acre" => Area.unit(43560.0 * SURVEY_FOOT.powi(2)),
        "ar" => Area.unit(100.0).prefixes(1),
        "ha" => Area.unit(10000.0),
        "Morgen" => Area.unit(2500.0),

        "bit" => Information.unit(1.0).prefixes(1),
        "byte" => Information.unit(8.0).prefixes(1),

        "admkn" => Speed.unit(6080.0 * FOOT / 3600.0),
        "kn" => Speed.unit(1852.0 / 3600.0),
        "m/h" | "m/hr" => Speed.unit(1.0 / 3600.0).prefixes(1),
        "m/s" | "m/sec" => Speed.unit(1.0).prefixes(1),
        "mph" => Speed.unit(MILE / 3600.0),

        _ => return powered_length(symbol),
    })
}

fn powered_length(symbol: &str) -> Option<Unit> {
    let (base, dimension, power) = if let Some(base) = symbol.strip_suffix('2') {
        (base, Dimension::Area, 2)
    } else {
        (symbol.strip_suffix('3')?, Dimension::Volume, 3)
    };
    let base = base.strip_suffix('^').unwrap_or(base);
    match base {
        "ang" | "ft" | "in" | "ly" | "m" | "mi" | "Nmi" | "Picapt" | "Pica" | "pica" | "yd" => {
            let length = exact(base)?;
            Some(
                dimension
                    .unit(length.factor.powi(power))
                    .prefixes(length.prefix_power * power),
            )
        }
        _ => None,
    }
}
