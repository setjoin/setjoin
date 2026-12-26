//! French first-period day counts and accounting-period depreciation.

use super::{Args, EvalContext, ERR_NUM, ERR_VALUE};
use crate::date::{days_in_month, is_leap};
use crate::model::Workbook;

pub(super) fn amortize(
    mut args: Args,
    accelerated: bool,
    ctx: &mut EvalContext<'_>,
) -> Result<f64, String> {
    let cost = args.number()?;
    let purchase = args.number()?.floor();
    let close = args.number()?.floor();
    let salvage = args.number()?;
    let period = args.number()?.trunc();
    let rate = args.number()?;
    let basis = args.optional_number(0.0)?.trunc();
    if cost < 0.0
        || salvage < 0.0
        || salvage > cost
        || purchase > close
        || period < 0.0
        || rate <= 0.0
        || !(0.0..=4.0).contains(&basis)
    {
        return Err(ERR_NUM.into());
    }
    let fraction = year_fraction(ctx.workbook, purchase, close, basis as u8)?;
    let amount = cost - salvage;
    if !accelerated {
        let annual = cost * rate;
        let first = (annual * fraction).min(amount);
        if period == 0.0 {
            return Ok(first);
        }
        return Ok((amount - first - (period - 1.0) * annual)
            .max(0.0)
            .min(annual));
    }

    let life = rate.recip();
    let coefficient = if (3.0..=4.0).contains(&life) {
        1.5
    } else if (5.0..=6.0).contains(&life) {
        2.0
    } else if life > 6.0 {
        2.5
    } else {
        return Err(ERR_NUM.into());
    };
    let declining = coefficient * rate;
    let last = life.ceil();
    if period > last {
        return Ok(0.0);
    }
    let first = (cost * declining * fraction).round().min(amount);
    if period == 0.0 {
        return Ok(first);
    }
    // Each rounded charge changes the next opening balance. A zero charge
    // stays zero until the last two periods, so skip that entire run.
    let mut book = cost - first;
    let mut current = 1.0;
    while current <= period && book > salvage {
        if !ctx.charge(1) {
            return Err(ERR_VALUE.into());
        }
        let charge = if current == last {
            book - salvage
        } else if current == last - 1.0 {
            (book / 2.0).round()
        } else {
            (book * declining).round()
        }
        .min(book - salvage);
        if current == period {
            return Ok(charge);
        }
        if charge == 0.0 && current < last - 1.0 {
            current = last - 1.0;
        } else {
            book -= charge;
            current += 1.0;
        }
    }
    Ok(0.0)
}

type Day = (i32, u32, u32);

fn year_fraction(workbook: &Workbook, start: f64, end: f64, basis: u8) -> Result<f64, String> {
    let day = |serial| workbook.serial_day(serial).map_err(|_| ERR_NUM.to_owned());
    let from = day(start)?;
    let to = day(end)?;
    let days = end - start;
    Ok(match basis {
        1 => days / actual_year(from, to),
        2 => days / 360.0,
        3 => days / 365.0,
        _ => f64::from(days_360(from, to, basis == 4)) / 360.0,
    })
}

fn days_360((y1, m1, mut d1): Day, (y2, m2, mut d2): Day, european: bool) -> i32 {
    if european {
        d1 = d1.min(30);
        d2 = d2.min(30);
    } else {
        let feb_end = |year, month, day| month == 2 && day == days_in_month(year, month);
        if feb_end(y1, m1, d1) {
            d1 = 30;
            if feb_end(y2, m2, d2) {
                d2 = 30;
            }
        }
        d1 = d1.min(30);
        if d1 == 30 {
            d2 = d2.min(30);
        }
    }
    (y2 - y1) * 360 + (m2 as i32 - m1 as i32) * 30 + d2 as i32 - d1 as i32
}

fn actual_year((y1, m1, d1): Day, (y2, m2, d2): Day) -> f64 {
    if y1 == y2 {
        return if is_leap(y1) { 366.0 } else { 365.0 };
    }
    if y2 == y1 + 1 && (m2, d2) <= (m1, d1) {
        let includes_leap =
            (is_leap(y1) && (m1, d1) <= (2, 29)) || (is_leap(y2) && (m2, d2) >= (2, 29));
        return if includes_leap { 366.0 } else { 365.0 };
    }
    // Longer intervals use the mean calendar length of all years touched.
    let leaps_through = |year: i32| year / 4 - year / 100 + year / 400;
    365.0 + f64::from(leaps_through(y2) - leaps_through(y1 - 1)) / f64::from(y2 - y1 + 1)
}
