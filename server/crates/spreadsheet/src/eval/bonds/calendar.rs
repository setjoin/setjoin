//! Anchored coupon dates and financial day counts. All internal serials use 1900.
use crate::date::{days_in_month, is_leap, ExcelDate};

use super::{num_error, Calc};

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(super) struct Day {
    serial: i32,
    year: i32,
    month: u32,
    day: u32,
}

impl Day {
    pub(super) fn parse(raw: f64, offset: i32) -> Calc<Self> {
        if raw < 0.0 {
            return Err(num_error());
        }
        let serial = raw.trunc() + f64::from(offset);
        let (year, month, day) = ExcelDate::from_serial(serial)
            .ok()
            .and_then(ExcelDate::to_ymd)
            .ok_or_else(num_error)?;
        Ok(Self {
            serial: serial as i32,
            year,
            month,
            day,
        })
    }

    pub(super) fn number(self, offset: i32) -> f64 {
        f64::from(self.serial - offset)
    }

    fn month_index(self) -> i32 {
        self.year * 12 + self.month as i32 - 1
    }

    fn month_end(self) -> bool {
        self.day == days_in_month(self.year, self.month)
    }

    pub(super) fn within_year(self, end: Day) -> bool {
        (end.year, end.month, end.day) <= (self.year + 1, self.month, self.day)
    }

    pub(super) fn actual(self, end: Day) -> f64 {
        f64::from(end.serial - self.serial)
    }
}

#[derive(Clone, Copy, PartialEq)]
pub(super) enum Basis {
    Us,
    Actual,
    Actual360,
    Actual365,
    European,
}

impl Basis {
    pub(super) fn parse(value: f64) -> Calc<Self> {
        match value.trunc() {
            0.0 => Ok(Self::Us),
            1.0 => Ok(Self::Actual),
            2.0 => Ok(Self::Actual360),
            3.0 => Ok(Self::Actual365),
            4.0 => Ok(Self::European),
            _ => Err(num_error()),
        }
    }

    pub(super) fn days(self, start: Day, end: Day) -> f64 {
        let (mut a, mut b) = (start.day, end.day);
        match self {
            Self::Us => {
                let feb_end = start.month == 2 && start.month_end();
                if feb_end || a == 31 {
                    a = 30;
                }
                if (feb_end && end.month == 2 && end.month_end()) || (a == 30 && b == 31) {
                    b = 30;
                }
            }
            Self::European => {
                a = a.min(30);
                b = b.min(30);
            }
            _ => return start.actual(end),
        }
        f64::from(30 * (end.month_index() - start.month_index()) + b as i32 - a as i32)
    }

    // YEARFRAC-style denominator for securities without a coupon schedule.
    pub(super) fn year_days(self, start: Day, end: Day) -> f64 {
        match self {
            Self::Actual if !start.within_year(end) => {
                let leaps = |y: i32| y / 4 - y / 100 + y / 400;
                365.0
                    + f64::from(leaps(end.year) - leaps(start.year - 1))
                        / f64::from(end.year - start.year + 1)
            }
            Self::Actual => {
                let leap = if start.year == end.year {
                    is_leap(start.year)
                } else {
                    (is_leap(start.year) && start.month <= 2)
                        || (is_leap(end.year) && (end.month, end.day) >= (2, 29))
                };
                if leap {
                    366.0
                } else {
                    365.0
                }
            }
            Self::Actual365 => 365.0,
            _ => 360.0,
        }
    }

    pub(super) fn years(self, start: Day, end: Day) -> f64 {
        self.days(start, end) / self.year_days(start, end)
    }
}

pub(super) struct Schedule {
    anchor: Day,
    pub(super) frequency: f64,
    pub(super) basis: Basis,
}

pub(super) struct Period {
    pub(super) previous: Day,
    pub(super) next: Day,
    pub(super) remaining: i32,
    pub(super) length: f64,
    pub(super) accrued: f64,
    pub(super) to_next: f64,
}

impl Schedule {
    pub(super) fn new(anchor: Day, frequency: f64, basis: f64) -> Calc<Self> {
        let frequency = frequency.trunc();
        if !matches!(frequency, 1.0 | 2.0 | 4.0) {
            return Err(num_error());
        }
        Ok(Self {
            anchor,
            frequency,
            basis: Basis::parse(basis)?,
        })
    }

    // Always start from the original day. A clip into February must not
    // turn a non-EOM schedule into an EOM schedule on subsequent steps.
    fn at(&self, index: i32) -> Calc<Day> {
        let months = self.anchor.month_index() + index * (12 / self.frequency as i32);
        let (year, month) = (months / 12, (months % 12 + 1) as u32);
        let last = days_in_month(year, month);
        let day = if self.anchor.month_end() {
            last
        } else {
            self.anchor.day.min(last)
        };
        let serial = ExcelDate::from_ymd(year, month, day)
            .map_err(|_| num_error())?
            .serial() as i32;
        Ok(Day {
            serial,
            year,
            month,
            day,
        })
    }

    // Index of the coupon on or immediately before the given day.
    fn index(&self, day: Day) -> Calc<i32> {
        let index =
            (day.month_index() - self.anchor.month_index()).div_euclid(12 / self.frequency as i32);
        Ok(index - i32::from(self.at(index)? > day))
    }

    fn length(&self, previous: Day, next: Day) -> f64 {
        match self.basis {
            Basis::Actual => previous.actual(next),
            Basis::Actual365 => 365.0 / self.frequency,
            _ => 360.0 / self.frequency,
        }
    }

    pub(super) fn period(&self, settlement: Day) -> Calc<Period> {
        let index = self.index(settlement)?;
        let previous = self.at(index)?;
        let next = self.at(index + 1)?;
        let length = self.length(previous, next);
        let accrued = self.basis.days(previous, settlement);
        let to_next = match self.basis {
            Basis::Us | Basis::European => length - accrued,
            _ => settlement.actual(next),
        };
        Ok(Period {
            previous,
            next,
            remaining: -index,
            length,
            accrued,
            to_next,
        })
    }

    // Split irregular intervals at the anchored quasi-coupons. Interior
    // periods each contribute exactly one, regardless of leap days.
    pub(super) fn units(&self, start: Day, end: Day) -> Calc<f64> {
        let first = self.index(start)?;
        let last = self.index(end)?;
        let previous = self.at(first)?;
        let next = self.at(first + 1)?;
        let mut units = self.basis.days(start, end.min(next)) / self.length(previous, next);
        if last > first {
            if start == previous {
                units = 1.0;
            }
            units += f64::from(last - first - 1);
            let boundary = self.at(last)?;
            if end > boundary {
                units += self.basis.days(boundary, end) / self.length(boundary, self.at(last + 1)?);
            }
        }
        Ok(units)
    }

    pub(super) fn count_from(&self, first_coupon: Day) -> Calc<i32> {
        let index = self.index(first_coupon)?;
        if self.at(index)? != first_coupon {
            return Err(num_error());
        }
        Ok(1 - index)
    }
}
