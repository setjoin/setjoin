//! In-memory planning for one task or event in a caller-scoped mailbox.
//! The caller supplies the clock and time zone, and must compare the original
//! generation when atomically saving the new state and any delivery key.
#![forbid(unsafe_code)]

use jiff::{civil::DateTime, tz::TimeZone, SignedDuration, Span, Timestamp};

pub const MIN_SNOOZE_SECONDS: i64 = 1;
pub const MAX_SNOOZE_SECONDS: i64 = 30 * 24 * 60 * 60;

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub enum ReminderKind {
    Task,
    Event,
}

/// The effective due instant identifies a delivery across retries. A snooze
/// re-arms the same item for a new instant, independent of its generation.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub struct DedupKey {
    pub kind: ReminderKind,
    pub item_id: i64,
    pub due_at: Timestamp,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Recurrence {
    Once,
    Daily,
    Weekly,
    Monthly,
    Yearly,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PlanError {
    InvalidItemId,
    StaleGeneration,
    GenerationOverflow,
    NoActiveReminder,
    SnoozeOutOfRange,
    TimeOutOfRange,
}

/// Recurrence stays anchored to the original local time. Jiff advances a gap
/// by the offset change and chooses the earlier instant in a fold. Short
/// months clamp to their last day without changing the original day of month.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Schedule {
    pub start: DateTime,
    pub zone: TimeZone,
    pub recurrence: Recurrence,
}

impl Schedule {
    fn first(&self) -> Result<Timestamp, PlanError> {
        self.zone
            .to_timestamp(self.start)
            .map_err(|_| PlanError::TimeOutOfRange)
    }

    /// First regular occurrence strictly after the supplied instant. Jump to
    /// its local calendar period so a late scan needn't replay missed periods.
    pub fn next_after(&self, after: Timestamp) -> Result<Option<Timestamp>, PlanError> {
        let first = self.first()?;
        if after < first {
            return Ok(Some(first));
        }
        let local = self.zone.to_datetime(after);
        let days = local.date().duration_since(self.start.date()).as_hours() / 24;
        let years = i64::from(local.year()) - i64::from(self.start.year());
        let period = match self.recurrence {
            Recurrence::Once => return Ok(None),
            Recurrence::Daily => days,
            Recurrence::Weekly => days / 7,
            Recurrence::Monthly => {
                years * 12 + i64::from(local.month()) - i64::from(self.start.month())
            }
            Recurrence::Yearly => years,
        };
        // A gap can carry the previous period's firing past midnight.
        // A fold can roll the date back after the next period's slot fired.
        (-1..=2)
            .filter_map(|delta| period.checked_add(delta))
            .filter(|&n| n >= 0)
            .filter_map(|n| {
                let offset = match self.recurrence {
                    Recurrence::Once => return None,
                    Recurrence::Daily => Span::new().try_days(n),
                    Recurrence::Weekly => Span::new().try_weeks(n),
                    Recurrence::Monthly => Span::new().try_months(n),
                    Recurrence::Yearly => Span::new().try_years(n),
                };
                // An out-of-range lookahead must not discard a valid candidate.
                offset
                    .and_then(|span| self.start.checked_add(span))
                    .and_then(|dt| self.zone.to_timestamp(dt))
                    .ok()
            })
            .filter(|&due_at| due_at > after)
            .min()
            .map(Some)
            .ok_or(PlanError::TimeOutOfRange)
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Active {
    None,
    Fired,
    Snoozed(Timestamp),
}

/// A single series has at most one active notification. A new regular
/// occurrence supersedes any outstanding snooze for the previous occurrence.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Reminder {
    kind: ReminderKind,
    item_id: i64,
    generation: u64,
    schedule: Schedule,
    next_regular: Option<Timestamp>,
    active: Active,
}

impl Reminder {
    pub fn new(
        kind: ReminderKind,
        item_id: i64,
        generation: u64,
        schedule: Schedule,
    ) -> Result<Self, PlanError> {
        if item_id <= 0 {
            return Err(PlanError::InvalidItemId);
        }
        Ok(Self {
            kind,
            item_id,
            generation,
            next_regular: Some(schedule.first()?),
            schedule,
            active: Active::None,
        })
    }

    pub fn generation(&self) -> u64 {
        self.generation
    }

    pub fn next_fire(&self) -> Option<Timestamp> {
        match self.active {
            Active::Snoozed(until) => Some(self.next_regular.map_or(until, |due| due.min(until))),
            _ => self.next_regular,
        }
    }

    fn check_generation(&self, expected: u64) -> Result<(), PlanError> {
        if expected != self.generation {
            return Err(PlanError::StaleGeneration);
        }
        Ok(())
    }

    fn advance(&mut self, active: Active) -> Result<(), PlanError> {
        self.generation = self
            .generation
            .checked_add(1)
            .ok_or(PlanError::GenerationOverflow)?;
        self.active = active;
        Ok(())
    }

    /// Consume a due firing once. An early poll leaves the generation intact.
    /// A delayed scan emits one delivery and skips any missed repeats.
    pub fn fire(&mut self, expected: u64, now: Timestamp) -> Result<Option<DedupKey>, PlanError> {
        self.check_generation(expected)?;
        let (due_at, next_regular) = match (self.next_regular, self.active) {
            (Some(due), _) if due <= now => (due, self.schedule.next_after(now)?),
            (next, Active::Snoozed(until)) if until <= now => (until, next),
            _ => return Ok(None),
        };
        self.advance(Active::Fired)?;
        self.next_regular = next_regular;
        Ok(Some(DedupKey {
            kind: self.kind,
            item_id: self.item_id,
            due_at,
        }))
    }

    fn check_active(&self, expected: u64) -> Result<(), PlanError> {
        self.check_generation(expected)?;
        if self.active == Active::None {
            return Err(PlanError::NoActiveReminder);
        }
        Ok(())
    }

    /// Replace any outstanding snooze using elapsed seconds, including across DST.
    pub fn snooze(&mut self, expected: u64, now: Timestamp, seconds: i64) -> Result<(), PlanError> {
        self.check_active(expected)?;
        if !(MIN_SNOOZE_SECONDS..=MAX_SNOOZE_SECONDS).contains(&seconds) {
            return Err(PlanError::SnoozeOutOfRange);
        }
        let until = now
            .checked_add(SignedDuration::from_secs(seconds))
            .map_err(|_| PlanError::TimeOutOfRange)?;
        self.advance(Active::Snoozed(until))
    }

    /// Clear the current notification and its snooze, preserving the series.
    pub fn dismiss(&mut self, expected: u64) -> Result<(), PlanError> {
        self.check_active(expected)?;
        self.advance(Active::None)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use jiff::civil::date;
    use Recurrence::{Daily, Monthly, Once, Weekly, Yearly};
    use ReminderKind::{Event, Task};

    fn utc(dt: DateTime) -> Timestamp {
        TimeZone::UTC.to_timestamp(dt).unwrap()
    }

    fn schedule(recurrence: Recurrence) -> Schedule {
        Schedule {
            start: date(2024, 3, 9).at(9, 0, 0, 0),
            zone: TimeZone::get("America/New_York").unwrap(),
            recurrence,
        }
    }

    fn fired(recurrence: Recurrence) -> (Reminder, Timestamp) {
        let mut reminder = Reminder::new(Task, 42, 7, schedule(recurrence)).unwrap();
        let due = utc(date(2024, 3, 9).at(14, 0, 0, 0));
        assert_eq!(reminder.next_fire(), Some(due));
        assert_eq!(reminder.fire(7, due).unwrap().unwrap().due_at, due);
        (reminder, due)
    }

    #[test]
    fn one_shot_is_consumed_once_and_snooze_rearms_it() {
        let (mut r, due) = fired(Once);
        assert_eq!(r.next_fire(), None);
        assert_eq!(r.fire(8, due), Ok(None));
        r.snooze(8, due, 300).unwrap();
        let wake = utc(date(2024, 3, 9).at(14, 5, 0, 0));
        assert_eq!(r.next_fire(), Some(wake));
        assert_eq!(r.fire(9, due), Ok(None));
        assert_eq!(r.fire(9, wake).unwrap().unwrap().due_at, wake);
        assert_eq!(r.fire(10, wake), Ok(None));
        r.dismiss(10).unwrap();
        assert_eq!(r.generation(), 11);
        assert_eq!(r.snooze(11, wake, 1), Err(PlanError::NoActiveReminder));
        assert_eq!(r.dismiss(11), Err(PlanError::NoActiveReminder));
        assert_eq!(r.next_fire(), None);
    }

    #[test]
    fn only_the_current_generation_can_change_state() {
        let (mut r, due) = fired(Daily);
        r.snooze(8, due, 60).unwrap();
        let saved = r.clone();
        for stale in [7, 8, 10, u64::MAX] {
            assert_eq!(r.dismiss(stale), Err(PlanError::StaleGeneration));
            assert_eq!(r.snooze(stale, due, 60), Err(PlanError::StaleGeneration));
            assert_eq!(r.snooze(stale, due, 0), Err(PlanError::StaleGeneration));
            assert_eq!(
                r.fire(stale, Timestamp::MAX),
                Err(PlanError::StaleGeneration)
            );
            assert_eq!(r, saved);
        }
        r.dismiss(9).unwrap();
        assert_eq!(r.snooze(9, due, 60), Err(PlanError::StaleGeneration));
        assert_eq!(r.fire(10, saved.next_fire().unwrap()), Ok(None));
        let tomorrow = utc(date(2024, 3, 10).at(13, 0, 0, 0));
        assert_eq!(r.next_fire(), Some(tomorrow));
        assert_eq!(r.fire(10, tomorrow).unwrap().unwrap().due_at, tomorrow);
        assert_eq!(r.dismiss(10), Err(PlanError::StaleGeneration));
    }

    #[test]
    fn snooze_checks_both_bounds_and_replaces_the_previous_wakeup() {
        let (mut r, due) = fired(Once);
        for seconds in [i64::MIN, -1, 0, MAX_SNOOZE_SECONDS + 1, i64::MAX] {
            assert_eq!(r.snooze(8, due, seconds), Err(PlanError::SnoozeOutOfRange));
        }
        assert_eq!(
            r.snooze(8, Timestamp::MAX, 1),
            Err(PlanError::TimeOutOfRange)
        );
        r.snooze(8, due, MIN_SNOOZE_SECONDS).unwrap();
        let first = r.next_fire().unwrap();
        assert_eq!(first.duration_since(due).as_secs(), 1);
        r.snooze(9, due, MAX_SNOOZE_SECONDS).unwrap();
        assert_eq!(r.fire(10, first), Ok(None));
        assert_eq!(r.next_fire().unwrap().duration_since(due).as_hours(), 720);
    }

    #[test]
    fn generation_exhaustion_never_partially_advances() {
        let mut r = Reminder::new(Event, 1, u64::MAX - 1, schedule(Daily)).unwrap();
        let due = r.next_fire().unwrap();
        r.fire(u64::MAX - 1, due).unwrap();
        let saved = r.clone();
        assert_eq!(r.dismiss(u64::MAX), Err(PlanError::GenerationOverflow));
        assert_eq!(
            r.snooze(u64::MAX, due, 1),
            Err(PlanError::GenerationOverflow)
        );
        let next = r.next_fire().unwrap();
        assert_eq!(r.fire(u64::MAX, next), Err(PlanError::GenerationOverflow));
        assert_eq!(r, saved);
    }

    #[test]
    fn delivery_identity_uses_kind_item_and_exact_due_instant_only() {
        let key = |kind, id, generation, schedule: Schedule| {
            let mut r = Reminder::new(kind, id, generation, schedule).unwrap();
            r.fire(generation, Timestamp::MAX).unwrap().unwrap()
        };
        let task = key(Task, 1, 0, schedule(Once));
        assert_ne!(task, key(Event, 1, 0, schedule(Once)));
        assert_ne!(task, key(Task, 2, 0, schedule(Once)));
        let mut same = Schedule {
            start: date(2024, 3, 9).at(14, 0, 0, 0),
            zone: TimeZone::UTC,
            recurrence: Once,
        };
        assert_eq!(task, key(Task, 1, 12, same.clone()));
        same.start = date(2024, 3, 9).at(14, 0, 0, 1);
        assert_ne!(task, key(Task, 1, 12, same));
        assert_eq!(
            Reminder::new(Event, 0, 1, schedule(Once)),
            Err(PlanError::InvalidItemId)
        );
    }

    #[test]
    fn snooze_across_the_clock_change_preserves_the_next_local_firing() {
        let mut s = schedule(Daily);
        s.start = date(2024, 3, 10).at(1, 55, 0, 0);
        let mut r = Reminder::new(Event, 2, 0, s).unwrap();
        let due = utc(date(2024, 3, 10).at(6, 55, 0, 0));
        assert_eq!(r.fire(0, due).unwrap().unwrap().due_at, due);
        r.snooze(1, due, 600).unwrap();
        let wake = utc(date(2024, 3, 10).at(7, 5, 0, 0));
        assert_eq!(r.next_fire(), Some(wake));
        assert_eq!(r.fire(2, wake).unwrap().unwrap().due_at, wake);
        let tomorrow = utc(date(2024, 3, 11).at(5, 55, 0, 0));
        assert_eq!(r.next_fire(), Some(tomorrow));
        assert_eq!(r.fire(3, wake), Ok(None));
    }

    #[test]
    fn regular_firing_supersedes_snooze_and_skips_missed_periods() {
        let (mut r, due) = fired(Weekly);
        r.snooze(8, due, MAX_SNOOZE_SECONDS).unwrap();
        let next = utc(date(2024, 3, 16).at(13, 0, 0, 0));
        assert_eq!(r.next_fire(), Some(next));
        let late = utc(date(2024, 4, 9).at(12, 0, 0, 0));
        assert_eq!(r.fire(9, late).unwrap().unwrap().due_at, next);
        assert_eq!(r.fire(10, late), Ok(None));
        assert_eq!(r.next_fire(), Some(utc(date(2024, 4, 13).at(13, 0, 0, 0))));
    }

    #[test]
    fn gap_shifts_one_occurrence_and_fold_fires_only_once() {
        let mut s = schedule(Daily);
        s.start = date(2024, 3, 9).at(2, 30, 0, 0);
        let gap = utc(date(2024, 3, 10).at(7, 30, 0, 0));
        assert_eq!(s.next_after(s.first().unwrap()), Ok(Some(gap)));
        assert_eq!(
            s.next_after(gap),
            Ok(Some(utc(date(2024, 3, 11).at(6, 30, 0, 0))))
        );
        s.start = date(2024, 11, 2).at(1, 30, 0, 0);
        let fold = utc(date(2024, 11, 3).at(5, 30, 0, 0));
        assert_eq!(s.next_after(s.first().unwrap()), Ok(Some(fold)));
        assert_eq!(
            s.next_after(fold),
            Ok(Some(utc(date(2024, 11, 4).at(6, 30, 0, 0))))
        );
    }

    #[test]
    fn daily_gap_shifted_past_midnight_is_still_pending() {
        let s = Schedule {
            start: date(2026, 3, 27).at(23, 30, 0, 0),
            zone: TimeZone::get("America/Nuuk").unwrap(),
            recurrence: Daily,
        };
        let after = utc(date(2026, 3, 29).at(1, 10, 0, 0));
        let shifted = utc(date(2026, 3, 29).at(1, 30, 0, 0));
        assert_eq!(s.next_after(after), Ok(Some(shifted)));
        assert_eq!(
            s.next_after(shifted),
            Ok(Some(utc(date(2026, 3, 30).at(0, 30, 0, 0))))
        );
    }

    #[test]
    fn daily_fold_back_before_start_date_finds_tomorrow() {
        let s = Schedule {
            start: date(2010, 11, 7).at(0, 0, 30, 0),
            zone: TimeZone::get("America/Goose_Bay").unwrap(),
            recurrence: Daily,
        };
        let after = utc(date(2010, 11, 7).at(3, 1, 30, 0));
        let next = utc(date(2010, 11, 8).at(4, 0, 30, 0));
        assert_eq!(s.next_after(after), Ok(Some(next)));
    }

    #[test]
    fn weekly_fold_back_across_midnight_finds_next_week() {
        let s = Schedule {
            start: date(2010, 10, 31).at(0, 0, 30, 0),
            zone: TimeZone::get("America/Goose_Bay").unwrap(),
            recurrence: Weekly,
        };
        let after = utc(date(2010, 11, 7).at(3, 1, 30, 0));
        let next = utc(date(2010, 11, 14).at(4, 0, 30, 0));
        assert_eq!(s.next_after(after), Ok(Some(next)));
    }

    #[test]
    fn skipped_december_31_can_shift_monthly_and_yearly_firings_into_january() {
        let after = utc(date(1994, 12, 31).at(10, 10, 0, 0));
        let shifted = utc(date(1994, 12, 31).at(10, 30, 0, 0));
        for (recurrence, start) in [(Monthly, date(1994, 10, 31)), (Yearly, date(1993, 12, 31))] {
            let s = Schedule {
                start: start.at(0, 30, 0, 0),
                zone: TimeZone::get("Pacific/Kiritimati").unwrap(),
                recurrence,
            };
            assert_eq!(s.next_after(after), Ok(Some(shifted)), "{recurrence:?}");
        }
    }

    #[test]
    fn out_of_range_lookahead_keeps_the_last_valid_year() {
        let s = Schedule {
            start: date(9998, 1, 1).at(0, 0, 0, 0),
            zone: TimeZone::UTC,
            recurrence: Yearly,
        };
        let last = utc(date(9999, 1, 1).at(0, 0, 0, 0));
        assert_eq!(s.next_after(utc(s.start)), Ok(Some(last)));
        assert_eq!(s.next_after(last), Err(PlanError::TimeOutOfRange));
    }

    #[test]
    fn calendar_boundaries_preserve_the_original_anchor() {
        let mut s = Schedule {
            start: date(2024, 1, 31).at(0, 0, 0, 0),
            zone: TimeZone::UTC,
            recurrence: Monthly,
        };
        let feb = date(2024, 2, 29).at(0, 0, 0, 0);
        assert_eq!(s.next_after(Timestamp::MIN), Ok(Some(utc(s.start))));
        assert_eq!(s.next_after(utc(s.start)), Ok(Some(utc(feb))));
        assert_eq!(
            s.next_after(utc(feb)),
            Ok(Some(utc(date(2024, 3, 31).at(0, 0, 0, 0))))
        );
        s.start = feb;
        s.recurrence = Yearly;
        let ordinary = utc(date(2025, 2, 28).at(0, 0, 0, 0));
        assert_eq!(s.next_after(utc(feb)), Ok(Some(ordinary)));
        assert_eq!(s.next_after(Timestamp::MAX), Err(PlanError::TimeOutOfRange));
    }
}
