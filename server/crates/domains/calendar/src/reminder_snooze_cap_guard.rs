//! Snooze admission for one fired calendar reminder. All instants are UTC Unix
//! seconds. Resolve the owner from authentication and load the occurrence,
//! effective event status and tenant policy independently of the request.
//! Persist the change with the wakeup only if the same occurrence, status and
//! prior snooze are still current.
#![forbid(unsafe_code)]

use crate::reminder_planner::{MAX_SNOOZE_SECONDS, MIN_SNOOZE_SECONDS};

pub const MAX_CONSECUTIVE_SNOOZES: u8 = 5;
const MAX_UTC: i64 = 253_402_300_799; // 9999-12-31T23:59:59Z

#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Scope {
    pub tenant_id: i64,
    pub owner_mailbox_id: i64,
    pub event_id: i64,
}

#[derive(Clone, Copy)]
pub struct Policy {
    pub tenant_id: i64,
    /// Inclusive elapsed seconds from the trusted decision time.
    pub horizon_seconds: i64,
    /// Zero disables snoozing.
    pub max_consecutive: u8,
}

#[derive(Clone, Copy, Eq, PartialEq)]
pub enum Status {
    Active,
    Cancelled,
    Deleted,
    Dismissed,
}

#[derive(Clone, Copy)]
pub enum Target {
    AfterSeconds(i64),
    UntilUtc(i64),
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Snooze {
    pub requested_at_utc: i64,
    pub until_utc: i64,
    pub consecutive: u8,
}

#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Reminder {
    pub scope: Scope,
    pub status: Status,
    /// Original firing of this occurrence, unchanged by snooze wakeups.
    pub fired_at_utc: i64,
    /// Retain across wakeups. Only a new regular occurrence starts with None.
    pub last_snooze: Option<Snooze>,
}

/// No identifiers, timestamps or request values are included in a refusal.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    InvalidPolicy,
    InvalidScope,
    InvalidTime,
    InvalidHistory,
    Cancelled,
    Deleted,
    Dismissed,
    NotFuture,
    OutsideHorizon,
    SnoozeLimit,
}

impl Target {
    fn resolve(self, now: i64, horizon: i64) -> Result<i64, Denial> {
        let until = match self {
            Self::AfterSeconds(seconds) => now.checked_add(seconds).ok_or(Denial::InvalidTime)?,
            Self::UntilUtc(until) => until,
        };
        if !(0..=MAX_UTC).contains(&until) {
            return Err(Denial::InvalidTime);
        }
        let duration = until.checked_sub(now).ok_or(Denial::InvalidTime)?;
        if duration < MIN_SNOOZE_SECONDS {
            return Err(Denial::NotFuture);
        }
        if duration > horizon {
            return Err(Denial::OutsideHorizon);
        }
        Ok(until)
    }
}

impl Reminder {
    fn prior_count(&self, now: i64) -> Result<u8, Denial> {
        let Some(last) = self.last_snooze else {
            return Ok(0);
        };
        // Previously valid history may predate a tighter tenant policy.
        if !(self.fired_at_utc..=now).contains(&last.requested_at_utc)
            || !(1..=MAX_CONSECUTIVE_SNOOZES).contains(&last.consecutive)
            || Target::UntilUtc(last.until_utc)
                .resolve(last.requested_at_utc, MAX_SNOOZE_SECONDS)
                .is_err()
        {
            return Err(Denial::InvalidHistory);
        }
        Ok(last.consecutive)
    }

    /// Each accepted replacement counts, even before the previous wakeup.
    /// A refusal leaves the complete reminder unchanged.
    pub fn snooze(
        &mut self,
        scope: Scope,
        policy: Policy,
        now_utc: i64,
        target: Target,
    ) -> Result<Snooze, Denial> {
        if policy.tenant_id <= 0
            || !(MIN_SNOOZE_SECONDS..=MAX_SNOOZE_SECONDS).contains(&policy.horizon_seconds)
            || policy.max_consecutive > MAX_CONSECUTIVE_SNOOZES
        {
            return Err(Denial::InvalidPolicy);
        }
        if scope.tenant_id != policy.tenant_id
            || scope.owner_mailbox_id <= 0
            || scope.event_id <= 0
            || scope != self.scope
        {
            return Err(Denial::InvalidScope);
        }
        if !(0..=MAX_UTC).contains(&now_utc) || !(0..=now_utc).contains(&self.fired_at_utc) {
            return Err(Denial::InvalidTime);
        }
        match self.status {
            Status::Active => {}
            Status::Cancelled => return Err(Denial::Cancelled),
            Status::Deleted => return Err(Denial::Deleted),
            Status::Dismissed => return Err(Denial::Dismissed),
        }
        let consecutive = self
            .prior_count(now_utc)?
            .checked_add(1)
            .filter(|&count| count <= policy.max_consecutive)
            .ok_or(Denial::SnoozeLimit)?;
        let next = Snooze {
            requested_at_utc: now_utc,
            until_utc: target.resolve(now_utc, policy.horizon_seconds)?,
            consecutive,
        };
        self.last_snooze = Some(next);
        Ok(next)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use Denial::*;
    use Target::{AfterSeconds, UntilUtc};

    const SCOPE: Scope = Scope {
        tenant_id: 11,
        owner_mailbox_id: 22,
        event_id: 33,
    };
    const POLICY: Policy = Policy {
        tenant_id: SCOPE.tenant_id,
        horizon_seconds: 60,
        max_consecutive: 2,
    };
    const ACTIVE: Reminder = Reminder {
        scope: SCOPE,
        status: Status::Active,
        fired_at_utc: 0,
        last_snooze: None,
    };

    #[track_caller]
    fn denied(
        mut reminder: Reminder,
        scope: Scope,
        policy: Policy,
        now: i64,
        target: Target,
        reason: Denial,
    ) {
        let before = reminder;
        assert_eq!(reminder.snooze(scope, policy, now, target), Err(reason));
        assert!(reminder == before);
    }

    #[test]
    fn scope_mismatch_never_discloses_status() {
        let dismissed = Reminder {
            status: Status::Dismissed,
            ..ACTIVE
        };
        for scope in [
            Scope {
                tenant_id: 1,
                ..SCOPE
            },
            Scope {
                owner_mailbox_id: 1,
                ..SCOPE
            },
            Scope {
                event_id: 1,
                ..SCOPE
            },
        ] {
            let policy = Policy {
                tenant_id: scope.tenant_id,
                ..POLICY
            };
            denied(dismissed, scope, policy, 0, AfterSeconds(1), InvalidScope);
        }
        let foreign = Policy {
            tenant_id: 1,
            ..POLICY
        };
        denied(ACTIVE, SCOPE, foreign, 0, AfterSeconds(1), InvalidScope);
    }

    #[test]
    fn even_matching_invalid_ids_are_rejected() {
        for id in [0, -1] {
            for scope in [
                Scope {
                    owner_mailbox_id: id,
                    ..SCOPE
                },
                Scope {
                    event_id: id,
                    ..SCOPE
                },
            ] {
                let reminder = Reminder { scope, ..ACTIVE };
                denied(reminder, scope, POLICY, 0, AfterSeconds(1), InvalidScope);
            }
            let scope = Scope {
                tenant_id: id,
                ..SCOPE
            };
            let reminder = Reminder { scope, ..ACTIVE };
            let policy = Policy {
                tenant_id: id,
                ..POLICY
            };
            denied(reminder, scope, policy, 0, AfterSeconds(1), InvalidPolicy);
        }
    }

    #[test]
    fn terminal_states_cannot_be_rearmed() {
        let mut reminder = ACTIVE;
        assert!(reminder.snooze(SCOPE, POLICY, 0, UntilUtc(30)).is_ok());
        for (status, reason) in [
            (Status::Cancelled, Cancelled),
            (Status::Deleted, Deleted),
            (Status::Dismissed, Dismissed),
        ] {
            reminder.status = status;
            denied(reminder, SCOPE, POLICY, 10, UntilUtc(40), reason);
        }
    }

    #[test]
    fn replacements_and_wakeups_share_the_occurrence_limit() {
        let mut reminder = ACTIVE;
        let first = Snooze {
            requested_at_utc: 0,
            until_utc: 1,
            consecutive: 1,
        };
        assert_eq!(
            reminder.snooze(SCOPE, POLICY, 0, AfterSeconds(1)),
            Ok(first)
        );
        assert_eq!(reminder.last_snooze, Some(first));
        denied(reminder, SCOPE, POLICY, 0, UntilUtc(61), OutsideHorizon);
        for now in [0, 1, 100] {
            let mut current = reminder;
            let until = now + POLICY.horizon_seconds;
            let second = Snooze {
                requested_at_utc: now,
                until_utc: until,
                consecutive: 2,
            };
            assert_eq!(
                current.snooze(SCOPE, POLICY, now, UntilUtc(until)),
                Ok(second)
            );
            assert_eq!(current.last_snooze, Some(second));
            denied(current, SCOPE, POLICY, until, AfterSeconds(1), SnoozeLimit);
        }
    }

    #[test]
    fn policy_can_disable_or_tighten_but_never_raise_hard_limits() {
        let disabled = Policy {
            max_consecutive: 0,
            ..POLICY
        };
        denied(ACTIVE, SCOPE, disabled, 0, AfterSeconds(1), SnoozeLimit);
        for policy in [
            Policy {
                horizon_seconds: 0,
                ..POLICY
            },
            Policy {
                horizon_seconds: MAX_SNOOZE_SECONDS + 1,
                ..POLICY
            },
            Policy {
                max_consecutive: MAX_CONSECUTIVE_SNOOZES + 1,
                ..POLICY
            },
        ] {
            denied(ACTIVE, SCOPE, policy, 0, AfterSeconds(1), InvalidPolicy);
        }
        let policy = Policy {
            horizon_seconds: MAX_SNOOZE_SECONDS,
            max_consecutive: MAX_CONSECUTIVE_SNOOZES,
            ..POLICY
        };
        let mut reminder = ACTIVE;
        for count in 1..=MAX_CONSECUTIVE_SNOOZES {
            let result = reminder.snooze(SCOPE, policy, 0, AfterSeconds(MAX_SNOOZE_SECONDS));
            assert_eq!(result.map(|s| s.consecutive), Ok(count));
        }
        denied(reminder, SCOPE, policy, 0, AfterSeconds(1), SnoozeLimit);
    }

    #[test]
    fn time_bounds_overflow_and_clock_rollback_preserve_prior_snooze() {
        let mut reminder = ACTIVE;
        assert!(reminder.snooze(SCOPE, POLICY, 10, AfterSeconds(30)).is_ok());
        for (now, target, reason) in [
            (-1, UntilUtc(1), InvalidTime),
            (9, UntilUtc(40), InvalidHistory),
            (10, UntilUtc(-1), InvalidTime),
            (10, UntilUtc(9), NotFuture),
            (10, UntilUtc(10), NotFuture),
            (10, AfterSeconds(-1), NotFuture),
            (10, AfterSeconds(0), NotFuture),
            (10, AfterSeconds(61), OutsideHorizon),
            (10, AfterSeconds(i64::MAX), InvalidTime),
            (10, AfterSeconds(i64::MIN), InvalidTime),
            (MAX_UTC, AfterSeconds(1), InvalidTime),
            (i64::MAX, AfterSeconds(1), InvalidTime),
        ] {
            denied(reminder, SCOPE, POLICY, now, target, reason);
        }
        assert!(reminder
            .snooze(SCOPE, POLICY, MAX_UTC - 1, UntilUtc(MAX_UTC))
            .is_ok());
    }

    #[test]
    fn malformed_history_cannot_restart_the_counter() {
        for fired_at_utc in [-1, 11] {
            let reminder = Reminder {
                fired_at_utc,
                ..ACTIVE
            };
            denied(reminder, SCOPE, POLICY, 10, AfterSeconds(1), InvalidTime);
        }
        let last = Snooze {
            requested_at_utc: 5,
            until_utc: 10,
            consecutive: 1,
        };
        for snooze in [
            Snooze {
                consecutive: 0,
                ..last
            },
            Snooze {
                consecutive: u8::MAX,
                ..last
            },
            Snooze {
                requested_at_utc: -1,
                ..last
            },
            Snooze {
                requested_at_utc: 3,
                ..last
            },
            Snooze {
                until_utc: -1,
                ..last
            },
            Snooze {
                until_utc: 5,
                ..last
            },
            Snooze {
                until_utc: MAX_SNOOZE_SECONDS + 6,
                ..last
            },
        ] {
            let reminder = Reminder {
                fired_at_utc: 4,
                last_snooze: Some(snooze),
                ..ACTIVE
            };
            denied(reminder, SCOPE, POLICY, 10, AfterSeconds(1), InvalidHistory);
        }
    }
}
