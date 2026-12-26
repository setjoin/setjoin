//! Admission for one decoded mail Sync collection or Ping. Use the same
//! serialized SyncBudget as FolderSync across connections and mailboxes.
//! Refresh trusted access and policy on every attempt, including continuations.
//! The caller owns provisioning, collection authorization, SyncKeys and the
//! aggregate WBXML response budget. Only dispatch with the returned limits.
#![forbid(unsafe_code)]

use crate::eas_sync_folder_cap::{Access, Command, Denial, Scope, SyncBudget};
use crate::exchange_mobile_policy::State;
use setjoin_http_wire::{
    eas_activesync_air_filter::{FilterType, SyncOptions},
    eas_sync::{RemoteWipe, MAX_HEARTBEAT_SECONDS, MAX_WINDOW_SIZE},
    wbxml,
};

/// Effective server limits for the authenticated enrollment. The folder
/// policy in Access supplies the WindowSize ceiling and heartbeat floor.
#[derive(Clone, Copy)]
pub struct Policy {
    pub access: Access,
    pub max_items: u32,
    /// Longest permitted lookback. All would remove the history bound.
    pub max_filter: FilterType,
    pub max_truncation_bytes: u32,
    pub max_heartbeat_seconds: u32,
}

/// Last committed Sync outcome for this enrollment, never a client hint.
/// Start at zero for a new enrollment. Increment the streak only after an
/// empty success and reset on actual changes. Ping and retries do neither.
#[derive(Clone, Copy)]
pub struct SyncHistory {
    pub scope: Scope,
    pub consecutive_empty: u32,
    pub last_completed_at: i64,
}

impl SyncHistory {
    fn check_backoff(self, now: i64) -> Result<(), Denial> {
        // 1, 2, 4, ... seconds from completion, capped at five minutes.
        // Bound the exponent before shifting even for a saturated counter.
        if let Some(exponent) = self.consecutive_empty.checked_sub(1) {
            let delay = 1_i64
                .checked_shl(exponent.min(9))
                .ok_or(Denial::InvalidClock)?
                .min(300);
            let elapsed = now
                .checked_sub(self.last_completed_at)
                .ok_or(Denial::InvalidClock)?;
            if elapsed < delay {
                return Err(Denial::Throttled {
                    retry_after_seconds: delay.checked_sub(elapsed).ok_or(Denial::InvalidClock)?,
                });
            }
        }
        Ok(())
    }
}

impl Policy {
    fn validate(self, history: Option<SyncHistory>, now: i64) -> Result<(), Denial> {
        if self.access.scope.tenant_id <= 0 || history.is_some_and(|h| h.scope != self.access.scope)
        {
            return Err(Denial::InvalidScope);
        }
        if !(1..=MAX_WINDOW_SIZE).contains(&self.max_items)
            || self.max_filter == FilterType::All
            || !usize::try_from(self.max_truncation_bytes)
                .is_ok_and(|size| (1..=wbxml::MAX_BODY_BYTES).contains(&size))
            || !(self.access.limits.min_heartbeat_seconds..=MAX_HEARTBEAT_SECONDS)
                .contains(&self.max_heartbeat_seconds)
        {
            return Err(Denial::InvalidPolicy);
        }
        if history.is_some_and(|h| !(0..=now).contains(&h.last_completed_at)) {
            return Err(Denial::InvalidClock);
        }
        Ok(())
    }

    fn admit(
        self,
        budget: &mut SyncBudget,
        command: Command<'_>,
        history: Option<SyncHistory>,
        now: i64,
    ) -> Result<(), Denial> {
        // Bad server evidence must not charge a healthy enrollment. Always
        // deliver live stops to the shared gate so it can check its own
        // binding and latch wipes and revocation even during a policy fault.
        if self.access.state == State::Allowed && self.access.remote_wipe == RemoteWipe::None {
            self.validate(history, now)?;
        }
        budget.admit(self.access, command, now)?;
        if let Some(history) = history {
            history.check_backoff(now)?;
        }
        Ok(())
    }

    /// MaxItems and WindowSize constrain the same page. Omitted MaxItems
    /// still applies the server ceiling. An explicit zero count is invalid.
    /// Use the returned SyncOptions for both the query and the wire planner.
    pub fn sync(
        self,
        budget: &mut SyncBudget,
        options: SyncOptions,
        max_items: Option<u32>,
        history: SyncHistory,
        now: i64,
    ) -> Result<SyncOptions, Denial> {
        let window_size = options
            .window_size
            .min(self.access.limits.max_window_size)
            .min(max_items.unwrap_or(self.max_items))
            .min(self.max_items);
        self.admit(budget, Command::Sync { window_size }, Some(history), now)?;

        // Wire code zero means all time. Codes 1 through 7 increase by
        // lookback, so a numeric minimum alone would admit unlimited history.
        let filter_type = match options.filter_type {
            FilterType::All => self.max_filter,
            requested if requested as u8 > self.max_filter as u8 => self.max_filter,
            requested => requested,
        };
        let bytes = options
            .truncation_size
            .unwrap_or(self.max_truncation_bytes)
            .min(self.max_truncation_bytes);
        Ok(SyncOptions {
            window_size,
            filter_type,
            truncation_size: Some(bytes),
            ..options
        })
    }

    /// Resolve a reused subscription first. Count folders before deduplication.
    /// Return the nearest legal HeartbeatInterval for Ping Status 5 without
    /// opening a long poll on an out-of-range request.
    pub fn ping(
        self,
        budget: &mut SyncBudget,
        heartbeat_seconds: u32,
        folder_count: usize,
        now: i64,
    ) -> Result<u32, Denial> {
        let bounded = heartbeat_seconds.min(self.max_heartbeat_seconds);
        let command = Command::Ping {
            heartbeat_seconds: bounded,
            folder_count,
        };
        self.admit(budget, command, None, now)?;
        if heartbeat_seconds != bounded {
            return Err(Denial::InvalidHeartbeat {
                suggested_seconds: bounded,
            });
        }
        Ok(bounded)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::eas_sync_folder_cap::Limits;
    use crate::exchange_mobile_policy::{Enrollment, WipeLevel};
    use setjoin_contracts::ids::ActorId;
    use setjoin_http_wire::eas_activesync_air_filter::{BodyType, Conflict, MimeSupport};

    fn scope(tenant_id: i64, owner: i64, device: i64, generation: u64) -> Scope {
        Scope {
            tenant_id,
            enrollment: Enrollment::new(ActorId::new(owner).unwrap(), device, generation).unwrap(),
        }
    }

    fn fixture() -> (Policy, SyncBudget, SyncHistory) {
        let scope = scope(1, 2, 3, 4);
        let access = Access {
            scope,
            state: State::Allowed,
            remote_wipe: RemoteWipe::None,
            limits: Limits {
                max_folders: 4,
                max_depth: 2,
                max_window_size: 80,
                min_heartbeat_seconds: 120,
            },
        };
        let policy = Policy {
            access,
            max_items: 64,
            max_filter: FilterType::TwoWeeks,
            max_truncation_bytes: 4096,
            max_heartbeat_seconds: 900,
        };
        let history = SyncHistory {
            scope,
            consecutive_empty: 0,
            last_completed_at: 0,
        };
        (policy, SyncBudget::new(scope).unwrap(), history)
    }

    #[test]
    fn strictest_count_wins_and_zero_never_means_unlimited() {
        let (mut policy, mut budget, history) = fixture();
        for (window_size, max_items, expected) in [
            (u32::MAX, Some(u32::MAX), 64),
            (100, None, 64),
            (64, Some(7), 7),
            (1, Some(7), 1),
            (0, None, 0),
            (10, Some(0), 0),
        ] {
            let options = SyncOptions {
                window_size,
                ..SyncOptions::default()
            };
            let result = policy.sync(&mut budget, options, max_items, history, 1);
            if expected == 0 {
                assert_eq!(result, Err(Denial::InvalidWindowSize));
            } else {
                assert_eq!(result.unwrap().window_size, expected);
            }
        }
        policy.access.limits.max_window_size = 9;
        let result = policy.sync(&mut budget, SyncOptions::default(), None, history, 1);
        assert_eq!(result.unwrap().window_size, 9);
    }

    #[test]
    fn all_time_and_omitted_sizes_are_bounded_without_widening_narrower_requests() {
        let (policy, mut budget, history) = fixture();
        for code in 0..=7 {
            let filter = FilterType::try_from(code).unwrap();
            let truncation_size = match code {
                0 => None,
                1 => Some(0),
                2 => Some(17),
                3 => Some(4096),
                _ => Some(u32::MAX),
            };
            let options = SyncOptions {
                window_size: 20,
                filter_type: filter,
                body_type: Some(BodyType::Mime),
                mime_support: MimeSupport::SmimeOnly,
                conflict: Conflict::ClientWins,
                truncation_size,
            };
            let expected = SyncOptions {
                filter_type: match code {
                    1..=4 => filter,
                    _ => FilterType::TwoWeeks,
                },
                truncation_size: match code {
                    1 | 2 => truncation_size,
                    _ => Some(4096),
                },
                ..options
            };
            assert_eq!(
                policy.sync(&mut budget, options, None, history, 1),
                Ok(expected)
            );
        }
    }

    #[test]
    fn invalid_policy_never_admits_even_a_small_sync_or_returns_a_ping_hint() {
        let (base, _, history) = fixture();
        for mut policy in [
            Policy {
                max_items: 0,
                ..base
            },
            Policy {
                max_items: MAX_WINDOW_SIZE + 1,
                ..base
            },
            Policy {
                max_filter: FilterType::All,
                ..base
            },
            Policy {
                max_truncation_bytes: 0,
                ..base
            },
            Policy {
                max_truncation_bytes: u32::MAX,
                ..base
            },
            Policy {
                max_heartbeat_seconds: 119,
                ..base
            },
            Policy {
                max_heartbeat_seconds: MAX_HEARTBEAT_SECONDS + 1,
                ..base
            },
        ] {
            let mut budget = SyncBudget::new(history.scope).unwrap();
            assert_eq!(
                policy.sync(&mut budget, SyncOptions::default(), Some(1), history, 1),
                Err(Denial::InvalidPolicy)
            );
            assert_eq!(
                policy.ping(&mut budget, 0, 1, 1),
                Err(Denial::InvalidPolicy)
            );
            // Neither server error should advance the budget clock.
            assert_eq!(base.ping(&mut budget, 120, 1, 0), Ok(120));
            policy.access.remote_wipe = RemoteWipe::Pending;
            assert_eq!(policy.ping(&mut budget, 0, 1, 1), Err(Denial::Wipe));
            assert_eq!(base.ping(&mut budget, 120, 1, 2), Err(Denial::Wipe));
        }
    }

    #[test]
    fn heartbeat_bounds_are_inclusive_and_rejections_share_the_attempt_budget() {
        let (policy, mut budget, history) = fixture();
        for seconds in [120, 900] {
            assert_eq!(policy.ping(&mut budget, seconds, 4, 0), Ok(seconds));
        }
        for (seconds, suggested_seconds) in [(0, 120), (119, 120), (901, 900), (u32::MAX, 900)] {
            assert_eq!(
                policy.ping(&mut budget, seconds, 1, 0),
                Err(Denial::InvalidHeartbeat { suggested_seconds })
            );
        }
        assert_eq!(
            policy.ping(&mut budget, 120, 0, 0),
            Err(Denial::InvalidHierarchy)
        );
        assert_eq!(
            policy.ping(&mut budget, 120, 5, 0),
            Err(Denial::TooManyFolders)
        );
        assert_eq!(
            policy.sync(&mut budget, SyncOptions::default(), None, history, 0),
            Err(Denial::Throttled {
                retry_after_seconds: 60
            })
        );
    }

    #[test]
    fn empty_sync_delay_caps_without_sliding_or_blocking_ping() {
        for (streak, delay) in [(1, 1), (2, 2), (9, 256), (10, 300), (u32::MAX, 300)] {
            let (policy, mut budget, mut history) = fixture();
            history.last_completed_at = 10;
            history.consecutive_empty = streak;
            let options = SyncOptions::default();
            for elapsed in [0, delay - 1] {
                assert_eq!(
                    policy.sync(&mut budget, options, None, history, 10 + elapsed),
                    Err(Denial::Throttled {
                        retry_after_seconds: delay - elapsed
                    })
                );
            }
            assert_eq!(policy.ping(&mut budget, 120, 1, 10 + delay - 1), Ok(120));
            assert!(policy
                .sync(&mut budget, options, None, history, 10 + delay)
                .is_ok());
            history.last_completed_at = 10 + delay;
            history.consecutive_empty = 0;
            assert!(policy
                .sync(&mut budget, options, None, history, 10 + delay)
                .is_ok());
        }
    }

    #[test]
    fn bad_clocks_fail_even_without_a_streak() {
        for (last_completed_at, now) in [(-1, 0), (1, 0), (0, -1), (0, i64::MAX)] {
            let (policy, mut budget, mut history) = fixture();
            history.last_completed_at = last_completed_at;
            assert_eq!(
                policy.sync(&mut budget, SyncOptions::default(), None, history, now),
                Err(Denial::InvalidClock)
            );
        }
    }

    #[test]
    fn mismatched_access_and_history_cannot_cross_enrollments() {
        let (policy, mut budget, history) = fixture();
        for other in [
            scope(2, 2, 3, 4),
            scope(1, 3, 3, 4),
            scope(1, 2, 4, 4),
            scope(1, 2, 3, 5),
        ] {
            let mut foreign = policy;
            foreign.access.scope = other;
            foreign.access.remote_wipe = RemoteWipe::Pending;
            assert_eq!(
                foreign.ping(&mut budget, 120, 1, 1),
                Err(Denial::InvalidScope)
            );
            let wrong = SyncHistory {
                scope: other,
                ..history
            };
            assert_eq!(
                policy.sync(&mut budget, SyncOptions::default(), None, wrong, 1),
                Err(Denial::InvalidScope)
            );
        }
        for _ in 0..8 {
            assert_eq!(policy.ping(&mut budget, 120, 1, 0), Ok(120));
        }
    }

    #[test]
    fn device_fences_preempt_backoff_and_heartbeat_negotiation() {
        use Denial::{AccessDenied, Wipe};
        for (state, remote_wipe, denial) in [
            (State::Quarantined, RemoteWipe::None, AccessDenied),
            (State::Blocked, RemoteWipe::None, AccessDenied),
            (State::Revoked, RemoteWipe::None, AccessDenied),
            (State::WipeRequested(None), RemoteWipe::None, Wipe),
            (
                State::WipeAcknowledged(WipeLevel::Account),
                RemoteWipe::None,
                Wipe,
            ),
            (
                State::WipeExecuted(WipeLevel::Device),
                RemoteWipe::None,
                Wipe,
            ),
            (State::Allowed, RemoteWipe::Pending, Wipe),
            (State::Allowed, RemoteWipe::Acked, Wipe),
            (State::Allowed, RemoteWipe::Wiped, Wipe),
        ] {
            let (mut policy, mut budget, mut history) = fixture();
            history.consecutive_empty = 5;
            policy.access.state = state;
            policy.access.remote_wipe = remote_wipe;
            assert_eq!(
                policy.sync(&mut budget, SyncOptions::default(), None, history, 0),
                Err(denial)
            );
            assert_eq!(policy.ping(&mut budget, 0, 1, 0), Err(denial));
        }
    }
}
