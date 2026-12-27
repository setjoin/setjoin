//! In-memory ActiveSync budget. Serialize one budget per tenant and enrollment
//! across connections, mailboxes and commands. Keep it on errors and refresh
//! trusted access evidence on each attempt. The caller owns persistence,
//! provisioning, collection authorization and sync keys. Wipe delivery and
//! acknowledgement use the provisioning path outside this data budget.
#![forbid(unsafe_code)]

use crate::exchange_mobile_policy::{Enrollment, State};
use setjoin_http_wire::{
    eas_folder_sync::{self as hierarchy, Folder},
    eas_sync::{RemoteWipe, MAX_HEARTBEAT_SECONDS, MAX_WINDOW_SIZE, MIN_HEARTBEAT_SECONDS},
};
use std::collections::BTreeMap;

const MAX_ATTEMPTS: usize = 8;
const WINDOW_SECS: i64 = 60;
const MAX_BACKOFF_SECS: i64 = 900;
// Match the EAS handler's limit before subscription deduplication.
const MAX_PING_FOLDERS: usize = 100;

#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Scope {
    pub tenant_id: i64,
    pub enrollment: Enrollment,
}

/// Effective device policy can tighten the wire limits. The synthetic root
/// counts as zero folders and has depth zero.
#[derive(Clone, Copy)]
pub struct Limits {
    pub max_folders: usize,
    pub max_depth: usize,
    pub max_window_size: u32,
    pub min_heartbeat_seconds: u32,
}

/// From the authenticated partnership, never from client declarations.
#[derive(Clone, Copy)]
pub struct Access {
    pub scope: Scope,
    pub state: State,
    pub remote_wipe: RemoteWipe,
    pub limits: Limits,
}

#[derive(Clone, Copy)]
pub enum Command<'a> {
    /// Full authorized result after any changes, including unchanged branches.
    FolderSync(&'a [Folder<'a>]),
    /// Requested WindowSize in items, before wire clamping.
    Sync { window_size: u32 },
    /// Resolve omitted fields from the device's existing subscription first.
    Ping {
        heartbeat_seconds: u32,
        folder_count: usize,
    },
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    InvalidScope,
    Wipe,
    AccessDenied,
    InvalidPolicy,
    InvalidClock,
    InvalidHierarchy,
    TooManyFolders,
    TooDeep,
    InvalidWindowSize,
    InvalidHeartbeat { suggested_seconds: u32 },
    Throttled { retry_after_seconds: i64 },
}

impl Limits {
    fn validate(self) -> Result<(), Denial> {
        if !(1..=hierarchy::MAX_FOLDERS).contains(&self.max_folders)
            || !(1..=hierarchy::MAX_DEPTH).contains(&self.max_depth)
            || !(1..=MAX_WINDOW_SIZE).contains(&self.max_window_size)
            || !(MIN_HEARTBEAT_SECONDS..=MAX_HEARTBEAT_SECONDS)
                .contains(&self.min_heartbeat_seconds)
        {
            return Err(Denial::InvalidPolicy);
        }
        Ok(())
    }

    fn check(self, command: Command<'_>) -> Result<(), Denial> {
        match command {
            Command::FolderSync(folders) => self.check_hierarchy(folders),
            Command::Sync { window_size } => {
                if !(1..=self.max_window_size).contains(&window_size) {
                    return Err(Denial::InvalidWindowSize);
                }
                Ok(())
            }
            Command::Ping {
                heartbeat_seconds,
                folder_count,
            } => {
                if folder_count == 0 {
                    return Err(Denial::InvalidHierarchy);
                }
                if folder_count > self.max_folders.min(MAX_PING_FOLDERS) {
                    return Err(Denial::TooManyFolders);
                }
                let suggested_seconds =
                    heartbeat_seconds.clamp(self.min_heartbeat_seconds, MAX_HEARTBEAT_SECONDS);
                if heartbeat_seconds != suggested_seconds {
                    return Err(Denial::InvalidHeartbeat { suggested_seconds });
                }
                Ok(())
            }
        }
    }

    fn check_hierarchy(self, folders: &[Folder<'_>]) -> Result<(), Denial> {
        if folders.len() > self.max_folders {
            return Err(Denial::TooManyFolders);
        }
        // Bound the wire validator's Unicode scans before it checks the
        // 256-scalar display name limit. IDs already have wire byte limits.
        if folders.iter().any(|f| f.display_name.len() > 1024) {
            return Err(Denial::InvalidHierarchy);
        }
        hierarchy::validate_hierarchy(folders).map_err(|error| match error {
            hierarchy::Error::TooDeep => Denial::TooDeep,
            _ => Denial::InvalidHierarchy,
        })?;
        if self.max_depth == hierarchy::MAX_DEPTH || folders.len() <= self.max_depth {
            return Ok(());
        }
        // The wire validator established unique IDs, connectivity and acyclicity.
        // Only a stricter device policy needs another bounded parent walk.
        let parents: BTreeMap<_, _> = folders.iter().map(|f| (f.server_id, f.parent_id)).collect();
        for folder in folders {
            let mut id = folder.server_id;
            for _ in 0..self.max_depth {
                if id == "0" {
                    break;
                }
                id = parents.get(id).copied().ok_or(Denial::InvalidHierarchy)?;
            }
            if id != "0" {
                return Err(Denial::TooDeep);
            }
        }
        Ok(())
    }
}

pub struct SyncBudget {
    scope: Scope,
    closed: Option<Denial>,
    attempts: [i64; MAX_ATTEMPTS],
    last_seen: i64,
    retry_until: i64,
    backoff_secs: i64,
}

impl SyncBudget {
    pub fn new(scope: Scope) -> Result<Self, Denial> {
        if scope.tenant_id <= 0 {
            return Err(Denial::InvalidScope);
        }
        Ok(Self {
            scope,
            closed: None,
            // Every slot is expired even at Unix second zero.
            attempts: [-WINDOW_SECS; MAX_ATTEMPTS],
            last_seen: 0,
            retry_until: 0,
            backoff_secs: 0,
        })
    }

    /// Only Ok permits dispatch. Supply nondecreasing trusted Unix seconds.
    /// Check scope before disclosing a wipe or changing any device state.
    pub fn admit(&mut self, access: Access, command: Command<'_>, now: i64) -> Result<(), Denial> {
        if self.scope != access.scope {
            return Err(Denial::InvalidScope);
        }
        if access.remote_wipe != RemoteWipe::None
            || matches!(
                access.state,
                State::WipeRequested(_) | State::WipeAcknowledged(_) | State::WipeExecuted(_)
            )
        {
            self.closed = Some(Denial::Wipe);
        }
        if let Some(reason) = self.closed {
            return Err(reason);
        }
        if access.state == State::Revoked {
            self.closed = Some(Denial::AccessDenied);
        }
        if access.state != State::Allowed {
            return Err(Denial::AccessDenied);
        }
        access.limits.validate()?;
        // Charge malformed commands too, before walking any folder tree.
        self.charge(now)?;
        access.limits.check(command)
    }

    // Eight attempts in a rolling minute. A burst during the first minute
    // after a cooldown doubles the next delay, up to fifteen minutes. Early
    // retries only report the remaining wait and cannot move the deadline.
    fn charge(&mut self, now: i64) -> Result<(), Denial> {
        if now < self.last_seen || now.checked_add(MAX_BACKOFF_SECS).is_none() {
            return Err(Denial::InvalidClock);
        }
        self.last_seen = now;
        if now < self.retry_until {
            return Err(Denial::Throttled {
                retry_after_seconds: self
                    .retry_until
                    .checked_sub(now)
                    .ok_or(Denial::InvalidClock)?,
            });
        }
        let cutoff = now.checked_sub(WINDOW_SECS).ok_or(Denial::InvalidClock)?;
        for time in &mut self.attempts {
            if *time <= cutoff {
                *time = now;
                return Ok(());
            }
        }
        let delay = if self.retry_until <= cutoff || self.backoff_secs == 0 {
            WINDOW_SECS
        } else {
            self.backoff_secs
                .checked_mul(2)
                .ok_or(Denial::InvalidClock)?
                .min(MAX_BACKOFF_SECS)
        };
        self.retry_until = now.checked_add(delay).ok_or(Denial::InvalidClock)?;
        self.backoff_secs = delay;
        Err(Denial::Throttled {
            retry_after_seconds: delay,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::exchange_mobile_policy::WipeLevel;
    use setjoin_contracts::ids::ActorId;

    const LIMITS: Limits = Limits {
        max_folders: 3,
        max_depth: 2,
        max_window_size: 64,
        min_heartbeat_seconds: 120,
    };
    const SYNC: Command<'static> = Command::Sync { window_size: 64 };
    const PING: Command<'static> = Command::Ping {
        heartbeat_seconds: 120,
        folder_count: 3,
    };

    fn access(tenant_id: i64, user: i64, device: i64, generation: u64) -> Access {
        Access {
            scope: Scope {
                tenant_id,
                enrollment: Enrollment::new(ActorId::new(user).unwrap(), device, generation)
                    .unwrap(),
            },
            state: State::Allowed,
            remote_wipe: RemoteWipe::None,
            limits: LIMITS,
        }
    }

    fn fixture() -> (SyncBudget, Access) {
        let a = access(1, 7, 42, 1);
        (SyncBudget::new(a.scope).unwrap(), a)
    }

    fn folder<'a>(server_id: &'a str, parent_id: &'a str) -> Folder<'a> {
        Folder {
            server_id,
            parent_id,
            display_name: "Mail",
            folder_type: 1,
        }
    }

    #[test]
    fn entire_unordered_tree_counts_but_synthetic_root_does_not() {
        use Command::FolderSync;

        let (mut budget, a) = fixture();
        let tree = [folder("b", "a"), folder("a", "0"), folder("c", "0")];
        assert_eq!(budget.admit(a, FolderSync(&tree), 0), Ok(()));
        let moved = [folder("b", "a"), folder("a", "c"), folder("c", "0")];
        assert_eq!(budget.admit(a, FolderSync(&moved), 0), Err(Denial::TooDeep));
        let extra = [
            folder("a", "0"),
            folder("b", "0"),
            folder("c", "0"),
            folder("d", "0"),
        ];
        assert_eq!(
            budget.admit(a, FolderSync(&extra), 0),
            Err(Denial::TooManyFolders)
        );
    }

    #[test]
    fn rejects_disconnected_cycles_orphans_duplicate_and_oversized_fields() {
        let (mut budget, a) = fixture();
        let long = "x".repeat(1025);
        let root = folder("a", "0");
        for tree in [
            vec![root, folder("b", "c"), folder("c", "b")],
            vec![root, folder("b", "missing")],
            vec![root, root],
            vec![folder("0", "0")],
            vec![folder(&long, "0")],
            vec![Folder {
                display_name: &long,
                ..root
            }],
        ] {
            assert_eq!(
                budget.admit(a, Command::FolderSync(&tree), 1),
                Err(Denial::InvalidHierarchy)
            );
        }
    }

    #[test]
    fn policy_cannot_disable_or_expand_the_wire_limits() {
        for limits in [
            Limits {
                max_folders: 0,
                ..LIMITS
            },
            Limits {
                max_folders: hierarchy::MAX_FOLDERS + 1,
                ..LIMITS
            },
            Limits {
                max_depth: 0,
                ..LIMITS
            },
            Limits {
                max_depth: hierarchy::MAX_DEPTH + 1,
                ..LIMITS
            },
            Limits {
                max_window_size: 0,
                ..LIMITS
            },
            Limits {
                max_window_size: MAX_WINDOW_SIZE + 1,
                ..LIMITS
            },
            Limits {
                min_heartbeat_seconds: MIN_HEARTBEAT_SECONDS - 1,
                ..LIMITS
            },
            Limits {
                min_heartbeat_seconds: MAX_HEARTBEAT_SECONDS + 1,
                ..LIMITS
            },
        ] {
            let (mut budget, a) = fixture();
            assert_eq!(
                budget.admit(Access { limits, ..a }, SYNC, 0),
                Err(Denial::InvalidPolicy)
            );
            // A server policy error must leave the full device budget intact.
            burst(&mut budget, a, 0);
        }
    }

    #[test]
    fn windows_must_fit_before_clamping_and_policy_changes_apply_immediately() {
        let (mut budget, mut a) = fixture();
        for window_size in [1, 64] {
            assert_eq!(budget.admit(a, Command::Sync { window_size }, 1), Ok(()));
        }
        a.limits.max_window_size = 63;
        for window_size in [0, 64, u32::MAX] {
            assert_eq!(
                budget.admit(a, Command::Sync { window_size }, 1),
                Err(Denial::InvalidWindowSize)
            );
        }
    }

    #[test]
    fn heartbeat_suggests_nearest_permitted_interval_and_checks_subscription_size() {
        let (mut budget, mut a) = fixture();
        let ping = |heartbeat_seconds, folder_count| Command::Ping {
            heartbeat_seconds,
            folder_count,
        };
        assert_eq!(budget.admit(a, PING, 0), Ok(()));
        assert_eq!(budget.admit(a, ping(MAX_HEARTBEAT_SECONDS, 1), 0), Ok(()));
        for (seconds, suggested_seconds) in
            [(0, 120), (119, 120), (u32::MAX, MAX_HEARTBEAT_SECONDS)]
        {
            assert_eq!(
                budget.admit(a, ping(seconds, 1), 0),
                Err(Denial::InvalidHeartbeat { suggested_seconds })
            );
        }
        assert_eq!(
            budget.admit(a, ping(120, 0), 0),
            Err(Denial::InvalidHierarchy)
        );
        assert_eq!(
            budget.admit(a, ping(120, 4), 0),
            Err(Denial::TooManyFolders)
        );
        a.limits.max_folders = hierarchy::MAX_FOLDERS;
        assert_eq!(
            budget.admit(a, ping(120, 101), 0),
            Err(Denial::TooManyFolders)
        );
    }

    fn throttled(retry_after_seconds: i64) -> Result<(), Denial> {
        Err(Denial::Throttled {
            retry_after_seconds,
        })
    }

    fn burst(budget: &mut SyncBudget, a: Access, now: i64) {
        for _ in 0..MAX_ATTEMPTS {
            assert_eq!(budget.admit(a, PING, now), Ok(()));
        }
    }

    #[test]
    fn malformed_and_valid_commands_share_a_rolling_budget() {
        let (mut budget, a) = fixture();
        let bad = Command::Ping {
            heartbeat_seconds: 1,
            folder_count: 1,
        };
        for _ in 0..MAX_ATTEMPTS {
            assert_eq!(
                budget.admit(a, bad, 59),
                Err(Denial::InvalidHeartbeat {
                    suggested_seconds: 120
                })
            );
        }
        assert_eq!(budget.admit(a, SYNC, 60), throttled(60));
        assert_eq!(budget.admit(a, Command::FolderSync(&[]), 119), throttled(1));
        assert_eq!(budget.admit(a, SYNC, 120), Ok(()));
    }

    #[test]
    fn each_attempt_expires_independently_at_the_window_boundary() {
        let (mut budget, a) = fixture();
        assert_eq!(budget.admit(a, PING, 0), Ok(()));
        for _ in 1..MAX_ATTEMPTS {
            assert_eq!(budget.admit(a, SYNC, 59), Ok(()));
        }
        assert_eq!(budget.admit(a, SYNC, 60), Ok(()));
        assert_eq!(budget.admit(a, SYNC, 60), throttled(60));
    }

    #[test]
    fn repeated_bursts_back_off_to_cap_then_recover_without_sliding_deadlines() {
        let (mut budget, a) = fixture();
        let mut now = 0;
        for delay in [60, 120, 240, 480, 900, 900] {
            burst(&mut budget, a, now);
            assert_eq!(budget.admit(a, PING, now), throttled(delay));
            assert_eq!(budget.admit(a, PING, now + 1), throttled(delay - 1));
            now += delay;
        }
        burst(&mut budget, a, now);
        burst(&mut budget, a, now + 60);
        assert_eq!(budget.admit(a, SYNC, now + 60), throttled(60));
    }

    #[test]
    fn invalid_clock_cannot_wrap_or_erase_a_cooldown() {
        let (mut budget, a) = fixture();
        assert_eq!(budget.admit(a, SYNC, -1), Err(Denial::InvalidClock));
        burst(&mut budget, a, 10);
        assert_eq!(budget.admit(a, SYNC, 10), throttled(60));
        assert_eq!(budget.admit(a, SYNC, i64::MAX), Err(Denial::InvalidClock));
        assert_eq!(budget.admit(a, SYNC, 9), Err(Denial::InvalidClock));
        assert_eq!(budget.admit(a, SYNC, 11), throttled(59));
    }

    #[test]
    fn foreign_requests_cannot_probe_poison_or_consume_the_budget() {
        let (mut budget, a) = fixture();
        for id in [-1, 0] {
            assert!(matches!(
                SyncBudget::new(access(id, 7, 42, 1).scope),
                Err(Denial::InvalidScope)
            ));
        }
        for mut other in [
            access(2, 7, 42, 1),
            access(1, 8, 42, 1),
            access(1, 7, 43, 1),
            access(1, 7, 42, 2),
        ] {
            assert_eq!(budget.admit(other, SYNC, 100), Err(Denial::InvalidScope));
            other.remote_wipe = RemoteWipe::Pending;
            assert_eq!(budget.admit(other, SYNC, 100), Err(Denial::InvalidScope));
        }
        burst(&mut budget, a, 0);
    }

    #[test]
    fn only_allowed_enrollments_can_sync_and_revocation_is_terminal() {
        let (mut budget, a) = fixture();
        for state in [State::Quarantined, State::Blocked, State::Revoked] {
            assert_eq!(
                budget.admit(Access { state, ..a }, SYNC, 0),
                Err(Denial::AccessDenied)
            );
        }
        assert_eq!(budget.admit(a, SYNC, 1), Err(Denial::AccessDenied));
    }

    #[test]
    fn wipe_from_either_authority_preempts_throttle_and_stale_access() {
        for (state, remote_wipe) in [
            (State::WipeRequested(None), RemoteWipe::None),
            (
                State::WipeRequested(Some(WipeLevel::Account)),
                RemoteWipe::None,
            ),
            (State::WipeAcknowledged(WipeLevel::Device), RemoteWipe::None),
            (State::WipeExecuted(WipeLevel::Device), RemoteWipe::None),
            (State::Allowed, RemoteWipe::Pending),
            (State::Allowed, RemoteWipe::Acked),
            (State::Revoked, RemoteWipe::Wiped),
        ] {
            let (mut budget, a) = fixture();
            burst(&mut budget, a, 0);
            assert_eq!(budget.admit(a, SYNC, 0), throttled(60));
            let wiped = Access {
                state,
                remote_wipe,
                ..a
            };
            assert_eq!(budget.admit(wiped, SYNC, -1), Err(Denial::Wipe));
            assert_eq!(budget.admit(a, PING, 61), Err(Denial::Wipe));
        }
    }
}
