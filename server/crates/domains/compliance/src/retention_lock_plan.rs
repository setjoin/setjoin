//! Plan compliance-mode WORM retention for one immutable object version.
//!
//! Supply a fresh, verified version snapshot, live authority and trusted UTC
//! clock. The caller selects the applicable retention schedule. Use whole Unix
//! seconds and never round a provider's retain-until instant down.
//!
//! A receipt describes a proposal only. Recheck the version, deadline, grants
//! and holds at write time, verify provider enforcement and record the audit.
//! Expiry permits disposition review only. It never unlocks or rewrites a version.
#![forbid(unsafe_code)]

use crate::hold_scope_resolver::expiry_after_days;
use crate::retention_label_cascade::Holds;

// 9999-12-31T23:59:59Z, matching hold_scope_resolver.
const MAX_UNIX_SECONDS: i64 = 253_402_300_799;

/// Canonical tenant-local handle for an exact version, never a mutable key.
#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Version {
    pub tenant_id: i64,
    pub version_id: i64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Lock {
    pub locked_at_unix_seconds: i64,
    pub updated_at_unix_seconds: i64,
    /// Exclusive. Keep the original record even after expiry.
    pub retain_until_unix_seconds: i64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum State {
    /// Includes incomplete evidence and unsupported modes such as governance.
    Unknown,
    /// Verified absence of prior retention on this version.
    Unlocked,
    Compliance(Lock),
}

#[derive(Clone, Copy)]
pub struct Snapshot {
    pub version: Version,
    pub state: State,
    /// Independent legal holds and other preservation locks on this version.
    /// Supply None if coverage is incomplete.
    pub other_holds: Option<Holds>,
}

/// Live grant for this operation from authentication, never from request data.
/// Neither scope can bypass WORM.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Grant {
    TenantAdmin { tenant_id: i64 },
    GlobalAdmin,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Action {
    Lock {
        retention_days: i64,
    },
    Extend {
        expected_until_unix_seconds: i64,
        new_until_unix_seconds: i64,
    },
    Unlock,
    DowngradeToGovernance,
    Overwrite,
    /// Includes purge and any delete marker that would hide the version.
    Delete,
}

#[derive(Clone, Copy)]
pub struct Request {
    pub version: Version,
    pub grant: Option<Grant>,
    pub action: Action,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Refusal {
    Unauthorized,
    InvalidVersion,
    VersionMismatch,
    UnknownState,
    InvalidTime,
    InvalidLock,
    LockRequired,
    AlreadyLocked,
    Immutable,
    StaleDeadline,
    NotAnExtension,
    AlreadyExpired,
    RetentionActive,
    IncompleteHolds,
    HoldActive,
}

/// Only validated times and fixed outcomes can enter the audit receipt.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[must_use = "retain the version on refusal and recheck every proposal before writing"]
pub enum Receipt {
    Locked(Lock),
    Extended {
        previous_until_unix_seconds: i64,
        lock: Lock,
    },
    EligibleForDeletionReview {
        retain_until_unix_seconds: i64,
    },
    Refused(Refusal),
}

/// Only initial placement and strict extension propose new lock state.
/// Replaying placement cannot reset the clock, even after the deadline.
pub fn plan(snapshot: Snapshot, request: Request, now_unix_seconds: i64) -> Receipt {
    use Receipt::Refused;
    use Refusal::*;

    let authorized = match request.grant {
        Some(Grant::TenantAdmin { tenant_id }) => tenant_id == snapshot.version.tenant_id,
        Some(Grant::GlobalAdmin) => true,
        None => false,
    };
    if !authorized {
        return Refused(Unauthorized);
    }
    if snapshot.version.tenant_id <= 0 || snapshot.version.version_id <= 0 {
        return Refused(InvalidVersion);
    }
    if request.version != snapshot.version {
        return Refused(VersionMismatch);
    }
    if !(0..=MAX_UNIX_SECONDS).contains(&now_unix_seconds) {
        return Refused(InvalidTime);
    }
    let lock = match snapshot.state {
        State::Unknown => return Refused(UnknownState),
        State::Unlocked => {
            let Action::Lock { retention_days } = request.action else {
                return Refused(LockRequired);
            };
            let Ok(until) = expiry_after_days(now_unix_seconds, retention_days) else {
                return Refused(InvalidTime);
            };
            return Receipt::Locked(Lock {
                locked_at_unix_seconds: now_unix_seconds,
                updated_at_unix_seconds: now_unix_seconds,
                retain_until_unix_seconds: until,
            });
        }
        State::Compliance(lock) => lock,
    };

    let until = lock.retain_until_unix_seconds;
    if !(0..=lock.updated_at_unix_seconds).contains(&lock.locked_at_unix_seconds)
        || lock.updated_at_unix_seconds > now_unix_seconds
        || until <= lock.updated_at_unix_seconds
        || until > MAX_UNIX_SECONDS
    {
        return Refused(InvalidLock);
    }
    match request.action {
        Action::Lock { .. } => Refused(AlreadyLocked),
        Action::Unlock | Action::DowngradeToGovernance | Action::Overwrite => Refused(Immutable),
        Action::Extend {
            expected_until_unix_seconds,
            new_until_unix_seconds,
        } => {
            if expected_until_unix_seconds != until {
                return Refused(StaleDeadline);
            }
            if now_unix_seconds >= until {
                return Refused(AlreadyExpired);
            }
            if !(0..=MAX_UNIX_SECONDS).contains(&new_until_unix_seconds) {
                return Refused(InvalidTime);
            }
            if new_until_unix_seconds <= until {
                return Refused(NotAnExtension);
            }
            Receipt::Extended {
                previous_until_unix_seconds: until,
                lock: Lock {
                    updated_at_unix_seconds: now_unix_seconds,
                    retain_until_unix_seconds: new_until_unix_seconds,
                    ..lock
                },
            }
        }
        Action::Delete if now_unix_seconds < until => Refused(RetentionActive),
        Action::Delete => match snapshot.other_holds {
            None => Refused(IncompleteHolds),
            Some(Holds {
                litigation: false,
                in_place: false,
                retention_lock: false,
            }) => Receipt::EligibleForDeletionReview {
                retain_until_unix_seconds: until,
            },
            Some(_) => Refused(HoldActive),
        },
    }
}

#[cfg(test)]
mod tests {
    use super::Receipt::Refused;
    use super::Refusal::*;
    use super::*;

    const VERSION: Version = Version {
        tenant_id: 123,
        version_id: 456,
    };
    const CLEAR: Holds = Holds {
        litigation: false,
        in_place: false,
        retention_lock: false,
    };
    const LOCK: Lock = Lock {
        locked_at_unix_seconds: 10,
        updated_at_unix_seconds: 10,
        retain_until_unix_seconds: 86_410,
    };
    const SNAPSHOT: Snapshot = Snapshot {
        version: VERSION,
        state: State::Compliance(LOCK),
        other_holds: Some(CLEAR),
    };
    const FRESH: Snapshot = Snapshot {
        state: State::Unlocked,
        ..SNAPSHOT
    };
    const PLACE: Action = Action::Lock { retention_days: 1 };

    fn request(action: Action) -> Request {
        Request {
            version: VERSION,
            grant: Some(Grant::GlobalAdmin),
            action,
        }
    }

    fn extend(until: i64) -> Request {
        request(Action::Extend {
            expected_until_unix_seconds: LOCK.retain_until_unix_seconds,
            new_until_unix_seconds: until,
        })
    }

    #[test]
    fn placement_and_strict_extension_preserve_the_original_start() {
        assert_eq!(plan(FRESH, request(PLACE), 10), Receipt::Locked(LOCK));
        let extended = Lock {
            updated_at_unix_seconds: 86_409,
            retain_until_unix_seconds: 86_411,
            ..LOCK
        };
        assert_eq!(
            plan(SNAPSHOT, extend(86_411), 86_409),
            Receipt::Extended {
                previous_until_unix_seconds: 86_410,
                lock: extended,
            }
        );
        let current = Snapshot {
            state: State::Compliance(extended),
            ..SNAPSHOT
        };
        assert_eq!(
            plan(current, extend(90_000), 86_409),
            Refused(StaleDeadline)
        );
        assert_eq!(
            plan(current, request(Action::Delete), 86_410),
            Refused(RetentionActive)
        );
        assert_eq!(
            plan(current, request(Action::Delete), 86_408),
            Refused(InvalidLock)
        );
    }

    #[test]
    fn neither_admin_scope_can_weaken_or_replace_a_lock() {
        let tenant = Grant::TenantAdmin {
            tenant_id: VERSION.tenant_id,
        };
        for grant in [tenant, Grant::GlobalAdmin] {
            let check = |action, now| {
                plan(
                    SNAPSHOT,
                    Request {
                        grant: Some(grant),
                        ..request(action)
                    },
                    now,
                )
            };
            for now in [10, 86_409, 86_410, 86_411] {
                for action in [
                    Action::Unlock,
                    Action::DowngradeToGovernance,
                    Action::Overwrite,
                ] {
                    assert_eq!(check(action, now), Refused(Immutable));
                }
                assert_eq!(check(PLACE, now), Refused(AlreadyLocked));
            }
            for until in [0, 86_409, 86_410] {
                assert_eq!(check(extend(until).action, 10), Refused(NotAnExtension));
            }
            assert_eq!(check(Action::Delete, 86_409), Refused(RetentionActive));
            for now in [86_410, 86_411] {
                assert_eq!(check(extend(90_000).action, now), Refused(AlreadyExpired));
            }
        }
    }

    #[test]
    fn expiry_only_admits_review_with_complete_clear_hold_evidence() {
        let delete = request(Action::Delete);
        for now in [86_410, 86_411] {
            assert_eq!(
                plan(SNAPSHOT, delete, now),
                Receipt::EligibleForDeletionReview {
                    retain_until_unix_seconds: 86_410
                }
            );
            let incomplete = Snapshot {
                other_holds: None,
                ..SNAPSHOT
            };
            assert_eq!(plan(incomplete, delete, now), Refused(IncompleteHolds));
            for flags in 1..=7 {
                let held = Snapshot {
                    other_holds: Some(Holds {
                        litigation: flags & 1 != 0,
                        in_place: flags & 2 != 0,
                        retention_lock: flags & 4 != 0,
                    }),
                    ..SNAPSHOT
                };
                assert_eq!(plan(held, delete, now), Refused(HoldActive));
                assert!(matches!(
                    plan(held, extend(90_000), 20),
                    Receipt::Extended { .. }
                ));
            }
        }
    }

    #[test]
    fn unknown_or_absent_protection_never_clears_deletion() {
        let unknown = Snapshot {
            state: State::Unknown,
            ..SNAPSHOT
        };
        for req in [request(PLACE), request(Action::Delete), extend(90_000)] {
            assert_eq!(plan(unknown, req, 86_410), Refused(UnknownState));
        }
        for req in [
            request(Action::Delete),
            extend(90_000),
            request(Action::Unlock),
        ] {
            assert_eq!(plan(FRESH, req, 86_410), Refused(LockRequired));
        }
    }

    #[test]
    fn utc_math_checks_both_arithmetic_and_calendar_bounds() {
        for retention_days in [-1, 0, i64::MAX, i64::MAX / 86_400] {
            assert_eq!(
                plan(
                    FRESH,
                    request(Action::Lock { retention_days }),
                    MAX_UNIX_SECONDS
                ),
                Refused(InvalidTime)
            );
        }
        let last_start = MAX_UNIX_SECONDS - 86_400;
        assert_eq!(
            plan(FRESH, request(PLACE), last_start),
            Receipt::Locked(Lock {
                locked_at_unix_seconds: last_start,
                updated_at_unix_seconds: last_start,
                retain_until_unix_seconds: MAX_UNIX_SECONDS,
            })
        );
        assert_eq!(
            plan(FRESH, request(PLACE), last_start + 1),
            Refused(InvalidTime)
        );
        for invalid in [i64::MIN, -1, MAX_UNIX_SECONDS + 1, i64::MAX] {
            assert_eq!(
                plan(SNAPSHOT, request(Action::Delete), invalid),
                Refused(InvalidTime)
            );
            assert_eq!(plan(SNAPSHOT, extend(invalid), 20), Refused(InvalidTime));
        }
    }

    #[test]
    fn malformed_history_cannot_look_expired() {
        for lock in [
            Lock {
                locked_at_unix_seconds: -1,
                ..LOCK
            },
            Lock {
                updated_at_unix_seconds: 9,
                ..LOCK
            },
            Lock {
                updated_at_unix_seconds: 86_410,
                ..LOCK
            },
            Lock {
                retain_until_unix_seconds: 0,
                ..LOCK
            },
            Lock {
                retain_until_unix_seconds: MAX_UNIX_SECONDS + 1,
                ..LOCK
            },
        ] {
            let invalid = Snapshot {
                state: State::Compliance(lock),
                ..SNAPSHOT
            };
            assert_eq!(
                plan(invalid, request(Action::Delete), 86_410),
                Refused(InvalidLock)
            );
        }
    }

    #[test]
    fn require_live_authority_and_exact_version_even_at_expiry() {
        let delete = request(Action::Delete);
        for version in [
            Version {
                tenant_id: 0,
                ..VERSION
            },
            Version {
                version_id: -1,
                ..VERSION
            },
        ] {
            assert_eq!(
                plan(
                    Snapshot {
                        version,
                        ..SNAPSHOT
                    },
                    Request { version, ..delete },
                    86_410
                ),
                Refused(InvalidVersion)
            );
        }
        for version in [
            Version {
                tenant_id: 321,
                ..VERSION
            },
            Version {
                version_id: 654,
                ..VERSION
            },
        ] {
            assert_eq!(
                plan(SNAPSHOT, Request { version, ..delete }, 86_410),
                Refused(VersionMismatch)
            );
        }
        for (snapshot, req, now) in [
            (FRESH, request(PLACE), 10),
            (SNAPSHOT, extend(90_000), 20),
            (SNAPSHOT, delete, 86_410),
        ] {
            for grant in [None, Some(Grant::TenantAdmin { tenant_id: 321 })] {
                assert_eq!(
                    plan(snapshot, Request { grant, ..req }, now),
                    Refused(Unauthorized)
                );
            }
        }
    }

    #[test]
    fn receipts_are_independent_of_tenant_version_and_admin_scope() {
        let version = Version {
            tenant_id: 789,
            version_id: 987,
        };
        for (req, now) in [
            (extend(90_000), 20),
            (request(Action::Delete), 20),
            (request(Action::Delete), 86_410),
        ] {
            assert_eq!(
                plan(SNAPSHOT, req, now),
                plan(
                    Snapshot {
                        version,
                        ..SNAPSHOT
                    },
                    Request {
                        version,
                        grant: Some(Grant::TenantAdmin {
                            tenant_id: version.tenant_id
                        }),
                        ..req
                    },
                    now,
                )
            );
        }
    }
}
