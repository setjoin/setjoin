//! Exchange Recoverable Items admission for one authorized mailbox. Supply
//! policy, usage, effective holds and item facts from live, trusted reads.
//! `Purge` here is a user request. Internal moves and sweeps are separate.
//!
//! Recheck under lock before committing. Every denial leaves the source
//! intact, including the pre-edit original when a version cannot be stored.
#![forbid(unsafe_code)]

use crate::recoverable_items::{Folder, QuotaStatus, Usage};
use crate::recoverable_quota_guard as quota;
pub use quota::{Mailbox, Operation, Target};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Limits {
    pub warning_bytes: u64,
    pub quota_bytes: u64,
}

#[derive(Clone, Copy)]
pub struct Policy {
    pub standard: quota::Policy,
    /// Absolute, provisioned limits automatically available during a hold.
    /// None keeps the standard limits. Never count pending allocations.
    pub on_hold: Option<Limits>,
}

#[derive(Clone, Copy)]
pub struct Snapshot {
    /// Includes litigation hold and all folders sharing the quota.
    pub store: quota::Snapshot,
    /// None means incomplete evidence, never a release.
    pub in_place_hold: Option<bool>,
    pub retention_hold: Option<bool>,
}

/// Fixed categories only. Never include mailbox, item or usage details.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    Invalid(quota::Error),
    RestrictedFolder,
    PurgeLocked,
    RetentionActive,
    QuotaReached,
    /// Block the originating change and escalate for protected capacity.
    /// Keep the original in place until a fresh admission succeeds.
    PreserveAndEscalate,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[must_use]
pub struct Decision {
    /// Distinguish a report from an admitted copy or an eligible purge.
    pub action: quota::Action,
    pub limits: Limits,
    pub status: QuotaStatus,
    /// An eligible purge gives no credit until committed.
    pub projected: Usage,
    pub held: bool,
}

impl Policy {
    fn limits(self, held: bool) -> Result<Limits, Denial> {
        let standard = Limits {
            warning_bytes: self.standard.warning_bytes,
            quota_bytes: self.standard.quota_bytes,
        };
        // Check both tiers even when one is inactive.
        if !(1..standard.quota_bytes).contains(&standard.warning_bytes) {
            return Err(Denial::Invalid(quota::Error::InvalidPolicy));
        }
        if let Some(expanded) = self.on_hold {
            if expanded.warning_bytes < standard.warning_bytes
                || expanded.quota_bytes <= standard.quota_bytes
                || expanded.warning_bytes >= expanded.quota_bytes
            {
                return Err(Denial::Invalid(quota::Error::InvalidPolicy));
            }
            if held {
                return Ok(expanded);
            }
        }
        Ok(standard)
    }
}

/// Success covers only the requested operation. Inspection never permits a
/// write. A copy reaching the inclusive hard limit cannot be admitted.
pub fn evaluate(
    authorized: Mailbox,
    policy: Policy,
    live: Snapshot,
    operation: Operation,
    now: i64,
) -> Result<Decision, Denial> {
    let target = match operation {
        Operation::Inspect => None,
        Operation::Add(target) | Operation::Purge { target, .. } => Some(target),
    };
    if authorized.tenant_id <= 0
        || authorized.mailbox_id <= 0
        || policy.standard.mailbox != authorized
        || live.store.mailbox != authorized
        || target.is_some_and(|item| item.mailbox != authorized)
    {
        return Err(Denial::Invalid(quota::Error::InvalidScope));
    }
    if now < 0 {
        return Err(Denial::Invalid(quota::Error::InvalidTimestamp));
    }

    let evidence = [
        live.store.litigation_hold,
        live.in_place_hold,
        live.retention_hold,
        target.map_or(Some(false), |item| item.discovery_hold),
    ];
    let held = evidence.contains(&Some(true));
    // A single confirmed hold locks purge even if another lookup failed.
    // Never probe size, expiry or available space for a locked purge.
    if held && matches!(operation, Operation::Purge { .. }) {
        return Err(Denial::PurgeLocked);
    }
    if evidence.contains(&None) {
        return Err(Denial::Invalid(quota::Error::UnknownHold));
    }
    match operation {
        Operation::Purge { target, .. } if target.folder != Folder::Deletions => {
            return Err(Denial::RestrictedFolder);
        }
        Operation::Add(item)
            if matches!(item.folder, Folder::DiscoveryHolds | Folder::SubstrateHolds) =>
        {
            return Err(Denial::RestrictedFolder);
        }
        _ => {}
    }

    let limits = policy.limits(held)?;
    let effective = quota::Policy {
        warning_bytes: limits.warning_bytes,
        quota_bytes: limits.quota_bytes,
        ..policy.standard
    };
    let projection = quota::evaluate(authorized, effective, live.store, operation, now)
        .map_err(Denial::Invalid)?;
    match projection.action {
        quota::Action::RefuseCopy if held => Err(Denial::PreserveAndEscalate),
        quota::Action::RefuseCopy => Err(Denial::QuotaReached),
        quota::Action::RefuseHeldPurge => Err(Denial::PurgeLocked),
        quota::Action::RefuseRetentionPurge => Err(Denial::RetentionActive),
        quota::Action::ReportOnly | quota::Action::AdmitCopy | quota::Action::PurgeEligible => {
            Ok(Decision {
                action: projection.action,
                limits,
                status: projection.status,
                projected: projection.projected,
                held,
            })
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use quota::Error;
    use Denial::Invalid;
    use Folder::{Deletions, DiscoveryHolds, Purges, SubstrateHolds, Versions};
    use Operation::{Add, Inspect, Purge};
    use QuotaStatus::{BelowWarning, QuotaReached, Warning};

    const OWNER: Mailbox = Mailbox {
        tenant_id: 11,
        mailbox_id: 42,
    };
    const EXPANDED: Limits = Limits {
        warning_bytes: 150,
        quota_bytes: 200,
    };
    const POLICY: Policy = Policy {
        standard: quota::Policy {
            mailbox: OWNER,
            warning_bytes: 80,
            quota_bytes: 100,
            retention_seconds: 10,
        },
        on_hold: Some(EXPANDED),
    };
    const LIVE: Snapshot = Snapshot {
        store: quota::Snapshot {
            mailbox: OWNER,
            usage: Usage {
                deletions: 10,
                purges: 20,
                versions: 30,
                discovery_holds: 4,
                substrate_holds: 6,
            },
            litigation_hold: Some(false),
        },
        in_place_hold: Some(false),
        retention_hold: Some(false),
    };
    const ITEM: Target = Target {
        mailbox: OWNER,
        folder: Deletions,
        bytes: 10,
        discovery_hold: Some(false),
    };

    fn purge(target: Target) -> Operation {
        Purge {
            target,
            deleted_at: 90,
        }
    }

    fn check(live: Snapshot, op: Operation) -> Result<Decision, Denial> {
        evaluate(OWNER, POLICY, live, op, 100)
    }

    #[test]
    fn scope_precedes_clock_policy_holds_and_accounting() {
        let denied = Err(Invalid(Error::InvalidScope));
        for mailbox in [
            Mailbox {
                tenant_id: 12,
                ..OWNER
            },
            Mailbox {
                mailbox_id: 43,
                ..OWNER
            },
        ] {
            let mut policy = POLICY;
            policy.standard.mailbox = mailbox;
            policy.standard.warning_bytes = 0;
            assert_eq!(evaluate(OWNER, policy, LIVE, Inspect, -1), denied);
            let mut live = LIVE;
            live.store.mailbox = mailbox;
            live.store.litigation_hold = None;
            assert_eq!(check(live, Inspect), denied);
            let foreign = Target { mailbox, ..ITEM };
            for op in [Add(foreign), purge(foreign)] {
                assert_eq!(check(LIVE, op), denied);
                assert_eq!(evaluate(OWNER, policy, live, op, 100), denied);
            }
        }
        for mailbox in [
            Mailbox {
                tenant_id: 0,
                ..OWNER
            },
            Mailbox {
                mailbox_id: -1,
                ..OWNER
            },
        ] {
            let mut policy = POLICY;
            policy.standard.mailbox = mailbox;
            let mut live = LIVE;
            live.store.mailbox = mailbox;
            assert_eq!(evaluate(mailbox, policy, live, Inspect, 0), denied);
        }
    }

    #[test]
    fn rejects_invalid_thresholds_even_in_the_inactive_tier() {
        let mut held = LIVE;
        held.retention_hold = Some(true);
        let denied = Err(Invalid(Error::InvalidPolicy));
        for (warning, hard) in [(0, 100), (80, 80), (101, 100), (1, 0)] {
            let mut policy = POLICY;
            policy.standard.warning_bytes = warning;
            policy.standard.quota_bytes = hard;
            assert_eq!(evaluate(OWNER, policy, held, Inspect, 0), denied);
        }
        for (warning_bytes, quota_bytes) in [(79, 200), (80, 99), (90, 100), (200, 200), (201, 200)]
        {
            let mut policy = POLICY;
            policy.on_hold = Some(Limits {
                warning_bytes,
                quota_bytes,
            });
            assert_eq!(evaluate(OWNER, policy, LIVE, Add(ITEM), 0), denied);
        }
    }

    #[test]
    fn charges_only_the_destination_against_the_shared_inclusive_limits() -> Result<(), Denial> {
        let usage = LIVE.store.usage;
        for (folder, expected) in [
            (
                Deletions,
                Usage {
                    deletions: 20,
                    ..usage
                },
            ),
            (
                Purges,
                Usage {
                    purges: 30,
                    ..usage
                },
            ),
            (
                Versions,
                Usage {
                    versions: 40,
                    ..usage
                },
            ),
        ] {
            let add = |bytes| {
                Add(Target {
                    folder,
                    bytes,
                    ..ITEM
                })
            };
            assert_eq!(check(LIVE, add(9))?.status, BelowWarning);
            let decision = check(LIVE, add(10))?;
            assert_eq!(decision.status, Warning);
            assert_eq!(decision.projected, expected);
            assert_eq!(check(LIVE, add(29))?.status, Warning);
            for bytes in [30, 31] {
                assert_eq!(check(LIVE, add(bytes)), Err(Denial::QuotaReached));
            }
        }
        Ok(())
    }

    #[test]
    fn every_hold_locks_purge_and_expands_once_before_escalating() -> Result<(), Denial> {
        for mask in 1..16 {
            let mut live = LIVE;
            live.store.litigation_hold = Some(mask & 1 != 0);
            live.in_place_hold = Some(mask & 2 != 0);
            live.retention_hold = Some(mask & 4 != 0);
            let item = Target {
                discovery_hold: Some(mask & 8 != 0),
                ..ITEM
            };
            let copy = |bytes| {
                Add(Target {
                    folder: Versions,
                    bytes,
                    ..item
                })
            };
            let decision = check(live, copy(30))?;
            assert!(decision.held);
            assert_eq!(decision.limits, EXPANDED);
            assert_eq!(decision.status, BelowWarning);
            assert_eq!(check(live, copy(80))?.status, Warning);
            assert_eq!(check(live, copy(129))?.status, Warning);
            for bytes in [130, 131] {
                assert_eq!(check(live, copy(bytes)), Err(Denial::PreserveAndEscalate));
            }
            for used in [10, 100, 200, u64::MAX] {
                live.store.usage.deletions = used;
                for folder in [Deletions, Purges, Versions] {
                    assert_eq!(
                        check(live, purge(Target { folder, ..item })),
                        Err(Denial::PurgeLocked)
                    );
                }
            }
        }
        Ok(())
    }

    #[test]
    fn fixed_capacity_and_hold_release_preserve_usage() -> Result<(), Denial> {
        let mut live = LIVE;
        live.store.usage.deletions = 40;
        live.in_place_hold = Some(true);
        let fixed = Policy {
            on_hold: None,
            ..POLICY
        };
        assert_eq!(
            evaluate(OWNER, fixed, live, Add(ITEM), 100),
            Err(Denial::PreserveAndEscalate)
        );
        assert_eq!(check(live, Inspect)?.status, BelowWarning);
        live.in_place_hold = Some(false);
        let report = check(live, Inspect)?;
        assert_eq!(report.action, quota::Action::ReportOnly);
        assert_eq!(report.status, QuotaReached);
        assert_eq!(report.projected, live.store.usage);
        assert_eq!(check(live, Add(ITEM)), Err(Denial::QuotaReached));
        assert_eq!(
            evaluate(OWNER, POLICY, live, purge(ITEM), 99),
            Err(Denial::RetentionActive)
        );
        let eligible = check(live, purge(ITEM))?;
        assert_eq!(eligible.action, quota::Action::PurgeEligible);
        assert_eq!(eligible.projected, report.projected);
        assert_eq!(eligible.status, QuotaReached);
        Ok(())
    }

    #[test]
    fn incomplete_evidence_never_means_clear() {
        let denied = Err(Invalid(Error::UnknownHold));
        let mut unknown = LIVE;
        unknown.store.litigation_hold = None;
        for live in [
            unknown,
            Snapshot {
                in_place_hold: None,
                ..LIVE
            },
            Snapshot {
                retention_hold: None,
                ..LIVE
            },
        ] {
            for op in [Inspect, Add(ITEM), purge(ITEM)] {
                assert_eq!(check(live, op), denied);
            }
        }
        let item = Target {
            discovery_hold: None,
            ..ITEM
        };
        assert_eq!(check(LIVE, Add(item)), denied);
        assert_eq!(check(LIVE, purge(item)), denied);
        unknown.retention_hold = Some(true);
        assert_eq!(check(unknown, Add(item)), denied);
        assert_eq!(check(unknown, purge(item)), Err(Denial::PurgeLocked));
    }

    #[test]
    fn restricts_user_purge_to_real_expired_deletions() {
        for folder in [Purges, Versions, DiscoveryHolds, SubstrateHolds] {
            let item = Target { folder, ..ITEM };
            assert_eq!(check(LIVE, purge(item)), Err(Denial::RestrictedFolder));
            if matches!(folder, DiscoveryHolds | SubstrateHolds) {
                assert_eq!(check(LIVE, Add(item)), Err(Denial::RestrictedFolder));
            }
        }
        for bytes in [0, 11] {
            assert_eq!(
                check(LIVE, purge(Target { bytes, ..ITEM })),
                Err(Invalid(Error::InvalidSize))
            );
        }
        for op in [Inspect, Add(ITEM), purge(ITEM)] {
            assert_eq!(
                evaluate(OWNER, POLICY, LIVE, op, -1),
                Err(Invalid(Error::InvalidTimestamp))
            );
        }
        assert_eq!(
            evaluate(OWNER, POLICY, LIVE, purge(ITEM), 89),
            Err(Invalid(Error::InvalidTimestamp))
        );
    }

    #[test]
    fn folder_and_total_overflow_cannot_be_spent_as_expanded_space() {
        let mut live = LIVE;
        live.retention_hold = Some(true);
        live.store.usage = Usage {
            deletions: u64::MAX,
            ..Usage::default()
        };
        let denied = Err(Invalid(Error::UsageOverflow));
        assert_eq!(check(live, Add(ITEM)), denied);
        assert_eq!(
            check(
                live,
                Add(Target {
                    folder: Versions,
                    ..ITEM
                })
            ),
            denied
        );
        live.store.usage.purges = 1;
        assert_eq!(check(live, Inspect), denied);
    }
}
