//! Recoverable Items preflight for one authorized mailbox. Supply live policy,
//! counts and hold lookups independently of request data. The reducer must
//! recheck them under lock before writing. An error requires retaining originals.
//! Internal preservation moves and restores belong to `recoverable_items`.
#![forbid(unsafe_code)]

pub use crate::archive_mailbox_policy::Mailbox;
use crate::recoverable_items::{Folder, Item, Quota, QuotaStatus, Usage};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Policy {
    pub mailbox: Mailbox,
    /// Require a positive warning threshold strictly below the hard limit.
    pub warning_bytes: u64,
    pub quota_bytes: u64,
    /// A disabled or unknown retention window cannot authorize reclamation.
    pub retention_seconds: u64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Snapshot {
    pub mailbox: Mailbox,
    /// Complete logical usage, including any SubstrateHolds bytes.
    pub usage: Usage,
    pub litigation_hold: Option<bool>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Target {
    pub mailbox: Mailbox,
    pub folder: Folder,
    pub bytes: u64,
    /// A failed lookup is distinct from a confirmed absence of matching holds.
    pub discovery_hold: Option<bool>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Operation {
    Inspect,
    /// A new copy, including a version captured before editing.
    Add(Target),
    /// Consider one existing item for space reclamation. Use its original
    /// deletion or version capture time in UTC Unix seconds.
    Purge {
        target: Target,
        deleted_at: i64,
    },
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    InvalidScope,
    InvalidPolicy,
    UnknownHold,
    InvalidSize,
    InvalidTimestamp,
    UsageOverflow,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Action {
    ReportOnly,
    AdmitCopy,
    RefuseCopy,
    RefuseHeldPurge,
    RefuseRetentionPurge,
    PurgeEligible,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[must_use]
pub struct Decision {
    /// Includes the proposed copy even on refusal. Never credit an uncommitted purge.
    pub projected: Usage,
    pub status: QuotaStatus,
    /// Escalate pressure when preservation constrains reclamation.
    pub hold_warning: bool,
    pub action: Action,
}

fn folder_bytes(usage: &mut Usage, folder: Folder) -> &mut u64 {
    match folder {
        Folder::Deletions => &mut usage.deletions,
        Folder::Purges => &mut usage.purges,
        Folder::Versions => &mut usage.versions,
        Folder::DiscoveryHolds => &mut usage.discovery_holds,
        Folder::SubstrateHolds => &mut usage.substrate_holds,
    }
}

/// Both thresholds are inclusive. A full store blocks growth but never
/// accelerates expiry or authorizes deletion of protected material.
pub fn evaluate(
    authorized: Mailbox,
    policy: Policy,
    snapshot: Snapshot,
    operation: Operation,
    now: i64,
) -> Result<Decision, Error> {
    if now < 0 {
        return Err(Error::InvalidTimestamp);
    }
    let target = match operation {
        Operation::Inspect => None,
        Operation::Add(target) | Operation::Purge { target, .. } => Some(target),
    };
    if authorized.tenant_id <= 0
        || authorized.mailbox_id <= 0
        || policy.mailbox != authorized
        || snapshot.mailbox != authorized
        || target.is_some_and(|t| t.mailbox != authorized)
    {
        return Err(Error::InvalidScope);
    }
    if !(1..policy.quota_bytes).contains(&policy.warning_bytes) || policy.retention_seconds == 0 {
        return Err(Error::InvalidPolicy);
    }
    let quota =
        Quota::new(policy.warning_bytes, policy.quota_bytes).map_err(|_| Error::InvalidPolicy)?;

    let mut projected = snapshot.usage;
    let mut held = snapshot.litigation_hold.ok_or(Error::UnknownHold)?;
    if let Some(target) = target {
        let discovery = target.discovery_hold.ok_or(Error::UnknownHold)?;
        // Leave cleanup of protected folders after hold release to the normal sweep.
        held = held
            || discovery
            || matches!(
                target.folder,
                Folder::DiscoveryHolds | Folder::SubstrateHolds
            );
        if target.bytes == 0 {
            return Err(Error::InvalidSize);
        }
        let bytes = folder_bytes(&mut projected, target.folder);
        if matches!(operation, Operation::Add(_)) {
            *bytes = bytes
                .checked_add(target.bytes)
                .ok_or(Error::UsageOverflow)?;
        } else if target.bytes > *bytes {
            return Err(Error::InvalidSize);
        }
    }

    let status = quota
        .evaluate(projected, 0)
        .map_err(|_| Error::UsageOverflow)?;
    let action = match operation {
        Operation::Inspect => Action::ReportOnly,
        Operation::Add(_) if status == QuotaStatus::QuotaReached => Action::RefuseCopy,
        Operation::Add(_) => Action::AdmitCopy,
        Operation::Purge { deleted_at, .. } if !(0..=now).contains(&deleted_at) => {
            return Err(Error::InvalidTimestamp);
        }
        Operation::Purge { .. } if held => Action::RefuseHeldPurge,
        Operation::Purge { target, deleted_at } => {
            let item = Item {
                folder: target.folder,
                deleted_at,
            };
            if item.expired(now, policy.retention_seconds) {
                Action::PurgeEligible
            } else {
                Action::RefuseRetentionPurge
            }
        }
    };
    let hold_warning = status != QuotaStatus::BelowWarning
        && (held || projected.discovery_holds > 0 || projected.substrate_holds > 0);
    Ok(Decision {
        projected,
        status,
        hold_warning,
        action,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use Action::*;
    use Folder::{Deletions, DiscoveryHolds, Purges, SubstrateHolds, Versions};
    use Operation::{Add, Inspect, Purge};
    use QuotaStatus::{BelowWarning, QuotaReached, Warning};

    const MAILBOX: Mailbox = Mailbox {
        tenant_id: 12,
        mailbox_id: 35,
    };
    const POLICY: Policy = Policy {
        mailbox: MAILBOX,
        warning_bytes: 80,
        quota_bytes: 100,
        retention_seconds: 10,
    };
    const SNAPSHOT: Snapshot = Snapshot {
        mailbox: MAILBOX,
        litigation_hold: Some(false),
        usage: Usage {
            deletions: 10,
            purges: 20,
            versions: 30,
            discovery_holds: 0,
            substrate_holds: 0,
        },
    };
    const TARGET: Target = Target {
        mailbox: MAILBOX,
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

    fn check(snapshot: Snapshot, op: Operation) -> Result<Decision, Error> {
        evaluate(MAILBOX, POLICY, snapshot, op, 100)
    }

    #[test]
    fn shared_limits_apply_to_each_destination_at_equality() -> Result<(), Error> {
        for folder in [Deletions, Purges, Versions, DiscoveryHolds, SubstrateHolds] {
            for (bytes, status, action) in [
                (19, BelowWarning, AdmitCopy),
                (20, Warning, AdmitCopy),
                (39, Warning, AdmitCopy),
                (40, QuotaReached, RefuseCopy),
                (41, QuotaReached, RefuseCopy),
            ] {
                let decision = check(
                    SNAPSHOT,
                    Add(Target {
                        folder,
                        bytes,
                        ..TARGET
                    }),
                )?;
                assert_eq!((decision.status, decision.action), (status, action));
                let usage = decision.projected;
                let charged = match folder {
                    Deletions => usage.deletions.checked_sub(10),
                    Purges => usage.purges.checked_sub(20),
                    Versions => usage.versions.checked_sub(30),
                    DiscoveryHolds => Some(usage.discovery_holds),
                    SubstrateHolds => Some(usage.substrate_holds),
                };
                assert_eq!(charged, Some(bytes));
                assert_eq!(usage.total_bytes().ok(), 60_u64.checked_add(bytes));
                assert_eq!(
                    decision.hold_warning,
                    status != BelowWarning && matches!(folder, DiscoveryHolds | SubstrateHolds)
                );
            }
        }
        Ok(())
    }

    #[test]
    fn inspect_counts_existing_protected_bytes_without_proposing_cleanup() -> Result<(), Error> {
        let mut live = SNAPSHOT;
        live.usage.discovery_holds = 19;
        assert!(!check(live, Inspect)?.hold_warning);
        live.usage.substrate_holds = 1;
        assert_eq!(
            check(live, Inspect)?,
            Decision {
                projected: live.usage,
                status: Warning,
                hold_warning: true,
                action: ReportOnly,
            }
        );
        live.usage.purges = 50;
        let decision = check(live, Inspect)?;
        assert_eq!(decision.status, QuotaReached);
        assert_eq!(decision.action, ReportOnly);
        assert!(decision.hold_warning);
        Ok(())
    }

    #[test]
    fn holds_refuse_expired_purges_before_and_after_the_cap() -> Result<(), Error> {
        for folder in [Deletions, Purges, Versions, DiscoveryHolds, SubstrateHolds] {
            for (litigation, discovery) in
                [(true, false), (false, true), (true, true), (false, false)]
            {
                if !litigation && !discovery && !matches!(folder, DiscoveryHolds | SubstrateHolds) {
                    continue;
                }
                let target = Target {
                    folder,
                    discovery_hold: Some(discovery),
                    ..TARGET
                };
                for bytes in [10, 80, 100, 101] {
                    let mut live = Snapshot {
                        litigation_hold: Some(litigation),
                        usage: Usage::default(),
                        ..SNAPSHOT
                    };
                    *folder_bytes(&mut live.usage, folder) = bytes;
                    let decision = check(live, purge(target))?;
                    assert_eq!(decision.action, RefuseHeldPurge);
                    assert_eq!(decision.projected, live.usage);
                    assert_eq!(decision.hold_warning, bytes >= 80);
                }
            }
        }
        Ok(())
    }

    #[test]
    fn full_store_never_trades_a_held_original_for_a_copy() -> Result<(), Error> {
        let mut live = SNAPSHOT;
        live.litigation_hold = Some(true);
        live.usage.versions = 70;
        let decision = check(live, Add(TARGET))?;
        assert_eq!(decision.action, RefuseCopy);
        assert!(decision.hold_warning);
        assert_eq!(check(live, purge(TARGET))?.action, RefuseHeldPurge);
        Ok(())
    }

    #[test]
    fn rejects_negative_timestamps_but_accepts_the_epoch() {
        let at_epoch = Purge {
            target: TARGET,
            deleted_at: 0,
        };
        for op in [Inspect, Add(TARGET), at_epoch] {
            assert_eq!(
                evaluate(MAILBOX, POLICY, SNAPSHOT, op, -1),
                Err(Error::InvalidTimestamp)
            );
            assert!(evaluate(MAILBOX, POLICY, SNAPSHOT, op, 0).is_ok());
        }
        let before_epoch = Purge {
            target: TARGET,
            deleted_at: -1,
        };
        assert_eq!(check(SNAPSHOT, before_epoch), Err(Error::InvalidTimestamp));
    }

    #[test]
    fn reclamation_requires_expiry_and_never_gives_advance_credit() -> Result<(), Error> {
        let mut live = SNAPSHOT;
        live.usage.versions = 70;
        let op = purge(TARGET);
        assert_eq!(
            evaluate(MAILBOX, POLICY, live, op, 89),
            Err(Error::InvalidTimestamp)
        );
        assert_eq!(
            evaluate(MAILBOX, POLICY, live, op, 99)?.action,
            RefuseRetentionPurge
        );
        let decision = check(live, op)?;
        assert_eq!(decision.action, PurgeEligible);
        assert_eq!(decision.status, QuotaReached);
        assert_eq!(decision.projected, live.usage);
        assert!(!decision.hold_warning);
        let distant = Purge {
            target: TARGET,
            deleted_at: i64::MAX - 1,
        };
        assert_eq!(
            evaluate(MAILBOX, POLICY, live, distant, i64::MAX)?.action,
            RefuseRetentionPurge
        );
        Ok(())
    }

    #[test]
    fn missing_hold_evidence_and_impossible_sizes_fail_closed() {
        let unknown = Snapshot {
            litigation_hold: None,
            ..SNAPSHOT
        };
        let held = Snapshot {
            litigation_hold: Some(true),
            ..SNAPSHOT
        };
        let unresolved = Target {
            discovery_hold: None,
            ..TARGET
        };
        let empty = Target { bytes: 0, ..TARGET };
        for op in [Inspect, Add(TARGET), purge(TARGET)] {
            assert_eq!(check(unknown, op), Err(Error::UnknownHold));
        }
        for op in [Add(unresolved), purge(unresolved)] {
            assert_eq!(check(held, op), Err(Error::UnknownHold));
        }
        for op in [
            Add(empty),
            purge(empty),
            purge(Target {
                bytes: 11,
                ..TARGET
            }),
        ] {
            assert_eq!(check(held, op), Err(Error::InvalidSize));
        }
    }

    #[test]
    fn rejects_overflow_in_folder_projection_or_shared_total() -> Result<(), Error> {
        let mut live = SNAPSHOT;
        live.usage = Usage {
            deletions: u64::MAX,
            ..Usage::default()
        };
        assert_eq!(check(live, Inspect)?.status, QuotaReached);
        assert_eq!(check(live, Add(TARGET)), Err(Error::UsageOverflow));
        assert_eq!(
            check(
                live,
                Add(Target {
                    folder: Versions,
                    ..TARGET
                })
            ),
            Err(Error::UsageOverflow)
        );
        live.usage.discovery_holds = 1;
        assert_eq!(check(live, Inspect), Err(Error::UsageOverflow));
        assert_eq!(check(live, purge(TARGET)), Err(Error::UsageOverflow));
        Ok(())
    }

    #[test]
    fn validates_policy_before_inspection_or_hold_refusal() {
        let held = Snapshot {
            litigation_hold: Some(true),
            ..SNAPSHOT
        };
        for (warning_bytes, quota_bytes, retention_seconds) in [
            (0, 100, 10),
            (80, 0, 10),
            (101, 100, 10),
            (100, 100, 10),
            (80, 100, 0),
        ] {
            let policy = Policy {
                mailbox: MAILBOX,
                warning_bytes,
                quota_bytes,
                retention_seconds,
            };
            for op in [Inspect, Add(TARGET), purge(TARGET)] {
                assert_eq!(
                    evaluate(MAILBOX, policy, held, op, 100),
                    Err(Error::InvalidPolicy)
                );
            }
        }
    }

    #[test]
    fn every_input_must_belong_to_the_authorized_tenant_and_mailbox() {
        for mailbox in [
            Mailbox {
                tenant_id: 13,
                ..MAILBOX
            },
            Mailbox {
                mailbox_id: 36,
                ..MAILBOX
            },
        ] {
            let policy = Policy { mailbox, ..POLICY };
            let live = Snapshot {
                mailbox,
                ..SNAPSHOT
            };
            let target = Target { mailbox, ..TARGET };
            assert_eq!(
                evaluate(MAILBOX, policy, SNAPSHOT, Inspect, 100),
                Err(Error::InvalidScope)
            );
            assert_eq!(check(live, Inspect), Err(Error::InvalidScope));
            for op in [Add(target), purge(target)] {
                assert_eq!(check(SNAPSHOT, op), Err(Error::InvalidScope));
                assert_eq!(
                    evaluate(MAILBOX, policy, live, op, 100),
                    Err(Error::InvalidScope)
                );
            }
        }
        for mailbox in [
            Mailbox {
                tenant_id: 0,
                ..MAILBOX
            },
            Mailbox {
                mailbox_id: -1,
                ..MAILBOX
            },
        ] {
            let policy = Policy { mailbox, ..POLICY };
            let live = Snapshot {
                mailbox,
                ..SNAPSHOT
            };
            assert_eq!(
                evaluate(mailbox, policy, live, Inspect, 100),
                Err(Error::InvalidScope)
            );
        }
    }
}
