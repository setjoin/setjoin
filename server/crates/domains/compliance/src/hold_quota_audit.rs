//! In-memory Recoverable Items audit for one version. Compare consecutive
//! trusted snapshots, never a proposed release against a live hold. Recheck
//! under the writer's lock. Only audit records are intended for logging.
#![forbid(unsafe_code)]

pub use crate::compliance_lit_hold_quota_guard::{Binding, State};
use serde::Serialize;
use setjoin_contracts::ids::{Generation, VersionId};

#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Target {
    pub binding: Binding,
    /// Server-owned version identity within the mailbox generation.
    pub version_id: VersionId,
}

/// Effective protections for this exact version, including matching queries.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
pub struct Protections {
    pub litigation_hold: bool,
    pub in_place_hold: bool,
    pub worm: bool,
    pub delete_protected_version: bool,
}

impl Protections {
    fn active(self) -> bool {
        self.litigation_hold || self.in_place_hold || self.worm || self.delete_protected_version
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
pub enum Protection {
    LitigationHold,
    InPlaceHold,
    Worm,
    DeleteProtectedVersion,
}

/// Logical bytes counted once per folder, plus outstanding reservations.
/// Never credit an uncommitted purge or charge an internal move twice.
#[derive(Clone, Copy)]
pub struct Usage {
    pub deletions: u64,
    pub versions: u64,
    pub purges: u64,
    pub discovery_holds: u64,
    pub substrate_holds: u64,
    pub reserved_bytes: u64,
}

#[derive(Clone, Copy)]
pub struct Thresholds {
    pub warning: u64,
    pub prohibit_send: u64,
    pub prohibit_send_receive: u64,
}

/// All evidence must come from the same scoped read. Supply None for a
/// missing or partial snapshot, including unresolved In-Place membership.
#[derive(Clone, Copy)]
pub struct Snapshot {
    pub target: Target,
    pub state: State,
    pub protections: Protections,
    pub usage: Usage,
    pub thresholds: Thresholds,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Operation {
    Observe,
    Purge,
}

/// Inclusive limits in increasing order of severity.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd, Serialize)]
pub enum Threshold {
    Warning,
    ProhibitSend,
    ProhibitSendReceive,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Quota {
    pub total_bytes: u64,
    pub highest: Option<Threshold>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
pub enum Error {
    Forbidden,
    Unavailable,
    InvalidThresholdOrder,
    UsageOverflow,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
pub enum Refusal {
    Protected(Protections),
    Invalid(Error),
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Purge {
    NotRequested,
    Eligible,
    Refused(Refusal),
}

/// Closed vocabulary. No identifiers, free text, message data or byte counts.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
pub enum AuditRecord {
    HoldChanged {
        protection: Protection,
        /// Effective state after the change.
        active: bool,
    },
    ThresholdBreached(Threshold),
    PurgeRefused(Refusal),
}

#[must_use = "check purge eligibility and persist the scoped audit records"]
pub struct Evaluation {
    pub purge: Purge,
    pub quota: Result<Quota, Error>,
    pub audit: Vec<AuditRecord>,
}

impl Snapshot {
    fn quota(&self) -> Result<Quota, Error> {
        let limits = self.thresholds;
        if limits.warning > limits.prohibit_send
            || limits.prohibit_send > limits.prohibit_send_receive
        {
            return Err(Error::InvalidThresholdOrder);
        }
        let usage = self.usage;
        let total_bytes = [
            usage.deletions,
            usage.versions,
            usage.purges,
            usage.discovery_holds,
            usage.substrate_holds,
            usage.reserved_bytes,
        ]
        .into_iter()
        .try_fold(0_u64, u64::checked_add)
        .ok_or(Error::UsageOverflow)?;
        let highest = if total_bytes >= limits.prohibit_send_receive {
            Some(Threshold::ProhibitSendReceive)
        } else if total_bytes >= limits.prohibit_send {
            Some(Threshold::ProhibitSend)
        } else if total_bytes >= limits.warning {
            Some(Threshold::Warning)
        } else {
            None
        };
        Ok(Quota {
            total_bytes,
            highest,
        })
    }
}

fn record_changes(before: Protections, now: Protections, audit: &mut Vec<AuditRecord>) {
    use Protection::*;

    for (protection, was_active, active) in [
        (LitigationHold, before.litigation_hold, now.litigation_hold),
        (InPlaceHold, before.in_place_hold, now.in_place_hold),
        (Worm, before.worm, now.worm),
        (
            DeleteProtectedVersion,
            before.delete_protected_version,
            now.delete_protected_version,
        ),
    ] {
        if was_active != active {
            audit.push(AuditRecord::HoldChanged { protection, active });
        }
    }
}

fn record_breaches(
    before: &Snapshot,
    current: &Snapshot,
    audit: &mut Vec<AuditRecord>,
) -> Result<Quota, Error> {
    let previous = before.quota()?;
    let now = current.quota()?;
    for threshold in [
        Threshold::Warning,
        Threshold::ProhibitSend,
        Threshold::ProhibitSendReceive,
    ] {
        if previous.highest < Some(threshold) && now.highest >= Some(threshold) {
            audit.push(AuditRecord::ThresholdBreached(threshold));
        }
    }
    Ok(now)
}

fn check_scope<'a>(
    authorized: Option<Target>,
    before: Option<&'a Snapshot>,
    current: Option<&'a Snapshot>,
) -> Result<(&'a Snapshot, &'a Snapshot), Error> {
    let target = authorized.ok_or(Error::Forbidden)?;
    if target.binding.tenant_id <= 0 || target.binding.generation == Generation(0) {
        return Err(Error::Forbidden);
    }
    if before.is_some_and(|s| s.target != target) || current.is_some_and(|s| s.target != target) {
        return Err(Error::Forbidden);
    }
    let before = before.ok_or(Error::Unavailable)?;
    let current = current.ok_or(Error::Unavailable)?;
    if before.state != State::Active || current.state != State::Active {
        return Err(Error::Unavailable);
    }
    Ok((before, current))
}

/// Supply the independently authenticated target for this operation. For a
/// purge without a transition, pass the same locked snapshot twice. Each
/// upward crossing is recorded, including ties and policy reductions.
/// Quota pressure never releases a hold or grants deletion authority.
pub fn evaluate(
    authorized: Option<Target>,
    before: Option<&Snapshot>,
    current: Option<&Snapshot>,
    operation: Operation,
) -> Evaluation {
    let mut audit = Vec::new();
    let (protected, quota) = match check_scope(authorized, before, current) {
        Err(error) => (None, Err(error)),
        Ok((before, current)) => {
            let holds = current.protections;
            record_changes(before.protections, holds, &mut audit);
            let quota = record_breaches(before, current, &mut audit);
            (holds.active().then_some(holds), quota)
        }
    };

    // Keep every confirmed veto even if the byte accounting also failed.
    let purge = match (operation, protected, quota) {
        (Operation::Observe, _, _) => Purge::NotRequested,
        (Operation::Purge, Some(holds), _) => Purge::Refused(Refusal::Protected(holds)),
        (Operation::Purge, None, Err(error)) => Purge::Refused(Refusal::Invalid(error)),
        (Operation::Purge, None, Ok(_)) => Purge::Eligible,
    };
    if let Purge::Refused(reason) = purge {
        audit.push(AuditRecord::PurgeRefused(reason));
    }
    Evaluation {
        purge,
        quota,
        audit,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use setjoin_contracts::ids::MailboxId;
    use AuditRecord::{HoldChanged, PurgeRefused, ThresholdBreached};
    use Protection::*;
    use Threshold::*;

    fn protections(mask: u8) -> Protections {
        Protections {
            litigation_hold: mask & 1 != 0,
            in_place_hold: mask & 2 != 0,
            worm: mask & 4 != 0,
            delete_protected_version: mask & 8 != 0,
        }
    }

    fn snapshot(bytes: u64) -> Snapshot {
        Snapshot {
            target: Target {
                binding: Binding {
                    tenant_id: 101,
                    mailbox_id: MailboxId::new(202).unwrap(),
                    generation: Generation(303),
                },
                version_id: VersionId::new(404).unwrap(),
            },
            state: State::Active,
            protections: protections(0),
            usage: Usage {
                deletions: bytes,
                versions: 0,
                purges: 0,
                discovery_holds: 0,
                substrate_holds: 0,
                reserved_bytes: 0,
            },
            thresholds: Thresholds {
                warning: 10,
                prohibit_send: 20,
                prohibit_send_receive: 30,
            },
        }
    }

    fn purge(before: &Snapshot, now: &Snapshot) -> Evaluation {
        evaluate(
            Some(before.target),
            Some(before),
            Some(now),
            Operation::Purge,
        )
    }

    fn assert_invalid(result: Evaluation, error: Error) {
        let reason = Refusal::Invalid(error);
        assert_eq!(result.purge, Purge::Refused(reason));
        assert_eq!(result.quota, Err(error));
        assert_eq!(result.audit, [PurgeRefused(reason)]);
    }

    #[test]
    fn every_combination_preserves_all_vetoes_even_at_capacity() {
        for mask in 0..16 {
            for bytes in [0, 30, u64::MAX] {
                let mut live = snapshot(bytes);
                live.protections = protections(mask);
                let result = purge(&live, &live);
                if mask == 0 {
                    assert_eq!(result.purge, Purge::Eligible);
                    assert!(result.audit.is_empty());
                } else {
                    let reason = Refusal::Protected(live.protections);
                    assert_eq!(result.purge, Purge::Refused(reason));
                    assert_eq!(result.audit, [PurgeRefused(reason)]);
                }
            }
        }
    }

    #[test]
    fn each_change_is_audited_even_when_the_effective_veto_does_not_change() {
        let mut before = snapshot(5);
        before.protections = protections(5);
        let mut now = snapshot(5);
        now.protections = protections(10);
        let result = purge(&before, &now);
        let reason = Refusal::Protected(now.protections);
        assert_eq!(result.purge, Purge::Refused(reason));
        assert_eq!(
            result.audit,
            [
                HoldChanged {
                    protection: LitigationHold,
                    active: false,
                },
                HoldChanged {
                    protection: InPlaceHold,
                    active: true,
                },
                HoldChanged {
                    protection: Worm,
                    active: false,
                },
                HoldChanged {
                    protection: DeleteProtectedVersion,
                    active: true,
                },
                PurgeRefused(reason),
            ]
        );

        let clear = snapshot(5);
        let released = purge(&now, &clear);
        assert_eq!(released.purge, Purge::Eligible);
        assert_eq!(
            released.audit,
            [
                HoldChanged {
                    protection: InPlaceHold,
                    active: false,
                },
                HoldChanged {
                    protection: DeleteProtectedVersion,
                    active: false,
                },
            ]
        );
    }

    #[test]
    fn inclusive_thresholds_record_only_new_breaches() {
        let mut before = snapshot(0);
        for (bytes, highest, crossed) in [
            (9, None, false),
            (10, Some(Warning), true),
            (19, Some(Warning), false),
            (20, Some(ProhibitSend), true),
            (29, Some(ProhibitSend), false),
            (30, Some(ProhibitSendReceive), true),
            (31, Some(ProhibitSendReceive), false),
            (10, Some(Warning), false),
            (20, Some(ProhibitSend), true),
        ] {
            let now = snapshot(bytes);
            let result = purge(&before, &now);
            assert_eq!(
                result.quota,
                Ok(Quota {
                    total_bytes: bytes,
                    highest,
                })
            );
            if crossed {
                assert_eq!(result.audit, [ThresholdBreached(highest.unwrap())]);
            } else {
                assert!(result.audit.is_empty());
            }
            before = now;
        }
    }

    #[test]
    fn all_folders_and_reservations_count_once_without_a_purge_attempt() {
        let before = snapshot(0);
        let mut now = before;
        now.usage = Usage {
            deletions: 1,
            versions: 2,
            purges: 4,
            discovery_holds: 8,
            substrate_holds: 16,
            reserved_bytes: 32,
        };
        now.protections = protections(4);
        let result = evaluate(
            Some(now.target),
            Some(&before),
            Some(&now),
            Operation::Observe,
        );
        assert_eq!(result.purge, Purge::NotRequested);
        assert_eq!(
            result.quota,
            Ok(Quota {
                total_bytes: 63,
                highest: Some(ProhibitSendReceive),
            })
        );
        assert_eq!(
            result.audit,
            [
                HoldChanged {
                    protection: Worm,
                    active: true,
                },
                ThresholdBreached(Warning),
                ThresholdBreached(ProhibitSend),
                ThresholdBreached(ProhibitSendReceive),
            ]
        );
    }

    #[test]
    fn lowering_all_limits_to_zero_applies_the_strictest_tie() {
        let before = snapshot(0);
        let mut now = before;
        now.thresholds = Thresholds {
            warning: 0,
            prohibit_send: 0,
            prohibit_send_receive: 0,
        };
        let result = purge(&before, &now);
        assert_eq!(result.quota.unwrap().highest, Some(ProhibitSendReceive));
        assert_eq!(
            result.audit,
            [
                ThresholdBreached(Warning),
                ThresholdBreached(ProhibitSend),
                ThresholdBreached(ProhibitSendReceive),
            ]
        );
    }

    #[test]
    fn either_inverted_pair_invalidates_either_snapshot() {
        let valid = snapshot(31);
        for middle in [9, 31] {
            let mut invalid = valid;
            invalid.thresholds.prohibit_send = middle;
            assert_invalid(purge(&valid, &invalid), Error::InvalidThresholdOrder);
            assert_invalid(purge(&invalid, &valid), Error::InvalidThresholdOrder);
        }
    }

    #[test]
    fn exact_maximum_is_distinct_from_folder_or_reservation_overflow() {
        let before = snapshot(0);
        let mut max = snapshot(u64::MAX - 1);
        max.usage.reserved_bytes = 1;
        let result = purge(&before, &max);
        assert_eq!(result.purge, Purge::Eligible);
        assert_eq!(result.quota.unwrap().total_bytes, u64::MAX);

        let mut overflow = snapshot(u64::MAX);
        overflow.usage.versions = 1;
        assert_invalid(purge(&before, &overflow), Error::UsageOverflow);
        assert_invalid(purge(&overflow, &before), Error::UsageOverflow);
        max.usage.reserved_bytes = 2;
        assert_invalid(purge(&before, &max), Error::UsageOverflow);

        max.protections = protections(15);
        let held = purge(&before, &max);
        let reason = Refusal::Protected(max.protections);
        assert_eq!(held.quota, Err(Error::UsageOverflow));
        assert_eq!(held.purge, Purge::Refused(reason));
        assert_eq!(held.audit.len(), 5);
        assert_eq!(held.audit.last(), Some(&PurgeRefused(reason)));
    }

    #[test]
    fn scope_mismatch_hides_foreign_holds_and_usage_in_both_directions() {
        let local = snapshot(0);
        let mut tenant = local.target;
        tenant.binding.tenant_id = 102;
        let mut mailbox = local.target;
        mailbox.binding.mailbox_id = MailboxId::new(203).unwrap();
        let mut generation = local.target;
        generation.binding.generation = Generation(304);
        let mut version = local.target;
        version.version_id = VersionId::new(405).unwrap();
        for target in [tenant, mailbox, generation, version] {
            let mut foreign = snapshot(35);
            foreign.target = target;
            foreign.protections = protections(15);
            for (before, now) in [(&local, &foreign), (&foreign, &local), (&foreign, &foreign)] {
                let result = evaluate(
                    Some(local.target),
                    Some(before),
                    Some(now),
                    Operation::Purge,
                );
                assert_invalid(result, Error::Forbidden);
            }
        }
    }

    #[test]
    fn foreign_snapshot_takes_precedence_over_missing_snapshot() {
        let authorized = Some(snapshot(0).target);
        let mut foreign = snapshot(35);
        foreign.target.binding.tenant_id = 102;
        for (before, now) in [(Some(&foreign), None), (None, Some(&foreign))] {
            assert_invalid(
                evaluate(authorized, before, now, Operation::Purge),
                Error::Forbidden,
            );
        }
    }

    #[test]
    fn unauthorized_observation_exposes_no_events_or_quota() {
        let local = snapshot(0);
        let mut foreign = snapshot(31);
        foreign.target.binding.tenant_id = 102;
        foreign.protections = protections(15);
        let result = evaluate(
            Some(local.target),
            Some(&local),
            Some(&foreign),
            Operation::Observe,
        );
        assert_eq!(result.quota, Err(Error::Forbidden));
        assert_eq!(result.purge, Purge::NotRequested);
        assert!(result.audit.is_empty());
    }

    #[test]
    fn missing_invalid_and_revoked_state_cannot_clear_a_purge() {
        let live = snapshot(0);
        let target = Some(live.target);
        let present = Some(&live);
        for (grant, before, now, error) in [
            (None, present, present, Error::Forbidden),
            (target, None, present, Error::Unavailable),
            (target, present, None, Error::Unavailable),
        ] {
            assert_invalid(evaluate(grant, before, now, Operation::Purge), error);
        }
        let mut invalid = live;
        invalid.target.binding.tenant_id = 0;
        assert_invalid(purge(&invalid, &invalid), Error::Forbidden);
        invalid = live;
        invalid.target.binding.generation = Generation(0);
        assert_invalid(purge(&invalid, &invalid), Error::Forbidden);

        for state in [State::Revoked, State::Quarantined, State::Unavailable] {
            let inactive = Snapshot { state, ..live };
            assert_invalid(purge(&live, &inactive), Error::Unavailable);
            assert_invalid(purge(&inactive, &live), Error::Unavailable);
        }
    }

    #[test]
    fn serialized_audit_contains_only_categories_and_flags() {
        let before = snapshot(0);
        let mut now = snapshot(17);
        now.protections = protections(1);
        let result = purge(&before, &now);
        assert_eq!(
            serde_json::to_value(&result.audit).unwrap(),
            serde_json::json!([
                {"HoldChanged": {"protection": "LitigationHold", "active": true}},
                {"ThresholdBreached": "Warning"},
                {"PurgeRefused": {"Protected": {
                    "litigation_hold": true,
                    "in_place_hold": false,
                    "worm": false,
                    "delete_protected_version": false
                }}}
            ])
        );
        let mut other = before;
        other.target.binding.tenant_id = 999;
        other.target.binding.mailbox_id = MailboxId::new(888).unwrap();
        other.target.version_id = VersionId::new(777).unwrap();
        now.target = other.target;
        now.usage.deletions = 19;
        assert_eq!(result.audit, purge(&other, &now).audit);
    }
}
