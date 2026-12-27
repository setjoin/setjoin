//! F14 Stage A. Preview one subject's rights using a fresh, authorized
//! management snapshot. The host supplies grants and version facts separately
//! from the selection. Recheck both under lock before acting. No I/O, grant
//! consumption, disposal receipts or claims about downloaded plaintext.
#![forbid(unsafe_code)]

use crate::git_blob_gc_plan::BlobDigest;
use crate::sync_restore_history::Protection;
use setjoin_authz::principals::AdminPrincipal;
use setjoin_contracts::ids::{ActorId, Generation, NodeId, SpaceId, VersionId};
use std::collections::BTreeSet;

pub const MAX_EXPORT_ITEMS: usize = 256;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Scope {
    pub tenant_id: i64,
    pub domain_id: i64,
    pub space: SpaceId,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Target {
    pub scope: Scope,
    pub file: NodeId,
    pub version: VersionId,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Principal {
    pub actor: ActorId,
    pub generation: Generation,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Action {
    Trash,
    Prune,
    Restore,
    Export,
    Dispose,
}

/// An exact subject permission after live ACL and policy checks. Both export
/// variants require a fresh governed grant for this original.
#[derive(Clone, Copy)]
pub enum Permission {
    Denied,
    Granted(Action),
    /// Explicit investigation access to a preserved original, independent
    /// of the subject's ordinary recovery window.
    InvestigationExport,
}

/// Presence attests to the reviewer's right to inspect this exact subject
/// and target. Never synthesize a grant when review access is missing.
#[derive(Clone, Copy)]
pub struct Grant {
    pub reviewer: Principal,
    pub subject: Principal,
    pub target: Target,
    pub permission: Permission,
    pub expires_at_secs: u64,
}

/// Eligibility includes the reducer's rank, branch, lock and dependency
/// checks. Recovery deadlines are exclusive, positive Unix seconds.
#[derive(Clone, Copy)]
pub enum State {
    Current,
    History {
        prune_eligible: bool,
        restore_until_secs: Option<u64>,
    },
    Trash {
        restore_until_secs: u64,
    },
    AdminTrash {
        restore_until_secs: u64,
        cleanup_eligible: bool,
    },
}

#[derive(Clone, Copy)]
pub struct Version {
    pub target: Target,
    pub state: State,
    pub sha256: BlobDigest,
    /// Aggregate all applicable holds, including every referencing channel.
    /// Unknown protection or pending WORM evidence must be None.
    pub protection: Option<Protection>,
}

#[derive(Clone, Copy)]
pub struct Item {
    pub requested: Target,
    pub version: Version,
    pub grant: Grant,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Outcome {
    Denied,
    Ineligible,
    Protected,
    TrashKeepVersions,
    TrashKeepProtected,
    PruneRevision,
    RestorePreservingSource,
    ExportOriginal,
    /// Logical release of this version only. Other versions and shared
    /// storage may survive. Only committed cleanup can attest to removal.
    ReleaseRevision,
}

/// Allowlisted preview metadata. Never include digests, paths, case details,
/// grant material or file contents in audit output.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[must_use]
pub struct Decision {
    pub reviewer: ActorId,
    pub subject: ActorId,
    pub target: Target,
    pub action: Action,
    pub outcome: Outcome,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    OutOfScope,
    ExpiredGrant,
    InvalidDeadline,
    UnverifiedProtection,
    InvalidBatch,
    ExportDenied,
    GovernanceGap,
}

pub struct Review {
    scope: Scope,
    reviewer: Principal,
    subject: Principal,
}

impl Review {
    /// Resolve deployment scope and subject from trusted host context.
    /// drive.view admits review only. Each item still needs its own grant.
    pub fn new(admin: &AdminPrincipal, scope: Scope, subject: Principal) -> Result<Self, Error> {
        let proof = admin
            .require_permission("drive.view")
            .map_err(|_| Error::OutOfScope)?;
        let reviewer = Principal {
            actor: proof.actor(),
            generation: proof.generation(),
        };
        Self::bind(scope, proof.enforced_domain_scope(), reviewer, subject)
    }

    fn bind(
        scope: Scope,
        domain: Option<i64>,
        reviewer: Principal,
        subject: Principal,
    ) -> Result<Self, Error> {
        if scope.tenant_id <= 0
            || scope.domain_id <= 0
            || domain.is_some_and(|id| id != scope.domain_id)
            || reviewer.generation.0 == 0
            || subject.generation.0 == 0
            || (reviewer.actor == subject.actor && reviewer.generation != subject.generation)
        {
            return Err(Error::OutOfScope);
        }
        Ok(Self {
            scope,
            reviewer,
            subject,
        })
    }

    pub fn assess(&self, item: &Item, action: Action, now_secs: u64) -> Result<Decision, Error> {
        let grant = item.grant;
        let version = item.version;
        if item.requested.scope != self.scope
            || item.requested != version.target
            || item.requested != grant.target
            || grant.reviewer != self.reviewer
            || grant.subject != self.subject
        {
            return Err(Error::OutOfScope);
        }
        if now_secs >= grant.expires_at_secs {
            return Err(Error::ExpiredGrant);
        }
        let protection = version.protection.ok_or(Error::UnverifiedProtection)?;
        if version.state.recovery_deadline() == Some(0) || protection.worm_until_secs == Some(0) {
            return Err(Error::InvalidDeadline);
        }
        let retained = protection
            .verified_retention(version.sha256, now_secs)
            .map_err(|_| Error::UnverifiedProtection)?;
        let outcome = match grant.permission {
            Permission::InvestigationExport if action == Action::Export => Outcome::ExportOriginal,
            Permission::Granted(allowed) if allowed == action => {
                version
                    .state
                    .preview(action, retained, protection.legal_hold, now_secs)
            }
            _ => Outcome::Denied,
        };
        Ok(Decision {
            reviewer: self.reviewer.actor,
            subject: self.subject.actor,
            target: item.requested,
            action,
            outcome,
        })
    }

    /// Withhold the entire plan on any failure, including repeated versions.
    /// The reducer must still consume each one-use grant before streaming.
    pub fn plan_export(&self, items: &[Item], now_secs: u64) -> Result<Vec<Decision>, Error> {
        if items.is_empty() || items.len() > MAX_EXPORT_ITEMS {
            return Err(Error::InvalidBatch);
        }
        let mut seen = BTreeSet::new();
        let mut plan = Vec::with_capacity(items.len());
        for item in items {
            let decision = self.assess(item, Action::Export, now_secs)?;
            if decision.outcome != Outcome::ExportOriginal {
                return Err(Error::ExportDenied);
            }
            if !seen.insert(decision.target.version) {
                return Err(Error::InvalidBatch);
            }
            plan.push(decision);
        }
        Ok(plan)
    }
}

impl State {
    fn recovery_deadline(self) -> Option<u64> {
        match self {
            Self::Current => None,
            Self::History {
                restore_until_secs, ..
            } => restore_until_secs,
            Self::Trash { restore_until_secs }
            | Self::AdminTrash {
                restore_until_secs, ..
            } => Some(restore_until_secs),
        }
    }

    fn preview(self, action: Action, retained: bool, held: bool, now_secs: u64) -> Outcome {
        use Action::*;
        use Outcome::*;
        let expired = self.recovery_deadline().is_some_and(|end| now_secs >= end);
        match (action, self) {
            (Trash, Self::Current) if retained => TrashKeepProtected,
            (Trash, Self::Current) => TrashKeepVersions,
            (Prune | Dispose, _) if retained => Protected,
            (
                Prune,
                Self::History {
                    prune_eligible: true,
                    ..
                },
            ) => PruneRevision,
            (
                Dispose,
                Self::AdminTrash {
                    cleanup_eligible: true,
                    ..
                },
            ) if expired => ReleaseRevision,
            (Restore, Self::Current) => Ineligible,
            (Restore, _) if !expired => RestorePreservingSource,
            (Export, _) if held => Denied,
            (Export, Self::AdminTrash { .. }) => Denied,
            (Export, _) if !expired => ExportOriginal,
            _ => Ineligible,
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Requirement {
    Retention,
    InvestigationHold,
    GovernedExport,
    Disposition,
    Audit,
    Unsupported,
}

/// Supply the complete source inventory, including unsupported obligations.
/// For the same immutable revision, independently attest only categories
/// whose source rules are fully covered. Partial or pending evidence is a gap.
pub struct Governance<'a> {
    pub scope: Scope,
    pub inventory_id: u64,
    pub requirements: &'a [Requirement],
}

impl Review {
    /// Check this space's governance prerequisite only. No retirement authority.
    pub fn verify_retirement(
        &self,
        source: Governance<'_>,
        verified: Governance<'_>,
    ) -> Result<(), Error> {
        if source.scope != self.scope
            || verified.scope != self.scope
            || source.inventory_id == 0
            || source.inventory_id != verified.inventory_id
        {
            return Err(Error::OutOfScope);
        }
        let required = source.checked_set()?;
        if !required.is_subset(&verified.checked_set()?) {
            return Err(Error::GovernanceGap);
        }
        Ok(())
    }
}

impl Governance<'_> {
    fn checked_set(&self) -> Result<BTreeSet<Requirement>, Error> {
        const MAX_REQUIREMENTS: usize = 5;
        if self.requirements.is_empty() || self.requirements.len() > MAX_REQUIREMENTS {
            return Err(Error::GovernanceGap);
        }
        let mut set = BTreeSet::new();
        for &requirement in self.requirements {
            if requirement == Requirement::Unsupported || !set.insert(requirement) {
                return Err(Error::GovernanceGap);
            }
        }
        Ok(set)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use Action::*;
    use Error::*;
    use Outcome::*;

    const NOW: u64 = 100;
    const HISTORY: State = State::History {
        prune_eligible: true,
        restore_until_secs: None,
    };
    const EXPIRED: State = State::AdminTrash {
        restore_until_secs: NOW,
        cleanup_eligible: true,
    };
    const CLEAR: Protection = Protection {
        delete_protected: false,
        legal_hold: false,
        worm_until_secs: None,
        strong_reference: None,
    };
    const HELD: Protection = Protection {
        legal_hold: true,
        strong_reference: Some([7; 32]),
        ..CLEAR
    };

    fn review() -> Review {
        let scope = Scope {
            tenant_id: 1,
            domain_id: 2,
            space: SpaceId::new(3).unwrap(),
        };
        let reviewer = Principal {
            actor: ActorId::new(4).unwrap(),
            generation: Generation(5),
        };
        let subject = Principal {
            actor: ActorId::new(6).unwrap(),
            generation: Generation(7),
        };
        Review::bind(scope, Some(2), reviewer, subject).unwrap()
    }

    fn item(id: i64, state: State, action: Action) -> Item {
        let review = review();
        let target = Target {
            scope: review.scope,
            file: NodeId::new(8).unwrap(),
            version: VersionId::new(id).unwrap(),
        };
        Item {
            requested: target,
            version: Version {
                target,
                state,
                sha256: [7; 32],
                protection: Some(CLEAR),
            },
            grant: Grant {
                target,
                reviewer: review.reviewer,
                subject: review.subject,
                permission: Permission::Granted(action),
                expires_at_secs: 200,
            },
        }
    }

    fn preview(state: State, action: Action, protection: Protection) -> Outcome {
        let mut input = item(9, state, action);
        input.version.protection = Some(protection);
        review().assess(&input, action, NOW).unwrap().outcome
    }

    #[test]
    fn trash_prune_and_post_grace_release_have_distinct_consequences() {
        assert_eq!(preview(State::Current, Trash, CLEAR), TrashKeepVersions);
        assert_eq!(preview(State::Current, Trash, HELD), TrashKeepProtected);
        assert_eq!(preview(State::Current, Prune, CLEAR), Ineligible);
        assert_eq!(preview(HISTORY, Prune, CLEAR), PruneRevision);
        assert_eq!(preview(HISTORY, Dispose, CLEAR), Ineligible);
        assert_eq!(preview(EXPIRED, Dispose, CLEAR), ReleaseRevision);
        for state in [
            State::Trash {
                restore_until_secs: NOW,
            },
            State::History {
                prune_eligible: false,
                restore_until_secs: None,
            },
            State::AdminTrash {
                restore_until_secs: NOW,
                cleanup_eligible: false,
            },
            State::AdminTrash {
                restore_until_secs: 101,
                cleanup_eligible: true,
            },
        ] {
            assert_eq!(preview(state, Dispose, CLEAR), Ineligible);
            assert_eq!(preview(state, Prune, CLEAR), Ineligible);
        }
    }

    #[test]
    fn independent_protections_survive_tag_removal_and_worm_expiry() {
        let expired = Protection {
            worm_until_secs: Some(NOW),
            ..CLEAR
        };
        for protection in [
            HELD,
            Protection {
                delete_protected: true,
                legal_hold: false,
                ..HELD
            },
            Protection {
                worm_until_secs: Some(101),
                legal_hold: false,
                ..HELD
            },
            Protection {
                worm_until_secs: Some(NOW),
                ..HELD
            },
        ] {
            assert_eq!(preview(HISTORY, Prune, protection), Protected);
            assert_eq!(preview(EXPIRED, Dispose, protection), Protected);
            assert_eq!(
                preview(HISTORY, Restore, protection),
                RestorePreservingSource
            );
            assert_eq!(preview(EXPIRED, Restore, protection), Ineligible);
        }
        assert_eq!(preview(HISTORY, Prune, expired), PruneRevision);
        let trash = State::Trash {
            restore_until_secs: 101,
        };
        assert_eq!(preview(trash, Restore, HELD), RestorePreservingSource);
        let old = State::History {
            prune_eligible: true,
            restore_until_secs: Some(NOW),
        };
        assert_eq!(preview(old, Restore, HELD), Ineligible);
    }

    #[test]
    fn missing_deadlines_cannot_authorize_disposal() {
        let invalid = State::AdminTrash {
            restore_until_secs: 0,
            cleanup_eligible: true,
        };
        let mut input = item(9, invalid, Dispose);
        assert_eq!(review().assess(&input, Dispose, NOW), Err(InvalidDeadline));
        input.version.state = EXPIRED;
        input.version.protection = Some(Protection {
            worm_until_secs: Some(0),
            ..CLEAR
        });
        assert_eq!(review().assess(&input, Dispose, NOW), Err(InvalidDeadline));
    }

    #[test]
    fn unknown_protection_and_broken_references_block_all_actions() {
        for protection in [
            None,
            Some(Protection {
                strong_reference: None,
                ..HELD
            }),
            Some(Protection {
                strong_reference: Some([8; 32]),
                ..HELD
            }),
        ] {
            for action in [Trash, Restore, Export, Prune, Dispose] {
                let mut input = item(9, HISTORY, action);
                input.version.protection = protection;
                assert_eq!(
                    review().assess(&input, action, NOW),
                    Err(UnverifiedProtection)
                );
            }
        }
    }

    #[test]
    fn no_permission_inheritance_or_sensitive_audit_fields() {
        let review = review();
        let mut input = item(9, HISTORY, Restore);
        input.version.protection = Some(HELD);
        let expected = Decision {
            reviewer: review.reviewer.actor,
            subject: review.subject.actor,
            target: input.requested,
            action: Restore,
            outcome: RestorePreservingSource,
        };
        assert_eq!(review.assess(&input, Restore, NOW), Ok(expected));
        for action in [Export, Dispose, Prune, Trash] {
            assert_eq!(review.assess(&input, action, NOW).unwrap().outcome, Denied);
        }
        input.grant.permission = Permission::Denied;
        assert_eq!(review.assess(&input, Restore, NOW).unwrap().outcome, Denied);
    }

    #[test]
    fn every_export_needs_its_own_live_grant_even_for_identical_bytes() {
        let review = review();
        let first = item(9, State::Current, Export);
        let mut second = item(10, HISTORY, Export);
        second.version.protection = Some(HELD);
        assert_eq!(review.plan_export(&[first, second], NOW), Err(ExportDenied));
        second.grant.permission = Permission::InvestigationExport;
        let plan = review.plan_export(&[first, second], NOW).unwrap();
        assert_eq!(
            plan.iter().map(|d| d.target).collect::<Vec<_>>(),
            [first.requested, second.requested]
        );
        assert!(plan.iter().all(|d| d.outcome == ExportOriginal));
        assert_eq!(
            review.assess(&second, Dispose, NOW).unwrap().outcome,
            Denied
        );
        second.grant.expires_at_secs = NOW;
        assert_eq!(review.plan_export(&[first, second], NOW), Err(ExpiredGrant));
        second.grant = first.grant;
        assert_eq!(review.plan_export(&[first, second], NOW), Err(OutOfScope));
        second.grant.target = second.requested;
        second.grant.permission = Permission::Denied;
        assert_eq!(review.plan_export(&[first, second], NOW), Err(ExportDenied));
        assert_eq!(preview(EXPIRED, Export, CLEAR), Denied);
    }

    #[test]
    fn batch_bounds_and_duplicates_are_checked_before_returning_any_plan() {
        let review = review();
        let one = item(9, HISTORY, Export);
        assert_eq!(review.plan_export(&[], NOW), Err(InvalidBatch));
        assert_eq!(review.plan_export(&[one, one], NOW), Err(InvalidBatch));
        let mut batch: Vec<_> = (1..=MAX_EXPORT_ITEMS)
            .map(|id| item(i64::try_from(id).unwrap(), HISTORY, Export))
            .collect();
        assert_eq!(
            review.plan_export(&batch, NOW).unwrap().len(),
            MAX_EXPORT_ITEMS
        );
        batch.push(item(999, HISTORY, Export));
        assert_eq!(review.plan_export(&batch, NOW), Err(InvalidBatch));
    }

    #[test]
    fn review_binds_domain_actors_generations_and_all_target_coordinates() {
        let review = review();
        let scope = review.scope;
        let reviewer = review.reviewer;
        let subject = review.subject;
        for invalid in [
            Principal {
                generation: Generation(0),
                ..subject
            },
            Principal {
                actor: reviewer.actor,
                ..subject
            },
        ] {
            assert_eq!(
                Review::bind(scope, None, reviewer, invalid).err(),
                Some(OutOfScope)
            );
        }
        assert_eq!(
            Review::bind(scope, Some(3), reviewer, subject).err(),
            Some(OutOfScope)
        );
        for invalid in [
            Scope {
                tenant_id: 0,
                ..scope
            },
            Scope {
                domain_id: -1,
                ..scope
            },
        ] {
            assert_eq!(
                Review::bind(invalid, None, reviewer, subject).err(),
                Some(OutOfScope)
            );
        }
        let mut input = item(9, HISTORY, Export);
        for other in [
            Scope {
                tenant_id: 2,
                ..scope
            },
            Scope {
                domain_id: 3,
                ..scope
            },
            Scope {
                space: SpaceId::new(4).unwrap(),
                ..scope
            },
        ] {
            input.requested.scope = other;
            input.grant.target = input.requested;
            input.version.target = input.requested;
            assert_eq!(review.plan_export(&[input], NOW), Err(OutOfScope));
        }
        let original = item(9, HISTORY, Export);
        for target in [
            Target {
                file: NodeId::new(99).unwrap(),
                ..original.requested
            },
            item(10, HISTORY, Export).requested,
        ] {
            let mut input = original;
            input.version.target = target;
            assert_eq!(review.plan_export(&[input], NOW), Err(OutOfScope));
            input.grant.target = target;
            assert_eq!(review.plan_export(&[input], NOW), Err(OutOfScope));
        }
        for other in [
            Principal {
                generation: Generation(8),
                ..subject
            },
            reviewer,
        ] {
            let mut input = original;
            input.grant.subject = other;
            assert_eq!(review.plan_export(&[input], NOW), Err(OutOfScope));
        }
        let mut input = original;
        input.grant.reviewer.generation = Generation(6);
        assert_eq!(review.plan_export(&[input], NOW), Err(OutOfScope));
    }

    #[test]
    fn retirement_requires_complete_verified_coverage_of_the_same_inventory() {
        use Requirement::*;
        fn evidence(requirements: &[Requirement]) -> Governance<'_> {
            Governance {
                scope: review().scope,
                inventory_id: 7,
                requirements,
            }
        }
        let review = review();
        let all = &[
            Retention,
            InvestigationHold,
            GovernedExport,
            Disposition,
            Audit,
        ];
        assert_eq!(
            review.verify_retirement(evidence(all), evidence(all)),
            Ok(())
        );
        let partial = &[Retention, GovernedExport, Disposition, Audit];
        assert_eq!(
            review.verify_retirement(evidence(all), evidence(partial)),
            Err(GovernanceGap)
        );
        for invalid in [
            &[][..],
            &[Unsupported],
            &[Retention, Retention],
            &[Audit; 6],
        ] {
            assert_eq!(
                review.verify_retirement(evidence(invalid), evidence(all)),
                Err(GovernanceGap)
            );
            assert_eq!(
                review.verify_retirement(evidence(all), evidence(invalid)),
                Err(GovernanceGap)
            );
        }
        let mut other = evidence(all);
        other.inventory_id = 8;
        assert_eq!(
            review.verify_retirement(evidence(all), other),
            Err(OutOfScope)
        );
        let mut other = evidence(all);
        other.scope.tenant_id = 2;
        assert_eq!(
            review.verify_retirement(evidence(all), other),
            Err(OutOfScope)
        );
    }
}
