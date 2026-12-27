//! F16 in-memory diagnosis for one Drive sync root. The host resolves the
//! deployment, live grants and observations independently of request data.
//! Plans are guidance only. Recheck authority, revision and the upload queue
//! under the device lock before acting. No filesystem or network effects.
#![forbid(unsafe_code)]

use setjoin_authz::principals::{AdminPrincipal, UserPrincipal};
use setjoin_contracts::ids::{ActorId, Generation, SpaceId};

/// Device and root IDs are opaque, server-assigned identifiers, never paths.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct RootBinding {
    pub tenant_id: i64,
    pub domain_id: i64,
    pub owner: ActorId,
    pub space: SpaceId,
    pub device_id: u128,
    pub root_id: u128,
}

/// Current owner binding or exact management grant, including object scope.
/// A domain permission alone cannot establish reach over a root.
#[derive(Clone, Copy)]
pub struct RootGrant {
    pub actor: ActorId,
    pub generation: Generation,
    pub root: RootBinding,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SyncAccess {
    Granted,
    AuthExpired,
    PolicyDenied,
    Revoked,
}

/// Only normalized observations cross this boundary. Do not accept raw
/// diagnostics, filenames, credentials, file bytes or sync tokens.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Condition {
    Ready,
    NetworkUnavailable,
    NetworkTimeout,
    CorruptIndex,
    MissingRoot,
    QuotaExceeded,
    DiskFull,
    OtherFailure,
}

#[derive(Clone, Copy)]
pub struct Snapshot {
    pub root: RootBinding,
    pub access: SyncAccess,
    pub condition: Condition,
    pub observed_at_ms: u64,
    pub last_ack_ms: Option<u64>,
    pub changes_behind: u64,
    /// None means the outbound journal could not be inventoried.
    pub pending_uploads: Option<u64>,
    /// Changes when the binding, index contents or local inventory changes.
    /// Moving the unchanged index into quarantine preserves this revision.
    pub revision: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FailureClass {
    NetworkTransient,
    PolicyDenied,
    PermanentError,
}

/// Complete allowlist for management output, including debug formatting.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DiagnosticReport {
    pub device_id: u128,
    pub root_id: u128,
    pub last_ack_ms: Option<u64>,
    pub changes_behind: u64,
    pub pending_uploads: Option<u64>,
    pub failure: Option<FailureClass>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DiagnosisError {
    OutOfScope,
    InvalidTime,
    StaleReview,
    UnsafeRebuild,
}

#[derive(Clone, Copy)]
enum Viewer {
    Owner,
    Admin { domain_scope: Option<i64> },
}

/// Request-local access to one root. An admin report grants no recovery rights.
pub struct SyncScope {
    root: RootBinding,
    viewer: Viewer,
}

impl SyncScope {
    /// Use the host deployment ID separately from any admin domain restriction.
    /// Pass the sealed admin principal only for an explicit management read.
    pub fn new(
        user: &UserPrincipal,
        tenant_id: i64,
        grant: RootGrant,
        admin: Option<&AdminPrincipal>,
    ) -> Result<Self, DiagnosisError> {
        if user.is_guest() || user.impersonator().is_some() || user.agent_grant_id().is_some() {
            return Err(DiagnosisError::OutOfScope);
        }
        let viewer = match admin {
            None => Viewer::Owner,
            Some(admin) => {
                let proof = admin
                    .require_permission("drive.view")
                    .map_err(|_| DiagnosisError::OutOfScope)?;
                if proof.actor() != user.user() || proof.generation() != user.generation() {
                    return Err(DiagnosisError::OutOfScope);
                }
                Viewer::Admin {
                    domain_scope: proof.enforced_domain_scope(),
                }
            }
        };
        Self::bind(user.user(), user.generation(), tenant_id, grant, viewer)
    }

    fn bind(
        actor: ActorId,
        generation: Generation,
        tenant_id: i64,
        grant: RootGrant,
        viewer: Viewer,
    ) -> Result<Self, DiagnosisError> {
        let root = grant.root;
        if tenant_id <= 0
            || root.tenant_id != tenant_id
            || root.domain_id <= 0
            || root.device_id == 0
            || root.root_id == 0
            || grant.actor != actor
            || generation.0 == 0
            || grant.generation != generation
        {
            return Err(DiagnosisError::OutOfScope);
        }
        match viewer {
            Viewer::Owner if root.owner != actor => Err(DiagnosisError::OutOfScope),
            Viewer::Admin {
                domain_scope: Some(id),
            } if id != root.domain_id => Err(DiagnosisError::OutOfScope),
            _ => Ok(Self { root, viewer }),
        }
    }

    fn diagnose(
        &self,
        snapshot: &Snapshot,
    ) -> Result<(Option<FailureClass>, RecoveryPlan), DiagnosisError> {
        use FailureClass::{NetworkTransient, PermanentError, PolicyDenied};
        use RecoveryPlan::*;

        if self.root != snapshot.root {
            return Err(DiagnosisError::OutOfScope);
        }
        if snapshot
            .last_ack_ms
            .is_some_and(|ack| ack > snapshot.observed_at_ms)
        {
            return Err(DiagnosisError::InvalidTime);
        }
        // A denied device must never be advised to retry or repair its index.
        Ok(match snapshot.access {
            SyncAccess::AuthExpired => (Some(PolicyDenied), Reauthenticate),
            SyncAccess::Revoked => (Some(PolicyDenied), RequestEnrollment),
            SyncAccess::PolicyDenied => (Some(PolicyDenied), ReviewPolicy),
            SyncAccess::Granted => match snapshot.condition {
                Condition::Ready => (None, NoAction),
                Condition::NetworkUnavailable | Condition::NetworkTimeout => {
                    (Some(NetworkTransient), Retry)
                }
                Condition::CorruptIndex if snapshot.pending_uploads == Some(0) => {
                    (Some(PermanentError), QuarantineIndex)
                }
                Condition::CorruptIndex => (Some(PermanentError), PreserveLocalWork),
                Condition::MissingRoot => (Some(PermanentError), RepairRoot),
                Condition::QuotaExceeded => (Some(PermanentError), RestoreQuota),
                Condition::DiskFull => (Some(PermanentError), FreeDiskSpace),
                Condition::OtherFailure => (Some(PermanentError), ContactSupport),
            },
        })
    }

    pub fn build_report(&self, snapshot: &Snapshot) -> Result<DiagnosticReport, DiagnosisError> {
        let (failure, _) = self.diagnose(snapshot)?;
        Ok(DiagnosticReport {
            device_id: self.root.device_id,
            root_id: self.root.root_id,
            last_ack_ms: snapshot.last_ack_ms,
            changes_behind: snapshot.changes_behind,
            pending_uploads: snapshot.pending_uploads,
            failure,
        })
    }

    pub fn plan_recovery(&self, snapshot: &Snapshot) -> Result<RecoveryPlan, DiagnosisError> {
        if !matches!(self.viewer, Viewer::Owner) {
            return Err(DiagnosisError::OutOfScope);
        }
        let (_, plan) = self.diagnose(snapshot)?;
        Ok(plan)
    }

    /// Call only on explicit owner confirmation after quarantining the index.
    /// Both the reviewed and fresh inventories must be known clean. A change
    /// of access, fault, root or revision invalidates the review.
    pub fn confirm_metadata_rebuild(
        &self,
        reviewed: &Snapshot,
        live: &Snapshot,
    ) -> Result<RecoveryPlan, DiagnosisError> {
        let original = self.plan_recovery(reviewed)?;
        let current = self.plan_recovery(live)?;
        if live.observed_at_ms <= reviewed.observed_at_ms || live.revision != reviewed.revision {
            return Err(DiagnosisError::StaleReview);
        }
        if original != RecoveryPlan::QuarantineIndex || current != RecoveryPlan::QuarantineIndex {
            return Err(DiagnosisError::UnsafeRebuild);
        }
        Ok(RecoveryPlan::RebuildMetadata)
    }
}

/// Non-destructive advice for one root. No action clears the journal, deletes
/// working files or attempts to undo uploads already acknowledged by Drive.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RecoveryPlan {
    NoAction,
    Retry,
    Reauthenticate,
    ReviewPolicy,
    RequestEnrollment,
    RestoreQuota,
    FreeDiskSpace,
    RepairRoot,
    ContactSupport,
    PreserveLocalWork,
    QuarantineIndex,
    RebuildMetadata,
}

impl RecoveryPlan {
    pub fn impact(self) -> &'static str {
        match self {
            Self::NoAction => "Continue normal sync.",
            Self::Retry => "Retry once after backoff, retaining the outbound queue.",
            Self::Reauthenticate => "Pause sync and sign in to the same account.",
            Self::ReviewPolicy => "Keep sync blocked until the access policy allows it.",
            Self::RequestEnrollment => "Keep sync blocked and request device enrollment.",
            Self::RestoreQuota => "Pause uploads and request more storage.",
            Self::FreeDiskSpace => "Pause sync and make space outside the sync root.",
            Self::RepairRoot => "Pause sync and locate the original root without replacing it.",
            Self::ContactSupport => "Pause sync and share only the sanitized report with support.",
            Self::PreserveLocalWork => {
                "Pause sync and preserve local files and the upload journal before repair."
            }
            Self::QuarantineIndex => {
                "Pause sync and isolate the index for review. Keep files and the journal."
            }
            Self::RebuildMetadata => {
                "Rebuild only derived metadata beside the saved index. Verify a fresh acknowledgement."
            }
        }
    }

    pub fn rollback(self) -> &'static str {
        match self {
            Self::NoAction => "No changes to undo.",
            Self::Retry => "Stop further attempts and retain pending uploads and acknowledgements.",
            Self::QuarantineIndex => "Cancel repair and keep the index in quarantine with sync paused.",
            Self::RebuildMetadata => {
                "Pause sync and detach the new index. Retain the quarantined index, files and journal."
            }
            _ => "Cancel recovery and keep sync paused with local work intact.",
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use DiagnosisError::{InvalidTime, OutOfScope, StaleReview, UnsafeRebuild};
    use FailureClass::{NetworkTransient, PermanentError, PolicyDenied};
    use RecoveryPlan::*;

    fn sample() -> Snapshot {
        Snapshot {
            root: RootBinding {
                tenant_id: 11,
                domain_id: 22,
                owner: ActorId::new(33).unwrap(),
                space: SpaceId::new(44).unwrap(),
                device_id: 55,
                root_id: 66,
            },
            access: SyncAccess::Granted,
            condition: Condition::CorruptIndex,
            observed_at_ms: 100,
            last_ack_ms: Some(90),
            changes_behind: 7,
            pending_uploads: Some(0),
            revision: 8,
        }
    }

    fn grant() -> RootGrant {
        let root = sample().root;
        RootGrant {
            actor: root.owner,
            generation: Generation(1),
            root,
        }
    }

    fn owner() -> SyncScope {
        let g = grant();
        SyncScope::bind(g.actor, g.generation, g.root.tenant_id, g, Viewer::Owner).unwrap()
    }

    #[test]
    fn grant_must_match_actor_generation_tenant_and_role() {
        let g = grant();
        let other = ActorId::new(77).unwrap();
        let managed = RootGrant { actor: other, ..g };
        let restricted = Viewer::Admin {
            domain_scope: Some(99),
        };
        let global = Viewer::Admin { domain_scope: None };
        for (actor, generation, tenant, grant, viewer) in [
            (other, 1, 11, g, global),
            (g.actor, 2, 11, g, Viewer::Owner),
            (g.actor, 1, 12, g, Viewer::Owner),
            (other, 1, 12, managed, global),
            (other, 1, 11, managed, restricted),
            (other, 1, 11, managed, Viewer::Owner),
        ] {
            assert_eq!(
                SyncScope::bind(actor, Generation(generation), tenant, grant, viewer).err(),
                Some(OutOfScope)
            );
        }
        for root in [
            RootBinding {
                device_id: 0,
                ..g.root
            },
            RootBinding {
                root_id: 0,
                ..g.root
            },
            RootBinding {
                tenant_id: 0,
                ..g.root
            },
            RootBinding {
                domain_id: 0,
                ..g.root
            },
        ] {
            let invalid = RootGrant { root, ..g };
            assert_eq!(
                SyncScope::bind(g.actor, g.generation, root.tenant_id, invalid, global).err(),
                Some(OutOfScope)
            );
        }
    }

    #[test]
    fn admin_receives_only_allowlisted_fields_and_cannot_recover() -> Result<(), DiagnosisError> {
        let g = RootGrant {
            actor: ActorId::new(77).unwrap(),
            ..grant()
        };
        let viewer = Viewer::Admin {
            domain_scope: Some(22),
        };
        let scope = SyncScope::bind(g.actor, g.generation, 11, g, viewer)?;
        let s = sample();
        assert_eq!(
            scope.build_report(&s)?,
            DiagnosticReport {
                device_id: 55,
                root_id: 66,
                last_ack_ms: Some(90),
                changes_behind: 7,
                pending_uploads: Some(0),
                failure: Some(PermanentError),
            }
        );
        // No raw string fields exist. Even private identity and revision
        // changes cannot affect the report or its debug representation.
        let mut other = s;
        other.root.owner = ActorId::new(88).unwrap();
        other.root.space = SpaceId::new(99).unwrap();
        other.revision = u64::MAX;
        let other_grant = RootGrant {
            root: other.root,
            ..g
        };
        let second = SyncScope::bind(g.actor, g.generation, 11, other_grant, viewer)?;
        assert_eq!(scope.build_report(&s)?, second.build_report(&other)?);
        assert_eq!(scope.plan_recovery(&s), Err(OutOfScope));
        assert_eq!(scope.confirm_metadata_rebuild(&s, &s), Err(OutOfScope));
        Ok(())
    }

    #[test]
    fn exact_root_is_checked_before_telemetry_for_owners_and_admins() {
        let g = grant();
        let admin = Viewer::Admin { domain_scope: None };
        let scope = SyncScope::bind(g.actor, g.generation, 11, g, admin).unwrap();
        let mut s = sample();
        s.last_ack_ms = Some(101);
        assert_eq!(scope.build_report(&s), Err(InvalidTime));
        let root = s.root;
        for foreign in [
            RootBinding {
                tenant_id: 12,
                ..root
            },
            RootBinding {
                domain_id: 23,
                ..root
            },
            RootBinding {
                owner: ActorId::new(34).unwrap(),
                ..root
            },
            RootBinding {
                space: SpaceId::new(45).unwrap(),
                ..root
            },
            RootBinding {
                device_id: 56,
                ..root
            },
            RootBinding {
                root_id: 67,
                ..root
            },
        ] {
            s.root = foreign;
            assert_eq!(scope.build_report(&s), Err(OutOfScope));
            assert_eq!(owner().build_report(&s), Err(OutOfScope));
            assert_eq!(owner().plan_recovery(&s), Err(OutOfScope));
            assert_eq!(
                owner().confirm_metadata_rebuild(&sample(), &s),
                Err(OutOfScope)
            );
        }
    }

    #[test]
    fn only_known_network_faults_retry() -> Result<(), DiagnosisError> {
        use Condition::*;
        let scope = owner();
        for (condition, failure, plan) in [
            (Ready, None, NoAction),
            (NetworkUnavailable, Some(NetworkTransient), Retry),
            (NetworkTimeout, Some(NetworkTransient), Retry),
            (CorruptIndex, Some(PermanentError), QuarantineIndex),
            (MissingRoot, Some(PermanentError), RepairRoot),
            (QuotaExceeded, Some(PermanentError), RestoreQuota),
            (DiskFull, Some(PermanentError), FreeDiskSpace),
            (OtherFailure, Some(PermanentError), ContactSupport),
        ] {
            let s = Snapshot {
                condition,
                ..sample()
            };
            assert_eq!(scope.build_report(&s)?.failure, failure);
            assert_eq!(scope.plan_recovery(&s)?, plan);
            assert!(!plan.impact().is_empty());
            assert!(!plan.rollback().is_empty());
        }
        Ok(())
    }

    #[test]
    fn policy_overrides_network_and_corruption() -> Result<(), DiagnosisError> {
        let scope = owner();
        for (access, plan) in [
            (SyncAccess::AuthExpired, Reauthenticate),
            (SyncAccess::PolicyDenied, ReviewPolicy),
            (SyncAccess::Revoked, RequestEnrollment),
        ] {
            for condition in [Condition::NetworkTimeout, Condition::CorruptIndex] {
                let live = Snapshot {
                    access,
                    condition,
                    observed_at_ms: 101,
                    ..sample()
                };
                assert_eq!(scope.build_report(&live)?.failure, Some(PolicyDenied));
                assert_eq!(scope.plan_recovery(&live)?, plan);
                assert_eq!(
                    scope.confirm_metadata_rebuild(&sample(), &live),
                    Err(UnsafeRebuild)
                );
            }
        }
        Ok(())
    }

    #[test]
    fn pending_or_unknown_uploads_block_rebuild_at_either_observation() {
        let scope = owner();
        let reviewed = sample();
        let live = Snapshot {
            observed_at_ms: 101,
            ..reviewed
        };
        for pending_uploads in [Some(1), Some(u64::MAX), None] {
            let before = Snapshot {
                pending_uploads,
                ..reviewed
            };
            let after = Snapshot {
                pending_uploads,
                ..live
            };
            assert_eq!(scope.plan_recovery(&before), Ok(PreserveLocalWork));
            assert_eq!(
                scope.confirm_metadata_rebuild(&before, &live),
                Err(UnsafeRebuild)
            );
            assert_eq!(
                scope.confirm_metadata_rebuild(&reviewed, &after),
                Err(UnsafeRebuild)
            );
        }
    }

    #[test]
    fn rebuild_needs_fresh_confirmation_of_same_corrupt_revision() {
        let scope = owner();
        let reviewed = sample();
        let live = Snapshot {
            observed_at_ms: 101,
            ..reviewed
        };
        assert_eq!(scope.plan_recovery(&reviewed), Ok(QuarantineIndex));
        assert_eq!(
            scope.confirm_metadata_rebuild(&reviewed, &reviewed),
            Err(StaleReview)
        );
        let changed = Snapshot {
            revision: 9,
            ..live
        };
        assert_eq!(
            scope.confirm_metadata_rebuild(&reviewed, &changed),
            Err(StaleReview)
        );
        let repaired = Snapshot {
            condition: Condition::Ready,
            ..live
        };
        assert_eq!(
            scope.confirm_metadata_rebuild(&reviewed, &repaired),
            Err(UnsafeRebuild)
        );
        assert_eq!(
            scope.confirm_metadata_rebuild(&reviewed, &live),
            Ok(RebuildMetadata)
        );
        assert!(RebuildMetadata.impact().contains("only derived metadata"));
        assert!(RebuildMetadata.rollback().contains("quarantined index"));
    }
}
