//! Synthetic, per-root Drive diagnostics. The trusted host resolves grants and
//! owner sessions independently of telemetry. It supplies fresh observations
//! and serializes each accepted action with its effects. No I/O occurs here.

#![forbid(unsafe_code)]

pub use crate::conflict::Scope;
use std::num::NonZeroU64;
use thiserror::Error;
use uuid::Uuid;

/// Exact installation and root identity. Never derive this from a local path.
/// Keep account and space identifiers out of reports and debug output.
#[derive(Clone, PartialEq, Eq)]
pub struct Binding {
    pub server_id: Uuid,
    pub organization_id: Uuid,
    pub scope: Scope,
    pub device_id: Uuid,
    pub root_id: Uuid,
}

impl Binding {
    fn authorize(&self, other: &Self) -> Result<(), RecoveryError> {
        if self != other
            || self.server_id.is_nil()
            || self.organization_id.is_nil()
            || self.device_id.is_nil()
            || self.root_id.is_nil()
            || self.scope.account_id.trim().is_empty()
            || self.scope.space_id.trim().is_empty()
        {
            return Err(RecoveryError::OutOfScope);
        }
        Ok(())
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Access {
    Granted,
    AuthExpired,
    PolicyDenied,
    Revoked,
}

/// Host-normalized observations only. Never pass through OS or server messages.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RootCondition {
    Ready,
    NetworkUnavailable,
    CorruptIndex,
    MissingRoot,
    QuotaExceeded,
    DiskFull,
    PermanentError,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Fault {
    Revoked,
    PolicyDenied,
    AuthExpired,
    Network,
    Corrupt,
    MissingRoot,
    Quota,
    DiskFull,
    Permanent,
    Stalled,
}

#[derive(Clone)]
pub struct Snapshot {
    pub binding: Binding,
    pub access: Access,
    pub condition: RootCondition,
    pub observed_at_ms: u64,
    pub last_ack_ms: Option<u64>,
    /// Count from the change feed. Drive state tokens are opaque.
    pub changes_behind: u64,
    /// None means the local journal could not be inventoried.
    pub unsynced: Option<u64>,
    /// Elapsed time with outstanding work and no progress, even before first ack.
    pub idle_ms: u64,
    /// Host revision of the root binding, index and local work inventory.
    pub revision: u64,
}

/// The entire management projection for one authorized root.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Report {
    pub device_id: Uuid,
    pub root_id: Uuid,
    pub last_ack_ms: Option<u64>,
    pub changes_behind: u64,
    pub unsynced: Option<u64>,
    pub fault: Option<Fault>,
}

/// Host-resolved management rights, independent of the device's sync access.
pub struct ManagementScope<'a> {
    pub server_id: Uuid,
    pub organization_id: Uuid,
    pub managed_roots: &'a [Binding],
}

impl ManagementScope<'_> {
    /// Exclude unrelated observations before inspecting even their timestamps.
    /// Unknown and unauthorized devices both yield an empty list.
    pub fn reports_for_device(
        &self,
        device_id: Uuid,
        snapshots: &[Snapshot],
        stall_after_ms: NonZeroU64,
    ) -> Result<Vec<Report>, RecoveryError> {
        let mut reports = Vec::new();
        for snapshot in snapshots {
            let binding = &snapshot.binding;
            if binding.server_id != self.server_id
                || binding.organization_id != self.organization_id
                || binding.device_id != device_id
                || !self
                    .managed_roots
                    .iter()
                    .any(|grant| binding.authorize(grant).is_ok())
            {
                continue;
            }
            reports.push(Report {
                device_id,
                root_id: binding.root_id,
                last_ack_ms: snapshot.last_ack_ms,
                changes_behind: snapshot.changes_behind,
                unsynced: snapshot.unsynced,
                fault: snapshot.diagnose(stall_after_ms)?,
            });
        }
        reports.sort_by_key(|report| report.root_id);
        Ok(reports)
    }
}

impl Snapshot {
    fn validate_time(&self) -> Result<(), RecoveryError> {
        if self
            .last_ack_ms
            .is_some_and(|ack| ack > self.observed_at_ms)
        {
            return Err(RecoveryError::InvalidTime);
        }
        Ok(())
    }

    fn diagnose(&self, stall_after_ms: NonZeroU64) -> Result<Option<Fault>, RecoveryError> {
        self.validate_time()?;
        // Access overrides root errors. Explicit failures outrank inferred stalls.
        let fault = match self.access {
            Access::Revoked => Some(Fault::Revoked),
            Access::PolicyDenied => Some(Fault::PolicyDenied),
            Access::AuthExpired => Some(Fault::AuthExpired),
            Access::Granted => match self.condition {
                RootCondition::NetworkUnavailable => Some(Fault::Network),
                RootCondition::CorruptIndex => Some(Fault::Corrupt),
                RootCondition::MissingRoot => Some(Fault::MissingRoot),
                RootCondition::QuotaExceeded => Some(Fault::Quota),
                RootCondition::DiskFull => Some(Fault::DiskFull),
                RootCondition::PermanentError => Some(Fault::Permanent),
                RootCondition::Ready => {
                    let pending = self.changes_behind > 0 || self.unsynced.is_some_and(|n| n > 0);
                    (pending && self.idle_ms >= stall_after_ms.get()).then_some(Fault::Stalled)
                }
            },
        };
        Ok(fault)
    }

    fn require_retryable(&self) -> Result<(), RecoveryError> {
        match self.condition {
            RootCondition::Ready | RootCondition::NetworkUnavailable => Ok(()),
            _ => Err(RecoveryError::Reassess),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Error)]
pub enum RecoveryError {
    #[error("outside the authorized sync scope")]
    OutOfScope,
    #[error("invalid observation or acknowledgement time")]
    InvalidTime,
    #[error("action unavailable at this step")]
    WrongStep,
    #[error("access or root condition changed, diagnose again")]
    Reassess,
    #[error("local work must be preserved and accounted for")]
    Unsynced,
    #[error("the reviewed root revision changed")]
    StaleReview,
    #[error("waiting for a fresh acknowledgement and a clean inventory")]
    Unverified,
}

/// Localizable guidance. Cancel exits any open flow, leaving all work in
/// place and any quarantined index isolated. It never rolls back a retry.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Step {
    NoAction,
    Retry,
    Reauthenticate,
    ReviewPolicy,
    RequestEnrollment,
    RestoreQuota,
    FreeDiskSpace,
    RepairRoot,
    ContactSupport,
    QuarantineIndex,
    PreserveLocalWork,
    ConfirmMetadataReset,
    Verify,
    Complete,
    Cancelled,
}

impl Step {
    fn for_fault(fault: Option<Fault>) -> Self {
        match fault {
            None => Self::NoAction,
            Some(Fault::Network | Fault::Stalled) => Self::Retry,
            Some(Fault::AuthExpired) => Self::Reauthenticate,
            Some(Fault::PolicyDenied) => Self::ReviewPolicy,
            Some(Fault::Revoked) => Self::RequestEnrollment,
            Some(Fault::Quota) => Self::RestoreQuota,
            Some(Fault::DiskFull) => Self::FreeDiskSpace,
            Some(Fault::MissingRoot) => Self::RepairRoot,
            Some(Fault::Permanent) => Self::ContactSupport,
            Some(Fault::Corrupt) => Self::QuarantineIndex,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Action {
    /// Check the same account after sign-in, quota or disk remediation.
    Recheck,
    /// Request one sync attempt without dropping the outbound queue.
    Retry,
    /// Pause sync and isolate the suspect index. Retain the journal and files.
    QuarantineIndex,
    /// Explicit user approval to rebuild only derived metadata alongside the
    /// quarantined copy. Never delete working files, downloads or the journal.
    ConfirmMetadataReset,
    /// Confirm the same root has caught up after the requested operation.
    Verify,
    Cancel,
}

/// A single owner-driven attempt. The host must revalidate the live binding
/// and revision atomically at dispatch. A report grants no recovery authority.
pub struct Recovery {
    binding: Binding,
    step: Step,
    revision: u64,
    clean_at_start: bool,
    observed_at_ms: u64,
}

impl Recovery {
    pub fn start(
        owner: &Binding,
        snapshot: &Snapshot,
        stall_after_ms: NonZeroU64,
    ) -> Result<Self, RecoveryError> {
        snapshot.binding.authorize(owner)?;
        Ok(Self {
            binding: owner.clone(),
            step: Step::for_fault(snapshot.diagnose(stall_after_ms)?),
            revision: snapshot.revision,
            clean_at_start: snapshot.unsynced == Some(0),
            observed_at_ms: snapshot.observed_at_ms,
        })
    }

    pub fn step(&self) -> Step {
        self.step
    }

    /// A denial or stale review invalidates pending approval, even if an older
    /// snapshot is replayed. Never treat dispatch alone as proof of recovery.
    pub fn advance(
        &mut self,
        owner: &Binding,
        live: &Snapshot,
        action: Action,
    ) -> Result<Step, RecoveryError> {
        self.binding.authorize(owner)?;
        self.binding.authorize(&live.binding)?;
        if matches!(self.step, Step::NoAction | Step::Cancelled | Step::Complete) {
            return Err(RecoveryError::WrongStep);
        }
        if action == Action::Cancel {
            self.step = Step::Cancelled;
            return Ok(self.step);
        }
        live.validate_time()?;
        if live.observed_at_ms < self.observed_at_ms {
            return Err(RecoveryError::InvalidTime);
        }
        if matches!(live.access, Access::Revoked | Access::PolicyDenied) {
            self.step = if live.access == Access::Revoked {
                Step::RequestEnrollment
            } else {
                Step::ReviewPolicy
            };
            return Err(RecoveryError::Reassess);
        }
        if matches!(
            self.step,
            Step::QuarantineIndex | Step::ConfirmMetadataReset
        ) {
            if let Err(reason) = self.check_index(live) {
                self.step = Step::Cancelled;
                return Err(reason);
            }
            if self.step == Step::ConfirmMetadataReset && live.unsynced != Some(0) {
                self.step = Step::PreserveLocalWork;
                return Err(RecoveryError::Unsynced);
            }
        }
        if live.access != Access::Granted {
            return Err(RecoveryError::Reassess);
        }
        let next = match (self.step, action) {
            (Step::Reauthenticate | Step::RestoreQuota | Step::FreeDiskSpace, Action::Recheck) => {
                live.require_retryable()?;
                Step::Retry
            }
            (Step::Retry, Action::Retry) => {
                live.require_retryable()?;
                Step::Verify
            }
            (Step::QuarantineIndex, Action::QuarantineIndex) => {
                if self.clean_at_start && live.unsynced == Some(0) {
                    Step::ConfirmMetadataReset
                } else {
                    Step::PreserveLocalWork
                }
            }
            (Step::PreserveLocalWork, Action::ConfirmMetadataReset) => {
                return Err(RecoveryError::Unsynced);
            }
            (Step::ConfirmMetadataReset, Action::ConfirmMetadataReset) => Step::Verify,
            (Step::Verify, Action::Verify) => {
                if live.condition != RootCondition::Ready
                    || live.changes_behind != 0
                    || live.unsynced != Some(0)
                    || live
                        .last_ack_ms
                        .is_none_or(|ack| ack <= self.observed_at_ms)
                {
                    return Err(RecoveryError::Unverified);
                }
                Step::Complete
            }
            _ => return Err(RecoveryError::WrongStep),
        };
        self.observed_at_ms = live.observed_at_ms;
        self.step = next;
        Ok(next)
    }

    fn check_index(&self, live: &Snapshot) -> Result<(), RecoveryError> {
        if live.revision != self.revision {
            return Err(RecoveryError::StaleReview);
        }
        if live.access != Access::Granted || live.condition != RootCondition::CorruptIndex {
            return Err(RecoveryError::Reassess);
        }
        Ok(())
    }
}
