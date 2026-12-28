//! ARCH-042 preflight. The host supplies live authority, the registered source
//! and committed rehearsal records independently of operator input. Only the
//! object verifier can produce a VerifiedSet. Display labels grant no access.
#![forbid(unsafe_code)]

use crate::recovery::{self, Counts, ExpectedSet, VerifiedSet};
use jiff::{SignedDuration, Timestamp};
use std::fmt;

#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Scope {
    pub tenant_id: i64,
    pub owner_id: i64,
    pub generation: i64,
}

/// Authenticated actor and current ownership context. The host checks enabled,
/// unconfined global system.upgrade authority before setting the grant.
#[derive(Clone, Copy)]
pub struct Operator {
    pub actor_id: i64,
    pub scope: Scope,
    pub has_global_upgrade: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Denial {
    Forbidden,
    RegistrationMismatch,
    InvalidTime,
    StaleRecoveryPoint,
    InvalidRestoreProof,
    InvalidSnapshot,
    ProviderMismatch,
}

impl Operator {
    fn authorize(self, scope: Scope, now: Timestamp) -> Result<(), Denial> {
        if !self.has_global_upgrade
            || self.actor_id <= 0
            || scope.tenant_id <= 0
            || scope.owner_id <= 0
            || scope.generation <= 0
            || self.scope != scope
        {
            return Err(Denial::Forbidden);
        }
        if now.as_second() <= 0 {
            return Err(Denial::InvalidTime);
        }
        Ok(())
    }
}

/// Pair the current verified registration with the independently authenticated
/// application set. Unregistered digests are never eligible, even for display.
#[derive(Clone, Copy)]
pub struct RegisteredPoint<'a> {
    pub scope: Scope,
    pub expected: ExpectedSet<'a>,
    pub verified: &'a VerifiedSet,
}

/// Evidence from the isolated target and the source operator's proof record.
/// Use the observed PostgreSQL system identifiers, not database or schema names.
#[derive(Clone, Copy)]
pub struct RestoreProof<'a> {
    pub scope: Scope,
    pub proof_id: &'a str,
    pub recovery_set_id: &'a str,
    pub manifest_sha256: &'a str,
    pub target_id: &'a str,
    pub source_system_id: u64,
    pub target_system_id: u64,
    pub proved_at: Timestamp,
    pub restored_counts: &'a Counts,
    pub checks: RestoreChecks,
}

#[derive(Clone, Copy, Default)]
pub struct RestoreChecks {
    pub isolated: bool,
    pub production_endpoints_absent: bool,
    pub schema_and_ownership: bool,
    pub representative_ids: bool,
    pub mail_readable: bool,
    pub blob_hashes: bool,
    pub protected_config_decrypted: bool,
    pub login: bool,
    pub ready: bool,
}

impl RestoreChecks {
    fn passed(self) -> bool {
        self.isolated
            && self.production_endpoints_absent
            && self.schema_and_ownership
            && self.representative_ids
            && self.mail_readable
            && self.blob_hashes
            && self.protected_config_decrypted
            && self.login
            && self.ready
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ApplicationStatus {
    RecoveryPointCreated,
    RestoreProven,
    RestoreProofStale,
}

impl RegisteredPoint<'_> {
    fn check_registration(&self, operator: Operator, now: Timestamp) -> Result<(), Denial> {
        operator.authorize(self.scope, now)?;
        let envelope = self.verified.envelope();
        let m = &envelope.manifest;
        let expected = self.expected;
        if expected.recovery_set_id != m.recovery_set_id
            || expected.installation_id != m.installation_id
            || expected.timeline_id != m.timeline_id
            || expected.source_release_id != m.source_release_id
            || expected.schema_version != m.schema_version
            || expected.manifest_digest != Some(envelope.manifest_sha256.as_str())
        {
            return Err(Denial::RegistrationMismatch);
        }
        Ok(())
    }

    /// Recheck under the upgrade lock immediately before stopping services.
    /// Neither a proof nor a platform snapshot can replace or refresh the set.
    pub fn authorize_destructive_upgrade(
        &self,
        operator: Operator,
        now: Timestamp,
    ) -> Result<(), Denial> {
        self.check_registration(operator, now)?;
        self.verified
            .check_fresh(now)
            .map_err(|_| Denial::StaleRecoveryPoint)
    }

    /// Historical evidence only. Expiration affects upgrade eligibility
    /// independently of the 90-day rehearsal warning.
    pub fn status(
        &self,
        operator: Operator,
        proof: Option<&RestoreProof<'_>>,
        now: Timestamp,
    ) -> Result<ApplicationStatus, Denial> {
        self.check_registration(operator, now)?;
        let envelope = self.verified.envelope();
        let m = &envelope.manifest;
        let created = recovery::instant(&m.created_at).map_err(|_| Denial::InvalidTime)?;
        if created > now {
            return Err(Denial::InvalidTime);
        }
        let Some(proof) = proof else {
            return Ok(ApplicationStatus::RecoveryPointCreated);
        };
        if proof.scope != self.scope {
            return Err(Denial::Forbidden);
        }
        let counts = proof.restored_counts;
        if !recovery::uuid(proof.proof_id)
            || proof.recovery_set_id != m.recovery_set_id
            || !recovery::digest_shape(proof.manifest_sha256)
            || proof.manifest_sha256 != envelope.manifest_sha256
            || !recovery::stable(proof.target_id)
            || proof.target_id.eq_ignore_ascii_case(&m.installation_id)
            || proof.source_system_id == 0
            || proof.target_system_id == 0
            || proof.source_system_id == proof.target_system_id
            || proof.proved_at < created
            || proof.proved_at > now
            || counts.users != m.counts.users
            || counts.mailboxes != m.counts.mailboxes
            || counts.blobs != m.counts.blobs
            || counts.blob_bytes != m.counts.blob_bytes
            || !proof.checks.passed()
        {
            return Err(Denial::InvalidRestoreProof);
        }
        if now.duration_since(proof.proved_at) > SignedDuration::from_hours(90 * 24) {
            return Ok(ApplicationStatus::RestoreProofStale);
        }
        Ok(ApplicationStatus::RestoreProven)
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub struct PlatformSnapshot<'a> {
    pub scope: Scope,
    pub provider: &'a str,
    pub resource_id: &'a str,
    pub snapshot_id: &'a str,
    pub captured_at: Timestamp,
}

/// Trusted adapter for a scoped provider query. Return only independently
/// observed metadata. Absence or a failed query gives no verification.
pub trait SnapshotProvider {
    fn lookup(
        &self,
        scope: Scope,
        provider: &str,
        resource_id: &str,
        snapshot_id: &str,
    ) -> Option<PlatformSnapshot<'_>>;
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SnapshotStatus {
    OperatorAttestationOnly,
    ProviderVerified,
}

impl PlatformSnapshot<'_> {
    pub fn status(
        &self,
        operator: Operator,
        adapter: Option<&dyn SnapshotProvider>,
        now: Timestamp,
    ) -> Result<SnapshotStatus, Denial> {
        operator.authorize(self.scope, now)?;
        if !recovery::stable(self.provider)
            || !recovery::stable(self.resource_id)
            || !recovery::stable(self.snapshot_id)
            || self.captured_at.as_second() <= 0
            || self.captured_at > now
        {
            return Err(Denial::InvalidSnapshot);
        }
        match adapter.and_then(|a| {
            a.lookup(
                self.scope,
                self.provider,
                self.resource_id,
                self.snapshot_id,
            )
        }) {
            None => Ok(SnapshotStatus::OperatorAttestationOnly),
            Some(observed) if observed == *self => Ok(SnapshotStatus::ProviderVerified),
            Some(_) => Err(Denial::ProviderMismatch),
        }
    }
}

macro_rules! redacted_debug {
    ($name:ty) => {
        impl fmt::Debug for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str(concat!(stringify!($name), "([REDACTED])"))
            }
        }
    };
}

redacted_debug!(Scope);
redacted_debug!(Operator);
redacted_debug!(RegisteredPoint<'_>);
redacted_debug!(RestoreProof<'_>);
redacted_debug!(PlatformSnapshot<'_>);

#[cfg(test)]
mod tests;
