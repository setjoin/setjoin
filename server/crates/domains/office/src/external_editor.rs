//! P05 verifies an isolated provider round trip and plans session exits.
//! No callback, receipt or disposition grants authority to write a Drive version.
#![forbid(unsafe_code)]

use std::time::SystemTime;

use setjoin_contracts::ids::{ActorId, Digest, Generation, NodeId, SpaceId, VersionId};
use sha2::{Digest as _, Sha256};

pub mod channel;

/// Same upper bound as WOPI PutFile. A provider may have a lower limit.
pub const MAX_FILE_BYTES: u64 = 200 << 20;

// Match office_provider_configure and office_wopi_lock_apply. Bound bytes
// before scanning UTF-8 and hash the original lock without normalization.
fn valid_provider(id: &str) -> bool {
    (2..=64).contains(&id.len())
        && id.starts_with(|c: char| c.is_ascii_lowercase())
        && id
            .bytes()
            .all(|b| matches!(b, b'a'..=b'z' | b'0'..=b'9' | b'.' | b'_' | b'-'))
}

pub(super) fn valid_lock(bytes: &[u8]) -> bool {
    (1..=16_384).contains(&bytes.len())
        && std::str::from_utf8(bytes).is_ok_and(|value| {
            value.chars().count() <= 4096
                && value.bytes().all(|b| b == b'\t' || !b.is_ascii_control())
        })
}

fn valid_generation(generation: Generation) -> bool {
    generation.0 != 0 && i64::try_from(generation.0).is_ok()
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Environment {
    IsolatedQualification,
    Production,
}

/// The host pins these independently of the provider before opening the file.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Binding<'a> {
    pub provider: &'a str,
    pub generation: Generation,
    pub actor: ActorId,
    pub space: SpaceId,
    pub node: NodeId,
    pub version: VersionId,
    pub lock_id: [u8; 16],
    pub lock_sha256: Digest,
    pub lock_expires_at: SystemTime,
    pub save_as_allowed: bool,
    pub max_bytes: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Action {
    Open,
    Save,
    SaveAs,
    Close,
}

/// Provider claims and the exact opaque lock bytes seen on the wire.
pub struct Callback<'a> {
    pub action: Action,
    pub binding: Binding<'a>,
    pub lock: &'a [u8],
    pub size: u64,
}

/// Trusted host observations at each callback. Measure the file independently
/// of the claimed size and resolve the current Drive head each time.
pub struct Observation<'a> {
    pub at: SystemTime,
    pub head: VersionId,
    pub measured_size: u64,
    pub callback: Callback<'a>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Refusal {
    IsolationRequired,
    CallbackOrder,
    ProviderMismatch,
    IdentityMismatch,
    StaleVersion,
    LockMismatch,
    LockDigestMismatch,
    LockExpiryMismatch,
    ExpiredLock,
    SaveAsPolicyMismatch,
    SaveAsDenied,
    SizePolicyMismatch,
    SizeOutOfBounds,
    SizeMismatch,
    QualificationExpired,
}

impl Binding<'_> {
    /// Check a single callback as it arrives. This checks parity only. The
    /// complete ordered sequence is required to issue isolated evidence.
    pub fn verify_callback(&self, observation: &Observation<'_>) -> Result<(), Refusal> {
        let callback = &observation.callback;
        let seen = callback.binding;
        if !valid_provider(self.provider)
            || !valid_generation(self.generation)
            || seen.provider != self.provider
            || seen.generation != self.generation
        {
            return Err(Refusal::ProviderMismatch);
        }
        if seen.actor != self.actor || seen.space != self.space || seen.node != self.node {
            return Err(Refusal::IdentityMismatch);
        }
        if seen.version != self.version || observation.head != self.version {
            return Err(Refusal::StaleVersion);
        }
        if self.lock_id == [0; 16] || seen.lock_id != self.lock_id || !valid_lock(callback.lock) {
            return Err(Refusal::LockMismatch);
        }
        if seen.lock_sha256 != self.lock_sha256
            || Digest(Sha256::digest(callback.lock).into()) != self.lock_sha256
        {
            return Err(Refusal::LockDigestMismatch);
        }
        if seen.lock_expires_at != self.lock_expires_at {
            return Err(Refusal::LockExpiryMismatch);
        }
        if observation.at >= self.lock_expires_at {
            return Err(Refusal::ExpiredLock);
        }
        if seen.save_as_allowed != self.save_as_allowed {
            return Err(Refusal::SaveAsPolicyMismatch);
        }
        if callback.action == Action::SaveAs && !self.save_as_allowed {
            return Err(Refusal::SaveAsDenied);
        }
        if !(1..=MAX_FILE_BYTES).contains(&self.max_bytes) || seen.max_bytes != self.max_bytes {
            return Err(Refusal::SizePolicyMismatch);
        }
        if !(1..=self.max_bytes).contains(&observation.measured_size) {
            return Err(Refusal::SizeOutOfBounds);
        }
        if callback.size != observation.measured_size {
            return Err(Refusal::SizeMismatch);
        }
        Ok(())
    }
}

/// Sealed evidence for this probe only. Never a launch, save or activation receipt.
#[derive(Debug)]
pub struct QualificationReceipt<'a> {
    binding: Binding<'a>,
    completed_at: SystemTime,
    expires_at: SystemTime,
}

impl<'a> QualificationReceipt<'a> {
    /// Only an isolated verifier can recover the binding from this evidence.
    pub fn verify_for(
        &self,
        environment: Environment,
        now: SystemTime,
    ) -> Result<Binding<'a>, Refusal> {
        if environment != Environment::IsolatedQualification {
            return Err(Refusal::IsolationRequired);
        }
        if now < self.completed_at || now >= self.expires_at {
            return Err(Refusal::QualificationExpired);
        }
        Ok(self.binding)
    }
}

/// Verify one isolated open, proposed save and close against the same base.
/// The host supplies the environment and evidence deadline. No save is committed.
pub fn qualify<'a>(
    environment: Environment,
    pin: Binding<'a>,
    [open, save, close]: [Observation<'_>; 3],
    expires_at: SystemTime,
) -> Result<QualificationReceipt<'a>, Refusal> {
    if environment != Environment::IsolatedQualification {
        return Err(Refusal::IsolationRequired);
    }
    if open.callback.action != Action::Open
        || !matches!(save.callback.action, Action::Save | Action::SaveAs)
        || close.callback.action != Action::Close
        || open.at > save.at
        || save.at > close.at
    {
        return Err(Refusal::CallbackOrder);
    }
    for observation in [&open, &save, &close] {
        pin.verify_callback(observation)?;
    }
    if close.measured_size != save.measured_size {
        return Err(Refusal::SizeMismatch);
    }
    if close.at >= expires_at {
        return Err(Refusal::QualificationExpired);
    }
    Ok(QualificationReceipt {
        binding: pin,
        completed_at: close.at,
        expires_at,
    })
}

/// Fresh, independently authorized facts for one provider revision. Supply
/// None for absent or revoked qualification and false for unknown health.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ProviderState {
    pub admin_enabled: bool,
    pub qualified_until: Option<SystemTime>,
    pub healthy: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Access {
    Write,
    ReadOnly,
    Revoked,
}

#[must_use]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Disposition {
    Continue,
    FlushAndClose,
    ForceReadOnly,
    Evict,
}

impl ProviderState {
    /// Check for every new session. Never persist this result as admin intent.
    #[must_use]
    pub fn effective_enabled(&self, now: SystemTime) -> bool {
        self.admin_enabled && self.qualified_until.is_some_and(|end| now < end) && self.healthy
    }

    /// Recheck access before flushing. Loss of access takes precedence even
    /// when the provider is healthy or a graceful exit is already in progress.
    pub fn active_session(&self, now: SystemTime, access: Access) -> Disposition {
        Disposition::decide(self.effective_enabled(now), access)
    }
}

impl Disposition {
    fn decide(enabled: bool, access: Access) -> Self {
        match access {
            Access::Revoked => Disposition::Evict,
            Access::ReadOnly => Disposition::ForceReadOnly,
            Access::Write if enabled => Disposition::Continue,
            Access::Write => Disposition::FlushAndClose,
        }
    }
}

#[cfg(test)]
#[path = "external_editor/external_editor_tests.rs"]
mod tests;
