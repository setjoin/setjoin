//! F06 (#1117) in-memory restore and delete transitions. The caller supplies
//! authoritative object history and a fresh target check, then persists the
//! entire successful transition before accepting events on reconnect.

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ObjectId {
    pub account_id: String,
    pub space_id: String,
    pub object_id: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ObjectState {
    pub id: ObjectId,
    /// Space-relative Drive path, including the filename.
    pub path: String,
    pub trashed: bool,
    /// Persist even when a trash restore leaves the head version unchanged.
    pub restore_epoch: u64,
    /// Immutable content references by version. The largest key is the head.
    pub versions: BTreeMap<u64, String>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Permission {
    /// ACL revision observed when these rights were checked.
    pub revision: u64,
    pub can_write: bool,
    pub can_restore: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RestoreSource {
    Trash,
    History,
}

/// Captured at explicit user approval. Never refresh these fields on retry.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RestoreConfirmation {
    pub id: ObjectId,
    pub target_path: String,
    pub source: RestoreSource,
    pub source_version: u64,
    pub source_sha256: String,
    pub head_version: u64,
    pub restore_epoch: u64,
    pub permission: Permission,
}

/// Independent, live observations for this object at the proposed destination.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LiveTarget {
    pub id: ObjectId,
    pub path: String,
    pub permission: Permission,
    /// Another object occupies this path under the space's naming rules.
    pub name_collision: bool,
    pub retention_active: bool,
    pub legal_hold: bool,
}

/// Record both bases when the delete originates. Delivery time has no bearing
/// on whether the author observed the latest restore.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeleteEvent {
    pub id: ObjectId,
    pub base_version: u64,
    pub base_restore_epoch: u64,
}

/// Callers can localize each refusal without parsing display strings.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RestoreError {
    AccountMismatch,
    SpaceMismatch,
    ObjectMismatch,
    InvalidTargetPath,
    TargetPathChanged,
    NameCollision,
    RetentionActive,
    LegalHold,
    PermissionChanged,
    StaleHead,
    StaleConfirmation,
    InvalidSource,
    MissingSnapshot,
    MissingDigest,
    CorruptDigest,
    StaleDelete,
    CounterExhausted,
}

impl ObjectId {
    fn check(&self, other: &Self) -> Result<(), RestoreError> {
        if self.account_id.trim().is_empty() || self.account_id != other.account_id {
            return Err(RestoreError::AccountMismatch);
        }
        if self.space_id.trim().is_empty() || self.space_id != other.space_id {
            return Err(RestoreError::SpaceMismatch);
        }
        if self.object_id.trim().is_empty() || self.object_id != other.object_id {
            return Err(RestoreError::ObjectMismatch);
        }
        Ok(())
    }
}

impl ObjectState {
    fn head(&self) -> Result<u64, RestoreError> {
        self.versions
            .last_key_value()
            .map(|(&version, _)| version)
            .ok_or(RestoreError::MissingSnapshot)
    }

    /// Verify the selected bytes against both the history and the confirmation.
    /// Returns the resulting head. Every refusal leaves the object unchanged.
    pub fn restore(
        &mut self,
        confirmed: &RestoreConfirmation,
        live: &LiveTarget,
        snapshot: &[u8],
    ) -> Result<u64, RestoreError> {
        self.id.check(&confirmed.id)?;
        self.id.check(&live.id)?;
        if !live.permission.can_write
            || !live.permission.can_restore
            || live.permission != confirmed.permission
        {
            return Err(RestoreError::PermissionChanged);
        }
        if live.path != confirmed.target_path
            || (confirmed.source == RestoreSource::History && live.path != self.path)
        {
            return Err(RestoreError::TargetPathChanged);
        }
        if live.path.contains('\\')
            || live.path.chars().any(char::is_control)
            || live
                .path
                .split('/')
                .any(|part| matches!(part.trim(), "" | "." | ".."))
        {
            return Err(RestoreError::InvalidTargetPath);
        }
        if live.legal_hold {
            return Err(RestoreError::LegalHold);
        }
        if live.retention_active {
            return Err(RestoreError::RetentionActive);
        }
        if live.name_collision {
            return Err(RestoreError::NameCollision);
        }
        let head = self.head()?;
        if head != confirmed.head_version {
            return Err(RestoreError::StaleHead);
        }
        if self.restore_epoch != confirmed.restore_epoch {
            return Err(RestoreError::StaleConfirmation);
        }
        let next_head = match confirmed.source {
            RestoreSource::Trash if self.trashed && confirmed.source_version == head => head,
            RestoreSource::History if !self.trashed && confirmed.source_version < head => {
                head.checked_add(1).ok_or(RestoreError::CounterExhausted)?
            }
            _ => return Err(RestoreError::InvalidSource),
        };
        let next_epoch = self
            .restore_epoch
            .checked_add(1)
            .ok_or(RestoreError::CounterExhausted)?;
        let digest = self
            .versions
            .get(&confirmed.source_version)
            .ok_or(RestoreError::MissingSnapshot)?;
        if digest.is_empty() || confirmed.source_sha256.is_empty() {
            return Err(RestoreError::MissingDigest);
        }
        if digest != &confirmed.source_sha256 || *digest != hex::encode(Sha256::digest(snapshot)) {
            return Err(RestoreError::CorruptDigest);
        }

        if confirmed.source == RestoreSource::History {
            self.versions.insert(next_head, digest.clone());
        }
        self.path.clone_from(&live.path);
        self.trashed = false;
        self.restore_epoch = next_epoch;
        Ok(next_head)
    }

    /// Apply an authorized delete only to the exact incarnation it observed.
    /// Unknown future bases also require reconciliation before replay.
    pub fn apply_delete(&mut self, event: &DeleteEvent) -> Result<(), RestoreError> {
        self.id.check(&event.id)?;
        if self.trashed
            || event.base_restore_epoch != self.restore_epoch
            || event.base_version != self.head()?
        {
            return Err(RestoreError::StaleDelete);
        }
        self.trashed = true;
        Ok(())
    }
}
