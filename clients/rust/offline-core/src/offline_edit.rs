//! Stage B (#1110, #1065). One in-memory queue per authenticated owner generation.
//! The native host supplies fresh access independently of edits, delivers revocations
//! even when idle, and authenticates server snapshots. The server must enforce the
//! base digest and current rights atomically on every write, including retries.
//! This guard performs no persistence, network requests or conflict merges.

#![forbid(unsafe_code)]

use sha2::{Digest, Sha256};
use std::fmt;
use thiserror::Error;
use zeroize::{Zeroize, Zeroizing};

/// Pending and conflicting edits share a 16 MiB maximum payload budget.
pub const MAX_EDITS: usize = 64;
pub const MAX_EDIT_BYTES: usize = 256 * 1024;

#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Scope {
    pub tenant_id: i64,
    pub owner_id: i64,
    pub generation: i64,
}

impl fmt::Debug for Scope {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Scope([redacted])")
    }
}

/// Missing or uncertain permission is Denied. Only a confirmed revocation wipes data.
#[derive(Clone, Copy, Debug)]
pub enum Access {
    Granted(Scope),
    Denied(Scope),
    Revoked(Scope),
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Snapshot {
    pub scope: Scope,
    pub object_id: i64,
    pub sha256: [u8; 32],
}

impl fmt::Debug for Snapshot {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Snapshot([redacted])")
    }
}

impl Snapshot {
    fn validate(self, scope: Scope) -> Result<(), QueueError> {
        if self.scope != scope {
            return Err(QueueError::WrongScope);
        }
        if self.object_id <= 0 || self.sha256 == [0; 32] {
            return Err(QueueError::InvalidSnapshot);
        }
        Ok(())
    }
}

#[derive(Debug, Error, PartialEq, Eq)]
pub enum QueueError {
    #[error("invalid owner scope or generation")]
    InvalidScope,
    #[error("different owner scope or generation")]
    WrongScope,
    #[error("offline editing denied")]
    Denied,
    #[error("offline queue permanently revoked")]
    Revoked,
    #[error("invalid object or missing digest")]
    InvalidSnapshot,
    #[error("invalid edit ID, size or unchanged content")]
    InvalidEdit,
    #[error("edit ID already used or out of order")]
    StaleEdit,
    #[error("queue full, retain the original edit")]
    Full,
    #[error("edit is not the oldest outstanding edit for this object")]
    WrongEdit,
    #[error("no matching preserved conflict")]
    NotReviewed,
}

/// Borrowed from the queue. No owned copy or unguarded payload handle escapes.
pub struct QueuedEdit {
    pub edit_id: i64,
    pub base: Snapshot,
    pub local_sha256: [u8; 32],
    /// The first divergent server head stays pinned through retries.
    pub conflicting_sha256: Option<[u8; 32]>,
    payload: Zeroizing<Vec<u8>>,
}

impl QueuedEdit {
    pub fn payload(&self) -> &[u8] {
        &self.payload
    }
}

impl fmt::Debug for QueuedEdit {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("QueuedEdit([redacted])")
    }
}

impl Drop for QueuedEdit {
    fn drop(&mut self) {
        self.base.sha256.zeroize();
        self.local_sha256.zeroize();
        self.conflicting_sha256.zeroize();
    }
}

#[derive(Debug)]
pub enum Decision<'a> {
    /// The server must compare against this edit's original base before applying it.
    /// Reconcile again with the resulting authenticated head to retire the edit.
    WriteIfBaseMatches(&'a QueuedEdit),
    /// The server already has these exact bytes. No write is needed.
    AlreadyApplied,
    /// Do not upload. Both the local payload and divergent head are still queued.
    Conflict,
}

struct Active {
    scope: Scope,
    last_id: i64,
    edits: Vec<QueuedEdit>,
}

impl Active {
    // Preserve FIFO order per object without blocking unrelated objects on review.
    fn locate(&self, edit_id: i64, head: Snapshot) -> Result<usize, QueueError> {
        head.validate(self.scope)?;
        if edit_id <= 0 {
            return Err(QueueError::InvalidEdit);
        }
        self.edits
            .iter()
            .position(|edit| edit.base.object_id == head.object_id)
            .filter(|&i| self.edits[i].edit_id == edit_id)
            .ok_or(QueueError::WrongEdit)
    }
}

pub struct EditQueue {
    active: Option<Active>,
}

impl fmt::Debug for EditQueue {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("EditQueue([redacted])")
    }
}

impl EditQueue {
    pub fn new(access: Access) -> Result<Self, QueueError> {
        let scope = match access {
            Access::Granted(scope) => scope,
            Access::Denied(_) => return Err(QueueError::Denied),
            Access::Revoked(_) => return Err(QueueError::Revoked),
        };
        if scope.tenant_id <= 0 || scope.owner_id <= 0 || scope.generation <= 0 {
            return Err(QueueError::InvalidScope);
        }
        Ok(Self {
            active: Some(Active {
                scope,
                last_id: 0,
                edits: Vec::new(),
            }),
        })
    }

    /// Deliver rights changes here even without a pending operation. Revocation
    /// retires the whole generation under one exclusive borrow before returning
    /// Revoked. The host must use a fresh queue and generation for a later grant.
    pub fn revalidate(&mut self, access: Access) -> Result<(), QueueError> {
        let scope = self.active.as_ref().ok_or(QueueError::Revoked)?.scope;
        match access {
            Access::Granted(s) | Access::Denied(s) | Access::Revoked(s) if s != scope => {
                Err(QueueError::WrongScope)
            }
            Access::Granted(_) => Ok(()),
            Access::Denied(_) => Err(QueueError::Denied),
            Access::Revoked(_) => {
                self.active = None;
                Err(QueueError::Revoked)
            }
        }
    }

    fn authorized(&mut self, access: Access) -> Result<&mut Active, QueueError> {
        self.revalidate(access)?;
        self.active.as_mut().ok_or(QueueError::Revoked)
    }

    pub fn entries(&mut self, access: Access) -> Result<&[QueuedEdit], QueueError> {
        Ok(&self.authorized(access)?.edits)
    }

    /// Allocate strictly increasing positive IDs within the generation. Repeating an
    /// identical outstanding edit is harmless even at capacity. On overflow the
    /// caller retains its input for a later retry.
    pub fn enqueue(
        &mut self,
        access: Access,
        edit_id: i64,
        base: Snapshot,
        payload: &[u8],
    ) -> Result<(), QueueError> {
        let active = self.authorized(access)?;
        base.validate(active.scope)?;
        if edit_id <= 0 || payload.is_empty() || payload.len() > MAX_EDIT_BYTES {
            return Err(QueueError::InvalidEdit);
        }
        if edit_id <= active.last_id {
            return if active.edits.iter().any(|edit| {
                edit.edit_id == edit_id && edit.base == base && edit.payload() == payload
            }) {
                Ok(())
            } else {
                Err(QueueError::StaleEdit)
            };
        }
        if active.edits.len() >= MAX_EDITS {
            return Err(QueueError::Full);
        }
        let local_sha256 = Sha256::digest(payload).into();
        if local_sha256 == base.sha256 {
            return Err(QueueError::InvalidEdit);
        }
        active.edits.push(QueuedEdit {
            edit_id,
            base,
            local_sha256,
            conflicting_sha256: None,
            payload: Zeroizing::new(payload.to_vec()),
        });
        active.last_id = edit_id;
        Ok(())
    }

    /// Never rebase automatically, even if a later head returns to the original base.
    pub fn reconcile(
        &mut self,
        access: Access,
        edit_id: i64,
        head: Snapshot,
    ) -> Result<Decision<'_>, QueueError> {
        let active = self.authorized(access)?;
        let i = active.locate(edit_id, head)?;
        if active.edits[i].conflicting_sha256.is_some() {
            return Ok(Decision::Conflict);
        }
        if head.sha256 == active.edits[i].local_sha256 {
            active.edits.remove(i);
            return Ok(Decision::AlreadyApplied);
        }
        let edit = &mut active.edits[i];
        if head.sha256 == edit.base.sha256 {
            return Ok(Decision::WriteIfBaseMatches(edit));
        }
        edit.conflicting_sha256 = Some(head.sha256);
        Ok(Decision::Conflict)
    }

    /// Call only after explicitly preserving the local copy outside this queue.
    /// Acknowledgement names the exact reviewed conflict and grants no write.
    pub fn acknowledge_preserved(
        &mut self,
        access: Access,
        edit_id: i64,
        reviewed: Snapshot,
    ) -> Result<(), QueueError> {
        let active = self.authorized(access)?;
        let i = active.locate(edit_id, reviewed)?;
        if active.edits[i].conflicting_sha256 != Some(reviewed.sha256) {
            return Err(QueueError::NotReviewed);
        }
        active.edits.remove(i);
        Ok(())
    }
}

#[cfg(test)]
mod tests;
