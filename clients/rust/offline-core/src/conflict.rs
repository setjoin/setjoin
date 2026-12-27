//! Three-way Drive comparisons and a replayable, metadata-only conflict journal.
//!
//! Pin both immutable contents by digest and persist the pending checkpoint before
//! publishing a copy. Create exclusively, or verify an existing copy by its
//! recorded identity and measured digest. Persist confirmation before dispatching
//! an append. The storage adapter must apply its head precondition and idempotency
//! key atomically. No snapshot filename is a trusted filesystem path.

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use thiserror::Error;

#[derive(Debug, Error, PartialEq, Eq)]
pub enum ConflictError {
    #[error("account or space mismatch")]
    WrongScope,
    #[error("different object, even if the path matches")]
    DifferentObject,
    #[error("missing identity, invalid SHA-256 or version older than the base")]
    InvalidSnapshot,
    #[error("no divergent changes to preserve")]
    NoConflict,
    #[error("the reviewed local or remote head changed")]
    StaleHead,
    #[error("copy destination occupied or copy does not match the journal")]
    CopyMismatch,
    #[error("a different resolution was already committed")]
    AlreadyResolved,
    #[error("invalid conflict checkpoint")]
    InvalidCheckpoint,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct Scope {
    pub account_id: String,
    pub space_id: String,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct ObjectId(pub String);

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct Snapshot {
    pub scope: Scope,
    pub object_id: ObjectId,
    pub device_id: String,
    /// A local, unpublished edit can still carry the base version.
    pub version: u64,
    /// Canonical lower-case hex, as returned by the Drive import manifest.
    pub sha256: String,
    pub parent_folder: ObjectId,
    pub filename: String,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct Provenance {
    pub base: Snapshot,
    pub local: Snapshot,
    pub remote: Snapshot,
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct Changes {
    pub renamed: bool,
    pub moved: bool,
    pub edited: bool,
}

impl Snapshot {
    fn changes_from(&self, other: &Self) -> Changes {
        Changes {
            renamed: self.filename != other.filename,
            moved: self.parent_folder != other.parent_folder,
            edited: self.sha256 != other.sha256,
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Comparison {
    pub local: Changes,
    pub remote: Changes,
    pub conflict: bool,
}

impl Provenance {
    /// Compare against a common ancestor in the authenticated scope. A version
    /// bump alone is not an edit. Identical content at the same location converges.
    pub fn compare(&self, scope: &Scope) -> Result<Comparison, ConflictError> {
        for head in [&self.base, &self.local, &self.remote] {
            if &head.scope != scope {
                return Err(ConflictError::WrongScope);
            }
            if head.object_id != self.base.object_id {
                return Err(ConflictError::DifferentObject);
            }
            if scope.account_id.trim().is_empty()
                || scope.space_id.trim().is_empty()
                || head.object_id.0.trim().is_empty()
                || head.parent_folder.0.trim().is_empty()
                || head.device_id.trim().is_empty()
                || head.version < self.base.version
                || head.sha256.len() != 64
                || !head
                    .sha256
                    .bytes()
                    .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
            {
                return Err(ConflictError::InvalidSnapshot);
            }
        }
        let local = self.local.changes_from(&self.base);
        let remote = self.remote.changes_from(&self.base);
        let unchanged = Changes::default();
        Ok(Comparison {
            local,
            remote,
            conflict: local != unchanged
                && remote != unchanged
                && self.local.changes_from(&self.remote) != unchanged,
        })
    }

    // Hash the fixed-order, length-unambiguous snapshot encoding. Locale and
    // resolution are deliberately outside the identity of the conflict.
    fn id(&self) -> Result<String, ConflictError> {
        let bytes = serde_json::to_vec(self).map_err(|_| ConflictError::InvalidCheckpoint)?;
        Ok(hex::encode(Sha256::digest(bytes)))
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Locale {
    En,
    Zh,
    De,
}

impl Locale {
    pub fn label(self) -> &'static str {
        match self {
            Self::En => "Conflict copy",
            Self::Zh => "冲突副本",
            Self::De => "Konfliktkopie",
        }
    }
}

fn copy_filename(name: &str, locale: Locale, id: &str) -> String {
    // Keep only a short simple extension. No dots in the stem, so even DOS
    // device names acquire the suffix before the first dot.
    let (stem, extension) = match name.rsplit_once('.') {
        Some((stem, ext))
            if !ext.is_empty()
                && ext.len() <= 16
                && ext.bytes().all(|b| b.is_ascii_alphanumeric()) =>
        {
            (stem, format!(".{ext}"))
        }
        _ => (name, String::new()),
    };
    let suffix = format!(" ({} - {:.16}){extension}", locale.label(), id);
    let mut safe = String::new();
    for c in stem.chars() {
        let c = if c.is_alphanumeric() || matches!(c, ' ' | '-' | '_') {
            c
        } else {
            '_'
        };
        if safe.len() + c.len_utf8() + suffix.len() > 255 {
            break;
        }
        safe.push(c);
    }
    let stem = safe.trim();
    let stem = if stem.is_empty() { "file" } else { stem };
    format!("{stem}{suffix}")
}

/// The local content is preserved separately while the remote head stays intact.
/// The full ID links this copy to both source snapshots in the journal.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct ConflictCopy {
    pub id: String,
    pub scope: Scope,
    pub parent_folder: ObjectId,
    pub filename: String,
    pub locale: Locale,
    pub sha256: String,
}

/// Check both the copy ID and the destination in the scoped parent folder.
/// Vacant means neither exists, even if a user moved the copy after a crash.
#[derive(Clone, Copy, Debug)]
pub enum CopyTarget<'a> {
    Vacant,
    Untracked,
    Tracked(&'a ConflictCopy),
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CopyAction {
    CreateExclusive,
    AlreadyPresent,
}

impl ConflictCopy {
    fn new(local: &Snapshot, locale: Locale, id: String) -> Self {
        Self {
            filename: copy_filename(&local.filename, locale, &id),
            id,
            locale,
            scope: local.scope.clone(),
            parent_folder: local.parent_folder.clone(),
            sha256: local.sha256.clone(),
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub enum Resolution {
    KeepBoth,
    KeepLocalAsNewVersion,
    KeepRemoteAsNewVersion,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub enum State {
    Pending,
    Committed(Resolution),
}

/// Only the journal can issue entries or transition their state.
#[derive(Debug, Eq, PartialEq, Serialize)]
pub struct Entry {
    pub provenance: Provenance,
    pub copy: ConflictCopy,
    state: State,
}

/// Append intent. Version allocation belongs to the authoritative store.
#[derive(Debug, Eq, PartialEq)]
pub struct VersionAppend<'a> {
    pub idempotency_key: &'a str,
    pub expected_head: &'a Snapshot,
    pub source: &'a Snapshot,
}

impl Entry {
    pub fn state(&self) -> State {
        self.state
    }

    /// Never adopt a file by name or digest alone. If exclusive creation loses
    /// a race, observe the winner and plan again. A committed copy may since
    /// have been moved or deleted intentionally, so never recreate it.
    pub fn plan_copy(&self, target: CopyTarget<'_>) -> Result<CopyAction, ConflictError> {
        match target {
            CopyTarget::Vacant if self.state == State::Pending => Ok(CopyAction::CreateExclusive),
            CopyTarget::Tracked(copy) if self.copy.scope != copy.scope => {
                Err(ConflictError::WrongScope)
            }
            CopyTarget::Tracked(copy) if &self.copy == copy => Ok(CopyAction::AlreadyPresent),
            _ => Err(ConflictError::CopyMismatch),
        }
    }

    pub fn append(&self) -> Option<VersionAppend<'_>> {
        let source = match self.state {
            State::Pending | State::Committed(Resolution::KeepBoth) => return None,
            State::Committed(Resolution::KeepLocalAsNewVersion) => &self.provenance.local,
            State::Committed(Resolution::KeepRemoteAsNewVersion) => &self.provenance.remote,
        };
        Some(VersionAppend {
            idempotency_key: &self.copy.id,
            expected_head: &self.provenance.remote,
            source,
        })
    }
}

/// One journal per authenticated account and space. Entries are never replaced.
#[derive(Debug)]
pub struct Journal {
    scope: Scope,
    entries: BTreeMap<String, Entry>,
}

impl Journal {
    pub fn new(scope: Scope) -> Self {
        Self {
            scope,
            entries: BTreeMap::new(),
        }
    }

    pub fn entries(&self) -> impl ExactSizeIterator<Item = &Entry> {
        self.entries.values()
    }

    pub fn entry(&self, id: &str) -> Result<&Entry, ConflictError> {
        self.entries.get(id).ok_or(ConflictError::CopyMismatch)
    }

    /// Replaying detection reuses the original name, even after a locale change.
    pub fn stage(
        &mut self,
        provenance: Provenance,
        locale: Locale,
    ) -> Result<&Entry, ConflictError> {
        if !provenance.compare(&self.scope)?.conflict {
            return Err(ConflictError::NoConflict);
        }
        let id = provenance.id()?;
        let entry = self.entries.entry(id.clone()).or_insert_with(|| Entry {
            copy: ConflictCopy::new(&provenance.local, locale, id),
            provenance,
            state: State::Pending,
        });
        Ok(entry)
    }

    /// Supply the verified copy and fresh observations of BOTH reviewed heads.
    /// A retry can only reaffirm the original choice.
    pub fn confirm(
        &mut self,
        observed: &ConflictCopy,
        local: &Snapshot,
        remote: &Snapshot,
        choice: Resolution,
    ) -> Result<&Entry, ConflictError> {
        if observed.scope != self.scope || local.scope != self.scope || remote.scope != self.scope {
            return Err(ConflictError::WrongScope);
        }
        let entry = self
            .entries
            .get_mut(&observed.id)
            .ok_or(ConflictError::CopyMismatch)?;
        entry.plan_copy(CopyTarget::Tracked(observed))?;
        if local != &entry.provenance.local || remote != &entry.provenance.remote {
            return Err(ConflictError::StaleHead);
        }
        match entry.state {
            State::Pending => entry.state = State::Committed(choice),
            State::Committed(prior) if prior != choice => {
                return Err(ConflictError::AlreadyResolved)
            }
            State::Committed(_) => {}
        }
        Ok(entry)
    }

    /// Persist as one atomic unit in trusted, account-scoped storage. The
    /// trailing SHA-256 detects accidental damage, including to the decision.
    /// The caller remains responsible for authenticating the stored bytes.
    pub fn checkpoint(&self) -> Result<Vec<u8>, ConflictError> {
        let mut bytes = serde_json::to_vec(&(&self.scope, self.entries().collect::<Vec<_>>()))
            .map_err(|_| ConflictError::InvalidCheckpoint)?;
        bytes.extend_from_slice(&Sha256::digest(&bytes));
        Ok(bytes)
    }

    /// Rebuild the index and verify derived metadata before exposing any entry.
    pub fn restore(scope: Scope, bytes: &[u8]) -> Result<Self, ConflictError> {
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct SavedEntry {
            provenance: Provenance,
            copy: ConflictCopy,
            state: State,
        }

        let (data, checksum) = bytes
            .split_last_chunk::<32>()
            .ok_or(ConflictError::InvalidCheckpoint)?;
        if Sha256::digest(data).as_slice() != checksum {
            return Err(ConflictError::InvalidCheckpoint);
        }
        let (saved, entries): (Scope, Vec<SavedEntry>) =
            serde_json::from_slice(data).map_err(|_| ConflictError::InvalidCheckpoint)?;
        if saved != scope {
            return Err(ConflictError::WrongScope);
        }
        let mut journal = Self::new(scope);
        for SavedEntry {
            provenance,
            copy,
            state,
        } in entries
        {
            if !provenance.compare(&journal.scope)?.conflict
                || copy != ConflictCopy::new(&provenance.local, copy.locale, provenance.id()?)
            {
                return Err(ConflictError::InvalidCheckpoint);
            }
            let entry = Entry {
                provenance,
                copy,
                state,
            };
            if journal
                .entries
                .insert(entry.copy.id.clone(), entry)
                .is_some()
            {
                return Err(ConflictError::InvalidCheckpoint);
            }
        }
        Ok(journal)
    }
}
