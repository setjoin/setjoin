//! Files-On-Demand policy for one authorized local cache (#1151, F08 Stage A).
//! The caller serializes each file's changes with the corresponding local I/O
//! and supplies trusted Drive digests. This module retains metadata only.
#![forbid(unsafe_code)]

use crate::git_blob_gc_plan::BlobDigest;
use sha2::{Digest, Sha256};
use std::collections::{btree_map::Entry, BTreeMap};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FileState {
    CloudOnly,
    Hydrated,
    PinnedLocal,
    DirtyLocal { pinned: bool },
    Evicting,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PolicyError {
    InvalidFileId,
    InvalidTransition,
    DigestMismatch,
    QuotaExceeded,
    AccountingOverflow,
    Pinned,
    UnsyncedChanges,
}

struct LocalFile {
    state: FileState,
    bytes: u64,
    digest: BlobDigest,
}

/// Absent entries are cloud-only. All resident bytes, including pending
/// evictions, count against the same limit.
pub struct FilesOnDemandPolicy {
    quota_bytes: u64,
    used_bytes: u64,
    files: BTreeMap<i64, LocalFile>,
}

impl FilesOnDemandPolicy {
    pub fn new(quota_bytes: u64) -> Self {
        Self {
            quota_bytes,
            used_bytes: 0,
            files: BTreeMap::new(),
        }
    }

    pub fn used_bytes(&self) -> u64 {
        self.used_bytes
    }

    pub fn state(&self, file_id: i64) -> FileState {
        self.files
            .get(&file_id)
            .map_or(FileState::CloudOnly, |file| file.state)
    }

    fn local(&mut self, file_id: i64) -> Result<&mut LocalFile, PolicyError> {
        if file_id <= 0 {
            return Err(PolicyError::InvalidFileId);
        }
        self.files
            .get_mut(&file_id)
            .ok_or(PolicyError::InvalidTransition)
    }

    /// Only admit complete content matching the requested version's SHA-256.
    /// A download can never replace a resident file or reset its protections.
    pub fn hydrate(
        &mut self,
        file_id: i64,
        content: &[u8],
        expected_sha256: BlobDigest,
    ) -> Result<(), PolicyError> {
        if file_id <= 0 {
            return Err(PolicyError::InvalidFileId);
        }
        let Entry::Vacant(slot) = self.files.entry(file_id) else {
            return Err(PolicyError::InvalidTransition);
        };
        let bytes = u64::try_from(content.len()).map_err(|_| PolicyError::AccountingOverflow)?;
        let used = checked_usage(self.used_bytes, 0, bytes, self.quota_bytes)?;
        let digest: BlobDigest = Sha256::digest(content).into();
        if digest != expected_sha256 {
            return Err(PolicyError::DigestMismatch);
        }
        slot.insert(LocalFile {
            state: FileState::Hydrated,
            bytes,
            digest,
        });
        self.used_bytes = used;
        Ok(())
    }

    /// Pinning requires verified local content. Unpinning never clears edits.
    pub fn set_pinned(&mut self, file_id: i64, pinned: bool) -> Result<(), PolicyError> {
        let file = self.local(file_id)?;
        file.state = match file.state {
            FileState::DirtyLocal { .. } => FileState::DirtyLocal { pinned },
            FileState::Hydrated | FileState::PinnedLocal => clean_state(pinned),
            _ => return Err(PolicyError::InvalidTransition),
        };
        Ok(())
    }

    /// Admit a replacement before publishing it locally. A denied write must
    /// leave the previous content in place.
    pub fn mark_dirty(&mut self, file_id: i64, content: &[u8]) -> Result<(), PolicyError> {
        let (used, quota) = (self.used_bytes, self.quota_bytes);
        let file = self.local(file_id)?;
        let pinned = match file.state {
            FileState::Hydrated => false,
            FileState::PinnedLocal => true,
            FileState::DirtyLocal { pinned } => pinned,
            _ => return Err(PolicyError::InvalidTransition),
        };
        let bytes = u64::try_from(content.len()).map_err(|_| PolicyError::AccountingOverflow)?;
        let next = checked_usage(used, file.bytes, bytes, quota)?;
        file.digest = Sha256::digest(content).into();
        file.bytes = bytes;
        file.state = FileState::DirtyLocal { pinned };
        self.used_bytes = next;
        Ok(())
    }

    /// Only a committed upload of the current local content clears dirty state.
    pub fn confirm_sync(
        &mut self,
        file_id: i64,
        committed_sha256: BlobDigest,
    ) -> Result<(), PolicyError> {
        let file = self.local(file_id)?;
        let FileState::DirtyLocal { pinned } = file.state else {
            return Err(PolicyError::InvalidTransition);
        };
        if file.digest != committed_sha256 {
            return Err(PolicyError::DigestMismatch);
        }
        file.state = clean_state(pinned);
        Ok(())
    }

    /// Only a successful transition authorizes local removal. Keep the file
    /// locked against writes until removal completes or is cancelled.
    pub fn begin_eviction(&mut self, file_id: i64) -> Result<(), PolicyError> {
        let file = self.local(file_id)?;
        match file.state {
            FileState::Hydrated => file.state = FileState::Evicting,
            FileState::PinnedLocal => return Err(PolicyError::Pinned),
            FileState::DirtyLocal { .. } => return Err(PolicyError::UnsyncedChanges),
            _ => return Err(PolicyError::InvalidTransition),
        }
        Ok(())
    }

    /// Cancel only when the verified local copy is still intact.
    pub fn cancel_eviction(&mut self, file_id: i64) -> Result<(), PolicyError> {
        let file = self.local(file_id)?;
        if file.state != FileState::Evicting {
            return Err(PolicyError::InvalidTransition);
        }
        file.state = FileState::Hydrated;
        Ok(())
    }

    /// Release quota only after confirmed local removal.
    pub fn finish_eviction(&mut self, file_id: i64) -> Result<(), PolicyError> {
        let used = self.used_bytes;
        let file = self.local(file_id)?;
        if file.state != FileState::Evicting {
            return Err(PolicyError::InvalidTransition);
        }
        self.used_bytes = used
            .checked_sub(file.bytes)
            .ok_or(PolicyError::AccountingOverflow)?;
        self.files.remove(&file_id);
        Ok(())
    }
}

fn clean_state(pinned: bool) -> FileState {
    if pinned {
        FileState::PinnedLocal
    } else {
        FileState::Hydrated
    }
}

fn checked_usage(used: u64, old: u64, new: u64, quota: u64) -> Result<u64, PolicyError> {
    let next = used
        .checked_sub(old)
        .and_then(|remaining| remaining.checked_add(new))
        .ok_or(PolicyError::AccountingOverflow)?;
    if next > quota {
        return Err(PolicyError::QuotaExceeded);
    }
    Ok(next)
}

#[cfg(test)]
mod tests {
    use super::*;
    use FileState::*;
    use PolicyError::*;

    // SHA-256("abc"), independent of the implementation under test.
    const ABC: BlobDigest = [
        0xba, 0x78, 0x16, 0xbf, 0x8f, 0x01, 0xcf, 0xea, 0x41, 0x41, 0x40, 0xde, 0x5d, 0xae, 0x22,
        0x23, 0xb0, 0x03, 0x61, 0xa3, 0x96, 0x17, 0x7a, 0x9c, 0xb4, 0x10, 0xff, 0x61, 0xf2, 0x00,
        0x15, 0xad,
    ];

    #[test]
    fn hydration_requires_verified_bytes_before_charging_or_pinning() -> Result<(), PolicyError> {
        let mut cache = FilesOnDemandPolicy::new(3);
        assert_eq!(cache.hydrate(0, b"abc", ABC), Err(InvalidFileId));
        assert_eq!(cache.hydrate(1, b"abd", ABC), Err(DigestMismatch));
        assert_eq!(cache.state(1), CloudOnly);
        assert_eq!(cache.used_bytes(), 0);
        assert_eq!(cache.set_pinned(1, true), Err(InvalidTransition));
        assert_eq!(cache.begin_eviction(1), Err(InvalidTransition));
        cache.hydrate(1, b"abc", ABC)?;
        assert_eq!(cache.state(1), Hydrated);
        assert_eq!(cache.used_bytes(), 3);
        Ok(())
    }

    #[test]
    fn pinned_edits_require_both_current_sync_and_explicit_unpin() -> Result<(), PolicyError> {
        let mut cache = FilesOnDemandPolicy::new(3);
        cache.hydrate(1, b"abc", ABC)?;
        cache.set_pinned(1, true)?;
        assert_eq!(cache.begin_eviction(1), Err(Pinned));
        assert_eq!(cache.finish_eviction(1), Err(InvalidTransition));
        cache.mark_dirty(1, b"old")?;
        cache.mark_dirty(1, b"new")?;
        assert_eq!(
            cache.confirm_sync(1, Sha256::digest(b"old").into()),
            Err(DigestMismatch)
        );
        assert_eq!(cache.hydrate(1, b"abc", ABC), Err(InvalidTransition));
        assert_eq!(cache.state(1), DirtyLocal { pinned: true });
        assert_eq!(cache.begin_eviction(1), Err(UnsyncedChanges));
        assert_eq!(cache.finish_eviction(1), Err(InvalidTransition));
        cache.confirm_sync(1, Sha256::digest(b"new").into())?;
        assert_eq!(cache.state(1), PinnedLocal);
        assert_eq!(cache.begin_eviction(1), Err(Pinned));
        cache.set_pinned(1, false)?;
        cache.begin_eviction(1)?;
        assert_eq!(cache.state(1), Evicting);
        Ok(())
    }

    #[test]
    fn pin_changes_never_clear_unsynced_edits() -> Result<(), PolicyError> {
        let mut cache = FilesOnDemandPolicy::new(4);
        cache.hydrate(1, b"abc", ABC)?;
        cache.mark_dirty(1, b"edit")?;
        cache.set_pinned(1, true)?;
        cache.set_pinned(1, false)?;
        assert_eq!(cache.state(1), DirtyLocal { pinned: false });
        assert_eq!(cache.begin_eviction(1), Err(UnsyncedChanges));
        assert_eq!(cache.cancel_eviction(1), Err(InvalidTransition));
        cache.confirm_sync(1, Sha256::digest(b"edit").into())?;
        assert_eq!(cache.state(1), Hydrated);
        cache.begin_eviction(1)?;
        Ok(())
    }

    #[test]
    fn only_completed_eviction_releases_capacity_once() -> Result<(), PolicyError> {
        let mut cache = FilesOnDemandPolicy::new(3);
        cache.hydrate(1, b"abc", ABC)?;
        cache.begin_eviction(1)?;
        assert_eq!(cache.set_pinned(1, true), Err(InvalidTransition));
        assert_eq!(cache.mark_dirty(1, b"x"), Err(InvalidTransition));
        assert_eq!(cache.begin_eviction(1), Err(InvalidTransition));
        assert_eq!(cache.hydrate(2, b"abc", ABC), Err(QuotaExceeded));
        cache.cancel_eviction(1)?;
        assert_eq!(cache.state(1), Hydrated);
        assert_eq!(cache.finish_eviction(1), Err(InvalidTransition));
        assert_eq!(cache.used_bytes(), 3);
        cache.begin_eviction(1)?;
        cache.finish_eviction(1)?;
        assert_eq!(cache.state(1), CloudOnly);
        assert_eq!(cache.used_bytes(), 0);
        cache.hydrate(2, b"abc", ABC)?;
        assert_eq!(cache.finish_eviction(1), Err(InvalidTransition));
        assert_eq!(cache.used_bytes(), 3);
        Ok(())
    }

    #[test]
    fn rejected_growth_preserves_the_previous_edit_and_usage() -> Result<(), PolicyError> {
        let mut cache = FilesOnDemandPolicy::new(4);
        cache.hydrate(1, b"abc", ABC)?;
        cache.mark_dirty(1, b"x")?;
        cache.hydrate(2, b"abc", ABC)?;
        assert_eq!(cache.mark_dirty(1, b"xy"), Err(QuotaExceeded));
        assert_eq!(cache.used_bytes(), 4);
        cache.confirm_sync(1, Sha256::digest(b"x").into())?;
        cache.begin_eviction(1)?;
        cache.finish_eviction(1)?;
        assert_eq!(cache.used_bytes(), 3);
        Ok(())
    }

    #[test]
    fn zero_quota_allows_only_verified_empty_content() -> Result<(), PolicyError> {
        let mut cache = FilesOnDemandPolicy::new(0);
        assert_eq!(cache.hydrate(1, b"", ABC), Err(DigestMismatch));
        cache.hydrate(1, b"", Sha256::digest(b"").into())?;
        assert_eq!(cache.mark_dirty(1, b"x"), Err(QuotaExceeded));
        assert_eq!(cache.state(1), Hydrated);
        assert_eq!(cache.used_bytes(), 0);
        Ok(())
    }

    #[test]
    fn quota_arithmetic_rejects_wraparound_and_credits_old_bytes_first() {
        assert_eq!(
            checked_usage(u64::MAX, 0, 1, u64::MAX),
            Err(AccountingOverflow)
        );
        assert_eq!(checked_usage(0, 1, 1, u64::MAX), Err(AccountingOverflow));
        assert_eq!(checked_usage(u64::MAX, 1, 1, u64::MAX), Ok(u64::MAX));
    }
}
