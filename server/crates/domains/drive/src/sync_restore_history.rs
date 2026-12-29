//! Stage A sync restore planning. Supply an authorized file, a trusted source
//! record and the latest head. A plan only appends a fresh revision. The
//! writer must atomically recheck authority, checkout, retention, source and
//! the entire observed head before applying it. Replan on a failed comparison.
#![forbid(unsafe_code)]

use crate::git_blob_gc_plan::BlobDigest;
use sha2::{Digest as _, Sha256};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FileScope {
    pub tenant_id: i64,
    pub space_id: i64,
    pub file_id: i64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FileState {
    Live,
    Deleted,
    Purged,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FileHead {
    pub file: FileScope,
    pub version_id: i64,
    /// Monotonic per file, including deletion and undeletion. Version IDs
    /// themselves are opaque and need not increase.
    pub generation: u64,
    pub state: FileState,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Origin {
    RecycleBin {
        deleted_at_secs: u64,
        purge_at_secs: u64,
    },
    VersionHistory {
        purge_at_secs: Option<u64>,
    },
    Purged,
}

/// Per-version protections are independent (ARCH-048). A protected source
/// must still have its own strong blob reference, even after file deletion.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Protection {
    pub delete_protected: bool,
    pub legal_hold: bool,
    pub worm_until_secs: Option<u64>,
    pub strong_reference: Option<BlobDigest>,
}

impl Protection {
    /// ARCH-048 applies independently to each version, even for shared bytes.
    pub(crate) fn verified_retention(
        &self,
        sha256: BlobDigest,
        now_secs: u64,
    ) -> Result<bool, RestoreError> {
        if self.worm_until_secs == Some(0) {
            return Err(RestoreError::InvalidSource);
        }
        let protected = self.delete_protected
            || self.legal_hold
            || self.worm_until_secs.is_some_and(|end| now_secs < end);
        if self
            .strong_reference
            .map_or(protected, |digest| digest != sha256)
        {
            return Err(RestoreError::InvalidProtectedReference);
        }
        Ok(protected)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RestoreSource {
    pub file: FileScope,
    pub version_id: i64,
    /// Deletion generation for trash, original revision generation for history.
    pub generation: u64,
    pub origin: Origin,
    pub sha256: BlobDigest,
    pub protection: Protection,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RestoreRequest {
    /// Bind to the authenticated grant and routed file before planning.
    pub file: FileScope,
    pub source_version_id: i64,
    /// File generation observed when selecting the restore point.
    pub expected_generation: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RestoreAction {
    /// Clear only the matching tombstone and append a restored revision.
    Undelete,
    /// Append to main with the observed head as parent.
    AppendRevision,
    /// Append on a new branch, preserving main and any newer tombstone.
    ConflictBranch,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RestorePlan {
    /// Reuse these verified bytes. Keep the source and its protections intact.
    pub source: RestoreSource,
    pub expected_head: FileHead,
    pub action: RestoreAction,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RestoreError {
    ScopeMismatch,
    InvalidIdentity,
    VersionMismatch,
    InvalidGeneration,
    InvalidSource,
    Purged,
    Expired,
    InvalidProtectedReference,
    DigestMismatch,
}

impl RestoreSource {
    fn validate(&self, expected_generation: u64, now_secs: u64) -> Result<(), RestoreError> {
        if self.generation == 0 {
            return Err(RestoreError::InvalidGeneration);
        }
        let deadline = match self.origin {
            Origin::Purged => return Err(RestoreError::Purged),
            Origin::RecycleBin {
                deleted_at_secs,
                purge_at_secs,
            } => {
                if self.generation != expected_generation {
                    return Err(RestoreError::InvalidGeneration);
                }
                if deleted_at_secs > now_secs || purge_at_secs <= deleted_at_secs {
                    return Err(RestoreError::InvalidSource);
                }
                Some(purge_at_secs)
            }
            Origin::VersionHistory { purge_at_secs } => {
                if self.generation >= expected_generation {
                    return Err(RestoreError::InvalidGeneration);
                }
                purge_at_secs
            }
        };
        // Retaining a blob beyond the recovery window never grants access.
        if deadline.is_some_and(|at| now_secs >= at) {
            return Err(RestoreError::Expired);
        }
        self.protection.verified_retention(self.sha256, now_secs)?;
        Ok(())
    }
}

/// Verify the complete file bytes against the immutable record. All times
/// are Unix seconds. Neither a matching digest nor a version ID grants scope.
pub fn plan_restore(
    request: RestoreRequest,
    source: RestoreSource,
    head: FileHead,
    content: &[u8],
    now_secs: u64,
) -> Result<RestorePlan, RestoreError> {
    let file = request.file;
    if file != source.file || file != head.file {
        return Err(RestoreError::ScopeMismatch);
    }
    if file.tenant_id <= 0
        || file.space_id <= 0
        || file.file_id <= 0
        || request.source_version_id <= 0
        || head.version_id <= 0
    {
        return Err(RestoreError::InvalidIdentity);
    }
    if request.source_version_id != source.version_id {
        return Err(RestoreError::VersionMismatch);
    }
    if head.state == FileState::Purged {
        return Err(RestoreError::Purged);
    }
    if request.expected_generation > head.generation {
        return Err(RestoreError::InvalidGeneration);
    }
    source.validate(request.expected_generation, now_secs)?;
    let same_version = head.version_id == source.version_id;
    let action = match (source.origin, head.state) {
        _ if request.expected_generation < head.generation => RestoreAction::ConflictBranch,
        (Origin::RecycleBin { .. }, FileState::Deleted) if same_version => RestoreAction::Undelete,
        (Origin::VersionHistory { .. }, FileState::Live) if !same_version => {
            RestoreAction::AppendRevision
        }
        _ => return Err(RestoreError::InvalidSource),
    };
    let digest: BlobDigest = Sha256::digest(content).into();
    if digest != source.sha256 {
        return Err(RestoreError::DigestMismatch);
    }
    Ok(RestorePlan {
        source,
        expected_head: head,
        action,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use RestoreAction::*;
    use RestoreError::*;

    const FILE: FileScope = FileScope {
        tenant_id: 1,
        space_id: 2,
        file_id: 3,
    };
    const REQUEST: RestoreRequest = RestoreRequest {
        file: FILE,
        source_version_id: 42,
        expected_generation: 7,
    };
    const LIVE: FileHead = FileHead {
        file: FILE,
        version_id: 31,
        generation: 7,
        state: FileState::Live,
    };
    const DELETED: FileHead = FileHead {
        version_id: 42,
        state: FileState::Deleted,
        ..LIVE
    };
    const HISTORY: RestoreSource = RestoreSource {
        file: FILE,
        version_id: 42,
        generation: 4,
        origin: Origin::VersionHistory {
            purge_at_secs: None,
        },
        // SHA-256("abc")
        sha256: [
            0xba, 0x78, 0x16, 0xbf, 0x8f, 0x01, 0xcf, 0xea, 0x41, 0x41, 0x40, 0xde, 0x5d, 0xae,
            0x22, 0x23, 0xb0, 0x03, 0x61, 0xa3, 0x96, 0x17, 0x7a, 0x9c, 0xb4, 0x10, 0xff, 0x61,
            0xf2, 0x00, 0x15, 0xad,
        ],
        protection: Protection {
            delete_protected: false,
            legal_hold: false,
            worm_until_secs: None,
            strong_reference: None,
        },
    };
    const TRASH: RestoreSource = RestoreSource {
        generation: 7,
        origin: Origin::RecycleBin {
            deleted_at_secs: 10,
            purge_at_secs: 20,
        },
        ..HISTORY
    };

    fn plan(source: RestoreSource, head: FileHead) -> Result<RestorePlan, RestoreError> {
        plan_restore(REQUEST, source, head, b"abc", 19)
    }

    #[test]
    fn restores_a_matching_tombstone_or_appends_from_immutable_history() {
        for (source, head, action) in [(TRASH, DELETED, Undelete), (HISTORY, LIVE, AppendRevision)]
        {
            assert_eq!(
                plan(source, head),
                Ok(RestorePlan {
                    source,
                    expected_head: head,
                    action,
                })
            );
        }
    }

    #[test]
    fn concurrent_edits_and_repeated_deletes_leave_main_untouched() {
        for source in [TRASH, HISTORY] {
            for head in [LIVE, DELETED] {
                let newer = FileHead {
                    generation: 9,
                    ..head
                };
                assert_eq!(
                    plan(source, newer),
                    Ok(RestorePlan {
                        source,
                        expected_head: newer,
                        action: ConflictBranch,
                    })
                );
            }
        }
    }

    #[test]
    fn matching_bytes_cannot_substitute_another_tenant_space_file_or_version() {
        for file in [
            FileScope {
                tenant_id: 2,
                ..FILE
            },
            FileScope {
                space_id: 3,
                ..FILE
            },
            FileScope { file_id: 4, ..FILE },
        ] {
            let source = RestoreSource { file, ..HISTORY };
            let head = FileHead { file, ..LIVE };
            assert_eq!(plan(source, LIVE), Err(ScopeMismatch));
            assert_eq!(plan(HISTORY, head), Err(ScopeMismatch));
            assert_eq!(plan(source, head), Err(ScopeMismatch));
        }
        let mut wrong_version = TRASH;
        wrong_version.version_id = 43;
        assert_eq!(plan(wrong_version, DELETED), Err(VersionMismatch));
    }

    #[test]
    fn invalid_ids_fail_even_when_all_records_agree() {
        let mut file = FILE;
        file.tenant_id = 0;
        let request = RestoreRequest { file, ..REQUEST };
        let source = RestoreSource { file, ..HISTORY };
        let head = FileHead { file, ..LIVE };
        assert_eq!(
            plan_restore(request, source, head, b"abc", 19),
            Err(InvalidIdentity)
        );
        let mut invalid = LIVE;
        invalid.version_id = -1;
        assert_eq!(plan(HISTORY, invalid), Err(InvalidIdentity));
    }

    #[test]
    fn rejects_inconsistent_heads_tombstones_and_non_earlier_history() {
        assert_eq!(plan(TRASH, LIVE), Err(InvalidSource));
        assert_eq!(plan(HISTORY, DELETED), Err(InvalidSource));
        let mut deleted = DELETED;
        deleted.version_id = LIVE.version_id;
        assert_eq!(plan(TRASH, deleted), Err(InvalidSource));
        let mut live = LIVE;
        live.version_id = HISTORY.version_id;
        assert_eq!(plan(HISTORY, live), Err(InvalidSource));

        let mut stale = DELETED;
        stale.generation = 6;
        assert_eq!(plan(TRASH, stale), Err(InvalidGeneration));
        let mut old_trash = TRASH;
        old_trash.generation = 6;
        assert_eq!(plan(old_trash, DELETED), Err(InvalidGeneration));
        for generation in [0, 7, 8] {
            let source = RestoreSource {
                generation,
                ..HISTORY
            };
            assert_eq!(plan(source, LIVE), Err(InvalidGeneration));
        }
    }

    #[test]
    fn rejects_purged_sources_and_heads_even_during_conflict() {
        let mut newer = LIVE;
        newer.generation = 8;
        let mut purged = HISTORY;
        purged.origin = Origin::Purged;
        assert_eq!(plan(purged, newer), Err(Purged));
        newer.state = FileState::Purged;
        assert_eq!(plan(TRASH, newer), Err(Purged));
    }

    #[test]
    fn purge_deadline_is_exclusive_even_with_a_legal_hold() {
        let history = RestoreSource {
            origin: Origin::VersionHistory {
                purge_at_secs: Some(20),
            },
            ..HISTORY
        };
        for (mut source, head) in [(TRASH, DELETED), (history, LIVE)] {
            source.protection.legal_hold = true;
            source.protection.strong_reference = Some(source.sha256);
            assert!(plan(source, head).is_ok());
            for now in [20, u64::MAX] {
                assert_eq!(
                    plan_restore(REQUEST, source, head, b"abc", now),
                    Err(Expired)
                );
            }
        }
        assert_eq!(
            plan_restore(REQUEST, TRASH, DELETED, b"abc", 9),
            Err(InvalidSource)
        );
        let invalid = RestoreSource {
            origin: Origin::RecycleBin {
                deleted_at_secs: 10,
                purge_at_secs: 10,
            },
            ..TRASH
        };
        assert_eq!(plan(invalid, DELETED), Err(InvalidSource));
    }

    #[test]
    fn zero_worm_deadline_cannot_be_treated_as_expired_on_restore() {
        let newer = FileHead {
            generation: 8,
            ..LIVE
        };
        for (mut source, head) in [(TRASH, DELETED), (HISTORY, LIVE), (HISTORY, newer)] {
            source.protection.worm_until_secs = Some(0);
            assert_eq!(plan(source, head), Err(InvalidSource));
            source.protection.strong_reference = Some(source.sha256);
            assert_eq!(plan(source, head), Err(InvalidSource));
        }
    }

    #[test]
    fn each_protection_requires_the_original_strong_reference() {
        for (delete_protected, legal_hold, worm_until_secs) in [
            (true, false, None),
            (false, true, Some(19)),
            (false, false, Some(20)),
        ] {
            let mut source = TRASH;
            source.protection = Protection {
                delete_protected,
                legal_hold,
                worm_until_secs,
                strong_reference: None,
            };
            assert_eq!(plan(source, DELETED), Err(InvalidProtectedReference));
            source.protection.strong_reference = Some([0; 32]);
            assert_eq!(plan(source, DELETED), Err(InvalidProtectedReference));
            source.protection.strong_reference = Some(source.sha256);
            assert_eq!(plan(source, DELETED).map(|p| p.source), Ok(source));
        }
        let mut expired_worm = HISTORY;
        expired_worm.protection.worm_until_secs = Some(19);
        assert!(plan(expired_worm, LIVE).is_ok());
    }

    #[test]
    fn verifies_content_for_every_destination() {
        let newer = FileHead {
            generation: 8,
            ..LIVE
        };
        for (source, head) in [(TRASH, DELETED), (HISTORY, LIVE), (HISTORY, newer)] {
            assert_eq!(
                plan_restore(REQUEST, source, head, b"abd", 19),
                Err(DigestMismatch)
            );
        }
    }

    #[test]
    fn empty_files_still_require_their_exact_digest() {
        let mut empty = HISTORY;
        empty.sha256 = Sha256::digest(b"").into();
        let restored = plan_restore(REQUEST, empty, LIVE, b"", 19);
        assert_eq!(restored.map(|p| p.action), Ok(AppendRevision));
        assert_eq!(plan(empty, LIVE), Err(DigestMismatch));
    }
}
