//! H05 Stage A. Plan and verify one isolated Drive batch without I/O.
//! The caller supplies fresh authorized scope and a complete, consistent
//! readback of the batch's committed history. Never treat a failed lookup
//! as absence. Neither a plan nor a checkpoint authorizes writes or release.
#![forbid(unsafe_code)]

use crate::git_blob_gc_plan::BlobDigest;
use sha2::{Digest as _, Sha256};
use std::collections::{BTreeMap, BTreeSet};

pub const MAX_REVISIONS: usize = 65_536;
pub const MAX_PATH_BYTES: usize = 4_096;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BatchError {
    InvalidId,
    ScopeMismatch,
    EmptyManifest,
    InputLimit,
    InvalidPath,
    PathCollision,
    DuplicateRevision,
    RevisionGap,
    VersionMismatch,
    PathMismatch,
    DigestMismatch,
    SizeMismatch,
    Overflow,
    ManifestChanged,
    UnexpectedRevision,
    ConflictingReadback,
    TargetIdentityMismatch,
    MissingReceiptTarget,
    Incomplete,
}

/// Server-assigned batch in a single authorized quarantine space.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BatchScope {
    pub tenant_id: i64,
    pub space_id: i64,
    pub batch_id: i64,
}

impl BatchScope {
    fn check(self, actual: Self) -> Result<(), BatchError> {
        if self != actual {
            return Err(BatchError::ScopeMismatch);
        }
        Ok(())
    }
}

/// Stable idempotency key within the batch. Each file's history starts at
/// revision one and advances on every operation, including a pure rename.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct RevisionKey {
    pub file_id: i64,
    pub revision: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FileRevision<'a> {
    pub scope: BatchScope,
    pub key: RevisionKey,
    /// One-based content version. A rename alone retains this number.
    pub version: u64,
    /// Exact batch-relative path at this revision.
    pub path: &'a str,
    pub bytes: u64,
    pub sha256: BlobDigest,
}

impl FileRevision<'_> {
    fn check_content(&self, other: &FileRevision<'_>) -> Result<(), BatchError> {
        if self.sha256 != other.sha256 {
            return Err(BatchError::DigestMismatch);
        }
        if self.bytes != other.bytes {
            return Err(BatchError::SizeMismatch);
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PlannedRevision<'a> {
    pub source: FileRevision<'a>,
    pub rename_from: Option<&'a str>,
    pub write_content: bool,
}

/// History returned by the isolated target, mapped back to the source key.
/// Obtain the scope, version and path from storage and hash the bytes read
/// back independently of the source manifest and upload acknowledgement.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TargetReadback<'a> {
    pub target_file_id: i64,
    pub observed: FileRevision<'a>,
}

impl TargetReadback<'_> {
    // Scope and revision key have already been matched by the batch.
    fn verify(&self, source: &FileRevision<'_>) -> Result<(), BatchError> {
        if self.observed.version != source.version {
            return Err(BatchError::VersionMismatch);
        }
        if self.observed.path != source.path {
            return Err(BatchError::PathMismatch);
        }
        source.check_content(&self.observed)
    }
}

#[derive(Debug, PartialEq, Eq)]
#[must_use]
pub struct BatchPlan<'a> {
    scope: BatchScope,
    manifest_sha256: BlobDigest,
    steps: Vec<PlannedRevision<'a>>,
    content_bytes: u64,
}

fn validate_path(path: &str) -> Result<(), BatchError> {
    if path.len() > MAX_PATH_BYTES
        || path.contains(['\\', ':'])
        || path.chars().any(char::is_control)
        || path
            .split('/')
            .any(|part| part.trim().is_empty() || matches!(part, "." | ".."))
    {
        return Err(BatchError::InvalidPath);
    }
    Ok(())
}

fn plan_revision<'a>(
    previous: Option<FileRevision<'a>>,
    source: FileRevision<'a>,
) -> Result<PlannedRevision<'a>, BatchError> {
    let mut step = PlannedRevision {
        source,
        rename_from: None,
        write_content: true,
    };
    let Some(prior) = previous else {
        if source.key.revision != 1 {
            return Err(BatchError::RevisionGap);
        }
        if source.version != 1 {
            return Err(BatchError::VersionMismatch);
        }
        return Ok(step);
    };
    if prior.key == source.key {
        return Err(BatchError::DuplicateRevision);
    }
    if prior.key.revision.checked_add(1) != Some(source.key.revision) {
        return Err(BatchError::RevisionGap);
    }
    if prior.path != source.path {
        step.rename_from = Some(prior.path);
    }
    if source.version == prior.version && step.rename_from.is_some() {
        prior.check_content(&source)?;
        step.write_content = false;
    } else if prior.version.checked_add(1) != Some(source.version) {
        return Err(BatchError::VersionMismatch);
    }
    Ok(step)
}

/// Plan in stable file/revision order without modifying the input or any
/// receipts. Count logical content writes, including equal-byte versions.
pub fn dry_run<'a>(
    scope: BatchScope,
    manifest: &[FileRevision<'a>],
) -> Result<BatchPlan<'a>, BatchError> {
    if scope.tenant_id <= 0 || scope.space_id <= 0 || scope.batch_id <= 0 {
        return Err(BatchError::InvalidId);
    }
    if manifest.is_empty() {
        return Err(BatchError::EmptyManifest);
    }
    if manifest.len() > MAX_REVISIONS {
        return Err(BatchError::InputLimit);
    }
    let mut ordered = manifest.to_vec();
    ordered.sort_unstable_by_key(|row| row.key);
    let mut steps = Vec::with_capacity(ordered.len());
    let mut content_bytes = 0_u64;
    let mut heads = BTreeMap::new();
    let mut sizes = BTreeMap::new();
    let mut hash = Sha256::new();
    hash.update(b"setjoin/drive/quarantine/v1");
    hash.update(scope.tenant_id.to_be_bytes());
    hash.update(scope.space_id.to_be_bytes());
    hash.update(scope.batch_id.to_be_bytes());
    for row in ordered {
        scope.check(row.scope)?;
        if row.key.file_id <= 0 {
            return Err(BatchError::InvalidId);
        }
        validate_path(row.path)?;
        if row.sha256 == [0; 32] {
            return Err(BatchError::DigestMismatch);
        }
        if sizes
            .insert(row.sha256, row.bytes)
            .is_some_and(|n| n != row.bytes)
        {
            return Err(BatchError::SizeMismatch);
        }
        let step = plan_revision(heads.insert(row.key.file_id, row), row)?;
        if step.write_content {
            content_bytes = content_bytes
                .checked_add(row.bytes)
                .ok_or(BatchError::Overflow)?;
        }
        // Fixed-width fields and a length-prefixed path bind even the
        // unprocessed suffix of the manifest to the pause checkpoint.
        hash.update(row.key.file_id.to_be_bytes());
        hash.update(row.key.revision.to_be_bytes());
        hash.update(row.version.to_be_bytes());
        hash.update(row.bytes.to_be_bytes());
        hash.update(row.sha256);
        let len = u64::try_from(row.path.len()).map_err(|_| BatchError::Overflow)?;
        hash.update(len.to_be_bytes());
        hash.update(row.path.as_bytes());
        steps.push(step);
    }
    let mut paths = BTreeSet::new();
    for head in heads.values() {
        if !paths.insert(head.path) {
            return Err(BatchError::PathCollision);
        }
    }
    if crate::has_file_directory_collision(&paths) {
        return Err(BatchError::PathCollision);
    }
    Ok(BatchPlan {
        scope,
        manifest_sha256: hash.finalize().into(),
        steps,
        content_bytes,
    })
}

/// Owned pause state. Each receipt pins the target file for a verified
/// revision. The manifest digest binds the complete expected history.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Checkpoint {
    pub scope: BatchScope,
    pub manifest_sha256: BlobDigest,
    pub receipts: BTreeMap<RevisionKey, i64>,
}

#[derive(Debug, PartialEq, Eq)]
#[must_use]
pub struct Progress<'a> {
    checkpoint: Checkpoint,
    pending: Vec<PlannedRevision<'a>>,
}

impl<'a> Progress<'a> {
    pub fn pending(&self) -> &[PlannedRevision<'a>] {
        &self.pending
    }

    pub fn pause(self) -> Checkpoint {
        self.checkpoint
    }

    pub fn verify_complete(self) -> Result<Checkpoint, BatchError> {
        if !self.pending.is_empty() {
            return Err(BatchError::Incomplete);
        }
        Ok(self.checkpoint)
    }
}

impl<'a> BatchPlan<'a> {
    pub fn steps(&self) -> &[PlannedRevision<'a>] {
        &self.steps
    }

    pub fn content_bytes(&self) -> u64 {
        self.content_bytes
    }

    /// Pass None on first inspection. Reconcile a fresh complete snapshot
    /// on every resume. An observed commit recovers a lost acknowledgement,
    /// while a vanished commit must never be scheduled a second time.
    pub fn resume(
        &self,
        scope: BatchScope,
        saved: Option<&Checkpoint>,
        target: &[TargetReadback<'_>],
    ) -> Result<Progress<'a>, BatchError> {
        self.scope.check(scope)?;
        if let Some(saved) = saved {
            scope.check(saved.scope)?;
            if saved.manifest_sha256 != self.manifest_sha256 {
                return Err(BatchError::ManifestChanged);
            }
        }
        if target.len() > MAX_REVISIONS {
            return Err(BatchError::InputLimit);
        }
        let mut history = BTreeMap::new();
        for &readback in target {
            scope.check(readback.observed.scope)?;
            if readback.target_file_id <= 0 {
                return Err(BatchError::InvalidId);
            }
            if history
                .insert(readback.observed.key, readback)
                .is_some_and(|prior| prior != readback)
            {
                return Err(BatchError::ConflictingReadback);
            }
        }

        let mut pending = Vec::new();
        let mut receipts = BTreeMap::new();
        let mut target_files = BTreeSet::new();
        for &step in &self.steps {
            let key = step.source.key;
            let Some(readback) = history.remove(&key) else {
                pending.push(step);
                continue;
            };
            readback.verify(&step.source)?;

            // Each file claims a distinct target at revision one. Every
            // successor must extend that same verified prefix.
            let id = readback.target_file_id;
            let valid_target = if key.revision == 1 {
                target_files.insert(id)
            } else {
                let previous = RevisionKey {
                    revision: key.revision.checked_sub(1).ok_or(BatchError::RevisionGap)?,
                    ..key
                };
                receipts.get(&previous).ok_or(BatchError::RevisionGap)? == &id
            };
            if !valid_target {
                return Err(BatchError::TargetIdentityMismatch);
            }
            receipts.insert(key, id);
        }
        if !history.is_empty() {
            return Err(BatchError::UnexpectedRevision);
        }
        if let Some(saved) = saved {
            for (key, id) in &saved.receipts {
                match receipts.get(key) {
                    None => return Err(BatchError::MissingReceiptTarget),
                    Some(current) if current != id => {
                        return Err(BatchError::TargetIdentityMismatch)
                    }
                    Some(_) => {}
                }
            }
        }
        Ok(Progress {
            checkpoint: Checkpoint {
                scope,
                manifest_sha256: self.manifest_sha256,
                receipts,
            },
            pending,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SCOPE: BatchScope = BatchScope {
        tenant_id: 12,
        space_id: 34,
        batch_id: 56,
    };
    const FIRST: FileRevision<'static> = FileRevision {
        scope: SCOPE,
        key: RevisionKey {
            file_id: 7,
            revision: 1,
        },
        version: 1,
        path: "docs/first.txt",
        bytes: 4,
        sha256: [1; 32],
    };
    const RENAME: FileRevision<'static> = FileRevision {
        key: RevisionKey {
            revision: 2,
            ..FIRST.key
        },
        path: "docs/second.txt",
        ..FIRST
    };
    const EDIT: FileRevision<'static> = FileRevision {
        key: RevisionKey {
            revision: 3,
            ..FIRST.key
        },
        version: 2,
        path: "docs/final.txt",
        sha256: [2; 32],
        ..FIRST
    };
    const COPY: FileRevision<'static> = FileRevision {
        key: RevisionKey {
            file_id: 8,
            ..FIRST.key
        },
        path: "copy.txt",
        ..FIRST
    };

    fn read(observed: FileRevision<'_>) -> TargetReadback<'_> {
        TargetReadback {
            target_file_id: 90,
            observed,
        }
    }

    #[test]
    fn dry_run_is_canonical_and_counts_content_not_renames() {
        let manifest = [EDIT, FIRST, RENAME];
        let plan = dry_run(SCOPE, &manifest).unwrap();
        assert_eq!(manifest, [EDIT, FIRST, RENAME]);
        assert_eq!(plan, dry_run(SCOPE, &[FIRST, RENAME, EDIT]).unwrap());
        assert_eq!(plan.content_bytes(), 8);
        assert_eq!(
            plan.steps(),
            &[
                PlannedRevision {
                    source: FIRST,
                    rename_from: None,
                    write_content: true
                },
                PlannedRevision {
                    source: RENAME,
                    rename_from: Some(FIRST.path),
                    write_content: false
                },
                PlannedRevision {
                    source: EDIT,
                    rename_from: Some(RENAME.path),
                    write_content: true
                },
            ]
        );
        let empty = plan.resume(SCOPE, None, &[]).unwrap();
        assert_eq!(empty.pending(), plan.steps());
        assert!(empty.pause().receipts.is_empty());
    }

    #[test]
    fn resume_recovers_lost_ack_and_repeated_evidence_only_once() {
        let plan = dry_run(SCOPE, &[FIRST, RENAME, EDIT]).unwrap();
        let paused = plan.resume(SCOPE, None, &[read(FIRST)]).unwrap().pause();
        // The rename committed after the checkpoint, but its reply was lost.
        let observed = [read(RENAME), read(FIRST), read(RENAME)];
        let resumed = plan.resume(SCOPE, Some(&paused), &observed).unwrap();
        assert_eq!(resumed.pending(), &plan.steps()[2..]);
        let next = resumed.pause();
        assert_eq!(paused.receipts.len(), 1);
        assert_eq!(next.receipts.len(), 2);
        assert_eq!(
            plan.resume(SCOPE, Some(&next), &observed).unwrap().pause(),
            next
        );
        let all = [read(EDIT), read(RENAME), read(FIRST)];
        let completed = plan
            .resume(SCOPE, Some(&next), &all)
            .unwrap()
            .verify_complete()
            .unwrap();
        assert_eq!(completed.receipts.len(), 3);
        assert_eq!(
            plan.resume(SCOPE, Some(&completed), &all)
                .unwrap()
                .verify_complete(),
            Ok(completed)
        );
    }

    #[test]
    fn missing_history_is_never_success_or_a_blind_retry() {
        let plan = dry_run(SCOPE, &[FIRST, RENAME, EDIT]).unwrap();
        let first = [read(FIRST)];
        let partial = plan.resume(SCOPE, None, &first).unwrap();
        assert_eq!(partial.verify_complete(), Err(BatchError::Incomplete));
        let saved = plan.resume(SCOPE, None, &first).unwrap().pause();
        assert_eq!(
            plan.resume(SCOPE, Some(&saved), &[]),
            Err(BatchError::MissingReceiptTarget)
        );
        assert_eq!(
            plan.resume(SCOPE, None, &[read(FIRST), read(EDIT)]),
            Err(BatchError::RevisionGap)
        );
        let changed = FileRevision {
            sha256: [3; 32],
            ..EDIT
        };
        let revised = dry_run(SCOPE, &[FIRST, RENAME, changed]).unwrap();
        assert_eq!(
            revised.resume(SCOPE, Some(&saved), &first),
            Err(BatchError::ManifestChanged)
        );
    }

    #[test]
    fn same_length_and_correct_head_cannot_hide_bad_history() {
        let plan = dry_run(SCOPE, &[FIRST, RENAME, EDIT]).unwrap();
        let saved = plan
            .resume(SCOPE, None, &[read(FIRST), read(RENAME)])
            .unwrap()
            .pause();
        for (bad, error) in [
            (
                FileRevision {
                    sha256: EDIT.sha256,
                    ..RENAME
                },
                BatchError::DigestMismatch,
            ),
            (
                FileRevision { bytes: 3, ..RENAME },
                BatchError::SizeMismatch,
            ),
            (
                FileRevision {
                    version: 2,
                    ..RENAME
                },
                BatchError::VersionMismatch,
            ),
            (
                FileRevision {
                    path: FIRST.path,
                    ..RENAME
                },
                BatchError::PathMismatch,
            ),
        ] {
            let rows = [read(FIRST), read(bad), read(EDIT)];
            assert_eq!(plan.resume(SCOPE, Some(&saved), &rows), Err(error));
        }
    }

    #[test]
    fn scope_is_rechecked_at_each_boundary() {
        let plan = dry_run(SCOPE, &[FIRST]).unwrap();
        let saved = plan.resume(SCOPE, None, &[read(FIRST)]).unwrap().pause();
        for scope in [
            BatchScope {
                tenant_id: 13,
                ..SCOPE
            },
            BatchScope {
                space_id: 35,
                ..SCOPE
            },
            BatchScope {
                batch_id: 57,
                ..SCOPE
            },
        ] {
            let foreign = FileRevision { scope, ..FIRST };
            assert_eq!(dry_run(SCOPE, &[foreign]), Err(BatchError::ScopeMismatch));
            assert_eq!(
                plan.resume(scope, None, &[]),
                Err(BatchError::ScopeMismatch)
            );
            assert_eq!(
                plan.resume(SCOPE, None, &[read(foreign)]),
                Err(BatchError::ScopeMismatch)
            );
            let wrong = Checkpoint {
                scope,
                ..saved.clone()
            };
            assert_eq!(
                plan.resume(SCOPE, Some(&wrong), &[read(FIRST)]),
                Err(BatchError::ScopeMismatch)
            );
        }
    }

    #[test]
    fn files_progress_independently_without_aliasing_or_changing_targets() {
        let plan = dry_run(SCOPE, &[FIRST, RENAME, COPY]).unwrap();
        let copy = TargetReadback {
            target_file_id: 91,
            ..read(COPY)
        };
        let partial = plan.resume(SCOPE, None, &[copy]).unwrap();
        assert_eq!(partial.pending(), &plan.steps()[..2]);
        let saved = partial.pause();
        assert_eq!(
            plan.resume(SCOPE, Some(&saved), &[read(COPY)]),
            Err(BatchError::TargetIdentityMismatch)
        );
        let fork = TargetReadback {
            target_file_id: 92,
            ..read(RENAME)
        };
        for rows in [[read(FIRST), read(COPY)], [read(FIRST), fork]] {
            assert_eq!(
                plan.resume(SCOPE, None, &rows),
                Err(BatchError::TargetIdentityMismatch)
            );
        }
        let conflict = TargetReadback {
            target_file_id: 92,
            ..copy
        };
        assert_eq!(
            plan.resume(SCOPE, None, &[copy, conflict]),
            Err(BatchError::ConflictingReadback)
        );
        assert_eq!(
            plan.resume(SCOPE, None, &[read(EDIT)]),
            Err(BatchError::UnexpectedRevision)
        );
    }

    #[test]
    fn invalid_source_histories_fail_before_planning() {
        for (next, error) in [
            (FIRST, BatchError::DuplicateRevision),
            (EDIT, BatchError::RevisionGap),
            (
                FileRevision {
                    version: 3,
                    ..RENAME
                },
                BatchError::VersionMismatch,
            ),
            (
                FileRevision {
                    path: FIRST.path,
                    ..RENAME
                },
                BatchError::VersionMismatch,
            ),
            (
                FileRevision {
                    sha256: [3; 32],
                    ..RENAME
                },
                BatchError::DigestMismatch,
            ),
            (
                FileRevision {
                    path: FIRST.path,
                    ..COPY
                },
                BatchError::PathCollision,
            ),
        ] {
            assert_eq!(dry_run(SCOPE, &[FIRST, next]), Err(error));
        }
        for path in ["", "/root", "../escape", "a//b", "a\\b", "x\0y"] {
            assert_eq!(
                dry_run(SCOPE, &[FileRevision { path, ..FIRST }]),
                Err(BatchError::InvalidPath)
            );
        }
        assert_eq!(dry_run(SCOPE, &[]), Err(BatchError::EmptyManifest));
    }

    #[test]
    fn only_current_file_paths_can_collide_with_directories() {
        let nested = FileRevision {
            path: "docs/first.txt/archive/copy.txt",
            ..COPY
        };
        assert_eq!(
            dry_run(SCOPE, &[FIRST, nested]),
            Err(BatchError::PathCollision)
        );
        assert!(dry_run(SCOPE, &[FIRST, RENAME, nested]).is_ok());
    }

    #[test]
    fn identical_versions_remain_distinct_and_byte_totals_are_checked() {
        let second = FileRevision {
            key: RENAME.key,
            version: 2,
            ..FIRST
        };
        let plan = dry_run(SCOPE, &[FIRST, second]).unwrap();
        assert_eq!(plan.content_bytes(), 8);
        assert_eq!(
            plan.resume(SCOPE, None, &[read(FIRST)]).unwrap().pending(),
            &plan.steps()[1..]
        );
        let huge = FileRevision {
            bytes: u64::MAX,
            ..FIRST
        };
        assert_eq!(dry_run(SCOPE, &[huge, COPY]), Err(BatchError::SizeMismatch));
        let distinct = FileRevision {
            sha256: [3; 32],
            ..COPY
        };
        assert_eq!(dry_run(SCOPE, &[huge, distinct]), Err(BatchError::Overflow));
    }
}
