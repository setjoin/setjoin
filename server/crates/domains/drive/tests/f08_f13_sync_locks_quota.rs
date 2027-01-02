#![forbid(unsafe_code)]

use setjoin_contracts::{
    authority::{AuthorityKey, ResourceScope},
    ids::{ActorId, Generation, SpaceId},
};
use setjoin_drive::{
    git_blob_size_guard::{check_blob_upload, BlobError, BlobPolicy, BlobUpload, ByteQuota},
    git_lfs_lock_table::{Access, LockError, LockTable},
    git_lfs_quota_guard::{
        Grant, LfsQuotaGuard, QuotaError, QuotaPolicy, TransferAccess, UploadDecision, Usage,
    },
    git_merge_trees::{merge_trees, Conflict, ConflictKind, EntryMode, TreeEntry},
    git_pack_delta_guard::RepoScope,
    git_pack_index::ObjectFormat,
    git_packfile_cap::{checked_delta_result_size, AdmissionError},
    git_ref_protect_guard::{Denial, RefProtectionGuard, RefScope},
    git_reflog_audit::{Change, Protection, RefPolicy},
    git_smart_http::RefUpdate,
    git_version_graph::{Commit, Oid, VersionGraph},
};
use sha2::{Digest, Sha256};
use std::sync::{Barrier, Mutex};
use std::thread;

fn repo() -> RepoScope {
    RepoScope {
        tenant_id: 7,
        space_id: SpaceId::new(8).unwrap(),
    }
}

fn writer(id: i64) -> AuthorityKey {
    AuthorityKey {
        actor: ActorId::new(id).unwrap(),
        scope: ResourceScope::Drive(repo().space_id),
        generation: Generation(1),
    }
}

#[test]
fn concurrent_writers_cannot_steal_a_case_insensitive_lock() {
    let writers = [writer(1), writer(2)];
    let paths = ["Art/Cover.psd", "art/cover.PSD"];
    let mut table = LockTable::default();
    for key in writers {
        table.observe_access(key, Access::Writer).unwrap();
    }
    let table = Mutex::new(table);
    let start = Barrier::new(2);
    let attempt = |i: usize| {
        start.wait();
        table.lock().unwrap().lock(writers[i], paths[i], 10)
    };
    let results = thread::scope(|scope| {
        let first = scope.spawn(|| attempt(0));
        let second = attempt(1);
        [first.join().unwrap(), second]
    });
    let winner = usize::from(results[1].is_ok());
    let loser = 1 - winner;
    let lock = results[winner].as_ref().unwrap();
    assert_eq!(lock.owner, writers[winner].actor);
    assert_eq!(lock.path, paths[winner]);
    assert_eq!(results[loser], Err(LockError::AlreadyLocked(lock.clone())));

    let mut table = table.into_inner().unwrap();
    assert_eq!(
        table.unlock(writers[loser], lock.id, true, 11, |_| unreachable!()),
        Err(LockError::Denied)
    );
    let page = table.verify(writers[loser], None, 2).unwrap();
    assert!(page.ours.is_empty());
    assert_eq!(page.theirs, std::slice::from_ref(lock));
    assert_eq!(
        table.observe_access(writers[winner], Access::Revoked),
        Ok(1)
    );
    let replacement = table.lock(writers[loser], paths[loser], 12).unwrap();
    assert_eq!(replacement.id, lock.id + 1);
    assert_eq!(
        table.lock(writers[winner], paths[winner], 13),
        Err(LockError::Denied)
    );
}

#[test]
fn lfs_refusals_preserve_pending_storage_and_download_charges() -> Result<(), QuotaError> {
    let tenant_id = repo().tenant_id;
    let mut guard = LfsQuotaGuard::new(
        QuotaPolicy {
            tenant_id,
            storage_limit_bytes: 5,
            download_limit_bytes: 4,
            ttl_secs: 60,
        },
        1,
        0,
    )?;
    let access = |request| TransferAccess {
        repo: repo(),
        request,
        now_secs: 10,
        current: Some(Grant {
            tenant_id,
            authority: request,
            can_upload: true,
            can_download: true,
        }),
    };
    let oid = format!("{:x}", Sha256::digest(b"data"));
    let other = format!("{:x}", Sha256::digest(b"x"));
    let owner = access(writer(1));
    let peer = access(writer(2));
    let UploadDecision::Reserved(receipt) = guard.reserve_upload(owner, &oid, 4)? else {
        panic!("first upload must reserve storage");
    };
    assert_eq!(
        guard.reserve_upload(peer, &other, 1),
        Err(QuotaError::QuotaExceeded)
    );
    assert_eq!(
        guard.usage()?,
        Usage {
            used_bytes: 1,
            reserved_bytes: 4,
            downloaded_bytes: 0
        }
    );
    guard.commit_upload(owner, receipt, b"data")?;
    assert_eq!(
        guard.reserve_upload(peer, &oid, 4)?,
        UploadDecision::AlreadyStored
    );
    assert_eq!(
        guard.reserve_upload(peer, &other, 1),
        Err(QuotaError::QuotaExceeded)
    );
    assert_eq!(guard.download(peer, &oid, 4, b"data")?, b"data");
    assert_eq!(
        guard.download(owner, &oid, 4, b"data"),
        Err(QuotaError::QuotaExceeded)
    );
    assert_eq!(
        guard.usage()?,
        Usage {
            used_bytes: 5,
            reserved_bytes: 0,
            downloaded_bytes: 4
        }
    );
    Ok(())
}

#[test]
fn pack_delta_checks_base_size_and_reconstructed_blob_budgets() {
    // Two-byte base length (128), four-byte result.
    let prefix = [0x80, 0x01, 4];
    assert_eq!(
        checked_delta_result_size(&prefix, 127),
        Err(AdmissionError::InvalidDelta)
    );
    let body = b"data";
    assert_eq!(
        checked_delta_result_size(&prefix, 128),
        Ok(body.len() as u64)
    );
    let oid = format!("{:x}", Sha256::digest(b"blob 4\0data"));
    let upload = BlobUpload {
        scope: repo(),
        oid: &oid,
        mode: EntryMode::Blob,
        body,
    };
    let exact = ByteQuota {
        limit_bytes: 10,
        used_bytes: 5,
        reserved_bytes: 1,
    };
    let short = ByteQuota {
        reserved_bytes: 2,
        ..exact
    };
    let policy = BlobPolicy {
        scope: repo(),
        format: ObjectFormat::Sha256,
        max_blob_bytes: 4,
        tenant: exact,
        repo: exact,
    };
    let accepted = check_blob_upload(policy, upload).unwrap();
    assert_eq!(accepted.raw_bytes, 4);
    assert_eq!(accepted.tenant_remaining_bytes, 0);
    assert_eq!(accepted.repo_remaining_bytes, 0);
    assert_eq!(
        check_blob_upload(
            BlobPolicy {
                tenant: short,
                ..policy
            },
            upload
        ),
        Err(BlobError::TenantQuotaExceeded)
    );
    assert_eq!(
        check_blob_upload(
            BlobPolicy {
                repo: short,
                ..policy
            },
            upload
        ),
        Err(BlobError::RepoQuotaExceeded)
    );
    assert_eq!(
        check_blob_upload(
            BlobPolicy {
                max_blob_bytes: 3,
                ..policy
            },
            upload
        ),
        Err(BlobError::BlobTooLarge)
    );
}

#[test]
fn protected_branch_rejects_even_an_admin_deleting_the_current_tip() {
    let mut graph = VersionGraph::default();
    let tip = graph
        .insert(Commit {
            tree: Oid([9; 32]),
            parents: vec![],
            name: "Editor".into(),
            email: "editor@example.com".into(),
            timestamp: 1,
            message: "Initial".into(),
        })
        .unwrap();
    graph.update_branch("main", None, tip).unwrap();
    let old = tip.to_string();
    let update = RefUpdate {
        name: "refs/heads/main",
        old: Some(&old),
        new: None,
    };
    let scope = RefScope {
        tenant_id: repo().tenant_id,
        authority: writer(1),
    };
    let evaluate = |protection, min_approvals| {
        let branch = RefPolicy {
            name: update.name,
            protection,
            compliance_pinned: false,
        };
        RefProtectionGuard {
            scope,
            access: Access::Admin,
            branch: &branch,
            min_approvals,
            graph: &graph,
        }
        .evaluate(scope, &update, &[], &[])
    };
    assert_eq!(
        evaluate(Protection::ProtectedBranch, 1),
        Err(Denial::ProtectedDeletion)
    );
    assert_eq!(
        evaluate(Protection::UnprotectedBranch, 0),
        Ok(Change::DeleteBranch)
    );
    assert_eq!(graph.branch("main"), Some(tip));
}

#[test]
fn three_way_merge_excludes_conflicts_but_keeps_independent_edits() {
    let blob = |path: &str, id| TreeEntry {
        path: path.into(),
        mode: EntryMode::Blob,
        oid: Oid([id; 32]),
    };
    let base = [blob("title", 1), blob("cover", 2), blob("notes", 3)];
    let ours = [blob("title", 4), blob("cover", 5), blob("notes", 3)];
    let theirs = [blob("title", 6), blob("notes", 7), blob("index", 8)];
    let plan = merge_trees(&base, &ours, &theirs).unwrap();
    assert!(!plan.is_clean());
    assert_eq!(
        plan.conflicts,
        [
            Conflict {
                path: "cover".into(),
                kind: ConflictKind::ModifyDelete
            },
            Conflict {
                path: "title".into(),
                kind: ConflictKind::BothModified
            },
        ]
    );
    assert_eq!(plan.merged, [blob("index", 8), blob("notes", 7)]);
    let reversed = merge_trees(&base, &theirs, &ours).unwrap();
    assert_eq!(reversed.conflicts[0].kind, ConflictKind::DeleteModify);
    assert_eq!(reversed.merged, plan.merged);
}
