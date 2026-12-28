//! In-memory Notes lifecycle. Only explicit history access can recover a
//! deleted payload. Sync carries the tombstone without the retained body.

use serde_json::json;
use setjoin_notes::note_dual_sync::{
    Content::{Text, Tombstone},
    Device::{A, B},
    DualSync, Scope, Snapshot, SyncError, View,
};
use setjoin_notes::page_history_gc_guard::{self as gc, GcError, RetentionPolicy, SweepGuard};
use setjoin_notes::recovery::{
    Grants, LiveAccess, PageHistory, PageId, PageKey, Policy, Protection, RecoveryError, Revision,
};

const NOTE: Scope = Scope {
    tenant_id: 11,
    user_id: 22,
    note_id: [3; 16],
};
const OTHER: Scope = Scope {
    tenant_id: 44,
    ..NOTE
};
const NOTEBOOK: gc::Scope = gc::Scope {
    tenant_id: NOTE.tenant_id,
    notebook_id: [5; 16],
};

fn owner() -> LiveAccess {
    LiveAccess {
        key: PageKey {
            owner: NOTE.user_id,
            section: [6; 16],
            page: PageId::PrivateOriginal(NOTE.note_id),
        },
        actor: NOTE.user_id,
        protection: Protection::Open,
        grants: Grants::new(),
        policy: Policy::Clear,
        readable_mail: Default::default(),
    }
}

fn deleted_history() -> Vec<Revision> {
    let revision = |number, text: &str| Revision {
        number,
        deleted: false,
        grants: Grants::new(),
        policy: Policy::Clear,
        title: "Agenda".into(),
        body: json!({
            "type": "doc",
            "content": [{
                "type": "paragraph",
                "content": [{"type": "text", "text": text}]
            }]
        }),
        attachments: vec![[7; 16]],
        mail_refs: vec![],
    };
    let edited = revision(2, "Reviewed");
    let deleted = Revision {
        number: 3,
        deleted: true,
        ..edited.clone()
    };
    vec![revision(1, "Draft"), edited, deleted]
}

#[test]
fn only_explicit_restore_makes_the_retained_version_live_again() -> Result<(), RecoveryError> {
    let mut live = owner();
    let mut history = PageHistory::load(live.key, deleted_history())?;
    assert_eq!(history.current(&live), Err(RecoveryError::Unavailable));
    for version in [2, 3] {
        assert_eq!(
            history.cached(&live, version),
            Err(RecoveryError::Unavailable)
        );
    }

    let edit = history.compare(&live, 1, 2)?;
    assert!(edit.content_changed());
    assert_eq!(edit.before.search_text, "Draft");
    assert_eq!(edit.after.search_text, "Reviewed");
    let deletion = history.compare(&live, 2, 3)?;
    assert!(!deletion.before.deleted);
    assert!(deletion.after.deleted);
    assert!(!deletion.content_changed());

    for policy in [Policy::Retention, Policy::LegalHold] {
        live.policy = policy;
        assert_eq!(
            history.restore(&live, 3, 3),
            Err(RecoveryError::PolicyBlocked(policy))
        );
        assert_eq!(history.current(&live), Err(RecoveryError::Unavailable));
    }
    live.policy = Policy::Clear;
    assert_eq!(history.restore(&live, 3, 3)?, 4);
    assert_eq!(
        history.restore(&live, 3, 1),
        Err(RecoveryError::StaleRevision)
    );
    let restored = history.cached(&live, 4)?;
    assert_eq!(restored.restored_from, Some(3));
    assert_eq!(restored.search_text, "Reviewed");
    assert_eq!(restored.attachments, &[[7; 16]]);
    let recovery = history.compare(&live, 3, 4)?;
    assert!(recovery.before.deleted);
    assert!(!recovery.after.deleted);
    assert!(!recovery.content_changed());
    Ok(())
}

#[test]
fn sweep_preserves_the_deleted_head_and_respects_the_cutoff_after_restore() -> Result<(), GcError> {
    let live = owner();
    let revisions = deleted_history();
    let mut rows: Vec<_> = revisions
        .iter()
        .map(|revision| gc::Revision {
            scope: NOTEBOOK,
            page_id: NOTE.note_id,
            head_revision: 3,
            legal_hold: Some(false),
            number: revision.number,
            created_at_utc: revision.number * 10,
            content_bytes: revision.body.to_string().len() as u64,
            pinned: Some(false),
        })
        .collect();
    let policy = RetentionPolicy {
        retention_secs: 60,
        keep_latest: 1,
        max_batch_count: 10,
        max_batch_bytes: 4096,
    };
    let candidates = |plan: gc::SweepPlan| {
        plan.candidates
            .into_iter()
            .map(|c| (c.revision, c.expected_head))
            .collect::<Vec<_>>()
    };
    // Without a restore, even an expired tombstone is still the head.
    let mut deleted = SweepGuard::new(NOTEBOOK, 0)?;
    assert_eq!(
        candidates(deleted.plan_sweep(policy, 91, &rows)?),
        [(1, 3), (2, 3)]
    );

    // In a second timeline the owner restores the note before expiry.
    let mut history = PageHistory::load(live.key, revisions).expect("valid deleted history");
    let head = history.restore(&live, 3, 3).expect("owner restore");
    for row in &mut rows {
        row.head_revision = head;
    }
    rows.push(gc::Revision {
        number: head,
        created_at_utc: 85,
        ..rows[2]
    });
    let mut guard = SweepGuard::new(NOTEBOOK, 0)?;
    let mut mixed = rows.clone();
    mixed[0].scope.tenant_id = OTHER.tenant_id;
    assert_eq!(
        guard.plan_sweep(policy, 100, &mixed),
        Err(GcError::InvalidScope)
    );
    // The rejected batch must not advance the clock. Retention includes
    // the exact deadline, even though the tombstone is no longer the head.
    let deadline = rows[2].created_at_utc + policy.retention_secs;
    assert_eq!(
        candidates(guard.plan_sweep(policy, deadline, &rows)?),
        [(1, 4), (2, 4)]
    );
    assert_eq!(
        candidates(guard.plan_sweep(policy, deadline + 1, &rows)?),
        [(1, 4), (2, 4), (3, 4)]
    );
    Ok(())
}

#[test]
fn delete_and_replay_stay_in_one_tenant_even_with_identical_ids() -> Result<(), SyncError> {
    let initial = Snapshot {
        scope: NOTE,
        revision: 1,
        content: Text("Draft"),
    };
    let mut local = DualSync::new(NOTE, initial)?;
    let foreign = Snapshot {
        scope: OTHER,
        content: Text("Independent"),
        ..initial
    };
    let mut peer = DualSync::new(OTHER, foreign)?;
    let edit = local.write(NOTE, A, 1, Text("Reviewed"))?;
    let edited = Snapshot {
        scope: NOTE,
        revision: 2,
        content: Text("Reviewed"),
    };
    assert_eq!(local.deliver(NOTE, &edit)?, View::Current(edited));
    assert_eq!(local.view(OTHER, B), Err(SyncError::Denied));
    assert!(matches!(
        local.write(OTHER, B, 2, Tombstone),
        Err(SyncError::Denied)
    ));
    assert_eq!(local.verify_convergence(NOTE)?, View::Current(edited));

    let delete = local.write(NOTE, A, 2, Tombstone)?;
    assert_eq!(peer.deliver(OTHER, &delete), Err(SyncError::Denied));
    assert_eq!(peer.verify_convergence(OTHER)?, View::Current(foreign));
    assert_eq!(local.deliver(OTHER, &delete), Err(SyncError::Denied));
    assert_eq!(
        local.verify_convergence(NOTE),
        Err(SyncError::PendingDelivery)
    );

    let deleted = View::Current(Snapshot {
        scope: NOTE,
        revision: 3,
        content: Tombstone,
    });
    for delivery in [&delete, &edit, &delete] {
        assert_eq!(local.deliver(NOTE, delivery)?, deleted);
    }
    assert_eq!(local.verify_convergence(NOTE)?, deleted);
    assert!(matches!(
        local.write(NOTE, B, 3, Text("Late edit")),
        Err(SyncError::Deleted)
    ));
    Ok(())
}
