//! Standalone Stage 0 checks. From this crate, with Node 24 and webmail dependencies
//! installed, compile with rustc --edition 2021 --test tests/h05_h11_team_file_batches.rs.
#![forbid(unsafe_code)]

use std::path::Path;
use std::process::Command;

#[path = "../src/migration_cutover_verify.rs"]
mod migration_cutover_verify;

// The team and file decisions live in webmail. Load those exact modules with
// Node's type stripping and resolve their extensionless relative TS imports.
fn scenario(body: &str) {
    let crate_dir = option_env!("CARGO_MANIFEST_DIR")
        .map(Path::new)
        .unwrap_or_else(|| Path::new(file!()).ancestors().nth(2).expect("crate root"));
    let setup = r#"
        import assert from 'node:assert/strict';
        import { registerHooks } from 'node:module';
        registerHooks({
            resolve(id, context, next) {
                return next(id.startsWith('../') && !id.endsWith('.ts') ? id + '.ts' : id, context);
            }
        });
    "#;
    let output = Command::new("node")
        .current_dir(crate_dir.join("../../../webmail/src/lib/migration"))
        .args(["--input-type=module", "--eval", &format!("{setup}\n{body}")])
        .output()
        .expect("launch Node in the webmail migration directory");
    assert!(
        output.status.success(),
        "migration scenario failed ({})\n{}",
        output.status,
        String::from_utf8_lossy(&output.stderr)
    );
}

#[test]
fn dry_run_and_resume_keep_corrupt_versions_quarantined_without_rewriting_peers() {
    scenario(
        r#"
        const { dryRunFileBatch, approveFileBatch, stepFileBatch, setFileBatchPaused } =
            await import('./isolatedFileBatchResume.ts');
        const scope = { batchId: 'batch', sourceId: 'source', stagingId: 'stage',
            synthetic: true, hidden: true, pageSize: 2 };
        const versions = ['a', 'b', 'c'].map(fileId => ({
            fileId, versionId: 'v1', name: fileId + '.txt', permissionRevision: 'p1',
            sha256: 'ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad'
        }));
        const preview = dryRunFileBatch(scope, versions);
        assert.deepEqual(preview.rows.map(row => row.difference), ['missing','missing','missing']);
        assert.equal('write' in preview, false);
        const approval = { approved: true, reportSha256: preview.reportSha256,
            approvedReadOnlyLocationId: 'archive' };
        const other = dryRunFileBatch({...scope, sourceId: 'other'}, versions);
        assert.throws(() => approveFileBatch(other, approval), RangeError);
        let batch = approveFileBatch(preview, approval);
        const miss = { type: 'lookup', receipt: null };
        function apply(index, event) {
            const step = stepFileBatch(batch, batch.items[index], event);
            batch = step.checkpoint;
            return step.write;
        }
        const read = (after, data) => ({ type: 'read', after, bytes: new TextEncoder().encode(data) });
        assert.equal(apply(0, miss), null);
        assert.equal(apply(0, read(versions[0], 'abd')), null);
        assert.equal(apply(1, miss), null);
        const pending = batch.items[1];
        const intent = apply(1, read(versions[1], 'abc'));
        assert.equal(intent.stagingId, scope.stagingId);
        assert.equal(intent.key, pending.key);
        const receipt = { ...versions[1], key: intent.key, targetVersionId: 'stored-b' };
        const found = { type: 'lookup', receipt };
        batch = setFileBatchPaused(batch, true);
        assert.equal(apply(1, found), null);
        batch = setFileBatchPaused(batch, false);
        assert.deepEqual(batch.items[0].state, { status: 'quarantined', reason: 'integrity' });
        assert.equal(batch.items[1].state.status, 'lookup');
        assert.equal(stepFileBatch(batch, pending, miss).checkpoint, batch);
        assert.equal(apply(1, found), null);
        assert.equal(batch.items[1].state.status, 'committed');
        assert.equal(batch.cursor, 0);
        assert.equal(stepFileBatch(batch, batch.items[2], miss).checkpoint, batch);
        "#,
    );
}

#[test]
fn legacy_channel_mentions_stay_silent_on_preview_restore_and_replay() {
    scenario(
        r#"
        const { channelHistoryImportSilent: run } = await import('./channelHistoryImportSilent.ts');
        const request = { enabled: true, channelAdminApproved: true, isolatedTarget: true,
            suppressNotifications: true, mode: 'restore', sourceId: 'one', teamId: 3, channelId: 4,
            messages: [{ channelId: 4, messageId: 5, seq: 1, originalAuthorId: 6,
                sentAt: '2025-01-01', editedAt: null, deletedAt: null, body: '@everyone',
                parentMessageId: null, quotedMessageId: null, attachmentIds: [7], mentionIds: [8] }] };
        const notifications = { push: 0, email: 0, mention: 0 };
        assert.deepEqual(run({...request, suppressNotifications: false}),
            { status: 'blocked', reason: 'suppression-required', notifications });
        assert.deepEqual(run({...request, mode: 'preview'}),
            { status: 'preview', wouldCreate: 1, duplicates: 0, notifications });
        const first = run(request);
        assert.equal(first.created, 1);
        assert.deepEqual(first.notifications, notifications);
        assert.equal(first.archive.suppressNotifications, true);
        assert.equal(first.archive.messages[0].body, '@everyone');
        assert.equal('mentionIds' in first.archive.messages[0], false);
        assert.deepEqual(run(request, first.archive),
            { status: 'restored', created: 0, duplicates: 1, notifications, archive: first.archive });
        assert.deepEqual(run({...request, sourceId: 'two'}, first.archive),
            { status: 'blocked', reason: 'invalid-source', notifications });
        "#,
    );
}

#[test]
fn matching_local_ids_cannot_transfer_inventory_between_organizations() {
    scenario(
        r#"
        const { createMigrationProject, reviewMigrationInventory } = await import('./migrationProjectAuth.ts');
        const project = (organizationId, actorOrg = organizationId) => createMigrationProject({
            enabled: true, organizationId, projectId: 'batch', sourceId: 'source',
            actor: { id: 'admin', organizationId: actorOrg, isOrganizationAdmin: true }
        });
        assert.equal(project('two', 'one').status, 'denied');
        const a = project('one'), b = project('two');
        for (const scope of ['files', 'teams']) {
            const binding = { scope, grantId: 'grant', project: a };
            const grant = { ...binding, kind: 'inventory', status: 'active',
                expiresAtMs: 50, coveredObjectIds: ['shared-id'] };
            const result = { ...binding, complete: true, objectIds: ['shared-id'] };
            const review = (p, g) => reviewMigrationInventory(p, scope, 10, g, result);
            assert.equal(review(a, grant).status, 'complete');
            const foreign = review(b, grant);
            assert.equal(foreign.status, 'denied');
            assert.deepEqual(foreign.coveredObjectIds, []);
            const stale = review(b, {...grant, project: b});
            assert.equal(stale.status, 'stale');
            for (const view of [foreign, stale]) {
                assert.deepEqual(view.inventoriedObjectIds, []);
                assert.equal(view.targetWrites, false);
            }
        }
        "#,
    );
}

#[test]
fn file_rollback_requires_both_fenced_revisions_and_the_original_window() {
    scenario(
        r#"
        const { freezeFileBatch, cutoverFileBatch, rollbackFileBatch, fileBatchWriteVerdict } =
            await import('./fileBatchFreezeCutover.ts');
        const window = { batchId: 'batch', freezeId: 'freeze' };
        const freeze = { ...window, sourceReadOnly: true, targetReadOnly: true,
            oldClientWrite: false, offlineReplay: false, browserWrite: false };
        const frozen = freezeFileBatch({...window, approvedFileIds: ['file'], retained: [],
            fileCutoverApproved: true, syntheticSource: true, isolatedTarget: true}, freeze);
        const file = { fileId: 'file', contentDigest: 'a'.repeat(64),
            historyDigest: 'b'.repeat(64), grants: ['reader'] };
        const moved = cutoverFileBatch(frozen, { freeze, scan: 'full', deltaReliable: false,
            complete: true, source: {...window, revision: 's1', files: [file]},
            target: {...window, revision: 't1', files: [{...file}]} });
        assert.equal(moved.phase, 'cut-over');
        const fence = { ...window, sourceRevision: 's1', targetRevision: 't1', bothReadOnly: true };
        for (const change of [{ sourceRevision: 's2' }, { targetRevision: 't2' },
            { freezeId: 'old' }, { batchId: 'other' }, { bothReadOnly: false }]) {
            const held = rollbackFileBatch(moved, {...fence, ...change});
            assert.equal(held.reason, 'reconciliation-required');
            assert.equal(held.writer, 'target');
            assert.equal(rollbackFileBatch(held, fence), held);
        }
        const restored = rollbackFileBatch(moved, fence);
        assert.equal(restored.phase, 'rolled-back');
        const write = side => fileBatchWriteVerdict(restored, {...window, fileId: 'file', side});
        assert.equal(write('source'), 'allow');
        assert.equal(write('target'), 'reject');
        "#,
    );
}

#[test]
fn reverse_file_repair_requires_current_approval_and_preserves_revocations() {
    scenario(
        r#"
        const { startFilePostCutover, replayFileDelta, planFileRecovery } =
            await import('./filePostCutoverDelta.ts');
        const scope = { runId: 'one', fileId: 'file' };
        const initial = { version: 1, name: 'plan.txt', contentId: 'old', readers: ['reader'] };
        const base = startFilePostCutover(scope, initial);
        const edit = { ...scope, side: 'target', cursor: 1,
            change: { kind: 'modify', baseVersion: 1, version: 2, contentId: 'new' } };
        assert.throws(() => replayFileDelta(base, {...edit, runId: 'two'}), /Wrong stream/);
        const updated = replayFileDelta(base, edit);
        assert.equal(planFileRecovery(updated, false, updated).action, 'pause-target');
        assert.equal(planFileRecovery(updated, true, base).action, 'keep-branches');
        assert.deepEqual(planFileRecovery(updated, true, updated), {
            action: 'reverse', expectedSourceVersion: 1, file: {...initial, version: 2, contentId: 'new'}
        });
        const revoked = replayFileDelta(updated, {...scope, side: 'source', cursor: 1,
            change: { kind: 'revoke', readerId: 'reader' }});
        assert.deepEqual(revoked.effectiveReaders, []);
        assert.deepEqual(planFileRecovery(revoked, true, updated),
            { action: 'forward-repair', fix: 'remove-unconfirmed-readers' });
        "#,
    );
}

#[test]
fn restore_reconciles_new_delivery_owner_and_attachment_after_folder_mapping() {
    use migration_cutover_verify::{
        verify_recovery, Attachment, Difference, Ledger, Mapping, Message, RecoveryAction,
        RecoveryDrill, RecoveryFailure, Snapshot,
    };

    let delivery = |id: &str, folder: &str, owner: &str, digest| Message {
        id: id.into(),
        owner: owner.into(),
        content_sha256: [1; 32],
        attachments: vec![Attachment {
            sha256: [digest; 32],
            size_bytes: 42,
        }],
        folder: folder.into(),
        tags: Default::default(),
        received_unix_ms: 1234,
        sent_unix_ms: None,
        read: false,
        flagged: false,
    };
    let owner = "team@example.org";
    let inventory = |messages| Snapshot {
        messages,
        unsupported: vec![],
    };
    let source = inventory(vec![delivery("old", "Legacy", owner, 2)]);
    let target = inventory(vec![delivery("old", "Team", owner, 2)]);
    let mapping = Mapping {
        folders: [("Legacy".into(), "Team".into())].into(),
        ..Mapping::default()
    };
    let accepted = delivery("new", "Team", owner, 3);
    let check = |new| {
        let recovered = inventory(vec![new, delivery("old", "Team", owner, 2)]);
        verify_recovery(
            &source,
            &target,
            &mapping,
            &RecoveryDrill {
                cutover_succeeded_at: 1,
                target_accepted_at: 2,
                new_mail: &accepted,
                failed_at: 3,
                recovery_completed_at: 4,
                action: RecoveryAction::RestoreAndReconcile,
                recovered: &recovered,
                source_pending: 0,
                target_pending: 0,
            },
        )
    };
    assert_eq!(
        check(delivery("new", "Team", "team@example.net", 2)),
        Err(RecoveryFailure::Reconciliation(Ledger {
            by_id: [(
                "new".into(),
                vec![Difference::Owner, Difference::Attachments]
            )]
            .into(),
        }))
    );
    assert_eq!(check(delivery("new", "Team", owner, 3)), Ok(()));
}

#[test]
fn team_rollback_requires_silent_readback_with_current_membership() {
    scenario(
        r#"
        const { replayTeamPostCutoverDelta, reviewTeamRecovery } = await import('./teamPostCutoverDelta.ts');
        const message = { messageId: 9, seq: 2, authorId: 4, contentRef: 'record',
            parentMessageId: null, readerIds: [4] };
        const batch = { enabled: true, targetPaused: true, channelId: 3, throughCursor: 2,
            events: [{ cursor: 1, kind: 'join', userId: 4 }, { cursor: 2, kind: 'message', ...message }] };
        const prefix = replayTeamPostCutoverDelta(batch);
        const result = prefix.advance({...batch, throughCursor: 3,
            events: [{ cursor: 3, kind: 'remove', userId: 4 }]});
        const readback = { channelId: 3, cursor: 3, notify: false, deletedMessageIds: [],
            intervals: [{ channelId: 3, userId: 4, joinedSeq: 1, leftSeq: 3 }],
            messages: [{...message, readerIds: []}] };
        assert.deepEqual(result.snapshot, readback);
        const review = overrides => reviewTeamRecovery(result,
            { kind: 'returned', readback: {...readback, ...overrides} }, 'source');
        assert.equal(review({ notify: true }), 'paused');
        assert.equal(review({ messages: [message] }), 'paused');
        assert.equal(review({ cursor: 2 }), 'paused');
        assert.equal(review({}), 'source');
        "#,
    );
}
