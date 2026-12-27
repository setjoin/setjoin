import { isDeepStrictEqual } from 'node:util';
import { assert, expect, it } from 'vitest';
import {
	dryRunFileBatch,
	approveFileBatch,
	stepFileBatch,
	setFileBatchPaused,
	type FileBatchEvent,
	type FileVersion,
} from './isolatedFileBatchResume';
import { channelHistoryImportSilent as run } from './channelHistoryImportSilent';
import {
	createMigrationProject,
	reviewMigrationInventory,
	type InventoryGrant,
	type MigrationProject,
} from './migrationProjectAuth';
import {
	freezeFileBatch,
	cutoverFileBatch,
	rollbackFileBatch,
	fileBatchWriteVerdict,
} from './fileBatchFreezeCutover';
import { startFilePostCutover, replayFileDelta, planFileRecovery } from './filePostCutoverDelta';
import {
	replayTeamPostCutoverDelta,
	reviewTeamRecovery,
	type TeamDeltaBatch,
	type TeamRecoveryEvidence,
} from './teamPostCutoverDelta';
import { assessMailFailureRecoveryDelta } from './mailFailureRecoveryDelta';

it('dry run and resume keep corrupt versions quarantined without rewriting peers', () => {
	const scope = {
		batchId: 'batch',
		sourceId: 'source',
		stagingId: 'stage',
		synthetic: true,
		hidden: true,
		pageSize: 2,
	};
	const versions = ['a', 'b', 'c'].map((fileId) => ({
		fileId,
		versionId: 'v1',
		name: fileId + '.txt',
		permissionRevision: 'p1',
		sha256: 'ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad',
	}));
	const preview = dryRunFileBatch(scope, versions);
	expect(preview.rows.map((row) => row.difference)).toStrictEqual(['missing', 'missing', 'missing']);
	expect('write' in preview).toBe(false);
	const approval = {
		approved: true,
		reportSha256: preview.reportSha256,
		approvedReadOnlyLocationId: 'archive',
	};
	const other = dryRunFileBatch({ ...scope, sourceId: 'other' }, versions);
	expect(() => approveFileBatch(other, approval)).toThrow(RangeError);
	let batch = approveFileBatch(preview, approval);
	const miss = { type: 'lookup' as const, receipt: null };
	function apply(index: number, event: FileBatchEvent) {
		const step = stepFileBatch(batch, batch.items[index], event);
		batch = step.checkpoint;
		return step.write;
	}
	const read = (after: FileVersion, data: string): FileBatchEvent => ({
		type: 'read',
		after,
		bytes: new TextEncoder().encode(data),
	});
	expect(apply(0, miss)).toBe(null);
	expect(apply(0, read(versions[0], 'abd'))).toBe(null);
	expect(apply(1, miss)).toBe(null);
	const pending = batch.items[1];
	const intent = apply(1, read(versions[1], 'abc'));
	assert(intent);
	expect(intent.stagingId).toBe(scope.stagingId);
	expect(intent.key).toBe(pending.key);
	const receipt = { ...versions[1], key: intent.key, targetVersionId: 'stored-b' };
	const found = { type: 'lookup' as const, receipt };
	batch = setFileBatchPaused(batch, true);
	expect(apply(1, found)).toBe(null);
	batch = setFileBatchPaused(batch, false);
	expect(batch.items[0].state).toStrictEqual({ status: 'quarantined', reason: 'integrity' });
	expect(batch.items[1].state.status).toBe('lookup');
	expect(stepFileBatch(batch, pending, miss).checkpoint).toBe(batch);
	expect(apply(1, found)).toBe(null);
	expect(batch.items[1].state.status).toBe('committed');
	expect(batch.cursor).toBe(0);
	expect(stepFileBatch(batch, batch.items[2], miss).checkpoint).toBe(batch);
});

it('legacy channel mentions stay silent on preview restore and replay', () => {
	const request = {
		enabled: true,
		channelAdminApproved: true,
		isolatedTarget: true,
		suppressNotifications: true,
		mode: 'restore' as const,
		sourceId: 'one',
		teamId: 3,
		channelId: 4,
		messages: [
			{
				channelId: 4,
				messageId: 5,
				seq: 1,
				originalAuthorId: 6,
				sentAt: '2025-01-01',
				editedAt: null,
				deletedAt: null,
				body: '@everyone',
				parentMessageId: null,
				quotedMessageId: null,
				attachmentIds: [7],
				mentionIds: [8],
			},
		],
	};
	const notifications = { push: 0, email: 0, mention: 0 };
	expect(run({ ...request, suppressNotifications: false })).toStrictEqual({
		status: 'blocked',
		reason: 'suppression-required',
		notifications,
	});
	expect(run({ ...request, mode: 'preview' })).toStrictEqual({
		status: 'preview',
		wouldCreate: 1,
		duplicates: 0,
		notifications,
	});
	const first = run(request);
	assert(first.status === 'restored');
	expect(first.created).toBe(1);
	expect(first.notifications).toStrictEqual(notifications);
	expect(first.archive.suppressNotifications).toBe(true);
	expect(first.archive.messages[0].body).toBe('@everyone');
	expect('mentionIds' in first.archive.messages[0]).toBe(false);
	expect(run(request, first.archive)).toStrictEqual({
		status: 'restored',
		created: 0,
		duplicates: 1,
		notifications,
		archive: first.archive,
	});
	expect(run({ ...request, sourceId: 'two' }, first.archive)).toStrictEqual({
		status: 'blocked',
		reason: 'invalid-source',
		notifications,
	});
});

it('matching local ids cannot transfer inventory between organizations', () => {
	const project = (organizationId: string, actorOrg = organizationId) =>
		createMigrationProject({
			enabled: true,
			organizationId,
			projectId: 'batch',
			sourceId: 'source',
			actor: { id: 'admin', organizationId: actorOrg, isOrganizationAdmin: true },
		});
	expect(project('two', 'one').status).toBe('denied');
	const a = project('one'),
		b = project('two');
	assert(a.status === 'active' && b.status === 'active');
	for (const scope of ['files', 'teams'] as const) {
		const binding = { scope, grantId: 'grant', project: a };
		const grant: InventoryGrant = {
			...binding,
			kind: 'inventory',
			status: 'active',
			expiresAtMs: 50,
			coveredObjectIds: ['shared-id'],
		};
		const result = { ...binding, complete: true, objectIds: ['shared-id'] };
		const review = (p: MigrationProject, g: InventoryGrant) =>
			reviewMigrationInventory(p, scope, 10, g, result);
		expect(review(a, grant).status).toBe('complete');
		const foreign = review(b, grant);
		expect(foreign.status).toBe('denied');
		expect(foreign.coveredObjectIds).toStrictEqual([]);
		const stale = review(b, { ...grant, project: b });
		expect(stale.status).toBe('stale');
		for (const view of [foreign, stale]) {
			expect(view.inventoriedObjectIds).toStrictEqual([]);
			expect(view.targetWrites).toBe(false);
		}
	}
});

it('file rollback requires both fenced revisions and the original window', () => {
	const window = { batchId: 'batch', freezeId: 'freeze' };
	const freeze = {
		...window,
		sourceReadOnly: true,
		targetReadOnly: true,
		oldClientWrite: false,
		offlineReplay: false,
		browserWrite: false,
	};
	const frozen = freezeFileBatch(
		{
			...window,
			approvedFileIds: ['file'],
			retained: [],
			fileCutoverApproved: true,
			syntheticSource: true,
			isolatedTarget: true,
		},
		freeze,
	);
	const file = {
		fileId: 'file',
		contentDigest: 'a'.repeat(64),
		historyDigest: 'b'.repeat(64),
		grants: ['reader'],
	};
	const moved = cutoverFileBatch(frozen, {
		freeze,
		scan: 'full',
		deltaReliable: false,
		complete: true,
		source: { ...window, revision: 's1', files: [file] },
		target: { ...window, revision: 't1', files: [{ ...file }] },
	});
	expect(moved.phase).toBe('cut-over');
	const fence = { ...window, sourceRevision: 's1', targetRevision: 't1', bothReadOnly: true };
	for (const change of [
		{ sourceRevision: 's2' },
		{ targetRevision: 't2' },
		{ freezeId: 'old' },
		{ batchId: 'other' },
		{ bothReadOnly: false },
	]) {
		const held = rollbackFileBatch(moved, { ...fence, ...change });
		assert(held.phase === 'cut-over');
		expect(held.reason).toBe('reconciliation-required');
		expect(held.writer).toBe('target');
		expect(rollbackFileBatch(held, fence)).toBe(held);
	}
	const restored = rollbackFileBatch(moved, fence);
	expect(restored.phase).toBe('rolled-back');
	const write = (side: 'source' | 'target') =>
		fileBatchWriteVerdict(restored, { ...window, fileId: 'file', side });
	expect(write('source')).toBe('allow');
	expect(write('target')).toBe('reject');
});

it('reverse file repair requires current approval and preserves revocations', () => {
	const scope = { runId: 'one', fileId: 'file' };
	const initial = { version: 1, name: 'plan.txt', contentId: 'old', readers: ['reader'] };
	const base = startFilePostCutover(scope, initial);
	const edit = {
		...scope,
		side: 'target',
		cursor: 1,
		change: { kind: 'modify', baseVersion: 1, version: 2, contentId: 'new' },
	} as const;
	expect(() => replayFileDelta(base, { ...edit, runId: 'two' })).toThrow(/Wrong stream/);
	const updated = replayFileDelta(base, edit);
	expect(planFileRecovery(updated, false, updated).action).toBe('pause-target');
	expect(planFileRecovery(updated, true, base).action).toBe('keep-branches');
	expect(planFileRecovery(updated, true, updated)).toStrictEqual({
		action: 'reverse',
		expectedSourceVersion: 1,
		file: { ...initial, version: 2, contentId: 'new' },
	});
	const revoked = replayFileDelta(updated, {
		...scope,
		side: 'source',
		cursor: 1,
		change: { kind: 'revoke', readerId: 'reader' },
	});
	expect(revoked.effectiveReaders).toStrictEqual([]);
	expect(planFileRecovery(revoked, true, updated)).toStrictEqual({
		action: 'forward-repair',
		fix: 'remove-unconfirmed-readers',
	});
});

it('restore reconciles new delivery owner and attachment after folder mapping', () => {
	const owner = 'team@example.org';
	const delivery = (id: string, folder: string, owner: string, digest: number) => ({
		id,
		folder,
		owner,
		contentSha256: '01'.repeat(32),
		attachments: [{ sha256: new Uint8Array(32).fill(digest), sizeBytes: 42 }],
		tags: [],
		receivedUnixMs: 1234,
		sentUnixMs: null,
		read: false,
		flagged: false,
	});
	const source = delivery('old', 'Legacy', owner, 2);
	const target = delivery('old', 'Team', owner, 2);
	const folders = new Map([['Legacy', 'Team']]);
	expect(target).toStrictEqual({ ...source, folder: folders.get(source.folder) });
	const accepted = delivery('new', 'Team', owner, 3);
	const scope = {
		runId: 'batch',
		sampleId: 'restore',
		sourceFingerprint: 'source',
		sourceVersion: 's1',
		targetVersion: 't1',
		environment: 'synthetic',
	};

	function check(restored: typeof accepted) {
		const recovered = [restored, delivery('old', 'Team', owner, 2)];
		const report = assessMailFailureRecoveryDelta({
			before: scope,
			after: scope,
			evidence: 'current',
			sourceIds: [source.id],
			checkpoint: 1,
			resume: { from: 1, writtenIds: [] },
			cutover: 1,
			delta: {
				id: accepted.id,
				accepted: 2,
				acceptedBy: 'target',
				queue: 'delivered',
				writeOwner: 'target',
			},
			failure: 3,
			recovery: 4,
			method: 'checkpoint-resume',
			readback: recovered.map(({ id }) => ({ id, readable: true })),
		});
		// The recovery model checks delivery IDs and readability. Compare message metadata separately.
		expect(report.comparison).toBe('matching');
		expect(recovered[1]).toStrictEqual(target);
		const differences: string[] = [];
		if (restored.owner !== accepted.owner) differences.push('Owner');
		if (!isDeepStrictEqual(restored.attachments, accepted.attachments)) differences.push('Attachments');
		expect({ ...restored, owner: accepted.owner, attachments: accepted.attachments }).toStrictEqual(
			accepted,
		);
		return differences.length ? { [restored.id]: differences } : {};
	}
	expect(check(delivery('new', 'Team', 'team@example.net', 2))).toStrictEqual({
		new: ['Owner', 'Attachments'],
	});
	expect(check(delivery('new', 'Team', owner, 3))).toStrictEqual({});
});

it('team rollback requires silent readback with current membership', () => {
	const message = {
		messageId: 9,
		seq: 2,
		authorId: 4,
		contentRef: 'record',
		parentMessageId: null,
		readerIds: [4],
	};
	const batch: TeamDeltaBatch = {
		enabled: true,
		targetPaused: true,
		channelId: 3,
		throughCursor: 2,
		events: [
			{ cursor: 1, kind: 'join', userId: 4 },
			{ cursor: 2, kind: 'message', ...message },
		],
	};
	const prefix = replayTeamPostCutoverDelta(batch);
	assert(prefix.status === 'ready');
	const result = prefix.advance({
		...batch,
		throughCursor: 3,
		events: [{ cursor: 3, kind: 'remove', userId: 4 }],
	});
	const readback = {
		channelId: 3,
		cursor: 3,
		notify: false,
		deletedMessageIds: [],
		intervals: [{ channelId: 3, userId: 4, joinedSeq: 1, leftSeq: 3 }],
		messages: [{ ...message, readerIds: [] }],
	};
	assert(result.status === 'ready');
	expect(result.snapshot).toStrictEqual(readback);
	const review = (overrides: Partial<TeamRecoveryEvidence['readback']>) =>
		reviewTeamRecovery(result, { kind: 'returned', readback: { ...readback, ...overrides } }, 'source');
	expect(review({ notify: true })).toBe('paused');
	expect(review({ messages: [message] })).toBe('paused');
	expect(review({ cursor: 2 })).toBe('paused');
	expect(review({})).toBe('source');
});
