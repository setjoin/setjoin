import { describe, expect, it } from 'vitest';
import { DriveSyncCoordinator, type DriveSyncPass } from './coordinator.js';
import { createResumeState, enqueueResumeOperation, getSyncCursor } from './resume.js';
import { attachSession, createRevocationState, enqueueTransfer, registerCopy } from './revocation.js';

const nowMs = 1000;
const fence = { sourceOrigin: 'https://drive.example.test', accountId: '41', spaceId: '7', sessionEpoch: 1 };
const scope = { source: fence.sourceOrigin, accountId: '41', spaceId: '7', objectId: '9' };
const path = 'D:\\Mirror\\Team';
const managerId = 'manager-a';
const operationId = 'upload';
const grant = {
	...fence, grantEpoch: 1, state: 'active',
	capabilities: ['read_metadata', 'download', 'modify_content'],
};
const attached = attachSession(createRevocationState(), { ...fence, grant, nowMs }).state;

function makePass(): DriveSyncPass {
	const state = createResumeState({ cursors: [{ scope, cursor: 'settled' }] });
	if (!state) throw new Error('invalid seed');
	const queued = enqueueResumeOperation(state, {
		id: operationId, scope, kind: 'upsert', idempotencyKey: 'key-a',
	}, nowMs);
	expect(queued.ok).toBe(true);
	return {
		fence, managerId, resume: queued.state,
		root: {
			managerId, serverOrigin: fence.sourceOrigin, accountId: '41',
			space: {
				id: '7', name: 'Team', classification: 'regular',
				rootCapabilities: ['traverse', 'list_children', 'read_metadata', 'download'],
			},
			nodes: [{
				nodeId: 1, spaceId: '7', parentId: null, kind: 'file', name: 'notes.txt',
				headVersionId: 10, contentSha256: 'a'.repeat(64), sizeBytes: 12,
				capabilities: ['read_metadata', 'download'],
			}],
			target: {
				path, canonicalPath: path, kind: 'missing', entryNames: [],
				rootMarker: { state: 'absent' }, reparsePoint: false,
			},
			capacity: { freeBytes: 100 },
		},
		restart: {
			localScan: { entries: [{
				relPath: 'local.txt', kind: 'file', sizeBytes: 5, mtimeMs: 10, contentSha256: 'c'.repeat(64),
			}], issues: [], complete: true },
			baseline: { entries: [] },
			remote: {
				cursor: 'old', complete: true,
				changeFeed: { status: 'ok', changes: [], nextCursor: 'new' },
			},
		},
	};
}

function run(pass: DriveSyncPass, time = nowMs) {
	return DriveSyncCoordinator({ kind: 'sync', revocation: attached, nowMs: time, pass });
}

function execute(pass: DriveSyncPass, time = nowMs) {
	const result = run(pass, time);
	if (result.stage !== 'resume') throw new Error('unexpected stage ' + result.stage);
	return result;
}

function unexpected(): never {
	throw new Error('read a later stage');
}

describe('DriveSyncCoordinator', () => {
	it('plans a permitted download and settles a queued write only after confirmation', () => {
		const pass = makePass();
		const first = execute(pass);
		expect(first.root.downloads).toMatchObject([{ nodeId: 1, relPath: 'notes.txt' }]);
		expect(first.plan.actions).toContainEqual(expect.objectContaining({ kind: 'download_remote_new', nodeId: 1 }));
		expect(first.plan.cursor.next).toBe('new');
		expect(first.action).toMatchObject({ kind: 'dispatch', operationId, idempotencyKey: 'key-a' });
		const done = execute({
			...pass, resume: first.resume,
			result: { kind: 'dispatch', operationId, observation: {
				status: 200, dispatched: true, serverConfirmed: true, cursor: 'confirmed',
			} },
		});
		expect(done.action).toEqual({ kind: 'none', reason: 'empty' });
		expect(getSyncCursor(done.resume, scope)?.cursor).toBe('confirmed');
		expect(getSyncCursor(pass.resume, scope)?.cursor).toBe('settled');
	});

	it('revokes transfers and requests controlled cache purge before any restart', () => {
		const queued = enqueueTransfer(attached, {
			fence, transferId: 't1', direction: 'upload', relPath: 'a.txt', nowMs,
		});
		const cached = registerCopy(queued.state, {
			fence, copyId: 'copy', classification: 'controlled_cache', localPath: 'cache/a.txt',
			contentSha256: 'b'.repeat(64), nowMs,
		});
		const revoked = DriveSyncCoordinator({ kind: 'revoke', revocation: cached.state, grant: fence, nowMs });
		expect(revoked).toMatchObject({
			stage: 'revocation', resume: null, action: null,
			decision: { activeSessionEnded: true, haltedTransferIds: ['t1'], purgeIntents: [{ copyId: 'copy' }] },
		});
		const pass = makePass();
		Object.defineProperty(pass, 'root', { get: unexpected });
		expect(DriveSyncCoordinator({ kind: 'sync', revocation: revoked.revocation, nowMs, pass }))
			.toMatchObject({ stage: 'revocation', resume: null, action: null });
	});

	it('rejects old work after switching accounts or renewing the same login', () => {
		for (const accountId of ['42', '41']) {
			const session = { ...fence, accountId, sessionEpoch: 2 };
			const switched = DriveSyncCoordinator({
				kind: 'switch', revocation: attached, nowMs, session: { ...session, grant: { ...grant, ...session } },
			});
			expect(switched.revocation.active?.fence.accountId).toBe(accountId);
			expect(switched.resume).toBeNull();
			const pass = makePass();
			Object.defineProperty(pass, 'restart', { get: unexpected });
			expect(DriveSyncCoordinator({ kind: 'sync', revocation: switched.revocation, nowMs, pass }))
				.toMatchObject({ stage: 'revocation', resume: null, action: null });
		}
	});

	it.each(['nested', 'foreign', 'unsafe'])('refuses a %s root without reading the scan', (reason) => {
		const pass = makePass();
		if (reason === 'nested') pass.root.otherSyncRoots = ['D:\\Mirror'];
		if (reason === 'foreign') pass.root.target = { ...pass.root.target, kind: 'directory', entryNames: ['.dropbox'] };
		if (reason === 'unsafe') pass.root.target.reparsePoint = true;
		Object.freeze(pass.root.target);
		Object.defineProperty(pass, 'restart', { get: unexpected });
		const result = run(pass);
		expect(result).toMatchObject({ stage: 'root', action: null });
		expect(result.resume).toBe(pass.resume);
		expect(result).not.toHaveProperty('plan');
	});

	it('does not mix a valid root or queue from another identity with this session', () => {
		const foreignRoot = makePass();
		foreignRoot.root.accountId = '42';
		expect(run(foreignRoot)).toMatchObject({ stage: 'identity', resume: null, action: null });
		const pass = makePass();
		pass.resume = enqueueResumeOperation(pass.resume, {
			id: 'foreign', scope: { ...scope, spaceId: '8' }, kind: 'trash', idempotencyKey: 'key-b',
		}, nowMs).state;
		expect(run(pass)).toMatchObject({ stage: 'identity', resume: null, action: null });
	});

	it.each(['new', 'old'])('withholds writes on feed/listing skew (next cursor %s)', (nextCursor) => {
		const pass = makePass();
		pass.restart.remote.changeFeed = { status: 'ok', nextCursor, changes: [{ nodeId: 77, op: 'create', seq: 1 }] };
		Object.defineProperty(pass, 'result', { get: unexpected });
		const result = run(pass);
		expect(result).toMatchObject({ stage: 'reconcile', action: null });
		expect(result.resume).toBe(pass.resume);
		expect(result).not.toHaveProperty('plan');
	});

	it('blocks a local folder colliding with a remote file', () => {
		const pass = makePass();
		pass.restart.localScan = {
			complete: true, issues: [], entries: [{ relPath: 'notes.txt', kind: 'folder', mtimeMs: 1 }],
		};
		const result = run(pass);
		expect(result).toMatchObject({ stage: 'reconcile', action: null });
		expect(result.resume).toBe(pass.resume);
	});

	it.each([408, 500, 503])('preserves the settled cursor on HTTP %i until receipt verification', (status) => {
		const pass = makePass();
		const pending = execute({
			...pass, result: { kind: 'dispatch', operationId, observation: { status, dispatched: true, cursor: 'unsafe' } },
		});
		expect(pending.action).toMatchObject({ kind: 'verify_receipt', operationId, attemptSeq: 1 });
		expect(pending.resume.cursors).toEqual(pass.resume.cursors);
		const verified = execute({
			...pass, resume: pending.resume,
			result: { kind: 'verify_receipt', operationId, attemptSeq: 1, outcome: 'confirmed_present', cursor: 'verified' },
		});
		expect(getSyncCursor(verified.resume, scope)?.cursor).toBe('verified');
	});

	it('blocks on pre-dispatch diskFull and leaves the settled cursor intact', () => {
		const pass = makePass();
		const blocked = execute({
			...pass, result: { kind: 'dispatch', operationId, observation: {
				diskFull: true, dispatched: false, cursor: 'unsafe',
			} },
		});
		expect(blocked.resume.operations[0]?.blockedReason).toBe('disk_full');
		expect(blocked.action).toEqual({ kind: 'none', reason: 'waiting_for_user' });
		expect(blocked.resume.cursors).toEqual(pass.resume.cursors);
	});

	it('rejects stale verification and never blindly retries a lost receipt', () => {
		const pass = makePass();
		const pending = execute({
			...pass,
			result: { kind: 'dispatch', operationId, observation: { transportError: 'lost_receipt' } },
		});
		expect(pending.action).toMatchObject({ kind: 'verify_receipt', attemptSeq: 1 });
		const stale = run({
			...pass, resume: pending.resume,
			result: { kind: 'verify_receipt', operationId, attemptSeq: 2, outcome: 'confirmed_present', cursor: 'late' },
		});
		expect(stale).toMatchObject({ stage: 'rejected', action: null });
		expect(stale.resume).toBe(pending.resume);
		expect(pending.resume.cursors).toEqual(pass.resume.cursors);
	});

	it('honors Retry-After and reuses the same idempotency key', () => {
		const pass = makePass();
		const throttled = execute({
			...pass, result: { kind: 'dispatch', operationId, observation: { status: 429, retryAfter: '30' } },
		});
		expect(throttled.action).toEqual({ kind: 'none', reason: 'waiting_for_retry' });
		const retry = execute({ ...pass, resume: throttled.resume }, nowMs + 30_000);
		expect(retry.action).toMatchObject({ kind: 'dispatch', idempotencyKey: 'key-a', attempt: 2 });
	});
});
