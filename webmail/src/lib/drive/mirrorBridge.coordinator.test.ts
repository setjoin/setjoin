import { describe, expect, it } from 'vitest';
import { mirrorBridge } from './mirrorBridge.svelte';
import type { DriveSyncRequest } from './sync/coordinator.js';
import { createResumeState, enqueueResumeOperation } from './sync/resume.js';
import { attachSession, createRevocationState } from './sync/revocation.js';

const nowMs = 1000;
const fence = { sourceOrigin: 'https://drive.example.test', accountId: '41', spaceId: '7', sessionEpoch: 1 };
const managerId = 'manager-a';
const path = 'D:\\Mirror\\Team';

function syncRequest(): Extract<DriveSyncRequest, { kind: 'sync' }> {
	const { sourceOrigin, accountId, spaceId } = fence;
	const { state: revocation } = attachSession(createRevocationState(), {
		...fence, nowMs,
		grant: {
			...fence, grantEpoch: 1, state: 'active',
			capabilities: ['read_metadata', 'download', 'modify_content'],
		},
	});
	const initial = createResumeState();
	if (!initial) throw new Error('invalid resume seed');
	const queued = enqueueResumeOperation(initial, {
		id: 'upload', kind: 'upsert', idempotencyKey: 'key-a',
		scope: { source: sourceOrigin, accountId, spaceId, objectId: '9' },
	}, nowMs);
	expect(queued.ok).toBe(true);
	return {
		kind: 'sync', revocation, nowMs,
		pass: {
			fence, managerId, resume: queued.state,
			root: {
				managerId, serverOrigin: sourceOrigin, accountId,
				space: {
					id: spaceId, name: 'Team', classification: 'regular',
					rootCapabilities: ['traverse', 'list_children', 'read_metadata', 'download'],
				},
				nodes: [],
				target: {
					path, canonicalPath: path, kind: 'missing', entryNames: [],
					rootMarker: { state: 'absent' }, reparsePoint: false,
				},
				capacity: { freeBytes: 100 },
			},
			restart: {
				localScan: { entries: [], issues: [], complete: true },
				baseline: { entries: [] },
				remote: {
					cursor: 'old', complete: true,
					changeFeed: { status: 'ok', changes: [], nextCursor: 'old' },
				},
			},
		},
	};
}

describe('mirrorBridge.runSyncPass', () => {
	it('halts revoked work before inspecting the root and discards the queue', () => {
		const request = syncRequest();
		const revoked = mirrorBridge.runSyncPass({
			kind: 'revoke', revocation: request.revocation, grant: fence, nowMs,
		});
		Object.defineProperty(request.pass, 'root', { get() { throw new Error('unexpected preflight'); } });
		expect(mirrorBridge.runSyncPass({ ...request, revocation: revoked.revocation }))
			.toMatchObject({ stage: 'revocation', resume: null, action: null });
	});

	it('holds an unsafe root before reconciliation', () => {
		const request = syncRequest();
		request.pass.root.otherSyncRoots = ['D:\\Mirror'];
		expect(mirrorBridge.runSyncPass(request)).toMatchObject({ stage: 'root', action: null });
	});

	it('holds a feed change absent from the listing even with an unchanged cursor and empty scan', () => {
		const request = syncRequest();
		request.pass.restart.remote.changeFeed = {
			status: 'ok', nextCursor: 'old', changes: [{ nodeId: 77, op: 'create', seq: 1 }],
		};
		const result = mirrorBridge.runSyncPass(request);
		expect(result).toMatchObject({ stage: 'reconcile', action: null });
		expect(result.resume).toBe(request.pass.resume);
		expect(result).not.toHaveProperty('plan');
	});

	it('returns the queued dispatch only after a clean pass', () => {
		expect(mirrorBridge.runSyncPass(syncRequest())).toMatchObject({
			stage: 'resume',
			action: { kind: 'dispatch', operationId: 'upload', idempotencyKey: 'key-a' },
		});
	});
});
