// @vitest-environment node
import { createHash } from 'node:crypto';
import { DatabaseSync, type SQLInputValue } from 'node:sqlite';
import { describe, expect, it, vi } from 'vitest';
import type { DriveBridge, OfflineDbBridge } from '$lib/native/types';
import { DriveSyncCoordinator, type DriveSyncPass } from './coordinator.js';
import { createResumeState, enqueueResumeOperation, getSyncCursor } from './resume.js';
import { attachSession, createRevocationState, enqueueTransfer } from './revocation.js';
import {
	simulateTwoDevices, verifyTwoDeviceConvergence, type DeviceFile, type DeviceStep,
} from './twoDeviceConvergence.js';
import { VaultStore } from './vaultstore.js';

vi.mock('./nativeToken.js', () => ({ getNativeToken: async () => 'test' }));

const original: DeviceFile = {
	nodeId: 9, relPath: 'draft.txt', version: 4, tombstone: false,
	contentSha256: 'a'.repeat(64), size: 10,
};
const { nodeId, relPath } = original;
const edits = {
	A: { contentSha256: 'b'.repeat(64), size: 12 },
	B: { contentSha256: 'c'.repeat(64), size: 15 },
};

describe('concurrent rename and divergent edits', () => {
	it.each(['A', 'B'] as const)('keeps both versions when %s publishes first', (first) => {
		const second = first === 'A' ? 'B' : 'A';
		const steps: DeviceStep[] = [
			{ device: 'A', op: 'move', nodeId, relPath: 'final.txt' },
			{ device: 'A', op: 'edit', nodeId, ...edits.A },
			{ device: 'B', op: 'edit', nodeId, ...edits.B },
			{ device: first, op: 'sync' }, { device: second, op: 'sync' }, { device: first, op: 'sync' },
		];
		const pair = simulateTwoDevices([original], steps);
		expect(verifyTwoDeviceConvergence(pair, [
			{ ...original, ...edits[first], relPath: 'final.txt', version: 5 },
			{
				...original, ...edits[second], version: 6, conflict: true,
				relPath: `final (conflict Device ${second} 2026-01-01).txt`,
			},
		])).toEqual([]);
		expect(simulateTwoDevices([original], [
			...steps, { device: second, op: 'sync' }, { device: first, op: 'sync' },
		])).toEqual(pair);
	});
});

const fence = { sourceOrigin: 'https://drive.example.org', accountId: '41', spaceId: '7', sessionEpoch: 1 };
const scope = { source: fence.sourceOrigin, accountId: '41', spaceId: '7', objectId: String(nodeId) };
const nowMs = 1000;
const managerId = 'mirror';
const path = 'D:\\Mirror\\Team';
const operationId = 'save-draft';
const session = attachSession(createRevocationState(), {
	...fence, nowMs,
	grant: {
		...fence, grantEpoch: 1, state: 'active',
		capabilities: ['read_metadata', 'download', 'modify_content'],
	},
}).state;

function dirtyPass(): DriveSyncPass {
	const state = createResumeState({
		cursors: [{ scope, cursor: 'confirmed' }], policy: { baseDelayMs: 500 },
	});
	if (!state) throw new Error('Invalid resume state');
	const queued = enqueueResumeOperation(state, {
		id: operationId, scope, kind: 'update', baseVersionId: original.version, idempotencyKey: 'edit-b',
	}, nowMs);
	expect(queued.ok).toBe(true);
	const baseline = {
		nodeId, kind: 'file' as const, headVersionId: original.version,
		contentSha256: original.contentSha256, sizeBytes: original.size,
	};
	return {
		fence, managerId, resume: queued.state,
		root: {
			managerId, serverOrigin: fence.sourceOrigin, accountId: fence.accountId,
			space: {
				id: fence.spaceId, name: 'Team', classification: 'regular',
				rootCapabilities: ['traverse', 'list_children', 'read_metadata', 'download'],
			},
			target: {
				path, canonicalPath: path, kind: 'missing', entryNames: [],
				rootMarker: { state: 'absent' }, reparsePoint: false,
			},
			capacity: { freeBytes: 1024 },
			nodes: [{
				...baseline, name: relPath, spaceId: fence.spaceId, parentId: null,
				capabilities: ['read_metadata', 'download', 'modify_content'],
			}],
		},
		restart: {
			baseline: { entries: [{ ...baseline, relPath, mtimeMs: 10 }] },
			localScan: { complete: true, issues: [], entries: [{
				relPath, kind: 'file', mtimeMs: 20, contentSha256: edits.B.contentSha256, sizeBytes: edits.B.size,
			}] },
			remote: { complete: true, cursor: 'before', changeFeed: { status: 'ok', changes: [], nextCursor: 'after' } },
		},
	};
}

describe('queued edits during recovery', () => {
	it('rejects a late success across trash and restoration under a new name and version', () => {
		const pass = dirtyPass();
		const sync = () => DriveSyncCoordinator({ kind: 'sync', revocation: session, nowMs, pass });
		expect(sync().action).toMatchObject({ kind: 'dispatch', operationId });
		pass.result = { kind: 'dispatch', operationId, observation: {
			dispatched: true, status: 200, serverConfirmed: true, cursor: 'late',
		} };
		const trash = { nodeId, op: 'trash', seq: 1 } as const;
		const node = pass.root.nodes[0]!;
		pass.root.nodes = [{ ...node, deletedAt: '2026-01-01T00:00:00Z' }];
		pass.restart.remote.changeFeed = { status: 'ok', changes: [trash], nextCursor: 'trashed' };
		const deleted = sync();
		expect(deleted).toMatchObject({
			stage: 'reconcile', action: null, conflicts: [{ kind: 'local_modified_remote_deleted', nodeId, relPath }],
		});
		expect(deleted.resume).toBe(pass.resume);
		pass.root.nodes = [{
			...node, name: 'recovered.txt', headVersionId: 6, contentSha256: edits.A.contentSha256, sizeBytes: edits.A.size,
		}];
		pass.restart.remote.changeFeed = {
			status: 'ok', changes: [trash, { nodeId, op: 'restore', seq: 2 }], nextCursor: 'restored',
		};
		const recovered = sync();
		expect(recovered).toMatchObject({
			stage: 'reconcile', action: null, conflicts: [{
				kind: 'local_modified_remote_modified', nodeId, relPath, remotePath: 'recovered.txt',
			}],
		});
		expect(recovered.resume).toBe(pass.resume);
		expect(pass.resume.operations).toMatchObject([{ id: operationId, baseVersionId: 4, attempts: 0 }]);
		expect(getSyncCursor(pass.resume, scope)?.cursor).toBe('confirmed');
	});

	it('defers an offline upload and fences the due retry after revocation', () => {
		const pass = dirtyPass();
		const revocation = enqueueTransfer(session, {
			fence, transferId: operationId, direction: 'upload', relPath, nowMs,
		}).state;
		const offline = DriveSyncCoordinator({
			kind: 'sync', revocation, nowMs,
			pass: { ...pass, result: {
				kind: 'dispatch', operationId, observation: { dispatched: false, transportError: 'offline' },
			} },
		});
		if (offline.stage !== 'resume') throw new Error(offline.stage);
		expect(offline.action).toEqual({ kind: 'none', reason: 'waiting_for_retry' });
		pass.resume = offline.resume;
		expect(getSyncCursor(pass.resume, scope)?.cursor).toBe('confirmed');
		const retry = { kind: 'sync', revocation, pass, nowMs: nowMs + 500 } as const;
		expect(DriveSyncCoordinator({ ...retry, nowMs: retry.nowMs - 1 }).action)
			.toEqual({ kind: 'none', reason: 'waiting_for_retry' });
		expect(DriveSyncCoordinator(retry).action).toMatchObject({ kind: 'dispatch', operationId, idempotencyKey: 'edit-b' });
		const revoked = DriveSyncCoordinator({ kind: 'revoke', revocation, grant: fence, nowMs: nowMs + 250 });
		expect(revoked.revocation.transfers).toMatchObject([
			{ transferId: operationId, status: 'halted', haltedReason: 'grant_revoked' },
		]);
		expect(DriveSyncCoordinator({ ...retry, revocation: revoked.revocation }))
			.toMatchObject({ stage: 'revocation', action: null, resume: null });
	});
});

it('protects a pin from eviction and retrieves evicted content on demand', async () => {
	const db = new DatabaseSync(':memory:');
	try {
		db.exec(`CREATE TABLE dc_chunks (
			sha256 TEXT PRIMARY KEY, size INTEGER NOT NULL, bytes BLOB NOT NULL,
			pinned_at INTEGER, last_read INTEGER)`);
		const unused = async (): Promise<never> => { throw new Error('Unexpected native call'); };
		const bridge: OfflineDbBridge = {
			open: async () => {}, isOpen: async () => db.isOpen, wipe: unused,
			exec: async (_, sql, args = []) => Number(db.prepare(sql).run(...(args as SQLInputValue[])).changes),
			query: async <T>(_: string, sql: string, args: unknown[] = []) =>
				db.prepare(sql).all(...(args as SQLInputValue[])) as T[],
		};
		const source = new Map<string, Buffer>();
		function manifest(text: string) {
			const bytes = Buffer.from(text);
			const sha256 = createHash('sha256').update(bytes).digest('hex');
			source.set(sha256, bytes);
			return { contentSha256: sha256, size: bytes.length, chunks: [{ sha256, size: bytes.length }] };
		}
		const fetched: string[] = [];
		const drive: DriveBridge = {
			importFile: unused, pushChunk: unused, serveStart: unused, serveGrant: unused, serveRevoke: unused,
			hasChunk: async sha => !!db.prepare('SELECT 1 FROM dc_chunks WHERE sha256 = ?').get(sha),
			fetchChunk: async (_, _token, sha, size) => {
				const bytes = source.get(sha);
				if (bytes?.length !== size) throw new Error('Missing content');
				fetched.push(sha);
				db.prepare('INSERT INTO dc_chunks (sha256, size, bytes) VALUES (?, ?, ?)').run(sha, size, bytes);
			},
			deleteChunks: async hashes => {
				const remove = db.prepare('DELETE FROM dc_chunks WHERE sha256 = ?');
				return hashes.reduce((count, sha) => count + Number(remove.run(sha).changes), 0);
			},
		};
		const vault = new VaultStore(drive, bridge, 7, () => 0);
		await vault.open();
		const draft = manifest('draft');
		const recovered = manifest('restored');
		await vault.putLocal(9, draft);
		await vault.putLocal(10, recovered);
		await vault.pin(9);
		expect(await vault.enforceQuota()).toBe(1);
		expect(await vault.hasChunk(draft.contentSha256)).toBe(true);
		expect(await vault.hasChunk(recovered.contentSha256)).toBe(false);
		expect(await vault.readLocalManifest(10)).toEqual(recovered);

		await vault.unpin(9);
		await vault.pin(10);
		expect(fetched).toEqual([draft.contentSha256, recovered.contentSha256, recovered.contentSha256]);
		expect(await vault.enforceQuota()).toBe(1);
		expect(await vault.hasChunk(draft.contentSha256)).toBe(false);
		expect(await vault.hasChunk(recovered.contentSha256)).toBe(true);
	} finally {
		db.close();
	}
});
