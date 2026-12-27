// @vitest-environment node
import { describe, expect, it } from 'vitest';
import { DriveSyncCoordinator, type DriveSyncPass } from './coordinator.js';
import { reconcileOfflineRestart } from './reconcile.js';
import {
	applyDispatchOutcome, createResumeState, enqueueResumeOperation, getSyncCursor,
	planNextResumeAction, resolveConflict,
} from './resume.js';
import {
	applyReceipt, attachSession, beginTransfer, createRevocationState, enqueueTransfer,
} from './revocation.js';
import {
	simulateTwoDevices, verifyTwoDeviceConvergence, type DeviceFile, type DeviceStep,
} from './twoDeviceConvergence.js';
import type { DriveChange } from './types.js';

const original: DeviceFile = {
	nodeId: 9, relPath: 'draft.txt', contentSha256: 'a'.repeat(64), size: 12,
	version: 4, tombstone: false,
};
const { nodeId, relPath } = original;
const edit = { device: 'B', op: 'edit', nodeId, contentSha256: 'b'.repeat(64), size: 17 } as const;
const syncA = { device: 'A', op: 'sync' } as const;
const syncB = { device: 'B', op: 'sync' } as const;
const nowMs = 1000;
const fence = { sourceOrigin: 'https://drive.example.org', accountId: '41', spaceId: '7', sessionEpoch: 1 };
const scope = { source: fence.sourceOrigin, accountId: fence.accountId, spaceId: fence.spaceId, objectId: '9' };
const managerId = 'device-b';
const path = 'D:\\Mirror\\Team';
const attached = attachSession(createRevocationState(), {
	...fence, nowMs,
	grant: {
		...fence, grantEpoch: 1, state: 'active',
		capabilities: ['read_metadata', 'download', 'modify_content'],
	},
}).state;

function makePass(local: DeviceFile, remote: DeviceFile, changes: DriveChange[] = []): DriveSyncPass {
	const state = createResumeState({ cursors: [{ scope, cursor: 'settled' }] });
	if (!state) throw new Error('Invalid initial cursor');
	const queued = enqueueResumeOperation(state, {
		id: 'upload', kind: 'update', scope, baseVersionId: original.version, idempotencyKey: 'edit-b',
	}, nowMs);
	expect(queued.ok).toBe(true);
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
				nodeId: remote.nodeId, spaceId: fence.spaceId, parentId: null, kind: 'file',
				name: remote.relPath, headVersionId: remote.version, contentSha256: remote.contentSha256,
				sizeBytes: remote.size, capabilities: ['read_metadata', 'download'],
				deletedAt: remote.tombstone ? '2026-01-01T00:00:00Z' : null,
			}],
		},
		restart: {
			baseline: { entries: [{
				nodeId, relPath, kind: 'file', headVersionId: original.version,
				contentSha256: original.contentSha256, sizeBytes: original.size, mtimeMs: 10,
			}] },
			localScan: { complete: true, issues: [], entries: [{
				relPath: local.relPath, kind: 'file', contentSha256: local.contentSha256,
				sizeBytes: local.size, mtimeMs: 20,
			}] },
			remote: {
				cursor: 'before', complete: true, changeFeed: { status: 'ok', changes, nextCursor: 'after' },
			},
		},
	};
}

describe('two-device convergence and recovery', () => {
	it.each([[syncA, syncB], [syncB, syncA]])(
		'keeps the renamed edit and its conflict sibling through trash, first sync %j', (first, second) => {
			const steps: DeviceStep[] = [
				{ device: 'A', op: 'move', nodeId, relPath: 'final.txt' }, edit, first, second, first,
			];
			const merged = {
				...original, relPath: 'final.txt', contentSha256: edit.contentSha256, size: edit.size, version: 5,
			};
			expect(verifyTwoDeviceConvergence(simulateTwoDevices([original], steps), [merged])).toEqual([]);

			// A recovers the original content while B makes another offline edit.
			steps.push(
				{ device: 'A', op: 'edit', nodeId, contentSha256: original.contentSha256, size: original.size },
				{ ...edit, contentSha256: 'c'.repeat(64), size: 21 }, syncA, syncB, syncA,
			);
			const recovered = { ...original, relPath: 'final.txt', version: 6 };
			const sibling = {
				...original, relPath: 'final (conflict Device B 2026-01-01).txt', version: 7,
				contentSha256: 'c'.repeat(64), size: 21, conflict: true,
			};
			expect(verifyTwoDeviceConvergence(simulateTwoDevices([original], steps), [recovered, sibling]))
				.toEqual([]);
			steps.push({ device: 'A', op: 'delete', nodeId }, syncA, syncB);
			const trashed = simulateTwoDevices([original], steps);
			expect(verifyTwoDeviceConvergence(trashed, [{ ...recovered, tombstone: true, version: 8 }, sibling]))
				.toEqual([]);
			expect(simulateTwoDevices([original], [...steps, syncB, syncA])).toEqual(trashed);
		},
	);

	it('preserves the offline edit and baseline across remote trash and restore of another version', () => {
		const race: DeviceStep[] = [edit, { device: 'A', op: 'delete', nodeId }, syncA];
		const { A, B } = simulateTwoDevices([original], race);
		expect(B.pending).toBe(1);
		expect(() => simulateTwoDevices([original], [...race, syncB])).toThrow('Concurrent deletion: 9');
		const trash = { nodeId, op: 'trash', seq: 1 } as const;
		const restored = { ...original, version: 6, contentSha256: 'd'.repeat(64), size: 10 };
		const deletedPass = makePass(B.files[0]!, A.files[0]!, [trash]);
		const restoredPass = makePass(B.files[0]!, restored, [trash, { nodeId, op: 'restore', seq: 2 }]);
		for (const [pass, kind] of [
			[deletedPass, 'local_modified_remote_deleted'],
			[{ ...restoredPass, resume: deletedPass.resume }, 'local_modified_remote_modified'],
		] as const) {
			const plan = reconcileOfflineRestart({
				...pass.restart, identity: { ...fence, syncRootId: managerId },
				remote: { ...pass.restart.remote, listing: { nodes: pass.root.nodes, complete: true } },
			});
			expect(plan.actions).toEqual([]);
			expect(plan.mapping).toEqual(pass.restart.baseline?.entries);
			expect(plan.conflicts).toMatchObject([{ kind, nodeId, relPath }]);
			const blocked = DriveSyncCoordinator({ kind: 'sync', revocation: attached, nowMs, pass });
			expect(blocked).toMatchObject({ stage: 'reconcile', action: null, conflicts: plan.conflicts });
			expect(blocked.resume).toBe(deletedPass.resume);
			expect(getSyncCursor(pass.resume, scope)?.cursor).toBe('settled');
		}
	});

	it('parks a stale restore until explicit rebase and advances the cursor only on confirmation', () => {
		const state = createResumeState({ cursors: [{ scope, cursor: 'settled' }] });
		if (!state) throw new Error('Invalid initial cursor');
		const operationId = 'restore';
		const queued = enqueueResumeOperation(state, {
			id: operationId, scope, kind: 'restore', baseVersionId: original.version, idempotencyKey: 'restore-b',
		}, nowMs);
		expect(queued.ok).toBe(true);
		const conflict = applyDispatchOutcome(queued.state, {
			operationId, observation: { dispatched: true, status: 409, cursor: 'unsafe' },
		}, nowMs);
		expect(conflict.state.operations).toMatchObject([{ status: 'conflict', conflictKind: 'version' }]);
		expect(planNextResumeAction(conflict.state, nowMs + 60_000))
			.toEqual({ kind: 'none', reason: 'waiting_for_user' });
		const rebased = resolveConflict(conflict.state, { operationId, baseVersionId: 6 }, nowMs + 60_001);
		expect(rebased.ok).toBe(true);
		expect(rebased.state.operations).toMatchObject([{ baseVersionId: 6 }]);
		expect(getSyncCursor(rebased.state, scope)?.cursor).toBe('settled');
		expect(planNextResumeAction(rebased.state, nowMs + 60_001))
			.toMatchObject({ kind: 'dispatch', operationId, idempotencyKey: 'restore-b' });
		const done = applyDispatchOutcome(rebased.state, {
			operationId, observation: { dispatched: true, status: 200, serverConfirmed: true, cursor: 'restored' },
		}, nowMs + 60_002);
		expect(getSyncCursor(done.state, scope)?.cursor).toBe('restored');
		expect(planNextResumeAction(done.state, nowMs + 60_003)).toEqual({ kind: 'none', reason: 'empty' });
	});

	it('halts the in-flight upload and queued work before a late success can dispatch the next write', () => {
		const { A, B } = simulateTwoDevices([original], [edit]);
		const pass = makePass(B.files[0]!, A.files[0]!);
		const queued = enqueueResumeOperation(pass.resume, {
			id: 'next', kind: 'update', scope: { ...scope, objectId: '10' }, idempotencyKey: 'next-b',
		}, nowMs);
		expect(queued.ok).toBe(true);
		pass.resume = queued.state;
		let state = attached;
		for (const [transferId, file] of [['upload', relPath], ['next', 'next.txt']] as const) {
			state = enqueueTransfer(state, { fence, transferId, direction: 'upload', relPath: file, nowMs }).state;
		}
		const started = DriveSyncCoordinator({ kind: 'sync', revocation: state, nowMs, pass });
		expect(started.action).toMatchObject({ kind: 'dispatch', operationId: 'upload' });
		state = beginTransfer(started.revocation, { fence, transferId: 'upload', nowMs }).state;
		expect(state.transfers).toMatchObject([
			{ transferId: 'next', status: 'queued' }, { transferId: 'upload', status: 'in_flight' },
		]);
		const late: DriveSyncPass = {
			...pass, result: { kind: 'dispatch', operationId: 'upload', observation: {
				dispatched: true, status: 200, serverConfirmed: true, cursor: 'late',
			} },
		};
		// The same completion would release the second write under the live grant.
		expect(DriveSyncCoordinator({ kind: 'sync', revocation: state, nowMs, pass: late }).action)
			.toMatchObject({ kind: 'dispatch', operationId: 'next' });
		const revoked = DriveSyncCoordinator({ kind: 'revoke', revocation: state, grant: fence, nowMs });
		expect(revoked).toMatchObject({
			stage: 'revocation', action: null, resume: null,
			decision: { activeSessionEnded: true, haltedTransferIds: ['next', 'upload'] },
		});
		expect(revoked.revocation.transfers).toMatchObject([
			{ transferId: 'next', status: 'halted', haltedReason: 'grant_revoked' },
			{ transferId: 'upload', status: 'halted', haltedReason: 'grant_revoked' },
		]);
		const receipt = applyReceipt(revoked.revocation, { fence, transferId: 'upload', cursor: 'late', nowMs });
		expect(receipt.decision).toMatchObject({ accepted: false, completedTransfer: false, appliedCursor: false });
		expect(receipt.state).toEqual(revoked.revocation);
		for (const stale of [late, pass]) {
			expect(DriveSyncCoordinator({ kind: 'sync', revocation: receipt.state, nowMs, pass: stale }))
				.toMatchObject({ stage: 'revocation', action: null, resume: null });
		}
	});
});
