import { describe, expect, it } from 'vitest';
import { modelTeamBatchFreezeCutover, type TeamBatchScenario } from './teamBatchFreezeCutover';

type Outcome = ReturnType<typeof modelTeamBatchFreezeCutover>;
type Blocked = Extract<Outcome, { status: 'blocked' }>;
type CheckedChange = TeamBatchScenario['scan']['results'][number];

const locked = {
	teamId: 'team-a', batchId: 'batch-a', freezeId: 'attempt-1',
	membershipRevision: 'members-3', channelRevision: 'channels-2', throughSeq: 15
} as const;
const writers = [
	{ id: 'desktop', kind: 'desktop' }, { id: 'web', kind: 'web' },
	{ id: 'bot-a', kind: 'bot' }, { id: 'bridge', kind: 'other' }
] as const;
const proofs = writers.map(writer => ({
	writerId: writer.id, freezeId: locked.freezeId,
	createsBlocked: true, editsBlocked: true, deletesBlocked: true
}));
const handoff = {
	sessionId: 'session-a', freezeId: locked.freezeId, from: 'source', state: 'drained', pendingWrites: 0
} as const;
const sourceSessions = {
	inventoryComplete: true, activeIds: [handoff.sessionId], handoffs: [handoff]
} as const;
const message = {
	channelId: 'channel-a', messageId: 'message-a', authorId: 'member-a', membershipWindowId: 'join-2'
} as const;
const created = { ...message, seq: 10, writerId: 'desktop', operation: 'create' } as const;
const edited = { ...message, seq: 12, writerId: 'web', operation: 'edit' } as const;
const deleted = { ...message, seq: 15, writerId: 'bot-a', operation: 'delete' } as const;
const changes = [created, edited, deleted].map(change => ({ ...change, fileReferenceIds: [] }));
const checks = {
	destination: 'migrated', permissions: 'same', duplicateNotifications: 0, files: []
} as const;
const first = { ...created, ...checks };
const second = { ...edited, ...checks };
const last = { ...deleted, ...checks };
const scan = {
	freezeId: locked.freezeId, throughSeq: locked.throughSeq, mode: 'delta', complete: true,
	includesBots: true, includesEdits: true, includesDeletes: true, results: [last, first, second]
} as const;
const cutover = { approvedSnapshot: locked, targetClosed: true, dualWritesPrevented: true } as const;
const rollback = {
	approvedSnapshot: locked, targetFrozen: true, targetWritesReconciled: true, permissionsPreserved: true,
	targetSessions: { ...sourceSessions, handoffs: [{ ...handoff, from: 'target', state: 'revoked' }] }
} as const;
const scenario = {
	action: 'cutover', syntheticSource: true, isolatedTarget: true, locked, observed: locked,
	writerInventoryComplete: true, writers, proofs, sourceSessions, changes, reliableDelta: true, scan, cutover
} as const satisfies TeamBatchScenario;

function replay(patch: Partial<TeamBatchScenario> = {}) {
	const result = modelTeamBatchFreezeCutover({ ...scenario, enabled: true, ...patch });
	expect(Object.isFrozen(result)).toBe(true);
	expect(result.live).toBe('unverified');
	return result;
}

function expectBlocked(patch: Partial<TeamBatchScenario>, reason: Blocked['reason']) {
	const result = replay(patch);
	if (result.status !== 'blocked') throw new Error(`Unexpected status: ${result.status}`);
	expect(result.reason).toBe(reason);
	expect(result.simulatedWriter).toBe('none');
	return result;
}

function withEdit(patch: Partial<CheckedChange>) {
	return { ...scan, results: [first, { ...second, ...patch }, last] };
}

describe('H09 synthetic team batch freeze and cutover', () => {
	it('defaults off and never grants a writer in rehearsal', () => {
		const disabled = modelTeamBatchFreezeCutover(scenario);
		expect(disabled).toEqual({ status: 'disabled', simulatedWriter: 'none', live: 'unverified' });
		expect(Object.isFrozen(disabled)).toBe(true);
		expect(replay({ enabled: false })).toEqual(disabled);
		expect(replay({ action: 'rehearse', cutover: { ...cutover, approvedSnapshot: null } }))
			.toEqual({ status: 'rehearsed', simulatedWriter: 'none', live: 'unverified' });
		expectBlocked({ syntheticSource: false }, 'scope');
		expectBlocked({ isolatedTarget: false }, 'scope');
	});

	it('matches a file-free delta by change sequence, independent of receipt order', () => {
		const original = JSON.stringify(scenario);
		expect(replay()).toEqual({ status: 'cutover', simulatedWriter: 'target', live: 'unverified' });
		expect(replay()).toEqual(replay());
		expect(JSON.stringify(scenario)).toBe(original);
	});

	it('invalidates the lock on batch, team, membership, channel or boundary drift', () => {
		for (const patch of [
			{ teamId: 'team-b' }, { batchId: 'batch-b' }, { freezeId: 'attempt-2' },
			{ membershipRevision: 'members-4' }, { channelRevision: 'channels-3' }, { throughSeq: 16 }
		]) {
			expectBlocked({ observed: { ...locked, ...patch } }, 'snapshot');
		}
		const blank = { ...locked, membershipRevision: ' ' };
		expectBlocked({ locked: blank, observed: blank }, 'snapshot');
	});

	it('requires a complete inventory and current create, edit and delete proof per writer', () => {
		expectBlocked({ writerInventoryComplete: false }, 'writers');
		for (const kind of ['desktop', 'web', 'bot']) {
			expectBlocked({ writers: writers.filter(writer => writer.kind !== kind) }, 'writers');
		}
		expectBlocked({ writers: [...writers, writers[0]] }, 'writers');
		expectBlocked({ proofs: proofs.filter(proof => proof.writerId !== 'bridge') }, 'freeze-proof');
		for (const patch of [
			{ createsBlocked: false }, { editsBlocked: false }, { deletesBlocked: false },
			{ freezeId: 'old' }, { writerId: 'web' }
		]) {
			expectBlocked({
				proofs: proofs.map(proof => proof.writerId === 'bot-a' ? { ...proof, ...patch } : proof)
			}, 'freeze-proof');
		}
	});

	it('requires exactly one settled handoff per active session', () => {
		for (const patch of [
			{ inventoryComplete: false }, { activeIds: [] }, { handoffs: [] },
			{ handoffs: [handoff, handoff] }, { handoffs: [{ ...handoff, state: 'active' }] },
			{ handoffs: [{ ...handoff, pendingWrites: 1 }] }, { handoffs: [{ ...handoff, freezeId: 'old' }] }
		] as const) {
			expectBlocked({ sourceSessions: { ...sourceSessions, ...patch } }, 'source-sessions');
		}
		expect(replay({ sourceSessions: { inventoryComplete: true, activeIds: [], handoffs: [] } }).status)
			.toBe('cutover');
	});

	it('rejects malformed inventories rather than treating them as empty or complete', () => {
		const transfer = { ...sourceSessions, activeIds: [], handoffs: [] };
		Reflect.set(transfer, 'activeIds', '');
		expectBlocked({ sourceSessions: transfer }, 'source-sessions');
		expectBlocked({ action: 'rollback', rollback: { ...rollback, targetSessions: transfer } }, 'rollback');
		const change = { ...changes[1] };
		Reflect.set(change, 'fileReferenceIds', '');
		expectBlocked({ changes: [changes[0], change, changes[2]] }, 'file-reference');
		expectBlocked({ scan: { ...scan, results: Array<CheckedChange>(1) } }, 'change-mismatch');
	});

	it('requires a complete full scan when a reliable delta is unavailable', () => {
		expectBlocked({ reliableDelta: false }, 'full-scan-required');
		const full = { ...scan, mode: 'full' } as const;
		expect(replay({ reliableDelta: false, scan: full }).status).toBe('cutover');
		for (const patch of [
			{ complete: false }, { includesBots: false }, { includesEdits: false },
			{ includesDeletes: false }, { throughSeq: 14 }, { freezeId: 'old' }
		]) {
			expectBlocked({ reliableDelta: false, scan: { ...full, ...patch } }, 'scan-incomplete');
		}
	});

	it('rejects missing edits, missing bot deletions, duplicate receipts and post-freeze writes', () => {
		for (const results of [[first, last], [first, second], [first, second, second], [first, second, last, { ...last, seq: 16 }]]) {
			expectBlocked({ scan: { ...scan, results } }, 'change-mismatch');
		}
		expectBlocked({
			changes: [...changes, { ...edited, seq: 16, fileReferenceIds: [] }],
			scan: { ...scan, results: [...scan.results, { ...second, seq: 16 }] }
		}, 'change-mismatch');
	});

	it('checks authors, membership windows, message identity, operation and duplicate notifications per change', () => {
		for (const patch of [
			{ authorId: 'member-b' }, { membershipWindowId: 'join-1' }, { channelId: 'channel-b' },
			{ messageId: 'message-b' }, { operation: 'create' }, { writerId: 'bot-a' }
		] as const) {
			expect(expectBlocked({ scan: withEdit(patch) }, 'change-mismatch').seq).toBe(12);
		}
		expectBlocked({ scan: withEdit({ duplicateNotifications: 1 }) }, 'duplicate-notifications');
	});

	it('rejects control characters and unknown operations even when the scan agrees', () => {
		for (const patch of [
			{ messageId: 'msg\u0000a' }, { messageId: 'msg\na' },
			{ messageId: 'msg\u007fa' }, { messageId: 'msg\u0085a' },
			{ operation: 'rename' as CheckedChange['operation'] }
		]) {
			const result = expectBlocked({
				changes: changes.map(change => change.seq === edited.seq ? { ...change, ...patch } : change),
				scan: withEdit(patch)
			}, 'change-mismatch');
			expect(result.seq).toBe(edited.seq);
		}
	});

	it('checks each reference on its own change and rejects duplicates and unexpected receipts', () => {
		const linked = changes.map(change => ({
			...change, fileReferenceIds: change.seq === 12 ? ['ref-a', 'ref-b'] : []
		}));
		const a = { referenceId: 'ref-a', result: 'verified' } as const;
		const b = { referenceId: 'ref-b', result: 'verified' } as const;
		expect(replay({ changes: linked, scan: withEdit({ files: [b, a] }) }).status).toBe('cutover');
		for (const files of [[a], [a, a], [a, { ...b, result: 'pending' }], [a, { ...b, result: 'missing' }]] as const) {
			expectBlocked({ changes: linked, scan: withEdit({ files }) }, 'file-reference');
		}
		const mismatch = withEdit({ files: [a, { ...b, result: 'mismatch' }] });
		expect(expectBlocked({ changes: linked, scan: mismatch }, 'file-reference'))
			.toMatchObject({ seq: 12, referenceId: 'ref-b' });
		expectBlocked({ scan: withEdit({ files: [a] }) }, 'file-reference');
	});

	it('requires approved read-only placement for every exception and forbids wider access', () => {
		const archive = { id: 'archive-a', approved: true, readOnly: true };
		const exception = { destination: 'unmigrated', archive, permissions: 'narrower' } as const;
		expect(replay({ scan: withEdit(exception) }).status).toBe('cutover');
		expectBlocked({ scan: withEdit({ destination: 'unmigrated' }) }, 'archive');
		for (const patch of [{ id: '' }, { approved: false }, { readOnly: false }]) {
			expectBlocked({ scan: withEdit({ ...exception, archive: { ...archive, ...patch } }) }, 'archive');
		}
		expectBlocked({ scan: withEdit({ ...exception, permissions: 'wider' }) }, 'permissions');
		expectBlocked({ scan: withEdit({ permissions: 'unknown' }) }, 'permissions');
	});

	it('requires approval for this exact snapshot and prevents double writing', () => {
		expectBlocked({ cutover: { ...cutover, approvedSnapshot: null } }, 'approval');
		expectBlocked({ cutover: { ...cutover, approvedSnapshot: { ...locked, batchId: 'other' } } }, 'approval');
		expectBlocked({ cutover: { ...cutover, targetClosed: false } }, 'dual-write');
		expectBlocked({ cutover: { ...cutover, dualWritesPrevented: false } }, 'dual-write');
	});

	it('replays cutover before a separately approved, fenced and reconciled rollback', () => {
		expect(replay({ action: 'rollback', rollback }))
			.toEqual({ status: 'rolled-back', simulatedWriter: 'source', live: 'unverified' });
		expectBlocked({ action: 'rollback' }, 'rollback');
		expectBlocked({ action: 'rollback', rollback, proofs: [] }, 'freeze-proof');
		for (const patch of [
			{ approvedSnapshot: null }, { approvedSnapshot: { ...locked, freezeId: 'old' } },
			{ targetFrozen: false }, { targetSessions: sourceSessions },
			{ targetWritesReconciled: false }, { permissionsPreserved: false }
		]) {
			expectBlocked({ action: 'rollback', rollback: { ...rollback, ...patch } }, 'rollback');
		}
	});
});
