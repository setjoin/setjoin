// H09 Stage 0. Replay one synthetic freeze attempt. All evidence is supplied
// by the fixture, including the completeness of the inventories and scan.
type Snapshot = Readonly<{
	teamId: string;
	batchId: string;
	/** Unique to this attempt, including both revisions and the change boundary. */
	freezeId: string;
	membershipRevision: string;
	channelRevision: string;
	throughSeq: number;
}>;

type Writer = Readonly<{ id: string; kind: 'desktop' | 'web' | 'bot' | 'other' }>;
type FreezeProof = Readonly<{
	writerId: string;
	freezeId: string;
	createsBlocked: boolean;
	editsBlocked: boolean;
	deletesBlocked: boolean;
}>;

type SessionTransfer = Readonly<{
	inventoryComplete: boolean;
	activeIds: readonly string[];
	handoffs: readonly Readonly<{
		sessionId: string;
		freezeId: string;
		from: 'source' | 'target';
		state: 'drained' | 'revoked' | 'active';
		pendingWrites: number;
	}>[];
}>;

/** Sequence numbers identify individual changes, including repeated edits to one message. */
type Change = Readonly<{
	seq: number;
	writerId: string;
	operation: 'create' | 'edit' | 'delete';
	channelId: string;
	messageId: string;
	authorId: string;
	/** Identifies the exact membership interval, including rejoin boundaries. */
	membershipWindowId: string;
}>;

type SourceChange = Change & Readonly<{ fileReferenceIds: readonly string[] }>;
type CheckedChange = Change & Readonly<{
	duplicateNotifications: number;
	/** Effective access to the record and all referenced files at its destination. */
	permissions: 'same' | 'narrower' | 'wider' | 'unknown';
	destination: 'migrated' | 'unmigrated';
	archive?: Readonly<{ id: string; approved: boolean; readOnly: boolean }>;
	files: readonly Readonly<{
		referenceId: string;
		result: 'verified' | 'missing' | 'mismatch' | 'pending';
	}>[];
}>;

type Scan = Readonly<{
	freezeId: string;
	throughSeq: number;
	mode: 'delta' | 'full';
	complete: boolean;
	includesBots: boolean;
	includesEdits: boolean;
	includesDeletes: boolean;
	results: readonly CheckedChange[];
}>;

export type TeamBatchScenario = Readonly<{
	enabled?: boolean;
	action: 'rehearse' | 'cutover' | 'rollback';
	syntheticSource: boolean;
	isolatedTarget: boolean;
	locked: Snapshot;
	observed: Snapshot;
	writerInventoryComplete: boolean;
	writers: readonly Writer[];
	proofs: readonly FreezeProof[];
	sourceSessions: SessionTransfer;
	/** Independent manifest through the freeze boundary, including tombstones. */
	changes: readonly SourceChange[];
	reliableDelta: boolean;
	scan: Scan;
	cutover?: Readonly<{
		approvedSnapshot: Snapshot | null;
		targetClosed: boolean;
		dualWritesPrevented: boolean;
	}>;
	/** Additional evidence after replaying the original cutover. */
	rollback?: Readonly<{
		approvedSnapshot: Snapshot | null;
		targetFrozen: boolean;
		targetSessions: SessionTransfer;
		targetWritesReconciled: boolean;
		permissionsPreserved: boolean;
	}>;
}>;

type Blocker = 'scope' | 'snapshot' | 'writers' | 'freeze-proof' | 'source-sessions'
	| 'full-scan-required' | 'scan-incomplete' | 'change-mismatch' | 'duplicate-notifications'
	| 'permissions' | 'archive' | 'file-reference' | 'approval' | 'dual-write' | 'rollback';

function blocked(reason: Blocker, seq: number | null = null, referenceId: string | null = null) {
	return Object.freeze({ status: 'blocked', reason, seq, referenceId,
		simulatedWriter: 'none', live: 'unverified' } as const);
}

function present(id: string): boolean {
	return typeof id === 'string' && id.length > 0 && id === id.trim() && !/\p{Cc}/u.test(id);
}

function matches(lock: Snapshot, snapshot: Snapshot): boolean {
	return lock.teamId === snapshot.teamId && lock.batchId === snapshot.batchId
		&& lock.freezeId === snapshot.freezeId && lock.throughSeq === snapshot.throughSeq
		&& lock.membershipRevision === snapshot.membershipRevision
		&& lock.channelRevision === snapshot.channelRevision;
}

// Consume exactly one receipt per expected key. Equal counts alone can hide
// duplicates, omissions and receipts belonging to another entry.
function indexBy<T, K>(rows: readonly T[], key: (row: T) => K) {
	if (!Array.isArray(rows)) return null;
	const index = new Map<K, T>();
	for (const row of rows) {
		if (!row) return null;
		const id = key(row);
		if (index.has(id)) return null;
		index.set(id, row);
	}
	return index;
}

function transferred(sessions: SessionTransfer, freezeId: string, from: 'source' | 'target'): boolean {
	if (!sessions || !Array.isArray(sessions.activeIds)) return false;
	const receipts = indexBy(sessions.handoffs, row => row.sessionId);
	if (sessions.inventoryComplete !== true || !receipts) return false;
	for (const id of sessions.activeIds) {
		const receipt = receipts.get(id);
		if (!present(id) || !receipt || receipt.from !== from
			|| receipt.freezeId !== freezeId || receipt.pendingWrites !== 0
			|| (receipt.state !== 'drained' && receipt.state !== 'revoked')) return false;
		receipts.delete(id);
	}
	return receipts.size === 0;
}

function checkChanges(batch: TeamBatchScenario, writers: ReadonlyMap<string, Writer>) {
	const { scan, locked } = batch;
	if (batch.reliableDelta !== true && scan.mode !== 'full') return blocked('full-scan-required');
	if ((scan.mode !== 'full' && scan.mode !== 'delta') || scan.complete !== true
		|| scan.freezeId !== locked.freezeId || scan.throughSeq !== locked.throughSeq
		|| scan.includesBots !== true || scan.includesEdits !== true || scan.includesDeletes !== true) {
		return blocked('scan-incomplete');
	}

	const results = indexBy(scan.results, row => row.seq);
	if (!results || !Array.isArray(batch.changes)) return blocked('change-mismatch');
	for (const change of batch.changes) {
		if (!change) return blocked('change-mismatch');
		const { seq, writerId, operation, channelId, messageId, authorId, membershipWindowId } = change;
		const row = results.get(seq);
		if (!row || !Number.isSafeInteger(seq) || seq <= 0 || seq > locked.throughSeq
			|| !writers.has(writerId) || ![channelId, messageId, authorId, membershipWindowId].every(present)
			|| (operation !== 'create' && operation !== 'edit' && operation !== 'delete')
			|| row.writerId !== writerId || row.operation !== operation || row.channelId !== channelId
			|| row.messageId !== messageId || row.authorId !== authorId
			|| row.membershipWindowId !== membershipWindowId) return blocked('change-mismatch', seq);
		results.delete(seq);
		if (row.duplicateNotifications !== 0) return blocked('duplicate-notifications', seq);
		if (row.permissions !== 'same' && row.permissions !== 'narrower') return blocked('permissions', seq);
		if (row.destination !== 'migrated' && (row.destination !== 'unmigrated'
			|| !row.archive || !present(row.archive.id) || row.archive.approved !== true
			|| row.archive.readOnly !== true)) return blocked('archive', seq);

		const files = indexBy(row.files, file => file.referenceId);
		if (!files || !Array.isArray(change.fileReferenceIds)) return blocked('file-reference', seq);
		for (const id of change.fileReferenceIds) {
			if (!present(id) || files.get(id)?.result !== 'verified') return blocked('file-reference', seq, id);
			files.delete(id);
		}
		if (files.size) return blocked('file-reference', seq);
	}
	return results.size ? blocked('change-mismatch') : null;
}

/** The simulated writer is a rehearsal outcome only. No branch performs or authorizes writes. */
export function modelTeamBatchFreezeCutover(batch: TeamBatchScenario) {
	if (batch.enabled !== true) {
		return Object.freeze({ status: 'disabled', simulatedWriter: 'none', live: 'unverified' } as const);
	}
	if (batch.syntheticSource !== true || batch.isolatedTarget !== true) return blocked('scope');
	const { locked, writers, cutover, rollback } = batch;
	if (![locked.teamId, locked.batchId, locked.freezeId, locked.membershipRevision,
		locked.channelRevision].every(present) || !Number.isSafeInteger(locked.throughSeq)
		|| locked.throughSeq < 0 || !matches(locked, batch.observed)) return blocked('snapshot');

	const byId = indexBy(writers, writer => writer.id);
	if (batch.writerInventoryComplete !== true || !byId || writers.some(writer => !present(writer.id))
		|| !['desktop', 'web', 'bot'].every(kind => writers.some(writer => writer.kind === kind))) {
		return blocked('writers');
	}
	const proofs = indexBy(batch.proofs, proof => proof.writerId);
	if (!proofs || proofs.size !== byId.size) return blocked('freeze-proof');
	for (const id of byId.keys()) {
		const proof = proofs.get(id);
		if (!proof || proof.freezeId !== locked.freezeId || proof.createsBlocked !== true
			|| proof.editsBlocked !== true || proof.deletesBlocked !== true) return blocked('freeze-proof');
	}
	if (!transferred(batch.sourceSessions, locked.freezeId, 'source')) return blocked('source-sessions');
	const failure = checkChanges(batch, byId);
	if (failure) return failure;
	if (batch.action === 'rehearse') {
		return Object.freeze({ status: 'rehearsed', simulatedWriter: 'none', live: 'unverified' } as const);
	}
	if (!cutover?.approvedSnapshot || !matches(locked, cutover.approvedSnapshot)) return blocked('approval');
	if (cutover.targetClosed !== true || cutover.dualWritesPrevented !== true) return blocked('dual-write');
	if (batch.action === 'cutover') {
		return Object.freeze({ status: 'cutover', simulatedWriter: 'target', live: 'unverified' } as const);
	}
	if (batch.action !== 'rollback' || !rollback?.approvedSnapshot || !matches(locked, rollback.approvedSnapshot)
		|| rollback.targetFrozen !== true || !transferred(rollback.targetSessions, locked.freezeId, 'target')
		|| rollback.targetWritesReconciled !== true || rollback.permissionsPreserved !== true) {
		return blocked('rollback');
	}
	return Object.freeze({ status: 'rolled-back', simulatedWriter: 'source', live: 'unverified' } as const);
}
