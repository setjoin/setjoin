// H10 synthetic rehearsal only. One run identifies one isolated source/target pair.
import { canonicalStableId, isSafeWindowsSegment } from '../drive/sync/rootSelection';

export const FILE_POST_CUTOVER_DELTA_POSTURE = Object.freeze({
	enabledByDefault: false,
	liveVerification: 'pending',
} as const);

export interface FileScope {
	readonly runId: string;
	readonly fileId: string;
}

export interface FileVersion {
	readonly version: number;
	readonly name: string;
	readonly contentId: string;
	readonly readers: readonly string[];
}

type Head = FileVersion | Readonly<{ version: number; deleted: true }> | null;
type Revision = Readonly<{ baseVersion: number; version: number }>;
export type FileChange =
	| Readonly<{ kind: 'add'; version: number; name: string; contentId: string }>
	| (Revision & Readonly<{ kind: 'modify'; contentId: string }>)
	| (Revision & Readonly<{ kind: 'rename'; name: string }>)
	| Readonly<{ kind: 'delete'; baseVersion: number | null; version: number }>
	| Readonly<{ kind: 'share'; readerId: string }>
	| Readonly<{ kind: 'revoke'; readerId: string }>;

export interface FileDelta extends FileScope {
	readonly side: 'source' | 'target';
	/** Contiguous per file and side, starting at one after cutover. */
	readonly cursor: number;
	readonly change: FileChange;
}

interface Receipt {
	readonly change: FileChange;
	readonly before: Head;
	readonly after: Head;
	readonly outcome: 'recorded' | 'conflict' | 'tombstoned';
}

interface Branch {
	readonly cursor: number;
	readonly head: Head;
	/** Position n - 1 is the receipt for cursor n, including rejected edits. */
	readonly receipts: readonly Receipt[];
}

export interface FilePostCutover extends FileScope {
	readonly baseline: FileVersion | null;
	readonly source: Branch;
	readonly target: Branch;
	readonly revoked: readonly string[];
	/** Conservative replay projection. Branches retain the independently observed ACLs. */
	readonly effectiveReaders: readonly string[];
}

function requireId(id: string): void {
	if (typeof id !== 'string' || canonicalStableId(id) === null) throw new TypeError('Invalid ID');
}

function requirePosition(value: number): void {
	if (!Number.isSafeInteger(value) || value < 1) throw new RangeError('Invalid cursor or version');
}

function requireName(name: string): void {
	if (!isSafeWindowsSegment(name)) throw new TypeError('Invalid file name');
}

function sortedIds(ids: readonly string[]): readonly string[] {
	return Object.freeze([...new Set(ids)].sort());
}

function live(head: Head): head is FileVersion {
	return head !== null && !('deleted' in head);
}

export function startFilePostCutover(scope: FileScope, initial: FileVersion | null): FilePostCutover {
	const { runId, fileId } = scope;
	requireId(runId);
	requireId(fileId);
	let baseline: FileVersion | null = null;
	if (initial !== null) {
		const { version, name, contentId, readers } = initial;
		requirePosition(version);
		requireName(name);
		requireId(contentId);
		if (!Array.isArray(readers)) throw new TypeError('Invalid readers');
		for (const reader of readers) requireId(reader);
		baseline = Object.freeze({ version, name, contentId, readers: sortedIds(readers) });
	}
	const branch = Object.freeze({ cursor: 0, head: baseline, receipts: Object.freeze([]) });
	return Object.freeze({
		runId, fileId, baseline, source: branch, target: branch,
		revoked: Object.freeze([]), effectiveReaders: baseline?.readers ?? Object.freeze([]),
	});
}

// Copy only primitive fields in a fixed order so retransmission comparisons ignore input key order.
function snapshot(change: FileChange): FileChange {
	const { kind } = change;
	if (kind === 'share' || kind === 'revoke') {
		requireId(change.readerId);
		return Object.freeze({ kind, readerId: change.readerId });
	}
	requirePosition(change.version);
	switch (kind) {
		case 'add':
			requireName(change.name);
			requireId(change.contentId);
			return Object.freeze({ kind, version: change.version, name: change.name, contentId: change.contentId });
		case 'modify':
			requirePosition(change.baseVersion);
			requireId(change.contentId);
			return Object.freeze({ kind, baseVersion: change.baseVersion, version: change.version, contentId: change.contentId });
		case 'rename':
			requirePosition(change.baseVersion);
			requireName(change.name);
			return Object.freeze({ kind, baseVersion: change.baseVersion, version: change.version, name: change.name });
		case 'delete':
			if (change.baseVersion !== null) requirePosition(change.baseVersion);
			return Object.freeze({ kind, baseVersion: change.baseVersion, version: change.version });
		default:
			throw new TypeError('Unknown change');
	}
}

function record(before: Head, change: FileChange): Receipt {
	const result = (after: Head, outcome: Receipt['outcome'] = 'recorded'): Receipt =>
		Object.freeze({ change, before, after, outcome });
	if (change.kind === 'revoke') {
		if (!live(before)) return result(before);
		const readers = Object.freeze(before.readers.filter(id => id !== change.readerId));
		return result(Object.freeze({ ...before, readers }));
	}
	if (before !== null && !live(before)) return result(before, 'tombstoned');
	if (change.kind === 'share') {
		if (!before) return result(before, 'conflict');
		const readers = sortedIds([...before.readers, change.readerId]);
		return result(Object.freeze({ ...before, readers }));
	}
	if (change.kind === 'add') {
		if (before) return result(before, 'conflict');
		const { version, name, contentId } = change;
		return result(Object.freeze({ version, name, contentId, readers: Object.freeze([]) }));
	}
	if (change.baseVersion !== (before?.version ?? null) || change.version <= (before?.version ?? 0)) {
		return result(before, 'conflict');
	}
	const { version } = change;
	if (change.kind === 'delete') return result(Object.freeze({ version, deleted: true as const }));
	if (!before) return result(before, 'conflict');
	return change.kind === 'modify'
		? result(Object.freeze({ ...before, version, contentId: change.contentId }))
		: result(Object.freeze({ ...before, version, name: change.name }));
}

/** Replay observations only. Stop on an incomplete or inconsistent feed and retry from the last snapshot. */
export function replayFileDelta(state: FilePostCutover, delta: FileDelta): FilePostCutover {
	const { side, cursor } = delta;
	if (state.runId !== delta.runId || state.fileId !== delta.fileId ||
		(side !== 'source' && side !== 'target')) throw new TypeError('Wrong stream');
	requirePosition(cursor);
	const branch = state[side];
	const change = snapshot(delta.change);
	if (cursor <= branch.cursor) {
		if (JSON.stringify(branch.receipts[cursor - 1].change) !== JSON.stringify(change)) {
			throw new Error('Cursor reused for a different change');
		}
		return state;
	}
	if (cursor !== branch.cursor + 1) throw new RangeError('Missing delta');
	const receipt = record(branch.head, change);
	const next = Object.freeze({
		cursor, head: receipt.after, receipts: Object.freeze([...branch.receipts, receipt]),
	});
	const source = side === 'source' ? next : state.source;
	const target = side === 'target' ? next : state.target;
	// A revoke survives missing files, replayed adds and later shares for the entire run.
	const revoked = change.kind === 'revoke' ? sortedIds([...state.revoked, change.readerId]) : state.revoked;
	const left = source.head;
	const right = target.head;
	const effectiveReaders = live(left) && live(right)
		? left.readers.filter(id => right.readers.includes(id) && !revoked.includes(id)) : [];
	return Object.freeze({ ...state, source, target, revoked, effectiveReaders: Object.freeze(effectiveReaders) });
}

export type FileRecoveryPlan =
	| Readonly<{ action: 'pause-target' | 'keep-branches' | 'aligned' }>
	| Readonly<{ action: 'forward-repair'; fix: 'merge-as-new-version' | 'review-deletion' | 'remove-unconfirmed-readers' }>
	| Readonly<{ action: 'reverse'; expectedSourceVersion: number | null; file: FileVersion }>;

/** Approval is bound to the exact reviewed in-memory snapshot, including both ACL cursors. */
export function planFileRecovery(
	state: FilePostCutover,
	targetPaused: boolean,
	approvedSnapshot: FilePostCutover | null = null,
): FileRecoveryPlan {
	if (targetPaused !== true) return Object.freeze({ action: 'pause-target' });
	const { source, target, baseline, effectiveReaders } = state;
	const left = source.head;
	const right = target.head;
	if ((left !== null && !live(left)) || (right !== null && !live(right))) {
		return Object.freeze({ action: 'forward-repair', fix: 'review-deletion' });
	}
	// The projection is a subset of both deduplicated lists, so equal lengths imply equal rights.
	if ((left?.readers.length ?? 0) !== effectiveReaders.length ||
		(right?.readers.length ?? 0) !== effectiveReaders.length) {
		return Object.freeze({ action: 'forward-repair', fix: 'remove-unconfirmed-readers' });
	}
	if ([source, target].some(branch => branch.receipts.some(row => row.outcome !== 'recorded'))) {
		return Object.freeze({ action: 'forward-repair', fix: 'merge-as-new-version' });
	}
	if (left?.version === right?.version && left?.name === right?.name && left?.contentId === right?.contentId) {
		return Object.freeze({ action: 'aligned' });
	}
	if (left?.version !== baseline?.version && right?.version !== baseline?.version) {
		return Object.freeze({ action: 'forward-repair', fix: 'merge-as-new-version' });
	}
	if (!right || left?.version !== baseline?.version || approvedSnapshot !== state) {
		return Object.freeze({ action: 'keep-branches' });
	}
	return Object.freeze({ action: 'reverse', expectedSourceVersion: left?.version ?? null, file: right });
}
