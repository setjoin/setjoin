// H05 Stage 0. Trusted synthetic snapshots only. No storage, transport or rollout switch.
import { sha256 } from '@noble/hashes/sha2.js';
import { bytesToHex, utf8ToBytes } from '@noble/hashes/utils.js';

export interface FileBatchScope {
	readonly batchId: string;
	readonly sourceId: string;
	readonly stagingId: string;
	readonly synthetic: boolean;
	readonly hidden: boolean;
	readonly pageSize: number;
}

/** Manifest order is oldest first within each file. Names are labels, never paths or keys. */
export interface FileVersion {
	readonly fileId: string;
	readonly versionId: string;
	readonly name: string;
	readonly permissionRevision: string;
	readonly sha256: string;
}

/** Target readback. The target version ID identifies one version across this staging space. */
export interface FileReceipt {
	readonly key: string;
	readonly targetVersionId: string;
	readonly name: string;
	readonly permissionRevision: string;
	readonly sha256: string;
}

interface Difference {
	readonly key: string;
	readonly source: FileVersion;
	readonly difference: 'missing' | 'matched' | 'conflict';
	readonly existing: FileReceipt | null;
}

export interface FileBatchPreview {
	readonly scope: FileBatchScope;
	readonly rows: readonly Difference[];
	readonly reportSha256: string;
}

export interface FileBatchApproval {
	readonly approved: boolean;
	readonly reportSha256: string;
	readonly approvedReadOnlyLocationId: string;
}

type ItemState =
	| Readonly<{ status: 'lookup' | 'ready' | 'awaiting-receipt' | 'retry' }>
	| Readonly<{ status: 'recheck'; reason: 'source' | 'permissions' }>
	| Readonly<{ status: 'quarantined'; reason: 'integrity' | 'receipt-conflict' }>
	| Readonly<{ status: 'committed'; receipt: FileReceipt }>;

export interface FileBatchItem extends Difference {
	readonly reportSha256: string;
	readonly revision: number;
	readonly state: ItemState;
}

export interface FileBatchCheckpoint {
	readonly scope: FileBatchScope;
	readonly approval: FileBatchApproval;
	readonly paused: boolean;
	/** Index of the first row of the unconfirmed page, or items.length when complete. */
	readonly cursor: number;
	readonly items: readonly FileBatchItem[];
}

export type FileBatchEvent =
	// Only a definitive miss permits a read. A lost response is a retry.
	| Readonly<{ type: 'lookup'; receipt: FileReceipt | null }>
	| Readonly<{ type: 'read'; after: FileVersion; bytes: Uint8Array }>
	| Readonly<{ type: 'recheck'; current: FileVersion }>
	| Readonly<{ type: 'retry' }>;

interface FileBatchStep {
	readonly checkpoint: FileBatchCheckpoint;
	/** One synthetic write intent. The staging store must enforce uniqueness on key. */
	readonly write: Readonly<{ stagingId: string; key: string; source: FileVersion }> | null;
}

function validId(value: string): boolean {
	return typeof value === 'string' && value.length > 0 && value === value.trim();
}

function digest(bytes: Uint8Array): string {
	return bytesToHex(sha256(bytes));
}

function reportDigest(scope: FileBatchScope, rows: readonly Difference[]): string {
	return digest(utf8ToBytes(JSON.stringify([scope, rows])));
}

function snapshotVersion(version: FileVersion): FileVersion {
	const { fileId, versionId, name, permissionRevision, sha256 } = version;
	if (![fileId, versionId, name, permissionRevision].every(validId)
		|| typeof sha256 !== 'string' || !/^[a-f0-9]{64}$/i.test(sha256)) {
		throw new RangeError('Invalid source version');
	}
	return Object.freeze({ fileId, versionId, name, permissionRevision, sha256: sha256.toLowerCase() });
}

function snapshotReceipt(receipt: FileReceipt): FileReceipt {
	const { key, targetVersionId, name, permissionRevision, sha256 } = receipt;
	return Object.freeze({ key, targetVersionId, name, permissionRevision, sha256: sha256.toLowerCase() });
}

function matches(source: FileVersion, key: string, receipt: FileReceipt): boolean {
	return receipt.key === key && validId(receipt.targetVersionId)
		&& receipt.name === source.name && receipt.permissionRevision === source.permissionRevision
		&& typeof receipt.sha256 === 'string' && receipt.sha256.toLowerCase() === source.sha256;
}

/** Diff a complete synthetic manifest against the supplied staging observations. */
export function dryRunFileBatch(
	input: FileBatchScope,
	versions: readonly FileVersion[],
	receipts: readonly FileReceipt[] = [],
): FileBatchPreview {
	const { batchId, sourceId, stagingId, synthetic, hidden, pageSize } = input;
	if (synthetic !== true || hidden !== true || sourceId === stagingId
		|| ![batchId, sourceId, stagingId].every(validId)
		|| !Number.isSafeInteger(pageSize) || pageSize < 1) {
		throw new RangeError('Invalid isolated batch scope');
	}
	const scope = Object.freeze({ batchId, sourceId, stagingId, synthetic, hidden, pageSize });
	const byKey = new Map<string, FileReceipt>();
	const owner = new Map<string, string>();
	const conflicts = new Set<string>();
	for (const receipt of receipts) {
		const { key, targetVersionId } = receipt;
		const previous = byKey.get(key);
		if (previous && (previous.targetVersionId !== targetVersionId || previous.name !== receipt.name
			|| previous.permissionRevision !== receipt.permissionRevision
			|| previous.sha256.toLowerCase() !== receipt.sha256.toLowerCase())) {
			conflicts.add(key);
		}
		const otherKey = owner.get(targetVersionId);
		if (otherKey !== undefined && otherKey !== key) {
			conflicts.add(otherKey);
			conflicts.add(key);
		}
		byKey.set(key, receipt);
		owner.set(targetVersionId, key);
	}
	const seen = new Set<string>();
	const rows = Array.from(versions, (version): Difference => {
		const source = snapshotVersion(version);
		// Stable across retries, new approvals, renames and changes to page boundaries.
		const key = JSON.stringify([sourceId, stagingId, source.fileId, source.versionId]);
		if (seen.has(key)) throw new RangeError('Duplicate source version');
		seen.add(key);
		const receipt = byKey.get(key);
		if (!receipt) return Object.freeze({ key, source, difference: 'missing', existing: null });
		if (conflicts.has(key) || !matches(source, key, receipt)) {
			return Object.freeze({ key, source, difference: 'conflict', existing: null });
		}
		return Object.freeze({ key, source, difference: 'matched', existing: snapshotReceipt(receipt) });
	});
	const reportSha256 = reportDigest(scope, rows);
	return Object.freeze({ scope, rows: Object.freeze(rows), reportSha256 });
}

export function approveFileBatch(
	preview: FileBatchPreview,
	approval: FileBatchApproval,
): FileBatchCheckpoint {
	const { approved, reportSha256, approvedReadOnlyLocationId } = approval;
	if (approved !== true || reportSha256 !== preview.reportSha256
		|| reportSha256 !== reportDigest(preview.scope, preview.rows)
		|| !validId(approvedReadOnlyLocationId) || approvedReadOnlyLocationId === preview.scope.stagingId) {
		throw new RangeError('Missing batch approval or read-only fallback');
	}
	const items = preview.rows.map((row): FileBatchItem => {
		const state: ItemState = row.difference === 'conflict'
			? { status: 'quarantined', reason: 'receipt-conflict' }
			: { status: 'lookup' };
		return Object.freeze({ ...row, reportSha256, revision: 0, state: Object.freeze(state) });
	});
	return Object.freeze({
		scope: preview.scope, approval: Object.freeze({ approved, reportSha256, approvedReadOnlyLocationId }),
		paused: false, cursor: 0, items: Object.freeze(items),
	});
}

function update(item: FileBatchItem, state: ItemState): FileBatchItem {
	return Object.freeze({ ...item, revision: item.revision + 1, state: Object.freeze(state) });
}

/** Invalidate outstanding observations on interruption, including a previous negative lookup. */
export function setFileBatchPaused(batch: FileBatchCheckpoint, paused: boolean): FileBatchCheckpoint {
	if (batch.paused === paused || batch.cursor === batch.items.length) return batch;
	if (!paused) return Object.freeze({ ...batch, paused });
	const items = batch.items.map((item) => {
		switch (item.state.status) {
			case 'committed':
			case 'quarantined':
				return item;
			case 'recheck':
				return update(item, item.state);
			default:
				return update(item, { status: 'lookup' });
		}
	});
	return Object.freeze({ ...batch, paused, items: Object.freeze(items) });
}

function drift(source: FileVersion, observed: FileVersion): ItemState | null {
	if (source.permissionRevision !== observed.permissionRevision) {
		return { status: 'recheck', reason: 'permissions' };
	}
	if (source.fileId !== observed.fileId || source.versionId !== observed.versionId
		|| source.name !== observed.name || source.sha256 !== observed.sha256.toLowerCase()) {
		return { status: 'recheck', reason: 'source' };
	}
	return null;
}

function transition(batch: FileBatchCheckpoint, item: FileBatchItem, event: FileBatchEvent): ItemState | null {
	const { status } = item.state;
	if (status === 'committed' || status === 'quarantined') return null;
	if (status === 'recheck') {
		if (event.type !== 'recheck' || drift(item.source, event.current)) return null;
		return { status: 'lookup' };
	}
	switch (event.type) {
		case 'recheck':
			return null;
		case 'retry':
			return status === 'retry' ? null : { status: 'retry' };
		case 'lookup': {
			const { receipt } = event;
			if (status === 'ready' && receipt === null) return null;
			if (receipt === null && !item.existing) return { status: 'ready' };
			if (!receipt || !matches(item.source, item.key, receipt)
				|| (item.existing && item.existing.targetVersionId !== receipt.targetVersionId)
				|| batch.items.some((other) => other.key !== item.key && (
					other.existing?.targetVersionId === receipt.targetVersionId
					|| (other.state.status === 'committed' && other.state.receipt.targetVersionId === receipt.targetVersionId)
				))) {
				return { status: 'quarantined', reason: 'receipt-conflict' };
			}
			return { status: 'committed', receipt: snapshotReceipt(receipt) };
		}
		case 'read': {
			if (status !== 'ready') return null;
			const changed = drift(item.source, event.after);
			if (changed) return changed;
			return digest(event.bytes) === item.source.sha256
				? { status: 'awaiting-receipt' }
				: { status: 'quarantined', reason: 'integrity' };
		}
	}
}

/** Pass the item snapshot that initiated the observation. Stale replies cannot authorize a retry. */
export function stepFileBatch(
	batch: FileBatchCheckpoint,
	observed: Pick<FileBatchItem, 'reportSha256' | 'key' | 'revision'>,
	event: FileBatchEvent,
): FileBatchStep {
	const unchanged = Object.freeze({ checkpoint: batch, write: null });
	if (batch.paused || observed.reportSha256 !== batch.approval.reportSha256) return unchanged;
	const end = Math.min(batch.cursor + batch.scope.pageSize, batch.items.length);
	const page = batch.items.slice(batch.cursor, end);
	const offset = page.findIndex((item) => item.key === observed.key);
	const current = page[offset];
	if (!current || current.revision !== observed.revision || page.slice(0, offset).some((item) =>
		item.source.fileId === current.source.fileId && item.state.status !== 'committed')) {
		return unchanged;
	}
	const state = transition(batch, current, event);
	if (!state) return unchanged;
	const items = [...batch.items];
	items[batch.cursor + offset] = update(current, state);
	const complete = items.slice(batch.cursor, end).every((item) => item.state.status === 'committed');
	const checkpoint = Object.freeze({
		...batch, items: Object.freeze(items), cursor: complete ? end : batch.cursor,
	});
	const write = state.status === 'awaiting-receipt'
		? Object.freeze({ stagingId: batch.scope.stagingId, key: current.key, source: current.source })
		: null;
	return Object.freeze({ checkpoint, write });
}
