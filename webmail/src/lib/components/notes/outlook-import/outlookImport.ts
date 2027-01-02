import { sha256 } from '@noble/hashes/sha2.js';
import { bytesToHex } from '@noble/hashes/utils.js';
import type { components } from '$lib/edge/client';

type Schema = components['schemas'];
export const counters = [
	'pendingCount', 'importedCount', 'duplicateCount', 'conflictCount',
	'invalidCount', 'resolvedCount', 'skippedCount'
] as const;
const statuses = [
	'staged', 'running', 'paused', 'completed', 'completed_with_errors', 'cancelled'
] as const;
export type Batch = Readonly<Pick<Schema['Notes.ImportBatch'],
	'batchId' | 'revision' | 'packageSha256' | 'status' | 'totalItems' | typeof counters[number]>>;
type Item = Readonly<Pick<Schema['Notes.ImportItem'],
	'itemId' | 'revision' | 'ordinal' | 'state' | 'reason'>>;

/** Supply both failure states from one complete, revision-scoped read. */
export interface Failures {
	readonly batchId: string;
	readonly revision: number;
	readonly items: readonly Item[];
}

export interface SourceDigest {
	readonly batchId: string;
	readonly sha256: string;
}

/** Capture once from the exact staging request bytes, before any item corrections. */
export function captureSource(batchId: string, bytes: Uint8Array): SourceDigest {
	return Object.freeze({ batchId, sha256: bytesToHex(sha256(bytes)) });
}

function validDigest(value: string) {
	return typeof value === 'string' && /^[0-9a-f]{64}$/.test(value);
}

type Verification = 'verified' | 'unavailable' | 'mismatch';

export function verifySource(batch: Batch, original: SourceDigest | null): Verification {
	if (!original || !validId(original.batchId) || !validDigest(original.sha256)
		|| !validDigest(batch.packageSha256)) {
		return 'unavailable';
	}
	return original.batchId === batch.batchId && original.sha256 === batch.packageSha256
		? 'verified' : 'mismatch';
}

function validId(value: string) {
	return typeof value === 'string' && value.length > 0 && value.trim() === value;
}

function positive(value: number) {
	return Number.isSafeInteger(value) && value > 0;
}

type Reason = 'missing_identity' | 'invalid_timestamp' | 'mail_ref_forbidden' | 'invalid_record';
type FailureRow = Pick<Item, 'itemId' | 'ordinal' | 'revision'> & { readonly reason: Reason };

function failureReason(item: Item): Reason {
	if (item.state === 'missing_identity') return 'missing_identity';
	if (item.reason === 'invalid_timestamp' || item.reason === 'mail_ref_forbidden') return item.reason;
	return 'invalid_record';
}

function failureRows(batch: Batch, failures: Failures | null): readonly FailureRow[] | null {
	if (!failures || failures.batchId !== batch.batchId || failures.revision !== batch.revision
		|| !Array.isArray(failures.items) || failures.items.length !== batch.invalidCount) return null;

	const ids = new Set<string>();
	const ordinals = new Set<number>();
	const rows: FailureRow[] = [];
	for (const item of failures.items) {
		if (!item || !validId(item.itemId) || !positive(item.revision)
			|| !positive(item.ordinal) || item.ordinal > batch.totalItems
			|| ids.has(item.itemId) || ordinals.has(item.ordinal)
			|| (item.state !== 'missing_identity' && item.state !== 'invalid_record')) return null;
		ids.add(item.itemId);
		ordinals.add(item.ordinal);
		rows.push({
			itemId: item.itemId, ordinal: item.ordinal, revision: item.revision,
			reason: failureReason(item)
		});
	}
	return rows.sort((a, b) => a.ordinal - b.ordinal);
}

export function validBatchMetadata(batch: Omit<Batch, 'packageSha256'>) {
	return statuses.some(status => status === batch.status)
		&& validId(batch.batchId) && positive(batch.revision)
		&& positive(batch.totalItems) && batch.totalItems <= 500
		&& counters.every(key => Number.isSafeInteger(batch[key]) && batch[key] >= 0)
		&& counters.reduce((sum, key) => sum + batch[key], 0) === batch.totalItems;
}

export function reviewBatch(batch: Batch, original: SourceDigest | null, failures: Failures | null) {
	const status = statuses.find(value => value === batch.status);
	if (!status || !validBatchMetadata(batch)) return null;

	const active = status === 'staged' || status === 'running' || status === 'paused';
	if (!active && (batch.pendingCount || batch.conflictCount || batch.invalidCount)) return null;
	const verification = verifySource(batch, original);
	return {
		batchId: batch.batchId, revision: batch.revision, status, verification,
		packageSha256: validDigest(batch.packageSha256) ? batch.packageSha256 : null,
		rows: active && batch.invalidCount > 0 && verification === 'verified'
			? failureRows(batch, failures) : null
	};
}

export type Disposition = 'retry' | 'skip';
export type Choices = Readonly<Partial<Record<number, Disposition>>>;
type Review = ReturnType<typeof reviewBatch>;

/** Review intent only. Retry needs a corrected record. Skip never cancels the batch. */
export function dispositionPlan(review: Review, choices: Choices) {
	if (!review?.rows || review.verification !== 'verified' || !review.packageSha256) return null;
	const items = review.rows.flatMap(({ itemId, ordinal, revision }) => {
		const disposition = choices[ordinal];
		return disposition === 'retry' || disposition === 'skip'
			? [Object.freeze({ itemId, ordinal, expectedRevision: revision, disposition })] : [];
	});
	if (!items.length) return null;
	return Object.freeze({
		batchId: review.batchId, expectedRevision: review.revision,
		packageSha256: review.packageSha256, items: Object.freeze(items)
	});
}

export type DispositionPlan = NonNullable<ReturnType<typeof dispositionPlan>>;
