import { sha256 } from '@noble/hashes/sha2.js';
import { bytesToHex } from '@noble/hashes/utils.js';

const maxBatchSize = 50;
const maxManifestBytes = 16 * 1024 * 1024;

export type PstCounts = Readonly<{
	imported: number;
	skippedDuplicate: number;
	quarantinedCorrupt: number;
}>;

/** One committed delta, never a dry run or a cumulative report. */
export type PstBatch = PstCounts & Readonly<{
	previousSha256: string;
	checkpointSha256: string;
}>;

/** The host pins the original manifest and limit for the lifetime of this scoped job.
 * Only the checkpoint hash and settled count advance on a committed batch. */
type PstHead = Readonly<{
	tenantId: number;
	mailboxId: number;
	jobId: number;
	sourceManifestSha256: string;
	badItemLimit: number;
	checkpointSha256: string;
	settled: number;
}>;

export type PstLedger = PstHead & Readonly<{
	sourceTotal: number;
	pending: number;
	/** Oldest first, starting at the original all-pending checkpoint. */
	batches: readonly PstBatch[];
}>;

export type PstCommand = PstHead & Readonly<{ batchSize: number; dryRun: boolean }>;

export type PstReport = Readonly<{
	status: 'limitExceeded' | 'ready' | 'exceptions' | 'complete';
	jobId: number;
	pin: string;
	head: string;
	sourceTotal: number;
	settled: number;
	pending: number;
	badItemLimit: number;
	totals: PstCounts;
	rows: (PstCounts & { batch: number; checkpointSha256: string })[];
	command: PstCommand | null;
}>;

type Inspection = PstReport
	| { status: 'unverified' | 'invalidCheckpoint' | 'invalidCounts' }
	| { status: 'mismatch'; pin: string; measured: string };

/** Hash the freshly decoded all-pending manifest's canonical bytes at the host boundary.
 * Only the measurement is passed to the view. Never derive the trusted pin from it. */
export function measureSourceManifest(bytes: Uint8Array): string | null {
	if (!bytes.byteLength || bytes.byteLength > maxManifestBytes) return null;
	return bytesToHex(sha256(bytes));
}

function digest(value: string | null): string | null {
	return typeof value === 'string' && /^[a-f0-9]{64}$/i.test(value) && !/^0+$/.test(value)
		? value.toLowerCase() : null;
}

function count(value: number): boolean {
	return Number.isSafeInteger(value) && value >= 0;
}

function checkedSum(...values: number[]): number | null {
	let total = 0;
	for (const value of values) {
		if (!count(value) || value > Number.MAX_SAFE_INTEGER - total) return null;
		total += value;
	}
	return total;
}

function batchSize(row: PstCounts): number | null {
	const size = checkedSum(row.imported, row.skippedDuplicate, row.quarantinedCorrupt);
	return size !== null && size > 0 && size <= maxBatchSize ? size : null;
}

function matchesRunMode(value: unknown, dryRun: boolean) {
	return typeof value === 'object' && value !== null
		&& (!('dryRun' in value) || value.dryRun === dryRun);
}

/** Check the fresh measurement and reconcile the saved chain against the trusted head. */
export function inspectLedger(ledger: PstLedger, measuredManifestSha256: string | null): Inspection {
	const { tenantId, mailboxId, jobId, sourceTotal, pending, settled, badItemLimit, batches } = ledger;
	const pin = digest(ledger.sourceManifestSha256);
	const head = digest(ledger.checkpointSha256);
	const measured = digest(measuredManifestSha256);
	if (!pin || !measured) return { status: 'unverified' };
	if (pin !== measured) return { status: 'mismatch', pin, measured };
	if (!head || ![tenantId, mailboxId, jobId].every(id => count(id) && id > 0)
		|| !matchesRunMode(ledger, false) || !Array.isArray(batches)) return { status: 'invalidCheckpoint' };
	if (!count(sourceTotal) || !count(badItemLimit) || badItemLimit > 0xffff_ffff
		|| checkedSum(settled, pending) !== sourceTotal) return { status: 'invalidCounts' };

	const seen = new Set([pin]);
	let previous = pin;
	let totals: PstCounts = { imported: 0, skippedDuplicate: 0, quarantinedCorrupt: 0 };
	const rows: PstReport['rows'] = [];
	for (const row of ledger.batches) {
		const next = digest(row?.checkpointSha256);
		if (!next || !matchesRunMode(row, false) || seen.has(next) || digest(row.previousSha256) !== previous
			|| totals.quarantinedCorrupt > badItemLimit) return { status: 'invalidCheckpoint' };

		const imported = checkedSum(totals.imported, row.imported);
		const skippedDuplicate = checkedSum(totals.skippedDuplicate, row.skippedDuplicate);
		const quarantinedCorrupt = checkedSum(totals.quarantinedCorrupt, row.quarantinedCorrupt);
		if (!batchSize(row) || imported === null || skippedDuplicate === null
			|| quarantinedCorrupt === null || quarantinedCorrupt > badItemLimit + 1) {
			return { status: 'invalidCounts' };
		}
		totals = { imported, skippedDuplicate, quarantinedCorrupt };
		rows.push({
			batch: rows.length + 1, checkpointSha256: next, imported: row.imported,
			skippedDuplicate: row.skippedDuplicate, quarantinedCorrupt: row.quarantinedCorrupt
		});
		seen.add(next);
		previous = next;
	}
	if (previous !== head) return { status: 'invalidCheckpoint' };
	if (checkedSum(totals.imported, totals.skippedDuplicate, totals.quarantinedCorrupt) !== settled) {
		return { status: 'invalidCounts' };
	}

	// The first excess item is already in the durable checkpoint, even on the final batch.
	const status = totals.quarantinedCorrupt > badItemLimit ? 'limitExceeded'
		: pending > 0 ? 'ready'
		: totals.quarantinedCorrupt || totals.skippedDuplicate ? 'exceptions' : 'complete';
	const command = status === 'ready' ? Object.freeze({
		tenantId, mailboxId, jobId, sourceManifestSha256: pin, checkpointSha256: head,
		badItemLimit, settled, batchSize: Math.min(pending, maxBatchSize), dryRun: true
	}) : null;
	return { status, jobId, pin, head, sourceTotal, pending, settled, badItemLimit, totals, rows, command };
}

/** Deferred duplicate peers can make a preview smaller than the requested batch. */
export function reviewPreview(report: PstReport, preview: PstCounts | void) {
	if (!report.command || !preview || !matchesRunMode(preview, true)) return null;
	// Both committed batches and their history rows satisfy PstCounts without a run marker.
	if (!('dryRun' in preview) && 'checkpointSha256' in preview
		&& ('previousSha256' in preview || 'batch' in preview)) return null;
	const size = batchSize(preview);
	const corrupt = checkedSum(report.totals.quarantinedCorrupt, preview.quarantinedCorrupt);
	if (!size || size > report.command.batchSize || corrupt === null) return null;
	const { imported, skippedDuplicate, quarantinedCorrupt } = preview;
	return Object.freeze({
		imported, skippedDuplicate, quarantinedCorrupt, exceedsLimit: corrupt > report.badItemLimit
	});
}
