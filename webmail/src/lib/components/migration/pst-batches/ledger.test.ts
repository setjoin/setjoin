import { describe, expect, it } from 'vitest';
import {
	inspectLedger, measureSourceManifest, reviewPreview, type PstBatch, type PstLedger
} from './ledger';

// SHA-256 test vector, independent of the live measurement.
const pin = 'ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad';
const first: PstBatch = Object.freeze({
	previousSha256: pin, checkpointSha256: '12'.repeat(32),
	imported: 6, skippedDuplicate: 2, quarantinedCorrupt: 1
});
const second: PstBatch = Object.freeze({
	previousSha256: first.checkpointSha256, checkpointSha256: '34'.repeat(32),
	imported: 1, skippedDuplicate: 0, quarantinedCorrupt: 1
});
const ledger: PstLedger = Object.freeze({
	tenantId: 5, mailboxId: 7, jobId: 9, sourceManifestSha256: pin, badItemLimit: 2,
	checkpointSha256: second.checkpointSha256, sourceTotal: 16, settled: 11, pending: 5,
	batches: Object.freeze([first, second])
});

function inspect(changes: Partial<PstLedger>) {
	return inspectLedger({ ...ledger, ...changes }, pin);
}

describe('PST source and checkpoint identity', () => {
	it('hashes the exact original bytes and keeps the source pin across checkpoints', () => {
		const bytes = new Uint8Array([97, 98, 99]);
		expect(measureSourceManifest(bytes)).toBe(pin);
		const result = inspectLedger(ledger, pin.toUpperCase());
		expect(result).toMatchObject({ status: 'ready', pin, head: second.checkpointSha256 });
		bytes[2] = 100;
		expect(inspectLedger(ledger, measureSourceManifest(bytes)).status).toBe('mismatch');
		expect(inspectLedger(ledger, second.checkpointSha256).status).toBe('mismatch');
		expect(ledger.sourceManifestSha256).toBe(pin);
		expect(measureSourceManifest(new Uint8Array())).toBeNull();
		expect(measureSourceManifest(new Uint8Array(16 * 1024 * 1024 + 1))).toBeNull();
	});

	it.each(['', '0'.repeat(64), 'g'.repeat(64), pin.slice(1), pin + '0', pin + '\n', ' ' + pin])(
		'rejects missing, malformed and placeholder digests (%s)', bad => {
			expect(inspectLedger(ledger, bad).status).toBe('unverified');
			expect(inspect({ sourceManifestSha256: bad }).status).toBe('unverified');
			expect(inspect({ checkpointSha256: bad }).status).toBe('invalidCheckpoint');
		}
	);

	it('requires a complete chain without gaps, forks, replay or rollback', () => {
		expect(inspectLedger(ledger, null).status).toBe('unverified');
		for (const change of [
			{ tenantId: 0 }, { mailboxId: -1 }, { jobId: 1.5 }, { batches: [] },
			{ batches: [second, first] }, { batches: [second] }, { checkpointSha256: first.checkpointSha256 },
			{ batches: [first, { ...second, previousSha256: pin }] },
			{ batches: [first, { ...second, checkpointSha256: pin }], checkpointSha256: pin }
		]) {
			expect(inspect(change)).toEqual({ status: 'invalidCheckpoint' });
		}
	});
});

describe('PST batch accounting', () => {
	it('reconciles durable deltas once, with duplicates and quarantine separate from imports', () => {
		const result = inspect({});
		expect(result).toMatchObject({
			status: 'ready', pending: 5, settled: 11,
			totals: { imported: 7, skippedDuplicate: 2, quarantinedCorrupt: 2 },
			rows: [{ batch: 1, imported: 6 }, { batch: 2, imported: 1 }],
			command: {
				tenantId: 5, mailboxId: 7, jobId: 9, sourceManifestSha256: pin, badItemLimit: 2,
				checkpointSha256: second.checkpointSha256, settled: 11, dryRun: true, batchSize: 5
			}
		});
		expect(inspect({})).toEqual(result);
	});

	it('accepts the initial checkpoint and caps the batch without rounding large totals', () => {
		const initial = { batches: [], checkpointSha256: pin, settled: 0 };
		const max = Number.MAX_SAFE_INTEGER;
		expect(inspect({ ...initial, pending: max, sourceTotal: max })).toMatchObject({
			status: 'ready', command: { dryRun: true, batchSize: 50 }
		});
		expect(inspect({ ...initial, pending: 0, sourceTotal: 0 })).toMatchObject({
			status: 'complete', command: null
		});
		expect(inspect({ pending: max, sourceTotal: max }).status).toBe('invalidCounts');
		expect(inspect({ sourceTotal: 17 }).status).toBe('invalidCounts');
		expect(inspect({ settled: 12, pending: 4 }).status).toBe('invalidCounts');
	});

	it.each([-1, 0.5, NaN, Infinity, Number.MAX_SAFE_INTEGER + 1])('rejects invalid count %s', bad => {
		for (const key of ['sourceTotal', 'settled', 'pending', 'badItemLimit'] as const) {
			expect(inspect({ [key]: bad }).status).toBe('invalidCounts');
		}
		for (const key of ['imported', 'skippedDuplicate', 'quarantinedCorrupt'] as const) {
			expect(inspect({ batches: [first, { ...second, [key]: bad }] }).status).toBe('invalidCounts');
		}
	});

	it('rejects empty and oversized writes and out-of-range sums of individually safe values', () => {
		for (const imported of [0, 51, Number.MAX_SAFE_INTEGER]) {
			const skippedDuplicate = imported > 51 ? 1 : 0;
			const row = { ...first, imported, skippedDuplicate, quarantinedCorrupt: 0 };
			expect(inspect({
				batches: [row], checkpointSha256: row.checkpointSha256,
				settled: imported, sourceTotal: imported, pending: 0
			}).status).toBe('invalidCounts');
		}
		expect(inspect({ badItemLimit: 2 ** 32 }).status).toBe('invalidCounts');
	});

	it('retains the first excess item, blocks replay and distinguishes completed exceptions', () => {
		const done = { sourceTotal: 11, pending: 0 };
		expect(inspect(done)).toMatchObject({ status: 'exceptions', command: null });
		expect(inspect({ ...done, badItemLimit: 1 })).toMatchObject({
			status: 'limitExceeded', totals: { quarantinedCorrupt: 2 }, command: null
		});
		expect(inspect({ badItemLimit: 0 }).status).toBe('invalidCheckpoint');
		expect(inspect({
			badItemLimit: 0, batches: [first], checkpointSha256: first.checkpointSha256,
			settled: 9, pending: 7
		})).toMatchObject({ status: 'limitExceeded', command: null });
	});

	it('rejects dry runs in the saved chain and applied deltas in a preview even when counts reconcile', () => {
		const committed = { ...first, dryRun: false };
		const report = inspect({ batches: [committed, second] });
		if (!('totals' in report)) throw new Error(report.status);
		for (const dryRun of [true, 'false', null]) {
			const snapshot = { ...ledger, dryRun };
			expect(inspectLedger(snapshot, pin)).toEqual({ status: 'invalidCheckpoint' });
			const row = { ...first, dryRun };
			expect(inspect({ batches: [row, second] })).toEqual({ status: 'invalidCheckpoint' });
		}

		const preview = { imported: 2, skippedDuplicate: 1, quarantinedCorrupt: 0, dryRun: true };
		expect(reviewPreview(report, preview)?.exceedsLimit).toBe(false);
		for (const dryRun of [false, 'true', null]) {
			const response = { ...preview, dryRun };
			expect(reviewPreview(report, response)).toBeNull();
		}
	});

	it('rejects unmarked saved batches and history rows as previews even when their counts fit', () => {
		const report = inspect({ badItemLimit: 3 });
		if (!('totals' in report)) throw new Error(report.status);
		const { imported, skippedDuplicate, quarantinedCorrupt } = second;
		expect(reviewPreview(report, { imported, skippedDuplicate, quarantinedCorrupt })?.exceedsLimit).toBe(false);
		expect(reviewPreview(report, second)).toBeNull();
		expect(reviewPreview(report, report.rows[1])).toBeNull();
	});

	it('does not settle a preview or let it exceed the pending window', () => {
		const report = inspect({});
		if (!('totals' in report)) throw new Error(report.status);
		const preview = { imported: 2, skippedDuplicate: 1, quarantinedCorrupt: 0 };
		expect(reviewPreview(report, preview)).toEqual({ ...preview, exceedsLimit: false });
		expect(reviewPreview(report, { ...preview, quarantinedCorrupt: 1 })?.exceedsLimit).toBe(true);
		expect(reviewPreview(report, { ...preview, imported: 5 })).toBeNull();
		expect(reviewPreview(report, { ...preview, skippedDuplicate: -1 })).toBeNull();
		expect(reviewPreview(report, undefined)).toBeNull();
		expect(report).toEqual(inspect({}));
	});
});
