import { describe, expect, it } from 'vitest';
import { rollbackWindow, validateCutover, verifyEvidence, type CutoverEvidence, type Delivery } from './cutover';
import { arrival, batch, evidence, original } from './fixtures';

const confirmed = { freeze: true, approvals: true, recovery: true, delta: true };

function verify(changes: Partial<CutoverEvidence> = {}) {
	return verifyEvidence(batch, { ...evidence, ...changes });
}

describe('Exchange GA-3 evidence', () => {
	it('compares the frozen source plus independent delta regardless of target order', () => {
		const report = verify();
		expect(report.blocker).toBeNull();
		expect(report.counts).toEqual({
			source: 1, delta: 1, target: 2, missing: 0, duplicates: 0, unexpected: 0, changed: 0
		});
		expect(validateCutover(report, 'open', confirmed).ready).toBe(true);
		for (const key of report.required) {
			expect(validateCutover(report, 'open', { ...confirmed, [key]: false }).ready).toBe(false);
		}
	});

	it('separates pre-MX review from post-MX evidence, including a measured empty delta', () => {
		const noDelta = { target: [original], delta: [], journal: [] };
		const before = verify({ ...noDelta, phase: 'cutover' });
		const after = verify(noDelta);
		const answers = { ...confirmed, delta: false };
		expect(validateCutover(before, 'open', answers).ready).toBe(true);
		expect(validateCutover(after, 'open', answers).ready).toBe(false);
		expect(validateCutover(after, 'open', confirmed).ready).toBe(true);
		expect(verify({ phase: 'cutover' }).blocker).toBe('journal');
	});

	it.each([
		{ batchId: 'batch-8' }, { runId: 'run-4' }, { authorityEpoch: 3 }
	])('rejects a receipt from another scope %o', (changes) => {
		expect(verify(changes).blocker).toBe('scope');
	});

	it.each(['', '0'.repeat(64), 'g'.repeat(64), 'a'.repeat(63), batch.sha256 + ' '])(
		'rejects invalid digests even when both inputs agree (%s)', (sha256) => {
			const report = verifyEvidence({ ...batch, sha256 }, { ...evidence, measuredSha256: sha256 });
			expect(report.blocker).toBe('digest');
		}
	);

	it('requires an exact digest match and leaves the original pin intact', () => {
		const report = verify({ measuredSha256: batch.sha256.slice(0, -1) + '2' });
		expect(report.blocker).toBe('digest');
		expect(report.counts).toBeUndefined();
		expect(validateCutover(report, 'open', confirmed).ready).toBe(false);
		expect(batch.sha256).toBe('a1'.repeat(32));
		expect(verify().blocker).toBeNull();
	});

	it('detects simultaneous loss and duplication despite equal totals', () => {
		const report = verify({ target: [original, original] });
		expect(report.counts).toMatchObject({ target: 2, missing: 1, duplicates: 1 });
		expect(report.blocker).toBe('differences');
		expect(validateCutover(report, 'open', confirmed).ready).toBe(false);
	});

	it('detects duplicate Message-IDs on either side, including across the cutover', () => {
		const duplicate = { ...arrival, messageId: original.messageId };
		expect(verify({ target: [original, duplicate] }).counts).toMatchObject({ duplicates: 1, changed: 1 });
		expect(verify({ delta: [duplicate] }).counts?.duplicates).toBe(1);
		expect(verify({ delta: [original], journal: [original] }).counts?.duplicates).toBe(1);
	});

	it('rejects changed images and unexpected deliveries', () => {
		const extra = { ...original, deliveryId: 'd3', messageId: 'm3' };
		const report = verify({ target: [{ ...original, imageSha256: arrival.imageSha256 }, arrival, extra] });
		expect(report.blocker).toBe('differences');
		expect(report.counts).toMatchObject({ changed: 1, unexpected: 1 });
	});

	it('requires complete journal coverage in acceptance order with exact image digests', () => {
		const next = { ...arrival, deliveryId: 'd3', messageId: 'm3' };
		const changes = { target: [original, arrival, next], delta: [arrival, next] };
		expect(verify({ ...changes, journal: [arrival, next] }).blocker).toBeNull();
		expect(verify({ ...changes, journal: [next, arrival] }).blocker).toBe('journal');
		expect(verify({ journal: [] }).blocker).toBe('journal');
		expect(verify({ journal: [arrival, next] }).blocker).toBe('journal');
		expect(verify({ journal: [{ ...arrival, imageSha256: original.imageSha256 }] }).blocker).toBe('journal');
	});

	it('fails closed on incomplete, malformed, sparse or oversized inventories', () => {
		expect(verify({ inventoriesComplete: false }).blocker).toBe('incomplete');
		expect(verify({ source: undefined }).blocker).toBe('incomplete');
		expect(verify({ target: [{ ...arrival, messageId: ' ' }] }).blocker).toBe('incomplete');
		expect(verify({ delta: [{ ...arrival, imageSha256: '0'.repeat(64) }] }).blocker).toBe('incomplete');
		expect(verify({ target: new Array<Delivery>(2) }).blocker).toBe('incomplete');
		expect(verify({ source: new Array<Delivery>(10_000).fill(original) }).blocker).toBe('incomplete');
	});
});

describe('rollback window in Unix seconds', () => {
	it('includes the cutover instant and excludes the rollback deadline', () => {
		expect(rollbackWindow(batch, batch.cutoverAt - 1)).toBe('scheduled');
		expect(rollbackWindow(batch, batch.cutoverAt)).toBe('open');
		expect(rollbackWindow(batch, batch.rollbackUntil - 1)).toBe('open');
		expect(rollbackWindow(batch, batch.rollbackUntil)).toBe('expired');
		for (const state of ['scheduled', 'expired', 'invalidWindow'] as const) {
			expect(validateCutover(verify(), state, confirmed).ready).toBe(false);
		}
	});

	it.each([-1, 1.5, NaN, Infinity, Number.MAX_SAFE_INTEGER, batch.cutoverAt, batch.cutoverAt - 1])(
		'rejects invalid or non-increasing deadlines (%s)', (rollbackUntil) => {
			expect(rollbackWindow({ ...batch, rollbackUntil }, batch.cutoverAt)).toBe('invalidWindow');
		}
	);
});
