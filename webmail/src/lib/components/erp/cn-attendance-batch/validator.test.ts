import { describe, expect, it } from 'vitest';
import { context, exception, order, snapshot } from './fixtures';
import {
	batchRows, batchStatus, noteLimit, previewData, validateDistribution, validateReview
} from './validator';

describe('CompanyTx projection', () => {
	it('requires an active, matching scope and explicit capabilities', () => {
		expect(previewData()).toBeNull();
		expect(previewData(context, { state: 'revoked' })).toBeNull();
		expect(previewData({ ...context, canReviewAttendance: false, canDistribute: false }, snapshot)).toBeNull();
		expect(previewData({ ...context, canReviewAttendance: false }, snapshot))
			.toEqual({ exceptions: null, orders: [order] });
		expect(previewData({ ...context, canDistribute: false }, snapshot))
			.toEqual({ exceptions: [exception], orders: null });
	});

	it.each(['tenantId', 'companyId', 'identityId'] as const)('rejects mismatched or empty %s', (key) => {
		expect(previewData({ ...context, [key]: 'other' }, snapshot)).toBeNull();
		expect(previewData({ ...context, [key]: ' ' }, { ...snapshot, [key]: ' ' })).toBeNull();
	});

	it('rejects mixed companies, foreign stock and ambiguous selections', () => {
		const batch = order.batches[0];
		expect(previewData(context, { ...snapshot, exceptions: [{ ...exception, companyId: 'other' }] })).toBeNull();
		expect(previewData(context, { ...snapshot, exceptions: [exception, exception] })).toBeNull();
		expect(previewData(context, { ...snapshot, orders: [order, order] })).toBeNull();
		for (const batches of [[{ ...batch, tenantId: 'other' }], [batch, batch], [{ ...batch, available: -1 }]]) {
			expect(previewData(context, { ...snapshot, orders: [{ ...order, batches }] })).toBeNull();
		}
	});

	it('accepts a leap day overnight shift but rejects invalid UTC ranges and rolled dates', () => {
		expect(previewData(context, snapshot)?.exceptions).toEqual([exception]);
		for (const startUtc of ['2027-02-29T22:15:00Z', '2028-02-29T22:15:00', exception.endUtc]) {
			expect(previewData(context, { ...snapshot, exceptions: [{ ...exception, startUtc }] })).toBeNull();
		}
		expect(previewData(context, { ...snapshot, orders: [{ ...order, dispatchOn: '2028-02-30' }] })).toBeNull();
	});
});

describe('attendance review', () => {
	it('requires an explicit decision and a bounded reason', () => {
		expect(validateReview(exception, 'close', 'Checked')).toEqual({ error: 'decisionRequired' });
		for (const note of ['  ', 'a'.repeat(noteLimit + 1)]) {
			expect(validateReview(exception, 'return', note)).toEqual({ error: 'noteRequired' });
		}
		expect(validateReview(exception, 'return', ' Check clock entry ')).toEqual({
			intent: { kind: 'review', exceptionId: exception.id, decision: 'return', note: 'Check clock entry' }
		});
	});
});

describe('batch expiry and distribution', () => {
	it('cannot allocate malformed or foreign batches even when called directly', () => {
		for (const change of [{ expiresOn: '2028-02-31' }, { companyId: 'other' }, { available: 2.5 }]) {
			const batches = [{ ...order.batches[0], ...change }];
			expect(validateDistribution({ ...order, batches }, '1')).toEqual({ error: 'unavailable' });
		}
	});

	it('keeps equal dates in input order and displays only the current order allocation', () => {
		const first = order.batches[0];
		const tied = { ...order, batches: [first, { ...first, id: 'another' }] };
		const plan = validateDistribution(tied, '7');
		expect(batchRows(tied, plan).map((row) => row.allocated)).toEqual([6, 1]);
		expect(batchRows({ ...tied, id: 'other' }, plan).map((row) => row.allocated)).toEqual([0, 0]);
	});

	it('allocates released stock by expiry across lots, preserving the input order', () => {
		const original = order.batches.map((batch) => batch.id);
		expect(order.batches.map((batch) => batchStatus(order, batch)))
			.toEqual(['eligible', 'held', 'shortLife', 'eligible', 'expired']);
		expect(validateDistribution(order, '7')).toEqual({
			intent: {
				kind: 'distribution', orderId: order.id,
				allocations: [{ batchId: 'first', units: 3 }, { batchId: 'later', units: 4 }]
			}
		});
		expect(order.batches.map((batch) => batch.id)).toEqual(original);
	});

	it('excludes the expiry day even at zero minimum and never returns a partial plan', () => {
		expect(batchStatus({ ...order, minShelfDays: 0 }, order.batches[4])).toBe('expired');
		expect(batchStatus(order, { ...order.batches[0], available: 0 })).toBe('emptyStock');
		expect(validateDistribution(order, '10')).toEqual({ error: 'insufficientStock' });
		expect(validateDistribution({ ...order, batches: [] }, '1')).toEqual({ error: 'insufficientStock' });
	});

	it.each(['', '0', '-1', '1.5', '1e1', ' 3', '13', '9007199254740992'])('rejects quantity %j', (quantity) => {
		expect(validateDistribution(order, quantity)).toEqual({ error: 'invalidUnits' });
	});
});
