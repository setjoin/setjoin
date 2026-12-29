import { describe, expect, it } from 'vitest';
import {
	matchesApproval, stockSnapshot, validateCycleCount,
	type ApprovalReceipt, type CycleCount, type InventoryAdjustment
} from './cycleCount';

const access = { revoked: false, activeCompanyId: 'Company A', identityKey: 'Session A' } as const;
const stock = {
	countId: 'CC-7', warehouse: 'WH-2', bin: 'B-12', sku: 'P-4',
	asOf: '2026-05-10T23:55:00Z', expected: 12
};
const count: CycleCount = { ...stock, companyId: access.activeCompanyId, identityKey: access.identityKey };

describe('cycle count variance', () => {
	it('keeps missing input distinct from an empty bin and a match', () => {
		expect(validateCycleCount(12, '  ', '')).toEqual({ kind: 'empty', delta: null });
		expect(validateCycleCount(12, '0', 'Empty bin')).toEqual({
			kind: 'ready', delta: -12, counted: 0, reason: 'Empty bin'
		});
		expect(validateCycleCount(12, '012', '')).toEqual({ kind: 'matched', delta: 0 });
		expect(validateCycleCount(0, '0', '')).toEqual({ kind: 'matched', delta: 0 });
	});

	it('computes counted minus recorded and trims the audit reason', () => {
		expect(validateCycleCount(12, ' 15 ', '  Return received \n')).toEqual({
			kind: 'ready', delta: 3, counted: 15, reason: 'Return received'
		});
		expect(validateCycleCount(Number.MAX_SAFE_INTEGER, '0', 'Cleared').delta)
			.toBe(-Number.MAX_SAFE_INTEGER);
	});

	it.each(['', '  \t\n', '\u00a0', '\u0000', '\u200b\u2060', ' \u2800\u200b'])('requires a visible reason for either sign %#', reason => {
		expect(validateCycleCount(12, '11', reason)).toEqual({ kind: 'reasonRequired', delta: -1 });
		expect(validateCycleCount(12, '13', reason)).toEqual({ kind: 'reasonRequired', delta: 1 });
	});

	it.each(['-1', '0.5', '1e2', '0x10', '+2', '1,234', 'NaN', 'Infinity', '9007199254740992'])(
		'rejects invalid counted units %s', input => {
			expect(validateCycleCount(12, input, 'Recount')).toEqual({ kind: 'invalidCount', delta: null });
		}
	);

	it.each([-1, 1.5, NaN, Infinity, Number.MAX_SAFE_INTEGER + 1])('rejects invalid stock %s', expected => {
		expect(stockSnapshot({ ...count, expected }, access)).toBeNull();
		expect(validateCycleCount(expected, '1', 'Recount').kind).toBe('invalidCount');
	});
});

describe('stock and audit evidence', () => {
	const request: InventoryAdjustment = { ...stock, counted: 11, delta: -1, reason: 'Damaged' };
	const receipt: ApprovalReceipt = {
		...request, auditId: 'ADJ-3', approvedBy: 'Reviewer A', approvedAt: '2026-05-11T00:01:03.123Z'
	};

	it('projects only the stock fields and rejects an incomplete or ambiguous snapshot', () => {
		const withReceipt = { ...count, ...receipt };
		expect(stockSnapshot(withReceipt, access)).toEqual(stock);
		expect(stockSnapshot(null, access)).toBeNull();
		for (const change of [
			{ countId: '' }, { warehouse: ' ' }, { bin: '' }, { sku: '' }, { sku: '\u2800' },
			{ asOf: '2026-02-30T00:00:00Z' }, { asOf: '2026-05-10T23:55:00' }
		]) {
			expect(stockSnapshot({ ...count, ...change }, access)).toBeNull();
		}
	});

	it('requires explicit live access and matching, nonempty company and identity keys', () => {
		expect(stockSnapshot(count, null)).toBeNull();
		expect(stockSnapshot(count, { revoked: true })).toBeNull();
		expect(stockSnapshot({ ...count, companyId: 'Company B' }, access)).toBeNull();
		expect(stockSnapshot({ ...count, identityKey: 'Session B' }, access)).toBeNull();
		for (const blank of ['', ' ', '\u200b', '\u2800']) {
			expect(stockSnapshot({ ...count, companyId: blank }, { ...access, activeCompanyId: blank })).toBeNull();
			expect(stockSnapshot({ ...count, identityKey: blank }, { ...access, identityKey: blank })).toBeNull();
		}
	});

	it('accepts only a complete receipt for the exact reviewed adjustment', () => {
		expect(matchesApproval(request, receipt)).toBe(true);
		for (const change of [
			{ auditId: '  ' }, { approvedBy: '' }, { approvedAt: 'invalid' },
			{ auditId: '\u2800' }, { approvedBy: '\u2800' },
			{ approvedAt: '2026-05-10T23:54:59Z' }, { countId: 'CC-8' }, { bin: 'B-13' },
			{ warehouse: 'WH-3' }, { sku: 'P-5' }, { asOf: '2026-05-10T23:56:00Z' },
			{ expected: 13 }, { counted: 10 }, { delta: -2 }, { reason: 'Missing' }
		]) {
			expect(matchesApproval(request, { ...receipt, ...change })).toBe(false);
		}
	});
});
