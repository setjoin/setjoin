import { describe, expect, it } from 'vitest';
import {
	eligibleCharges, validateTravel, visibleSnapshot,
	type CardCharge, type ExpenseSnapshot, type TravelDraft
} from './validator';

const scope = { tenantId: 'tenant-a', companyId: 'company-a', identityId: 'viewer-a' };
const charge: CardCharge = {
	id: 'charge-a', reference: 'Rail', transactionDate: '2028-02-29',
	currency: 'CNY', amountFen: 1001, status: 'posted'
};
const snapshot: ExpenseSnapshot = {
	...scope, kind: 'available', dailyLimitFen: 8000,
	charges: [charge], usedFapiao: ['0012345678-12345678']
};
const receipt = { fapiao: '00123456789012345678', amount: '10.01', chargeId: charge.id };
const personal = { fapiao: '0012345678-12345679', amount: '0,09', chargeId: '' };
const draft: TravelDraft = {
	start: '2028-02-28', end: '2028-03-01', dailyRate: '80',
	lines: [receipt, personal]
};

describe('CompanyTx preview boundary', () => {
	it('requires both gates, a complete matching scope and an available snapshot', () => {
		expect(visibleSnapshot(true, true, scope, snapshot)).toBe(snapshot);
		expect(visibleSnapshot(false, true, scope, snapshot)).toBeNull();
		expect(visibleSnapshot(true, false, scope, snapshot)).toBeNull();
		expect(visibleSnapshot(true, true, undefined, snapshot)).toBeNull();
		expect(visibleSnapshot(true, true, scope)).toBeNull();
		for (const key of ['tenantId', 'companyId', 'identityId'] as const) {
			expect(visibleSnapshot(true, true, { ...scope, [key]: 'other' }, snapshot)).toBeNull();
			expect(visibleSnapshot(true, true, { ...scope, [key]: ' ' }, { ...snapshot, [key]: ' ' })).toBeNull();
			expect(visibleSnapshot(true, true, { ...scope, [key]: 42 }, snapshot)).toBeNull();
		}
		expect(visibleSnapshot(true, true, scope, { kind: 'revoked' })).toBeNull();
		expect(validateTravel(draft, { kind: 'revoked' })).toEqual({ ok: false, issue: 'unavailable' });
		expect(validateTravel(draft, null)).toEqual({ ok: false, issue: 'unavailable' });
	});

	it('requires actual history and charge lists even for a personally paid receipt', () => {
		const claim = { ...draft, lines: [personal] };
		for (const change of [{ usedFapiao: '' }, { usedFapiao: null }, { charges: {} }, { charges: null }]) {
			const incomplete = { ...snapshot, ...change } as unknown as ExpenseSnapshot;
			expect(visibleSnapshot(true, true, scope, incomplete)).toBeNull();
			expect(validateTravel(claim, incomplete)).toEqual({ ok: false, issue: 'unavailable' });
		}
		expect(validateTravel(claim, { ...snapshot, usedFapiao: [], charges: [] })).toMatchObject({
			ok: true, preview: { reimbursementFen: 24009n }
		});
	});
});

describe('travel dates, per diem and exact CNY amounts', () => {
	it('includes leap day and both endpoints, accepts the cap and deducts the card once', () => {
		expect(validateTravel(draft, snapshot)).toEqual({
			ok: true,
			preview: {
				start: draft.start, end: draft.end, days: 3, dailyFen: 8000n, allowanceFen: 24000n,
				expensesFen: 1010n, cardFen: 1001n, reimbursementFen: 24009n,
				lines: [
					{ fapiao: receipt.fapiao, amountFen: 1001n, chargeId: charge.id },
					{ fapiao: '001234567812345679', amountFen: 9n, chargeId: null }
				]
			}
		});
	});

	it('supports a single day without receipts and rejects an empty claim', () => {
		const trip = { ...draft, end: draft.start, lines: [] };
		expect(validateTravel(trip, snapshot)).toMatchObject({
			ok: true, preview: { days: 1, reimbursementFen: 8000n }
		});
		expect(validateTravel({ ...trip, dailyRate: '0' }, snapshot)).toEqual({ ok: false, issue: 'empty' });
	});

	it.each(['', '2028-02-27', '2028-02-30', '2029-02-29', '2028-3-1', '2028-03-01T00:00Z'])(
		'rejects invalid or reversed end date %s',
		(end) => {
			expect(validateTravel({ ...draft, end }, snapshot)).toEqual({ ok: false, issue: 'dates' });
		}
	);

	it('accepts the exact gross limit and blocks one more fen before card deductions', () => {
		const trip = { ...draft, dailyRate: '0.01' };
		const claim = (amount: string) => validateTravel({
			...trip, lines: [receipt, { ...personal, amount }]
		}, snapshot);
		expect(claim('90071992547399.87')).toMatchObject({
			ok: true, preview: {
				allowanceFen: 3n, expensesFen: 9_007_199_254_740_988n,
				cardFen: 1001n, reimbursementFen: 9_007_199_254_739_990n
			}
		});
		expect(claim('90071992547399.88')).toEqual({ ok: false, issue: 'overflow' });
	});

	it('enforces a zero cap without rounding fractional fen into an allowed amount', () => {
		const policy = { ...snapshot, dailyLimitFen: 0 };
		const claim = (dailyRate: string) => validateTravel({ ...draft, dailyRate }, policy);
		expect(claim('0.00')).toMatchObject({
			ok: true, preview: { allowanceFen: 0n, cardFen: 1001n, reimbursementFen: 9n }
		});
		expect(claim('0.01')).toEqual({ ok: false, issue: 'limit' });
		expect(claim('0.004')).toEqual({ ok: false, issue: 'rate' });
	});

	it('blocks one fen above the cap, bad policies and overflowing totals', () => {
		expect(validateTravel({ ...draft, dailyRate: '80.01' }, snapshot)).toEqual({ ok: false, issue: 'limit' });
		for (const dailyLimitFen of [-1, 0.5, NaN, Infinity, Number.MAX_SAFE_INTEGER + 1]) {
			expect(validateTravel(draft, { ...snapshot, dailyLimitFen })).toEqual({ ok: false, issue: 'unavailable' });
		}
		expect(validateTravel(
			{ ...draft, dailyRate: '90071992547409.91' },
			{ ...snapshot, dailyLimitFen: Number.MAX_SAFE_INTEGER }
		)).toEqual({ ok: false, issue: 'overflow' });
		expect(validateTravel(
			{ ...draft, lines: [{ ...personal, amount: '90071992547409.91' }] }, snapshot
		)).toEqual({ ok: false, issue: 'overflow' });
	});

	it.each(['', '-1', '+1', '1.111', '1e3', '1,000.00', 'NaN', 'Infinity', '90071992547409.92'])(
		'rejects malformed or out-of-range monetary input %s',
		(value) => {
			expect(validateTravel({ ...draft, dailyRate: value }, snapshot)).toEqual({ ok: false, issue: 'rate' });
			expect(validateTravel({ ...draft, lines: [{ ...personal, amount: value }] }, snapshot))
				.toEqual({ ok: false, issue: 'amount', line: 0 });
		}
	);

	it('permits zero allowance but requires a positive receipt amount', () => {
		expect(validateTravel({ ...draft, dailyRate: '0' }, snapshot)).toMatchObject({
			ok: true, preview: { reimbursementFen: 9n }
		});
		expect(validateTravel({ ...draft, lines: [{ ...personal, amount: '0' }] }, snapshot))
			.toEqual({ ok: false, issue: 'amount', line: 0 });
	});
});

describe('receipt and corporate card controls', () => {
	it('blocks prior use and duplicates within the draft across width, spaces and separators', () => {
		const used = { ...personal, fapiao: '００１２３４５６７８ １２３４５６７８' };
		expect(validateTravel({ ...draft, lines: [used] }, snapshot))
			.toEqual({ ok: false, issue: 'duplicate', line: 0 });
		const duplicate = { ...personal, fapiao: '001234567890-12345678' };
		expect(validateTravel({ ...draft, lines: [receipt, duplicate] }, snapshot))
			.toEqual({ ok: false, issue: 'duplicate', line: 1 });
	});

	it('rejects malformed invoice numbers and fails closed on unusable history', () => {
		for (const fapiao of ['', '12345678', 'x0123456789012345678']) {
			expect(validateTravel({ ...draft, lines: [{ ...receipt, fapiao }] }, snapshot))
				.toEqual({ ok: false, issue: 'fapiao', line: 0 });
		}
		expect(validateTravel(draft, { ...snapshot, usedFapiao: ['invalid'] }))
			.toEqual({ ok: false, issue: 'unavailable' });
		const malformed = { ...snapshot, usedFapiao: [null] } as unknown as ExpenseSnapshot;
		expect(validateTravel(draft, malformed)).toEqual({ ok: false, issue: 'unavailable' });
	});

	it('excludes unrenderable card options without losing other charges', () => {
		const other = { ...charge, id: 'charge-b' };
		for (const change of [{ transactionDate: [charge.transactionDate] }, { reference: { toString: null } }]) {
			const malformed = { ...charge, ...change } as unknown as CardCharge;
			const charges = [malformed, other];
			expect(eligibleCharges(charges)).toEqual([other]);
			expect(validateTravel(draft, { ...snapshot, charges })).toEqual({ ok: false, issue: 'charge', line: 0 });
		}
	});

	it('requires one unambiguous, posted, unreconciled CNY charge', () => {
		const invalid: CardCharge[][] = [
			[], [charge, charge], [{ ...charge, status: 'pending' }], [{ ...charge, status: 'reconciled' }],
			[{ ...charge, currency: 'EUR' }], [{ ...charge, transactionDate: '2028-02-31' }],
			[{ ...charge, amountFen: 1001.5 }], [{ ...charge, amountFen: -1001 }]
		];
		for (const charges of invalid) {
			expect(validateTravel(draft, { ...snapshot, charges }))
				.toEqual({ ok: false, issue: 'charge', line: 0 });
		}
	});

	it('rejects padded IDs and blocks both copies of a conflicting statement ID in either order', () => {
		const padded = { ...charge, id: ' ' + charge.id + '\t' };
		const other = { ...charge, id: 'charge-b' };
		expect(eligibleCharges([padded])).toEqual([]);
		for (const charges of [[charge, padded, other], [other, padded, charge]]) {
			expect(eligibleCharges(charges)).toEqual([other]);
			expect(validateTravel(draft, { ...snapshot, charges }))
				.toEqual({ ok: false, issue: 'charge', line: 0 });
		}
	});

	it('never converts foreign charges or rounds a receipt into a card match', () => {
		for (const currency of ['USD', 'JPY', 'KWD']) {
			const foreign = { ...charge, currency };
			expect(validateTravel(draft, { ...snapshot, charges: [foreign] }))
				.toEqual({ ok: false, issue: 'charge', line: 0 });
		}
		expect(validateTravel({ ...draft, lines: [{ ...receipt, amount: '10.009' }] }, snapshot))
			.toEqual({ ok: false, issue: 'amount', line: 0 });
	});

	it('rejects a one-fen mismatch, out-of-trip activity and double allocation', () => {
		expect(validateTravel(draft, { ...snapshot, charges: [{ ...charge, amountFen: 1000 }] }))
			.toEqual({ ok: false, issue: 'mismatch', line: 0 });
		expect(validateTravel(draft, { ...snapshot, charges: [{ ...charge, transactionDate: '2028-03-02' }] }))
			.toEqual({ ok: false, issue: 'outside', line: 0 });
		const second = { ...receipt, fapiao: personal.fapiao };
		expect(validateTravel({ ...draft, lines: [receipt, second] }, snapshot))
			.toEqual({ ok: false, issue: 'reused', line: 1 });
	});
});
