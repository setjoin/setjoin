import { describe, expect, it } from 'vitest';
import {
	erpCardT44a, modelErpCardT44a, type ErpCardT44aScenario, type SalesPosting
} from './erpCardT44a';

type Draft = SalesPosting['draft'];
type Receipt = NonNullable<SalesPosting['receipt']>;
type Complete = Readonly<{ draft: Draft; receipt: Receipt }>;
type Blocked = Extract<ReturnType<typeof modelErpCardT44a>, { status: 'blocked' }>;

const origin = {
	side: 'sales', companyId: 'company-a', orderId: '1001', lineId: '01', currency: 'CNY'
} as const;
const source = {
	...origin, status: 'confirmed', policy: 'ordered-quantity', revision: 3, priceVersion: 2,
	orderedQuantity: 5, deliveredQuantity: 1, unitPriceMinor: 1250, taxBps: 800
} as const;
const grant = {
	actorId: 'actor-a', companyId: 'company-a', role: 'receivables-accountant', status: 'active',
	validFrom: '2024-06-01', expiresOn: '2024-07-01'
} as const;
const book = {
	...origin, journalId: 'sales-journal', status: 'open', lockedThrough: '2024-05-31',
	revision: 0, openMinor: 0
} as const;

function posting(
	revision: number, kind: Draft['kind'], quantity: number, openMinor: number,
	netMinor = 1250 * quantity, taxMinor = 100 * quantity
): Complete {
	const invoice = kind === 'invoice';
	const draft: Draft = {
		...origin, requestId: `request-${revision}`, draftId: `draft-${revision}`, kind,
		originalInvoiceId: invoice ? null : 'document-1', policy: 'ordered-quantity',
		sourceRevision: 3, priceVersion: 2, expectedRevision: revision - 1,
		businessDate: '2024-06-15', quantity, taxMinor
	};
	const gross = netMinor + taxMinor;
	const lines: Receipt['lines'] = [
		{ account: 'receivable', debitMinor: invoice ? gross : 0, creditMinor: invoice ? 0 : gross },
		{ account: 'sales', debitMinor: invoice ? 0 : netMinor, creditMinor: invoice ? netMinor : 0 },
		...(taxMinor === 0 ? [] : [{
			account: 'tax' as const, debitMinor: invoice ? 0 : taxMinor, creditMinor: invoice ? taxMinor : 0
		}])
	];
	return { draft, receipt: {
		...origin, receiptId: `receipt-${revision}`, draftId: draft.draftId,
		documentId: `document-${revision}`, voucherId: `voucher-${revision}`,
		originalVoucherId: invoice ? null : 'voucher-1', journalId: book.journalId,
		businessDate: draft.businessDate, revision, kind, lines, openMinor,
		status: kind === 'reversal' ? 'reversed' : 'posted', direction: invoice ? 'debit' : 'credit'
	} };
}

const first = posting(1, 'invoice', 4, 5400);
const second = posting(2, 'invoice', 1, 6750);
const credit = posting(2, 'credit', 2, 2700);
const reversal = posting(2, 'reversal', 4, 0);

function scenario(proposed: SalesPosting = first, history: readonly Complete[] = []): ErpCardT44aScenario {
	return {
		synthetic: true, actorId: grant.actorId, asOf: '2024-06-15', grant, source,
		book: { ...book, revision: history.length, openMinor: history.at(-1)?.receipt.openMinor ?? 0 },
		history, proposed
	};
}

function simulate(input: ErpCardT44aScenario) {
	const result = modelErpCardT44a(input);
	if (result.status === 'blocked') throw new Error(result.reason);
	return result;
}

function reject(input: ErpCardT44aScenario, reason: Blocked['reason']) {
	const result = modelErpCardT44a(input);
	expect(result).toEqual({ ...erpCardT44a, status: 'blocked', reason });
	expect(Object.isFrozen(result)).toBe(true);
}

describe('T44.AC1.a synthetic ordered-quantity sales receivables', () => {
	it('reconciles the source, draft, voucher and open balance even before full delivery', () => {
		const result = simulate(scenario(second, [first]));
		expect(result).toMatchObject({
			enabled: false, g0Status: 'no-go', liveVerification: 'pending',
			source, journalId: 'sales-journal', revision: 2, invoicedQuantity: 5,
			creditedQuantity: 0, openMinor: 6750
		});
		expect(result.entries[0]).toMatchObject({
			draftId: 'draft-1', documentId: 'document-1', voucherId: 'voucher-1',
			direction: 'debit', quantity: 4, netMinor: 5000, taxMinor: 400, grossMinor: 5400,
			openMinor: 5400, originalInvoiceId: null, lines: first.receipt.lines
		});
		expect(result.entries[1].openMinor).toBe(6750);
	});

	it('returns only detached frozen snapshots and leaves caller data writable', () => {
		const line = { ...source };
		const lines = first.receipt.lines.map(row => ({ ...row }));
		const proposed = { ...first, receipt: { ...first.receipt, lines } };
		const input = { ...scenario(proposed), source: line };
		const result = simulate(input);
		const [entry] = result.entries;
		for (const value of [erpCardT44a, result, result.source, result.entries, entry,
			entry.lines, ...entry.lines]) expect(Object.isFrozen(value)).toBe(true);
		for (const value of [input, line, proposed, proposed.draft, proposed.receipt, lines, ...lines]) {
			expect(Object.isFrozen(value)).toBe(false);
		}
		expect(result.source).not.toBe(line);
		expect(entry.lines[0]).not.toBe(lines[0]);
		lines[0].debitMinor = 0;
		expect(entry.lines[0].debitMinor).toBe(5400);
		expect(result).toEqual(simulate(scenario()));
	});

	it('rejects a purchase with matching display numbers, delivery policy and currency drift', () => {
		const input = scenario();
		reject({ ...input, synthetic: false } as unknown as ErpCardT44aScenario, 'scope');
		for (const patch of [{ side: 'purchase' }, { status: 'draft' },
			{ policy: 'delivered-quantity' }, { currency: 'ZZZ' }]) {
			reject({ ...input, source: { ...source, ...patch } as typeof source }, 'source');
		}
		reject({ ...input, book: { ...book, side: 'purchase' as Draft['side'] } }, 'book');
		reject(scenario({ ...first, draft: { ...first.draft, currency: 'EUR' } }), 'draft');
		reject(scenario({ ...first, receipt: { ...first.receipt, currency: 'USD' } }), 'receipt');
	});

	it('requires exact tax, account splits and independent balances', () => {
		const { lines } = first.receipt;
		reject(scenario({ ...first, draft: { ...first.draft, taxMinor: 399 } }), 'amount');
		for (const bad of [
			[], [lines[0], lines[1]], [...lines, lines[2]], [lines[0], lines[1], lines[1]],
			[lines[0], { ...lines[1], creditMinor: 4999 }, { ...lines[2], creditMinor: 401 }],
			[{ ...lines[0], debitMinor: NaN }, lines[1], lines[2]]
		]) reject(scenario({ ...first, receipt: { ...first.receipt, lines: bad } }), 'amount');
		reject(scenario({ ...first, receipt: { ...first.receipt, openMinor: 0 } }), 'balance');
		const input = scenario(second, [first]);
		reject({ ...input, book: { ...input.book, openMinor: 5401 } }, 'balance');
	});
});

describe('T44.AC2.a posting fences', () => {
	it('blocks unauthorized, expired, revoked and cross-company grants even with a valid receipt', () => {
		const input = scenario();
		for (const patch of [
			{ actorId: 'actor-b' }, { companyId: 'company-b' }, { role: 'viewer' },
			{ status: 'revoked' }, { status: 'unknown' }, { expiresOn: input.asOf },
			{ validFrom: '2024-06-16' }, { expiresOn: '2024-06-31' }
		]) reject({ ...input, grant: { ...grant, ...patch } as typeof grant }, 'grant');
		reject({ ...input, book: { ...book, companyId: 'company-b' } }, 'book');
		reject({ ...input, book: { ...book, status: 'closed' } }, 'book');
		reject({ ...input, book: { ...book, lockedThrough: input.asOf } }, 'book');
	});

	it('requires current revisions, a confirmed source and valid identifiers', () => {
		for (const value of ['', ' ', 'padded ', 'bad\nkey', 'x'.repeat(65)]) {
			reject({ ...scenario(), source: { ...source, orderId: value } }, 'source');
			reject(scenario({ ...first, draft: { ...first.draft, requestId: value } }), 'draft');
			reject(scenario({ ...first, receipt: { ...first.receipt, voucherId: value } }), 'receipt');
		}
		for (const patch of [{ priceVersion: 1 }, { sourceRevision: 2 }, { expectedRevision: 1 }]) {
			reject(scenario({ ...first, draft: { ...first.draft, ...patch } }), 'revision');
		}
		reject({ ...scenario(), book: { ...book, revision: 1 } }, 'revision');
		reject(scenario(first, [first]), 'revision');
	});

	it('prevents reused identities even when the next revision and amounts agree', () => {
		for (const key of ['receiptId', 'documentId', 'voucherId'] as const) {
			const receipt = { ...second.receipt, [key]: first.receipt[key] };
			reject(scenario({ ...second, receipt }, [first]), 'duplicate');
		}
		const request = { ...second.draft, requestId: first.draft.requestId };
		reject(scenario({ ...second, draft: request }, [first]), 'duplicate');
		const draftId = first.draft.draftId;
		reject(scenario({
			draft: { ...second.draft, draftId }, receipt: { ...second.receipt, draftId }
		}, [first]), 'duplicate');
		reject(scenario(posting(2, 'invoice', 2, 8100), [first]), 'quantity');
	});

	it('fails closed for invalid numbers and unsafe arithmetic', () => {
		for (const value of [NaN, Infinity, -Infinity, -1, 0.5, Number.MAX_SAFE_INTEGER + 1]) {
			reject({ ...scenario(), source: { ...source, unitPriceMinor: value } }, 'source');
			reject({ ...scenario(), source: { ...source, taxBps: value } }, 'source');
			reject(scenario({ ...first, draft: { ...first.draft, quantity: value } }), 'quantity');
		}
		reject(scenario(posting(1, 'invoice', 0, 0)), 'quantity');
		reject({ ...scenario(), source: { ...source, unitPriceMinor: Number.MAX_SAFE_INTEGER } }, 'amount');
	});

	it('checks receipt presence and binding throughout history and rejects unknown runtime values', () => {
		reject(scenario({ ...first, receipt: null }), 'receipt');
		reject({ ...scenario(second, [first]), history: [{ ...first, receipt: null }] }, 'receipt');
		reject(scenario({ ...first, draft: { ...first.draft, kind: 'other' as Draft['kind'] } }), 'draft');
		for (const patch of [
			{ draftId: 'draft-x' }, { journalId: 'purchases' }, { companyId: 'company-b' },
			{ lineId: '02' }, { orderId: '1002' }, { businessDate: '2024-06-14' },
			{ direction: 'unknown' }, { status: 'pending' }, { kind: 'credit' }, { revision: 0 }
		]) reject(scenario({ ...first, receipt: { ...first.receipt, ...patch } as Receipt }), 'receipt');
	});
});

describe('T44.AC3.a original-line credits and reversals', () => {
	it('reduces only the linked invoice and reads back the remaining receivable', () => {
		const partial = posting(3, 'credit', 2, 4050);
		const result = simulate(scenario(partial, [first, second]));
		expect(result).toMatchObject({ invoicedQuantity: 5, creditedQuantity: 2, openMinor: 4050 });
		expect(result.entries[2]).toMatchObject({
			originalInvoiceId: 'document-1', originalVoucherId: 'voucher-1',
			direction: 'credit', taxMinor: 200, grossMinor: 2700, openMinor: 4050
		});
		reject(scenario(posting(4, 'credit', 3, 0), [first, second, partial]), 'quantity');
		reject(scenario(posting(4, 'invoice', 1, 5400), [first, second, partial]), 'quantity');
	});

	it('rejects foreign lines, missing links, mismatched vouchers and excess reversals', () => {
		const { draft, receipt } = credit;
		reject(scenario({ draft: { ...draft, lineId: '02' }, receipt }, [first]), 'draft');
		for (const originalInvoiceId of [null, 'document-x']) {
			reject(scenario({ draft: { ...draft, originalInvoiceId }, receipt }, [first]), 'link');
		}
		reject(scenario({ draft, receipt: { ...receipt, originalVoucherId: 'voucher-x' } }, [first]), 'link');
		reject(scenario(posting(2, 'reversal', 2, 2700), [first]), 'quantity');
		reject(scenario(posting(3, 'reversal', 4, 0), [first, credit]), 'quantity');
	});

	it('reverses an untouched invoice once and retains both vouchers at zero balance', () => {
		const result = simulate(scenario(reversal, [first]));
		expect(result.openMinor).toBe(0);
		expect(result.entries[1]).toMatchObject({
			status: 'reversed', originalInvoiceId: 'document-1',
			originalVoucherId: 'voucher-1', voucherId: 'voucher-2'
		});
		reject(scenario(posting(3, 'credit', 1, 0), [first, reversal]), 'quantity');
	});

	it('clears the last tax unit exactly across split credits', () => {
		const invoice = posting(1, 'invoice', 2, 3, 2, 1);
		const partial = posting(2, 'credit', 1, 2, 1, 0);
		const final = posting(3, 'credit', 1, 0, 1, 1);
		const result = simulate({
			...scenario(final, [invoice, partial]), source: { ...source, unitPriceMinor: 1, taxBps: 5000 }
		});
		expect(result.entries.map(row => row.taxMinor)).toEqual([1, 0, 1]);
		expect(result.openMinor).toBe(0);
	});
});
