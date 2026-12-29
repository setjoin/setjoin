import { describe, expect, it } from 'vitest';
import { modelErpCardT44b, type T44bEntry, type T44bScenario } from './erpCardT44b';

const posture = { enabled: false, g0Status: 'no-go', liveVerification: 'pending' };
const scope = { synthetic: true, companyId: 'company-a', journalId: 'ap', currency: 'CNY' } as const;
const businessDay = '2024-06-15';

function bill() {
	return {
		asOf: businessDay, lockedThrough: '2024-05-31', actorId: 'actor-a',
		grant: {
			actorId: 'actor-a', companyId: 'company-a', journalId: 'ap', role: 'payables-accountant',
			status: 'active', validFrom: '2024-06-01', expiresOn: '2024-07-01'
		},
		source: {
			kind: 'purchase', companyId: 'company-a', supplierId: 'supplier-a', purchaseId: 'po-1',
			originalNumber: '0044', lineId: 'line-1', status: 'approved', receiptId: 'goods-1',
			revision: 1, basis: 'net-received', ordered: 9, netReceived: 7, returned: 0,
			unitMinor: 1000, taxBps: 1300, currency: 'CNY'
		},
		draft: {
			draftId: 'draft-1', companyId: 'company-a', supplierId: 'supplier-a', supplierReference: 'INV-1',
			purchaseId: 'po-1', lineId: 'line-1', receiptId: 'goods-1', sourceRevision: 1,
			bookRevision: 0, businessDay, direction: 'bill', originalVoucherId: null,
			basis: 'net-received', alreadyBilled: 0, quantity: 7, currency: 'CNY',
			netMinor: 7000, taxMinor: 910, totalMinor: 7910
		},
		receipt: {
			receiptId: 'post-1', voucherId: 'voucher-1', companyId: 'company-a', journalId: 'ap',
			draftId: 'draft-1', revision: 1, status: 'posted', businessDay, currency: 'CNY',
			direction: 'bill', originalVoucherId: null, openPayableMinor: 7910,
			lines: [
				{ account: 'purchases', debitMinor: 7000, creditMinor: 0 },
				{ account: 'input-tax', debitMinor: 910, creditMinor: 0 },
				{ account: 'payable', debitMinor: 0, creditMinor: 7910 }
			]
		}
	} satisfies T44bEntry;
}

const first = bill();
const second: T44bEntry = {
	...first,
	draft: {
		...first.draft, draftId: 'draft-2', supplierReference: 'INV-2', bookRevision: 1,
		alreadyBilled: 7, quantity: 2, netMinor: 2000, taxMinor: 260, totalMinor: 2260
	},
	receipt: {
		...first.receipt, receiptId: 'post-2', voucherId: 'voucher-2', draftId: 'draft-2',
		revision: 2, openPayableMinor: 10170,
		lines: [
			{ account: 'purchases', debitMinor: 2000, creditMinor: 0 },
			{ account: 'input-tax', debitMinor: 260, creditMinor: 0 },
			{ account: 'payable', debitMinor: 0, creditMinor: 2260 }
		]
	}
};

const credit: T44bEntry = {
	...second,
	source: { ...first.source, receiptId: 'goods-2', revision: 2, netReceived: 5, returned: 2 },
	draft: {
		...second.draft, receiptId: 'goods-2', sourceRevision: 2, supplierReference: 'CR-1',
		direction: 'supplier-credit', originalVoucherId: 'voucher-1'
	},
	receipt: {
		...second.receipt, direction: 'supplier-credit', originalVoucherId: 'voucher-1',
		openPayableMinor: 5650,
		lines: [
			{ account: 'purchases', debitMinor: 0, creditMinor: 2000 },
			{ account: 'input-tax', debitMinor: 0, creditMinor: 260 },
			{ account: 'payable', debitMinor: 2260, creditMinor: 0 }
		]
	}
};

const reversal: T44bEntry = {
	...credit,
	source: { ...credit.source, status: 'cancelled', revision: 3, receiptId: 'goods-3' },
	draft: {
		...credit.draft, draftId: 'draft-3', supplierReference: 'REV-1', bookRevision: 2,
		sourceRevision: 3, receiptId: 'goods-3', direction: 'reversal', alreadyBilled: 5,
		quantity: 5, netMinor: 5000, taxMinor: 650, totalMinor: 5650
	},
	receipt: {
		...credit.receipt, receiptId: 'post-3', voucherId: 'voucher-3', draftId: 'draft-3',
		status: 'reversed', direction: 'reversal', revision: 3, openPayableMinor: 0,
		lines: [
			{ account: 'purchases', debitMinor: 0, creditMinor: 5000 },
			{ account: 'input-tax', debitMinor: 0, creditMinor: 650 },
			{ account: 'payable', debitMinor: 5650, creditMinor: 0 }
		]
	}
};

function replay(...entries: readonly T44bEntry[]) {
	return modelErpCardT44b({ ...scope, entries });
}

function reject(reason: string, ...entries: readonly T44bEntry[]) {
	expect(replay(...entries)).toEqual({ ...posture, card: 'T44.b', status: 'blocked', reason });
}

describe('T44.AC1.b · synthetic receipt, draft, voucher and payable', () => {
	it('recognizes seven received out of nine ordered, with currency and input tax', () => {
		expect(replay(first)).toEqual({
			...posture, card: 'T44.b', status: 'reconciled', revision: 1,
			companyId: 'company-a', journalId: 'ap', currency: 'CNY', openPayableMinor: 7910,
			postings: [{ source: first.source, draft: first.draft, voucher: first.receipt }],
			balances: [{ source: first.source, billed: 7, openPayableMinor: 7910, excessQuantity: 0 }]
		});
		reject('over-received', { ...first, draft: { ...first.draft, quantity: 9 } });
		reject('over-received', first, second);
	});

	it('recognizes the last two only with updated receipt evidence', () => {
		const last = {
			...second, source: { ...first.source, receiptId: 'goods-2', revision: 2, netReceived: 9 },
			draft: { ...second.draft, receiptId: 'goods-2', sourceRevision: 2 }
		};
		expect(replay(first, last)).toMatchObject({
			revision: 2, openPayableMinor: 10170, balances: [{ billed: 9 }]
		});
		reject('stale-source', first, { ...last, draft: second.draft });
		reject('stale-source', first, { ...second, source: { ...first.source, netReceived: 9 } });
		reject('duplicate', first, {
			...last, source: { ...last.source, receiptId: 'goods-1' },
			draft: { ...last.draft, receiptId: 'goods-1' }
		});
	});

	it('rejects inconsistent quantities, tax, currency, amount or book readback', () => {
		reject('invalid-source', { ...first, source: { ...first.source, returned: 3 } });
		reject('invalid-source', { ...first, source: { ...first.source, currency: 'EUR' } });
		reject('invalid-draft', { ...first, draft: { ...first.draft, currency: 'USD' } });
		reject('amount-mismatch', { ...first, draft: { ...first.draft, taxMinor: 911, totalMinor: 7911 } });
		reject('amount-mismatch', { ...first, draft: { ...first.draft, totalMinor: 7000 } });
		reject('balance-mismatch', { ...first, receipt: { ...first.receipt, openPayableMinor: 7000 } });
		reject('amount-mismatch', { ...first, source: { ...first.source, unitMinor: Number.MAX_SAFE_INTEGER } });
	});

	it.each([NaN, Infinity, -Infinity, -1, 0.5, Number.MAX_SAFE_INTEGER + 1])('rejects invalid number %s', value => {
		reject('invalid-source', { ...first, source: { ...first.source, netReceived: value } });
		reject('invalid-source', { ...first, source: { ...first.source, taxBps: value } });
		reject('invalid-draft', { ...first, draft: { ...first.draft, quantity: value } });
		reject('amount-mismatch', { ...first, draft: { ...first.draft, taxMinor: value } });
		reject('balance-mismatch', { ...first, receipt: { ...first.receipt, openPayableMinor: value } });
	});

	it('detaches every returned object without freezing the fixture', () => {
		const input = bill();
		const result = replay(input);
		function checkFrozen(value: unknown) {
			if (typeof value !== 'object' || value === null) return;
			expect(Object.isFrozen(value)).toBe(true);
			for (const child of Object.values(value)) checkFrozen(child);
		}
		checkFrozen(result);
		expect(input).toEqual(bill());
		input.source.netReceived = 0;
		input.draft.totalMinor = 0;
		input.receipt.lines[0].debitMinor = 0;
		input.receipt.lines.pop();
		expect(result).toEqual(replay(first));
	});
});

describe('T44.AC2.b · denied postings add no debt', () => {
	it('blocks retries and reference reuse even with new keys and a different purchase', () => {
		reject('stale-book', first, first);
		reject('stale-book', first, { ...second, draft: { ...second.draft, alreadyBilled: 0 } });
		const other = {
			...second, source: { ...first.source, purchaseId: 'po-2', receiptId: 'goods-2' },
			draft: { ...second.draft, purchaseId: 'po-2', receiptId: 'goods-2', alreadyBilled: 0 },
			receipt: { ...second.receipt, openPayableMinor: 2260 }
		};
		expect(replay(first, other)).toMatchObject({
			openPayableMinor: 10170, balances: [{ billed: 7 }, { billed: 2 }]
		});
		reject('duplicate', first, { ...other, draft: { ...other.draft, supplierReference: 'inv-1' } });
		reject('duplicate', first, { ...other, draft: { ...other.draft, draftId: 'draft-1' } });
		reject('duplicate', first, { ...other, receipt: { ...other.receipt, voucherId: 'voucher-1' } });
		reject('duplicate', first, { ...other, receipt: { ...other.receipt, receiptId: 'post-1' } });
		reject('invalid-source', first, {
			...other, source: { ...other.source, purchaseId: 'po-1', lineId: 'line-2', supplierId: 'supplier-b' }
		});
	});

	it('checks grant identity, company, journal and expiry at decision time', () => {
		for (const change of [
			{ actorId: 'actor-b' }, { companyId: 'company-b' }, { journalId: 'ar' },
			{ status: 'revoked' }, { role: 'sales' }, { validFrom: '2024-06-16' },
			{ expiresOn: businessDay }, { expiresOn: '2024-06-31' }
		]) {
			reject('unauthorized', { ...first, grant: { ...first.grant, ...change } } as T44bEntry);
		}
		reject('unauthorized', { ...first, asOf: '2024-07-01' });
		reject('invalid-source', { ...first, source: { ...first.source, companyId: 'company-b' } });
		reject('invalid-draft', { ...first, draft: { ...first.draft, supplierId: 'supplier-b' } });
		reject('locked-or-invalid-day', { ...first, lockedThrough: businessDay });
		reject('locked-or-invalid-day', { ...first, draft: { ...first.draft, businessDay: '2024-02-30' } });
		reject('locked-or-invalid-day', { ...first, draft: { ...first.draft, businessDay: '2024-06-16' } });
	});

	it('requires synthetic purchase evidence and known runtime values', () => {
		for (const change of [{ synthetic: false }, { currency: 'XXX' }, { entries: [] }, { journalId: '' }]) {
			expect(modelErpCardT44b({ ...scope, entries: [first], ...change } as T44bScenario))
				.toMatchObject({ ...posture, status: 'blocked', reason: 'invalid-book' });
		}
		for (const change of [{ kind: 'sale' }, { basis: 'ordered' }, { status: 'draft' }, { receiptId: '' }]) {
			reject('invalid-source', { ...first, source: { ...first.source, ...change } } as T44bEntry);
		}
		for (const change of [{ draftId: ' ' }, { supplierReference: 'INV\n1' }, { direction: 'refund' }]) {
			reject('invalid-draft', { ...first, draft: { ...first.draft, ...change } } as T44bEntry);
		}
	});

	it('requires an exact posting receipt and unique balanced voucher lines', () => {
		const [net, tax, payable] = first.receipt.lines;
		reject('invalid-receipt', { ...first, receipt: null } as unknown as T44bEntry);
		for (const change of [
			{ receiptId: '' }, { voucherId: 'bad id' }, { revision: 0 }, { companyId: 'company-b' },
			{ journalId: 'ar' }, { status: 'pending' }, { currency: 'EUR' }, { draftId: 'draft-2' },
			{ direction: 'supplier-credit' }, { originalVoucherId: 'voucher-2' }, { lines: [] },
			{ lines: [net, net, payable] }, { lines: [net, tax, payable, payable] },
			{ lines: [net, tax, { ...payable, creditMinor: 7909 }] },
			{ lines: [net, { ...tax, account: 'output-tax' }, payable] }
		]) {
			reject('invalid-receipt', { ...first, receipt: { ...first.receipt, ...change } } as T44bEntry);
		}
	});
});

describe('T44.AC3.b · linked credits and cancellation', () => {
	it('rejects a credit or reversal dated before its original bill even with a matching receipt', () => {
		function backdate(entry: T44bEntry): T44bEntry {
			const day = '2024-06-14';
			return {
				...entry, draft: { ...entry.draft, businessDay: day },
				receipt: { ...entry.receipt, businessDay: day }
			};
		}
		reject('invalid-credit', first, backdate(credit));
		reject('invalid-credit', first, credit, backdate(reversal));
	});

	it('flags a remaining excess without silently writing down the payable', () => {
		const partial = { ...credit, source: { ...credit.source, netReceived: 4, returned: 3 } };
		expect(replay(first, partial)).toMatchObject({
			status: 'credit-required', openPayableMinor: 5650, balances: [{ billed: 5, excessQuantity: 1 }]
		});
	});

	it('releases a single rounded tax unit exactly once across split corrections', () => {
		function small(entry: T44bEntry, taxMinor: number, openPayableMinor: number): T44bEntry {
			const netMinor = entry.draft.quantity;
			const totalMinor = netMinor + taxMinor;
			return {
				...entry, source: { ...entry.source, unitMinor: 1, taxBps: 1000 },
				draft: { ...entry.draft, netMinor, taxMinor, totalMinor },
				receipt: {
					...entry.receipt, openPayableMinor,
					lines: entry.receipt.lines
						.filter(line => line.account !== 'input-tax' || taxMinor > 0)
						.map(line => {
							const amount = { purchases: netMinor, 'input-tax': taxMinor, payable: totalMinor }[line.account];
							return {
								account: line.account, debitMinor: line.debitMinor ? amount : 0,
								creditMinor: line.creditMinor ? amount : 0
							};
						})
				}
			};
		}
		const original = small(first, 1, 8);
		const partial = small(credit, 0, 6);
		expect(replay(original, partial, small(reversal, 1, 0))).toMatchObject({
			status: 'reconciled', openPayableMinor: 0
		});
		reject('amount-mismatch', original, small(credit, 1, 5));
	});

	it('keeps the original and rechecks the reduced ceiling before further billing', () => {
		expect(replay(first, credit)).toMatchObject({
			openPayableMinor: 5650, balances: [{ billed: 5, excessQuantity: 0 }],
			postings: [
				{ source: first.source, draft: first.draft, voucher: first.receipt },
				{ source: credit.source, draft: credit.draft, voucher: credit.receipt }
			]
		});
		reject('over-received', first, credit, {
			...second, source: credit.source, draft: {
				...second.draft, draftId: 'draft-3', sourceRevision: 2, receiptId: 'goods-2',
				bookRevision: 2, alreadyBilled: 5
			}
		});
		expect(replay(first, credit, reversal)).toMatchObject({
			revision: 3, openPayableMinor: 0, balances: [{ billed: 0, openPayableMinor: 0 }],
			postings: [{ voucher: first.receipt }, { voucher: credit.receipt }, { voucher: reversal.receipt }]
		});
	});

	it('rejects missing links, excess credits, partial cancellations and mismatched reversal evidence', () => {
		reject('invalid-credit', first, { ...credit, draft: { ...credit.draft, originalVoucherId: null } });
		reject('invalid-credit', first, { ...credit, draft: { ...credit.draft, quantity: 8 } });
		reject('invalid-credit', first, credit, { ...reversal, draft: { ...reversal.draft, quantity: 4 } });
		reject('invalid-credit', first, credit, {
			...reversal, draft: { ...reversal.draft, originalVoucherId: 'voucher-2' }
		});
		reject('invalid-receipt', first, credit, { ...reversal, receipt: { ...reversal.receipt, status: 'posted' } });
		reject('invalid-receipt', first, credit, {
			...reversal, receipt: { ...reversal.receipt, originalVoucherId: 'voucher-2' }
		});
	});
});
