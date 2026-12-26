import { describe, expect, it } from 'vitest';
import {
	rehearseIntercompanyFulfillment as rehearse,
	type IntercompanyRehearsalInput,
} from './erpIntercompanyFulfillmentRehearsal';

function fixture() {
	const key = {
		organizationId: 'org-1', buyerCompanyId: 'east', supplierCompanyId: 'west',
		orderLineId: 'line-7', productId: 'item-3', warehouseId: 'warehouse-1',
		locationId: 'bin-2', lotId: 'lot-3', ownerId: 'owner-4', unitId: 'piece',
	};
	const line = { ...key, stockRevision: 8, quantity: 3, unitPriceMinor: 125, currency: 'CNY' } as const;
	const sampleId = 'sample-1';
	const configurationId = 'config-1';
	function side(role: 'buyer' | 'supplier') {
		const companyId = role === 'buyer' ? key.buyerCompanyId : key.supplierCompanyId;
		const identity = {
			organizationId: key.organizationId, companyId, role, subjectId: role + '-employee',
			deviceId: role + '-device', membershipRevision: 4, selectionGeneration: 2,
		};
		return {
			member: { ...identity, active: true },
			grant: {
				...identity, sampleId, configurationId, receiptId: role + '-grant', approvedLine: { ...line },
				action: role === 'buyer' ? 'preview-purchase' : 'preview-supply',
				status: 'approved', validFrom: '2024-06-01', expiresOn: '2024-07-01', policyRevision: 6,
			},
			policy: {
				receiptId: role + '-policy', sampleId, companyId, revision: 6,
				allowed: ['orderLineId', 'productId', 'unitId', 'quantity', 'unitPriceMinor', 'currency', 'totalMinor'],
				forbidden: ['warehouseId', 'locationId', 'lotId', 'ownerId', 'onHand', 'reserved'],
			},
		} as const;
	}
	return {
		attemptId: 'attempt-1', asOf: '2024-06-15', line,
		reference: { sampleId, configurationId, basis: 'synthetic-employee', line: { ...line } },
		buyer: side('buyer'), supplier: side('supplier'),
		stock: {
			receiptId: 'stock-1', sampleId, key, revision: 8, onHand: 11, reserved: 2,
			contention: 'clear', rejectionRollback: 'confirmed',
			lineReserved: false, buyerBooked: false, supplierBooked: false,
		},
		history: [],
	} as const satisfies IntercompanyRehearsalInput;
}

type Result = ReturnType<typeof rehearse>;

function deny(input: IntercompanyRehearsalInput, outcome: Result['outcome']) {
	const result = rehearse(input);
	expect(result.outcome).toBe(outcome);
	expect(result.preview).toBeNull();
	return result;
}

function historyOf(result: Result) {
	if (!result.history) throw new Error('Expected a scoped rehearsal history');
	return result.history;
}

function expectFrozen(value: unknown) {
	if (value === null || typeof value !== 'object') return;
	expect(Object.isFrozen(value)).toBe(true);
	for (const child of Object.values(value)) expectFrozen(child);
}

describe('T29 synthetic intercompany fulfillment rehearsal', () => {
	it('projects one reservation and two equal valuations with their exact inverses, remaining OFF', () => {
		const input = fixture();
		const result = rehearse(input);
		expect(result.posture).toEqual({
			stage: 0, enabled: false, g0Status: 'no-go', liveVerification: 'pending',
			atomicity: 'single-company-only', executesT47: false,
		});
		expect(result.outcome).toBe('previewed');
		expect(result.preview).toEqual({
			shared: {
				orderLineId: 'line-7', productId: 'item-3', unitId: 'piece',
				quantity: 3, unitPriceMinor: 125, currency: 'CNY', totalMinor: 375,
			},
			supplierStock: { availableBefore: 9, availableAfter: 6, reservedBefore: 2, reservedAfter: 5 },
			impact: { reserve: 3, buyerPayableMinor: 375, supplierReceivableMinor: 375 },
			reversal: { reserve: -3, buyerPayableMinor: -375, supplierReceivableMinor: -375 },
		});
		expect(rehearse(input)).toEqual(result);
		expect(input).toEqual(fixture());
		expectFrozen(result);
	});

	it('requires the exact employee sample and configuration before considering grants', () => {
		const f = fixture();
		deny({ ...f, reference: null }, 'invalid-reference');
		deny({ ...f, reference: { ...f.reference, basis: 'test-admin' } }, 'invalid-reference');
		deny({ ...f, reference: { ...f.reference, configurationId: 'config-2' } }, 'buyer-denied');
		deny({ ...f, line: { ...f.line, unitPriceMinor: 126 } }, 'invalid-reference');
		const line = { ...f.line, quantity: 4 };
		deny({ ...f, line, reference: { ...f.reference, line } }, 'buyer-denied');
	});

	it.each(['buyer', 'supplier'] as const)('requires an independent current %s grant', (role) => {
		const f = fixture();
		const side = f[role];
		const outcome = role === 'buyer' ? 'buyer-denied' : 'supplier-denied';
		deny({ ...f, [role]: { ...side, grant: null } }, outcome);
		deny({ ...f, [role]: { ...side, member: { ...side.member, active: false } } }, outcome);
		for (const change of [
			{ role: 'test-admin' }, { role: 'unknown' }, { companyId: 'third' }, { organizationId: 'other' },
			{ subjectId: 'other' }, { deviceId: 'other' }, { membershipRevision: 3 }, { selectionGeneration: 1 },
			{ sampleId: 'other' }, { receiptId: '' }, { status: 'denied' }, { status: 'revoked' },
			{ status: 'unknown' }, { action: 'post' }, { expiresOn: f.asOf }, { validFrom: '2024-06-16' },
			{ validFrom: '2024-02-30' }, { approvedLine: { ...f.line, lotId: 'other' } },
		]) {
			const grant = { ...side.grant, ...change };
			deny({ ...f, [role]: { ...side, grant } }, outcome);
		}
	});

	it('blocks swapped sides, reused receipts and a company acting on both sides', () => {
		const f = fixture();
		deny({ ...f, supplier: f.buyer }, 'supplier-denied');
		deny({ ...f, line: { ...f.line, supplierCompanyId: 'east' } }, 'invalid-line');
		deny({ ...f, stock: { ...f.stock, receiptId: f.buyer.grant.receiptId } }, 'duplicate-receipt');
	});

	it.each(['buyer', 'supplier'] as const)('rechecks the %s field policy on the actual shared line', (role) => {
		const f = fixture();
		const side = f[role];
		const p = side.policy;
		const outcome = role === 'buyer' ? 'buyer-denied' : 'supplier-denied';
		for (const policy of [
			null, { ...p, revision: 7 }, { ...p, sampleId: 'other' }, { ...p, companyId: 'other' },
			{ ...p, allowed: p.allowed.slice(1) }, { ...p, forbidden: p.forbidden.slice(1) },
			{ ...p, allowed: [...p.allowed, 'ownerId'] }, { ...p, forbidden: [...p.forbidden, 'quantity'] },
			{ ...p, allowed: ['quantity', ...p.allowed.slice(1)] },
			{ ...p, forbidden: ['unknown', ...p.forbidden.slice(1)] },
		]) {
			deny({ ...f, [role]: { ...side, policy } }, outcome);
		}
	});

	it('requires same-revision stock, every physical dimension and rollback evidence', () => {
		const f = fixture();
		deny({ ...f, stock: null }, 'stock-mismatch');
		for (const dimension of Object.keys(f.stock.key)) {
			const key = { ...f.stock.key, [dimension]: 'different' };
			deny({ ...f, stock: { ...f.stock, key } }, 'stock-mismatch');
		}
		for (const change of [
			{ revision: 7 }, { sampleId: 'other' }, { rejectionRollback: 'missing' },
			{ reserved: -1 }, { reserved: 12 }, { reserved: NaN }, { onHand: Infinity },
		] as const) {
			deny({ ...f, stock: { ...f.stock, ...change } }, 'stock-mismatch');
		}
		deny({ ...f, stock: { ...f.stock, contention: 'lost' } }, 'stock-conflict');
		deny({ ...f, stock: { ...f.stock, reserved: 9 } }, 'stock-conflict');
		expect(rehearse({ ...f, stock: { ...f.stock, reserved: 8 } }).preview?.supplierStock.availableAfter).toBe(0);
	});

	it('refuses partial or complete prior effects on either side', () => {
		const f = fixture();
		for (const change of [
			{ lineReserved: true }, { buyerBooked: true }, { supplierBooked: true },
			{ lineReserved: true, buyerBooked: true, supplierBooked: true },
		]) {
			deny({ ...f, stock: { ...f.stock, ...change } }, 'already-recorded');
		}
	});

	it('rejects malformed IDs, dates, unknown currency, non-integral values and unsafe products', () => {
		const f = fixture();
		for (const value of ['', ' ', 'line\n', 'x/y', 'a'.repeat(65)]) {
			deny({ ...f, attemptId: value }, 'invalid-scope');
			deny({ ...f, line: { ...f.line, orderLineId: value } }, 'invalid-scope');
			deny({ ...f, line: { ...f.line, lotId: value } }, 'invalid-line');
		}
		deny({ ...f, asOf: '2024-06-31' }, 'invalid-line');
		deny({ ...f, line: { ...f.line, currency: 'unknown' } } as unknown as IntercompanyRehearsalInput, 'invalid-line');
		for (const value of [NaN, Infinity, -Infinity, 0, -1, 1.5, Number.MAX_SAFE_INTEGER]) {
			deny({ ...f, line: { ...f.line, quantity: value } }, 'invalid-line');
			deny({ ...f, line: { ...f.line, unitPriceMinor: value } }, 'invalid-line');
		}
	});

	it('retains a buyer-only refusal, then permits one fresh attempt and blocks both kinds of replay', () => {
		const f = fixture();
		const refused = deny({ ...f, supplier: { ...f.supplier, grant: null } }, 'supplier-denied');
		expectFrozen(refused);
		const history = historyOf(refused);
		expect(history).toEqual([{
			organizationId: 'org-1', buyerCompanyId: 'east', orderLineId: 'line-7',
			attemptId: 'attempt-1', outcome: 'supplier-denied',
		}]);
		deny({ ...f, history }, 'duplicate-attempt');
		const retry = rehearse({ ...f, history, attemptId: 'attempt-2' });
		expect(retry.outcome).toBe('previewed');
		const recorded = historyOf(retry);
		deny({ ...f, history: recorded, attemptId: 'attempt-2' }, 'duplicate-attempt');
		const blocked = deny({ ...f, history: recorded, attemptId: 'attempt-3' }, 'already-recorded');
		expect(historyOf(blocked).map((entry) => entry.outcome)).toEqual([
			'supplier-denied', 'previewed', 'already-recorded',
		]);
		expect(history).toHaveLength(1);
	});

	it('rejects missing, cross-line, duplicated or contradictory history', () => {
		const f = fixture();
		const [entry] = historyOf(rehearse(f));
		for (const history of [
			null, [entry, entry], [{ ...entry, orderLineId: 'other' }], [{ ...entry, outcome: 'unknown' }],
			[entry, { ...entry, attemptId: 'another' }], [entry, { ...entry, outcome: 'buyer-denied' }],
		]) {
			deny({ ...f, history } as unknown as IntercompanyRehearsalInput, 'invalid-history');
		}
	});

	it('copies only receipt scalars and never freezes caller objects', () => {
		const f = fixture();
		const prior = {
			organizationId: 'org-1', buyerCompanyId: 'east', orderLineId: 'line-7',
			attemptId: 'prior', outcome: 'buyer-denied' as const, extra: { ignored: true },
		};
		const input = { ...f, history: [prior] };
		const result = rehearse(input);
		expectFrozen(result);
		for (const value of [input, input.history, prior, f.line, f.stock.key, f.supplier.policy.allowed]) {
			expect(Object.isFrozen(value)).toBe(false);
		}
		prior.attemptId = 'changed';
		input.history.pop();
		expect(historyOf(result)[0].attemptId).toBe('prior');
		expect(historyOf(result)[0]).not.toHaveProperty('extra');
	});
});
