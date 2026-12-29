import { describe, expect, it } from 'vitest';
import {
	erpCardT38, modelErpCardT38, type T38Command, type T38Context, type T38Quote, type T38Terms
} from './erpCardT38';

const scopeId = 'scope-a';
const companyId = 'company-a';
const actorId = 'seller-a';
const quoteId = 'quote-a';
const requestId = 'request-a';
const evidence = (receiptId: string) => ({ scopeId, receiptId });
const scenarios = (['T22', 'T23'] as const).flatMap(card =>
	([1, 2, 3, 4] as const).map(scenario => ({
		...evidence(card + '-' + scenario), card, scenario,
		inputSummaryId: 'summary-' + scenario, result: 'passed'
	} as const))
);
const intake = {
	productScope: { ...evidence('product'), decision: 'G0-GO' },
	serviceSample: { ...evidence('service'), decision: 'G1-GO' },
	applicationOwner: evidence('application'), hostOwner: evidence('host'), scenarios,
	formalSale: { ...evidence('extension'), card: 'T38', companyId, permission: 'limited', extensions: ['sale_management'] }
} as const;
const sale = {
	entry: 'home(sale)', installed: true, extensions: ['sale_management'],
	companyIds: [companyId], currency: 'USD', locale: 'en_US', demo: false
} as const;
const grant = {
	actorId, companyId, role: 'salesperson', revoked: false, expiresOn: '2024-12-31', maxDiscountBps: 1500
} as const;
const context: T38Context = {
	synthetic: true, scopeId, companyId, actorId, today: '2024-06-15', intake, sale, grants: [grant]
};
const customer = {
	customerId: 'customer-a', companyId, relationshipId: 'link-a', relationshipRevision: 3,
	eligible: true, fieldsPermitted: true
};
const service = {
	productId: 'service-a', companyId, kind: 'service', invoiceOn: 'ordered', fieldsPermitted: true,
	unitId: 'day', baseUnitId: 'hour', unitCategory: 'time', baseCategory: 'time', baseUnitsPerUnit: 8,
	currency: 'USD', basePriceCents: 1250, priceRevision: 5,
	validFrom: '2024-06-01', validUntil: '2024-09-30'
} as const;
const line = { service, quantity: 2, discountBps: 1000 };
const terms: T38Terms = { customer, validUntil: '2024-06-30', lines: [line] };
const repriced = {
	...terms, lines: [{ ...line, service: { ...service, priceRevision: 6, basePriceCents: 1500 } }]
};
const create = { action: 'create', quoteId, terms } as const;
const receipt = {
	...evidence('confirmation'), companyId, actorId, quoteId, draftRevision: 1, requestId, outcome: 'confirmed'
} as const;
const downstream = { companyId, quoteId, revision: 3, complete: true, documents: [] } as const;

function advance(command: T38Command, snapshot = context): T38Quote {
	const result = modelErpCardT38(snapshot, command);
	if (result.status === 'blocked') throw new Error(result.reason);
	return result.quote;
}

function current(quote: T38Quote) {
	return { quote, expectedRevision: quote.revision };
}

function submit(quote: T38Quote, fresh = terms) {
	return { ...current(quote), action: 'confirm', requestId, terms: fresh } as const;
}

function pending() {
	return advance(submit(advance(create)));
}

describe('T38 Stage-0 synthetic service quotation', () => {
	it('keeps intake separate from rollout and quotes ordered services without inventory', () => {
		const second = {
			quantity: 1, discountBps: 500,
			service: { ...service, productId: 'service-b', unitId: 'hour', baseUnitsPerUnit: 1, basePriceCents: 110 }
		};
		const draft = advance({ ...create, terms: { ...terms, lines: [line, second] } });
		expect(draft).toMatchObject({ phase: 'draft', revision: 1, terms: { totalCents: 18105 } });
		expect(erpCardT38).toEqual({ enabled: false, g0Status: 'no-go', liveVerification: 'pending' });
		expect(Object.isFrozen(erpCardT38)).toBe(true);
	});

	it('requires both four-scenario sets, the original owners and separate formal sales permission', () => {
		for (const change of [
			{ scenarios: scenarios.slice(1) },
			{ scenarios: [...scenarios.slice(1), scenarios[1]] },
			{ scenarios: [{ ...scenarios[0], inputSummaryId: '' }, ...scenarios.slice(1)] },
			{ scenarios: [{ ...scenarios[0], result: 'pending' }, ...scenarios.slice(1)] },
			{ hostOwner: evidence('') }, { applicationOwner: intake.hostOwner },
			{ serviceSample: { ...intake.serviceSample, scopeId: 'scope-b' } },
			{ serviceSample: { ...intake.serviceSample, decision: 'pending' } },
			{ productScope: { ...intake.productScope, decision: 'no-go' } },
			{ formalSale: { ...intake.formalSale, companyId: 'company-b' } },
			{ formalSale: { ...intake.formalSale, permission: 'unknown' } }
		]) {
			const snapshot = { ...context, intake: { ...intake, ...change } } as T38Context;
			expect(modelErpCardT38(snapshot, create)).toEqual({ status: 'blocked', reason: 'scope' });
		}
	});

	it('compares the installed extension set with the single-company sales configuration', () => {
		for (const change of [
			{ installed: false }, { demo: true }, { entry: 'unknown' }, { locale: 'unknown' },
			{ currency: 'EUR' }, { companyIds: [companyId, 'company-b'] }, { extensions: [] },
			{ extensions: ['other'] }, { extensions: ['sale_management', 'sale_management'] }
		]) {
			const snapshot = { ...context, sale: { ...sale, ...change } } as T38Context;
			expect(modelErpCardT38(snapshot, create)).toMatchObject({ reason: 'configuration' });
		}
	});

	it('requires exactly one current grant for this seller and company on every step', () => {
		const lookup = { ...current(pending()), action: 'lookup', receipts: [receipt] } as const;
		for (const grants of [
			[], [grant, grant], [grant, { ...grant, revoked: true }], [{ ...grant, revoked: true }],
			[{ ...grant, role: 'viewer' }], [{ ...grant, companyId: 'company-b' }],
			[{ ...grant, actorId: 'seller-b' }], [{ ...grant, expiresOn: '2024-06-14' }],
			[{ ...grant, expiresOn: '2024-02-30' }], [{ ...grant, maxDiscountBps: NaN }]
		]) {
			const snapshot = { ...context, grants } as T38Context;
			expect(modelErpCardT38(snapshot, create)).toMatchObject({ reason: 'unauthorized' });
			expect(modelErpCardT38(snapshot, lookup)).toMatchObject({ reason: 'unauthorized' });
		}
	});

	it('rejects malformed keys, ineligible customers and restricted or disconnected relationships', () => {
		for (const key of ['', ' bad', 'a/b', 'a\nb']) {
			expect(modelErpCardT38(context, { ...create, quoteId: key })).toMatchObject({ reason: 'invalid-quote' });
		}
		for (const change of [
			{ customerId: '' }, { relationshipId: '' }, { relationshipRevision: 0 },
			{ eligible: false }, { companyId: 'company-b' }, { fieldsPermitted: false }
		]) {
			const fresh = { ...terms, customer: { ...customer, ...change } };
			expect(modelErpCardT38(context, submit(advance(create), fresh))).toMatchObject({ reason: 'invalid-terms' });
		}
	});

	it('fails closed on duplicate products, invalid units, stale offers and arithmetic overflow', () => {
		for (const change of [
			{ productId: '' }, { kind: 'stock' }, { invoiceOn: 'delivered' }, { currency: 'EUR' },
			{ companyId: 'company-b' }, { fieldsPermitted: false }, { baseCategory: 'weight' },
			{ baseUnitsPerUnit: 0 }, { unitId: 'hour' }, { priceRevision: Infinity },
			{ basePriceCents: NaN }, { basePriceCents: Number.MAX_SAFE_INTEGER },
			{ validFrom: '2024-06-16' }, { validUntil: '2024-06-14' }
		]) {
			const fresh = { ...terms, lines: [{ ...line, service: { ...service, ...change } }] } as T38Terms;
			expect(modelErpCardT38(context, { ...create, terms: fresh }).status).toBe('blocked');
		}
		for (const lines of [
			[], [line, line], [line, repriced.lines[0]], [{ ...line, quantity: NaN }],
			[{ ...line, quantity: -1 }], [{ ...line, quantity: 1.5 }], [{ ...line, discountBps: Infinity }]
		]) {
			expect(modelErpCardT38(context, { ...create, terms: { ...terms, lines } }))
				.toMatchObject({ reason: 'invalid-terms' });
		}
	});

	it('checks fresh discounts and expiry before a new request', () => {
		const command = submit(advance(create));
		const reduced = { ...context, grants: [{ ...grant, maxDiscountBps: 999 }] };
		expect(modelErpCardT38(reduced, command)).toMatchObject({ reason: 'discount' });
		expect(modelErpCardT38({ ...context, today: '2024-07-01' }, command)).toMatchObject({ reason: 'expired' });
		expect(advance(command, { ...context, today: terms.validUntil }).phase).toBe('awaiting-receipt');
	});

	it('requires explicit repricing even for equal totals and rejects concurrent edits', () => {
		const draft = advance(create);
		for (const fresh of [
			repriced, { ...terms, customer: { ...customer, relationshipRevision: 4 } },
			{ ...terms, lines: [{ ...line, service: { ...service, priceRevision: 6 } }] },
			{ ...terms, lines: [{ ...line, quantity: 1, service: { ...service, basePriceCents: 2500 } }] }
		]) {
			expect(modelErpCardT38(context, submit(draft, fresh))).toMatchObject({ reason: 'revalidate' });
		}
		const refresh = { ...current(draft), action: 'revalidate', terms: repriced } as const;
		const revised = advance(refresh);
		expect(revised).toMatchObject({ revision: 2, terms: { totalCents: 21600 } });
		expect(advance(submit(revised, repriced)).phase).toBe('awaiting-receipt');
		expect(modelErpCardT38(context, { ...refresh, quote: revised })).toMatchObject({ reason: 'stale-revision' });
		expect(modelErpCardT38(context, { ...submit(revised, repriced), expectedRevision: 1 }))
			.toMatchObject({ reason: 'stale-revision' });
		for (const fresh of [
			terms, { ...repriced, customer: { ...customer, relationshipId: 'link-b' } },
			{ ...repriced, customer: { ...customer, relationshipRevision: 2 } },
			{ ...repriced, lines: [{ ...line, service: { ...service, priceRevision: 6 } }] }
		]) {
			expect(modelErpCardT38(context, { ...refresh, ...current(revised), terms: fresh }))
				.toMatchObject({ reason: 'invalid-terms' });
		}
	});

	it('reserves a revision for lookup before locking a confirmation', () => {
		const max = Number.MAX_SAFE_INTEGER;
		const draft = { ...advance(create), revision: max - 2 };
		expect(modelErpCardT38(context, submit({ ...draft, revision: max - 1 })))
			.toEqual({ status: 'blocked', reason: 'stale-revision' });
		const quote = advance(submit(draft));
		expect(quote).toMatchObject({ phase: 'awaiting-receipt', revision: max - 1 });
		expect(advance({
			...current(quote), action: 'lookup', receipts: [{ ...receipt, draftRevision: draft.revision }]
		})).toMatchObject({ phase: 'confirmed', revision: max, receiptId: receipt.receiptId });
	});

	it('locks uncertain requests until exactly one matching receipt resolves the original result', () => {
		const quote = pending();
		const lookup = { ...current(quote), action: 'lookup', receipts: [receipt] } as const;
		expect(modelErpCardT38(context, { ...submit(quote, repriced), requestId: 'request-b' }))
			.toMatchObject({ reason: 'lookup-required' });
		for (const receipts of [
			[], [receipt, receipt], [receipt, { ...receipt, outcome: 'not-applied' }],
			[{ ...receipt, scopeId: 'scope-b' }], [{ ...receipt, companyId: 'company-b' }],
			[{ ...receipt, actorId: 'seller-b' }], [{ ...receipt, draftRevision: 2 }],
			[{ ...receipt, quoteId: 'quote-b' }], [{ ...receipt, requestId: 'request-b' }],
			[{ ...receipt, receiptId: '' }], [{ ...receipt, outcome: 'unknown' }]
		]) {
			expect(modelErpCardT38(context, { ...lookup, receipts } as T38Command)).toMatchObject({ reason: 'receipt' });
		}
		const later = { ...context, today: '2024-10-01' };
		const confirmed = advance(lookup, later);
		expect(confirmed).toMatchObject({ phase: 'confirmed', receiptId: receipt.receiptId, terms: { totalCents: 18000 } });
		expect(modelErpCardT38(later, submit(confirmed))).toMatchObject({ reason: 'wrong-phase' });
		expect(modelErpCardT38(later, { ...lookup, ...current(confirmed) })).toMatchObject({ reason: 'wrong-phase' });
	});

	it('requires a fresh decision after a definitive negative lookup', () => {
		const draft = advance({
			...current(pending()), action: 'lookup', receipts: [{ ...receipt, outcome: 'not-applied' }]
		});
		expect(draft).toMatchObject({ phase: 'draft', revision: 3, requestId: null });
		expect(modelErpCardT38(context, submit(draft, repriced))).toMatchObject({ reason: 'revalidate' });
		const retry = advance({ ...submit(draft), requestId: 'request-b' });
		expect(modelErpCardT38(context, { ...current(retry), action: 'lookup', receipts: [receipt] }))
			.toMatchObject({ reason: 'receipt' });
	});

	it('requires a complete current downstream snapshot and blocks active or ambiguous documents', () => {
		const confirmed = advance({ ...current(pending()), action: 'lookup', receipts: [receipt] });
		const cancel = { ...current(confirmed), action: 'cancel', downstream } as const;
		const doc = { id: 'invoice-a', state: 'void' } as const;
		for (const change of [
			{ revision: 2 }, { complete: false }, { companyId: 'company-b' }, { quoteId: 'quote-b' },
			{ documents: [doc, doc] }, { documents: [{ ...doc, state: 'active' }] },
			{ documents: [{ ...doc, state: 'unknown' }] }
		]) {
			const command = { ...cancel, downstream: { ...downstream, ...change } } as T38Command;
			expect(modelErpCardT38(context, command)).toMatchObject({ reason: 'downstream' });
		}
		expect(advance(cancel).phase).toBe('cancelled');
		const cancelled = advance({ ...cancel, downstream: { ...downstream, documents: [doc] } });
		expect(cancelled.phase).toBe('cancelled');
		expect(modelErpCardT38(context, submit(cancelled))).toMatchObject({ reason: 'wrong-phase' });
	});

	it('rejects inconsistent quote state and unknown runtime actions', () => {
		const draft = advance(create);
		for (const change of [
			{ phase: 'unknown' }, { phase: 'confirmed' }, { requestId }, { revision: NaN },
			{ companyId: 'company-b' }, { terms: { ...draft.terms, totalCents: 1 } }
		]) {
			expect(modelErpCardT38(context, submit({ ...draft, ...change } as T38Quote)))
				.toMatchObject({ reason: 'invalid-quote' });
		}
		const command = { ...submit(draft), action: 'other' } as unknown as T38Command;
		expect(modelErpCardT38(context, command)).toMatchObject({ reason: 'unknown-action' });
	});

	it('detaches and freezes each projection without retaining extra fields or freezing inputs', () => {
		const partner = { ...customer, extra: 'omit' };
		const item = { ...service, extra: 'omit' };
		const lines = [{ ...line, service: item }];
		const input = { ...terms, customer: partner, lines };
		const result = modelErpCardT38(context, { ...create, terms: input });
		if (result.status === 'blocked') throw new Error(result.reason);
		const draft = result.quote;
		const copy = draft.terms;
		for (const node of [result, draft, copy, copy.customer, copy.lines, copy.lines[0], copy.lines[0].service]) {
			expect(Object.isFrozen(node)).toBe(true);
		}
		for (const node of [context, input, partner, lines, lines[0], item]) expect(Object.isFrozen(node)).toBe(false);
		partner.customerId = 'customer-b';
		lines[0].quantity = 7;
		expect(copy.customer).toEqual(customer);
		expect(copy.lines).toEqual([line]);
		const next = advance(submit(draft));
		expect(next.terms.lines[0].service).not.toBe(copy.lines[0].service);
		expect(Object.isFrozen(modelErpCardT38(context, submit(next)))).toBe(true);
	});
});
