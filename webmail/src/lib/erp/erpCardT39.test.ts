import { describe, expect, it } from 'vitest';
import {
	erpCardT39, modelErpCardT39, type T39Request, type T39Snapshot, type T39Terms
} from './erpCardT39';

type Convert = Extract<T39Request, { action: 'convert' }>;
type ReadRequest = Extract<T39Request, { action: 'read' }>;

const companyId = 'company-a';
const supervisor = {
	subjectId: 'lead-a', companyId, teamId: 'team-a', role: 'sales-supervisor',
	revoked: false, expiresOn: '2024-06-30'
} as const;
const receiver = { ...supervisor, subjectId: 'lead-b', teamId: 'team-b' } as const;
const handler = { ...receiver, subjectId: 'agent-b', role: 'quotation-handler' } as const;
const peer = { ...handler, subjectId: 'agent-c' } as const;
const partner = { id: 'partner-a', companyId, displayName: 'Example Company', restricted: false } as const;
const namesake = { ...partner, id: 'partner-b' } as const;
const product = {
	id: 'service-a', companyId, restricted: false, unitCategoryId: 'time',
	salesUnitCategoryId: 'time', conversionFactor: 2
} as const;
const master = {
	revision: 4, validFrom: '2024-06-01', validThrough: '2024-06-30', currency: 'USD',
	partners: [partner, namesake], products: [product]
} as const;
const terms = {
	companyId, opportunityId: 'op-a', revision: 3, masterRevision: master.revision,
	partnerId: partner.id, productId: product.id, quantity: 5, sourceTeamId: supervisor.teamId,
	targetTeamId: handler.teamId, handlerId: handler.subjectId, key: 'conversion-a'
} as const satisfies T39Terms;
const qualified = { stage: 'qualified', link: null } as const;
const row = { terms, approved: true, state: qualified } as const;
const snapshot = {
	asOf: '2024-06-15', companyId, master, grants: [supervisor, receiver, handler, peer],
	service: { home: 'sale', installed: true, companyCount: 1, locale: 'en_US',
		demo: false, invoicePolicy: 'ordered' },
	opportunities: [row]
} as const satisfies T39Snapshot;
const created = { receiptId: 'receipt-a', terms, result: 'created', quotationId: 'quote-a' } as const;
const found = { ...created, receiptId: 'lookup-a', result: 'found' } as const;
const rejected = { ...created, result: 'rejected', quotationId: null } as const;
const request = {
	action: 'convert', subjectId: supervisor.subjectId, confirmed: true, selection: terms, receipt: created
} as const satisfies Convert;
const denied = { enabled: false, g0Status: 'no-go', liveVerification: 'pending', status: 'blocked' } as const;

function convert(patch: Partial<Convert> = {}, input: Partial<T39Snapshot> = {}) {
	return modelErpCardT39({ ...snapshot, ...input }, { ...request, ...patch });
}

function handoff(): T39Snapshot {
	const result = convert();
	if (result.status !== 'linked') throw new Error('Expected a synthetic quotation link');
	return { ...snapshot, opportunities: [{ ...row, state: result.state }] };
}

function read(input: T39Snapshot, subjectId: string, via: ReadRequest['via']) {
	return modelErpCardT39(input, { action: 'read', via, subjectId, opportunityId: terms.opportunityId });
}

describe('T39.AC1 – explicit customer and team ownership', () => {
	it('selects by partner key even when the other team has a customer with the same name', () => {
		const other = { ...terms, opportunityId: 'op-b', partnerId: namesake.id,
			sourceTeamId: receiver.teamId, key: 'conversion-b' };
		const input = { opportunities: [{ ...row, terms: other }, row] };
		expect(convert({}, input)).toMatchObject({ status: 'linked', state: { link: created } });
		expect(convert({ confirmed: false }, input)).toEqual(denied);
		expect(convert({ selection: other, receipt: { ...created, terms: other } }, input)).toEqual(denied);
		for (const change of [
			{ partnerId: namesake.id }, { sourceTeamId: receiver.teamId }, { targetTeamId: supervisor.teamId },
			{ handlerId: peer.subjectId }, { companyId: 'company-b' }, { productId: 'service-b' },
			{ revision: 2 }, { masterRevision: 3 }, { quantity: 6 }, { key: 'other-key' }
		]) {
			const selection = { ...terms, ...change };
			expect(convert({ selection, receipt: { ...created, terms: selection } }, input)).toEqual(denied);
			expect(convert({ receipt: { ...created, terms: selection } }, input)).toEqual(denied);
		}
	});

	it('requires active grants for both parties and an approved opportunity', () => {
		expect(convert({}, { opportunities: [{ ...row, approved: false }] })).toEqual(denied);
		for (const subjectId of ['', 'missing', receiver.subjectId, handler.subjectId]) {
			expect(convert({ subjectId })).toEqual(denied);
		}
		for (const patch of [
			{ revoked: true }, { expiresOn: '2024-06-14' }, { expiresOn: '2024-02-30' },
			{ companyId: 'company-b' }, { teamId: 'team-c' }, { role: 'unknown' as never }
		]) {
			expect(convert({}, { grants: [{ ...supervisor, ...patch }, handler] })).toEqual(denied);
			expect(convert({}, { grants: [supervisor, { ...handler, ...patch }] })).toEqual(denied);
		}
		expect(convert({}, { grants: [supervisor] })).toEqual(denied);
		expect(convert({}, { grants: [supervisor, { ...handler, role: 'sales-supervisor' }] })).toEqual(denied);
		expect(convert({}, { grants: [{ ...supervisor, role: 'quotation-handler' }, handler] })).toEqual(denied);
	});

	it('checks the synthetic service baseline, master validity, restrictions and units', () => {
		for (const patch of [
			{ home: 'other' }, { installed: false }, { companyCount: 2 }, { locale: 'other' },
			{ demo: true }, { invoicePolicy: 'delivered' }
		]) {
			const service = { ...snapshot.service, ...patch } as T39Snapshot['service'];
			expect(convert({}, { service })).toEqual(denied);
		}
		for (const patch of [
			{ revision: 5 }, { validFrom: '2024-06-16' }, { validThrough: '2024-06-14' },
			{ currency: 'EUR' as never }, { partners: [] }, { products: [] },
			{ partners: [{ ...partner, restricted: true }] }, { products: [{ ...product, restricted: true }] },
			{ partners: [{ ...partner, companyId: 'company-b' }] },
			{ products: [{ ...product, companyId: 'company-b' }] },
			{ products: [{ ...product, salesUnitCategoryId: 'weight' }] }
		]) {
			expect(convert({}, { master: { ...master, ...patch } })).toEqual(denied);
		}
	});

	it('rejects malformed identifiers and invalid numbers even when the evidence agrees', () => {
		function withTerms(selection: T39Terms) {
			return convert({ selection, receipt: { ...created, terms: selection } },
				{ opportunities: [{ ...row, terms: selection }] });
		}
		for (const invalid of ['', ' padded', 'a/b', 'a\nb', 'x'.repeat(97)]) {
			expect(withTerms({ ...terms, opportunityId: invalid })).toEqual(denied);
			expect(withTerms({ ...terms, key: invalid })).toEqual(denied);
			expect(convert({ receipt: { ...created, quotationId: invalid } })).toEqual(denied);
		}
		for (const invalid of [0, -1, NaN, Infinity, -Infinity, Number.MAX_VALUE]) {
			expect(withTerms({ ...terms, quantity: invalid })).toEqual(denied);
			expect(withTerms({ ...terms, revision: invalid })).toEqual(denied);
			const products = [{ ...product, conversionFactor: invalid }];
			expect(convert({}, { master: { ...master, products } })).toEqual(denied);
		}
	});
});

describe('T39.AC2 – one quotation per opportunity', () => {
	it('leaves the opportunity qualified under its source team after sales rejection', () => {
		const result = convert({ receipt: rejected });
		expect(result).toEqual({ ...erpCardT39, status: 'rejected', state: qualified });
		if (result.status !== 'rejected') throw new Error('Expected rejection');
		const input = { ...snapshot, opportunities: [{ ...row, state: result.state }] };
		expect(read(input, supervisor.subjectId, 'activity')).toMatchObject({ stage: 'qualified', quotationId: null });
		expect(read(input, handler.subjectId, 'activity')).toEqual(denied);
		expect(Object.isFrozen(result.state)).toBe(true);
	});

	it('returns the first link when the same supervisor clicks twice within one team', () => {
		const selection = { ...terms, targetTeamId: supervisor.teamId };
		const receipt = { ...created, terms: selection };
		const grants = [supervisor, { ...handler, teamId: supervisor.teamId }];
		const opportunity = { ...row, terms: selection };
		const first = convert({ selection, receipt }, { grants, opportunities: [opportunity] });
		if (first.status !== 'linked') throw new Error('Expected the first link');
		const opportunities = [{ ...opportunity, state: first.state }];
		expect(convert({ selection, receipt }, { grants, opportunities })).toEqual({
			...erpCardT39, status: 'reused', state: first.state
		});
	});

	it('recovers a lost result by key and preserves the first receipt across teams', () => {
		const input = handoff();
		expect(convert({ receipt: found })).toEqual({ ...erpCardT39, status: 'reused',
			state: { stage: 'quoted', link: found } });
		for (const receipt of [created, found]) {
			expect(convert({ subjectId: receiver.subjectId, receipt }, input)).toEqual({
				...erpCardT39, status: 'reused', state: { stage: 'quoted', link: created }
			});
		}
		for (const receipt of [null, rejected, { ...found, quotationId: 'quote-b' },
			{ ...created, receiptId: 'new-create' }, { ...found, receiptId: created.receiptId },
			{ ...found, terms: { ...terms, key: 'another-key' } }]) {
			expect(convert({ subjectId: receiver.subjectId, receipt }, input)).toEqual(denied);
		}
	});

	it('refuses missing, contradictory and unknown evidence', () => {
		expect(convert({ receipt: null })).toEqual(denied);
		expect(convert({ receipt: { ...created, receiptId: '' } })).toEqual(denied);
		expect(convert({ receipt: { ...created, result: 'pending' as never } })).toEqual(denied);
		expect(convert({ receipt: { ...created, result: 'rejected' } as never })).toEqual(denied);
		expect(modelErpCardT39(snapshot, { ...request, action: 'other' as never })).toEqual(denied);
		for (const state of [
			{ stage: 'unknown', link: null }, { stage: 'qualified', link: created },
			{ stage: 'quoted', link: null }, { stage: 'quoted', link: rejected },
			{ stage: 'quoted', link: { ...created, terms: { ...terms, revision: 2 } } }
		]) {
			const input = { ...snapshot, opportunities: [{ ...row, state: state as never }] };
			expect(read(input, supervisor.subjectId, 'search')).toEqual(denied);
			expect(read(input, receiver.subjectId, 'search')).toEqual(denied);
		}
	});

	it('rejects duplicate keys and collisions with a different opportunity', () => {
		expect(convert({}, { grants: [...snapshot.grants, { ...handler, revoked: true }] })).toEqual(denied);
		expect(convert({}, { master: { ...master, partners: [partner, partner] } })).toEqual(denied);
		expect(convert({}, { master: { ...master, products: [product, product] } })).toEqual(denied);
		expect(convert({}, { opportunities: [row, row] })).toEqual(denied);
		const duplicate = { ...row, terms: { ...terms, opportunityId: 'op-b' } };
		expect(convert({}, { opportunities: [row, duplicate] })).toEqual(denied);
		const other = { ...duplicate.terms, key: 'conversion-b' };
		for (const conflict of [{ receiptId: 'receipt-b' }, { quotationId: 'quote-b' }]) {
			const link = { ...created, ...conflict, terms: other };
			const quoted = { ...row, terms: other, state: { stage: 'quoted', link } } as const;
			expect(convert({}, { opportunities: [row, quoted] })).toEqual(denied);
		}
	});
});

describe('T39.AC3 – current team controls every read', () => {
	it.each(['search', 'activity', 'old-address'] as const)('checks ownership again via %s', via => {
		const input = handoff();
		expect(read(snapshot, supervisor.subjectId, via)).toMatchObject({ status: 'visible', teamId: 'team-a' });
		expect(read(snapshot, receiver.subjectId, via)).toEqual(denied);
		expect(read(input, supervisor.subjectId, via)).toEqual(denied);
		expect(read(input, peer.subjectId, via)).toEqual(denied);
		for (const subjectId of [receiver.subjectId, handler.subjectId]) {
			expect(read(input, subjectId, via)).toEqual({ ...erpCardT39, status: 'visible',
				opportunityId: terms.opportunityId, partnerId: partner.id, teamId: handler.teamId,
				stage: 'quoted', quotationId: created.quotationId });
		}
	});

	it('blocks the prior supervisor even on retry and rechecks the current grant', () => {
		const input = handoff();
		expect(convert({}, input)).toEqual(denied);
		expect(read(input, receiver.subjectId, 'unknown' as never)).toEqual(denied);
		for (const patch of [{ revoked: true }, { expiresOn: '2024-06-14' }]) {
			const grants = [receiver, { ...handler, ...patch }];
			expect(read({ ...input, grants }, handler.subjectId, 'old-address')).toEqual(denied);
		}
	});
});

it('keeps Stage-0 off and deeply freezes only detached, allowlisted output', () => {
	expect(erpCardT39).toEqual({ enabled: false, g0Status: 'no-go', liveVerification: 'pending' });
	const selection = { ...terms, extra: { note: 'fixture extension' } };
	const receipt = { ...created, terms: selection, extra: selection.extra };
	const input = { ...snapshot, opportunities: [{ ...row, terms: selection }] };
	const result = convert({ selection, receipt }, input);
	if (result.status !== 'linked') throw new Error('Expected a synthetic quotation link');
	expect(result).toEqual({ ...erpCardT39, status: 'linked', state: { stage: 'quoted', link: created } });
	for (const value of [erpCardT39, result, result.state, result.state.link, result.state.link.terms,
		convert({ confirmed: false }), read(snapshot, supervisor.subjectId, 'search')]) {
		expect(Object.isFrozen(value)).toBe(true);
	}
	for (const value of [input.opportunities, input.opportunities[0], selection, receipt, selection.extra]) {
		expect(Object.isFrozen(value)).toBe(false);
	}
	expect(result.state.link).not.toBe(receipt);
	expect(result.state.link.terms).not.toBe(selection);
	expect(input.opportunities[0].state).toEqual({ stage: 'qualified', link: null });
});
