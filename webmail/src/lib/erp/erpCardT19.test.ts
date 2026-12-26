import { describe, expect, it } from 'vitest';
import {
	compareErpCardT19, erpCardT19, type InstalledRecord, type RegionRecord,
	type RegionScope, type T19Comparison
} from './erpCardT19';

function fixture() {
	const scope: RegionScope = {
		kind: 'data-only', companyId: 'company-1', regionId: 'region-1',
		configurationId: 'config-1', revision: 4, currency: 'EUR', precision: 2,
		rounding: 'half-up', locale: 'fr-FR', providerId: 'provider-1',
		templateId: 'template-1', sampleId: 'sample-1'
	};
	const reference = { endpointId: 'reference', version: '1.2' };
	const candidate = { endpointId: 'candidate', version: '2.1' };
	const approvalReceiptId = 'approval-23';
	const translated: RegionRecord = {
		businessKey: 'tax.sales', accountId: '4100', sourceKey: 'label.sales',
		textRevision: 2, sourceText: 'Sales', translation: 'Ventes',
		baseMicros: 1_050_000, rateBps: 1000
	};
	const fallback: RegionRecord = {
		businessKey: 'tax.service', accountId: '4200', sourceKey: 'label.service',
		textRevision: 3, sourceText: 'Service', translation: null,
		baseMicros: 1_049_999, rateBps: 1000
	};
	function installation(endpoint: typeof reference) {
		return {
			...endpoint, approvalReceiptId, scope: { ...scope }, status: 'installed' as const,
			installationId: `install-${endpoint.endpointId}`, receiptId: `receipt-${endpoint.endpointId}`,
			records: [
				{ ...translated, resolvedText: 'Ventes', taxMinor: 11 },
				{ ...fallback, resolvedText: 'Service', taxMinor: 10 }
			] satisfies InstalledRecord[]
		};
	}
	return {
		actorId: 'actor-1', asOf: '2024-06-15',
		grant: {
			actorId: 'actor-1', role: 'finance-configurator', companyId: 'company-1',
			approvalReceiptId, scopeRevision: 4, revoked: false,
			validFrom: '2024-06-01', expiresOn: '2024-07-01'
		},
		plan: {
			owner: 'locale-owner', approvalReceiptId, scope: { ...scope }, reference, candidate,
			sample: [{ ...translated }, { ...fallback }]
		},
		reference: installation(reference),
		candidate: installation(candidate)
	} satisfies T19Comparison;
}

function compared(input: T19Comparison) {
	const result = compareErpCardT19(input);
	if (result.status === 'blocked') throw new Error(result.reason);
	return result;
}

function expectFrozen(value: unknown) {
	if (value && typeof value === 'object') {
		expect(Object.isFrozen(value)).toBe(true);
		for (const child of Object.values(value)) expectFrozen(child);
	}
}

describe('T19.AC1 — synthetic data-only scope and installation receipts', () => {
	it('keeps the scope, receipts and observations detached and deeply frozen', () => {
		const input = fixture();
		const before = structuredClone(input);
		const result = compared(input);
		expect(result).toMatchObject({
			card: 'T19', matrixRow: 23, enabled: false, g0Status: 'no-go',
			liveVerification: 'pending', status: 'match', scope: before.plan.scope,
			reference: { receiptId: 'receipt-reference' }, candidate: { receiptId: 'receipt-candidate' }
		});
		expectFrozen(erpCardT19);
		expectFrozen(result);
		expect(input).toEqual(before);
		input.plan.scope.precision = 4;
		input.plan.sample[0].sourceText = 'Changed';
		input.reference.records[0].taxMinor = 0;
		input.candidate.records.pop();
		expect(result).toEqual(compared(before));
	});

	it.each([
		{ actorId: 'actor-2' }, { role: 'viewer' }, { companyId: 'company-2' },
		{ scopeRevision: 3 }, { revoked: true }, { revoked: undefined },
		{ validFrom: '2024-06-16' }, { expiresOn: '2024-06-15' },
		{ validFrom: '2024-02-30' }, { approvalReceiptId: 'different' }
	])('blocks an invalid grant %j', patch => {
		const input = fixture();
		Object.assign(input.grant, patch);
		const result = compareErpCardT19(input);
		expect(result).toEqual({ ...erpCardT19, status: 'blocked', reason: 'access' });
		expectFrozen(result);
	});

	it.each([
		{ kind: 'code' }, { rounding: 'unknown' }, { companyId: '' }, { configurationId: ' ' },
		{ providerId: 'bad/id' }, { templateId: 'bad\nkey' }, { sampleId: undefined },
		{ currency: 'eur' }, { precision: -1 }, { precision: 7 }, { precision: 1.5 },
		{ precision: NaN }, { revision: Infinity }
	])('rejects invalid scope even when repeated on both sides %j', patch => {
		const input = fixture();
		for (const target of [input.plan, input.reference, input.candidate]) Object.assign(target.scope, patch);
		expect(compareErpCardT19(input)).toMatchObject({ status: 'blocked', reason: 'scope' });
	});

	it('requires the locale owner, approval receipt and valid comparison date', () => {
		const input = fixture();
		expect(compareErpCardT19({ ...input, asOf: '2024-06-31' }).status).toBe('blocked');
		Object.assign(input.plan, { owner: 'other' });
		expect(compareErpCardT19(input).status).toBe('blocked');
		Object.assign(input.plan, { owner: 'locale-owner', approvalReceiptId: '' });
		expect(compareErpCardT19(input)).toMatchObject({ status: 'blocked', reason: 'scope' });
	});

	it.each([
		{ receiptId: undefined }, { receiptId: 'approval-23' }, { installationId: '' },
		{ approvalReceiptId: 'other' }, { status: 'pending' }, { version: '2.2' },
		{ endpointId: 'unapproved' }, { records: null }
	])('requires a successful, bound installation %j', patch => {
		const input = fixture();
		Object.assign(input.candidate, patch);
		expect(compareErpCardT19(input)).toMatchObject({ status: 'blocked', reason: 'installation' });
	});

	it.each([
		{ companyId: 'other' }, { regionId: 'other' }, { revision: 3 }, { currency: 'USD' },
		{ configurationId: 'other' }, { providerId: 'other' }, { templateId: 'other' },
		{ sampleId: 'other' }, { locale: 'de' }, { precision: 0 }
	])('pins each installation to the approved scope %j', patch => {
		const input = fixture();
		Object.assign(input.reference.scope, patch);
		expect(compareErpCardT19(input)).toMatchObject({ status: 'blocked', reason: 'installation' });
	});
});

describe('T19.AC2 — business keys, missing translations and currency rounding', () => {
	it('matches reordered records and rounds at and just below half a minor unit', () => {
		const input = fixture();
		input.candidate.records.reverse();
		const result = compared(input);
		expect(result.status).toBe('match');
		expect(result.rows).toMatchObject([
			{ businessKey: 'tax.sales', expected: { resolvedText: 'Ventes', taxMinor: 11 } },
			{ businessKey: 'tax.service', expected: { resolvedText: 'Service', taxMinor: 10 } }
		]);
	});

	it('uses the approved precision and preserves exact large integer amounts', () => {
		const input = fixture();
		for (const target of [input.plan, input.reference, input.candidate]) target.scope.precision = 6;
		for (const records of [input.plan.sample, input.reference.records, input.candidate.records]) {
			records[0].baseMicros = Number.MAX_SAFE_INTEGER;
			records[0].rateBps = 10_000;
		}
		for (const side of [input.reference, input.candidate]) {
			side.records[0].taxMinor = Number.MAX_SAFE_INTEGER;
			side.records[1].taxMinor = 105_000;
		}
		expect(compared(input).status).toBe('match');
	});

	it('distinguishes missing translation from an explicit translation equal to the source', () => {
		const input = fixture();
		input.reference.records[1].translation = 'Service';
		input.candidate.records[1].resolvedText = 'Services';
		const result = compared(input);
		expect(result.status).toBe('mismatch');
		expect(result.rows[1]).toMatchObject({
			reference: { differences: ['translation'] }, candidate: { differences: ['resolvedText'] }
		});
	});

	it('reports account, source, revision and tax input drift even with identical totals', () => {
		const input = fixture();
		Object.assign(input.candidate.records[0], {
			accountId: '4300', sourceKey: 'label.other', textRevision: 1, sourceText: 'Other',
			baseMicros: 2_100_000, rateBps: 500
		});
		const result = compared(input);
		expect(result.status).toBe('mismatch');
		expect(result.rows[0].candidate.differences).toEqual([
			'accountId', 'sourceKey', 'textRevision', 'sourceText', 'baseMicros', 'rateBps'
		]);
	});
});

describe('T19.AC3 — negative controls', () => {
	it('rejects self-comparison, including reused observations under different receipts', () => {
		const input = fixture();
		expect(compareErpCardT19({ ...input, candidate: input.reference }).status).toBe('blocked');
		for (const field of ['endpointId', 'version', 'installationId', 'receiptId'] as const) {
			const copy = fixture();
			copy.candidate[field] = copy.reference[field];
			if (field === 'endpointId' || field === 'version') copy.plan.candidate[field] = copy.reference[field];
			expect(compareErpCardT19(copy)).toMatchObject({ status: 'blocked', reason: 'self-comparison' });
		}
		input.candidate.records = [...input.reference.records];
		expect(compareErpCardT19(input)).toMatchObject({ status: 'blocked', reason: 'self-comparison' });
	});

	it('detects deleted keys even when both sides omit the same record', () => {
		const input = fixture();
		input.candidate.records.pop();
		const result = compared(input);
		expect(result.status).toBe('mismatch');
		expect(result.rows[1].candidate).toEqual({ observed: null, differences: ['missing'] });
		input.reference.records.pop();
		expect(compared(input).status).toBe('mismatch');
	});

	it('detects incorrect tax even if both sides report the same amount', () => {
		const input = fixture();
		input.reference.records[0].taxMinor = 10;
		expect(compared(input).status).toBe('mismatch');
		input.candidate.records[0].taxMinor = 10;
		const result = compared(input);
		expect(result.status).toBe('mismatch');
		expect(result.rows[0]).toMatchObject({
			reference: { differences: ['taxMinor'] }, candidate: { differences: ['taxMinor'] }
		});
		expectFrozen(result);
	});

	it('blocks empty, duplicate and contradictory samples', () => {
		const input = fixture();
		const [first, second] = input.plan.sample;
		for (const sample of [[], [first, first], [first, { ...second, sourceKey: first.sourceKey }]]) {
			const plan = { ...input.plan, sample };
			expect(compareErpCardT19({ ...input, plan })).toMatchObject({ status: 'blocked', reason: 'sample' });
		}
	});

	it.each(['tax.sales', 'tax.extra'])('blocks duplicate or unapproved keys %s', businessKey => {
		const input = fixture();
		input.candidate.records.push({ ...input.candidate.records[0], businessKey });
		expect(compareErpCardT19(input).status).toBe('blocked');
	});

	it.each([
		{ businessKey: '' }, { accountId: ' ' }, { sourceKey: 'bad key' }, { textRevision: 0 },
		{ translation: '' }, { translation: undefined }, { resolvedText: ' ' }, { sourceText: '' },
		{ baseMicros: NaN }, { baseMicros: Number.MAX_SAFE_INTEGER + 1 }, { baseMicros: -1 },
		{ rateBps: Infinity }, { rateBps: 10_001 }, { taxMinor: -Infinity }, { taxMinor: 10.5 }
	])('rejects malformed observations %j', patch => {
		const input = fixture();
		Object.assign(input.reference.records[0], patch);
		expect(compareErpCardT19(input)).toMatchObject({ status: 'blocked', reason: 'installation' });
	});
});
