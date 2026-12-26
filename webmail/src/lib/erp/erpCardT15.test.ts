import { describe, expect, it } from 'vitest';
import { assessErpCardT15, erpCardT15Posture, t15Sample } from './erpCardT15';
import type { T15Observation, T15Review } from './erpCardT15';

function fixture() {
	const entry = { ...t15Sample };
	const before = { value: 'old-ref', warning: 'unverified', revision: 7 } as const;
	const ownerReceipt = {
		id: 'grant-1', source: 'T12', card: 'T15', owner: 'sample-owner',
		sampleKey: entry.sampleKey, denominator: 24, decision: 'allow-retest',
		actorId: 8, companyId: 1, role: 'shipping', validFrom: '2024-06-01',
		expiresOn: '2024-07-01', revoked: false, revision: 7
	} as const;
	function observe(scenario: T15Observation['scenario'], outcome: 'saved' | 'cancelled' | 'rejected') {
		const id = 'receipt-' + scenario;
		const draftValue = 'draft-' + scenario;
		const row = scenario === 'save' ? { value: draftValue, warning: null, revision: 8 } : before;
		return {
			scenario, draftValue,
			receipt: {
				...entry, id, grantId: ownerReceipt.id, actorId: 8, baseRevision: 7,
				draftValue, outcome, carrierCalls: 0,
				warning: scenario === 'error' ? 'invalid-tracking-reference' : null
			},
			reread: { ...entry, receiptId: id, ...row }
		} satisfies T15Observation;
	}
	return {
		asOf: '2024-06-15', ownerReceipt, entry, before,
		actor: { id: 8, companyId: 1, role: 'shipping' },
		controlAvailability: 'standard', carrierMode: 'synthetic',
		observations: [observe('save', 'saved'), observe('cancel', 'cancelled'), observe('error', 'rejected')]
	} satisfies T15Review;
}

function expectStopped(input: unknown) {
	// Include malformed wire values outside the static unions.
	expect(assessErpCardT15(input as T15Review)).toMatchObject({
		...erpCardT15Posture, status: 'stopped'
	});
}

describe('T15.AC1 — original sample and T12 owner decision', () => {
	it('keeps even aligned evidence on hold with the original denominator', () => {
		expect(assessErpCardT15(fixture())).toMatchObject({
			stage: 0, enabled: false, g0Status: 'no-go', liveVerification: 'pending',
			execution: 'hold', denominator: 24, card: 'T15', status: 'synthetic-aligned',
			entry: { module: 'stock_delivery', model: 'stock.picking', effectiveView: 'special-delivery-tracking' }
		});
	});

	it('detects substitution even when every observation uses the ordinary view', () => {
		const input = fixture();
		const effectiveView = 'ordinary-picking';
		const observations = input.observations.map(item => ({
			...item, receipt: { ...item.receipt, effectiveView }, reread: { ...item.reread, effectiveView }
		}));
		expect(assessErpCardT15({ ...input, entry: { ...input.entry, effectiveView }, observations }))
			.toMatchObject({ status: 'stopped', reason: 'wrong-entry' });
	});

	it('pins the entire GRID context', () => {
		const input = fixture();
		for (const change of [
			{ module: 'stock' }, { model: 'stock.move' }, { sampleKey: 'other' }, { companyId: 2 },
			{ pickingId: 0 }, { role: 'admin' }, { language: 'en-US' }, { temporaryRowKey: '' },
			{ control: 'notes' }
		]) expectStopped({ ...input, entry: { ...input.entry, ...change } });
	});

	it('requires a current, scoped receipt from the original owner', () => {
		const input = fixture();
		expectStopped({ ...input, ownerReceipt: null });
		for (const change of [
			{ id: '' }, { id: 'bad id' }, { owner: 'delegate' }, { source: 'T21' }, { card: 'T16' },
			{ sampleKey: 'replacement' }, { denominator: 23 }, { decision: 'pending' },
			{ destination: 'rescope' }, { actorId: 9 }, { companyId: 2 }, { role: 'viewer' },
			{ revoked: true }, { revoked: undefined }, { validFrom: '2024-06-16' },
			{ expiresOn: input.asOf }, { expiresOn: '2024-06-14' }, { expiresOn: '2024-06-31' },
			{ revision: 6 }
		]) expectStopped({ ...input, ownerReceipt: { ...input.ownerReceipt, ...change } });
		expectStopped({ ...input, asOf: '2024-02-30' });
	});

	it('rejects unauthorized actors and invalid numbers even when repeated', () => {
		const input = fixture();
		for (const change of [{ role: 'viewer' }, { companyId: 2 }, { id: 10 }]) {
			expectStopped({ ...input, actor: { ...input.actor, ...change } });
		}
		for (const value of [NaN, Infinity, -Infinity, 0, -1, 1.5, Number.MAX_SAFE_INTEGER + 1]) {
			expectStopped({
				...input, actor: { ...input.actor, id: value },
				ownerReceipt: { ...input.ownerReceipt, actorId: value },
				observations: input.observations.map(item => ({
					...item, receipt: { ...item.receipt, actorId: value }
				}))
			});
			expectStopped({
				...input, before: { ...input.before, revision: value },
				ownerReceipt: { ...input.ownerReceipt, revision: value }
			});
		}
	});

	it.each(['paused', 'redirected'] as const)('preserves a %s disposition without a replay', decision => {
		const ownerReceipt = {
			id: 'hold-1', source: 'T12', card: 'T15', owner: 'sample-owner',
			sampleKey: t15Sample.sampleKey, denominator: 24, decision, destination: 'owner-review'
		} as const;
		const result = assessErpCardT15({ ...fixture(), ownerReceipt, observations: [] });
		expect(result).toMatchObject({
			...erpCardT15Posture, status: 'paused', decision, destination: 'owner-review'
		});
		expect(result).not.toHaveProperty('evidence');
		expectStopped({ ...fixture(), ownerReceipt: { ...ownerReceipt, destination: '' } });
	});
});

describe('T15.AC2 — isolated operation receipts and rereads', () => {
	it('advances only the save and keeps rejection warnings separate from persisted state', () => {
		const input = fixture();
		expect(assessErpCardT15(input)).toMatchObject({
			status: 'synthetic-aligned',
			evidence: [
				{ scenario: 'save', row: { value: 'draft-save', revision: 8, warning: null } },
				{ scenario: 'cancel', row: input.before, warning: null },
				{ scenario: 'error', row: input.before, warning: 'invalid-tracking-reference' }
			]
		});
	});

	it('requires exactly one distinct receipt and reread per scenario', () => {
		const input = fixture();
		const [save, cancel, error] = input.observations;
		for (const observations of [
			[save, cancel], [save, cancel, error, error], [save, cancel, cancel],
			[save, cancel, { ...error, scenario: 'retry' }],
			[save, cancel, { ...error, receipt: null }], [save, { ...cancel, reread: null }, error],
			[save, cancel, { ...error, receipt: { ...error.receipt, id: save.receipt.id },
				reread: { ...error.reread, receiptId: save.receipt.id } }]
		]) expectStopped({ ...input, observations });
	});

	it('rejects contradictory outcomes, stale or unrelated evidence and carrier calls', () => {
		const input = fixture();
		const [save, cancel, error] = input.observations;
		for (const change of [
			{ id: '' }, { grantId: 'grant-2' }, { actorId: 9 }, { baseRevision: 6 },
			{ draftValue: 'unrelated' }, { outcome: 'saved' }, { outcome: 'unknown' },
			{ warning: null }, { carrierCalls: 1 }, { carrierCalls: NaN }, { effectiveView: 'ordinary' }
		]) expectStopped({
			...input, observations: [save, cancel, { ...error, receipt: { ...error.receipt, ...change } }]
		});
		for (const carrierMode of ['live', 'unknown']) expectStopped({ ...input, carrierMode });
	});

	it('rejects drift in value, warning, row identity or revision after every operation', () => {
		const input = fixture();
		for (const item of input.observations) {
			for (const change of [
				{ value: item.scenario === 'save' ? input.before.value : item.draftValue },
				{ revision: item.scenario === 'save' ? 7 : 8 }, { warning: 'unexpected' },
				{ receiptId: 'unrelated' }, { temporaryRowKey: 'draft-16' }, { companyId: 2 }
			]) expectStopped({
				...input, observations: input.observations.map(other =>
					other === item ? { ...item, reread: { ...item.reread, ...change } } : other)
			});
		}
	});

	it('freezes detached results and leaves caller records mutable', () => {
		const input = fixture();
		const original = fixture();
		const result = assessErpCardT15(input);
		expect(input).toEqual(original);
		if (result.status !== 'synthetic-aligned') throw new Error('Expected aligned fixture');
		for (const object of [result, result.entry, result.evidence, ...result.evidence,
			...result.evidence.map(item => item.row)]) expect(Object.isFrozen(object)).toBe(true);
		for (const object of [input, input.entry, input.before, input.ownerReceipt, input.observations,
			...input.observations.flatMap(item => [item, item.receipt, item.reread])]) {
			expect(Object.isFrozen(object)).toBe(false);
		}
		input.observations[0].reread.value = 'changed';
		input.observations.pop();
		expect(result.evidence).toHaveLength(3);
		expect(result.evidence[0].row.value).toBe('draft-save');
	});
});

describe('T15.AC3 — stop under the original protocol', () => {
	it.each(['missing', 'custom-only'] as const)('stops for a %s control', controlAvailability => {
		const result = assessErpCardT15({ ...fixture(), controlAvailability });
		expect(result).toMatchObject({ ...erpCardT15Posture, status: 'stopped', reason: 'control-unavailable' });
		expect(result).not.toHaveProperty('evidence');
	});

	it('never falls back on an unknown availability', () => {
		expectStopped({ ...fixture(), controlAvailability: 'fallback' });
	});
});
