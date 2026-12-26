import { describe, expect, it } from 'vitest';
import {
	compareT17Rules, erpCardT17,
	type T17Category, type T17Evidence, type T17Grant, type T17Observation,
	type T17Review, type T17Rule
} from './erpCardT17';

function rule(ruleId = 'r1'): T17Rule {
	return {
		ruleId, companyId: 'company-a', revision: 3, sourceId: 'source-' + ruleId,
		sourceReceiptId: 'verified-' + ruleId, enabled: true, threshold: 10,
		recursionLimit: 2, dependencyId: 'catalog', dependencyRevision: 4,
		actionIds: ['reserve', 'label', 'notify']
	};
}

function evidence(ruleId = 'r1', category: T17Category = 'covered'): T17Evidence {
	const actions = ['reserve', 'label', 'notify'];
	const update: T17Observation = {
		receiptId: 'update-' + ruleId, trigger: 'update', before: 9, after: 10,
		access: 'allowed', depth: 2, dependencyRevision: 4, failedActionId: null,
		outcome: 'hit', attempted: actions, effects: actions
	};
	const empty = { ...update, depth: 0, attempted: [], effects: [] };
	return {
		ruleId, companyId: 'company-a', revision: 3, sourceReceiptId: 'verified-' + ruleId,
		t16ReceiptId: 'plan-a', evidenceReceiptId: 'batch-' + ruleId,
		observations: [
			{ ...update, receiptId: 'create-' + ruleId, trigger: 'create', before: null, depth: 0 },
			update,
			{ ...empty, receiptId: 'miss-' + ruleId, before: 10, after: 11, outcome: 'miss' },
			{ ...empty, receiptId: 'denied-' + ruleId, access: 'denied', outcome: 'denied' },
			{ ...empty, receiptId: 'limit-' + ruleId, depth: 3, outcome: 'recursion-limit' },
			{ ...empty, receiptId: 'failure-' + ruleId, failedActionId: 'notify',
				attempted: actions, outcome: 'late-failure' },
			{ ...empty, receiptId: 'dependency-' + ruleId, dependencyRevision: 5,
				outcome: 'dependency-invalidated' }
		],
		decision: {
			role: 'original-team', reviewerId: 'reviewer', evidenceReceiptId: 'batch-' + ruleId,
			receiptId: 'decision-' + ruleId, category
		}
	};
}

function review(rules: readonly T17Rule[] = [rule()], items: readonly T17Evidence[] = [evidence()]): T17Review {
	return {
		role: 'rule-admin', actorId: 'admin', companyId: 'company-a', asOf: '2024-06-15',
		planRevision: 6, evidence: items,
		grant: {
			role: 'rule-owner', ownerId: 'owner', adminId: 'admin', reviewerId: 'reviewer',
			companyId: 'company-a', t16ReceiptId: 'plan-a', revision: 6, expansionApproved: true,
			expiresOn: '2024-07-01', revoked: false,
			strata: [
				{ stratumId: 'orders', population: 8, stopAfter: rules.length, rules },
				{ stratumId: 'returns', population: 3, stopAfter: 0, rules: [] }
			]
		}
	};
}

function withGrant(patch: Partial<T17Grant>): T17Review {
	const input = review();
	return { ...input, grant: { ...input.grant, ...patch } };
}

function withRow(receiptId: string, patch: Partial<T17Observation>): T17Review {
	const item = evidence();
	const observations = item.observations.map(row => row.receiptId === receiptId ? { ...row, ...patch } : row);
	return review([rule()], [{ ...item, observations }]);
}

function compared(input: T17Review) {
	const result = compareT17Rules(input);
	if (result.status !== 'compared') throw new Error('Blocked fixture ' + result.reason);
	return result;
}

function blocked(input: T17Review) {
	const result = compareT17Rules(input);
	expect(result).toEqual({ ...erpCardT17, status: 'blocked', reason: expect.stringMatching(/^(grant|scope|evidence|decision)$/) });
	expect(Object.isFrozen(result)).toBe(true);
}

describe('T17 synthetic rule observations', () => {
	it('keeps the gate closed and distinguishes hits, condition misses, denial and rollback', () => {
		expect(erpCardT17).toEqual({ enabled: false, g0Status: 'no-go', liveVerification: 'pending' });
		expect(Object.isFrozen(erpCardT17)).toBe(true);
		const result = compared(review());
		expect(result).toMatchObject({ ...erpCardT17, t16ReceiptId: 'plan-a', planRevision: 6 });
		expect(result.gaps).toEqual([
			{ stratumId: 'orders', unsampled: 7 }, { stratumId: 'returns', unsampled: 3 }
		]);
		expect(result.byCategory.covered).toEqual([{
			stratumId: 'orders', rule: rule(), observations: evidence().observations, decision: evidence().decision
		}]);
	});

	it('joins by rule and preserves all five independent decisions, even for identical traces', () => {
		const categories: readonly T17Category[] = [
			'covered', 'needs-primitive', 'needs-dedicated-action', 'suspected-code', 'unknown'
		];
		const rules = categories.map(id => rule(id));
		const items = categories.map(id => evidence(id, id)).reverse();
		const result = compared(review(rules, items));
		for (const category of categories) {
			expect(result.byCategory[category].map(entry => entry.rule.ruleId)).toEqual([category]);
		}
	});

	it('keeps disabled configurations observable without inferring action coverage', () => {
		const disabled = { ...rule(), enabled: false };
		const item = evidence('r1', 'unknown');
		const observations = item.observations.slice(0, 4).map((row): T17Observation =>
			row.outcome === 'hit' ? { ...row, outcome: 'disabled', attempted: [], effects: [] } : row);
		const result = compared(review([disabled], [{ ...item, observations }]));
		expect(result.byCategory.unknown[0].observations.map(row => row.outcome))
			.toEqual(['disabled', 'disabled', 'miss', 'denied']);
		blocked(review([disabled], [{ ...evidence(), observations }]));
		blocked(review([disabled], [item]));
	});

	it('checks both sides of the threshold and access before matching', () => {
		blocked(withRow('create-r1', { before: 0 }));
		blocked(withRow('create-r1', { after: 9 }));
		blocked(withRow('update-r1', { before: null }));
		blocked(withRow('update-r1', { before: 10 }));
		blocked(withRow('miss-r1', { before: 9 }));
		blocked(withRow('denied-r1', { outcome: 'miss' }));
		blocked(withRow('miss-r1', { access: 'denied' }));
		blocked(withRow('denied-r1', { attempted: ['reserve'] }));
	});

	it('requires exact action order and an actual last-step failure with no surviving effects', () => {
		blocked(withRow('update-r1', { attempted: ['label', 'reserve', 'notify'] }));
		blocked(withRow('create-r1', { effects: ['reserve', 'reserve', 'notify'] }));
		blocked(withRow('failure-r1', { failedActionId: 'label' }));
		blocked(withRow('failure-r1', { failedActionId: null }));
		blocked(withRow('failure-r1', { attempted: ['reserve', 'label'] }));
		for (const id of ['failure-r1', 'limit-r1', 'dependency-r1', 'miss-r1', 'denied-r1']) {
			blocked(withRow(id, { effects: ['reserve'] }));
		}
	});

	it('requires the inclusive recursion boundary, first overflow and isolated dependency change', () => {
		blocked(withRow('update-r1', { depth: 1 }));
		blocked(withRow('limit-r1', { depth: 2 }));
		blocked(withRow('limit-r1', { depth: 4 }));
		blocked(withRow('limit-r1', { attempted: ['reserve'] }));
		blocked(withRow('dependency-r1', { dependencyRevision: 4 }));
		blocked(withRow('update-r1', { dependencyRevision: 3 }));
		blocked(withRow('failure-r1', { dependencyRevision: 5 }));
		blocked(withRow('limit-r1', { failedActionId: 'notify' }));
	});
});

describe('T17 review boundary', () => {
	it('rejects missing permission, wrong identities, cross-company evidence and expired grants', () => {
		blocked({ ...review(), role: 'reader' as T17Review['role'] });
		blocked({ ...review(), actorId: 'other' });
		blocked({ ...review(), companyId: 'company-b' });
		blocked(withGrant({ role: 'reader' as T17Grant['role'] }));
		blocked(withGrant({ ownerId: 'admin' }));
		blocked(withGrant({ expansionApproved: false }));
		blocked(withGrant({ revoked: true }));
		blocked(withGrant({ expiresOn: '2024-06-14' }));
		blocked(withGrant({ expiresOn: '2024-06-15' }));
		blocked(withGrant({ expiresOn: '2024-06-31' }));
		blocked({ ...review(), asOf: '2024-02-30' });
		blocked(review([{ ...rule(), companyId: 'company-b' }]));
		blocked(review([rule()], [{ ...evidence(), companyId: 'company-b' }]));
	});

	it('enforces frozen strata, population, stop counts and exact sample membership', () => {
		const [orders, returns] = review().grant.strata;
		blocked(withGrant({ strata: [orders, orders] }));
		blocked(withGrant({ strata: [{ ...orders, stopAfter: 0 }] }));
		blocked(withGrant({ strata: [{ ...orders, stopAfter: 2 }] }));
		blocked(withGrant({ strata: [{ ...orders, population: 0 }] }));
		blocked(withGrant({ strata: [returns] }));
		blocked(review([rule(), rule('r2')]));
		blocked(review([rule()], [evidence(), evidence('r2')]));
		blocked(review([rule(), rule()]));
		blocked(review([rule()], [evidence(), evidence()]));
		blocked(review([rule(), { ...rule('r2'), sourceId: rule().sourceId }], [evidence(), evidence('r2')]));
		blocked(review([], []));
	});

	it('requires fresh plan, source and per-rule receipts, including every distinct observation', () => {
		blocked({ ...review(), planRevision: 5 });
		blocked(withGrant({ t16ReceiptId: '' }));
		blocked(review([{ ...rule(), sourceReceiptId: '' }]));
		const item = evidence();
		const rows = item.observations;
		for (const patch of [
			{ revision: 2 }, { sourceReceiptId: 'old' }, { t16ReceiptId: 'old' }, { evidenceReceiptId: '' },
			{ observations: rows.slice(1) }, { observations: [...rows, rows[0]] },
			{ observations: [...rows.slice(0, 6), { ...rows[2], receiptId: 'another' }] }
		]) blocked(review([rule()], [{ ...item, ...patch }]));
		blocked(withRow('limit-r1', { receiptId: '' }));
		blocked(withRow('limit-r1', { receiptId: 'miss-r1' }));
		blocked(withRow('limit-r1', { receiptId: 'plan-a' }));
	});

	it('discards prior comparisons on a missing, replayed or non-independent decision', () => {
		const second = evidence('r2');
		const patches: readonly Partial<T17Evidence['decision']>[] = [
			{ role: 'reader' as 'original-team' }, { reviewerId: 'admin' }, { reviewerId: 'other' },
			{ receiptId: '' }, { receiptId: 'decision-r1' }, { evidenceReceiptId: 'batch-r1' },
			{ category: 'unsupported' as T17Category }
		];
		for (const patch of patches) {
			const decision = { ...second.decision, ...patch };
			blocked(review([rule(), rule('r2')], [evidence(), { ...second, decision }]));
		}
		blocked(review([rule()], [{ ...evidence(), decision: undefined } as unknown as T17Evidence]));
	});

	it('rejects malformed identifiers, duplicate actions and unexpected runtime values', () => {
		for (const id of ['', ' ', 'bad/id', 'bad\nid', 'x'.repeat(65)]) {
			blocked(review([rule(id)], [evidence(id)]));
			blocked(review([{ ...rule(), dependencyId: id }]));
			blocked(review([{ ...rule(), actionIds: ['reserve', id] }]));
		}
		blocked(review([{ ...rule(), actionIds: ['reserve'] }]));
		blocked(review([{ ...rule(), actionIds: ['reserve', 'reserve'] }]));
		blocked(withRow('create-r1', { trigger: 'delete' as T17Observation['trigger'] }));
		blocked(withRow('miss-r1', { access: 'other' as T17Observation['access'] }));
		blocked(withRow('update-r1', { outcome: 'other' as T17Observation['outcome'] }));
	});

	it('rejects non-finite inputs and unsafe counts or revisions', () => {
		for (const n of [NaN, Infinity, -Infinity]) {
			blocked(review([{ ...rule(), threshold: n }]));
			blocked(withRow('update-r1', { before: n }));
			blocked(withRow('miss-r1', { after: n }));
		}
		for (const n of [NaN, Infinity, -1, 1.5, Number.MAX_SAFE_INTEGER + 1]) {
			blocked(review([{ ...rule(), recursionLimit: n }]));
			blocked(withRow('miss-r1', { depth: n }));
			blocked(withRow('dependency-r1', { dependencyRevision: n }));
			blocked(withGrant({ strata: [{ ...review().grant.strata[0], population: n }] }));
			blocked(review([{ ...rule(), revision: n }], [{ ...evidence(), revision: n }]));
		}
	});

	it('returns a detached deeply frozen report and leaves the fixture writable', () => {
		const actions = ['reserve', 'label', 'notify'];
		const item = evidence();
		const observations = item.observations.map(row => ({ ...row, effects: [...row.effects] }));
		const decision = { ...item.decision };
		const input = review([{ ...rule(), actionIds: actions }], [{ ...item, observations, decision }]);
		const result = compared(input);
		expect(result).toEqual(compared(input));
		function checkFrozen(value: unknown): void {
			if (value === null || typeof value !== 'object') return;
			expect(Object.isFrozen(value)).toBe(true);
			for (const child of Object.values(value)) checkFrozen(child);
		}
		checkFrozen(result);
		expect(Object.isFrozen(input.grant.strata[0].rules[0])).toBe(false);
		actions.reverse();
		observations[0].effects.pop();
		decision.reviewerId = 'changed';
		expect(result).toEqual(compared(review()));
	});
});
