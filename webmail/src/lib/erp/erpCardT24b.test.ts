import { describe, expect, it } from 'vitest';
import { modelErpCardT24b, type ErpCardT24bInput } from './erpCardT24b';

const posture = { enabled: false, g0Status: 'no-go', liveVerification: 'pending' } as const;
const scope = {
	companyId: 'company-a', sourceCommit: 'commit-a', evidenceScopeId: 'inventory-a', revision: 3
} as const;
const curator = { actorId: 'curator-a', role: 'capability-curator' } as const;
const base = {
	...scope, ...curator, hostBuild: 'build-a', installation: 'installed',
	frozenOn: '2024-06-14', executedOn: '2024-06-15'
} as const;
const grant = {
	...curator, companyId: scope.companyId, validFrom: '2024-06-01',
	expiresOn: '2024-07-01', revoked: false
} as const;
const approval = {
	...scope, g1: 'G1-GO', t23ReceiptId: 'receipt-t23',
	g2: 'G2-scope', fullInventoryReceiptId: 'receipt-scope'
} as const;
const unit = { testKey: 'post', assertionKeys: ['balance', 'rounding'] } as const;
const excluded = {
	sourceKey: 'source-a', ownerAddon: 'ledger', contributingAddons: ['tax', 'sales'],
	stableAnchor: 'ledger.post', scope: 'excluded', exclusionBasis: 'fixture-only', tests: [unit]
} as const;
const included = {
	sourceKey: 'source-b', ownerAddon: 'billing', contributingAddons: [],
	stableAnchor: 'billing.post', scope: 'included', exclusionBasis: null,
	tests: [{ testKey: 'post', assertionKeys: ['balance'] }, { testKey: 'draft', assertionKeys: [] }]
} as const;
const testMapping = {
	sourceKey: excluded.sourceKey, testKey: unit.testKey, assertionKey: null,
	purpose: 'support', destinationKey: 'posting', receiptId: 'receipt-unit', unresolvedReason: null
} as const;
const assertion = {
	...testMapping, assertionKey: 'balance', purpose: 'counterexample', receiptId: 'receipt-balance'
} as const;
const pending = {
	...assertion, assertionKey: 'rounding', purpose: 'unresolved', destinationKey: null,
	unresolvedReason: 'needs-review', receiptId: 'receipt-rounding'
} as const;
const fixture = {
	synthetic: true, base, grant, approval, sources: [excluded, included],
	mappings: { ...scope, entries: [pending, assertion, testMapping] }
} as const satisfies ErpCardT24bInput;

function simulate(input: ErpCardT24bInput = fixture) {
	const result = modelErpCardT24b(input);
	expect(result).toMatchObject(posture);
	if (result.status !== 'simulated') throw new Error(result.reason);
	return result;
}

type BlockReason = Extract<ReturnType<typeof modelErpCardT24b>, { status: 'blocked' }>['reason'];

// Deliberately supply malformed runtime values at the boundary.
function expectBlocked(reason: BlockReason, overrides: Readonly<Record<string, unknown>>) {
	const result = modelErpCardT24b({ ...fixture, ...overrides } as ErpCardT24bInput);
	expect(result).toStrictEqual({ ...posture, status: 'blocked', reason });
	expect(Object.isFrozen(result)).toBe(true);
}

describe('T24.AC1.b — evidence from excluded sources', () => {
	it('links both uses back to the original exclusion, addons and anchor without widening scope', () => {
		const result = simulate();
		expect(result.base).toEqual(base);
		expect(result.t23ReceiptId).toBe(approval.t23ReceiptId);
		expect(result.fullInventoryReceiptId).toBe(approval.fullInventoryReceiptId);
		const uses = result.rows.filter(row => row.decision?.destinationKey === 'posting');
		expect(uses).toMatchObject([
			{ sourceKey: 'source-a', testKey: 'post', assertionKey: null, status: 'mapped',
				decision: { purpose: 'support', receiptId: 'receipt-unit' } },
			{ sourceKey: 'source-a', testKey: 'post', assertionKey: 'balance', status: 'mapped',
				decision: { purpose: 'counterexample', receiptId: 'receipt-balance' } }
		]);
		for (const use of uses) {
			expect(result.sources.find(source => source.sourceKey === use.sourceKey)).toEqual({
				sourceKey: 'source-a', ownerAddon: 'ledger', contributingAddons: ['tax', 'sales'],
				stableAnchor: 'ledger.post', scope: 'excluded', exclusionBasis: 'fixture-only'
			});
		}
	});

	it('detaches frozen output at every depth and leaves caller data mutable', () => {
		const input = structuredClone(fixture);
		const result = simulate(input);
		function checkFrozen(value: unknown, frozen: boolean) {
			if (value === null || typeof value !== 'object') return;
			expect(Object.isFrozen(value)).toBe(frozen);
			for (const child of Object.values(value)) checkFrozen(child, frozen);
		}
		checkFrozen(result, true);
		checkFrozen(input, false);
		expect(input).toEqual(fixture);
		Object.assign(input.sources[0].contributingAddons, { 0: 'changed' });
		Object.assign(input.mappings.entries[1], { destinationKey: 'changed' });
		Object.assign(input.base, { hostBuild: 'changed' });
		expect(result).toEqual(simulate());
	});
});

describe('T24.AC3 — reconcile individual tests and assertions', () => {
	it('keeps declared gaps, like-named items in another source and tests without assertions', () => {
		const { rows } = simulate();
		expect(rows).toHaveLength(6);
		expect(rows.filter(row => row.status === 'unresolved')).toMatchObject([
			{ sourceKey: 'source-a', testKey: 'post', assertionKey: 'rounding',
				gap: 'declared-unresolved', decision: { unresolvedReason: 'needs-review' } },
			{ sourceKey: 'source-b', testKey: 'post', assertionKey: null, gap: 'missing-mapping' },
			{ sourceKey: 'source-b', testKey: 'post', assertionKey: 'balance', gap: 'missing-mapping' },
			{ sourceKey: 'source-b', testKey: 'draft', assertionKey: null, gap: 'missing-mapping' }
		]);
	});

	it('preserves both sides when equal counts hide a substituted assertion', () => {
		const extra = { ...assertion, assertionKey: 'total' };
		const result = simulate({
			...fixture, sources: [excluded], mappings: { ...scope, entries: [testMapping, pending, extra] }
		});
		expect(result.rows).toHaveLength(4);
		expect(result.rows.filter(row => row.status === 'mapped')).toHaveLength(1);
		expect(result.rows[1]).toEqual({
			sourceKey: 'source-a', testKey: 'post', assertionKey: 'balance',
			status: 'unresolved', gap: 'missing-mapping', decision: null
		});
		expect(result.rows[3]).toMatchObject({
			sourceKey: 'source-a', testKey: 'post', assertionKey: 'total', status: 'unresolved',
			gap: 'unknown-assertion', decision: { receiptId: 'receipt-balance', destinationKey: 'posting' }
		});
	});

	it('keeps orphan references visible without inventing sources or mapping the parent test', () => {
		const entries = [
			assertion, { ...assertion, sourceKey: 'absent', receiptId: 'receipt-source' },
			{ ...assertion, testKey: 'absent', receiptId: 'receipt-test' }
		];
		const result = simulate({ ...fixture, mappings: { ...scope, entries } });
		expect(result.sources).toHaveLength(2);
		expect(result.rows[0]).toMatchObject({ assertionKey: null, gap: 'missing-mapping' });
		expect(result.rows.filter(row => row.status === 'mapped')).toMatchObject([
			{ sourceKey: 'source-a', testKey: 'post', assertionKey: 'balance' }
		]);
		expect(result.rows.slice(-2)).toMatchObject([
			{ sourceKey: 'absent', assertionKey: 'balance', gap: 'unknown-source', status: 'unresolved' },
			{ testKey: 'absent', assertionKey: 'balance', gap: 'unknown-test', status: 'unresolved' }
		]);
	});
});

describe('T24.b — reject invalid fixtures without partial evidence', () => {
	it('requires a synthetic, dated installation snapshot and curator role', () => {
		expectBlocked('base', { synthetic: false });
		for (const change of [
			{ actorId: '' }, { companyId: ' ' }, { role: 'admin' }, { sourceCommit: 'bad/key' },
			{ installation: 'unknown' }, { frozenOn: '2024-06-16' }, { executedOn: '2024-02-30' }
		]) expectBlocked('base', { base: { ...base, ...change } });
	});

	it.each([NaN, Infinity, -Infinity, 0, -1, 1.5, Number.MAX_SAFE_INTEGER + 1])(
		'rejects revision %s even if all inputs agree', revision => {
			expectBlocked('base', {
				base: { ...base, revision }, approval: { ...approval, revision },
				mappings: { ...fixture.mappings, revision }
			});
		}
	);

	it('requires the same curator and company with an active grant at execution', () => {
		for (const change of [
			{ role: 'viewer' }, { actorId: 'curator-b' }, { companyId: 'company-b' }, { revoked: true },
			{ revoked: undefined }, { validFrom: '2024-06-16' }, { expiresOn: '2024-06-15' },
			{ expiresOn: '2024-06-14' }, { expiresOn: '2024-06-31' }
		]) expectBlocked('grant', { grant: { ...grant, ...change } });
	});

	it('requires distinct T23 and full inventory receipts and both explicit decisions', () => {
		expectBlocked('approval', { approval: null });
		for (const change of [
			{ g1: 'pending' }, { g2: 'G2-GO' }, { t23ReceiptId: undefined },
			{ fullInventoryReceiptId: '' }, { fullInventoryReceiptId: approval.t23ReceiptId }
		]) expectBlocked('approval', { approval: { ...approval, ...change } });
	});

	it('binds approval and mappings to the same company, version, scope and revision', () => {
		for (const change of [
			{ companyId: 'company-b' }, { sourceCommit: 'commit-b' },
			{ evidenceScopeId: 'inventory-b' }, { revision: 2 }
		]) {
			expectBlocked('approval', { approval: { ...approval, ...change } });
			expectBlocked('mapping-scope', { mappings: { ...fixture.mappings, ...change } });
		}
	});

	it('rejects duplicate inventory keys, invalid identifiers and contradictory exclusions', () => {
		expectBlocked('inventory', { sources: [] });
		expectBlocked('inventory', { sources: [excluded, { ...included, sourceKey: excluded.sourceKey }] });
		for (const change of [
			{ sourceKey: 'bad key' }, { stableAnchor: '' }, { ownerAddon: 'bad\nname' },
			{ contributingAddons: ['tax', 'tax'] }, { scope: 'unknown' }, { scope: 'included' },
			{ exclusionBasis: null }, { tests: [unit, unit] }, { tests: [{ ...unit, testKey: '' }] },
			{ tests: [{ ...unit, assertionKeys: ['balance', 'balance'] }] },
			{ tests: [{ ...unit, assertionKeys: [null] }] }
		]) expectBlocked('inventory', { sources: [{ ...excluded, ...change }] });
	});

	it('rejects duplicate or contradictory decisions even for dangling keys', () => {
		const extra = { ...assertion, assertionKey: 'extra' };
		for (const entries of [
			[assertion, assertion], [extra, extra], [testMapping, { ...testMapping, destinationKey: 'other' }],
			[assertion, { ...pending, assertionKey: assertion.assertionKey }]
		]) expectBlocked('mapping', { mappings: { ...scope, entries } });
	});

	it('rejects invalid references, missing receipts, unknown uses and inconsistent payloads', () => {
		for (const entry of [
			{ ...assertion, assertionKey: '' }, { ...assertion, testKey: 'bad/key' },
			{ ...assertion, receiptId: undefined }, { ...assertion, purpose: 'verified' },
			{ ...assertion, destinationKey: null }, { ...assertion, unresolvedReason: 'conflict' },
			{ ...pending, destinationKey: 'posting' }, { ...pending, unresolvedReason: null }
		]) expectBlocked('mapping', { mappings: { ...scope, entries: [testMapping, entry] } });
	});
});
