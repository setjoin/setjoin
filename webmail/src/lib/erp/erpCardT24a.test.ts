import { describe, expect, it } from 'vitest';
import {
	erpCardT24a, reconcileT24a,
	type T24aBase, type T24aDefinition, type T24aFinding, type T24aInput, type T24aSource
} from './erpCardT24a';

function source<T>(index: number, behaviors: readonly T[]): T24aSource<T> {
	const excluded = index >= 638;
	return {
		sourceKey: `src-${index}`, ownerAddon: 'orders', anchor: `unit-${index}`,
		disposition: excluded ? 'excluded' : 'in-scope',
		exclusionBasis: excluded ? `Training fixture ${index}` : null,
		behaviors: excluded ? [] : behaviors
	};
}

function fixture() {
	const base: T24aBase = {
		companyId: 'company-a', sourceCommit: 'commit-a', hostBuild: 'build-a',
		installation: 'installed', evidenceScopeId: 'scope-a', revision: 7,
		frozenOn: '2024-06-10', executedOn: '2024-06-15'
	};
	const sources = Array.from({ length: 674 }, (_, i) => source<T24aDefinition>(i, i === 0 ? [
		{ contributorAddon: 'orders', anchor: '_reserve', kind: 'private-hook', signal: 'callback' },
		{ contributorAddon: 'stock', anchor: 'allocate', kind: 'indirect', signal: null }
	] : [
		{ contributorAddon: 'orders', anchor: 'confirm', kind: 'operation', signal: 'method' }
	]));
	const inventory = Array.from({ length: 674 }, (_, i) => source<T24aFinding>(i, i === 0 ? [
		{ contributorAddon: 'orders', anchor: '_reserve', signal: 'callback', supplement: null },
		{
			contributorAddon: 'stock', anchor: 'allocate', signal: null,
			supplement: { kind: 'indirect', receiptId: 'supplement-a' }
		}
	] : [
		{ contributorAddon: 'orders', anchor: 'confirm', signal: 'method', supplement: null }
	]));
	return {
		actor: { id: 'curator-a', role: 'capability-curator', companyId: 'company-a' },
		base,
		grant: {
			actorId: 'curator-a', approvedBy: 'original-plan-owner', decision: 'approved',
			validFrom: '2024-06-12', expiresOn: '2024-07-01', revoked: false,
			t23ReceiptId: 't23-a', g1GoReceiptId: 'g1-a', g2ScopeReceiptId: 'g2-a',
			base: { ...base },
			rules: [
				{ signal: 'callback', kind: 'private-hook' },
				{ signal: 'method', kind: 'operation' }
			],
			sources
		},
		inventory
	} satisfies T24aInput;
}

function blocked(input: T24aInput, difference: string) {
	const result = reconcileT24a(input);
	expect(result).toMatchObject({
		enabled: false, g0Status: 'no-go', liveVerification: 'pending',
		matched: false, rows: [], sourceCommit: null, revision: null
	});
	expect(result.differences).toContain(difference);
	expect(Object.isFrozen(result.differences)).toBe(true);
	expect(Object.isFrozen(result.rows)).toBe(true);
}

describe('ERP T24.a synthetic source inventory', () => {
	it('matches by stable keys without menu evidence and keeps execution on hold', () => {
		const input = fixture();
		input.inventory.reverse();
		const result = reconcileT24a(input);
		expect(result).toMatchObject({
			enabled: false, g0Status: 'no-go', liveVerification: 'pending',
			matched: true, differences: [], sourceCommit: 'commit-a', revision: 7
		});
		expect(result.rows.filter(row => row.disposition === 'in-scope')).toHaveLength(638);
		expect(result.rows.filter(row => row.disposition === 'excluded')).toHaveLength(36);
		expect(result.rows[0].exclusionBasis).toBe('Training fixture 673');
		expect(result.rows[673]).toEqual({
			sourceKey: 'src-0', ownerAddon: 'orders', anchor: 'unit-0',
			disposition: 'in-scope', exclusionBasis: null,
			behaviors: [
				{
					behaviorKey: 'src-0:orders:_reserve', kind: 'private-hook', signal: 'callback',
					contributorAddon: 'orders', anchor: '_reserve', supplementReceiptId: null
				},
				{
					behaviorKey: 'src-0:stock:allocate', kind: 'indirect', signal: null,
					contributorAddon: 'stock', anchor: 'allocate', supplementReceiptId: 'supplement-a'
				}
			]
		});
	});

	it('freezes detached output down to the traces and leaves caller objects alone', () => {
		const input = fixture();
		const before = structuredClone(input);
		const result = reconcileT24a(input);
		expect(input).toEqual(before);
		const row = result.rows[0];
		for (const value of [erpCardT24a, result, result.rows, row, row.behaviors,
			...row.behaviors, result.differences]) {
			expect(Object.isFrozen(value)).toBe(true);
		}
		const original = input.inventory[0];
		for (const value of [input, input.grant, input.grant.sources, input.inventory,
			original, original.behaviors, ...original.behaviors, original.behaviors[1].supplement]) {
			expect(Object.isFrozen(value)).toBe(false);
		}
		Object.assign(original.behaviors[0], { anchor: 'edited' });
		Object.assign(original.behaviors[1].supplement ?? {}, { receiptId: 'edited' });
		input.inventory.pop();
		expect(row.behaviors[0].anchor).toBe('_reserve');
		expect(row.behaviors[1].supplementReceiptId).toBe('supplement-a');
		expect(result.rows).toHaveLength(674);
	});

	it('rejects missing, revoked, expired, unauthorized or mismatched grants', () => {
		const input = fixture();
		const { actor, grant } = input;
		const deny = (change: Partial<T24aInput>) =>
			blocked({ ...input, ...change }, 'invalid-grant-or-base');
		deny({ grant: null });
		deny({ actor: { ...actor, id: 'curator-b' } });
		deny({ actor: { ...actor, companyId: 'company-b' } });
		deny({ actor: { ...actor, role: 'viewer' as typeof actor.role } });
		for (const change of [
			{ revoked: true }, { expiresOn: '2024-06-15' }, { validFrom: '2024-06-16' },
			{ expiresOn: '2024-06-31' }, { decision: 'pending' as typeof grant.decision },
			{ approvedBy: 'curator' as typeof grant.approvedBy }
		]) deny({ grant: { ...grant, ...change } });
	});

	it('pins the whole base and rejects invalid values even when echoed by the grant', () => {
		const input = fixture();
		for (const change of [
			{ revision: 6 }, { sourceCommit: 'commit-b' }, { hostBuild: 'build-b' },
			{ evidenceScopeId: 'scope-b' }, { frozenOn: '2024-06-09' }, { executedOn: '2024-06-14' }
		]) blocked({ ...input, base: { ...input.base, ...change } }, 'invalid-grant-or-base');
		for (const change of [
			...[NaN, Infinity, -Infinity, 0, 1.5, Number.MAX_SAFE_INTEGER + 1].map(revision => ({ revision })),
			{ frozenOn: '2024-06-16' }, { executedOn: '2024-02-30' }, { sourceCommit: ' ' },
			{ installation: 'unknown' as T24aBase['installation'] }
		]) {
			const base = { ...input.base, ...change };
			blocked({ ...input, base, grant: { ...input.grant, base } }, 'invalid-grant-or-base');
		}
	});

	it('requires distinct T23, G1-GO and G2-scope receipts and unambiguous rules', () => {
		const input = fixture();
		const { grant } = input;
		for (const change of [
			{ t23ReceiptId: '' }, { g1GoReceiptId: ' ' }, { g2ScopeReceiptId: '' },
			{ g1GoReceiptId: grant.t23ReceiptId }
		]) blocked({ ...input, grant: { ...grant, ...change } }, 'invalid-gate-receipts');
		blocked({ ...input, grant: { ...grant, rules: [] } }, 'missing-rules');
		for (const rule of [
			grant.rules[0], { ...grant.rules[1], signal: 'callback' },
			{ signal: 'other', kind: 'unknown' as T24aDefinition['kind'] }
		]) {
			blocked({ ...input, grant: { ...grant, rules: [...grant.rules, rule] } }, 'invalid-rule');
		}
	});

	it('counts both rosters independently even when the same entry is absent', () => {
		const input = fixture();
		const { inventory, grant } = input;
		inventory.pop();
		blocked(input, 'inventory:excluded-count:35');
		blocked(input, 'missing-source:src-673');
		grant.sources.pop();
		blocked(input, 'scope:excluded-count:35');
		inventory.shift();
		grant.sources.shift();
		blocked(input, 'scope:in-scope-count:637');
		blocked(input, 'inventory:in-scope-count:637');
	});

	it('rejects equal-count source replacements and swapped exclusions', () => {
		const input = fixture();
		const rows = input.inventory;
		const first = rows[1];
		rows[1] = { ...first, sourceKey: 'replacement' };
		blocked(input, 'missing-source:src-1');
		blocked(input, 'unexpected-source:replacement');
		rows[1] = { ...first, disposition: 'excluded', exclusionBasis: 'Training fixture 638', behaviors: [] };
		rows[638] = { ...rows[638], disposition: 'in-scope', exclusionBasis: null, behaviors: first.behaviors };
		blocked(input, 'changed-disposition:src-1');
		blocked(input, 'changed-disposition:src-638');
	});

	it('checks each reason, including blank, changed and contradictory exclusions', () => {
		const input = fixture();
		const rows = input.inventory;
		const excluded = rows[638];
		rows[638] = { ...excluded, exclusionBasis: 'Different reason' };
		blocked(input, 'changed-disposition:src-638');
		for (const exclusionBasis of [null, '', '   ']) {
			rows[638] = { ...excluded, exclusionBasis };
			blocked(input, 'inventory:invalid-exclusion:src-638');
		}
		rows[638] = { ...excluded, behaviors: rows[0].behaviors };
		blocked(input, 'inventory:invalid-exclusion:src-638');
	});

	it('rejects invalid identities, duplicate locations, unknown dispositions and ownership drift', () => {
		const input = fixture();
		const rows = input.inventory;
		const first = rows[0];
		for (const sourceKey of ['', ' src', 'src:other', 'src\nkey']) {
			rows[0] = { ...first, sourceKey };
			blocked(input, 'inventory:invalid-source');
		}
		rows[0] = { ...first, ownerAddon: 'stock' };
		blocked(input, 'changed-location:src-0');
		rows[0] = { ...first, sourceKey: rows[1].sourceKey };
		blocked(input, 'inventory:duplicate-source:src-1');
		rows[0] = { ...first, anchor: rows[1].anchor };
		blocked(input, 'inventory:duplicate-source:src-1');
		rows[0] = { ...first, disposition: 'unresolved' as typeof first.disposition };
		blocked(input, 'inventory:invalid-disposition:src-0');
		rows[0] = { ...first, exclusionBasis: 'Contradictory' };
		blocked(input, 'inventory:invalid-disposition:src-0');
	});

	it('lists missing no-menu contributions, duplicate anchors and unapproved signals', () => {
		const input = fixture();
		const rows = input.inventory;
		const [hook, indirect] = rows[0].behaviors;
		rows[0] = source(0, [indirect]);
		blocked(input, 'missing-private-hook:src-0:orders:_reserve');
		rows[0] = source(0, [hook]);
		blocked(input, 'missing-indirect:src-0:stock:allocate');
		rows[0] = source(0, [hook, indirect, hook]);
		blocked(input, 'inventory:duplicate-behavior:src-0:orders:_reserve');
		rows[0] = source(0, [hook, { ...indirect, contributorAddon: 'other' }]);
		blocked(input, 'unexpected-behavior:src-0:other:allocate');
		rows[0] = source(0, [{ ...hook, anchor: '' }, indirect]);
		blocked(input, 'inventory:invalid-contribution:src-0');
		rows[0] = source<T24aFinding>(0, [{ ...hook, signal: 'method', supplement: null }, indirect]);
		blocked(input, 'changed-behavior:src-0:orders:_reserve');
		rows[0] = source<T24aFinding>(0, [{ ...hook, signal: 'unknown', supplement: null }, indirect]);
		blocked(input, 'inventory:invalid-behavior:src-0:orders:_reserve');
	});

	it('keeps mechanical and supplemental evidence distinct and requires a fresh receipt', () => {
		const input = fixture();
		const rows = input.inventory;
		const [hook, indirect] = rows[0].behaviors;
		for (const receiptId of ['', ' ', input.grant.g1GoReceiptId]) {
			rows[0] = source<T24aFinding>(0, [hook, {
				...indirect, signal: null, supplement: { kind: 'indirect', receiptId }
			}]);
			blocked(input, 'inventory:invalid-behavior:src-0:stock:allocate');
		}
		const supplementalHook: T24aFinding = {
			...hook, signal: null, supplement: { kind: 'private-hook', receiptId: 'supplement-b' }
		};
		rows[0] = source(0, [supplementalHook, indirect]);
		blocked(input, 'changed-behavior:src-0:orders:_reserve');
		const mixed = { ...supplementalHook, signal: 'callback' } as unknown as T24aFinding;
		rows[0] = source(0, [mixed, indirect]);
		blocked(input, 'inventory:invalid-behavior:src-0:orders:_reserve');
		rows[0] = source<T24aFinding>(0, [hook, {
			...indirect, signal: null,
			supplement: { kind: 'unknown' as T24aDefinition['kind'], receiptId: 'supplement-a' }
		}]);
		blocked(input, 'inventory:invalid-behavior:src-0:stock:allocate');
	});
});
