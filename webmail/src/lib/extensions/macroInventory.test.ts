import { describe, expect, it, vi } from 'vitest';
import {
	buildMacroInventory, summarizeMacroInventory, type MacroReview, type MacroSample
} from './macroInventory';

// Synthetic descriptions only. All actions below are proposed replacements.
const sample: MacroSample = {
	id: 'totals', name: 'Monthly totals', kind: 'vba-module', version: '1.2',
	host: 'Excel', hostVersion: '16.0.10', invocation: 'Manual: Totals.Main',
	events: [], inputs: ['Amount column'], results: ['Total'], permissions: [],
	externalDependencies: [], sideEffects: [], capabilities: ['sum', 'round']
};

function review(expected: MacroSample, changes: Partial<MacroReview> = {}): MacroReview {
	return {
		expected, scope: 'Synthetic monthly report', evidence: 'fixture-01', approval: 'approved',
		mappings: [
			{ capability: 'sum', nativeAction: 'Sum column' },
			{ capability: 'round', nativeAction: 'Round total' }
		],
		...changes
	};
}

describe('static legacy automation inventory', () => {
	it('preserves each family and all declared behavior without inferring support from presence', () => {
		const kinds = [
			'macro', 'vba', 'vba-module', 'xlm', 'office-script', 'com', 'vsto', 'office-js', 'connector', 'workflow'
		] as const;
		const samples = kinds.map(kind => ({ ...sample, id: kind, kind }));
		const entries = buildMacroInventory(samples);
		expect(entries.map(entry => entry.sample)).toEqual(samples);
		for (const entry of entries) {
			expect(entry).toMatchObject({
				classification: 'NeedsApproval', nativeRebuild: 'pending', originalRetention: 'retain-inert',
				originalCompatibility: 'unverified', review: null, unknownCapabilities: ['sum', 'round']
			});
			expect(entry.gaps).toContain('missing-review');
		}
	});

	it('matches by ID, keeps sample order and separates native candidates from original compatibility', () => {
		const blocked = { ...sample, id: 'legacy', kind: 'xlm' } as const;
		const unsupported = { ...sample, id: 'desktop', kind: 'com' } as const;
		const pending = { ...sample, id: 'pending', kind: 'office-js' } as const;
		const samples = [sample, blocked, unsupported, pending];
		const reviews = [
			review(unsupported, { mappings: [
				{ capability: 'sum', nativeAction: 'Sum column' }, { capability: 'round', nativeAction: null }
			] }),
			review(pending, { approval: 'pending' }),
			review(blocked, { approval: 'denied', evidence: null, mappings: [] }),
			review(sample)
		];
		const entries = buildMacroInventory(samples, reviews);
		expect(entries).toEqual(buildMacroInventory(samples, [...reviews].reverse()));
		expect(entries.map(entry => [entry.classification, entry.nativeRebuild])).toEqual([
			['NativeEquivalent', 'candidate'], ['Blocked', 'blocked'],
			['Unsupported', 'unsupported'], ['NeedsApproval', 'pending']
		]);
		expect(entries[0]).toMatchObject({
			originalRetention: 'retain-inert', originalCompatibility: 'unverified', gaps: [], review: review(sample)
		});
		expect(entries[1].gaps).toContain('missing-evidence');
		expect(entries[2].unknownCapabilities).toEqual([]);
		expect(entries[3].gaps).toContain('missing-approval');
	});

	it('keeps missing approval, evidence and individual unknown capabilities visible', () => {
		const { expected, scope, mappings } = review(sample);
		for (const input of [{ expected, scope, mappings }, review(sample, { approval: null, evidence: null })]) {
			expect(buildMacroInventory([sample], [input])[0]).toMatchObject({
				classification: 'NeedsApproval', gaps: ['missing-evidence', 'missing-approval']
			});
		}
		const partial = review(sample, { mappings: [{ capability: 'sum', nativeAction: null }] });
		expect(buildMacroInventory([sample], [partial])[0]).toMatchObject({
			classification: 'NeedsApproval', gaps: ['unknown-capabilities'], unknownCapabilities: ['round']
		});
	});

	it('does not promote an unidentified engine, incomplete host or empty capability set', () => {
		const incomplete = {
			...sample, kind: 'macro', version: null, host: null, hostVersion: null, capabilities: []
		} as const;
		expect(buildMacroInventory([incomplete], [review(incomplete, { mappings: [] })])[0]).toMatchObject({
			classification: 'NeedsApproval', gaps: ['unknown-engine', 'incomplete-version-or-host', 'missing-capabilities']
		});
	});

	it('reports expected and actual values and invalidates stale mappings on version or behavior changes', () => {
		const actual = {
			...sample, host: 'Word', hostVersion: '16.0.11', version: '1.3', events: ['Open'],
			inputs: ['Table'], capabilities: ['round', 'sum']
		};
		expect(buildMacroInventory([actual], [review(sample)])[0]).toMatchObject({
			sample: actual, review: { expected: sample, scope: 'Synthetic monthly report', evidence: 'fixture-01' },
			differences: ['version', 'host', 'hostVersion', 'events', 'inputs', 'capabilities'],
			classification: 'NeedsApproval', unknownCapabilities: ['round', 'sum']
		});
	});

	for (const key of ['events', 'permissions', 'externalDependencies', 'sideEffects'] as const) {
		it('requires separate review for declared ' + key, () => {
			const risky = { ...sample, kind: 'connector', [key]: ['External delivery'] } as const;
			expect(buildMacroInventory([risky], [review(risky)])[0]).toMatchObject({
				classification: 'NeedsApproval', risks: [key], gaps: []
			});
		});
	}

	it('rejects ambiguous identities, mappings and undeclared capabilities', () => {
		const approved = review(sample);
		expect(() => buildMacroInventory([sample, sample])).toThrow(TypeError);
		expect(() => buildMacroInventory([sample], [approved, approved])).toThrow(TypeError);
		for (const mappings of [
			[...approved.mappings, ...approved.mappings], [{ capability: 'send', nativeAction: null }]
		]) {
			expect(() => buildMacroInventory([sample], [review(sample, { mappings })])).toThrow(TypeError);
		}
	});

	it('rejects malformed metadata and accessors without calling supplied code', () => {
		const callback = vi.fn(() => 'unexpected');
		const getter = Object.defineProperty({ ...sample }, 'invocation', { get: callback });
		const inputs = Object.defineProperty(['amount'], '0', { get: callback });
		for (const bad of [
			getter, { ...sample, inputs }, { ...sample, execute: callback },
			{ ...sample, version: ' ' }, { ...sample, name: 'total\u0000s' },
			{ ...sample, permissions: ['read\nwrite'] }, { ...sample, results: ['sum\u0085'] }
		]) {
			expect(() => buildMacroInventory([bad])).toThrow(TypeError);
		}
		expect(callback).not.toHaveBeenCalled();
	});

	it('freezes independent snapshots of both samples and reviews', () => {
		const inputs = ['column'];
		const source = { ...sample, inputs };
		const action = { capability: 'sum', nativeAction: 'Sum' };
		const entries = buildMacroInventory([source], [review(source, { mappings: [action] })]);
		inputs.push('later');
		action.nativeAction = 'Changed';
		const [entry] = entries;
		expect(entry.sample.inputs).toEqual(['column']);
		expect(entry.review?.expected.inputs).toEqual(['column']);
		expect(entry.review?.mappings[0].nativeAction).toBe('Sum');
		for (const value of [
			entries, entry, entry.sample, entry.sample.inputs, entry.review, entry.review?.expected,
			entry.review?.mappings, entry.review?.mappings[0], entry.differences, entry.gaps, entry.risks, entry.unknownCapabilities
		]) expect(Object.isFrozen(value)).toBe(true);
	});

	it('summarizes counts and limits in all three languages without echoing metadata', () => {
		const entries = buildMacroInventory([sample, { ...sample, id: 'other' }], [review(sample)]);
		for (const [locale, candidate, pending, disclaimer] of [
			['en', 'Native rebuild candidates', 'Review required', 'Nothing executed or migrated'],
			['zh', '原生重建候选', '待核或待审批', '未执行或迁移任何内容'],
			['de', 'Kandidaten für native Umsetzung', 'Prüfung erforderlich', 'Nichts ausgeführt oder migriert']
		] as const) {
			const summary = summarizeMacroInventory(entries, locale);
			expect(summary).toContain(candidate + ' 1');
			expect(summary).toContain(pending + ' 1');
			expect(summary).toContain(disclaimer);
			expect(summary).not.toContain(sample.name);
			expect(summarizeMacroInventory([], locale)).toContain(candidate + ' 0');
		}
	});
});
