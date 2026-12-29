import { describe, expect, it } from 'vitest';
import {
	confirmRuleHealthAction,
	diagnoseRuleHealth,
	type RuleHealthFinding,
	type RuleHealthRule,
	type RuleHealthSnapshot
} from './ruleHealthDiagnostics';

const scope = Object.freeze({ tenantId: 'tenant', userId: 'user', mailboxId: 'primary' });
const deadHistory = Object.freeze({ enabledDays: 60, matches: 0 });

function rule(id: number, overrides: Partial<RuleHealthRule> = {}): RuleHealthRule {
	return Object.freeze({
		scope, id, priority: id, enabled: true, stopProcessing: false,
		matchClasses: ['list'], ...overrides
	});
}

function snapshot(...rules: RuleHealthRule[]): RuleHealthSnapshot {
	return Object.freeze({
		scope, revision: 'v1', diagnosticsEnabled: true, rules: Object.freeze(rules)
	});
}

function soleFinding(input: RuleHealthSnapshot): RuleHealthFinding {
	const findings = diagnoseRuleHealth(input);
	const [finding] = findings;
	if (!finding || findings.length !== 1) throw new Error('Expected exactly one finding');
	return finding;
}

describe('rule health evidence', () => {
	it('defaults off and rejects ambiguous identities', () => {
		const dead = rule(1, { history: deadHistory });
		const input = snapshot(dead);
		expect(diagnoseRuleHealth({ scope, revision: 'v1', rules: [dead] })).toEqual([]);
		expect(diagnoseRuleHealth({ ...input, diagnosticsEnabled: false })).toEqual([]);
		expect(diagnoseRuleHealth({ ...input, revision: ' ' })).toEqual([]);
		expect(diagnoseRuleHealth(snapshot(dead, rule(1)))).toEqual([]);
		expect(diagnoseRuleHealth(snapshot(rule(0, { history: deadHistory })))).toEqual([]);
	});

	it('requires both three deduplicated rescues and an unrounded ten percent', () => {
		const input = snapshot(
			rule(1, { attribution: { rescues: 2, matches: 2 } }),
			rule(2, { attribution: { rescues: 3, matches: 31 } }),
			rule(3, { attribution: { rescues: 3, matches: 30 } }),
			rule(4, { attribution: { rescues: 4, matches: 20 } })
		);
		expect(diagnoseRuleHealth(input)).toMatchObject([
			{ ruleId: 3, kind: 'high-regret', recommendations: ['narrow', 'exclude'] },
			{ ruleId: 4, kind: 'high-regret' }
		]);
	});

	it('ignores invalid counts, contradictory zeros and disabled rules', () => {
		expect(diagnoseRuleHealth(snapshot(
			rule(1, { attribution: { rescues: 3, matches: 0 } }),
			rule(2, { attribution: { rescues: 4, matches: 3 } }),
			rule(3, { attribution: { rescues: 3.5, matches: 10 } }),
			rule(4, { history: deadHistory, attribution: { rescues: 0, matches: 1 } }),
			rule(5, { history: { enabledDays: Infinity, matches: 0 } }),
			rule(6, { enabled: false, history: deadHistory }),
			rule(7, { enabled: false, attribution: { rescues: 3, matches: 3 } })
		))).toEqual([]);
	});

	it('requires full zero-match history from at least 60 continuous enabled days', () => {
		const input = snapshot(
			rule(1, { history: { enabledDays: 59, matches: 0 } }),
			rule(2, { history: deadHistory }),
			rule(3, { history: { enabledDays: 61, matches: 1 } }),
			rule(4, { attribution: { rescues: 0, matches: 0 } })
		);
		expect(soleFinding(input)).toMatchObject({
			ruleId: 2, kind: 'dead', recommendations: ['disable', 'delete']
		});
	});
});

describe('synthetic delivery order', () => {
	it('rejects non-boolean delivery flags before reporting or confirming a shadow', () => {
		const stop = rule(1, { stopProcessing: true });
		const next = rule(2);
		const finding = soleFinding(snapshot(stop, next));
		for (const flag of ['enabled', 'stopProcessing'] as const) {
			const malformed = { ...stop, [flag]: 'false' };
			const input = snapshot(malformed, next);
			expect(diagnoseRuleHealth(input)).toEqual([]);
			expect(diagnoseRuleHealth(input, 'review')).toEqual([]);
			expect(confirmRuleHealthAction(input, { finding, action: 'merge', confirmed: true })).toBeNull();
		}
	});

	it('uses ascending priority and ID, skips disabled stops and preserves input order', () => {
		const input = snapshot(
			rule(2, { priority: 10 }),
			rule(3, { priority: 1, enabled: false, stopProcessing: true }),
			rule(1, { priority: 10, stopProcessing: true }),
			rule(4, { priority: 2 })
		);
		expect(soleFinding(input)).toMatchObject({
			ruleId: 2, kind: 'shadowed', relatedRuleIds: [1], recommendations: ['reorder', 'merge']
		});
		expect(input.rules.map(item => item.id)).toEqual([2, 3, 1, 4]);
	});

	it('keeps a tied stop effective for delivery but ineligible for review and confirmation', () => {
		const input = snapshot(
			rule(3, { priority: 10, matchClasses: ['list', 'direct'], reentersRuleId: 3 }),
			rule(2, { priority: 10, matchClasses: ['direct'], stopProcessing: true }),
			rule(1, { priority: 5, stopProcessing: true })
		);
		const finding = soleFinding(input);
		expect(finding).toMatchObject({ kind: 'shadowed', ruleId: 3, relatedRuleIds: [1, 2] });
		expect(diagnoseRuleHealth(input, 'review')).toEqual([]);
		for (const action of ['reorder', 'merge', 'dismiss'] as const) {
			expect(confirmRuleHealthAction(input, { finding, action, confirmed: true })).toBeNull();
		}
	});

	it('keeps partial matches reachable and combines earlier stops only for full coverage', () => {
		const input = snapshot(
			rule(1, { stopProcessing: true, locationKey: 'archive' }),
			rule(2, { matchClasses: ['list', 'direct'], stopProcessing: true, locationKey: 'trash' }),
			rule(3, { matchClasses: ['list', 'direct'], locationKey: 'inbox', reentersRuleId: 3 }),
			rule(4, { matchClasses: [] }),
			rule(5, { matchClasses: ['list', 'other'] })
		);
		expect(soleFinding(input)).toMatchObject({
			ruleId: 3, kind: 'shadowed', relatedRuleIds: [1, 2]
		});
	});

	it('flags only differing location writes on a shared reachable class', () => {
		const input = snapshot(
			rule(1, { locationKey: 'archive' }),
			rule(2, { locationKey: 'archive' }),
			rule(3, { locationKey: 'trash', matchClasses: ['direct'] }),
			rule(4),
			rule(5, { locationKey: 'inbox', stopProcessing: true })
		);
		expect(soleFinding(input)).toMatchObject({
			ruleId: 5, kind: 'conflicting', relatedRuleIds: [2], recommendations: ['reorder', 'merge']
		});
	});

	it('finds self and indirect cycles while excluding incoming paths and broken transitions', () => {
		const input = snapshot(
			rule(1, { reentersRuleId: 2 }),
			rule(2, { reentersRuleId: 3 }),
			rule(3, { reentersRuleId: 2 }),
			rule(4, { reentersRuleId: 4 }),
			rule(5, { reentersRuleId: 6 }),
			rule(6, { reentersRuleId: 5, enabled: false }),
			rule(7, { reentersRuleId: 8 })
		);
		expect(diagnoseRuleHealth(input)).toMatchObject([
			{ ruleId: 2, kind: 'looping', relatedRuleIds: [3] },
			{ ruleId: 3, kind: 'looping', relatedRuleIds: [2] },
			{ ruleId: 4, kind: 'looping', relatedRuleIds: [4], recommendations: ['narrow', 'disable'] }
		]);
	});
});

describe('review and dismissal', () => {
	it('requires explicit current confirmation and never applies the selected cleanup', () => {
		const input = snapshot(rule(1, { history: deadHistory }));
		const finding = soleFinding(input);
		const selection = { finding, action: 'delete', confirmed: true } as const;
		expect(confirmRuleHealthAction(input, { ...selection, confirmed: false })).toBeNull();
		expect(confirmRuleHealthAction(input, { ...selection, action: 'merge' })).toBeNull();
		expect(confirmRuleHealthAction({ ...input, revision: 'v2' }, selection)).toBeNull();
		expect(confirmRuleHealthAction({ ...input, diagnosticsEnabled: false }, selection)).toBeNull();
		expect(confirmRuleHealthAction(snapshot(rule(1)), selection)).toBeNull();
		const intent = confirmRuleHealthAction(input, selection);
		if (intent?.action !== 'delete') throw new Error('Expected a delete intent');
		expect(intent.finding).toEqual(finding);
		expect(soleFinding(input)).toEqual(finding);
		for (const value of [diagnoseRuleHealth(input), intent, intent.finding, intent.finding.scope,
			intent.finding.recommendations, intent.finding.relatedRuleIds]) {
			expect(Object.isFrozen(value)).toBe(true);
		}
	});

	it.each([
		{ kind: 'shadowed', stopProcessing: true },
		{ kind: 'conflicting', stopProcessing: false }
	])('confirms a $kind merge across match class order changes', ({ kind, stopProcessing }) => {
		const list = rule(2, {
			stopProcessing, locationKey: 'archive', matchClasses: Object.freeze(['list'])
		});
		const direct = rule(10, {
			stopProcessing, locationKey: 'archive', matchClasses: Object.freeze(['direct'])
		});
		const input = (...classes: readonly string[]) => snapshot(
			list, direct, rule(11, { locationKey: 'inbox', matchClasses: Object.freeze(classes) })
		);
		const finding = soleFinding(input('direct', 'list'));
		expect(finding).toMatchObject({ kind, ruleId: 11, relatedRuleIds: [2, 10] });
		expect(Object.isFrozen(finding.relatedRuleIds)).toBe(true);
		expect(confirmRuleHealthAction(input('list', 'direct'), {
			finding, action: 'merge', confirmed: true
		})).toEqual({ action: 'merge', finding });
	});

	it('rejects a merge when the reviewed blocking rule no longer matches', () => {
		const input = snapshot(rule(1, { stopProcessing: true }), rule(3));
		const finding = soleFinding(input);
		const changed = snapshot(rule(2, { stopProcessing: true }), rule(3));
		expect(confirmRuleHealthAction(changed, { finding, action: 'merge', confirmed: true })).toBeNull();
	});

	it('dismisses all findings for one scoped rule across revisions without changing delivery reachability', () => {
		const first = rule(1, { history: deadHistory, stopProcessing: true, reentersRuleId: 1 });
		const input = snapshot(first, rule(2, { history: deadHistory }));
		const findings = diagnoseRuleHealth(input);
		expect(findings.filter(item => item.ruleId === 1).map(item => item.kind)).toEqual(['dead', 'looping']);
		const finding = findings.find(item => item.ruleId === 1 && item.kind === 'dead');
		if (!finding) throw new Error('Expected a dead rule');
		const intent = confirmRuleHealthAction(input, { finding, action: 'dismiss', confirmed: true });
		if (intent?.action !== 'dismiss') throw new Error('Expected a dismissal');
		expect(intent.dismissal).toStrictEqual({ scope, ruleId: 1 });
		expect(Object.isFrozen(intent.dismissal)).toBe(true);
		const restored = { ...input, revision: 'v2', dismissals: [intent.dismissal] };
		expect(diagnoseRuleHealth(restored)).toMatchObject([
			{ ruleId: 2, kind: 'dead' },
			{ ruleId: 2, kind: 'shadowed', relatedRuleIds: [1] }
		]);
		expect(confirmRuleHealthAction({ ...input, dismissals: [intent.dismissal] },
			{ finding, action: 'disable', confirmed: true })).toBeNull();
	});

	it('isolates rules, relationships, dismissals and confirmation by tenant, user and mailbox', () => {
		const local = rule(2, { history: deadHistory, reentersRuleId: 1 });
		const finding = soleFinding(snapshot(local));
		for (const foreign of [
			{ ...scope, tenantId: 'another' }, { ...scope, userId: 'another' },
			{ ...scope, mailboxId: 'another' }
		]) {
			const input = snapshot(
				rule(1, { scope: foreign, stopProcessing: true, reentersRuleId: 2 }),
				rule(2, { scope: foreign, history: deadHistory }), local
			);
			expect(soleFinding({
				...input, dismissals: [{ scope: foreign, ruleId: 2 }]
			})).toEqual(finding);
			expect(confirmRuleHealthAction(input, {
				finding: { ...finding, scope: foreign }, action: 'delete', confirmed: true
			})).toBeNull();
		}
	});
});
