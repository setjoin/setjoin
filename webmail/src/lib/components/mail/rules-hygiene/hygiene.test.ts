import { describe, expect, it } from 'vitest';
import { reviewInboxRules, type InboxRule, type InboxRuleSnapshot } from './hygiene';

const scope = { tenantId: 'tenant', userId: 'owner', mailboxId: 'inbox' };
const silentExternal = { external: true, silent: true };

function rule(id: number, overrides: Partial<InboxRule> = {}): InboxRule {
	return Object.freeze({
		scope, id, name: `Test ${id}`, priority: id, enabled: true, stopProcessing: false,
		matchClasses: ['updates'], forwards: [], ...overrides
	});
}

function snapshot(...rules: InboxRule[]): InboxRuleSnapshot {
	return { scope, revision: 'v1', diagnosticsEnabled: true, rules: Object.freeze(rules) };
}

describe('inbox rule preview', () => {
	it('requires opt-in, one mailbox, a revision and unambiguous rule IDs', () => {
		const first = rule(1, { forwards: [silentExternal] });
		const input = snapshot(first);
		const other = { ...scope, mailboxId: 'other' };
		expect(reviewInboxRules(null, input)).toBeNull();
		expect(reviewInboxRules(other, input)).toBeNull();
		expect(reviewInboxRules(scope, null)).toBeNull();
		expect(reviewInboxRules(scope, { ...input, diagnosticsEnabled: undefined })).toBeNull();
		expect(reviewInboxRules(scope, { ...input, revision: ' ' })).toBeNull();
		expect(reviewInboxRules(scope, snapshot(first, first))).toBeNull();
		expect(reviewInboxRules(scope, snapshot(first, rule(2, { scope: other })))).toBeNull();
	});

	it('compares only overlapping, reachable location changes in priority order', () => {
		const input = snapshot(
			rule(1, { priority: 20, locationKey: 'archive' }),
			rule(2, { priority: 10, locationKey: 'inbox' }),
			rule(3, { priority: 10, matchClasses: ['direct'], locationKey: 'trash' }),
			rule(4, { priority: 30, locationKey: 'archive' })
		);
		expect(reviewInboxRules(scope, input)?.findings).toEqual([
			{ kind: 'conflicting', ruleId: 1, relatedRuleIds: [2] }
		]);
		expect(input.rules.map(item => item.id)).toEqual([1, 2, 3, 4]);
	});

	it('requires complete coverage for shadowing and excludes unreachable loops', () => {
		const both = ['updates', 'direct'];
		const input = snapshot(
			rule(3, { matchClasses: both, reentersRuleId: 3 }),
			rule(2, { matchClasses: both, stopProcessing: true, priority: 1 }),
			rule(1, { stopProcessing: true })
		);
		expect(reviewInboxRules(scope, input)?.findings).toEqual([
			{ kind: 'shadowed', ruleId: 3, relatedRuleIds: [1, 2] }
		]);
	});

	it('identifies self and indirect cycles without flagging an incoming path or disabled link', () => {
		const input = snapshot(
			rule(1, { reentersRuleId: 2 }), rule(2, { reentersRuleId: 3 }),
			rule(3, { reentersRuleId: 2 }), rule(4, { reentersRuleId: 4 }),
			rule(5, { reentersRuleId: 6 }), rule(6, { reentersRuleId: 5, enabled: false })
		);
		expect(reviewInboxRules(scope, input)?.findings).toEqual([
			{ kind: 'looping', ruleId: 2, relatedRuleIds: [3] },
			{ kind: 'looping', ruleId: 3, relatedRuleIds: [2] },
			{ kind: 'looping', ruleId: 4, relatedRuleIds: [4] }
		]);
	});

	it('blocks once per enabled rule and only for a single destination with both flags', () => {
		const input = snapshot(
			rule(1, { forwards: [{ external: true, silent: false }, { external: false, silent: true }] }),
			rule(2, { forwards: [silentExternal], enabled: false }),
			rule(3, { forwards: [silentExternal, silentExternal] })
		);
		expect(reviewInboxRules(scope, input)).toMatchObject({
			enabled: 2, incomplete: false,
			findings: [{ kind: 'silent-external-forward', ruleId: 3, relatedRuleIds: [] }]
		});
	});

	it('retains the block even if a shadow warning is dismissed', () => {
		const input = snapshot(
			rule(1, { stopProcessing: true }),
			rule(2, { forwards: [silentExternal], history: { enabledDays: 90, matches: 0 } })
		);
		expect(reviewInboxRules(scope, input)?.findings.map(item => item.kind))
			.toEqual(['silent-external-forward', 'shadowed']);
		expect(reviewInboxRules(scope, {
			...input, dismissals: [{ scope, ruleId: 2 }]
		})?.findings).toEqual([{ kind: 'silent-external-forward', ruleId: 2, relatedRuleIds: [] }]);
	});

	it('rejects missing destination or match entries instead of reporting a clean rule', () => {
		const forwards = Array<InboxRule['forwards'][number]>(1);
		expect(reviewInboxRules(scope, snapshot(rule(1, { forwards })))).toBeNull();
		expect(reviewInboxRules(scope, snapshot(rule(1, { matchClasses: Array<string>(1) })))).toBeNull();
	});

	it('distinguishes missing evidence from a clean or empty snapshot', () => {
		expect(reviewInboxRules(scope, snapshot())).toMatchObject({ enabled: 0, findings: [] });
		expect(reviewInboxRules(scope, snapshot(rule(1)))).toMatchObject({ incomplete: false, findings: [] });
		for (const partial of [rule(1, { matchClasses: [] }), rule(1, { reentersRuleId: 2 })]) {
			expect(reviewInboxRules(scope, snapshot(partial))?.incomplete).toBe(true);
		}
	});
});
