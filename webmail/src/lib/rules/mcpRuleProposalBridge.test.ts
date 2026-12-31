import { describe, expect, it } from 'vitest';
import {
	adviseAgentGrant, canConfirmNarrowing, decideRuleProposal, runRuleTool,
	type GrantEvent, type GrantHistory, type GrantSnapshot, type RuleAccess,
	type RuleReplay, type RuleRequest
} from './mcpRuleProposalBridge';

const day = 86_400_000;
const now = Date.parse('2024-06-15T12:00:00Z');
const key = { domainId: 1, ownerId: 2, grantId: '00000000-0000-4000-8000-000000000001' };
const actionId = '00000000-0000-4000-8000-000000000002';
const anotherId = '00000000-0000-4000-8000-000000000003';
const access: RuleAccess = {
	key, now, bridgeEnabled: true, agentAccess: true, policyGateAllowed: true,
	scopes: ['mail:read', 'mail:act']
};
const replay = {
	rule: {
		name: 'File newsletters',
		conditions: [{ field: 'subject', op: 'contains', value: 'Newsletter' }],
		actions: [{ type: 'archive' }, { type: 'mark_read' }]
	},
	matches: [
		{ messageId: 1, receivedAt: now - 90 * day - 1, hurtReasons: ['trusted'] },
		{ messageId: 2, receivedAt: now - 90 * day, hurtReasons: ['marked', 'trusted', 'marked'] },
		{ messageId: 3, receivedAt: now - day, hurtReasons: ['rescued', 'replied'] },
		{ messageId: 4, receivedAt: now, hurtReasons: [] }
	]
} as const satisfies RuleReplay;
const listRow = { id: 1, name: 'Existing', enabled: true, privateDetail: 'omit' };
const list = { tool: 'rules_list', rules: [listRow] } as const;
const preview = { tool: 'rules_preview', replay } as const;
const propose = { tool: 'rules_propose', replay, actionId } as const;
const approve = { actionId, decision: 'approve', interactiveHuman: true, withinRuleCaps: true } as const;

function stage(input: RuleReplay = replay) {
	const result = runRuleTool({ ...access, scopes: ['mail:act'] }, { ...propose, replay: input });
	if (result.status !== 'confirmation_required') throw new Error('Expected a pending proposal');
	return result;
}

describe('Stage-0 rule tools', () => {
	it('requires explicit admission, live agent access, PolicyGate and the exact scope', () => {
		const requests: readonly RuleRequest[] = [list, preview, propose];
		for (const request of requests) {
			const missing: RuleAccess = { key, now, agentAccess: true, policyGateAllowed: true, scopes: access.scopes };
			expect(runRuleTool(missing, request)).toEqual({ status: 'denied' });
			for (const patch of [
				{ bridgeEnabled: false }, { agentAccess: false }, { policyGateAllowed: false },
				{ scopes: ['mail:write_local'] }, { scopes: request.tool === 'rules_propose' ? ['mail:read'] : ['mail:act'] }
			] satisfies Partial<RuleAccess>[]) {
				expect(runRuleTool({ ...access, ...patch }, request)).toEqual({ status: 'denied' });
			}
		}
	});

	it('denies malformed scope lists and missing grant identity even on pending approval', () => {
		const { pending } = stage();
		for (const patch of [{ scopes: 'mail:read-only mail:act-other' }, { scopes: null }, { key: null }]) {
			const malformed = { ...access, ...patch } as unknown as RuleAccess;
			for (const request of [list, preview, propose]) {
				expect(runRuleTool(malformed, request)).toEqual({ status: 'denied' });
			}
			expect(decideRuleProposal(pending, malformed, approve)).toBeNull();
		}
	});

	it('lists only metadata and caps the page without silently truncating', () => {
		const result = runRuleTool({ ...access, scopes: ['mail:read'] }, list);
		if (result.status !== 'listed') throw new Error('Expected a rule list');
		expect(result).toEqual({ status: 'listed', rules: [{ id: 1, name: 'Existing', enabled: true }] });
		expect(Object.isFrozen(result.rules)).toBe(true);
		expect(Object.isFrozen(result.rules[0])).toBe(true);
		const rules = Array.from({ length: 26 }, (_, i) => ({ ...listRow, id: i + 1 }));
		expect(runRuleTool(access, { ...list, rules }).status).toBe('invalid');
	});

	it('counts a matched message once across overlapping HURT reasons in the inclusive window', () => {
		const result = runRuleTool({ ...access, scopes: ['mail:read'] }, preview);
		if (result.status !== 'previewed') throw new Error('Expected a preview');
		expect(result.result).toEqual({
			rule: replay.rule, windowDays: 90, matchCount: 3, hurtCount: 2, hurtWarning: true,
			hurtBreakdown: { replied: 1, marked: 1, trusted: 1, rescued: 1 }
		});
		expect(result).not.toHaveProperty('pending');
		expect(stage().pending.diff).toEqual({ before: null, after: result.result });
		expect(stage({ ...replay, matches: [] }).pending.diff.after).toMatchObject({
			matchCount: 0, hurtCount: 0, hurtWarning: false
		});
	});

	it('limits the serialized conditions to 16 KiB including UTF-8 and JSON overhead', () => {
		const term = { ...replay.rule.conditions[0], value: 'é' };
		const size = new TextEncoder().encode(JSON.stringify([term])).length;
		const atLimit = term.value + 'x'.repeat(16 * 1024 - size);
		const draft = (value: string) => ({
			...replay, rule: { ...replay.rule, conditions: [{ ...term, value }] }
		});
		expect(stage(draft(atLimit)).pending.diff.after.rule).toEqual(draft(atLimit).rule);
		for (const request of [preview, propose]) {
			expect(runRuleTool(access, { ...request, replay: draft(atLimit + 'x') })).toEqual({ status: 'invalid' });
		}
	});

	it('refuses malformed match collections and reason lists instead of staging a clear replay', () => {
		for (const matches of ['', null, [null], [{ ...replay.matches[3], hurtReasons: null }]]) {
			const malformed = { ...replay, matches } as unknown as RuleReplay;
			for (const request of [preview, propose]) {
				expect(runRuleTool(access, { ...request, replay: malformed })).toEqual({ status: 'invalid' });
			}
		}
	});

	it('fails closed on ambiguous programs, duplicate or future matches and invalid confirmation paths', () => {
		const rule = replay.rule;
		const extra = { ...rule, enabled: true };
		const row = replay.matches[0];
		const invalid: readonly RuleReplay[] = [
			{ ...replay, rule: extra }, { ...replay, rule: { ...rule, actions: [] } },
			{ ...replay, rule: { ...rule, name: 'invalid\nname' } },
			{ rule, matches: [row, row] }, { rule, matches: [{ ...row, receivedAt: now + 1 }] }
		];
		for (const input of invalid) {
			expect(runRuleTool(access, { ...propose, replay: input })).toEqual({ status: 'invalid' });
			expect(runRuleTool(access, { ...preview, replay: input })).toEqual({ status: 'invalid' });
		}
		for (const id of ['../other', '%2f', actionId + '?redirect', '00000000-0000-0000-0000-000000000000']) {
			expect(runRuleTool(access, { ...propose, actionId: id })).toEqual({ status: 'invalid' });
		}
	});

	it('separates the frozen human snapshot from agent tickets on all three surfaces', () => {
		const term = { ...replay.rule.conditions[0], value: 'Newsletter' };
		const { agent, pending } = stage({ ...replay, rule: { ...replay.rule, conditions: [term] } });
		term.value = 'Changed after staging';
		expect(pending.diff.after.rule.conditions).toEqual(replay.rule.conditions);
		for (const part of [pending, pending.key, pending.diff, pending.diff.after,
			pending.diff.after.hurtBreakdown, pending.diff.after.rule, pending.diff.after.rule.conditions,
			...pending.diff.after.rule.conditions, pending.diff.after.rule.actions, ...pending.diff.after.rule.actions,
			agent, agent['/mcp'].data.elicitations, agent['setjoin-agent']]) {
			expect(Object.isFrozen(part)).toBe(true);
		}
		const url = `/agent/confirm/${actionId}`;
		const expiry = '2024-06-15T12:15:00.000Z';
		expect(agent['/mcp']).toMatchObject({
			code: -32042, data: { confirm_url: url, elicitations: [{ mode: 'url', url, elicitationId: actionId }] }
		});
		expect(agent['setjoin-agent']).toMatchObject({
			status: 'confirmation_required', action_id: actionId, confirm_url: url, expires_at: expiry
		});
		expect(agent['/api/v1/agent/*']).toMatchObject({
			status: 'confirmation_required', actionId, confirmUrl: url, expiresAt: expiry
		});
		expect(JSON.stringify(agent)).not.toMatch(/Newsletter|matchCount|hurtBreakdown|messageId/);
	});

	it('requires a matching human and rechecks the current grant, policy, expiry and caps', () => {
		const { pending } = stage();
		for (const patch of [
			{ key: { ...key, ownerId: 3 } }, { key: { ...key, grantId: anotherId } },
			{ now: now - 1 }, { now: pending.expiresAt }, { policyGateAllowed: false },
			{ agentAccess: false }, { bridgeEnabled: false }, { scopes: ['mail:read'] }
		] satisfies Partial<RuleAccess>[]) {
			expect(decideRuleProposal(pending, { ...access, ...patch }, approve)).toBeNull();
		}
		for (const patch of [{ interactiveHuman: false }, { withinRuleCaps: false }, { actionId: anotherId }]) {
			expect(decideRuleProposal(pending, access, { ...approve, ...patch })).toBeNull();
		}
	});

	it('rejects malformed pending timestamps and lifetimes over 15 minutes', () => {
		const { pending } = stage();
		for (const patch of [
			{ createdAt: NaN }, { expiresAt: NaN },
			{ createdAt: -Infinity }, { expiresAt: Infinity },
			{ createdAt: now - 0.5, expiresAt: now + 1 }, { expiresAt: now + 0.5 },
			{ expiresAt: now }, { expiresAt: now - 1 }, { expiresAt: now + 15 * 60_000 + 1 }
		]) {
			expect(decideRuleProposal({ ...pending, ...patch }, access, approve)).toBeNull();
		}
		expect(decideRuleProposal({ ...pending, expiresAt: now + 1 }, access, approve)?.status).toBe('approved');
	});

	it('rechecks the creation program and overlapping HURT counts before approval', () => {
		const { pending } = stage();
		const { after } = pending.diff;
		for (const patch of [
			{ rule: { ...after.rule, actions: [] } },
			{ windowDays: 89 }, { matchCount: 1001 }, { matchCount: 1 }, { hurtCount: 1.5 },
			{ hurtWarning: false }, { hurtBreakdown: { ...after.hurtBreakdown, replied: 3 } },
			{ hurtBreakdown: { replied: 1, marked: 0, trusted: 0, rescued: 0 } }
		]) {
			const current = { ...pending, diff: { before: null, after: { ...after, ...patch } } } as typeof pending;
			expect(decideRuleProposal(current, access, approve)).toBeNull();
		}
		expect(decideRuleProposal(pending, access, approve)).toEqual({ status: 'approved', actionId });
	});

	it('validates pending identity and tool even when the review and access match', () => {
		const { pending } = stage();
		for (const patch of [
			{ actionId: 'invalid' }, { key: { ...key, ownerId: 0 } }, { key: { ...key, grantId: 'invalid' } },
			{ key: null }, { tool: 'rules_preview' }
		]) {
			const current = { ...pending, ...patch } as typeof pending;
			for (const decision of ['approve', 'reject'] as const) {
				const review = { ...approve, decision, actionId: current.actionId };
				expect(decideRuleProposal(current, { ...access, key: current.key }, review)).toBeNull();
			}
		}
	});

	it('makes both decisions terminal without activating a rule', () => {
		for (const decision of ['approve', 'reject'] as const) {
			const { pending } = stage();
			const receipt = decideRuleProposal(pending, access, { ...approve, decision });
			if (!receipt) throw new Error('Expected a decision');
			expect(receipt).toEqual({ status: decision === 'approve' ? 'approved' : 'rejected', actionId });
			expect(decideRuleProposal(receipt, access, approve)).toBeNull();
			expect(decideRuleProposal(receipt, access, { ...approve, decision: 'reject' })).toBeNull();
		}
	});
});

const start = now - 14 * day;
const grant: GrantSnapshot = {
	key, revision: 7, storedScopes: ['mail:act', 'mail:read', 'calendar:read'],
	createdAt: now - 30 * day, latestScopeAddition: start, lastUsedAt: now,
	idleTtlSeconds: 14 * 86_400, expiresAt: now + 60 * day,
	ownerActive: true, agentAccess: true, revoked: false
};
const read = {
	key, at: start, scope: 'mail:read', source: 'audit', id: 1, outcome: 'success'
} as const satisfies GrantEvent;
const staged = {
	...read, id: 2, at: now, scope: 'mail:act', outcome: 'confirmation_required'
} as const satisfies GrantEvent;
const denied = {
	...read, id: 3, scope: 'drive:read', outcome: 'scope_denied_BZ330'
} as const satisfies GrantEvent;
const rejected = {
	...staged, source: 'pending', id: actionId, outcome: 'human_rejection'
} as const satisfies GrantEvent;
const history: GrantHistory = {
	from: start, through: now, complete: true, events: [read, staged]
};
const stepUp = { interactiveHuman: true, approved: true, freshStepUp: true };

describe('AgentGrant review', () => {
	it('keeps uses at both endpoints and counts distinct denials and rejections independently', () => {
		const events: readonly GrantEvent[] = [
			read, staged, { ...read, id: 4, scope: 'calendar:read', at: start - 1 },
			denied, denied, { ...denied, id: 5 }, rejected, rejected, { ...rejected, id: anotherId }
		];
		const result = adviseAgentGrant(grant, { ...history, events }, now);
		if (!result?.narrowing) throw new Error('Expected scope advice');
		expect(result.signals).toEqual([
			{ scope: 'drive:read', scopeDenials: 2, humanRejections: 0 },
			{ scope: 'mail:act', scopeDenials: 0, humanRejections: 2 }
		]);
		expect(result.narrowing).toEqual({
			key, revision: 7, keep: ['mail:read', 'mail:act'], remove: ['calendar:read'], requiresHumanStepUp: true
		});
		expect(adviseAgentGrant(grant, { ...history, events: [...events].reverse() }, now)).toEqual(result);
		for (const part of [result, result.signals, ...result.signals, result.narrowing,
			result.narrowing.keep, result.narrowing.remove, result.narrowing.key]) {
			expect(Object.isFrozen(part)).toBe(true);
		}
	});

	it('never suggests widening, removing every scope or changing a fully used grant', () => {
		const events: readonly GrantEvent[] = [
			denied, denied, rejected, rejected, { ...read, scope: 'drive:read' }, { ...denied, id: 4, outcome: 'other' }
		];
		expect(adviseAgentGrant(grant, { ...history, events }, now)).toEqual({ signals: [], narrowing: null });
		expect(adviseAgentGrant({ ...grant, storedScopes: ['mail:read', 'mail:act'] }, history, now))
			.toEqual({ signals: [], narrowing: null });
	});

	it('suppresses incomplete, stale, foreign, conflicting or oversized evidence before deduplication', () => {
		for (const patch of [
			{ complete: false }, { from: start + 1 }, { through: now - 1 },
			{ events: [read, { ...read, at: start - 1 }] },
			{ events: [read, { ...staged, key: { ...key, domainId: 3 } }] },
			{ events: [read, { ...staged, at: now + 1 }] },
			{ events: [read, { ...rejected, scope: 'mail:read' }] },
			{ events: Array.from({ length: 4097 }, () => read) }
		] satisfies Partial<GrantHistory>[]) {
			expect(adviseAgentGrant(grant, { ...history, ...patch }, now)).toBeNull();
		}
	});

	it('suppresses advice for mismatched or unknown runtime outcomes from either source', () => {
		for (const event of [
			{ ...staged, outcome: 'human_rejection' }, { ...staged, outcome: 'unknown' },
			{ ...rejected, outcome: 'success' }, { ...rejected, outcome: 'confirmation_required' },
			{ ...rejected, outcome: 'scope_denied_BZ330' }, { ...rejected, outcome: 'unknown' }
		]) {
			expect(adviseAgentGrant(grant, { ...history, events: [read, event as GrantEvent] }, now)).toBeNull();
		}
		const events: GrantEvent[] = [read, { ...staged, outcome: 'other' }, { ...rejected, outcome: 'other' }];
		expect(adviseAgentGrant(grant, { ...history, events }, now))
			.toEqual(adviseAgentGrant(grant, { ...history, events: [read] }, now));
	});

	it('checks absolute and idle expiry, scope age, uniqueness and active ownership', () => {
		for (const patch of [
			{ expiresAt: grant.expiresAt + 1 }, { expiresAt: now }, { lastUsedAt: start },
			{ latestScopeAddition: null }, { latestScopeAddition: start + 1 },
			{ storedScopes: ['mail:read', 'mail:read'] }, { ownerActive: false },
			{ revoked: true }, { agentAccess: false }
		] satisfies Partial<GrantSnapshot>[]) {
			expect(adviseAgentGrant({ ...grant, ...patch }, history, now)).toBeNull();
		}
	});

	it('requires human step-up for exactly the reviewed subset on fresh, versioned evidence', () => {
		const proposal = adviseAgentGrant(grant, history, now)?.narrowing;
		if (!proposal) throw new Error('Expected scope advice');
		expect(canConfirmNarrowing(proposal, grant, history, now, stepUp)).toBe(true);
		for (const patch of [{ interactiveHuman: false }, { approved: false }, { freshStepUp: false }]) {
			expect(canConfirmNarrowing(proposal, grant, history, now, { ...stepUp, ...patch })).toBe(false);
		}
		expect(canConfirmNarrowing(proposal, { ...grant, revision: 8 }, history, now, stepUp)).toBe(false);
		expect(canConfirmNarrowing(proposal, grant, { ...history, events: [read] }, now, stepUp)).toBe(false);
		expect(canConfirmNarrowing({ ...proposal, keep: [] }, grant, history, now, stepUp)).toBe(false);
		expect(canConfirmNarrowing({ ...proposal, keep: ['mail:read', 'drive:act'] }, grant, history, now, stepUp))
			.toBe(false);
	});
});
