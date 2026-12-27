import { describe, expect, it } from 'vitest';
import {
	evaluateRuleAdvisorPolicy, ruleReplayVerdict,
	type RuleAdvisorInput, type RuleProposal, type RuleReplayEvidence
} from './ruleAdvisorPolicy';

const candidateId = 17;
const audit = { actorId: 4, objectId: 9, atMs: Date.parse('2024-06-15T12:00:00Z') } as const;
const replay = {
	candidateId, readOnly: true, complete: true, windowDays: 90, elapsedMs: 2000,
	totalScanned: 1000, matchCount: 32, hurtCount: 0
} as const satisfies RuleReplayEvidence;
const confirm = { source: 'user', actorId: audit.actorId, candidateId, choice: 'confirm' } as const;
const triage = {
	kind: 'triage-rule', groupBy: 'list_id', action: 'archive', manualActions14d: 3
} as const;
const noise = {
	kind: 'noise-cleanup', groupBy: 'bulk_sender', messages30d: 5, lowEngagement: true
} as const;
const input = {
	enabled: true, candidateId, audit, replay, proposal: triage
} as const satisfies RuleAdvisorInput;

describe('bounded read-only replay', () => {
	it('distinguishes empty results, clean hits and collisions beyond the sample cap', () => {
		expect(ruleReplayVerdict(candidateId, { ...replay, totalScanned: 0, matchCount: 0 })).toBe('no-matches');
		expect(ruleReplayVerdict(candidateId, replay)).toBe('clear');
		expect(ruleReplayVerdict(candidateId, { ...replay, hurtCount: 26 })).toBe('hurt');
	});

	it('refuses missing, stale, partial, out-of-bounds or inconsistent evidence even with confirmation', () => {
		const incomplete: RuleAdvisorInput = { enabled: true, candidateId, audit, proposal: triage, response: confirm };
		expect(evaluateRuleAdvisorPolicy(incomplete).outcome).toBe('replay-required');
		const invalid: readonly Partial<RuleReplayEvidence>[] = [
			{ candidateId: 18 }, { readOnly: false }, { complete: false }, { windowDays: 91 },
			{ elapsedMs: 2001 }, { elapsedMs: -1 }, { totalScanned: 1001 }, { totalScanned: 31 },
			{ matchCount: 1.5 }, { matchCount: -1 }, { hurtCount: 33 }, { hurtCount: -1 },
			{ hurtCount: Number.NaN }, { totalScanned: Number.POSITIVE_INFINITY }
		];
		for (const change of invalid) {
			const result = evaluateRuleAdvisorPolicy({ ...incomplete, replay: { ...replay, ...change } });
			expect(result).toMatchObject({ replay: 'unavailable', outcome: 'replay-required', autoActivate: false });
		}
	});
});

describe('suggestion evidence', () => {
	it('offers qualifying triage, cleanup and health suggestions for review only', () => {
		const proposals: readonly RuleProposal[] = [
			triage, { ...triage, groupBy: 'from_addr', action: 'move_to' }, { ...triage, action: 'tag' },
			noise, { ...noise, groupBy: 'list_id' },
			{ kind: 'narrow-rule', matches: 30, rescues: 3 },
			{ kind: 'disable-rule', enabledDays: 60, matches: 0 },
			{ kind: 'reorder-rule', shadowedByEarlierStop: true }
		];
		for (const proposal of proposals) {
			expect(evaluateRuleAdvisorPolicy({ ...input, proposal })).toMatchObject({
				outcome: 'awaiting-confirmation', requiresUserConfirmation: true, autoActivate: false
			});
		}
	});

	it('does not let consent substitute for evidence', () => {
		const proposals: readonly RuleProposal[] = [
			{ ...triage, manualActions14d: 2 }, { ...triage, manualActions14d: 3.5 },
			{ ...noise, messages30d: 4 }, { ...noise, lowEngagement: false },
			{ kind: 'narrow-rule', matches: 10, rescues: 2 },
			{ kind: 'narrow-rule', matches: 31, rescues: 3 },
			{ kind: 'narrow-rule', matches: 0, rescues: 3 },
			{ kind: 'disable-rule', enabledDays: 59, matches: 0 },
			{ kind: 'disable-rule', enabledDays: 60, matches: 1 },
			{ kind: 'reorder-rule', shadowedByEarlierStop: false },
			{ kind: 'narrow-grant', signal: 'none' }
		];
		for (const proposal of proposals) {
			const result = evaluateRuleAdvisorPolicy({ ...input, proposal, response: confirm });
			expect(result.outcome).toBe('insufficient-evidence');
		}
	});

	it('suppresses cleanup suggestions on empty or harmful replay', () => {
		for (const proposal of [triage, noise]) {
			for (const evidence of [{ ...replay, matchCount: 0 }, { ...replay, hurtCount: 1 }]) {
				const result = evaluateRuleAdvisorPolicy({ ...input, proposal, replay: evidence, response: confirm });
				expect(result.outcome).toBe('suppressed');
			}
		}
	});

	it('keeps HURT visible through deliberate personal, agent and admin review', () => {
		for (const kind of ['personal-rule', 'agent-rule', 'transport-rule', 'dlp-policy'] as const) {
			const request = { ...input, proposal: { kind }, replay: { ...replay, hurtCount: 1 } };
			expect(evaluateRuleAdvisorPolicy(request)).toMatchObject({
				outcome: 'awaiting-confirmation', replay: 'hurt', autoActivate: false
			});
			expect(evaluateRuleAdvisorPolicy({ ...request, response: confirm })).toMatchObject({
				outcome: 'confirmed', replay: 'hurt', autoActivate: false
			});
		}
	});

	it('requires human review for grant narrowing without a mail replay', () => {
		for (const signal of ['unused', 'repeatedly-rejected'] as const) {
			const proposal = { kind: 'narrow-grant', signal } as const;
			const request = { enabled: true, candidateId, audit, proposal };
			expect(evaluateRuleAdvisorPolicy(request)).toMatchObject({
				outcome: 'awaiting-confirmation', replay: 'not-applicable', autoActivate: false
			});
			expect(evaluateRuleAdvisorPolicy({ ...request, response: confirm })).toMatchObject({
				outcome: 'confirmed', autoActivate: false
			});
		}
	});
});

describe('review and metadata boundaries', () => {
	it('defaults off and ignores confirmation while disabled', () => {
		const request = { candidateId, audit, replay, proposal: triage, response: confirm };
		for (const value of [request, { ...request, enabled: false }]) {
			const result = evaluateRuleAdvisorPolicy(value);
			expect(result).toMatchObject({ outcome: 'off', replay: 'not-checked', audit: null, autoActivate: false });
			expect(Object.isFrozen(result)).toBe(true);
		}
	});

	it('fails closed without a valid actor, object, time and candidate', () => {
		const missing = { enabled: true, candidateId, proposal: triage, replay, response: confirm };
		for (const request of [
			missing, { ...missing, audit: { ...audit, actorId: 0 } },
			{ ...missing, audit: { ...audit, objectId: 1.5 } },
			{ ...missing, audit: { ...audit, atMs: Number.NaN } },
			{ ...missing, audit: { ...audit, atMs: Number.MAX_SAFE_INTEGER } },
			{ ...missing, audit, candidateId: -1 }
		]) {
			expect(evaluateRuleAdvisorPolicy(request)).toMatchObject({
				outcome: 'invalid-context', audit: null, autoActivate: false
			});
		}
	});

	it('rejects agent self-approval, another actor and a stale review, and honors dismissal', () => {
		const request = { ...input, proposal: { kind: 'agent-rule' } } as const;
		for (const response of [
			{ ...confirm, source: 'agent' }, { ...confirm, actorId: 5 }, { ...confirm, candidateId: 18 }
		] as const) {
			expect(evaluateRuleAdvisorPolicy({ ...request, response }).outcome).toBe('awaiting-confirmation');
		}
		const dismissed = evaluateRuleAdvisorPolicy({ ...request, response: { ...confirm, choice: 'dismiss' } });
		expect(dismissed.outcome).toBe('dismissed');
		expect(dismissed.audit?.outcome).toBe('dismissed');
	});

	function checkAudit(kind: 'transport-rule' | 'rule-template') {
		const context = { ...audit, destination: 'destination@example.test' };
		const proposal = { kind, conditions: ['predicate-marker'], actions: ['action-marker'] } as const;
		const evidence = { ...replay, sampleMatches: ['content-marker'], value: 'match-marker' };
		for (const complete of [true, false]) {
			const request = { ...input, proposal, response: confirm, audit: context, replay: { ...evidence, complete } };
			const result = evaluateRuleAdvisorPolicy(request);
			const outcome = complete ? 'confirmed' : 'replay-required';
			expect(result).toStrictEqual({
				outcome, replay: complete ? 'clear' : 'unavailable', requiresUserConfirmation: true,
				autoActivate: false, audit: { ...audit, kind, outcome }
			});
			expect(Object.isFrozen(result)).toBe(true);
			expect(Object.isFrozen(result.audit)).toBe(true);
			expect(Object.isFrozen(context)).toBe(false);
		}
	}

	it('projects only frozen metadata for reviewed and refused transport rules and templates', () => {
		checkAudit('transport-rule');
		checkAudit('rule-template');
	});
});
