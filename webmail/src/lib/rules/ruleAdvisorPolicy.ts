import { SvelteDate } from 'svelte/reactivity';

/** Synthetic Stage 0. Counts and classifications come from the caller.
 * A candidate ID names one immutable proposal and preview for one object.
 * Issue a new ID after an edit, a new preview or a change of scope. */
export type RuleReplayEvidence = Readonly<{
	candidateId: number;
	readOnly: boolean;
	complete: boolean;
	windowDays: number;
	elapsedMs: number;
	totalScanned: number;
	matchCount: number;
	hurtCount: number;
}>;

export type RuleProposal =
	// One group per repeated manual action, target and list or sender.
	| Readonly<{
			kind: 'triage-rule';
			groupBy: 'list_id' | 'from_addr';
			action: 'move_to' | 'archive' | 'tag';
			manualActions14d: number;
	  }>
	| Readonly<{
			kind: 'noise-cleanup';
			groupBy: 'list_id' | 'bulk_sender';
			messages30d: number;
			lowEngagement: boolean;
	  }>
	| Readonly<{ kind: 'narrow-rule'; matches: number; rescues: number }>
	| Readonly<{ kind: 'disable-rule'; enabledDays: number; matches: number }>
	| Readonly<{ kind: 'reorder-rule'; shadowedByEarlierStop: boolean }>
	| Readonly<{ kind: 'narrow-grant'; signal: 'unused' | 'repeatedly-rejected' | 'none' }>
	| Readonly<{ kind: 'agent-rule' | 'personal-rule' | 'transport-rule' | 'rule-template' | 'dlp-policy' }>;

type AuditContext = Readonly<{ actorId: number; atMs: number; objectId: number }>;

export type RuleAdvisorInput = Readonly<{
	enabled?: boolean;
	candidateId: number;
	proposal: RuleProposal;
	audit?: AuditContext;
	replay?: RuleReplayEvidence;
	response?: Readonly<{
		source: 'user' | 'agent';
		actorId: number;
		candidateId: number;
		choice: 'confirm' | 'dismiss';
	}>;
}>;

type ReplayVerdict = 'unavailable' | 'no-matches' | 'clear' | 'hurt';
type ReviewOutcome =
	| 'insufficient-evidence' | 'replay-required' | 'suppressed' | 'awaiting-confirmation'
	| 'dismissed' | 'confirmed';

export type RuleAdvisorDecision = Readonly<{
	outcome: 'off' | 'invalid-context' | ReviewOutcome;
	replay: ReplayVerdict | 'not-checked' | 'not-applicable';
	requiresUserConfirmation: true;
	autoActivate: false;
	audit: (AuditContext & Readonly<{ kind: RuleProposal['kind']; outcome: ReviewOutcome }>) | null;
}>;

function count(value: number): boolean {
	return Number.isSafeInteger(value) && value >= 0;
}

function validId(value: number): boolean {
	return Number.isSafeInteger(value) && value > 0;
}

/** Use the full collision count, never the capped samples or overlapping reason totals. */
export function ruleReplayVerdict(candidateId: number, evidence?: RuleReplayEvidence): ReplayVerdict {
	if (!validId(candidateId) || !evidence || evidence.candidateId !== candidateId ||
		evidence.readOnly !== true || evidence.complete !== true || evidence.windowDays !== 90 ||
		!count(evidence.elapsedMs) || evidence.elapsedMs > 2000 ||
		!count(evidence.totalScanned) || evidence.totalScanned > 1000 ||
		!count(evidence.matchCount) || evidence.matchCount > evidence.totalScanned ||
		!count(evidence.hurtCount) || evidence.hurtCount > evidence.matchCount) {
		return 'unavailable';
	}
	if (evidence.hurtCount > 0) return 'hurt';
	return evidence.matchCount === 0 ? 'no-matches' : 'clear';
}

function hasEvidence(proposal: RuleProposal): boolean | null {
	switch (proposal?.kind) {
		case 'triage-rule':
			return (proposal.groupBy === 'list_id' || proposal.groupBy === 'from_addr') &&
				['move_to', 'archive', 'tag'].includes(proposal.action) &&
				count(proposal.manualActions14d) && proposal.manualActions14d >= 3;
		case 'noise-cleanup':
			return (proposal.groupBy === 'list_id' || proposal.groupBy === 'bulk_sender') &&
				proposal.lowEngagement === true && count(proposal.messages30d) && proposal.messages30d >= 5;
		case 'narrow-rule':
			return count(proposal.matches) && count(proposal.rescues) &&
				proposal.rescues >= 3 && proposal.rescues <= proposal.matches &&
				proposal.rescues >= proposal.matches / 10;
		case 'disable-rule':
			return count(proposal.enabledDays) && proposal.enabledDays >= 60 && proposal.matches === 0;
		case 'reorder-rule':
			return proposal.shadowedByEarlierStop === true;
		case 'narrow-grant':
			return proposal.signal === 'unused' || proposal.signal === 'repeatedly-rejected';
		case 'agent-rule':
		case 'personal-rule':
		case 'transport-rule':
		case 'rule-template':
		case 'dlp-policy':
			return true;
		default:
			// Never echo an unrecognized kind into audit metadata.
			return null;
	}
}

const safeguards = { requiresUserConfirmation: true, autoActivate: false } as const;

/** Confirmation records a review decision only. No write, grant or activation is authorized. */
export function evaluateRuleAdvisorPolicy(input: RuleAdvisorInput): RuleAdvisorDecision {
	const { candidateId, audit, proposal, response } = input;
	if (input.enabled !== true) {
		return Object.freeze({ ...safeguards, outcome: 'off', replay: 'not-checked', audit: null });
	}
	const eligible = hasEvidence(proposal);
	if (eligible === null || !audit || !validId(audit.actorId) || !validId(audit.objectId) ||
		!validId(candidateId) || !count(audit.atMs) || !Number.isFinite(new SvelteDate(audit.atMs).getTime())) {
		return Object.freeze({ ...safeguards, outcome: 'invalid-context', replay: 'not-checked', audit: null });
	}

	const { actorId, atMs, objectId } = audit;
	const { kind } = proposal;
	const replay = kind === 'narrow-grant' ? 'not-applicable' : ruleReplayVerdict(candidateId, input.replay);
	function review(outcome: ReviewOutcome): RuleAdvisorDecision {
		return Object.freeze({
			...safeguards, outcome, replay,
			audit: Object.freeze({ actorId, atMs, objectId, kind, outcome })
		});
	}

	if (!eligible) return review('insufficient-evidence');
	if (replay === 'unavailable') return review('replay-required');
	// Suppress unsolicited cleanup suggestions. Keep HURT visible for deliberate reviews.
	if ((kind === 'triage-rule' || kind === 'noise-cleanup') && replay !== 'clear') {
		return review('suppressed');
	}
	if (response?.source === 'user' && response.actorId === actorId && response.candidateId === candidateId) {
		if (response.choice === 'dismiss') return review('dismissed');
		if (response.choice === 'confirm') return review('confirmed');
	}
	return review('awaiting-confirmation');
}
