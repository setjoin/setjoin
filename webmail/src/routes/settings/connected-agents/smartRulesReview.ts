import type { components } from '$lib/edge/client';
import { isAgentScope } from '$lib/agent/scopes';
import {
	adviseAgentGrant, canConfirmNarrowing,
	type GrantHistory, type GrantNarrowing, type GrantSnapshot, type PendingAgentAction,
} from '$lib/rules/mcpRuleProposalBridge';

type Grant = components['schemas']['Agent.AgentGrantSummary'];
type Policy = components['schemas']['Agent.AgentPolicySummary'];
type Action = components['schemas']['Agent.AgentPendingActionResponse'];
type Evidence = Readonly<{
	grant: GrantSnapshot;
	policyGateAllowed: boolean;
	history?: GrantHistory;
}>;

type StepUp = Readonly<{
	interactiveHuman: boolean;
	freshStepUp: boolean;
	policyGateAllowed: boolean;
	grant: GrantSnapshot;
	history: GrantHistory;
}>;

// Stage 0. Only an authorized host can supply this session-bound projection.
// The personal 50-row audit page is neither complete nor scope-attributed.
export type SmartRulesReview = Readonly<{
	bridgeEnabled: boolean;
	authGeneration: number;
	ownerId: number;
	domainId: number;
	asOf: number;
	validUntil: number;
	grants: readonly Evidence[];
	// Dedicated human verification, never agent.grant.widen. The host owns
	// one-time proof consumption and atomic revision checks at commit.
	narrowing?: {
		stepUp: (change: GrantNarrowing) => Promise<StepUp | null>;
		onConfirmed: (change: GrantNarrowing) => void;
	};
}>;

function positive(n: number) {
	return Number.isSafeInteger(n) && n > 0;
}

function uuid(id: string) {
	return typeof id === 'string' && /^[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}$/.test(id)
		&& id !== '00000000-0000-0000-0000-000000000000';
}

function hasEvents(history: GrantHistory | undefined): history is GrantHistory {
	return !!history && Array.isArray(history.events) && history.events.length <= 4096
		&& history.events.every(event => !!event?.key);
}

export function reviewGrant(
	review: SmartRulesReview | undefined, ownerId: number | undefined, generation: number,
	current: Grant | undefined, policy: Policy | null, now: number,
) {
	if (review?.bridgeEnabled !== true || !positive(review.ownerId) || review.ownerId !== ownerId
		|| !positive(review.domainId) || !Number.isSafeInteger(generation) || generation < 0
		|| review.authGeneration !== generation
		|| !positive(review.asOf) || !positive(review.validUntil) || !positive(now)
		|| now < review.asOf || now >= review.validUntil || !Array.isArray(review.grants)
		|| !policy || !Array.isArray(policy.maxScopes) || !current || current.revokedAt !== null
		|| current.revokedReason !== null || !uuid(current.id) || !current.clientId
		|| !Array.isArray(current.scopes) || !current.scopes.length
		|| new Set(current.scopes).size !== current.scopes.length) return null;

	const rows: readonly Evidence[] = review.grants.filter(row => row?.grant?.key?.grantId === current.id);
	if (rows.length !== 1 || rows[0].policyGateAllowed !== true) return null;
	const { grant, history } = rows[0];
	if (grant.key.domainId !== review.domainId || grant.key.ownerId !== ownerId
		|| grant.revoked !== false || grant.ownerActive !== true || grant.agentAccess !== true
		|| !positive(grant.revision) || !Array.isArray(grant.storedScopes)
		|| grant.storedScopes.length !== current.scopes.length
		|| !current.scopes.every(scope => isAgentScope(scope) && grant.storedScopes.includes(scope))
		|| grant.createdAt !== Date.parse(current.createdAt) || grant.lastUsedAt !== Date.parse(current.lastUsedAt)
		|| grant.expiresAt !== Date.parse(current.expiresAt) || grant.expiresAt <= now
		|| !positive(grant.createdAt) || grant.createdAt > grant.lastUsedAt || grant.lastUsedAt > review.asOf
		|| grant.expiresAt - grant.createdAt > 90 * 86_400_000
		|| grant.idleTtlSeconds !== policy.grantIdleTtlSeconds || !positive(grant.idleTtlSeconds)
		|| grant.idleTtlSeconds < 60 || grant.idleTtlSeconds > 7_776_000
		|| grant.lastUsedAt + grant.idleTtlSeconds * 1000 <= now) return null;

	return {
		grant, clientId: current.clientId, grantName: current.name,
		validUntil: Math.min(review.validUntil, grant.expiresAt, grant.lastUsedAt + grant.idleTtlSeconds * 1000),
		maxPendingMs: Math.min(900, policy.pendingActionMaxTtlSeconds) * 1000,
		canPropose: positive(policy.pendingActionMaxTtlSeconds)
			&& grant.storedScopes.includes('mail:act') && policy.maxScopes.includes('mail:act'),
		advice: hasEvents(history) ? adviseAgentGrant(grant, history, review.asOf) : null,
	};
}

export function confirmedNarrowing(
	change: GrantNarrowing, approved: boolean, proof: StepUp | null, requestedAt: number, now: number,
): GrantNarrowing | null {
	if (change.requiresHumanStepUp !== true || !proof?.grant?.key || proof.policyGateAllowed !== true
		|| !Array.isArray(proof.grant.storedScopes) || !hasEvents(proof.history)
		|| !positive(requestedAt) || !positive(now) || proof.history.through < requestedAt
		|| proof.history.through > now || proof.grant.expiresAt <= now
		|| proof.grant.lastUsedAt + proof.grant.idleTtlSeconds * 1000 <= now) return null;
	return canConfirmNarrowing(change, proof.grant, proof.history, proof.history.through, {
		interactiveHuman: proof.interactiveHuman, approved, freshStepUp: proof.freshStepUp,
	}) ? change : null;
}

function record(value: unknown): value is Record<string, unknown> {
	return !!value && typeof value === 'object' && !Array.isArray(value);
}

function text(value: unknown): value is string {
	return typeof value === 'string' && value.trim().length > 0
		&& !/[\u007f\u202a-\u202e\u2066-\u2069]/u.test(value)
		&& !Array.from(value).some(c => c.charCodeAt(0) < 32);
}

function count(value: unknown): value is number {
	return typeof value === 'number' && Number.isSafeInteger(value) && value >= 0;
}

type After = PendingAgentAction['diff']['after'];

// Only the bridge's flat creation diff is understood. Never elide an unknown
// operation or turn absent replay counters into a reassuring zero.
function validAfter(value: unknown): value is After {
	if (!record(value) || Object.keys(value).length !== 6 || value.windowDays !== 90
		|| !count(value.matchCount) || value.matchCount > 1000 || !count(value.hurtCount)
		|| value.hurtCount > value.matchCount || value.hurtWarning !== (value.hurtCount > 0)) return false;
	const { rule, hurtBreakdown, hurtCount } = value;
	if (!record(hurtBreakdown) || Object.keys(hurtBreakdown).length !== 4) return false;
	let total = 0;
	for (const reason of ['replied', 'marked', 'trusted', 'rescued']) {
		const n = hurtBreakdown[reason];
		if (!count(n) || n > hurtCount) return false;
		total += n;
	}
	return total >= hurtCount && record(rule) && Object.keys(rule).length === 3 && text(rule.name)
		&& Array.isArray(rule.conditions) && rule.conditions.length > 0 && rule.conditions.length <= 20
		&& rule.conditions.every((term: unknown) => record(term) && Object.keys(term).length === 3
			&& text(term.field) && ['from_addr', 'sender_domain', 'subject', 'list_id'].includes(term.field)
			&& (term.op === 'equals' || term.op === 'contains') && text(term.value))
		&& Array.isArray(rule.actions) && rule.actions.length > 0 && rule.actions.length <= 20
		&& rule.actions.every((action: unknown) => record(action) && Object.keys(action).length === 1
			&& text(action.type) && ['archive', 'mute_thread', 'mark_read', 'flag'].includes(action.type));
}

export function previewRuleProposal(action: Action, row: ReturnType<typeof reviewGrant>, now: number) {
	const { payload } = action;
	const created = Date.parse(action.createdAt);
	const expires = Date.parse(action.expiresAt);
	if (!row?.canPropose || now >= row.validUntil || action.toolName !== 'rules_propose' || action.requiredScope !== 'mail:act'
		|| action.grantRevoked !== false || action.agentAccessEnabled !== true
		|| action.agentGrantId !== row.grant.key.grantId || action.clientId !== row.clientId
		|| action.grantName !== row.grantName || !/^[a-f0-9]{64}$/.test(action.payloadSha256)
		|| !uuid(action.actionId) || !positive(now) || !positive(created) || !positive(expires)
		|| created < row.grant.createdAt || created > now || expires <= created || expires - created > row.maxPendingMs
		|| !record(payload) || Object.keys(payload).length !== 7 || !record(payload.key)
		|| Object.keys(payload.key).length !== 3 || payload.key.domainId !== row.grant.key.domainId
		|| payload.key.ownerId !== row.grant.key.ownerId || payload.key.grantId !== action.agentGrantId
		|| payload.tool !== action.toolName || payload.actionId !== action.actionId
		|| payload.createdAt !== created || payload.expiresAt !== expires || payload.status !== 'pending'
		|| action.decidedAt !== null || action.resultSummary !== null || action.errorDetail !== null) return null;
	if (action.status === 'expired' || (action.status === 'pending' && now >= expires)) {
		return { status: 'expired' } as const;
	}
	if (action.status !== 'pending') return null;
	const diff = payload.diff;
	if (!record(diff) || Object.keys(diff).length !== 2 || diff.before !== null || !validAfter(diff.after)) return null;
	const { rule, matchCount, hurtCount } = diff.after;
	return {
		status: hurtCount > 0 ? 'collision' : 'ready',
		name: rule.name,
		conditions: JSON.stringify(rule.conditions, null, 2),
		actions: JSON.stringify(rule.actions, null, 2),
		matchCount, hurtCount, expires,
	} as const;
}
