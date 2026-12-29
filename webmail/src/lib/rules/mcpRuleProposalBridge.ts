import { SvelteDate, SvelteMap, SvelteSet } from 'svelte/reactivity';
import { AGENT_SCOPES, isAgentScope, type AgentScope } from '../agent/scopes';

// Synthetic, already attributed inputs. All clocks are UTC epoch milliseconds.
// No tool registration, authority, rule execution, grant update or persistence.
const DAY = 86_400_000;
const PENDING_TTL = 15 * 60_000;
const MAX_CONDITION_BYTES = 16 * 1024;
const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;

function validId(id: string): boolean {
	return typeof id === 'string' && UUID.test(id) && id !== '00000000-0000-0000-0000-000000000000';
}

function validTime(ms: number): boolean {
	return Number.isSafeInteger(ms) && ms >= 0 && ms <= 8_640_000_000_000_000;
}

type GrantKey = Readonly<{ domainId: number; ownerId: number; grantId: string }>;

function validKey(key: GrantKey): boolean {
	return Number.isSafeInteger(key?.domainId) && key.domainId > 0
		&& Number.isSafeInteger(key.ownerId) && key.ownerId > 0 && validId(key.grantId);
}

function sameGrant(a: GrantKey, b: GrantKey): boolean {
	return a.domainId === b.domainId && a.ownerId === b.ownerId && a.grantId === b.grantId;
}

function copyKey({ domainId, ownerId, grantId }: GrantKey): GrantKey {
	return Object.freeze({ domainId, ownerId, grantId });
}

export const RULE_TOOL_SCOPES = Object.freeze({
	rules_list: 'mail:read',
	rules_preview: 'mail:read',
	rules_propose: 'mail:act'
} as const);

export type RuleAccess = Readonly<{
	bridgeEnabled?: boolean;
	agentAccess: boolean;
	policyGateAllowed: boolean;
	key: GrantKey;
	scopes: readonly AgentScope[];
	now: number;
}>;

function permitted(access: RuleAccess, tool: keyof typeof RULE_TOOL_SCOPES): boolean {
	return access.bridgeEnabled === true && access.agentAccess === true
		&& access.policyGateAllowed === true && validKey(access.key) && validTime(access.now)
		&& Array.isArray(access.scopes) && access.scopes.includes(RULE_TOOL_SCOPES[tool]);
}

// A flat AND program with parameterless organizing actions for Stage 0.
const fields = ['from_addr', 'sender_domain', 'subject', 'list_id'] as const;
const actions = ['archive', 'mute_thread', 'mark_read', 'flag'] as const;
type Condition = Readonly<{
	field: typeof fields[number];
	op: 'equals' | 'contains';
	value: string;
}>;
type Action = Readonly<{ type: typeof actions[number] }>;
type Rule = Readonly<{
	name: string;
	conditions: readonly Condition[];
	actions: readonly Action[];
}>;
type RuleSummary = Readonly<{ id: number; name: string; enabled: boolean }>;
const reasons = ['replied', 'marked', 'trusted', 'rescued'] as const;
type HurtReason = typeof reasons[number];

/** Complete, unique Inbox matches for this exact draft, supplied by the fixture. */
export type RuleReplay = Readonly<{
	rule: Rule;
	matches: readonly Readonly<{
		messageId: number;
		receivedAt: number;
		hurtReasons: readonly HurtReason[];
	}>[];
}>;

export type RuleRequest =
	| Readonly<{ tool: 'rules_list'; rules: readonly RuleSummary[] }>
	| Readonly<{ tool: 'rules_preview'; replay: RuleReplay }>
	| Readonly<{ tool: 'rules_propose'; replay: RuleReplay; actionId: string }>;

function plainText(value: string): boolean {
	return typeof value === 'string' && value.trim().length > 0
		&& !Array.from(value).some(c => c.charCodeAt(0) < 32 || c.charCodeAt(0) === 127);
}

function snapshotRule(rule: Rule): Rule | null {
	if (!rule || !plainText(rule.name) || Object.keys(rule).length !== 3
		|| !Array.isArray(rule.conditions) || !rule.conditions.length || rule.conditions.length > 20
		|| !Array.isArray(rule.actions) || !rule.actions.length || rule.actions.length > 20) return null;
	for (const term of rule.conditions) {
		if (!term || Object.keys(term).length !== 3 || !fields.includes(term.field)
			|| (term.op !== 'equals' && term.op !== 'contains')
			|| term.value?.length > MAX_CONDITION_BYTES || !plainText(term.value)) return null;
	}
	if (new TextEncoder().encode(JSON.stringify(rule.conditions)).length > MAX_CONDITION_BYTES) return null;
	for (const action of rule.actions) {
		if (!action || Object.keys(action).length !== 1 || !actions.includes(action.type)) return null;
	}
	return Object.freeze({
		name: rule.name,
		conditions: Object.freeze(rule.conditions.map(({ field, op, value }) =>
			Object.freeze({ field, op, value }))),
		actions: Object.freeze(rule.actions.map(({ type }) => Object.freeze({ type })))
	});
}

function preview(replay: RuleReplay, now: number) {
	if (!Array.isArray(replay?.matches) || replay.matches.length > 1000) return null;
	const draft = snapshotRule(replay.rule);
	if (!draft) return null;
	const ids = new SvelteSet<number>();
	const breakdown = { replied: 0, marked: 0, trusted: 0, rescued: 0 };
	let matchCount = 0;
	let hurtCount = 0;
	for (const match of replay.matches) {
		if (!match || !Array.isArray(match.hurtReasons)) return null;
		const { messageId, receivedAt, hurtReasons }: RuleReplay['matches'][number] = match;
		if (!Number.isSafeInteger(messageId) || messageId <= 0 || ids.has(messageId)
			|| !validTime(receivedAt) || receivedAt > now
			|| hurtReasons.length > reasons.length || hurtReasons.some(reason => !reasons.includes(reason))) return null;
		ids.add(messageId);
		if (receivedAt < now - 90 * DAY) continue;
		matchCount++;
		if (hurtReasons.length) hurtCount++;
		for (const reason of new SvelteSet<HurtReason>(hurtReasons)) breakdown[reason]++;
	}
	return Object.freeze({
		rule: draft, windowDays: 90, matchCount, hurtCount,
		hurtBreakdown: Object.freeze(breakdown), hurtWarning: hurtCount > 0
	});
}

export type PendingAgentAction = Readonly<{
	status: 'pending';
	tool: 'rules_propose';
	key: GrantKey;
	actionId: string;
	createdAt: number;
	expiresAt: number;
	diff: Readonly<{ before: null; after: NonNullable<ReturnType<typeof preview>> }>;
}>;

function stage(access: RuleAccess, actionId: string, after: PendingAgentAction['diff']['after']) {
	const expiresAt = access.now + PENDING_TTL;
	if (!validId(actionId) || !validTime(expiresAt)) return invalid;
	const pending: PendingAgentAction = Object.freeze({
		status: 'pending', tool: 'rules_propose', key: copyKey(access.key),
		actionId, createdAt: access.now, expiresAt, diff: Object.freeze({ before: null, after })
	});
	// Separate human review data from the three agent-facing confirmation views.
	const url = `/agent/confirm/${actionId}`;
	const expiry = new SvelteDate(expiresAt).toISOString();
	const summary = 'Review proposed mail rule';
	const status = 'confirmation_required';
	const ticket = Object.freeze({ status, action_id: actionId, confirm_url: url, expires_at: expiry, summary });
	const elicitation = Object.freeze({ mode: 'url', elicitationId: actionId, url, message: summary });
	return Object.freeze({
		status, pending,
		agent: Object.freeze({
			'/mcp': Object.freeze({
				code: -32042,
				data: Object.freeze({ ...ticket, elicitations: Object.freeze([elicitation]) })
			}),
			'/api/v1/agent/*': Object.freeze({ status, actionId, confirmUrl: url, expiresAt: expiry, summary }),
			'setjoin-agent': ticket
		})
	} as const);
}

const invalid = Object.freeze({ status: 'invalid' } as const);

export function runRuleTool(access: RuleAccess, request: RuleRequest) {
	if (!permitted(access, request.tool)) return Object.freeze({ status: 'denied' } as const);
	if (request.tool === 'rules_list') {
		const ids = new SvelteSet<number>();
		if (request.rules.length > 25) return invalid;
		for (const { id, name, enabled } of request.rules) {
			if (!Number.isSafeInteger(id) || id <= 0 || ids.has(id)
				|| !plainText(name) || typeof enabled !== 'boolean') return invalid;
			ids.add(id);
		}
		const rules = request.rules.map(({ id, name, enabled }) => Object.freeze({ id, name, enabled }));
		return Object.freeze({ status: 'listed', rules: Object.freeze(rules) } as const);
	}
	const result = preview(request.replay, access.now);
	if (!result) return invalid;
	if (request.tool === 'rules_preview') return Object.freeze({ status: 'previewed', result } as const);
	return stage(access, request.actionId, result);
}

type ProposalState = PendingAgentAction | Readonly<{
	status: 'approved' | 'rejected';
	actionId: string;
}>;

function validCreationDiff(diff: PendingAgentAction['diff']): boolean {
	if (diff?.before !== null || !diff.after || !snapshotRule(diff.after.rule)) return false;
	const { windowDays, matchCount, hurtCount, hurtBreakdown, hurtWarning } = diff.after;
	if (windowDays !== 90 || !Number.isSafeInteger(matchCount) || matchCount < 0 || matchCount > 1000
		|| !Number.isSafeInteger(hurtCount) || hurtCount < 0 || hurtCount > matchCount
		|| hurtWarning !== (hurtCount > 0) || !hurtBreakdown) return false;
	// A message can have several reasons, but must have at least one to count as hurt.
	let total = 0;
	for (const reason of reasons) {
		const count = hurtBreakdown[reason];
		if (!Number.isSafeInteger(count) || count < 0 || count > hurtCount) return false;
		total += count;
	}
	return total >= hurtCount;
}

/** Supply the latest state on each transition. Atomic consumption belongs to the server. */
export function decideRuleProposal(current: ProposalState, access: RuleAccess, review: Readonly<{
	actionId: string;
	interactiveHuman: boolean;
	decision: 'approve' | 'reject';
	withinRuleCaps: boolean;
}>): ProposalState | null {
	if (current.status !== 'pending' || current.tool !== 'rules_propose'
		|| !validId(current.actionId) || !validKey(current.key)
		|| !validTime(current.createdAt) || !validTime(current.expiresAt)
		|| current.expiresAt <= current.createdAt || current.expiresAt - current.createdAt > PENDING_TTL
		|| review.interactiveHuman !== true
		|| review.actionId !== current.actionId || !validKey(access.key) || !sameGrant(current.key, access.key)
		|| !validTime(access.now) || access.now < current.createdAt || access.now >= current.expiresAt) return null;
	if (review.decision === 'reject') return Object.freeze({ status: 'rejected', actionId: current.actionId });
	if (review.decision !== 'approve' || review.withinRuleCaps !== true
		|| !permitted(access, current.tool) || !validCreationDiff(current.diff)) return null;
	return Object.freeze({ status: 'approved', actionId: current.actionId });
}

// Mirrors the trusted evidence in server/crates/domains/agent/src/recommendations.rs.
// scope_denied_BZ330 requires verified scope attribution. Generic errors are "other".
export type GrantEvent = Readonly<{
	key: GrantKey;
	at: number;
	scope: AgentScope;
}> & (
	| Readonly<{
		source: 'audit';
		id: number;
		outcome: 'success' | 'confirmation_required' | 'scope_denied_BZ330' | 'other';
	}>
	| Readonly<{ source: 'pending'; id: string; outcome: 'human_rejection' | 'other' }>
);

export type GrantSnapshot = Readonly<{
	key: GrantKey;
	revision: number;
	storedScopes: readonly AgentScope[];
	createdAt: number;
	latestScopeAddition: number | null;
	lastUsedAt: number;
	idleTtlSeconds: number;
	expiresAt: number;
	ownerActive: boolean;
	agentAccess: boolean;
	revoked: boolean;
}>;

export type GrantHistory = Readonly<{
	from: number;
	through: number;
	complete: boolean;
	events: readonly GrantEvent[];
}>;

export type GrantNarrowing = Readonly<{
	key: GrantKey;
	revision: number;
	remove: readonly AgentScope[];
	keep: readonly AgentScope[];
	requiresHumanStepUp: true;
}>;

function reviewable(grant: GrantSnapshot, now: number): boolean {
	const { createdAt, latestScopeAddition, expiresAt, lastUsedAt, idleTtlSeconds, storedScopes } = grant;
	return validKey(grant.key) && Number.isSafeInteger(grant.revision) && grant.revision > 0
		&& grant.agentAccess === true && grant.ownerActive === true && grant.revoked === false
		&& validTime(now) && validTime(createdAt) && validTime(expiresAt)
		&& expiresAt > now && expiresAt - createdAt <= 90 * DAY
		&& latestScopeAddition !== null && validTime(latestScopeAddition)
		&& latestScopeAddition >= createdAt && latestScopeAddition <= now - 14 * DAY
		&& validTime(lastUsedAt) && lastUsedAt >= createdAt && lastUsedAt <= now
		&& Number.isInteger(idleTtlSeconds) && idleTtlSeconds >= 60 && idleTtlSeconds <= 7_776_000
		&& now - lastUsedAt < idleTtlSeconds * 1000
		&& storedScopes.length > 0 && storedScopes.length <= AGENT_SCOPES.length
		&& new SvelteSet(storedScopes).size === storedScopes.length && storedScopes.every(isAgentScope);
}

function attributed(event: GrantEvent, grant: GrantSnapshot, now: number): boolean {
	if (!sameGrant(event.key, grant.key) || !isAgentScope(event.scope)
		|| !validTime(event.at) || event.at < grant.createdAt || event.at > now) return false;
	if (event.source === 'pending') {
		return validId(event.id) && event.scope.endsWith(':act')
			&& (event.outcome === 'human_rejection' || event.outcome === 'other');
	}
	if (event.source !== 'audit' || !Number.isSafeInteger(event.id) || event.id <= 0) return false;
	return event.outcome === 'success' || event.outcome === 'scope_denied_BZ330' || event.outcome === 'other'
		|| (event.outcome === 'confirmation_required' && event.scope.endsWith(':act'));
}

/** For authorized Connected Agents and Admin Agent Access views only. */
export function adviseAgentGrant(grant: GrantSnapshot, history: GrantHistory, now: number) {
	const start = now - 14 * DAY;
	if (!reviewable(grant, now) || history.complete !== true || !validTime(history.from)
		|| history.from > start || history.through !== now || history.events.length > 4096) return null;

	const seen = new SvelteMap<number | string, GrantEvent>();
	const used = new SvelteSet<AgentScope>();
	const denials = new SvelteMap<AgentScope, number>();
	const rejections = new SvelteMap<AgentScope, number>();
	for (const event of history.events) {
		if (!attributed(event, grant, now)) return null;
		const { id, at, scope, outcome } = event;
		const prior = seen.get(id);
		if (prior) {
			if (prior.at !== at || prior.scope !== scope || prior.outcome !== outcome) return null;
			continue;
		}
		seen.set(id, event);
		if (at < start) continue;
		if (event.source === 'audit') {
			if (outcome === 'success' || outcome === 'confirmation_required') used.add(scope);
			if (outcome === 'scope_denied_BZ330') denials.set(scope, (denials.get(scope) ?? 0) + 1);
		} else if (outcome === 'human_rejection') {
			rejections.set(scope, (rejections.get(scope) ?? 0) + 1);
		}
	}

	// A repeated signal merits review even for a removed scope. It never adds rights.
	const signals = AGENT_SCOPES.flatMap(scope => {
		const scopeDenials = denials.get(scope) ?? 0;
		const humanRejections = rejections.get(scope) ?? 0;
		return scopeDenials >= 2 || humanRejections >= 2
			? [Object.freeze({ scope, scopeDenials, humanRejections })] : [];
	});
	const stored = AGENT_SCOPES.filter(scope => grant.storedScopes.includes(scope));
	const keep = stored.filter(scope => used.has(scope));
	const narrowing: GrantNarrowing | null = keep.length > 0 && keep.length < stored.length ? Object.freeze({
		key: copyKey(grant.key), revision: grant.revision,
		remove: Object.freeze(stored.filter(scope => !used.has(scope))),
		keep: Object.freeze(keep), requiresHumanStepUp: true
	}) : null;
	return Object.freeze({ signals: Object.freeze(signals), narrowing });
}

/** Check the reviewed change against fresh evidence. This cannot issue or modify a grant. */
export function canConfirmNarrowing(
	reviewed: GrantNarrowing, grant: GrantSnapshot, history: GrantHistory, now: number,
	review: Readonly<{ interactiveHuman: boolean; approved: boolean; freshStepUp: boolean }>
): boolean {
	if (review.interactiveHuman !== true || review.approved !== true || review.freshStepUp !== true
		|| !sameGrant(reviewed.key, grant.key) || reviewed.revision !== grant.revision) return false;
	const current = adviseAgentGrant(grant, history, now)?.narrowing;
	return !!current && current.keep.length === reviewed.keep.length
		&& current.remove.length === reviewed.remove.length
		&& current.keep.every((scope, index) => reviewed.keep[index] === scope)
		&& current.remove.every((scope, index) => reviewed.remove[index] === scope);
}
