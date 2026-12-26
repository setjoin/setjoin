import { AGENT_SCOPE_GROUPS, agentScopeLabelKey, isAgentScope } from '../agent/scopes';
import { parseLoginReturnTo } from '../auth/returnTo';
import type { ApprovalStatus } from '../types/approvals';

// Stage 0 uses synthetic references only. Resuming a task can only open a fresh preview.
export function reviewAgentReturn(original: string, returnTo: string | null) {
	const task = parseLoginReturnTo(original);
	return task && task === parseLoginReturnTo(returnTo) ? 'preview' : 'reopen-original';
}

type Labels = Readonly<Record<string, string>>;

export function describeAgentScope(raw: string, labels: Labels) {
	const key = agentScopeLabelKey(raw);
	const value = key && Object.hasOwn(labels, key) ? labels[key] : null;
	const text = typeof value === 'string' ? value.trim() : null;
	const group = AGENT_SCOPE_GROUPS.find(({ scopes }) => scopes.some((id) => id === raw));
	return Object.freeze({
		raw,
		group: group?.id ?? null,
		label: text && text !== key && text !== raw ? text : null
	});
}

/** A reference identifies one immutable action, target and policy revision in the fixture. */
export interface Webmail06ApprovalPolicy {
	readonly agentAccessEnabled?: boolean;
	readonly asOfMs: number;
	readonly reviewedRef: string;
	readonly approverUserId: number;
	readonly request?: Readonly<{
		ref: string;
		requesterUserId: number;
		assignedApproverUserId: number;
		status: ApprovalStatus;
		expiresAtMs: number;
		grantId: string;
		clientId: string;
		scopes: readonly string[];
	}>;
	readonly grant?: Readonly<{
		id: string;
		userId: number;
		clientId: string;
		status: 'active' | 'revoked' | 'expired';
		scopes: readonly string[];
	}>;
	readonly client?: Readonly<{
		id: string;
		allowedScopes: readonly string[];
	}>;
	readonly maxScopes?: readonly string[];
}

function validUserId(id: number): boolean {
	return Number.isSafeInteger(id) && id > 0;
}

function validRef(ref: string): boolean {
	return typeof ref === 'string' && ref.trim().length > 0 && ref === ref.trim();
}

function scopeList(value: unknown): value is readonly string[] {
	if (!Array.isArray(value)) return false;
	for (const scope of value) {
		if (typeof scope !== 'string') return false;
	}
	return true;
}

function validScopes(scopes: readonly string[] | undefined): scopes is readonly string[] {
	return scopeList(scopes) && scopes.length > 0 && scopes.every(isAgentScope) &&
		new Set(scopes).size === scopes.length;
}

// This models an independent organizational review, separate from personal OAuth consent.
function denialReason(input: Webmail06ApprovalPolicy) {
	const { request, grant, client, approverUserId, asOfMs, maxScopes } = input;
	if (input.agentAccessEnabled !== true) return 'access-disabled';
	if (!request || request.status !== 'pending') return 'not-pending';
	if (!validRef(request.ref) || request.ref !== input.reviewedRef) return 'stale-preview';
	if (!Number.isSafeInteger(asOfMs) || asOfMs <= 0 ||
		!Number.isSafeInteger(request.expiresAtMs) || request.expiresAtMs <= asOfMs) {
		return 'expired-or-invalid-time';
	}
	if (!validUserId(request.requesterUserId) || !validUserId(approverUserId)) return 'invalid-identity';
	if (request.requesterUserId === approverUserId) return 'self-approval';
	if (request.assignedApproverUserId !== approverUserId) return 'wrong-approver';
	if (!grant || grant.status !== 'active' || !validRef(grant.id) ||
		grant.id !== request.grantId || grant.userId !== request.requesterUserId) {
		return 'grant-mismatch';
	}
	if (!client || !validRef(client.id) || client.id !== request.clientId ||
		client.id !== grant.clientId) return 'client-mismatch';
	if (!validScopes(request.scopes) || !validScopes(grant.scopes) ||
		!validScopes(client.allowedScopes) || !validScopes(maxScopes)) return 'invalid-scopes';
	for (const scope of request.scopes) {
		if (!grant.scopes.includes(scope) || !client.allowedScopes.includes(scope) ||
			!maxScopes.includes(scope)) return 'scope-denied';
	}
	return null;
}

export function evaluateWebmail06ApprovalPolicy(input: Webmail06ApprovalPolicy, labels: Labels = {}) {
	const requested = input.request?.scopes;
	const scopes = Object.freeze(scopeList(requested)
		? requested.map((raw) => describeAgentScope(raw, labels))
		: []);
	const reason = denialReason(input) ??
		(scopes.some(({ label, group }) => !label || !group) ? 'missing-label' : null);
	return Object.freeze({
		decision: reason ? 'deny' : 'eligible-for-review',
		reason,
		scopes,
		rolloutEnabled: false
	} as const);
}
