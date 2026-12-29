import type { AdminAgentGrantItem, AdminAgentGrantsResponse } from '$lib/admin/agentAccess';
import { AGENT_SCOPE_GROUPS, isAgentScope, type AgentScopeGroupId } from '$lib/agent/scopes';
import { parseAdminTimestamp } from '../../adminTimestamp';

export type Grant = Pick<AdminAgentGrantItem,
	'id' | 'clientId' | 'userId' | 'userEmail' | 'name' | 'scopes' | 'expiresAt'
	| 'revokedAt' | 'pendingActionCount' | 'allowDelegatedMailboxes'
>;

export function grantPermissions(permissions: readonly string[]) {
	const manage = permissions.includes('roles.manage');
	const read = manage || permissions.includes('access.policy_read') || permissions.includes('users.read');
	const revoke = manage || permissions.includes('access.policy_write') || permissions.includes('users.suspend');
	return { read, revoke: read && revoke };
}

function validId(value: number) {
	return Number.isSafeInteger(value) && value > 0;
}

function validRef(value: string) {
	return typeof value === 'string' && value.length > 0 && value === value.trim();
}

export function active(grant: Grant, now: number) {
	return grant.revokedAt === null && validId(now) && parseAdminTimestamp(grant.expiresAt) > now;
}

// Project only the fields displayed in this view. Never retain token metadata.
export function grantPage(data: AdminAgentGrantsResponse) {
	if (!data || !Array.isArray(data.grants) || !Number.isSafeInteger(data.total) ||
		data.total < data.grants.length || typeof data.hasMore !== 'boolean') return null;

	const grants: Grant[] = [];
	const ids = new Set<string>();
	for (const item of data.grants) {
		if (!item || !validRef(item.id) || ids.has(item.id) ||
			!/^[\da-f]{8}-[\da-f]{4}-[\da-f]{4}-[\da-f]{4}-[\da-f]{12}$/i.test(item.id) ||
			!validId(item.userId) || !validRef(item.userEmail) ||
			typeof item.name !== 'string' || typeof item.clientId !== 'string' ||
			typeof item.allowDelegatedMailboxes !== 'boolean' ||
			!Number.isSafeInteger(item.pendingActionCount) || item.pendingActionCount < 0 ||
			!Array.isArray(item.scopes) || !item.scopes.every(validRef) ||
			!Number.isFinite(parseAdminTimestamp(item.expiresAt)) ||
			item.revokedAt !== null) return null;
		ids.add(item.id);
		const { id, userId, userEmail, name, clientId, scopes, expiresAt,
			revokedAt, pendingActionCount, allowDelegatedMailboxes } = item;
		grants.push({ id, userId, userEmail, name, clientId, scopes: [...new Set(scopes)],
			expiresAt, revokedAt, pendingActionCount, allowDelegatedMailboxes });
	}
	return { grants, total: data.total, hasMore: data.hasMore };
}

// Review evidence only, never execution authority. The current admin list supplies
// neither an external grant nor a human decision. Never infer either from :act.
// actionRef identifies one immutable request including its destination and payload.
export interface EgressReview {
	readonly actionRef: string;
	readonly externalGrant?: {
		grantId: string;
		userId: number;
		clientId: string;
		actionRef: string;
		expiresAt: number;
	};
	readonly approval?: {
		grantId: string;
		actionRef: string;
		kind: 'human' | 'agent';
		approverId: number;
		approved: boolean;
		expiresAt: number;
	};
}

function egressStatus(
	grant: Grant, now: number, review?: EgressReview
): 'noEgress' | 'needsHuman' | 'approved' {
	const external = review?.externalGrant;
	if (!external || !review || !validRef(review.actionRef) ||
		!validRef(grant.id) || !validRef(grant.clientId) || !validId(grant.userId) ||
		external.grantId !== grant.id || external.clientId !== grant.clientId ||
		external.userId !== grant.userId || external.actionRef !== review.actionRef ||
		!validId(external.expiresAt) || external.expiresAt <= now) return 'noEgress';

	const decision = review.approval;
	if (!decision || decision.kind !== 'human' || !validId(decision.approverId) ||
		decision.approved !== true || decision.grantId !== grant.id ||
		decision.actionRef !== review.actionRef || !validId(decision.expiresAt) ||
		decision.expiresAt <= now) return 'needsHuman';
	return 'approved';
}

export function reviewGrant(grant: Grant, now: number, review?: EgressReview) {
	const live = active(grant, now);
	const scopes = new Set(grant.scopes);
	function group(id: AgentScopeGroupId) {
		const known = AGENT_SCOPE_GROUPS.find((entry) => entry.id === id);
		return live && known ? known.scopes.filter((scope) => scopes.has(scope)) : [];
	}

	return {
		live,
		read: group('read'),
		mutate: group('write_local'),
		act: group('act'),
		unknown: [...scopes].filter((scope) => !isAgentScope(scope)),
		egress: live ? egressStatus(grant, now, review) : 'noEgress'
	} as const;
}

// Require the very row that opened the dialog. Refreshing invalidates consent
// even if the replacement page contains a grant with the same id.
export function revokeTarget(
	selection: Grant | null, rows: readonly Grant[], permitted: boolean, busy: boolean, now: number
) {
	return permitted && !busy && selection && rows.includes(selection) && active(selection, now)
		? selection : null;
}

export function cancelledCount(grant: Grant, receipt: unknown): number | null {
	if (!receipt || typeof receipt !== 'object' ||
		!('revoked' in receipt) || receipt.revoked !== true ||
		!('grantId' in receipt) || receipt.grantId !== grant.id ||
		!('userId' in receipt) || receipt.userId !== grant.userId ||
		!('cancelledPendingActions' in receipt)) return null;
	const count = receipt.cancelledPendingActions;
	return typeof count === 'number' && Number.isSafeInteger(count) && count >= 0 ? count : null;
}
