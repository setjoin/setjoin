import { describe, expect, it } from 'vitest';
import type { AdminAgentGrantItem } from '$lib/admin/agentAccess';
import { AGENT_SCOPES } from '$lib/agent/scopes';
import { copy } from './copy';
import {
	cancelledCount, grantPage, grantPermissions, reviewGrant, revokeTarget,
	type EgressReview, type Grant
} from './grants';

const now = Date.parse('2026-01-01T12:00:00Z');
const grant: Grant = {
	id: '00000000-0000-4000-8000-000000000001',
	userId: 7,
	userEmail: 'owner@example.invalid',
	name: 'Calendar assistant',
	clientId: 'calendar-assistant',
	scopes: ['calendar:read'],
	expiresAt: '2026-01-01T13:00:00Z',
	revokedAt: null,
	pendingActionCount: 2,
	allowDelegatedMailboxes: false
};
const item: AdminAgentGrantItem = {
	...grant,
	tokenKind: 'oauth',
	tokenPrefix: null,
	userDisplayName: 'Owner',
	createdAt: '2026-01-01T10:00:00Z',
	lastUsedAt: '2026-01-01T11:00:00Z',
	revokedReason: null
};
const actionRef = 'action-1';
const evidence = {
	actionRef,
	externalGrant: {
		actionRef, grantId: grant.id, userId: grant.userId, clientId: grant.clientId, expiresAt: now + 1000
	},
	approval: {
		actionRef, grantId: grant.id, kind: 'human', approverId: 9, approved: true, expiresAt: now + 500
	}
} satisfies EgressReview;

describe('agent grant boundaries', () => {
	it('keeps all supported scopes in exactly one group without inferring egress', () => {
		const scopes = [...AGENT_SCOPES].reverse();
		expect(reviewGrant({ ...grant, scopes }, now)).toStrictEqual({
			live: true,
			read: ['mail:read', 'calendar:read', 'drive:read', 'chat:read'],
			mutate: ['mail:write_local', 'calendar:write_local', 'drive:write_local'],
			act: ['mail:act', 'calendar:act', 'drive:act', 'chat:act'],
			unknown: [],
			egress: 'noEgress'
		});
	});

	it.each([
		{ scope: 'mail:read', read: ['mail:read'], mutate: [], act: [] },
		{ scope: 'drive:write_local', read: [], mutate: ['drive:write_local'], act: [] },
		{ scope: 'chat:act', read: [], mutate: [], act: ['chat:act'] }
	])('does not widen $scope or count it twice', ({ scope, read, mutate, act }) => {
		expect(reviewGrant({ ...grant, scopes: [scope, scope], allowDelegatedMailboxes: true }, now))
			.toStrictEqual({ live: true, read, mutate, act, unknown: [], egress: 'noEgress' });
	});

	it('does not interpret unknown, wildcard or lookalike scope strings', () => {
		const scopes = ['*:read', 'mail:egress', 'external-egress', 'chat:write_local', 'MAIL:ACT', 'mail:read '];
		expect(reviewGrant({ ...grant, scopes }, now)).toStrictEqual({
			live: true, read: [], mutate: [], act: [], unknown: scopes, egress: 'noEgress'
		});
	});

	it('needs a separate, current external grant for the same owner, client and action', () => {
		expect(reviewGrant(grant, now, { actionRef, approval: evidence.approval }).egress).toBe('noEgress');
		for (const change of [
			{ grantId: 'other' }, { userId: 8 }, { clientId: 'other' }, { actionRef: 'other' },
			{ expiresAt: now }, { expiresAt: Number.NaN }
		]) {
			expect(reviewGrant(grant, now, {
				...evidence, externalGrant: { ...evidence.externalGrant, ...change }
			}).egress).toBe('noEgress');
		}
	});

	it('requires an explicit, current human decision for the exact grant and action', () => {
		const { externalGrant, approval } = evidence;
		expect(reviewGrant(grant, now, { actionRef, externalGrant }).egress).toBe('needsHuman');
		for (const change of [
			{ kind: 'agent' as const }, { approverId: 0 }, { approverId: 1.5 }, { approved: false },
			{ grantId: 'other' }, { actionRef: 'other' }, { expiresAt: now }, { expiresAt: Infinity }
		]) {
			expect(reviewGrant(grant, now, {
				actionRef, externalGrant, approval: { ...approval, ...change }
			}).egress).toBe('needsHuman');
		}
		expect(reviewGrant(grant, now, evidence)).toStrictEqual({
			live: true, read: ['calendar:read'], mutate: [], act: [], unknown: [], egress: 'approved'
		});
	});

	it('drops every permission immediately on revocation, expiration or invalid time', () => {
		const full = { ...grant, scopes: [...AGENT_SCOPES] };
		for (const row of [
			{ ...full, revokedAt: '2026-01-01T11:59:59Z' },
			{ ...full, expiresAt: '2026-01-01T12:00:00Z' },
			{ ...full, expiresAt: '2026-02-29T12:00:00Z' },
			{ ...full, expiresAt: 'invalid' }
		]) {
			expect(reviewGrant(row, now, evidence)).toStrictEqual({
				live: false, read: [], mutate: [], act: [], unknown: [], egress: 'noEgress'
			});
			expect(revokeTarget(row, [row], true, false, now)).toBeNull();
		}
		expect(reviewGrant(full, Number.NaN, evidence).live).toBe(false);
	});
});

describe('admin review and immediate revocation', () => {
	it('requires both list access and revocation permission', () => {
		expect(grantPermissions([])).toStrictEqual({ read: false, revoke: false });
		expect(grantPermissions(['users.suspend'])).toStrictEqual({ read: false, revoke: false });
		expect(grantPermissions(['users.read'])).toStrictEqual({ read: true, revoke: false });
		expect(grantPermissions(['access.policy_read'])).toStrictEqual({ read: true, revoke: false });
		for (const perms of [
			['roles.manage'], ['users.read', 'users.suspend'], ['access.policy_read', 'access.policy_write']
		]) {
			expect(grantPermissions(perms)).toStrictEqual({ read: true, revoke: true });
		}
	});

	it('projects only review fields and rejects malformed or ambiguous list responses', () => {
		const page = { grants: [item], total: 1, hasMore: false };
		expect(grantPage(page)).toStrictEqual({ ...page, grants: [grant] });
		expect(grantPage({ ...page, total: 2, grants: [item, item] })).toBeNull();
		expect(grantPage({ ...page, total: 0 })).toBeNull();
		for (const change of [
			{ id: '../other' }, { userId: 0 }, { userEmail: '' }, { pendingActionCount: -1 },
			{ revokedAt: item.createdAt }, { expiresAt: '' }, { expiresAt: '2026-04-31T00:00:00Z' }, { scopes: [''] }
		]) {
			expect(grantPage({ ...page, grants: [{ ...item, ...change }] })).toBeNull();
		}
	});

	it('rejects cancellation, stale selections, lost permission and duplicate confirmation', () => {
		expect(revokeTarget(null, [grant], true, false, now)).toBeNull();
		expect(revokeTarget(grant, [{ ...grant }], true, false, now)).toBeNull();
		expect(revokeTarget(grant, [grant], false, false, now)).toBeNull();
		expect(revokeTarget(grant, [grant], true, true, now)).toBeNull();
		expect(revokeTarget(grant, [grant], true, false, now)).toBe(grant);
	});

	it('accepts only an affirmative matching receipt with a valid cancellation count', () => {
		const receipt = { revoked: true, grantId: grant.id, userId: grant.userId, cancelledPendingActions: 0 };
		expect(cancelledCount(grant, receipt)).toBe(0);
		expect(cancelledCount(grant, { ...receipt, cancelledPendingActions: 3 })).toBe(3);
		for (const response of [
			null, undefined, {}, { revoked: true }, { ...receipt, revoked: false }, { ...receipt, revoked: 'true' },
			{ ...receipt, grantId: 'other' }, { ...receipt, userId: 8 },
			...[-1, 0.25, Infinity, '2', null, undefined].map((cancelledPendingActions) => ({
				...receipt, cancelledPendingActions
			}))
		]) {
			expect(cancelledCount(grant, response)).toBeNull();
		}
	});
});

describe('localized review', () => {
	it('keeps all labels present and the confirmation formal', () => {
		for (const text of Object.values(copy)) {
			expect(Object.keys(text).sort()).toStrictEqual(Object.keys(copy.en).sort());
			expect(Object.values(text).every((value) => value.trim().length > 0)).toBe(true);
		}
		expect(copy.zh.consequence).toContain('您');
		expect(copy.de.consequence).toContain('Sie');
	});
});
