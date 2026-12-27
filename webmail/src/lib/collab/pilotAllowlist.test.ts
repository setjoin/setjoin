import { describe, expect, it } from 'vitest';
import { evaluatePilotAccess, type PilotCheck, type PilotGrant, type PilotSession } from './pilotAllowlist';

const nowMs = Date.parse('2024-06-15T12:00:00Z');
const alice = { tenantId: 'north', userId: 'alice', kind: 'member', authGeneration: 1 } as const;
const bob = { ...alice, userId: 'bob' };
const grant: PilotGrant = {
	tenantId: alice.tenantId, userId: alice.userId, kind: 'user', approvalId: 'approval-1',
	status: 'approved', expiresAtMs: nowMs + 1000,
};
const second = { ...grant, userId: bob.userId, approvalId: 'approval-2' };
const session: PilotSession = {
	tenantId: alice.tenantId, userId: alice.userId, authGeneration: 1, approvalId: grant.approvalId,
};
const base: PilotCheck = {
	actor: alice, grants: [grant, second], nowMs, entry: 'page', feature: 'internal-chat',
};
const approved = { ...base, enabled: true, spAApproved: true };

describe('synthetic Web collaboration pilot', () => {
	it('requires independent enablement and SP-A approval even for a listed member', () => {
		for (const check of [base, { ...base, spAApproved: true }, { ...approved, enabled: false }]) {
			expect(evaluatePilotAccess(check)).toMatchObject({ allowed: false, audit: { reason: 'disabled' } });
		}
		expect(evaluatePilotAccess({ ...base, enabled: true })).toMatchObject({
			allowed: false, audit: { reason: 'unapproved' },
		});
	});

	for (const entry of ['page', 'direct-request', 'subscription'] as const) {
		it(`checks the exact internal member on every ${entry}`, () => {
			const check = { ...approved, entry };
			for (const actor of [alice, bob]) {
				expect(evaluatePilotAccess({ ...check, actor })).toMatchObject({
					allowed: true, dropSession: false, audit: { entry, reason: 'allowed' },
				});
			}
			for (const actor of [
				null, { ...alice, userId: 'carol' }, { ...alice, tenantId: 'south' },
				{ ...alice, userId: 'Alice' }, { ...alice, userId: 'alice ' },
				{ ...alice, kind: 'guest' }, { ...alice, kind: 'external' },
			] as const) {
				expect(evaluatePilotAccess({ ...check, actor }).allowed).toBe(false);
			}
		});
	}

	it('never expands groups, guest grants or wildcard identifiers', () => {
		const actor = { ...alice, groups: ['team'] };
		const grants: readonly PilotGrant[] = [
			{ ...grant, kind: 'group', userId: 'team' }, { ...grant, kind: 'group' },
			{ ...grant, kind: 'guest' }, { ...grant, userId: '*' }, { ...grant, tenantId: '*' },
		];
		expect(evaluatePilotAccess({ ...approved, actor, grants })).toMatchObject({
			allowed: false, audit: { reason: 'not-listed', approvalId: null },
		});
	});

	it('keeps non-pilot features closed even with a current session', () => {
		for (const feature of ['file-sharing', 'attachments', 'media', 'recording', 'external'] as const) {
			expect(evaluatePilotAccess({ ...approved, session, feature, entry: 'direct-request' }))
				.toMatchObject({ allowed: false, dropSession: false, audit: { reason: 'out-of-scope' } });
		}
	});

	it('drops a live subscription at expiry or on the first snapshot without authority', () => {
		const live = { ...approved, session, entry: 'subscription' } as const;
		const revoked = { ...grant, status: 'revoked' } as const;
		expect(evaluatePilotAccess({ ...live, nowMs: grant.expiresAtMs - 1 }).allowed).toBe(true);
		const losses: readonly [Partial<PilotCheck>, string][] = [
			[{ nowMs: grant.expiresAtMs }, 'expired'],
			[{ nowMs: grant.expiresAtMs + 1 }, 'expired'],
			[{ grants: [revoked] }, 'revoked'],
			[{ grants: [grant, revoked] }, 'ambiguous'],
			[{ grants: [revoked, grant] }, 'ambiguous'],
			[{ grants: [second] }, 'not-listed'],
			[{ enabled: false }, 'disabled'],
			[{ spAApproved: false }, 'unapproved'],
			[{ actor: null }, 'not-member'],
			[{ actor: { ...alice, kind: 'guest' } }, 'not-member'],
		];
		for (const [change, reason] of losses) {
			expect(evaluatePilotAccess({ ...live, ...change })).toMatchObject({
				allowed: false, dropSession: true, audit: { reason },
			});
		}
	});

	it('requires a fresh session after account, tenant, generation or approval replacement', () => {
		const replacements = [
			{ ...approved, actor: bob },
			{ ...approved, actor: { ...alice, tenantId: 'south' }, grants: [{ ...grant, tenantId: 'south' }] },
			{ ...approved, actor: { ...alice, authGeneration: 2 } },
			{ ...approved, grants: [{ ...grant, approvalId: 'renewed' }] },
		];
		for (const check of replacements) {
			expect(evaluatePilotAccess({ ...check, session })).toMatchObject({
				allowed: false, dropSession: true, audit: { reason: 'session-changed' },
			});
			expect(evaluatePilotAccess(check).allowed).toBe(true);
		}
	});

	it('fails closed on invalid time or matching malformed identifiers', () => {
		for (const invalid of [NaN, Infinity, -1, 1.5, Number.MAX_SAFE_INTEGER + 1]) {
			expect(evaluatePilotAccess({ ...approved, nowMs: invalid }).allowed).toBe(false);
			expect(evaluatePilotAccess({ ...approved, grants: [{ ...grant, expiresAtMs: invalid }] }).allowed)
				.toBe(false);
		}
		for (const userId of ['', '*', 'alice\n', ' alice']) {
			expect(evaluatePilotAccess({
				...approved, actor: { ...alice, userId }, grants: [{ ...grant, userId }],
			}).allowed).toBe(false);
		}
	});

	it('freezes a minimal receipt without copying identities, grant details or unrelated rows', () => {
		const privateGrant = { ...grant, note: 'private', status: 'revoked' } as const;
		const result = evaluatePilotAccess({ ...approved, session, grants: [second, privateGrant] });
		expect(result).toStrictEqual({
			allowed: false, dropSession: true,
			audit: { entry: 'page', reason: 'revoked', approvalId: 'approval-1', checkedAtMs: nowMs },
		});
		expect(Object.isFrozen(result)).toBe(true);
		expect(Object.isFrozen(result.audit)).toBe(true);
	});
});
