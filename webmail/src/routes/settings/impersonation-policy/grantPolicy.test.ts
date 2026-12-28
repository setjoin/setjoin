import { describe, expect, it } from 'vitest';
import { impersonationReviewTarget, validAuditReason, type ImpersonationPolicy } from './grantPolicy';

const entry = {
	permission: 'ApplicationImpersonation', actorId: 7, tenantId: 11, mailboxId: 23, status: 'active'
} as const;
const target = { tenantId: 11, mailboxId: 23, ownerId: 8, adminOnly: false };
const policy: ImpersonationPolicy = { actorTenantId: 11, target, allowlist: [entry] };

describe('impersonation review scope', () => {
	it('requires an exact active assignment and returns only the matched target IDs', () => {
		const allowlist = [{ ...entry, mailboxId: 24, status: 'revoked' as const }, entry];
		expect(impersonationReviewTarget(7, { ...policy, allowlist })).toStrictEqual({
			tenantId: 11, mailboxId: 23
		});
		expect(impersonationReviewTarget(8, policy)).toBeNull();
		expect(impersonationReviewTarget(9, policy)).toBeNull();
		expect(impersonationReviewTarget(undefined, policy)).toBeNull();
		expect(impersonationReviewTarget(7, null)).toBeNull();
	});

	it.each([
		['absent allowlist', undefined],
		['empty allowlist', []],
		['admin role', [{ ...entry, permission: 'Admin' }]],
		['delegate permission', [{ ...entry, permission: 'FullAccess' }]],
		['missing permission', [{ ...entry, permission: undefined }]],
		['inherited assignment', [Object.create(entry) as typeof entry]],
		['revoked assignment', [{ ...entry, status: 'revoked' }]],
		['unknown state', [{ ...entry, status: 'pending' }]],
		['another tenant', [{ ...entry, tenantId: 12 }]],
		['another mailbox', [{ ...entry, mailboxId: 24 }]],
		['split assignments', [{ ...entry, mailboxId: 24 }, { ...entry, tenantId: 12 }]],
		['duplicate match', [entry, entry]],
		['conflicting status', [entry, { ...entry, status: 'revoked' }]],
		['malformed sibling', [entry, null]],
		['sparse snapshot', Array<typeof entry>(2)],
		['oversized snapshot', Array.from({ length: 4097 }, (_, i) => ({ ...entry, mailboxId: 23 + i }))],
		['wildcard mailbox', [{ ...entry, mailboxId: '*' }]],
		['wildcard tenant', [{ ...entry, tenantId: '*' }]]
	] as const)('blocks %s even with admin and FullAccess flags', (_, allowlist) => {
		const snapshot = { ...policy, isAdmin: true, fullAccess: true, allowlist };
		expect(impersonationReviewTarget(7, snapshot as unknown as ImpersonationPolicy)).toBeNull();
	});

	it.each([0, -1, 1.5, Number.NaN, Infinity, Number.MAX_SAFE_INTEGER + 1, '23', '*', null])(
		'denies invalid IDs even when both sides contain %s', value => {
			const id = value as number;
			expect(impersonationReviewTarget(id, {
				...policy, allowlist: [{ ...entry, actorId: id }]
			})).toBeNull();
			expect(impersonationReviewTarget(7, {
				actorTenantId: id, target: { ...target, tenantId: id }, allowlist: [{ ...entry, tenantId: id }]
			})).toBeNull();
			expect(impersonationReviewTarget(7, {
				...policy, target: { ...target, mailboxId: id }, allowlist: [{ ...entry, mailboxId: id }]
			})).toBeNull();
		}
	);

	it.each([
		{ actorTenantId: 12 },
		{ target: { ...target, tenantId: 12 } },
		{ target: { ...target, ownerId: 7 } },
		{ target: { ...target, adminOnly: true } },
		{ target: { ...target, adminOnly: undefined } },
		{ target: null }
	])('blocks cross-tenant, self, protected or unresolved targets (%j)', override => {
		expect(impersonationReviewTarget(7, { ...policy, ...override } as ImpersonationPolicy)).toBeNull();
	});
});

describe('impersonation audit reason', () => {
	it.each([undefined, null, false, 42, '', '   ', '---', ' Review', 'Review ', 'a\nb', 'a\tb',
		'\u200b', 'a\u202eb', 'a\u2800', 'a\ufeff', 'a\ud800', 'a'.repeat(513), '查'.repeat(171)])(
		'rejects missing, unsafe or oversized text (case %#)', reason => {
			expect(validAuditReason(reason)).toBe(false);
		}
	);

	it('accepts an explicit single line up to 512 UTF-8 bytes', () => {
		expect(validAuditReason('Investigate delayed messages')).toBe(true);
		expect(validAuditReason('Übermittlung prüfen')).toBe(true);
		expect(validAuditReason('查'.repeat(170) + 'ab')).toBe(true);
	});
});
