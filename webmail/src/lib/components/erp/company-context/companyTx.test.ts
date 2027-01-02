import { describe, expect, it } from 'vitest';
import { companyMatrix, companyNameKey, validateCompanyTx, type CompanyMembership } from './companyTx';

const a: CompanyMembership = {
	userId: 'user', companyId: 'a', companyName: 'Company A', status: 'active', roles: ['cfo'],
};
const b: CompanyMembership = { ...a, companyId: 'b', companyName: 'Company B', roles: ['sales'] };
const group: CompanyMembership = { ...a, roles: ['cfo', 'group_consolidation'] };
const request = {
	enabled: true,
	userId: 'user',
	memberships: [a, b],
	activeCompanyId: 'a',
	targetCompanyId: 'a',
	operation: 'read',
} as const;

describe('CompanyTx preflight', () => {
	it('requires explicit enablement even with a valid membership', () => {
		const off = { ...request, enabled: undefined };
		expect(companyMatrix(off)).toEqual([]);
		expect(validateCompanyTx(off)).toEqual({ tx: null, denial: 'disabled' });
		expect(validateCompanyTx({ ...request, enabled: false }).tx).toBeNull();
	});

	it('keeps roles separate for the same user even after switching back', () => {
		const first = validateCompanyTx(request);
		const second = validateCompanyTx({ ...request, activeCompanyId: 'b', targetCompanyId: 'b' });
		expect(first.tx?.roles).toEqual(['cfo']);
		expect(second.tx?.roles).toEqual(['sales']);
		expect(validateCompanyTx(request)).toEqual(first);
		expect(validateCompanyTx({ ...request, operation: 'write' }).tx?.readOnly).toBe(false);
	});

	it('requires Group Consolidation in the active company, even if the target grants it', () => {
		for (const memberships of [[a, b], [group, b]]) {
			expect(validateCompanyTx({ ...request, memberships, activeCompanyId: 'b' }))
				.toEqual({ tx: null, denial: 'groupRequired' });
		}
	});

	it('exposes only the consolidation role across companies and denies writes', () => {
		const cross = { ...request, memberships: [group, b], targetCompanyId: 'b' };
		expect(validateCompanyTx(cross).tx).toEqual({
			userId: 'user', activeCompanyId: 'a', targetCompanyId: 'b',
			roles: ['group_consolidation'], readOnly: true,
		});
		expect(validateCompanyTx({ ...cross, operation: 'write' }))
			.toEqual({ tx: null, denial: 'readOnly' });
	});

	it('does not turn consolidation alone into local write access', () => {
		expect(validateCompanyTx({
			...request, memberships: [{ ...a, roles: ['group_consolidation'] }], operation: 'write',
		})).toEqual({ tx: null, denial: 'readOnly' });
	});

	it('rejects repeated roles for local writes and on either side of a group read', () => {
		const repeated: CompanyMembership = {
			...group, roles: ['group_consolidation', 'cfo', 'group_consolidation'],
		};
		const input = { ...request, memberships: [repeated, b] };
		const unavailable = { tx: null, denial: 'unavailable' };
		expect(companyMatrix(input)).toEqual([b]);
		expect(validateCompanyTx({ ...input, operation: 'write' })).toEqual(unavailable);
		expect(validateCompanyTx({ ...input, targetCompanyId: 'b' })).toEqual(unavailable);
		expect(validateCompanyTx({
			...request, memberships: [group, { ...b, roles: ['sales', 'sales'] }], targetCompanyId: 'b',
		})).toEqual(unavailable);
	});

	it.each([null, '', ' ', 'missing', ' a '])('denies missing or invalid company %s on either side', (id) => {
		const input = { ...request, memberships: [group, b] };
		expect(validateCompanyTx({ ...input, activeCompanyId: id }).tx).toBeNull();
		expect(validateCompanyTx({ ...input, targetCompanyId: id }).tx).toBeNull();
	});

	it('rejects company IDs that become indistinguishable when labels collapse whitespace', () => {
		const ids = ['1 2', '1  2', '1\u00a02'];
		const input = { ...request, memberships: [group, ...ids.map((companyId) => ({ ...b, companyId }))] };
		expect(companyMatrix(input)).toEqual([group]);
		for (const companyId of ids) {
			expect(validateCompanyTx({ ...input, targetCompanyId: companyId }))
				.toEqual({ tx: null, denial: 'unavailable' });
			expect(validateCompanyTx({
				...input, activeCompanyId: companyId, targetCompanyId: companyId, operation: 'write',
			})).toEqual({ tx: null, denial: 'unavailable' });
		}
	});

	it.each([
		['Braille blank', '\u2800'],
		['control', '\u0085'],
		['lone surrogate', '\ud800'],
		['format character', '\u0600'],
		['line separator', '\u2028'],
		['paragraph separator', '\u2029'],
		['zero-width space', '\u200b'],
		['variation selector', '\ufe0f'],
	])('rejects a %s in matching IDs and ignores it in company name keys', (_, char) => {
		expect(companyNameKey(`Lin${char}den`)).toBe('Linden');
		for (const row of [
			{ ...a, userId: char },
			{ ...a, userId: `u${char}ser` },
			{ ...a, companyId: `a${char}` },
			{ ...a, companyId: `a${char}b` },
			{ ...a, companyName: ` ${char} \u2060 ` },
		]) {
			const input = {
				...request, userId: row.userId, memberships: [row],
				activeCompanyId: row.companyId, targetCompanyId: row.companyId,
			};
			expect(companyMatrix(input)).toEqual([]);
			expect(validateCompanyTx({ ...input, operation: 'write' }))
				.toEqual({ tx: null, denial: 'unavailable' });
		}
	});

	it('rejects revoked, ambiguous, roleless and other-user memberships without fallback', () => {
		const revoked: CompanyMembership = { ...a, status: 'revoked' };
		const cases: CompanyMembership[][] = [
			[], [revoked], [a, revoked], [revoked, a], [a, group],
			[{ ...a, roles: [] }], [{ ...a, userId: 'other' }],
		];
		for (const rows of cases) {
			const input = { ...request, memberships: [...rows, b] };
			expect(companyMatrix(input)).toEqual([b]);
			expect(validateCompanyTx(input)).toEqual({ tx: null, denial: 'unavailable' });
		}
	});

	it('requires a current target grant for the same user on every group read', () => {
		const target: CompanyMembership = { ...b, status: 'revoked' };
		for (const memberships of [[group], [group, target], [group, { ...b, userId: 'other' }]]) {
			expect(validateCompanyTx({ ...request, memberships, targetCompanyId: 'b' }))
				.toEqual({ tx: null, denial: 'unavailable' });
		}
	});
});
