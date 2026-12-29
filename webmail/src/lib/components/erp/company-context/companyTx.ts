import { SvelteMap, SvelteSet } from 'svelte/reactivity';

export type CompanyRole = 'cfo' | 'sales' | 'group_consolidation';

export interface CompanyMembership {
	readonly userId: string;
	readonly companyId: string;
	readonly companyName: string;
	readonly status: 'active' | 'revoked';
	readonly roles: readonly CompanyRole[];
}

export interface CompanyContext {
	readonly enabled?: boolean;
	readonly userId: string;
	readonly memberships: readonly CompanyMembership[];
}

export interface CompanyTx {
	readonly userId: string;
	readonly activeCompanyId: string;
	readonly targetCompanyId: string;
	readonly roles: readonly CompanyRole[];
	readonly readOnly: boolean;
}

/** Drafts follow the effective permissions, independent of snapshot and role order. */
export function companyTxScopeKey(tx: CompanyTx): string {
	return JSON.stringify([
		tx.userId,
		tx.activeCompanyId,
		tx.targetCompanyId,
		tx.readOnly,
		[...new SvelteSet(tx.roles)].sort(),
	]);
}

type Request = CompanyContext & {
	activeCompanyId: string | null;
	targetCompanyId: string | null;
	operation: 'read' | 'write';
};

type Decision =
	| { tx: CompanyTx; denial: null }
	| { tx: null; denial: 'disabled' | 'unavailable' | 'groupRequired' | 'readOnly' };

const hiddenCharacters = /[\u2800\p{Cc}\p{Cs}\p{Cf}\p{Zl}\p{Zp}\p{Default_Ignorable_Code_Point}]/gu;

function validId(id: unknown): id is string {
	return typeof id === 'string' && id.length > 0 && id.trim() === id &&
		id.search(hiddenCharacters) === -1;
}

export function companyNameKey(name: string): string {
	return name.replace(hiddenCharacters, '').trim().replace(/\s+/g, ' ').normalize();
}

function validRoles(roles: unknown): roles is readonly CompanyRole[] {
	if (!Array.isArray(roles) || !roles.length) return false;
	const seen = new SvelteSet<CompanyRole>();
	for (const role of roles) {
		if (role !== 'cfo' && role !== 'sales' && role !== 'group_consolidation') return false;
		if (seen.has(role)) return false;
		seen.add(role);
	}
	return true;
}

/** One unambiguous membership per company. A revoked duplicate must also veto a grant. */
export function companyMatrix({ enabled, userId, memberships }: CompanyContext): CompanyMembership[] {
	if (enabled !== true || !validId(userId) || !Array.isArray(memberships)) return [];

	const rows = new SvelteMap<string, CompanyMembership | null>();
	for (const row of memberships) {
		if (row?.userId !== userId || !validId(row.companyId) || /\s/.test(row.companyId)) continue;
		const usable =
			!rows.has(row.companyId) &&
			row.status === 'active' &&
			typeof row.companyName === 'string' &&
			companyNameKey(row.companyName).length > 0 &&
			validRoles(row.roles);
		rows.set(row.companyId, usable ? row : null);
	}
	return [...rows.values()].filter((row): row is CompanyMembership => row !== null);
}

/** Presentation preflight only. The server must recheck membership and operation permissions. */
export function validateCompanyTx(request: Request): Decision {
	if (request.enabled !== true) return { tx: null, denial: 'disabled' };

	const { userId, activeCompanyId, targetCompanyId, operation } = request;
	const companies = companyMatrix(request);
	const active = companies.find((row) => row.companyId === activeCompanyId);
	const target = companies.find((row) => row.companyId === targetCompanyId);
	if (!active || !target) return { tx: null, denial: 'unavailable' };

	const crossCompany = active.companyId !== target.companyId;
	if (crossCompany && !active.roles.includes('group_consolidation')) {
		return { tx: null, denial: 'groupRequired' };
	}
	const readOnly = crossCompany || active.roles.every((role) => role === 'group_consolidation');
	if (operation !== 'read' && (readOnly || operation !== 'write')) {
		return { tx: null, denial: 'readOnly' };
	}
	return {
		denial: null,
		tx: {
			userId,
			activeCompanyId: active.companyId,
			targetCompanyId: target.companyId,
			roles: crossCompany ? ['group_consolidation'] : [...active.roles],
			readOnly,
		},
	};
}
