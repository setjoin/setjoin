import { SvelteDate, SvelteMap } from 'svelte/reactivity';

// Preview vocabulary only. The server owns the effective capability, CompanyTx
// and per-company grants. Module visibility never authorizes a data operation.
const navigation = [
	['accounting', ['accountant', 'cfo']],
	['crm', ['sales']],
	['sales', ['sales']],
	['purchasing', ['buyer']],
	['inventory', ['warehouse']],
	['manufacturing', ['production']],
	['hr', ['hr']],
	['expenses', ['employee', 'hr']],
	['reports', ['accountant', 'cfo']],
	['consolidation', ['group-consolidation']]
] as const;

export type ErpModule = (typeof navigation)[number][0];
export type ErpRole = (typeof navigation)[number][1][number];

type Scope = Readonly<{ tenantId: string; companyId: string; subjectId: string }>;

/** Replace the snapshot on session, company or entitlement changes. */
export interface ErpShellSnapshot {
	readonly enabled?: boolean;
	readonly session: Scope & { readonly companyName: string; readonly guest: boolean };
	readonly bindings: readonly (Scope & { readonly role: string; readonly active: boolean })[];
	/** UTC instant at which the session snapshot was issued. */
	readonly asOf: string;
}

export type ErpShellView =
	| { state: 'off' | 'unavailable' | 'denied' }
	| { state: 'ready'; companyName: string; asOf: string; modules: readonly ErpModule[] };

function hasFields(value: unknown, ...fields: string[]): value is Record<string, unknown> {
	return typeof value === 'object' && value !== null && !Array.isArray(value) &&
		fields.every(field => Object.hasOwn(value, field));
}

function identifier(value: unknown): value is string {
	return typeof value === 'string' && /^[a-zA-Z0-9][a-zA-Z0-9_-]{0,127}$/.test(value);
}

function utcInstant(value: unknown): value is string {
	if (typeof value !== 'string' || !/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{3})?Z$/.test(value)) {
		return false;
	}
	const ms = Date.parse(value);
	const canonical = value.length === 20 ? value.slice(0, -1) + '.000Z' : value;
	return Number.isFinite(ms) && new SvelteDate(ms).toISOString() === canonical;
}

export function validateErpShell(snapshot: unknown): ErpShellView {
	if (!hasFields(snapshot, 'enabled') || snapshot.enabled !== true) return { state: 'off' };
	if (!hasFields(snapshot, 'session', 'bindings', 'asOf')) return { state: 'unavailable' };

	const { session, bindings, asOf } = snapshot;
	if (
		!hasFields(session, 'tenantId', 'companyId', 'subjectId', 'guest', 'companyName') ||
		session.guest !== false
	) {
		return { state: 'unavailable' };
	}
	const { tenantId, companyId, subjectId, companyName } = session;
	if (
		!identifier(tenantId) || !identifier(companyId) || !identifier(subjectId) ||
		typeof companyName !== 'string' || !companyName.trim() ||
		!utcInstant(asOf) || !Array.isArray(bindings)
	) {
		return { state: 'unavailable' };
	}

	const roles = new SvelteMap<string, boolean>();
	for (let index = 0; index < bindings.length; index++) {
		if (!Object.hasOwn(bindings, index)) continue;
		const binding: unknown = bindings[index];
		if (
			hasFields(binding, 'tenantId', 'companyId', 'subjectId', 'role') &&
			binding.tenantId === tenantId && binding.companyId === companyId && binding.subjectId === subjectId
		) {
			const role = binding.role;
			if (typeof role !== 'string') continue;
			// A conflicting grant cannot override revocation in the same snapshot.
			const active = Object.hasOwn(binding, 'active') && binding.active === true;
			roles.set(role, active && roles.get(role) !== false);
		}
	}

	const modules = navigation
		.filter(([, allowed]) => allowed.some((role: ErpRole) => roles.get(role) === true))
		.map(([id]) => id);
	if (!modules.length) return { state: 'denied' };
	return { state: 'ready', companyName: companyName.trim(), asOf, modules };
}
