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

function ownField(value: unknown, field: string): unknown {
	if (typeof value !== 'object' || value === null || Array.isArray(value) || !Object.hasOwn(value, field)) {
		return undefined;
	}
	return Reflect.get(value, field);
}

function hasDataSlot(bindings: readonly unknown[], index: number): boolean {
	// An index getter could change another slot during capture or comparison.
	const descriptor = Object.getOwnPropertyDescriptor(bindings, index);
	return descriptor !== undefined && Object.hasOwn(descriptor, 'value');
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
	try {
		return readSnapshot(snapshot);
	} catch {
		// An unreadable binding may revoke a grant we already saw.
		return { state: 'unavailable' };
	}
}

function readSnapshot(snapshot: unknown): ErpShellView {
	if (ownField(snapshot, 'enabled') !== true) return { state: 'off' };
	const session = ownField(snapshot, 'session');
	if (ownField(session, 'guest') !== false) return { state: 'unavailable' };

	const tenantId = ownField(session, 'tenantId');
	const companyId = ownField(session, 'companyId');
	const subjectId = ownField(session, 'subjectId');
	const companyName = ownField(session, 'companyName');
	const asOf = ownField(snapshot, 'asOf');
	const bindings = ownField(snapshot, 'bindings');
	if (
		!identifier(tenantId) || !identifier(companyId) || !identifier(subjectId) ||
		typeof companyName !== 'string' || !companyName.trim() ||
		!utcInstant(asOf) || !Array.isArray(bindings)
	) {
		return { state: 'unavailable' };
	}

	const roles = new SvelteMap<string, boolean>();
	// A getter can remove a later revocation or add a grant, even in a sparse array.
	const length = bindings.length;
	const keys = Object.getOwnPropertyNames(bindings);
	const entries: [number, unknown][] = [];
	for (const key of keys) {
		const index = Number(key);
		if (!Number.isInteger(index) || index < 0 || index >= length || String(index) !== key) continue;
		if (!hasDataSlot(bindings, index)) return { state: 'unavailable' };
		entries.push([index, bindings[index]]);
	}
	for (const [, binding] of entries) {
		if (
			ownField(binding, 'tenantId') === tenantId &&
			ownField(binding, 'companyId') === companyId &&
			ownField(binding, 'subjectId') === subjectId
		) {
			const role = ownField(binding, 'role');
			if (typeof role !== 'string') continue;
			// A conflicting grant cannot override revocation in the same snapshot.
			const active = ownField(binding, 'active') === true;
			roles.set(role, active && roles.get(role) !== false);
		}
	}

	const currentKeys = Object.getOwnPropertyNames(bindings);
	if (keys.length !== currentKeys.length || keys.some((key, i) => key !== currentKeys[i])) {
		return { state: 'unavailable' };
	}
	for (const [index, binding] of entries) {
		if (!hasDataSlot(bindings, index) || !Object.is(bindings[index], binding)) {
			return { state: 'unavailable' };
		}
	}
	const modules = navigation
		.filter(([, allowed]) => allowed.some((role: ErpRole) => roles.get(role) === true))
		.map(([id]) => id);
	if (!modules.length) return { state: 'denied' };
	return { state: 'ready', companyName: companyName.trim(), asOf, modules };
}
