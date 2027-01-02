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

type FieldCheck = (field?: string, descriptor?: PropertyDescriptor) => boolean;

function readReference(value: object, field: string | number): unknown {
	const result: unknown = Reflect.get(value, field);
	// Svelte may wrap a nested value on first read. Its updated descriptor must agree.
	const current = Object.getOwnPropertyDescriptor(value, field);
	if (!current || !Object.hasOwn(current, 'value') || !Object.is(current.value, result)) {
		throw new TypeError('ERP snapshot changed during read');
	}
	return result;
}

function ownField(value: unknown, field: string, observe?: FieldCheck): unknown {
	if (typeof value !== 'object' || value === null || Array.isArray(value)) return undefined;
	const descriptor = Object.getOwnPropertyDescriptor(value, field);
	// A later getter can restore a temporary scope change before the final check.
	observe?.(field, descriptor);
	if (!descriptor) return undefined;
	// Before binding capture, a getter could rewrite a revocation without leaving a trace.
	if (descriptor.get && ['enabled', 'session', 'guest', 'bindings'].includes(field)) {
		throw new TypeError('ERP snapshot requires a data property');
	}
	if (field === 'session' || field === 'bindings') return readReference(value, field);
	const result: unknown = Reflect.get(value, field);
	const changed = descriptor.get
		? Object.getOwnPropertyDescriptor(value, field)?.get !== descriptor.get
		: !Object.is(result, descriptor.value);
	if (changed) {
		throw new TypeError('ERP snapshot changed during read');
	}
	return result;
}

function hasDataSlot(bindings: readonly unknown[], index: number): boolean {
	// An index getter could change another slot during capture or comparison.
	const descriptor = Object.getOwnPropertyDescriptor(bindings, index);
	return descriptor !== undefined && Object.hasOwn(descriptor, 'value');
}

function watchFields(value: unknown, fields: readonly string[]): FieldCheck {
	if (typeof value !== 'object' || value === null || Array.isArray(value)) return () => true;
	// Capture in-place edits without invoking accessors a second time.
	const initial = fields.map(field => Object.getOwnPropertyDescriptor(value, field));
	let stable = true;
	function matches(index: number, after: PropertyDescriptor | undefined) {
		const before = initial[index];
		if (!before || !after) return before === after;
		return Object.hasOwn(before, 'value') === Object.hasOwn(after, 'value') &&
			Object.is(before.value, after.value) && before.get === after.get;
	}
	return (reading, descriptor) => {
		if (reading !== undefined) {
			stable &&= matches(fields.indexOf(reading), descriptor);
			return stable;
		}
		return stable && fields.every((field, i) => matches(i, Object.getOwnPropertyDescriptor(value, field)));
	};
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
	const checks = [watchFields(snapshot, ['enabled', 'asOf'])];
	const session = ownField(snapshot, 'session');
	const scopeFields = ['tenantId', 'companyId', 'subjectId'];
	checks.push(watchFields(snapshot, ['session']));
	const sessionUnchanged = watchFields(session, [...scopeFields, 'guest', 'companyName']);
	checks.push(sessionUnchanged);
	if (ownField(session, 'guest', sessionUnchanged) !== false) return { state: 'unavailable' };

	const bindings = ownField(snapshot, 'bindings');
	if (!Array.isArray(bindings)) return { state: 'unavailable' };

	checks.push(watchFields(snapshot, ['bindings']));
	const bindingFields = [...scopeFields, 'role', 'active'];
	// A getter can remove a later revocation or add a grant, even in a sparse array.
	const length = bindings.length;
	const keys = Object.getOwnPropertyNames(bindings);
	const entries: [number, unknown, FieldCheck][] = [];
	for (const key of keys) {
		const index = Number(key);
		if (!Number.isInteger(index) || index < 0 || String(index) !== key) continue;
		if (index >= length || !hasDataSlot(bindings, index)) return { state: 'unavailable' };
		const binding = readReference(bindings, index);
		entries.push([index, binding, watchFields(binding, bindingFields)]);
	}

	const tenantId = ownField(session, 'tenantId', sessionUnchanged);
	const companyId = ownField(session, 'companyId', sessionUnchanged);
	const subjectId = ownField(session, 'subjectId', sessionUnchanged);
	const companyName = ownField(session, 'companyName', sessionUnchanged);
	const asOf = ownField(snapshot, 'asOf', checks[0]);
	if (
		!identifier(tenantId) || !identifier(companyId) || !identifier(subjectId) ||
		typeof companyName !== 'string' || !companyName.trim() || !utcInstant(asOf)
	) {
		return { state: 'unavailable' };
	}

	const roles = new SvelteMap<string, boolean>();
	for (const [, binding, unchanged] of entries) {
		// A later getter could restore a temporarily altered revocation.
		if (!unchanged()) return { state: 'unavailable' };
		checks.push(unchanged);
		if (
			ownField(binding, 'tenantId', unchanged) === tenantId &&
			ownField(binding, 'companyId', unchanged) === companyId &&
			ownField(binding, 'subjectId', unchanged) === subjectId
		) {
			const role = ownField(binding, 'role', unchanged);
			if (typeof role !== 'string') continue;
			// A conflicting grant cannot override revocation in the same snapshot.
			const active = ownField(binding, 'active', unchanged) === true;
			roles.set(role, active && roles.get(role) !== false);
		}
	}

	const currentKeys = Object.getOwnPropertyNames(bindings);
	if (keys.length !== currentKeys.length || keys.some((key, i) => key !== currentKeys[i])) {
		return { state: 'unavailable' };
	}
	for (const [index, binding] of entries) {
		if (!hasDataSlot(bindings, index) || !Object.is(readReference(bindings, index), binding)) {
			return { state: 'unavailable' };
		}
	}
	const modules = navigation
		.filter(([, allowed]) => allowed.some((role: ErpRole) => roles.get(role) === true))
		.map(([id]) => id);
	if (!modules.length) return { state: 'denied' };
	if (!checks.every(unchanged => unchanged())) return { state: 'unavailable' };
	return { state: 'ready', companyName: companyName.trim(), asOf, modules };
}
