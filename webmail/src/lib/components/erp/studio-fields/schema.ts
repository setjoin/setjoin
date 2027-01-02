import { SvelteSet } from 'svelte/reactivity';

// Preview metadata only. CompanyTx and authorization belong to the server.
export const fieldTypes = Object.freeze(['text', 'number', 'date', 'boolean'] as const);
export const triggers = Object.freeze(['filled', 'changed'] as const);
export const actions = Object.freeze(['notifyOwner', 'requestApproval'] as const);

export interface Workflow {
	readonly trigger: (typeof triggers)[number];
	readonly action: (typeof actions)[number];
}

export interface StudioField {
	readonly key: string;
	readonly label: string;
	readonly type: (typeof fieldTypes)[number];
	readonly required: boolean;
	readonly workflow: Workflow | null;
}

export type SchemaError = 'invalidField' | 'invalidKey' | 'duplicateKey' | 'invalidLabel' | 'invalidWorkflow';
export type SchemaResult =
	| { ok: true; fields: readonly StudioField[] }
	| { ok: false; error: SchemaError };

function hasExactKeys(value: object, keys: readonly string[]): boolean {
	const names = Reflect.ownKeys(value);
	return names.length === keys.length && keys.every((key) => names.includes(key));
}

function hasRecordShape(value: unknown, keys: readonly string[]): value is object {
	if (typeof value !== 'object' || value === null || Array.isArray(value)) return false;
	const prototype = Object.getPrototypeOf(value);
	return (prototype === Object.prototype || prototype === null) && hasExactKeys(value, keys);
}

function hasDataValue(value: object, key: PropertyKey, expected: unknown): boolean {
	const descriptor = Object.getOwnPropertyDescriptor(value, key);
	return descriptor !== undefined && Object.hasOwn(descriptor, 'value') && descriptor.value === expected;
}

const fieldKeys = ['key', 'label', 'type', 'required', 'workflow'] as const;
const workflowKeys = ['trigger', 'action'] as const;

function sameRecordData(before: unknown, after: unknown, keys: readonly string[]): boolean {
	if (!hasRecordShape(before, keys) || !hasRecordShape(after, keys)) return false;
	return keys.every((key) => {
		const left = Object.getOwnPropertyDescriptor(before, key);
		const right = Object.getOwnPropertyDescriptor(after, key);
		if (!left || !right || !Object.hasOwn(left, 'value') || !Object.hasOwn(right, 'value')) return false;
		return left.value === right.value
			|| (key === 'workflow' && sameRecordData(left.value, right.value, workflowKeys));
	});
}

function readDataProperty(
	value: object, key: string | number, initial: Record<string, PropertyDescriptor>
): PropertyDescriptor | undefined {
	if (!Object.hasOwn(initial, key)) return undefined;
	const descriptor = initial[key];
	if (!Object.hasOwn(descriptor, 'value') || !hasDataValue(value, key, descriptor.value)) return undefined;
	const item: unknown = Reflect.get(value, key);
	if (item === descriptor.value) return descriptor;
	// Svelte can wrap rows and workflows on first read without changing their data.
	const keys = typeof key === 'number' ? fieldKeys : key === 'workflow' ? workflowKeys : undefined;
	if (keys && sameRecordData(descriptor.value, item, keys)) {
		const wrapped = Object.getOwnPropertyDescriptor(value, key);
		if (wrapped && Object.hasOwn(wrapped, 'value') && wrapped.value === item) return wrapped;
	}
	return undefined;
}

function matchesRecord(value: unknown, snapshot: object): boolean {
	const keys = Object.keys(snapshot);
	try {
		return hasRecordShape(value, keys)
			&& keys.every((key) => hasDataValue(value, key, Reflect.get(snapshot, key)));
	} catch {
		return false;
	}
}

function readRecord(
	value: unknown, keys: readonly string[], descriptorsOnly = false
): Record<string, unknown> | undefined {
	if (!hasRecordShape(value, keys)) return undefined;
	const initial = Object.getOwnPropertyDescriptors(value);
	if (!hasExactKeys(initial, keys)) return undefined;
	const record: Record<string, unknown> = Object.create(null);
	for (const key of keys) {
		// A proxy read can change the next property. Check each descriptor immediately before use.
		const descriptor = descriptorsOnly ? initial[key] : readDataProperty(value, key, initial);
		if (!descriptor || !Object.hasOwn(descriptor, 'value')) return undefined;
		record[key] = descriptor.value;
	}
	return hasExactKeys(value, keys) ? record : undefined;
}

function member<T extends string>(values: readonly T[], value: unknown): value is T {
	return typeof value === 'string' && values.some((item) => item === value);
}

// There is no executable payload, destination, expression or user-defined operation.
function readWorkflow(value: unknown, descriptorsOnly = false): Workflow | undefined {
	let record: Record<string, unknown> | undefined;
	try {
		record = readRecord(value, workflowKeys, descriptorsOnly);
	} catch {
		return undefined;
	}
	if (!record) return undefined;
	const { trigger, action } = record;
	return member(triggers, trigger) && member(actions, action) ? { trigger, action } : undefined;
}

export function isWorkflow(value: unknown): value is Workflow {
	const workflow = readWorkflow(value);
	return workflow !== undefined && matchesRecord(value, workflow);
}

const reserved = new SvelteSet<string>([
	'id', 'tenant', 'tenant_id', 'tenantid', 'company', 'company_id', 'companyid', 'user_id', 'owner_id',
	'created_at', 'updated_at', 'constructor', 'prototype'
]);

// With the Unicode flag each dot consumes one code point, including supplementary Han characters.
const labelLength = /^.{1,80}$/u;
const labelSyntax = /^[\p{L}\p{N}]+(?:[ -][\p{L}\p{N}]+)*$/u;
const labelContent = /[^\p{Default_Ignorable_Code_Point} -]/u;

// Keys are opaque metadata, never SQL identifiers. Labels are display text only.
export function validateSchema(input: unknown): SchemaResult {
	try {
		return validateFields(input);
	} catch {
		// A revoked proxy can throw even during array or descriptor inspection.
		return { ok: false, error: 'invalidField' };
	}
}

function denseLength(input: readonly unknown[]): number | undefined {
	const keys = Reflect.ownKeys(input);
	const count = keys.length - 1;
	for (const key of keys) {
		if (key === 'length') continue;
		if (typeof key !== 'string' || !/^(0|[1-9]\d*)$/.test(key) || Number(key) >= count) return undefined;
	}
	return count;
}

function validateFields(input: unknown): SchemaResult {
	if (!Array.isArray(input)) return { ok: false, error: 'invalidField' };
	const count = denseLength(input);
	if (count === undefined) return { ok: false, error: 'invalidField' };
	const initial = Object.getOwnPropertyDescriptors(input);
	if (Reflect.ownKeys(initial).length !== count + 1) return { ok: false, error: 'invalidField' };
	// Array descriptors retain live references. Capture nested data before any proxy value read.
	const snapshots: Record<string, unknown>[] = [];
	for (let index = 0; index < count; index++) {
		if (!Object.hasOwn(initial, index) || !Object.hasOwn(initial[index], 'value')) {
			return { ok: false, error: 'invalidField' };
		}
		const snapshot = readRecord(initial[index].value, fieldKeys, true);
		if (!snapshot) return { ok: false, error: 'invalidField' };
		if (snapshot.workflow !== null) snapshot.workflow = readWorkflow(snapshot.workflow, true);
		snapshots.push(snapshot);
	}
	if (readDataProperty(input, 'length', initial)?.value !== count || !hasDataValue(input, 'length', count)) {
		return { ok: false, error: 'invalidField' };
	}
	const fields: StudioField[] = [];
	const sources: { value: unknown; row: Record<string, unknown> }[] = [];
	// Validation runs inside a derived expression. Keep per-call bookkeeping nonreactive.
	const seen: Partial<Record<string, true>> = Object.create(null);
	// Read only dense data entries. Never invoke an input getter or a custom iterator.
	for (let index = 0; index < count; index++) {
		const descriptor = readDataProperty(input, index, initial);
		if (!descriptor) return { ok: false, error: 'invalidField' };
		const row = readRecord(descriptor.value, fieldKeys);
		if (!row) return { ok: false, error: 'invalidField' };
		const { key, label, type, required, workflow: rawWorkflow } = row;
		if (typeof key !== 'string' || !/^[a-z][a-z0-9_]{0,31}$/.test(key) || reserved.has(key)) {
			return { ok: false, error: 'invalidKey' };
		}
		if (seen[key]) return { ok: false, error: 'duplicateKey' };
		if (typeof label !== 'string' || !labelLength.test(label) || !labelSyntax.test(label) || !labelContent.test(label)) {
			return { ok: false, error: 'invalidLabel' };
		}
		if (!member(fieldTypes, type) || typeof required !== 'boolean') {
			return { ok: false, error: 'invalidField' };
		}
		const workflow = rawWorkflow === null ? null : readWorkflow(rawWorkflow);
		if (workflow === undefined) return { ok: false, error: 'invalidWorkflow' };

		const field = { key, label, type, required, workflow };
		if (!sameRecordData(snapshots[index], field, fieldKeys)) return { ok: false, error: 'invalidField' };
		seen[key] = true;
		sources.push({ value: descriptor.value, row });
		fields.push(field);
	}
	if (input.length !== count) return { ok: false, error: 'invalidField' };
	// Later reads can change earlier entries without changing any key counts.
	for (const [index, { value, row }] of sources.entries()) {
		if (!hasDataValue(input, index, value) || !matchesRecord(value, row)) {
			return { ok: false, error: 'invalidField' };
		}
		const { workflow } = fields[index];
		if (workflow && !matchesRecord(row.workflow, workflow)) {
			return { ok: false, error: 'invalidWorkflow' };
		}
	}
	if (!hasDataValue(input, 'length', count) || denseLength(input) !== count) {
		return { ok: false, error: 'invalidField' };
	}
	return { ok: true, fields };
}
