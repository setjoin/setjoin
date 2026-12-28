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

function exactRecord(value: unknown, keys: readonly string[]): value is Record<string, unknown> {
	if (typeof value !== 'object' || value === null || Array.isArray(value)) return false;
	const prototype = Object.getPrototypeOf(value);
	if (prototype !== Object.prototype && prototype !== null) return false;
	return Reflect.ownKeys(value).length === keys.length && keys.every((key) => {
		const descriptor = Object.getOwnPropertyDescriptor(value, key);
		return descriptor !== undefined && 'value' in descriptor;
	});
}

function member<T extends string>(values: readonly T[], value: unknown): value is T {
	return typeof value === 'string' && values.some((item) => item === value);
}

// There is no executable payload, destination, expression or user-defined operation.
export function isWorkflow(value: unknown): value is Workflow {
	return exactRecord(value, ['trigger', 'action'])
		&& member(triggers, value.trigger)
		&& member(actions, value.action);
}

const reserved = new Set([
	'id', 'tenant', 'tenant_id', 'tenantid', 'company', 'company_id', 'companyid', 'user_id', 'owner_id',
	'created_at', 'updated_at', 'constructor', 'prototype'
]);

// With the Unicode flag each dot consumes one code point, including supplementary Han characters.
const labelLength = /^.{1,80}$/u;
const labelSyntax = /^[\p{L}\p{N}]+(?:[ -][\p{L}\p{N}]+)*$/u;

// Keys are opaque metadata, never SQL identifiers. Labels are display text only.
export function validateSchema(input: unknown): SchemaResult {
	if (!Array.isArray(input) || Reflect.ownKeys(input).length !== input.length + 1) {
		return { ok: false, error: 'invalidField' };
	}
	const fields: StudioField[] = [];
	const seen = new Set<string>();
	// Read only dense data entries. Never invoke an input getter or a custom iterator.
	for (let index = 0; index < input.length; index++) {
		const row: unknown = Object.getOwnPropertyDescriptor(input, index)?.value;
		if (!exactRecord(row, ['key', 'label', 'type', 'required', 'workflow'])) {
			return { ok: false, error: 'invalidField' };
		}
		const { key, label, type, required, workflow } = row;
		if (typeof key !== 'string' || !/^[a-z][a-z0-9_]{0,31}$/.test(key) || reserved.has(key)) {
			return { ok: false, error: 'invalidKey' };
		}
		if (seen.has(key)) return { ok: false, error: 'duplicateKey' };
		if (typeof label !== 'string' || !labelLength.test(label) || !labelSyntax.test(label)) {
			return { ok: false, error: 'invalidLabel' };
		}
		if (!member(fieldTypes, type) || typeof required !== 'boolean') {
			return { ok: false, error: 'invalidField' };
		}
		if (workflow !== null && !isWorkflow(workflow)) {
			return { ok: false, error: 'invalidWorkflow' };
		}

		seen.add(key);
		fields.push({
			key, label, type, required,
			workflow: workflow && { trigger: workflow.trigger, action: workflow.action }
		});
	}
	return { ok: true, fields };
}
