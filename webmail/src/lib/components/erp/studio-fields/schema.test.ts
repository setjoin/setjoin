import { describe, expect, it, vi } from 'vitest';
import { actions, fieldTypes, isWorkflow, triggers, validateSchema, type StudioField } from './schema';

const field = {
	key: 'delivery_date',
	label: 'Delivery date',
	type: 'date',
	required: true,
	workflow: { trigger: 'changed', action: 'requestApproval' }
} satisfies StudioField;

describe('Studio schema validation', () => {
	it('accepts an empty draft and returns independent, ordered metadata', () => {
		expect(validateSchema([])).toEqual({ ok: true, fields: [] });
		const input = [
			field,
			{ ...field, key: 'tracking_2', label: '运单编号', type: 'text', required: false, workflow: null },
			{ ...field, key: 'quantity', label: 'Stückzahl', type: 'number' }
		];
		const result = validateSchema(input);
		expect(result).toEqual({ ok: true, fields: input });
		if (!result.ok) throw new Error(result.error);
		expect(result.fields[0]).not.toBe(field);
		expect(result.fields[0].workflow).not.toBe(field.workflow);
	});

	it('accepts all supported types and declarative workflow pairs at the length limits', () => {
		for (const type of fieldTypes) {
			for (const trigger of triggers) {
				for (const action of actions) {
					const workflow = { trigger, action };
					const row = { ...field, type, workflow, key: 'a'.repeat(32), label: 'ä'.repeat(80) };
					expect(validateSchema([row])).toEqual({ ok: true, fields: [row] });
				}
			}
		}
	});

	it('counts supplementary Han characters as single code points at the label limit', () => {
		const row = { ...field, label: '𠀀'.repeat(80) };
		expect(validateSchema([row])).toEqual({ ok: true, fields: [row] });
		expect(validateSchema([{ ...row, label: row.label + '字' }])).toEqual({
			ok: false, error: 'invalidLabel'
		});
	});

	it.each([
		'', '0field', 'a'.repeat(33), 'Foo', 'a.b', 'name\n', 'name; DROP TABLE items',
		'__proto__', 'constructor', 'prototype', 'tenant_id', 'company_id', 'user_id', 'id'
	])('rejects invalid or reserved key %j', (key) => {
		expect(validateSchema([{ ...field, key }])).toEqual({ ok: false, error: 'invalidKey' });
	});

	it.each(['', ' ', 'x'.repeat(81), 'a\nb', 'a--b', '<script>', 'run()', "x' OR 1=1 --"])(
		'rejects non-label syntax %j', (label) => {
			expect(validateSchema([{ ...field, label }])).toEqual({ ok: false, error: 'invalidLabel' });
		}
	);

	it('rejects duplicate keys regardless of type', () => {
		expect(validateSchema([field, { ...field, type: 'text' }])).toEqual({ ok: false, error: 'duplicateKey' });
	});

	it('does not accept a partial schema when the input shrinks during validation', () => {
		const rows: unknown[] = [];
		const first = new Proxy(field, {
			get(target, key) {
				rows.length = 1;
				return Reflect.get(target, key);
			}
		});
		rows.push(first, field);
		expect(validateSchema(rows)).toStrictEqual({ ok: false, error: 'invalidField' });
	});

	it('copies only the workflow values that passed validation', () => {
		let actionReads = 0;
		const workflow = new Proxy(field.workflow, {
			get(target, key) {
				if (key === 'action' && ++actionReads > 1) return 'executeCode';
				return Reflect.get(target, key);
			}
		});
		expect(validateSchema([{ ...field, workflow }])).toStrictEqual({ ok: true, fields: [field] });
		expect(actionReads).toBe(1);
	});

	it('rejects malformed rows and client-supplied scope or executable settings', () => {
		for (const input of [
			null, field, [null], [{}], [{ ...field, type: 'computed' }], [{ ...field, required: 'true' }],
			[{ ...field, company_id: 'other' }], [{ ...field, tenantId: 'other' }],
			[{ ...field, sql: 'SELECT 1' }], [{ ...field, formula: 'run()' }],
			[Object.create(field)], [{ ...field, [Symbol('hidden')]: true }]
		]) {
			expect(validateSchema(input)).toEqual({ ok: false, error: 'invalidField' });
		}
	});

	it('never evaluates accessors or accepts inherited workflow options', () => {
		const get = vi.fn(() => 'changed');
		const accessor = Object.defineProperty({ action: 'notifyOwner' }, 'trigger', { get });
		expect(isWorkflow(accessor)).toBe(false);
		expect(isWorkflow(Object.create(field.workflow))).toBe(false);
		const rows = Object.defineProperty([field], 0, { get });
		expect(validateSchema(rows)).toEqual({ ok: false, error: 'invalidField' });
		expect(validateSchema(Object.assign([field], { company_id: 'other' })).ok).toBe(false);
		expect(get).not.toHaveBeenCalled();
	});

	it('rejects arbitrary operations and extra payloads even on a permitted workflow', () => {
		for (const workflow of [
			undefined, false, [], 'run()', {}, { action: 'notifyOwner' },
			{ ...field.workflow, trigger: 'changed; SELECT 1' },
			{ ...field.workflow, action: 'executeCode' },
			{ ...field.workflow, action: 'requestApproval()' },
			{ ...field.workflow, action: 'SELECT 1' },
			{ ...field.workflow, script: 'run()' },
			{ ...field.workflow, sql: 'SELECT 1' },
			{ ...field.workflow, condition: { expression: 'run()' } },
			{ ...field.workflow, companyId: 'other' }
		]) {
			expect(isWorkflow(workflow)).toBe(false);
			expect(validateSchema([{ ...field, workflow }])).toEqual({ ok: false, error: 'invalidWorkflow' });
		}
	});
});
