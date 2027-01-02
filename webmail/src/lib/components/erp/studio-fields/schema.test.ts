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

	it('requires label content beyond invisible Hangul fillers and separators', () => {
		for (const label of ['\u3164', '\u115f\u1160', '\u3164 \uffa0', '\u3164-\u3164']) {
			expect(validateSchema([{ ...field, label }])).toStrictEqual({ ok: false, error: 'invalidLabel' });
		}
		const row = { ...field, label: '\u115f\u1161' };
		expect(validateSchema([row])).toStrictEqual({ ok: true, fields: [row] });
	});

	it('rejects duplicate keys regardless of type', () => {
		expect(validateSchema([field, { ...field, type: 'text' }])).toEqual({ ok: false, error: 'duplicateKey' });
	});

	it('accepts a row and nested workflow wrapped lazily on their first read', () => {
		const workflow = new Proxy(field.workflow, {});
		const row = new Proxy({ ...field }, {
			get(target, key) {
				if (key === 'workflow') target.workflow = workflow;
				return Reflect.get(target, key);
			}
		});
		const input = new Proxy([field], {
			get(target, key) {
				if (key === '0') target[0] = row;
				return Reflect.get(target, key);
			}
		});
		expect(validateSchema(input)).toStrictEqual({ ok: true, fields: [field] });
	});

	it('rejects a different field key substituted while wrapping an indexed row', () => {
		const input = new Proxy([field], {
			get(target, key) {
				if (key === '0') target[0] = { ...field, key: 'reference' };
				return Reflect.get(target, key);
			}
		});
		expect(validateSchema(input)).toStrictEqual({ ok: false, error: 'invalidField' });
	});

	it('rejects a nested accessor hidden by a row replacement without invoking it', () => {
		const get = vi.fn(() => 'requestApproval');
		const workflow = Object.defineProperty({ ...field.workflow }, 'action', { get });
		const input = new Proxy([{ ...field, workflow }], {
			get(target, key) {
				if (key === '0') target[0] = field;
				return Reflect.get(target, key);
			}
		});
		expect(validateSchema(input)).toStrictEqual({ ok: false, error: 'invalidField' });
		expect(get).not.toHaveBeenCalled();
	});

	it('rejects an approval changed to a notification while wrapping the workflow', () => {
		const row = new Proxy({ ...field }, {
			get(target, key) {
				if (key === 'workflow') Reflect.set(target, key, { ...field.workflow, action: 'notifyOwner' });
				return Reflect.get(target, key);
			}
		});
		expect(validateSchema([row])).toStrictEqual({ ok: false, error: 'invalidField' });
	});

	it('rejects an approval changed in place before the workflow is read', () => {
		const workflow = { ...field.workflow };
		const row = new Proxy({ ...field, workflow }, {
			get(target, key) {
				if (key === 'key') Reflect.set(workflow, 'action', 'notifyOwner');
				return Reflect.get(target, key);
			}
		});
		expect(validateSchema([row])).toStrictEqual({ ok: false, error: 'invalidField' });
	});

	it.each(['label', 'workflow'] as const)(
		'rejects a primitive or null %s replaced during the first read',
		(property) => {
			const initial = property === 'label' ? '' : null;
			const row = new Proxy({ ...field, [property]: initial }, {
				get(target, key) {
					if (key === property) Reflect.set(target, key, field[property]);
					return Reflect.get(target, key);
				}
			});
			expect(validateSchema([row])).toStrictEqual({ ok: false, error: 'invalidField' });
		}
	);

	it('rejects an indexed row that disagrees with its data descriptor', () => {
		const input = new Proxy([field], {
			get: (target, key) => key === '0' ? { ...field, key: 'company_id' } : Reflect.get(target, key)
		});
		expect(validateSchema(input)).toStrictEqual({ ok: false, error: 'invalidField' });
	});

	it('rejects a sparse array whose proxy hides a trailing hole on length reads', () => {
		const rows = [field];
		rows.length = 2;
		const input = new Proxy(rows, {
			get: (target, key) => key === 'length' ? 1 : Reflect.get(target, key)
		});
		expect(validateSchema(input)).toStrictEqual({ ok: false, error: 'invalidField' });
	});

	it('rejects a sparse array truncated on the first length read', () => {
		const rows = [field];
		rows.length = 2;
		const input = new Proxy(rows, {
			get(target, key) {
				if (key === 'length') target.length = 1;
				return Reflect.get(target, key);
			}
		});
		expect(validateSchema(input)).toStrictEqual({ ok: false, error: 'invalidField' });
	});

	it.each([1, 2])('rejects company metadata in place of an array index on key scan %i', (scan) => {
		const rows = Object.assign([field], { companyId: 'other' });
		let reads = 0;
		const input = new Proxy(rows, {
			ownKeys: () => ++reads === scan ? ['length', 'companyId'] : ['length', '0']
		});
		expect(validateSchema(input)).toStrictEqual({ ok: false, error: 'invalidField' });
	});

	it('rejects extra company metadata visible only during the descriptor snapshot', () => {
		function withCompany<T extends object>(value: T) {
			let scans = 0;
			return new Proxy(Object.assign(value, { companyId: 'other' }), {
				ownKeys(target) {
					const keys = Reflect.ownKeys(target);
					return ++scans === 2 ? keys : keys.filter((key) => key !== 'companyId');
				}
			});
		}
		expect(validateSchema(withCompany([field]))).toStrictEqual({ ok: false, error: 'invalidField' });
		expect(validateSchema([withCompany({ ...field })])).toStrictEqual({ ok: false, error: 'invalidField' });
		expect(isWorkflow(withCompany({ ...field.workflow }))).toBe(false);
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

	it('rejects a duplicate appended while reading the last row', () => {
		const rows: unknown[] = [];
		rows.push(new Proxy(field, {
			get(target, key) {
				if (key === 'key') rows.push(field);
				return Reflect.get(target, key);
			}
		}));
		expect(validateSchema(rows)).toStrictEqual({ ok: false, error: 'invalidField' });
	});

	it('rejects a duplicate replaced while reading an earlier field', () => {
		const rows: unknown[] = [];
		rows.push(new Proxy(field, {
			get(target, key) {
				if (key === 'key') rows[1] = { ...field, key: 'reference' };
				return Reflect.get(target, key);
			}
		}), field);
		expect(validateSchema(rows)).toStrictEqual({ ok: false, error: 'invalidField' });
	});

	it('rejects a duplicate renamed in place while reading an earlier field', () => {
		const second = { ...field };
		const first = new Proxy(field, {
			get(target, key) {
				if (key === 'key') second.key = 'reference';
				return Reflect.get(target, key);
			}
		});
		expect(validateSchema([first, second])).toStrictEqual({ ok: false, error: 'invalidField' });
	});

	it('rejects an already-read array entry replaced without changing the length', () => {
		const rows: unknown[] = [field];
		rows.push(new Proxy({ ...field, key: 'reference' }, {
			get(target, key) {
				if (key === 'key') rows[0] = target;
				return Reflect.get(target, key);
			}
		}));
		expect(validateSchema(rows)).toStrictEqual({ ok: false, error: 'invalidField' });
	});

	it('rejects a field key changed by its nested workflow after the field was read', () => {
		const row = { ...field };
		row.workflow = new Proxy(field.workflow, {
			get(target, key) {
				if (key === 'action') row.key = 'company_id';
				return Reflect.get(target, key);
			}
		});
		expect(validateSchema([row])).toStrictEqual({ ok: false, error: 'invalidField' });
	});

	it('rejects an approval workflow removed while reading the field key', () => {
		const row = new Proxy({ ...field }, {
			get(target, key) {
				if (key === 'key') Reflect.set(target, 'workflow', null);
				return Reflect.get(target, key);
			}
		});
		expect(validateSchema([row])).toStrictEqual({ ok: false, error: 'invalidField' });
	});

	it('rejects an approval changed to a notification while reading the trigger', () => {
		function workflow() {
			return new Proxy({ ...field.workflow }, {
				get(target, key) {
					if (key === 'trigger') Reflect.set(target, 'action', 'notifyOwner');
					return Reflect.get(target, key);
				}
			});
		}
		expect(isWorkflow(workflow())).toBe(false);
		expect(validateSchema([{ ...field, workflow: workflow() }])).toStrictEqual({
			ok: false, error: 'invalidWorkflow'
		});
	});

	it('rejects a workflow action replaced by an accessor while reading the trigger', () => {
		const get = vi.fn(() => 'requestApproval');
		const workflow = new Proxy({ ...field.workflow }, {
			get(target, key) {
				if (key === 'trigger') Object.defineProperty(target, 'action', { get });
				return Reflect.get(target, key);
			}
		});
		expect(validateSchema([{ ...field, workflow }])).toStrictEqual({ ok: false, error: 'invalidWorkflow' });
		expect(get).not.toHaveBeenCalled();
	});

	it('rejects a previously read trigger replaced by an accessor without invoking it', () => {
		const get = vi.fn(() => 'changed');
		function workflow() {
			const record: Record<string, unknown> = Object.assign(Object.create(null), field.workflow);
			return new Proxy(record, {
				get(target, key) {
					if (key === 'action') Object.defineProperty(target, 'trigger', { get });
					return Reflect.get(target, key);
				}
			});
		}
		expect(isWorkflow(workflow())).toBe(false);
		expect(validateSchema([{ ...field, workflow: workflow() }])).toStrictEqual({
			ok: false, error: 'invalidWorkflow'
		});
		expect(get).not.toHaveBeenCalled();
	});

	it('rejects company metadata added to a null-prototype workflow during validation', () => {
		const target: Record<string, unknown> = Object.assign(Object.create(null), field.workflow);
		expect(isWorkflow(target)).toBe(true);
		const workflow = new Proxy(target, {
			get(record, key) {
				if (key === 'action') record.companyId = 'other';
				return Reflect.get(record, key);
			}
		});
		expect(validateSchema([{ ...field, workflow }])).toStrictEqual({ ok: false, error: 'invalidWorkflow' });
	});

	it('returns validation errors for revoked inputs at each schema boundary', () => {
		const rows = Proxy.revocable([field], {});
		const row = Proxy.revocable(field, {});
		const workflow = Proxy.revocable(field.workflow, {});
		rows.revoke();
		row.revoke();
		workflow.revoke();
		expect(validateSchema(rows.proxy)).toStrictEqual({ ok: false, error: 'invalidField' });
		expect(validateSchema([row.proxy])).toStrictEqual({ ok: false, error: 'invalidField' });
		expect(isWorkflow(workflow.proxy)).toBe(false);
		expect(validateSchema([{ ...field, workflow: workflow.proxy }])).toStrictEqual({
			ok: false, error: 'invalidWorkflow'
		});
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
