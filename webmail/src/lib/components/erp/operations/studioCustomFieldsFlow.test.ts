import { cleanup, fireEvent, render, screen } from '@testing-library/svelte/svelte5';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { createV034Phase2Client, type V034Request } from '$lib/api/erp/v034Phase2';
import { validateSchema, type StudioField } from '../studio-fields/schema';
import StudioFields from '../studio-fields/StudioFields.svelte';

const tenantA = '9007199254740992';
const tenantB = '9007199254740993';
const companyId = '9223372036854775807';
const region = {
	key: 'region', label: 'Sales region', type: 'text', required: true,
	workflow: { trigger: 'changed', action: 'requestApproval' }
} satisfies StudioField;

const network = vi.fn<typeof fetch>();
const input = (name: string, value: string) =>
	fireEvent.input(screen.getByLabelText(name), { target: { value } });
const select = (name: string, value: string) =>
	fireEvent.change(screen.getByLabelText(name), { target: { value } });
const click = (name: string) => fireEvent.click(screen.getByRole('button', { name }));

beforeEach(() => {
	vi.stubGlobal('fetch', network.mockReset());
});

afterEach(() => {
	cleanup();
	vi.unstubAllGlobals();
});

describe('Studio custom fields and workflow previews (#1971)', () => {
	it('allows the same key in a fresh tenant view without carrying over the approval rule', async () => {
		// The host rotates scopeKey even when the company and operator IDs are unchanged.
		const props = { enabled: true, companyId, identityKey: 'operator', capabilityKey: 'editor' };
		const { rerender } = render(StudioFields, { ...props, scopeKey: tenantA });
		await input('Field label', region.label);
		await input('Field key', region.key);
		await fireEvent.click(screen.getByRole('checkbox', { name: 'Required' }));
		await select('Workflow trigger', region.workflow.trigger);
		await select('Action', region.workflow.action);
		await click('Add field');
		await input('Field label', 'Review date');
		await input('Field key', 'review_date');
		await select('Field type', 'date');
		await click('Add field');
		const rows = screen.getAllByRole('listitem');
		expect(rows).toHaveLength(2);
		expect(rows[0]).toHaveTextContent('Sales region');
		expect(rows[0]).toHaveTextContent('region · Text · Required');
		expect(rows[0]).toHaveTextContent('When the value changes · Request approval');
		expect(rows[1]).toHaveTextContent('review_date · Date · Optional');
		expect(rows[1]).not.toHaveTextContent('Request approval');

		await click('Edit region');
		await input('Field label', 'Pending region');
		expect(screen.getByLabelText('Action')).toHaveValue('requestApproval');
		await rerender({ ...props, scopeKey: tenantB });
		expect(screen.queryByRole('listitem')).toBeNull();
		expect(screen.getByRole('status')).toHaveTextContent('No fields in the preview.');
		expect(screen.getByLabelText('Field label')).toHaveValue('');
		expect(screen.getByLabelText('Field key')).toHaveValue('');
		expect(screen.getByRole('checkbox', { name: 'Required' })).not.toBeChecked();
		expect(screen.getByLabelText('Workflow trigger')).toHaveValue('none');
		expect(screen.queryByLabelText('Action')).toBeNull();

		await input('Field label', 'Service region');
		await input('Field key', region.key);
		await select('Workflow trigger', 'filled');
		expect(screen.getByLabelText('Action')).toHaveValue('notifyOwner');
		await click('Add field');
		const replacement = screen.getByRole('listitem');
		expect(replacement).toHaveTextContent('Service region');
		expect(replacement).toHaveTextContent('region · Text · Optional');
		expect(replacement).toHaveTextContent('When the field is first filled in · Notify the record owner');
		expect(replacement).not.toHaveTextContent('Request approval');

		await rerender({ ...props, scopeKey: tenantA });
		expect(screen.queryByRole('listitem')).toBeNull();
		expect(screen.getByRole('status')).toHaveTextContent('No fields in the preview.');
		expect(network).not.toHaveBeenCalled();
	});

	it.each(['tenantId', 'companyId', 'scopeKey'])('rejects a %s override anywhere in the preview', (key) => {
		const override = { [key]: tenantB };
		expect(validateSchema([region])).toStrictEqual({ ok: true, fields: [region] });
		expect(validateSchema(Object.assign([region], override))).toStrictEqual({ ok: false, error: 'invalidField' });
		expect(validateSchema([{ ...region, ...override }])).toStrictEqual({ ok: false, error: 'invalidField' });
		const workflow = { ...region.workflow, ...override };
		expect(validateSchema([{ ...region, workflow }])).toStrictEqual({ ok: false, error: 'invalidWorkflow' });
	});
});

// Only the field definition has a command. The host supplies the V034 routes.
const { customFieldDefine } = createV034Phase2Client({
	erp_migration_batch_create: '/api/fixture/batches',
	erp_migration_mapping_add: '/api/fixture/mappings',
	erp_migration_batch_transition: '/api/fixture/batches/state',
	erp_consolidation_group_create: '/api/fixture/groups',
	erp_intercompany_elimination_post: '/api/fixture/eliminations',
	erp_group_consolidation_totals: '/api/fixture/totals',
	erp_fixed_asset_register: '/api/fixture/assets',
	erp_fixed_asset_depreciate: '/api/fixture/depreciation',
	erp_payroll_run_prepare: '/api/fixture/payroll',
	erp_payroll_run_approve: '/api/fixture/payroll/approve',
	erp_helpdesk_ticket_create: '/api/fixture/tickets',
	erp_helpdesk_ticket_transition: '/api/fixture/tickets/state',
	erp_custom_field_define: '/api/fixture/fields'
});
const definition: V034Request<'erp_custom_field_define'> = {
	tenantId: tenantA, companyId, entityKind: 'party', fieldKey: region.key, fieldType: region.type
};

describe('Studio field definition scope (#1971)', () => {
	it('blocks disabled, expired, malformed and preview-only inputs before dispatch', async () => {
		await expect(customFieldDefine(definition)).rejects.toThrow('ERP is disabled');
		await expect(customFieldDefine(definition, {
			enabled: true, stillCurrent: () => definition.tenantId === tenantB
		})).rejects.toMatchObject({ name: 'AbortError' });
		for (const extra of [
			{ tenantId: '01' }, { companyId: '0' }, { workflow: region.workflow }, { scopeKey: tenantB }
		]) {
			await expect(customFieldDefine({ ...definition, ...extra }, { enabled: true })).rejects.toThrow(TypeError);
		}
		expect(network).not.toHaveBeenCalled();
	});

	it('discards a late field ID and posts the same key under the new tenant without rounding', async () => {
		let activeTenant = tenantA;
		const stale = Response.json('41');
		network.mockImplementationOnce(async () => {
			activeTenant = tenantB;
			return stale;
		}).mockResolvedValueOnce(Response.json('42'));

		await expect(customFieldDefine(definition, {
			enabled: true, stillCurrent: () => activeTenant === definition.tenantId
		})).rejects.toMatchObject({ name: 'AbortError' });
		expect(stale.bodyUsed).toBe(false);
		const current = { ...definition, tenantId: activeTenant };
		await expect(customFieldDefine(current, {
			enabled: true, stillCurrent: () => activeTenant === current.tenantId
		})).resolves.toBe('42');

		expect(network).toHaveBeenCalledTimes(2);
		for (const [index, tenantId] of [tenantA, tenantB].entries()) {
			const [path, init] = network.mock.calls[index];
			expect(path).toBe('/api/fixture/fields');
			expect(init).toMatchObject({ method: 'POST', cache: 'no-store' });
			expect(new Headers(init?.headers).get('X-Company-Id')).toBe(companyId);
			expect(JSON.parse(String(init?.body))).toStrictEqual({
				tenantId, companyId, entityKind: 'party', fieldKey: 'region', fieldType: 'text'
			});
		}
	});
});
