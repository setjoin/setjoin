import { cleanup, fireEvent, render, screen, within } from '@testing-library/svelte/svelte5';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { validateSchema, type StudioField } from '../studio-fields/schema';
import StudioFields from '../studio-fields/StudioFields.svelte';

const amount = {
	key: 'amount', label: 'Order amount', type: 'number', required: true,
	workflow: { trigger: 'changed', action: 'requestApproval' }
} satisfies StudioField;
const due = {
	key: 'due', label: 'Due date', type: 'date', required: false,
	workflow: { trigger: 'filled', action: 'notifyOwner' }
} satisfies StudioField;

const click = (name: string) => fireEvent.click(screen.getByRole('button', { name }));
const input = (name: string, value: string) =>
	fireEvent.input(screen.getByLabelText(name), { target: { value } });
const select = (name: string, value: string) =>
	fireEvent.change(screen.getByLabelText(name), { target: { value } });
const options = (name: string) =>
	within(screen.getByLabelText(name)).getAllByRole('option').map(option => option.getAttribute('value'));

async function fillDraft(field: StudioField) {
	await input('Field label', field.label);
	await input('Field key', field.key);
	await select('Field type', field.type);
	if (field.required) await fireEvent.click(screen.getByRole('checkbox', { name: 'Required' }));
	if (field.workflow) {
		await select('Workflow trigger', field.workflow.trigger);
		await select('Action', field.workflow.action);
	}
}

describe('Studio field and workflow preview (#1971)', () => {
	const network = vi.fn<typeof fetch>();

	beforeEach(() => {
		vi.stubGlobal('fetch', network.mockReset());
		render(StudioFields, { enabled: true });
	});

	afterEach(() => {
		cleanup();
		vi.unstubAllGlobals();
		expect(network).not.toHaveBeenCalled();
	});

	it('keeps the pending workflow separate while renaming a field, then forgets a removed rule', async () => {
		expect(screen.getByText('Your changes stay in this preview. Workflows do not run.')).toBeVisible();
		expect(options('Field type')).toEqual(['text', 'number', 'date', 'boolean']);
		expect(options('Workflow trigger')).toEqual(['none', 'filled', 'changed']);
		expect(screen.queryByLabelText('Action')).toBeNull();
		await fillDraft(amount);
		expect(options('Action')).toEqual(['notifyOwner', 'requestApproval']);
		await click('Add field');

		await fillDraft(due);
		await click('Edit amount');
		expect(screen.getByLabelText('Workflow trigger')).toHaveValue('changed');
		expect(screen.getByLabelText('Action')).toHaveValue('requestApproval');
		await input('Field key', 'total');
		await click('Update field');
		expect(screen.getByRole('status')).toHaveTextContent('Field updated · total');
		expect(screen.getByLabelText('Field key')).toHaveValue('due');
		expect(screen.getByLabelText('Workflow trigger')).toHaveValue('filled');
		expect(screen.getByLabelText('Action')).toHaveValue('notifyOwner');
		await click('Add field');

		expect(screen.getByRole('heading', { name: 'Schema preview (2)' })).toBeVisible();
		const rows = screen.getAllByRole('listitem');
		expect(rows).toHaveLength(2);
		expect(rows[0]).toHaveTextContent('total · Number · Required');
		expect(rows[0]).toHaveTextContent('When the value changes · Request approval');
		expect(rows[1]).toHaveTextContent('due · Date · Optional');
		expect(rows[1]).toHaveTextContent('When the field is first filled in · Notify the record owner');

		await click('Remove total');
		expect(screen.getByRole('listitem')).toHaveTextContent('Due date');
		await fillDraft({ ...amount, key: 'total', workflow: null });
		await click('Add field');
		const replacement = screen.getAllByRole('listitem');
		expect(replacement).toHaveLength(2);
		expect(replacement[0]).toHaveTextContent('Notify the record owner');
		expect(replacement[1]).toHaveTextContent('total · Number · Required');
		expect(replacement[1]).not.toHaveTextContent(/Request approval|Notify the record owner/);
	});

	it.each([
		['Workflow trigger', 'scheduled'],
		['Action', 'sendWebhook']
	])('rejects an injected %s without partially applying an edit and allows correction', async (name, value) => {
		await fillDraft(amount);
		await click('Add field');
		await click('Edit amount');
		await input('Field label', 'Revised amount');
		const option = document.createElement('option');
		option.value = value;
		screen.getByLabelText(name).append(option);
		await select(name, value);
		expect(screen.getByLabelText(name)).toHaveValue(value);
		await click('Update field');

		expect(screen.getByRole('status')).toHaveTextContent('Please select a listed trigger and action.');
		const original = screen.getByRole('listitem');
		expect(original).toHaveTextContent('Order amount');
		expect(original).toHaveTextContent('When the value changes · Request approval');
		expect(screen.getByLabelText('Field label')).toHaveValue('Revised amount');

		await select('Workflow trigger', 'filled');
		await select('Action', 'notifyOwner');
		await click('Update field');
		expect(screen.getByRole('status')).toHaveTextContent('Field updated · amount');
		const updated = screen.getByRole('listitem');
		expect(updated).toHaveTextContent('Revised amount');
		expect(updated).toHaveTextContent('When the field is first filled in · Notify the record owner');
		expect(updated).not.toHaveTextContent('Request approval');
	});
});

it('rejects a whole Studio schema if a later rule adds a destination or chained action', () => {
	expect(validateSchema([amount, due])).toStrictEqual({ ok: true, fields: [amount, due] });
	for (const extra of [{ destination: 'external' }, { next: amount.workflow }]) {
		const workflow = { ...due.workflow, ...extra };
		expect(validateSchema([amount, { ...due, workflow }])).toStrictEqual({
			ok: false, error: 'invalidWorkflow'
		});
	}
});
