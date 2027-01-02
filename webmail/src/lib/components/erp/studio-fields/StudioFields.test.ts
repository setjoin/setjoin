import { cleanup, fireEvent, render, screen } from '@testing-library/svelte/svelte5';
import { mount, tick, unmount } from 'svelte';
import { SvelteMap } from 'svelte/reactivity';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { locale, localeCode } from '$lib/i18n';
import StudioFields from './StudioFields.svelte';

const network = vi.fn();
const button = (name: string) => screen.getByRole('button', { name });
const status = () => screen.getByRole('status');
const input = (name: string, value: string) =>
	fireEvent.input(screen.getByLabelText(name), { target: { value } });
const select = (name: string, value: string) =>
	fireEvent.change(screen.getByLabelText(name), { target: { value } });

async function enterField(label = 'Delivery date', key = 'delivery_date') {
	await input('Field label', label);
	await input('Field key', key);
}

beforeEach(() => {
	locale.set('en');
	vi.stubGlobal('fetch', network.mockReset());
});

afterEach(() => {
	try {
		cleanup();
		expect(network).not.toHaveBeenCalled();
	} finally {
		locale.set('en');
		vi.unstubAllGlobals();
		vi.restoreAllMocks();
	}
});

describe('Studio fields preview', () => {
	it('is off by default and drops both the schema and unfinished changes on disable', async () => {
		const { rerender } = render(StudioFields);
		expect(screen.queryByRole('region')).toBeNull();
		expect(screen.queryByRole('status')).toBeNull();

		await rerender({ enabled: true });
		await enterField();
		await fireEvent.click(button('Add field'));
		expect(screen.getByRole('listitem')).toHaveTextContent('Delivery date');
		await fireEvent.click(button('Edit delivery_date'));
		await input('Field label', 'Unfinished');
		await rerender({ enabled: false });
		expect(screen.queryByRole('region')).toBeNull();
		await rerender({ enabled: true });
		expect(screen.queryByRole('listitem')).toBeNull();
		expect(screen.getByLabelText('Field label')).toHaveValue('');
		expect(status()).toHaveTextContent('No fields in the preview.');
	});

	it('preserves both drafts and the receipt when the host refreshes the same company', async () => {
		const host = new SvelteMap([['current', { companyId: 'company-a' }]]);
		const component = mount(StudioFields, {
			target: document.body,
			props: {
				enabled: true,
				get companyId() { return host.get('current')?.companyId; }
			}
		});
		try {
			await tick();
			await enterField();
			await fireEvent.click(button('Add field'));
			await enterField('Pending', 'pending');
			await fireEvent.click(button('Edit delivery_date'));
			await input('Field label', 'Revised');

			host.set('current', { companyId: 'company-a' });
			await tick();
			expect(screen.getByLabelText('Field label')).toHaveValue('Revised');
			await fireEvent.click(button('Cancel'));
			expect(screen.getByLabelText('Field label')).toHaveValue('Pending');
			expect(screen.getByRole('listitem')).toHaveTextContent('Delivery date');
			expect(status()).toHaveTextContent('Field added · delivery_date');

			host.set('current', { companyId: 'company-b' });
			await tick();
			expect(screen.queryByRole('listitem')).toBeNull();
			expect(screen.getByLabelText('Field label')).toHaveValue('');
		} finally {
			await unmount(component);
		}
	});

	it.each(['companyId', 'identityKey', 'capabilityKey', 'scopeKey'] as const)(
		'clears the schema, receipt and both drafts when %s changes while enabled',
		async (key) => {
			const initial = {
				enabled: true, companyId: 'company-a', identityKey: 'user-a',
				capabilityKey: 'access-a', scopeKey: 'scope-a'
			};
			const { rerender } = render(StudioFields, { ...initial });
			await enterField();
			await fireEvent.click(button('Add field'));
			await enterField('Unfinished', 'pending');
			await select('Workflow trigger', 'changed');
			expect(status()).toHaveTextContent('Field added · delivery_date');

			await rerender({ ...initial, [key]: 'replacement' });
			expect(screen.queryByRole('listitem')).toBeNull();
			expect(status()).toHaveTextContent('No fields in the preview.');
			expect(screen.getByLabelText('Field label')).toHaveValue('');
			expect(screen.getByLabelText('Field key')).toHaveValue('');
			expect(screen.getByLabelText('Workflow trigger')).toHaveValue('none');
			expect(screen.queryByLabelText('Action')).toBeNull();

			await enterField('Reference', 'ref');
			await fireEvent.click(button('Add field'));
			await enterField('Pending', 'pending');
			await fireEvent.click(button('Edit ref'));
			await input('Field key', 'invalid key');
			await fireEvent.click(button('Update field'));
			expect(status()).toHaveTextContent('Choose a nonreserved key');

			await rerender(initial);
			expect(screen.queryByRole('listitem')).toBeNull();
			expect(button('Add field')).toBeEnabled();
			expect(screen.queryByRole('button', { name: 'Cancel' })).toBeNull();
			expect(screen.getByLabelText('Field label')).toHaveValue('');
			expect(screen.getByLabelText('Field key')).toHaveValue('');
			expect(status()).toHaveTextContent('No fields in the preview.');
		}
	);

	it('accepts 80 supplementary Han characters and rejects an 81st without changing the preview', async () => {
		render(StudioFields, { enabled: true });
		const label = '𠀀'.repeat(80);
		await enterField(label);
		await fireEvent.click(button('Add field'));
		expect(screen.getByRole('listitem')).toHaveTextContent(label);

		await fireEvent.click(button('Edit delivery_date'));
		await input('Field label', label + '𠀀');
		await fireEvent.click(button('Update field'));
		expect(status()).toHaveTextContent('Enter up to 80');
		expect(screen.getByLabelText('Field label')).toHaveAttribute('aria-invalid', 'true');
		expect(screen.getByText(label)).toBeVisible();
	});

	it('announces validation, add, edit and removal in the same live region', async () => {
		render(StudioFields, { enabled: true });
		const live = status();
		expect(live).toHaveAttribute('aria-live', 'polite');
		expect(live).toHaveTextContent('No fields in the preview.');
		await enterField('Delivery date', 'name; SELECT 1');
		await fireEvent.click(button('Add field'));
		expect(live).toHaveTextContent('Choose a nonreserved key');
		expect(screen.getByLabelText('Field key')).toHaveAttribute('aria-invalid', 'true');
		expect(screen.getByLabelText('Field key')).toHaveFocus();
		expect(screen.queryByRole('listitem')).toBeNull();

		await input('Field key', 'delivery_date');
		await select('Field type', 'date');
		await fireEvent.click(screen.getByRole('checkbox', { name: 'Required' }));
		expect(screen.queryByLabelText('Action')).toBeNull();
		await select('Workflow trigger', 'changed');
		await select('Action', 'requestApproval');
		await fireEvent.click(button('Add field'));
		expect(live).toHaveTextContent('Field added · delivery_date');
		expect(screen.getByRole('listitem')).toHaveTextContent('Date · Required');
		expect(screen.getByRole('listitem')).toHaveTextContent('When the value changes · Request approval');
		expect(screen.getByLabelText('Field key')).toHaveValue('');

		await fireEvent.click(button('Edit delivery_date'));
		expect(screen.getByLabelText('Action')).toHaveValue('requestApproval');
		await select('Workflow trigger', 'none');
		await input('Field key', 'arrival');
		await fireEvent.click(button('Update field'));
		expect(live).toHaveTextContent('Field updated · arrival');
		expect(screen.getByRole('listitem')).not.toHaveTextContent('Request approval');
		await fireEvent.click(button('Remove arrival'));
		expect(live).toHaveTextContent('Field removed · arrival');
		expect(screen.queryByRole('listitem')).toBeNull();
		expect(status()).toBe(live);
	});

	it('honors only the first edit or removal before the row controls refresh', async () => {
		render(StudioFields, { enabled: true });
		await enterField();
		await fireEvent.click(button('Add field'));
		const edit = button('Edit delivery_date');
		const remove = button('Remove delivery_date');

		edit.click();
		remove.click();
		await tick();
		expect(screen.getByRole('listitem')).toHaveTextContent('Delivery date');
		expect(status()).toHaveTextContent('Editing field · delivery_date');
		await fireEvent.click(button('Cancel'));

		remove.click();
		edit.click();
		await tick();
		expect(screen.queryByRole('listitem')).toBeNull();
		expect(status()).toHaveTextContent('Field removed · delivery_date');
		expect(button('Add field')).toBeEnabled();
	});

	it.each([
		['Update field', 'Revised', 'Field updated · delivery_date'],
		['Cancel', 'Delivery date', 'Field added · delivery_date']
	])('ignores stale submissions after %s until the form refreshes', async (action, label, receipt) => {
		render(StudioFields, { enabled: true });
		await enterField();
		await fireEvent.click(button('Add field'));
		await enterField('Pending', 'pending');
		await fireEvent.click(button('Edit delivery_date'));
		await input('Field label', 'Revised');
		const update = button('Update field');

		button(action).click();
		update.click();
		await tick();
		expect(screen.getByRole('listitem')).toHaveTextContent(label);
		expect(status()).toHaveTextContent(receipt);
		expect(screen.getByLabelText('Field label')).toHaveValue('Pending');
		expect(screen.getByLabelText('Field key')).toHaveValue('pending');

		const add = button('Add field');
		add.click();
		add.click();
		await tick();
		expect(screen.getAllByRole('listitem')).toHaveLength(2);
		expect(status()).toHaveTextContent('Field added · pending');
	});

	it.each(['Cancel', 'Update field'])('ignores late edit inputs after %s restores the add draft', async (action) => {
		render(StudioFields, { enabled: true });
		await enterField();
		await select('Workflow trigger', 'filled');
		await fireEvent.click(button('Add field'));
		await enterField('Pending', 'pending');
		await select('Workflow trigger', 'changed');
		await select('Action', 'requestApproval');
		await fireEvent.click(button('Edit delivery_date'));
		const label = screen.getByLabelText<HTMLInputElement>('Field label');
		const trigger = screen.getByLabelText<HTMLSelectElement>('Workflow trigger');

		button(action).click();
		label.value = 'Late edit';
		label.dispatchEvent(new Event('input', { bubbles: true }));
		trigger.value = 'none';
		trigger.dispatchEvent(new Event('change', { bubbles: true }));
		await tick();

		expect(screen.getByLabelText('Field label')).toHaveValue('Pending');
		expect(screen.getByLabelText('Workflow trigger')).toHaveValue('changed');
		expect(screen.getByLabelText('Action')).toHaveValue('requestApproval');
		await fireEvent.click(button('Add field'));
		expect(screen.getAllByRole('listitem')[1]).toHaveTextContent('When the value changes · Request approval');
	});

	it('keeps both original rows when a conflicting edit is cancelled', async () => {
		render(StudioFields, { enabled: true });
		await enterField();
		await fireEvent.click(button('Add field'));
		await enterField('Reference', 'ref');
		await fireEvent.click(button('Add field'));
		await enterField('Unfinished', 'pending');
		await fireEvent.click(button('Edit ref'));
		await enterField('Conflict', 'delivery_date');
		await fireEvent.click(button('Update field'));
		expect(status()).toHaveTextContent('This key is already in use');
		expect(screen.getAllByRole('listitem')).toHaveLength(2);
		expect(button('Remove ref')).toBeDisabled();
		await fireEvent.click(button('Cancel'));
		expect(screen.getByText('Reference')).toBeVisible();
		expect(screen.getByText('Delivery date')).toBeVisible();
		expect(screen.getByLabelText('Field label')).toHaveValue('Unfinished');
		expect(screen.getByLabelText('Field key')).toHaveValue('pending');
	});

	it('rejects an unlisted action even if an option is inserted into the DOM', async () => {
		render(StudioFields, { enabled: true });
		await enterField();
		await select('Workflow trigger', 'filled');
		const control = screen.getByLabelText('Action');
		const option = document.createElement('option');
		option.value = 'executeSql';
		control.append(option);
		await select('Action', 'executeSql');
		await fireEvent.click(button('Add field'));
		expect(status()).toHaveTextContent('Scripts and SQL are blocked.');
		expect(screen.queryByRole('listitem')).toBeNull();
	});

	it('relocalizes the named section, rule and UTC receipt without losing the draft', async () => {
		const instant = Date.parse('2026-12-31T23:58:00Z');
		vi.spyOn(Date, 'now').mockReturnValue(instant);
		render(StudioFields, { enabled: true });
		await enterField();
		await select('Workflow trigger', 'filled');
		await fireEvent.click(button('Add field'));
		await input('Field label', 'Next');
		const live = status();

		for (const [language, title, added, action, label] of [
			['en', 'Custom fields', 'Field added', 'Notify the record owner', 'Field label'],
			['zh', '自定义字段', '已添加字段', '通知记录负责人', '字段名称'],
			['de', 'Benutzerdefinierte Felder', 'Feld hinzugefügt', 'Zuständige Person benachrichtigen', 'Feldbezeichnung']
		] as const) {
			locale.set(language);
			await tick();
			const section = screen.getByRole('region', { name: title });
			expect(section).toHaveAttribute('lang', language);
			expect(section).toContainElement(screen.getByRole('heading', { name: title }));
			expect(screen.getByLabelText(label)).toHaveValue('Next');
			expect(screen.getByRole('listitem')).toHaveTextContent(action);
			const time = new Intl.DateTimeFormat(localeCode(), {
				timeZone: 'UTC', dateStyle: 'medium', timeStyle: 'short', hourCycle: 'h23'
			}).format(instant);
			expect(live.textContent?.trim()).toBe([added, 'delivery_date', time + ' UTC'].join(' · '));
		}
	});
});
