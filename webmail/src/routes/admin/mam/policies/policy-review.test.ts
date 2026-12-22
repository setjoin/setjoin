import { fireEvent, screen, waitFor, within } from '@testing-library/svelte/svelte5';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { renderAsUser, resetStores, mockSessionLoad } from '$lib/test-utils';
import type { MAMGroupPolicyItem, MAMPolicyItem } from '$lib/admin/client';
import { setDeviceAccess } from '../devices/deviceTestSession';

const api = vi.hoisted(() => ({
	list: vi.fn(),
	setGlobal: vi.fn(),
	setGroup: vi.fn(),
	unsetGroup: vi.fn(),
}));

vi.mock('$lib/admin/client', () => ({
	adminMAMListPolicies: api.list,
	adminMAMSetGlobalPolicy: api.setGlobal,
	adminMAMSetGroupPolicy: api.setGroup,
	adminMAMUnsetGroupPolicy: api.unsetGroup,
}));

import Page from './+page.svelte';

const globalPolicy: MAMPolicyItem = {
	id: 1,
	policy_key: 'require_pin',
	policy_value: 'true',
	updated_at: '2026-01-01T00:00:00Z',
};
const emptyGlobalPolicy: MAMPolicyItem = {
	id: 1,
	policy_key: 'require_pin',
	policy_value: '',
	updated_at: '2026-01-02T00:00:00Z',
};
const groupPolicy: MAMGroupPolicyItem = {
	id: 2,
	group_type: 'department',
	group_id: 42,
	policy_key: 'require_pin',
	policy_value: 'false',
	updated_at: '2026-01-03T00:00:00Z',
};

async function mountPolicies() {
	await renderAsUser(Page, {}, { isAdmin: true });
	setDeviceAccess();
}

describe('admin MAM policy review states', () => {
	beforeEach(() => {
		vi.clearAllMocks();
		resetStores();
		mockSessionLoad();
		api.setGlobal.mockResolvedValue({ status: 'ok' });
		api.setGroup.mockResolvedValue({ status: 'ok' });
		api.unsetGroup.mockResolvedValue({ status: 'removed' });
	});

	afterEach(() => {
		resetStores();
		vi.unstubAllGlobals();
	});

	it('shows a localized retry on load failure without empty or create states, then recovers', async () => {
		api.list
			.mockRejectedValueOnce(new Error('private synthetic service detail'))
			.mockResolvedValueOnce({ global: [], groups: [] });
		await mountPolicies();

		await waitFor(() => expect(screen.getByText(/could not load policies/i)).toBeInTheDocument());
		expect(screen.queryByText(/private synthetic service detail/)).not.toBeInTheDocument();
		expect(screen.getByRole('button', { name: /retry|try again/i })).toBeInTheDocument();
		expect(screen.queryByText(/no global policies configured/i)).not.toBeInTheDocument();
		expect(screen.queryByText(/no group policies configured/i)).not.toBeInTheDocument();
		expect(screen.queryByRole('button', { name: /save global policy/i })).not.toBeInTheDocument();
		expect(screen.queryByRole('button', { name: /save group policy/i })).not.toBeInTheDocument();

		await fireEvent.click(screen.getByRole('button', { name: /retry|try again/i }));
		await waitFor(() => expect(api.list).toHaveBeenCalledTimes(2));
		await waitFor(() => expect(screen.getByText(/no global policies configured/i)).toBeInTheDocument());
		expect(screen.getByText(/no group policies configured/i)).toBeInTheDocument();
		expect(screen.queryByText(/could not load policies/i)).not.toBeInTheDocument();
		expect(screen.getByRole('button', { name: /save global policy/i })).toBeInTheDocument();
		expect(screen.getByRole('button', { name: /save group policy/i })).toBeInTheDocument();
	});

	it('keeps the cleared global key and explains the empty value from readback', async () => {
		api.list
			.mockResolvedValueOnce({ global: [globalPolicy], groups: [] })
			.mockResolvedValueOnce({ global: [emptyGlobalPolicy], groups: [] });
		await mountPolicies();

		const row = await screen.findByRole('row', { name: /require_pin/i });
		await fireEvent.click(within(row).getByRole('button', { name: /remove|clear|empty/i }));

		const dialog = await screen.findByRole('dialog');
		expect(dialog).toHaveTextContent('require_pin');
		expect(dialog).toHaveTextContent(/retained|will remain/i);
		expect(api.setGlobal).not.toHaveBeenCalled();
		await fireEvent.click(within(dialog).getByRole('button', { name: /clear value/i }));
		await waitFor(() => expect(api.setGlobal).toHaveBeenCalledWith({ require_pin: '' }));
		await waitFor(() => expect(api.list).toHaveBeenCalledTimes(2));
		expect(await screen.findByRole('row', { name: /require_pin/i })).toBeInTheDocument();
		expect(
			await screen.findByText(/key (still )?remains|key is retained|empty value|value cleared/i),
		).toBeInTheDocument();
		expect(screen.queryByText(/removed policy key/i)).not.toBeInTheDocument();
	});

	it('shows group scope and inheritance before removal and cancel leaves it untouched', async () => {
		api.list.mockResolvedValue({ global: [], groups: [groupPolicy] });
		await mountPolicies();

		const row = await screen.findByRole('row', { name: /require_pin/i });
		await fireEvent.click(within(row).getByRole('button', { name: /remove/i }));

		const dialog = await screen.findByRole('dialog');
		expect(dialog).toHaveTextContent(/department/i);
		expect(dialog).toHaveTextContent('42');
		expect(dialog).toHaveTextContent(/require_pin/i);
		expect(dialog).toHaveTextContent(/false/i);
		expect(dialog).toHaveTextContent(/inherit/i);
		expect(dialog).toHaveTextContent(/unknown|cannot be determined|unable to confirm|not confirmed/i);

		await fireEvent.click(within(dialog).getByRole('button', { name: /cancel/i }));
		await waitFor(() => expect(screen.queryByRole('dialog')).not.toBeInTheDocument());
		expect(api.unsetGroup).not.toHaveBeenCalled();
		expect(api.list).toHaveBeenCalledTimes(1);
		expect(await screen.findByRole('row', { name: /require_pin/i })).toBeInTheDocument();
	});

	it.each(['0', '-1', ' 42', '1e2', '04', '1.5', '9007199254740992'])(
		'keeps an invalid group ID %s editable and associated with its error',
		async (badId) => {
			api.list.mockResolvedValue({ global: [], groups: [] });
			await mountPolicies();
			const save = await screen.findByRole('button', { name: 'Save group policy' });
			const form = save.closest('form');
			if (!form) throw new Error('missing group form');
			const id = within(form).getByRole('textbox', { name: 'Group ID' });
			await fireEvent.input(id, { target: { value: badId } });
			await fireEvent.input(within(form).getByRole('textbox', { name: 'Policy key' }), { target: { value: 'require_pin' } });
			await fireEvent.input(within(form).getByRole('textbox', { name: 'Policy value' }), { target: { value: 'true' } });
			await fireEvent.click(save);
			await waitFor(() => expect(id).toHaveFocus());
			expect(id).toHaveValue(badId);
			expect(id).toHaveAttribute('aria-invalid', 'true');
			expect(id).toHaveAccessibleDescription(/positive|whole number/i);
			expect(api.setGroup).not.toHaveBeenCalled();
		}
	);

	it('verifies exact group and key removal and does not submit twice', async () => {
		const other = { ...groupPolicy, id: 3, group_id: 43 };
		api.list.mockResolvedValueOnce({ global: [], groups: [groupPolicy, other] })
			.mockResolvedValueOnce({ global: [], groups: [other] });
		let deliver: (value: { status: string }) => void = () => {};
		api.unsetGroup.mockImplementationOnce(() => new Promise((resolve) => { deliver = resolve; }));
		await mountPolicies();
		const row = await screen.findByRole('row', { name: /42/ });
		await fireEvent.click(within(row).getByRole('button', { name: /remove/i }));
		const dialog = await screen.findByRole('dialog');
		const remove = within(dialog).getByRole('button', { name: /remove/i });
		await fireEvent.click(remove);
		await fireEvent.click(remove);
		expect(remove).toBeDisabled();
		expect(api.unsetGroup).toHaveBeenCalledTimes(1);
		expect(api.unsetGroup).toHaveBeenCalledWith('department', 42, 'require_pin');
		deliver({ status: 'removed' });
		await waitFor(() => expect(screen.queryByRole('dialog')).toBeNull());
		expect(await screen.findByRole('row', { name: /43/ })).toBeVisible();
		expect(screen.queryByRole('row', { name: /42/ })).toBeNull();
		expect(api.list).toHaveBeenCalledTimes(2);
		expect(document.activeElement).not.toBe(document.body);
	});

	it('keeps a write locked when the acknowledged group value has not appeared yet', async () => {
		api.list.mockResolvedValue({ global: [], groups: [groupPolicy] });
		await mountPolicies();
		const save = await screen.findByRole('button', { name: 'Save group policy' });
		const form = save.closest('form');
		if (!form) throw new Error('missing group form');
		for (const [name, value] of [['Group ID', '42'], ['Policy key', 'require_pin'], ['Policy value', 'true']]) {
			await fireEvent.input(within(form).getByRole('textbox', { name }), { target: { value } });
		}
		await fireEvent.click(save);
		await waitFor(() => expect(api.list).toHaveBeenCalledTimes(2));
		expect(api.setGroup).toHaveBeenCalledExactlyOnceWith('department', 42, { require_pin: 'true' });
		expect(await screen.findByRole('button', { name: /check status|verify|check again|recheck/i })).toBeEnabled();
		expect(screen.queryByRole('button', { name: 'Save group policy' })?.matches(':enabled')).not.toBe(true);
	});
});
