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
});
