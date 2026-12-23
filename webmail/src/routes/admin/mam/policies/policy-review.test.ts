import { fireEvent, screen, waitFor, within } from '@testing-library/svelte/svelte5';
import { get } from 'svelte/store';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { renderAsUser, resetStores, mockSessionLoad } from '$lib/test-utils';
import type { MAMGroupPolicyItem, MAMPolicyItem } from '$lib/admin/client';
import { setDeviceAccess } from '../devices/deviceTestSession';
import { jmapSession } from '$lib/stores/session';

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

function replaceSessionSameGrant() {
	const current = get(jmapSession);
	if (!current) throw new Error('missing synthetic JMAP session');
	jmapSession.set({ ...current });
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
		await waitFor(() => expect(api.setGlobal).toHaveBeenCalledWith({ require_pin: '' }, expect.any(Function)));
		await waitFor(() => expect(api.list).toHaveBeenCalledTimes(2));
		expect(await screen.findByRole('row', { name: /require_pin/i })).toBeInTheDocument();
		expect(await screen.findByRole('status')).toHaveTextContent(/value cleared.*key is retained.*empty value/i);
		const retained = screen.getByRole('row', { name: /require_pin/i });
		expect(within(retained).getByText(/empty value retained/i)).toBeVisible();
		expect(within(retained).queryByRole('button', { name: /clear/i })).toBeNull();
		expect(screen.queryByText(/removed policy key/i)).not.toBeInTheDocument();
	});

	it('saves a policy key and value that the service accepts verbatim', async () => {
		const key = 'pin/a+b <&>';
		const value = '<b>&é</b>\u2028' + 'v'.repeat(280);
		api.list
			.mockResolvedValueOnce({ global: [], groups: [] })
			.mockResolvedValueOnce({ global: [{ ...globalPolicy, policy_key: key, policy_value: value }], groups: [] });
		await mountPolicies();
		const save = await screen.findByRole('button', { name: 'Save global policy' });
		const form = save.closest('form');
		if (!form) throw new Error('missing global form');
		await fireEvent.input(within(form).getByRole('textbox', { name: 'Policy key' }), { target: { value: key } });
		await fireEvent.input(within(form).getByRole('textbox', { name: 'Policy value' }), { target: { value } });
		await fireEvent.click(save);
		await waitFor(() => expect(api.setGlobal).toHaveBeenCalledExactlyOnceWith({ [key]: value }, expect.any(Function)));
		await waitFor(() => expect(api.list).toHaveBeenCalledTimes(2));
		expect(await screen.findByRole('status')).toHaveTextContent(/global policy saved and confirmed/i);
	});

	it('clears a stored global row whose key and value the old format rule refused', async () => {
		const key = 'pin/a+b <&>';
		const value = '<b>&é</b>\u2028' + 'v'.repeat(280);
		const stored = { ...globalPolicy, policy_key: key, policy_value: value };
		api.list
			.mockResolvedValueOnce({ global: [stored], groups: [] })
			.mockResolvedValueOnce({ global: [{ ...stored, policy_value: '' }], groups: [] });
		await mountPolicies();
		const row = await screen.findByRole('row', { name: /pin\/a\+b/ });
		await fireEvent.click(within(row).getByRole('button', { name: /clear value/i }));
		const dialog = await screen.findByRole('dialog');
		expect(dialog).toHaveTextContent(key);
		await fireEvent.click(within(dialog).getByRole('button', { name: /clear value/i }));
		await waitFor(() => expect(api.setGlobal).toHaveBeenCalledWith({ [key]: '' }, expect.any(Function)));
		await waitFor(() => expect(api.list).toHaveBeenCalledTimes(2));
		expect(await screen.findByRole('status')).toHaveTextContent(/value cleared.*key is retained.*empty value/i);
		expect(await screen.findByRole('row', { name: /pin\/a\+b/ })).toHaveTextContent(/empty value retained/i);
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

	it.each([' 42', '1e2', '04', '1.5', '9007199254740992', '+1', '-0'])(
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
			expect(id).toHaveAccessibleDescription(/whole number/i);
			expect(id).not.toHaveAccessibleDescription(/positive/i);
			expect(api.setGroup).not.toHaveBeenCalled();
		}
	);

	it.each(['0', '-5'])('saves a group policy for group ID %s', async (groupId) => {
		const id = Number(groupId);
		api.list
			.mockResolvedValueOnce({ global: [], groups: [] })
			.mockResolvedValueOnce({ global: [], groups: [{ ...groupPolicy, group_id: id, policy_value: 'true' }] });
		await mountPolicies();
		const save = await screen.findByRole('button', { name: 'Save group policy' });
		const form = save.closest('form');
		if (!form) throw new Error('missing group form');
		for (const [name, value] of [['Group ID', groupId], ['Policy key', 'require_pin'], ['Policy value', 'true']]) {
			await fireEvent.input(within(form).getByRole('textbox', { name }), { target: { value } });
		}
		await fireEvent.click(save);
		await waitFor(() => expect(api.setGroup).toHaveBeenCalledExactlyOnceWith('department', id, { require_pin: 'true' }, expect.any(Function)));
		await waitFor(() => expect(api.list).toHaveBeenCalledTimes(2));
		expect(await screen.findByRole('status')).toHaveTextContent(/group policy saved and confirmed/i);
	});

	it.each([
		{ label: 'zero group ID', type: 'department', id: 0 },
		{ label: 'negative group ID', type: 'role', id: -5 },
		{ label: 'legacy group type', type: 'security_group', id: 7 },
	])('opens removal for a stored $label row and confirms against its exact target', async ({ type, id }) => {
		const row: MAMGroupPolicyItem = { ...groupPolicy, id: 99, group_type: type, group_id: id };
		api.list
			.mockResolvedValueOnce({ global: [], groups: [row] })
			.mockResolvedValueOnce({ global: [], groups: [] });
		await mountPolicies();
		const tableRow = await screen.findByRole('row', { name: /require_pin/i });
		await fireEvent.click(within(tableRow).getByRole('button', { name: /^remove\b/i }));
		const dialog = await screen.findByRole('dialog');
		await fireEvent.click(within(dialog).getByRole('button', { name: 'Remove group policy' }));
		await waitFor(() => expect(api.unsetGroup).toHaveBeenCalledExactlyOnceWith(type, id, 'require_pin', expect.any(Function)));
		await waitFor(() => expect(api.list).toHaveBeenCalledTimes(2));
		await waitFor(() => expect(screen.queryByRole('dialog')).not.toBeInTheDocument());
		expect(await screen.findByRole('status')).toHaveTextContent(/group policy removed and confirmed/i);
	});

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
		expect(api.unsetGroup).toHaveBeenCalledWith('department', 42, 'require_pin', expect.any(Function));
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
		expect(api.setGroup).toHaveBeenCalledExactlyOnceWith('department', 42, { require_pin: 'true' }, expect.any(Function));
		expect(await screen.findByRole('button', { name: /check status|verify|check again|recheck/i })).toBeEnabled();
		expect(screen.queryByRole('button', { name: 'Save group policy' })?.matches(':enabled')).not.toBe(true);
	});

	function httpFailure(status: number) {
		return Object.assign(new Error('synthetic service failure'), { status });
	}

	it('checks the global value but does not claim a lost write succeeded', async () => {
		api.list
			.mockResolvedValueOnce({ global: [], groups: [] })
			.mockResolvedValueOnce({ global: [globalPolicy], groups: [] });
		api.setGlobal.mockRejectedValueOnce(new Error('synthetic lost response'));
		await mountPolicies();
		const save = await screen.findByRole('button', { name: 'Save global policy' });
		const form = save.closest('form');
		if (!form) throw new Error('missing global form');
		await fireEvent.input(within(form).getByRole('textbox', { name: 'Policy key' }), { target: { value: 'require_pin' } });
		await fireEvent.input(within(form).getByRole('textbox', { name: 'Policy value' }), { target: { value: 'true' } });
		await fireEvent.click(save);
		await waitFor(() => expect(api.setGlobal).toHaveBeenCalledExactlyOnceWith({ require_pin: 'true' }, expect.any(Function)));
		await screen.findByRole('button', { name: 'Check status' });
		expect(api.list).toHaveBeenCalledTimes(1);
		expect(screen.getByRole('status')).toHaveTextContent(/check/i);
		await fireEvent.click(screen.getByRole('button', { name: 'Check status' }));
		await waitFor(() => expect(api.list).toHaveBeenCalledTimes(2));
		const row = await screen.findByRole('row', { name: /require_pin/i });
		expect(row).toHaveTextContent('true');
		expect(screen.getByRole('status')).toHaveTextContent(/match.*original response was unavailable/i);
		expect(screen.getByRole('status')).not.toHaveTextContent(/saved and confirmed/i);
	});

	it('never replays a lost action on an explicit check', async () => {
		api.list
			.mockResolvedValueOnce({ global: [globalPolicy], groups: [] })
			.mockResolvedValueOnce({ global: [emptyGlobalPolicy], groups: [] });
		api.setGlobal.mockRejectedValueOnce(new Error('synthetic lost response'));
		await mountPolicies();
		const row = await screen.findByRole('row', { name: /require_pin/i });
		await fireEvent.click(within(row).getByRole('button', { name: /clear value/i }));
		const dialog = await screen.findByRole('dialog');
		await fireEvent.click(within(dialog).getByRole('button', { name: /clear value/i }));
		await waitFor(() => expect(api.setGlobal).toHaveBeenCalledExactlyOnceWith({ require_pin: '' }, expect.any(Function)));
		await waitFor(() => expect(screen.queryByRole('dialog')).not.toBeInTheDocument());
		await screen.findByRole('button', { name: 'Check status' });
		expect(api.list).toHaveBeenCalledTimes(1);
		await fireEvent.click(screen.getByRole('button', { name: 'Check status' }));
		await waitFor(() => expect(api.list).toHaveBeenCalledTimes(2));
		expect(api.setGlobal).toHaveBeenCalledTimes(1);
		const retained = await screen.findByRole('row', { name: /require_pin/i });
		expect(retained).toHaveTextContent(/remains|retained|empty|cleared/i);
	});

	it('ignores a stale GET after losing policy write permission', async () => {
		let rejectStale: (error: Error) => void = () => {};
		let resolveFresh: (value: { global: MAMPolicyItem[]; groups: MAMGroupPolicyItem[] }) => void = () => {};
		api.list
			.mockImplementationOnce(() => new Promise((_resolve, reject) => { rejectStale = reject; }))
			.mockImplementationOnce(() => new Promise((resolve) => { resolveFresh = resolve; }));
		await mountPolicies();
		await waitFor(() => expect(api.list).toHaveBeenCalledTimes(1));
		setDeviceAccess(['mam.read']);
		await waitFor(() => expect(api.list).toHaveBeenCalledTimes(2));
		resolveFresh({ global: [globalPolicy], groups: [] });
		rejectStale(new Error('synthetic lost response'));
		expect(await screen.findByRole('row', { name: /require_pin/i })).toBeVisible();
		expect(screen.queryByRole('button', { name: 'Save global policy' })).not.toBeInTheDocument();
		expect(screen.queryByText(/could not load policies/i)).not.toBeInTheDocument();
	});

	it('requires a fresh read after a deterministic 404', async () => {
		api.list
			.mockResolvedValueOnce({ global: [], groups: [] })
			.mockResolvedValueOnce({ global: [], groups: [] });
		api.setGroup.mockRejectedValueOnce(httpFailure(404));
		await mountPolicies();
		const save = await screen.findByRole('button', { name: 'Save group policy' });
		const form = save.closest('form');
		if (!form) throw new Error('missing group form');
		await fireEvent.input(within(form).getByRole('textbox', { name: 'Group ID' }), { target: { value: '42' } });
		await fireEvent.input(within(form).getByRole('textbox', { name: 'Policy key' }), { target: { value: 'require_pin' } });
		await fireEvent.input(within(form).getByRole('textbox', { name: 'Policy value' }), { target: { value: 'true' } });
		await fireEvent.click(save);
		await waitFor(() => expect(api.setGroup).toHaveBeenCalledExactlyOnceWith('department', 42, { require_pin: 'true' }, expect.any(Function)));
		await screen.findByRole('button', { name: 'Check status' });
		expect(api.list).toHaveBeenCalledTimes(1);
		expect(screen.getByRole('status')).toHaveTextContent(/unavailable|not found|missing/i);
		expect(screen.queryByRole('button', { name: 'Save group policy' })).not.toBeInTheDocument();
		await fireEvent.click(screen.getByRole('button', { name: 'Check status' }));
		await waitFor(() => expect(api.list).toHaveBeenCalledTimes(2));
		expect(api.setGroup).toHaveBeenCalledTimes(1);
		expect(await screen.findByRole('button', { name: 'Save group policy' })).toBeEnabled();
		expect(screen.getByRole('status')).toHaveTextContent(/unavailable|not found|missing/i);
	});

	it('keeps the scope guard current at dispatch and obsolete after a scope transition', async () => {
		api.list.mockResolvedValue({ global: [], groups: [] });
		let deliver: (value: { status: string }) => void = () => {};
		api.setGlobal.mockImplementationOnce(() => new Promise((resolve) => { deliver = resolve; }));
		await mountPolicies();
		const save = await screen.findByRole('button', { name: 'Save global policy' });
		const form = save.closest('form');
		if (!form) throw new Error('missing global form');
		await fireEvent.input(within(form).getByRole('textbox', { name: 'Policy key' }), { target: { value: 'require_pin' } });
		await fireEvent.input(within(form).getByRole('textbox', { name: 'Policy value' }), { target: { value: 'true' } });
		await fireEvent.click(save);
		await waitFor(() => expect(api.setGlobal).toHaveBeenCalledTimes(1));
		const call = api.setGlobal.mock.calls[0];
		if (!call) throw new Error('missing global write');
		const [payload, stillCurrent] = call;
		expect(payload).toEqual({ require_pin: 'true' });
		if (typeof stillCurrent !== 'function') throw new Error('missing scope guard');
		expect(stillCurrent()).toBe(true);

		setDeviceAccess(['mam.read']);
		await waitFor(() => expect(stillCurrent()).toBe(false));

		deliver({ status: 'ok' });
		await waitFor(() => expect(api.setGlobal).toHaveBeenCalledTimes(1));
		expect(screen.queryByRole('status')).not.toBeInTheDocument();
	});

	it.each([401, 403])('clears the policy view when submit fails with HTTP %i', async (status) => {
		api.list.mockResolvedValueOnce({ global: [globalPolicy], groups: [] });
		api.setGlobal.mockRejectedValueOnce(httpFailure(status));
		await mountPolicies();
		const row = await screen.findByRole('row', { name: /require_pin/i });
		await fireEvent.click(within(row).getByRole('button', { name: /clear value/i }));
		const dialog = await screen.findByRole('dialog');
		await fireEvent.click(within(dialog).getByRole('button', { name: /clear value/i }));
		await waitFor(() => expect(api.setGlobal).toHaveBeenCalledExactlyOnceWith({ require_pin: '' }, expect.any(Function)));
		await waitFor(() => expect(screen.queryByRole('dialog')).not.toBeInTheDocument());
		expect(screen.queryByRole('row', { name: /require_pin/i })).not.toBeInTheDocument();
		expect(screen.queryByRole('button', { name: 'Save global policy' })).not.toBeInTheDocument();
		expect(api.list).toHaveBeenCalledTimes(1);
		expect((await screen.findAllByText(/access|permission|denied|unavailable/i)).length).toBeGreaterThan(0);
	});

	it('keeps an editor and its values after a confirmed rejection', async () => {
		api.list.mockResolvedValueOnce({ global: [], groups: [] });
		api.setGlobal.mockRejectedValueOnce(httpFailure(400));
		await mountPolicies();
		const save = await screen.findByRole('button', { name: 'Save global policy' });
		const form = save.closest('form');
		if (!form) throw new Error('missing global form');
		const key = within(form).getByRole('textbox', { name: 'Policy key' });
		const value = within(form).getByRole('textbox', { name: 'Policy value' });
		await fireEvent.input(key, { target: { value: 'require_pin' } });
		await fireEvent.input(value, { target: { value: 'true' } });
		await fireEvent.click(save);
		await waitFor(() => expect(api.setGlobal).toHaveBeenCalledExactlyOnceWith({ require_pin: 'true' }, expect.any(Function)));
		expect(await screen.findByRole('status')).toHaveTextContent(/rejected/i);
		expect(api.list).toHaveBeenCalledTimes(1);
		expect(save).toBeEnabled();
		expect(key).toHaveValue('require_pin');
		expect(value).toHaveValue('true');
		expect(screen.queryByRole('button', { name: 'Check status' })).not.toBeInTheDocument();
	});

	it('invalidates prior policy rows when the JMAP session is replaced with the same grant', async () => {
		let resolveFresh: (value: { global: MAMPolicyItem[]; groups: MAMGroupPolicyItem[] }) => void = () => {};
		api.list
			.mockResolvedValueOnce({ global: [globalPolicy], groups: [] })
			.mockImplementationOnce(() => new Promise((resolve) => { resolveFresh = resolve; }));
		await mountPolicies();

		expect(await screen.findByRole('row', { name: /require_pin/i })).toBeVisible();
		replaceSessionSameGrant();
		await waitFor(() => expect(api.list).toHaveBeenCalledTimes(2));
		await waitFor(() => expect(screen.queryByRole('row', { name: /require_pin/i })).toBeNull());

		resolveFresh({ global: [emptyGlobalPolicy], groups: [] });
		expect(await screen.findByRole('row', { name: /require_pin/i })).toHaveTextContent(/empty value retained/i);
		expect(api.setGlobal).not.toHaveBeenCalled();
	});

	it('invalidates a pending policy write when the JMAP session is replaced with the same grant', async () => {
		api.list.mockResolvedValue({ global: [], groups: [] });
		let deliver: (value: { status: string }) => void = () => {};
		api.setGlobal.mockImplementationOnce(() => new Promise((resolve) => { deliver = resolve; }));
		await mountPolicies();
		const save = await screen.findByRole('button', { name: 'Save global policy' });
		const form = save.closest('form');
		if (!form) throw new Error('missing global form');
		await fireEvent.input(within(form).getByRole('textbox', { name: 'Policy key' }), { target: { value: 'require_pin' } });
		await fireEvent.input(within(form).getByRole('textbox', { name: 'Policy value' }), { target: { value: 'true' } });
		await fireEvent.click(save);
		await waitFor(() => expect(api.setGlobal).toHaveBeenCalledTimes(1));
		const call = api.setGlobal.mock.calls[0];
		if (!call) throw new Error('missing global write');
		const [, stillCurrent] = call;
		if (typeof stillCurrent !== 'function') throw new Error('missing scope guard');
		expect(stillCurrent()).toBe(true);

		replaceSessionSameGrant();
		await waitFor(() => expect(stillCurrent()).toBe(false));

		deliver({ status: 'ok' });
		await waitFor(() => expect(api.list).toHaveBeenCalledTimes(2));
		expect(api.setGlobal).toHaveBeenCalledTimes(1);
		expect(screen.queryByRole('status')).not.toBeInTheDocument();
	});
});
