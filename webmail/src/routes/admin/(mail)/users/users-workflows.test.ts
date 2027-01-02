import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { fireEvent, screen, waitFor, within } from '@testing-library/svelte/svelte5';
import { tick } from 'svelte';
import type { Quota } from '$lib/admin/client';
import { renderAsUser, resetStores } from '$lib/test-utils';
import { authenticated, authGeneration, user } from '$lib/stores/auth';
import { jmapSession, sessionResolved } from '$lib/stores/session';

const api = vi.hoisted(() => ({
	fetch: vi.fn(), list: vi.fn(), create: vi.fn(), update: vi.fn(), remove: vi.fn(), resetPassword: vi.fn(),
	aliases: vi.fn(), addAlias: vi.fn(), removeAlias: vi.fn(), quota: vi.fn(), setQuota: vi.fn(), importCSV: vi.fn(), depts: vi.fn(),
	lifecyclePreview: vi.fn(), lifecycleTransition: vi.fn(), retained: vi.fn(), purgeSchedule: vi.fn(),
}));
vi.mock('$lib/admin/client', () => ({
	adminFetch: api.fetch, adminUserList: api.list, adminUserCreate: api.create, adminUserUpdate: api.update,
	adminUserDelete: api.remove, adminUserResetPassword: api.resetPassword, adminUserAliases: api.aliases,
	adminUserAddAlias: api.addAlias, adminUserRemoveAlias: api.removeAlias, adminUserQuota: api.quota,
	adminUserSetQuota: api.setQuota, adminUserImportCSV: api.importCSV, adminDeptTree: api.depts,
	adminMailboxLifecyclePreview: api.lifecyclePreview, adminMailboxLifecycleTransition: api.lifecycleTransition,
	adminRetainedMailboxes: api.retained, adminMailboxPurgeSchedule: api.purgeSchedule,
}));
const goto = vi.hoisted(() => vi.fn());
vi.mock('$app/navigation', () => ({ goto }));
import Page from './+page.svelte';

const baseUser = { id: 5, email: 'alice@example.test', displayName: 'Alice', enabled: true, isLocalAdmin: false, departmentId: 2, createdAt: '2026-01-01T00:00:00Z', manageable: true, isSelf: false, mailboxId: 50 as number | null };
function makeUser(overrides: Partial<typeof baseUser> = {}) {
	return { ...baseUser, ...overrides };
}
const permissions = ['users.read', 'users.create', 'users.suspend', 'users.delete', 'users.password_reset', 'users.impersonate', 'roles.manage'];
function grant(grants = permissions) {
	jmapSession.set({ accounts: {}, primaryAccounts: {}, capabilities: { 'urn:setjoin:params:jmap:mail': { admin: { consoles: ['auth'], permissions: grants } } } } as never);
	sessionResolved.set(true);
}
async function renderPage() {
	const r = await renderAsUser(Page, {}, { isAdmin: true }); grant();
	await waitFor(() => expect(screen.queryByText('Loading…')).not.toBeInTheDocument());
	await waitFor(() => expect(screen.getByRole('button', { name: 'Add user' })).toBeEnabled());
	return r;
}

const quota = { quotaBytes: 4096, usedBytes: 1024, sendingQuotaDay: 50, sendingSentToday: 3 };
async function openQuota(index = 0) {
	await fireEvent.click(screen.getAllByRole('button', { name: 'Quota' })[index]);
	return within(screen.getByRole('dialog', { name: index === 0 ? 'Quota — alice@example.test' : 'Quota — bob@example.test' }));
}

describe('admin users workflows', () => {
	beforeEach(() => {
		resetStores(); vi.clearAllMocks();
		api.list.mockImplementation(() => Promise.resolve([makeUser()]));
		api.depts.mockResolvedValue([{ id: 1, name: 'Company', path: 'Company', children: [{ id: 2, name: 'Engineering', path: 'Company / Engineering', children: [] }] }]);
		api.create.mockResolvedValue({}); api.update.mockResolvedValue({}); api.remove.mockResolvedValue({}); api.resetPassword.mockResolvedValue({});
		api.aliases.mockResolvedValue([{ id: 9, email: 'alias@example.test', isPrimary: false }]);
		api.addAlias.mockResolvedValue({ id: 100 }); api.removeAlias.mockResolvedValue({});
		api.quota.mockResolvedValue(quota);
		api.setQuota.mockResolvedValue({});
		api.importCSV.mockResolvedValue({ created: 1, failed: [{ row: 3, email: 'bad@example.test', error: 'duplicate' }] });
		api.lifecyclePreview.mockResolvedValue({ state: { generation: '1', binding: 'bound', access: 'active', delivery: 'accepting' }, messageCount: 12, previewDigest: 'a'.repeat(64) });
		api.lifecycleTransition.mockResolvedValue({}); api.retained.mockResolvedValue([]); api.purgeSchedule.mockResolvedValue({});
		api.fetch.mockResolvedValue({ ok: true, json: async () => [{ id: 11, name: 'Phone', createdAt: '2026-01-01T00:00:00Z', lastUsedAt: null, revokedAt: null }] });
	});
	afterEach(() => {
		sessionResolved.set(false);
		resetStores();
	});

	it('validates and creates a normalized user while keeping server errors inside the dialog', async () => {
		await renderPage();
		await fireEvent.click(screen.getByRole('button', { name: 'Add user' }));
		const dialog = screen.getByRole('dialog');
		await fireEvent.click(within(dialog).getByRole('button', { name: 'Create' }));
		expect(within(dialog).getByText('Email is required')).toBeInTheDocument();
		await fireEvent.input(within(dialog).getByLabelText(/Email/), { target: { value: 'new@example.test' } });
		await fireEvent.input(within(dialog).getByLabelText('Display name'), { target: { value: 'New User' } });
		await fireEvent.input(within(dialog).getByLabelText('Password'), { target: { value: 'correct horse' } });
		await fireEvent.click(within(dialog).getByLabelText('Local admin'));
		await fireEvent.click(within(dialog).getByRole('button', { name: 'Create' }));
		await waitFor(() => expect(api.create).toHaveBeenCalledWith({ email: 'new@example.test', displayName: 'New User', password: 'correct horse', isLocalAdmin: true }));
	});

	it('updates profile, status, admin role, and password policy', async () => {
		const { container } = await renderPage();
		const switches = [...container.querySelectorAll('input[role="switch"]')];
		await fireEvent.click(switches[0]);
		await waitFor(() => expect(api.update).toHaveBeenCalledWith(5, { enabled: false }));
		expect(api.update).toHaveBeenNthCalledWith(1, 5, { enabled: false });
		const refreshedSwitches = [...container.querySelectorAll('input[role="switch"]')];
		await fireEvent.click(refreshedSwitches[1]);
		const adminDialog = await screen.findByRole('dialog', { name: 'Grant local administrator access' });
		await fireEvent.click(within(adminDialog).getByRole('button', { name: 'Grant administrator access' }));
		await waitFor(() => expect(api.update).toHaveBeenCalledWith(5, { isLocalAdmin: true }));
		expect(api.update).toHaveBeenNthCalledWith(2, 5, { isLocalAdmin: true });
		await waitFor(() => expect(screen.queryByRole('dialog')).not.toBeInTheDocument());

		await fireEvent.click(screen.getByRole('button', { name: 'Edit' }));
		let dialog = screen.getByRole('dialog');
		await fireEvent.input(within(dialog).getByLabelText('Display name'), { target: { value: 'Alice Updated' } });
		await fireEvent.click(within(dialog).getByRole('button', { name: 'Save' }));
		await waitFor(() => expect(api.update).toHaveBeenCalledWith(5, { displayName: 'Alice Updated' }));
		expect(api.update).toHaveBeenNthCalledWith(3, 5, { displayName: 'Alice Updated' });

		await fireEvent.click(screen.getByRole('button', { name: 'Password' }));
		dialog = screen.getByRole('dialog');
		await fireEvent.input(within(dialog).getByLabelText('New password'), { target: { value: 'new secure password' } });
		await fireEvent.click(within(dialog).getByRole('button', { name: 'Reset' }));
		await waitFor(() => expect(api.resetPassword).toHaveBeenCalledWith(5, 'new secure password', true));
	});

	it('adds and removes aliases and persists quota bounds', async () => {
		await renderPage();
		await fireEvent.click(screen.getByRole('button', { name: 'Aliases' }));
		let dialog = screen.getByRole('dialog');
		expect(within(dialog).getByText('alias@example.test')).toBeInTheDocument();
		await fireEvent.input(within(dialog).getByPlaceholderText('new@domain.com'), { target: { value: ' second@example.test ' } });
		await fireEvent.click(within(dialog).getByRole('button', { name: 'Add' }));
		await waitFor(() => expect(api.addAlias).toHaveBeenCalledWith(5, 'second@example.test'));
		await fireEvent.click(within(dialog).getAllByRole('button', { name: 'Remove' })[0]);
		const removeConfirm = await screen.findByRole('dialog', { name: 'Remove alias' });
		await fireEvent.click(within(removeConfirm).getByRole('button', { name: 'Remove alias' }));
		await waitFor(() => expect(api.removeAlias).toHaveBeenCalledWith(5, 9));
		await waitFor(() => expect(screen.queryByRole('dialog', { name: 'Remove alias' })).not.toBeInTheDocument());
		await fireEvent.click(within(dialog).getAllByRole('button', { name: 'Close' }).at(-1)!);

		await fireEvent.click(screen.getByRole('button', { name: 'Quota' }));
		dialog = await screen.findByRole('dialog');
		await fireEvent.input(within(dialog).getByLabelText('Storage quota (bytes)'), { target: { value: '8192' } });
		await fireEvent.input(within(dialog).getByLabelText('Daily send limit'), { target: { value: '75' } });
		await fireEvent.click(within(dialog).getByRole('button', { name: 'Save' }));
		await waitFor(() => expect(api.setQuota).toHaveBeenCalledWith(5, { quotaBytes: 8192, sendingQuotaDay: 75 }, { stillCurrent: expect.any(Function) }));
	});

	it('keeps the latest quota draft when earlier reads for Alice and Bob finish out of order', async () => {
		const first = Promise.withResolvers<Quota>();
		const second = Promise.withResolvers<Quota>();
		const latest = Promise.withResolvers<Quota>();
		api.list.mockResolvedValue([makeUser(), makeUser({ id: 6, email: 'bob@example.test', displayName: 'Bob', mailboxId: 60 })]);
		api.quota.mockReturnValueOnce(first.promise).mockReturnValueOnce(second.promise).mockReturnValueOnce(latest.promise);
		await renderPage();
		await openQuota();
		await openQuota(1);
		const dialog = await openQuota();
		expect(api.quota.mock.calls.map(([id]) => id)).toEqual([5, 6, 5]);
		expect(api.quota.mock.calls.map(([, request]) => request.stillCurrent())).toEqual([false, false, true]);
		expect(dialog.getByRole('status')).toBeInTheDocument();
		expect(dialog.getByRole('button', { name: 'Save' })).toBeDisabled();
		expect(dialog.queryByRole('spinbutton')).not.toBeInTheDocument();
		latest.resolve(quota);
		const bytes = await dialog.findByLabelText('Storage quota (bytes)');
		await fireEvent.input(bytes, { target: { value: '8192' } });
		first.resolve({ ...quota, quotaBytes: 1234, sendingQuotaDay: 12 });
		second.reject(new Error('old Bob quota failure'));
		await tick();
		expect(bytes).toHaveValue(8192);
		expect(dialog.getByLabelText('Daily send limit')).toHaveValue(50);
		expect(screen.queryByText('old Bob quota failure')).not.toBeInTheDocument();
		await fireEvent.click(dialog.getByRole('button', { name: 'Save' }));
		expect(api.setQuota).toHaveBeenCalledWith(5, { quotaBytes: 8192, sendingQuotaDay: 50 }, { stillCurrent: expect.any(Function) });
	});

	it('clears a loaded draft before a different user loads and keeps a failed read locked until retry', async () => {
		const pending = Promise.withResolvers<Quota>();
		api.list.mockResolvedValue([makeUser(), makeUser({ id: 6, email: 'bob@example.test', displayName: 'Bob', mailboxId: 60 })]);
		api.quota.mockResolvedValueOnce(quota).mockReturnValueOnce(pending.promise)
			.mockResolvedValueOnce({ ...quota, quotaBytes: 512, sendingQuotaDay: 7 });
		await renderPage();
		const alice = await openQuota();
		expect(alice.getByLabelText('Storage quota (bytes)')).toHaveValue(4096);
		const bob = await openQuota(1);
		expect(bob.queryByRole('spinbutton')).not.toBeInTheDocument();
		expect(bob.getByRole('button', { name: 'Save' })).toBeDisabled();
		pending.reject(new Error('quota unavailable'));
		expect(await bob.findByRole('alert')).toHaveTextContent('quota unavailable');
		expect(bob.queryByRole('status')).not.toBeInTheDocument();
		const save = bob.getByRole('button', { name: 'Save' });
		expect(save).toBeDisabled();
		await fireEvent.click(save);
		expect(api.setQuota).not.toHaveBeenCalled();
		await fireEvent.click(bob.getByRole('button', { name: 'Retry' }));
		expect(api.quota.mock.calls.map(([id]) => id)).toEqual([5, 6, 6]);
		expect(bob.queryByRole('alert')).not.toBeInTheDocument();
		expect(bob.getByLabelText('Storage quota (bytes)')).toHaveValue(512);
		await fireEvent.click(bob.getByRole('button', { name: 'Save' }));
		expect(api.setQuota).toHaveBeenCalledWith(6, { quotaBytes: 512, sendingQuotaDay: 7 }, { stillCurrent: expect.any(Function) });
	});

	it('drops a dismissed quota read and does not reuse its response after logout', async () => {
		const first = Promise.withResolvers<Quota>();
		const second = Promise.withResolvers<Quota>();
		api.quota.mockReturnValueOnce(first.promise).mockReturnValueOnce(second.promise);
		await renderPage();
		const alice = await openQuota();
		await fireEvent.click(alice.getByRole('button', { name: 'Cancel' }));
		expect(screen.queryByRole('dialog')).not.toBeInTheDocument();
		const reopened = await openQuota();
		first.resolve(quota);
		await tick();
		expect(reopened.getByRole('button', { name: 'Save' })).toBeDisabled();
		authenticated.set(false);
		expect(api.quota.mock.calls[1][1].stillCurrent()).toBe(false);
		second.reject(new Error('previous session failed'));
		await tick();
		expect(screen.queryByRole('dialog')).not.toBeInTheDocument();
		expect(screen.queryByText('previous session failed')).not.toBeInTheDocument();
		expect(screen.getByRole('button', { name: 'Quota' })).toBeDisabled();
	});

	it('rechecks quota access before dispatch, including same-turn revocation and restoration', async () => {
		await renderPage();
		const dialog = await openQuota();
		const save = dialog.getByRole('button', { name: 'Save' });
		expect(save).toBeEnabled();
		grant(['users.read']);
		save.click();
		grant();
		save.click();
		await tick();
		expect(api.setQuota).not.toHaveBeenCalled();
		expect(screen.queryByRole('dialog')).not.toBeInTheDocument();
		grant(['users.read']);
		await tick();
		const readOnly = await openQuota();
		expect(readOnly.getByLabelText('Storage quota (bytes)')).toHaveValue(4096);
		expect(readOnly.getByLabelText('Storage quota (bytes)')).toBeDisabled();
		expect(readOnly.getByLabelText('Daily send limit')).toBeDisabled();
		expect(readOnly.getByRole('button', { name: 'Save' })).toBeDisabled();
		grant(['users.create']);
		await tick();
		expect(screen.queryByRole('dialog')).not.toBeInTheDocument();
		expect(screen.getByRole('button', { name: 'Quota' })).toBeDisabled();
	});

	it('rejects unsafe quota values and sends one save, retaining edits after a rejection', async () => {
		const pending = Promise.withResolvers<void>();
		const retry = Promise.withResolvers<void>();
		api.setQuota.mockReturnValueOnce(pending.promise).mockReturnValueOnce(retry.promise);
		await renderPage();
		const dialog = await openQuota();
		const bytes = dialog.getByLabelText('Storage quota (bytes)');
		const daily = dialog.getByLabelText('Daily send limit');
		const save = dialog.getByRole('button', { name: 'Save' });
		for (const [storage, limit] of [['', '-2'], ['1.5', '5e1'], ['9007199254740992', '2147483648']]) {
			await fireEvent.input(bytes, { target: { value: storage } });
			await fireEvent.input(daily, { target: { value: limit } });
			await fireEvent.click(save);
			expect(bytes).toBeInvalid();
			expect(daily).toBeInvalid();
			expect(api.setQuota).not.toHaveBeenCalled();
		}
		await fireEvent.input(bytes, { target: { value: '8192' } });
		await fireEvent.input(daily, { target: { value: '75' } });
		save.click();
		save.click();
		await tick();
		expect(api.setQuota).toHaveBeenCalledTimes(1);
		expect(bytes).toBeDisabled();
		expect(daily).toBeDisabled();
		expect(save).toBeDisabled();
		pending.reject(new Error('quota denied'));
		expect(await dialog.findByRole('alert')).toHaveTextContent('quota denied');
		expect(bytes).toHaveValue(8192);
		expect(daily).toHaveValue(75);
		expect(save).toBeEnabled();
		await fireEvent.click(save);
		expect(api.setQuota).toHaveBeenCalledTimes(2);
		expect(api.setQuota).toHaveBeenLastCalledWith(5, { quotaBytes: 8192, sendingQuotaDay: 75 }, { stillCurrent: expect.any(Function) });
		expect(api.setQuota.mock.calls.map(([, , request]) => request.stillCurrent())).toEqual([false, true]);
		retry.resolve();
		await waitFor(() => expect(screen.queryByRole('dialog')).not.toBeInTheDocument());
	});

	it.each(['success', 'failure'])('ignores late quota save %s without releasing a newer save', async (outcome) => {
		const first = Promise.withResolvers<void>();
		const latest = Promise.withResolvers<void>();
		api.setQuota.mockReturnValueOnce(first.promise).mockReturnValueOnce(latest.promise);
		await renderPage();
		const original = await openQuota();
		await fireEvent.click(original.getByRole('button', { name: 'Save' }));
		await fireEvent.keyDown(screen.getByRole('dialog'), { key: 'Escape' });
		expect(api.setQuota.mock.calls[0][2].stillCurrent()).toBe(false);
		const current = await openQuota();
		const bytes = current.getByLabelText('Storage quota (bytes)');
		await fireEvent.input(bytes, { target: { value: '16384' } });
		const save = current.getByRole('button', { name: 'Save' });
		await fireEvent.click(save);
		if (outcome === 'success') first.resolve();
		else first.reject(new Error('stale save failed'));
		await tick();
		expect(api.list).toHaveBeenCalledTimes(1);
		expect(screen.queryByText('stale save failed')).not.toBeInTheDocument();
		expect(bytes).toHaveValue(16384);
		expect(save).toBeDisabled();
		expect(api.setQuota.mock.calls[1][2].stillCurrent()).toBe(true);
		latest.resolve();
		await waitFor(() => expect(screen.queryByRole('dialog')).not.toBeInTheDocument());
		expect(api.list).toHaveBeenCalledTimes(2);
	});

	it.each(['permission loss', 'new discovery', 'new login', 'new actor', 'logout', 'unmount'])('retires a pending quota save on %s', async (change) => {
		const pending = Promise.withResolvers<void>();
		api.setQuota.mockReturnValueOnce(pending.promise);
		const { unmount } = await renderPage();
		const dialog = await openQuota();
		await fireEvent.click(dialog.getByRole('button', { name: 'Save' }));
		if (change === 'new login') authGeneration.update(n => n + 1);
		else if (change === 'new actor') user.set({ userId: 7, email: 'new-admin@example.test', isAdmin: true, hasMailbox: true });
		else if (change === 'logout') authenticated.set(false);
		else if (change === 'unmount') await unmount();
		else grant(change === 'permission loss' ? ['users.read'] : permissions);
		expect(api.setQuota.mock.calls[0][2].stillCurrent()).toBe(false);
		await tick();
		const listCalls = api.list.mock.calls.length;
		pending.resolve();
		await tick();
		expect(api.list).toHaveBeenCalledTimes(listCalls);
		expect(screen.queryByRole('dialog')).not.toBeInTheDocument();
	});

	it('imports CSV with row evidence and routes removal through explicit mailbox lifecycle', async () => {
		const { container } = await renderPage();
		await fireEvent.click(screen.getByRole('button', { name: 'Import CSV' }));
		const input = container.querySelector('#import-csv') as HTMLInputElement;
		const file = new File(['email,password\na@b.test,abcdefgh'], 'users.csv', { type: 'text/csv' });
		Object.defineProperty(input, 'files', { configurable: true, value: [file] });
		await fireEvent.change(input);
		await fireEvent.click(within(screen.getByRole('dialog')).getByRole('button', { name: 'Import' }));
		await waitFor(() => expect(screen.getByText('Created: 1')).toBeInTheDocument());
		expect(screen.getByText(/Row 3.*duplicate/)).toBeInTheDocument();
		await fireEvent.click(within(screen.getByRole('dialog')).getAllByRole('button', { name: 'Close' }).at(-1)!);

		await fireEvent.click(screen.getByRole('button', { name: 'Mailbox lifecycle' }));
		const lifecycle = await screen.findByRole('dialog');
		expect(within(lifecycle).getByText(/preserves the binding/)).toBeInTheDocument();
		await fireEvent.input(within(lifecycle).getByLabelText('Audit reason'), { target: { value: 'Departed employee' } });
		await fireEvent.click(within(lifecycle).getByRole('button', { name: 'Suspend mailbox' }));
		await waitFor(() => expect(api.lifecycleTransition).toHaveBeenCalledWith(50, 'suspend', '1', 'Departed employee'));
		expect(api.remove).not.toHaveBeenCalled();
	});

	it('lists and explicitly revokes an app password', async () => {
		await renderPage();
		await fireEvent.click(screen.getByRole('button', { name: 'Keys' }));
		await waitFor(() => expect(screen.getByText('Active')).toBeInTheDocument());
		await fireEvent.click(within(screen.getByRole('dialog')).getByRole('button', { name: 'Revoke' }));
		expect(screen.getByText(/lose access/)).toBeInTheDocument();
		await fireEvent.click(within(screen.getAllByRole('dialog').at(-1)!).getByRole('button', { name: 'Revoke' }));
		await waitFor(() => expect(api.fetch).toHaveBeenCalledWith('/admin/users/5/app-passwords/11', { method: 'DELETE' }));
	});

	it('renders retained mailboxes and opens the reconnect/purge management dialog', async () => {
		api.list.mockResolvedValue([
			makeUser(),
			makeUser({ id: 6, email: 'unassigned@example.test', displayName: 'Unassigned', mailboxId: null }),
		]);
		api.retained.mockResolvedValue([
			{
				mailboxId: 88,
				email: 'former@example.test',
				displayName: 'Former User',
				retentionUntil: '2027-01-01T00:00:00Z',
				addresses: ['former@example.test'],
			},
		]);
		await renderPage();
		await waitFor(() => expect(screen.getByText('Former User')).toBeInTheDocument());
		await fireEvent.click(screen.getByRole('button', { name: 'Manage' }));
		const dialog = await screen.findByRole('dialog');
		const reconnectSelect = within(dialog).getByLabelText('Verified local identity');
		expect(within(reconnectSelect).getByText('Unassigned — unassigned@example.test')).toBeInTheDocument();
		const approverSelect = within(dialog).getByLabelText('Independent purge approver');
		expect(within(approverSelect).getByText('Alice — alice@example.test')).toBeInTheDocument();
	});
});
