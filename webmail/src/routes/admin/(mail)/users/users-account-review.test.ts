/**
 * #908 T48 account-administration review.
 *
 * Synthetic jsdom coverage for alias request ordering/loading/retry/removal,
 * reset-password rejection context, app-password list/read/revoke, retained
 * mailbox failure/empty/retry and independent reconnect/approver searches,
 * local-admin/impersonation confirmation and row action grouping.
 */
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { fireEvent, screen, waitFor, within } from '@testing-library/svelte/svelte5';
import { get } from 'svelte/store';
import { renderAsUser, resetStores } from '$lib/test-utils';
import { jmapSession } from '$lib/stores/session';
import { user as actor, authGeneration } from '$lib/stores/auth';

const api = vi.hoisted(() => ({
	fetch: vi.fn(), list: vi.fn(), create: vi.fn(), update: vi.fn(), remove: vi.fn(), resetPassword: vi.fn(),
	aliases: vi.fn(), addAlias: vi.fn(), removeAlias: vi.fn(), quota: vi.fn(), setQuota: vi.fn(), importCSV: vi.fn(), depts: vi.fn(),
	lifecyclePreview: vi.fn(), lifecycleTransition: vi.fn(), retained: vi.fn(), purgeSchedule: vi.fn(), assignUser: vi.fn(),
}));
vi.mock('$lib/admin/client', () => ({
	adminFetch: api.fetch, adminUserList: api.list, adminUserCreate: api.create, adminUserUpdate: api.update,
	adminUserDelete: api.remove, adminUserResetPassword: api.resetPassword, adminUserAliases: api.aliases,
	adminUserAddAlias: api.addAlias, adminUserRemoveAlias: api.removeAlias, adminUserQuota: api.quota,
	adminUserSetQuota: api.setQuota, adminUserImportCSV: api.importCSV, adminDeptTree: api.depts,
	adminMailboxLifecyclePreview: api.lifecyclePreview, adminMailboxLifecycleTransition: api.lifecycleTransition,
	adminRetainedMailboxes: api.retained, adminMailboxPurgeSchedule: api.purgeSchedule, adminDeptAssignUser: api.assignUser,
}));
const goto = vi.hoisted(() => vi.fn());
vi.mock('$app/navigation', () => ({ goto }));
const auth = vi.hoisted(() => ({ impersonateUser: vi.fn() }));
vi.mock('$lib/stores/auth', async (importOriginal) => {
	const actual = await importOriginal<typeof import('$lib/stores/auth')>();
	return { ...actual, impersonateUser: auth.impersonateUser };
});

import Page from './+page.svelte';

interface TestUser {
	id: number;
	email: string;
	displayName: string;
	enabled: boolean;
	isLocalAdmin: boolean;
	departmentId: number | null;
	createdAt: string;
	manageable: boolean;
	isSelf: boolean;
	mailboxId: number | null;
}

const alice: TestUser = {
	id: 5, email: 'alice@example.test', displayName: 'Alice', enabled: true, isLocalAdmin: false,
	departmentId: null, createdAt: '2026-01-01T00:00:00Z', manageable: true, isSelf: false, mailboxId: 50,
};
const bob: TestUser = {
	id: 6, email: 'bob@example.test', displayName: 'Bob', enabled: true, isLocalAdmin: false,
	departmentId: null, createdAt: '2026-01-01T00:00:00Z', manageable: true, isSelf: false, mailboxId: 60,
};
const bobUnassigned: TestUser = { ...bob, mailboxId: null };
const carolCandidate: TestUser = { ...bob, id: 7, email: 'carol@example.test', displayName: 'Carol', mailboxId: null };
const danaProtected: TestUser = { ...bob, id: 8, email: 'dana@example.test', displayName: 'Dana', manageable: false, mailboxId: null };
const eveWithMailbox: TestUser = { ...bob, id: 9, email: 'eve@example.test', displayName: 'Eve', mailboxId: 99 };
const frankApprover: TestUser = { ...bob, id: 10, email: 'frank@example.test', displayName: 'Frank', mailboxId: null };

function cloneUser(u: TestUser): TestUser {
	return { ...u };
}

function defaultUsers(): TestUser[] {
	return [cloneUser(alice), cloneUser(bob)];
}

function makeRetained(overrides: Partial<{
	mailboxId: string;
	email: string;
	displayName: string;
	generation: string;
	access: 'detached';
	delivery: 'accepting' | 'rejecting' | 'redirecting';
	retainedAt: string;
	retentionUntil: string;
	addresses: string[];
}> = {}) {
	return {
		mailboxId: '88', email: 'former@example.test', displayName: 'Former User', generation: '1',
		access: 'detached' as const, delivery: 'accepting' as const, retainedAt: '2026-01-01T00:00:00Z',
		retentionUntil: '2027-01-01T00:00:00Z', addresses: ['former@example.test'],
		...overrides,
	};
}

const permissions = ['users.create', 'users.suspend', 'users.delete', 'users.password_reset', 'users.impersonate', 'roles.manage'];

function grant() {
	jmapSession.set({
		accounts: {}, primaryAccounts: {},
		capabilities: { 'urn:setjoin:params:jmap:mail': { admin: { consoles: ['mail'], permissions } } },
	} as never);
}

function deferred<T>() {
	let resolve!: (value: T) => void;
	let reject!: (reason?: unknown) => void;
	const promise = new Promise<T>((res, rej) => { resolve = res; reject = rej; });
	return { promise, resolve, reject };
}

async function flushPromises() {
	for (let i = 0; i < 6; i += 1) await Promise.resolve();
}

async function renderPage() {
	const result = await renderAsUser(Page, {}, { isAdmin: true });
	grant();
	await waitFor(() => expect(screen.queryByText('Loading…')).not.toBeInTheDocument());
	await waitFor(() => expect(screen.getByRole('button', { name: 'Add user' })).toBeEnabled());
	return result;
}

async function openAliases(index = 0) {
	await fireEvent.click(screen.getAllByRole('button', { name: 'Aliases' })[index]);
	return screen.findByRole('dialog', { name: /^Aliases — / });
}

async function openKeys(index = 0) {
	await fireEvent.click(screen.getAllByRole('button', { name: 'Keys' })[index]);
	return screen.findByRole('dialog', { name: /^App passwords — / });
}

function closeFooter(dialog: HTMLElement) {
	return fireEvent.click(within(dialog).getAllByRole('button', { name: 'Close' }).at(-1)!);
}

function tableRow(dialog: HTMLElement, text: string): HTMLElement {
	const row = within(dialog).getByText(text).closest('tr');
	if (!row) throw new Error(`No table row for ${text}`);
	return row as HTMLElement;
}

describe('T48 account administration review', () => {
	beforeEach(() => {
		resetStores();
		vi.resetAllMocks();
		api.list.mockImplementation(() => Promise.resolve(defaultUsers()));
		api.depts.mockResolvedValue([]);
		api.retained.mockResolvedValue([]);
		api.aliases.mockResolvedValue([]);
		api.update.mockResolvedValue({});
		api.resetPassword.mockResolvedValue({});
		api.addAlias.mockResolvedValue({ id: 100 });
		api.removeAlias.mockResolvedValue({});
		api.fetch.mockResolvedValue({ ok: true, json: async () => [] });
		api.assignUser.mockResolvedValue({});
		api.lifecyclePreview.mockResolvedValue({
			state: {
				mailboxId: '50', binding: 'bound', access: 'active', delivery: 'accepting',
				boundUserId: null, generation: '1', retainedAt: '2026-01-01T00:00:00Z',
				retentionUntil: '2027-01-01T00:00:00Z', reason: null,
			},
			addresses: [], messageCount: 12, blobCount: 2, blockers: [], previewDigest: 'a'.repeat(64),
		});
		api.lifecycleTransition.mockResolvedValue({});
		api.purgeSchedule.mockResolvedValue({});
		auth.impersonateUser.mockResolvedValue(undefined);
	});
	afterEach(() => {
		vi.useRealTimers();
		resetStores();
	});

	it('groups row actions by risk with the user identity and returns focus to the invoking action', async () => {
		api.list.mockResolvedValueOnce([cloneUser(alice), { ...cloneUser(bob), enabled: false }]);
		await renderPage();
		const expectGroups = (name: string, email: string, enabled: boolean) => {
			const profile = screen.getByRole('group', { name: `Profile: ${name} (${email})` });
			const row = profile.closest('tr');
			expect(row).not.toBeNull();
			const rowEntry = row as HTMLElement;
			const access = within(rowEntry).getByRole('group', { name: `Access: ${name} (${email})` });
			const high = within(rowEntry).getByRole('group', { name: `High impact: ${name} (${email})` });
			expect(within(rowEntry).getByText(name)).toHaveClass('sj-user-name');
			expect(within(rowEntry).getByText(email)).toHaveClass('sj-user-email');
			const status = within(rowEntry).getByRole('switch', { name: `Account enabled for ${email}` });
			if (enabled) expect(status).toBeChecked();
			else expect(status).not.toBeChecked();
			expect(within(profile).getAllByRole('button').map((b) => b.textContent?.trim())).toEqual(['Edit', 'Aliases', 'Quota']);
			expect(within(access).getAllByRole('button').map((b) => b.textContent?.trim())).toEqual(['Password', 'Keys', 'App access', 'Preview access']);
			expect(within(high).getAllByRole('button').map((b) => b.textContent?.trim())).toEqual(['View as user', 'Mailbox lifecycle']);
			expect(within(profile).getByText('Profile')).toHaveClass('sj-action-group-label');
			expect(within(profile).getByText('Profile')).toHaveAttribute('aria-hidden', 'true');
			expect(within(access).getByText('Access')).toHaveClass('sj-action-group-label');
			expect(within(access).getByText('Access')).toHaveAttribute('aria-hidden', 'true');
			expect(within(high).getByText('High impact')).toHaveClass('sj-action-group-label');
			expect(within(high).getByText('High impact')).toHaveAttribute('aria-hidden', 'true');
			return { profile, access, high };
		};
		const aliceGroups = expectGroups('Alice', 'alice@example.test', true);
		expect(screen.getByRole('switch', { name: 'Local administrator access for alice@example.test' })).toBeInTheDocument();
		expectGroups('Bob', 'bob@example.test', false);

		const edit = within(aliceGroups.profile).getByRole('button', { name: 'Edit' });
		edit.focus();
		await fireEvent.click(edit);
		const dialog = await screen.findByRole('dialog', { name: 'Edit user' });
		await waitFor(() => expect(dialog.contains(document.activeElement)).toBe(true));
		await fireEvent.keyDown(dialog, { key: 'Escape' });
		await waitFor(() => expect(screen.queryByRole('dialog')).not.toBeInTheDocument());
		expect(document.activeElement).toBe(edit);
	});

	it('confirms local administrator changes, never updates on cancel, and mirrors committed state while open', async () => {
		let current = defaultUsers();
		api.list.mockImplementation(() => Promise.resolve(current.map(cloneUser)));
		api.update.mockImplementation(async (id: number, patch: Partial<TestUser>) => {
			current = current.map((u) => (u.id === id ? { ...u, ...patch } : u));
		});
		await renderPage();
		const switchName = 'Local administrator access for alice@example.test';
		const getSwitch = () => screen.getByRole('switch', { name: switchName });
		expect(getSwitch()).not.toBeChecked();

		await fireEvent.click(getSwitch());
		let dialog = await screen.findByRole('dialog', { name: 'Grant local administrator access' });
		expect(dialog).toHaveTextContent('Alice');
		expect(dialog).toHaveTextContent('alice@example.test');
		expect(dialog).toHaveTextContent(/Grant local administrator access to Alice \(alice@example\.test\)\?/);
		expect(dialog).toHaveTextContent(/takes effect immediately/i);
		expect(api.update).not.toHaveBeenCalled();
		expect(getSwitch()).not.toBeChecked();

		await fireEvent.click(within(dialog).getByRole('button', { name: 'Cancel' }));
		await waitFor(() => expect(screen.queryByRole('dialog')).not.toBeInTheDocument());
		expect(api.update).not.toHaveBeenCalled();
		expect(getSwitch()).not.toBeChecked();

		await fireEvent.click(getSwitch());
		dialog = await screen.findByRole('dialog', { name: 'Grant local administrator access' });
		expect(getSwitch()).not.toBeChecked();
		await fireEvent.click(within(dialog).getByRole('button', { name: 'Grant administrator access' }));
		await waitFor(() => expect(api.update).toHaveBeenCalledWith(5, { isLocalAdmin: true }));
		expect(api.update).toHaveBeenCalledTimes(1);
		await waitFor(() => expect(screen.queryByRole('dialog')).not.toBeInTheDocument());
		await waitFor(() => expect(getSwitch()).toBeChecked());
	});

	it('keeps a committed administrator switch checked while confirmation is open and re-syncs after demotion', async () => {
		let current = [cloneUser(alice), { ...cloneUser(bob), isLocalAdmin: true }];
		api.list.mockImplementation(() => Promise.resolve(current.map(cloneUser)));
		api.update.mockImplementation(async (id: number, patch: Partial<TestUser>) => {
			current = current.map((u) => (u.id === id ? { ...u, ...patch } : u));
		});
		await renderPage();
		const switchName = 'Local administrator access for bob@example.test';
		const getSwitch = () => screen.getByRole('switch', { name: switchName });
		expect(getSwitch()).toBeChecked();

		await fireEvent.click(getSwitch());
		const dialog = await screen.findByRole('dialog', { name: 'Revoke local administrator access' });
		expect(dialog).toHaveTextContent('bob@example.test');
		expect(dialog).toHaveTextContent(/Revoke local administrator access from Bob \(bob@example\.test\)\?/);
		expect(dialog).not.toHaveTextContent(/Grant local administrator access/i);
		expect(getSwitch()).toBeChecked();
		await fireEvent.click(within(dialog).getByRole('button', { name: 'Cancel' }));
		await waitFor(() => expect(screen.queryByRole('dialog')).not.toBeInTheDocument());
		expect(getSwitch()).toBeChecked();
		expect(api.update).not.toHaveBeenCalled();

		await fireEvent.click(getSwitch());
		const retryDialog = await screen.findByRole('dialog', { name: 'Revoke local administrator access' });
		expect(getSwitch()).toBeChecked();
		await fireEvent.click(within(retryDialog).getByRole('button', { name: 'Revoke administrator access' }));
		await waitFor(() => expect(api.update).toHaveBeenCalledWith(6, { isLocalAdmin: false }));
		expect(api.update).toHaveBeenCalledTimes(1);
		await waitFor(() => expect(screen.queryByRole('dialog')).not.toBeInTheDocument());
		await waitFor(() => expect(getSwitch()).not.toBeChecked());
		expect(screen.getByRole('switch', { name: 'Local administrator access for alice@example.test' })).not.toBeChecked();
	});

	it('prevents duplicate administrator changes and keeps failures inside the confirmation', async () => {
		const pending = deferred<void>();
		api.update.mockReturnValueOnce(pending.promise);
		await renderPage();
		await fireEvent.click(screen.getByRole('switch', { name: 'Local administrator access for alice@example.test' }));
		const dialog = await screen.findByRole('dialog', { name: 'Grant local administrator access' });
		const confirm = within(dialog).getByRole('button', { name: 'Grant administrator access' });
		await fireEvent.click(confirm);
		expect(confirm).toBeDisabled();
		expect(within(dialog).getByRole('button', { name: 'Cancel' })).toBeDisabled();
		await fireEvent.click(confirm);
		expect(api.update).toHaveBeenCalledTimes(1);
		await fireEvent.keyDown(dialog, { key: 'Escape' });
		await fireEvent.click(within(dialog).getByRole('button', { name: 'Close' }));
		expect(screen.getByRole('dialog', { name: 'Grant local administrator access' })).toBeInTheDocument();
		expect(api.update).toHaveBeenCalledTimes(1);

		pending.reject(new Error('admin change denied'));
		expect(await within(dialog).findByRole('alert')).toHaveTextContent('admin change denied');
		expect(within(dialog).getByRole('button', { name: 'Grant administrator access' })).toBeEnabled();
		expect(dialog).toHaveTextContent('alice@example.test');

		api.update.mockResolvedValueOnce({});
		await fireEvent.click(within(dialog).getByRole('button', { name: 'Grant administrator access' }));
		await waitFor(() => expect(api.update).toHaveBeenCalledTimes(2));
		await waitFor(() => expect(screen.queryByRole('dialog')).not.toBeInTheDocument());
	});

	it('reverts another row’s administrator switch immediately while an admin confirmation is busy', async () => {
		const pending = deferred<void>();
		api.update.mockReturnValueOnce(pending.promise);
		await renderPage();
		await fireEvent.click(screen.getByRole('switch', { name: 'Local administrator access for alice@example.test' }));
		const dialog = await screen.findByRole('dialog', { name: 'Grant local administrator access' });
		await fireEvent.click(within(dialog).getByRole('button', { name: 'Grant administrator access' }));
		expect(api.update).toHaveBeenCalledTimes(1);
		const bobSwitch = screen.getByRole('switch', { name: 'Local administrator access for bob@example.test' });
		await fireEvent.click(bobSwitch);
		expect(bobSwitch).not.toBeChecked();
		expect(screen.getByRole('dialog', { name: 'Grant local administrator access' })).toHaveTextContent('alice@example.test');
		pending.resolve();
		await waitFor(() => expect(screen.queryByRole('dialog')).not.toBeInTheDocument());
	});

	it('confirms impersonation with the target identity and switches only once after confirmation', async () => {
		const pending = deferred<void>();
		auth.impersonateUser.mockReturnValueOnce(pending.promise);
		await renderPage();
		expect(get(actor)?.email).toBe('alice@test.local');

		const aliceHigh = screen.getByRole('group', { name: 'High impact: Alice (alice@example.test)' });
		await fireEvent.click(within(aliceHigh).getByRole('button', { name: 'View as user' }));
		let dialog = await screen.findByRole('dialog', { name: 'View as user' });
		expect(dialog).toHaveTextContent('Alice');
		expect(dialog).toHaveTextContent('alice@example.test');
		expect(dialog).toHaveTextContent(/permissions until you exit impersonation/i);
		expect(auth.impersonateUser).not.toHaveBeenCalled();
		await fireEvent.click(within(dialog).getByRole('button', { name: 'Cancel' }));
		await waitFor(() => expect(screen.queryByRole('dialog')).not.toBeInTheDocument());
		expect(auth.impersonateUser).not.toHaveBeenCalled();
		expect(goto).not.toHaveBeenCalled();
		expect(get(actor)?.email).toBe('alice@test.local');

		await fireEvent.click(within(aliceHigh).getByRole('button', { name: 'View as user' }));
		dialog = await screen.findByRole('dialog', { name: 'View as user' });
		const confirm = within(dialog).getByRole('button', { name: 'Start viewing as user' });
		await fireEvent.click(confirm);
		expect(confirm).toBeDisabled();
		await fireEvent.click(confirm);
		expect(auth.impersonateUser).toHaveBeenCalledTimes(1);
		expect(auth.impersonateUser).toHaveBeenCalledWith(5);
		pending.resolve();
		await waitFor(() => expect(goto).toHaveBeenCalledWith('/inbox'));
	});

	it('navigates to inbox when impersonateUser switches auth identity and generation before resolving', async () => {
		const pending = deferred<void>();
		auth.impersonateUser.mockImplementationOnce(async (userId: number) => {
			authGeneration.update((n) => n + 1);
			actor.set({ userId, email: 'alice@example.test', isAdmin: false, hasMailbox: true });
			await pending.promise;
		});
		await renderPage();
		const aliceHigh = screen.getByRole('group', { name: 'High impact: Alice (alice@example.test)' });
		await fireEvent.click(within(aliceHigh).getByRole('button', { name: 'View as user' }));
		const dialog = await screen.findByRole('dialog', { name: 'View as user' });
		await fireEvent.click(within(dialog).getByRole('button', { name: 'Start viewing as user' }));
		await waitFor(() => expect(get(actor)?.email).toBe('alice@example.test'));
		await waitFor(() => expect(screen.queryByRole('dialog')).not.toBeInTheDocument());
		expect(goto).not.toHaveBeenCalled();

		pending.resolve();
		await waitFor(() => expect(goto).toHaveBeenCalledWith('/inbox'));
	});

	it('shows impersonation failure inline, preserves the actor, blocks closing while pending, and retries', async () => {
		const pending = deferred<void>();
		auth.impersonateUser.mockReturnValueOnce(pending.promise).mockResolvedValueOnce(undefined);
		await renderPage();
		const aliceHigh = screen.getByRole('group', { name: 'High impact: Alice (alice@example.test)' });
		await fireEvent.click(within(aliceHigh).getByRole('button', { name: 'View as user' }));
		const dialog = await screen.findByRole('dialog', { name: 'View as user' });
		const confirm = within(dialog).getByRole('button', { name: 'Start viewing as user' });
		await fireEvent.click(confirm);
		expect(confirm).toBeDisabled();
		expect(within(dialog).getByRole('button', { name: 'Cancel' })).toBeDisabled();
		await fireEvent.keyDown(dialog, { key: 'Escape' });
		await fireEvent.click(within(dialog).getByRole('button', { name: 'Close' }));
		expect(screen.getByRole('dialog', { name: 'View as user' })).toBeInTheDocument();
		expect(auth.impersonateUser).toHaveBeenCalledTimes(1);

		pending.reject(new Error('impersonation denied'));
		const alert = await within(dialog).findByRole('alert');
		expect(alert).toHaveTextContent('impersonation denied');
		expect(screen.getAllByText('impersonation denied')).toHaveLength(1);
		expect(goto).not.toHaveBeenCalled();
		expect(get(actor)?.email).toBe('alice@test.local');
		expect(dialog).toHaveTextContent('alice@example.test');
		const retry = within(dialog).getByRole('button', { name: 'Start viewing as user' });
		expect(retry).toBeEnabled();

		await fireEvent.click(retry);
		await waitFor(() => expect(auth.impersonateUser).toHaveBeenCalledTimes(2));
		expect(auth.impersonateUser).toHaveBeenLastCalledWith(5);
		await waitFor(() => expect(goto).toHaveBeenCalledWith('/inbox'));
		await waitFor(() => expect(screen.queryByRole('dialog', { name: 'View as user' })).not.toBeInTheDocument());
	});

	it('disables alias editing while loading and ignores an earlier user’s late response', async () => {
		const aliceLoad = deferred<Array<{ id: number; email: string; isPrimary: boolean }>>();
		api.aliases.mockImplementation((id: number) => id === 5
			? aliceLoad.promise
			: Promise.resolve([{ id: 21, email: 'bob-alias@example.test', isPrimary: false }]));
		await renderPage();

		let dialog = await openAliases(0);
		expect(dialog).toHaveAccessibleName('Aliases — alice@example.test');
		expect(await within(dialog).findByText('Loading aliases…')).toBeInTheDocument();
		expect(within(dialog).getByPlaceholderText('new@domain.com')).toBeDisabled();
		expect(within(dialog).getByRole('button', { name: 'Add' })).toBeDisabled();
		expect(within(dialog).queryByRole('button', { name: 'Remove' })).not.toBeInTheDocument();
		expect(within(dialog).queryByText('No aliases.')).not.toBeInTheDocument();
		await closeFooter(dialog);
		await waitFor(() => expect(screen.queryByRole('dialog')).not.toBeInTheDocument());

		dialog = await openAliases(1);
		expect(dialog).toHaveAccessibleName('Aliases — bob@example.test');
		expect(await within(dialog).findByText('bob-alias@example.test')).toBeInTheDocument();
		expect(within(dialog).getByPlaceholderText('new@domain.com')).toBeEnabled();

		aliceLoad.resolve([{ id: 11, email: 'alice-old@example.test', isPrimary: false }]);
		await flushPromises();
		expect(within(dialog).queryByText('alice-old@example.test')).not.toBeInTheDocument();
		expect(within(dialog).getByText('bob-alias@example.test')).toBeInTheDocument();
		expect(within(dialog).getByRole('button', { name: 'Add' })).toBeEnabled();
	});

	it('ignores an earlier user’s late alias failure after another user is open', async () => {
		const aliceLoad = deferred<Array<{ id: number; email: string; isPrimary: boolean }>>();
		api.aliases.mockImplementation((id: number) => id === 5
			? aliceLoad.promise
			: Promise.resolve([{ id: 21, email: 'bob-alias@example.test', isPrimary: false }]));
		await renderPage();
		let dialog = await openAliases(0);
		expect(within(dialog).getByText('Loading aliases…')).toBeInTheDocument();
		await closeFooter(dialog);
		await waitFor(() => expect(screen.queryByRole('dialog')).not.toBeInTheDocument());
		dialog = await openAliases(1);
		expect(await within(dialog).findByText('bob-alias@example.test')).toBeInTheDocument();
		expect(within(dialog).getByPlaceholderText('new@domain.com')).toBeEnabled();

		aliceLoad.reject(new Error('alice alias failure after close'));
		await flushPromises();
		expect(within(dialog).queryByRole('alert')).not.toBeInTheDocument();
		expect(within(dialog).getByText('bob-alias@example.test')).toBeInTheDocument();
		expect(within(dialog).queryByText('alice alias failure after close')).not.toBeInTheDocument();
		expect(within(dialog).getByRole('button', { name: 'Add' })).toBeEnabled();
	});

	it('ignores an earlier user’s late alias success after the newly selected user’s alias request fails', async () => {
		const aliceLoad = deferred<Array<{ id: number; email: string; isPrimary: boolean }>>();
		const bobLoad = deferred<Array<{ id: number; email: string; isPrimary: boolean }>>();
		api.aliases.mockImplementation((id: number) => id === 5 ? aliceLoad.promise : bobLoad.promise);
		await renderPage();
		let dialog = await openAliases(0);
		expect(dialog).toHaveAccessibleName('Aliases — alice@example.test');
		expect(await within(dialog).findByText('Loading aliases…')).toBeInTheDocument();
		await closeFooter(dialog);
		await waitFor(() => expect(screen.queryByRole('dialog')).not.toBeInTheDocument());

		dialog = await openAliases(1);
		expect(dialog).toHaveAccessibleName('Aliases — bob@example.test');
		expect(await within(dialog).findByText('Loading aliases…')).toBeInTheDocument();
		bobLoad.reject(new Error('bob alias directory offline'));
		const alert = await within(dialog).findByRole('alert');
		expect(alert).toHaveTextContent('bob alias directory offline');
		expect(within(dialog).queryByText('Loading aliases…')).not.toBeInTheDocument();
		expect(within(dialog).getByRole('button', { name: 'Retry' })).toBeEnabled();
		expect(within(dialog).getByPlaceholderText('new@domain.com')).toBeDisabled();
		expect(within(dialog).getByRole('button', { name: 'Add' })).toBeDisabled();

		aliceLoad.resolve([{ id: 11, email: 'alice-old@example.test', isPrimary: false }]);
		await flushPromises();
		expect(dialog).toHaveAccessibleName('Aliases — bob@example.test');
		expect(within(dialog).getByRole('alert')).toHaveTextContent('bob alias directory offline');
		expect(within(dialog).queryByText('alice-old@example.test')).not.toBeInTheDocument();
		expect(within(dialog).queryByText('No aliases.')).not.toBeInTheDocument();
		expect(within(dialog).getByRole('button', { name: 'Retry' })).toBeEnabled();
		expect(within(dialog).getByPlaceholderText('new@domain.com')).toBeDisabled();
		expect(within(dialog).getByRole('button', { name: 'Add' })).toBeDisabled();
	});

	it('clears previously loaded aliases immediately when switching users and keeps them absent if the new load fails', async () => {
		const bobLoad = deferred<Array<{ id: number; email: string; isPrimary: boolean }>>();
		api.aliases.mockImplementation((id: number) => id === 5
			? Promise.resolve([{ id: 12, email: 'alice-loaded@example.test', isPrimary: false }])
			: bobLoad.promise);
		await renderPage();

		let dialog = await openAliases(0);
		expect(dialog).toHaveAccessibleName('Aliases — alice@example.test');
		expect(await within(dialog).findByText('alice-loaded@example.test')).toBeInTheDocument();
		await closeFooter(dialog);
		await waitFor(() => expect(screen.queryByRole('dialog')).not.toBeInTheDocument());

		dialog = await openAliases(1);
		expect(dialog).toHaveAccessibleName('Aliases — bob@example.test');
		expect(await within(dialog).findByText('Loading aliases…')).toBeInTheDocument();
		expect(within(dialog).queryByText('alice-loaded@example.test')).not.toBeInTheDocument();

		bobLoad.reject(new Error('bob alias directory offline'));
		const alert = await within(dialog).findByRole('alert');
		expect(alert).toHaveTextContent('bob alias directory offline');
		expect(within(dialog).queryByText('alice-loaded@example.test')).not.toBeInTheDocument();
		expect(within(dialog).getByRole('button', { name: 'Add' })).toBeDisabled();
	});

	it('ends alias loading on failure, keeps the dialog open and retries the same user', async () => {
		api.aliases
			.mockRejectedValueOnce(new Error('alias directory offline'))
			.mockResolvedValueOnce([{ id: 9, email: 'alias@example.test', isPrimary: false }]);
		await renderPage();
		const dialog = await openAliases(0);
		const alert = await within(dialog).findByRole('alert');
		expect(alert).toHaveTextContent('alias directory offline');
		expect(screen.getAllByText('alias directory offline')).toHaveLength(1);
		expect(within(dialog).queryByText('Loading aliases…')).not.toBeInTheDocument();
		expect(within(dialog).queryByText('No aliases.')).not.toBeInTheDocument();
		expect(within(dialog).getByPlaceholderText('new@domain.com')).toBeDisabled();
		expect(within(dialog).getByRole('button', { name: 'Add' })).toBeDisabled();

		await fireEvent.click(within(dialog).getByRole('button', { name: 'Retry' }));
		expect(await within(dialog).findByText('alias@example.test')).toBeInTheDocument();
		expect(within(dialog).queryByRole('alert')).not.toBeInTheDocument();
		expect(within(dialog).getByPlaceholderText('new@domain.com')).toBeEnabled();
		expect(within(dialog).getByRole('button', { name: 'Add' })).toBeEnabled();
		expect(api.aliases).toHaveBeenCalledTimes(2);
		expect(api.aliases).toHaveBeenLastCalledWith(5);
	});

	it('shows alias-add failures inline, allows only one add at a time, disables editing, and blocks closing while pending', async () => {
		api.aliases.mockResolvedValue([{ id: 9, email: 'alias@example.test', isPrimary: false }]);
		const pending = deferred<{ id: number }>();
		api.addAlias.mockReturnValueOnce(pending.promise).mockResolvedValueOnce({ id: 100 });
		await renderPage();
		const dialog = await openAliases(0);
		await within(dialog).findByText('alias@example.test');
		const input = within(dialog).getByPlaceholderText('new@domain.com');
		const add = within(dialog).getByRole('button', { name: 'Add' });
		const remove = within(dialog).getByRole('button', { name: 'Remove' });
		await fireEvent.input(input, { target: { value: ' second@example.test ' } });
		await fireEvent.click(add);
		expect(api.addAlias).toHaveBeenCalledTimes(1);
		expect(api.addAlias).toHaveBeenLastCalledWith(5, 'second@example.test');
		expect(input).toBeDisabled();
		expect(add).toBeDisabled();
		expect(remove).toBeDisabled();
		const closeButtons = within(dialog).getAllByRole('button', { name: 'Close' });
		expect(closeButtons).toHaveLength(2);
		await fireEvent.keyDown(dialog, { key: 'Escape' });
		for (const button of closeButtons) await fireEvent.click(button);
		await fireEvent.click(add);
		expect(api.addAlias).toHaveBeenCalledTimes(1);
		expect(screen.getByRole('dialog', { name: /^Aliases — alice@example\.test$/ })).toBeInTheDocument();

		pending.reject(new Error('alias already exists'));
		const alert = await within(dialog).findByRole('alert');
		expect(alert).toHaveTextContent('alias already exists');
		expect(screen.getAllByText('alias already exists')).toHaveLength(1);
		expect(within(dialog).getByText('alias@example.test')).toBeInTheDocument();
		expect(input).toBeEnabled();
		expect(input).toHaveValue('second@example.test');
		expect(add).toBeEnabled();
		expect(remove).toBeEnabled();

		await fireEvent.click(add);
		await waitFor(() => expect(api.addAlias).toHaveBeenCalledTimes(2));
		expect(api.addAlias).toHaveBeenLastCalledWith(5, 'second@example.test');
		expect(await within(dialog).findByText('second@example.test')).toBeInTheDocument();
		expect(within(dialog).queryByRole('alert')).not.toBeInTheDocument();
		expect(within(dialog).getByPlaceholderText('new@domain.com')).toHaveValue('');
	});

	it('confirms alias removal with target, owner and delivery impact; cancel keeps both; confirm removes only the target', async () => {
		api.aliases.mockResolvedValue([
			{ id: 9, email: 'alias@example.test', isPrimary: false },
			{ id: 10, email: 'other@example.test', isPrimary: false },
		]);
		await renderPage();
		const dialog = await openAliases(0);
		await within(dialog).findByText('alias@example.test');

		await fireEvent.click(within(dialog).getAllByRole('button', { name: 'Remove' })[0]);
		const confirm = await screen.findByRole('dialog', { name: /Remove alias/ });
		expect(confirm).toHaveTextContent('alias@example.test');
		expect(confirm).toHaveTextContent('Alice');
		expect(confirm).toHaveTextContent('alice@example.test');
		expect(confirm).toHaveTextContent(/no longer be delivered/i);
		expect(confirm).toHaveTextContent(/not deleted/i);
		expect(confirm).not.toHaveTextContent(/primary address/i);
		expect(api.removeAlias).not.toHaveBeenCalled();
		await fireEvent.click(within(confirm).getByRole('button', { name: 'Cancel' }));
		await waitFor(() => expect(screen.queryByRole('dialog', { name: /Remove alias/ })).not.toBeInTheDocument());
		expect(api.removeAlias).not.toHaveBeenCalled();
		expect(within(dialog).getByText('alias@example.test')).toBeInTheDocument();
		expect(within(dialog).getByText('other@example.test')).toBeInTheDocument();

		await fireEvent.click(within(dialog).getAllByRole('button', { name: 'Remove' })[0]);
		const confirm2 = await screen.findByRole('dialog', { name: /Remove alias/ });
		await fireEvent.click(within(confirm2).getByRole('button', { name: 'Remove alias' }));
		await waitFor(() => expect(api.removeAlias).toHaveBeenCalledWith(5, 9));
		expect(api.removeAlias).toHaveBeenCalledTimes(1);
		await waitFor(() => expect(within(dialog).queryByText('alias@example.test')).not.toBeInTheDocument());
		expect(within(dialog).getByText('other@example.test')).toBeInTheDocument();
	});

	it('warns when removing the primary alias', async () => {
		api.aliases.mockResolvedValue([
			{ id: 9, email: 'primary@example.test', isPrimary: true },
			{ id: 10, email: 'other@example.test', isPrimary: false },
		]);
		await renderPage();
		const dialog = await openAliases(0);
		await within(dialog).findByText('primary@example.test');
		expect(within(dialog).getByText('primary')).toBeInTheDocument();
		const removeButtons = within(dialog).getAllByRole('button', { name: 'Remove' });
		await fireEvent.click(removeButtons[0]);
		const confirm = await screen.findByRole('dialog', { name: 'Remove alias' });
		expect(confirm).toHaveTextContent('primary@example.test');
		expect(confirm).toHaveTextContent('This is the account\'s primary address. Removing it can interrupt sign-in and mail delivery.');
		await fireEvent.click(within(confirm).getByRole('button', { name: 'Cancel' }));
		await waitFor(() => expect(screen.queryByRole('dialog', { name: 'Remove alias' })).not.toBeInTheDocument());
		await fireEvent.click(removeButtons[1]);
		const secondaryConfirm = await screen.findByRole('dialog', { name: 'Remove alias' });
		expect(secondaryConfirm).toHaveTextContent('other@example.test');
		expect(secondaryConfirm).not.toHaveTextContent(/primary address/i);
	});

	it('keeps both aliases on removal failure and allows only one in-flight removal request', async () => {
		api.aliases.mockResolvedValue([
			{ id: 9, email: 'alias@example.test', isPrimary: false },
			{ id: 10, email: 'other@example.test', isPrimary: false },
		]);
		const pending = deferred<void>();
		api.removeAlias.mockReturnValueOnce(pending.promise).mockResolvedValueOnce({});
		await renderPage();
		const dialog = await openAliases(0);
		await within(dialog).findByText('alias@example.test');
		await fireEvent.click(within(dialog).getAllByRole('button', { name: 'Remove' })[0]);
		const confirm = await screen.findByRole('dialog', { name: /Remove alias/ });
		const confirmButton = within(confirm).getByRole('button', { name: 'Remove alias' });
		await fireEvent.click(confirmButton);
		expect(api.removeAlias).toHaveBeenCalledTimes(1);
		expect(confirmButton).toBeDisabled();
		expect(within(confirm).getByRole('button', { name: 'Cancel' })).toBeDisabled();
		await fireEvent.click(confirmButton);
		expect(api.removeAlias).toHaveBeenCalledTimes(1);
		await fireEvent.keyDown(confirm, { key: 'Escape' });
		await fireEvent.click(within(confirm).getByRole('button', { name: 'Close' }));
		expect(screen.getByRole('dialog', { name: 'Remove alias' })).toBeInTheDocument();
		expect(api.removeAlias).toHaveBeenCalledTimes(1);
		const aliasCloseButtons = within(dialog).getAllByRole('button', { name: 'Close' });
		expect(aliasCloseButtons).toHaveLength(2);
		expect(aliasCloseButtons[1]).toBeDisabled();
		await fireEvent.click(aliasCloseButtons[0]);
		expect(screen.getByRole('dialog', { name: /^Aliases — alice@example\.test$/ })).toBeInTheDocument();
		expect(api.removeAlias).toHaveBeenCalledTimes(1);

		pending.reject(new Error('alias still in use'));
		expect(await within(confirm).findByRole('alert')).toHaveTextContent('alias still in use');
		expect(within(confirm).getByRole('button', { name: 'Remove alias' })).toBeEnabled();
		expect(within(dialog).getByText('alias@example.test')).toBeInTheDocument();
		expect(within(dialog).getByText('other@example.test')).toBeInTheDocument();

		await fireEvent.click(within(confirm).getByRole('button', { name: 'Remove alias' }));
		await waitFor(() => expect(api.removeAlias).toHaveBeenCalledTimes(2));
		expect(api.removeAlias).toHaveBeenLastCalledWith(5, 9);
		await waitFor(() => expect(within(dialog).queryByText('alias@example.test')).not.toBeInTheDocument());
		expect(within(dialog).getByText('other@example.test')).toBeInTheDocument();
	});

	it('keeps the reset-password target and shows rejection with a next step inside the dialog', async () => {
		api.resetPassword
			.mockRejectedValueOnce(new Error('password policy rejected the value'))
			.mockResolvedValueOnce({});
		await renderPage();
		const aliceAccess = screen.getByRole('group', { name: 'Access: Alice (alice@example.test)' });
		await fireEvent.click(within(aliceAccess).getByRole('button', { name: 'Password' }));
		const dialog = await screen.findByRole('dialog', { name: 'Reset password' });
		expect(dialog).toHaveTextContent('Alice');
		expect(dialog).toHaveTextContent('alice@example.test');
		const input = within(dialog).getByLabelText('New password');
		const mustChange = within(dialog).getByLabelText('Must change password on next login');
		expect(mustChange).toBeChecked();
		await fireEvent.click(mustChange);
		expect(mustChange).not.toBeChecked();
		await fireEvent.input(input, { target: { value: 'new secure password' } });
		await fireEvent.click(within(dialog).getByRole('button', { name: 'Reset' }));

		const alert = await within(dialog).findByRole('alert');
		expect(alert).toHaveTextContent('password policy rejected the value');
		expect(alert).toHaveTextContent(/No changes were made/);
		expect(within(alert).getByText('No changes were made. Check the password policy and try again.')).toBeInTheDocument();
		expect(api.resetPassword).toHaveBeenNthCalledWith(1, 5, 'new secure password', false);
		expect(screen.getAllByText(/password policy rejected the value/)).toHaveLength(1);
		expect(dialog).toHaveTextContent('alice@example.test');
		expect(input).toHaveValue('new secure password');
		expect(mustChange).not.toBeChecked();

		await fireEvent.click(within(dialog).getByRole('button', { name: 'Reset' }));
		await waitFor(() => expect(api.resetPassword).toHaveBeenCalledTimes(2));
		expect(api.resetPassword).toHaveBeenNthCalledWith(2, 5, 'new secure password', false);
		await waitFor(() => expect(screen.queryByRole('dialog', { name: 'Reset password' })).not.toBeInTheDocument());
	});

	it('disables password inputs, blocks closing, and sends one reset while a reset is pending', async () => {
		const pending = deferred<void>();
		api.resetPassword.mockReturnValueOnce(pending.promise);
		await renderPage();
		const aliceAccess = screen.getByRole('group', { name: 'Access: Alice (alice@example.test)' });
		await fireEvent.click(within(aliceAccess).getByRole('button', { name: 'Password' }));
		const dialog = await screen.findByRole('dialog', { name: 'Reset password' });
		const input = within(dialog).getByLabelText('New password');
		const mustChange = within(dialog).getByLabelText('Must change password on next login');
		await fireEvent.input(input, { target: { value: 'pending password' } });
		await fireEvent.click(mustChange);
		const reset = within(dialog).getByRole('button', { name: 'Reset' });
		const cancel = within(dialog).getByRole('button', { name: 'Cancel' });
		await fireEvent.click(reset);
		expect(api.resetPassword).toHaveBeenCalledTimes(1);
		expect(api.resetPassword).toHaveBeenCalledWith(5, 'pending password', false);
		expect(input).toBeDisabled();
		expect(mustChange).toBeDisabled();
		expect(reset).toBeDisabled();
		expect(cancel).toBeDisabled();
		await fireEvent.click(reset);
		await fireEvent.keyDown(dialog, { key: 'Escape' });
		await fireEvent.click(within(dialog).getByRole('button', { name: 'Close' }));
		expect(api.resetPassword).toHaveBeenCalledTimes(1);
		expect(screen.getByRole('dialog', { name: 'Reset password' })).toBeInTheDocument();

		pending.resolve();
		await waitFor(() => expect(screen.queryByRole('dialog', { name: 'Reset password' })).not.toBeInTheDocument());
	});

	it('lists labelled app passwords with dates, status and explicit missing values without exposing secrets', async () => {
		api.fetch.mockResolvedValue({
			ok: true,
			json: async () => [
				{ id: 11, name: 'Laptop', createdAt: '2026-01-01T00:00:00Z', lastUsedAt: null, revokedAt: null, secret: 'top-secret-value' },
				{ id: 12, name: 'Phone', createdAt: null, lastUsedAt: '2026-02-02T00:00:00Z', revokedAt: null },
				{ id: 13, name: '   ', createdAt: '2026-03-03T00:00:00Z', lastUsedAt: null, revokedAt: '2026-03-04T00:00:00Z' },
			],
		});
		await renderPage();
		const dialog = await openKeys();
		expect(await within(dialog).findByText('Laptop')).toBeInTheDocument();
		const laptop = tableRow(dialog, 'Laptop');
		const phone = tableRow(dialog, 'Phone');
		const revoked = tableRow(dialog, 'Untitled app password');
		expect(within(laptop).getByText(new Date('2026-01-01T00:00:00Z').toLocaleString())).toBeInTheDocument();
		expect(within(laptop).getByText('Never')).toBeInTheDocument();
		expect(within(laptop).getByText('Active')).toBeInTheDocument();
		expect(within(laptop).getByRole('button', { name: 'Revoke' })).toBeInTheDocument();
		expect(within(phone).getByText('Unknown')).toBeInTheDocument();
		expect(within(phone).getByText(new Date('2026-02-02T00:00:00Z').toLocaleString())).toBeInTheDocument();
		expect(within(phone).getByText('Active')).toBeInTheDocument();
		expect(within(phone).getByRole('button', { name: 'Revoke' })).toBeInTheDocument();
		expect(within(revoked).getByText(new Date('2026-03-03T00:00:00Z').toLocaleString())).toBeInTheDocument();
		expect(within(revoked).getByText('Never')).toBeInTheDocument();
		expect(within(revoked).getByText('Revoked')).toBeInTheDocument();
		expect(within(revoked).queryByRole('button', { name: 'Revoke' })).not.toBeInTheDocument();
		expect(within(dialog).getAllByText('Active')).toHaveLength(2);
		expect(within(dialog).getAllByText('Revoked')).toHaveLength(1);
		expect(within(dialog).getAllByText('Never')).toHaveLength(2);
		expect(within(dialog).getAllByText('Unknown')).toHaveLength(1);
		expect(within(dialog).getAllByRole('button', { name: 'Revoke' })).toHaveLength(2);
		expect(within(dialog).queryByText(/top-secret-value/)).not.toBeInTheDocument();
		expect(within(dialog).queryByText('Invalid Date')).not.toBeInTheDocument();
	});

	it('shows the positive empty state when a user has no app passwords', async () => {
		api.fetch.mockResolvedValue({ ok: true, json: async () => [] });
		await renderPage();
		const dialog = await openKeys();
		expect(await within(dialog).findByText('No app passwords configured for this user.')).toBeInTheDocument();
		expect(within(dialog).queryByRole('alert')).not.toBeInTheDocument();
		expect(within(dialog).queryByRole('table')).not.toBeInTheDocument();
		expect(within(dialog).queryByText('Loading app passwords…')).not.toBeInTheDocument();
		expect(within(dialog).queryByRole('button', { name: 'Retry' })).not.toBeInTheDocument();
	});

	it('ends app-password loading on failure, shows an error instead of an empty list, and retries the same user', async () => {
		api.fetch
			.mockRejectedValueOnce(Object.assign(new Error('Admin access required'), { status: 403 }))
			.mockRejectedValueOnce(new Error('app passwords unavailable'))
			.mockResolvedValueOnce({
				ok: true,
				json: async () => [{ id: 11, name: 'Laptop', createdAt: '2026-01-01T00:00:00Z', lastUsedAt: null, revokedAt: null }],
			});
		await renderPage();
		const dialog = await openKeys();
		let alert = await within(dialog).findByRole('alert');
		expect(alert).toHaveTextContent(/Could not load app passwords/);
		expect(within(alert).getAllByText('Could not load app passwords.')).toHaveLength(1);
		expect(within(alert).getAllByText(/Could not load app passwords/)).toHaveLength(1);
		expect(alert).toHaveTextContent('Admin access required');
		expect(within(dialog).queryByText('No app passwords configured for this user.')).not.toBeInTheDocument();
		expect(within(dialog).queryByText('Loading app passwords…')).not.toBeInTheDocument();

		await fireEvent.click(within(dialog).getByRole('button', { name: 'Retry' }));
		alert = await within(dialog).findByRole('alert');
		expect(alert).toHaveTextContent('app passwords unavailable');
		expect(alert).toHaveTextContent(/Could not load app passwords/);
		expect(within(alert).getAllByText('app passwords unavailable')).toHaveLength(1);
		expect(within(dialog).queryByText('No app passwords configured for this user.')).not.toBeInTheDocument();

		await fireEvent.click(within(dialog).getByRole('button', { name: 'Retry' }));
		expect(await within(dialog).findByText('Laptop')).toBeInTheDocument();
		expect(within(dialog).queryByRole('alert')).not.toBeInTheDocument();
		expect(api.fetch).toHaveBeenCalledTimes(3);
		expect(api.fetch).toHaveBeenNthCalledWith(1, '/admin/users/5/app-passwords');
		expect(api.fetch).toHaveBeenNthCalledWith(2, '/admin/users/5/app-passwords');
		expect(api.fetch).toHaveBeenNthCalledWith(3, '/admin/users/5/app-passwords');
	});

	it('never shows an earlier user’s late app-password response under the new user', async () => {
		const aliceLoad = deferred<{ ok: boolean; json: () => Promise<unknown[]> }>();
		api.fetch.mockImplementation((url: string) => {
			if (url.includes('/admin/users/5/')) return aliceLoad.promise;
			if (url.includes('/admin/users/6/')) {
				return Promise.resolve({
					ok: true,
					json: async () => [{ id: 22, name: 'Bob phone', createdAt: '2026-01-01T00:00:00Z', lastUsedAt: null, revokedAt: null }],
				});
			}
			return Promise.resolve({ ok: true, json: async () => [] });
		});
		await renderPage();
		let dialog = await openKeys(0);
		await closeFooter(dialog);
		await waitFor(() => expect(screen.queryByRole('dialog')).not.toBeInTheDocument());
		dialog = await openKeys(1);
		expect(await within(dialog).findByText('Bob phone')).toBeInTheDocument();

		aliceLoad.resolve({
			ok: true,
			json: async () => [{ id: 11, name: 'Alice secret', createdAt: '2026-01-01T00:00:00Z', lastUsedAt: null, revokedAt: null }],
		});
		await flushPromises();
		expect(within(dialog).queryByText('Alice secret')).not.toBeInTheDocument();
		expect(within(dialog).getByText('Bob phone')).toBeInTheDocument();
	});

	it('confirms app-password revoke with account, label, last use and consequence; cancel keeps both and confirm changes only the target', async () => {
		const rows = [
			{ id: 11, name: 'Laptop', createdAt: '2026-01-01T00:00:00Z', lastUsedAt: null, revokedAt: null, secret: 'hidden-secret' },
			{ id: 12, name: 'Phone', createdAt: '2026-01-02T00:00:00Z', lastUsedAt: '2026-02-02T00:00:00Z', revokedAt: null },
		];
		const deleted: string[] = [];
		api.fetch.mockImplementation(async (url: string, init?: RequestInit) => {
			if (init?.method === 'DELETE') {
				deleted.push(url);
				return { ok: true, json: async () => ({}) };
			}
			if (url.endsWith('/app-passwords')) {
				return { ok: true, json: async () => rows.filter((row) => !deleted.some((entry) => entry.endsWith(`/${row.id}`))) };
			}
			return { ok: true, json: async () => ({}) };
		});
		await renderPage();
		const dialog = await openKeys();
		await within(dialog).findByText('Laptop');
		await fireEvent.click(within(dialog).getAllByRole('button', { name: 'Revoke' })[0]);
		const confirm = await screen.findByRole('dialog', { name: 'Revoke app password' });
		expect(confirm).toHaveTextContent('Alice');
		expect(confirm).toHaveTextContent('alice@example.test');
		expect(confirm).toHaveTextContent('Laptop');
		expect(confirm).toHaveTextContent('Never');
		expect(confirm).toHaveTextContent(/lose access from any client using it/i);
		expect(confirm).toHaveTextContent(/Other app passwords and the account password are not changed/i);
		expect(confirm).not.toHaveTextContent('hidden-secret');
		expect(deleted).toEqual([]);
		await fireEvent.click(within(confirm).getByRole('button', { name: 'Cancel' }));
		await waitFor(() => expect(screen.queryByRole('dialog', { name: 'Revoke app password' })).not.toBeInTheDocument());
		expect(deleted).toEqual([]);
		expect(within(dialog).getAllByRole('button', { name: 'Revoke' })).toHaveLength(2);

		await fireEvent.click(within(dialog).getAllByRole('button', { name: 'Revoke' })[0]);
		const confirm2 = await screen.findByRole('dialog', { name: 'Revoke app password' });
		await fireEvent.click(within(confirm2).getByRole('button', { name: 'Revoke' }));
		await waitFor(() => expect(deleted).toEqual(['/admin/users/5/app-passwords/11']));
		await waitFor(() => expect(within(dialog).queryByText('Laptop')).not.toBeInTheDocument());
		expect(within(dialog).getByText('Phone')).toBeInTheDocument();
		expect(within(dialog).getAllByRole('button', { name: 'Revoke' })).toHaveLength(1);
	});

	it('keeps both app passwords on revoke failure and sends only one delete while pending', async () => {
		const rows = [
			{ id: 11, name: 'Laptop', createdAt: '2026-01-01T00:00:00Z', lastUsedAt: null, revokedAt: null },
			{ id: 12, name: 'Phone', createdAt: '2026-01-02T00:00:00Z', lastUsedAt: '2026-02-02T00:00:00Z', revokedAt: null },
		];
		const pending = deferred<{ ok: boolean; json: () => Promise<unknown> }>();
		let deleteCalls = 0;
		api.fetch.mockImplementation(async (url: string, init?: RequestInit) => {
			if (init?.method === 'DELETE') {
				deleteCalls += 1;
				if (deleteCalls === 1) return pending.promise;
				return { ok: true, json: async () => ({}) };
			}
			if (url.endsWith('/app-passwords')) {
				return { ok: true, json: async () => rows.filter((row) => !(deleteCalls >= 2 && row.id === 12)) };
			}
			return { ok: true, json: async () => ({}) };
		});
		await renderPage();
		const dialog = await openKeys();
		await within(dialog).findByText('Laptop');
		await fireEvent.click(within(dialog).getAllByRole('button', { name: 'Revoke' })[1]);
		const confirm = await screen.findByRole('dialog', { name: 'Revoke app password' });
		expect(confirm).toHaveTextContent('Phone');
		expect(confirm).toHaveTextContent(new Date('2026-02-02T00:00:00Z').toLocaleString());
		const confirmButton = within(confirm).getByRole('button', { name: 'Revoke' });
		await fireEvent.click(confirmButton);
		expect(confirmButton).toBeDisabled();
		expect(within(confirm).getByRole('button', { name: 'Cancel' })).toBeDisabled();
		await fireEvent.click(confirmButton);
		expect(deleteCalls).toBe(1);
		await fireEvent.keyDown(confirm, { key: 'Escape' });
		await fireEvent.click(within(confirm).getByRole('button', { name: 'Close' }));
		expect(screen.getByRole('dialog', { name: 'Revoke app password' })).toBeInTheDocument();
		expect(deleteCalls).toBe(1);

		pending.reject(new Error('revoke denied'));
		expect(await within(confirm).findByRole('alert')).toHaveTextContent('revoke denied');
		expect(within(dialog).getByText('Laptop')).toBeInTheDocument();
		expect(within(dialog).getByText('Phone')).toBeInTheDocument();
		expect(within(confirm).getByRole('button', { name: 'Revoke' })).toBeEnabled();

		await fireEvent.click(within(confirm).getByRole('button', { name: 'Revoke' }));
		await waitFor(() => expect(deleteCalls).toBe(2));
		await waitFor(() => expect(within(dialog).queryByText('Phone')).not.toBeInTheDocument());
		expect(within(dialog).getByText('Laptop')).toBeInTheDocument();
		const deleteUrls = (api.fetch.mock.calls as Array<[string, RequestInit?]>)
			.filter(([, init]) => init?.method === 'DELETE')
			.map(([url]) => url);
		expect(deleteUrls).toEqual(['/admin/users/5/app-passwords/12', '/admin/users/5/app-passwords/12']);
	});

	it('keeps both app passwords and shows one inline alert when DELETE rejects as forbidden (403)', async () => {
		const rows = [
			{ id: 11, name: 'Laptop', createdAt: '2026-01-01T00:00:00Z', lastUsedAt: null, revokedAt: null },
			{ id: 12, name: 'Phone', createdAt: '2026-01-02T00:00:00Z', lastUsedAt: '2026-02-02T00:00:00Z', revokedAt: null },
		];
		const deleteCalls: string[] = [];
		api.fetch.mockImplementation(async (url: string, init?: RequestInit) => {
			if (init?.method === 'DELETE') {
				deleteCalls.push(url);
				throw Object.assign(new Error('Admin access required'), { status: 403 });
			}
			if (url.endsWith('/app-passwords')) {
				return { ok: true, json: async () => rows };
			}
			return { ok: true, json: async () => ({}) };
		});
		await renderPage();
		const dialog = await openKeys();
		await within(dialog).findByText('Laptop');
		await fireEvent.click(within(dialog).getAllByRole('button', { name: 'Revoke' })[0]);
		const confirm = await screen.findByRole('dialog', { name: 'Revoke app password' });
		await fireEvent.click(within(confirm).getByRole('button', { name: 'Revoke' }));
		const alert = await within(confirm).findByRole('alert');
		expect(alert).toHaveTextContent('Admin access required');
		expect(within(confirm).getAllByText('Admin access required')).toHaveLength(1);
		expect(screen.getAllByText('Admin access required')).toHaveLength(1);
		expect(deleteCalls).toEqual(['/admin/users/5/app-passwords/11']);
		expect(within(dialog).getByText('Laptop')).toBeInTheDocument();
		expect(within(dialog).getByText('Phone')).toBeInTheDocument();
		expect(screen.getByRole('dialog', { name: 'Revoke app password' })).toBeInTheDocument();
		const retry = within(confirm).getByRole('button', { name: 'Revoke' });
		expect(retry).toBeEnabled();
		await fireEvent.click(within(confirm).getByRole('button', { name: 'Cancel' }));
		await waitFor(() => expect(screen.queryByRole('dialog', { name: 'Revoke app password' })).not.toBeInTheDocument());
		expect(within(dialog).getByText('Laptop')).toBeInTheDocument();
		expect(within(dialog).getByText('Phone')).toBeInTheDocument();
	});

	it('keeps the retained-mailbox section on failure with retry and shows a dedicated empty explanation', async () => {
		api.retained
			.mockRejectedValueOnce(new Error('retained store offline'))
			.mockResolvedValueOnce([]);
		await renderPage();
		const section = screen.getByRole('region', { name: 'Retained mailboxes' });
		const alert = await within(section).findByRole('alert');
		expect(alert).toHaveTextContent('retained store offline');
		expect(within(section).queryByText('No retained mailboxes.')).not.toBeInTheDocument();
		await fireEvent.click(within(section).getByRole('button', { name: 'Retry' }));
		expect(await within(section).findByText('No retained mailboxes.')).toBeInTheDocument();
		expect(within(section).queryByRole('alert')).not.toBeInTheDocument();
	});

	it('loads reconnect and purge-approver candidates through independent searches, unaffected by the background filter and eligibility rules', async () => {
		const all = [alice, bobUnassigned, carolCandidate, danaProtected, eveWithMailbox];
		let failCalls = 0;
		api.list.mockImplementation((q?: string) => {
			if (q === 'ali') return Promise.resolve([cloneUser(alice)]);
			if (q === 'carol') return Promise.resolve([carolCandidate, danaProtected, eveWithMailbox].map(cloneUser));
			if (q === 'frank') return Promise.resolve([frankApprover, danaProtected].map(cloneUser));
			if (q === 'fail') {
				failCalls += 1;
				return failCalls === 1
					? Promise.reject(new Error('directory search offline'))
					: Promise.resolve([carolCandidate, danaProtected].map(cloneUser));
			}
			return Promise.resolve(all.map(cloneUser));
		});
		api.retained.mockResolvedValue([makeRetained()]);
		await renderPage();
		// Filter the background user table down to Alice only.
		await fireEvent.input(screen.getByPlaceholderText('Filter by name, email, role…'), { target: { value: 'ali' } });
		await waitFor(() => expect(api.list).toHaveBeenCalledWith('ali'), { timeout: 1200 });
		await waitFor(() => expect(screen.queryByText('Bob')).not.toBeInTheDocument());
		expect(screen.queryByText('Carol')).not.toBeInTheDocument();

		await fireEvent.click(screen.getByRole('button', { name: 'Manage' }));
		const dialog = await screen.findByRole('dialog', { name: /Retained mailbox — former@example\.test/ });
		const reconnect = within(dialog).getByLabelText('Verified local identity') as HTMLSelectElement;
		const approver = within(dialog).getByLabelText('Independent purge approver') as HTMLSelectElement;
		await waitFor(() => expect(within(reconnect).getByText('Bob — bob@example.test')).toBeInTheDocument());
		expect(within(reconnect).getByText('Carol — carol@example.test')).toBeInTheDocument();
		expect(within(reconnect).queryByText(/Alice/)).not.toBeInTheDocument();
		expect(within(reconnect).queryByText(/Dana/)).not.toBeInTheDocument();
		expect(within(reconnect).queryByText(/Eve/)).not.toBeInTheDocument();
		await waitFor(() => expect(within(approver).getByText('Alice — alice@example.test')).toBeInTheDocument());
		expect(within(approver).getByText('Eve — eve@example.test')).toBeInTheDocument();
		expect(within(approver).queryByText(/Dana/)).not.toBeInTheDocument();

		const reconnectSearch = within(dialog).getByLabelText('Search verified identities');
		await fireEvent.input(reconnectSearch, { target: { value: 'carol' } });
		await waitFor(() => expect(api.list).toHaveBeenCalledWith('carol', 50, 0), { timeout: 1200 });
		await waitFor(() => expect(within(reconnect).getByText('Carol — carol@example.test')).toBeInTheDocument());
		expect(within(reconnect).queryByText(/Bob/)).not.toBeInTheDocument();
		expect(within(approver).getByText('Alice — alice@example.test')).toBeInTheDocument();

		const approverSearch = within(dialog).getByLabelText('Search purge approvers');
		await fireEvent.input(approverSearch, { target: { value: 'frank' } });
		await waitFor(() => expect(api.list).toHaveBeenCalledWith('frank', 50, 0), { timeout: 1200 });
		await waitFor(() => expect(within(approver).getByText('Frank — frank@example.test')).toBeInTheDocument());
		expect(within(approver).queryByText(/Dana/)).not.toBeInTheDocument();
		expect(within(approver).queryByText(/Eve/)).not.toBeInTheDocument();
		expect(within(reconnect).getByText('Carol — carol@example.test')).toBeInTheDocument();

		await fireEvent.input(reconnectSearch, { target: { value: 'fail' } });
		await waitFor(() => expect(api.list).toHaveBeenCalledWith('fail', 50, 0), { timeout: 1200 });
		const pickerAlert = await within(dialog).findByRole('alert');
		expect(pickerAlert).toHaveTextContent('directory search offline');
		expect(reconnectSearch).toHaveValue('fail');
		await fireEvent.click(within(dialog).getByRole('button', { name: 'Retry' }));
		await waitFor(() => expect(within(reconnect).getByText('Carol — carol@example.test')).toBeInTheDocument());
		expect(within(dialog).queryByText('directory search offline')).not.toBeInTheDocument();
		expect(within(reconnect).queryByText(/Dana/)).not.toBeInTheDocument();
	});

	it('traps Tab within the dialog and restores focus to the opener via the dialog Close button', async () => {
		await renderPage();
		const aliceProfile = screen.getByRole('group', { name: 'Profile: Alice (alice@example.test)' });
		const edit = within(aliceProfile).getByRole('button', { name: 'Edit' });
		edit.focus();
		await fireEvent.click(edit);
		const dialog = await screen.findByRole('dialog', { name: 'Edit user' });
		await waitFor(() => expect(dialog.contains(document.activeElement)).toBe(true));
		const focusables = [...dialog.querySelectorAll<HTMLElement>(
			'a[href], button:not([disabled]), input:not([disabled]), select:not([disabled]), textarea:not([disabled]), [tabindex]:not([tabindex="-1"])'
		)];
		expect(focusables.length).toBe(4);
		const first = focusables[0];
		const last = focusables[focusables.length - 1];
		expect(first).toHaveAccessibleName('Close');
		expect(last).toHaveTextContent('Cancel');
		await fireEvent.keyDown(dialog, { key: 'Tab' });
		expect(document.activeElement).toBe(first);
		last.focus();
		expect(document.activeElement).toBe(last);
		await fireEvent.keyDown(last, { key: 'Tab' });
		expect(document.activeElement).toBe(first);
		await fireEvent.keyDown(first, { key: 'Tab', shiftKey: true });
		expect(document.activeElement).toBe(last);
		await fireEvent.click(within(dialog).getByRole('button', { name: 'Close' }));
		await waitFor(() => expect(screen.queryByRole('dialog')).not.toBeInTheDocument());
		expect(document.activeElement).toBe(edit);
	});

	it('returns focus to the alias Remove button on close and falls back to the alias dialog when the removed button disappears', async () => {
		api.aliases.mockResolvedValue([
			{ id: 9, email: 'alias@example.test', isPrimary: false },
			{ id: 10, email: 'other@example.test', isPrimary: false },
		]);
		await renderPage();
		const dialog = await openAliases(0);
		await within(dialog).findByText('alias@example.test');
		const firstRemove = within(dialog).getAllByRole('button', { name: 'Remove' })[0];
		firstRemove.focus();
		await fireEvent.click(firstRemove);
		const confirm = await screen.findByRole('dialog', { name: 'Remove alias' });
		await waitFor(() => expect(confirm.contains(document.activeElement)).toBe(true));
		await fireEvent.click(within(confirm).getByRole('button', { name: 'Close' }));
		await waitFor(() => expect(screen.queryByRole('dialog', { name: 'Remove alias' })).not.toBeInTheDocument());
		expect(document.activeElement).toBe(firstRemove);

		firstRemove.focus();
		await fireEvent.click(firstRemove);
		const confirm2 = await screen.findByRole('dialog', { name: 'Remove alias' });
		await waitFor(() => expect(confirm2.contains(document.activeElement)).toBe(true));
		await fireEvent.click(within(confirm2).getByRole('button', { name: 'Remove alias' }));
		await waitFor(() => expect(api.removeAlias).toHaveBeenCalledWith(5, 9));
		await waitFor(() => expect(within(dialog).queryByText('alias@example.test')).not.toBeInTheDocument());
		expect(within(dialog).getByText('other@example.test')).toBeInTheDocument();
		expect(screen.queryByRole('dialog', { name: 'Remove alias' })).not.toBeInTheDocument();
		await waitFor(() => expect(dialog.contains(document.activeElement)).toBe(true));
	});

	it.each(['9007199254740993', '8.8e1', '0'])('blocks retained mailbox actions for an inexact or invalid id %s', async (mailboxId) => {
		api.retained.mockResolvedValue([makeRetained({ mailboxId })]);
		await renderPage();
		const manage = await screen.findByRole('button', { name: 'Manage' });
		expect(manage).toBeDisabled();
		await fireEvent.click(manage);
		expect(screen.queryByRole('dialog')).not.toBeInTheDocument();
	});

	it.each([
		{ mailboxId: '89', binding: 'retained' },
		{ mailboxId: '88', binding: 'bound' },
	])('does not schedule a purge with a mismatched preview for $mailboxId ($binding)', async (state) => {
		api.retained.mockResolvedValue([makeRetained()]);
		api.lifecyclePreview.mockResolvedValue({ state: { ...state, generation: '2' }, previewDigest: 'b'.repeat(64) });
		await renderPage();
		await fireEvent.click(await screen.findByRole('button', { name: 'Manage' }));
		const dialog = within(await screen.findByRole('dialog', { name: /Retained mailbox/ }));
		const approver = dialog.getByLabelText('Independent purge approver');
		await within(approver).findByText('Alice — alice@example.test');
		await fireEvent.change(approver, { target: { value: '5' } });
		await fireEvent.input(dialog.getByLabelText('Audit reason'), { target: { value: 'Retention period elapsed' } });
		await fireEvent.click(dialog.getByRole('button', { name: 'Request permanent purge' }));
		expect(await dialog.findByRole('alert')).toHaveTextContent('Could not load retained mailboxes.');
		expect(api.lifecyclePreview).toHaveBeenCalledWith(88);
		expect(api.purgeSchedule).not.toHaveBeenCalled();
	});

	it('selects reconnect and approver candidates, preserves selections across searches, and submits exact reconnect and purge payloads', async () => {
		const mailbox = makeRetained();
		const purgePreview = {
			state: {
				mailboxId: '88', binding: 'retained' as const, access: 'detached' as const, delivery: 'accepting' as const,
				boundUserId: null, generation: '2', retainedAt: '2026-01-01T00:00:00Z',
				retentionUntil: '2027-01-01T00:00:00Z', reason: null,
			},
			addresses: [], messageCount: 12, blobCount: 2, blockers: [], previewDigest: 'b'.repeat(64),
		};
		api.lifecyclePreview.mockImplementation(async (mailboxId: string | number) => {
			expect(Number(mailboxId)).toBe(88);
			return purgePreview;
		});
		api.retained.mockResolvedValue([mailbox]);
		const all = [alice, bobUnassigned, danaProtected];
		api.list.mockImplementation((q?: string, limit?: number) => {
			if (limit === 50) {
				if (q === 'carol') return Promise.resolve([carolCandidate, danaProtected].map(cloneUser));
				if (q === 'eve') return Promise.resolve([eveWithMailbox, danaProtected].map(cloneUser));
				return Promise.resolve(all.map(cloneUser));
			}
			return Promise.resolve(defaultUsers());
		});
		await renderPage();
		await waitFor(() => expect(screen.getByText('Former User')).toBeInTheDocument());
		await fireEvent.click(screen.getByRole('button', { name: 'Manage' }));
		const dialog = await screen.findByRole('dialog', { name: /Retained mailbox — former@example\.test/ });
		const reconnectSelect = within(dialog).getByLabelText('Verified local identity') as HTMLSelectElement;
		const approverSelect = within(dialog).getByLabelText('Independent purge approver') as HTMLSelectElement;
		await waitFor(() => expect(within(reconnectSelect).getByText('Bob — bob@example.test')).toBeInTheDocument());
		await waitFor(() => expect(within(approverSelect).getByText('Alice — alice@example.test')).toBeInTheDocument());
		await fireEvent.change(reconnectSelect, { target: { value: '6' } });
		await fireEvent.change(approverSelect, { target: { value: '5' } });
		expect(reconnectSelect).toHaveValue('6');
		expect(approverSelect).toHaveValue('5');

		const reconnectSearch = within(dialog).getByLabelText('Search verified identities');
		const approverSearch = within(dialog).getByLabelText('Search purge approvers');
		await fireEvent.input(reconnectSearch, { target: { value: 'carol' } });
		await waitFor(() => expect(api.list).toHaveBeenCalledWith('carol', 50, 0), { timeout: 1200 });
		await waitFor(() => expect(within(reconnectSelect).getByText('Carol — carol@example.test')).toBeInTheDocument());
		expect(within(reconnectSelect).getByText('Bob — bob@example.test')).toBeInTheDocument();
		expect(within(reconnectSelect).queryByText(/Dana/)).not.toBeInTheDocument();
		expect(reconnectSelect).toHaveValue('6');

		await fireEvent.input(approverSearch, { target: { value: 'eve' } });
		await waitFor(() => expect(api.list).toHaveBeenCalledWith('eve', 50, 0), { timeout: 1200 });
		await waitFor(() => expect(within(approverSelect).getByText('Eve — eve@example.test')).toBeInTheDocument());
		expect(within(approverSelect).getByText('Alice — alice@example.test')).toBeInTheDocument();
		expect(approverSelect).toHaveValue('5');

		const reason = within(dialog).getByLabelText('Audit reason');
		await fireEvent.input(reason, { target: { value: 'Departed employee verified' } });
		await fireEvent.click(within(dialog).getByRole('button', { name: 'Reconnect retained mailbox' }));
		await waitFor(() => expect(api.lifecycleTransition).toHaveBeenCalledTimes(1));
		expect(api.lifecycleTransition).toHaveBeenCalledWith(
			88, 'reconnect', '1', 'Departed employee verified', { targetUserId: '6', evidenceKind: 'local_user' }
		);
		await waitFor(() => expect(screen.queryByRole('dialog', { name: /Retained mailbox/ })).not.toBeInTheDocument());
		await waitFor(() => expect(screen.getByRole('button', { name: 'Manage' })).toBeEnabled());

		await fireEvent.click(screen.getByRole('button', { name: 'Manage' }));
		const purgeDialog = await screen.findByRole('dialog', { name: /Retained mailbox — former@example\.test/ });
		const purgeApprover = within(purgeDialog).getByLabelText('Independent purge approver') as HTMLSelectElement;
		await waitFor(() => expect(within(purgeApprover).getByText('Alice — alice@example.test')).toBeInTheDocument());
		await fireEvent.change(purgeApprover, { target: { value: '5' } });
		await fireEvent.input(within(purgeDialog).getByLabelText('Audit reason'), { target: { value: 'Retention period elapsed' } });
		await fireEvent.click(within(purgeDialog).getByRole('button', { name: 'Request permanent purge' }));
		await waitFor(() => expect(api.purgeSchedule).toHaveBeenCalledTimes(1));
		expect(api.lifecyclePreview).toHaveBeenCalledWith(88);
		expect(api.purgeSchedule).toHaveBeenCalledWith(88, '2', 'b'.repeat(64), 5, 'Retention period elapsed');
		await waitFor(() => expect(screen.queryByRole('dialog', { name: /Retained mailbox/ })).not.toBeInTheDocument());
		expect(api.lifecycleTransition).toHaveBeenCalledTimes(1);
	});

	it('shows retained and candidate loading states before candidates resolve', async () => {
		const retainedLoad = deferred<ReturnType<typeof makeRetained>[]>();
		const reconnectLoad = deferred<TestUser[]>();
		const approverLoad = deferred<TestUser[]>();
		let candidateCall = 0;
		api.retained.mockReturnValue(retainedLoad.promise);
		api.list.mockImplementation((_q?: string, limit?: number) => {
			if (limit === 50) {
				candidateCall += 1;
				return candidateCall === 1 ? reconnectLoad.promise : approverLoad.promise;
			}
			return Promise.resolve(defaultUsers());
		});
		await renderPage();
		const section = screen.getByRole('region', { name: 'Retained mailboxes' });
		expect(within(section).getByText('Loading retained mailboxes…')).toBeInTheDocument();
		expect(within(section).queryByText('No retained mailboxes.')).not.toBeInTheDocument();
		retainedLoad.resolve([makeRetained()]);
		expect(await within(section).findByText('Former User')).toBeInTheDocument();
		expect(within(section).queryByText('Loading retained mailboxes…')).not.toBeInTheDocument();

		await fireEvent.click(screen.getByRole('button', { name: 'Manage' }));
		const dialog = await screen.findByRole('dialog', { name: /Retained mailbox/ });
		expect(within(dialog).getAllByText('Searching users…')).toHaveLength(2);
		expect(within(dialog).getAllByRole('status')).toHaveLength(2);
		expect(within(dialog).queryByText('No eligible users found.')).not.toBeInTheDocument();
		reconnectLoad.resolve([cloneUser(bobUnassigned)]);
		await waitFor(() => expect(within(dialog).getAllByText('Searching users…')).toHaveLength(1));
		approverLoad.resolve([cloneUser(alice)]);
		await waitFor(() => expect(within(dialog).queryByText('Searching users…')).not.toBeInTheDocument());
		const reconnectSelect = within(dialog).getByLabelText('Verified local identity');
		const approverSelect = within(dialog).getByLabelText('Independent purge approver');
		expect(within(reconnectSelect).getByText('Bob — bob@example.test')).toBeInTheDocument();
		expect(within(approverSelect).getByText('Alice — alice@example.test')).toBeInTheDocument();
	});

	it('shows the empty eligibility explanation when no reconnect or approver candidates qualify', async () => {
		api.retained.mockResolvedValue([makeRetained()]);
		api.list.mockImplementation((_q?: string, limit?: number) => {
			if (limit === 50) return Promise.resolve([cloneUser(danaProtected)]);
			return Promise.resolve(defaultUsers());
		});
		await renderPage();
		await waitFor(() => expect(screen.getByText('Former User')).toBeInTheDocument());
		await fireEvent.click(screen.getByRole('button', { name: 'Manage' }));
		const dialog = await screen.findByRole('dialog', { name: /Retained mailbox/ });
		await waitFor(() => expect(within(dialog).getAllByText('No eligible users found.')).toHaveLength(2));
		expect(within(dialog).getByText('Only manageable users without a mailbox can reconnect a retained mailbox.')).toBeInTheDocument();
		expect(within(dialog).getByText('Only manageable users can approve a purge.')).toBeInTheDocument();
		const reconnectSelect = within(dialog).getByLabelText('Verified local identity') as HTMLSelectElement;
		const approverSelect = within(dialog).getByLabelText('Independent purge approver') as HTMLSelectElement;
		expect(reconnectSelect.options).toHaveLength(1);
		expect(reconnectSelect.options[0].textContent).toBe('Select a user');
		expect(approverSelect.options).toHaveLength(1);
		expect(approverSelect.options[0].textContent).toBe('Select an approver');
		expect(within(dialog).queryByRole('alert')).not.toBeInTheDocument();
	});

	it('ends initial candidate loading with retryable errors for both pickers', async () => {
		api.retained.mockResolvedValue([makeRetained()]);
		const all = [alice, bobUnassigned, carolCandidate, danaProtected, eveWithMailbox];
		let calls = 0;
		api.list.mockImplementation((_q?: string, limit?: number) => {
			if (limit === 50) {
				calls += 1;
				if (calls === 1) return Promise.reject(new Error('reconnect search offline'));
				if (calls === 2) return Promise.reject(new Error('approver search offline'));
				return Promise.resolve(all.map(cloneUser));
			}
			return Promise.resolve(defaultUsers());
		});
		await renderPage();
		await waitFor(() => expect(screen.getByText('Former User')).toBeInTheDocument());
		await fireEvent.click(screen.getByRole('button', { name: 'Manage' }));
		const dialog = await screen.findByRole('dialog', { name: /Retained mailbox/ });
		await waitFor(() => expect(within(dialog).getAllByRole('alert')).toHaveLength(2));
		const alerts = within(dialog).getAllByRole('alert');
		expect(alerts[0]).toHaveTextContent('Could not load eligible users.');
		expect(alerts[0]).toHaveTextContent('reconnect search offline');
		expect(alerts[1]).toHaveTextContent('Could not load eligible users.');
		expect(alerts[1]).toHaveTextContent('approver search offline');
		expect(within(dialog).queryByText('Searching users…')).not.toBeInTheDocument();
		expect(within(dialog).getAllByRole('button', { name: 'Retry' })).toHaveLength(2);
		expect(within(dialog).getByLabelText('Search verified identities')).toHaveValue('');
		expect(within(dialog).getByLabelText('Search purge approvers')).toHaveValue('');

		await fireEvent.click(within(dialog).getAllByRole('button', { name: 'Retry' })[0]);
		await waitFor(() => expect(within(dialog).getAllByRole('alert')).toHaveLength(1));
		expect(within(dialog).getByRole('alert')).toHaveTextContent('approver search offline');
		const reconnectSelect = within(dialog).getByLabelText('Verified local identity');
		expect(within(reconnectSelect).getByText('Bob — bob@example.test')).toBeInTheDocument();
		const approverBefore = within(dialog).getByLabelText('Independent purge approver') as HTMLSelectElement;
		expect(approverBefore.options).toHaveLength(1);

		await fireEvent.click(within(dialog).getByRole('button', { name: 'Retry' }));
		await waitFor(() => expect(within(dialog).queryByRole('alert')).not.toBeInTheDocument());
		const approverSelect = within(dialog).getByLabelText('Independent purge approver');
		expect(within(approverSelect).getByText('Alice — alice@example.test')).toBeInTheDocument();
		expect(calls).toBe(4);
		expect(api.list).toHaveBeenCalledWith(undefined, 50, 0);
	});

	it('debounces candidate searches and uses only the latest reconnect query', async () => {
		api.retained.mockResolvedValue([makeRetained()]);
		const all = [alice, bobUnassigned, carolCandidate, danaProtected, eveWithMailbox];
		const eveCandidate: TestUser = { ...bobUnassigned, id: 10, email: 'eve-candidate@example.test', displayName: 'Eve Candidate' };
		api.list.mockImplementation((q?: string, limit?: number) => {
			if (limit === 50) {
				if (q === 'carol') return Promise.resolve([cloneUser(carolCandidate)]);
				if (q === 'eve') return Promise.resolve([cloneUser(eveCandidate)]);
				return Promise.resolve(all.map(cloneUser));
			}
			return Promise.resolve(defaultUsers());
		});
		await renderPage();
		await waitFor(() => expect(screen.getByText('Former User')).toBeInTheDocument());
		await fireEvent.click(screen.getByRole('button', { name: 'Manage' }));
		const dialog = await screen.findByRole('dialog', { name: /Retained mailbox/ });
		const reconnectSelect = within(dialog).getByLabelText('Verified local identity') as HTMLSelectElement;
		await waitFor(() => expect(within(reconnectSelect).getByText('Bob — bob@example.test')).toBeInTheDocument());
		api.list.mockClear();
		vi.useFakeTimers({ toFake: ['setTimeout', 'clearTimeout'] });
		const search = within(dialog).getByLabelText('Search verified identities');
		await fireEvent.input(search, { target: { value: 'carol' } });
		await fireEvent.input(search, { target: { value: 'eve' } });
		expect(api.list).not.toHaveBeenCalled();
		await vi.advanceTimersByTimeAsync(299);
		expect(api.list).not.toHaveBeenCalled();
		await vi.advanceTimersByTimeAsync(1);
		expect(api.list).toHaveBeenCalledTimes(1);
		expect(api.list).toHaveBeenCalledWith('eve', 50, 0);
		await flushPromises();
		vi.useRealTimers();
		await waitFor(() => expect(within(reconnectSelect).getByText('Eve Candidate — eve-candidate@example.test')).toBeInTheDocument());
		expect(within(reconnectSelect).queryByText(/Carol/)).not.toBeInTheDocument();
	});

	it('ignores stale candidate search responses', async () => {
		api.retained.mockResolvedValue([makeRetained()]);
		const all = [alice, bobUnassigned, carolCandidate, danaProtected, eveWithMailbox];
		const eveCandidate: TestUser = { ...bobUnassigned, id: 10, email: 'eve-candidate@example.test', displayName: 'Eve Candidate' };
		const carolSearch = deferred<TestUser[]>();
		const eveSearch = deferred<TestUser[]>();
		api.list.mockImplementation((q?: string, limit?: number) => {
			if (limit === 50) {
				if (q === 'carol') return carolSearch.promise;
				if (q === 'eve') return eveSearch.promise;
				return Promise.resolve(all.map(cloneUser));
			}
			return Promise.resolve(defaultUsers());
		});
		await renderPage();
		await waitFor(() => expect(screen.getByText('Former User')).toBeInTheDocument());
		await fireEvent.click(screen.getByRole('button', { name: 'Manage' }));
		const dialog = await screen.findByRole('dialog', { name: /Retained mailbox/ });
		const reconnectSelect = within(dialog).getByLabelText('Verified local identity') as HTMLSelectElement;
		await waitFor(() => expect(within(reconnectSelect).getByText('Bob — bob@example.test')).toBeInTheDocument());
		const search = within(dialog).getByLabelText('Search verified identities');
		await fireEvent.input(search, { target: { value: 'carol' } });
		await waitFor(() => expect(api.list).toHaveBeenCalledWith('carol', 50, 0), { timeout: 1200 });
		await fireEvent.input(search, { target: { value: 'eve' } });
		await waitFor(() => expect(api.list).toHaveBeenCalledWith('eve', 50, 0), { timeout: 1200 });
		eveSearch.resolve([cloneUser(eveCandidate)]);
		await waitFor(() => expect(within(reconnectSelect).getByText('Eve Candidate — eve-candidate@example.test')).toBeInTheDocument());
		carolSearch.resolve([cloneUser(carolCandidate)]);
		await flushPromises();
		expect(within(reconnectSelect).queryByText(/Carol/)).not.toBeInTheDocument();
		expect(within(reconnectSelect).getByText('Eve Candidate — eve-candidate@example.test')).toBeInTheDocument();
	});

	it('ignores late candidate responses after the retained dialog closes', async () => {
		api.retained.mockResolvedValue([makeRetained()]);
		const all = [alice, bobUnassigned, carolCandidate, danaProtected, eveWithMailbox];
		const lateCandidate: TestUser = { ...bobUnassigned, id: 11, email: 'late@example.test', displayName: 'Late Candidate' };
		const lateSearch = deferred<TestUser[]>();
		api.list.mockImplementation((q?: string, limit?: number) => {
			if (limit === 50) {
				if (q === 'late') return lateSearch.promise;
				return Promise.resolve(all.map(cloneUser));
			}
			return Promise.resolve(defaultUsers());
		});
		await renderPage();
		await waitFor(() => expect(screen.getByText('Former User')).toBeInTheDocument());
		await fireEvent.click(screen.getByRole('button', { name: 'Manage' }));
		let dialog = await screen.findByRole('dialog', { name: /Retained mailbox/ });
		const reconnectSelect = within(dialog).getByLabelText('Verified local identity') as HTMLSelectElement;
		await waitFor(() => expect(within(reconnectSelect).getByText('Bob — bob@example.test')).toBeInTheDocument());
		await fireEvent.input(within(dialog).getByLabelText('Search verified identities'), { target: { value: 'late' } });
		await waitFor(() => expect(api.list).toHaveBeenCalledWith('late', 50, 0), { timeout: 1200 });
		await fireEvent.click(within(dialog).getByRole('button', { name: 'Close' }));
		await waitFor(() => expect(screen.queryByRole('dialog', { name: /Retained mailbox/ })).not.toBeInTheDocument());
		lateSearch.resolve([cloneUser(lateCandidate)]);
		await flushPromises();
		await fireEvent.click(screen.getByRole('button', { name: 'Manage' }));
		dialog = await screen.findByRole('dialog', { name: /Retained mailbox/ });
		const reopenedSelect = within(dialog).getByLabelText('Verified local identity') as HTMLSelectElement;
		await waitFor(() => expect(within(reopenedSelect).getByText('Bob — bob@example.test')).toBeInTheDocument());
		expect(within(reopenedSelect).queryByText(/Late Candidate/)).not.toBeInTheDocument();
	});

	it('preserves previously loaded retained rows when a refresh fails', async () => {
		api.retained
			.mockResolvedValueOnce([makeRetained()])
			.mockRejectedValueOnce(new Error('refresh failed'))
			.mockResolvedValueOnce([makeRetained()]);
		api.list.mockImplementation((_q?: string, limit?: number) => {
			if (limit === 50) return Promise.resolve([cloneUser(bobUnassigned)]);
			return Promise.resolve(defaultUsers());
		});
		await renderPage();
		const section = screen.getByRole('region', { name: 'Retained mailboxes' });
		expect(await within(section).findByText('Former User')).toBeInTheDocument();
		await fireEvent.click(within(section).getByRole('button', { name: 'Manage' }));
		const dialog = await screen.findByRole('dialog', { name: /Retained mailbox/ });
		const reconnectSelect = within(dialog).getByLabelText('Verified local identity') as HTMLSelectElement;
		await waitFor(() => expect(within(reconnectSelect).getByText('Bob — bob@example.test')).toBeInTheDocument());
		await fireEvent.change(reconnectSelect, { target: { value: '6' } });
		await fireEvent.input(within(dialog).getByLabelText('Audit reason'), { target: { value: 'Reconnect to Bob' } });
		await fireEvent.click(within(dialog).getByRole('button', { name: 'Reconnect retained mailbox' }));
		await waitFor(() => expect(screen.queryByRole('dialog', { name: /Retained mailbox/ })).not.toBeInTheDocument());
		const alert = await within(section).findByRole('alert');
		expect(alert).toHaveTextContent('refresh failed');
		expect(alert).toHaveTextContent('Could not load retained mailboxes.');
		expect(within(section).getByText('Former User')).toBeInTheDocument();
		expect(within(section).queryByText('No retained mailboxes.')).not.toBeInTheDocument();
		await fireEvent.click(within(section).getByRole('button', { name: 'Retry' }));
		await waitFor(() => expect(within(section).queryByRole('alert')).not.toBeInTheDocument());
		expect(within(section).getByText('Former User')).toBeInTheDocument();
		expect(api.retained).toHaveBeenCalledTimes(3);
	});

	it('shows lifecycle transition failures inside the dialog, blocks duplicate submits and closing while pending, and retries', async () => {
		const pending = deferred<void>();
		api.lifecycleTransition.mockReturnValueOnce(pending.promise).mockResolvedValueOnce({});
		await renderPage();
		const aliceHigh = screen.getByRole('group', { name: 'High impact: Alice (alice@example.test)' });
		await fireEvent.click(within(aliceHigh).getByRole('button', { name: 'Mailbox lifecycle' }));
		const dialog = await screen.findByRole('dialog', { name: 'Mailbox lifecycle — alice@example.test' });
		expect(within(dialog).getByText(/preserves the binding/)).toBeInTheDocument();
		const reason = within(dialog).getByLabelText('Audit reason');
		await fireEvent.input(reason, { target: { value: 'Policy violation review' } });
		const suspend = within(dialog).getByRole('button', { name: 'Suspend mailbox' });
		await fireEvent.click(suspend);
		expect(api.lifecycleTransition).toHaveBeenCalledTimes(1);
		expect(api.lifecycleTransition).toHaveBeenCalledWith(50, 'suspend', '1', 'Policy violation review');
		expect(suspend).toBeDisabled();
		expect(within(dialog).getByRole('button', { name: 'Cancel' })).toBeDisabled();
		await fireEvent.click(suspend);
		await fireEvent.keyDown(dialog, { key: 'Escape' });
		await fireEvent.click(within(dialog).getByRole('button', { name: 'Close' }));
		expect(api.lifecycleTransition).toHaveBeenCalledTimes(1);
		expect(screen.getByRole('dialog', { name: 'Mailbox lifecycle — alice@example.test' })).toBeInTheDocument();

		pending.reject(new Error('lifecycle transition denied'));
		const alert = await within(dialog).findByRole('alert');
		expect(alert).toHaveTextContent('lifecycle transition denied');
		expect(screen.getAllByText('lifecycle transition denied')).toHaveLength(1);
		expect(dialog).toHaveTextContent('alice@example.test');
		expect(reason).toHaveValue('Policy violation review');
		expect(within(dialog).getByRole('button', { name: 'Suspend mailbox' })).toBeEnabled();
		expect(within(dialog).getByRole('button', { name: 'Cancel' })).toBeEnabled();

		await fireEvent.click(within(dialog).getByRole('button', { name: 'Suspend mailbox' }));
		await waitFor(() => expect(api.lifecycleTransition).toHaveBeenCalledTimes(2));
		expect(api.lifecycleTransition).toHaveBeenNthCalledWith(2, 50, 'suspend', '1', 'Policy violation review');
		await waitFor(() => expect(screen.queryByRole('dialog', { name: /Mailbox lifecycle/ })).not.toBeInTheDocument());
	});

	it('shows retained reconnect failures inside the dialog, blocks duplicate submits and closing while pending, and retries', async () => {
		const pending = deferred<void>();
		api.retained.mockResolvedValue([makeRetained()]);
		api.lifecycleTransition.mockReturnValueOnce(pending.promise).mockResolvedValueOnce({});
		api.list.mockImplementation((_q?: string, limit?: number) => {
			if (limit === 50) return Promise.resolve([cloneUser(bobUnassigned)]);
			return Promise.resolve(defaultUsers());
		});
		await renderPage();
		await waitFor(() => expect(screen.getByText('Former User')).toBeInTheDocument());
		await fireEvent.click(screen.getByRole('button', { name: 'Manage' }));
		const dialog = await screen.findByRole('dialog', { name: /Retained mailbox/ });
		const reconnectSelect = within(dialog).getByLabelText('Verified local identity') as HTMLSelectElement;
		await waitFor(() => expect(within(reconnectSelect).getByText('Bob — bob@example.test')).toBeInTheDocument());
		await fireEvent.change(reconnectSelect, { target: { value: '6' } });
		const reason = within(dialog).getByLabelText('Audit reason');
		await fireEvent.input(reason, { target: { value: 'Reconnect to Bob' } });
		const reconnect = within(dialog).getByRole('button', { name: 'Reconnect retained mailbox' });
		await fireEvent.click(reconnect);
		expect(api.lifecycleTransition).toHaveBeenCalledTimes(1);
		expect(api.lifecycleTransition).toHaveBeenLastCalledWith(
			88, 'reconnect', '1', 'Reconnect to Bob', { targetUserId: '6', evidenceKind: 'local_user' }
		);
		expect(reconnect).toBeDisabled();
		expect(within(dialog).getByRole('button', { name: 'Cancel' })).toBeDisabled();
		await fireEvent.click(reconnect);
		await fireEvent.keyDown(dialog, { key: 'Escape' });
		await fireEvent.click(within(dialog).getByRole('button', { name: 'Close' }));
		expect(api.lifecycleTransition).toHaveBeenCalledTimes(1);
		expect(screen.getByRole('dialog', { name: /Retained mailbox/ })).toBeInTheDocument();

		pending.reject(new Error('reconnect rejected'));
		const alert = await within(dialog).findByRole('alert');
		expect(alert).toHaveTextContent('reconnect rejected');
		expect(screen.getAllByText('reconnect rejected')).toHaveLength(1);
		expect(reconnectSelect).toHaveValue('6');
		expect(reason).toHaveValue('Reconnect to Bob');
		expect(within(dialog).getByRole('button', { name: 'Reconnect retained mailbox' })).toBeEnabled();
		expect(within(dialog).getByRole('button', { name: 'Cancel' })).toBeEnabled();

		await fireEvent.click(within(dialog).getByRole('button', { name: 'Reconnect retained mailbox' }));
		await waitFor(() => expect(api.lifecycleTransition).toHaveBeenCalledTimes(2));
		await waitFor(() => expect(screen.queryByRole('dialog', { name: /Retained mailbox/ })).not.toBeInTheDocument());
	});

	it('shows retained purge failures inside the dialog, blocks duplicate submits and closing while pending, and retries', async () => {
		const schedulePending = deferred<void>();
		const preview = {
			state: {
				mailboxId: '88', binding: 'retained' as const, access: 'detached' as const, delivery: 'accepting' as const,
				boundUserId: null, generation: '1', retainedAt: '2026-01-01T00:00:00Z',
				retentionUntil: '2027-01-01T00:00:00Z', reason: null,
			},
			addresses: [], messageCount: 12, blobCount: 2, blockers: [], previewDigest: 'a'.repeat(64),
		};
		api.retained.mockResolvedValue([makeRetained()]);
		api.lifecyclePreview
			.mockRejectedValueOnce(new Error('purge preview denied'))
			.mockResolvedValueOnce(preview)
			.mockResolvedValueOnce(preview);
		api.purgeSchedule.mockReturnValueOnce(schedulePending.promise).mockResolvedValueOnce({});
		await renderPage();
		await waitFor(() => expect(screen.getByText('Former User')).toBeInTheDocument());
		await fireEvent.click(screen.getByRole('button', { name: 'Manage' }));
		const dialog = await screen.findByRole('dialog', { name: /Retained mailbox/ });
		const approverSelect = within(dialog).getByLabelText('Independent purge approver') as HTMLSelectElement;
		await waitFor(() => expect(within(approverSelect).getByText('Alice — alice@example.test')).toBeInTheDocument());
		await fireEvent.change(approverSelect, { target: { value: '5' } });
		const reason = within(dialog).getByLabelText('Audit reason');
		await fireEvent.input(reason, { target: { value: 'Retention period elapsed' } });

		await fireEvent.click(within(dialog).getByRole('button', { name: 'Request permanent purge' }));
		const previewAlert = await within(dialog).findByRole('alert');
		expect(previewAlert).toHaveTextContent('purge preview denied');
		expect(api.purgeSchedule).not.toHaveBeenCalled();
		expect(approverSelect).toHaveValue('5');
		expect(reason).toHaveValue('Retention period elapsed');
		expect(within(dialog).getByRole('button', { name: 'Request permanent purge' })).toBeEnabled();

		await fireEvent.click(within(dialog).getByRole('button', { name: 'Request permanent purge' }));
		await waitFor(() => expect(api.purgeSchedule).toHaveBeenCalledTimes(1));
		expect(api.purgeSchedule).toHaveBeenCalledWith(88, '1', 'a'.repeat(64), 5, 'Retention period elapsed');
		const purgePending = within(dialog).getByRole('button', { name: 'Request permanent purge' });
		expect(purgePending).toBeDisabled();
		expect(within(dialog).getByRole('button', { name: 'Cancel' })).toBeDisabled();
		await fireEvent.click(purgePending);
		await fireEvent.keyDown(dialog, { key: 'Escape' });
		await fireEvent.click(within(dialog).getByRole('button', { name: 'Close' }));
		expect(api.purgeSchedule).toHaveBeenCalledTimes(1);
		expect(screen.getByRole('dialog', { name: /Retained mailbox/ })).toBeInTheDocument();

		schedulePending.reject(new Error('purge schedule denied'));
		const scheduleAlert = await within(dialog).findByRole('alert');
		expect(scheduleAlert).toHaveTextContent('purge schedule denied');
		expect(screen.getAllByText('purge schedule denied')).toHaveLength(1);
		expect(approverSelect).toHaveValue('5');
		expect(reason).toHaveValue('Retention period elapsed');
		expect(within(dialog).getByRole('button', { name: 'Request permanent purge' })).toBeEnabled();

		await fireEvent.click(within(dialog).getByRole('button', { name: 'Request permanent purge' }));
		await waitFor(() => expect(api.purgeSchedule).toHaveBeenCalledTimes(2));
		expect(api.purgeSchedule).toHaveBeenNthCalledWith(2, 88, '1', 'a'.repeat(64), 5, 'Retention period elapsed');
		expect(api.lifecyclePreview).toHaveBeenCalledTimes(3);
		await waitFor(() => expect(screen.queryByRole('dialog', { name: /Retained mailbox/ })).not.toBeInTheDocument());
	});

	it('closes admin dialogs and clears targets when the actor or auth generation changes', async () => {
		api.aliases.mockResolvedValue([{ id: 9, email: 'alias@example.test', isPrimary: false }]);
		api.fetch.mockResolvedValue({
			ok: true,
			json: async () => [{ id: 11, name: 'Laptop', createdAt: '2026-01-01T00:00:00Z', lastUsedAt: null, revokedAt: null }],
		});
		await renderPage();

		await fireEvent.click(screen.getByRole('switch', { name: 'Local administrator access for alice@example.test' }));
		expect(await screen.findByRole('dialog', { name: 'Grant local administrator access' })).toBeInTheDocument();
		actor.set({ userId: 17, email: 'new-admin@example.test', isAdmin: true, hasMailbox: true });
		await waitFor(() => expect(screen.queryByRole('dialog')).not.toBeInTheDocument());

		const aliceHigh = await screen.findByRole('group', { name: 'High impact: Alice (alice@example.test)' });
		await fireEvent.click(within(aliceHigh).getByRole('button', { name: 'View as user' }));
		expect(await screen.findByRole('dialog', { name: 'View as user' })).toBeInTheDocument();
		authGeneration.update((n) => n + 1);
		await waitFor(() => expect(screen.queryByRole('dialog')).not.toBeInTheDocument());

		const aliceProfile = await screen.findByRole('group', { name: 'Profile: Alice (alice@example.test)' });
		await fireEvent.click(within(aliceProfile).getByRole('button', { name: 'Aliases' }));
		let dialog = await screen.findByRole('dialog', { name: /^Aliases — / });
		await within(dialog).findByText('alias@example.test');
		await fireEvent.click(within(dialog).getByRole('button', { name: 'Remove' }));
		expect(await screen.findByRole('dialog', { name: 'Remove alias' })).toBeInTheDocument();
		actor.set({ userId: 18, email: 'third-admin@example.test', isAdmin: true, hasMailbox: true });
		await waitFor(() => expect(screen.queryAllByRole('dialog')).toHaveLength(0));

		const aliceAccess = await screen.findByRole('group', { name: 'Access: Alice (alice@example.test)' });
		await fireEvent.click(within(aliceAccess).getByRole('button', { name: 'Password' }));
		expect(await screen.findByRole('dialog', { name: 'Reset password' })).toBeInTheDocument();
		authGeneration.update((n) => n + 1);
		await waitFor(() => expect(screen.queryByRole('dialog')).not.toBeInTheDocument());

		const aliceAccess2 = await screen.findByRole('group', { name: 'Access: Alice (alice@example.test)' });
		await fireEvent.click(within(aliceAccess2).getByRole('button', { name: 'Keys' }));
		dialog = await screen.findByRole('dialog', { name: /^App passwords — / });
		await within(dialog).findByText('Laptop');
		await fireEvent.click(within(dialog).getByRole('button', { name: 'Revoke' }));
		expect(await screen.findByRole('dialog', { name: 'Revoke app password' })).toBeInTheDocument();
		actor.set({ userId: 19, email: 'fourth-admin@example.test', isAdmin: true, hasMailbox: true });
		await waitFor(() => expect(screen.queryAllByRole('dialog')).toHaveLength(0));
		expect(await screen.findByRole('switch', { name: 'Local administrator access for alice@example.test' })).not.toBeChecked();
	});

	it('fails closed when the app-password response is not an array', async () => {
		api.fetch.mockResolvedValue({ ok: true, json: async () => ({ items: [] }) });
		await renderPage();
		const dialog = await openKeys();
		const alert = await within(dialog).findByRole('alert');
		expect(alert).toHaveTextContent('Could not load app passwords.');
		expect(within(dialog).queryByText('No app passwords configured for this user.')).not.toBeInTheDocument();
		expect(within(dialog).queryByRole('table')).not.toBeInTheDocument();
		expect(within(dialog).getByRole('button', { name: 'Retry' })).toBeInTheDocument();
	});

	it('fails closed when the alias response is not an array', async () => {
		api.aliases.mockResolvedValueOnce({ aliases: [] } as never);
		await renderPage();
		const dialog = await openAliases(0);
		const alert = await within(dialog).findByRole('alert');
		expect(alert).toHaveTextContent('Could not load aliases.');
		expect(within(dialog).queryByText('No aliases.')).not.toBeInTheDocument();
		expect(within(dialog).getByPlaceholderText('new@domain.com')).toBeDisabled();
		expect(within(dialog).queryByRole('button', { name: 'Remove' })).not.toBeInTheDocument();
	});

	it('rejects alias-add responses without a positive safe integer id instead of fabricating one', async () => {
		api.aliases.mockResolvedValue([{ id: 9, email: 'alias@example.test', isPrimary: false }]);
		api.addAlias
			.mockResolvedValueOnce({} as never)
			.mockResolvedValueOnce({ id: 0 } as never)
			.mockResolvedValueOnce({ id: -1 } as never)
			.mockResolvedValueOnce({ id: 1.5 } as never)
			.mockResolvedValueOnce({ id: Number.MAX_SAFE_INTEGER + 1 } as never)
			.mockResolvedValueOnce({ id: 101 });
		await renderPage();
		const dialog = await openAliases(0);
		await within(dialog).findByText('alias@example.test');
		const input = within(dialog).getByPlaceholderText('new@domain.com');
		const add = within(dialog).getByRole('button', { name: 'Add' });
		await fireEvent.input(input, { target: { value: ' second@example.test ' } });
		for (let attempt = 0; attempt < 5; attempt += 1) {
			await fireEvent.click(add);
			const alert = await within(dialog).findByRole('alert');
			expect(alert).toHaveTextContent('Could not add the alias.');
			expect(within(dialog).queryByText('second@example.test')).not.toBeInTheDocument();
			expect(input).toHaveValue('second@example.test');
		}
		await fireEvent.click(add);
		expect(await within(dialog).findByText('second@example.test')).toBeInTheDocument();
		expect(within(dialog).queryByRole('alert')).not.toBeInTheDocument();
		expect(api.addAlias).toHaveBeenCalledTimes(6);
	});

	it('blocks closing the app-password list while a revoke is pending', async () => {
		const rows = [{ id: 11, name: 'Laptop', createdAt: '2026-01-01T00:00:00Z', lastUsedAt: null, revokedAt: null }];
		const pending = deferred<{ ok: boolean; json: () => Promise<unknown> }>();
		let deleted = 0;
		api.fetch.mockImplementation(async (url: string, init?: RequestInit) => {
			if (init?.method === 'DELETE') {
				deleted += 1;
				return pending.promise;
			}
			if (url.endsWith('/app-passwords')) return { ok: true, json: async () => rows };
			return { ok: true, json: async () => ({}) };
		});
		await renderPage();
		const dialog = await openKeys();
		await within(dialog).findByText('Laptop');
		await fireEvent.click(within(dialog).getByRole('button', { name: 'Revoke' }));
		const confirm = await screen.findByRole('dialog', { name: 'Revoke app password' });
		await fireEvent.click(within(confirm).getByRole('button', { name: 'Revoke' }));
		expect(deleted).toBe(1);
		const closeButtons = within(dialog).getAllByRole('button', { name: 'Close' });
		expect(closeButtons).toHaveLength(2);
		expect(closeButtons[1]).toBeDisabled();
		await fireEvent.click(closeButtons[1]);
		await fireEvent.click(closeButtons[0]);
		await fireEvent.keyDown(dialog, { key: 'Escape' });
		expect(screen.getByRole('dialog', { name: /^App passwords — / })).toBeInTheDocument();
		expect(screen.getByRole('dialog', { name: 'Revoke app password' })).toBeInTheDocument();

		pending.resolve({ ok: true, json: async () => ({}) });
		await waitFor(() => expect(screen.queryByRole('dialog', { name: 'Revoke app password' })).not.toBeInTheDocument());
		expect(screen.getByRole('dialog', { name: /^App passwords — / })).toBeInTheDocument();
	});

	it('keeps a newer revoke target when an earlier session’s revoke settles late', async () => {
		const aliceDelete = deferred<{ ok: boolean; json: () => Promise<unknown> }>();
		const bobRows = [{ id: 22, name: 'Bob phone', createdAt: '2026-01-01T00:00:00Z', lastUsedAt: null, revokedAt: null }];
		api.fetch.mockImplementation(async (url: string, init?: RequestInit) => {
			if (init?.method === 'DELETE' && url.includes('/admin/users/5/')) return aliceDelete.promise;
			if (url.includes('/admin/users/6/') && url.endsWith('/app-passwords')) {
				return { ok: true, json: async () => bobRows };
			}
			if (url.endsWith('/app-passwords')) {
				return {
					ok: true,
					json: async () => [{ id: 11, name: 'Alice laptop', createdAt: '2026-01-01T00:00:00Z', lastUsedAt: null, revokedAt: null }],
				};
			}
			return { ok: true, json: async () => ({}) };
		});
		await renderPage();
		let dialog = await openKeys(0);
		await within(dialog).findByText('Alice laptop');
		await fireEvent.click(within(dialog).getByRole('button', { name: 'Revoke' }));
		let confirm = await screen.findByRole('dialog', { name: 'Revoke app password' });
		await fireEvent.click(within(confirm).getByRole('button', { name: 'Revoke' }));
		authGeneration.update((n) => n + 1);
		await waitFor(() => expect(screen.queryAllByRole('dialog')).toHaveLength(0));

		dialog = await openKeys(1);
		await within(dialog).findByText('Bob phone');
		await fireEvent.click(within(dialog).getByRole('button', { name: 'Revoke' }));
		confirm = await screen.findByRole('dialog', { name: 'Revoke app password' });
		expect(confirm).toHaveTextContent('Bob phone');
		aliceDelete.resolve({ ok: true, json: async () => ({}) });
		await flushPromises();
		expect(screen.getByRole('dialog', { name: 'Revoke app password' })).toHaveTextContent('Bob phone');
		expect(within(confirm).getByRole('button', { name: 'Revoke' })).toBeEnabled();
	});

	it('does not let a stale session finally release a newer session busy lock', async () => {
		const aliceImpersonate = deferred<void>();
		const bobImpersonate = deferred<void>();
		auth.impersonateUser
			.mockReturnValueOnce(aliceImpersonate.promise)
			.mockReturnValueOnce(bobImpersonate.promise);
		await renderPage();
		const aliceHigh = screen.getByRole('group', { name: 'High impact: Alice (alice@example.test)' });
		await fireEvent.click(within(aliceHigh).getByRole('button', { name: 'View as user' }));
		let dialog = await screen.findByRole('dialog', { name: 'View as user' });
		await fireEvent.click(within(dialog).getByRole('button', { name: 'Start viewing as user' }));
		expect(auth.impersonateUser).toHaveBeenCalledTimes(1);

		authGeneration.update((n) => n + 1);
		await waitFor(() => expect(screen.queryByRole('dialog')).not.toBeInTheDocument());

		const bobHigh = screen.getByRole('group', { name: 'High impact: Bob (bob@example.test)' });
		await fireEvent.click(within(bobHigh).getByRole('button', { name: 'View as user' }));
		dialog = await screen.findByRole('dialog', { name: 'View as user' });
		const bobConfirm = within(dialog).getByRole('button', { name: 'Start viewing as user' });
		await fireEvent.click(bobConfirm);
		expect(auth.impersonateUser).toHaveBeenCalledTimes(2);
		expect(bobConfirm).toBeDisabled();

		aliceImpersonate.reject(new Error('stale session impersonation failed'));
		await flushPromises();
		expect(bobConfirm).toBeDisabled();
		expect(dialog).toHaveTextContent('bob@example.test');
		expect(within(dialog).queryByRole('alert')).not.toBeInTheDocument();

		bobImpersonate.resolve();
		await waitFor(() => expect(goto).toHaveBeenCalledWith('/inbox'));
	});

	it('shows a non-empty fallback when password reset fails without a message', async () => {
		api.resetPassword.mockRejectedValueOnce(new Error('   '));
		await renderPage();
		const aliceAccess = screen.getByRole('group', { name: 'Access: Alice (alice@example.test)' });
		await fireEvent.click(within(aliceAccess).getByRole('button', { name: 'Password' }));
		const dialog = await screen.findByRole('dialog', { name: 'Reset password' });
		await fireEvent.input(within(dialog).getByLabelText('New password'), { target: { value: 'new secure password' } });
		await fireEvent.click(within(dialog).getByRole('button', { name: 'Reset' }));
		const alert = await within(dialog).findByRole('alert');
		expect(alert).toHaveTextContent('Could not reset the password.');
		expect(alert).toHaveTextContent(/No changes were made/);
	});

	it('retires the creation draft and pending write when the operator changes', async () => {
		const pending = deferred<void>();
		api.create.mockReturnValueOnce(pending.promise);
		await renderPage();
		await fireEvent.click(screen.getByRole('button', { name: 'Add user' }));
		const first = within(screen.getByRole('dialog'));
		await fireEvent.input(first.getByLabelText(/Email/), { target: { value: 'first@example.test' } });
		await fireEvent.input(first.getByLabelText('Display name'), { target: { value: 'First' } });
		await fireEvent.input(first.getByLabelText('Password'), { target: { value: 'x'.repeat(12) } });
		await fireEvent.click(first.getByLabelText('Local admin'));
		const create = first.getByRole('button', { name: 'Create' });
		await fireEvent.click(create);
		expect(create).toBeDisabled();
		await fireEvent.click(create);
		expect(api.create).toHaveBeenCalledTimes(1);

		actor.set({ userId: 17, email: 'next@example.test', isAdmin: true, hasMailbox: true });
		await flushPromises();
		expect(screen.queryByRole('dialog')).not.toBeInTheDocument();
		await fireEvent.click(screen.getByRole('button', { name: 'Add user' }));
		const next = within(screen.getByRole('dialog'));
		expect(next.getByLabelText(/Email/)).toHaveValue('');
		expect(next.getByLabelText('Display name')).toHaveValue('');
		expect(next.getByLabelText('Password')).toHaveValue('');
		expect(next.getByLabelText('Local admin')).not.toBeChecked();
		await fireEvent.input(next.getByLabelText('Display name'), { target: { value: 'Second' } });
		const reads = api.list.mock.calls.length;
		pending.resolve();
		await flushPromises();
		expect(screen.getByLabelText('Display name')).toHaveValue('Second');
		expect(next.getByRole('button', { name: 'Create' })).toBeEnabled();
		expect(api.list).toHaveBeenCalledTimes(reads);
	});

	it('discards pending CSV receipts and refreshes across logins', async () => {
		const pending = deferred<{ created: number; failed: { row: number; email: string; error: string }[] }>();
		api.importCSV.mockReturnValueOnce(pending.promise);
		await renderPage();
		await fireEvent.click(screen.getByRole('button', { name: 'Import CSV' }));
		const file = new File(['email'], 'users.csv', { type: 'text/csv' });
		await fireEvent.change(screen.getByLabelText('CSV file'), { target: { files: [file] } });
		const submit = screen.getByRole('button', { name: 'Import' });
		await fireEvent.click(submit);
		expect(submit).toBeDisabled();
		await fireEvent.click(submit);
		expect(api.importCSV).toHaveBeenCalledTimes(1);

		authGeneration.update(n => n + 1);
		await flushPromises();
		await fireEvent.click(screen.getByRole('button', { name: 'Import CSV' }));
		const reads = api.list.mock.calls.length;
		pending.resolve({ created: 1, failed: [{ row: 2, email: 'old@example.test', error: 'duplicate' }] });
		await flushPromises();
		expect(screen.queryByText(/old@example.test/)).not.toBeInTheDocument();
		expect(screen.queryByText('Created: 1')).not.toBeInTheDocument();
		expect(screen.getByLabelText('CSV file')).toBeEnabled();
		expect(api.list).toHaveBeenCalledTimes(reads);
	});

	it('does not show an account status rejection from a previous login', async () => {
		const pending = deferred<void>();
		api.update.mockReturnValueOnce(pending.promise);
		await renderPage();
		await fireEvent.click(screen.getByRole('switch', { name: 'Account enabled for alice@example.test' }));
		expect(api.update).toHaveBeenCalledWith(5, { enabled: false });
		authGeneration.update(n => n + 1);
		await waitFor(() => expect(api.list).toHaveBeenCalledTimes(2));
		pending.reject(new Error('Previous account update rejected'));
		await flushPromises();
		expect(screen.queryByText('Previous account update rejected')).not.toBeInTheDocument();
	});

	it('ignores a stale user-list response after an auth-generation change', async () => {
		const staleList = deferred<TestUser[]>();
		let listCalls = 0;
		api.list.mockImplementation(() => {
			listCalls += 1;
			if (listCalls === 2) return staleList.promise;
			if (listCalls >= 3) return Promise.resolve([cloneUser(bob)]);
			return Promise.resolve(defaultUsers());
		});
		await renderPage();
		const aliceHigh = screen.getByRole('group', { name: 'High impact: Alice (alice@example.test)' });
		await fireEvent.click(within(aliceHigh).getByRole('button', { name: 'View as user' }));
		expect(await screen.findByRole('dialog', { name: 'View as user' })).toBeInTheDocument();

		const filter = screen.getByPlaceholderText('Filter by name, email, role…');
		await fireEvent.input(filter, { target: { value: 'old' } });
		await fireEvent.keyDown(filter, { key: 'Enter' });
		await waitFor(() => expect(api.list).toHaveBeenCalledTimes(2));

		authGeneration.update((n) => n + 1);
		await waitFor(() => expect(screen.queryByRole('dialog')).not.toBeInTheDocument());
		await waitFor(() => expect(api.list).toHaveBeenCalledTimes(3));
		expect(api.list).toHaveBeenLastCalledWith(undefined);
		expect(filter).toHaveValue('');
		await fireEvent.keyDown(filter, { key: 'Enter' });
		await waitFor(() => expect(api.list).toHaveBeenCalledTimes(4));
		await waitFor(() => expect(screen.getByText('Bob')).toBeInTheDocument());

		staleList.resolve([{ ...cloneUser(alice), id: 44, email: 'stale@example.test', displayName: 'Stale User' }]);
		await flushPromises();
		expect(screen.queryByText('Stale User')).not.toBeInTheDocument();
		expect(screen.getByText('Bob')).toBeInTheDocument();
	});

	it('ignores a stale mailbox lifecycle preview after another target is opened', async () => {
		const alicePreview = deferred<{
			state: {
				mailboxId: string; binding: 'bound'; access: 'active'; delivery: 'accepting';
				boundUserId: null; generation: string; retainedAt: null; retentionUntil: null; reason: null;
			};
			addresses: string[]; messageCount: number; blobCount: number; blockers: never[]; previewDigest: string;
		}>();
		const previewFor = (mailboxId: string, messageCount: number) => ({
			state: {
				mailboxId, binding: 'bound' as const, access: 'active' as const, delivery: 'accepting' as const,
				boundUserId: null, generation: '1', retainedAt: null, retentionUntil: null, reason: null,
			},
			addresses: [], messageCount, blobCount: 0, blockers: [], previewDigest: 'a'.repeat(64),
		});
		api.lifecyclePreview.mockImplementation((mailboxId: string | number) =>
			Number(mailboxId) === 50 ? alicePreview.promise : Promise.resolve(previewFor(String(mailboxId), 60))
		);
		await renderPage();
		const lifecycleButtons = screen.getAllByRole('button', { name: 'Mailbox lifecycle' });
		await fireEvent.click(lifecycleButtons[0]);
		await fireEvent.click(lifecycleButtons[1]);
		const dialog = await screen.findByRole('dialog', { name: /Mailbox lifecycle — bob@example\.test/ });
		expect(dialog).toHaveTextContent('60');

		alicePreview.resolve(previewFor('50', 50));
		await flushPromises();
		expect(screen.getByRole('dialog', { name: /Mailbox lifecycle — bob@example\.test/ })).toBeInTheDocument();
		expect(dialog).toHaveTextContent('60');
		expect(dialog).not.toHaveTextContent('50');
	});
});
