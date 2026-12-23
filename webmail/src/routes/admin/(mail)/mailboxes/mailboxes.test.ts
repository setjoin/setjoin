import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { fireEvent, screen, waitFor, within } from '@testing-library/svelte/svelte5';
import { renderAsUser, resetStores } from '$lib/test-utils';
import { jmapSession, sessionResolved } from '$lib/stores/session';
import { authGeneration } from '$lib/stores/auth';
import { tick } from 'svelte';

const api = vi.hoisted(() => ({
	list: vi.fn(), create: vi.fn(), update: vi.fn(), remove: vi.fn(),
	folders: vi.fn(), createFolder: vi.fn(), deleteFolder: vi.fn(),
	importMailbox: vi.fn(), exportMailbox: vi.fn(), users: vi.fn()
}));

vi.mock('$lib/admin/client', () => ({
	adminMailboxList: api.list,
	adminMailboxCreate: api.create,
	adminMailboxUpdate: api.update,
	adminMailboxDelete: api.remove,
	adminMailboxFolders: api.folders,
	adminMailboxCreateFolder: api.createFolder,
	adminMailboxDeleteFolder: api.deleteFolder,
	adminMailboxImport: api.importMailbox,
	adminMailboxExport: api.exportMailbox,
	adminUserList: api.users
}));

const downloadBlob = vi.hoisted(() => vi.fn());
vi.mock('$lib/utils/downloadBlob', () => ({ downloadBlob }));

import Page from './+page.svelte';

const guarded = expect.objectContaining({ signal: expect.any(AbortSignal), stillCurrent: expect.any(Function) });
const mailbox = {
	id: 7, userId: 3, userEmail: 'alice@example.test', displayName: 'Primary', type: 'personal',
	email: 'alice@example.test', domainName: 'example.test', createdAt: '2026-01-01T00:00:00Z',
	quotaBytes: 1024, usedBytes: 512, enabled: true, isPrimary: true,
	deletedPurgeDays: 30, spamPurgeDays: 14, litigationHold: false
};

function grantPermissions(permissions = ['domains.read', 'users.create', 'users.read', 'mail.export']) {
	jmapSession.update((current) => {
		if (!current) throw new Error('Expected a mounted member session');
		return { ...current, capabilities: { ...current.capabilities,
			'urn:setjoin:params:jmap:mail': { admin: { consoles: ['mail'], permissions: permissions } }
		} };
	});
}

async function renderPage() {
	const rendered = await renderAsUser(Page, {}, { isAdmin: true });
	grantPermissions();
	await waitFor(() => expect(screen.queryByText('Loading…')).not.toBeInTheDocument());
	await waitFor(() => expect(screen.getByRole('button', { name: 'New mailbox' })).toBeEnabled());
	return rendered;
}

describe('admin mailboxes workflows', () => {
	beforeEach(() => {
		resetStores();
		sessionResolved.set(true);
		vi.clearAllMocks();
		api.list.mockResolvedValue([mailbox]);
		api.users.mockResolvedValue([{ id: 3, email: 'alice@example.test', displayName: 'Alice' }]);
		api.folders.mockResolvedValue([{ id: 12, mailboxId: 7, name: 'Projects', path: 'Projects', role: '', totalCount: 4, unreadCount: 1 }]);
		api.create.mockResolvedValue({ id: 77 });
		api.update.mockResolvedValue({});
		api.remove.mockResolvedValue({});
		api.createFolder.mockResolvedValue({ id: 13 });
		api.deleteFolder.mockResolvedValue({});
		api.importMailbox.mockResolvedValue({ imported: 1, failed: [{ file: 'bad.eml', error: 'invalid' }] });
		api.exportMailbox.mockResolvedValue(new Blob(['mail'], { type: 'application/mbox' }));
	});

	afterEach(() => { resetStores(); sessionResolved.set(false); });

	// AUTH_CONSOLE on GET /admin/users differs from the mailbox read and export grants.
	it('keeps the owner directory private for a viewer who only exports mail', async () => {
		await renderAsUser(Page, {}, { isAdmin: true });
		grantPermissions(['domains.read', 'mail.export']);
		expect(await screen.findByRole('button', { name: 'Export' })).toBeEnabled();
		expect(api.users).not.toHaveBeenCalled();
		expect(screen.getByRole('button', { name: 'New mailbox' })).toBeDisabled();
		expect(screen.getByRole('button', { name: 'Import' })).toBeDisabled();
	});

	it('does not read mailboxes from console visibility alone', async () => {
		await renderAsUser(Page, {}, { isAdmin: true });
		grantPermissions(['exchange.assessment.read']);
		await tick();
		expect(api.list).not.toHaveBeenCalled();
		expect(api.users).not.toHaveBeenCalled();
		expect(screen.queryByText(mailbox.email)).not.toBeInTheDocument();
	});

	it('keeps an owner lookup denial local to the creation picker', async () => {
		api.users.mockRejectedValueOnce(Object.assign(new Error('hidden failure'), { status: 403 }));
		await renderAsUser(Page, {}, { isAdmin: true });
		grantPermissions();
		expect(await screen.findByRole('button', { name: 'Export' })).toBeEnabled();
		expect(screen.getByRole('button', { name: 'New mailbox' })).toBeDisabled();
		expect(screen.getByRole('button', { name: 'Import' })).toBeEnabled();
		expect(screen.queryByText('hidden failure')).toBeNull();
	});

	it('retires delayed folder reads even when the same mailbox is reopened after an actor change', async () => {
		const pending = Promise.withResolvers<unknown[]>();
		api.folders.mockReturnValueOnce(pending.promise).mockResolvedValueOnce([]);
		await renderPage();
		await fireEvent.click(screen.getByRole('button', { name: 'Folders' }));
		await waitFor(() => expect(api.folders).toHaveBeenCalledTimes(1));
		authGeneration.update((value) => value + 1);
		await waitFor(() => expect(screen.queryByRole('dialog')).toBeNull());
		await fireEvent.click(await screen.findByRole('button', { name: 'Folders' }));
		await waitFor(() => expect(api.folders).toHaveBeenCalledTimes(2));
		pending.resolve([{ id: 44, mailboxId: 7, role: '', name: 'Old', path: 'Old path', totalCount: 1, unreadCount: 0 }]);
		await pending.promise;
		await tick();
		expect(screen.queryByText('Old path')).toBeNull();
	});

	it('retries only the second mailbox after a late folder list and a failed replacement read', async () => {
		const stale = Promise.withResolvers<unknown[]>();
		const second = { ...mailbox, id: 8, email: 'shared@example.test' };
		const folder = { id: 14, mailboxId: 8, role: 'sent', name: 'Nested', path: 'Projects/Work/Nested', totalCount: 2, unreadCount: 1 };
		api.list.mockResolvedValue([mailbox, second]);
		api.folders.mockReturnValueOnce(stale.promise)
			.mockRejectedValueOnce(new Error('upstream error')).mockResolvedValueOnce([folder]);
		await renderPage();
		const actions = screen.getAllByRole('button', { name: 'Folders' });
		await fireEvent.click(actions[0]);
		await waitFor(() => expect(api.folders).toHaveBeenCalledTimes(1));
		await fireEvent.click(within(screen.getByRole('dialog')).getAllByRole('button', { name: 'Close' }).at(-1)!);
		await fireEvent.click(actions[1]);
		const dialog = within(await screen.findByRole('dialog'));
		expect(await dialog.findByRole('alert')).not.toHaveTextContent('upstream error');
		stale.resolve([{ ...folder, mailboxId: 7, path: 'Other folder' }]);
		await stale.promise;
		await tick();
		expect(dialog.queryByText('Other folder')).toBeNull();
		await fireEvent.click(dialog.getByRole('button', { name: 'Retry' }));
		expect(await dialog.findByText(folder.path)).toBeVisible();
		expect(api.folders.mock.calls.map(([id]) => id)).toEqual([7, 8, 8]);
		await fireEvent.click(dialog.getByRole('button', { name: /Delete.*Nested/ }));
		const confirm = screen.getAllByRole('dialog').at(-1)!;
		expect(confirm).toHaveTextContent(folder.path);
		expect(confirm).toHaveTextContent(second.email);
		expect(confirm).toHaveTextContent(/subfolders/i);
		expect(confirm).toHaveTextContent(/messages/i);
		await fireEvent.click(within(confirm).getByRole('button', { name: 'Cancel' }));
		expect(api.deleteFolder).not.toHaveBeenCalled();
		expect(dialog.getByText(folder.path)).toBeVisible();
	});

	it('searches, creates, and edits a mailbox with bounded values', async () => {
		await renderPage();
		expect(screen.getByText('alice@example.test')).toBeInTheDocument();

		const search = screen.getByPlaceholderText('Search mailboxes…');
		await fireEvent.input(search, { target: { value: 'alice' } });
		await fireEvent.keyDown(search, { key: 'Enter' });
		await waitFor(() => expect(api.list).toHaveBeenLastCalledWith('alice', undefined, guarded));

		await fireEvent.click(screen.getByRole('button', { name: 'New mailbox' }));
		await fireEvent.change(screen.getByLabelText('User'), { target: { value: '3' } });
		await fireEvent.input(screen.getByLabelText('Name'), { target: { value: ' Project ' } });
		await fireEvent.input(screen.getByLabelText('Email address'), { target: { value: 'project@example.test' } });
		await fireEvent.input(screen.getByLabelText('Quota (bytes)'), { target: { value: '2048' } });
		await fireEvent.click(screen.getByRole('button', { name: 'Create' }));
		await waitFor(() => expect(api.create).toHaveBeenCalledWith({
			userId: 3, displayName: 'Project', email: 'project@example.test', type: 'personal', quotaBytes: 2048
		}, guarded));

		await fireEvent.click(screen.getByRole('button', { name: 'Edit' }));
		const names = screen.getAllByLabelText('Name');
		await fireEvent.input(names.at(-1)!, { target: { value: 'Renamed' } });
		await fireEvent.click(screen.getByRole('button', { name: 'Save' }));
		await waitFor(() => expect(api.update).toHaveBeenCalledWith(7, {
			displayName: 'Renamed', deletedPurgeDays: 30, spamPurgeDays: 14
		}, guarded));
	});

	it('manages folders and requires confirmation before deletion', async () => {
		await renderPage();
		await fireEvent.click(screen.getByRole('button', { name: 'Folders' }));
		await waitFor(() => expect(screen.getByText('Projects')).toBeInTheDocument());
		await fireEvent.input(screen.getByPlaceholderText('New folder name'), { target: { value: ' Finance ' } });
		await fireEvent.click(screen.getByRole('button', { name: 'Add folder' }));
		await waitFor(() => expect(api.createFolder).toHaveBeenCalledWith(7, { name: 'Finance' }, guarded));
		const remove = await screen.findByRole('button', { name: /Delete.*Projects/ });
		await waitFor(() => expect(remove).toBeEnabled());
		await fireEvent.click(remove);
		const dialog = screen.getAllByRole('dialog').at(-1)!;
		expect(dialog).toHaveTextContent('Projects');
		expect(api.deleteFolder).not.toHaveBeenCalled();
		await fireEvent.click(within(dialog).getByRole('button', { name: 'Delete folder' }));
		await waitFor(() => expect(api.deleteFolder).toHaveBeenCalledWith(7, 12, guarded));
		await waitFor(() => expect(screen.getAllByRole('dialog')).toHaveLength(1));
		await fireEvent.click(screen.getAllByRole('button', { name: 'Close' }).at(-1)!);

		await fireEvent.click(screen.getByRole('button', { name: 'Delete' }));
		expect(screen.getByText(/All messages will be lost/)).toBeInTheDocument();
		await fireEvent.click(screen.getAllByRole('button', { name: 'Delete' }).at(-1)!);
		await waitFor(() => expect(api.remove).toHaveBeenCalledWith(7, guarded));
	});

	it('imports with per-file evidence and exports the selected format', async () => {
		const { container } = await renderPage();
		await fireEvent.click(screen.getByRole('button', { name: 'Import' }));
		await fireEvent.change(screen.getByLabelText('Mailbox'), { target: { value: '7' } });
		const file = new File(['message'], 'mail.eml', { type: 'message/rfc822' });
		const picker = container.querySelector('input[type="file"]') as HTMLInputElement;
		Object.defineProperty(picker, 'files', { configurable: true, value: [file] });
		await fireEvent.change(picker);
		await fireEvent.click(screen.getAllByRole('button', { name: 'Import' }).at(-1)!);
		await waitFor(() => expect(screen.getByText('Imported: 1')).toBeInTheDocument());
		expect(screen.getByRole('dialog')).toHaveTextContent('bad.eml');
		expect(screen.getByRole('dialog')).not.toHaveTextContent('invalid');
		expect(screen.getByRole('dialog')).toHaveTextContent('Failed: 1');
		await fireEvent.click(screen.getAllByRole('button', { name: 'Close' }).at(-1)!);

		await fireEvent.click(screen.getByRole('button', { name: 'Export' }));
		await fireEvent.change(screen.getByLabelText('Mailbox'), { target: { value: '7' } });
		await fireEvent.change(screen.getByLabelText('Format'), { target: { value: 'mbox' } });
		await fireEvent.click(screen.getAllByRole('button', { name: 'Export' }).at(-1)!);
		await waitFor(() => expect(api.exportMailbox).toHaveBeenCalledWith(7, 'mbox', undefined, guarded));
		expect(downloadBlob).toHaveBeenCalledWith(expect.any(Blob), 'export-7.mbox');
	});

	it('surfaces mailbox and user-loading failures without opening unsafe flows', async () => {
		api.list.mockRejectedValueOnce(new Error('mailbox unavailable'));
		api.users.mockRejectedValueOnce(new Error('directory unavailable'));
		await renderAsUser(Page, {}, { isAdmin: true });
		grantPermissions();
		expect(await screen.findByText('Failed to load mailboxes.')).toBeVisible();
		expect(await screen.findByText('Failed to load users.')).toBeVisible();
		expect(screen.queryByText(/mailbox unavailable|directory unavailable/)).toBeNull();
		expect(screen.queryByText(/No mailboxes found/)).toBeNull();
		expect(screen.getByRole('button', { name: 'New mailbox' })).toBeDisabled();
	});
	const projectFolder = { id: 12, mailboxId: 7, name: 'Projects', path: 'Projects', role: '', totalCount: 4, unreadCount: 1 };

	it('refuses a duplicate Enter create and preserves the folder input after a 400', async () => {
		const pending = Promise.withResolvers<{ id: number }>();
		api.createFolder.mockReturnValueOnce(pending.promise);
		await renderPage();
		await fireEvent.click(screen.getByRole('button', { name: 'Folders' }));
		const dialog = within(await screen.findByRole('dialog'));
		expect(await dialog.findByText('Projects')).toBeVisible();
		const input = dialog.getByPlaceholderText('New folder name');
		await fireEvent.input(input, { target: { value: ' Finance ' } });
		await fireEvent.keyDown(input, { key: 'Enter' });
		await fireEvent.keyDown(input, { key: 'Enter' });
		expect(api.createFolder).toHaveBeenCalledTimes(1);
		expect(api.createFolder).toHaveBeenCalledWith(7, { name: 'Finance' }, guarded);
		pending.reject(Object.assign(new Error('invalid folder name'), { status: 400 }));
		expect(await dialog.findByRole('alert')).toBeVisible();
		expect(dialog.queryByText('invalid folder name')).toBeNull();
		expect(input).toHaveValue(' Finance ');
		await waitFor(() => expect(dialog.getByRole('button', { name: 'Add folder' })).toBeEnabled());
	});

	it('stops a deletion when write permission is lost during the preflight read', async () => {
		const preflight = Promise.withResolvers<unknown[]>();
		await renderPage();
		await fireEvent.click(screen.getByRole('button', { name: 'Folders' }));
		const dialog = within(await screen.findByRole('dialog'));
		const remove = await dialog.findByRole('button', { name: /Delete.*Projects/ });
		await waitFor(() => expect(remove).toBeEnabled());
		api.folders.mockReturnValueOnce(preflight.promise);
		await fireEvent.click(remove);
		const confirm = screen.getAllByRole('dialog').at(-1)!;
		await fireEvent.click(within(confirm).getByRole('button', { name: 'Delete folder' }));
		await waitFor(() => expect(api.folders).toHaveBeenCalledTimes(2));
		grantPermissions(['domains.read', 'users.read', 'mail.export']);
		await tick();
		preflight.resolve([projectFolder]);
		await preflight.promise;
		await waitFor(() => expect(screen.queryByRole('dialog')).toBeNull());
		expect(api.deleteFolder).not.toHaveBeenCalled();
		expect(screen.queryByText('Projects')).toBeNull();
	});

	it('cancels deletion when the folder path changes before confirmation', async () => {
		await renderPage();
		await fireEvent.click(screen.getByRole('button', { name: 'Folders' }));
		const dialog = within(await screen.findByRole('dialog'));
		const remove = await dialog.findByRole('button', { name: /Delete.*Projects/ });
		await waitFor(() => expect(remove).toBeEnabled());
		await fireEvent.click(remove);
		const confirm = screen.getAllByRole('dialog').at(-1)!;
		api.folders.mockResolvedValueOnce([{ ...projectFolder, path: 'Projects/Renamed' }]);
		await fireEvent.click(within(confirm).getByRole('button', { name: 'Delete folder' }));
		await waitFor(() => expect(screen.getAllByRole('dialog')).toHaveLength(1));
		expect(api.deleteFolder).not.toHaveBeenCalled();
		expect(await dialog.findByText('Projects/Renamed')).toBeVisible();
		expect(dialog.getByRole('status')).toBeVisible();
	});

	it('bounds a rejected delete followed by a failed folder list and clears old rows', async () => {
		api.folders.mockResolvedValueOnce([projectFolder]).mockResolvedValueOnce([projectFolder])
			.mockRejectedValueOnce(new Error('folder list down'));
		api.deleteFolder.mockRejectedValueOnce(new Error('delete failed'));
		await renderPage();
		await fireEvent.click(screen.getByRole('button', { name: 'Folders' }));
		const dialog = within(await screen.findByRole('dialog'));
		const remove = await dialog.findByRole('button', { name: /Delete.*Projects/ });
		await waitFor(() => expect(remove).toBeEnabled());
		await fireEvent.click(remove);
		const confirm = screen.getAllByRole('dialog').at(-1)!;
		await fireEvent.click(within(confirm).getByRole('button', { name: 'Delete folder' }));
		await waitFor(() => expect(api.deleteFolder).toHaveBeenCalledWith(7, 12, guarded));
		expect(await dialog.findByRole('alert')).toBeVisible();
		expect(dialog.getByRole('status')).toBeVisible();
		expect(dialog.queryByText('Projects')).toBeNull();
		expect(dialog.queryByText(/delete failed|folder list down/)).toBeNull();
		await waitFor(() => expect(dialog.getByRole('button', { name: 'Retry' })).toBeEnabled());
	});

	it('retries the owner directory and re-enables mailbox creation', async () => {
		api.users.mockRejectedValueOnce(new Error('users unavailable'))
			.mockResolvedValueOnce([{ id: 3, email: 'sample@example.test', displayName: 'Alice' }]);
		await renderAsUser(Page, {}, { isAdmin: true });
		grantPermissions();
		expect(await screen.findByText('Failed to load users.')).toBeVisible();
		expect(screen.queryByText('users unavailable')).toBeNull();
		expect(screen.getByRole('button', { name: 'New mailbox' })).toBeDisabled();
		const retry = screen.getByRole('button', { name: 'Reload users' });
		await waitFor(() => expect(retry).toBeEnabled());
		await fireEvent.click(retry);
		await waitFor(() => expect(api.users).toHaveBeenCalledTimes(2));
		await waitFor(() => expect(screen.getByRole('button', { name: 'New mailbox' })).toBeEnabled());
		expect(screen.queryByText('Failed to load users.')).toBeNull();
		expect(api.users).toHaveBeenLastCalledWith(undefined, 50, 0, guarded);
	});

	it('closes the folder context when the current actor receives a folder 403', async () => {
		await renderPage();
		api.folders.mockRejectedValueOnce(Object.assign(new Error('forbidden folders'), { status: 403 }));
		await fireEvent.click(screen.getByRole('button', { name: 'Folders' }));
		await waitFor(() => expect(screen.queryByRole('dialog')).toBeNull());
		expect(screen.queryByText('forbidden folders')).toBeNull();
		expect(api.folders).toHaveBeenCalledWith(7, guarded);
	});

	it('reloads folders on a second view after the first read fails', async () => {
		api.folders.mockRejectedValueOnce(new Error('folder list down'))
			.mockResolvedValueOnce([{ ...projectFolder, id: 15, name: 'Archive', path: 'Archive', totalCount: 1, unreadCount: 0 }]);
		await renderPage();
		await fireEvent.click(screen.getByRole('button', { name: 'Folders' }));
		let dialog = within(await screen.findByRole('dialog'));
		expect(await dialog.findByRole('alert')).toBeVisible();
		expect(dialog.queryByText('folder list down')).toBeNull();
		await fireEvent.click(dialog.getAllByRole('button', { name: 'Close' }).at(-1)!);
		await waitFor(() => expect(screen.queryByRole('dialog')).toBeNull());
		await fireEvent.click(screen.getByRole('button', { name: 'Folders' }));
		dialog = within(await screen.findByRole('dialog'));
		expect(await dialog.findByText('Archive')).toBeVisible();
		expect(dialog.queryByRole('alert')).toBeNull();
		expect(api.folders.mock.calls.map(([id]) => id)).toEqual([7, 7]);
	});

	it('invalidates a stale mailbox lookup when a newer search resolves', async () => {
		const stale = Promise.withResolvers<unknown[]>();
		const older = { ...mailbox, id: 21, userId: 4, userEmail: 'older@example.test', email: 'older@example.test', displayName: 'Older' };
		const newer = { ...mailbox, id: 22, userId: 5, userEmail: 'newer@example.test', email: 'newer@example.test', displayName: 'Newer' };
		await renderPage();
		api.list.mockReturnValueOnce(stale.promise).mockResolvedValueOnce([newer]);
		const search = screen.getByPlaceholderText('Search mailboxes…');
		await fireEvent.input(search, { target: { value: 'older' } });
		await fireEvent.keyDown(search, { key: 'Enter' });
		await waitFor(() => expect(api.list).toHaveBeenCalledTimes(2));
		await fireEvent.input(search, { target: { value: 'newer' } });
		await fireEvent.keyDown(search, { key: 'Enter' });
		await waitFor(() => expect(api.list).toHaveBeenCalledTimes(3));
		expect(await screen.findByText(newer.email)).toBeVisible();
		stale.resolve([older]);
		await stale.promise;
		await tick();
		expect(screen.queryByText(older.email)).toBeNull();
		expect(screen.getByText(newer.email)).toBeVisible();
		expect(screen.queryByText(mailbox.email)).toBeNull();
	});
});
