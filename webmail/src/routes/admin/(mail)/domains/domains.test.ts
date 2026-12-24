import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { fireEvent, screen, waitFor, within } from '@testing-library/svelte/svelte5';
import { readFileSync } from 'node:fs';
import { renderAsUser, resetStores, mockSessionLoad } from '$lib/test-utils';
import { jmapSession } from '$lib/stores/session';

const api = vi.hoisted(() => ({
	list: vi.fn(), create: vi.fn(), update: vi.fn(), remove: vi.fn(),
}));
vi.mock('$lib/admin/client', () => ({
	adminDomainList: api.list,
	adminDomainCreate: api.create,
	adminDomainUpdate: api.update,
	adminDomainDelete: api.remove,
}));
import Page from './+page.svelte';

const domain = {
	id: 7, name: 'example.test', isLocal: true, isPrimary: true,
	dmarcPolicy: 'reject', mtaStsPolicy: 'enforce', maxMessageBytes: 10485760,
};

function allowWrite(permissions = ['domains.write']) {
	jmapSession.set({
		accounts: { a1: { name: 'admin@example.test', isPrimary: true } },
		primaryAccounts: { 'urn:ietf:params:jmap:mail': 'a1' },
		capabilities: { 'urn:ietf:params:jmap:core': {}, 'urn:setjoin:params:jmap:mail': { admin: { consoles: ['mail'], permissions } } },
	} as never);
}

function currentDialog() {
	return screen.getByRole('dialog');
}

function typedError(message: string, status: number) {
	return Object.assign(new Error(message), { status });
}

function deferred<T>() {
	let resolve!: (value: T) => void;
	let reject!: (reason: unknown) => void;
	const promise = new Promise<T>((res, rej) => { resolve = res; reject = rej; });
	return { promise, resolve, reject };
}

describe('admin domains workflows', () => {
	beforeEach(() => {
		vi.clearAllMocks(); resetStores(); mockSessionLoad();
		api.list.mockResolvedValue([domain]); api.create.mockResolvedValue({ id: 11 });
		api.update.mockResolvedValue(undefined); api.remove.mockResolvedValue(undefined);
	});
	afterEach(() => { vi.unstubAllGlobals(); jmapSession.set(null); });

	it('renders exact persisted policies and creates a validated domain from the current form', async () => {
		await renderAsUser(Page, {}, { isAdmin: true }); allowWrite();
		await waitFor(() => expect(screen.getByText('example.test')).toBeInTheDocument());
		expect(screen.getByText('Local')).toBeInTheDocument();
		expect(screen.getByText('reject')).toBeInTheDocument();
		expect(screen.getByText('10,485,760 bytes (10 MiB)')).toBeInTheDocument();
		await fireEvent.click(screen.getByRole('button', { name: 'Add domain' }));
		const dialog = currentDialog();
		await fireEvent.click(within(dialog).getByRole('button', { name: 'Save' }));
		const name = within(dialog).getByLabelText('Domain name');
		expect(name).toHaveAttribute('aria-invalid', 'true');
		expect(name).toHaveAttribute('aria-describedby');
		const errorId = name.getAttribute('aria-describedby')!.split(' ').at(-1)!;
		expect(document.getElementById(errorId)).toHaveTextContent('Domain name is required.');
		expect(api.create).not.toHaveBeenCalled();
		await fireEvent.input(name, { target: { value: ' new.test ' } });
		expect(name).not.toHaveAttribute('aria-invalid');
		await fireEvent.change(within(dialog).getByLabelText('DMARC policy'), { target: { value: 'quarantine' } });
		await fireEvent.change(within(dialog).getByLabelText('MTA-STS'), { target: { value: 'testing' } });
		await fireEvent.input(within(dialog).getByLabelText('Max size (bytes)'), { target: { value: '2048' } });
		await fireEvent.click(within(dialog).getByRole('button', { name: 'Save' }));
		await waitFor(() => expect(api.create).toHaveBeenCalledWith(expect.objectContaining({
			name: 'new.test', isLocal: true, isPrimary: false,
			dmarcPolicy: 'quarantine', mtaStsPolicy: 'testing', maxMessageBytes: 2048,
		})));
		await waitFor(() => expect(screen.queryByRole('dialog')).not.toBeInTheDocument());
	});

	it('explains malformed and duplicate names on the field itself and keeps the draft editable', async () => {
		await renderAsUser(Page, {}, { isAdmin: true }); allowWrite();
		await waitFor(() => expect(screen.getByText('example.test')).toBeInTheDocument());
		await fireEvent.click(screen.getByRole('button', { name: 'Add domain' }));
		const dialog = currentDialog();
		const name = within(dialog).getByLabelText('Domain name');
		await fireEvent.input(name, { target: { value: 'bad name' } });
		await fireEvent.click(within(dialog).getByRole('button', { name: 'Save' }));
		expect(within(dialog).getByText('Enter a valid domain name, for example example.com.')).toBeInTheDocument();
		expect(name).toHaveValue('bad name');
		expect(name).toHaveAttribute('aria-invalid', 'true');
		expect(api.create).not.toHaveBeenCalled();
		await fireEvent.input(name, { target: { value: ' EXAMPLE.TEST ' } });
		await fireEvent.click(within(dialog).getByRole('button', { name: 'Save' }));
		expect(within(dialog).getByText('A domain with this name already exists.')).toBeInTheDocument();
		expect(name).toHaveValue(' EXAMPLE.TEST ');
		expect(api.create).not.toHaveBeenCalled();
	});

	it('maps a server-side duplicate conflict back to the name field without losing the draft', async () => {
		api.create
			.mockRejectedValueOnce(typedError('domain already exists', 409))
			.mockResolvedValueOnce({ id: 12 });
		await renderAsUser(Page, {}, { isAdmin: true }); allowWrite();
		await waitFor(() => expect(screen.getByText('example.test')).toBeInTheDocument());
		await fireEvent.click(screen.getByRole('button', { name: 'Add domain' }));
		let dialog = currentDialog();
		await fireEvent.input(within(dialog).getByLabelText('Domain name'), { target: { value: 'fresh.test' } });
		await fireEvent.click(within(dialog).getByRole('button', { name: 'Save' }));
		await waitFor(() => expect(api.create).toHaveBeenCalledTimes(1));
		dialog = currentDialog();
		const name = within(dialog).getByLabelText('Domain name');
		expect(name).toHaveValue('fresh.test');
		expect(name).toHaveAttribute('aria-invalid', 'true');
		expect(within(dialog).getByText('A domain with this name already exists.')).toBeInTheDocument();
		expect(screen.queryByText('domain already exists')).not.toBeInTheDocument();
		await fireEvent.input(name, { target: { value: 'fresh2.test' } });
		expect(within(dialog).queryByText('A domain with this name already exists.')).not.toBeInTheDocument();
		await fireEvent.click(within(dialog).getByRole('button', { name: 'Save' }));
		await waitFor(() => expect(api.create).toHaveBeenCalledTimes(2));
		await waitFor(() => expect(screen.queryByRole('dialog')).not.toBeInTheDocument());
		expect(api.create).toHaveBeenLastCalledWith(expect.objectContaining({ name: 'fresh2.test' }));
	});

	it('maps a server-side validation rejection to the domain name field while the dialog stays open', async () => {
		api.create.mockRejectedValueOnce(typedError('domain must contain at least one dot', 400));
		await renderAsUser(Page, {}, { isAdmin: true }); allowWrite();
		await waitFor(() => expect(screen.getByText('example.test')).toBeInTheDocument());
		await fireEvent.click(screen.getByRole('button', { name: 'Add domain' }));
		const dialog = currentDialog();
		const name = within(dialog).getByLabelText('Domain name');
		await fireEvent.input(name, { target: { value: 'fresh.test' } });
		await fireEvent.click(within(dialog).getByRole('button', { name: 'Save' }));
		await waitFor(() => expect(api.create).toHaveBeenCalledTimes(1));
		expect(currentDialog()).toBeInTheDocument();
		expect(within(currentDialog()).getByText('Enter a valid domain name, for example example.com.')).toBeInTheDocument();
		expect(name).toHaveValue('fresh.test');
		expect(name).toHaveAttribute('aria-invalid', 'true');
		expect(screen.queryByText('Request failed (400)')).not.toBeInTheDocument();
	});

	it('shows a non-name 400 rejection at form level instead of blaming the domain name', async () => {
		api.create.mockRejectedValueOnce(typedError('invalid domain policy', 400));
		await renderAsUser(Page, {}, { isAdmin: true }); allowWrite();
		await waitFor(() => expect(screen.getByText('example.test')).toBeInTheDocument());
		await fireEvent.click(screen.getByRole('button', { name: 'Add domain' }));
		const dialog = currentDialog();
		const name = within(dialog).getByLabelText('Domain name');
		await fireEvent.input(name, { target: { value: 'fresh.test' } });
		await fireEvent.click(within(dialog).getByRole('button', { name: 'Save' }));
		await waitFor(() => expect(api.create).toHaveBeenCalledTimes(1));
		expect(currentDialog()).toBeInTheDocument();
		expect(within(currentDialog()).getByRole('alert')).toHaveTextContent('invalid domain policy');
		expect(within(currentDialog()).queryByText('Enter a valid domain name, for example example.com.')).not.toBeInTheDocument();
		expect(name).toHaveValue('fresh.test');
		expect(name).not.toHaveAttribute('aria-invalid');
	});

	it('rejects empty, zero, negative, fractional, and unsafe message sizes without writing zero', async () => {
		await renderAsUser(Page, {}, { isAdmin: true }); allowWrite();
		await waitFor(() => expect(screen.getByText('example.test')).toBeInTheDocument());
		await fireEvent.click(screen.getByRole('button', { name: 'Add domain' }));
		const dialog = currentDialog();
		await fireEvent.input(within(dialog).getByLabelText('Domain name'), { target: { value: 'size.test' } });
		const max = within(dialog).getByLabelText('Max size (bytes)') as HTMLInputElement;
		const cases: Array<[string, string]> = [
			['', 'Enter a maximum message size in bytes.'],
			['0', 'Enter a positive whole number of bytes.'],
			['-5', 'Enter a positive whole number of bytes.'],
			['1.5', 'Enter a positive whole number of bytes.'],
			['9007199254740993', 'Enter a positive whole number of bytes.'],
		];
		for (const [raw, message] of cases) {
			await fireEvent.input(max, { target: { value: raw } });
			await fireEvent.click(within(dialog).getByRole('button', { name: 'Save' }));
			expect(within(dialog).getByText(message), raw || 'empty').toBeInTheDocument();
			expect(max).toHaveAttribute('aria-invalid', 'true');
			expect(max.value).toBe(raw);
			expect(api.create).not.toHaveBeenCalled();
		}
		await fireEvent.input(max, { target: { value: '2048' } });
		await fireEvent.click(within(dialog).getByRole('button', { name: 'Save' }));
		await waitFor(() => expect(api.create).toHaveBeenCalledWith(expect.objectContaining({ name: 'size.test', maxMessageBytes: 2048 })));
	});

	it('shows the exact saved bytes after re-reading a created domain instead of rounding to megabytes', async () => {
		const created = {
			id: 11, name: 'small.test', isLocal: true, isPrimary: false,
			dmarcPolicy: 'none', mtaStsPolicy: 'none', maxMessageBytes: 2048,
		};
		api.list.mockResolvedValueOnce([domain]).mockResolvedValueOnce([domain, created]);
		await renderAsUser(Page, {}, { isAdmin: true }); allowWrite();
		await waitFor(() => expect(screen.getByText('example.test')).toBeInTheDocument());
		await fireEvent.click(screen.getByRole('button', { name: 'Add domain' }));
		const dialog = currentDialog();
		await fireEvent.input(within(dialog).getByLabelText('Domain name'), { target: { value: 'small.test' } });
		await fireEvent.input(within(dialog).getByLabelText('Max size (bytes)'), { target: { value: '2048' } });
		await fireEvent.click(within(dialog).getByRole('button', { name: 'Save' }));
		await waitFor(() => expect(api.list).toHaveBeenCalledTimes(2));
		expect(await screen.findByText('2,048 bytes')).toBeInTheDocument();
		expect(screen.getByText('small.test')).toBeInTheDocument();
		expect(screen.queryByText('0 MB')).not.toBeInTheDocument();
	});

	it('updates a domain with an exact size and deletes only after confirmation', async () => {
		api.list
			.mockResolvedValueOnce([domain])
			.mockResolvedValueOnce([{ ...domain, maxMessageBytes: 2048 }])
			.mockResolvedValue([domain]);
		await renderAsUser(Page, {}, { isAdmin: true }); allowWrite();
		await waitFor(() => expect(screen.getByText('example.test')).toBeInTheDocument());
		await fireEvent.click(screen.getByRole('button', { name: 'Edit example.test' }));
		let dialog = currentDialog();
		const max = within(dialog).getByLabelText('Max size (bytes)') as HTMLInputElement;
		expect(max.value).toBe('10485760');
		await fireEvent.input(max, { target: { value: '2048' } });
		await fireEvent.click(within(dialog).getByRole('button', { name: 'Save' }));
		await waitFor(() => expect(api.update).toHaveBeenCalledWith(7, expect.objectContaining({
			name: 'example.test', dmarcPolicy: 'reject', mtaStsPolicy: 'enforce', maxMessageBytes: 2048,
		})));
		await waitFor(() => expect(screen.queryByRole('dialog')).not.toBeInTheDocument());
		expect(await screen.findByText('2,048 bytes')).toBeInTheDocument();
		expect(screen.queryByText('10,485,760 bytes (10 MiB)')).not.toBeInTheDocument();
		await fireEvent.click(screen.getByRole('button', { name: 'Delete example.test' }));
		dialog = currentDialog();
		expect(within(dialog).getByText(/Delete example\.test\?/)).toBeInTheDocument();
		await fireEvent.click(within(dialog).getByRole('button', { name: 'Cancel' }));
		await waitFor(() => expect(screen.queryByRole('dialog')).not.toBeInTheDocument());
		expect(api.remove).not.toHaveBeenCalled();
		expect(screen.getByText('example.test')).toBeInTheDocument();
		await fireEvent.click(screen.getByRole('button', { name: 'Delete example.test' }));
		dialog = currentDialog();
		await fireEvent.click(within(dialog).getByRole('button', { name: 'Delete' }));
		await waitFor(() => expect(api.remove).toHaveBeenCalledWith(7));
		await waitFor(() => expect(screen.queryByRole('dialog')).not.toBeInTheDocument());
	});

	it('keeps a failed delete in the dialog with the target, reason, retry and cancel', async () => {
		api.remove
			.mockRejectedValueOnce(typedError('Cannot delete the last primary domain', 409))
			.mockRejectedValueOnce(typedError('Cannot delete the last primary domain', 409))
			.mockResolvedValueOnce(undefined);
		await renderAsUser(Page, {}, { isAdmin: true }); allowWrite();
		await waitFor(() => expect(screen.getByText('example.test')).toBeInTheDocument());
		await fireEvent.click(screen.getByRole('button', { name: 'Delete example.test' }));
		let dialog = currentDialog();
		await fireEvent.click(within(dialog).getByRole('button', { name: 'Delete' }));
		await waitFor(() => expect(api.remove).toHaveBeenCalledTimes(1));
		dialog = currentDialog();
		const alert = within(dialog).getByRole('alert');
		expect(alert).toHaveTextContent('example.test');
		expect(alert).toHaveTextContent('Cannot delete the last primary domain');
		expect(alert).toHaveTextContent('The domain was not deleted.');
		expect(alert).not.toHaveTextContent(/unconfirmed/i);
		expect(api.list).toHaveBeenCalledTimes(1);
		expect(screen.getByRole('button', { name: 'Delete example.test' })).toBeInTheDocument();
		expect(within(dialog).getByRole('button', { name: 'Cancel' })).toBeEnabled();
		await fireEvent.click(within(dialog).getByRole('button', { name: 'Cancel' }));
		await waitFor(() => expect(screen.queryByRole('dialog')).not.toBeInTheDocument());
		expect(api.remove).toHaveBeenCalledTimes(1);
		expect(api.list).toHaveBeenCalledTimes(1);
		await fireEvent.click(screen.getByRole('button', { name: 'Delete example.test' }));
		dialog = currentDialog();
		await fireEvent.click(within(dialog).getByRole('button', { name: 'Delete' }));
		await waitFor(() => expect(within(currentDialog()).getByRole('alert')).toHaveTextContent('Cannot delete'));
		await fireEvent.click(within(currentDialog()).getByRole('button', { name: 'Retry delete' }));
		await waitFor(() => expect(api.remove).toHaveBeenCalledTimes(3));
		await waitFor(() => expect(screen.queryByRole('dialog')).not.toBeInTheDocument());
		await waitFor(() => expect(api.list).toHaveBeenCalledTimes(2));
	});

	it('reports an unconfirmed delete outcome after a 500 and re-reads the domain list', async () => {
		api.list.mockResolvedValueOnce([domain]).mockResolvedValueOnce([]);
		api.remove.mockRejectedValueOnce(typedError('domain delete failed', 500));
		await renderAsUser(Page, {}, { isAdmin: true }); allowWrite();
		await waitFor(() => expect(screen.getByText('example.test')).toBeInTheDocument());
		expect(api.list).toHaveBeenCalledTimes(1);
		await fireEvent.click(screen.getByRole('button', { name: 'Delete example.test' }));
		let dialog = currentDialog();
		await fireEvent.click(within(dialog).getByRole('button', { name: 'Delete' }));
		await waitFor(() => expect(api.remove).toHaveBeenCalledWith(7));
		await waitFor(() => expect(api.list).toHaveBeenCalledTimes(2));
		dialog = currentDialog();
		const alert = within(dialog).getByRole('alert');
		expect(alert).toHaveTextContent('example.test');
		expect(alert).toHaveTextContent('domain delete failed');
		expect(alert).toHaveTextContent(/outcome is unconfirmed/i);
		expect(alert).toHaveTextContent(/check the current domain list/i);
		expect(alert).not.toHaveTextContent(/was not deleted/i);
		expect(within(dialog).getByRole('button', { name: 'Cancel' })).toBeEnabled();
		expect(await screen.findByText('No domains configured.')).toBeInTheDocument();
	});

	it('reports an unconfirmed delete outcome after a network failure and re-reads the domain list', async () => {
		api.list.mockResolvedValueOnce([domain]).mockResolvedValueOnce([]);
		api.remove.mockRejectedValueOnce(new TypeError('Failed to fetch'));
		await renderAsUser(Page, {}, { isAdmin: true }); allowWrite();
		await waitFor(() => expect(screen.getByText('example.test')).toBeInTheDocument());
		expect(api.list).toHaveBeenCalledTimes(1);
		await fireEvent.click(screen.getByRole('button', { name: 'Delete example.test' }));
		let dialog = currentDialog();
		await fireEvent.click(within(dialog).getByRole('button', { name: 'Delete' }));
		await waitFor(() => expect(api.remove).toHaveBeenCalledWith(7));
		await waitFor(() => expect(api.list).toHaveBeenCalledTimes(2));
		dialog = currentDialog();
		const alert = within(dialog).getByRole('alert');
		expect(alert).toHaveTextContent('example.test');
		expect(alert).toHaveTextContent(/Network error/i);
		expect(alert).toHaveTextContent(/outcome is unconfirmed/i);
		expect(alert).toHaveTextContent(/check the current domain list/i);
		expect(alert).not.toHaveTextContent(/was not deleted/i);
		expect(within(dialog).getByRole('button', { name: 'Cancel' })).toBeEnabled();
		expect(await screen.findByText('No domains configured.')).toBeInTheDocument();
	});

	it('distinguishes a failed list read from a confirmed empty list and retries in place', async () => {
		api.list
			.mockRejectedValueOnce(new Error('domain backend unavailable'))
			.mockResolvedValueOnce([domain]);
		await renderAsUser(Page, {}, { isAdmin: true }); allowWrite();
		await waitFor(() => expect(screen.getByText('domain backend unavailable')).toBeInTheDocument());
		expect(screen.queryByText('No domains configured.')).not.toBeInTheDocument();
		expect(screen.queryByText('0 domains')).not.toBeInTheDocument();
		await fireEvent.click(screen.getByRole('button', { name: /retry/i }));
		await waitFor(() => expect(api.list).toHaveBeenCalledTimes(2));
		expect(await screen.findByText('example.test')).toBeInTheDocument();
		expect(screen.queryByText('domain backend unavailable')).not.toBeInTheDocument();
		expect(screen.getByText('1 domain')).toBeInTheDocument();
	});

	it('shows the confirmed empty list only after a successful empty response', async () => {
		api.list.mockResolvedValueOnce([]);
		await renderAsUser(Page, {}, { isAdmin: true }); allowWrite();
		await waitFor(() => expect(screen.getByText('No domains configured.')).toBeInTheDocument());
		expect(screen.getByText('0 domains')).toBeInTheDocument();
		expect(screen.queryByRole('alert')).not.toBeInTheDocument();
	});

	it('does not show a zero domain count before the first successful load', async () => {
		const pending = deferred<typeof domain[]>();
		api.list.mockImplementationOnce(() => pending.promise);
		await renderAsUser(Page, {}, { isAdmin: true }); allowWrite();
		expect(screen.getByRole('status', { name: /Loading records/ })).toBeInTheDocument();
		expect(screen.queryByText('0 domains')).not.toBeInTheDocument();
		pending.resolve([domain]);
		expect(await screen.findByText('example.test')).toBeInTheDocument();
		expect(screen.getByText('1 domain')).toBeInTheDocument();
	});

	it('ignores an older list response that resolves after a newer one', async () => {
		const stale = deferred<typeof domain[]>();
		const created = { ...domain, id: 11, name: 'new.test', isPrimary: false };
		api.list
			.mockResolvedValueOnce([domain])
			.mockImplementationOnce(() => stale.promise)
			.mockResolvedValueOnce([created]);
		await renderAsUser(Page, {}, { isAdmin: true }); allowWrite();
		await waitFor(() => expect(screen.getByText('example.test')).toBeInTheDocument());
		await fireEvent.click(screen.getByRole('button', { name: 'Add domain' }));
		let dialog = currentDialog();
		await fireEvent.input(within(dialog).getByLabelText('Domain name'), { target: { value: 'new.test' } });
		await fireEvent.click(within(dialog).getByRole('button', { name: 'Save' }));
		await waitFor(() => expect(api.list).toHaveBeenCalledTimes(2));
		await fireEvent.click(screen.getByRole('button', { name: 'Delete example.test' }));
		dialog = currentDialog();
		await fireEvent.click(within(dialog).getByRole('button', { name: 'Delete' }));
		await waitFor(() => expect(api.list).toHaveBeenCalledTimes(3));
		await waitFor(() => expect(screen.getByText('new.test')).toBeInTheDocument());
		stale.resolve([domain]);
		await new Promise((resolve) => setTimeout(resolve, 0));
		expect(screen.getByText('new.test')).toBeInTheDocument();
		expect(screen.queryByText('example.test')).not.toBeInTheDocument();
	});

	it('keeps read-only admins out of domain writes and explains the missing permission', async () => {
		api.list
			.mockRejectedValueOnce(new Error('domain backend unavailable'))
			.mockResolvedValueOnce([domain]);
		await renderAsUser(Page, {}, { isAdmin: true });
		await waitFor(() => expect(screen.getByText('domain backend unavailable')).toBeInTheDocument());
		expect(screen.queryByText('No domains configured.')).not.toBeInTheDocument();
		expect(screen.getByRole('button', { name: 'Add domain' })).toBeDisabled();
		expect(screen.getByText(/domains\.write/)).toBeInTheDocument();
		await fireEvent.click(screen.getByRole('button', { name: /retry/i }));
		await screen.findByText('example.test');
		expect(screen.getByRole('button', { name: 'Edit example.test' })).toBeDisabled();
		expect(screen.getByRole('button', { name: 'Delete example.test' })).toBeDisabled();
	});

	it('disables save and shows a permission-lost alert when domains.write is revoked while the save dialog is open', async () => {
		await renderAsUser(Page, {}, { isAdmin: true }); allowWrite();
		await waitFor(() => expect(screen.getByText('example.test')).toBeInTheDocument());
		await fireEvent.click(screen.getByRole('button', { name: 'Add domain' }));
		const dialog = currentDialog();
		await fireEvent.input(within(dialog).getByLabelText('Domain name'), { target: { value: 'new.test' } });

		allowWrite([]);
		const alert = await within(dialog).findByRole('alert');
		expect(alert).toHaveTextContent(/domains\.write permission was lost/i);
		const saveButton = within(dialog).getByRole('button', { name: 'Save' });
		expect(saveButton).toBeDisabled();
		await fireEvent.click(saveButton);
		await new Promise((resolve) => setTimeout(resolve, 0));
		expect(api.create).not.toHaveBeenCalled();
		expect(api.update).not.toHaveBeenCalled();
		expect(screen.getByRole('dialog')).toBeInTheDocument();
		expect(within(dialog).getByRole('button', { name: 'Cancel' })).toBeEnabled();
	});

	it('disables confirm and shows a permission-lost alert when domains.write is revoked while the delete dialog is open', async () => {
		await renderAsUser(Page, {}, { isAdmin: true }); allowWrite();
		await waitFor(() => expect(screen.getByText('example.test')).toBeInTheDocument());
		await fireEvent.click(screen.getByRole('button', { name: 'Delete example.test' }));
		const dialog = currentDialog();

		allowWrite([]);
		const alert = await within(dialog).findByRole('alert');
		expect(alert).toHaveTextContent(/domains\.write permission was lost/i);
		const deleteButton = within(dialog).getByRole('button', { name: 'Delete' });
		expect(deleteButton).toBeDisabled();
		await fireEvent.click(deleteButton);
		await new Promise((resolve) => setTimeout(resolve, 0));
		expect(api.remove).not.toHaveBeenCalled();
		expect(screen.getByRole('dialog')).toBeInTheDocument();
		expect(within(dialog).getByRole('button', { name: 'Cancel' })).toBeEnabled();
	});

	it('keeps retry and cancel operable when an unconfirmed delete triggers a stalled list refresh', async () => {
		const stalledList = deferred<typeof domain[]>();
		api.list
			.mockResolvedValueOnce([domain])
			.mockImplementationOnce(() => stalledList.promise);
		api.remove.mockRejectedValueOnce(typedError('domain delete failed', 500));
		await renderAsUser(Page, {}, { isAdmin: true }); allowWrite();
		await waitFor(() => expect(screen.getByText('example.test')).toBeInTheDocument());
		await fireEvent.click(screen.getByRole('button', { name: 'Delete example.test' }));
		const dialog = currentDialog();
		await fireEvent.click(within(dialog).getByRole('button', { name: 'Delete' }));

		await waitFor(() => expect(api.list).toHaveBeenCalledTimes(2));
		await waitFor(() =>
			expect(within(currentDialog()).getByRole('alert')).toHaveTextContent(/outcome is unconfirmed/i),
		);
		// The delete write has settled; the stalled follow-up list refresh must not
		// keep the dialog controls disabled.
		expect(within(dialog).getByRole('button', { name: 'Retry delete' })).toBeEnabled();
		expect(within(dialog).getByRole('button', { name: 'Cancel' })).toBeEnabled();
		await fireEvent.click(within(dialog).getByRole('button', { name: 'Cancel' }));
		await waitFor(() => expect(screen.queryByRole('dialog')).not.toBeInTheDocument());
		stalledList.resolve([domain]);
	});

	it('exposes each domain policy field, per-domain action name and narrow card labels', async () => {
		await renderAsUser(Page, {}, { isAdmin: true }); allowWrite();
		await waitFor(() => expect(screen.getByText('example.test')).toBeInTheDocument());
		const region = screen.getByRole('region', { name: 'Configured domains' });
		expect(within(region).getAllByRole('columnheader').map((h) => h.textContent?.trim())).toEqual([
			'Name', 'Type', 'DMARC', 'MTA-STS', 'Max size', 'Actions',
		]);
		expect(Array.from(region.querySelectorAll('td')).map((td) => td.getAttribute('data-label'))).toEqual([
			'Name', 'Type', 'DMARC', 'MTA-STS', 'Max size', 'Actions',
		]);
		expect(within(region).getByText('enforce')).toBeInTheDocument();
		expect(screen.getByRole('button', { name: 'Edit example.test' })).toBeInTheDocument();
		expect(screen.getByRole('button', { name: 'Delete example.test' })).toBeInTheDocument();
		const source = readFileSync('src/routes/admin/(mail)/domains/+page.svelte', 'utf8');
		expect(source).toMatch(/@media \(max-width: 767px\) \{[\s\S]*?\.sj-domain-table thead[\s\S]*?display:\s*none/);
		expect(source).toContain('content: attr(data-label)');
		expect(source).toMatch(/@media \(forced-colors: active\)/);
	});

	it('defines a forced-colors focus outline for the scrollable domain table region', () => {
		const source = readFileSync('src/routes/admin/(mail)/domains/+page.svelte', 'utf8');
		expect(source).toMatch(
			/@media \(forced-colors: active\) \{[\s\S]*?\.sj-domain-scroll:focus-visible \{[\s\S]*?outline:\s*2px solid Highlight;[\s\S]*?outline-offset:\s*2px/,
		);
	});
});
