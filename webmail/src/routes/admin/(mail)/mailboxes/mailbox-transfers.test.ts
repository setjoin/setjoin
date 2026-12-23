import { afterEach, expect, it, vi } from 'vitest';
import { fireEvent, screen, waitFor, within } from '@testing-library/svelte/svelte5';
import { renderAsUser, resetStores, stubFetchRoutes } from '$lib/test-utils';
import { authGeneration } from '$lib/stores/auth';
import { jmapSession, sessionResolved } from '$lib/stores/session';

const { downloadBlob } = vi.hoisted(() => ({ downloadBlob: vi.fn() }));
vi.mock('$lib/utils/downloadBlob', () => ({ downloadBlob }));

import Page from './+page.svelte';

const permissions = ['domains.read', 'users.create', 'mail.export'];
const mailbox = {
	id: 7, userId: 3, userEmail: 'owner@example.test', email: 'shared@example.test',
	displayName: 'Shared', domainName: 'example.test', isPrimary: false, type: 'personal',
	quotaBytes: 2048, usedBytes: 1024, enabled: true, deletedPurgeDays: 30,
	spamPurgeDays: 14, litigationHold: false, createdAt: '2026-01-01T00:00:00Z'
};
const mailboxes = [mailbox, { ...mailbox, id: 8, email: 'second@example.test' }];
const users = [{ id: 3, email: 'owner@example.test', displayName: 'Owner' }];
type Routes = Parameters<typeof stubFetchRoutes>[0];

function syntheticEml(name: string) {
	return new File([
		`From: sender@example.test\r\nTo: owner@example.test\r\nSubject: ${name}\r\n\r\nSynthetic body.`
	], name, { type: 'message/rfc822' });
}

function baseRoutes(calls: string[]): Routes {
	return [
		['/api/admin/users?', (path: string) => {
			calls.push(path);
			return Response.json(users);
		}],
		['/api/admin/mailboxes?', (path: string) => {
			calls.push(path);
			return Response.json(mailboxes);
		}]
	];
}

function grant(perms = permissions) {
	jmapSession.update((current) => {
		if (!current) throw new Error('Expected a mounted member session');
		return { ...current, capabilities: { ...current.capabilities,
			'urn:setjoin:params:jmap:mail': { admin: { consoles: ['mail'], permissions: perms } }
		} };
	});
}

async function mount(perms = permissions) {
	sessionResolved.set(true);
	await renderAsUser(Page, {}, { isAdmin: true, userId: 71 });
	grant(perms);
	await waitFor(() => expect(screen.queryByText('Loading…')).not.toBeInTheDocument());
	await screen.findByPlaceholderText('Search mailboxes…');
	await waitFor(() => expect(screen.getByRole('button', { name: 'Import' })).toBeEnabled());
}

async function openDialog(name: 'Import' | 'Export') {
	await fireEvent.click(screen.getByRole('button', { name }));
	return screen.findByRole('dialog');
}

afterEach(() => {
	vi.unstubAllGlobals();
	vi.clearAllMocks();
	resetStores();
	sessionResolved.set(false);
});

it('imports each synthetic EML once despite duplicate submit and reports item failures', async () => {
	const calls: string[] = [];
	const importPaths: string[] = [];
	let release!: (response: Response) => void;
	const pending = new Promise<Response>((resolve) => { release = resolve; });
	let count = 0;
	const onImport = (path: string) => {
		importPaths.push(path);
		count += 1;
		if (count === 1) return pending;
		return Response.json({ imported: 1, failed: [{ index: 0, file: 'bad.eml', error: 'Synthetic failure' }] });
	};
	stubFetchRoutes([...baseRoutes(calls), ['/api/admin/mailboxes/8/import', onImport]]);
	await mount();
	const dialog = await openDialog('Import');
	const select = within(dialog).getByRole('combobox', { name: 'Mailbox' });
	expect((select as HTMLSelectElement).value).toBe('');
	expect(within(dialog).getByRole('button', { name: 'Import' })).toBeDisabled();
	await fireEvent.change(select, { target: { value: '8' } });
	expect(dialog).toHaveTextContent('second@example.test');
	await fireEvent.change(within(dialog).getByLabelText('Import file'), { target: { files: [syntheticEml('clean.eml')] } });
	const submit = within(dialog).getByRole('button', { name: 'Import' });
	await fireEvent.click(submit);
	await waitFor(() => expect(importPaths).toHaveLength(1));
	await fireEvent.click(submit);
	expect(importPaths).toHaveLength(1);
	release(Response.json({ imported: 1, failed: null }));
	await waitFor(() => expect((within(dialog).getByLabelText('Import file') as HTMLInputElement).value).toBe(''));
	expect(await within(dialog).findByText(/Imported:\s*1/)).toBeInTheDocument();
	await waitFor(() => expect(select).toBeEnabled());
	await fireEvent.change(within(dialog).getByLabelText('Import file'), { target: { files: [syntheticEml('bad.eml')] } });
	await fireEvent.click(within(dialog).getByRole('button', { name: 'Import' }));
	await waitFor(() => expect(within(dialog).getByText(/Failed:\s*1/)).toBeInTheDocument());
	expect(dialog).toHaveTextContent('bad.eml');
	expect(dialog).not.toHaveTextContent('Synthetic failure');
	expect(importPaths).toHaveLength(2);
	expect(importPaths.every((path) => path.endsWith('/api/admin/mailboxes/8/import'))).toBe(true);
	expect(calls.some((path) => path.endsWith('/api/admin/mailboxes?'))).toBe(true);
	expect(calls.some((path) => path.startsWith('/api/admin/users?'))).toBe(false);
});
it('exports only the selected duplicate-name mailbox as an MBOX', async () => {
	const calls: string[] = [];
	const onExport = (path: string) => {
		calls.push(path);
		return new Response('mbox fixture for mailbox 8', { headers: { 'Content-Type': 'application/mbox' } });
	};
	stubFetchRoutes([...baseRoutes(calls), ['/api/admin/mailboxes/8/export?format=mbox', onExport]]);
	await mount();
	const dialog = await openDialog('Export');
	const select = within(dialog).getByRole('combobox', { name: 'Mailbox' });
	expect((select as HTMLSelectElement).value).toBe('');
	expect(within(dialog).getByRole('button', { name: 'Export' })).toBeDisabled();
	await fireEvent.change(select, { target: { value: '8' } });
	expect(dialog).toHaveTextContent('second@example.test');
	await fireEvent.change(within(dialog).getByRole('combobox', { name: 'Format' }), { target: { value: 'mbox' } });
	await fireEvent.click(within(dialog).getByRole('button', { name: 'Export' }));
	await waitFor(() => expect(downloadBlob).toHaveBeenCalledTimes(1));
	expect(calls.some((path) => path.endsWith('/api/admin/mailboxes/8/export?format=mbox'))).toBe(true);
	expect(calls.some((path) => path.includes('/api/admin/mailboxes/7/export'))).toBe(false);
	const blob = downloadBlob.mock.calls[0]?.[0];
	expect(blob).toBeDefined();
	expect((blob as Blob).type).toBe('application/mbox');
	expect(await (blob as Blob).text()).toBe('mbox fixture for mailbox 8');
});
it('keeps an export rejection in the dialog and retries the same target', async () => {
	const calls: string[] = [];
	let exports = 0;
	const onExport = (path: string) => {
		calls.push(path);
		exports += 1;
		if (exports === 1) return Response.json({ error: 'Synthetic rejection' }, { status: 400 });
		return new Response('retried mbox fixture', { headers: { 'Content-Type': 'application/mbox' } });
	};
	stubFetchRoutes([...baseRoutes(calls), ['/api/admin/mailboxes/8/export?format=mbox', onExport]]);
	await mount();
	const dialog = await openDialog('Export');
	await fireEvent.change(within(dialog).getByRole('combobox', { name: 'Mailbox' }), { target: { value: '8' } });
	await fireEvent.change(within(dialog).getByRole('combobox', { name: 'Format' }), { target: { value: 'mbox' } });
	await fireEvent.click(within(dialog).getByRole('button', { name: 'Export' }));
	expect(await within(dialog).findByRole('alert')).toBeInTheDocument();
	expect(screen.getByRole('dialog')).toBeInTheDocument();
	expect(downloadBlob).not.toHaveBeenCalled();
	await fireEvent.click(within(dialog).getByRole('button', { name: 'Export' }));
	await waitFor(() => expect(downloadBlob).toHaveBeenCalledTimes(1));
	expect(exports).toBe(2);
	expect(calls.filter((path) => path.endsWith('/api/admin/mailboxes/8/export?format=mbox'))).toHaveLength(2);
});
it('does not allow export without mail.export', async () => {
	const calls: string[] = [];
	stubFetchRoutes([...baseRoutes(calls), ['/api/admin/mailboxes/8/export?format=mbox', (path: string) => {
		calls.push(path);
		return new Response('forbidden fixture', { status: 403 });
	}]]);
	await mount(['domains.read', 'users.create']);
	const exportButton = screen.getByRole('button', { name: 'Export' });
	expect(exportButton).toBeDisabled();
	await fireEvent.click(exportButton);
	expect(screen.queryByRole('dialog')).not.toBeInTheDocument();
	expect(downloadBlob).not.toHaveBeenCalled();
	expect(calls.some((path) => path.includes('/api/admin/mailboxes/8/export'))).toBe(false);
});
it('drops a late export blob after authGeneration changes', async () => {
	const calls: string[] = [];
	let release!: (response: Response) => void;
	const pending = new Promise<Response>((resolve) => { release = resolve; });
	stubFetchRoutes([...baseRoutes(calls), ['/api/admin/mailboxes/8/export?format=mbox', (path: string) => {
		calls.push(path);
		return pending;
	}]]);
	await mount();
	const dialog = await openDialog('Export');
	await fireEvent.change(within(dialog).getByRole('combobox', { name: 'Mailbox' }), { target: { value: '8' } });
	await fireEvent.change(within(dialog).getByRole('combobox', { name: 'Format' }), { target: { value: 'mbox' } });
	const submit = within(dialog).getByRole('button', { name: 'Export' });
	await fireEvent.click(submit);
	await waitFor(() => expect(calls.some((path) => path.endsWith('/api/admin/mailboxes/8/export?format=mbox'))).toBe(true));
	await waitFor(() => expect(submit).toBeDisabled());
	authGeneration.update((generation) => generation + 1);
	release(new Response('late mbox fixture', { headers: { 'Content-Type': 'application/mbox' } }));
	await waitFor(() => expect(screen.queryByRole('dialog')).toBeNull());
	await pending;
	expect(downloadBlob).not.toHaveBeenCalled();
});

it('keeps a refused import and its selected target inside the dialog until explicit retry', async () => {
	const calls: string[] = [];
	let attempts = 0;
	stubFetchRoutes([...baseRoutes(calls), ['/api/admin/mailboxes/8/import', () => {
		attempts += 1;
		return attempts === 1
			? Response.json({ error: 'provider details' }, { status: 400 })
			: Response.json({ imported: 1, failed: null });
	}]]);
	await mount();
	const dialog = await openDialog('Import');
	const pick = within(dialog).getByRole('combobox', { name: 'Mailbox' });
	await fireEvent.change(pick, { target: { value: '8' } });
	const file = within(dialog).getByLabelText('Import file');
	await fireEvent.change(file, { target: { files: [syntheticEml('review.eml')] } });
	const submit = within(dialog).getByRole('button', { name: 'Import' });
	await fireEvent.click(submit);
	expect(await within(dialog).findByRole('alert')).not.toHaveTextContent('provider details');
	expect(pick).toHaveValue('8');
	expect(dialog).toHaveTextContent('review.eml');
	expect(attempts).toBe(1);
	await fireEvent.click(submit);
	expect(await within(dialog).findByText('Imported: 1')).toBeVisible();
	expect(attempts).toBe(2);
});
