import { tick } from 'svelte';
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

function replaceJmapSession() {
	jmapSession.update((current) => {
		if (!current) throw new Error('Expected a mounted member session');
		return { ...current, username: 'successor@example.test' };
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
async function openImport(calls: string[], route: Routes[number]) {
	stubFetchRoutes([...baseRoutes(calls), route]);
	await mount();
	return openDialog('Import');
}
async function chooseImportFile(dialog: HTMLElement, name: string, mailbox = '8') {
	const pick = within(dialog).getByRole('combobox', { name: 'Mailbox' });
	if (mailbox) await fireEvent.change(pick, { target: { value: mailbox } });
	const fileInput = within(dialog).getByLabelText('Import file');
	await fireEvent.change(fileInput, { target: { files: [syntheticEml(name)] } });
	return { pick, fileInput };
}
it('rejects an unsupported extension and a 50 MiB file without posting', async () => {
	const calls: string[] = [];
	const importPaths: string[] = [];
	const dialog = await openImport(calls, ['/api/admin/mailboxes/8/import', (path: string) => { importPaths.push(path); return Response.json({ imported: 0, failed: null }); }]);
	const fileInput = within(dialog).getByLabelText('Import file');
	await fireEvent.change(within(dialog).getByRole('combobox', { name: 'Mailbox' }), { target: { value: '8' } });
	await fireEvent.change(fileInput, { target: { files: [syntheticEml('unsupported.txt')] } });
	expect(await within(dialog).findByRole('alert')).toBeVisible();
	expect(fileInput).toHaveValue('');
	expect(dialog).not.toHaveTextContent('unsupported.txt');
	await fireEvent.click(within(dialog).getByRole('button', { name: 'Import' }));
	const oversized = syntheticEml('oversized.eml');
	Object.defineProperty(oversized, 'size', { value: 50 * 1024 * 1024 });
	await fireEvent.change(fileInput, { target: { files: [oversized] } });
	expect(fileInput).toHaveValue('');
	expect(dialog).not.toHaveTextContent('oversized.eml');
	expect(within(dialog).getByRole('button', { name: 'Import' })).toBeDisabled();
	await fireEvent.click(within(dialog).getByRole('button', { name: 'Import' }));
	expect(importPaths).toHaveLength(0);
});
it('clears the selected file and previous result when switching mailbox', async () => {
	const calls: string[] = [];
	const dialog = await openImport(calls, ['/api/admin/mailboxes/7/import', () => Response.json({ imported: 0, failed: null })]);
	const pick = within(dialog).getByRole('combobox', { name: 'Mailbox' });
	const fileInput = within(dialog).getByLabelText('Import file');
	await fireEvent.change(pick, { target: { value: '8' } });
	await fireEvent.change(fileInput, { target: { files: [syntheticEml('cleared.eml')] } });
	await fireEvent.change(pick, { target: { value: '7' } });
	expect(pick).toHaveValue('7');
	expect(fileInput).toHaveValue('');
	expect(dialog).not.toHaveTextContent('cleared.eml');
	expect(within(dialog).getByRole('button', { name: 'Import' })).toBeDisabled();
	await chooseImportFile(dialog, 'result.eml', '');
	await fireEvent.click(within(dialog).getByRole('button', { name: 'Import' }));
	expect(await within(dialog).findByText('Imported: 0')).toBeVisible();
	await fireEvent.change(pick, { target: { value: '8' } });
	expect(pick).toHaveValue('8');
	expect(dialog).not.toHaveTextContent('Imported: 0');
	expect(dialog).not.toHaveTextContent('result.eml');
});
it('preserves the selected duplicate-name mailbox after a search reorders results', async () => {
	const calls: string[] = [];
	const importPaths: string[] = [];
	const dialog = await openImport(calls, ['/api/admin/mailboxes/8/import', (path: string) => { importPaths.push(path); return Response.json({ imported: 0, failed: null }); }]);
	const pick = within(dialog).getByRole('combobox', { name: 'Mailbox' });
	await fireEvent.change(pick, { target: { value: '8' } });
	expect(dialog).toHaveTextContent('second@example.test · #8');
	mailboxes.reverse();
	try {
		const search = screen.getByPlaceholderText('Search mailboxes…');
		await fireEvent.input(search, { target: { value: 'sample' } });
		await fireEvent.keyDown(search, { key: 'Enter' });
		await waitFor(() => expect(calls.filter((path) => path.includes('/api/admin/mailboxes?')).length).toBeGreaterThan(1));
		await waitFor(() => expect(pick).toBeEnabled());
		expect(pick).toHaveValue('8');
		await chooseImportFile(dialog, 'ordered.eml', '');
		await fireEvent.click(within(dialog).getByRole('button', { name: 'Import' }));
		expect(await within(dialog).findByText('Imported: 0')).toBeVisible();
		expect(importPaths[0]?.endsWith('/api/admin/mailboxes/8/import')).toBe(true);
	} finally {
		mailboxes.reverse();
	}
});
it('requires explicit review after an interrupted import before retrying', async () => {
	const calls: string[] = [];
	let attempts = 0;
	const dialog = await openImport(calls, ['/api/admin/mailboxes/8/import', () => (++attempts === 1 ? Promise.reject(new Error('synthetic interruption')) : Response.json({ imported: 0, failed: null }))]);
	await chooseImportFile(dialog, 'review.eml');
	const submit = within(dialog).getByRole('button', { name: 'Import' });
	await fireEvent.click(submit);
	expect(await within(dialog).findByRole('alert')).toBeVisible();
	expect(submit).toBeDisabled();
	await fireEvent.click(submit);
	expect(attempts).toBe(1);
	await fireEvent.click(await within(dialog).findByRole('checkbox'));
	await waitFor(() => expect(submit).toBeEnabled());
	await fireEvent.click(submit);
	expect(await within(dialog).findByText('Imported: 0')).toBeVisible();
	expect(attempts).toBe(2);
});
it('clears private import state and progress after a 403 rejection', async () => {
	const calls: string[] = [];
	const dialog = await openImport(calls, ['/api/admin/mailboxes/8/import', () => Response.json({ error: 'private backend detail' }, { status: 403 })]);
	await chooseImportFile(dialog, 'private.eml');
	await fireEvent.click(within(dialog).getByRole('button', { name: 'Import' }));
	await waitFor(() => expect(screen.queryByText(/private\.eml/)).not.toBeInTheDocument());
	expect(screen.getByRole('alert')).toHaveTextContent(/access/i);
	expect(screen.queryByText(/Imported:/)).not.toBeInTheDocument();
	expect(screen.queryByText('private backend detail')).not.toBeInTheDocument();
	expect(screen.queryByRole('dialog')).toBeNull();
});
it('maps known and unknown import failures and blocks further imports after revocation', async () => {
	const calls: string[] = [];
	let attempts = 0;
	const dialog = await openImport(calls, ['/api/admin/mailboxes/8/import', () => {
		attempts += 1;
		return Response.json({ imported: 0, failed: [
			{ file: 'known.eml', error: 'Invalid ZIP file. The file may be corrupted.' },
			{ file: 'unknown.eml', error: 'Synthetic unmapped failure' },
			{ error: 'Synthetic unmapped failure' },
			{ file: 'revoked.eml', error: 'Not imported: administrative authority was revoked during the import.' }
		] });
	}]);
	const { pick, fileInput } = await chooseImportFile(dialog, 'batch.zip');
	const submit = within(dialog).getByRole('button', { name: 'Import' });
	await fireEvent.click(submit);
	const items = await within(dialog).findAllByRole('listitem');
	expect(items).toHaveLength(4);
	const parts = items.map((item) => {
		const [name, ...message] = (item.textContent ?? '').split(': ');
		return { name, message: message.join(': ') };
	});
	const known = parts.find((part) => part.name === 'known.eml');
	const unknown = parts.find((part) => part.name === 'unknown.eml');
	const missing = parts.find((part) => part.name !== 'known.eml' && part.name !== 'unknown.eml' && part.name !== 'revoked.eml');
	expect(known?.message).toBeTruthy(); expect(unknown?.message).toBeTruthy();
	expect(known?.message).not.toBe(unknown?.message);
	expect(missing?.name).toBeTruthy();
	expect(missing?.name).not.toMatch(/undefined|NaN/);
	expect(missing?.message).toBe(unknown?.message);
	expect(dialog).not.toHaveTextContent('Synthetic unmapped failure');
	expect(dialog).toHaveTextContent('revoked.eml');
	expect(pick).toBeDisabled();
	expect(fileInput).toBeDisabled(); expect(submit).toBeDisabled();
	await fireEvent.change(fileInput, { target: { files: [syntheticEml('again.eml')] } }); await fireEvent.click(submit);
	expect(attempts).toBe(1);
});

// #906 T53. An address or owner replacement is not a reorder. A receipt
// stays with the submitted mailbox until the operator chooses a new target.
it('keeps the original import receipt separate from a replacement with the same numeric ID', async () => {
	let reads = 0;
	const successor = { ...mailboxes[1], email: 'replacement@example.test', userId: 91 };
	stubFetchRoutes([
		['/api/admin/mailboxes?', () => Response.json(++reads === 1 ? mailboxes : [mailboxes[0], successor])],
		['/api/admin/mailboxes/8/import', () => Response.json({ imported: 1, failed: null })]
	]);
	await mount();
	const dialog = await openDialog('Import');
	const { pick } = await chooseImportFile(dialog, 'claimed.eml');
	await fireEvent.click(within(dialog).getByRole('button', { name: 'Import' }));
	expect(await within(dialog).findByText('Imported: 1')).toBeVisible();
	await waitFor(() => expect(pick).toBeEnabled());
	expect(reads).toBe(2);
	expect(pick).toHaveValue('');
	expect(dialog).toHaveTextContent('This receipt belongs to the original address below.');
	expect(within(dialog).getByText('second@example.test')).toBeVisible();
	expect(within(dialog).getByRole('button', { name: 'Import' })).toBeDisabled();
	await fireEvent.change(pick, { target: { value: '8' } });
	expect(within(dialog).getByText('replacement@example.test')).toBeVisible();
	expect(within(dialog).queryByText('Imported: 1')).toBeNull();
	expect(within(dialog).queryByText('second@example.test')).toBeNull();
});


it('clears a pending mailbox import and ignores its stale response after an equal-grant JMAP actor replacement', async () => {
	const calls: string[] = [];
	const importPaths: string[] = [];
	let release!: (response: Response) => void;
	const pending = new Promise<Response>((resolve) => { release = resolve; });
	stubFetchRoutes([...baseRoutes(calls), ['/api/admin/mailboxes/8/import', (path: string) => {
		importPaths.push(path);
		return pending;
	}]]);
	await mount();
	const dialog = await openDialog('Import');
	await chooseImportFile(dialog, 'race.eml');
	expect(dialog).toHaveTextContent('race.eml');
	await fireEvent.click(within(dialog).getByRole('button', { name: 'Import' }));
	await waitFor(() => expect(importPaths).toHaveLength(1));
	replaceJmapSession();
	await waitFor(() => expect(screen.queryByRole('dialog')).toBeNull());
	release(Response.json({ imported: 1, failed: null }));
	await pending;
	await tick();
	expect(importPaths).toHaveLength(1);
	expect(screen.queryByRole('dialog')).toBeNull();
	expect(screen.queryByText('Imported: 1')).not.toBeInTheDocument();
});

it('keeps a partial revoked import receipt until Close and then retires the scope', async () => {
	const calls: string[] = [];
	const importPaths: string[] = [];
	const dialog = await openImport(calls, ['/api/admin/mailboxes/8/import', (path: string) => {
		importPaths.push(path);
		return Response.json({ imported: 1, failed: [
			{ file: 'partial.eml', error: 'Not imported: administrative authority was revoked during the import.' }
		] });
	}]);
	await chooseImportFile(dialog, 'partial.zip');
	const submit = within(dialog).getByRole('button', { name: 'Import' });
	await fireEvent.click(submit);
	expect(await within(dialog).findByText('Imported: 1')).toBeVisible();
	const items = await within(dialog).findAllByRole('listitem');
	expect(items).toHaveLength(1);
	expect(items[0]).toHaveTextContent('partial.eml');
	expect(items[0]).toHaveTextContent('Import permission changed. This message was not imported.');
	expect(within(dialog).getByRole('combobox', { name: 'Mailbox' })).toBeDisabled();
	expect(within(dialog).getByLabelText('Import file')).toBeDisabled();
	expect(submit).toBeDisabled();
	expect(screen.queryByRole('alert')).not.toBeInTheDocument();
	await fireEvent.click(within(dialog).getAllByRole('button', { name: 'Close' }).at(-1)!);
	await waitFor(() => expect(screen.queryByRole('dialog')).toBeNull());
	expect(await screen.findByRole('alert')).toHaveTextContent(/access/i);
	expect(screen.queryByRole('button', { name: 'Import' })).not.toBeInTheDocument();
	expect(importPaths).toEqual(['/api/admin/mailboxes/8/import']);
});

it('keeps a partial revoked import receipt until Escape and then retires the scope', async () => {
	const calls: string[] = [];
	const importPaths: string[] = [];
	const dialog = await openImport(calls, ['/api/admin/mailboxes/8/import', (path: string) => {
		importPaths.push(path);
		return Response.json({ imported: 1, failed: [
			{ file: 'partial.eml', error: 'Not imported: administrative authority was revoked during the import.' }
		] });
	}]);
	await chooseImportFile(dialog, 'partial.zip');
	const submit = within(dialog).getByRole('button', { name: 'Import' });
	await fireEvent.click(submit);
	expect(await within(dialog).findByText('Imported: 1')).toBeVisible();
	expect(dialog).toHaveTextContent('partial.eml');
	expect(submit).toBeDisabled();
	await fireEvent.keyDown(dialog, { key: 'Escape', code: 'Escape' });
	await waitFor(() => expect(screen.queryByRole('dialog')).toBeNull());
	expect(await screen.findByRole('alert')).toHaveTextContent(/access/i);
	expect(screen.queryByRole('button', { name: 'Import' })).not.toBeInTheDocument();
	expect(importPaths).toEqual(['/api/admin/mailboxes/8/import']);
});

it('renders malformed-message, generic, and index-only import failures distinctly', async () => {
	const calls: string[] = [];
	const importPaths: string[] = [];
	const dialog = await openImport(calls, ['/api/admin/mailboxes/8/import', (path: string) => {
		importPaths.push(path);
		return Response.json({ imported: 0, failed: [
			{ file: 'malformed.eml', error: 'Import failed for this message. The file may be malformed.' },
			{ file: 'generic.eml', error: 'Synthetic unmapped failure' },
			{ index: 2, error: 'Import failed for this message. The file may be malformed.' },
			{ index: 3, error: 'Synthetic unmapped failure' }
		] });
	}]);
	await chooseImportFile(dialog, 'mixed.zip');
	await fireEvent.click(within(dialog).getByRole('button', { name: 'Import' }));
	const items = await within(dialog).findAllByRole('listitem');
	expect(items).toHaveLength(4);
	const parts = items.map((item) => {
		const [name, ...message] = (item.textContent ?? '').split(': ');
		return { name, message: message.join(': ') };
	});
	const malformed = parts.find((part) => part.name === 'malformed.eml');
	const generic = parts.find((part) => part.name === 'generic.eml');
	const malformedIndex = parts.find((part) => part.name?.includes('2'));
	const genericIndex = parts.find((part) => part.name?.includes('3'));
	expect(malformed?.message).toBe('This message may be malformed.');
	expect(generic?.message).toBeTruthy();
	expect(generic?.message).not.toBe(malformed?.message);
	expect(malformedIndex?.name).not.toMatch(/undefined|NaN/);
	expect(malformedIndex?.message).toBe('This message may be malformed.');
	expect(genericIndex?.name).not.toMatch(/undefined|NaN/);
	expect(genericIndex?.message).toBe(generic?.message);
	expect(genericIndex?.message).not.toBe(malformed?.message);
	expect(dialog).not.toHaveTextContent('Synthetic unmapped failure');
	expect(importPaths).toEqual(['/api/admin/mailboxes/8/import']);
});

it('downloads an EML export as a ZIP with its MIME type and filename', async () => {
	const calls: string[] = [];
	const exportPaths: string[] = [];
	const onExport = (path: string) => {
		calls.push(path);
		exportPaths.push(path);
		return new Response('synthetic eml zip fixture', { headers: { 'Content-Type': 'application/zip' } });
	};
	stubFetchRoutes([...baseRoutes(calls), ['/api/admin/mailboxes/8/export?format=eml', onExport]]);
	await mount();
	const dialog = await openDialog('Export');
	await fireEvent.change(within(dialog).getByRole('combobox', { name: 'Mailbox' }), { target: { value: '8' } });
	const format = within(dialog).getByRole('combobox', { name: 'Format' });
	expect(format).toHaveValue('eml');
	await fireEvent.click(within(dialog).getByRole('button', { name: 'Export' }));
	await waitFor(() => expect(downloadBlob).toHaveBeenCalledTimes(1));
	expect(exportPaths).toEqual(['/api/admin/mailboxes/8/export?format=eml']);
	expect(calls.filter((path) => path.endsWith('/api/admin/mailboxes/8/export?format=eml'))).toHaveLength(1);
	expect(calls.some((path) => path.includes('/api/admin/mailboxes/7/export'))).toBe(false);
	expect(calls.some((path) => path.includes('format=mbox'))).toBe(false);
	const blob = downloadBlob.mock.calls[0]?.[0];
	expect(blob).toBeDefined();
	expect((blob as Blob).type).toBe('application/zip');
	expect(await (blob as Blob).text()).toBe('synthetic eml zip fixture');
	expect(downloadBlob.mock.calls[0]?.[1]).toBe('export-8.zip');
});

it.each([401, 403])('retires the whole scope after a %i export rejection', async (status) => {
	const calls: string[] = [];
	const exportPaths: string[] = [];
	const onExport = (path: string) => {
		calls.push(path);
		exportPaths.push(path);
		return Response.json({ error: 'private backend detail' }, { status });
	};
	stubFetchRoutes([...baseRoutes(calls), ['/api/admin/mailboxes/8/export?format=mbox', onExport]]);
	await mount();
	const dialog = await openDialog('Export');
	await fireEvent.change(within(dialog).getByRole('combobox', { name: 'Mailbox' }), { target: { value: '8' } });
	await fireEvent.change(within(dialog).getByRole('combobox', { name: 'Format' }), { target: { value: 'mbox' } });
	await fireEvent.click(within(dialog).getByRole('button', { name: 'Export' }));
	await waitFor(() => expect(screen.queryByRole('dialog')).toBeNull());
	expect(await screen.findByRole('alert')).toHaveTextContent(/access/i);
	expect(screen.queryByText('private backend detail')).not.toBeInTheDocument();
	expect(screen.queryByText('second@example.test · #8')).not.toBeInTheDocument();
	expect(downloadBlob).not.toHaveBeenCalled();
	expect(exportPaths).toEqual(['/api/admin/mailboxes/8/export?format=mbox']);
	expect(calls.filter((path) => path.endsWith('/api/admin/mailboxes/8/export?format=mbox'))).toHaveLength(1);
	expect(screen.queryByRole('button', { name: 'Export' })).not.toBeInTheDocument();
});
