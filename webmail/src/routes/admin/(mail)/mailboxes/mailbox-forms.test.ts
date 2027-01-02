import { afterEach, expect, it, vi } from 'vitest';
import { fireEvent, screen, waitFor, within } from '@testing-library/svelte/svelte5';
import { renderAsUser, resetStores, stubFetchRoutes } from '$lib/test-utils';
import { jmapSession, sessionResolved } from '$lib/stores/session';
import Page from './+page.svelte';

const mailbox = {
	id: 7, userId: 3, userEmail: 'alice@example.test', email: 'archive@example.test',
	displayName: 'Archive', type: 'personal', isPrimary: false, quotaBytes: 1024, usedBytes: 512,
	enabled: false, createdAt: '2026-01-01T00:00:00Z', domainName: 'example.test',
	litigationHold: true, deletedPurgeDays: 60, spamPurgeDays: 0
};

afterEach(() => {
	vi.unstubAllGlobals();
	sessionResolved.set(false);
	resetStores();
});

async function openMailboxes(overrides: Record<string, unknown> = {}, response?: Promise<Response>) {
	const writes: unknown[] = [];
	const save = (path: string, init: RequestInit) => {
		writes.push([init.method, path, JSON.parse(String(init.body))]);
		if (response) return response;
		return init.method === 'POST' ? Response.json({ id: 8 }, { status: 201 }) : new Response(null, { status: 204 });
	};
	stubFetchRoutes([
		['/api/admin/users?', [{ id: 3, email: 'alice@example.test' }]],
		['/api/admin/mailboxes?', [{ ...mailbox, ...overrides }]],
		['/api/admin/mailboxes', save]
	]);
	sessionResolved.set(true);
	await renderAsUser(Page, {}, { isAdmin: true });
	jmapSession.update((current) => {
		if (!current) throw new Error('Expected a mounted member session');
		return { ...current, capabilities: { ...current.capabilities,
			'urn:setjoin:params:jmap:mail': { admin: { consoles: ['mail'], permissions: ['domains.read', 'users.read', 'users.create'] } }
		} };
	});
	await screen.findByRole('button', { name: 'Edit' });
	return writes;
}

it('renames a held mailbox without writing unchanged flags or quota and keeps both purge settings', async () => {
	const writes = await openMailboxes();
	await fireEvent.click(screen.getByRole('button', { name: 'Edit' }));
	const dialog = within(screen.getByRole('dialog'));
	expect(dialog.getByLabelText('Litigation hold')).toBeChecked();
	expect(dialog.getByLabelText('Enabled')).not.toBeChecked();
	expect(dialog.getByLabelText('Name')).toHaveValue('Archive');
	await fireEvent.input(dialog.getByLabelText('Name'), { target: { value: 'Renamed' } });
	await fireEvent.click(dialog.getByRole('button', { name: 'Save' }));
	await waitFor(() => expect(screen.queryByRole('dialog')).not.toBeInTheDocument());
	expect(writes).toEqual([['PUT', '/api/admin/mailboxes/7', {
		displayName: 'Renamed', deletedPurgeDays: 60, spamPurgeDays: 0
	}]]);
});

it.each(['litigationHold', 'spamPurgeDays', 'deletedPurgeDays'])(
	'does not assume defaults when the mailbox response omits %s', async (field) => {
		const writes = await openMailboxes({ [field]: undefined });
		await fireEvent.click(screen.getByRole('button', { name: 'Edit' }));
		expect(screen.getByRole('alert')).toHaveTextContent('Mailbox retention settings are unavailable');
		expect(screen.queryByRole('button', { name: 'Save' })).not.toBeInTheDocument();
		expect(writes).toEqual([]);
	}
);

it.each([undefined, '0', ''])('requires a mailbox address and creates a personal mailbox with quota input %j', async (quota) => {
	const writes = await openMailboxes();
	await fireEvent.click(screen.getByRole('button', { name: 'New mailbox' }));
	const dialog = within(screen.getByRole('dialog'));
	await fireEvent.change(dialog.getByLabelText('User'), { target: { value: '3' } });
	await fireEvent.input(dialog.getByLabelText('Name'), { target: { value: ' Project ' } });
	const address = dialog.getByLabelText('Email address');
	const create = dialog.getByRole('button', { name: 'Create' });
	await fireEvent.input(address, { target: { value: 'no-domain' } });
	await fireEvent.click(create);
	expect(address).toHaveAttribute('aria-invalid', 'true');
	expect(writes).toEqual([]);
	await fireEvent.input(address, { target: { value: 'project@example.test' } });
	if (quota !== undefined) await fireEvent.input(dialog.getByLabelText('Quota (bytes)'), { target: { value: quota } });
	await fireEvent.click(create);
	await waitFor(() => expect(screen.queryByRole('dialog')).not.toBeInTheDocument());
	expect(writes).toEqual([['POST', '/api/admin/mailboxes', {
		userId: 3, email: 'project@example.test', type: 'personal', displayName: 'Project',
		...(quota === '' ? {} : { quotaBytes: quota === '0' ? 0 : 5368709120 })
	}]]);
});

it.each(['New mailbox', 'Edit'])('keeps %s errors inside the dialog and prevents duplicate submissions', async (action) => {
	const pending = Promise.withResolvers<Response>();
	const writes = await openMailboxes({}, pending.promise);
	await fireEvent.click(screen.getByRole('button', { name: action }));
	const dialog = within(screen.getByRole('dialog'));
	if (action === 'New mailbox') {
		await fireEvent.change(dialog.getByLabelText('User'), { target: { value: '3' } });
		await fireEvent.input(dialog.getByLabelText('Email address'), { target: { value: 'project@example.test' } });
	}
	await fireEvent.input(dialog.getByLabelText('Name'), { target: { value: 'Work' } });
	const submit = dialog.getByRole('button', { name: action === 'Edit' ? 'Save' : 'Create' });
	await fireEvent.click(submit);
	expect(submit).toBeDisabled();
	expect(dialog.getByLabelText('Name')).toBeDisabled();
	pending.resolve(Response.json({
		type: 'about:blank', title: 'Bad Request', status: 400,
		detail: 'invalid JSON', instance: action === 'Edit' ? '/admin/mailboxes/7' : '/admin/mailboxes'
	}, { status: 400, headers: { 'Content-Type': 'application/problem+json' } }));
	expect(await dialog.findByRole('alert')).toHaveTextContent('Could not confirm the mailbox change. Check the mailbox before trying again.');
	expect(dialog.queryByText(/invalid JSON/)).not.toBeInTheDocument();
	expect(dialog.getByLabelText('Name')).toHaveValue('Work');
	expect(submit).toBeEnabled();
	expect(writes).toHaveLength(1);
});

it('rejects fractional days and quota, then applies explicit zero, inherited purge and flag edits', async () => {
	const writes = await openMailboxes({ deletedPurgeDays: null, spamPurgeDays: 14 });
	await fireEvent.click(screen.getByRole('button', { name: 'Edit' }));
	const dialog = within(screen.getByRole('dialog'));
	const deleted = dialog.getByLabelText('Deleted items purge (days)');
	const spam = dialog.getByLabelText('Spam purge (days)');
	const quota = dialog.getByLabelText('Quota (bytes)');
	const submit = dialog.getByRole('button', { name: 'Save' });
	expect(deleted).toHaveValue(null);
	await fireEvent.input(deleted, { target: { value: '1.5' } });
	await fireEvent.input(spam, { target: { value: '1.0000000000000001' } });
	await fireEvent.input(quota, { target: { value: '4096.5' } });
	await fireEvent.click(submit);
	expect(deleted).toHaveAttribute('aria-invalid', 'true');
	expect(spam).toHaveAttribute('aria-invalid', 'true');
	expect(quota).toHaveAttribute('aria-invalid', 'true');
	expect(writes).toEqual([]);
	await fireEvent.input(deleted, { target: { value: '0' } });
	await fireEvent.input(spam, { target: { value: '' } });
	await fireEvent.input(quota, { target: { value: '4096' } });
	await fireEvent.click(dialog.getByLabelText('Enabled'));
	await fireEvent.click(dialog.getByLabelText('Litigation hold'));
	await fireEvent.click(submit);
	await waitFor(() => expect(screen.queryByRole('dialog')).not.toBeInTheDocument());
	expect(writes).toEqual([['PUT', '/api/admin/mailboxes/7', {
		deletedPurgeDays: 0, spamPurgeDays: null, quotaBytes: 4096, enabled: true, litigationHold: false
	}]]);
});
