import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { fireEvent, screen, waitFor, within } from '@testing-library/svelte/svelte5';
import { renderAsUser, resetStores } from '$lib/test-utils';

import { jmapSession } from '$lib/stores/session';

function grant() {
	jmapSession.set({ accounts: {}, primaryAccounts: {}, capabilities: {
		'urn:setjoin:params:jmap:mail': { admin: { consoles: ['mail'], permissions: ['mail.security'] } }
	} } as never);
}

const api = vi.hoisted(() => ({ fetch: vi.fn() }));
vi.mock('$lib/admin/client', () => ({ adminFetch: api.fetch }));
import Page from './+page.svelte';

const anchors = [
	{ id: 1, label: 'Expired CA', subjectCn: '', fingerprint: 'aa', domainId: null, notBefore: '2020-01-01', notAfter: '2021-01-01', createdAt: '2020-01-01' },
	{ id: 2, label: 'Current CA', subjectCn: 'Current Root', fingerprint: 'bb', domainId: 1, notBefore: '2026-01-01', notAfter: '2099-01-01', createdAt: '2026-01-01' },
];
function response(data: unknown = {}, ok = true, status = 200) { return { ok, status, json: vi.fn().mockResolvedValue(data) }; }

describe('S/MIME trust anchors', () => {
	beforeEach(() => {
		resetStores(); vi.clearAllMocks();
		api.fetch.mockImplementation(async (path: string) => path === '/admin/smime/trust-anchors' ? response({ anchors }) : response({}));
	});
	afterEach(() => resetStores());

	it('renders expiration states, imports a file, and deletes an anchor', async () => {
		await renderAsUser(Page, {}, { isAdmin: true });
		grant();
		expect(await screen.findByText('Expired CA')).toBeInTheDocument();
		const region = screen.getByRole('region', { name: 'S/MIME Trust Anchors' });
		expect(region).toHaveAttribute('tabindex', '0');
		expect(within(region).getByText('Current Root')).toBeInTheDocument();
		expect(screen.getByText('Expired')).toBeInTheDocument();

		const file = new File(['certificate'], 'root.pem', { type: 'application/x-pem-file' });
		await fireEvent.change(screen.getByLabelText('Root certificate (PEM)'), { target: { files: [file] } });
		await fireEvent.input(screen.getByLabelText('Label'), { target: { value: 'Imported CA' } });
		await fireEvent.click(screen.getAllByRole('button', { name: 'Import' })[0]);
		await waitFor(() => expect(api.fetch).toHaveBeenCalledWith('/admin/smime/trust-anchors', expect.objectContaining({ method: 'POST' })));

		await fireEvent.click(screen.getAllByRole('button', { name: 'Delete' })[0]);
		const dialog = screen.getByRole('dialog', { name: 'Delete' });
		await fireEvent.click(within(dialog).getByRole('button', { name: 'Delete' }));
		await waitFor(() => expect(api.fetch).toHaveBeenCalledWith('/admin/smime/trust-anchors/1', expect.objectContaining({ method: 'DELETE' })));
	});

	it('retries failed and malformed lists before confirming an empty list', async () => {
		api.fetch.mockResolvedValueOnce(response({ error: 'load denied' }, false, 403));
		await renderAsUser(Page, {}, { isAdmin: true });
		expect(await screen.findByRole('alert')).toHaveTextContent('load denied');
		expect(screen.queryByText(/No trust anchors/)).toBeNull();
		api.fetch.mockResolvedValueOnce(response({})).mockResolvedValueOnce(response({ anchors: [] }));
		await fireEvent.click(screen.getByRole('button', { name: 'Retry' }));
		expect(await screen.findByRole('alert')).toHaveTextContent('Invalid trust anchor list');
		await fireEvent.click(screen.getByRole('button', { name: 'Retry' }));
		expect(await screen.findByText(/No trust anchors/)).toBeInTheDocument();
	});

	it('requires mail.security and keeps the target and rejection inside the dialog for retry', async () => {
		await renderAsUser(Page, {}, { isAdmin: true });
		await screen.findByText('Current Root');
		const trigger = screen.getAllByRole('button', { name: 'Delete' })[1];
		expect(trigger).toBeDisabled();
		grant();
		await waitFor(() => expect(trigger).toBeEnabled());
		await fireEvent.click(trigger);
		const dialog = within(screen.getByRole('dialog'));
		api.fetch.mockResolvedValueOnce(response({ detail: 'Still in use' }, false, 409));
		await fireEvent.click(dialog.getByRole('button', { name: 'Delete' }));
		expect(await dialog.findByRole('alert')).toHaveTextContent('Still in use');
		expect(dialog.getByText('Current CA')).toBeInTheDocument();
		await fireEvent.click(dialog.getByRole('button', { name: 'Delete' }));
		await waitFor(() => expect(screen.queryByRole('dialog')).toBeNull());
		expect(api.fetch.mock.calls.filter(([path]) => path.endsWith('/2'))).toHaveLength(2);
	});
});
