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
	{ id: 1, label: 'Expired CA', subjectCn: '', fingerprint: 'a'.repeat(64), domainId: null, notBefore: '2020-01-01', notAfter: '2021-01-01', createdAt: '2020-01-01' },
	{ id: 2, label: 'Current CA', subjectCn: 'Current Root', fingerprint: 'b'.repeat(64), domainId: 1, notBefore: '2026-01-01', notAfter: '2099-01-01', createdAt: '2026-01-01' },
];
function response(data: unknown) { return Response.json(data); }
function httpError(status: number, message: string) { return Object.assign(new Error(message), { status }); }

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

		await waitFor(() => expect(screen.getAllByRole('button', { name: 'Delete' })[0]).toBeEnabled());
		await fireEvent.click(screen.getAllByRole('button', { name: 'Delete' })[0]);
		const dialog = screen.getByRole('dialog', { name: 'Delete' });
		await fireEvent.click(within(dialog).getByRole('button', { name: 'Delete' }));
		await waitFor(() => expect(api.fetch).toHaveBeenCalledWith('/admin/smime/trust-anchors/1', expect.objectContaining({ method: 'DELETE' })));
	});

	it('retries failed and malformed lists before confirming an empty list', async () => {
		api.fetch.mockRejectedValueOnce(httpError(403, 'load denied'));
		await renderAsUser(Page, {}, { isAdmin: true });
		expect(await screen.findByRole('alert')).toHaveTextContent('load denied');
		expect(screen.queryByText(/No trust anchors/)).toBeNull();
		api.fetch.mockResolvedValueOnce(response({})).mockResolvedValueOnce(response({ anchors: [] }));
		await fireEvent.click(screen.getByRole('button', { name: 'Retry' }));
		expect(await screen.findByRole('alert')).toHaveTextContent('Invalid trust anchor list');
		await fireEvent.click(screen.getByRole('button', { name: 'Retry' }));
		expect(await screen.findByText(/No trust anchors/)).toBeInTheDocument();
	});

	it.each(['2099-02-29', '2099-02-29T00:00:00Z', 2099])('rejects an invalid trust anchor expiry %s', async (notAfter) => {
		api.fetch.mockResolvedValueOnce(response({ anchors: [{ ...anchors[0], notAfter }] }));
		await renderAsUser(Page, {}, { isAdmin: true });
		grant();
		expect(await screen.findByRole('alert')).toHaveTextContent('Invalid trust anchor list');
		expect(screen.queryByRole('button', { name: 'Delete' })).toBeNull();
	});

	it('rejects duplicate anchor IDs before rendering and accepts a valid retry', async () => {
		api.fetch.mockResolvedValueOnce(response({ anchors: [anchors[0], { ...anchors[1], id: anchors[0].id }] }));
		await renderAsUser(Page, {}, { isAdmin: true });
		grant();
		expect(await screen.findByRole('alert')).toHaveTextContent('Invalid trust anchor list');
		expect(screen.queryByRole('button', { name: 'Delete' })).toBeNull();
		await fireEvent.click(screen.getByRole('button', { name: 'Retry' }));
		expect(await screen.findByText('Current CA')).toBeInTheDocument();
	});

	it.each([undefined, '', 'aa', 'z'.repeat(64)])('blocks confirmation for invalid fingerprint %s', async (fingerprint) => {
		api.fetch.mockResolvedValueOnce(response({ anchors: [{ ...anchors[0], fingerprint }] }));
		await renderAsUser(Page, {}, { isAdmin: true });
		grant();
		expect(await screen.findByRole('alert')).toHaveTextContent('Invalid trust anchor list');
		expect(screen.queryByRole('button', { name: 'Delete' })).toBeNull();
	});

	it.each([
		{ failure: new Error('Timeout'), removed: true },
		{ failure: httpError(503, 'Unavailable'), removed: false }
	])('requires readback after $failure.message before any new confirmation', async ({ failure, removed }) => {
		await renderAsUser(Page, {}, { isAdmin: true });
		grant();
		await screen.findByText('Current Root');
		await fireEvent.click(screen.getAllByRole('button', { name: 'Delete' })[1]);
		api.fetch.mockRejectedValueOnce(failure)
			.mockRejectedValueOnce(httpError(503, 'Read failed'))
			.mockResolvedValueOnce(response({ anchors: removed ? anchors.slice(0, 1) : anchors }));
		await fireEvent.click(within(screen.getByRole('dialog')).getByRole('button', { name: 'Delete' }));
		expect(await screen.findByRole('alert')).toHaveTextContent('Could not confirm deletion of Current CA');
		expect(screen.queryByRole('button', { name: 'Delete' })).toBeNull();
		await fireEvent.click(screen.getByRole('button', { name: 'Retry' }));
		expect(await screen.findByRole('alert')).toHaveTextContent('Read failed');
		expect(screen.queryByRole('button', { name: 'Delete' })).toBeNull();
		await fireEvent.click(screen.getByRole('button', { name: 'Retry' }));
		await screen.findByText('Expired CA');
		expect(api.fetch.mock.calls.map(([, options]) => options.method ?? 'GET')).toEqual(['GET', 'DELETE', 'GET', 'GET']);
		if (removed) {
			expect(screen.queryByText('Current CA')).toBeNull();
		} else {
			await fireEvent.click(screen.getAllByRole('button', { name: 'Delete' })[1]);
			expect(within(screen.getByRole('dialog')).getByText(anchors[1].fingerprint)).toBeInTheDocument();
		}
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
		api.fetch.mockRejectedValueOnce(httpError(409, 'Still in use'));
		await fireEvent.click(dialog.getByRole('button', { name: 'Delete' }));
		expect(await dialog.findByRole('alert')).toHaveTextContent('Still in use');
		expect(dialog.getByText('Current CA')).toBeInTheDocument();
		await fireEvent.click(dialog.getByRole('button', { name: 'Delete' }));
		await waitFor(() => expect(screen.queryByRole('dialog')).toBeNull());
		expect(api.fetch.mock.calls.filter(([path]) => path.endsWith('/2'))).toHaveLength(2);
	});
});
