import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { fireEvent, screen, waitFor, within } from '@testing-library/svelte/svelte5';
import { renderAsUser, resetStores } from '$lib/test-utils';
import { jmapSession } from '$lib/stores/session';
import { clearToasts, toasts } from '$lib/components/ui';

const api = vi.hoisted(() => ({ fetch: vi.fn() }));
vi.mock('$lib/admin/client', () => ({ adminFetch: api.fetch }));

import Page from './+page.svelte';

const subscriptions = [
	{ id: 7, url: 'https://hooks.example.test/active', eventTypes: ['user.created', 'mail.sent'], isActive: true },
	{ id: 8, url: 'https://hooks.example.test/off', eventTypes: [], isActive: false },
];

const eventCatalog = [
	{ type: 'user.created', category: 'admin', source: 'mailserver/auth' },
	{ type: 'mail.sent', category: 'mailbox', source: 'mailserver/gateway' },
	{ type: 'calendar.invitation', category: 'mailbox', source: 'mailserver/gateway' },
	{ type: 'mailwork.completed', category: 'mailbox', source: 'mailserver/mailwork' },
];

let currentSubscriptions: typeof subscriptions = [];

function deferred<T>() {
	let resolve!: (value: T) => void;
	const promise = new Promise<T>((res) => { resolve = res; });
	return { promise, resolve };
}

function response(data: unknown = {}, ok = true) {
	return { ok, json: vi.fn().mockResolvedValue(data) };
}

function grant() {
	jmapSession.set({ accounts: {}, primaryAccounts: {}, capabilities: {
		'urn:setjoin:params:jmap:mail': { admin: { consoles: ['system'], permissions: ['system.config'] } }
	} } as never);
}

describe('admin webhooks workflows', () => {
	beforeEach(() => {
		resetStores();
		clearToasts();
		vi.clearAllMocks();
		currentSubscriptions = subscriptions.map((sub) => ({ ...sub, eventTypes: [...sub.eventTypes] }));
		vi.stubGlobal('confirm', vi.fn(() => { throw new Error('confirm() must not be called'); }));
		api.fetch.mockImplementation(async (path: string, init?: RequestInit) => {
			if (path === '/admin/webhooks' && !init) return response(currentSubscriptions);
			if (path === '/admin/webhooks/events') return response(eventCatalog);
			if (path === '/admin/webhooks/7/deliveries') return response([
				{ eventType: 'user.created', status: 'success', responseCode: 204, latencyMs: 15, createdAt: '2026-07-23T01:00:00Z' },
				{ eventType: 'mail.sent', status: 'failed', responseCode: 500, latencyMs: 0, createdAt: '2026-07-23T01:01:00Z' },
				{ eventType: 'mail.received', status: 'queued', responseCode: 0, latencyMs: null, createdAt: '2026-07-23T01:02:00Z' },
			]);
			if (path === '/admin/webhooks/7/rotate-secret') return response({ secret: 'rotated-secret' });
			if (path === '/admin/webhooks' && init?.method === 'POST') {
				const body = JSON.parse(String(init.body)) as { url: string; eventTypes: string[] };
				const created = { id: 9, url: body.url, eventTypes: body.eventTypes, isActive: true };
				currentSubscriptions = [...currentSubscriptions, created];
				return response({ id: created.id, scope: 'self', secret: 'created-secret', url: created.url });
			}
			return response({});
		});
	});

	afterEach(() => {
		vi.unstubAllGlobals();
		clearToasts();
		resetStores();
	});

	it('loads subscriptions, delivery variants, the catalog, and rotates a secret', async () => {
		await renderAsUser(Page, {}, { isAdmin: true });
		grant();
		await screen.findByText('https://hooks.example.test/active');
		expect(screen.getByText('2 events')).toBeInTheDocument();
		expect(screen.getByText('Off')).toBeInTheDocument();

		await fireEvent.click(screen.getAllByRole('button', { name: 'Log' })[0]);
		await screen.findByText('user.created');
		expect(screen.getByText('204')).toBeInTheDocument();
		expect(screen.getAllByText('—')).not.toHaveLength(0);

		await fireEvent.click(screen.getAllByRole('button', { name: 'Rotate' })[0]);
		const rotateDialog = await screen.findByRole('dialog', { name: 'Rotate signing secret' });
		expect(within(rotateDialog).getByText('https://hooks.example.test/active')).toBeInTheDocument();
		expect(within(rotateDialog).getByText('user.created, mail.sent')).toBeInTheDocument();
		expect(within(rotateDialog).getByText(/takes effect only after the rotation succeeds/i)).toBeInTheDocument();
		expect(within(rotateDialog).getByText(/copy the new secret into the receiver/i)).toBeInTheDocument();
		expect(api.fetch.mock.calls.filter(([path]) => String(path).includes('rotate-secret'))).toHaveLength(0);
		await fireEvent.click(within(rotateDialog).getByRole('button', { name: 'Rotate secret' }));
		const rotated = await screen.findByRole('dialog', { name: 'Secret rotated' });
		expect(within(rotated).getByText('rotated-secret')).toBeInTheDocument();
		await fireEvent.click(within(rotated).getByRole('button', { name: 'Done' }));
		// The show-once secret is dropped when the receipt closes and never re-rendered.
		await fireEvent.click(screen.getAllByRole('button', { name: 'Rotate' })[0]);
		const reopened = await screen.findByRole('dialog', { name: 'Rotate signing secret' });
		expect(within(reopened).queryByText('rotated-secret')).not.toBeInTheDocument();
		expect(api.fetch.mock.calls.filter(([path]) => String(path).includes('rotate-secret'))).toHaveLength(1);
		await fireEvent.click(within(reopened).getByRole('button', { name: 'Cancel' }));
		expect(screen.queryByRole('dialog')).toBeNull();
		expect(api.fetch.mock.calls.filter(([path]) => String(path).includes('rotate-secret'))).toHaveLength(1);

		await fireEvent.click(screen.getByRole('tab', { name: 'Event catalog' }));
		expect(screen.getByText('calendar.invitation')).toBeInTheDocument();
		expect(screen.getByText('mailwork.completed')).toBeInTheDocument();
		expect(screen.getByText(/"mailboxId":"<opaque>"/)).toBeInTheDocument();
	});

	it('creates and deletes subscriptions and surfaces server failures', async () => {
		await renderAsUser(Page, {}, { isAdmin: true });
		grant();
		await screen.findByText('https://hooks.example.test/active');

		await fireEvent.click(screen.getByRole('button', { name: 'New webhook' }));
		const dialog = screen.getByRole('dialog', { name: 'New webhook' });
		const create = within(dialog).getByRole('button', { name: 'Create' });
		expect(create).toBeDisabled();
		await fireEvent.input(within(dialog).getByLabelText('Destination URL'), { target: { value: 'https://new.example.test/hook' } });
		await fireEvent.click(within(dialog).getByRole('button', { name: 'user.created' }));
		expect(create).toBeEnabled();
		await fireEvent.click(create);
		await waitFor(() => expect(api.fetch).toHaveBeenCalledWith('/admin/webhooks', expect.objectContaining({
			method: 'POST', body: JSON.stringify({ url: 'https://new.example.test/hook', eventTypes: ['user.created'] })
		})));
		expect(await within(dialog).findByText('created-secret')).toBeInTheDocument();
		const receipt = within(dialog).getByText('Status').closest('dl');
		if (!receipt) throw new Error('creation receipt missing');
		expect(await within(receipt).findByText('Active')).toBeInTheDocument();
		expect(within(receipt).getByText('https://new.example.test/hook')).toBeInTheDocument();
		expect(within(receipt).getByText('Your account only')).toBeInTheDocument();
		expect(await within(screen.getByRole('table')).findByText('https://new.example.test/hook')).toBeInTheDocument();
		await waitFor(() => expect(within(dialog).getByRole('button', { name: 'user.created' })).toBeEnabled());
		await fireEvent.click(within(dialog).getByRole('button', { name: 'user.created' }));

		api.fetch.mockResolvedValueOnce(response({ error: 'invalid endpoint' }, false));
		await fireEvent.input(within(dialog).getByLabelText('Destination URL'), { target: { value: 'https://bad.example.test' } });
		await fireEvent.click(within(dialog).getByRole('button', { name: 'mail.sent' }));
		await fireEvent.click(within(dialog).getByRole('button', { name: 'Create' }));
		expect(await within(dialog).findByRole('alert')).toHaveTextContent('invalid endpoint');
		await fireEvent.click(within(dialog).getByRole('button', { name: 'Cancel' }));

		api.fetch.mockResolvedValueOnce(response({}, false));
		await fireEvent.click(screen.getAllByRole('button', { name: 'Delete' })[0]);
		const deleteDialog = await screen.findByRole('dialog');
		expect(deleteDialog).toHaveTextContent(/Deliveries to its endpoint will stop/i);
		await fireEvent.click(within(deleteDialog).getByRole('button', { name: 'Delete' }));
		await waitFor(() => expect(api.fetch).toHaveBeenCalledWith('/admin/webhooks/7', { method: 'DELETE' }));
	});

	it('honors a cancelled deletion Dialog and reports rotate failure', async () => {
		await renderAsUser(Page, {}, { isAdmin: true });
		grant();
		await screen.findByText('https://hooks.example.test/active');
		await fireEvent.click(screen.getAllByRole('button', { name: 'Delete' })[0]);
		const deleteDialog = await screen.findByRole('dialog');
		await fireEvent.click(within(deleteDialog).getByRole('button', { name: 'Cancel' }));
		expect(screen.queryByRole('dialog')).toBeNull();
		expect(api.fetch).not.toHaveBeenCalledWith('/admin/webhooks/7', expect.anything());

		await fireEvent.click(screen.getAllByRole('button', { name: 'Rotate' })[0]);
		const rotateDialog = await screen.findByRole('dialog', { name: 'Rotate signing secret' });
		expect(api.fetch.mock.calls.filter(([path]) => String(path).includes('rotate-secret'))).toHaveLength(0);
		api.fetch.mockResolvedValueOnce(response({}, false));
		await fireEvent.click(within(rotateDialog).getByRole('button', { name: 'Rotate secret' }));
		expect(await within(rotateDialog).findByRole('alert')).toHaveTextContent(
			'Could not rotate the signing secret.',
		);
		expect(screen.queryByRole('dialog', { name: 'Secret rotated' })).not.toBeInTheDocument();
		expect(within(rotateDialog).getByRole('button', { name: 'Rotate secret' })).toBeEnabled();
		expect(api.fetch.mock.calls.filter(([path]) => String(path).includes('rotate-secret'))).toHaveLength(1);
		await fireEvent.click(within(rotateDialog).getByRole('button', { name: 'Cancel' }));
		expect(screen.queryByRole('dialog')).toBeNull();
	});

	it('rotates only after confirmation, sends one request while pending, and never shows a stale completion', async () => {
		const pending = deferred<ReturnType<typeof response>>();
		let rotateCalls = 0;
		api.fetch.mockImplementation(async (path: string, init?: RequestInit) => {
			if (path === '/admin/webhooks' && !init) return response(currentSubscriptions);
			if (path === '/admin/webhooks/events') return response(eventCatalog);
			if (path === '/admin/webhooks/7/rotate-secret') {
				rotateCalls += 1;
				return pending.promise;
			}
			return response({});
		});
		await renderAsUser(Page, {}, { isAdmin: true });
		grant();
		await screen.findByText('https://hooks.example.test/active');

		await fireEvent.click(screen.getAllByRole('button', { name: 'Rotate' })[0]);
		const dialog = await screen.findByRole('dialog', { name: 'Rotate signing secret' });
		const confirm = within(dialog).getByRole('button', { name: 'Rotate secret' });
		await fireEvent.click(confirm);
		await fireEvent.click(confirm);
		expect(rotateCalls).toBe(1);
		expect(confirm).toBeDisabled();
		expect(within(dialog).getByRole('button', { name: 'Cancel' })).toBeDisabled();
		expect(screen.queryByRole('dialog', { name: 'Secret rotated' })).not.toBeInTheDocument();

		pending.resolve(response({ secret: 'single-flight-secret' }));
		const rotated = await screen.findByRole('dialog', { name: 'Secret rotated' });
		expect(within(rotated).getByText('single-flight-secret')).toBeInTheDocument();
		await fireEvent.click(within(rotated).getByRole('button', { name: 'Done' }));
		expect(screen.queryByRole('dialog')).toBeNull();
		expect(rotateCalls).toBe(1);
	});

	it('shows the delete target and event scope, and keeps the subscription, log and dialog after failed or thrown deletion', async () => {
		const activeUrl = 'https://hooks.example.test/active';
		let mode: 'fail' | 'throw' | 'ok' = 'fail';
		let deleteCalls = 0;
		api.fetch.mockImplementation(async (path: string, init?: RequestInit) => {
			if (path === '/admin/webhooks' && !init) return response(currentSubscriptions);
			if (path === '/admin/webhooks/events') return response(eventCatalog);
			if (path === '/admin/webhooks/7/deliveries') return response([
				{ eventType: 'user.created', status: 'success', responseCode: 204, latencyMs: 15, createdAt: '2026-07-23T01:00:00Z' },
			]);
			if (path === '/admin/webhooks/7' && init?.method === 'DELETE') {
				deleteCalls += 1;
				if (mode === 'fail') return response({ error: 'delete denied' }, false);
				if (mode === 'throw') throw new Error('network down');
				currentSubscriptions = currentSubscriptions.filter((sub) => sub.id !== 7);
				return response({});
			}
			return response({});
		});
		await renderAsUser(Page, {}, { isAdmin: true });
		grant();
		await screen.findByText(activeUrl);
		await fireEvent.click(within(rowFor(activeUrl)).getByRole('button', { name: 'Log' }));
		expect(await screen.findByText('user.created')).toBeInTheDocument();

		await fireEvent.click(within(rowFor(activeUrl)).getByRole('button', { name: 'Delete' }));
		let dialog = await screen.findByRole('dialog', { name: 'Delete Webhook' });
		expect(within(dialog).getByText(activeUrl)).toBeInTheDocument();
		expect(within(dialog).getByText('user.created, mail.sent')).toBeInTheDocument();
		expect(within(dialog).getByText('Active')).toBeInTheDocument();
		expect(dialog).toHaveTextContent(/Deliveries to its endpoint will stop/i);
		await fireEvent.click(within(dialog).getByRole('button', { name: 'Cancel' }));
		expect(screen.queryByRole('dialog')).toBeNull();
		expect(deleteCalls).toBe(0);

		await fireEvent.click(within(rowFor(activeUrl)).getByRole('button', { name: 'Delete' }));
		dialog = await screen.findByRole('dialog', { name: 'Delete Webhook' });
		await fireEvent.click(within(dialog).getByRole('button', { name: 'Delete' }));
		expect(await within(dialog).findByRole('alert')).toHaveTextContent('Failed to delete webhook');
		expect(deleteCalls).toBe(1);
		expect(rowFor(activeUrl)).toBeInTheDocument();
		expect(screen.getByText('user.created')).toBeInTheDocument();
		expect(within(dialog).getByRole('button', { name: 'Delete' })).toBeEnabled();

		mode = 'throw';
		await fireEvent.click(within(dialog).getByRole('button', { name: 'Delete' }));
		await waitFor(() => expect(deleteCalls).toBe(2));
		await waitFor(() => expect(within(dialog).getByRole('alert')).toHaveTextContent('Failed to delete webhook'));
		expect(rowFor(activeUrl)).toBeInTheDocument();
		expect(screen.getByText('user.created')).toBeInTheDocument();

		mode = 'ok';
		await fireEvent.click(within(dialog).getByRole('button', { name: 'Delete' }));
		await waitFor(() => expect(deleteCalls).toBe(3));
		await waitFor(() => expect(screen.queryByRole('dialog')).toBeNull());
		await waitFor(() => expect(screen.queryByText(activeUrl)).not.toBeInTheDocument());
		expect(screen.queryByText('user.created')).not.toBeInTheDocument();
		expect(screen.getByText('https://hooks.example.test/off')).toBeInTheDocument();
		expect(toasts.some((item) => item.message === 'Webhook deleted')).toBe(true);
	});

	it('clears the deleted subscription and log, fences a late log response, and sends one delete while pending', async () => {
		const activeUrl = 'https://hooks.example.test/active';
		const deletePending = deferred<ReturnType<typeof response>>();
		const logPending = deferred<ReturnType<typeof response>>();
		let deleteCalls = 0;
		api.fetch.mockImplementation(async (path: string, init?: RequestInit) => {
			if (path === '/admin/webhooks' && !init) {
				return response(currentSubscriptions.map((sub) => ({ ...sub, eventTypes: [...sub.eventTypes] })));
			}
			if (path === '/admin/webhooks/events') return response(eventCatalog);
			if (path === '/admin/webhooks/7/deliveries') return logPending.promise;
			if (path === '/admin/webhooks/7' && init?.method === 'DELETE') {
				deleteCalls += 1;
				return deletePending.promise;
			}
			return response({});
		});
		await renderAsUser(Page, {}, { isAdmin: true });
		grant();
		await screen.findByText(activeUrl);
		await fireEvent.click(within(rowFor(activeUrl)).getByRole('button', { name: 'Log' }));
		expect(await screen.findByText('Delivery log — ' + activeUrl)).toBeInTheDocument();

		await fireEvent.click(within(rowFor(activeUrl)).getByRole('button', { name: 'Delete' }));
		const dialog = await screen.findByRole('dialog', { name: 'Delete Webhook' });
		const confirm = within(dialog).getByRole('button', { name: 'Delete' });
		await fireEvent.click(confirm);
		await fireEvent.click(confirm);
		expect(deleteCalls).toBe(1);
		expect(confirm).toBeDisabled();
		expect(within(dialog).getByRole('button', { name: 'Cancel' })).toBeDisabled();

		currentSubscriptions = currentSubscriptions.filter((sub) => sub.id !== 7);
		deletePending.resolve(response({}));
		await waitFor(() => expect(screen.queryByRole('dialog')).toBeNull());
		await waitFor(() => expect(screen.queryByText(activeUrl)).not.toBeInTheDocument());
		expect(screen.queryByText('Delivery log — ' + activeUrl)).not.toBeInTheDocument();
		expect(screen.queryByText('user.created')).not.toBeInTheDocument();

		logPending.resolve(response([
			{ eventType: 'user.created', status: 'success', responseCode: 204, latencyMs: 9, createdAt: '2026-07-23T02:00:00Z' },
		]));
		await Promise.resolve();
		await Promise.resolve();
		await Promise.resolve();
		await waitFor(() => {
			expect(screen.queryByText('user.created')).not.toBeInTheDocument();
			expect(screen.queryByText(/Delivery log/)).not.toBeInTheDocument();
			expect(screen.getByText('https://hooks.example.test/off')).toBeInTheDocument();
		});
	});

	function rowFor(url: string): HTMLElement {
		const row = screen
			.getAllByText(url)
			.map((cell) => cell.closest('tr'))
			.find((candidate): candidate is HTMLTableRowElement =>
				candidate !== null && within(candidate).queryByRole('button', { name: 'Log' }) !== null,
			);
		if (!row) throw new Error(`No subscription row for ${url}`);
		return row;
	}

	it('keeps the current webhook delivery log when an earlier log arrives late', async () => {
		const alphaUrl = 'https://alpha.events.test/hook';
		const betaUrl = 'https://beta.events.test/hook';
		const list = [
			{ id: 7, url: alphaUrl, eventTypes: ['user.created'], isActive: true },
			{ id: 8, url: betaUrl, eventTypes: ['mail.sent'], isActive: true },
		];
		let resolveAlpha: (value: ReturnType<typeof response>) => void = () => {};
		const alphaDeliveries = new Promise<ReturnType<typeof response>>((resolve) => {
			resolveAlpha = resolve;
		});

		api.fetch.mockImplementation(async (path: string, init?: RequestInit) => {
			if (path === '/admin/webhooks' && !init) return response(list);
			if (path === '/admin/webhooks/events') return response([
				{ type: 'user.created', category: 'admin', source: 'mailserver/auth' },
				{ type: 'mail.sent', category: 'mailbox', source: 'mailserver/gateway' },
				{ type: 'calendar.invitation', category: 'mailbox', source: 'mailserver/gateway' },
			]);
			if (path === '/admin/webhooks/7/deliveries') return alphaDeliveries;
			if (path === '/admin/webhooks/8/deliveries') return response([
				{ eventType: 'mail.sent', status: 'success', responseCode: 204, latencyMs: 12, createdAt: '2026-07-23T02:00:00Z' },
			]);
			return response({});
		});

		await renderAsUser(Page, {}, { isAdmin: true });
		grant();
		await screen.findByText(alphaUrl);

		await fireEvent.click(within(rowFor(alphaUrl)).getByRole('button', { name: 'Log' }));
		expect(await screen.findByText('Delivery log — ' + alphaUrl)).toBeInTheDocument();

		await fireEvent.click(within(rowFor(betaUrl)).getByRole('button', { name: 'Log' }));
		expect(await screen.findByText('Delivery log — ' + betaUrl)).toBeInTheDocument();
		expect(await screen.findByText('mail.sent')).toBeInTheDocument();

		resolveAlpha(response([
			{ eventType: 'calendar.invitation', status: 'success', responseCode: 204, latencyMs: 9, createdAt: '2026-07-23T02:01:00Z' },
		]));
		await Promise.resolve();
		await Promise.resolve();
		await Promise.resolve();

		await waitFor(() => {
			expect(screen.queryByText('calendar.invitation')).not.toBeInTheDocument();
			expect(screen.getByText('mail.sent')).toBeInTheDocument();
		});
	});

	it('rejects a delivery with an impossible creation date and allows a fresh read', async () => {
		await renderAsUser(Page, {}, { isAdmin: true });
		grant();
		await screen.findByText(subscriptions[0].url);
		api.fetch.mockResolvedValueOnce(response([
			{ eventType: 'user.created', status: 'success', responseCode: 204, latencyMs: 9, createdAt: '2026-02-29T00:00:00Z' },
		]));
		await fireEvent.click(within(rowFor(subscriptions[0].url)).getByRole('button', { name: 'Log' }));
		expect(await screen.findByRole('alert')).toBeInTheDocument();
		expect(screen.queryByText('user.created')).not.toBeInTheDocument();
		await fireEvent.click(screen.getByRole('button', { name: /retry|try again/i }));
		expect(await screen.findByText('user.created')).toBeInTheDocument();
	});

	it('distinguishes loading, empty and unavailable delivery histories and retries the selected webhook', async () => {
		const alphaUrl = 'https://alpha-retry.events.test/hook';
		const betaUrl = 'https://beta-retry.events.test/hook';
		const list = [
			{ id: 7, url: alphaUrl, eventTypes: ['user.created'], isActive: true },
			{ id: 8, url: betaUrl, eventTypes: ['mailwork.completed'], isActive: true },
		];
		let resolveAlphaEmpty: (value: ReturnType<typeof response>) => void = () => {};
		const alphaEmpty = new Promise<ReturnType<typeof response>>((resolve) => {
			resolveAlphaEmpty = resolve;
		});
		let betaAttempts = 0;

		api.fetch.mockImplementation(async (path: string, init?: RequestInit) => {
			if (path === '/admin/webhooks' && !init) return response(list);
			if (path === '/admin/webhooks/events') return response([
				{ type: 'user.created', category: 'admin', source: 'mailserver/auth' },
				{ type: 'mailwork.completed', category: 'mailbox', source: 'mailserver/mailwork' },
			]);
			if (path === '/admin/webhooks/7/deliveries') return alphaEmpty;
			if (path === '/admin/webhooks/8/deliveries') {
				betaAttempts += 1;
				if (betaAttempts === 1) return response({ error: 'delivery history unavailable' }, false);
				return response([
					{ eventType: 'mailwork.completed', status: 'success', responseCode: 204, latencyMs: 8, createdAt: '2026-07-23T03:00:00Z' },
				]);
			}
			return response({});
		});

		await renderAsUser(Page, {}, { isAdmin: true });
		grant();
		await screen.findByText(alphaUrl);

		await fireEvent.click(within(rowFor(alphaUrl)).getByRole('button', { name: 'Log' }));
		expect(await screen.findByText('Delivery log — ' + alphaUrl)).toBeInTheDocument();
		expect(await screen.findByText(/loading/i)).toBeInTheDocument();
		expect(screen.queryByText('No deliveries yet.')).not.toBeInTheDocument();

		resolveAlphaEmpty(response([]));
		expect(await screen.findByText('No deliveries yet.')).toBeInTheDocument();

		await fireEvent.click(within(rowFor(betaUrl)).getByRole('button', { name: 'Log' }));
		expect(await screen.findByText('Delivery log — ' + betaUrl)).toBeInTheDocument();
		const retry = await screen.findByRole('button', { name: /retry|try again/i });
		expect(screen.queryByText('No deliveries yet.')).not.toBeInTheDocument();
		expect(screen.queryByText('mailwork.completed')).not.toBeInTheDocument();

		await fireEvent.click(retry);
		expect(await screen.findByText('mailwork.completed')).toBeInTheDocument();
		expect(api.fetch).toHaveBeenLastCalledWith('/admin/webhooks/8/deliveries');
	});

	it('ends subscription loading after a thrown read and retries in place', async () => {
		let listAttempts = 0;
		api.fetch.mockImplementation(async (path: string, init?: RequestInit) => {
			if (path === '/admin/webhooks' && !init) {
				listAttempts += 1;
				if (listAttempts === 1) throw new Error('network unavailable');
				return response(currentSubscriptions);
			}
			if (path === '/admin/webhooks/events') return response(eventCatalog);
			return response({});
		});
		await renderAsUser(Page, {}, { isAdmin: true });
		grant();
		expect(await screen.findByRole('alert')).toHaveTextContent('Webhook subscriptions could not be loaded.');
		expect(screen.queryByText('Loading subscriptions…')).not.toBeInTheDocument();
		expect(screen.queryByText('No webhook subscriptions configured.')).not.toBeInTheDocument();

		await fireEvent.click(screen.getByRole('button', { name: 'Retry' }));
		expect(await screen.findByText('https://hooks.example.test/active')).toBeInTheDocument();
		expect(screen.queryByRole('alert')).not.toBeInTheDocument();
		expect(listAttempts).toBe(2);
	});

	it('shows the unconfigured empty state only after a successful empty subscription read', async () => {
		let listAttempts = 0;
		api.fetch.mockImplementation(async (path: string, init?: RequestInit) => {
			if (path === '/admin/webhooks' && !init) {
				listAttempts += 1;
				return listAttempts === 1 ? response({ error: 'forbidden' }, false) : response([]);
			}
			if (path === '/admin/webhooks/events') return response(eventCatalog);
			return response({});
		});
		await renderAsUser(Page, {}, { isAdmin: true });
		grant();
		expect(await screen.findByRole('alert')).toHaveTextContent('Webhook subscriptions could not be loaded.');
		expect(screen.queryByText('No webhook subscriptions configured.')).not.toBeInTheDocument();

		await fireEvent.click(screen.getByRole('button', { name: 'Retry' }));
		expect(await screen.findByText('No webhook subscriptions configured.')).toBeInTheDocument();
		expect(screen.queryByRole('alert')).not.toBeInTheDocument();
	});

	it('shows the loading state instead of the empty state while retrying a failed subscription refresh', async () => {
		let listReads = 0;
		let resolveRetry: (value: ReturnType<typeof response>) => void = () => {};
		const retryPending = new Promise<ReturnType<typeof response>>((resolve) => {
			resolveRetry = resolve;
		});
		api.fetch.mockImplementation(async (path: string, init?: RequestInit) => {
			if (path === '/admin/webhooks' && !init) {
				listReads += 1;
				if (listReads === 1) return response([]);
				if (listReads === 2) return response({ error: 'forbidden' }, false);
				return retryPending;
			}
			if (path === '/admin/webhooks/events') return response(eventCatalog);
			if (path === '/admin/webhooks' && init?.method === 'POST') {
				return response({ id: 9, scope: 'self', secret: 'created-secret', url: 'https://new.example.test/hook' });
			}
			return response({});
		});
		await renderAsUser(Page, {}, { isAdmin: true });
		grant();
		expect(await screen.findByText('No webhook subscriptions configured.')).toBeInTheDocument();

		await fireEvent.click(screen.getByRole('button', { name: 'New webhook' }));
		const dialog = screen.getByRole('dialog', { name: 'New webhook' });
		await fireEvent.input(within(dialog).getByLabelText('Destination URL'), { target: { value: 'https://new.example.test/hook' } });
		await fireEvent.click(await within(dialog).findByRole('button', { name: 'user.created' }));
		await fireEvent.click(within(dialog).getByRole('button', { name: 'Create' }));

		expect(await screen.findByRole('alert')).toHaveTextContent('Webhook subscriptions could not be loaded.');
		expect(screen.queryByText('No webhook subscriptions configured.')).not.toBeInTheDocument();
		expect(listReads).toBe(2);
		await fireEvent.click(within(dialog).getByRole('button', { name: 'Cancel' }));

		await fireEvent.click(screen.getByRole('button', { name: 'Retry' }));
		expect(await screen.findByText('Loading subscriptions…')).toBeInTheDocument();
		expect(screen.queryByText('No webhook subscriptions configured.')).not.toBeInTheDocument();
		expect(screen.queryByRole('alert')).not.toBeInTheDocument();

		resolveRetry(response([]));
		expect(await screen.findByText('No webhook subscriptions configured.')).toBeInTheDocument();
		expect(screen.queryByText('Loading subscriptions…')).not.toBeInTheDocument();
		expect(screen.queryByRole('alert')).not.toBeInTheDocument();
		expect(listReads).toBe(3);
	});

	it('exposes event chip pressed state, a selected count, and a pre-create review', async () => {
		await renderAsUser(Page, {}, { isAdmin: true });
		grant();
		await screen.findByText('https://hooks.example.test/active');
		await fireEvent.click(screen.getByRole('button', { name: 'New webhook' }));
		const dialog = screen.getByRole('dialog', { name: 'New webhook' });
		const group = await within(dialog).findByRole('group', { name: 'Event types' });
		const created = within(group).getByRole('button', { name: 'user.created' });
		const sent = within(group).getByRole('button', { name: 'mail.sent' });
		expect(created).toHaveAttribute('aria-pressed', 'false');
		expect(sent).toHaveAttribute('aria-pressed', 'false');
		expect(within(group).getByText('Selected events: 0 of 4')).toBeInTheDocument();
		expect(within(dialog).queryByRole('group', { name: 'Review before creating' })).not.toBeInTheDocument();

		await fireEvent.click(created);
		await fireEvent.click(sent);
		expect(created).toHaveAttribute('aria-pressed', 'true');
		expect(sent).toHaveAttribute('aria-pressed', 'true');
		expect(within(group).getByText('Selected events: 2 of 4')).toBeInTheDocument();
		expect(within(dialog).queryByRole('group', { name: 'Review before creating' })).not.toBeInTheDocument();

		await fireEvent.input(within(dialog).getByLabelText('Destination URL'), { target: { value: 'https://review.example.test/hook' } });
		const review = within(dialog).getByRole('group', { name: 'Review before creating' });
		expect(review).toHaveTextContent('Destination: https://review.example.test/hook');
		expect(review).toHaveTextContent('Events: user.created, mail.sent');

		await fireEvent.click(created);
		expect(created).toHaveAttribute('aria-pressed', 'false');
		expect(sent).toHaveAttribute('aria-pressed', 'true');
		expect(within(group).getByText('Selected events: 1 of 4')).toBeInTheDocument();
		expect(review).toHaveTextContent('Events: mail.sent');
	});

	it('keeps Create disabled for a whitespace-only destination URL', async () => {
		await renderAsUser(Page, {}, { isAdmin: true });
		grant();
		await screen.findByText('https://hooks.example.test/active');
		await fireEvent.click(screen.getByRole('button', { name: 'New webhook' }));
		const dialog = screen.getByRole('dialog', { name: 'New webhook' });
		await fireEvent.click(await within(dialog).findByRole('button', { name: 'user.created' }));
		const create = within(dialog).getByRole('button', { name: 'Create' });
		expect(create).toBeDisabled();

		// A Unicode whitespace value survives the URL input's ASCII whitespace
		// sanitization, so only an explicit trim keeps Create disabled.
		await fireEvent.input(within(dialog).getByLabelText('Destination URL'), { target: { value: '\u00a0' } });
		expect(within(dialog).getByLabelText('Destination URL')).toHaveValue('\u00a0');
		expect(create).toBeDisabled();
		expect(within(dialog).queryByRole('group', { name: 'Review before creating' })).not.toBeInTheDocument();
		expect(
			api.fetch.mock.calls.filter(([path, init]) => path === '/admin/webhooks' && (init as RequestInit | undefined)?.method === 'POST')
		).toHaveLength(0);
	});

	it('creates once while the request is pending and reports the reloaded receipt status', async () => {
		const createdUrl = 'https://slow.example.test/hook';
		const created = { id: 9, url: createdUrl, eventTypes: ['user.created'], isActive: true };
		const pending = deferred<ReturnType<typeof response>>();
		let postCalls = 0;
		api.fetch.mockImplementation(async (path: string, init?: RequestInit) => {
			if (path === '/admin/webhooks' && !init) return response(currentSubscriptions);
			if (path === '/admin/webhooks/events') return response(eventCatalog);
			if (path === '/admin/webhooks' && init?.method === 'POST') {
				postCalls += 1;
				return postCalls === 1
					? pending.promise
					: response({ id: created.id, scope: 'self', secret: 'created-secret', url: createdUrl });
			}
			return response({});
		});
		await renderAsUser(Page, {}, { isAdmin: true });
		grant();
		await screen.findByText('https://hooks.example.test/active');

		await fireEvent.click(screen.getByRole('button', { name: 'New webhook' }));
		const dialog = screen.getByRole('dialog', { name: 'New webhook' });
		await fireEvent.input(within(dialog).getByLabelText('Destination URL'), { target: { value: createdUrl } });
		await fireEvent.click(await within(dialog).findByRole('button', { name: 'user.created' }));
		const create = within(dialog).getByRole('button', { name: 'Create' });
		await fireEvent.click(create);
		await fireEvent.click(create);
		expect(postCalls).toBe(1);
		expect(within(dialog).getByRole('button', { name: 'Create' })).toBeDisabled();
		expect(within(dialog).getByLabelText('Destination URL')).toBeDisabled();

		currentSubscriptions = [...currentSubscriptions, created];
		pending.resolve(response({ id: created.id, scope: 'self', secret: 'created-secret', url: createdUrl }));
		expect(await within(dialog).findByText('created-secret')).toBeInTheDocument();
		const receipt = within(dialog).getByText('Status').closest('dl');
		if (!receipt) throw new Error('creation receipt missing');
		expect(await within(receipt).findByText('Active')).toBeInTheDocument();
		expect(within(receipt).getByText(createdUrl)).toBeInTheDocument();
		expect(within(receipt).getByText('Your account only')).toBeInTheDocument();
		expect(await within(screen.getByRole('table')).findByText(createdUrl)).toBeInTheDocument();
		expect(within(dialog).queryByRole('alert')).not.toBeInTheDocument();

		await fireEvent.click(within(dialog).getByRole('button', { name: 'Cancel' }));
		await fireEvent.click(screen.getByRole('button', { name: 'New webhook' }));
		const reopened = screen.getByRole('dialog', { name: 'New webhook' });
		expect(within(reopened).queryByText('created-secret')).not.toBeInTheDocument();
		expect(within(reopened).queryByText('Webhook created.')).not.toBeInTheDocument();
	});

	it('keeps the destination and selected events after a failed create and retries in place', async () => {
		const retryUrl = 'https://retry.example.test/hook';
		let postCalls = 0;
		api.fetch.mockImplementation(async (path: string, init?: RequestInit) => {
			if (path === '/admin/webhooks' && !init) return response(currentSubscriptions);
			if (path === '/admin/webhooks/events') return response(eventCatalog);
			if (path === '/admin/webhooks' && init?.method === 'POST') {
				postCalls += 1;
				if (postCalls === 1) return response({ error: 'invalid endpoint' }, false);
				currentSubscriptions = [...currentSubscriptions, { id: 10, url: retryUrl, eventTypes: ['user.created', 'mail.sent'], isActive: true }];
				return response({ id: 10, scope: 'self', secret: 'retry-secret', url: retryUrl });
			}
			return response({});
		});
		await renderAsUser(Page, {}, { isAdmin: true });
		grant();
		await screen.findByText('https://hooks.example.test/active');

		await fireEvent.click(screen.getByRole('button', { name: 'New webhook' }));
		const dialog = screen.getByRole('dialog', { name: 'New webhook' });
		await fireEvent.input(within(dialog).getByLabelText('Destination URL'), { target: { value: retryUrl } });
		await fireEvent.click(await within(dialog).findByRole('button', { name: 'user.created' }));
		await fireEvent.click(within(dialog).getByRole('button', { name: 'mail.sent' }));
		await fireEvent.click(within(dialog).getByRole('button', { name: 'Create' }));

		expect(await within(dialog).findByRole('alert')).toHaveTextContent('invalid endpoint');
		expect(within(dialog).getByLabelText('Destination URL')).toHaveValue(retryUrl);
		expect(within(dialog).getByRole('button', { name: 'user.created' })).toHaveAttribute('aria-pressed', 'true');
		expect(within(dialog).getByRole('button', { name: 'mail.sent' })).toHaveAttribute('aria-pressed', 'true');
		expect(within(dialog).getByText('Selected events: 2 of 4')).toBeInTheDocument();
		expect(within(dialog).getByRole('group', { name: 'Review before creating' })).toHaveTextContent(retryUrl);
		expect(within(dialog).queryByText('Webhook created.')).not.toBeInTheDocument();
		expect(within(dialog).getByRole('button', { name: 'Create' })).toBeEnabled();

		await fireEvent.click(within(dialog).getByRole('button', { name: 'Create' }));
		expect(await within(dialog).findByText('retry-secret')).toBeInTheDocument();
		const receipt = within(dialog).getByText('Status').closest('dl');
		if (!receipt) throw new Error('creation receipt missing');
		expect(await within(receipt).findByText('Active')).toBeInTheDocument();
		expect(postCalls).toBe(2);
	});

	it.each([
		{ label: 'an empty object', body: {} },
		{ label: 'a missing id', body: { scope: 'self', secret: 'created-secret', url: 'https://bad-receipt.example.test/hook' } },
		{ label: 'a missing secret', body: { id: 9, scope: 'self', url: 'https://bad-receipt.example.test/hook' } },
		{ label: 'a zero id', body: { id: 0, scope: 'self', secret: 'created-secret', url: 'https://bad-receipt.example.test/hook' } },
		{ label: 'an invalid scope', body: { id: 9, scope: 'domain', secret: 'created-secret', url: 'https://bad-receipt.example.test/hook' } },
		{ label: 'an empty url', body: { id: 9, scope: 'self', secret: 'created-secret', url: '' } },
		{ label: 'an array', body: [] }
	])('rejects $label as a creation receipt without clearing the draft or issuing a receipt', async ({ body }) => {
		const draftUrl = 'https://draft.example.test/hook';
		api.fetch.mockImplementation(async (path: string, init?: RequestInit) => {
			if (path === '/admin/webhooks' && !init) return response(currentSubscriptions);
			if (path === '/admin/webhooks/events') return response(eventCatalog);
			if (path === '/admin/webhooks' && init?.method === 'POST') return response(body);
			return response({});
		});
		await renderAsUser(Page, {}, { isAdmin: true });
		grant();
		await screen.findByText('https://hooks.example.test/active');

		await fireEvent.click(screen.getByRole('button', { name: 'New webhook' }));
		const dialog = screen.getByRole('dialog', { name: 'New webhook' });
		await fireEvent.input(within(dialog).getByLabelText('Destination URL'), { target: { value: draftUrl } });
		await fireEvent.click(await within(dialog).findByRole('button', { name: 'user.created' }));
		await fireEvent.click(within(dialog).getByRole('button', { name: 'Create' }));

		expect(await within(dialog).findByRole('alert')).toHaveTextContent(
			'The server returned an invalid webhook receipt. Your draft was kept; check the subscription list before retrying.'
		);
		expect(within(dialog).getByLabelText('Destination URL')).toHaveValue(draftUrl);
		expect(within(dialog).getByRole('button', { name: 'user.created' })).toHaveAttribute('aria-pressed', 'true');
		expect(within(dialog).getByText('Selected events: 1 of 4')).toBeInTheDocument();
		expect(within(dialog).getByRole('group', { name: 'Review before creating' })).toHaveTextContent(draftUrl);
		expect(within(dialog).queryByText('Webhook created.')).not.toBeInTheDocument();
		expect(within(dialog).queryByText('created-secret')).not.toBeInTheDocument();
		expect(within(dialog).getByRole('button', { name: 'Create' })).toBeEnabled();
		expect(
			api.fetch.mock.calls.filter(([path, init]) => path === '/admin/webhooks' && (init as RequestInit | undefined)?.method === 'POST')
		).toHaveLength(1);
	});

	it('accepts a complete organization creation receipt and clears the reviewed draft', async () => {
		const createdUrl = 'https://created.example.test/hook';
		let postBody: unknown = null;
		api.fetch.mockImplementation(async (path: string, init?: RequestInit) => {
			if (path === '/admin/webhooks' && !init) return response(currentSubscriptions);
			if (path === '/admin/webhooks/events') return response(eventCatalog);
			if (path === '/admin/webhooks' && init?.method === 'POST') {
				postBody = JSON.parse(String(init.body));
				currentSubscriptions = [...currentSubscriptions, { id: 9, url: createdUrl, eventTypes: ['user.created'], isActive: true }];
				return response({ id: 9, scope: 'organization', secret: 'valid-secret', url: createdUrl });
			}
			return response({});
		});
		await renderAsUser(Page, {}, { isAdmin: true });
		grant();
		await screen.findByText('https://hooks.example.test/active');

		await fireEvent.click(screen.getByRole('button', { name: 'New webhook' }));
		const dialog = screen.getByRole('dialog', { name: 'New webhook' });
		await fireEvent.input(within(dialog).getByLabelText('Destination URL'), { target: { value: createdUrl } });
		await fireEvent.click(await within(dialog).findByRole('button', { name: 'user.created' }));
		await fireEvent.click(within(dialog).getByRole('button', { name: 'Create' }));

		expect(await within(dialog).findByText('valid-secret')).toBeInTheDocument();
		expect(within(dialog).getByText('Webhook created.')).toBeInTheDocument();
		expect(within(dialog).queryByRole('alert')).not.toBeInTheDocument();
		expect(within(dialog).getByLabelText('Destination URL')).toHaveValue('');
		expect(within(dialog).getByRole('button', { name: 'user.created' })).toHaveAttribute('aria-pressed', 'false');
		expect(within(dialog).queryByRole('group', { name: 'Review before creating' })).not.toBeInTheDocument();
		const receipt = within(dialog).getByText('Status').closest('dl');
		if (!receipt) throw new Error('creation receipt missing');
		expect(within(receipt).getByText('Organization-wide')).toBeInTheDocument();
		expect(within(receipt).getByText(createdUrl)).toBeInTheDocument();
		expect(await within(receipt).findByText('Active')).toBeInTheDocument();
		expect(postBody).toEqual({ url: createdUrl, eventTypes: ['user.created'] });
	});

	it('keeps the newer subscription list when an earlier read resolves late', async () => {
		const createdUrl = 'https://fresh-list.example.test/hook';
		const created = { id: 9, url: createdUrl, eventTypes: ['user.created'], isActive: true };
		const initial = deferred<ReturnType<typeof response>>();
		let listReads = 0;
		api.fetch.mockImplementation(async (path: string, init?: RequestInit) => {
			if (path === '/admin/webhooks' && !init) {
				listReads += 1;
				return listReads === 1 ? initial.promise : response([created]);
			}
			if (path === '/admin/webhooks/events') return response(eventCatalog);
			if (path === '/admin/webhooks' && init?.method === 'POST') {
				return response({ id: created.id, scope: 'self', secret: 'fresh-secret', url: createdUrl });
			}
			return response({});
		});
		await renderAsUser(Page, {}, { isAdmin: true });
		grant();
		expect(screen.getByText('Loading subscriptions…')).toBeInTheDocument();

		await fireEvent.click(screen.getByRole('button', { name: 'New webhook' }));
		const dialog = screen.getByRole('dialog', { name: 'New webhook' });
		await fireEvent.input(within(dialog).getByLabelText('Destination URL'), { target: { value: createdUrl } });
		await fireEvent.click(await within(dialog).findByRole('button', { name: 'user.created' }));
		await fireEvent.click(within(dialog).getByRole('button', { name: 'Create' }));
		expect(await within(dialog).findByText('fresh-secret')).toBeInTheDocument();
		const table = await screen.findByRole('table');
		expect(await within(table).findByText(createdUrl)).toBeInTheDocument();
		const receipt = within(dialog).getByText('Status').closest('dl');
		if (!receipt) throw new Error('creation receipt missing');
		expect(await within(receipt).findByText('Active')).toBeInTheDocument();
		expect(listReads).toBe(2);

		initial.resolve(response([]));
		await Promise.resolve();
		await Promise.resolve();
		await Promise.resolve();
		await waitFor(() => {
			expect(within(screen.getByRole('table')).getByText(createdUrl)).toBeInTheDocument();
			expect(screen.queryByText('No webhook subscriptions configured.')).not.toBeInTheDocument();
		});
	});

	it('surfaces an event catalog read failure and keeps creation disabled', async () => {
		api.fetch.mockImplementation(async (path: string, init?: RequestInit) => {
			if (path === '/admin/webhooks' && !init) return response(currentSubscriptions);
			if (path === '/admin/webhooks/events') throw new Error('catalog offline');
			return response({});
		});
		await renderAsUser(Page, {}, { isAdmin: true });
		grant();
		await screen.findByText('https://hooks.example.test/active');
		await fireEvent.click(screen.getByRole('button', { name: 'New webhook' }));
		const dialog = screen.getByRole('dialog', { name: 'New webhook' });
		expect(await within(dialog).findByRole('alert')).toHaveTextContent('Event catalog unavailable. New subscriptions are disabled.');
		expect(within(dialog).queryByRole('button', { name: 'user.created' })).not.toBeInTheDocument();
		await fireEvent.input(within(dialog).getByLabelText('Destination URL'), { target: { value: 'https://catalog.example.test/hook' } });
		expect(within(dialog).getByRole('button', { name: 'Create' })).toBeDisabled();
	});
});
