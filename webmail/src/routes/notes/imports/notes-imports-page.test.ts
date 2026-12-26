import { cleanup, fireEvent, render, screen, within } from '@testing-library/svelte/svelte5';
import { tick } from 'svelte';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { httpRequest } from '$lib/http';
import { setLocale } from '$lib/i18n';
import type { AuthUser } from '$lib/stores/auth';
import Page from './+page.svelte';

const stores = await vi.hoisted(async () => {
	const { writable } = await import('svelte/store');
	return {
		user: writable<AuthUser | null>(null),
		authGeneration: writable(1),
		discoveryRevision: writable(1),
		sessionResolved: writable(false),
		isGuestSession: writable(false),
		effectiveCaps: writable({ enabledApps: ['notes'] }),
		onNotesInvalidated: vi.fn<(listener: () => void) => () => void>()
	};
});
vi.mock('$lib/stores/auth', () => stores);
vi.mock('$lib/stores/session', () => stores);
vi.mock('$lib/sync/webmail/runtime.svelte', () => ({ getWebmailSyncCoordinator: () => stores }));
vi.mock('$lib/http', () => ({ httpRequest: vi.fn() }));

const member: AuthUser = { email: 'member@example.test', isAdmin: false, hasMailbox: true };
const base = '/api/notes/imports';
const batch = {
	batchId: 'batch-a', revision: 4, status: 'staged', createdAt: '2026-01-03T10:00:00Z',
	totalItems: 2, pendingCount: 2, importedCount: 0, duplicateCount: 0, conflictCount: 0,
	invalidCount: 0, resolvedCount: 0, skippedCount: 0
};
const done = { ...batch, revision: 5, status: 'completed', pendingCount: 0, importedCount: 2 };
const key = '00000000-0000-4000-8000-000000000001';
const http = vi.mocked(httpRequest);
const button = (name: string) => screen.getByRole('button', { name });
const reply = (data: unknown, status = 200) => http.mockResolvedValueOnce(Response.json(data, { status }));
const list = (items = [batch], nextCursor: string | null = null) => reply({ items, nextCursor });
const writes = () => http.mock.calls.filter(([, options]) => options?.method === 'POST');

async function open() {
	render(Page);
	const trigger = await screen.findByRole('button', { name: 'Review import 1' });
	trigger.focus();
	await fireEvent.click(trigger);
	return screen.findByRole('dialog', { name: 'Import Outlook notes' });
}

beforeEach(() => {
	stores.user.set(member);
	stores.sessionResolved.set(true);
	stores.isGuestSession.set(false);
	stores.effectiveCaps.set({ enabledApps: ['notes'] });
	stores.discoveryRevision.set(1);
	stores.authGeneration.set(1);
	stores.onNotesInvalidated.mockReturnValue(vi.fn());
	vi.spyOn(crypto, 'randomUUID').mockReturnValue(key);
});

afterEach(() => {
	cleanup();
	vi.restoreAllMocks();
	vi.resetAllMocks();
	setLocale('en');
});

describe('Notes import access', () => {
	it.each([
		['unresolved session', () => stores.sessionResolved.set(false)],
		['signed out', () => stores.user.set(null)],
		['guest account', () => stores.user.set({ ...member, accountType: 'guest' })],
		['guest session', () => stores.isGuestSession.set(true)],
		['missing Notes access', () => stores.effectiveCaps.set({ enabledApps: ['mail'] })]
	] as const)('withholds requests, subscriptions and actions for %s', async (_, deny) => {
		deny();
		render(Page);
		await tick();
		expect(screen.getByRole('heading', { level: 1 })).toHaveClass('sr-only');
		expect(screen.queryByRole('button')).toBeNull();
		expect(screen.queryByRole('dialog')).toBeNull();
		expect(http).not.toHaveBeenCalled();
		expect(stores.onNotesInvalidated).not.toHaveBeenCalled();
	});

	it.each([
		['user', () => stores.user.set({ ...member, email: 'other@example.test' })],
		['login', () => stores.authGeneration.set(2)],
		['discovery', () => stores.discoveryRevision.set(2)]
	] as const)('ignores late lists after replacing the %s', async (_, replace) => {
		const pending = Promise.withResolvers<Response>();
		http.mockReturnValueOnce(pending.promise);
		list([]);
		render(Page);
		expect(screen.getByRole('status')).toHaveAttribute('aria-busy', 'true');
		const signal = http.mock.calls[0][1]?.signal;
		replace();
		await screen.findByText('No Outlook note imports yet');
		expect(signal?.aborted).toBe(true);
		const late = Response.json({ items: [batch], nextCursor: null });
		pending.resolve(late);
		await vi.waitFor(() => expect(late.bodyUsed).toBe(true));
		expect(screen.queryByRole('button', { name: /Review/ })).toBeNull();
		expect(http).toHaveBeenCalledTimes(2);
	});

	it('aborts an in-flight write on revocation and never refreshes under the next session', async () => {
		list();
		reply(batch);
		const pending = Promise.withResolvers<Response>();
		http.mockReturnValueOnce(pending.promise);
		await open();
		await fireEvent.click(button('Start import'));
		const signal = writes()[0][1]?.signal;
		stores.effectiveCaps.set({ enabledApps: [] });
		await tick();
		expect(signal?.aborted).toBe(true);
		expect(screen.queryByRole('dialog')).toBeNull();
		list([]);
		stores.effectiveCaps.set({ enabledApps: ['notes'] });
		await screen.findByText('No Outlook note imports yet');
		const late = Response.json(done);
		pending.resolve(late);
		await vi.waitFor(() => expect(late.bodyUsed).toBe(true));
		expect(http).toHaveBeenCalledTimes(4);
	});

	it('discards the review on Notes invalidation and aborts on unmount', async () => {
		list();
		reply(batch);
		await open();
		list([]);
		stores.onNotesInvalidated.mock.calls[0][0]();
		await screen.findByText('No Outlook note imports yet');
		expect(screen.queryByRole('dialog')).toBeNull();
		const signal = http.mock.calls[2][1]?.signal;
		cleanup();
		expect(signal?.aborted).toBe(true);
	});

	it('clears a pending review on page hide and reloads after history restoration', async () => {
		list();
		const pending = Promise.withResolvers<Response>();
		http.mockReturnValueOnce(pending.promise);
		render(Page);
		await fireEvent.click(await screen.findByRole('button', { name: 'Review import 1' }));
		window.dispatchEvent(new PageTransitionEvent('pagehide'));
		await tick();
		expect(http.mock.calls[1][1]?.signal?.aborted).toBe(true);
		expect(screen.queryByText('Pending')).toBeNull();
		list([]);
		window.dispatchEvent(new PageTransitionEvent('pageshow', { persisted: true }));
		await screen.findByText('No Outlook note imports yet');
		const late = Response.json({ ...batch, conflictCount: 1 });
		pending.resolve(late);
		await vi.waitFor(() => expect(late.bodyUsed).toBe(true));
		expect(http).toHaveBeenCalledTimes(3);
		expect(screen.queryByRole('dialog')).toBeNull();
	});
});

describe('Outlook import review', () => {
	it.each([
		['wrong batch', { ...batch, batchId: 'other' }],
		['outdated revision', { ...batch, revision: 3 }],
		['incomplete conflict list', { ...batch, conflictCount: 1 }]
	] as const)('does not expose actions for a %s', async (_, detail) => {
		list();
		reply(detail);
		if (detail.conflictCount) reply({ items: [], nextCursor: null });
		render(Page);
		await fireEvent.click(await screen.findByRole('button', { name: 'Review import 1' }));
		expect(await screen.findByRole('alert')).toHaveTextContent('Could not load imports');
		expect(screen.queryByRole('dialog')).toBeNull();
		expect(writes()).toHaveLength(0);
	});

	it('retries a failed read, pages through batches and switches language without reloading', async () => {
		reply({ detail: 'private failure' }, 503);
		list([batch], batch.batchId);
		list([{ ...batch, batchId: 'batch-b' }]);
		render(Page);
		expect(await screen.findByRole('alert')).toHaveTextContent('Could not load imports');
		expect(document.body).not.toHaveTextContent('private failure');
		await fireEvent.click(button('Retry'));
		await fireEvent.click(await screen.findByRole('button', { name: 'Load more imports' }));
		await screen.findByRole('button', { name: 'Review import 2' });
		expect(http.mock.calls.map(([url]) => url)).toEqual([base, base, base + '?cursor=batch-a']);
		setLocale('zh');
		await tick();
		expect(screen.getByRole('heading', { level: 1 })).toHaveTextContent('Outlook 便笺导入');
		expect(button('查看导入批次 1')).toBeEnabled();
		setLocale('de');
		await tick();
		expect(screen.getByRole('heading', { level: 1 })).toHaveTextContent('Importe von Outlook-Notizen');
		expect(button('Import prüfen 2')).toBeEnabled();
		expect(http).toHaveBeenCalledTimes(3);
	});

	it('runs the reviewed revision, refreshes the dialog and returns focus on close', async () => {
		list();
		reply(batch);
		reply(done);
		reply(done);
		const dialog = await open();
		await fireEvent.click(button('Start import'));
		await within(dialog).findByText('Completed');
		expect(http.mock.calls.map(([url]) => url)).toEqual([
			base, base + '/batch-a', base + '/batch-a/run', base + '/batch-a'
		]);
		expect(writes()[0][1]).toMatchObject({
			headers: { 'Idempotency-Key': key }, body: JSON.stringify({ expectedRevision: 4 }), cache: 'no-store'
		});
		await fireEvent.keyDown(document, { key: 'Escape' });
		expect(screen.queryByRole('dialog')).toBeNull();
		expect(button('Review import 1')).toHaveFocus();
		expect(screen.getByText('Completed')).toBeInTheDocument();
		expect(screen.getByText('Imported 2 / 2')).toBeInTheDocument();
	});

	it('forwards the selected conflict and both revisions across item pages', async () => {
		const paused = { ...batch, status: 'paused', pendingCount: 0, conflictCount: 2 };
		const first = { itemId: 'first', state: 'conflict_diff', ordinal: 1, revision: 2, pageRevision: 8 };
		const second = { ...first, itemId: 'second', ordinal: 2, revision: 3, pageRevision: 11 };
		list([paused]);
		reply(paused);
		reply({ items: [first], nextCursor: 1 });
		reply({ items: [second], nextCursor: null });
		reply({ ...paused, revision: 5, itemId: 'second', outcome: 'resolved' });
		reply({ ...paused, revision: 5, conflictCount: 1, resolvedCount: 1 });
		reply({ items: [first], nextCursor: null });
		await open();
		const select = screen.getByRole('combobox');
		await fireEvent.change(select, { target: { value: 'second' } });
		await fireEvent.click(button('Apply update'));
		await vi.waitFor(() => expect(within(select).getAllByRole('option')).toHaveLength(1));
		expect(http.mock.calls[3][0]).toContain('cursor=1');
		expect(http.mock.calls[6][0]).toContain('/batch-a/items?state=conflict_diff');
		expect(writes()).toEqual([[base + '/batch-a/items/second/resolve', expect.objectContaining({
			headers: expect.objectContaining({ 'Idempotency-Key': key }),
			body: JSON.stringify({ resolution: 'apply_update', expectedRevision: 3, expectedPageRevision: 11 })
		})]]);
	});

	it('retries the same cancellation but only reloads after an accepted write', async () => {
		list();
		reply(batch);
		reply({ detail: 'private failure' }, 503);
		reply({ ...done, status: 'cancelled' });
		reply({ detail: 'private failure' }, 503);
		list([]);
		await open();
		await fireEvent.click(button('Cancel import'));
		expect(writes()).toHaveLength(0);
		await fireEvent.click(button('Discard remaining notes'));
		await screen.findByRole('alert');
		await fireEvent.click(button('Retry'));
		await screen.findByText(/Request accepted. Reload/);
		expect(screen.queryByRole('dialog')).toBeNull();
		await fireEvent.click(button('Retry'));
		await screen.findByText('No Outlook note imports yet');
		expect(writes()).toHaveLength(2);
		expect(writes()[0][0]).toBe(base + '/batch-a/cancel');
		expect(writes()[0][1]).toMatchObject({
			headers: { 'Idempotency-Key': key }, body: JSON.stringify({ expectedRevision: 4 })
		});
		expect(writes()[1]).toEqual(writes()[0]);
		expect(crypto.randomUUID).toHaveBeenCalledOnce();
	});
});
