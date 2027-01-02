import { cleanup, fireEvent, render, screen, within } from '@testing-library/svelte/svelte5';
import { tick } from 'svelte';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { httpRequest } from '$lib/http';
import { setLocale } from '$lib/i18n';
import { plainDocument } from '$lib/notes/types';
import type { AuthUser } from '$lib/stores/auth';
import Page from './+page.svelte';

const stores = await vi.hoisted(async () => {
	const { writable } = await import('svelte/store');
	return {
		user: writable<AuthUser | null>(null),
		authenticated: writable(true),
		authInitializing: writable(false),
		impersonating: writable(false),
		authGeneration: writable(1),
		jmapSession: writable<{ username: string } | null>(null),
		mailLoginSignal: vi.fn<() => AbortSignal>(),
		discoveryRevision: writable(1),
		sessionResolved: writable(false),
		isGuestSession: writable(false),
		effectiveCaps: writable({ enabledApps: ['notes'] }),
		onNotesInvalidated: vi.fn<(listener: () => void) => () => void>()
	};
});
vi.mock('$lib/stores/auth', () => stores);
vi.mock('$lib/stores/session', () => stores);
vi.mock('$lib/offline/mailLogin', () => ({ mailLoginSignal: stores.mailLoginSignal }));
vi.mock('$lib/sync/webmail/runtime.svelte', () => ({ getWebmailSyncCoordinator: () => stores }));
vi.mock('$lib/http', () => ({ httpRequest: vi.fn() }));

const member: AuthUser = { email: 'member@example.test', accountType: 'member', isAdmin: false, hasMailbox: true };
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
const writes = () => http.mock.calls.filter(([, options]) => options?.method === 'POST' || options?.method === 'PATCH');

async function open() {
	render(Page);
	const trigger = await screen.findByRole('button', { name: 'Review import 1' });
	trigger.focus();
	await fireEvent.click(trigger);
	return screen.findByRole('dialog', { name: 'Import Outlook notes' });
}

beforeEach(() => {
	stores.user.set(member);
	stores.authenticated.set(true);
	stores.authInitializing.set(false);
	stores.impersonating.set(false);
	stores.jmapSession.set({ username: member.email });
	stores.mailLoginSignal.mockReturnValue(new AbortController().signal);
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
		['authentication in progress', () => stores.authInitializing.set(true)],
		['signed out with a cached profile', () => stores.authenticated.set(false)],
		['missing account type', () => stores.user.set({ ...member, accountType: undefined })],
		['impersonation', () => stores.impersonating.set(true)],
		['missing discovery', () => stores.jmapSession.set(null)],
		['mismatched discovery', () => stores.jmapSession.set({ username: 'other@example.test' })],
		['ended login', () => stores.mailLoginSignal.mockReturnValue(AbortSignal.abort())],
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

	it('clears the review and waits for discovery belonging to the replacement user', async () => {
		list();
		reply(batch);
		await open();
		const email = 'other@example.test';
		stores.user.set({ ...member, email });
		await tick();
		expect(screen.queryByRole('dialog')).toBeNull();
		expect(screen.queryByRole('button')).toBeNull();
		expect(http).toHaveBeenCalledTimes(2);
		expect(stores.onNotesInvalidated).toHaveBeenCalledOnce();
		list([]);
		stores.jmapSession.set({ username: email });
		await screen.findByText('No Outlook note imports yet');
		expect(http).toHaveBeenCalledTimes(3);
	});

	it('aborts the active request on login teardown before any store changes', async () => {
		const login = new AbortController();
		stores.mailLoginSignal.mockReturnValue(login.signal);
		const off = vi.fn();
		stores.onNotesInvalidated.mockReturnValue(off);
		const pending = Promise.withResolvers<Response>();
		http.mockReturnValueOnce(pending.promise);
		render(Page);
		const signal = http.mock.calls[0][1]?.signal;
		login.abort();
		expect(signal?.aborted).toBe(true);
		await tick();
		expect(off).toHaveBeenCalledOnce();
		expect(screen.queryByRole('button')).toBeNull();
		const late = Response.json({ items: [batch], nextCursor: null });
		pending.resolve(late);
		await vi.waitFor(() => expect(late.bodyUsed).toBe(true));
		expect(http).toHaveBeenCalledOnce();
		expect(screen.queryByRole('button')).toBeNull();
	});

	it.each([
		['user', () => {
			const email = 'other@example.test';
			stores.user.set({ ...member, email });
			stores.jmapSession.set({ username: email });
		}],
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

describe('Paused Outlook imports with only invalid notes', () => {
	const paused = { ...batch, status: 'paused', totalItems: 1, pendingCount: 0, invalidCount: 1 };
	const item = {
		itemId: 'bad', state: 'invalid_record', reason: 'mail_ref_forbidden', ordinal: 1, revision: 2,
		rawPayload: { sourceAccountKey: 'account', sourceItemId: 'source', title: 'Meeting',
			content: plainDocument('Draft'), mailRefs: ['excluded'], ownerUserId: 1 }
	};
	const corrected = { ...paused, status: 'running', revision: 5, pendingCount: 1, invalidCount: 0 };
	const receipt = { batchId: batch.batchId, revision: 5, status: 'running', outcome: 'staged',
		itemId: item.itemId, itemRevision: 3 };

	function reviewInvalid() {
		list([paused]);
		reply(paused);
		reply({ items: [], nextCursor: null });
		reply({ items: [item], nextCursor: null });
	}

	it('resets the cursor between failure states and orders the complete list by note number', async () => {
		const detail = { ...paused, totalItems: 3, invalidCount: 3 };
		const missing = { ...item, state: 'missing_identity', reason: 'missing_identity', rawPayload: {} };
		list([detail]);
		reply(detail);
		reply({ items: [{ ...missing, itemId: 'second', ordinal: 2 }], nextCursor: 2 });
		reply({ items: [{ ...missing, itemId: 'third', ordinal: 3 }], nextCursor: null });
		reply({ items: [item], nextCursor: null });
		await open();
		expect(http.mock.calls[3][0]).toContain('state=missing_identity&limit=100&cursor=2');
		expect(http.mock.calls[4][0]).toBe(base + '/batch-a/items?state=invalid_record&limit=100');
		const select = screen.getByRole('combobox', { name: 'Review invalid note' });
		expect(within(select).getAllByRole('option').map(option => option.textContent))
			.toEqual(['Note 1 · Meeting', 'Note 2', 'Note 3']);
		await fireEvent.change(select, { target: { value: 'third' } });
		expect(screen.getByRole('textbox', { name: 'Source account key' })).toHaveValue('');
		expect(button('Save correction')).toBeDisabled();
		expect(writes()).toHaveLength(0);
	});

	it('retrieves both states at zero pending, corrects one item and reruns the refreshed batch once', async () => {
		reviewInvalid();
		reply(receipt);
		reply(corrected);
		reply({ batchId: batch.batchId, revision: 6, status: 'completed', outcome: 'completed' });
		reply({ ...corrected, revision: 6, status: 'completed', pendingCount: 0, importedCount: 1 });
		const dialog = await open();
		expect(dialog).toHaveTextContent('unsupported email reference');
		expect(dialog).not.toHaveTextContent('excluded');
		expect(screen.queryByRole('button', { name: /Start import|Continue import/ })).toBeNull();
		await fireEvent.input(screen.getByRole('textbox', { name: 'Page text' }), { target: { value: 'New\ntext' } });
		await fireEvent.click(button('Save correction'));
		const run = await screen.findByRole('button', { name: 'Continue import' });
		expect(screen.queryByRole('button', { name: 'Save correction' })).toBeNull();
		expect(writes()).toHaveLength(1);
		expect(writes()[0][1]).toMatchObject({
			method: 'PATCH', headers: { 'Idempotency-Key': key }, cache: 'no-store',
			body: JSON.stringify({ expectedRevision: 2, record: {
				sourceAccountKey: 'account', sourceItemId: 'source', title: 'Meeting', content: plainDocument('New\ntext')
			} })
		});
		await fireEvent.click(run);
		await within(dialog).findByText('Completed');
		expect(screen.getByText('Imported 1 / 1')).toBeInTheDocument();
		expect(within(dialog).getByText('Imported').nextElementSibling).toHaveTextContent(/^1$/);
		expect(screen.queryByRole('button', { name: /Start import|Continue import/ })).toBeNull();
		expect(writes()[1][1]).toMatchObject({ method: 'POST', body: JSON.stringify({ expectedRevision: 5 }) });
		expect(crypto.randomUUID).toHaveBeenCalledTimes(2);
		expect(http.mock.calls.map(([url]) => url)).toEqual([
			base, base + '/batch-a', base + '/batch-a/items?state=missing_identity&limit=100',
			base + '/batch-a/items?state=invalid_record&limit=100', base + '/batch-a/items/bad',
			base + '/batch-a', base + '/batch-a/run', base + '/batch-a'
		]);
	});

	it('allows edits after validation failure and rejects a receipt for another item', async () => {
		reviewInvalid();
		reply({ detail: 'private failure' }, 400);
		reply({ ...receipt, itemId: 'other' });
		const dialog = await open();
		await fireEvent.click(button('Save correction'));
		await within(dialog).findByText(/Correction rejected/);
		expect(dialog).not.toHaveTextContent('private failure');
		expect(button('Save correction')).toBeEnabled();
		await fireEvent.input(screen.getByRole('textbox', { name: 'Title' }), { target: { value: 'Updated' } });
		await fireEvent.click(button('Save correction'));
		await screen.findByRole('button', { name: 'Retry' });
		expect(writes()[1][1]?.body).toContain('"title":"Updated"');
		expect(http).toHaveBeenCalledTimes(6);
		expect(screen.queryByRole('button', { name: 'Continue import' })).toBeNull();
	});

	it.each([
		['incomplete', []],
		['wrong state', [{ ...item, state: 'pending' }]],
		['bad revision', [{ ...item, revision: 0 }]],
		['missing payload', [{ ...item, ordinal: 2, itemId: 'other', rawPayload: undefined }]],
		['duplicate ID', [{ ...item, ordinal: 2 }]],
		['duplicate ordinal', [{ ...item, itemId: 'other' }]]
	] as const)('withholds an invalid list with %s', async (_, items) => {
		const detail = { ...paused, totalItems: 2, invalidCount: 2 };
		list([detail]);
		reply(detail);
		reply({ items: [{ ...item, state: 'missing_identity' }], nextCursor: null });
		reply({ items, nextCursor: null });
		render(Page);
		await fireEvent.click(await screen.findByRole('button', { name: 'Review import 1' }));
		expect(await screen.findByRole('alert')).toHaveTextContent('Could not load imports');
		expect(screen.queryByRole('dialog')).toBeNull();
		expect(writes()).toHaveLength(0);
	});
});

describe('Outlook import review', () => {
	it.each([
		['empty page with continuation', { items: [], nextCursor: 'more' }],
		['missing cursor', { items: [batch] }],
		['non-string cursor', { items: [batch], nextCursor: 7 }],
		['blank cursor', { items: [batch], nextCursor: ' ' }],
		['blank batch ID', { items: [{ ...batch, batchId: ' ' }], nextCursor: null }],
		['non-string batch ID', { items: [{ ...batch, batchId: 1 }], nextCursor: null }],
		['non-string timestamp', { items: [{ ...batch, createdAt: 1 }], nextCursor: null }],
		['negative imported count', { items: [{ ...batch, importedCount: -1 }], nextCursor: null }],
		['excess imported count', { items: [{ ...batch, importedCount: 3 }], nextCursor: null }]
	] as const)('rejects a malformed batch list with %s', async (_, data) => {
		reply(data);
		render(Page);
		expect(await screen.findByRole('alert')).toHaveTextContent('Could not load imports');
		expect(screen.queryByText('No Outlook note imports yet')).toBeNull();
		expect(screen.queryByRole('button', { name: /Review import|Load more imports/ })).toBeNull();
		expect(http).toHaveBeenCalledTimes(1);
	});

	it('rejects a cursor cycle before exposing more rows and clears cursor history on retry', async () => {
		list([batch], 'a');
		list([{ ...batch, batchId: 'batch-b' }], 'b');
		list([{ ...batch, batchId: 'batch-c' }], 'a');
		list([batch], 'a');
		render(Page);
		await fireEvent.click(await screen.findByRole('button', { name: 'Load more imports' }));
		await screen.findByRole('button', { name: 'Review import 2' });
		await fireEvent.click(button('Load more imports'));
		expect(await screen.findByRole('alert')).toHaveTextContent('Could not load imports');
		expect(screen.queryByRole('button', { name: /Review import|Load more imports/ })).toBeNull();
		await fireEvent.click(button('Retry'));
		await screen.findByRole('button', { name: 'Load more imports' });
		expect(screen.getAllByRole('button', { name: /Review import/ })).toHaveLength(1);
		expect(http.mock.calls.map(([url]) => url)).toEqual([base, base + '?cursor=a', base + '?cursor=b', base]);
	});

	it.each([
		['wrong batch', { ...batch, batchId: 'other' }],
		['outdated revision', { ...batch, revision: 3 }],
		['fractional duplicate count', { ...batch, duplicateCount: 0.5 }],
		['negative resolved count', { ...batch, resolvedCount: -1 }],
		['excess skipped count', { ...batch, skippedCount: 3 }],
		['incomplete conflict list', { ...batch, pendingCount: 1, conflictCount: 1 }]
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
