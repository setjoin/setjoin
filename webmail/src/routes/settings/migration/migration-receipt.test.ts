import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { fireEvent, screen, waitFor } from '@testing-library/svelte/svelte5';
import { get } from 'svelte/store';
import Page from './+page.svelte';
import { renderAsUser, resetStores } from '$lib/test-utils';
import { authGeneration, user } from '$lib/stores/auth';
import { jmapSession, sessionResolved } from '$lib/stores/session';

const none = { projection: 'latest', status: 'none' } as const;

const completedIcs = {
	projection: 'latest',
	status: 'completed',
	id: '42',
	sources: ['ics'],
	progress: { ics: { imported: 8, skipped: 2 } },
} as const;

const calendarImported = /imported\s+8\b/i;
function httpJson(body: unknown, status = 200): Response {
	return new Response(JSON.stringify(body), {
		status,
		headers: { 'content-type': 'application/json' },
	});
}

const fetchMock = vi.fn(
	async (_input: RequestInfo | URL, _init?: RequestInit): Promise<Response> => httpJson(none),
);

async function mountPage() {
	sessionResolved.set(true);
	return renderAsUser(Page, {}, { isAdmin: false, userId: 71, accountType: 'member' });
}

describe('migration latest receipt', () => {
	beforeEach(() => {
		resetStores();
		fetchMock.mockReset();
		fetchMock.mockImplementation(async () => httpJson(none));
		vi.stubGlobal('fetch', fetchMock);
	});

	afterEach(() => {
		resetStores();
		sessionResolved.set(false);
		vi.unstubAllGlobals();
	});

	it('requests the exact projection and shows creation only for exact none', async () => {
		await mountPage();
		expect(await screen.findByLabelText('IMAP server')).toBeVisible();
		expect(String(fetchMock.mock.calls[0][0])).toBe('/auth/me/migration?projection=latest');
		expect(fetchMock).toHaveBeenCalledTimes(1);
		expect(screen.queryByRole('button', { name: /retry/i })).toBeNull();
	});

	it('restores an ICS-only completed receipt without claiming mail counts', async () => {
		fetchMock.mockImplementation(async () => httpJson(completedIcs));
		await mountPage();
		const heading = await screen.findByRole('heading', { name: 'Calendar' });
		const category = heading.closest('li');
		expect(category).toBeVisible();
		expect(category).toHaveTextContent(calendarImported);
		expect(category).toHaveTextContent(/skipped\s+2\b/i);
		expect(screen.queryByRole('heading', { name: 'Mail' })).toBeNull();
		expect(screen.queryByText(/mail imported/i)).toBeNull();
		expect(screen.queryByText(/ics\.imported/i)).toBeNull();
		expect(screen.queryByLabelText('IMAP server')).toBeNull();
	});

	it.each([
		['flat progress keys', { ...completedIcs, progress: { 'ics.imported': 8 } }],
		['hidden legacy completion', { status: 'none' }],
		['legacy completion shape', { status: 'completed', progress: { ics: { imported: 8, skipped: 2 } } }],
	])('treats a %s without projection as unavailable', async (_label: string, body: unknown) => {
		fetchMock.mockImplementation(async () => httpJson(body));
		await mountPage();
		expect(await screen.findByRole('button', { name: /retry/i })).toBeVisible();
		expect(screen.queryByLabelText('IMAP server')).toBeNull();
		expect(screen.queryByText(calendarImported)).toBeNull();
	});

	it('clears a stale receipt after the current user changes', async () => {
		let releaseFirst: (value: Response) => void = () => {};
		let firstSignal: AbortSignal | undefined;
		fetchMock.mockImplementationOnce((_input, init) => {
			firstSignal = init?.signal ?? undefined;
			return new Promise<Response>((resolve) => { releaseFirst = resolve; });
		});
		fetchMock.mockImplementation(async () => httpJson(none));
		await mountPage();
		await waitFor(() => expect(fetchMock).toHaveBeenCalledTimes(1));
		expect(firstSignal?.aborted).toBe(false);
		user.set({ email: 'other@example.test', userId: 72, accountType: 'member', isAdmin: false, hasMailbox: true });
		expect(await screen.findByLabelText('IMAP server')).toBeVisible();
		await waitFor(() => expect(firstSignal?.aborted).toBe(true));
		releaseFirst(httpJson(completedIcs));
		await waitFor(() => expect(screen.queryByText(calendarImported)).toBeNull());
		expect(screen.getByLabelText('IMAP server')).toBeVisible();
	});

	it('recovers from an interrupted read only through explicit retry', async () => {
		fetchMock.mockImplementationOnce(async () => {
			throw new TypeError('network down');
		});
		fetchMock.mockImplementationOnce(async () => httpJson(none));
		await mountPage();
		expect(await screen.findByRole('alert')).toBeVisible();
		expect(screen.queryByText(/network down/i)).toBeNull();
		expect(screen.queryByLabelText('IMAP server')).toBeNull();
		expect(fetchMock).toHaveBeenCalledTimes(1);
		await fireEvent.click(screen.getByRole('button', { name: /retry/i }));
		expect(await screen.findByLabelText('IMAP server')).toBeVisible();
		expect(fetchMock).toHaveBeenCalledTimes(2);
		expect(String(fetchMock.mock.calls[1][0])).toBe('/auth/me/migration?projection=latest');
	});
	it('aborts overlapping delayed reads and ignores the late response', async () => {
		let releaseFirst: (value: Response) => void = () => {};
		let firstSignal: AbortSignal | undefined;
		fetchMock.mockImplementationOnce((_input, init) => {
			firstSignal = init?.signal ?? undefined;
			return new Promise<Response>((resolve) => { releaseFirst = resolve; });
		});
		fetchMock.mockImplementation(async () => httpJson(none));
		await mountPage();
		await waitFor(() => expect(fetchMock).toHaveBeenCalledTimes(1));
		expect(firstSignal?.aborted).toBe(false);
		authGeneration.update((n) => n + 1);
		expect(await screen.findByLabelText('IMAP server')).toBeVisible();
		await waitFor(() => expect(fetchMock).toHaveBeenCalledTimes(2));
		expect(firstSignal?.aborted).toBe(true);
		releaseFirst(httpJson(completedIcs));
		await waitFor(() => expect(screen.queryByRole('heading', { name: 'Calendar' })).toBeNull());
		expect(screen.getByLabelText('IMAP server')).toBeVisible();
	});

	it('clears and re-reads when auth generation advances for the same user id', async () => {
		fetchMock.mockImplementation(async () => httpJson(completedIcs));
		await mountPage();
		expect(await screen.findByRole('heading', { name: 'Calendar' })).toBeVisible();
		let releaseSecond: (value: Response) => void = () => {};
		fetchMock.mockImplementationOnce(() => new Promise<Response>((resolve) => { releaseSecond = resolve; }));
		authGeneration.update((n) => n + 1);
		await waitFor(() => expect(fetchMock).toHaveBeenCalledTimes(2));
		expect(screen.queryByRole('heading', { name: 'Calendar' })).toBeNull();
		releaseSecond(httpJson(none));
		expect(await screen.findByLabelText('IMAP server')).toBeVisible();
	});

	it('closes a member view when the JMAP session reports a guest', async () => {
		sessionResolved.set(false);
		await renderAsUser(Page, {}, { isAdmin: false, userId: 71, accountType: 'member' });
		const old = get(jmapSession);
		if (!old) throw new Error('missing synthetic member');
		jmapSession.set({ ...old, isGuest: true });
		sessionResolved.set(true);
		await screen.findByRole('alert');
		expect(fetchMock).not.toHaveBeenCalled();
		expect(screen.queryByLabelText('IMAP server')).toBeNull();
		expect(screen.queryByRole('button', { name: /retry/i })).toBeNull();
	});

	it('aborts and restarts when the current session is replaced A-B-A in one turn', async () => {
		let releaseFirst: (value: Response) => void = () => {};
		let firstSignal: AbortSignal | undefined;
		fetchMock.mockImplementationOnce((_input, init) => {
			firstSignal = init?.signal ?? undefined;
			return new Promise<Response>((resolve) => { releaseFirst = resolve; });
		});
		fetchMock.mockImplementation(async () => httpJson(none));
		await mountPage();
		await waitFor(() => expect(fetchMock).toHaveBeenCalledTimes(1));
		const original = get(user);
		if (original === null) throw new Error('expected a signed-in user');
		user.set({ ...original, email: 'sample-b@example.test', userId: 72 });
		user.set(original);
		await waitFor(() => expect(fetchMock).toHaveBeenCalledTimes(3));
		expect(firstSignal?.aborted).toBe(true);
		releaseFirst(httpJson(completedIcs));
		expect(await screen.findByLabelText('IMAP server')).toBeVisible();
		await waitFor(() => expect(screen.queryByRole('heading', { name: 'Calendar' })).toBeNull());
	});

	it('does not fetch until a signed-in member session is resolved', async () => {
		sessionResolved.set(false);
		await renderAsUser(Page, {}, { isAdmin: false, userId: 71, accountType: 'member' });
		await Promise.resolve();
		await Promise.resolve();
		expect(fetchMock).not.toHaveBeenCalled();
		expect(screen.queryByLabelText('IMAP server')).toBeNull();
		expect(screen.queryByRole('button', { name: /retry/i })).toBeNull();
		sessionResolved.set(true);
		expect(await screen.findByLabelText('IMAP server')).toBeVisible();
		expect(fetchMock).toHaveBeenCalledTimes(1);
	});

	it('clears the prior receipt and denies when the latest read is forbidden', async () => {
		fetchMock.mockImplementationOnce(async () => httpJson(completedIcs));
		fetchMock.mockImplementationOnce(async () => httpJson({ error: 'raw denied' }, 403));
		await mountPage();
		expect(await screen.findByRole('heading', { name: 'Calendar' })).toBeVisible();
		authGeneration.update((n) => n + 1);
		await waitFor(() => expect(fetchMock).toHaveBeenCalledTimes(2));
		await waitFor(() => expect(screen.queryByRole('heading', { name: 'Calendar' })).toBeNull());
		expect(screen.queryByLabelText('IMAP server')).toBeNull();
		expect(screen.queryByText(/raw denied/i)).toBeNull();
	});
});
