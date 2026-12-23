import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { fireEvent, screen, waitFor } from '@testing-library/svelte/svelte5';
import Page from './+page.svelte';
import { renderAsUser, resetStores } from '$lib/test-utils';
import { user } from '$lib/stores/auth';
import { sessionResolved } from '$lib/stores/session';

const none = { projection: 'latest', status: 'none' } as const;
const projectionPath = '/auth/me/migration?projection=latest';
const sourcePrefix = '/api/admin/migration/source/';
const httpJson = (body: unknown, status = 200): Response =>
	new Response(JSON.stringify(body), { status, headers: { 'content-type': 'application/json' } });

type DefaultsCall = {
	source: string;
	signal: AbortSignal | undefined;
};
let defaultsCalls: DefaultsCall[] = [];
const fetchMock = vi.fn((input: RequestInfo | URL, init?: RequestInit): Promise<Response> => {
	const url = String(input);
	if (url === projectionPath) return Promise.resolve(httpJson(none));
	if (url.startsWith(sourcePrefix)) {
		const signal = init?.signal ?? undefined;
		defaultsCalls.push({ source: url.slice(sourcePrefix.length), signal });
		return new Promise<Response>((_resolve, reject) => {
			signal?.addEventListener(
				'abort',
				() => reject(new DOMException('Aborted', 'AbortError')),
				{ once: true },
			);
		});
	}
	return Promise.reject(new Error('Unexpected migration request'));
});

async function mountDefaults() {
	sessionResolved.set(true);
	const view = await renderAsUser(Page, {}, { isAdmin: true, userId: 71, accountType: 'member' });
	expect(await screen.findByLabelText('IMAP server')).toBeVisible();
	await waitFor(() => expect(defaultsCalls).toHaveLength(1));
	const call = defaultsCalls[0];
	expect(call.source).toBe('imap');
	const signal = call.signal;
	expect(signal).toBeInstanceOf(AbortSignal);
	if (!signal) throw new Error('Defaults request is missing an AbortSignal');
	expect(signal.aborted).toBe(false);
	return { view, signal };
}

describe('migration defaults abort', () => {
	beforeEach(() => {
		resetStores();
		defaultsCalls = [];
		fetchMock.mockClear();
		vi.stubGlobal('fetch', fetchMock);
	});

	afterEach(() => {
		resetStores();
		sessionResolved.set(false);
		vi.unstubAllGlobals();
	});

	it('aborts the pending IMAP defaults request synchronously on source switch and keeps only the latest signal active', async () => {
		const { signal: imapSignal } = await mountDefaults();
		await fireEvent.click(screen.getByRole('button', { name: /microsoft 365|m365/i }));
		expect(imapSignal.aborted).toBe(true);
		await waitFor(() => expect(defaultsCalls).toHaveLength(2));
		const latest = defaultsCalls[1];
		expect(latest.source).toBe('m365');
		expect(latest.signal).toBeInstanceOf(AbortSignal);
		expect(latest.signal?.aborted).toBe(false);
	});

	it('aborts the pending IMAP defaults request synchronously when the user context is replaced', async () => {
		const { signal } = await mountDefaults();
		user.update((current) => (current ? { ...current, isAdmin: false } : current));
		expect(signal.aborted).toBe(true);
		await screen.findByLabelText('IMAP server');
		expect(defaultsCalls).toHaveLength(1);
	});

	it('aborts the pending IMAP defaults request synchronously on unmount', async () => {
		const { view, signal } = await mountDefaults();
		view.unmount();
		expect(signal.aborted).toBe(true);
	});
});
