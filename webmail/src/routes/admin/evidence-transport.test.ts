import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { fireEvent, screen } from '@testing-library/svelte/svelte5';
import { renderAsUser, resetStores } from '$lib/test-utils';
import { jmapSession } from '$lib/stores/session';
import { adminFetch } from '$lib/admin/client';
import Page from './content-search/+page.svelte';

function jsonResponse(body: unknown, status = 200): Response {
	return new Response(JSON.stringify(body), {
		status,
		headers: { 'Content-Type': 'application/json' }
	});
}

function stubFetch(makeResponse: () => Response) {
	const fetchMock = vi.fn((_input: RequestInfo | URL, _init?: RequestInit): Promise<Response> =>
		Promise.resolve(makeResponse())
	);
	vi.stubGlobal('fetch', fetchMock);
	return fetchMock;
}

describe('admin evidence transport regression', () => {
	beforeEach(() => resetStores());
	afterEach(() => {
		vi.unstubAllGlobals();
		resetStores();
	});

	it('preserves the discovery export query and binary response body', async () => {
		const bytes = [0, 255, 1, 2];
		const fetchMock = stubFetch(() =>
			new Response(new Uint8Array(bytes), {
				status: 200,
				headers: { 'Content-Type': 'application/mbox' }
			})
		);
		const res = await adminFetch('/admin/ediscovery/export?caseId=7&ids=4,5', { method: 'GET' });

		expect(fetchMock).toHaveBeenCalledWith(
			'/api/admin/ediscovery/export?caseId=7&ids=4,5',
			expect.objectContaining({ method: 'GET', cache: 'no-store' })
		);
		expect(Array.from(new Uint8Array(await res.arrayBuffer()))).toEqual(bytes);
	});

	it.each([400, 403, 429, 503])('rejects from the transport on HTTP %i', async (status) => {
		stubFetch(() => jsonResponse({}, status));

		await expect(
			adminFetch('/admin/ediscovery/export?caseId=7&ids=4,5', { method: 'GET' })
		).rejects.toMatchObject({ status });
	});

	it('propagates AbortSignal cancellation as AbortError', async () => {
		const controller = new AbortController();
		const fetchMock = vi.fn((_input: RequestInfo | URL, init?: RequestInit): Promise<Response> =>
			new Promise<Response>((_resolve, reject) => {
				const abort = () => reject(new DOMException('The operation was aborted.', 'AbortError'));
				if (init?.signal?.aborted) {
					abort();
					return;
				}
				init?.signal?.addEventListener('abort', abort, { once: true });
			})
		);
		vi.stubGlobal('fetch', fetchMock);
		const pending = adminFetch('/admin/ediscovery/export?caseId=7&ids=4,5', {
			method: 'GET',
			signal: controller.signal
		});
		controller.abort();

		await expect(pending).rejects.toMatchObject({ name: 'AbortError' });
	});

	it('renders content-search results through the real transport for the current admin actor', async () => {
		const fetchMock = stubFetch(() =>
			jsonResponse({
				results: [{
					id: 7,
					subject: 'Phishing notice',
					from: 'sender@test',
					mailbox: 'alice@test',
					receivedAt: '2026-01-01T00:00:00Z'
				}],
				total: 1
			})
		);
		await renderAsUser(Page, {}, { isAdmin: true });
		jmapSession.set({
			accounts: {},
			primaryAccounts: {},
			capabilities: {
				'urn:setjoin:params:jmap:mail': {
					admin: { consoles: ['mail'], permissions: ['compliance.write'] }
				}
			}
		} as never);

		await fireEvent.input(
			screen.getByPlaceholderText('Keywords (body/subject search)'),
			{ target: { value: 'phishing' } }
		);
		await fireEvent.click(screen.getByRole('button', { name: 'Search' }));

		expect(await screen.findByRole('checkbox', { name: /Phishing notice.*alice@test/ })).toBeTruthy();
		expect(fetchMock).toHaveBeenCalledWith(
			'/api/admin/content-search/search',
			expect.objectContaining({ method: 'POST', cache: 'no-store' })
		);
		const call = fetchMock.mock.calls.find(([url]) => url === '/api/admin/content-search/search');
		expect(call).toBeDefined();
		expect(JSON.parse(String(call?.[1]?.body))).toEqual({ keywords: 'phishing' });
	});
});
