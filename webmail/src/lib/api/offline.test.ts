import { describe, it, expect, vi, beforeEach } from 'vitest';
import { getMailboxQuota, getOfflineSizeEstimate, getOfflineWindow, saveOfflineWindow } from './offline';

function mockFetchOnce(body: unknown, ok = true) {
	(globalThis.fetch as ReturnType<typeof vi.fn>).mockResolvedValueOnce({
		ok,
		status: ok ? 200 : 500,
		json: async () => body,
		text: async () => JSON.stringify(body),
		headers: new Headers({ 'content-type': 'application/json' })
	});
}

describe('offline api', () => {
	beforeEach(() => {
		vi.stubGlobal('fetch', vi.fn());
	});

	it('parses the size estimate', async () => {
		mockFetchOnce({ buckets: [{ window: '30d', messageCount: 5, bodyBytes: 1234 }] });
		const est = await getOfflineSizeEstimate();
		expect(est.buckets[0].bodyBytes).toBe(1234);
	});

	it('rejects a partial size estimate and a null quota', async () => {
		vi.mocked(fetch)
			.mockResolvedValueOnce(Response.json({ buckets: [] }, { status: 206 }))
			.mockResolvedValueOnce(Response.json(null));
		await expect(getOfflineSizeEstimate()).rejects.toThrow('Failed to load offline size estimate');
		await expect(getMailboxQuota()).rejects.toThrow('Failed to load mailbox quota');
	});

	it('refuses an invalid window before reading or writing preferences', async () => {
		await expect(saveOfflineWindow('bad_value' as never, () => true)).rejects.toThrow('Invalid offline window');
		expect(fetch).not.toHaveBeenCalled();
	});

	it.each([202, 206])('does not replace preferences using an HTTP %i snapshot', async status => {
		vi.mocked(fetch).mockResolvedValueOnce(Response.json({ offlineWindow: '30d' }, { status }));
		await expect(saveOfflineWindow('90d', () => true)).rejects.toThrow('Failed to load view preferences');
		expect(fetch).toHaveBeenCalledOnce();
	});

	it('reads the offline window from view prefs, defaulting to 30d', async () => {
		mockFetchOnce({ defaultView: 'conversation' }); // no offlineWindow
		expect(await getOfflineWindow()).toBe('30d');
		expect(globalThis.fetch).toHaveBeenLastCalledWith('/api/settings/view', expect.any(Object));
		mockFetchOnce({ offlineWindow: '90d' });
		expect(await getOfflineWindow()).toBe('90d');
		expect(globalThis.fetch).toHaveBeenLastCalledWith('/api/settings/view', expect.any(Object));
	});

	it('defaults to 30d when offlineWindow is an invalid string', async () => {
		mockFetchOnce({ offlineWindow: 'bad_value' });
		expect(await getOfflineWindow()).toBe('30d');
	});

	it.each([null, [], true, 42, 'invalid'].map(body => ({ body })))(
		'rejects malformed view preferences $body without a PUT',
		async ({ body }) => {
			mockFetchOnce(body);
			await expect(saveOfflineWindow('90d', () => true)).rejects.toThrow('Failed to load view preferences');
			expect(fetch).toHaveBeenCalledTimes(1);
		}
	);

	it('saves the window by merging into existing view prefs', async () => {
		mockFetchOnce({ defaultView: 'flat', smartMute: true }); // GET (read)
		mockFetchOnce({ status: 'ok' }); // PUT (merge)
		await saveOfflineWindow('180d', () => true);
		expect((globalThis.fetch as ReturnType<typeof vi.fn>).mock.calls[0][0]).toBe('/api/settings/view');
		const putCall = (globalThis.fetch as ReturnType<typeof vi.fn>).mock.calls[1];
		expect(putCall[0]).toBe('/api/settings/view');
		expect(putCall[1].method).toBe('PUT');
		const sent = JSON.parse(putCall[1].body as string);
		expect(sent.offlineWindow).toBe('180d');
		expect(sent.defaultView).toBe('flat'); // existing prefs preserved
		expect(sent.smartMute).toBe(true);
	});

	it('loads mailbox quota and surfaces contextual errors on 403/500 without redirecting', async () => {
		mockFetchOnce({ usedBytes: 512, quotaBytes: 4096 });
		await expect(getMailboxQuota()).resolves.toEqual({ usedBytes: 512, quotaBytes: 4096 });

		(globalThis.fetch as ReturnType<typeof vi.fn>).mockResolvedValueOnce({
			ok: false,
			status: 403,
			json: async () => ({}),
			text: async () => '{}',
			headers: new Headers({ 'content-type': 'application/json' })
		});
		await expect(getOfflineSizeEstimate()).rejects.toThrow('Failed to load offline size estimate');

		mockFetchOnce({}, false);
		await expect(getMailboxQuota()).rejects.toThrow('Failed to load mailbox quota');

		mockFetchOnce({}, false);
		await expect(getOfflineWindow()).rejects.toThrow('Failed to load view preferences');
	});
	it('preserves the wire request ID on operation-specific offline failures', async () => {
		vi.mocked(fetch).mockResolvedValueOnce(Response.json({ detail: 'Internal detail' }, {
			status: 500, headers: { 'x-request-id': 'quota-id' }
		}));
		await expect(getMailboxQuota()).rejects.toMatchObject({
			status: 500, requestId: 'quota-id', message: 'Failed to load mailbox quota'
		});
	});

	it('keeps an anonymous offline session on the current page', async () => {
		const before = window.location.href;
		vi.mocked(fetch).mockResolvedValueOnce(new Response(null, { status: 401 }));
		await expect(getOfflineWindow()).rejects.toThrow('Session expired');
		expect(window.location.href).toBe(before);
	});

});
