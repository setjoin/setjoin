import { afterEach, describe, expect, it, vi } from 'vitest';
import { adminForwardingList } from './forwarding';

describe('forwarding list', () => {
	afterEach(() => vi.unstubAllGlobals());

	it.each([true, false])('reads the server write capability on an empty list (%s)', async (granted) => {
		const headers = new Headers({ 'Content-Type': 'application/json' });
		if (granted) headers.set('X-Setjoin-Manage-Forwarding', 'true');
		const fetchMock = vi.fn().mockResolvedValue(new Response('[]', { headers }));
		vi.stubGlobal('fetch', fetchMock);

		await expect(adminForwardingList()).resolves.toEqual({ rules: [], canManage: granted });
		expect(fetchMock).toHaveBeenCalledTimes(1);
		const [url, options] = fetchMock.mock.calls[0];
		expect(url).toBe('/api/admin/rules?forwarding=1');
		expect(options.method ?? 'GET').toBe('GET');
		expect(options.cache).toBe('no-store');
	});
});
