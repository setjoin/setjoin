import { afterEach, describe, expect, it, vi } from 'vitest';
import { EdgeProblemError } from '$lib/edge/client';
import { adminForwardingCreate, adminForwardingEdit, adminForwardingList } from './forwarding';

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

	it('creates a forwarding rule with the keepOriginal preference', async () => {
		const headers = new Headers({ 'Content-Type': 'application/json' });
		const fetchMock = vi.fn().mockResolvedValue(new Response(JSON.stringify({ id: 42 }), { status: 201, headers }));
		vi.stubGlobal('fetch', fetchMock);

		await expect(adminForwardingCreate('dest@example.test', false)).resolves.toEqual({ id: 42 });
		expect(fetchMock).toHaveBeenCalledTimes(1);
		const [url, options] = fetchMock.mock.calls[0];
		expect(url).toBe('/api/admin/rules?forwarding=1');
		expect(options.method).toBe('POST');
		expect(JSON.parse(String(options.body))).toEqual({ address: 'dest@example.test', keepOriginal: false });
	});

	it('rejects editing when observedActions is not an array before calling fetch', async () => {
		const fetchMock = vi.fn();
		vi.stubGlobal('fetch', fetchMock);

		await expect(adminForwardingEdit(42, null, 'new@example.test', false)).rejects.toThrow(
			'Expected saved forwarding actions'
		);
		expect(fetchMock).not.toHaveBeenCalled();
	});

	it('patches an existing forwarding rule via the typed admin edge client', async () => {
		const observedActions = [{ type: 'forward_to', address: 'old@example.test' }];
		const fetchMock = vi.fn().mockResolvedValue(new Response(null, { status: 204 }));
		vi.stubGlobal('fetch', fetchMock);

		await expect(adminForwardingEdit(42, observedActions, 'new@example.test', false)).resolves.toBeUndefined();
		expect(fetchMock).toHaveBeenCalledTimes(1);
		const [url, options] = fetchMock.mock.calls[0];
		expect(url).toBe('/api/admin/rules/42');
		expect(options.method).toBe('PATCH');
		expect(JSON.parse(String(options.body))).toEqual({
			address: 'new@example.test',
			keepOriginal: false,
			observedActions
		});
	});

	it('throws an EdgeProblemError when patching a forwarding rule returns a problem response', async () => {
		const problem = { status: 409, title: 'Conflict', detail: 'Rule changed concurrently' };
		const headers = new Headers({ 'Content-Type': 'application/problem+json' });
		const fetchMock = vi.fn().mockResolvedValue(new Response(JSON.stringify(problem), { status: 409, headers }));
		vi.stubGlobal('fetch', fetchMock);

		const pending = adminForwardingEdit(42, [], 'new@example.test', true);
		await expect(pending).rejects.toBeInstanceOf(EdgeProblemError);
		await expect(pending).rejects.toMatchObject({
			status: 409,
			message: 'Rule changed concurrently'
		});
	});
});
