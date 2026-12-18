import { afterEach, expect, it, vi } from 'vitest';
import { adminSwitchList, adminSwitchSet } from './switches';

afterEach(() => vi.unstubAllGlobals());

it('lists the installed switches and sends the audit reason on the specific switch update', async () => {
	const rows = [{ key: 'feature.drive', enabled: true }];
	const send = vi.fn()
		.mockResolvedValueOnce(Response.json(rows))
		.mockResolvedValueOnce(new Response(null, { status: 204 }));
	vi.stubGlobal('fetch', send);

	await expect(adminSwitchList()).resolves.toEqual(rows);
	await adminSwitchSet('feature.drive', false, 'scheduled maintenance');

	expect(send.mock.calls[0][0]).toBe('/api/admin/switches');
	expect(send.mock.calls[0][1].cache).toBe('no-store');
	const [path, init] = send.mock.calls[1] as [string, RequestInit];
	expect(path).toBe('/api/admin/switches/feature.drive');
	expect(init.method).toBe('PUT');
	expect(init.cache).toBe('no-store');
	expect(new Headers(init.headers).get('X-Audit-Reason')).toBe('scheduled maintenance');
	expect(JSON.parse(init.body as string)).toEqual({ enabled: false });
});

it('propagates a denied update to the caller', async () => {
	vi.stubGlobal('fetch', vi.fn().mockResolvedValue(Response.json(
		{ status: 403, title: 'Forbidden', detail: 'Insufficient permission' }, { status: 403 }
	)));
	await expect(adminSwitchSet('feature.drive', false, 'maintenance')).rejects.toMatchObject({
		status: 403,
		message: 'Admin access required'
	});
});
