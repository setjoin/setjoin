import { afterEach, describe, expect, it, vi } from 'vitest';
import {
	adminOfflineApproveDevice, adminOfflineDenyDevice, adminOfflineRevokeDevice, adminOfflineWipeDevice
} from '../client';
import { adminFetch } from '../transport';

vi.mock('../transport', () => ({ adminFetch: vi.fn() }));

describe('offline action receipts', () => {
	const send = vi.mocked(adminFetch);
	afterEach(() => vi.resetAllMocks());

	it.each([
		['approve', adminOfflineApproveDevice],
		['deny', adminOfflineDenyDevice],
		['revoke', adminOfflineRevokeDevice]
	] as const)('requires one HTTP 200 ok receipt for %s', async (action, call) => {
		send.mockResolvedValueOnce(Response.json({ status: 'ok' }));
		await expect(call(57)).resolves.toBeUndefined();
		expect(send).toHaveBeenCalledExactlyOnceWith('/admin/offline/devices/57/' + action, { method: 'POST' });
		for (const bad of [Response.json({}), Response.json({ status: 'ok' }, { status: 202 }), Response.json({ status: 'queued' }), new Response('')]) {
			send.mockResolvedValueOnce(bad);
			await expect(call(57)).rejects.toThrow();
		}
		expect(send).toHaveBeenCalledTimes(5);
	});

	it('reports only a queued wipe for the exact device', async () => {
		const body = { status: 'wipe_requested', device_id: 57 };
		send.mockResolvedValueOnce(Response.json(body, { status: 202 }));
		await expect(adminOfflineWipeDevice(57)).resolves.toBeUndefined();
		expect(send).toHaveBeenCalledExactlyOnceWith('/admin/offline/devices/57/wipe', { method: 'POST' });
		for (const response of [Response.json(body), Response.json({ ...body, device_id: 58 }, { status: 202 }),
			Response.json({ status: 'ok' }, { status: 202 })]) {
			send.mockResolvedValueOnce(response);
			await expect(adminOfflineWipeDevice(57)).rejects.toThrow();
		}
		expect(send).toHaveBeenCalledTimes(4);
	});

	it('preserves typed denial and never dispatches an invalid target', async () => {
		const refusal = Object.assign(new Error('synthetic'), { status: 403 });
		send.mockRejectedValueOnce(refusal);
		await expect(adminOfflineDenyDevice(57)).rejects.toBe(refusal);
		await expect(adminOfflineDenyDevice(0)).rejects.toThrow();
		expect(send).toHaveBeenCalledTimes(1);
	});
});
