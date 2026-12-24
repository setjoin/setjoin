import { afterEach, describe, expect, it, vi } from 'vitest';
import { adminHealth } from './health';

function jsonResponse(data: unknown, status = 200): Response {
	return new Response(JSON.stringify(data), {
		status,
		headers: { 'content-type': 'application/json' },
	});
}

describe('adminHealth client', () => {
	afterEach(() => {
		vi.unstubAllGlobals();
	});

	it('returns the real checks payload from a 200 ok verdict', async () => {
		const payload = {
			status: 'ok',
			checks: [
				{
					check_name: 'minio_connectivity',
					status: 'ok',
					details: 'reachable',
					checked_at: '2026-12-23T10:00:00Z',
				},
			],
		};
		const fetchMock = vi.fn().mockResolvedValue(jsonResponse(payload));
		vi.stubGlobal('fetch', fetchMock);

		await expect(adminHealth()).resolves.toEqual(payload);
		expect(String(fetchMock.mock.calls[0][0])).toContain('/api/admin/health');
	});

	it('keeps the checks body when the overall verdict is a 503 error', async () => {
		const payload = {
			status: 'error',
			checks: [
				{
					check_name: 'outbound_queue_depth',
					status: 'error',
					value: 900,
					threshold: 500,
					details: 'Messages in outbound queue awaiting delivery',
					checked_at: '2026-12-23T10:00:00Z',
				},
			],
		};
		const fetchMock = vi.fn().mockResolvedValue(jsonResponse(payload, 503));
		vi.stubGlobal('fetch', fetchMock);

		await expect(adminHealth()).resolves.toEqual(payload);
	});

	it('still rejects non-503 failures instead of returning a partial body', async () => {
		const fetchMock = vi
			.fn()
			.mockResolvedValue(jsonResponse({ status: 'error', checks: [] }, 500));
		vi.stubGlobal('fetch', fetchMock);

		await expect(adminHealth()).rejects.toThrow('Request failed (500)');
	});

	it('rejects a 503 Problem JSON body that does not match the health contract', async () => {
		const fetchMock = vi.fn().mockResolvedValue(
			jsonResponse(
				{
					type: 'about:blank',
					title: 'Service Unavailable',
					status: 503,
					detail: 'gateway could not reach the health endpoint',
				},
				503
			)
		);
		vi.stubGlobal('fetch', fetchMock);

		await expect(adminHealth()).rejects.toMatchObject({
			message: 'Request failed (503)',
			status: 503,
		});
	});

	it('rejects a malformed health payload instead of returning partial state', async () => {
		const fetchMock = vi
			.fn()
			.mockResolvedValue(jsonResponse({ status: 'ok', checks: 'not-an-array' }));
		vi.stubGlobal('fetch', fetchMock);

		await expect(adminHealth()).rejects.toThrow('Malformed health response');
	});

	it('rejects a health payload with malformed check entries', async () => {
		const fetchMock = vi.fn().mockResolvedValue(
			jsonResponse({ status: 'ok', checks: [{ check_name: 'db', status: 42 }] })
		);
		vi.stubGlobal('fetch', fetchMock);

		await expect(adminHealth()).rejects.toThrow('Malformed health response');
	});
});
