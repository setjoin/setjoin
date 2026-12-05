import { afterEach, expect, it, vi } from 'vitest';
import { DriveError, listSpaces, lockFile } from './api';

afterEach(() => vi.unstubAllGlobals());

it('uses the lock response status and request ID while exposing its problem extensions', async () => {
	vi.stubGlobal('fetch', vi.fn().mockResolvedValue(Response.json(
		{ status: 500, title: 'In use', code: 'BZ149', holderId: 9 },
		{ status: 423, headers: { 'x-request-id': 'drive-lock' } }
	)));
	const call = lockFile(5);
	await expect(call).rejects.toBeInstanceOf(DriveError);
	await expect(call).rejects.toMatchObject({
		status: 423, requestId: 'drive-lock', detail: 'In use', code: 'BZ149', extensions: { holderId: 9 }
	});
});

it.each(['invalid json', 'null', '[]'])('handles a plain 403 with unusable body %s', async (body) => {
	vi.stubGlobal('fetch', vi.fn().mockResolvedValue(new Response(body, {
		status: 403, headers: { 'x-request-id': 'drive-denied' }
	})));
	await expect(listSpaces()).rejects.toMatchObject({
		name: 'ProblemError', status: 403, requestId: 'drive-denied', detail: 'Request failed (403)', code: ''
	});
});

it('preserves transport errors even if their text resembles a server problem', async () => {
	const text = JSON.stringify({ status: 423, code: 'locked', detail: 'Locked' });
	vi.stubGlobal('fetch', vi.fn().mockRejectedValue(new Error(text)));
	await expect(listSpaces()).rejects.toThrow(text);
});
