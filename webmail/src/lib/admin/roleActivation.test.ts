import { afterEach, describe, expect, it, vi } from 'vitest';
import { adminActivateRole } from './client';

const until = '2035-06-17T10:15:00Z';
const pending = { status: 'pending_approval', pendingApproval: true };

function respond(status: number, body: unknown) {
	const request = vi.fn().mockResolvedValue(new Response(JSON.stringify(body), {
		status, headers: { 'Content-Type': 'application/json' }
	}));
	vi.stubGlobal('fetch', request);
	return request;
}

describe('role activation receipts', () => {
	afterEach(() => vi.unstubAllGlobals());

	it.each([
		{ status: 200, payload: { activatedUntil: until } },
		{ status: 200, payload: { activatedUntil: until, tokenRefreshRequired: true } },
		{ status: 202, payload: pending }
	])('accepts a matching HTTP $status receipt', async ({ status, payload }) => {
		const request = respond(status, payload);
		await expect(adminActivateRole(7, 30, 'Review access')).resolves.toEqual(payload);
		expect(request).toHaveBeenCalledWith('/api/admin/me/roles/7/activate', expect.objectContaining({
			method: 'POST', body: JSON.stringify({ durationMinutes: 30, justification: 'Review access' })
		}));
	});

	it.each([
		{ status: 200, payload: pending },
		{ status: 200, payload: null },
		{ status: 200, payload: {} },
		{ status: 200, payload: { activatedUntil: 'not an instant' } },
		{ status: 200, payload: { activatedUntil: '2035-02-30T10:15:00Z' } },
		{ status: 200, payload: { activatedUntil: until, tokenRefreshRequired: 'true' } },
		{ status: 200, payload: { activatedUntil: until, pendingApproval: true } },
		{ status: 200, payload: { activatedUntil: until, status: 'pending_approval' } },
		{ status: 201, payload: { activatedUntil: until } },
		{ status: 202, payload: { activatedUntil: until } },
		{ status: 202, payload: { status: 'pending_approval' } },
		{ status: 202, payload: { pendingApproval: true } },
		{ status: 202, payload: { ...pending, activatedUntil: until } },
		{ status: 202, payload: { ...pending, tokenRefreshRequired: true } }
	])('rejects inconsistent or malformed receipt %j without replay', async ({ status, payload }) => {
		const request = respond(status, payload);
		await expect(adminActivateRole(7, 30)).rejects.toThrow();
		expect(request).toHaveBeenCalledOnce();
	});

	it('reports a rejected decision and does not repeat it', async () => {
		const request = respond(400, { detail: 'You are not eligible for this role' });
		await expect(adminActivateRole(7, 30)).rejects.toThrow('You are not eligible for this role');
		expect(request).toHaveBeenCalledOnce();
	});
});
