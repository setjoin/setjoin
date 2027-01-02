import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { clearMyDefault, getSharingOverview, grantDelegate, revokeDelegate, setMyDefault } from './sharing';

describe('sharing scope and receipts', () => {
	beforeEach(() => {
		vi.stubGlobal('fetch', vi.fn());
	});
	afterEach(() => {
		vi.unstubAllGlobals();
	});

	it('requires a complete overview with an explicit boolean capability', async () => {
		const overview = {
			defaultsEnabled: false, delegates: [], calendarGrants: [], myDefaults: [], inheritedDefaults: []
		};
		vi.mocked(fetch).mockResolvedValueOnce(Response.json(overview))
			.mockResolvedValueOnce(Response.json({ ...overview, defaultsEnabled: 'false' }))
			.mockResolvedValueOnce(Response.json({ ...overview, delegates: null }))
			.mockResolvedValueOnce(Response.json(overview, { status: 206 }));
		await expect(getSharingOverview()).resolves.toEqual(overview);
		await expect(getSharingOverview()).rejects.toThrow('Invalid sharing overview');
		await expect(getSharingOverview()).rejects.toThrow('Invalid sharing overview');
		await expect(getSharingOverview()).rejects.toThrow('Invalid sharing overview');
	});

	it('does not dispatch an ambiguous revocation or audience', async () => {
		await expect(revokeDelegate(2 ** 53)).rejects.toThrow('Invalid sharing ID');
		await expect(clearMyDefault(0)).rejects.toThrow('Invalid sharing ID');
		await expect(setMyDefault('ou', 0, 'read')).rejects.toThrow('Invalid sharing ID');
		await expect(setMyDefault('everyone', 5, 'read')).rejects.toThrow('Invalid sharing audience');
		expect(fetch).not.toHaveBeenCalled();
	});

	it('requires an exact default ID and preserves the everyone sentinel', async () => {
		vi.mocked(fetch).mockResolvedValueOnce(Response.json({ id: 7 }))
			.mockResolvedValueOnce(Response.json({ id: 2 ** 53 }))
			.mockResolvedValueOnce(Response.json({}));
		await expect(setMyDefault('everyone', 0, 'read')).resolves.toBe(7);
		await expect(setMyDefault('ou', 1, 'read')).rejects.toThrow('Invalid sharing ID');
		await expect(setMyDefault('group', 2, 'read')).rejects.toThrow('Invalid sharing ID');
		expect(fetch).toHaveBeenCalledTimes(3);
	});

	it('does not confirm or replay pending changes', async () => {
		vi.mocked(fetch).mockImplementation(async () => Response.json({ id: 7 }, { status: 202 }));
		await expect(grantDelegate('member@example.test', 'read')).rejects.toThrow();
		await expect(revokeDelegate(1)).rejects.toThrow();
		await expect(clearMyDefault(7)).rejects.toThrow();
		await expect(setMyDefault('everyone', 0, 'read')).rejects.toThrow('Unconfirmed sharing default');
		expect(fetch).toHaveBeenCalledTimes(4);
	});
});
