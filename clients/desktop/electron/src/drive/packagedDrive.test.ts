import type { Session } from 'electron';
import { afterEach, expect, it, vi } from 'vitest';
import { packagedDriveChoices } from './packagedDrive.js';

afterEach(() => { vi.unstubAllGlobals(); });

function fixture() {
	let cookie = 'first';
	const mint = vi.fn(async () => Response.json({ token: 'drive-only', expiresAt: new Date(Date.now() + 60000).toISOString() }));
	const session = {
		cookies: { get: async () => [{ value: cookie }] }, fetch: mint,
	} as unknown as Session;
	const spaces = vi.fn(async () => Response.json([
		{ id: 1, name: 'Same', classification: 'regular', aclMode: 'acl' },
		{ id: 2, name: 'Same', classification: 'regular', aclMode: 'acl' },
		{ id: 3, name: 'Vault', classification: 'secure', aclMode: 'acl' },
	]));
	vi.stubGlobal('fetch', spaces);
	const service = { reconcileWindowsMembership: vi.fn(async () => {}), addWindowsRoot: vi.fn(async () => {}) };
	const origin = 'https://drive.example.test';
	return {
		load: () => packagedDriveChoices(session, () => origin, service),
		switchAccount: () => { cookie = 'second'; },
		mint, spaces, service, origin,
	};
}

it('lists enrolled regular spaces by stable ID and binds the exact menu selection', async () => {
	const { load, mint, spaces, service, origin } = fixture();
	const choices = await load();
	expect(choices.map((c) => c.label)).toEqual(['Same (#1)', 'Same (#2)']);
	expect(mint).toHaveBeenCalledWith(origin + '/api/drive/native-token', expect.objectContaining({ redirect: 'error' }));
	expect(spaces).toHaveBeenCalledWith(origin + '/api/drive/spaces', expect.objectContaining({
		headers: { Authorization: 'Bearer drive-only' },
	}));
	await choices[1].select();
	expect(service.addWindowsRoot).toHaveBeenCalledWith(origin, 'drive-only', expect.any(String), 2);
});

it('checks registered roots when the restarted picker has no remaining spaces', async () => {
	const { load, service, origin, spaces } = fixture();
	spaces.mockResolvedValueOnce(Response.json([]));
	expect(await load()).toEqual([]);
	expect(service.reconcileWindowsMembership).toHaveBeenCalledWith(origin, 'drive-only', []);
	expect(service.addWindowsRoot).not.toHaveBeenCalled();
});

it('refuses a stale menu after the desktop session changes', async () => {
	const { load, service, switchAccount } = fixture();
	const choices = await load();
	switchAccount();
	await expect(choices[0].select()).rejects.toThrow('session changed');
	expect(service.addWindowsRoot).not.toHaveBeenCalled();
});
