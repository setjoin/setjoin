/**
 * Canonical device identity read branches (coverage round r2).
 *
 * The secure-store read is the ONLY canonical device identity: a plain
 * browser has none, an empty stored value is none, and a read error degrades
 * honestly to none — never a placeholder constant.
 */

import { describe, it, expect, vi, afterEach } from 'vitest';

import { readOwnDeviceId } from './deviceId';
import { webFallbacks } from './fallbacks';

afterEach(() => {
	vi.unstubAllGlobals();
	vi.restoreAllMocks();
});

describe('readOwnDeviceId', () => {
	it('returns the provisioned device id from a real native shell', async () => {
		vi.stubGlobal('window', {
			setjoinNative: {
				contractVersion: 1,
				capabilities: ['secureStore'],
				secureStore: { get: vi.fn().mockResolvedValue('device-abc') },
			},
		});
		// The real module seam reads through window.setjoinNative when valid.
		const mod = await import('./index');
		expect(mod.isNative()).toBe(true);
		const id = await readOwnDeviceId();
		expect(id).toBe('device-abc');
	});

	it('returns null on a plain browser (no made-up identity)', async () => {
		vi.stubGlobal('window', {});
		expect(await readOwnDeviceId()).toBeNull();
	});

	it('rejects the browser store even when exposed through a distinct bridge', async () => {
		const get = vi.spyOn(webFallbacks.secureStore, 'get').mockResolvedValue('browser-id');
		vi.stubGlobal('window', { setjoinNative: { ...webFallbacks } });
		await expect(readOwnDeviceId()).resolves.toBeNull();
		expect(get).not.toHaveBeenCalled();
	});

	it('rejects a copy of the browser store before reading its local device id', async () => {
		const get = vi.spyOn(webFallbacks.secureStore, 'get').mockResolvedValue('browser-id');
		vi.stubGlobal('window', {
			setjoinNative: { capabilities: ['secureStore'], secureStore: { ...webFallbacks.secureStore } },
		});
		await expect(readOwnDeviceId()).resolves.toBeNull();
		expect(get).not.toHaveBeenCalled();
	});

	it('discards a valid identity if the shell changes before the read resolves', async () => {
		const shell = { capabilities: ['secureStore'], secureStore: { get: async () => 'old-id' } };
		const host = { setjoinNative: shell };
		vi.stubGlobal('window', host);
		const pending = readOwnDeviceId();
		host.setjoinNative = { ...shell, secureStore: { get: async () => 'new-id' } };
		await expect(pending).resolves.toBeNull();
		await expect(readOwnDeviceId()).resolves.toBe('new-id');
	});

	it.each(['', '   ', ' dev-7', 'dev\n7', 7])('rejects a malformed device identity %j', async (value) => {
		vi.stubGlobal('window', {
			setjoinNative: {
				contractVersion: 1,
				capabilities: ['secureStore'],
				secureStore: { get: vi.fn().mockResolvedValue(value) },
			},
		});
		expect(await readOwnDeviceId()).toBeNull();
	});

	it('never switches to the browser store between checking and reading the bridge', async () => {
		const get = vi.fn().mockResolvedValue(null);
		const lookup = vi.fn().mockReturnValueOnce({ capabilities: ['secureStore'], secureStore: { get } });
		vi.stubGlobal('window', Object.defineProperty({}, 'setjoinNative', { get: lookup }));
		await expect(readOwnDeviceId()).resolves.toBeNull();
		expect(get).toHaveBeenCalledWith('device_id');
		expect(lookup).toHaveBeenCalledTimes(1);
	});

	it('degrades to null when the secure store read rejects (fail closed)', async () => {
		vi.stubGlobal('window', {
			setjoinNative: {
				contractVersion: 1,
				capabilities: ['secureStore'],
				secureStore: { get: vi.fn().mockRejectedValue(new Error('vault locked')) },
			},
		});
		await expect(readOwnDeviceId()).resolves.toBeNull();
	});
});
