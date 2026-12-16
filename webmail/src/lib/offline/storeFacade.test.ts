import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';

import {
	isOfflineAvailable,
	getCacheSizeBytes,
	getFreeSpaceBytes,
	syncNow
} from './storeFacade';

// Helper: install / remove a fake db bridge on window.setjoinNative.
function setNativeDb(db: object | null) {
	if (db === null) {
		delete (window as unknown as { setjoinNative?: unknown }).setjoinNative;
	} else {
		(window as unknown as { setjoinNative: object }).setjoinNative = { version: 2, capabilities: ['mailDb'], db };
	}
}

describe('storeFacade', () => {
	beforeEach(() => {
		vi.clearAllMocks();
		setNativeDb(null);
	});
	afterEach(() => {
		vi.restoreAllMocks();
		setNativeDb(null);
	});

	it('isOfflineAvailable is false on a plain browser (no native db bridge)', () => {
		// window.setjoinNative is absent — store.ts nativeDb() returns null.
		expect(isOfflineAvailable()).toBe(false);
	});

	it('isOfflineAvailable is false when setjoinNative is present but db is absent', () => {
		(window as unknown as { setjoinNative: object }).setjoinNative = {};
		expect(isOfflineAvailable()).toBe(false);
	});

	it.each([
		{ version: 1, capabilities: ['mailDb'] },
		{ version: 2, capabilities: [] },
		{ capabilities: ['mailDb'] },
	])('never opens a mail store on a legacy or unadvertised bridge %j', async (bridge) => {
		const sizeBytes = vi.fn();
		(window as unknown as { setjoinNative: object }).setjoinNative = { ...bridge, db: { sizeBytes } };
		expect(isOfflineAvailable()).toBe(false);
		expect(await getCacheSizeBytes()).toBe(0);
		expect(sizeBytes).not.toHaveBeenCalled();
	});

	it('isOfflineAvailable is true with a current mailDb bridge', () => {
		setNativeDb({});
		expect(isOfflineAvailable()).toBe(true);
	});

	it('cache + free sizes are 0 when offline is unavailable (browser-safe stubs)', async () => {
		// window.setjoinNative absent → isOfflineAvailable false → db() returns null.
		expect(await getCacheSizeBytes()).toBe(0);
		expect(await getFreeSpaceBytes()).toBe(0);
	});

	it('proxies the offline-core db sizes for the mail appKey when available', async () => {
		const sizeBytes = vi.fn().mockResolvedValue(6_000_000);
		const freeBytes = vi.fn().mockResolvedValue(94_000_000);
		const bridge = { sizeBytes, freeBytes };
		// Drive isOfflineAvailable() via db bridge presence (store.ts path).
		setNativeDb(bridge);
		expect(await getCacheSizeBytes()).toBe(6_000_000);
		expect(await getFreeSpaceBytes()).toBe(94_000_000);
		// size is scoped to the 'mail' store (one DB file per app).
		expect(sizeBytes).toHaveBeenCalledWith('mail');
	});

	it('syncNow calls requestSync on the sync module when offline is available', async () => {
		setNativeDb({});
		const requestSync = vi.fn().mockResolvedValue(true);
		vi.doMock('./sync', () => ({ requestSync }));
		await syncNow();
		// The settings action reports completion after the shared coordinator finishes.
		expect(requestSync).toHaveBeenCalledOnce();
		vi.doUnmock('./sync');
	});

	it('syncNow is a no-op when offline is unavailable', async () => {
		// window.setjoinNative absent → should not throw or import sync.ts at all.
		await expect(syncNow()).resolves.toBeUndefined();
	});
});
