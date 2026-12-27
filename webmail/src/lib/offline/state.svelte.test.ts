import { describe, it, expect, beforeEach, vi } from 'vitest';
import { flushSync } from 'svelte';
import { offline as staticOffline } from './state.svelte';

describe('offline state ($effect reactivity)', () => {
	it('effectiveOffline notifies Svelte $effect subscribers on browser online/offline events', () => {
		const originalOnLineDescriptor = Object.getOwnPropertyDescriptor(navigator, 'onLine');
		let onLine = true;
		Object.defineProperty(navigator, 'onLine', { get: () => onLine, configurable: true });
		staticOffline.workOffline = false;
		const observed: boolean[] = [];
		const stop = $effect.root(() => {
			$effect(() => {
				observed.push(staticOffline.effectiveOffline);
			});
		});
		try {
			flushSync();
			expect(observed).toEqual([false]);
			onLine = false;
			window.dispatchEvent(new Event('offline'));
			flushSync();
			expect(observed).toEqual([false, true]);
			onLine = true;
			window.dispatchEvent(new Event('online'));
			flushSync();
			expect(observed).toEqual([false, true, false]);
		} finally {
			stop();
			if (originalOnLineDescriptor) {
				Object.defineProperty(navigator, 'onLine', originalOnLineDescriptor);
			} else {
				delete (navigator as unknown as { onLine?: boolean }).onLine;
			}
		}
	});
});

describe('offline state', () => {
	let offline: typeof import('./state.svelte').offline;
	beforeEach(async () => {
		vi.resetModules();
		(window as unknown as { setjoinNative: object }).setjoinNative = { version: 2, capabilities: ['mailDb'], db: {} };
		offline = (await import('./state.svelte')).offline;
		offline.featureEnabled = false;
		offline.capsAllowed = false;
		offline.workOffline = false;
	});

	it('controls are inert until feature AND caps allow AND native present', () => {
		expect(offline.controlsActive).toBe(false);
		offline.featureEnabled = true;
		expect(offline.controlsActive).toBe(false); // caps still absent (#2a owns it)
		offline.capsAllowed = true;
		expect(offline.controlsActive).toBe(true); // native db bridge present
	});

	it('effectiveOffline is true when Work-Offline is forced', () => {
		offline.workOffline = true;
		expect(offline.effectiveOffline).toBe(true);
	});

	it('effectiveOffline reacts to browser online/offline events without window.matchMedia', async () => {
		const originalMatchMediaDescriptor = Object.getOwnPropertyDescriptor(window, 'matchMedia');
		const originalOnLineDescriptor = Object.getOwnPropertyDescriptor(navigator, 'onLine');
		let onLine: boolean | undefined = undefined;
		Object.defineProperty(window, 'matchMedia', { value: undefined, configurable: true, writable: true });
		Object.defineProperty(navigator, 'onLine', { get: () => onLine, configurable: true });
		try {
			vi.resetModules();
			const fresh = (await import('./state.svelte')).offline;
			fresh.workOffline = false;
			// Absent navigator.onLine must NOT be misclassified as offline.
			expect(fresh.effectiveOffline).toBe(false);
			onLine = true;
			window.dispatchEvent(new Event('online'));
			expect(fresh.effectiveOffline).toBe(false);
			onLine = false;
			window.dispatchEvent(new Event('offline'));
			expect(fresh.effectiveOffline).toBe(true);
			onLine = true;
			window.dispatchEvent(new Event('online'));
			expect(fresh.effectiveOffline).toBe(false);
		} finally {
			if (originalMatchMediaDescriptor) {
				Object.defineProperty(window, 'matchMedia', originalMatchMediaDescriptor);
			} else {
				delete (window as unknown as { matchMedia?: unknown }).matchMedia;
			}
			if (originalOnLineDescriptor) {
				Object.defineProperty(navigator, 'onLine', originalOnLineDescriptor);
			} else {
				delete (navigator as unknown as { onLine?: boolean }).onLine;
			}
		}
	});

	it('needsUnlock is true only when offline + active + still locked', () => {
		offline.featureEnabled = true;
		offline.capsAllowed = true;
		offline.workOffline = true; // effectiveOffline
		offline.setLockState('locked');
		expect(offline.needsUnlock).toBe(true);
		offline.setLockState('unlocked');
		expect(offline.needsUnlock).toBe(false);
	});

	it('sync phase + progress flow from provisioning (first-time) to idle', () => {
		offline.setSyncPhase('provisioning');
		offline.setSyncProgress(0, 120);
		expect(offline.syncPhase).toBe('provisioning');
		expect(offline.syncProgress).toEqual({ done: 0, total: 120 });
		offline.setSyncPhase('idle');
		expect(offline.syncError).toBeNull();
	});

	it('sync error is captured and surfaced', () => {
		offline.setSyncError('network down');
		expect(offline.syncPhase).toBe('error');
		expect(offline.syncError).toBe('network down');
	});

	it('announces async outcomes to AT (live-region key set)', () => {
		offline.setSyncPhase('syncing');
		offline.setSyncPhase('idle'); // settled after a sync
		expect(offline.liveMessage).toBe('offline.live.synced');
		offline.setSyncError('boom');
		expect(offline.liveMessage).toBe('offline.live.sync_failed');
		offline.announce('offline.live.unlocked');
		expect(offline.liveMessage).toBe('offline.live.unlocked');
	});
});

describe('offline state (plain browser)', () => {
	it('controlsActive is false when no native db bridge', async () => {
		vi.resetModules();
		delete (window as never as { setjoinNative?: unknown }).setjoinNative;
		const { offline } = await import('./state.svelte');
		offline.featureEnabled = true;
		offline.capsAllowed = true;
		expect(offline.controlsActive).toBe(false);
	});
});
