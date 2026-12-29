import { describe, expect, it } from 'vitest';
import { permitsCacheWork, registerOfflineMail } from './boot';
import { cacheActivity } from './cacheActivity.svelte';
import { parsePreviewProjection } from './e5AdminPreview';
import { SyncCoordinator } from '$lib/sync/core/coordinator';

const grant = {
	allowed: true, approvalState: 'approved', maxOfflineDays: 30,
	syncQoS: { schemaVersion: 1, backgroundAllowed: true,
		requested: { backgroundSyncEnabled: true, automaticNetwork: 'any', attachmentPrefetch: 'always' },
		effective: { automaticNetwork: 'never', attachmentPrefetch: 'unmetered' }, sources: {} },
};
describe('native policy admission', () => {
	it('preserves independent metadata and attachment ceilings on each link', () => {
		const policy = parsePreviewProjection(grant)!;
		expect(permitsCacheWork(policy, 'unmetered', 'metadata')).toBe(false);
		expect(permitsCacheWork(policy, 'unmetered', 'attachment')).toBe(true);
		expect(permitsCacheWork(policy, 'metered', 'attachment')).toBe(false);
		expect(permitsCacheWork(policy, 'unknown', 'attachment')).toBe(false);
		policy.effective.attachmentPrefetch = 'always';
		expect(permitsCacheWork(policy, 'metered', 'attachment')).toBe(true);
		policy.backgroundAllowed = false;
		policy.effective.automaticNetwork = 'unmetered';
		expect(permitsCacheWork(policy, 'unmetered', 'metadata')).toBe(false);
		expect(permitsCacheWork(policy, 'unmetered', 'metadata', true)).toBe(true);
		expect(permitsCacheWork(policy, 'metered', 'metadata', true)).toBe(false);
		expect(permitsCacheWork(policy, 'unmetered', 'attachment', true)).toBe(false);
		expect(permitsCacheWork(policy, 'unmetered', 'attachment')).toBe(false);
	});
	it('does not register native storage in a browser or accept a missing policy', () => {
		const coord = new SyncCoordinator();
		expect(registerOfflineMail(coord, null)).toBeUndefined();
		expect(cacheActivity.active).toBe(false);
		expect(coord.getAttachedScopes()).toEqual([]);
		expect(permitsCacheWork(null, 'unmetered', 'metadata')).toBe(false);
	});
});
