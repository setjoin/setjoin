import { describe, expect, it } from 'vitest';
import { permitsAutomaticWork, registerOfflineMail } from './boot';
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
		expect(permitsAutomaticWork(policy, 'unmetered', 'metadata')).toBe(false);
		expect(permitsAutomaticWork(policy, 'unmetered', 'attachment')).toBe(true);
		expect(permitsAutomaticWork(policy, 'metered', 'attachment')).toBe(false);
		expect(permitsAutomaticWork(policy, 'unknown', 'attachment')).toBe(false);
		policy.effective.attachmentPrefetch = 'always';
		expect(permitsAutomaticWork(policy, 'metered', 'attachment')).toBe(true);
		policy.backgroundAllowed = false;
		expect(permitsAutomaticWork(policy, 'unmetered', 'attachment')).toBe(false);
	});
	it('does not register native storage in a browser or accept a missing policy', () => {
		const coord = new SyncCoordinator();
		expect(registerOfflineMail(coord, null)).toBeUndefined();
		expect(coord.getAttachedScopes()).toEqual([]);
		expect(permitsAutomaticWork(null, 'unmetered', 'metadata')).toBe(false);
	});
});
