import { describe, expect, it } from 'vitest';
import {
	assessLegacyProfileCacheScope,
	type LegacyProfileTicket,
	type LegacyProfileTrial
} from './legacyProfileCacheScope';

// Fictional ticket references and result codes only. No original client is involved.
function trial(id: string, changes: Partial<LegacyProfileTrial> = {}): LegacyProfileTrial {
	return {
		receipt: `review-${id}`,
		connection: 'classic-direct',
		referenceCopy: `ref-${id}`,
		candidateCopy: `candidate-${id}`,
		sameSample: true,
		sameOperations: true,
		referenceValue: 'opened',
		observedValue: 'opened',
		difference: 'none',
		review: 'accepted',
		unsyncedItems: 2,
		reconciledItems: 2,
		reconciliationRef: `ledger-${id}`,
		redownload: 'partial',
		...changes
	};
}

function ticket(platform: LegacyProfileTicket['platform']): LegacyProfileTicket {
	return {
		platform,
		existingTicketRef: `synthetic-${platform}`,
		isolatedSynthetic: true,
		environmentRef: `lab-${platform}`,
		authorizationRef: 'approval-1',
		reviewerRef: 'reviewer-1',
		referenceBuild: '16.0.1',
		candidateBuild: '16.0.2',
		role: 'delegate',
		language: 'zh',
		region: 'CN',
		configurationRef: 'config-1',
		sampleId: 'sample-2024-06-15',
		sampleSha256: 'ab'.repeat(32),
		trials: {
			freshDirect: trial('fresh'),
			zeroReconfiguration: trial('unchanged'),
			adminAdjustment: trial('adjusted'),
			rebuild: trial('rebuilt', { redownload: 'full' }),
			cacheReuse: trial('reuse', { reusedCache: true }),
			fullRedownload: trial('download', { reusedCache: false, redownload: 'full' })
		}
	};
}

function review(trials: LegacyProfileTicket['trials']) {
	return assessLegacyProfileCacheScope({ windows: { ...ticket('windows'), trials } }).windows;
}

describe('A12 legacy Outlook profile and cache scope', () => {
	it('keeps both platforms pending without existing tickets', () => {
		const report = assessLegacyProfileCacheScope();
		for (const platform of [report.windows, report.mac]) {
			expect(platform.existingTicketRef).toBeNull();
			for (const result of [platform.freshDirect, ...Object.values(platform.profile), ...Object.values(platform.cache)]) {
				expect(result.status).toBe('pending');
				expect(result.findings).toContain('missing-ticket');
			}
		}
		expect(report.retainSourceSystem).toBe(true);
	});

	it('keeps a complete synthetic comparison local, frozen and default OFF', () => {
		const windows = ticket('windows');
		const mac = ticket('mac');
		const report = assessLegacyProfileCacheScope({ windows, mac });
		expect(report).toMatchObject({
			scope: 'synthetic-only', enabled: false, comparison: 'pending', retainSourceSystem: true
		});
		expect(report.pending).toEqual([
			'server', 'ui', 'windows-device', 'mac-device', 'second-device',
			'peripherals', 'licensing', 'isolated-comparison'
		]);
		for (const platform of [report.windows, report.mac]) {
			expect(platform.existingTicketRef).toBe(`synthetic-${platform.platform}`);
			for (const result of [platform.freshDirect, ...Object.values(platform.profile), ...Object.values(platform.cache)]) {
				expect(result.status).toBe('consistent');
				expect(result.findings).toEqual([]);
				expect(Object.isFrozen(result)).toBe(true);
				expect(Object.isFrozen(result.findings)).toBe(true);
			}
			expect(platform.profile.rebuild.redownload).toBe('full');
			expect(platform.cache.cacheReuse.redownload).toBe('partial');
			expect(platform.cache.fullRedownload.redownload).toBe('full');
			expect(Object.isFrozen(platform)).toBe(true);
			expect(Object.isFrozen(platform.profile)).toBe(true);
			expect(Object.isFrozen(platform.cache)).toBe(true);
		}
		expect(Object.isFrozen(report)).toBe(true);
		expect(Object.isFrozen(report.pending)).toBe(true);
		expect(Object.isFrozen(windows)).toBe(false);
		expect(assessLegacyProfileCacheScope({ windows, mac })).toEqual(report);
	});

	it('never fills Mac evidence from Windows or counts a shared ticket twice', () => {
		const windows = ticket('windows');
		const one = assessLegacyProfileCacheScope({ windows });
		expect(one.windows.freshDirect.status).toBe('consistent');
		expect(one.mac.freshDirect.status).toBe('pending');
		expect(assessLegacyProfileCacheScope({ mac: windows }).mac.profile.rebuild.findings).toContain('wrong-platform');
		const shared = assessLegacyProfileCacheScope({ windows, mac: { ...windows, platform: 'mac' } });
		expect(shared.windows.freshDirect.findings).toContain('shared-ticket');
		expect(shared.mac.cache.cacheReuse.findings).toContain('shared-ticket');
	});

	it('withholds trial results outside the authorized, documented environment', () => {
		for (const invalid of [
			{ isolatedSynthetic: false }, { environmentRef: '' }, { authorizationRef: ' ' },
			{ reviewerRef: '' }, { referenceBuild: '' }, { candidateBuild: '' }, { role: '' },
			{ language: '' }, { region: '' }, { configurationRef: '' }, { sampleId: '' },
			{ sampleSha256: 'ab'.repeat(31) }, { sampleSha256: ['ab'.repeat(32)] as unknown as string }
		]) {
			const report = assessLegacyProfileCacheScope({ windows: { ...ticket('windows'), ...invalid } });
			expect(report.windows.profile.zeroReconfiguration).toEqual({
				status: 'pending', findings: ['incomplete-environment'], receipt: null, redownload: null
			});
			expect(report.retainSourceSystem).toBe(true);
		}
	});

	it('does not extrapolate direct connection or profile rebuilding to cache reuse', () => {
		const result = review({ freshDirect: trial('new'), rebuild: trial('rebuilt', { redownload: 'full' }) });
		expect(result.freshDirect.status).toBe('consistent');
		expect(result.profile.rebuild.status).toBe('consistent');
		expect(result.profile.zeroReconfiguration.status).toBe('pending');
		expect(result.profile.adminAdjustment.status).toBe('pending');
		expect(result.cache.cacheReuse.findings).toEqual(['missing-trial']);
		expect(result.cache.fullRedownload.status).toBe('pending');
	});

	it('rejects substitute protocols and simulations as proof of native direct access', () => {
		for (const connection of ['imap', 'ews-only', 'proxy', 'simulated'] as const) {
			const result = review({ freshDirect: trial('new', { connection }), rebuild: trial('old', { connection }) });
			expect(result.freshDirect.status).toBe('pending');
			expect(result.profile.rebuild.findings).toContain('direct-unproven');
		}
	});

	it('requires independent copies, the same sample and operations, and a redacted receipt', () => {
		const result = review({
			freshDirect: trial('new', { candidateCopy: 'ref-new' }),
			adminAdjustment: trial('admin'),
			rebuild: trial('rebuild', { referenceCopy: 'candidate-admin' })
		});
		expect(result.freshDirect.findings).toContain('shared-copy');
		expect(result.profile.adminAdjustment.findings).toContain('shared-copy');
		expect(result.profile.rebuild.findings).toContain('shared-copy');
		for (const change of [{ sameSample: false }, { sameOperations: false }, { receipt: 'private@example.test' },
			{ referenceValue: '' }, { observedValue: '' }]) {
			const row = review({ freshDirect: trial('new', change) }).freshDirect;
			expect(row.status).toBe('pending');
			expect(row.findings).toContain('incomplete-comparison');
			expect(row.receipt).not.toBe('private@example.test');
		}
	});

	it('holds the source for missing, invalid or unverified reconciliation even after full download', () => {
		for (const change of [
			{ reconciledItems: undefined }, { reconciledItems: 1 }, { reconciledItems: 3 }, { reconciliationRef: '' },
			{ unsyncedItems: -1, reconciledItems: -1 }, { unsyncedItems: 0.5, reconciledItems: 0.5 }
		]) {
			const fullRedownload = trial('full', { reusedCache: false, redownload: 'full', ...change });
			const report = assessLegacyProfileCacheScope({ windows: { ...ticket('windows'), trials: { fullRedownload } } });
			expect(report.windows.cache.fullRedownload.findings).toContain('unreconciled-items');
			expect(report.retainSourceSystem).toBe(true);
		}
		const zero = trial('zero', { unsyncedItems: 0, reconciledItems: 0, reconciliationRef: '' });
		expect(review({ zeroReconfiguration: zero }).profile.zeroReconfiguration.status).toBe('consistent');
	});

	it('requires explicit cache evidence and a matching redownload scope', () => {
		const missing = review({ cacheReuse: trial('reuse'), rebuild: trial('rebuild', { redownload: undefined }) });
		expect(missing.cache.cacheReuse.findings).toContain('missing-cache-result');
		expect(missing.profile.rebuild.findings).toContain('missing-download-scope');
		const result = review({
			cacheReuse: trial('reuse', { reusedCache: true, redownload: 'full' }),
			fullRedownload: trial('full', { reusedCache: false, redownload: 'partial' })
		});
		expect(result.cache.cacheReuse.status).toBe('failed');
		expect(result.cache.fullRedownload.findings).toContain('download-mismatch');
	});

	it('keeps review decisions and differences specific to each trial', () => {
		const intentional = trial('adjust', { observedValue: 'prompted', difference: 'intentional' });
		const result = review({
			freshDirect: trial('fresh', { review: 'pending' }),
			zeroReconfiguration: trial('zero', { observedValue: 'prompted' }),
			adminAdjustment: intentional,
			rebuild: trial('rebuild', { review: 'rejected' }),
			cacheReuse: trial('reuse', { reusedCache: true, difference: 'unexplained', approvedDecisionRef: 'D1' })
		});
		expect(result.freshDirect.findings).toContain('review-pending');
		expect(result.profile.zeroReconfiguration.status).toBe('failed');
		expect(result.profile.adminAdjustment.findings).toContain('missing-decision');
		expect(result.profile.rebuild.status).toBe('failed');
		expect(result.cache.cacheReuse.findings).toContain('unexplained-difference');
		const approved = review({ adminAdjustment: { ...intentional, approvedDecisionRef: 'D2' } });
		expect(approved.profile.adminAdjustment).toMatchObject({ status: 'consistent', receipt: 'review-adjust' });
	});
});
