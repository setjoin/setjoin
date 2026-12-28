import { describe, expect, it } from 'vitest';
import type { SystemVersion } from '$lib/admin/client';
import { releaseLineage } from './releaseLineage';

const unknownAdvisory = {
	status: 'unknown', latestVersion: null, publishedAt: null, expiresAt: null
} satisfies SystemVersion['advisory'];

const snapshot = {
	version: '2027.9.1',
	stagedVersion: '2027.10.0',
	advisory: {
		status: 'update_available',
		latestVersion: '2027.10.2',
		publishedAt: '2027-10-02T00:00:00Z',
		expiresAt: '2027-11-01T00:00:00.123456Z'
	}
} satisfies SystemVersion;

const digest = '0123456789abcdef'.repeat(4);

describe('releaseLineage', () => {
	it('keeps running, staged and advisory versions distinct when the API omits the digest', () => {
		expect(releaseLineage(snapshot)).toStrictEqual({ ...snapshot, stagedManifestSha256: null });
	});

	it('allows a development build and an absent advisory without claiming it is current', () => {
		const development = { version: '0.0.0', stagedVersion: null, advisory: unknownAdvisory };
		expect(releaseLineage(development)).toStrictEqual({ ...development, stagedManifestSha256: null });
	});

	it('projects only the staged manifest digest and public advisory fields', () => {
		expect(releaseLineage({
			...snapshot,
			stagedManifestSha256: digest,
			extra: 'omit',
			advisory: { ...snapshot.advisory, extra: 'omit' }
		})).toStrictEqual({ ...snapshot, stagedManifestSha256: digest });
		expect(releaseLineage({ ...snapshot, stagedManifestSha256: digest, stagedVersion: null })
			?.stagedManifestSha256).toBeNull();
	});

	it.each([digest.slice(1), digest + '0', digest.toUpperCase(), 'z'.repeat(64), ' ' + digest, 42, null])(
		'withholds invalid digest %s without losing version data',
		(stagedManifestSha256) => {
			expect(releaseLineage({ ...snapshot, stagedManifestSha256 }))
				.toStrictEqual({ ...snapshot, stagedManifestSha256: null });
		}
	);

	it.each([null, {}, 'unavailable', { version: '2027.1.0' }])('rejects incomplete payload %j', (payload) => {
		expect(releaseLineage(payload)).toBeNull();
	});

	it.each(['2027.01.0', '2027.1.00', '2027.13.1', '2027.0.0', '2027.1.65536', 'v2027.1.0', '2027.1.0 ', 42])(
		'rejects malformed release %s',
		(version) => {
			expect(releaseLineage({ ...snapshot, version })).toBeNull();
			expect(releaseLineage({ ...snapshot, stagedVersion: version })).toBeNull();
		}
	);

	it.each(['0.0.0', '2027.8.65535', snapshot.version])('rejects a non-forward staged version %s', (stagedVersion) => {
		expect(releaseLineage({ ...snapshot, stagedVersion })).toBeNull();
	});

	it('preserves server freshness independently of staging and the browser clock', () => {
		const current = { ...snapshot.advisory, status: 'current', latestVersion: snapshot.version };
		const stale = { ...snapshot.advisory, status: 'stale' };
		expect(releaseLineage({ ...snapshot, advisory: current })?.advisory).toStrictEqual(current);
		expect(releaseLineage({ ...snapshot, advisory: stale })?.advisory).toStrictEqual(stale);
	});

	it.each([
		{ status: 'unknown' },
		{ status: 'unsupported' },
		{ status: 'current' },
		{ latestVersion: snapshot.version },
		{ latestVersion: '2027.8.12' },
		{ latestVersion: '0.0.0' },
		{ publishedAt: '2027-02-30T00:00:00Z' },
		{ expiresAt: '2027-11-01' },
		{ expiresAt: snapshot.advisory.publishedAt },
		{ expiresAt: null }
	])('drops contradictory or malformed advisory details %j', (change) => {
		const advisory = { ...snapshot.advisory, ...change };
		expect(releaseLineage({ ...snapshot, advisory })?.advisory).toStrictEqual(unknownAdvisory);
	});
});
