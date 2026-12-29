import { describe, expect, it } from 'vitest';
import { assessSingleRuntimeSync, type SingleRuntimeSyncCandidate } from './singleRuntimeSyncContract';

const sha256 = {
	deb: 'a'.repeat(64),
	rpm: 'b'.repeat(64),
	'tar.gz': 'c'.repeat(64),
	candidate: 'd'.repeat(64),
	runtime: 'e'.repeat(64)
};

const fixture = {
	runtime: {
		binaries: ['setjoind', 'mailctl'],
		authority: 'setjoind',
		service: 'setjoind.service',
		socket: 'setjoind.socket',
		portalReadOnly: true
	},
	release: {
		version: '2024.6.0',
		tag: 'v2024.6.0',
		channel: 'community',
		arch: 'amd64',
		sourceCommit: 'f'.repeat(40),
		schemaFloor: 1,
		sha256,
		candidateDigest: `sha256:${sha256.candidate}`,
		runtimeDigest: `sha256:${sha256.runtime}`
	},
	sync: {
		scheduler: 'SyncCoordinator',
		alwaysOn: true,
		coalescesSingleFlight: true,
		fencesRevokedWrites: true,
		preemptsOptionalWork: true,
		sqliteConcurrency: 1,
		maxRecords: 64,
		maxBytes: 2 * 1024 * 1024,
		maxDurationMs: 5000,
		jitteredReconnect: true,
		reconnectBaseMs: 1000,
		reconnectMaxMs: 300000
	},
	offlinePolicy: { background_sync_allowed: false, attachment_prefetch_max: 'never' }
} as const satisfies SingleRuntimeSyncCandidate;

function assessRelease(change: Partial<SingleRuntimeSyncCandidate['release']>) {
	return assessSingleRuntimeSync({ ...fixture, release: { ...fixture.release, ...change } });
}

describe('Stage-0 single runtime and delivery metadata (#772)', () => {
	it('keeps even a complete match frozen, disabled and pending independent verification', () => {
		const result = assessSingleRuntimeSync(fixture);
		expect(result).toEqual({
			stage: 'stage-0',
			enabled: false,
			syntheticMatch: true,
			gates: {
				singleRuntime: true, namedRelease: true, deliveryIndex: true,
				pinnedImages: true, coordinator: true, offlinePolicy: true
			},
			verification: {
				releaseMedia: 'pending', enterpriseCertificationAndLts: 'pending',
				liveServer: 'pending', ui: 'pending', e2e: 'pending'
			}
		});
		for (const value of [result, result.gates, result.verification]) {
			expect(Object.isFrozen(value)).toBe(true);
		}
	});

	it('allows optional captions but only setjoind can serve as authority', () => {
		const runtime = { ...fixture.runtime, binaries: ['asrbotd', 'mailctl', 'setjoind'] };
		expect(assessSingleRuntimeSync({ ...fixture, runtime }).syntheticMatch).toBe(true);
		for (const change of [
			{ binaries: ['mailctl'] }, { binaries: ['setjoind'] },
			{ binaries: ['setjoind', 'mailctl', 'mailctl'] },
			{ authority: 'asrbotd' }, { service: 'setjoin-auth.service' },
			{ socket: '' }, { portalReadOnly: false }
		]) {
			const result = assessSingleRuntimeSync({ ...fixture, runtime: { ...runtime, ...change } });
			expect(result.gates.singleRuntime).toBe(false);
			expect(result.syntheticMatch).toBe(false);
		}
		for (const extra of ['setjoin-auth', 'setjoin-server', 'setjoin-updater', 'other']) {
			const binaries = [...fixture.runtime.binaries, extra];
			expect(assessSingleRuntimeSync({ ...fixture, runtime: { ...runtime, binaries } })
				.gates.singleRuntime).toBe(false);
		}
	});

	it('requires canonical package CalVer, matching tag and the V001 lineage', () => {
		const version = '2024.12.65535';
		const enterprise = assessRelease({ version, tag: `v${version}`, channel: 'enterprise' });
		expect(enterprise.syntheticMatch).toBe(true);
		expect(enterprise.verification.enterpriseCertificationAndLts).toBe('pending');
		for (const invalid of [
			'latest', '2024.0.1', '2024.06.0', '2024.13.0', '2024.6.01', '2024.6.65536',
			'2024.6.0-rc', '2024.6.0\n'
		]) {
			expect(assessRelease({ version: invalid, tag: `v${invalid}` }).gates.namedRelease).toBe(false);
		}
		for (const change of [
			{ tag: 'v2024.6.1' }, { channel: 'rolling' }, { arch: 'unknown' },
			{ sourceCommit: 'abcdef0' }, { schemaFloor: 340 }
		]) {
			expect(assessRelease(change).gates.namedRelease).toBe(false);
		}
	});

	it('rejects non-string release identifiers even when they stringify to the expected text', () => {
		for (const field of ['version', 'sourceCommit'] as const) {
			const release = { ...fixture.release, [field]: [fixture.release[field]] as unknown as string };
			const result = assessSingleRuntimeSync({ ...fixture, release });
			expect(result).toMatchObject({
				syntheticMatch: false, gates: { namedRelease: false, deliveryIndex: true, pinnedImages: true }
			});
		}
	});

	it('reports missing sections as failed gates without losing the other results', () => {
		const baseline = assessSingleRuntimeSync(fixture).gates;
		for (const [field, gate] of [
			['runtime', 'singleRuntime'], ['sync', 'coordinator'], ['offlinePolicy', 'offlinePolicy']
		] as const) {
			const result = assessSingleRuntimeSync({ ...fixture, [field]: null } as unknown as SingleRuntimeSyncCandidate);
			expect(result.syntheticMatch).toBe(false);
			expect(result.gates).toEqual({ ...baseline, [gate]: false });
		}
		const missing = assessRelease({ sha256: null as unknown as typeof sha256 });
		expect(missing.syntheticMatch).toBe(false);
		expect(missing.gates).toEqual({ ...baseline, deliveryIndex: false, pinnedImages: false });
		const noRelease = assessSingleRuntimeSync({ ...fixture, release: null } as unknown as SingleRuntimeSyncCandidate);
		expect(noRelease.syntheticMatch).toBe(false);
		expect(noRelease.gates).toEqual({ ...missing.gates, namedRelease: false });
	});

	it('requires exactly five delivery hashes and distinguishes package gaps from OCI mismatches', () => {
		const { deb, rpm, candidate, runtime } = sha256;
		const missingArchive = assessRelease({ sha256: { deb, rpm, candidate, runtime } });
		expect(missingArchive.gates.deliveryIndex).toBe(false);
		expect(missingArchive.gates.pinnedImages).toBe(true);
		expect(missingArchive.syntheticMatch).toBe(false);
		for (const hashes of [
			{ ...sha256, deb: 'z'.repeat(64) }, { ...sha256, rpm: rpm.slice(1) },
			{ ...sha256, extra: deb }, { ...sha256, candidate: candidate.toUpperCase() }
		]) {
			expect(assessRelease({ sha256: hashes }).gates.deliveryIndex).toBe(false);
		}
	});

	it('rejects mutable, swapped or shared OCI references even with well-formed index hashes', () => {
		const { candidateDigest, runtimeDigest } = fixture.release;
		for (const change of [
			{ candidateDigest: 'setjoin:latest' }, { runtimeDigest: sha256.runtime },
			{ candidateDigest: runtimeDigest, runtimeDigest: candidateDigest },
			{ sha256: { ...sha256, runtime: sha256.candidate }, runtimeDigest: candidateDigest }
		]) {
			const result = assessRelease(change);
			expect(result.gates.deliveryIndex).toBe(true);
			expect(result.gates.pinnedImages).toBe(false);
			expect(result.syntheticMatch).toBe(false);
		}
	});
});

describe('always-on sync verification', () => {
	it('checks coalescing, fencing, preemption, serialized writes, page budgets and jitter', () => {
		for (const change of [
			{ scheduler: '8/4/1' }, { alwaysOn: false }, { coalescesSingleFlight: false },
			{ fencesRevokedWrites: false }, { preemptsOptionalWork: false }, { sqliteConcurrency: 2 },
			{ maxRecords: 65 }, { maxBytes: 2097153 }, { maxDurationMs: 5001 },
			{ jitteredReconnect: false }, { reconnectBaseMs: 0 }, { reconnectMaxMs: 300001 },
			{ connectivity_sync_mode: 'execute' }
		]) {
			const sync = { ...fixture.sync, ...change };
			const result = assessSingleRuntimeSync({ ...fixture, sync });
			expect(result.gates.coordinator).toBe(false);
			expect(result.syntheticMatch).toBe(false);
		}
	});

	it('allows MDM restrictions independently of scheduling and rejects retired controls', () => {
		for (const attachment_prefetch_max of ['never', 'unmetered', 'always']) {
			const offlinePolicy = { background_sync_allowed: true, attachment_prefetch_max };
			expect(assessSingleRuntimeSync({ ...fixture, offlinePolicy }).syntheticMatch).toBe(true);
		}
		for (const change of [
			{ attachment_prefetch_max: 'unlimited' }, { opportunistic_requires_charging: true },
			{ connectivity_sync_mode: 'off' }, { connectivity_sync_mode: 'observe' }
		]) {
			const offlinePolicy = { ...fixture.offlinePolicy, ...change };
			expect(assessSingleRuntimeSync({ ...fixture, offlinePolicy }).gates.offlinePolicy).toBe(false);
		}
	});
});
