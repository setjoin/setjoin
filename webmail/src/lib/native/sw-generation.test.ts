import { describe, expect, it } from 'vitest';

import {
	emptyShellGenerationState,
	candidateExpired,
	reduceShellGenerationState,
	retainedCacheNames,
	retainedMemberBuilds,
	validateCriticalShellManifest,
} from './sw-generation';

const hash = 'a'.repeat(64);

describe('critical shell manifest validation', () => {
	it('accepts an exact same-origin build-scoped member list', () => {
		const manifest = validateCriticalShellManifest({
			schemaVersion: 1,
			protocolVersion: 1,
			buildId: 'b1',
			members: [{ path: '/index.html', identityBytes: 10, sha256: hash }],
		}, 'b1', 'https://mail.example.com');
		expect(manifest?.members[0].path).toBe('/index.html');
	});

	it.each([
		'/api/me', '/jmap', '/auth/me', '/downloads/desktop', '/mail-attachment/file',
		'/%61pi/me', '/auth%2Fme', '/mail%2Dattachment/file', '/bad%', '/%73ervice-worker.js', '/critical-shell.v1.json',
		'', '  ', '/index.html?', '/index.html#', 'https://mail.example.com//other.invalid/x.js',
	])('rejects the entire manifest if a member is not a public same-origin asset: %s', (path) => {
		expect(validateCriticalShellManifest({
			schemaVersion: 1, protocolVersion: 1, buildId: 'b1',
			members: [
				{ path: '/main.js', identityBytes: 10, sha256: hash },
				{ path, identityBytes: 10, sha256: hash },
			],
		}, 'b1', 'https://mail.example.com')).toBeNull();
	});

	it.each([
		['wrong build', { schemaVersion: 1, protocolVersion: 1, buildId: 'old', members: [{ path: '/index.html', identityBytes: 10, sha256: hash }] }],
		['external URL', { schemaVersion: 1, protocolVersion: 1, buildId: 'b1', members: [{ path: 'https://evil.invalid/x.js', identityBytes: 10, sha256: hash }] }],
		['query token', { schemaVersion: 1, protocolVersion: 1, buildId: 'b1', members: [{ path: '/x.js?token=secret', identityBytes: 10, sha256: hash }] }],
		['service worker', { schemaVersion: 1, protocolVersion: 1, buildId: 'b1', members: [{ path: '/service-worker.js', identityBytes: 10, sha256: hash }] }],
		['duplicate', { schemaVersion: 1, protocolVersion: 1, buildId: 'b1', members: [{ path: '/x.js', identityBytes: 10, sha256: hash }, { path: '/x.js', identityBytes: 10, sha256: hash }] }],
		['bad hash', { schemaVersion: 1, protocolVersion: 1, buildId: 'b1', members: [{ path: '/x.js', identityBytes: 10, sha256: 'nope' }] }],
	])('rejects %s evidence', (_name, value) => {
		expect(validateCriticalShellManifest(value, 'b1', 'https://mail.example.com')).toBeNull();
	});
});

describe('shell generation state', () => {
	it('rejects an empty build ID before it can displace a waiting candidate', () => {
		const members = ['/index.html'];
		const state = reduceShellGenerationState(emptyShellGenerationState(), { type: 'installed', buildId: 'b1', members });
		expect(validateCriticalShellManifest({
			schemaVersion: 1, protocolVersion: 1, buildId: '',
			members: [{ path: '/index.html', identityBytes: 10, sha256: hash }],
		}, '', 'https://mail.example.com')).toBeNull();
		expect(reduceShellGenerationState(state, { type: 'installed', buildId: '', members })).toEqual(state);
	});

	it('retains a build ID named __proto__ as an ordinary generation across restart', () => {
		const buildId = '__proto__';
		const installed = reduceShellGenerationState(emptyShellGenerationState(), {
			type: 'installed', buildId, members: ['/index.html'],
		});
		const restarted = JSON.parse(JSON.stringify(installed)) as typeof installed;
		const active = reduceShellGenerationState(restarted, { type: 'activated', buildId, activatedAtMs: 10 });
		const mounted = reduceShellGenerationState(active, { type: 'mounted', buildId });
		expect(mounted.currentBuildId).toBe(buildId);
		expect(retainedMemberBuilds(mounted, '/index.html')).toEqual([buildId]);
	});

	it('requires an exact public member of the named retained generation', () => {
		const state = reduceShellGenerationState(emptyShellGenerationState(), {
			type: 'installed', buildId: 'b1', members: ['/index.html', '/api/me', '/service-worker.js'],
		});
		expect(retainedMemberBuilds(state, '/index.html')).toEqual(['b1']);
		expect(retainedMemberBuilds(state, '//setjoin.invalid/index.html')).toEqual([]);
		expect(retainedMemberBuilds(state, '/other/../index.html')).toEqual([]);
		expect(retainedMemberBuilds(state, '/api/me')).toEqual([]);
		expect(retainedMemberBuilds(state, '/service-worker.js')).toEqual([]);
		state.generations.b1.buildId = 'other';
		expect(retainedMemberBuilds(state, '/index.html')).toEqual([]);
		state.generations.b1.buildId = 'b1';
		state.generations.b1.members = '/index.html.map' as unknown as string[];
		expect(retainedMemberBuilds(state, '/index.html')).toEqual([]);
	});

	it('allows only the candidate to serve a member without a mount acknowledgement', () => {
		const state = emptyShellGenerationState();
		state.previousBuildId = 'b1';
		state.currentBuildId = 'b2';
		state.candidateBuildId = 'b3';
		for (const buildId of ['b1', 'b2', 'b3']) {
			state.generations[buildId] = { buildId, members: ['/index.html'], acknowledged: false };
		}
		expect(retainedMemberBuilds(state, '/index.html')).toEqual(['b3']);
		state.generations.b1.acknowledged = true;
		expect(retainedMemberBuilds(state, '/index.html')).toEqual(['b3', 'b1']);
	});

	it('promotes only the exact candidate and retains one acknowledged previous generation', () => {
		let state = reduceShellGenerationState(emptyShellGenerationState(), { type: 'installed', buildId: 'b1', members: ['/index.html'] });
		state = reduceShellGenerationState(state, { type: 'activated', buildId: 'b1', activatedAtMs: 10 });
		state = reduceShellGenerationState(state, { type: 'mounted', buildId: 'wrong' });
		expect(state.currentBuildId).toBeNull();
		state = reduceShellGenerationState(state, { type: 'mounted', buildId: 'b1' });
		state = reduceShellGenerationState(state, { type: 'installed', buildId: 'b2', members: ['/index.html', '/b2.js'] });
		state = reduceShellGenerationState(state, { type: 'activated', buildId: 'b2', activatedAtMs: 20 });
		state = reduceShellGenerationState(state, { type: 'mounted', buildId: 'b2' });
		expect(state.currentBuildId).toBe('b2');
		expect(state.previousBuildId).toBe('b1');
		expect(state.generations.b2.acknowledged).toBe(true);
		expect([...retainedCacheNames(state)].sort()).toEqual(['setjoin-shell-v1-b1', 'setjoin-shell-v1-b2']);
		expect(retainedMemberBuilds(state, '/index.html')).toEqual(['b2', 'b1']);
	});

	it.each(['missing', 'mismatched', 'unacknowledged', 'empty', 'noncanonical', 'numeric'])('keeps the last acknowledged rollback when the current generation is %s', (defect) => {
		let state = emptyShellGenerationState();
		for (const buildId of ['b1', 'b2']) {
			state = reduceShellGenerationState(state, { type: 'installed', buildId, members: ['/index.html'] });
			state = reduceShellGenerationState(state, { type: 'activated', buildId, activatedAtMs: 10 });
			state = reduceShellGenerationState(state, { type: 'mounted', buildId });
		}
		state = reduceShellGenerationState(state, { type: 'installed', buildId: 'b3', members: ['/index.html'] });
		state = reduceShellGenerationState(state, { type: 'activated', buildId: 'b3', activatedAtMs: 20 });
		if (defect === 'missing') delete state.generations.b2;
		if (defect === 'mismatched') state.generations.b2.buildId = 'other';
		if (defect === 'unacknowledged') state.generations.b2.acknowledged = false;
		if (defect === 'empty') state.generations.b2.members = [];
		if (defect === 'noncanonical') state.generations.b2.members = ['/old/../index.html'];
		if (defect === 'numeric') {
			const id = 2 as unknown as string;
			state.currentBuildId = id;
			state.generations[id] = { ...state.generations.b2, buildId: id };
			delete state.generations.b2;
			expect(retainedMemberBuilds(state, '/index.html')).toEqual(['b3', 'b1']);
			expect([...retainedCacheNames(state)]).not.toContain('setjoin-shell-v1-2');
		}

		const next = reduceShellGenerationState(state, { type: 'mounted', buildId: 'b3' });
		expect(next.currentBuildId).toBe('b3');
		expect(next.previousBuildId).toBe('b1');
		expect(retainedMemberBuilds(next, '/index.html')).toEqual(['b3', 'b1']);
		expect([...retainedCacheNames(next)].sort()).toEqual(['setjoin-shell-v1-b1', 'setjoin-shell-v1-b3']);
	});

	it('marks an unmounted candidate failed without replacing the acknowledged current build', () => {
		let state = reduceShellGenerationState(emptyShellGenerationState(), { type: 'installed', buildId: 'b1', members: ['/index.html'] });
		state = reduceShellGenerationState(state, { type: 'activated', buildId: 'b1', activatedAtMs: 10 });
		state = reduceShellGenerationState(state, { type: 'mounted', buildId: 'b1' });
		state = reduceShellGenerationState(state, { type: 'installed', buildId: 'b2', members: ['/index.html'] });
		state = reduceShellGenerationState(state, { type: 'activated', buildId: 'b2', activatedAtMs: 20 });
		state = reduceShellGenerationState(state, { type: 'failed', buildId: 'b2' });
		expect(state.currentBuildId).toBe('b1');
		expect(state.failedBuildId).toBe('b2');
		expect(state.candidateBuildId).toBeNull();
		expect(state.generations.b2).toBeUndefined();
	});

	it('preserves the previous acknowledgement when a rollback candidate fails', () => {
		let state = emptyShellGenerationState();
		for (const buildId of ['b1', 'b2']) {
			state = reduceShellGenerationState(state, { type: 'installed', buildId, members: ['/index.html'] });
			state = reduceShellGenerationState(state, { type: 'activated', buildId, activatedAtMs: 10 });
			state = reduceShellGenerationState(state, { type: 'mounted', buildId });
		}
		const rollback = reduceShellGenerationState(state, { type: 'installed', buildId: 'b1', members: ['/index.html'] });
		const failed = reduceShellGenerationState(rollback, { type: 'failed', buildId: 'b1' });
		expect(failed).toEqual({ ...state, failedBuildId: 'b1' });
	});

	it('rejects a rollback that would transfer an acknowledgement to a different member list', () => {
		let state = emptyShellGenerationState();
		for (const buildId of ['b1', 'b2']) {
			state = reduceShellGenerationState(state, { type: 'installed', buildId, members: ['/index.html', `/${buildId}.js`] });
			state = reduceShellGenerationState(state, { type: 'activated', buildId, activatedAtMs: 10 });
			state = reduceShellGenerationState(state, { type: 'mounted', buildId });
		}
		const rollback = reduceShellGenerationState(state, {
			type: 'installed', buildId: 'b1', members: ['/index.html', '/other.js'],
		});
		expect(rollback).toEqual(state);
		expect(retainedMemberBuilds(rollback, '/other.js')).toEqual([]);
		expect(retainedMemberBuilds(rollback, '/b1.js')).toEqual(['b1']);
		const retry = reduceShellGenerationState(rollback, {
			type: 'installed', buildId: 'b1', members: ['/index.html', '/b1.js'],
		});
		expect(retry.candidateBuildId).toBe('b1');
		expect(retry.generations.b1).toEqual(state.generations.b1);
	});

	it.each(['/api/me', '/old/../index.html', '/index.html?'])('refuses to promote an unservable persisted member %s', (path) => {
		const installed = reduceShellGenerationState(emptyShellGenerationState(), {
			type: 'installed', buildId: 'b1', members: ['/index.html'],
		});
		const active = reduceShellGenerationState(installed, { type: 'activated', buildId: 'b1', activatedAtMs: 10 });
		active.generations.b1.members = [path];
		expect(reduceShellGenerationState(active, { type: 'mounted', buildId: 'b1' })).toEqual(active);
	});

	it('refuses to promote a missing or mismatched generation after activation', () => {
		const installed = reduceShellGenerationState(emptyShellGenerationState(), {
			type: 'installed', buildId: 'b1', members: ['/index.html'],
		});
		const active = reduceShellGenerationState(installed, { type: 'activated', buildId: 'b1', activatedAtMs: 10 });
		const mounted = { type: 'mounted', buildId: 'b1' } as const;
		const missing = { ...active, generations: {} };
		const mismatched = { ...active, generations: { b1: { ...active.generations.b1, buildId: 'b2' } } };
		expect(reduceShellGenerationState(missing, mounted)).toEqual(missing);
		expect(reduceShellGenerationState(mismatched, mounted)).toEqual(mismatched);
	});

	it.each([
		{ members: '/index.html' },
		{ members: null },
		{ members: [] },
		{ members: ['/index.html', null] },
	])('cannot promote a corrupt member list or lose the working shell during recovery (%j)', ({ members }) => {
		const state = emptyShellGenerationState();
		state.currentBuildId = 'b1';
		state.generations.b1 = { buildId: 'b1', members: ['/index.html'], acknowledged: true };
		const invalid = members as unknown as string[];
		expect(reduceShellGenerationState(state, { type: 'installed', buildId: 'b2', members: invalid })).toEqual(state);

		state.candidateBuildId = 'b2';
		state.candidateActivatedAtMs = 10;
		state.generations.b2 = { buildId: 'b2', members: invalid, acknowledged: false };

		expect(retainedMemberBuilds(state, '/index.html')).toEqual(['b1']);
		const next = reduceShellGenerationState(state, { type: 'mounted', buildId: 'b2' });
		expect(next.currentBuildId).toBe('b1');
		expect(retainedMemberBuilds(next, '/')).toEqual([]);
		expect(retainedMemberBuilds(next, '/index.html')).toEqual(['b1']);
		const failed = reduceShellGenerationState(state, { type: 'failed', buildId: 'b2' });
		expect(failed.failedBuildId).toBe('b2');
		expect(failed.candidateBuildId).toBeNull();
		expect(retainedMemberBuilds(failed, '/index.html')).toEqual(['b1']);
	});

	it('starts expiry at activation, persists it across worker termination, and rejects clock rollback', () => {
		let state = reduceShellGenerationState(emptyShellGenerationState(), {
			type: 'installed', buildId: 'b1', members: ['/index.html'],
		});
		expect(candidateExpired(state, 100_000, 15_000)).toBe(true);
		state = reduceShellGenerationState(state, { type: 'activated', buildId: 'b1', activatedAtMs: 1_000 });
		expect(candidateExpired(state, 15_999, 15_000)).toBe(false);
		expect(candidateExpired(state, 16_000, 15_000)).toBe(true);
		expect(candidateExpired(state, 999, 15_000)).toBe(true);
	});

	it('rejects activation for a wrong build or a missing installed generation', () => {
		const state = reduceShellGenerationState(emptyShellGenerationState(), {
			type: 'installed', buildId: 'b1', members: ['/index.html'],
		});
		expect(reduceShellGenerationState(state, {
			type: 'activated', buildId: 'other', activatedAtMs: 1_000,
		})).toEqual(state);

		const missingGeneration = { ...state, generations: {} };
		expect(reduceShellGenerationState(missingGeneration, {
			type: 'activated', buildId: 'b1', activatedAtMs: 1_000,
		})).toEqual(missingGeneration);
	});

	it.each([NaN, Infinity, -Infinity])('rejects the nonfinite activation clock %s', (activatedAtMs) => {
		const state = reduceShellGenerationState(emptyShellGenerationState(), {
			type: 'installed', buildId: 'b1', members: ['/index.html'],
		});
		expect(reduceShellGenerationState(state, {
			type: 'activated', buildId: 'b1', activatedAtMs,
		})).toEqual(state);
	});

	it.each([undefined, ' 1000 ', NaN, Infinity])('does not repair malformed persisted activation time %s', (malformed) => {
		const installed = reduceShellGenerationState(emptyShellGenerationState(), {
			type: 'installed', buildId: 'b1', members: ['/index.html'],
		});
		const state = { ...installed, candidateActivatedAtMs: malformed as number };
		const next = reduceShellGenerationState(state, {
			type: 'activated', buildId: 'b1', activatedAtMs: 1_000,
		});
		expect(next.candidateActivatedAtMs).toBe(malformed);
		expect(candidateExpired(next, 1_001, 15_000)).toBe(true);
	});

	it.each([
		[999, true],
		[1_001, false],
		[16_000, true],
	] as const)('preserves the installed activation and its deadline at %s', (nowMs, expired) => {
		const installed = reduceShellGenerationState(emptyShellGenerationState(), {
			type: 'installed', buildId: 'b1', members: ['/index.html'],
		});
		const active = reduceShellGenerationState(installed, {
			type: 'activated', buildId: 'b1', activatedAtMs: 1_000,
		});
		const restarted = JSON.parse(JSON.stringify(active)) as typeof active;
		const repeated = reduceShellGenerationState(restarted, {
			type: 'activated', buildId: 'b1', activatedAtMs: nowMs,
		});
		expect(repeated).toEqual(active);
		expect(candidateExpired(repeated, nowMs, 15_000)).toBe(expired);
	});

	it('keeps the original activation deadline on install replay but permits a retry after failure', () => {
		const install = { type: 'installed' as const, buildId: 'b1', members: ['/index.html'] };
		const installed = reduceShellGenerationState(emptyShellGenerationState(), install);
		const active = reduceShellGenerationState(installed, { type: 'activated', buildId: 'b1', activatedAtMs: 1_000 });
		const replayed = reduceShellGenerationState(active, install);
		expect(replayed).toEqual(active);
		const activate = { type: 'activated' as const, buildId: 'b1', activatedAtMs: 16_000 };
		expect(candidateExpired(reduceShellGenerationState(replayed, activate), 16_000, 15_000)).toBe(true);

		const failed = reduceShellGenerationState(replayed, { type: 'failed', buildId: 'b1' });
		const retry = reduceShellGenerationState(failed, install);
		expect(reduceShellGenerationState(retry, activate).candidateActivatedAtMs).toBe(16_000);
	});

	it('does not mount an installed candidate before activation evidence exists', () => {
		let state = reduceShellGenerationState(emptyShellGenerationState(), {
			type: 'installed', buildId: 'b1', members: ['/index.html'],
		});
		state = reduceShellGenerationState(state, { type: 'mounted', buildId: 'b1' });
		expect(state.currentBuildId).toBeNull();
		expect(state.candidateBuildId).toBe('b1');
	});
});
