import { describe, expect, it } from 'vitest';
import {
	assessAdSessionRevocationEvidence as assess,
	postRevokePaths,
	type AdSessionRevocationEvidence,
	type PostRevokeProbe
} from './adSessionRevocationEvidence';

const start = Date.parse('2024-06-15T12:00:00Z');
const session = { sessionRef: 'synthetic-1', sessionEpoch: 7, serverEpoch: 7 } as const;
const unavailable = { result: 'ad-unavailable', issuedToken: false } as const;
const source = {
	kind: 'synthetic', version: 't06-v1', environment: 'fixture',
	beforeSha256: 'a'.repeat(64), afterSha256: 'a'.repeat(64)
} as const;
const login = {
	...session, atMs: start, expiresAtMs: start + 1000, result: 'ad-verified'
} as const;
const outage = {
	startMs: start + 100, endMs: start + 400,
	newLogin: { ...unavailable, atMs: start + 120 },
	existingRead: { ...session, atMs: start + 150, result: 'allowed' },
	adDependentRenewal: { ...session, ...unavailable, atMs: start + 190 }
} as const;
const probes: readonly PostRevokeProbe[] = postRevokePaths.map((path, index): PostRevokeProbe => ({
	...session, path, attempt: 1, result: 'revoked', serverEpoch: 8, atMs: start + 750 + index
}));
const revocation = {
	sessionRef: session.sessionRef, sessionEpoch: session.sessionEpoch, trigger: 'ad-disable',
	changedAtMs: start + 410, discoveredAtMs: start + 620,
	confirmedAtMs: start + 750, confirmedEpoch: 8, probes
} as const;
const trace: AdSessionRevocationEvidence = {
	source, localPasswordAttempted: false, login, outage, revocation
};

function withProbes(rows: readonly PostRevokeProbe[]) {
	return assess({ ...trace, revocation: { ...revocation, probes: rows } });
}

describe('T06 synthetic AD session evidence', () => {
	it('keeps the first request matrix explicit and immutable', () => {
		expect(postRevokePaths).toEqual([
			'read', 'write', 'send', 'sync', 'attachment-download', 'push-reconnect', 'refresh'
		]);
		expect(Object.isFrozen(postRevokePaths)).toBe(true);
	});

	for (const trigger of ['ad-disable', 'force-sign-out'] as const) {
		it(`measures discovery, propagation and first denial independently for ${trigger}`, () => {
			const result = assess({ ...trace, revocation: { ...revocation, trigger, probes: [...probes].reverse() } });
			expect(result.status).toBe('synthetic-consistent');
			if (result.status !== 'synthetic-consistent') throw new Error('Expected a synthetic trace');
			expect(result).toEqual({
				status: 'synthetic-consistent', enabled: false, liveAdLab: 'pending',
				version: source.version, environment: source.environment, sourceSha256: source.beforeSha256,
				trigger, discoveryMs: 210, propagationMs: 130,
				denials: postRevokePaths.map((path, enforcementMs) => ({ path, enforcementMs }))
			});
			expect(Object.isFrozen(result)).toBe(true);
			expect(Object.isFrozen(result.denials)).toBe(true);
			expect(result.denials.every(row => Object.isFrozen(row))).toBe(true);
		});
	}

	it('keeps missing, historical, unexecuted and unbound evidence pending', () => {
		const pending = { status: 'pending', enabled: false, liveAdLab: 'pending' };
		expect(assess(null)).toEqual(pending);
		for (const kind of ['unknown', 'not-run', 'historical'] as const) {
			expect(assess({ ...trace, source: { ...source, kind } })).toEqual(pending);
		}
		for (const patch of [{ beforeSha256: '' }, { afterSha256: 'bad' }, { version: '' }, { environment: ' ' }]) {
			expect(assess({ ...trace, source: { ...source, ...patch } })).toEqual(pending);
		}
	});

	it('returns STALE before interpreting a changed sample', () => {
		const result = assess({
			...trace, localPasswordAttempted: true, source: { ...source, afterSha256: 'b'.repeat(64) }
		});
		expect(result).toEqual({ status: 'STALE', enabled: false, liveAdLab: 'pending' });
		expect(Object.isFrozen(result)).toBe(true);
	});

	it('requires AD verification and a bounded session without local fallback', () => {
		const blocked = { status: 'blocked', reason: 'login', enabled: false, liveAdLab: 'pending' };
		expect(assess({ ...trace, localPasswordAttempted: true })).toEqual(blocked);
		for (const patch of [
			{ result: 'local-password' }, { result: 'failed' }, { result: 'unknown' },
			{ sessionRef: '' }, { sessionEpoch: -1, serverEpoch: -1 }, { serverEpoch: 8 },
			{ sessionEpoch: 0.5, serverEpoch: 0.5 }, { expiresAtMs: Infinity }, { expiresAtMs: start }
		] as const) {
			expect(assess({ ...trace, login: { ...login, ...patch } })).toEqual(blocked);
		}
	});

	it('requires distinct, explicit AD outage failures for fresh verification and AD-dependent renewal', () => {
		for (const patch of [
			{ result: 'allowed' }, { result: 'invalid-credentials' }, { result: 'unknown' },
			{ issuedToken: true }, { atMs: outage.startMs - 1 }, { atMs: outage.endMs }
		] as const) {
			const blocked = { status: 'blocked', reason: 'outage' };
			const newLogin = { ...outage.newLogin, ...patch };
			const adDependentRenewal = { ...outage.adDependentRenewal, ...patch };
			expect(assess({ ...trace, outage: { ...outage, newLogin } })).toMatchObject(blocked);
			expect(assess({ ...trace, outage: { ...outage, adDependentRenewal } })).toMatchObject(blocked);
		}
	});

	it('only counts a read with the original unexpired session at the current epoch', () => {
		const blocked = { status: 'blocked', reason: 'outage' };
		for (const patch of [
			{ sessionRef: 'other' }, { sessionEpoch: 6 }, { serverEpoch: 8 }, { atMs: outage.endMs }
		]) {
			const existingRead = { ...outage.existingRead, ...patch };
			const adDependentRenewal = { ...outage.adDependentRenewal, ...patch };
			expect(assess({ ...trace, outage: { ...outage, existingRead } })).toMatchObject(blocked);
			expect(assess({ ...trace, outage: { ...outage, adDependentRenewal } })).toMatchObject(blocked);
		}
		const existingRead = { ...outage.existingRead, result: 'denied' } as const;
		expect(assess({ ...trace, outage: { ...outage, existingRead } })).toMatchObject(blocked);
		expect(assess({
			...trace, login: { ...login, expiresAtMs: outage.existingRead.atMs },
			outage: { ...outage, adDependentRenewal: { ...outage.adDependentRenewal, atMs: start + 130 } }
		})).toMatchObject(blocked);
	});

	it('requires ordered boundaries and a confirmed epoch increase for the same session', () => {
		for (const patch of [
			{ sessionRef: 'other' }, { sessionEpoch: 6 }, { confirmedEpoch: 7 }, { confirmedEpoch: 6 },
			{ confirmedEpoch: Number.MAX_SAFE_INTEGER + 1 }, { changedAtMs: outage.endMs - 1 },
			{ discoveredAtMs: revocation.changedAtMs - 1 }, { confirmedAtMs: revocation.discoveredAtMs - 1 },
			{ discoveredAtMs: NaN }, { confirmedAtMs: login.expiresAtMs }
		]) {
			expect(assess({ ...trace, revocation: { ...revocation, ...patch } }))
				.toMatchObject({ status: 'blocked', reason: 'revocation' });
		}
	});

	it('rejects missing, duplicated and substituted paths', () => {
		const blocked = { status: 'blocked', reason: 'denials' };
		expect(withProbes([])).toMatchObject(blocked);
		expect(withProbes(probes.slice(1))).toMatchObject(blocked);
		expect(withProbes([...probes, ...probes])).toMatchObject(blocked);
		expect(withProbes(probes.map(row => ({ ...row, path: 'read' as const })))).toMatchObject(blocked);
	});

	for (const path of postRevokePaths) {
		it(`requires immediate server refusal on ${path} even while the old token is valid`, () => {
			for (const patch of [
				{ attempt: 2 }, { result: 'allowed' }, { result: 'expired' }, { result: 'unavailable' },
				{ result: 'unknown' }, { atMs: revocation.confirmedAtMs - 1 }, { atMs: login.expiresAtMs },
				{ atMs: NaN }, { sessionRef: 'other' }, { sessionEpoch: 8 }, { serverEpoch: 7 }, { serverEpoch: 9 }
			] as const) {
				const changed = probes.map<PostRevokeProbe>(row => row.path === path ? { ...row, ...patch } : row);
				expect(withProbes(changed)).toMatchObject({ status: 'blocked', reason: 'denials' });
			}
		});
	}
});
