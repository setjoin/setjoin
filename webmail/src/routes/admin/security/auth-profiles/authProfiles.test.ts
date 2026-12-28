import { describe, expect, it } from 'vitest';
import { previewProfiles, qualificationBlockers, snapshotMs, type AuthProfile } from './authProfiles';

const baseline: AuthProfile = {
	protocol: 'ews',
	mechanism: 'bearer',
	basicOptIn: false,
	tlsVersion: '1.3',
	cipher: 'TLS_AES_128_GCM_SHA256',
	tlsVerified: true,
	authAfterTls: true,
	certificateExpiresAt: snapshotMs + 1,
	sessionGeneration: 5,
	revocationGeneration: 5
};

function check(changes: Partial<AuthProfile>) {
	return qualificationBlockers({ ...baseline, ...changes }, snapshotMs);
}

describe('TLS before AUTH', () => {
	it.each(['bearer', 'negotiate', 'basic'] as const)('requires verified TLS first for %s', (mechanism) => {
		const method = { mechanism, basicOptIn: true };
		expect(check(method)).toStrictEqual([]);
		expect(check({ ...method, tlsVersion: null })).toStrictEqual(['plaintext']);
		expect(check({ ...method, tlsVerified: false })).toStrictEqual(['unverified']);
		expect(check({ ...method, authAfterTls: false })).toStrictEqual(['authBeforeTls']);
	});

	it('requires separate tenant opt-in for Basic even over verified TLS', () => {
		expect(check({ mechanism: 'basic' })).toStrictEqual(['basicDisabled']);
	});

	it.each(['', '1', '1.0', '1.1', '1.20', '1.4', '1.3 '])('rejects version "%s"', (tlsVersion) => {
		expect(check({ tlsVersion })).toStrictEqual(['tlsVersion']);
	});

	it.each([
		['1.2', 'TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256'],
		['1.2', 'TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384'],
		['1.2', 'TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256'],
		['1.2', 'TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384'],
		['1.3', 'TLS_AES_128_GCM_SHA256'],
		['1.3', 'TLS_AES_256_GCM_SHA384'],
		['1.3', 'TLS_CHACHA20_POLY1305_SHA256']
	])('accepts %s with %s only in the correct version', (tlsVersion, cipher) => {
		expect(check({ tlsVersion, cipher })).toStrictEqual([]);
		expect(check({ tlsVersion: tlsVersion === '1.2' ? '1.3' : '1.2', cipher })).toStrictEqual(['cipher']);
	});

	it.each([
		null, '', 'TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA256', 'TLS_RSA_WITH_AES_128_GCM_SHA256',
		'TLS_AES_128_GCM_SHA256_EXTRA', 'AEAD'
	])('rejects unapproved or missing cipher %s', (cipher) => {
		expect(check({ tlsVersion: '1.2', cipher })).toStrictEqual(['cipher']);
		expect(check({ tlsVersion: '1.3', cipher })).toStrictEqual(['cipher']);
	});
});

describe('certificate and revocation checks', () => {
	it('blocks at the exact expiry instant', () => {
		expect(check({ certificateExpiresAt: snapshotMs + 1 })).toStrictEqual([]);
		expect(check({ certificateExpiresAt: snapshotMs })).toStrictEqual(['certificateExpired']);
		expect(check({ certificateExpiresAt: snapshotMs - 1 })).toStrictEqual(['certificateExpired']);
	});

	it('fails closed on missing validity evidence or an invalid clock', () => {
		expect(check({ certificateExpiresAt: null })).toStrictEqual(['certificateUnknown']);
		expect(check({ certificateExpiresAt: Infinity })).toStrictEqual(['certificateUnknown']);
		expect(qualificationBlockers(baseline, NaN)).toStrictEqual(['certificateUnknown']);
	});

	it.each([null, 0, -1, 1.5, NaN, Infinity, Number.MAX_SAFE_INTEGER + 1])(
		'rejects invalid generation %s even when both readings agree',
		(value) => {
			expect(check({ sessionGeneration: value })).toStrictEqual(['generationUnknown']);
			expect(check({ revocationGeneration: value })).toStrictEqual(['generationUnknown']);
			expect(check({ sessionGeneration: value, revocationGeneration: value })).toStrictEqual(['generationUnknown']);
		}
	);

	it('rejects both stale and future generations', () => {
		expect(check({ sessionGeneration: 4 })).toStrictEqual(['generationMismatch']);
		expect(check({ sessionGeneration: 6 })).toStrictEqual(['generationMismatch']);
	});

	it('reports independent blockers together without changing the input', () => {
		const profile = Object.freeze({
			...baseline, authAfterTls: false, cipher: null, certificateExpiresAt: 0, revocationGeneration: 6
		});
		expect(qualificationBlockers(profile, snapshotMs)).toStrictEqual([
			'authBeforeTls', 'cipher', 'certificateExpired', 'generationMismatch'
		]);
	});
});

describe('Exchange profile scenarios', () => {
	it('keeps all seven protocols and their session and revocation generations distinct', () => {
		const rows = previewProfiles('mixed');
		expect(rows.map((row) => [
			row.protocol, row.sessionGeneration, row.revocationGeneration, row.blockers
		])).toStrictEqual([
			['autodiscover', 4, 4, []],
			['ews', 12, 12, ['certificateExpired']],
			['mapi', 6, 7, ['generationMismatch']],
			['eas', 9, 9, ['basicDisabled']],
			['oab', 3, 3, ['cipher']],
			['nspi', 5, 5, []],
			['submission', 8, 8, ['authBeforeTls']]
		]);
	});

	it('blocks every plaintext connection and keeps corrections local to their scenario', () => {
		const original = previewProfiles('mixed');
		const plaintext = previewProfiles('plaintext');
		const corrected = previewProfiles('corrected');
		expect(plaintext).toHaveLength(7);
		expect(corrected).toHaveLength(7);
		for (const row of plaintext) expect(row.blockers).toContain('plaintext');
		for (const row of corrected) {
			expect(row.blockers).toStrictEqual([]);
			expect(row.sessionGeneration).toBe(row.revocationGeneration);
		}
		expect(previewProfiles('mixed')).toStrictEqual(original);
	});
});
