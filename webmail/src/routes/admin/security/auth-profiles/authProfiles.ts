// EX13-04 preview only. A passing sample cannot authorize a session.
export type Protocol = 'autodiscover' | 'ews' | 'mapi' | 'eas' | 'oab' | 'nspi' | 'submission';
export type Mechanism = 'bearer' | 'negotiate' | 'basic';
export type Scenario = 'mixed' | 'corrected' | 'plaintext';

export type AuthProfile = Readonly<{
	protocol: Protocol;
	mechanism: Mechanism;
	basicOptIn: boolean;
	tlsVersion: string | null;
	cipher: string | null;
	tlsVerified: boolean;
	authAfterTls: boolean;
	certificateExpiresAt: number | null;
	sessionGeneration: number | null;
	revocationGeneration: number | null;
}>;

export type Blocker =
	| 'plaintext'
	| 'authBeforeTls'
	| 'unverified'
	| 'tlsVersion'
	| 'cipher'
	| 'certificateUnknown'
	| 'certificateExpired'
	| 'generationUnknown'
	| 'generationMismatch'
	| 'basicDisabled';

// IANA names for the standard listener suites in server/crates/tls/src/policy.rs.
const tls12 = [
	'TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256',
	'TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384',
	'TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256',
	'TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384'
];
const tls13 = [
	'TLS_AES_128_GCM_SHA256',
	'TLS_AES_256_GCM_SHA384',
	'TLS_CHACHA20_POLY1305_SHA256'
];

function validGeneration(value: number | null): boolean {
	return value !== null && Number.isSafeInteger(value) && value > 0;
}

export function qualificationBlockers(profile: AuthProfile, nowMs: number): Blocker[] {
	const blockers: Blocker[] = [];
	const { tlsVersion, cipher, certificateExpiresAt, sessionGeneration, revocationGeneration } = profile;

	if (tlsVersion === null) {
		blockers.push('plaintext');
	} else {
		if (profile.authAfterTls !== true) blockers.push('authBeforeTls');
		if (profile.tlsVerified !== true) blockers.push('unverified');
		const suites = tlsVersion === '1.2' ? tls12 : tlsVersion === '1.3' ? tls13 : null;
		if (!suites) blockers.push('tlsVersion');
		else if (!cipher || !suites.includes(cipher)) blockers.push('cipher');

		if (certificateExpiresAt === null || !Number.isSafeInteger(certificateExpiresAt)
			|| !Number.isSafeInteger(nowMs) || nowMs < 0) {
			blockers.push('certificateUnknown');
		} else if (certificateExpiresAt <= nowMs) {
			blockers.push('certificateExpired');
		}
	}

	if (!validGeneration(sessionGeneration) || !validGeneration(revocationGeneration)) {
		blockers.push('generationUnknown');
	} else if (sessionGeneration !== revocationGeneration) {
		blockers.push('generationMismatch');
	}
	if (profile.mechanism === 'basic' && profile.basicOptIn !== true) blockers.push('basicDisabled');
	return blockers;
}

// Fixed UTC instants keep the examples independent of the browser clock.
export const snapshotMs = Date.UTC(2026, 11, 1);
const verified = {
	tlsVersion: '1.3',
	cipher: 'TLS_AES_256_GCM_SHA384',
	tlsVerified: true,
	authAfterTls: true,
	certificateExpiresAt: Date.UTC(2027, 5, 1)
};
const compatible = { ...verified, tlsVersion: '1.2', cipher: 'TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256' };

const samples: readonly AuthProfile[] = [
	{
		...verified, protocol: 'autodiscover', mechanism: 'bearer', basicOptIn: false,
		sessionGeneration: 4, revocationGeneration: 4
	},
	{
		...compatible, protocol: 'ews', mechanism: 'bearer', basicOptIn: false,
		sessionGeneration: 12, revocationGeneration: 12, certificateExpiresAt: Date.UTC(2026, 10, 30)
	},
	{
		...verified, protocol: 'mapi', mechanism: 'negotiate', basicOptIn: false,
		sessionGeneration: 6, revocationGeneration: 7
	},
	{
		...compatible, protocol: 'eas', mechanism: 'basic', basicOptIn: false,
		sessionGeneration: 9, revocationGeneration: 9
	},
	{
		...compatible, protocol: 'oab', mechanism: 'bearer', basicOptIn: false,
		sessionGeneration: 3, revocationGeneration: 3, cipher: 'TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA256'
	},
	{
		...compatible, protocol: 'nspi', mechanism: 'negotiate', basicOptIn: false,
		sessionGeneration: 5, revocationGeneration: 5
	},
	{
		...verified, protocol: 'submission', mechanism: 'bearer', basicOptIn: false,
		sessionGeneration: 8, revocationGeneration: 8, authAfterTls: false
	}
];

function sampleFor(profile: AuthProfile, scenario: Scenario): AuthProfile {
	if (scenario === 'plaintext') {
		return {
			...profile, tlsVersion: null, cipher: null, tlsVerified: false,
			authAfterTls: false, certificateExpiresAt: null
		};
	}
	if (scenario !== 'corrected') return profile;
	return {
		...profile, ...verified,
		mechanism: profile.mechanism === 'basic' ? 'bearer' : profile.mechanism,
		sessionGeneration: profile.revocationGeneration
	};
}

export function previewProfiles(scenario: Scenario) {
	return samples.map((sample) => {
		const profile = sampleFor(sample, scenario);
		return { ...profile, blockers: qualificationBlockers(profile, snapshotMs) };
	});
}
