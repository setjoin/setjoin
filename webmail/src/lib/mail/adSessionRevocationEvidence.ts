// T06 Stage 0. Inspect one synthetic trace per trigger. Session references are
// opaque fixture labels. No credentials, live authentication or policy decisions.
export const postRevokePaths = Object.freeze([
	'read', 'write', 'send', 'sync', 'attachment-download', 'push-reconnect', 'refresh'
] as const);

type Path = (typeof postRevokePaths)[number];
type Trigger = 'ad-disable' | 'force-sign-out';
type Session = Readonly<{ sessionRef: string; sessionEpoch: number }>;
type Observation = Session & Readonly<{ atMs: number; serverEpoch: number }>;
type Verification = Readonly<{
	atMs: number;
	result: 'ad-unavailable' | 'invalid-credentials' | 'allowed' | 'unknown';
	issuedToken: boolean;
}>;

export type PostRevokeProbe = Observation & Readonly<{
	path: Path;
	attempt: number;
	result: 'revoked' | 'allowed' | 'expired' | 'unavailable' | 'unknown';
}>;

export type AdSessionRevocationEvidence = Readonly<{
	source: Readonly<{
		kind: 'synthetic' | 'historical' | 'not-run' | 'unknown';
		version: string;
		environment: string;
		beforeSha256: string;
		afterSha256: string;
	}>;
	localPasswordAttempted: boolean;
	login: Observation & Readonly<{
		result: 'ad-verified' | 'local-password' | 'failed' | 'unknown';
		expiresAtMs: number;
	}>;
	outage: Readonly<{
		startMs: number;
		endMs: number;
		newLogin: Verification;
		existingRead: Observation & Readonly<{ result: 'allowed' | 'denied' | 'unknown' }>;
		adDependentRenewal: Verification & Observation;
	}>;
	revocation: Session & Readonly<{
		trigger: Trigger;
		changedAtMs: number;
		discoveredAtMs: number;
		/** Server confirmation of the effective epoch change. */
		confirmedAtMs: number;
		confirmedEpoch: number;
		probes: readonly PostRevokeProbe[];
	}>;
}>;

function validNumber(value: number): boolean {
	return Number.isSafeInteger(value) && value >= 0;
}

function label(value: string): boolean {
	return typeof value === 'string' && /^[A-Za-z0-9._-]+$/.test(value);
}

function fingerprint(value: string): boolean {
	return typeof value === 'string' && /^[a-f0-9]{64}$/.test(value);
}

function sameSession(login: Session, sample: Session): boolean {
	return sample?.sessionRef === login.sessionRef && sample.sessionEpoch === login.sessionEpoch;
}

function checkOutage({ login, outage }: AdSessionRevocationEvidence): boolean {
	if (!outage || !validNumber(outage.startMs) || !validNumber(outage.endMs)
		|| login.atMs >= outage.startMs || outage.startMs >= outage.endMs) return false;

	const duringOutage = (at: number) => validNumber(at) && at >= outage.startMs && at < outage.endMs;
	const failedVerification = (sample: Verification) => sample?.result === 'ad-unavailable'
		&& sample.issuedToken === false && duringOutage(sample.atMs);
	const stillValid = (sample: Observation) => sameSession(login, sample)
		&& sample.serverEpoch === login.sessionEpoch && sample.atMs < login.expiresAtMs;

	const { newLogin, existingRead, adDependentRenewal } = outage;
	return failedVerification(newLogin) && failedVerification(adDependentRenewal)
		&& stillValid(adDependentRenewal) && stillValid(existingRead)
		&& duringOutage(existingRead.atMs) && existingRead.result === 'allowed';
}

function checkRevocation({ login, outage, revocation }: AdSessionRevocationEvidence): boolean {
	if (!sameSession(login, revocation)) return false;
	const { trigger, changedAtMs, discoveredAtMs, confirmedAtMs, confirmedEpoch } = revocation;
	return (trigger === 'ad-disable' || trigger === 'force-sign-out')
		&& [changedAtMs, discoveredAtMs, confirmedAtMs, confirmedEpoch].every(validNumber)
		&& outage.endMs <= changedAtMs && changedAtMs <= discoveredAtMs
		&& discoveredAtMs <= confirmedAtMs && confirmedAtMs < login.expiresAtMs
		&& confirmedEpoch > login.sessionEpoch;
}

function denialMatrix({ login, revocation }: AdSessionRevocationEvidence) {
	const { probes, confirmedAtMs, confirmedEpoch } = revocation;
	if (!Array.isArray(revocation.probes) || probes.length !== postRevokePaths.length) return null;
	const rows: Readonly<{ path: Path; enforcementMs: number }>[] = [];
	for (const path of postRevokePaths) {
		const probe = probes.find(row => row?.path === path);
		// A later retry, an outage, or natural token expiry cannot show revocation.
		if (!probe || probe.attempt !== 1 || probe.result !== 'revoked'
			|| !sameSession(login, probe) || probe.serverEpoch !== confirmedEpoch
			|| !validNumber(probe.atMs) || probe.atMs < confirmedAtMs
			|| probe.atMs >= login.expiresAtMs) return null;
		rows.push(Object.freeze({ path, enforcementMs: probe.atMs - confirmedAtMs }));
	}
	return Object.freeze(rows);
}

const posture = Object.freeze({ enabled: false, liveAdLab: 'pending' } as const);

export function assessAdSessionRevocationEvidence(trace: AdSessionRevocationEvidence | null) {
	const source = trace?.source;
	if (!trace || !source || !fingerprint(source.beforeSha256) || !fingerprint(source.afterSha256)) {
		return Object.freeze({ ...posture, status: 'pending' } as const);
	}
	if (source.beforeSha256 !== source.afterSha256) {
		return Object.freeze({ ...posture, status: 'STALE' } as const);
	}
	if (source.kind !== 'synthetic' || !label(source.version) || !label(source.environment)) {
		return Object.freeze({ ...posture, status: 'pending' } as const);
	}

	const { login, revocation } = trace;
	if (trace.localPasswordAttempted !== false || login?.result !== 'ad-verified'
		|| !label(login.sessionRef) || !validNumber(login.sessionEpoch)
		|| login.serverEpoch !== login.sessionEpoch || !validNumber(login.atMs)
		|| !validNumber(login.expiresAtMs) || login.expiresAtMs <= login.atMs) {
		return Object.freeze({ ...posture, status: 'blocked', reason: 'login' } as const);
	}
	if (!checkOutage(trace)) {
		return Object.freeze({ ...posture, status: 'blocked', reason: 'outage' } as const);
	}
	if (!checkRevocation(trace)) {
		return Object.freeze({ ...posture, status: 'blocked', reason: 'revocation' } as const);
	}
	const denials = denialMatrix(trace);
	if (!denials) {
		return Object.freeze({ ...posture, status: 'blocked', reason: 'denials' } as const);
	}
	return Object.freeze({
		...posture,
		status: 'synthetic-consistent',
		version: source.version,
		environment: source.environment,
		sourceSha256: source.beforeSha256,
		trigger: revocation.trigger,
		discoveryMs: revocation.discoveredAtMs - revocation.changedAtMs,
		propagationMs: revocation.confirmedAtMs - revocation.discoveredAtMs,
		denials
	} as const);
}
