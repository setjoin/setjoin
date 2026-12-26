/** A09 (#980). Local consistency of redacted synthetic records only. */
type Check = 'consistent' | 'pending' | 'stop';
type Probe = Readonly<{
	result: 'direct' | 'failed' | 'proxy' | 'origin-fallback' | 'simulated';
	identityRef: string;
}>;

export interface ClassicFreshProfile {
	readonly profileId: string;
	readonly fresh: boolean;
	readonly client: 'windows-classic' | 'other';
	readonly classicBuild: string;
	readonly copyId: string;
	readonly sampleId: string;
	readonly sampleSha256: string;
	readonly stepsRef: string;
	readonly account: 'provisioned-synthetic' | 'mock';
	readonly accountType: 'exchange' | 'imap' | 'ews-only' | 'other';
	readonly autodiscover?: Probe & Readonly<{
		/** Ordered origins, including the initial request and every redirect. */
		path: readonly string[];
		prompt: 'silent' | 'sign-in' | 'unexpected' | 'loop';
		authOrigin: string;
		credentialsForwarded: boolean;
	}>;
	readonly mapiHttp?: Probe & Readonly<{ origin: string; read?: boolean; write?: boolean }>;
	/** Result of an online NSPI directory lookup. */
	readonly nspi?: Probe & Readonly<{ origin: string }>;
	/** Comparable outcome code in the redacted steps and results receipt. */
	readonly value: string;
}

/** Pinned before the run. Only canonical HTTPS origins belong in this record. */
export interface ClassicTarget {
	readonly serverBuild: string;
	readonly discoveryPath: readonly string[];
	readonly authOrigin: string;
	readonly serviceOrigin: string;
	readonly profile?: ClassicFreshProfile;
}

export interface ClassicIsolationLab {
	readonly environmentRef: string;
	readonly isolatedSynthetic: boolean;
	readonly authorizationRef: string;
	readonly reviewerRef: string;
	readonly windowsBuild: string;
	readonly classicBuild: string;
	readonly role: string;
	readonly language: string;
	readonly region: string;
	readonly configurationRef: string;
	readonly identityRef: string;
	readonly sampleId: string;
	readonly sampleSha256: string;
	readonly stepsRef: string;
	readonly referenceExchange: ClassicTarget;
	readonly candidate: ClassicTarget;
	readonly review?: Readonly<{
		receiptRef: string;
		difference: 'none' | 'intentional' | 'unexplained';
		approvedDecisionRef?: string;
		conclusion: 'accepted' | 'rejected' | 'pending';
	}>;
}

function validRef(value: unknown): value is string {
	return typeof value === 'string' && /^#?[A-Za-z0-9][A-Za-z0-9._-]{0,127}$/.test(value);
}

function httpsOrigin(value: string): boolean {
	try {
		const url = new URL(value);
		return url.protocol === 'https:' && url.origin === value;
	} catch {
		return false;
	}
}

function combine(...checks: Check[]): Check {
	if (checks.includes('stop')) return 'stop';
	return checks.includes('pending') ? 'pending' : 'consistent';
}

function outcome(value: boolean | undefined): Check {
	if (value === undefined) return 'pending';
	return value === true ? 'consistent' : 'stop';
}

function match(actual: string, expected: string): Check {
	if (typeof actual !== 'string' || typeof expected !== 'string') return 'pending';
	if (!actual.trim() || !expected.trim()) return 'pending';
	return outcome(actual === expected);
}

function checkTarget(target: ClassicTarget): Check {
	const { discoveryPath, serviceOrigin, authOrigin } = target;
	if (!discoveryPath.length || !serviceOrigin || !authOrigin) return 'pending';
	return outcome([serviceOrigin, authOrigin, ...discoveryPath].every(httpsOrigin)
		&& new Set(discoveryPath).size === discoveryPath.length);
}

function checkScope(lab: ClassicIsolationLab): Check {
	const { referenceExchange, candidate } = lab;
	const complete = [
		lab.environmentRef, lab.authorizationRef, lab.reviewerRef, lab.windowsBuild,
		lab.classicBuild, lab.role, lab.language, lab.region, lab.configurationRef,
		lab.identityRef, lab.sampleId, lab.stepsRef, referenceExchange.serverBuild, candidate.serverBuild
	].every(validRef) && /^[a-f0-9]{64}$/.test(lab.sampleSha256);
	const referenceOrigins = new Set([referenceExchange.serviceOrigin, ...referenceExchange.discoveryPath]);
	const candidateOrigins = [candidate.serviceOrigin, ...candidate.discoveryPath];
	const overlap = candidateOrigins.some(origin => origin && referenceOrigins.has(origin))
		|| (Boolean(candidate.authOrigin) && referenceOrigins.has(candidate.authOrigin))
		|| (Boolean(referenceExchange.authOrigin) && candidateOrigins.includes(referenceExchange.authOrigin));
	return combine(complete ? 'consistent' : 'pending', outcome(lab.isolatedSynthetic),
		checkTarget(referenceExchange), checkTarget(candidate), outcome(!overlap));
}

function checkProbe(probe: Probe, identityRef: string): Check {
	return combine(outcome(probe.result === 'direct'), match(probe.identityRef, identityRef));
}

function checkProfile(lab: ClassicIsolationLab | undefined, side: 'referenceExchange' | 'candidate') {
	const target = lab?.[side];
	const profile = target?.profile;
	const discovery = profile?.autodiscover;
	const mailbox = profile?.mapiHttp;
	const directory = profile?.nspi;
	const checks = {
		profile: lab && profile ? combine(
			[profile.profileId, profile.copyId].every(validRef) ? 'consistent' : 'pending',
			outcome(profile.fresh), outcome(profile.client === 'windows-classic'),
			match(profile.classicBuild, lab.classicBuild), match(profile.sampleId, lab.sampleId),
			match(profile.sampleSha256, lab.sampleSha256), match(profile.stepsRef, lab.stepsRef)
		) : 'pending',
		account: profile ? outcome(profile.account === 'provisioned-synthetic'
			&& profile.accountType === 'exchange') : 'pending',
		autodiscover: lab && discovery && target ? combine(
			checkProbe(discovery, lab.identityRef),
			discovery.path.length && target.discoveryPath.length
				? outcome(discovery.path.length === target.discoveryPath.length
					&& target.discoveryPath.every((origin, index) => origin === discovery.path[index]))
				: 'pending'
		) : 'pending',
		auth: discovery && target ? combine(
			match(discovery.authOrigin, target.authOrigin),
			outcome(discovery.credentialsForwarded === false),
			outcome(discovery.prompt === 'silent' || discovery.prompt === 'sign-in')
		) : 'pending',
		mapiHttp: lab && mailbox && target ? combine(checkProbe(mailbox, lab.identityRef),
			match(mailbox.origin, target.serviceOrigin)) : 'pending',
		nspi: lab && directory && target ? combine(checkProbe(directory, lab.identityRef),
			match(directory.origin, target.serviceOrigin)) : 'pending',
		read: outcome(mailbox?.read),
		write: outcome(mailbox?.write)
	} satisfies Record<string, Check>;
	return Object.freeze({ ...checks, status: combine(...Object.values(checks)) });
}

function checkReview(lab: ClassicIsolationLab): Check {
	const { review, referenceExchange, candidate } = lab;
	if (!review) return 'pending';
	if (review.conclusion === 'rejected' || review.difference === 'unexplained') return 'stop';
	const ref = referenceExchange.profile;
	const actual = candidate.profile;
	if (!ref?.autodiscover?.path.length || !actual?.autodiscover?.path.length
		|| ![ref.value, actual.value, review.receiptRef].every(validRef)) return 'pending';
	const differs = ref.value !== actual.value
		|| ref.autodiscover.prompt !== actual.autodiscover.prompt
		|| ref.autodiscover.path.length !== actual.autodiscover.path.length;
	if (review.difference === 'none') {
		if (differs) return 'stop';
	} else if (review.difference !== 'intentional' || !validRef(review.approvedDecisionRef)) {
		return 'pending';
	}
	return review.conclusion === 'accepted' ? 'consistent' : 'pending';
}

function assessLab(lab: ClassicIsolationLab | undefined) {
	const scope = lab ? checkScope(lab) : 'pending';
	const referenceExchange = checkProfile(lab, 'referenceExchange');
	const candidate = checkProfile(lab, 'candidate');
	const review = lab ? checkReview(lab) : 'pending';
	const receiptRef = lab?.review?.receiptRef;
	return Object.freeze({
		scope, referenceExchange, candidate, review,
		receiptRef: validRef(receiptRef) ? receiptRef : null,
		status: combine(scope, referenceExchange.status, candidate.status, review)
	});
}

/** Each approved Windows environment needs its own reference and candidate pair. */
export function assessClassicAutodiscoverIsolation(
	labs: Readonly<{ first?: ClassicIsolationLab; second?: ClassicIsolationLab }> = {}
) {
	const { first, second } = labs;
	const profiles = [first?.referenceExchange.profile, first?.candidate.profile,
		second?.referenceExchange.profile, second?.candidate.profile];
	const unique = (values: readonly (string | undefined)[]): Check => {
		const ids = values.filter(validRef);
		if (new Set(ids).size !== ids.length) return 'stop';
		return ids.length === values.length ? 'consistent' : 'pending';
	};
	const independent = combine(unique([first?.environmentRef, second?.environmentRef]),
		unique(profiles.map(profile => profile?.profileId)), unique(profiles.map(profile => profile?.copyId)));
	const firstLab = assessLab(first);
	const secondLab = assessLab(second);
	return Object.freeze({
		scope: 'synthetic-only',
		enabled: false,
		independent,
		first: firstLab,
		second: secondLab,
		status: combine(independent, firstLab.status, secondLab.status),
		windowsLab: 'pending',
		comparison: 'pending',
		existingProfile: 'pending',
		redownloadedCache: 'pending',
		pending: Object.freeze(['server', 'ui', 'windows-device', 'second-device',
			'peripherals', 'licensing', 'isolated-comparison'] as const)
	} as const);
}
