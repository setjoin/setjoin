/** Synthetic comparison targets only. A profile is a test plan, never a support claim. */
function profile(
	id: string,
	environment: 'web' | 'windows' | 'mac' | 'mobile' | 'virtual-desktop' | 'isolated',
	os: string,
	client: 'web' | 'desktop' | 'mobile',
	browser: string | null,
	screenReader: string
) {
	return Object.freeze({ id, environment, os, client, browser, screenReader });
}

export const PLATFORM_PROFILES = Object.freeze([
	profile('web-edge-nvda', 'web', 'Windows', 'web', 'Edge', 'NVDA'),
	profile('web-chrome-jaws', 'web', 'Windows', 'web', 'Chrome', 'JAWS'),
	profile('web-firefox-nvda', 'web', 'Windows', 'web', 'Firefox', 'NVDA'),
	profile('web-safari-voiceover', 'web', 'macOS', 'web', 'Safari', 'VoiceOver'),
	profile('windows-narrator', 'windows', 'Windows', 'desktop', null, 'Narrator'),
	profile('mac-voiceover', 'mac', 'macOS', 'desktop', null, 'VoiceOver'),
	profile('ios-voiceover', 'mobile', 'iOS', 'mobile', null, 'VoiceOver'),
	profile('android-talkback', 'mobile', 'Android', 'mobile', null, 'TalkBack'),
	profile('vdi-nvda', 'virtual-desktop', 'Windows', 'desktop', null, 'NVDA'),
	profile('isolated-narrator', 'isolated', 'Windows', 'desktop', null, 'Narrator')
]);

const targetFields = [
	'profileId', 'deviceId', 'application', 'osVersion', 'screenReaderVersion',
	'referenceBuild', 'candidateBuild', 'role', 'language', 'region', 'configuration',
	'inputMethod', 'font', 'license', 'sampleId', 'sampleSha256'
] as const;

/** Use opaque fixture identifiers and redacted configuration descriptions. */
export type PlatformTarget = Readonly<Record<(typeof targetFields)[number], string>> & {
	readonly browserVersion: string | null;
	readonly zoomPercent: number;
	readonly cache: 'none' | 'session' | 'encrypted';
	readonly offlineMode: 'none' | 'read' | 'edit';
};

const blockers = {
	installable: 'app-not-installable',
	workloadEnabled: 'workload-disabled',
	userEntitled: 'user-denied',
	licenseValid: 'license-invalid',
	offlineAllowed: 'offline-denied'
} as const;

type Gate = keyof typeof blockers;
type Prerequisite = Gate | 'environmentAvailable' | 'comparisonApproved' | 'originalAvailable';
export type PlatformPrerequisites = Readonly<Record<Prerequisite, boolean | null>>;

const localChecks = [
	'deployment', 'inputMethod', 'font', 'language', 'zoom', 'keyboard', 'screenReader',
	'offline', 'returnToOriginal'
] as const;
const dependencies = ['server', 'secondDevice', 'peripheral', 'license'] as const;
type Check = (typeof localChecks)[number] | (typeof dependencies)[number];
type Result = 'passed' | 'failed' | 'unverified';

/** Both copies follow the same redacted steps. A decision ID refers to an approved exception. */
export interface PlatformComparison {
	readonly steps: string;
	readonly reference: string;
	readonly observed: string;
	readonly conclusion: 'match' | 'intentional-difference' | 'failed';
	readonly difference?: string;
	readonly approvedDecisionId?: string;
}

export interface OfflineObservation {
	readonly canRead: boolean;
	readonly canEdit: boolean;
	readonly canQueue: boolean;
	readonly requiresCurrentGrant: boolean;
	readonly rechecksBeforeReplay: boolean;
}

export interface RevocationObservation {
	readonly canRead: boolean;
	readonly canEdit: boolean;
	readonly canQueue: boolean;
	readonly canReplay: boolean;
	readonly cacheCleared: boolean;
}

export interface PlatformEvidence {
	readonly target: PlatformTarget;
	readonly referenceCopyId: string;
	readonly candidateCopyId: string;
	readonly checks: Readonly<Partial<Record<Check, PlatformComparison>>>;
	readonly offline?: OfflineObservation;
	readonly afterRevocation?: RevocationObservation;
}

export interface PlatformDeployment {
	readonly target: PlatformTarget;
	readonly prerequisites: PlatformPrerequisites;
	readonly evidence?: PlatformEvidence;
}

function present(value: unknown): value is string {
	return typeof value === 'string' && value.length > 0 && value.trim() === value &&
		!['unknown', 'unverified', 'pending'].includes(value.toLowerCase());
}

function complete(target: PlatformTarget, plan: (typeof PLATFORM_PROFILES)[number]): boolean {
	return targetFields.every(key => present(target[key])) &&
		/^[a-fA-F0-9]{64}$/.test(target.sampleSha256) &&
		(plan.browser === null ? target.browserVersion === null : present(target.browserVersion)) &&
		Number.isFinite(target.zoomPercent) && target.zoomPercent > 0 &&
		['none', 'session', 'encrypted'].includes(target.cache) &&
		['none', 'read', 'edit'].includes(target.offlineMode);
}

function matches(target: PlatformTarget, evidence: PlatformEvidence): boolean {
	const recorded = evidence.target;
	return present(evidence.referenceCopyId) && present(evidence.candidateCopyId) &&
		evidence.referenceCopyId !== evidence.candidateCopyId &&
		targetFields.every(key => recorded?.[key] === target[key]) &&
		recorded.browserVersion === target.browserVersion && recorded.zoomPercent === target.zoomPercent &&
		recorded.cache === target.cache && recorded.offlineMode === target.offlineMode;
}

function review(check?: PlatformComparison): Result {
	if (!check || ![check.steps, check.reference, check.observed].every(present)) return 'unverified';
	if (check.conclusion === 'failed') return 'failed';
	if (check.reference === check.observed && !check.difference) {
		return check.conclusion === 'match' ? 'passed' : 'unverified';
	}
	return check.conclusion === 'intentional-difference' && present(check.difference) &&
		present(check.approvedDecisionId) ? 'passed' : 'failed';
}

function summarize(results: readonly Result[]): Result {
	if (results.includes('failed')) return 'failed';
	return results.includes('unverified') ? 'unverified' : 'passed';
}

// A comparison exception cannot waive cache, lease or revocation requirements.
function verifyOffline(target: PlatformTarget, observation?: OfflineObservation): Result {
	if (!observation) return 'unverified';
	const { canRead, canEdit, canQueue, requiresCurrentGrant, rechecksBeforeReplay } = observation;
	if (![canRead, canEdit, canQueue].every(value => typeof value === 'boolean')) return 'unverified';
	if (canRead !== (target.offlineMode !== 'none') || canEdit !== (target.offlineMode === 'edit') ||
		(canQueue && !canEdit)) return 'failed';
	if (canRead && (target.cache !== 'encrypted' || requiresCurrentGrant !== true)) return 'failed';
	if (canQueue && rechecksBeforeReplay !== true) return 'failed';
	return 'passed';
}

function verifyRevocation(observation?: RevocationObservation): Result {
	if (!observation) return 'unverified';
	return observation.canRead === false && observation.canEdit === false && observation.canQueue === false &&
		observation.canReplay === false && observation.cacheCleared === true ? 'passed' : 'failed';
}

function assess({ target, prerequisites, evidence }: PlatformDeployment) {
	const plan = PLATFORM_PROFILES.find(p => p.id === target.profileId);
	const known = plan !== undefined && complete(target, plan);
	const gates = (Object.keys(blockers) as Gate[]).filter(
		key => key !== 'offlineAllowed' || target.offlineMode !== 'none'
	);
	const blockedBy = gates.filter(key => prerequisites[key] === false).map(key => blockers[key]);
	const required: Prerequisite[] = ['environmentAvailable', 'comparisonApproved', 'originalAvailable'];
	const pending = required.filter(key => prerequisites[key] !== true);
	pending.push(...gates.filter(key => typeof prerequisites[key] !== 'boolean'));

	const record = known && evidence && matches(target, evidence) ? evidence : undefined;
	function comparison(key: Check) {
		const check = record?.checks?.[key];
		return Object.freeze({ key, result: review(check), comparison: check ? Object.freeze({ ...check }) : null });
	}
	const local = Object.freeze(localChecks.map(comparison));
	const external = Object.freeze(dependencies.map(comparison));
	const offline = verifyOffline(target, record?.offline);
	const revocation = verifyRevocation(record?.afterRevocation);
	const localStatus = summarize([...local.map(check => check.result), offline]);
	const combined = summarize([localStatus, revocation, ...external.map(check => check.result)]);
	const syntheticStatus = !known || pending.length ? 'unverified' :
		blockedBy.length ? 'blocked' : combined;

	return Object.freeze({
		target: Object.freeze({ ...target }),
		profile: plan ?? null,
		prerequisites: Object.freeze({ ...prerequisites }),
		blockedBy: Object.freeze(blockedBy),
		pending: Object.freeze(pending),
		evidenceStatus: !evidence ? 'missing' : record ? 'matched' : 'rejected',
		copies: record ? Object.freeze({
			reference: record.referenceCopyId, candidate: record.candidateCopyId
		}) : null,
		local, localStatus, external,
		offline: Object.freeze({
			result: offline, observation: record?.offline ? Object.freeze({ ...record.offline }) : null
		}),
		revocation: Object.freeze({
			result: revocation,
			observation: record?.afterRevocation ? Object.freeze({ ...record.afterRevocation }) : null
		}),
		syntheticStatus,
		liveStatus: 'unverified'
	} as const);
}

/** Maintain input order and never borrow evidence from another row, even for the same profile. */
export function buildPlatformDeployMatrix(rows: readonly PlatformDeployment[]) {
	return Object.freeze(rows.map(assess));
}
