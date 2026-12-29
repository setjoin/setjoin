import { SvelteSet } from 'svelte/reactivity';
import {
	DEFAULT_RECOVERY_BASE_MS,
	DEFAULT_RECOVERY_MAX_MS,
	DEFAULT_SYNC_BUDGET_BYTES,
	DEFAULT_SYNC_BUDGET_MS,
	DEFAULT_SYNC_BUDGET_RECORDS
} from '../sync/core/index';

// ARCH-042, #772. A synthetic projection of the package inventory and delivery
// index. Only the independent host verifier can authenticate signed media.
const deliveryObjects = Object.freeze(['deb', 'rpm', 'tar.gz', 'candidate', 'runtime'] as const);
type DeliveryObject = (typeof deliveryObjects)[number];

type ReleaseMetadata = Readonly<{
	version: string;
	tag: string;
	channel: string;
	arch: string;
	sourceCommit: string;
	schemaFloor: number;
	sha256: Readonly<Partial<Record<DeliveryObject, string>>>;
	candidateDigest: string;
	runtimeDigest: string;
}>;

type Runtime = Readonly<{
	binaries: readonly string[];
	authority: string;
	service: string;
	socket: string;
	portalReadOnly: boolean;
}>;

// Compare the fixture with the existing coordinator's defaults.
const coordinator = {
	scheduler: 'SyncCoordinator',
	alwaysOn: true,
	coalescesSingleFlight: true,
	fencesRevokedWrites: true,
	preemptsOptionalWork: true,
	sqliteConcurrency: 1,
	maxRecords: DEFAULT_SYNC_BUDGET_RECORDS,
	maxBytes: DEFAULT_SYNC_BUDGET_BYTES,
	maxDurationMs: DEFAULT_SYNC_BUDGET_MS,
	jitteredReconnect: true,
	reconnectBaseMs: DEFAULT_RECOVERY_BASE_MS,
	reconnectMaxMs: DEFAULT_RECOVERY_MAX_MS
};
Object.freeze(coordinator);

export type SingleRuntimeSyncCandidate = Readonly<{
	runtime: Runtime;
	release: ReleaseMetadata;
	sync: Readonly<typeof coordinator>;
	offlinePolicy: Readonly<{
		background_sync_allowed: boolean;
		attachment_prefetch_max: string;
	}>;
}>;

function singleRuntime(runtime: Runtime): boolean {
	if (!Array.isArray(runtime?.binaries)) return false;
	const binaries = new SvelteSet(runtime.binaries);
	return binaries.size === runtime.binaries.length &&
		binaries.has('setjoind') && binaries.has('mailctl') &&
		binaries.size === (binaries.has('asrbotd') ? 3 : 2) &&
		runtime.authority === 'setjoind' &&
		runtime.service === 'setjoind.service' && runtime.socket === 'setjoind.socket' &&
		runtime.portalReadOnly === true;
}

function namedRelease(release: ReleaseMetadata): boolean {
	if (typeof release?.version !== 'string' || typeof release.sourceCommit !== 'string') return false;
	// deploy/packages/inventory.py uses unpadded months and a u16 patch.
	const version = /^\d{4}\.(?:[1-9]|1[0-2])\.(0|[1-9]\d{0,4})$/.exec(release.version);
	return version !== null && Number(version[1]) <= 65535 &&
		release.tag === `v${release.version}` &&
		(release.channel === 'community' || release.channel === 'enterprise') &&
		['amd64', 'arm64', 'loong64'].includes(release.arch) &&
		/^[a-f0-9]{40}$/.test(release.sourceCommit) && release.schemaFloor === 1;
}

function hasHash(release: ReleaseMetadata, key: DeliveryObject): boolean {
	const hash = release.sha256[key];
	return Object.hasOwn(release.sha256, key) && typeof hash === 'string' && /^[a-f0-9]{64}$/.test(hash);
}

function pinnedImages(release: ReleaseMetadata): boolean {
	const { candidate, runtime } = release.sha256;
	return hasHash(release, 'candidate') && hasHash(release, 'runtime') &&
		candidate !== runtime && release.candidateDigest === `sha256:${candidate}` &&
		release.runtimeDigest === `sha256:${runtime}`;
}

function coordinatorMatches(sync: Readonly<Record<string, unknown>>): boolean {
	// Closed profile excludes legacy rollout modes and parallel QoS controls.
	return Object.keys(sync).length === Object.keys(coordinator).length &&
		Object.entries(coordinator).every(([key, value]) =>
			Object.hasOwn(sync, key) && sync[key] === value
		);
}

function plainPolicy(policy: SingleRuntimeSyncCandidate['offlinePolicy']): boolean {
	return Object.keys(policy).length === 2 &&
		Object.hasOwn(policy, 'background_sync_allowed') &&
		Object.hasOwn(policy, 'attachment_prefetch_max') &&
		typeof policy.background_sync_allowed === 'boolean' &&
		['never', 'unmetered', 'always'].includes(policy.attachment_prefetch_max);
}

const verification = Object.freeze({
	releaseMedia: 'pending',
	enterpriseCertificationAndLts: 'pending',
	liveServer: 'pending',
	ui: 'pending',
	e2e: 'pending'
} as const);

/** A matching fixture cannot authorize installation, enable rollout or prove a live check. */
export function assessSingleRuntimeSync(candidate: SingleRuntimeSyncCandidate) {
	const { runtime, release, sync, offlinePolicy } = candidate;
	const hasIndex = release?.sha256 != null;
	const gates = Object.freeze({
		singleRuntime: singleRuntime(runtime),
		namedRelease: namedRelease(release),
		deliveryIndex: hasIndex && Object.keys(release.sha256).length === deliveryObjects.length &&
			deliveryObjects.every((key) => hasHash(release, key)),
		pinnedImages: hasIndex && pinnedImages(release),
		coordinator: sync != null && coordinatorMatches(sync),
		offlinePolicy: offlinePolicy != null && plainPolicy(offlinePolicy)
	});
	return Object.freeze({
		stage: 'stage-0',
		enabled: false,
		syntheticMatch: Object.values(gates).every(Boolean),
		gates,
		verification
	} as const);
}
