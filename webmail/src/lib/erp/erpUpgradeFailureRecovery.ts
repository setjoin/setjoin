/** T30.a Stage-0 pure synthetic TypeScript ERP boundary model. No operational authority. */
export const erpUpgradeFailureRecoveryStage = Object.freeze({
	stage: 0, enabled: false, g0Status: 'no-go', liveVerification: 'pending'
} as const);

type Scope = Readonly<{
	organizationId: string;
	companyId: string;
	appId: string;
	copyId: string;
	planId: string;
}>;

type Release = Readonly<{
	programVersion: string;
	schemaVersion: string;
	storageVersion: string;
	permissionVersion: string;
	legacySwitch: boolean;
}>;

type Upgrade = 'minor' | 'major' | 'destructive';

/** All instants are UTC epoch milliseconds. The stop instant precedes cutover. */
export interface ErpUpgradePreflight {
	readonly scope: Scope;
	readonly environment: 'isolated' | 'production';
	readonly operatorId: string;
	readonly role: 'host-ops' | 'viewer';
	readonly grantRevision: number;
	readonly kind: Upgrade;
	readonly before: Release;
	readonly target: Release;
	readonly load: number;
	readonly stopAt: number;
	readonly approval: Readonly<{
		scope: Scope;
		operatorId: string;
		approvedBy: string;
		approved: boolean;
		revoked: boolean;
		revision: number;
		validFrom: number;
		expiresAt: number;
		kind: Upgrade;
		before: Release;
		target: Release;
		maxLoad: number;
	}>;
	readonly hostPoint: Readonly<{
		scope: Scope;
		id: string;
		source: 'host' | 'platform';
		capturedAt: number;
		release: Release;
	}> | null;
	readonly platformSnapshot: Readonly<{ id: string; synchronized: boolean }> | null;
}

type FileReference = Readonly<{
	fileId: string;
	businessRef: string;
	subjectId: string;
	authorizationRevision: number;
	revokedThrough: number;
}>;

type Grant = Readonly<{ revision: number; expiresAt: number; revoked: boolean }>;
type FileAuthority = FileReference & Readonly<{ host: Grant; business: Grant }>;
type FileObservation = FileReference & Readonly<{ readable: boolean }>;

/** A queue receipt is required even before external acceptance. */
type Job = Readonly<{
	effectKey: string;
	subjectId: string;
	action: string;
	requestDigest: string;
	contractId: string;
	authorizationRevision: number;
	leaseRevision: number;
	leaseActive: boolean;
	state: 'queued' | 'submitted' | 'unknown' | 'accepted';
	channelId: string;
	receiptId: string;
	receiptSequence: number;
	acceptanceId: string | null;
}>;

type Evidence<File> = Readonly<{
	scope: Scope;
	files: readonly File[];
	jobs: readonly Job[];
	receiptWatermark: number;
}>;

export interface ErpUpgradeFailureRecovery extends ErpUpgradePreflight {
	readonly failure: Readonly<{
		scope: Scope;
		at: number;
		status: 'failed' | 'succeeded';
		attempted: Release;
	}>;
	/** Latest independent evidence, never derived from the recovery point. */
	readonly current: Evidence<FileAuthority>;
	readonly restored: Evidence<FileObservation> & Readonly<{
		at: number;
		source: 'host' | 'platform';
		pointId: string;
		release: Release;
		dispatchEnabled: boolean;
	}>;
}

type Blocker = 'ops-scope' | 'version-or-switch' | 'platform-snapshot' | 'host-point'
	| 'failure' | 'restore' | 'file-access' | 'job-receipts';
type Snapshot = 'absent' | 'synchronized' | 'unsynchronized' | 'invalid';

function id(value: string): boolean {
	return typeof value === 'string' && /^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$/.test(value);
}

function positive(value: number): boolean {
	return Number.isSafeInteger(value) && value > 0;
}

function sameScope(expected: Scope, observed: Scope): boolean {
	return !!expected && !!observed
		&& id(expected.organizationId) && expected.organizationId === observed.organizationId
		&& id(expected.companyId) && expected.companyId === observed.companyId
		&& id(expected.appId) && expected.appId === observed.appId
		&& id(expected.copyId) && expected.copyId === observed.copyId
		&& id(expected.planId) && expected.planId === observed.planId;
}

function sameRelease(expected: Release, observed: Release): boolean {
	return !!expected && !!observed
		&& id(expected.programVersion) && expected.programVersion === observed.programVersion
		&& id(expected.schemaVersion) && expected.schemaVersion === observed.schemaVersion
		&& id(expected.storageVersion) && expected.storageVersion === observed.storageVersion
		&& id(expected.permissionVersion) && expected.permissionVersion === observed.permissionVersion
		&& typeof expected.legacySwitch === 'boolean' && expected.legacySwitch === observed.legacySwitch;
}

function snapshotState(snapshot: ErpUpgradePreflight['platformSnapshot']): Snapshot {
	if (snapshot === null) return 'absent';
	if (!snapshot || !id(snapshot.id) || typeof snapshot.synchronized !== 'boolean') return 'invalid';
	return snapshot.synchronized ? 'synchronized' : 'unsynchronized';
}

function checkPlan(plan: ErpUpgradePreflight, through: number, recovery: boolean): Blocker | null {
	const { approval, scope, stopAt, kind, before, target, hostPoint: point } = plan;
	if (!approval || !sameScope(scope, approval.scope) || plan.environment !== 'isolated'
		|| plan.role !== 'host-ops' || !id(plan.operatorId) || approval.operatorId !== plan.operatorId
		|| !id(approval.approvedBy) || approval.approvedBy === plan.operatorId
		|| approval.approved !== true || approval.revoked !== false
		|| !positive(approval.revision) || approval.revision !== plan.grantRevision
		|| !positive(stopAt) || !positive(through) || through < stopAt
		|| !positive(approval.validFrom) || approval.validFrom > stopAt
		|| !positive(approval.expiresAt) || approval.expiresAt <= through
		|| !positive(plan.load) || !positive(approval.maxLoad) || plan.load > approval.maxLoad
		|| !['minor', 'major', 'destructive'].includes(kind) || kind !== approval.kind) return 'ops-scope';

	if (!sameRelease(approval.before, before) || !sameRelease(approval.target, target)
		|| before.legacySwitch !== target.legacySwitch) return 'version-or-switch';

	if (point === null && kind === 'minor' && !recovery) return null;
	if (!point || point.source !== 'host' || !sameScope(scope, point.scope) || !id(point.id)
		|| point.id === plan.platformSnapshot?.id || !sameRelease(before, point.release)
		|| !positive(point.capturedAt) || point.capturedAt >= stopAt
		|| (kind !== 'minor' && stopAt - point.capturedAt > 86_400_000)) return 'host-point';
	return null;
}

function report(phase: 'preflight' | 'restored_access', snapshot: Snapshot, blocker: Blocker | null) {
	return Object.freeze({
		...erpUpgradeFailureRecoveryStage,
		phase, snapshot, blocker,
		matches: blocker === null
	});
}

export function evaluateErpUpgradePreflight(plan: ErpUpgradePreflight) {
	const snapshot = snapshotState(plan?.platformSnapshot);
	return report('preflight', snapshot, snapshot === 'invalid'
		? 'platform-snapshot' : checkPlan(plan, plan.stopAt, false));
}

/** Require a nonempty one-to-one match, including when observations arrive out of order. */
function reconcile<T, U>(
	expected: readonly T[], observed: readonly U[],
	key: (row: T | U) => string, matches: (left: T, right: U) => boolean
): boolean {
	if (!Array.isArray(expected) || !Array.isArray(observed)
		|| expected.length === 0 || expected.length !== observed.length) return false;
	const pending = new Map<string, T>();
	for (const row of expected) {
		if (!row || !id(key(row)) || pending.has(key(row))) return false;
		pending.set(key(row), row);
	}
	for (const row of observed) {
		if (!row) return false;
		const original = pending.get(key(row));
		if (!original || !matches(original, row)) return false;
		pending.delete(key(row));
	}
	return pending.size === 0;
}

function validGrant(grant: Grant, revision: number): boolean {
	return !!grant && positive(grant.revision) && grant.revision <= revision
		&& positive(grant.expiresAt) && typeof grant.revoked === 'boolean';
}

function filesMatch(current: readonly FileAuthority[], restored: readonly FileObservation[], at: number) {
	return reconcile(current, restored, row => row.fileId, (file, copy) => {
		const { host, business, authorizationRevision, revokedThrough } = file;
		if (!id(file.businessRef) || file.businessRef !== copy.businessRef
			|| !id(file.subjectId) || file.subjectId !== copy.subjectId
			|| !positive(authorizationRevision) || authorizationRevision !== copy.authorizationRevision
			|| !Number.isSafeInteger(revokedThrough) || revokedThrough < 0
			|| revokedThrough > authorizationRevision || revokedThrough !== copy.revokedThrough
			|| !validGrant(host, authorizationRevision) || !validGrant(business, authorizationRevision)) return false;

		const permits = (grant: Grant) => !grant.revoked && grant.expiresAt > at
			&& grant.revision > revokedThrough;
		return copy.readable === (permits(host) && permits(business));
	});
}

function jobsMatch(current: Evidence<FileAuthority>, restored: Evidence<FileObservation>): boolean {
	const watermark = current.receiptWatermark;
	if (!positive(watermark) || watermark !== restored.receiptWatermark) return false;
	const receipts = new Set<string>();
	const sequences = new Set<number>();
	const acceptances = new Set<string>();
	const matched = reconcile(current.jobs, restored.jobs, row => row.effectKey, (job, copy) => {
		if (!id(job.subjectId) || job.subjectId !== copy.subjectId
			|| !id(job.action) || job.action !== copy.action
			|| !id(job.requestDigest) || job.requestDigest !== copy.requestDigest
			|| !id(job.contractId) || job.contractId !== copy.contractId
			|| !positive(job.authorizationRevision) || job.authorizationRevision !== copy.authorizationRevision
			|| !positive(job.leaseRevision) || job.leaseRevision !== copy.leaseRevision
			|| job.leaseActive !== false || copy.leaseActive !== false
			|| !id(job.channelId) || job.channelId !== copy.channelId
			|| !id(job.receiptId) || job.receiptId !== copy.receiptId || receipts.has(job.receiptId)
			|| !positive(job.receiptSequence) || job.receiptSequence > watermark
			|| job.receiptSequence !== copy.receiptSequence || sequences.has(job.receiptSequence)
			|| job.state !== copy.state || job.acceptanceId !== copy.acceptanceId) return false;
		receipts.add(job.receiptId);
		sequences.add(job.receiptSequence);
		if (job.state === 'queued') return job.acceptanceId === null;
		if (job.state !== 'accepted' || job.acceptanceId === null || !id(job.acceptanceId)
			|| acceptances.has(job.acceptanceId)) return false;
		acceptances.add(job.acceptanceId);
		return true;
	});
	return matched && sequences.has(watermark);
}

function checkRecovery(input: ErpUpgradeFailureRecovery): Blocker | null {
	const { scope, failure, current, restored, hostPoint } = input;
	if (!restored || !current || !sameScope(scope, current.scope)
		|| !sameScope(scope, restored.scope)) return 'restore';
	const blocker = checkPlan(input, restored.at, true);
	if (blocker) return blocker;
	if (!failure || !sameScope(scope, failure.scope) || failure.status !== 'failed'
		|| !sameRelease(input.target, failure.attempted) || !positive(failure.at)
		|| failure.at <= input.stopAt || failure.at >= restored.at) return 'failure';
	if (restored.source !== 'host' || restored.pointId !== hostPoint?.id
		|| !sameRelease(input.before, restored.release) || restored.dispatchEnabled !== false) return 'restore';
	if (!filesMatch(current.files, restored.files, restored.at)) return 'file-access';
	return jobsMatch(current, restored) ? null : 'job-receipts';
}

export function evaluateErpUpgradeFailureRecovery(input: ErpUpgradeFailureRecovery) {
	const snapshot = snapshotState(input?.platformSnapshot);
	return report('restored_access', snapshot, snapshot === 'invalid'
		? 'platform-snapshot' : checkRecovery(input));
}
