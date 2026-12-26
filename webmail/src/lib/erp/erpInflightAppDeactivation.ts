/** T30.b Stage-0 pure synthetic TypeScript ERP boundary model. No switches or jobs are changed. */
const posture = Object.freeze({
	enabled: false,
	g0Status: 'no-go',
	liveVerification: 'pending',
} as const);

type Scope = Readonly<{
	organizationId: string;
	companyId: string;
	appId: string;
}>;

type Target = Scope & Readonly<{
	programVersion: string;
	schemaVersion: string;
	storageVersion: string;
	recoveryPointId: string;
	platformSnapshotId: string;
	fileRef: string;
}>;

type Checkpoint = Readonly<{
	atMs: number;
	switchState: 'on' | 'off';
	switchRevision: number;
	authorizationRevision: number;
	receiptWatermark: number;
	approval: Target & Readonly<{
		operatorId: string;
		approverId: string;
		status: 'approved' | 'revoked';
		isolated: boolean;
		expiresAtMs: number;
		switchRevision: number;
		authorizationRevision: number;
		jobBudget: number;
	}>;
}>;

type Effect = Scope & Readonly<{
	jobId: string;
	subjectId: string;
	action: string;
	effectKey: string;
	requestDigest: string;
	contractId: string;
}>;

type Receipt = Effect & Readonly<{
	receiptId: string;
	leaseId: string;
	switchRevision: number;
	watermark: number;
	outcome: 'pending' | 'unknown' | 'accepted' | 'not-accepted';
}>;

type Job = Effect & Readonly<{
	kind: 'submitting' | 'queued' | 'unknown-outbound';
	authorizationRevision: number;
	leaseId: string;
	receipt: Receipt;
}>;

/** A new, effect-specific authorization. The old job ID identifies the work being reconciled. */
type ReplacementGrant = Effect & Readonly<{
	grantId: string;
	newJobId: string;
	newLeaseId: string;
	kind: 'direct' | 'delegated';
	status: 'approved' | 'revoked';
	switchRevision: number;
	authorizationRevision: number;
	issuedAtMs: number;
	expiresAtMs: number;
}>;

export type ErpInflightAppDeactivation = Readonly<{
	target: Target;
	operator: Scope & Readonly<{ id: string; role: 'host-ops' | 'viewer' }>;
	transfer: Checkpoint;
	inventoryComplete: boolean;
	dependencies: readonly (Scope & Readonly<{ id: string; status: 'active' | 'inactive' }>)[];
	jobs: readonly Job[];
	reentry: (Checkpoint & Readonly<{
		reviews: readonly Readonly<{ receipt: Receipt; grant: ReplacementGrant | null }>[];
	}>) | null;
}>;

type Impact = Readonly<{
	jobId: string;
	receiptId: string;
	route: 'reconcile-submission' | 'hold-queue' | 'trace-outbound' | 'preserve-accepted';
}>;

type Decision = Readonly<{
	jobId: string;
	receiptId: string;
	reason: 'already-accepted' | 'unresolved' | 'no-current-grant' | 'eligible-replacement';
	eligibleJobId: string | null;
}>;

type Status = 'invalid-scope' | 'invalid-inventory' | 'blocked-dependencies'
	| 'deactivation-ready' | 'invalid-reentry' | 'reviewed';

function report(status: Status, dependencies: readonly string[] = [], impacts: readonly Impact[] = [],
	decisions: readonly Decision[] = []) {
	// Only projected primitives and locally created rows cross this boundary.
	return Object.freeze({
		...posture, status,
		activeDependencyIds: Object.freeze(dependencies),
		impacts: Object.freeze(impacts),
		decisions: Object.freeze(decisions),
	});
}

function validId(value: string): boolean {
	return typeof value === 'string' && /^[A-Za-z0-9][A-Za-z0-9_.-]{0,127}$/.test(value);
}

function positive(value: number): boolean {
	return Number.isSafeInteger(value) && value > 0;
}

// Keep the declared readonly element types after checking the runtime container.
function isList(value: readonly unknown[]): boolean {
	return Array.isArray(value);
}

function claim(ids: Set<string>, value: string): boolean {
	if (!validId(value) || ids.has(value)) return false;
	ids.add(value);
	return true;
}

function sameScope(left: Scope, right: Scope): boolean {
	return left.organizationId === right.organizationId && left.companyId === right.companyId &&
		left.appId === right.appId;
}

function approved(input: ErpInflightAppDeactivation, point: Checkpoint): boolean {
	const { target, operator, jobs } = input;
	const approval = point?.approval;
	return !!approval && approval.status === 'approved' && approval.isolated === true &&
		validId(approval.approverId) && approval.approverId !== operator.id &&
		approval.operatorId === operator.id && sameScope(approval, target) &&
		approval.programVersion === target.programVersion && approval.schemaVersion === target.schemaVersion &&
		approval.storageVersion === target.storageVersion && approval.fileRef === target.fileRef &&
		approval.platformSnapshotId === target.platformSnapshotId && approval.recoveryPointId === target.recoveryPointId &&
		positive(point.atMs) && positive(approval.expiresAtMs) && point.atMs < approval.expiresAtMs &&
		positive(point.switchRevision) && approval.switchRevision === point.switchRevision &&
		positive(point.authorizationRevision) && approval.authorizationRevision === point.authorizationRevision &&
		positive(point.receiptWatermark) && positive(approval.jobBudget) && jobs.length <= approval.jobBudget;
}

function sameEffect(row: Effect, job: Job): boolean {
	return sameScope(row, job) && row.jobId === job.jobId && row.subjectId === job.subjectId &&
		row.action === job.action && row.effectKey === job.effectKey &&
		row.requestDigest === job.requestDigest && row.contractId === job.contractId;
}

function matchesReceipt(receipt: Receipt, job: Job, point: Checkpoint, ids: Set<string>): boolean {
	return !!receipt && sameEffect(receipt, job) && receipt.leaseId === job.leaseId &&
		receipt.switchRevision === point.switchRevision &&
		receipt.watermark === point.receiptWatermark && claim(ids, receipt.receiptId) &&
		(receipt.outcome === 'accepted' || receipt.outcome === 'not-accepted' ||
			receipt.outcome === 'pending' || receipt.outcome === 'unknown');
}

function route(job: Job): Impact['route'] | null {
	const outcome = job.receipt.outcome;
	switch (job.kind) {
		case 'submitting':
			if (outcome === 'accepted') return 'preserve-accepted';
			return outcome === 'pending' ? 'reconcile-submission' : null;
		case 'queued':
			return outcome === 'not-accepted' ? 'hold-queue' : null;
		case 'unknown-outbound':
			return outcome === 'unknown' ? 'trace-outbound' : null;
		default:
			return null;
	}
}

function reasonFor(receipt: Receipt, grant: ReplacementGrant | null,
	transfer: Checkpoint, current: Checkpoint): Decision['reason'] {
	if (receipt.outcome === 'accepted') return 'already-accepted';
	if (receipt.outcome !== 'not-accepted') return 'unresolved';
	if (!grant || grant.kind !== 'direct' || grant.status !== 'approved' ||
		grant.switchRevision !== current.switchRevision ||
		grant.authorizationRevision !== current.authorizationRevision ||
		grant.issuedAtMs <= transfer.atMs || grant.issuedAtMs > current.atMs ||
		grant.expiresAtMs <= current.atMs) return 'no-current-grant';
	return 'eligible-replacement';
}

export function evaluateErpInflightAppDeactivation(input: ErpInflightAppDeactivation) {
	if (!input?.target || !input.operator || !isList(input.jobs)) return report('invalid-scope');
	const { target, operator, transfer, dependencies, jobs, reentry } = input;
	if (![target.organizationId, target.companyId, target.appId, target.programVersion, target.schemaVersion,
		target.storageVersion, target.recoveryPointId, target.platformSnapshotId, target.fileRef, operator.id].every(validId) ||
		operator.role !== 'host-ops' || !sameScope(operator, target) ||
		transfer?.switchState !== 'on' || !approved(input, transfer)) return report('invalid-scope');

	if (input.inventoryComplete !== true || !isList(dependencies)) return report('invalid-inventory');
	const dependencyIds = new Set<string>();
	const active: string[] = [];
	for (const dependency of dependencies) {
		if (!dependency || !sameScope(dependency, target) || !claim(dependencyIds, dependency.id) ||
			(dependency.status !== 'active' && dependency.status !== 'inactive')) return report('invalid-inventory');
		if (dependency.status === 'active') active.push(dependency.id);
	}

	const pending = new Map<string, Job>();
	const effects = new Set<string>();
	const leases = new Set<string>();
	const receipts = new Set<string>();
	const impacts: Impact[] = [];
	for (const job of jobs) {
		if (!job || !sameScope(job, target) || !validId(job.jobId) || pending.has(job.jobId) ||
			![job.subjectId, job.action, job.requestDigest, job.contractId].every(validId) ||
			!positive(job.authorizationRevision) || job.authorizationRevision > transfer.authorizationRevision ||
			!claim(effects, job.effectKey) || !claim(leases, job.leaseId) ||
			!matchesReceipt(job.receipt, job, transfer, receipts)) return report('invalid-inventory');
		const disposition = route(job);
		if (!disposition) return report('invalid-inventory');
		pending.set(job.jobId, job);
		impacts.push(Object.freeze({ jobId: job.jobId, receiptId: job.receipt.receiptId, route: disposition }));
	}
	if (active.length) return report('blocked-dependencies', active, impacts);
	if (reentry === null) return report('deactivation-ready', active, impacts);

	// Reject the whole review on inconsistent evidence, even after an eligible row.
	const invalid = () => report('invalid-reentry', active, impacts);
	if (reentry?.switchState !== 'off' || !approved(input, reentry) ||
		reentry.atMs <= transfer.atMs || reentry.switchRevision !== transfer.switchRevision + 1 ||
		reentry.authorizationRevision < transfer.authorizationRevision ||
		reentry.receiptWatermark <= transfer.receiptWatermark ||
		!isList(reentry.reviews) || reentry.reviews.length !== jobs.length) return invalid();

	const jobIds = new Set(pending.keys());
	const grants = new Set<string>();
	const decisions: Decision[] = [];
	for (const review of reentry.reviews) {
		const receipt = review?.receipt;
		const job = pending.get(receipt?.jobId);
		if (!job || !matchesReceipt(receipt, job, reentry, receipts) ||
			(job.receipt.outcome === 'accepted' && receipt.outcome !== 'accepted')) return invalid();
		pending.delete(job.jobId);

		const { grant } = review;
		if (grant !== null && (!grant || !sameEffect(grant, job) || !claim(grants, grant.grantId) ||
			!claim(jobIds, grant.newJobId) || !claim(leases, grant.newLeaseId) ||
			(grant.kind !== 'direct' && grant.kind !== 'delegated') ||
			(grant.status !== 'approved' && grant.status !== 'revoked') ||
			!positive(grant.switchRevision) || !positive(grant.authorizationRevision) || !positive(grant.issuedAtMs) ||
			!positive(grant.expiresAtMs) || grant.expiresAtMs <= grant.issuedAtMs)) return invalid();

		const reason = reasonFor(receipt, grant, transfer, reentry);
		decisions.push(Object.freeze({
			jobId: job.jobId, receiptId: receipt.receiptId, reason,
			eligibleJobId: reason === 'eligible-replacement' && grant ? grant.newJobId : null,
		}));
	}
	return report('reviewed', active, impacts, decisions);
}
