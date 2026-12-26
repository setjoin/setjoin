// T08.b Stage-0 synthetic replay. All authority, time and receipts come from fixtures.
const posture = Object.freeze({
	enabled: false, g0Status: 'no-go', liveVerification: 'pending', exactlyOnce: false
} as const);

export type ErpEffectBinding = Readonly<{
	jobId: string;
	organizationId: string;
	companyId: string;
	subjectId: string;
	action: 'notify' | 'submit-report';
	operationKey: string;
	effectKey: string;
	requestDigest: string;
	contractVersion: number;
	rowKey: string;
	rowRevision: number;
	grantId: string;
	authorizationGeneration: number;
	authoritySource: 'delegation' | 'organization';
	obligationBasis: string | null;
	receiverLookup: boolean;
}>;

type CommitStatus = 'committed' | 'pending' | 'rolled-back';
type Grant = Readonly<{
	binding: ErpEffectBinding;
	workerId: string;
	role: 'delegate' | 'organization-officer' | 'viewer';
	revoked: boolean;
	validFrom: number;
	expiresAt: number;
}>;

type AcceptanceReceipt = Readonly<{
	receiptId: string;
	binding: ErpEffectBinding;
	dispatchGeneration: number;
	status: 'accepted';
}>;

/** Times are UTC epoch milliseconds. Each step carries a fresh authority snapshot. */
export type ErpEffectStep = Readonly<{
	binding: ErpEffectBinding;
	now: number;
	workerId: string;
	leaseGeneration: number;
	current: Readonly<{
		organizationId: string;
		companyId: string;
		contractVersion: number;
		rowRevision: number;
		authorizationGeneration: number;
		subjectActive: boolean;
		/** Scoped to this job and worker. Ambiguous evidence cannot authorize a step. */
		grants: readonly Grant[];
	}>;
	/** A direct reply during dispatch or evidence returned by a later lookup. */
	receipts: readonly AcceptanceReceipt[];
}> & (
	| Readonly<{ kind: 'claim'; leaseExpiresAt: number }>
	| Readonly<{ kind: 'dispatch' | 'query' | 'handoff'; leaseExpiresAt?: never }>
);

export type ErpAsyncEffectScenario = Readonly<{
	job: ErpEffectBinding;
	commitStatus: CommitStatus;
	commitReceipts: readonly Readonly<{
		receiptId: string;
		binding: ErpEffectBinding;
		status: 'committed';
	}>[];
	/** Complete ordered history for this job, including claims before a restart. */
	steps: readonly ErpEffectStep[];
}>;

type Decision = 'ready' | 'claimed' | 'pending-reconciliation' | 'manual-review'
	| 'accepted' | 'paused' | 'blocked';
type Reason = 'invalid-job' | 'uncommitted' | 'commit-receipt' | 'invalid-step'
	| 'binding' | 'authority' | 'duplicate-claim' | 'lease' | 'already-dispatched'
	| 'no-dispatch' | 'lookup-unavailable' | 'acceptance-receipt' | 'terminal';

function validId(value: unknown): value is string {
	return typeof value === 'string' && /^[A-Za-z0-9][A-Za-z0-9_.:-]{0,127}$/.test(value);
}

function positive(value: number): boolean {
	return Number.isSafeInteger(value) && value > 0;
}

function isList(value: unknown): value is readonly unknown[] {
	return Array.isArray(value);
}

function validJob(job: ErpEffectBinding): boolean {
	return !!job && [job.jobId, job.organizationId, job.companyId, job.subjectId,
		job.operationKey, job.effectKey, job.rowKey, job.grantId].every(validId)
		&& (job.action === 'notify' || job.action === 'submit-report')
		&& typeof job.requestDigest === 'string' && /^[a-f0-9]{64}$/.test(job.requestDigest)
		&& positive(job.contractVersion) && positive(job.rowRevision)
		&& positive(job.authorizationGeneration) && typeof job.receiverLookup === 'boolean'
		&& ((job.authoritySource === 'delegation' && job.obligationBasis === null)
			|| (job.authoritySource === 'organization' && validId(job.obligationBasis)));
}

function matches(job: ErpEffectBinding, other: ErpEffectBinding): boolean {
	return !!other && other.jobId === job.jobId && other.organizationId === job.organizationId
		&& other.companyId === job.companyId && other.subjectId === job.subjectId
		&& other.action === job.action && other.operationKey === job.operationKey
		&& other.effectKey === job.effectKey && other.requestDigest === job.requestDigest
		&& other.contractVersion === job.contractVersion && other.rowKey === job.rowKey
		&& other.rowRevision === job.rowRevision && other.grantId === job.grantId
		&& other.authorizationGeneration === job.authorizationGeneration
		&& other.authoritySource === job.authoritySource && other.obligationBasis === job.obligationBasis
		&& other.receiverLookup === job.receiverLookup;
}

function authorized(job: ErpEffectBinding, step: ErpEffectStep): boolean {
	const { current, now } = step;
	if (!current || current.organizationId !== job.organizationId || current.companyId !== job.companyId
		|| current.contractVersion !== job.contractVersion || current.rowRevision !== job.rowRevision
		|| current.authorizationGeneration !== job.authorizationGeneration
		|| typeof current.subjectActive !== 'boolean'
		|| !isList(current.grants) || current.grants.length !== 1) return false;

	const grant = current.grants[0];
	if (!grant || !matches(job, grant.binding) || grant.workerId !== step.workerId
		|| grant.revoked !== false || !positive(grant.validFrom) || !positive(grant.expiresAt)
		|| now < grant.validFrom || now >= grant.expiresAt) return false;

	return job.authoritySource === 'delegation'
		? current.subjectActive && grant.role === 'delegate'
		: grant.role === 'organization-officer';
}

/** Replay from the commit boundary. Stop on the first failed check, preserving prior facts. */
export function modelErpAsyncEffectBoundary(scenario: ErpAsyncEffectScenario) {
	const job = scenario?.job;
	const valid = validJob(job);
	let commitStatus: CommitStatus | 'unverified' = 'unverified';
	let acceptanceStatus: 'unverified' | 'not-sent' | 'unknown' | 'accepted' = 'unverified';
	let leaseGeneration = 0;
	let leaseExpiresAt = 0;
	let holder: string | null = null;
	let dispatchGeneration: number | null = null;
	let decision: Decision = 'ready';

	// Project only validated primitives so no caller-owned evidence escapes or gets frozen.
	function result(status: Decision, reason: Reason | null = null) {
		return Object.freeze({
			...posture, status, reason, commitStatus, acceptanceStatus,
			operationKey: valid ? job.operationKey : null,
			effectKey: valid ? job.effectKey : null,
			obligationBasis: valid ? job.obligationBasis : null,
			leaseGeneration, dispatchGeneration
		});
	}

	if (!valid) return result('blocked', 'invalid-job');
	const { commitReceipts, steps } = scenario;
	if (!isList(commitReceipts)) return result('blocked', 'commit-receipt');
	if (scenario.commitStatus !== 'committed') {
		if (commitReceipts.length !== 0) return result('blocked', 'commit-receipt');
		if (scenario.commitStatus === 'pending' || scenario.commitStatus === 'rolled-back') {
			commitStatus = scenario.commitStatus;
		}
		return result('blocked', 'uncommitted');
	}
	const commit = commitReceipts[0];
	if (commitReceipts.length !== 1 || !commit || !validId(commit.receiptId)
		|| commit.status !== 'committed' || !matches(job, commit.binding)) {
		return result('blocked', 'commit-receipt');
	}
	commitStatus = 'committed';
	if (!isList(steps)) return result('blocked', 'invalid-step');
	acceptanceStatus = 'not-sent';

	let previousTime = 0;
	for (const step of steps) {
		if (decision === 'accepted' || decision === 'manual-review') return result('blocked', 'terminal');
		if (!step || !positive(step.now) || step.now < previousTime || !validId(step.workerId)
			|| !positive(step.leaseGeneration) || !isList(step.receipts)
			|| (step.kind !== 'claim' && step.leaseExpiresAt !== undefined)) {
			return result('blocked', 'invalid-step');
		}
		previousTime = step.now;
		if (!matches(job, step.binding)) return result('blocked', 'binding');
		if (!authorized(job, step)) return result('paused', 'authority');
		if (step.kind !== 'dispatch' && step.kind !== 'query' && step.receipts.length !== 0) {
			return result('blocked', 'acceptance-receipt');
		}

		if (step.kind === 'claim') {
			if (step.now < leaseExpiresAt) return result('blocked', 'duplicate-claim');
			if (step.leaseGeneration !== leaseGeneration + 1 || !positive(step.leaseExpiresAt)
				|| step.leaseExpiresAt <= step.now) return result('blocked', 'lease');
			leaseGeneration = step.leaseGeneration;
			leaseExpiresAt = step.leaseExpiresAt;
			holder = step.workerId;
			decision = dispatchGeneration === null ? 'claimed' : 'pending-reconciliation';
			continue;
		}
		if (holder !== step.workerId || step.leaseGeneration !== leaseGeneration
			|| step.now >= leaseExpiresAt) return result('blocked', 'lease');

		if (step.kind === 'dispatch') {
			if (dispatchGeneration !== null) return result('blocked', 'already-dispatched');
			// Even a lost reply leaves a recorded attempt. A new lease cannot clear it.
			dispatchGeneration = leaseGeneration;
			acceptanceStatus = 'unknown';
			decision = 'pending-reconciliation';
		} else if (step.kind === 'handoff') {
			if (dispatchGeneration === null) return result('blocked', 'no-dispatch');
			decision = 'manual-review';
			continue;
		} else if (step.kind === 'query') {
			if (dispatchGeneration === null) return result('blocked', 'no-dispatch');
			if (!job.receiverLookup) return result('blocked', 'lookup-unavailable');
		} else {
			return result('blocked', 'invalid-step');
		}
		if (step.receipts.length === 0) continue;
		const receipt = step.receipts[0];
		if (step.receipts.length !== 1 || !receipt || !validId(receipt.receiptId)
			|| receipt.receiptId === commit.receiptId || receipt.status !== 'accepted'
			|| receipt.dispatchGeneration !== dispatchGeneration || !matches(job, receipt.binding)) {
			return result('blocked', 'acceptance-receipt');
		}
		acceptanceStatus = 'accepted';
		decision = 'accepted';
	}
	return result(decision);
}
