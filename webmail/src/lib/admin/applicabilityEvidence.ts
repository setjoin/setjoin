/** Display projection only. The server must authorize access and attest the inputs. */
export interface ApplicabilityViewer {
	readonly tenantId: string;
	readonly canReadEvidence: boolean;
}

interface Workflow {
	readonly appId: string;
	readonly featureId: string;
	readonly platform: string;
	readonly workflow: string;
	readonly version: string;
}

export interface ApplicabilityScope extends Workflow {
	readonly tenantId: string;
	readonly buildHash: string;
	readonly configDigest: string;
	readonly policyRevision: number;
	readonly roleRevision: number;
	readonly keyRevision: number;
}

export type EvidenceColumn =
	| 'businessOutcome'
	| 'fileRoundTrip'
	| 'legacyClient'
	| 'permissions'
	| 'history';

type Outcome = 'available' | 'restricted' | 'unavailable';

export interface ApplicabilityEvidence {
	readonly scope: ApplicabilityScope;
	readonly column: EvidenceColumn;
	readonly evidenceId: number;
	readonly source: 'live' | 'synthetic' | 'installation' | 'screenshot' | 'simulation';
	readonly approval: 'approved' | 'exception' | 'pending' | 'withdrawn' | null;
	readonly expected: Outcome | null;
	readonly actual: Outcome | null;
	readonly observedAt: string;
	readonly expiresAt: string;
	readonly exceptionExpiresAt?: string | null;
}

export interface ApplicabilityTarget {
	readonly current: ApplicabilityScope;
	/** Current receipts only. Each column takes one receipt and each ID occurs once per report. */
	readonly evidence: readonly ApplicabilityEvidence[];
}

type Decision =
	| { state: 'unknown'; reason: 'missing' | 'invalid_scope' | 'invalid_receipt' | 'invalid_time' }
	| { state: 'pending'; reason: 'ambiguous' | 'unverified' | 'approval_required' | 'missing_outcome' }
	| { state: 'stale'; reason: 'withdrawn' | 'expired' | 'exception_expired' | 'version_changed'
		| 'build_changed' | 'config_changed' | 'policy_changed' | 'role_changed' | 'key_changed' }
	| { state: 'restricted'; reason: 'outcome_mismatch' | 'limited' | 'active_exception' }
	| { state: 'available'; reason: 'verified' };

export type EvidenceCell = Readonly<Decision & {
	evidenceId: number | null;
	expected: Outcome | null;
	actual: Outcome | null;
}>;

export interface ApplicabilityRow extends Workflow {
	readonly state: Decision['state'];
	readonly columns: Readonly<Record<EvidenceColumn, EvidenceCell>>;
}

function identifier(value: string): boolean {
	return typeof value === 'string' && /^[a-zA-Z0-9][a-zA-Z0-9._+-]{0,127}$/.test(value);
}

function validBinding(scope: ApplicabilityScope): boolean {
	const digest = /^[a-f0-9]{64}$/;
	return identifier(scope.version)
		&& typeof scope.buildHash === 'string' && digest.test(scope.buildHash)
		&& typeof scope.configDigest === 'string' && digest.test(scope.configDigest)
		&& [scope.policyRevision, scope.roleRevision, scope.keyRevision]
			.every((revision) => Number.isSafeInteger(revision) && revision >= 0);
}

/** UTC days start at midnight. Round-trip to reject normalized dates such as February 30. */
function instant(value: string | null | undefined): number {
	if (typeof value !== 'string') return NaN;
	const utc = value.length === 10 ? value + 'T00:00:00Z' : value;
	const time = Date.parse(utc);
	if (!Number.isFinite(time)) return NaN;
	const canonical = new Date(time).toISOString();
	return utc === canonical || utc === canonical.replace('.000Z', 'Z') ? time : NaN;
}

function outcome(value: Outcome | null): Outcome | null {
	return value === 'available' || value === 'restricted' || value === 'unavailable' ? value : null;
}

function decide(current: ApplicabilityScope, receipt: ApplicabilityEvidence, now: number): Decision {
	const recorded = receipt.scope;
	if (receipt.approval === 'withdrawn') return { state: 'stale', reason: 'withdrawn' };
	if (!validBinding(recorded)) return { state: 'unknown', reason: 'invalid_scope' };
	if (recorded.version !== current.version) return { state: 'stale', reason: 'version_changed' };
	if (recorded.buildHash !== current.buildHash) return { state: 'stale', reason: 'build_changed' };
	if (recorded.configDigest !== current.configDigest) return { state: 'stale', reason: 'config_changed' };
	if (recorded.policyRevision !== current.policyRevision) return { state: 'stale', reason: 'policy_changed' };
	if (recorded.roleRevision !== current.roleRevision) return { state: 'stale', reason: 'role_changed' };
	if (recorded.keyRevision !== current.keyRevision) return { state: 'stale', reason: 'key_changed' };

	const observed = instant(receipt.observedAt);
	const expires = instant(receipt.expiresAt);
	if (!(observed <= now && observed < expires)) return { state: 'unknown', reason: 'invalid_time' };
	if (now >= expires) return { state: 'stale', reason: 'expired' };
	if (receipt.approval === 'exception' || receipt.exceptionExpiresAt != null) {
		const until = instant(receipt.exceptionExpiresAt);
		if (!Number.isFinite(until)) return { state: 'unknown', reason: 'invalid_time' };
		if (now >= until) return { state: 'stale', reason: 'exception_expired' };
	}
	if (receipt.source !== 'live') return { state: 'pending', reason: 'unverified' };
	if (receipt.approval !== 'approved' && receipt.approval !== 'exception') {
		return { state: 'pending', reason: 'approval_required' };
	}
	if (!outcome(receipt.expected) || !outcome(receipt.actual)) {
		return { state: 'pending', reason: 'missing_outcome' };
	}
	if (receipt.expected !== receipt.actual) return { state: 'restricted', reason: 'outcome_mismatch' };
	if (receipt.actual !== 'available') return { state: 'restricted', reason: 'limited' };
	if (receipt.exceptionExpiresAt != null) return { state: 'restricted', reason: 'active_exception' };
	return { state: 'available', reason: 'verified' };
}

function scopedTarget({ current, evidence }: ApplicabilityTarget): ApplicabilityTarget {
	// Version and binding changes must surface as stale. Unrelated scopes disclose nothing.
	const receipts = evidence.filter(({ scope }) =>
		scope.tenantId === current.tenantId && scope.appId === current.appId
		&& scope.featureId === current.featureId && scope.platform === current.platform
		&& scope.workflow === current.workflow
	);
	return { current, evidence: receipts };
}

function evaluateTarget(
	{ current, evidence }: ApplicabilityTarget,
	now: number,
	receiptCounts: ReadonlyMap<number, number>
): ApplicabilityRow {
	const empty = { evidenceId: null, expected: null, actual: null };
	const ambiguous = Object.freeze({ ...empty, state: 'pending', reason: 'ambiguous' } as const);
	function cell(column: EvidenceColumn): EvidenceCell {
		if (!validBinding(current)) return Object.freeze({ ...empty, state: 'unknown', reason: 'invalid_scope' });
		const matches = evidence.filter((receipt) => receipt.column === column);
		if (!matches.length) return Object.freeze({ ...empty, state: 'unknown', reason: 'missing' });
		if (matches.length > 1) return ambiguous;
		const receipt = matches[0];
		if (!Number.isSafeInteger(receipt.evidenceId) || receipt.evidenceId <= 0) {
			return Object.freeze({ ...empty, state: 'unknown', reason: 'invalid_receipt' });
		}
		if (receiptCounts.get(receipt.evidenceId) !== 1) return ambiguous;
		return Object.freeze({
			...decide(current, receipt, now),
			evidenceId: receipt.evidenceId,
			expected: outcome(receipt.expected),
			actual: outcome(receipt.actual)
		});
	}

	const columns = Object.freeze({
		businessOutcome: cell('businessOutcome'),
		fileRoundTrip: cell('fileRoundTrip'),
		legacyClient: cell('legacyClient'),
		permissions: cell('permissions'),
		history: cell('history')
	});
	const states = Object.values(columns).map((entry) => entry.state);
	const priority = ['stale', 'restricted', 'unknown', 'pending', 'available'] as const;
	const state = priority.find((candidate) => states.includes(candidate)) ?? 'unknown';
	const { appId, featureId, platform, workflow, version } = current;
	return Object.freeze({ appId, featureId, platform, workflow, version, state, columns });
}

/** Evaluate at a supplied UTC date or ISO UTC instant, without reading the device clock. */
export function evaluateApplicabilityEvidence(
	viewer: ApplicabilityViewer,
	targets: readonly ApplicabilityTarget[],
	asOf: string
): readonly ApplicabilityRow[] {
	if (viewer.canReadEvidence !== true || !identifier(viewer.tenantId)) return Object.freeze([]);
	const now = instant(asOf);
	const scoped = targets
		.filter(({ current }) => current.tenantId === viewer.tenantId
			&& [current.appId, current.featureId, current.platform, current.workflow, current.version]
				.every(identifier))
		.map(scopedTarget);

	// Count before projecting so the first use of a shared receipt also requires review.
	const receiptCounts = new Map<number, number>();
	for (const { evidence } of scoped) {
		for (const { evidenceId } of evidence) {
			receiptCounts.set(evidenceId, (receiptCounts.get(evidenceId) ?? 0) + 1);
		}
	}
	return Object.freeze(scoped.map((target) => evaluateTarget(target, now, receiptCounts)));
}
