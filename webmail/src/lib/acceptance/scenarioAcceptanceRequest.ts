import { SvelteDate, SvelteSet } from 'svelte/reactivity';

// One request covers one named combination. The owner submits it for independent review.
const scopeFields = [
	'scenario', 'combination', 'claim', 'environment', 'version', 'authorizationRef',
	'role', 'dataset', 'threshold', 'knownLosses', 'recoveryDrillRef',
	'ownerId', 'ownerRole', 'reviewerId', 'reviewerRole'
] as const;

export type ScenarioScope = Readonly<Record<(typeof scopeFields)[number], string>>;

const layers = ['synthetic', 'controlled-device', 'representative-environment'] as const;
export type EvidenceLayer = (typeof layers)[number];

export type ScenarioEvidence = Readonly<{
	layer: EvidenceLayer;
	scope: ScenarioScope;
	source: 'run' | 'installation' | 'screenshot' | 'mock';
	runEnvironment: string;
	procedureRef: string;
	rawResultRef: string;
	observedOn: string;
	validThrough: string;
	// Older records can be inspected, but readiness requires both flags explicitly false.
	withdrawn?: boolean;
	retried?: boolean;
	expected: string;
	actual: string;
	differenceExplanation?: string;
	thresholdMet: boolean;
}>;

export type ScenarioReceipt = Readonly<{
	receiptRef: string;
	signerId: string;
	signerRole: string;
	signedOn: string;
	decision: 'signed' | 'declined';
	withdrawn?: boolean;
	target: string;
}>;

export type ScenarioAcceptanceRequest = Readonly<{
	scope: Partial<ScenarioScope>;
	evidence: readonly ScenarioEvidence[];
	ownerSignOff?: ScenarioReceipt;
	independentReview?: ScenarioReceipt;
}>;

function present(value: string | undefined): boolean {
	return typeof value === 'string' && value.trim().length > 0;
}

function calendarDay(value: string): boolean {
	if (!/^\d{4}-\d{2}-\d{2}$/.test(value)) return false;
	const date = new SvelteDate(value + 'T00:00:00Z');
	return Number.isFinite(date.getTime()) && date.toISOString().slice(0, 10) === value;
}

function identity(value: string): string {
	return value.normalize('NFKC').trim().toLowerCase();
}

function statusFlag(value: unknown): boolean | undefined {
	return typeof value === 'boolean' ? value : undefined;
}

// Project fields in a fixed order so equivalent objects have the same review target.
function snapshotScope(scope: Partial<ScenarioScope>): ScenarioScope {
	return Object.freeze(
		Object.fromEntries(scopeFields.map((field) => {
			const value = scope?.[field];
			return [field, typeof value === 'string' ? value : ''] as const;
		})) as ScenarioScope
	);
}

function snapshotEvidence(row: ScenarioEvidence): ScenarioEvidence {
	return Object.freeze({
		layer: row.layer,
		scope: snapshotScope(row.scope),
		source: row.source,
		runEnvironment: row.runEnvironment,
		procedureRef: row.procedureRef,
		rawResultRef: typeof row.rawResultRef === 'string' ? row.rawResultRef : '',
		observedOn: row.observedOn,
		validThrough: row.validThrough,
		withdrawn: statusFlag(row.withdrawn),
		retried: statusFlag(row.retried),
		expected: row.expected,
		actual: row.actual,
		differenceExplanation: row.differenceExplanation ?? '',
		thresholdMet: row.thresholdMet
	});
}

function snapshotReceipt(receipt?: ScenarioReceipt): ScenarioReceipt | null {
	if (!receipt) return null;
	const { receiptRef, signerId, signerRole, signedOn, decision, target } = receipt;
	return Object.freeze({
		receiptRef, signerId, signerRole, signedOn, decision, withdrawn: statusFlag(receipt.withdrawn), target
	});
}

function evidenceProblems(row: ScenarioEvidence, scope: ScenarioScope, asOf: string): readonly string[] {
	const problems: string[] = [];
	if (scopeFields.some((field) => row.scope[field] !== scope[field])) problems.push('scope-mismatch');
	if (row.source !== 'run' || !present(row.runEnvironment) ||
		!present(row.procedureRef) || !present(row.rawResultRef)) {
		problems.push('missing-run');
	}
	if (!calendarDay(row.observedOn) || !calendarDay(row.validThrough) || row.observedOn > row.validThrough) {
		problems.push('invalid-window');
	} else if (row.observedOn > asOf || asOf > row.validThrough) {
		problems.push('outside-window');
	}
	if (row.withdrawn === undefined || row.retried === undefined) problems.push('unknown-run-status');
	if (row.withdrawn) problems.push('withdrawn');
	if (row.retried) problems.push('retried');
	if (!present(row.expected) || !present(row.actual)) {
		problems.push('missing-outcome');
	} else if (row.expected !== row.actual && !present(row.differenceExplanation)) {
		problems.push('unexplained-difference');
	}
	if (row.thresholdMet !== true) problems.push('threshold-not-met');
	return problems;
}

function signed(
	receipt: ScenarioReceipt,
	target: string | null,
	id: string,
	role: string,
	earliest: string,
	asOf: string
): boolean {
	return target !== null && receipt.target === target &&
		receipt.decision === 'signed' && receipt.withdrawn === false && present(receipt.receiptRef) &&
		receipt.signerId === id && receipt.signerRole === role &&
		calendarDay(receipt.signedOn) && earliest <= receipt.signedOn && receipt.signedOn <= asOf;
}

/**
 * Evaluate on an explicit ISO calendar day. Targets are local snapshots for detecting
 * stale receipts. Only a server could authenticate the signers and referenced runs.
 */
export function evaluateScenarioAcceptanceRequest(request: ScenarioAcceptanceRequest, asOf: string) {
	const scope = snapshotScope(request.scope);
	const runs: readonly ScenarioEvidence[] = Array.isArray(request.evidence) ? request.evidence : [];
	const evidence = Object.freeze(
		runs.filter(row => row != null).map(snapshotEvidence)
			.sort((a, b) => layers.indexOf(a.layer) - layers.indexOf(b.layer))
	);
	const ownerSignOff = snapshotReceipt(request.ownerSignOff);
	const independentReview = snapshotReceipt(request.independentReview);
	const blockers: string[] = [];

	if (!calendarDay(asOf)) blockers.push('invalid-review-day');
	for (const field of scopeFields) {
		if (!present(scope[field])) blockers.push(`missing:${field}`);
	}
	if (present(scope.ownerId) && identity(scope.ownerId) === identity(scope.reviewerId)) {
		blockers.push('same-person');
	}
	if (present(scope.reviewerRole) &&
		[scope.ownerRole, scope.role].some((role) => identity(role) === identity(scope.reviewerRole))) {
		blockers.push('same-role');
	}

	for (const layer of layers) {
		const rows = evidence.filter((row) => row.layer === layer);
		if (rows.length !== 1) blockers.push(`${layer}:${rows.length ? 'duplicate' : 'missing'}`);
		for (const row of rows) {
			for (const problem of evidenceProblems(row, scope, asOf)) blockers.push(`${layer}:${problem}`);
		}
	}
	if (evidence.length !== runs.length || evidence.some((row) => !layers.includes(row.layer))) {
		blockers.push('unknown-layer');
	}
	if (new SvelteSet(evidence.map((row) => row.rawResultRef?.trim())).size !== evidence.length) {
		blockers.push('reused-result');
	}

	const ownerTarget = blockers.length === 0 ? JSON.stringify({ scope, evidence }) : null;
	const lastRun = evidence.reduce((day, row) => (row.observedOn > day ? row.observedOn : day), '');
	let reviewTarget: string | null = null;
	if (ownerSignOff && signed(ownerSignOff, ownerTarget, scope.ownerId, scope.ownerRole, lastRun, asOf)) {
		reviewTarget = JSON.stringify(ownerSignOff);
		if (!independentReview || !signed(
			independentReview, reviewTarget, scope.reviewerId, scope.reviewerRole, ownerSignOff.signedOn, asOf
		)) {
			blockers.push('independent-review-required');
		} else if (independentReview.receiptRef.trim() === ownerSignOff.receiptRef.trim()) {
			blockers.push('reused-receipt');
		}
	} else {
		blockers.push('owner-sign-off-required');
	}

	const status = blockers.length === 0 ? 'ready-to-request' : 'pending';
	return Object.freeze({
		scope, evidence, asOf, ownerTarget, ownerSignOff, reviewTarget, independentReview,
		blockers: Object.freeze(blockers),
		status,
		approved: false,
		canSwitch: false,
		canPublish: false
	} as const);
}
