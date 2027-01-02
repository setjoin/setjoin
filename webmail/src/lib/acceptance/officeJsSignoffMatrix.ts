import type { OfficeJsManifest } from '../extensions/officeJsHost';

const criteria = [
	'load', 'commands', 'events', 'data', 'taskResult', 'rollback', 'offline', 'revocation', 'uninstallRollback'
] as const;
type Criterion = (typeof criteria)[number];

const contextFields = [
	'addInId', 'packageVersion', 'packageSha256', 'hostRequirements', 'sampleId', 'sampleSha256',
	'operationsId', 'environmentId', 'role', 'language', 'region', 'configuration'
] as const;
type ContextField = (typeof contextFields)[number];

/** Missing pins are allowed in a plan, but cannot establish a comparison. */
type Context = Readonly<Partial<Record<ContextField, string>>> & {
	readonly host: OfficeJsManifest['host'];
	readonly scope: 'local' | 'server' | 'second-device' | 'peripheral' | 'license';
};

export interface OfficeJsSignoffTarget extends Context {
	readonly referenceBuild?: string;
	readonly candidateBuild?: string;
}

export interface OfficeJsRun extends Context {
	readonly build?: string;
	readonly copyId?: string;
}

/** Redacted user-visible results only. A decision reference covers one intentional difference. */
export interface OfficeJsObservation {
	readonly steps: string;
	readonly reference: string;
	readonly actual: string;
	readonly difference?: string;
	readonly conclusion: 'match' | 'intentional' | 'failed' | 'pending';
	readonly approvedDecisionRef?: string;
}

export interface OfficeJsEvidence {
	readonly basis: 'isolated-original' | 'synthetic' | 'rewritten-equivalent' | 'retain-original-environment';
	/** Approval for the isolated environment, original package and synthetic input. */
	readonly approvalRef?: string;
	readonly reviewer?: string;
	readonly reference?: OfficeJsRun;
	readonly candidate?: OfficeJsRun;
	/** An explicit empty list records that the reviewer found no missing calls. */
	readonly missingCalls?: readonly string[];
	readonly observations?: Readonly<Partial<Record<Criterion, OfficeJsObservation>>>;
}

export interface OfficeJsSignoffCase {
	readonly target: OfficeJsSignoffTarget;
	readonly evidence?: OfficeJsEvidence;
}

type Gap = 'no-evidence' | 'not-original' | 'approval' | 'reviewer' | 'incomplete-target'
	| 'reference-mismatch' | 'candidate-mismatch' | 'independent-copies' | 'unknown-calls' | 'missing-calls';
type Finding = 'pending' | 'matched' | 'approved-difference' | 'failed' | 'unexplained-difference';

export interface OfficeJsSignoffRow {
	readonly target: OfficeJsSignoffTarget;
	readonly evidence: OfficeJsEvidence | null;
	readonly gaps: readonly Gap[];
	readonly checks: readonly {
		readonly criterion: Criterion;
		readonly finding: Finding;
	}[];
	readonly status: 'pending';
}

function present(value: string | undefined): value is string {
	return typeof value === 'string' && value.trim() !== '' && !/\p{Cc}/u.test(value);
}

function complete(target: OfficeJsSignoffTarget): boolean {
	// Setjoin's Office.js sample comparison treats an all-zero SHA-256 as missing.
	const digest = /^(?!0{64})[a-f0-9]{64}$/i;
	return ['Word', 'Excel', 'PowerPoint', 'Outlook'].includes(target.host)
		&& ['local', 'server', 'second-device', 'peripheral', 'license'].includes(target.scope)
		&& present(target.referenceBuild) && present(target.candidateBuild)
		&& contextFields.every(key => present(target[key]))
		&& digest.test(target.sampleSha256 ?? '') && digest.test(target.packageSha256 ?? '');
}

function matches(run: OfficeJsRun | undefined, target: OfficeJsSignoffTarget, build?: string): boolean {
	return !!run && run.host === target.host && run.scope === target.scope && run.build === build
		&& contextFields.every(key => run[key] === target[key]);
}

function reviewGaps(target: OfficeJsSignoffTarget, evidence: OfficeJsEvidence | null): readonly Gap[] {
	const gaps: Gap[] = [];
	if (!complete(target)) gaps.push('incomplete-target');
	if (!evidence) {
		gaps.push('no-evidence');
		return Object.freeze(gaps);
	}
	const { reference, candidate, missingCalls } = evidence;
	if (evidence.basis !== 'isolated-original') gaps.push('not-original');
	if (!present(evidence.approvalRef)) gaps.push('approval');
	if (!present(evidence.reviewer)) gaps.push('reviewer');
	if (!matches(reference, target, target.referenceBuild)) gaps.push('reference-mismatch');
	if (!matches(candidate, target, target.candidateBuild)) gaps.push('candidate-mismatch');
	if (!present(reference?.copyId) || !present(candidate?.copyId) ||
		reference.copyId.trim() === candidate.copyId.trim()) gaps.push('independent-copies');
	if (!missingCalls || !missingCalls.every(present)) gaps.push('unknown-calls');
	else if (missingCalls.length) gaps.push('missing-calls');
	return Object.freeze(gaps);
}

function finding(observation: OfficeJsObservation | undefined): Finding {
	if (!observation || !present(observation.steps) || !present(observation.reference) ||
		!present(observation.actual)) return 'pending';
	const { conclusion, reference, actual, difference, approvedDecisionRef } = observation;
	if (conclusion === 'failed') return 'failed';
	const reported = typeof difference === 'string' ? difference.trim() !== '' : difference !== undefined;
	if (reference !== actual || reported || conclusion === 'intentional') {
		return conclusion === 'intentional' && present(difference) && present(approvedDecisionRef)
			? 'approved-difference' : 'unexplained-difference';
	}
	return conclusion === 'match' ? 'matched' : 'pending';
}

// Project only the review fields, even when the caller supplies a wider record.
function context(input: Context): Context {
	const fields: Partial<Record<ContextField, string>> = {};
	for (const key of contextFields) {
		const value = input[key];
		if (value !== undefined) fields[key] = value;
	}
	return { host: input.host, scope: input.scope, ...fields };
}

function runSnapshot(run?: OfficeJsRun): OfficeJsRun | undefined {
	return run && Object.freeze({ ...context(run), build: run.build, copyId: run.copyId });
}

function snapshot(evidence: OfficeJsEvidence): OfficeJsEvidence {
	const observations: Partial<Record<Criterion, OfficeJsObservation>> = {};
	for (const key of criteria) {
		const item = evidence.observations?.[key];
		if (!item) continue;
		const { steps, reference, actual, difference, conclusion, approvedDecisionRef } = item;
		observations[key] = Object.freeze({ steps, reference, actual, difference, conclusion, approvedDecisionRef });
	}
	return Object.freeze({
		basis: evidence.basis,
		approvalRef: evidence.approvalRef,
		reviewer: evidence.reviewer,
		reference: runSnapshot(evidence.reference),
		candidate: runSnapshot(evidence.candidate),
		missingCalls: Array.isArray(evidence.missingCalls) ? Object.freeze([...evidence.missingCalls]) : undefined,
		observations: Object.freeze(observations)
	});
}

/** Each case stands alone. Even a complete comparison cannot grant external sign-off here. */
export function buildOfficeJsSignoffMatrix(cases: readonly OfficeJsSignoffCase[]) {
	const rows = cases.map((entry): OfficeJsSignoffRow => {
		const { referenceBuild, candidateBuild } = entry.target;
		const target = Object.freeze({ ...context(entry.target), referenceBuild, candidateBuild });
		const evidence = entry.evidence ? snapshot(entry.evidence) : null;
		const gaps = reviewGaps(target, evidence);
		// Known missing calls are findings themselves. Keep the corresponding task failures visible.
		const comparable = gaps.every(gap => gap === 'missing-calls');
		const findings = criteria.map(criterion => {
			const observation = evidence?.observations?.[criterion];
			const result: Finding = comparable ? finding(observation) : 'pending';
			const decision = result === 'approved-difference' ? observation?.approvedDecisionRef?.trim() : undefined;
			return { criterion, result, decision };
		});
		// A reused decision cannot establish which of the differences was approved.
		const checks = findings.map(({ criterion, result, decision }) => {
			const reused = decision && findings.some(other => other.criterion !== criterion && other.decision === decision);
			const label: Finding = reused ? 'unexplained-difference' : result;
			return Object.freeze({ criterion, finding: label });
		});
		return Object.freeze({ target, evidence, gaps, checks: Object.freeze(checks), status: 'pending' });
	});
	return Object.freeze({ status: 'pending', rows: Object.freeze(rows) } as const);
}
