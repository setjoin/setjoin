import { hasMissingEntry } from './evidenceBounds';

const hosts = ['Word', 'Excel', 'Outlook'] as const;
const scopes = ['local', 'server', 'second-device', 'peripheral', 'license'] as const;
const checks = ['action', 'interruption', 'revocation', 'uninstall', 'return-to-host'] as const;
type Host = (typeof hosts)[number];
type Scope = (typeof scopes)[number];
type Check = (typeof checks)[number];
type Verdict = 'as-is' | 'partial' | 'unavailable' | 'pending';

/** One directed operation in a named synthetic workflow. Digests are lowercase SHA-256. */
export interface CrossHostBinding {
	readonly sampleId: string;
	readonly sampleDigest: string;
	readonly kind: 'com' | 'vsto';
	readonly packageName: string;
	readonly packageVersion: string;
	readonly packageDigest: string;
	readonly from: Host;
	readonly to: Host;
	readonly operation: string;
	readonly environment: string;
	readonly configuration: string;
	readonly role: string;
	readonly locale: string;
	readonly region: string;
	readonly receiverId: string;
}

export interface CrossHostPlan {
	readonly binding: CrossHostBinding;
	readonly referenceBuild: string;
	readonly candidateBuild: string;
	readonly authorizationId: string;
	readonly reviewerId: string;
}

/** Redacted values or artifact IDs only. Never pass a file, recipient or message body. */
interface Observation {
	readonly output: string;
	readonly permissions: string;
	readonly state: string;
}

export interface CrossHostRun {
	readonly binding: CrossHostBinding;
	readonly scope: Scope;
	readonly build: string;
	readonly copyId: string;
	readonly source: 'isolated-windows-original' | 'simulation' | 'native';
	readonly syntheticInput: boolean;
	readonly isolatedReceiver: boolean;
	readonly externalDeliveries: number;
	readonly observations: Readonly<Partial<Record<Check, Observation>>>;
	readonly rollback?: {
		readonly interruptedWorkStopped: boolean;
		readonly accessRevoked: boolean;
		readonly uninstalled: boolean;
		readonly returnedHost: Host;
		readonly beforeDigest: string;
		readonly restoredDigest: string;
	};
}

interface Finding {
	readonly conclusion: 'match' | 'intentional' | 'failed' | 'unexplained';
	readonly difference?: string;
	readonly approvedDecisionId?: string;
}

export interface CrossHostReview {
	readonly scope: Scope;
	readonly evidenceId: string;
	readonly authorizationId: string;
	readonly reviewerId: string;
	readonly redacted: boolean;
	readonly reference: CrossHostRun;
	readonly candidate: CrossHostRun;
	readonly findings: Readonly<Partial<Record<Check, Finding>>>;
}

type Gap = 'incomplete-plan' | 'missing-review' | 'duplicate-review' | 'unapproved-review'
	| 'unbound-run' | 'shared-copy' | 'not-original' | 'unsafe-run'
	| 'missing-rollback' | 'unsafe-exit' | 'incomplete-check' | 'unresolved-difference';

interface CheckResult {
	readonly check: Check;
	readonly reference: Observation | null;
	readonly observed: Observation | null;
	readonly difference: string | null;
	readonly approvedDecisionId: string | null;
	readonly verdict: Verdict;
	readonly gap: Gap | null;
}

export interface CrossHostRow {
	readonly scope: Scope;
	readonly verdict: Verdict;
	readonly evidenceId: string | null;
	readonly checks: readonly CheckResult[];
	readonly gaps: readonly Gap[];
}

const bindingFields = [
	'sampleId', 'sampleDigest', 'kind', 'packageName', 'packageVersion', 'packageDigest',
	'from', 'to', 'operation', 'environment', 'configuration', 'role', 'locale', 'region', 'receiverId'
] as const;

function present(value: unknown): value is string {
	return typeof value === 'string' && value.length > 0 && value === value.trim() && !/\p{Cc}/u.test(value);
}

function digest(value: unknown): boolean {
	// An all-zero SHA-256 denotes missing evidence, including the restore point.
	return present(value) && /^(?!0{64})[a-f0-9]{64}$/.test(value);
}

function snapshot(plan: CrossHostPlan): CrossHostPlan | null {
	const b = plan.binding;
	const { referenceBuild, candidateBuild, authorizationId, reviewerId } = plan;
	if (!b || typeof b !== 'object' || Reflect.ownKeys(b).length !== bindingFields.length ||
		!bindingFields.every(key => Object.hasOwn(b, key) && present(b[key])) ||
		(b.kind !== 'com' && b.kind !== 'vsto') || !digest(b.sampleDigest) || !digest(b.packageDigest) ||
		!hosts.includes(b.from) || !hosts.includes(b.to) || b.from === b.to ||
		![referenceBuild, candidateBuild, authorizationId, reviewerId].every(present)) return null;
	return Object.freeze({
		binding: Object.freeze({ ...b }), referenceBuild, candidateBuild, authorizationId, reviewerId
	});
}

function runGap(plan: CrossHostPlan, scope: Scope, run: CrossHostRun, build: string): Gap | null {
	if (!run?.binding || run.scope !== scope || run.build !== build || !present(run.copyId) ||
		!bindingFields.every(key => run.binding[key] === plan.binding[key])) return 'unbound-run';
	if (run.source !== 'isolated-windows-original') return 'not-original';
	if (run.syntheticInput !== true || run.isolatedReceiver !== true || run.externalDeliveries !== 0) {
		return 'unsafe-run';
	}
	return null;
}

function exitGap(check: Check, run: CrossHostRun): Gap | null {
	if (check === 'action') return null;
	const proof = run.rollback;
	if (!proof) return 'missing-rollback';
	if (check === 'return-to-host') {
		if (!digest(proof.beforeDigest) || !digest(proof.restoredDigest) || !hosts.includes(proof.returnedHost)) {
			return 'missing-rollback';
		}
		return proof.returnedHost === run.binding.from && proof.beforeDigest === proof.restoredDigest
			? null : 'unsafe-exit';
	}
	const safe = {
		interruption: proof.interruptedWorkStopped,
		revocation: proof.accessRevoked,
		uninstall: proof.uninstalled
	}[check];
	if (typeof safe !== 'boolean') return 'missing-rollback';
	return safe ? null : 'unsafe-exit';
}

function observation(value?: Observation): Observation | null {
	if (!value || ![value.output, value.permissions, value.state].every(present)) return null;
	return Object.freeze({ output: value.output, permissions: value.permissions, state: value.state });
}

function compare(check: Check, review: CrossHostReview): CheckResult {
	const reference = observation(review.reference.observations?.[check]);
	const observed = observation(review.candidate.observations?.[check]);
	const finding = review.findings?.[check];
	const difference = present(finding?.difference) ? finding.difference : null;
	const approvedDecisionId = present(finding?.approvedDecisionId) ? finding.approvedDecisionId : null;
	function result(verdict: Verdict, gap: Gap | null = null): CheckResult {
		return Object.freeze({ check, reference, observed, difference, approvedDecisionId, verdict, gap });
	}
	const exits = [exitGap(check, review.reference), exitGap(check, review.candidate)];
	if (exits.includes('unsafe-exit')) return result('unavailable', 'unsafe-exit');
	if (exits.includes('missing-rollback')) return result('pending', 'missing-rollback');
	if (!reference || !observed || !finding) return result('pending', 'incomplete-check');
	const equal = reference.output === observed.output && reference.permissions === observed.permissions &&
		reference.state === observed.state;
	if (finding.conclusion === 'match' && equal && finding.difference === undefined) return result('as-is');
	if (finding.conclusion === 'failed' && difference) return result('unavailable');
	if (finding.conclusion === 'intentional' && !equal && difference && approvedDecisionId) {
		return result('partial');
	}
	return result('pending', 'unresolved-difference');
}

function assess(plan: CrossHostPlan | null, scope: Scope, reviews: readonly CrossHostReview[]): CrossHostRow {
	const pending = (gap: Gap): CrossHostRow => Object.freeze({
		scope, verdict: 'pending', evidenceId: null, checks: Object.freeze([]), gaps: Object.freeze([gap])
	});
	if (!plan) return pending('incomplete-plan');
	const matches = reviews.filter(review => review.scope === scope && review.candidate?.source !== 'native');
	if (matches.length !== 1) return pending(matches.length ? 'duplicate-review' : 'missing-review');
	const review = matches[0];
	if (review.redacted !== true || !present(review.evidenceId) ||
		review.authorizationId !== plan.authorizationId || review.reviewerId !== plan.reviewerId) {
		return pending('unapproved-review');
	}
	const invalid = runGap(plan, scope, review.reference, plan.referenceBuild) ??
		runGap(plan, scope, review.candidate, plan.candidateBuild);
	if (invalid) return pending(invalid);
	if (review.reference.copyId === review.candidate.copyId) return pending('shared-copy');

	const results = checks.map(check => compare(check, review));
	const gaps = new Set<Gap>();
	for (const result of results) if (result.gap) gaps.add(result.gap);
	let verdict: Verdict = 'as-is';
	if (results.some(result => result.verdict === 'unavailable')) verdict = 'unavailable';
	else if (gaps.size) verdict = 'pending';
	else if (results.some(result => result.verdict === 'partial')) verdict = 'partial';
	return Object.freeze({
		scope, verdict, evidenceId: review.evidenceId, checks: Object.freeze(results), gaps: Object.freeze([...gaps])
	});
}

/** Assess supplied records only. A scope verdict never certifies a live comparison or enables a host. */
export function buildCrossHostActionSignoff(input: CrossHostPlan, reviews: readonly CrossHostReview[] = []) {
	const plan = snapshot(input);
	const completeReviews = hasMissingEntry(reviews) ? [] : reviews;
	const rows = scopes.map(scope => assess(plan, scope, completeReviews));
	const nativeAlternatives = completeReviews.filter(review => plan && review.candidate?.source === 'native' &&
		review.authorizationId === plan.authorizationId && review.reviewerId === plan.reviewerId &&
		review.redacted === true && present(review.evidenceId) &&
		bindingFields.every(key => review.candidate.binding?.[key] === plan.binding[key])
	).map(review => review.evidenceId);
	return Object.freeze({
		comparison: 'pending' as const,
		plan,
		rows: Object.freeze(rows),
		nativeAlternatives: Object.freeze(nativeAlternatives)
	});
}
