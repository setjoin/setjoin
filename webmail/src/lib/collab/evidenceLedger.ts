// SP-0 synthetic records only. Actor IDs, signatures and SHA-256 digests are
// fixture inputs. This module has no authority to authenticate or promote them.
import { SvelteDate, SvelteSet } from 'svelte/reactivity';

type Outcome = 'allowed' | 'denied' | 'unavailable';

export type EvidenceScope = Readonly<{
	scenario: string;
	role: string;
	locale: string;
	version: string;
	build: string;
	policyVersion: string;
	flagsDigest: string;
	digest: string;
	expected: Outcome;
}>;

type Stamp = Readonly<{
	evidenceId: number;
	actorId: number;
	day: string;
}>;

type Submission = Stamp & Readonly<{
	kind: 'submit';
	scope: EvidenceScope;
	expiresOn: string;
	redacted: true;
}> & (
	| Readonly<{ basis: 'synthetic-run'; actual: Outcome }>
	| Readonly<{ basis: 'exception'; actual: 'not-observed' }>
);

type Review = Stamp & Readonly<{
	kind: 'review';
	digest: string;
	decision: 'accept' | 'reject';
	signed: true;
}>;

export type EvidenceEntry = Submission | Review | (Stamp & Readonly<{ kind: 'withdraw' }>);

type Finding =
	| 'missing' | 'stale' | 'withdrawn' | 'expired' | 'pending-review'
	| 'rejected' | 'exception' | 'mismatch' | 'reviewed-match';

export type EvidenceAssessment = Readonly<{
	evidenceId: number | null;
	finding: Finding;
	changed: readonly (keyof EvidenceScope)[];
	productStatus: 'unverified';
	pilotEligible: false;
}>;

export interface EvidenceLedger {
	readonly entries: readonly EvidenceEntry[];
	readonly append: (entry: EvidenceEntry) => EvidenceLedger;
	readonly assess: (scope: EvidenceScope, asOf: string) => EvidenceAssessment;
}

const scopeKeys = [
	'scenario', 'role', 'locale', 'version', 'build', 'policyVersion', 'flagsDigest', 'digest', 'expected'
] as const;
const stampKeys = ['kind', 'evidenceId', 'actorId', 'day'];
const outcomes = ['allowed', 'denied', 'unavailable'];

function requireValid(valid: boolean): void {
	// Never echo rejected input, even in diagnostics.
	if (!valid) throw new Error('Invalid collaboration evidence');
}

function exactFields(value: object, keys: readonly string[]): boolean {
	return Reflect.ownKeys(value).length === keys.length &&
		keys.every((key) => Object.prototype.hasOwnProperty.call(value, key));
}

function validDay(day: string): boolean {
	if (typeof day !== 'string' || !/^\d{4}-\d{2}-\d{2}$/.test(day)) return false;
	const date = new SvelteDate(day);
	return Number.isFinite(date.getTime()) && date.toISOString().slice(0, 10) === day;
}

function validId(id: number): boolean {
	return Number.isSafeInteger(id) && id > 0;
}

function validDigest(value: string): boolean {
	return typeof value === 'string' && /^[a-f0-9]{64}$/.test(value);
}

// Store only bounded codes and digests, never free text, artifact URLs or attachments.
function snapshotScope(input: EvidenceScope): EvidenceScope {
	const scope = Object.freeze({ ...input });
	requireValid(exactFields(scope, scopeKeys) &&
		[scope.scenario, scope.role, scope.version, scope.build, scope.policyVersion].every(
			(code) => typeof code === 'string' && /^[a-zA-Z0-9][a-zA-Z0-9._-]{0,63}$/.test(code)
		) &&
		typeof scope.locale === 'string' && scope.locale.length <= 35 &&
		/^[a-z]{2,3}(-[a-zA-Z0-9]{2,8})*$/.test(scope.locale) &&
		validDigest(scope.flagsDigest) && validDigest(scope.digest) &&
		outcomes.includes(scope.expected));
	return scope;
}

function sameItem(a: EvidenceScope, b: EvidenceScope): boolean {
	return a.scenario === b.scenario && a.role === b.role && a.locale === b.locale;
}

function assess(
	entries: readonly EvidenceEntry[],
	scope: EvidenceScope,
	asOf: string
): EvidenceAssessment {
	requireValid(validDay(asOf));
	let submission: Submission | undefined;
	let review: Review | undefined;
	let withdrawn = false;
	// A replacement supersedes the previous result even if it later expires or is withdrawn.
	for (const entry of entries) {
		if (entry.day > asOf) break;
		if (entry.kind === 'submit') {
			if (!sameItem(entry.scope, scope)) continue;
			submission = entry;
			review = undefined;
			withdrawn = false;
		} else if (entry.evidenceId === submission?.evidenceId) {
			if (entry.kind === 'review') review = entry;
			else withdrawn = true;
		}
	}

	const recorded = submission?.scope;
	const changed = Object.freeze(recorded ? scopeKeys.filter((key) => recorded[key] !== scope[key]) : []);
	function result(finding: Finding): EvidenceAssessment {
		return Object.freeze({
			evidenceId: submission?.evidenceId ?? null,
			finding,
			changed,
			productStatus: 'unverified',
			pilotEligible: false
		});
	}
	if (!submission) return result('missing');
	if (withdrawn) return result('withdrawn');
	if (asOf >= submission.expiresOn) return result('expired');
	if (changed.length) return result('stale');
	if (!review) return result('pending-review');
	if (review.decision === 'reject') return result('rejected');
	if (submission.basis === 'exception') return result('exception');
	return result(submission.actual === scope.expected ? 'reviewed-match' : 'mismatch');
}

export function createEvidenceLedger(actors: {
	verifiers: readonly number[];
	reviewers: readonly number[];
}): EvidenceLedger {
	const verifiers = new SvelteSet(actors.verifiers);
	const reviewers = new SvelteSet(actors.reviewers);

	function ledger(entries: readonly EvidenceEntry[]): EvidenceLedger {
		function append(input: EvidenceEntry): EvidenceLedger {
			const entry = Object.freeze({ ...input });
			const { day, evidenceId, actorId } = entry;
			requireValid(validId(evidenceId) && validId(actorId) && validDay(day));
			requireValid(!entries.length || day >= entries[entries.length - 1].day);
			const history = entries.filter((item) => item.evidenceId === evidenceId);
			if (entry.kind === 'submit') {
				requireValid(exactFields(entry, [
					...stampKeys, 'scope', 'expiresOn', 'redacted', 'basis', 'actual'
				]));
				requireValid(verifiers.has(actorId) && !history.length && entry.redacted === true);
				requireValid(validDay(entry.expiresOn) && day < entry.expiresOn);
				requireValid(
					(entry.basis === 'synthetic-run' && outcomes.includes(entry.actual)) ||
					(entry.basis === 'exception' && entry.actual === 'not-observed')
				);
				const submission = Object.freeze({ ...entry, scope: snapshotScope(entry.scope) });
				return ledger(Object.freeze([...entries, submission]));
			}

			const original = history[0];
			if (original?.kind !== 'submit' || history.some((item) => item.kind === 'withdraw')) {
				throw new Error('No active submission');
			}
			if (entry.kind === 'review') {
				requireValid(exactFields(entry, [...stampKeys, 'digest', 'decision', 'signed']));
				requireValid(reviewers.has(actorId) && actorId !== original.actorId);
				requireValid(history.length === 1 && day < original.expiresOn);
				requireValid(entry.digest === original.scope.digest && entry.signed === true);
				requireValid(entry.decision === 'accept' || entry.decision === 'reject');
			} else {
				requireValid(entry.kind === 'withdraw' && exactFields(entry, stampKeys) &&
					actorId === original.actorId);
			}
			return ledger(Object.freeze([...entries, entry]));
		}

		return Object.freeze({
			entries,
			append,
			assess: (scope: EvidenceScope, asOf: string) => assess(entries, snapshotScope(scope), asOf)
		});
	}

	return ledger(Object.freeze([]));
}
