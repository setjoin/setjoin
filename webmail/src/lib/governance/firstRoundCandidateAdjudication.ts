import { SvelteDate, SvelteMap, SvelteSet } from 'svelte/reactivity';

/** J01 Stage 0. Supplied records and owner attestations are synthetic. */
export const FIRST_ROUND_SIZE = 68;

type Verdict = 'duplicate' | 'new' | 'out-of-scope';
type Disposition = 'merge' | 'propose-new' | 'retain-as-evidence' | 'needs-decision';

interface CandidateFacts {
	readonly originalId: string;
	readonly app: string;
	readonly requirement: string;
	readonly sourceUrl: string;
	readonly sourceDate: string;
	readonly version: string;
	readonly applicability: string;
	readonly evidenceUrl: string;
	readonly basis: 'document' | 'synthetic-comparison' | 'installation' | 'screenshot' | 'simulation' | null;
	readonly expected: string;
	readonly actual: string;
	readonly difference: string;
	readonly deviceCheck: 'required' | 'not-required';
	/** Smallest reproducible fixture for the named app. */
	readonly minimumSample: string | null;
	readonly classicLifecycle: 'conflict' | 'unrelated';
	/** Existing baseline only. Disputed claims belong in the recorded difference. */
	readonly currentRetirementDate: string | null;
	/** Existing requirement ID, or an explicit null after checking for overlap. */
	readonly duplicateOf: string | null;
}

/** The host supplies this extract separately from proposals and owner snapshots. */
export interface FirstRoundOriginal extends CandidateFacts {
	readonly proposedVerdict?: never;
}

export interface FirstRoundCandidate extends CandidateFacts {
	readonly proposedVerdict: Verdict | null;
}

export interface FirstRoundReview {
	readonly candidate: FirstRoundCandidate;
	readonly ownerSignOff: Readonly<{
		ownerId: string;
		signedOn: string;
		/** The complete snapshot the owner reviewed, including the proposed verdict. */
		reviewed: FirstRoundCandidate;
	}> | null;
}

type Blocker =
	| 'invalid-roster' | 'unexpected-id' | 'original-mismatch'
	| 'invalid-id' | 'repeated-id' | 'missing-scope' | 'invalid-source'
	| 'insufficient-evidence' | 'missing-outcome' | 'missing-device-sample' | 'device-check-pending'
	| 'classic-lifecycle-conflict' | 'unknown-lifecycle' | 'missing-verdict'
	| 'invalid-duplicate' | 'owner-sign-off-required' | 'review-changed';

function present(value: string | null): value is string {
	return typeof value === 'string' && value.trim().length > 0;
}

function validId(id: string | null): id is string {
	return present(id) && id === id.trim();
}

function validOriginalId(id: string | null): id is string {
	return validId(id) && /^[a-zA-Z0-9_.:-]{1,128}$/.test(id) && /[a-zA-Z0-9]/.test(id);
}

function indexOriginals(originals: readonly FirstRoundOriginal[]) {
	if (!Array.isArray(originals) || originals.length !== FIRST_ROUND_SIZE) return null;
	const index = new SvelteMap<string, FirstRoundOriginal>();
	for (const original of originals) {
		if (!validOriginalId(original?.originalId) || index.has(original.originalId)) return null;
		if ('proposedVerdict' in original) return null;
		if (original.currentRetirementDate !== null && !validDay(original.currentRetirementDate)) return null;
		index.set(original.originalId, original);
	}
	return index;
}

const originalFields: readonly (keyof CandidateFacts)[] = [
	'originalId', 'app', 'requirement', 'sourceUrl', 'sourceDate', 'version', 'applicability',
	'evidenceUrl', 'basis', 'expected', 'actual', 'difference', 'deviceCheck', 'minimumSample',
	'classicLifecycle', 'currentRetirementDate', 'duplicateOf'
];

function validDay(day: string): boolean {
	if (!present(day) || !/^\d{4}-\d{2}-\d{2}$/.test(day) || day.startsWith('0000')) return false;
	const date = new SvelteDate(day);
	return Number.isFinite(date.getTime()) && date.toISOString().slice(0, 10) === day;
}

function validLink(link: string): boolean {
	if (!present(link) || !/^https:\/\/[^/]/i.test(link) || /\s/.test(link) || link.includes('\\')) return false;
	try {
		const url = new URL(link);
		return !url.username && !url.password;
	} catch {
		return false;
	}
}

// All fields are scalar. Recheck the full proposal so approvals cannot follow edits.
function sameSnapshot<T extends FirstRoundCandidate>(current: T, reviewed: T): boolean {
	if (!reviewed || Object.keys(current).length !== Object.keys(reviewed).length) return false;
	for (const key in current) {
		if (current[key] !== reviewed[key]) return false;
	}
	return true;
}

function disposition(verdict: Verdict | null): Disposition {
	switch (verdict) {
		case 'duplicate': return 'merge';
		case 'new': return 'propose-new';
		case 'out-of-scope': return 'retain-as-evidence';
		default: return 'needs-decision';
	}
}

function reviewCandidate(
	{ candidate, ownerSignOff }: FirstRoundReview,
	repeated: boolean,
	asOf: string,
	roster: ReadonlyMap<string, FirstRoundOriginal> | null | undefined
) {
	const blockers: Blocker[] = [];
	const { originalId, app, requirement, version, applicability, sourceDate, proposedVerdict, duplicateOf } = candidate;
	const original = roster?.get(originalId);
	if (roster === null) blockers.push('invalid-roster');
	else if (roster && !original) blockers.push('unexpected-id');
	else if (original && originalFields.some(key => original[key] === undefined || original[key] !== candidate[key])) {
		blockers.push('original-mismatch');
	}
	if (!validOriginalId(originalId)) blockers.push('invalid-id');
	if (repeated) blockers.push('repeated-id');
	if (!validId(app) || ![requirement, version, applicability].every(present)) blockers.push('missing-scope');
	const sourceUrl = validLink(candidate.sourceUrl) ? candidate.sourceUrl : null;
	const evidenceUrl = validLink(candidate.evidenceUrl) ? candidate.evidenceUrl : null;
	if (!sourceUrl || !validDay(sourceDate) || !validDay(asOf) || sourceDate > asOf) {
		blockers.push('invalid-source');
	}
	if (!evidenceUrl || (candidate.basis !== 'document' && candidate.basis !== 'synthetic-comparison')) {
		blockers.push('insufficient-evidence');
	}
	if (![candidate.expected, candidate.actual, candidate.difference].every(present)) {
		blockers.push('missing-outcome');
	}
	if (candidate.deviceCheck !== 'not-required') {
		if (!present(app) || !present(candidate.minimumSample)) blockers.push('missing-device-sample');
		blockers.push('device-check-pending');
	}
	if (candidate.classicLifecycle === 'conflict') blockers.push('classic-lifecycle-conflict');
	else if (candidate.classicLifecycle !== 'unrelated') blockers.push('unknown-lifecycle');

	if (disposition(proposedVerdict) === 'needs-decision') blockers.push('missing-verdict');
	if (proposedVerdict === 'duplicate'
		? !validOriginalId(duplicateOf) || duplicateOf === originalId
		: duplicateOf !== null) {
		blockers.push('invalid-duplicate');
	}

	let ownerId = ownerSignOff?.ownerId ?? null;
	let signedOn = ownerSignOff?.signedOn ?? null;
	if (!ownerSignOff || !validId(ownerId) || !signedOn || !validDay(signedOn) ||
		signedOn < sourceDate || signedOn > asOf) {
		blockers.push('owner-sign-off-required');
		ownerId = null;
		signedOn = null;
	} else if (!sameSnapshot(candidate, ownerSignOff.reviewed)) {
		blockers.push('review-changed');
	}

	const verdict = blockers.length === 0 ? proposedVerdict : null;
	return Object.freeze({
		candidate: Object.freeze({ ...candidate, sourceUrl, evidenceUrl }),
		ownerId,
		signedOn,
		verdict,
		disposition: disposition(verdict),
		blockers: Object.freeze(blockers),
		retirementDate: roster === undefined ? candidate.currentRetirementDate : original?.currentRetirementDate ?? null,
		adopted: false,
		canAssignImplementation: false
	});
}

/** Without an independent extract, individual proposals remain drafts and cannot complete the review. */
export function adjudicateFirstRound(
	reviews: readonly FirstRoundReview[],
	asOf: string,
	originals?: readonly FirstRoundOriginal[]
) {
	const roster = originals === undefined ? undefined : indexOriginals(originals);
	const submissions = reviews.filter(review => review?.candidate != null);
	const counts = new SvelteMap<string, number>();
	for (const { candidate: { originalId } } of submissions) {
		if (validOriginalId(originalId)) counts.set(originalId, (counts.get(originalId) ?? 0) + 1);
	}
	const missingOriginalIds = roster ? Object.freeze([...roster.keys()].filter(id => !counts.has(id))) : null;
	const rows = submissions.map((review) => {
		const id = review.candidate.originalId;
		return reviewCandidate(review, (counts.get(id) ?? 0) > 1, asOf, roster);
	});
	const apps = new SvelteSet(rows.map(({ candidate }) => candidate.app));
	const byApp = Array.from(apps, (app) => {
		const candidates = rows.filter((row) => row.candidate.app === app);
		const pending = candidates.filter((row) => row.verdict === null).length;
		return Object.freeze({ app, candidates: Object.freeze(candidates), pending });
	});
	const reviewed = rows.filter((row) => row.verdict !== null).length;
	const matched = missingOriginalIds?.length === 0 && reviews.length === FIRST_ROUND_SIZE &&
		rows.every(row => !row.blockers.includes('original-mismatch'));
	return Object.freeze({
		expected: FIRST_ROUND_SIZE,
		rosterStatus: roster === undefined ? 'not-provided' : roster === null ? 'invalid' : matched ? 'matched' : 'mismatch',
		missingOriginalIds,
		missing: missingOriginalIds?.length ?? Math.max(0, FIRST_ROUND_SIZE - counts.size),
		reviewed,
		complete: matched && reviewed === FIRST_ROUND_SIZE,
		byApp: Object.freeze(byApp),
		comparison: 'untested',
		rolloutEnabled: false
	});
}
