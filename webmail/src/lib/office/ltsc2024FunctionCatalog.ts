import { SvelteMap, SvelteSet } from 'svelte/reactivity';

// C10 (#995). Reconcile redacted records only. The caller supplies snapshot digests.
export const excelFunctionIndexes = Object.freeze({
	alphabetical: 'https://support.microsoft.com/en-us/excel/excel-functions-alphabetical',
	byCategory: 'https://support.microsoft.com/en-us/excel/excel-functions-by-category'
});

type Exclusion = 'm365-only' | 'preview';
const kinds = ['built-in', 'legacy-alias', 'dot-method', 'proprietary-service', 'm365-only', 'preview'] as const;
type FunctionKind = (typeof kinds)[number] | 'unknown';
type Listing = Readonly<{ name: string; category?: string; restriction?: Exclusion }>;
type IndexSnapshot = Readonly<{ sha256: string; entries: readonly Listing[] }>;
type Sample = Readonly<{ sampleId: string; sampleSha256: string; stepsSha256: string }>;
type Copy = Sample & Readonly<{ copyId: string; build: string }>;

export interface FunctionCatalogBinding {
	readonly edition: 'LTSC 2024' | 'Microsoft 365';
	readonly platform: string;
	readonly referenceBuild: string;
	readonly candidateBuild: string;
	readonly language: string;
	readonly region: string;
	readonly role: string;
	readonly configurationId: string;
	readonly environmentId: string;
	readonly authorizationId: string;
	readonly reviewerId: string;
	readonly alphabeticalSha256: string;
	readonly byCategorySha256: string;
	readonly baselineSha256: string;
}

export interface ApprovedFunction {
	readonly name: string;
	readonly category: string;
	readonly kind: FunctionKind;
	readonly aliasOf?: string;
	readonly versionSource: string;
	readonly sample?: Sample;
}

const operations = ['input', 'wizard', 'reopen'] as const;
type Operation = (typeof operations)[number];
type Result = Readonly<{ available: boolean; value: string }>;

export interface FunctionObservation {
	readonly steps: string;
	readonly reference: Result;
	readonly actual: Result;
	readonly conclusion: 'match' | 'intentional' | 'failed' | 'pending';
	readonly difference?: string;
	readonly approvedDecisionId?: string;
}

export interface FunctionReview {
	readonly name: string;
	readonly binding: FunctionCatalogBinding;
	readonly evidenceId: string;
	readonly basis: 'isolated-original' | 'simulation';
	readonly syntheticInput: boolean;
	readonly redacted: boolean;
	readonly reference: Copy;
	readonly candidate: Copy;
	readonly indexResolution?: string;
	readonly observations: Readonly<Partial<Record<Operation, FunctionObservation>>>;
}

export interface FunctionCatalogInput {
	readonly alphabetical?: IndexSnapshot;
	readonly byCategory?: IndexSnapshot;
	readonly approval?: Readonly<{
		binding: FunctionCatalogBinding;
		entries: readonly ApprovedFunction[];
	}>;
	/** Explicit assignments by uppercase spelling, including newly discovered names. */
	readonly workPackages?: Readonly<Record<string, string>>;
	readonly reviews?: readonly FunctionReview[];
}

type Gap = 'unapproved-baseline' | 'unbound-indexes' | 'invalid-name' | 'duplicate-name'
	| 'unclassified' | 'missing-work-package' | 'invalid-alias' | 'conflicting-restriction'
	| 'missing-sample' | 'missing-review' | 'unbound-review' | 'invalid-copies'
	| 'unresolved-index' | 'incomplete-check' | 'unexplained-difference' | 'failed-check';

function present(value: unknown): value is string {
	return typeof value === 'string' && value.length > 0 && value === value.trim() && !/\p{Cc}/u.test(value);
}

function digest(value: unknown): boolean {
	return present(value) && /^[a-f0-9]{64}$/.test(value);
}

const bindingFields = [
	'edition', 'platform', 'referenceBuild', 'candidateBuild', 'language', 'region', 'role',
	'configurationId', 'environmentId', 'authorizationId', 'reviewerId',
	'alphabeticalSha256', 'byCategorySha256', 'baselineSha256'
] as const;

function approvedBinding(input: FunctionCatalogInput): FunctionCatalogBinding | null {
	const b = input.approval?.binding;
	if (!b || b.edition !== 'LTSC 2024' || b.platform !== 'Windows' ||
		!/^\d+(?:\.\d+){1,3}$/.test(b.referenceBuild) || !bindingFields.every(key => present(b[key])) ||
		![b.alphabeticalSha256, b.byCategorySha256, b.baselineSha256].every(digest)) return null;
	return Object.freeze({
		edition: b.edition, platform: b.platform, referenceBuild: b.referenceBuild, candidateBuild: b.candidateBuild,
		language: b.language, region: b.region, role: b.role, configurationId: b.configurationId,
		environmentId: b.environmentId, authorizationId: b.authorizationId, reviewerId: b.reviewerId,
		alphabeticalSha256: b.alphabeticalSha256, byCategorySha256: b.byCategorySha256,
		baselineSha256: b.baselineSha256
	});
}

// Preserve dots and compatibility spellings. Never merge an alias with its target.
function group<T extends Readonly<{ name: string }>>(entries: readonly T[] = []) {
	const groups = new SvelteMap<string, T[]>();
	for (const entry of entries) {
		const key = entry.name.trim().toUpperCase();
		const rows = groups.get(key);
		if (rows) rows.push(entry);
		else groups.set(key, [entry]);
	}
	return groups;
}

function sampleSnapshot(sample?: Sample): Sample | null {
	if (!sample || !present(sample.sampleId) || !digest(sample.sampleSha256) || !digest(sample.stepsSha256)) {
		return null;
	}
	const { sampleId, sampleSha256, stepsSha256 } = sample;
	return Object.freeze({ sampleId, sampleSha256, stepsSha256 });
}

function matches(copy: Copy, sample: Sample, build: string): boolean {
	return !!copy && present(copy.copyId) && copy.build === build && copy.sampleId === sample.sampleId &&
		copy.sampleSha256 === sample.sampleSha256 && copy.stepsSha256 === sample.stepsSha256;
}

function reviewGap(binding: FunctionCatalogBinding | null, review: FunctionReview, sample: Sample): Gap | null {
	if (!binding || !review.binding || !bindingFields.every(key => binding[key] === review.binding[key]) ||
		!present(review.evidenceId) || review.basis !== 'isolated-original' ||
		review.syntheticInput !== true || review.redacted !== true) return 'unbound-review';
	if (!matches(review.reference, sample, binding.referenceBuild) ||
		!matches(review.candidate, sample, binding.candidateBuild) ||
		review.reference.copyId === review.candidate.copyId) return 'invalid-copies';
	return null;
}

function result(value?: Result): Result | null {
	return typeof value?.available === 'boolean' && present(value.value)
		? Object.freeze({ available: value.available, value: value.value }) : null;
}

function compare(operation: Operation, item?: FunctionObservation) {
	const reference = result(item?.reference);
	const actual = result(item?.actual);
	const steps = present(item?.steps) ? item.steps : null;
	const difference = present(item?.difference) ? item.difference : null;
	const approvedDecisionId = present(item?.approvedDecisionId) ? item.approvedDecisionId : null;
	let finding: 'matched' | 'approved-difference' | 'failed' | 'unexplained' | 'pending' = 'pending';
	if (reference && actual && steps && item) {
		const equal = reference.available === actual.available && reference.value === actual.value;
		if (item.conclusion === 'failed') finding = 'failed';
		else if (item.conclusion === 'match' && equal && item.difference === undefined) finding = 'matched';
		else if (item.conclusion === 'intentional' && !equal && difference && approvedDecisionId) {
			finding = 'approved-difference';
		} else if (!equal || difference || item.conclusion === 'intentional') finding = 'unexplained';
	}
	return Object.freeze({ operation, steps, reference, actual, difference, approvedDecisionId, finding });
}

/** A version lock describes one supplied record. It cannot certify an Office installation. */
export function reconcileLtsc2024FunctionCatalog(input: FunctionCatalogInput) {
	const binding = approvedBinding(input);
	const alphabetical = group(input.alphabetical?.entries);
	const byCategory = group(input.byCategory?.entries);
	const baseline = group(input.approval?.entries);
	const reviews = group(input.reviews);
	const names = new SvelteSet([...alphabetical.keys(), ...byCategory.keys(), ...baseline.keys(), ...reviews.keys()]);
	const common: Gap[] = [];
	if (!binding || !baseline.size) common.push('unapproved-baseline');
	if (!alphabetical.size || !byCategory.size || !binding ||
		input.alphabetical?.sha256 !== binding.alphabeticalSha256 ||
		input.byCategory?.sha256 !== binding.byCategorySha256) common.push('unbound-indexes');

	function restriction(name: string) {
		return alphabetical.get(name)?.find(item => item.restriction)?.restriction ??
			byCategory.get(name)?.find(item => item.restriction)?.restriction;
	}

	function reconcile(name: string) {
		const gaps = [...common];
		const a = alphabetical.get(name) ?? [];
		const c = byCategory.get(name) ?? [];
		const entries = baseline.get(name) ?? [];
		const evidence = reviews.get(name) ?? [];
		const entry = entries.length === 1 ? entries[0] : undefined;
		const kind = kinds.find(value => value === entry?.kind) ?? 'unknown';
		const sample = sampleSnapshot(entry?.sample);
		const aliasOf = entry?.aliasOf?.trim().toUpperCase() ?? null;
		const workPackage = input.workPackages?.[name];
		if (![...a, ...c, ...entries, ...evidence].every(item => present(item.name))) gaps.push('invalid-name');
		if ([a, c, entries, evidence].some(group => group.length > 1)) gaps.push('duplicate-name');
		if (!present(workPackage)) gaps.push('missing-work-package');
		if (!entry || kind === 'unknown' || !present(entry.category) || !present(entry.versionSource)) {
			gaps.push('unclassified');
		}
		if (kind === 'legacy-alias') {
			const targets = aliasOf ? baseline.get(aliasOf) : undefined;
			if (!aliasOf || !present(entry?.aliasOf) || aliasOf === name || targets?.length !== 1 ||
				!present(targets[0].name) || targets[0].kind !== 'built-in' || restriction(aliasOf)) gaps.push('invalid-alias');
		} else if (aliasOf !== null) gaps.push('invalid-alias');

		const excludedBy = restriction(name) ?? (kind === 'm365-only' || kind === 'preview' ? kind : null);
		if ([...a, ...c].some(item => item.restriction && item.restriction !== kind)) {
			gaps.push('conflicting-restriction');
		}
		const indexDifference = !a.length || !c.length || !present(c[0]?.category) ||
			c[0].category !== entry?.category || (a[0].category !== undefined && a[0].category !== c[0].category);
		let review: FunctionReview | undefined;
		if (!excludedBy) {
			if (!sample) gaps.push('missing-sample');
			else if (evidence.length === 0) gaps.push('missing-review');
			else if (evidence.length === 1 && common.length === 0) {
				const gap = reviewGap(binding, evidence[0], sample);
				if (gap) gaps.push(gap);
				else review = evidence[0];
			}
		}
		const indexResolution = present(review?.indexResolution) ? review.indexResolution : null;
		if (indexDifference && !indexResolution) gaps.push('unresolved-index');
		const checks = operations.map(operation => compare(operation, review?.observations?.[operation]));
		if (review) {
			if (checks.some(check => check.finding === 'pending')) gaps.push('incomplete-check');
			if (checks.some(check => check.finding === 'unexplained')) gaps.push('unexplained-difference');
			if (checks.some(check => check.finding === 'failed')) gaps.push('failed-check');
		}
		const status = excludedBy ? 'excluded' : gaps.length ? 'pending' : 'version-locked';
		return Object.freeze({
			name, kind, aliasOf, excludedBy, status,
			category: entry?.category ?? null, versionSource: entry?.versionSource ?? null,
			workPackage: present(workPackage) ? workPackage : null,
			alphabetical: a.length > 0, byCategory: c.length > 0,
			alphabeticalCategory: a[0]?.category ?? null, indexedCategory: c[0]?.category ?? null,
			indexDifference, indexResolution,
			sample,
			evidenceId: review?.evidenceId ?? null, referenceCopyId: review?.reference.copyId ?? null,
			candidateCopyId: review?.candidate.copyId ?? null,
			checks: Object.freeze(checks), gaps: Object.freeze(gaps)
		} as const);
	}

	return Object.freeze({
		enabled: false, signOff: 'pending', binding,
		gaps: Object.freeze(common), rows: Object.freeze([...names].sort().map(reconcile))
	} as const);
}
