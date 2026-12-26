/** Stage-0 synthetic evidence comparison only. No rule or action is executed. */
export const erpCardT17 = Object.freeze({
	enabled: false,
	g0Status: 'no-go',
	liveVerification: 'pending'
} as const);

export interface T17Rule {
	readonly ruleId: string;
	readonly companyId: string;
	readonly revision: number;
	readonly sourceId: string;
	readonly sourceReceiptId: string;
	readonly enabled: boolean;
	/** Synthetic condition: creation at or above the threshold, or crossing it from below. */
	readonly threshold: number;
	readonly recursionLimit: number;
	readonly dependencyId: string;
	readonly dependencyRevision: number;
	readonly actionIds: readonly string[];
}

interface Stratum {
	readonly stratumId: string;
	readonly population: number;
	/** Frozen sample size. Zero leaves the entire stratum outside the grant. */
	readonly stopAfter: number;
	readonly rules: readonly T17Rule[];
}

export interface T17Grant {
	readonly role: 'rule-owner';
	readonly ownerId: string;
	readonly adminId: string;
	readonly reviewerId: string;
	readonly companyId: string;
	readonly t16ReceiptId: string;
	readonly revision: number;
	readonly expansionApproved: boolean;
	readonly expiresOn: string;
	readonly revoked: boolean;
	readonly strata: readonly Stratum[];
}

type Outcome = 'hit' | 'miss' | 'denied' | 'disabled' | 'recursion-limit'
	| 'late-failure' | 'dependency-invalidated';

export interface T17Observation {
	readonly receiptId: string;
	readonly trigger: 'create' | 'update';
	readonly before: number | null;
	readonly after: number;
	readonly access: 'allowed' | 'denied';
	readonly depth: number;
	readonly dependencyRevision: number;
	readonly failedActionId: string | null;
	readonly outcome: Outcome;
	readonly attempted: readonly string[];
	readonly effects: readonly string[];
}

const categories = ['covered', 'needs-primitive', 'needs-dedicated-action', 'suspected-code', 'unknown'] as const;
export type T17Category = (typeof categories)[number];

export interface T17Evidence {
	readonly ruleId: string;
	readonly companyId: string;
	readonly revision: number;
	readonly sourceReceiptId: string;
	readonly t16ReceiptId: string;
	readonly evidenceReceiptId: string;
	readonly observations: readonly T17Observation[];
	readonly decision: {
		readonly role: 'original-team';
		readonly reviewerId: string;
		readonly evidenceReceiptId: string;
		readonly receiptId: string;
		readonly category: T17Category;
	};
}

export interface T17Review {
	readonly role: 'rule-admin';
	readonly actorId: string;
	readonly companyId: string;
	readonly asOf: string;
	readonly planRevision: number;
	readonly grant: T17Grant;
	readonly evidence: readonly T17Evidence[];
}

interface Comparison {
	readonly stratumId: string;
	readonly rule: T17Rule;
	readonly observations: readonly T17Observation[];
	readonly decision: T17Evidence['decision'];
}

interface Gap {
	readonly stratumId: string;
	readonly unsampled: number;
}

type BlockReason = 'grant' | 'scope' | 'evidence' | 'decision';

export type T17Result = typeof erpCardT17 & (
	| { readonly status: 'blocked'; readonly reason: BlockReason }
	| {
		readonly status: 'compared';
		readonly t16ReceiptId: string;
		readonly planRevision: number;
		readonly byCategory: Readonly<Record<T17Category, readonly Comparison[]>>;
		readonly gaps: readonly Gap[];
	}
);

function validId(value: string): boolean {
	return typeof value === 'string' && /^[A-Za-z0-9][A-Za-z0-9_-]{0,63}$/.test(value);
}

function claim(ids: Set<string>, id: string): boolean {
	if (!validId(id) || ids.has(id)) return false;
	ids.add(id);
	return true;
}

function positive(value: number): boolean {
	return Number.isSafeInteger(value) && value > 0;
}

// Keep the declared readonly element type through runtime container checks.
function isList(value: unknown): boolean {
	return Array.isArray(value);
}

function validDay(day: string): boolean {
	if (typeof day !== 'string' || !/^\d{4}-\d{2}-\d{2}$/.test(day)) return false;
	const date = new Date(day);
	return Number.isFinite(date.getTime()) && date.toISOString().slice(0, 10) === day;
}

function authorized(review: T17Review): boolean {
	const grant = review?.grant;
	return review?.role === 'rule-admin' && grant?.role === 'rule-owner' &&
		validId(review.actorId) && review.actorId === grant.adminId && validId(grant.ownerId) &&
		grant.ownerId !== grant.adminId && validId(grant.reviewerId) && grant.reviewerId !== grant.adminId &&
		validId(review.companyId) && review.companyId === grant.companyId &&
		positive(review.planRevision) && review.planRevision === grant.revision &&
		grant.expansionApproved === true && grant.revoked === false && validId(grant.t16ReceiptId) &&
		validDay(review.asOf) && validDay(grant.expiresOn) && review.asOf < grant.expiresOn;
}

function validRule(rule: T17Rule, companyId: string): boolean {
	if (!rule || rule.companyId !== companyId || !validId(rule.ruleId) ||
		!positive(rule.revision) || typeof rule.enabled !== 'boolean' ||
		!Number.isFinite(rule.threshold) || !positive(rule.recursionLimit) ||
		rule.recursionLimit >= Number.MAX_SAFE_INTEGER || !validId(rule.dependencyId) ||
		!positive(rule.dependencyRevision) || !isList(rule.actionIds) ||
		rule.actionIds.length < 2) return false;
	const actions = new Set<string>();
	for (const id of rule.actionIds) if (!claim(actions, id)) return false;
	return true;
}

function sameOrder(actual: readonly string[], expected: readonly string[]): boolean {
	return Array.isArray(actual) && actual.length === expected.length &&
		expected.every((id, index) => actual[index] === id);
}

// Isolate one cause per observation. A stale dependency is admissible only as
// explicit invalidation evidence, never as a match against the current rule.
function expectedOutcome(rule: T17Rule, row: T17Observation): Outcome | null {
	if (row.trigger === 'create' ? row.before !== null :
		row.trigger !== 'update' || !Number.isFinite(row.before)) return null;
	if (!Number.isFinite(row.after) || !Number.isSafeInteger(row.depth) || row.depth < 0 ||
		!positive(row.dependencyRevision) || (row.access !== 'allowed' && row.access !== 'denied')) return null;

	const matches = (row.before === null || row.before < rule.threshold) && row.after >= rule.threshold;
	const overLimit = row.depth > rule.recursionLimit;
	const invalidated = row.dependencyRevision !== rule.dependencyRevision;
	const failed = row.failedActionId !== null;
	const faults = [overLimit, invalidated, failed].filter(Boolean).length;
	if (faults > 1) return null;
	if (faults === 1) {
		if (!matches || !rule.enabled || row.access !== 'allowed') return null;
		if (overLimit) return row.depth === rule.recursionLimit + 1 ? 'recursion-limit' : null;
		if (invalidated) return 'dependency-invalidated';
		return row.failedActionId === rule.actionIds.at(-1) ? 'late-failure' : null;
	}
	if (row.access === 'denied') return 'denied';
	if (!matches) return 'miss';
	return rule.enabled ? 'hit' : 'disabled';
}

function compareObservations(rule: T17Rule, rows: readonly T17Observation[], receipts: Set<string>):
	readonly T17Observation[] | null {
	const required = new Set<string>(['create', 'update', 'miss', 'denied']);
	if (rule.enabled) {
		required.add('recursion-limit');
		required.add('late-failure');
		required.add('dependency-invalidated');
	}
	if (!isList(rows) || rows.length !== required.size) return null;
	const observations: T17Observation[] = [];
	for (const row of rows) {
		if (!row || !claim(receipts, row.receiptId)) return null;
		const outcome = expectedOutcome(rule, row);
		if (!outcome || row.outcome !== outcome) return null;
		const baseline = outcome === 'hit' || outcome === 'disabled';
		if (!required.delete(baseline ? row.trigger : outcome)) return null;
		// Pair the last permitted update with the first forbidden depth.
		if (outcome === 'hit' && row.trigger === 'update' && row.depth !== rule.recursionLimit) return null;
		const attempted = outcome === 'hit' || outcome === 'late-failure' ? rule.actionIds : [];
		const effects = outcome === 'hit' ? rule.actionIds : [];
		if (!sameOrder(row.attempted, attempted) || !sameOrder(row.effects, effects)) return null;
		const { receiptId, trigger, before, after, access, depth, dependencyRevision, failedActionId } = row;
		observations.push(Object.freeze({
			receiptId, trigger, before, after, access, depth, dependencyRevision, failedActionId, outcome,
			attempted: Object.freeze([...attempted]), effects: Object.freeze([...effects])
		}));
	}
	return Object.freeze(observations);
}

/** All-or-nothing comparison. An invalid later sample discards all earlier findings. */
export function compareT17Rules(review: T17Review): T17Result {
	const blocked = (reason: BlockReason) =>
		Object.freeze({ ...erpCardT17, status: 'blocked', reason } as const);
	if (!authorized(review)) return blocked('grant');
	const { grant, evidence, companyId, planRevision } = review;
	const { strata, t16ReceiptId } = grant;
	if (!isList(strata) || !isList(evidence) || !evidence.length) return blocked('scope');

	const pending = new Map<string, T17Evidence>();
	for (const item of evidence) {
		if (!item || !validId(item.ruleId) || pending.has(item.ruleId)) return blocked('evidence');
		pending.set(item.ruleId, item);
	}
	const receipts = new Set([t16ReceiptId]);
	const sources = new Set<string>();
	const stratumIds = new Set<string>();
	const gaps: Gap[] = [];
	const groups: Record<T17Category, Comparison[]> = {
		covered: [], 'needs-primitive': [], 'needs-dedicated-action': [], 'suspected-code': [], unknown: []
	};
	for (const stratum of strata) {
		if (!stratum || !claim(stratumIds, stratum.stratumId) || !positive(stratum.population) ||
			!isList(stratum.rules) || stratum.stopAfter !== stratum.rules.length ||
			stratum.stopAfter > stratum.population) return blocked('scope');
		const { stratumId, population, stopAfter } = stratum;
		if (population > stopAfter) gaps.push(Object.freeze({ stratumId, unsampled: population - stopAfter }));
		for (const rule of stratum.rules) {
			if (!validRule(rule, companyId) || !claim(sources, rule.sourceId) ||
				!claim(receipts, rule.sourceReceiptId)) return blocked('scope');
			const { ruleId, revision, sourceId, sourceReceiptId, enabled, threshold, recursionLimit,
				dependencyId, dependencyRevision, actionIds } = rule;
			const item = pending.get(ruleId);
			if (!item || item.companyId !== companyId || item.revision !== revision ||
				item.sourceReceiptId !== sourceReceiptId || item.t16ReceiptId !== t16ReceiptId ||
				!claim(receipts, item.evidenceReceiptId)) return blocked('evidence');
			pending.delete(ruleId);
			const observations = compareObservations(rule, item.observations, receipts);
			if (!observations) return blocked('evidence');

			const decision = item.decision;
			if (decision?.role !== 'original-team' || decision.reviewerId !== grant.reviewerId ||
				decision.evidenceReceiptId !== item.evidenceReceiptId ||
				!claim(receipts, decision.receiptId) || !categories.includes(decision.category) ||
				(!enabled && decision.category !== 'unknown')) return blocked('decision');
			const { role, reviewerId, evidenceReceiptId, receiptId, category } = decision;
			groups[category].push(Object.freeze({
				stratumId, observations,
				rule: Object.freeze({
					ruleId, companyId, revision, sourceId, sourceReceiptId, enabled, threshold,
					recursionLimit, dependencyId, dependencyRevision, actionIds: Object.freeze([...actionIds])
				}),
				decision: Object.freeze({ role, reviewerId, evidenceReceiptId, receiptId, category })
			}));
		}
	}
	if (pending.size) return blocked('scope');
	for (const category of categories) Object.freeze(groups[category]);
	return Object.freeze({
		...erpCardT17, status: 'compared', t16ReceiptId, planRevision,
		byCategory: Object.freeze(groups), gaps: Object.freeze(gaps)
	} as const);
}
