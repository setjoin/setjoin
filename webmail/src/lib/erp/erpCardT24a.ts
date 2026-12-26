/** Stage-0 pure synthetic ERP boundary. A match grants no execution authority. */
export const erpCardT24a = Object.freeze({
	enabled: false,
	g0Status: 'no-go',
	liveVerification: 'pending',
	expectedInScope: 638,
	expectedExcluded: 36
} as const);

export interface T24aBase {
	readonly companyId: string;
	readonly sourceCommit: string;
	readonly hostBuild: string;
	readonly installation: 'installed';
	readonly evidenceScopeId: string;
	readonly revision: number;
	readonly frozenOn: string;
	readonly executedOn: string;
}

type Kind = 'menu-action' | 'operation' | 'private-hook' | 'indirect';

interface Contribution {
	readonly contributorAddon: string;
	readonly anchor: string;
}

/** A null signal reserves this exact anchor for a documented supplement. */
export interface T24aDefinition extends Contribution {
	readonly kind: Kind;
	readonly signal: string | null;
}

export type T24aFinding = Contribution & (
	| { readonly signal: string; readonly supplement: null }
	| { readonly signal: null; readonly supplement: Readonly<{ kind: Kind; receiptId: string }> }
);

export interface T24aSource<T> {
	readonly sourceKey: string;
	readonly ownerAddon: string;
	readonly anchor: string;
	readonly disposition: 'in-scope' | 'excluded';
	readonly exclusionBasis: string | null;
	readonly behaviors: readonly T[];
}

export interface T24aInput {
	readonly actor: Readonly<{ id: string; companyId: string; role: 'capability-curator' }>;
	readonly base: T24aBase;
	readonly grant: Readonly<{
		actorId: string;
		approvedBy: 'original-plan-owner';
		decision: 'approved';
		validFrom: string;
		expiresOn: string;
		revoked: boolean;
		t23ReceiptId: string;
		g1GoReceiptId: string;
		g2ScopeReceiptId: string;
		base: T24aBase;
		rules: readonly Readonly<{ signal: string; kind: Kind }>[];
		sources: readonly T24aSource<T24aDefinition>[];
	}> | null;
	readonly inventory: readonly T24aSource<T24aFinding>[];
}

interface Trace extends T24aDefinition {
	readonly behaviorKey: string;
	readonly supplementReceiptId: string | null;
}

type Row = T24aSource<Trace>;

function id(value: unknown): value is string {
	return typeof value === 'string' && /^[a-zA-Z0-9_][a-zA-Z0-9_.-]{0,127}$/.test(value);
}

function day(value: string): boolean {
	if (typeof value !== 'string' || !/^\d{4}-\d{2}-\d{2}$/.test(value) || value.startsWith('0000')) {
		return false;
	}
	const date = new Date(value);
	return Number.isFinite(date.getTime()) && date.toISOString().slice(0, 10) === value;
}

function kind(value: unknown): value is Kind {
	return value === 'menu-action' || value === 'operation' ||
		value === 'private-hook' || value === 'indirect';
}

function matchesBase(base: T24aBase, approved: T24aBase): boolean {
	return !!base && !!approved && id(base.companyId) && id(base.sourceCommit) &&
		id(base.hostBuild) && id(base.evidenceScopeId) && base.installation === 'installed' &&
		Number.isSafeInteger(base.revision) && base.revision > 0 &&
		day(base.frozenOn) && day(base.executedOn) && base.frozenOn <= base.executedOn &&
		base.companyId === approved.companyId && base.sourceCommit === approved.sourceCommit &&
		base.hostBuild === approved.hostBuild && base.installation === approved.installation &&
		base.evidenceScopeId === approved.evidenceScopeId && base.revision === approved.revision &&
		base.frozenOn === approved.frozenOn && base.executedOn === approved.executedOn;
}

function authorized(input: T24aInput, grant: NonNullable<T24aInput['grant']>): boolean {
	const { actor, base } = input;
	return matchesBase(base, grant.base) && id(actor?.id) && actor.id === grant.actorId &&
		actor.companyId === base.companyId && actor.role === 'capability-curator' &&
		grant.approvedBy === 'original-plan-owner' && grant.decision === 'approved' &&
		grant.revoked === false && day(grant.validFrom) && day(grant.expiresOn) &&
		grant.validFrom <= base.executedOn && base.executedOn < grant.expiresOn;
}

// Keep the declared readonly element type through runtime array checks.
function list(value: unknown): boolean {
	return Array.isArray(value);
}

function indexSources<T extends Contribution>(
	sources: readonly T24aSource<T>[],
	side: 'scope' | 'inventory',
	differences: string[],
	resolve: (item: T) => Readonly<{ kind: Kind; signal: string | null; receipt: string | null }> | null
): ReadonlyMap<string, Row> {
	const rows = new Map<string, Row>();
	const locations = new Set<string>();
	if (!list(sources)) {
		differences.push(`${side}:missing-sources`);
		return rows;
	}
	let inScope = 0;
	let excluded = 0;
	for (const source of sources) {
		if (!id(source?.sourceKey) || !id(source.ownerAddon) || !id(source.anchor)) {
			differences.push(`${side}:invalid-source`);
			continue;
		}
		const { sourceKey, ownerAddon, anchor, disposition, exclusionBasis } = source;
		const location = `${ownerAddon}:${anchor}`;
		if (rows.has(sourceKey) || locations.has(location)) {
			differences.push(`${side}:duplicate-source:${sourceKey}`);
			continue;
		}
		locations.add(location);
		if (!list(source.behaviors)) {
			differences.push(`${side}:missing-behaviors:${sourceKey}`);
			continue;
		}
		if (disposition === 'excluded') {
			excluded++;
			if (typeof exclusionBasis !== 'string' || !exclusionBasis.trim() ||
				exclusionBasis !== exclusionBasis.trim() || source.behaviors.length !== 0) {
				differences.push(`${side}:invalid-exclusion:${sourceKey}`);
			}
		} else if (disposition === 'in-scope' && exclusionBasis === null) {
			inScope++;
		} else {
			differences.push(`${side}:invalid-disposition:${sourceKey}`);
		}

		const behaviors: Trace[] = [];
		const keys = new Set<string>();
		for (const item of source.behaviors) {
			if (!id(item?.contributorAddon) || !id(item.anchor)) {
				differences.push(`${side}:invalid-contribution:${sourceKey}`);
				continue;
			}
			const behaviorKey = `${sourceKey}:${item.contributorAddon}:${item.anchor}`;
			if (keys.has(behaviorKey)) {
				differences.push(`${side}:duplicate-behavior:${behaviorKey}`);
				continue;
			}
			keys.add(behaviorKey);
			const resolved = resolve(item);
			if (!resolved) {
				differences.push(`${side}:invalid-behavior:${behaviorKey}`);
				continue;
			}
			behaviors.push(Object.freeze({
				behaviorKey, contributorAddon: item.contributorAddon, anchor: item.anchor,
				kind: resolved.kind, signal: resolved.signal, supplementReceiptId: resolved.receipt
			}));
		}
		rows.set(sourceKey, Object.freeze({
			sourceKey, ownerAddon, anchor, disposition, exclusionBasis,
			behaviors: Object.freeze(behaviors)
		}));
	}
	if (inScope !== erpCardT24a.expectedInScope) differences.push(`${side}:in-scope-count:${inScope}`);
	if (excluded !== erpCardT24a.expectedExcluded) differences.push(`${side}:excluded-count:${excluded}`);
	return rows;
}

function compare(scope: ReadonlyMap<string, Row>, inventory: ReadonlyMap<string, Row>, differences: string[]) {
	for (const [key, expected] of scope) {
		const actual = inventory.get(key);
		if (!actual) {
			differences.push(`missing-source:${key}`);
			continue;
		}
		if (expected.ownerAddon !== actual.ownerAddon || expected.anchor !== actual.anchor) {
			differences.push(`changed-location:${key}`);
		}
		if (expected.disposition !== actual.disposition || expected.exclusionBasis !== actual.exclusionBasis) {
			differences.push(`changed-disposition:${key}`);
		}
		const remaining = new Map(actual.behaviors.map(item => [item.behaviorKey, item]));
		for (const { behaviorKey, kind, signal } of expected.behaviors) {
			const found = remaining.get(behaviorKey);
			if (!found) differences.push(`missing-${kind}:${behaviorKey}`);
			else if (found.kind !== kind || found.signal !== signal) {
				differences.push(`changed-behavior:${behaviorKey}`);
			}
			remaining.delete(behaviorKey);
		}
		for (const extra of remaining.keys()) differences.push(`unexpected-behavior:${extra}`);
	}
	for (const key of inventory.keys()) {
		if (!scope.has(key)) differences.push(`unexpected-source:${key}`);
	}
}

function report(differences: string[], base?: T24aBase, rows: readonly Row[] = []) {
	const matched = differences.length === 0 && !!base;
	return Object.freeze({
		...erpCardT24a,
		matched,
		sourceCommit: matched ? base.sourceCommit : null,
		revision: matched ? base.revision : null,
		differences: Object.freeze(differences),
		rows: Object.freeze(matched ? rows : [])
	});
}

/** Compare fixture facts only. Never use an app flag or route list as the scope. */
export function reconcileT24a(input: T24aInput) {
	const grant = input?.grant;
	if (!grant || !authorized(input, grant)) return report(['invalid-grant-or-base']);
	const receipts = new Set([grant.t23ReceiptId, grant.g1GoReceiptId, grant.g2ScopeReceiptId]);
	if (receipts.size !== 3 || ![...receipts].every(id)) return report(['invalid-gate-receipts']);
	const rules = new Map<string, Kind>();
	if (!list(grant.rules) || !grant.rules.length) return report(['missing-rules']);
	for (const rule of grant.rules) {
		if (!id(rule?.signal) || !kind(rule.kind) || rules.has(rule.signal)) {
			return report(['invalid-rule']);
		}
		rules.set(rule.signal, rule.kind);
	}

	const differences: string[] = [];
	const scope = indexSources(grant.sources, 'scope', differences, ({ kind: expected, signal }) => {
		if (!kind(expected) || (signal !== null && rules.get(signal) !== expected)) return null;
		return { kind: expected, signal, receipt: null };
	});
	const inventory = indexSources(input.inventory, 'inventory', differences, ({ signal, supplement }) => {
		if (signal !== null) {
			const extracted = rules.get(signal);
			if (!extracted || supplement !== null) return null;
			return { kind: extracted, signal, receipt: null };
		}
		if (!kind(supplement?.kind) || !id(supplement.receiptId) || receipts.has(supplement.receiptId)) {
			return null;
		}
		receipts.add(supplement.receiptId);
		return { kind: supplement.kind, signal, receipt: supplement.receiptId };
	});
	compare(scope, inventory, differences);
	return report(differences, input.base, [...inventory.values()]);
}
