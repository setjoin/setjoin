import { SvelteMap, SvelteSet } from 'svelte/reactivity';

const kinds = [
	'macro', 'vba', 'vba-module', 'xlm', 'office-script', 'com', 'vsto', 'office-js', 'connector', 'workflow'
] as const;

const nativeRebuild = {
	NativeEquivalent: 'candidate', NeedsApproval: 'pending', Unsupported: 'unsupported', Blocked: 'blocked'
} as const;
export type MacroClassification = keyof typeof nativeRebuild;

/** Static descriptions from approved synthetic samples. A generic macro has an unidentified engine. */
export interface MacroSample {
	readonly id: string;
	readonly name: string;
	readonly kind: (typeof kinds)[number];
	readonly version: string | null;
	readonly host: string | null;
	readonly hostVersion: string | null;
	readonly invocation: string;
	readonly events: readonly string[];
	readonly inputs: readonly string[];
	readonly results: readonly string[];
	readonly permissions: readonly string[];
	readonly externalDependencies: readonly string[];
	readonly sideEffects: readonly string[];
	readonly capabilities: readonly string[];
}

/** A null action records a reviewed gap. An absent mapping means the capability is unknown. */
export interface MacroMapping {
	readonly capability: string;
	readonly nativeAction: string | null;
}

export interface MacroReview {
	readonly expected: MacroSample;
	readonly scope: string;
	readonly evidence?: string | null;
	readonly approval?: 'approved' | 'pending' | 'denied' | null;
	readonly mappings: readonly MacroMapping[];
}

const risks = ['events', 'permissions', 'externalDependencies', 'sideEffects'] as const;
type ReviewGap = 'missing-review' | 'missing-evidence' | 'missing-approval' | 'unknown-engine'
	| 'incomplete-version-or-host' | 'sample-changed' | 'missing-capabilities' | 'unknown-capabilities';

export interface MacroInventoryEntry {
	readonly sample: MacroSample;
	readonly review: MacroReview | null;
	readonly differences: readonly (keyof MacroSample)[];
	readonly gaps: readonly ReviewGap[];
	readonly unknownCapabilities: readonly string[];
	readonly risks: readonly (typeof risks)[number][];
	readonly classification: MacroClassification;
	readonly nativeRebuild: (typeof nativeRebuild)[MacroClassification];
	readonly originalRetention: 'retain-inert';
	readonly originalCompatibility: 'unverified';
}

// Read plain data properties only. Never invoke an accessor or an input-supplied iterator.
function field(source: object, key: string | number): unknown {
	const descriptor = Object.getOwnPropertyDescriptor(source, key);
	if (!descriptor || !Object.hasOwn(descriptor, 'value')) throw new TypeError('Expected static inventory data');
	return descriptor.value;
}

function record(input: unknown, keys: readonly string[], optional: readonly string[] = []): Record<string, unknown> {
	if (!input || typeof input !== 'object' || Array.isArray(input) ||
		Reflect.ownKeys(input).some(key => typeof key !== 'string' || !keys.includes(key))) {
		throw new TypeError('Invalid inventory record');
	}
	return Object.fromEntries(keys.map(key => [
		key, optional.includes(key) && !Object.hasOwn(input, key) ? null : field(input, key)
	]));
}

function list<T>(value: unknown, parse: (item: unknown) => T): readonly T[] {
	if (!Array.isArray(value)) throw new TypeError('Expected inventory list');
	const items: T[] = [];
	for (let i = 0; i < value.length; i++) items.push(parse(field(value, i)));
	return Object.freeze(items);
}

function text(value: unknown): string {
	if (typeof value !== 'string' || !value.trim() || value !== value.trim() || /\p{Cc}/u.test(value)) {
		throw new TypeError('Invalid inventory text');
	}
	return value;
}

function nullableText(value: unknown): string | null {
	return value === null ? null : text(value);
}

function uniqueBy<T>(items: readonly T[], key: (item: T) => string): Map<string, T> {
	const index = new SvelteMap<string, T>();
	for (const item of items) {
		const id = key(item);
		if (index.has(id)) throw new TypeError('Duplicate inventory identifier');
		index.set(id, item);
	}
	return index;
}

const sampleFields = [
	'id', 'name', 'kind', 'version', 'host', 'hostVersion', 'invocation', 'events', 'inputs', 'results',
	'permissions', 'externalDependencies', 'sideEffects', 'capabilities'
] as const;

function snapshot(input: unknown): MacroSample {
	const data = record(input, sampleFields);
	const kind = kinds.find(value => value === data.kind);
	if (!kind) throw new TypeError('Invalid extension kind');
	const capabilities = list(data.capabilities, text);
	uniqueBy(capabilities, name => name);
	return Object.freeze({
		id: text(data.id), name: text(data.name), kind,
		version: nullableText(data.version), host: nullableText(data.host), hostVersion: nullableText(data.hostVersion),
		invocation: text(data.invocation), events: list(data.events, text),
		inputs: list(data.inputs, text), results: list(data.results, text),
		permissions: list(data.permissions, text), externalDependencies: list(data.externalDependencies, text),
		sideEffects: list(data.sideEffects, text), capabilities
	});
}

function snapshotReview(input: unknown): MacroReview {
	const data = record(input, ['expected', 'scope', 'evidence', 'approval', 'mappings'], ['approval', 'evidence']);
	const expected = snapshot(data.expected);
	const approval = data.approval ?? null;
	if (approval !== null && approval !== 'approved' && approval !== 'pending' && approval !== 'denied') {
		throw new TypeError('Invalid inventory approval');
	}
	const mappings = list(data.mappings, item => {
		const mapping = record(item, ['capability', 'nativeAction']);
		const capability = text(mapping.capability);
		if (!expected.capabilities.includes(capability)) throw new TypeError('Mapping outside review scope');
		return Object.freeze({ capability, nativeAction: nullableText(mapping.nativeAction) });
	});
	uniqueBy(mappings, mapping => mapping.capability);
	return Object.freeze({
		expected, scope: text(data.scope), evidence: nullableText(data.evidence ?? null), approval, mappings
	} as const);
}

function compare(sample: MacroSample, review: MacroReview | null): MacroInventoryEntry {
	const differences = review ? sampleFields.filter(key => {
		const actual = sample[key];
		const expected = review.expected[key];
		if (!Array.isArray(actual) || !Array.isArray(expected)) return actual !== expected;
		return actual.length !== expected.length || actual.some((value, i) => value !== expected[i]);
	}) : [];
	const gaps: ReviewGap[] = [];
	if (!review) gaps.push('missing-review');
	if (!review?.evidence) gaps.push('missing-evidence');
	if (!review?.approval || review.approval === 'pending') gaps.push('missing-approval');
	if (sample.kind === 'macro') gaps.push('unknown-engine');
	if (!sample.version || !sample.host || !sample.hostVersion) gaps.push('incomplete-version-or-host');
	if (differences.length) gaps.push('sample-changed');
	if (!sample.capabilities.length) gaps.push('missing-capabilities');

	// A mapping only describes the exact reviewed snapshot, including ordered workflow steps.
	const mappings = differences.length ? [] : review?.mappings ?? [];
	const known = new SvelteSet(mappings.map(mapping => mapping.capability));
	const unknownCapabilities = sample.capabilities.filter(name => !known.has(name));
	if (unknownCapabilities.length) gaps.push('unknown-capabilities');
	const riskFields = risks.filter(key => sample[key].length > 0);

	let classification: MacroClassification;
	if (review?.approval === 'denied') classification = 'Blocked';
	else if (gaps.length) classification = 'NeedsApproval';
	else if (mappings.some(mapping => mapping.nativeAction === null)) classification = 'Unsupported';
	else if (riskFields.length) classification = 'NeedsApproval';
	else classification = 'NativeEquivalent';

	return Object.freeze({
		sample, review, differences: Object.freeze(differences), gaps: Object.freeze(gaps),
		unknownCapabilities: Object.freeze(unknownCapabilities), risks: Object.freeze(riskFields),
		classification, nativeRebuild: nativeRebuild[classification],
		originalRetention: 'retain-inert', originalCompatibility: 'unverified'
	} as const);
}

/** Caller supplies approved sample metadata and separate static reviews. No host or file access. */
export function buildMacroInventory(
	samples: readonly MacroSample[], reviews: readonly MacroReview[] = []
): readonly MacroInventoryEntry[] {
	const byId = uniqueBy(list(samples, snapshot), sample => sample.id);
	const bySample = uniqueBy(list(reviews, snapshotReview), review => review.expected.id);
	return Object.freeze(Array.from(byId.values(), sample => compare(sample, bySample.get(sample.id) ?? null)));
}

const summaries = {
	en: {
		NativeEquivalent: 'Native rebuild candidates', NeedsApproval: 'Review required',
		Unsupported: 'No native equivalent', Blocked: 'Blocked',
		note: 'Static inventory of synthetic samples. Keep originals inactive. Compatibility unverified. Nothing executed or migrated.'
	},
	zh: {
		NativeEquivalent: '原生重建候选', NeedsApproval: '待核或待审批',
		Unsupported: '无原生替代', Blocked: '已阻止',
		note: '仅静态盘点合成样本。建议保留原件并保持停用。原件兼容性未验证。未执行或迁移任何内容。'
	},
	de: {
		NativeEquivalent: 'Kandidaten für native Umsetzung', NeedsApproval: 'Prüfung erforderlich',
		Unsupported: 'Keine native Entsprechung', Blocked: 'Gesperrt',
		note: 'Statische Bestandsaufnahme mit Testdaten. Originale inaktiv aufbewahren. Kompatibilität ungeprüft. Nichts ausgeführt oder migriert.'
	}
} as const;

export function summarizeMacroInventory(entries: readonly MacroInventoryEntry[], locale: 'en' | 'zh' | 'de'): string {
	const labels = summaries[locale];
	const counts: Record<MacroClassification, number> = { NativeEquivalent: 0, NeedsApproval: 0, Unsupported: 0, Blocked: 0 };
	for (const entry of entries) counts[entry.classification]++;
	const classes = Object.keys(counts) as MacroClassification[];
	const totals = classes.map(key => labels[key] + ' ' + counts[key]).join(' · ');
	return totals + (locale === 'zh' ? '。' : '. ') + labels.note;
}
