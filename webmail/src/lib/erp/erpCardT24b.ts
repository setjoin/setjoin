/** Stage-0 pure synthetic TypeScript ERP boundary model. No live execution or gate decision. */
export const erpCardT24b = Object.freeze({
	enabled: false,
	g0Status: 'no-go',
	liveVerification: 'pending'
} as const);

type Scope = Readonly<{
	companyId: string;
	sourceCommit: string;
	evidenceScopeId: string;
	revision: number;
}>;

type Base = Scope & Readonly<{
	hostBuild: string;
	installation: 'installed';
	actorId: string;
	role: 'capability-curator';
	frozenOn: string;
	executedOn: string;
}>;

type Source = Readonly<{
	sourceKey: string;
	ownerAddon: string;
	contributingAddons: readonly string[];
	stableAnchor: string;
	scope: 'included' | 'excluded';
	exclusionBasis: string | null;
	tests: readonly Readonly<{ testKey: string; assertionKeys: readonly string[] }>[];
}>;

/** A null assertion key identifies the test itself, independently of its assertions. */
type EvidenceKey = Readonly<{
	sourceKey: string;
	testKey: string;
	assertionKey: string | null;
}>;

type Decision = Readonly<{
	receiptId: string;
	purpose: 'support' | 'counterexample' | 'unresolved';
	destinationKey: string | null;
	unresolvedReason: string | null;
}>;

export type ErpCardT24bInput = Readonly<{
	synthetic: true;
	base: Base;
	grant: Readonly<{
		companyId: string;
		actorId: string;
		role: 'capability-curator';
		validFrom: string;
		expiresOn: string;
		revoked: boolean;
	}>;
	approval: Scope & Readonly<{
		g1: 'G1-GO';
		t23ReceiptId: string;
		g2: 'G2-scope';
		fullInventoryReceiptId: string;
	}>;
	sources: readonly Source[];
	mappings: Scope & Readonly<{ entries: readonly (EvidenceKey & Decision)[] }>;
}>;

type Gap = 'missing-mapping' | 'declared-unresolved' | 'unknown-source' | 'unknown-test'
	| 'unknown-assertion';
type Row = EvidenceKey & Readonly<{
	status: 'mapped' | 'unresolved';
	gap: Gap | null;
	decision: Decision | null;
}>;

function blocked(reason: 'base' | 'grant' | 'approval' | 'mapping-scope' | 'inventory' | 'mapping') {
	return Object.freeze({ ...erpCardT24b, status: 'blocked', reason } as const);
}

function id(value: unknown): value is string {
	return typeof value === 'string' && /^[A-Za-z0-9_][A-Za-z0-9_.:-]*$/.test(value);
}

function day(value: string): boolean {
	if (typeof value !== 'string' || !/^\d{4}-\d{2}-\d{2}$/.test(value)) return false;
	const time = Date.parse(value);
	return Number.isFinite(time) && new Date(time).toISOString().slice(0, 10) === value;
}

function sameScope(base: Base, other: Scope): boolean {
	return other?.companyId === base.companyId && other.sourceCommit === base.sourceCommit
		&& other.evidenceScopeId === base.evidenceScopeId && other.revision === base.revision;
}

function validGrant(base: Base, grant: ErpCardT24bInput['grant']): boolean {
	return grant?.actorId === base.actorId && grant.companyId === base.companyId
		&& grant.role === base.role && grant.revoked === false
		&& day(grant.validFrom) && day(grant.expiresOn)
		&& grant.validFrom <= base.executedOn && base.executedOn < grant.expiresOn;
}

function uniqueIds(values: readonly string[]): boolean {
	if (!Array.isArray(values)) return false;
	const seen = new Set<string>();
	for (const value of values) {
		if (!id(value) || seen.has(value)) return false;
		seen.add(value);
	}
	return true;
}

function validSource(source: Source): boolean {
	return id(source?.sourceKey) && id(source.ownerAddon) && id(source.stableAnchor)
		&& uniqueIds(source.contributingAddons) && Array.isArray(source.tests)
		&& ((source.scope === 'included' && source.exclusionBasis === null)
			|| (source.scope === 'excluded' && id(source.exclusionBasis)));
}

function validDecision(entry: Decision): boolean {
	if (!id(entry.receiptId)) return false;
	if (entry.purpose === 'unresolved') {
		return entry.destinationKey === null && id(entry.unresolvedReason);
	}
	return (entry.purpose === 'support' || entry.purpose === 'counterexample')
		&& id(entry.destinationKey) && entry.unresolvedReason === null;
}

// A slash cannot occur in an ID. Test and assertion names are local to their parents.
function keyOf({ sourceKey, testKey, assertionKey }: EvidenceKey): string {
	return sourceKey + '/' + testKey + '/' + (assertionKey ?? '');
}

function row(key: EvidenceKey, decision: Decision | null, gap: Gap | null): Row {
	const { sourceKey, testKey, assertionKey } = key;
	return Object.freeze({
		sourceKey, testKey, assertionKey, decision, gap, status: gap ? 'unresolved' : 'mapped'
	} as const);
}

function indexSources(sources: readonly Source[]) {
	const origins: Omit<Source, 'tests'>[] = [];
	const sourceKeys = new Set<string>();
	const inventory = new Map<string, EvidenceKey>();
	for (const source of sources) {
		if (!validSource(source) || sourceKeys.has(source.sourceKey)) return null;
		const { sourceKey, ownerAddon, contributingAddons, stableAnchor, scope, exclusionBasis } = source;
		sourceKeys.add(sourceKey);
		origins.push(Object.freeze({
			sourceKey, ownerAddon, stableAnchor, scope, exclusionBasis,
			contributingAddons: Object.freeze([...contributingAddons])
		}));
		// Exclusion affects source scope only. Its tests take the same path as included tests.
		for (const test of source.tests) {
			if (!id(test?.testKey) || !uniqueIds(test.assertionKeys)) return null;
			const testKey = test.testKey;
			for (const assertionKey of [null, ...test.assertionKeys]) {
				const key = { sourceKey, testKey, assertionKey };
				const index = keyOf(key);
				if (inventory.has(index)) return null;
				inventory.set(index, key);
			}
		}
	}
	return { origins, sourceKeys, inventory };
}

function reconcile(
	entries: ErpCardT24bInput['mappings']['entries'],
	sourceKeys: ReadonlySet<string>,
	inventory: ReadonlyMap<string, EvidenceKey>
) {
	const decisions = new Map<string, Decision>();
	const dangling: Row[] = [];
	for (const entry of entries) {
		if (!id(entry?.sourceKey) || !id(entry.testKey)
			|| (entry.assertionKey !== null && !id(entry.assertionKey))
			|| !validDecision(entry)) return null;
		const index = keyOf(entry);
		if (decisions.has(index)) return null;
		const { receiptId, purpose, destinationKey, unresolvedReason } = entry;
		const decision = Object.freeze({ receiptId, purpose, destinationKey, unresolvedReason });
		decisions.set(index, decision);
		if (inventory.has(index)) continue;
		const { sourceKey, testKey } = entry;
		const parent = keyOf({ sourceKey, testKey, assertionKey: null });
		const gap = !sourceKeys.has(sourceKey) ? 'unknown-source'
			: inventory.has(parent) ? 'unknown-assertion' : 'unknown-test';
		dangling.push(row(entry, decision, gap));
	}
	const rows: Row[] = [];
	for (const [index, key] of inventory) {
		const decision = decisions.get(index) ?? null;
		const gap = !decision ? 'missing-mapping'
			: decision.purpose === 'unresolved' ? 'declared-unresolved' : null;
		rows.push(row(key, decision, gap));
	}
	return Object.freeze(rows.concat(dangling));
}

/** Compare the supplied inventory in both directions without inferring inventory completeness. */
export function modelErpCardT24b(input: ErpCardT24bInput) {
	if (input?.synthetic !== true) return blocked('base');
	const { base, grant, approval, sources, mappings } = input;
	if (!id(base?.companyId) || !id(base.actorId) || !id(base.sourceCommit)
		|| !id(base.evidenceScopeId) || !id(base.hostBuild) || base.installation !== 'installed'
		|| base.role !== 'capability-curator' || !Number.isSafeInteger(base.revision)
		|| base.revision < 1 || !day(base.frozenOn) || !day(base.executedOn)
		|| base.frozenOn > base.executedOn) return blocked('base');
	if (!validGrant(base, grant)) return blocked('grant');
	if (!sameScope(base, approval) || approval.g1 !== 'G1-GO' || approval.g2 !== 'G2-scope'
		|| !id(approval.t23ReceiptId) || !id(approval.fullInventoryReceiptId)
		|| approval.t23ReceiptId === approval.fullInventoryReceiptId) return blocked('approval');
	if (!sameScope(base, mappings)) return blocked('mapping-scope');
	if (!Array.isArray(sources) || !sources.length) return blocked('inventory');
	const indexed = indexSources(sources);
	if (!indexed) return blocked('inventory');
	if (!Array.isArray(mappings.entries)) return blocked('mapping');
	const rows = reconcile(mappings.entries, indexed.sourceKeys, indexed.inventory);
	if (!rows) return blocked('mapping');

	const { companyId, sourceCommit, revision, evidenceScopeId, hostBuild, installation,
		actorId, role, frozenOn, executedOn } = base;
	return Object.freeze({
		...erpCardT24b,
		status: 'simulated',
		base: Object.freeze({ companyId, sourceCommit, revision, evidenceScopeId, hostBuild,
			installation, actorId, role, frozenOn, executedOn }),
		t23ReceiptId: approval.t23ReceiptId,
		fullInventoryReceiptId: approval.fullInventoryReceiptId,
		sources: Object.freeze(indexed.origins),
		rows
	} as const);
}
