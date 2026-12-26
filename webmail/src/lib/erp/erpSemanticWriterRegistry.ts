// T07 Stage-0 pure synthetic TypeScript ERP boundary model. All evidence is fixture data.
const posture = Object.freeze({
	enabled: false, g0Status: 'no-go', liveVerification: 'pending'
} as const);

type CommitKind = 'reducer' | 'single-statement';
type DatabaseRole = 'request' | 'worker';

/** Independent metadata and T04 write classification for one canonical fact key. */
type Fact = Readonly<{
	buildId: string;
	factId: string;
	kind: 'model' | 'field' | 'dynamic-value' | 'auxiliary-unique';
	revision: number;
	ownerDomain: string;
	allowedCommit: CommitKind;
	minimumRole: DatabaseRole;
}>;

/** A calculation and its commit are two responsibilities of one semantic writer. */
type Writer = Readonly<{
	buildId: string;
	factId: string;
	revision: number;
	domain: string;
	rustCalculatorId: string;
	sqlCommitId: string;
	commitKind: CommitKind;
	databaseRole: DatabaseRole;
}>;

type Permission = Readonly<{
	role: DatabaseRole;
	sqlCommitId: string;
	privilege: 'execute' | 'write';
}>;

type RoleSnapshot = Readonly<{
	buildId: string;
	receiptId: string;
	physicalOwner: 'schema-owner';
	permissions: readonly Permission[];
}>;

type Row = Readonly<{
	companyId: string;
	factId: string;
	rowId: string;
	rowRevision: number;
}>;

type Change = Row & Readonly<{
	buildId: string;
	operationId: string;
	factRevision: number;
	grantId: string;
	sqlCommitId: string;
}>;

export type ErpSemanticWriterScenario = Readonly<{
	buildId: string;
	companyId: string;
	actorId: string;
	role: 'maintainer' | 'viewer';
	asOf: string;
	grant: Readonly<{
		id: string;
		source: 'host';
		actorId: string;
		companyId: string;
		role: 'maintainer';
		revoked: boolean;
		expiresOn: string;
	}>;
	facts: readonly Fact[];
	declarations: readonly Writer[];
	scan: Readonly<{
		buildId: string;
		receiptId: string;
		complete: boolean;
		points: readonly Writer[];
	}>;
	before: RoleSnapshot;
	after: RoleSnapshot;
	currentRow: Row;
	change: Change;
	receipt: (Change & Readonly<{ id: string; result: 'committed' }>) | null;
}>;

type Blocker = 'invalid-scope' | 'unauthorized' | 'invalid-grant' | 'invalid-fact'
	| 'duplicate-fact' | 'incomplete-scan' | 'build-mismatch' | 'stale-revision'
	| 'invalid-writer' | 'unknown-fact' | 'duplicate-owner' | 'second-writer'
	| 'missing-writer' | 'undeclared-point' | 'wrong-owner' | 'cross-domain-write'
	| 'commit-policy' | 'writer-mismatch' | 'role-drift' | 'invalid-change' | 'invalid-receipt';

function blocked(reason: Blocker, factId: string | null = null) {
	return Object.freeze({ ...posture, status: 'blocked', reason, factId } as const);
}

function validId(value: unknown): value is string {
	return typeof value === 'string' && /^[a-z0-9][a-z0-9._-]{0,127}$/.test(value);
}

function validDay(value: string): boolean {
	if (typeof value !== 'string' || !/^\d{4}-\d{2}-\d{2}$/.test(value)) return false;
	const day = new Date(value);
	return Number.isFinite(day.getTime()) && day.toISOString().slice(0, 10) === value;
}

function validRevision(value: number): boolean {
	return Number.isSafeInteger(value) && value > 0;
}

function validRole(role: DatabaseRole): boolean {
	return role === 'request' || role === 'worker';
}

function validCommit(kind: CommitKind): boolean {
	return kind === 'reducer' || kind === 'single-statement';
}

function validFact(fact: Fact): boolean {
	return !!fact && validId(fact.factId) && validId(fact.ownerDomain)
		&& validRevision(fact.revision) && validRole(fact.minimumRole)
		&& validCommit(fact.allowedCommit)
		&& (fact.kind === 'model' || fact.kind === 'field'
			|| fact.kind === 'dynamic-value' || fact.kind === 'auxiliary-unique');
}

function indexWriters(
	rows: readonly Writer[], facts: ReadonlyMap<string, Fact>, source: 'declaration' | 'scan'
) {
	const writers = new Map<string, Writer>();
	for (const writer of rows) {
		if (!writer || !validId(writer.factId) || !validId(writer.domain)
			|| !validId(writer.rustCalculatorId) || !validId(writer.sqlCommitId)
			|| !validRole(writer.databaseRole) || !validCommit(writer.commitKind)) {
			return blocked('invalid-writer');
		}
		const { factId } = writer;
		const fact = facts.get(factId);
		if (!fact) return blocked('unknown-fact', factId);
		if (writers.has(factId)) {
			return blocked(source === 'declaration' ? 'duplicate-owner' : 'second-writer', factId);
		}
		if (writer.buildId !== fact.buildId) return blocked('build-mismatch', factId);
		if (writer.revision !== fact.revision) return blocked('stale-revision', factId);
		if (writer.domain !== fact.ownerDomain) {
			return blocked(source === 'declaration' ? 'wrong-owner' : 'cross-domain-write', factId);
		}
		if (writer.commitKind !== fact.allowedCommit || writer.databaseRole !== fact.minimumRole) {
			return blocked('commit-policy', factId);
		}
		writers.set(factId, writer);
	}
	return writers;
}

// Compare effective privileges independently at each observation. A repeated
// permission must never substitute for a missing permission with the same count.
function matchesMinimum(snapshot: RoleSnapshot, buildId: string, minimum: ReadonlyMap<string, Permission>) {
	if (!snapshot || snapshot.buildId !== buildId || !validId(snapshot.receiptId)
		|| snapshot.physicalOwner !== 'schema-owner' || !Array.isArray(snapshot.permissions)
		|| snapshot.permissions.length !== minimum.size) return false;

	const remaining = new Map(minimum);
	for (const permission of snapshot.permissions) {
		if (!permission) return false;
		const expected = remaining.get(permission.sqlCommitId);
		if (!expected || permission.role !== expected.role || permission.privilege !== expected.privilege) {
			return false;
		}
		remaining.delete(permission.sqlCommitId);
	}
	return remaining.size === 0;
}

function matchesReceipt(change: Change, receipt: ErpSemanticWriterScenario['receipt']) {
	return !!receipt && validId(receipt.id) && receipt.result === 'committed'
		&& receipt.buildId === change.buildId && receipt.companyId === change.companyId
		&& receipt.operationId === change.operationId && receipt.factId === change.factId
		&& receipt.rowId === change.rowId && receipt.rowRevision === change.rowRevision
		&& receipt.factRevision === change.factRevision
		&& receipt.grantId === change.grantId && receipt.sqlCommitId === change.sqlCommitId;
}

/** Reconcile the entire synthetic build before disclosing a single change trace. */
export function modelErpSemanticWriterRegistry(input: ErpSemanticWriterScenario) {
	if (!input || !validId(input.buildId) || !validId(input.companyId)
		|| !validId(input.actorId) || !validDay(input.asOf)) return blocked('invalid-scope');
	const { buildId, companyId, actorId, grant, scan, before, after, change, receipt } = input;
	if (input.role !== 'maintainer' || !grant || grant.source !== 'host'
		|| grant.role !== input.role || grant.actorId !== actorId || grant.companyId !== companyId) {
		return blocked('unauthorized');
	}
	if (!validId(grant.id) || grant.revoked !== false || !validDay(grant.expiresOn)
		|| input.asOf >= grant.expiresOn) return blocked('invalid-grant');

	if (!Array.isArray(input.facts) || !input.facts.length) return blocked('invalid-fact');
	const facts = new Map<string, Fact>();
	for (const fact of input.facts) {
		if (!validFact(fact)) return blocked('invalid-fact');
		if (fact.buildId !== buildId) return blocked('build-mismatch', fact.factId);
		if (facts.has(fact.factId)) return blocked('duplicate-fact', fact.factId);
		facts.set(fact.factId, fact);
	}
	if (!scan || scan.complete !== true || !validId(scan.receiptId) || !Array.isArray(scan.points)) {
		return blocked('incomplete-scan');
	}
	if (scan.buildId !== buildId) return blocked('build-mismatch');
	if (!Array.isArray(input.declarations)) return blocked('missing-writer');
	const declared = indexWriters(input.declarations, facts, 'declaration');
	if (!(declared instanceof Map)) return declared;
	const scanned = indexWriters(scan.points, facts, 'scan');
	if (!(scanned instanceof Map)) return scanned;

	const minimum = new Map<string, Permission & Readonly<{ domain: string }>>();
	for (const fact of facts.values()) {
		const { factId, ownerDomain, minimumRole, allowedCommit } = fact;
		const writer = declared.get(factId);
		const point = scanned.get(factId);
		if (!point) return blocked('missing-writer', factId);
		if (!writer) return blocked('undeclared-point', factId);
		if (writer.rustCalculatorId !== point.rustCalculatorId || writer.sqlCommitId !== point.sqlCommitId) {
			return blocked('writer-mismatch', factId);
		}
		// Several facts may share a reducer only under one domain and one role policy.
		const { sqlCommitId } = writer;
		const privilege = allowedCommit === 'reducer' ? 'execute' : 'write';
		const prior = minimum.get(sqlCommitId);
		if (prior && (prior.domain !== ownerDomain
			|| prior.role !== minimumRole || prior.privilege !== privilege)) {
			return blocked('commit-policy', factId);
		}
		minimum.set(sqlCommitId, { domain: ownerDomain, role: minimumRole, sqlCommitId, privilege });
	}
	if (!matchesMinimum(before, buildId, minimum) || !matchesMinimum(after, buildId, minimum)) {
		return blocked('role-drift');
	}
	const row = input.currentRow;
	if (!row || row.companyId !== companyId || !validId(row.rowId) || !change
		|| change.buildId !== buildId || change.companyId !== companyId || change.rowId !== row.rowId
		|| change.factId !== row.factId || change.grantId !== grant.id || !validId(change.operationId)) {
		return blocked('invalid-change');
	}
	const fact = facts.get(change.factId);
	const writer = declared.get(change.factId);
	const permission = minimum.get(change.sqlCommitId);
	if (!fact || !writer || !permission || writer.sqlCommitId !== change.sqlCommitId) {
		return blocked('invalid-change');
	}
	if (change.factRevision !== fact.revision || !validRevision(row.rowRevision)
		|| change.rowRevision !== row.rowRevision) return blocked('stale-revision', fact.factId);
	if (!receipt || !matchesReceipt(change, receipt)
		|| new Set([scan.receiptId, before.receiptId, after.receiptId, receipt.id]).size !== 4) {
		return blocked('invalid-receipt');
	}

	// Project validated scalars only. No fixture object escapes or gets frozen.
	return Object.freeze({
		...posture,
		status: 'matched',
		trace: Object.freeze({
			buildId, companyId, actorId, grantId: grant.id, operationId: change.operationId,
			rowId: row.rowId, rowRevision: row.rowRevision, factId: fact.factId,
			kind: fact.kind, factRevision: fact.revision,
			receiptId: receipt.id
		}),
		staticOwnership: Object.freeze({
			domain: fact.ownerDomain, rustCalculatorId: writer.rustCalculatorId,
			sqlCommitId: writer.sqlCommitId, commitKind: writer.commitKind,
			scanReceiptId: scan.receiptId, checkedFacts: facts.size
		}),
		database: Object.freeze({
			physicalOwner: after.physicalOwner, role: permission.role, privilege: permission.privilege,
			beforeReceiptId: before.receiptId, afterReceiptId: after.receiptId,
			minimumPreserved: true
		})
	} as const);
}
