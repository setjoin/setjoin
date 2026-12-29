import { SvelteDate, SvelteMap, SvelteSet } from 'svelte/reactivity';

// Stage-0 pure synthetic TypeScript ERP boundary model for one custom field.
const posture = Object.freeze({
	enabled: false, g0Status: 'no-go', liveVerification: 'pending'
} as const);

type Scope = Readonly<{
	organizationId: string;
	companyId: string;
	buildId: string;
	snapshotId: string;
	model: string;
	fieldKey: string;
}>;

type Definition = Readonly<{
	type: 'text' | 'number';
	required: boolean;
	unique: boolean;
	visibility: 'company';
}>;

type Row = Readonly<{ rowId: string; revision: number; value: string | number | null }>;

/** Row IDs are local to the locked organization, company and model. */
export type T09Snapshot = Readonly<{
	scope: Scope;
	revision: number;
	definition: Definition | null;
	state: 'absent' | 'active' | 'withdrawn';
	otherFieldKeys: readonly string[];
	referenceIds: readonly string[];
	rows: readonly Row[];
}>;

export type T09Operation =
	| Readonly<{ action: 'create'; definition: Definition; changes: readonly Row[] }>
	| Readonly<{ action: 'write'; changes: readonly Row[] }>
	| Readonly<{
		action: 'upgrade';
		definition: Definition;
		changes: readonly Row[];
		backfill: 'complete' | 'failed';
	}>
	| Readonly<{ action: 'withdraw' }>;

type Binding = Readonly<{
	scope: Scope;
	operationId: string;
	action: T09Operation['action'];
	writerId: string;
	grantId: string;
	expectedRevision: number;
}>;

type Outcome = 'accepted' | 'name-conflict' | 'invalid-definition' | 'inactive'
	| 'stale-revision' | 'missing-value' | 'wrong-type' | 'unique-conflict'
	| 'backfill-failed' | 'referenced';

const prerequisites = Object.freeze({
	T01: 'frozen-F1-F9', T06: 'authorized', T07: 'guarded', 'T07-rescan': 'matched'
} as const);

export type T09Receipt = Binding & Readonly<{
	id: string;
	source: keyof typeof prerequisites | 'reference' | 'rust';
	result: (typeof prerequisites)[keyof typeof prerequisites] | Outcome;
	authSource: 'normal' | 'direct';
}>;

export type T09Scenario = Readonly<{
	snapshot: T09Snapshot;
	operation: T09Operation;
	tx: Binding & Readonly<{
		asOf: string;
		role: 'customization-admin' | 'viewer';
		authSource: 'normal' | 'direct';
		isolatedSynthetic: boolean;
		runtimeDdl: boolean;
		ownerAccess: boolean;
	}>;
	grant: Readonly<{
		id: string;
		scope: Scope;
		writerId: string;
		expiresOn: string;
		revoked: boolean;
	}>;
	receipts: readonly T09Receipt[];
}>;

function id(value: unknown): value is string {
	return typeof value === 'string' && /^[a-z][a-z0-9_-]{0,63}$/.test(value);
}

function distinct(ids: readonly string[]): boolean {
	return Array.isArray(ids) && new SvelteSet(ids).size === ids.length && [...ids].every(id);
}

function date(value: string): boolean {
	if (typeof value !== 'string' || !/^\d{4}-\d\d-\d\d$/.test(value)) return false;
	const time = Date.parse(value);
	return Number.isFinite(time) && new SvelteDate(time).toISOString().slice(0, 10) === value;
}

function revision(value: number): boolean {
	return Number.isSafeInteger(value) && value >= 0;
}

function sameScope(a: Scope, b: Scope): boolean {
	return !!b && a.organizationId === b.organizationId && a.companyId === b.companyId
		&& a.buildId === b.buildId && a.snapshotId === b.snapshotId
		&& a.model === b.model && a.fieldKey === b.fieldKey;
}

function authorized({ snapshot, tx, grant }: T09Scenario): boolean {
	const s = snapshot?.scope;
	return !!s && !!tx && !!grant && [s.organizationId, s.companyId, s.buildId, s.snapshotId,
		s.model, s.fieldKey, tx.operationId, tx.writerId, tx.grantId].every(id)
		&& sameScope(s, tx.scope) && sameScope(s, grant.scope)
		&& tx.role === 'customization-admin' && tx.authSource === 'normal'
		&& tx.isolatedSynthetic === true && tx.runtimeDdl === false && tx.ownerAccess === false
		&& grant.id === tx.grantId && grant.writerId === tx.writerId && grant.revoked === false
		&& date(tx.asOf) && date(grant.expiresOn) && tx.asOf < grant.expiresOn;
}

// Compare each observation independently against the preregistered synthetic attempt.
function matchesReceipts({ tx, receipts }: T09Scenario, outcome: Outcome): boolean {
	const expected = new SvelteMap<string, string>(Object.entries(prerequisites));
	expected.set('reference', outcome);
	expected.set('rust', outcome);
	if (!Array.isArray(receipts) || receipts.length !== expected.size) return false;
	const seen = new SvelteSet<string>();
	for (const r of receipts) {
		if (!r || !id(r.id) || seen.has(r.id) || r.authSource !== 'normal'
			|| !sameScope(tx.scope, r.scope) || r.operationId !== tx.operationId
			|| r.writerId !== tx.writerId || r.grantId !== tx.grantId
			|| r.action !== tx.action || r.expectedRevision !== tx.expectedRevision
			|| !expected.has(r.source) || expected.get(r.source) !== r.result) return false;
		expected.delete(r.source);
		seen.add(r.id);
	}
	return expected.size === 0;
}

function validDefinition(d: Definition | null): d is Definition {
	return !!d && (d.type === 'text' || d.type === 'number') && d.visibility === 'company'
		&& typeof d.required === 'boolean' && typeof d.unique === 'boolean';
}

function validOperation(op: T09Operation): boolean {
	// A withdrawal cannot also propose edits, and only upgrades carry a backfill result.
	switch (op.action) {
		case 'withdraw':
			return !('definition' in op || 'changes' in op || 'backfill' in op);
		case 'write':
			return !('definition' in op || 'backfill' in op);
		case 'create':
			return !('backfill' in op);
		case 'upgrade':
			return op.backfill === 'complete' || op.backfill === 'failed';
		default:
			return false;
	}
}

function checkValues(rows: readonly Row[], definition: Definition): Outcome | null {
	const seen = new SvelteSet<string | number>();
	for (const { value } of rows) {
		if (value === null) {
			if (definition.required) return 'missing-value';
			continue;
		}
		if (definition.type === 'number' ? !Number.isFinite(value) : typeof value !== 'string') {
			return 'wrong-type';
		}
		if (definition.required && typeof value === 'string' && !value.trim()) return 'missing-value';
		if (definition.unique && seen.has(value)) return 'unique-conflict';
		seen.add(value);
	}
	return null;
}

function validSnapshot(s: T09Snapshot): boolean {
	if (!revision(s.revision) || !distinct(s.otherFieldKeys) || !distinct(s.referenceIds)
		|| !Array.isArray(s.rows)) return false;
	const ids = new SvelteSet<string>();
	for (const row of s.rows) {
		if (!row || !id(row.rowId) || ids.has(row.rowId)
			|| !revision(row.revision) || row.revision === 0) return false;
		ids.add(row.rowId);
	}
	if (s.state === 'absent') {
		return s.revision === 0 && s.definition === null && s.referenceIds.length === 0
			&& s.rows.every(row => row.value === null);
	}
	return ((s.state === 'active' && s.revision > 0)
		|| (s.state === 'withdrawn' && s.revision >= 2 && s.referenceIds.length === 0))
		&& !s.otherFieldKeys.includes(s.scope.fieldKey)
		&& validDefinition(s.definition) && checkValues(s.rows, s.definition) === null;
}

// Project only validated scalar fields. Caller-owned objects never enter the frozen tree.
function detach(s: T09Snapshot): T09Snapshot {
	const { organizationId, companyId, buildId, snapshotId, model, fieldKey } = s.scope;
	const d = s.definition;
	return Object.freeze({
		scope: Object.freeze({ organizationId, companyId, buildId, snapshotId, model, fieldKey }),
		revision: s.revision,
		state: s.state,
		definition: d && Object.freeze({
			type: d.type, required: d.required, unique: d.unique, visibility: d.visibility
		}),
		otherFieldKeys: Object.freeze([...s.otherFieldKeys]),
		referenceIds: Object.freeze([...s.referenceIds]),
		rows: Object.freeze(s.rows.map(({ rowId, revision, value }) =>
			Object.freeze({ rowId, revision, value })))
	});
}

function blocked(reason: 'authority' | 'snapshot' | 'operation' | 'receipts') {
	return Object.freeze({ ...posture, status: 'blocked', reason, snapshot: null } as const);
}

/** Rehearse one operation against a complete locked fixture. No live work or authorization. */
export function modelErpCardT09(input: T09Scenario) {
	if (!input || !authorized(input)) return blocked('authority');
	const { snapshot: s, operation: op, tx } = input;
	if (!validSnapshot(s)) return blocked('snapshot');
	if (!op || tx.action !== op.action || !revision(tx.expectedRevision) || !validOperation(op)) {
		return blocked('operation');
	}

	function simulate(result: Outcome, next: T09Snapshot = s) {
		if (!matchesReceipts(input, result)) return blocked('receipts');
		return Object.freeze({ ...posture, status: 'simulated', result, snapshot: detach(next) } as const);
	}

	if (tx.expectedRevision !== s.revision) return simulate('stale-revision');
	if (op.action !== 'write' && !revision(s.revision + 1)) return blocked('operation');
	if (op.action === 'create') {
		if (s.state !== 'absent' || s.otherFieldKeys.includes(s.scope.fieldKey)) {
			return simulate('name-conflict');
		}
	} else if (s.state !== 'active') return simulate('inactive');
	if (op.action === 'withdraw') {
		if (s.referenceIds.length) return simulate('referenced');
		return simulate('accepted', { ...s, state: 'withdrawn', revision: s.revision + 1 });
	}

	const definition = op.action === 'write' ? s.definition : op.definition;
	if (!validDefinition(definition)) return simulate('invalid-definition');
	// Lock in ascending row-key order. Creation and upgrades must cover every row.
	const { changes } = op;
	if (!Array.isArray(changes)
		|| (op.action === 'write' ? !changes.length : changes.length !== s.rows.length)) {
		return blocked('operation');
	}
	const pending = new SvelteMap<string, Row>();
	let previous = '';
	for (const change of changes) {
		if (!change || !id(change.rowId) || change.rowId <= previous || !revision(change.revision)) {
			return blocked('operation');
		}
		previous = change.rowId;
		pending.set(change.rowId, change);
	}
	const rows: Row[] = [];
	for (const row of s.rows) {
		const change = pending.get(row.rowId);
		if (!change) {
			rows.push(row);
			continue;
		}
		if (change.revision !== row.revision) return simulate('stale-revision');
		if (!revision(row.revision + 1)) return blocked('operation');
		rows.push({ rowId: row.rowId, revision: row.revision + 1, value: change.value });
		pending.delete(row.rowId);
	}
	if (pending.size) return blocked('operation');
	// Include untouched rows so a competing winner is visible to the next writer.
	const conflict = checkValues(rows, definition);
	if (conflict) return simulate(conflict);
	if (op.action === 'upgrade' && op.backfill === 'failed') return simulate('backfill-failed');
	return simulate('accepted', {
		...s, definition, state: 'active', rows,
		revision: op.action === 'write' ? s.revision : s.revision + 1
	});
}
