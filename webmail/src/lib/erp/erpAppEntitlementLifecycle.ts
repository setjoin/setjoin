// Stage-0 pure synthetic TypeScript ERP boundary model. No runtime authority or I/O.
export const erpAppEntitlementLifecycle = Object.freeze({
	enabled: false,
	g0Status: 'no-go',
	liveVerification: 'pending',
} as const);

type Scope = Readonly<{
	organizationId: string;
	companyId: string;
	catalogVersion: number;
	entitlementRevision: number;
}>;

type App = Readonly<{
	appId: string;
	enabled: boolean | null; // null means the catalog supplies no switch.
	protected: boolean;
	dependencies: readonly string[];
}>;

type Evidence = Readonly<{
	subjectId: string;
	membershipRevision: number;
	receiptId: string;
	status: 'active' | 'revoked';
	expiresOn: string; // Exclusive UTC calendar day.
}>;

type Binding = Evidence & Readonly<{
	role: 'app-admin' | 'member';
	deviceId: string;
	selectionGeneration: number;
}>;

const surfaces = Object.freeze(['open-page', 'subscription', 'deep-link', 'download'] as const);
type Surface = (typeof surfaces)[number];

type Grant = Evidence & Readonly<{
	appId: string;
	actions: readonly Surface[];
	fields: readonly string[];
}>;

/** A single company's current CAT and ORG projections, supplied by the fixture. */
export type ErpEntitlementSnapshot = Scope & Readonly<{
	asOf: string;
	apps: readonly App[];
	bindings: readonly Binding[];
	grants: readonly Grant[];
}>;

type Attempt = Scope & Readonly<{
	subjectId: string;
	deviceId: string;
	membershipRevision: number;
	selectionGeneration: number;
	bindingReceiptId: string;
	appId: string;
}>;

export type ErpAccessRequest = Attempt & Readonly<{
	action: Surface;
	fieldId: string;
	grantReceiptId: string;
}>;

export type ErpEntitlementCommand = Attempt & Readonly<{
	source: 'admin' | 'legacy' | 'import';
}> & (
	| Readonly<{ action: 'enable' | 'disable'; targetSubjectId?: never; targetMembershipRevision?: never }>
	| Readonly<{ action: 'emergency-revoke'; targetSubjectId: string; targetMembershipRevision: number }>
);

function validId(value: string): boolean {
	return typeof value === 'string' && /^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$/.test(value);
}

function revision(value: number): boolean {
	return Number.isSafeInteger(value) && value > 0;
}

function validDay(value: string): boolean {
	if (typeof value !== 'string' || !/^\d{4}-\d{2}-\d{2}$/.test(value)) return false;
	const ms = Date.parse(value);
	return Number.isFinite(ms) && new Date(ms).toISOString().slice(0, 10) === value;
}

function uniqueIds(values: readonly string[]): boolean {
	return Array.isArray(values) && new Set(values).size === values.length && [...values].every(validId);
}

// Reject cycles even in disabled branches. Every enabled edge must already
// have an enabled prerequisite before a command can advance the snapshot.
function catalog(rows: readonly App[]) {
	if (!Array.isArray(rows)) return null;
	const apps = new Map<string, App>();
	const dependents = new Map<string, string[]>();
	const remaining = new Map<string, number>();
	const ready: string[] = [];
	for (const app of rows) {
		if (!app || !validId(app.appId) || apps.has(app.appId) ||
			(app.enabled !== null && typeof app.enabled !== 'boolean') ||
			typeof app.protected !== 'boolean' || !uniqueIds(app.dependencies)) return null;
		apps.set(app.appId, app);
		remaining.set(app.appId, app.dependencies.length);
		if (app.dependencies.length === 0) ready.push(app.appId);
	}
	for (const app of apps.values()) {
		for (const id of app.dependencies) {
			const prerequisite = apps.get(id);
			if (!prerequisite || (app.enabled && !prerequisite.enabled)) return null;
			const children = dependents.get(id) ?? [];
			children.push(app.appId);
			dependents.set(id, children);
		}
	}
	for (const id of ready) {
		for (const child of dependents.get(id) ?? []) {
			const count = (remaining.get(child) ?? 0) - 1;
			remaining.set(child, count);
			if (count === 0) ready.push(child);
		}
	}
	return ready.length === apps.size ? { apps, dependents } : null;
}

function validEvidence(row: Evidence, receipts: Set<string>): boolean {
	if (!row || !validId(row.subjectId) || !revision(row.membershipRevision) ||
		!validId(row.receiptId) || receipts.has(row.receiptId) || !validDay(row.expiresOn) ||
		(row.status !== 'active' && row.status !== 'revoked')) return false;
	receipts.add(row.receiptId);
	return true;
}

function indexSnapshot(state: ErpEntitlementSnapshot) {
	if (!state || !validId(state.organizationId) || !validId(state.companyId) ||
		!revision(state.catalogVersion) || !revision(state.entitlementRevision) ||
		!validDay(state.asOf) || !Array.isArray(state.bindings) || !Array.isArray(state.grants)) return null;
	const graph = catalog(state.apps);
	if (!graph) return null;
	const receipts = new Set<string>();
	const bindings = new Map<string, Binding>();
	for (const binding of state.bindings) {
		if (!validEvidence(binding, receipts) || bindings.has(binding.subjectId) ||
			!validId(binding.deviceId) || !revision(binding.selectionGeneration) ||
			(binding.role !== 'member' && binding.role !== 'app-admin')) return null;
		bindings.set(binding.subjectId, binding);
	}
	const grants = new Map<string, Grant>();
	for (const grant of state.grants) {
		if (!validEvidence(grant, receipts) || !graph.apps.has(grant.appId) ||
			!uniqueIds(grant.fields) || grant.fields.length === 0 ||
			!uniqueIds(grant.actions) || grant.actions.length === 0) return null;
		for (const action of grant.actions) if (!surfaces.includes(action)) return null;
		const key = grant.subjectId + ':' + grant.appId;
		if (grants.has(key)) return null;
		grants.set(key, grant);
	}
	return { ...graph, bindings, grants };
}

function active(row: Evidence, day: string): boolean {
	return row.status === 'active' && day < row.expiresOn;
}

function context(state: ErpEntitlementSnapshot, attempt: Attempt) {
	const index = indexSnapshot(state);
	if (!index || !attempt) return 'invalid-input';
	if (attempt.organizationId !== state.organizationId || attempt.companyId !== state.companyId) {
		return 'wrong-scope';
	}
	if (attempt.catalogVersion !== state.catalogVersion ||
		attempt.entitlementRevision !== state.entitlementRevision) return 'stale-revision';
	const actor = index.bindings.get(attempt.subjectId);
	if (!actor || !active(actor, state.asOf) || attempt.deviceId !== actor.deviceId ||
		attempt.bindingReceiptId !== actor.receiptId || attempt.membershipRevision !== actor.membershipRevision ||
		attempt.selectionGeneration !== actor.selectionGeneration) return 'invalid-binding';
	const app = index.apps.get(attempt.appId);
	if (!app || app.enabled === null) return 'missing-switch';
	return { ...index, actor, app };
}

type ContextFailure = Extract<ReturnType<typeof context>, string>;

/** Re-evaluate even previously opened or queued work against the latest snapshot. */
export function evaluateErpAppAccess(state: ErpEntitlementSnapshot, request: ErpAccessRequest) {
	const current = context(state, request);
	if (typeof current === 'string') return denied(current);
	if (!current.app.enabled) return denied('disabled');
	const grant = current.grants.get(request.subjectId + ':' + request.appId);
	if (!grant || !active(grant, state.asOf) || grant.receiptId !== request.grantReceiptId ||
		grant.membershipRevision !== current.actor.membershipRevision ||
		!grant.actions.includes(request.action) || !grant.fields.includes(request.fieldId)) {
		return denied('invalid-grant');
	}
	return Object.freeze({ ...erpAppEntitlementLifecycle, allowed: true, reason: 'granted' } as const);
}

function denied(reason: ContextFailure | 'disabled' | 'invalid-grant') {
	return Object.freeze({ ...erpAppEntitlementLifecycle, allowed: false, reason } as const);
}

function reject(reason: ContextFailure | 'admin-required' | 'invalid-command' | 'invalid-target'
	| 'unchanged' | 'protected' | 'dependency-conflict' | 'revision-exhausted') {
	return Object.freeze({ ...erpAppEntitlementLifecycle, status: 'rejected', reason } as const);
}

/** Simulate a single compare-and-set. Feed the returned snapshot into the next attempt. */
export function applyErpAppEntitlementCommand(state: ErpEntitlementSnapshot, command: ErpEntitlementCommand) {
	const current = context(state, command);
	if (typeof current === 'string') return reject(current);
	const { actor, app, apps, bindings, dependents } = current;
	if (actor.role !== 'app-admin') return reject('admin-required');
	if (!['admin', 'legacy', 'import'].includes(command.source)) return reject('invalid-command');
	const entitlementRevision = state.entitlementRevision + 1;
	if (!revision(entitlementRevision)) return reject('revision-exhausted');

	const affected = new Set([app.appId]);
	let target: Binding | null = null;
	switch (command.action) {
		case 'enable':
		case 'disable': {
			if (command.targetSubjectId !== undefined || command.targetMembershipRevision !== undefined) {
				return reject('invalid-command');
			}
			if (app.enabled === (command.action === 'enable')) return reject('unchanged');
			if (command.action === 'enable') {
				if (app.dependencies.some((id) => !apps.get(id)?.enabled)) return reject('dependency-conflict');
			} else {
				if (app.protected) return reject('protected');
				if (dependents.get(app.appId)?.some((id) => apps.get(id)?.enabled)) {
					return reject('dependency-conflict');
				}
			}
			break;
		}
		case 'emergency-revoke': {
			target = bindings.get(command.targetSubjectId) ?? null;
			if (!target || target.membershipRevision !== command.targetMembershipRevision) {
				return reject('invalid-target');
			}
			// Follow the full reverse dependency closure without changing shared switches.
			for (const id of affected) {
				for (const child of dependents.get(id) ?? []) affected.add(child);
			}
			break;
		}
		default:
			return reject('invalid-command');
	}

	const revoke = (grant: Grant) => target !== null && grant.subjectId === target.subjectId &&
		affected.has(grant.appId) && grant.status === 'active';
	if (target && !state.grants.some(revoke)) return reject('unchanged');

	const snapshot: ErpEntitlementSnapshot = Object.freeze({
		organizationId: state.organizationId,
		companyId: state.companyId,
		catalogVersion: state.catalogVersion,
		entitlementRevision,
		asOf: state.asOf,
		apps: Object.freeze(state.apps.map((row) => Object.freeze({
			appId: row.appId, protected: row.protected,
			enabled: !target && row.appId === app.appId ? command.action === 'enable' : row.enabled,
			dependencies: Object.freeze([...row.dependencies]),
		}))),
		bindings: Object.freeze(state.bindings.map((row) => Object.freeze({
			subjectId: row.subjectId, role: row.role, deviceId: row.deviceId,
			membershipRevision: row.membershipRevision, selectionGeneration: row.selectionGeneration,
			receiptId: row.receiptId, status: row.status, expiresOn: row.expiresOn,
		}))),
		grants: Object.freeze(state.grants.map((row) => Object.freeze({
			subjectId: row.subjectId, appId: row.appId, membershipRevision: row.membershipRevision,
			receiptId: row.receiptId, status: revoke(row) ? 'revoked' as const : row.status,
			expiresOn: row.expiresOn, actions: Object.freeze([...row.actions]), fields: Object.freeze([...row.fields]),
		}))),
	});
	const receipt = Object.freeze({
		organizationId: snapshot.organizationId, companyId: snapshot.companyId,
		catalogVersion: snapshot.catalogVersion, previousRevision: state.entitlementRevision,
		entitlementRevision, actorId: actor.subjectId, source: command.source,
		action: command.action, appId: app.appId, dependencies: Object.freeze([...app.dependencies]),
		invalidation: Object.freeze({
			subjectId: target?.subjectId ?? null, membershipRevision: target?.membershipRevision ?? null,
			appIds: Object.freeze([...affected]), surfaces,
		}),
	});
	return Object.freeze({ ...erpAppEntitlementLifecycle, status: 'applied', snapshot, receipt } as const);
}
