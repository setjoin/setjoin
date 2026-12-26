// T04 Stage-0 pure synthetic TypeScript ERP boundary model. All evidence is fixture data.
export const erpCompanyTransactionPosture = Object.freeze({
	stage: 0, enabled: false, g0Status: 'no-go', liveVerification: 'pending'
} as const);

// Each non-null operation names its required ownership check or creation source.
// The two legacy scope probes only need read access.
export const erpCompanyTableCatalog = Object.freeze([
	Object.freeze({
		table: 'sample_documents', securityClass: 'company', rls: true, forceRls: true,
		select: 'owned-key', insert: 'authenticated-scope',
		update: 'owned-key-and-revision', delete: 'owned-key-and-revision'
	}),
	Object.freeze({
		table: 'user_scope', securityClass: 'user', rls: true, forceRls: true,
		select: 'authenticated-user', insert: null, update: null, delete: null
	}),
	Object.freeze({
		table: 'mailbox_scope', securityClass: 'mailbox', rls: true, forceRls: true,
		select: 'authorized-mailbox', insert: null, update: null, delete: null
	})
] as const);

type TableRule = (typeof erpCompanyTableCatalog)[number];
type DatabaseReceipt = Readonly<{
	phase: 'install' | 'reconfigure';
	role: 'setjoin_app';
	superuser: boolean;
	bypassRls: boolean;
	ownsTables: boolean;
	tables: readonly TableRule[];
}>;

type Owner = Readonly<{
	organizationId: string;
	companyId: string;
	userId: string;
	mailboxId: string;
}>;
type RowKey = Owner & Readonly<{ documentId: string }>;
export type ErpSampleDocument = RowKey & Readonly<{ revision: number; title: string }>;

type Grant = Readonly<{
	grantId: string;
	organizationId: string;
	userId: string;
	companyId: string;
	membershipRevision: number;
	role: 'reader' | 'editor';
	status: 'active' | 'revoked';
	expiresOn: string;
}>;
type Selection = Owner & Readonly<{ deviceId: string; selectionGeneration: number }>;
type Target = RowKey & Readonly<{
	deviceId: string;
	operationId: string;
	expectedRevision: number;
	action: 'read' | 'create' | 'update' | 'delete';
	fields: readonly 'title'[];
}>;

export type ErpCompanyAttempt = Readonly<{
	/** Current host view of one authenticated principal, independent of the request. */
	current: (Selection & Readonly<{ grants: readonly Grant[] }>) | null;
	on: string;
	receipt: (Target & Readonly<{
		source: 'public-http/PolicyGate';
		verified: boolean;
		selectionGeneration: number;
		grantId: string;
		membershipRevision: number;
		role: Grant['role'];
	}>) | null;
	request: Target & Readonly<{ title: string | null }>;
	finish: 'commit' | 'rollback';
}>;

export type ErpCompanyTransactionScenario = Readonly<{
	install: DatabaseReceipt;
	reconfigure: DatabaseReceipt;
	connectionId: string;
	documents: readonly ErpSampleDocument[];
	attempts: readonly ErpCompanyAttempt[];
}>;

function validId(value: string): boolean {
	return typeof value === 'string' && /^[a-zA-Z0-9][a-zA-Z0-9_-]{0,63}$/.test(value);
}

function positive(value: number): boolean {
	return Number.isSafeInteger(value) && value > 0;
}

function validDay(value: string): boolean {
	if (typeof value !== 'string' || !/^\d{4}-\d{2}-\d{2}$/.test(value)) return false;
	const date = new Date(value);
	return Number.isFinite(date.getTime()) && date.toISOString().slice(0, 10) === value;
}

function validTitle(value: string | null): value is string {
	return typeof value === 'string' && value.trim().length > 0 && !/\p{Cc}/u.test(value);
}

// Preserve the declared readonly element types across runtime shape checks.
function isList(value: unknown): boolean {
	return Array.isArray(value);
}

function validDatabase(receipt: DatabaseReceipt, phase: DatabaseReceipt['phase']): boolean {
	if (receipt?.phase !== phase || receipt.role !== 'setjoin_app' || receipt.superuser !== false
		|| receipt.bypassRls !== false || receipt.ownsTables !== false
		|| !isList(receipt.tables) || receipt.tables.length !== erpCompanyTableCatalog.length) {
		return false;
	}
	return erpCompanyTableCatalog.every(expected => {
		const actual = receipt.tables.find(rule => rule?.table === expected.table);
		return actual != null && Object.keys(actual).length === Object.keys(expected).length
			&& Object.entries(expected).every(([key, value]) =>
				Object.hasOwn(actual, key) && actual[key as keyof TableRule] === value);
	});
}

function validKey(key: RowKey): boolean {
	return !!key && [key.organizationId, key.companyId, key.userId, key.mailboxId, key.documentId].every(validId);
}

function rowId(key: RowKey): string {
	return [key.organizationId, key.companyId, key.userId, key.mailboxId, key.documentId].join('/');
}

function validFields(target: Target): boolean {
	if (!isList(target.fields)) return false;
	switch (target.action) {
		case 'read':
		case 'create':
		case 'update':
			return target.fields.length === 1 && target.fields[0] === 'title';
		case 'delete':
			return target.fields.length === 0;
		default:
			return false;
	}
}

function validRequest(request: ErpCompanyAttempt['request']): boolean {
	const keys = ['organizationId', 'companyId', 'userId', 'mailboxId', 'documentId',
		'deviceId', 'operationId', 'expectedRevision', 'action', 'fields', 'title'];
	if (!validKey(request) || !validId(request.deviceId) || !validId(request.operationId)
		|| !validFields(request) || Object.keys(request).length !== keys.length
		|| !keys.every(key => Object.hasOwn(request, key))) return false;
	const writesTitle = request.action === 'create' || request.action === 'update';
	return (writesTitle ? validTitle(request.title) : request.title === null)
		&& (request.action === 'create' ? request.expectedRevision === 0 : positive(request.expectedRevision));
}

function currentGrant(current: NonNullable<ErpCompanyAttempt['current']>): Grant | undefined {
	if (!isList(current.grants)) return;
	const ids = new Set<string>();
	const companies = new Set<string>();
	let selected: Grant | undefined;
	for (const grant of current.grants) {
		if (!grant || !validId(grant.grantId) || !validId(grant.companyId)
			|| grant.organizationId !== current.organizationId || grant.userId !== current.userId
			|| !positive(grant.membershipRevision) || !validDay(grant.expiresOn)
			|| (grant.status !== 'active' && grant.status !== 'revoked')
			|| (grant.role !== 'reader' && grant.role !== 'editor')
			|| ids.has(grant.grantId) || companies.has(grant.companyId)) return;
		ids.add(grant.grantId);
		companies.add(grant.companyId);
		if (grant.companyId === current.companyId) selected = grant;
	}
	return selected;
}

type Denial = 'request' | 'scope' | 'receipt' | 'grant' | 'row';

function denied(reason: Denial) {
	return Object.freeze({ status: 'denied', reason, transaction: null, row: null } as const);
}

// Only this path can construct a CompanyTx. Never accept a connection scope from a fixture.
function bind({ current, on, receipt, request, finish }: ErpCompanyAttempt) {
	if (!validRequest(request) || !validDay(on) || (finish !== 'commit' && finish !== 'rollback')) {
		return denied('request');
	}
	if (!current || !positive(current.selectionGeneration) || current.deviceId !== request.deviceId
		|| current.organizationId !== request.organizationId || current.companyId !== request.companyId
		|| current.userId !== request.userId || current.mailboxId !== request.mailboxId) {
		return denied('scope');
	}
	if (receipt?.source !== 'public-http/PolicyGate' || receipt.verified !== true
		|| !validKey(receipt) || rowId(receipt) !== rowId(request) || receipt.deviceId !== current.deviceId
		|| receipt.selectionGeneration !== current.selectionGeneration || receipt.operationId !== request.operationId
		|| receipt.expectedRevision !== request.expectedRevision || receipt.action !== request.action
		|| !validFields(receipt)) return denied('receipt');
	const grant = currentGrant(current);
	if (!grant || grant.status !== 'active' || grant.expiresOn <= on || grant.grantId !== receipt.grantId
		|| grant.membershipRevision !== receipt.membershipRevision || grant.role !== receipt.role
		|| (grant.role === 'reader' && request.action !== 'read')) return denied('grant');

	const key = Object.freeze({
		organizationId: current.organizationId, companyId: current.companyId,
		userId: current.userId, mailboxId: current.mailboxId, documentId: request.documentId
	});
	const transaction = Object.freeze({
		source: receipt.source, deviceId: current.deviceId, selectionGeneration: current.selectionGeneration,
		grantId: grant.grantId, membershipRevision: grant.membershipRevision, role: grant.role,
		key, operationId: request.operationId, action: request.action, expectedRevision: request.expectedRevision,
		fields: Object.freeze([...request.fields]), lockOrder: Object.freeze(['membership', 'sample_document'] as const),
		writer: request.action === 'read' ? null : current.userId
	});
	return { status: 'bound', transaction } as const;
}

// Tombstones keep a deleted key from being recreated at an old revision during this replay.
type Documents = Map<string, ErpSampleDocument | null>;

function execute(documents: Documents, attempt: ErpCompanyAttempt) {
	const bound = bind(attempt);
	if (bound.status === 'denied') return bound;
	const { transaction } = bound;
	const { action, key, expectedRevision } = transaction;
	const id = rowId(key);
	const existing = documents.get(id);
	if (action === 'create' ? existing !== undefined : existing?.revision !== expectedRevision) {
		return denied('row');
	}
	let row: ErpSampleDocument | null = existing ?? null;
	if (action === 'create' || action === 'update') {
		const { title } = attempt.request;
		if (title === null || !positive(expectedRevision + 1)) return denied('row');
		row = Object.freeze({ ...key, title, revision: expectedRevision + 1 });
	} else if (action === 'delete') {
		row = null;
	}
	if (attempt.finish === 'rollback') {
		return Object.freeze({ status: 'rolled-back', transaction, row: null } as const);
	}
	if (action !== 'read') documents.set(id, row);
	return Object.freeze({ status: 'committed', transaction, row } as const);
}

function blocked(reason: 'database' | 'documents' | 'attempts') {
	return Object.freeze({ ...erpCompanyTransactionPosture, status: 'blocked', reason } as const);
}

/** Replay sequential checkouts of one synthetic connection. Only committed rows survive a return. */
export function modelErpCompanyTransactionBoundary(scenario: ErpCompanyTransactionScenario) {
	if (!validDatabase(scenario?.install, 'install') || !validDatabase(scenario.reconfigure, 'reconfigure')) {
		return blocked('database');
	}
	const { documents, attempts, connectionId } = scenario;
	if (!isList(documents)) return blocked('documents');
	const rows: Documents = new Map();
	for (const row of documents) {
		if (!validKey(row) || !positive(row.revision) || !validTitle(row.title) || rows.has(rowId(row))) {
			return blocked('documents');
		}
		const { organizationId, companyId, userId, mailboxId, documentId, revision, title } = row;
		rows.set(rowId(row), Object.freeze({ organizationId, companyId, userId, mailboxId, documentId, revision, title }));
	}
	if (!validId(connectionId) || !isList(attempts) || !attempts.length) return blocked('attempts');
	const operations = new Set<string>();
	for (const attempt of attempts) {
		const id = attempt?.request?.operationId;
		if (!validId(id) || operations.has(id)) return blocked('attempts');
		operations.add(id);
	}
	const results = attempts.map(attempt => Object.freeze({
		...execute(rows, attempt),
		connection: Object.freeze({ connectionId, state: 'returned', companyId: null } as const)
	}));
	return Object.freeze({ ...erpCompanyTransactionPosture, status: 'replayed', results: Object.freeze(results) } as const);
}
