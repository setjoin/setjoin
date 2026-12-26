/** T08.a. Stage-0 pure synthetic TypeScript ERP boundary model for one document. */
export const erpCommitReceiptReconcilePosture = Object.freeze({
	enabled: false,
	g0Status: 'no-go',
	liveVerification: 'pending',
} as const);

type Row = Readonly<{ rowKey: string; revision: number }>;

/** Synthetic host observations. The request has no authority to supply a job or set retention. */
export type ErpCommitHost = Readonly<{
	organizationId: string;
	currentCompanyId: string;
	subjectId: string;
	role: 'operator' | 'viewer';
	today: string;
	authorizationGeneration: number;
	operationKey: string;
	requestDigest: string;
	receiptPolicy: 'durable' | 'ordinary';
	grant: Readonly<{
		grantId: string;
		organizationId: string;
		companyId: string;
		subjectId: string;
		documentId: string;
		action: 'submit';
		scopeId: string;
		contractVersion: string;
		effectKey: string;
		obligationBasisId: string;
		authorizationGeneration: number;
		revoked: boolean;
		expiresOn: string;
	}>;
}>;

export type ErpCommitRequest = Readonly<{
	requestKey: string;
	documentId: string;
	contractVersion: string;
	effectKey: string;
	revision: number;
	rows: readonly Row[];
}>;

type Document = Readonly<{
	organizationId: string;
	companyId: string;
	documentId: string;
	revision: number;
	rows: readonly Row[];
	status: 'draft' | 'submitted';
	operationKey: string | null;
}>;

type Records = ReturnType<typeof commitRecords>;

/** Only observations for this one submission belong in these collections. */
export type ErpCommitSnapshot = Readonly<{
	document: Document;
	audits: readonly Records['audit'][];
	tasks: readonly Records['task'][];
	notifications: readonly Records['notification'][];
	receipts: readonly Records['receipt'][];
}>;

type Attempt = 'submit' | 'fail-last-row' | 'reconcile';

function validId(value: string): boolean {
	return typeof value === 'string' && /^[A-Za-z0-9][A-Za-z0-9_-]{0,95}$/.test(value);
}

function validRevision(value: number): boolean {
	return Number.isSafeInteger(value) && value > 0;
}

function validDay(value: string): boolean {
	if (typeof value !== 'string' || !/^[1-9]\d{3}-\d{2}-\d{2}$/.test(value)) return false;
	const date = new Date(value + 'T00:00:00Z');
	return Number.isFinite(date.getTime()) && date.toISOString().slice(0, 10) === value;
}

function hasOnlyFields(value: object, fields: readonly string[]): boolean {
	return Object.keys(value).length === fields.length && fields.every(key => Object.hasOwn(value, key));
}

function authorized(host: ErpCommitHost, doc: Document, request: ErpCommitRequest): boolean {
	const grant = host?.grant;
	return !!grant && !!doc && !!request && host.role === 'operator' &&
		grant.action === 'submit' && grant.revoked === false &&
		validDay(host.today) && validDay(grant.expiresOn) && host.today < grant.expiresOn &&
		validRevision(host.authorizationGeneration) &&
		grant.authorizationGeneration === host.authorizationGeneration &&
		[grant.grantId, grant.organizationId, grant.companyId, grant.subjectId, grant.documentId,
			grant.scopeId, grant.contractVersion, grant.effectKey, grant.obligationBasisId].every(validId) &&
		grant.organizationId === host.organizationId && doc.organizationId === grant.organizationId &&
		grant.companyId === host.currentCompanyId && doc.companyId === grant.companyId &&
		grant.subjectId === host.subjectId && grant.documentId === doc.documentId &&
		request.documentId === doc.documentId && request.contractVersion === grant.contractVersion &&
		request.effectKey === grant.effectKey;
}

/** Compare the complete row set in deterministic lock order, independent of request order. */
function orderedRows(rows: readonly Row[]): readonly Row[] | null {
	if (!Array.isArray(rows) || rows.length === 0) return null;
	const seen = new Set<string>();
	const ordered: Row[] = [];
	for (const row of rows) {
		if (!row || !validId(row.rowKey) || !validRevision(row.revision) ||
			!hasOnlyFields(row, ['rowKey', 'revision']) || seen.has(row.rowKey)) return null;
		seen.add(row.rowKey);
		ordered.push(row);
	}
	return ordered.sort((a, b) => a.rowKey === b.rowKey ? 0 : a.rowKey < b.rowKey ? -1 : 1);
}

function commitRecords(host: ErpCommitHost, request: ErpCommitRequest) {
	const { operationKey, requestDigest, grant } = host;
	const binding = {
		operationKey,
		organizationId: grant.organizationId,
		companyId: grant.companyId,
		subjectId: grant.subjectId,
		documentId: grant.documentId,
		action: grant.action,
		scopeId: grant.scopeId,
		contractVersion: grant.contractVersion,
		effectKey: grant.effectKey,
		grantId: grant.grantId,
		authorizationGeneration: grant.authorizationGeneration,
		obligationBasisId: grant.obligationBasisId,
	};
	// The separators are outside the ID alphabet. No caller-selected task reference.
	const taskRef = Object.values(binding).join(':');
	const audit = Object.freeze({
		...binding, requestDigest, writer: 'owning-reducer', revision: request.revision + 1,
	} as const);
	const task = Object.freeze({
		...binding, requestDigest, taskRef, leaseGeneration: 0,
		commitStatus: 'committed', acceptanceStatus: 'unconfirmed',
	} as const);
	const notification = Object.freeze({
		operationKey, taskRef, effectKey: grant.effectKey, status: 'intent',
	} as const);
	const receipt = Object.freeze({
		operationKey, requestKey: request.requestKey, commitStatus: 'committed',
	} as const);
	return { audit, task, notification, receipt };
}

/** All record fields are scalar. Extra fields, conflicting facts and duplicates fail closed. */
function matchesOne<T extends Readonly<Record<string, unknown>>>(
	records: readonly T[], expected: T,
): boolean {
	if (records.length !== 1) return false;
	const record: T = records[0];
	const keys = Object.keys(expected);
	return !!record && hasOnlyFields(record, keys) && keys.every(key => record[key] === expected[key]);
}

function reject(reason: 'unauthorized' | 'invalid' | 'stale' | 'already-submitted' |
	'missing-receipt' | 'conflict') {
	return Object.freeze({ status: 'rejected', reason, commitStatus: 'unknown' } as const);
}

/**
 * A lost reply leaves the committed snapshot with the synthetic host. Reconciliation
 * only reads that snapshot. An ordinary second command checks current document state.
 */
export function erpCommitReceiptReconcile(
	host: ErpCommitHost,
	snapshot: ErpCommitSnapshot,
	request: ErpCommitRequest,
	attempt: Attempt,
) {
	const doc = snapshot?.document;
	if (!authorized(host, doc, request)) return reject('unauthorized');
	if ((attempt !== 'submit' && attempt !== 'fail-last-row' && attempt !== 'reconcile') ||
		(host.receiptPolicy !== 'durable' && host.receiptPolicy !== 'ordinary') ||
		(doc.status !== 'draft' && doc.status !== 'submitted') ||
		!validId(host.operationKey) || !validId(request.requestKey) ||
		request.requestKey === request.effectKey ||
		!hasOnlyFields(request, ['requestKey', 'documentId', 'contractVersion', 'effectKey', 'revision', 'rows']) ||
		typeof host.requestDigest !== 'string' || !/^[a-f0-9]{64}$/.test(host.requestDigest) ||
		!validRevision(doc.revision) || !validRevision(request.revision) ||
		!validRevision(request.revision + 1)) return reject('invalid');

	const { audits, tasks, notifications, receipts } = snapshot;
	const collections = [audits, tasks, notifications, receipts];
	if (!collections.every(Array.isArray)) return reject('invalid');
	const current = orderedRows(doc.rows);
	const expected = orderedRows(request.rows);
	if (!current || !expected || current.length !== expected.length) return reject('invalid');

	const submitted = doc.status === 'submitted';
	if (submitted && host.receiptPolicy === 'ordinary' && attempt !== 'reconcile') {
		return reject('already-submitted');
	}
	if (attempt === 'reconcile' && (!submitted || receipts.length === 0)) {
		return reject('missing-receipt');
	}
	const increment = submitted ? 1 : 0;
	if (doc.revision !== request.revision + increment ||
		current.some((row, index) => row.rowKey !== expected[index].rowKey ||
			row.revision !== expected[index].revision + increment ||
			!validRevision(expected[index].revision + 1))) return reject('stale');

	const { audit, task, notification, receipt } = commitRecords(host, request);
	if (submitted) {
		if (receipts.length === 0) return reject('missing-receipt');
		if (host.receiptPolicy !== 'durable' || doc.operationKey !== host.operationKey ||
			!matchesOne(receipts, receipt) || !matchesOne(audits, audit) ||
			!matchesOne(tasks, task) || !matchesOne(notifications, notification)) {
			return reject('conflict');
		}
		return Object.freeze({
			status: 'reconciled', commitStatus: task.commitStatus, acceptanceStatus: task.acceptanceStatus,
			operationKey: receipt.operationKey, documentId: doc.documentId, revision: doc.revision,
			taskRef: task.taskRef, effectKey: task.effectKey,
		} as const);
	}
	if (doc.operationKey !== null || collections.some(items => items.length !== 0)) {
		return reject('conflict');
	}

	// Stage all changes privately. A late failure publishes no partial snapshot.
	const rows = current.map(row => Object.freeze({ rowKey: row.rowKey, revision: row.revision + 1 }));
	if (attempt === 'fail-last-row') {
		return Object.freeze({ status: 'rolled-back', commitStatus: 'not-committed' } as const);
	}
	const document = Object.freeze({
		organizationId: doc.organizationId, companyId: doc.companyId, documentId: doc.documentId,
		status: 'submitted', operationKey: host.operationKey, revision: audit.revision,
		rows: Object.freeze(rows),
	} as const);
	const committed: ErpCommitSnapshot = Object.freeze({
		document,
		audits: Object.freeze([audit]),
		tasks: Object.freeze([task]),
		notifications: Object.freeze([notification]),
		receipts: Object.freeze(host.receiptPolicy === 'durable' ? [receipt] : []),
	});
	return Object.freeze({
		status: 'committed', commitStatus: task.commitStatus, acceptanceStatus: task.acceptanceStatus,
		snapshot: committed,
	} as const);
}
