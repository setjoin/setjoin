/** Synthetic admin evidence only. No authority to purge, release a hold or deliver bytes. */
type Coverage = 'complete' | 'partial' | 'unknown';
type MailState = 'visible' | 'archived' | 'trash' | 'recoverable' | 'unknown';

export interface RetentionReview {
	readonly asOf: string;
	readonly organizationId: number;
	readonly mailboxId: number;
	readonly state: MailState;
	readonly coverage: Coverage;
	readonly hold: 'active' | 'released' | 'none' | 'unknown';
	/** The resolved policy. A null mailbox covers the organization, a null end is permanent. */
	readonly policy: Readonly<{
		organizationId: number;
		mailboxId: number | null;
		retainThrough: string | null;
	}> | null;
}

function validId(id: number): boolean {
	return Number.isSafeInteger(id) && id > 0;
}

// Fixed-width UTC days make inclusive comparisons independent of the host timezone.
function validDay(day: string): boolean {
	if (typeof day !== 'string' || !/^\d{4}-\d{2}-\d{2}$/.test(day) || day.startsWith('0000')) return false;
	const time = Date.parse(day);
	return Number.isFinite(time) && new Date(time).toISOString().slice(0, 10) === day;
}

export function reviewRetention(input: RetentionReview) {
	const { asOf, organizationId, mailboxId, state, coverage, hold, policy } = input;
	const knownState = ['visible', 'archived', 'trash', 'recoverable'].includes(state);
	const result = (reason: 'held' | 'uncertain' | 'outside-scope' | 'permanent' | 'retained' | 'expired') =>
		Object.freeze({
			state: knownState ? state : 'unknown',
			reason,
			uncertain: reason === 'uncertain' || coverage !== 'complete' || !knownState,
			// Expiry means eligibility for further review, never proof of destruction.
			eligibleForDeletion: reason === 'expired',
			preserveOriginal: reason !== 'expired'
		});
	if (hold === 'active') return result('held');
	if (coverage !== 'complete' || !knownState || (hold !== 'released' && hold !== 'none') ||
		!validId(organizationId) || !validId(mailboxId) || !validDay(asOf) || !policy ||
		!validId(policy.organizationId) || (policy.mailboxId !== null && !validId(policy.mailboxId))) {
		return result('uncertain');
	}
	if (policy.organizationId !== organizationId || (policy.mailboxId !== null && policy.mailboxId !== mailboxId)) {
		return result('outside-scope');
	}
	if (policy.retainThrough === null) return result('permanent');
	if (!validDay(policy.retainThrough)) return result('uncertain');
	return result(asOf > policy.retainThrough ? 'expired' : 'retained');
}

export interface ExportScope {
	readonly organizationId: number;
	readonly caseId: number;
	readonly caseRevision: number;
	readonly searchId: number;
	readonly custodianIds: readonly number[];
	readonly from: string;
	readonly through: string;
}

/** Exemption withholds the item. It never waives permission or audit requirements. */
type Treatment =
	| { readonly action: 'original'; readonly reason: null }
	| { readonly action: 'redacted'; readonly reason: 'privacy' | 'confidential' }
	| { readonly action: 'exempt'; readonly reason: 'privilege' | 'restricted' };

export type ExportEntry = Treatment & {
	readonly messageId: number;
	readonly revision: number;
	readonly custodianId: number;
	readonly receivedOn: string;
};

export type ExportEvidence = ExportEntry & {
	readonly canExport: boolean;
	readonly originalAvailable: boolean;
	readonly redactionVerified: boolean;
	readonly auditId: number;
};

export interface ExportApproval {
	readonly approvalId: number;
	readonly requesterId: number;
	readonly approverId: number;
	readonly canApprove: boolean;
	readonly status: 'pending' | 'approved' | 'revoked';
	readonly validThrough: string;
	readonly scope: ExportScope;
	readonly entries: readonly ExportEntry[];
}

/** Fresh case-bound search and current permissions, supplied independently of the approval. */
export interface ExportReview {
	readonly asOf: string;
	readonly requesterId: number;
	readonly canExportOrganization: boolean;
	readonly caseStatus: 'active' | 'closed';
	readonly scope: ExportScope;
	readonly coverage: Coverage;
	readonly items: readonly ExportEvidence[];
	readonly approval: ExportApproval | null;
}

type AuditEntry = ExportEntry & { readonly auditId: number };

/** Restricted review record. Only the aggregate log may leave the review context. */
export interface ExportReceipt {
	readonly reviewedOn: string;
	readonly approvalId: number;
	readonly requesterId: number;
	readonly approverId: number;
	readonly validThrough: string;
	readonly scope: ExportScope;
	readonly entries: readonly AuditEntry[];
}

function sameScope(a: ExportScope, b: ExportScope): boolean {
	return a.organizationId === b.organizationId && a.caseId === b.caseId && a.caseRevision === b.caseRevision &&
		a.searchId === b.searchId && a.from === b.from && a.through === b.through &&
		Array.isArray(b.custodianIds) && a.custodianIds.length === b.custodianIds.length &&
		a.custodianIds.every((id, index) => id === b.custodianIds[index]);
}

function validScope(scope: ExportScope, asOf: string): boolean {
	if (!scope || !validId(scope.organizationId) || !validId(scope.caseId) || !validId(scope.caseRevision) ||
		!validId(scope.searchId) || !validDay(scope.from) || !validDay(scope.through) ||
		scope.from > scope.through || scope.through > asOf || !Array.isArray(scope.custodianIds)) return false;
	const ids = new Set<number>(scope.custodianIds);
	return ids.size > 0 && ids.size === scope.custodianIds.length && [...ids].every(validId);
}

function sameEntry(a: ExportEntry, b: ExportEntry): boolean {
	return a.messageId === b.messageId && a.revision === b.revision && a.custodianId === b.custodianId &&
		a.receivedOn === b.receivedOn && a.action === b.action && a.reason === b.reason;
}

// Project only checked fields. Never copy search rows, approval objects or free-form reasons.
function auditEntry(item: ExportEvidence): AuditEntry | null {
	const { messageId, revision, custodianId, receivedOn, auditId, action, reason } = item;
	const metadata = { messageId, revision, custodianId, receivedOn, auditId };
	if (action === 'original' && reason === null) return Object.freeze({ ...metadata, action, reason });
	if (action === 'redacted' && item.redactionVerified === true && (reason === 'privacy' || reason === 'confidential')) {
		return Object.freeze({ ...metadata, action, reason });
	}
	if (action === 'exempt' && (reason === 'privilege' || reason === 'restricted')) {
		return Object.freeze({ ...metadata, action, reason });
	}
	return null;
}

type Refusal = 'case-inactive' | 'unauthorized' | 'approval-required' | 'revoked' | 'expired' |
	'invalid-scope' | 'scope-changed' | 'incomplete' | 'audit-unverified' | 'all-exempt';

function refuse(reason: Refusal) {
	const status = reason === 'incomplete' || reason === 'audit-unverified' ? 'uncertain' : 'refused';
	return Object.freeze({ status, preserveOriginal: true, receipt: null, log: Object.freeze({ status, reason }) } as const);
}

export function reviewExport(input: ExportReview) {
	const { asOf, requesterId, scope, items, approval } = input;
	if (input.caseStatus !== 'active') return refuse('case-inactive');
	if (input.canExportOrganization !== true || !validId(requesterId)) return refuse('unauthorized');
	if (approval?.status === 'revoked') return refuse('revoked');
	if (approval?.status !== 'approved' || approval.canApprove !== true || !validId(approval.approvalId) ||
		approval.requesterId !== requesterId || !validId(approval.approverId) || approval.approverId === requesterId) {
		return refuse('approval-required');
	}
	if (!validDay(asOf) || !validDay(approval.validThrough) || !validScope(scope, asOf)) return refuse('invalid-scope');
	if (asOf > approval.validThrough) return refuse('expired');
	if (!approval.scope || !sameScope(scope, approval.scope)) return refuse('scope-changed');
	if (input.coverage !== 'complete' || !Array.isArray(items) || !Array.isArray(approval.entries) ||
		items.length < 1 || items.length > 500 || items.length !== approval.entries.length) return refuse('incomplete');

	const { organizationId, caseId, caseRevision, searchId, custodianIds, from, through } = scope;
	const custodians = new Set(custodianIds);
	const messages = new Set<number>();
	const audits = new Set<number>();
	const entries: AuditEntry[] = [];
	let redacted = 0;
	let exempt = 0;
	for (let index = 0; index < items.length; index++) {
		const item: ExportEvidence = items[index];
		const approved: ExportEntry = approval.entries[index];
		if (!item || !approved || !validId(item.messageId) || messages.has(item.messageId) ||
			!validId(item.revision) || item.originalAvailable !== true) return refuse('incomplete');
		if (item.canExport !== true) return refuse('unauthorized');
		if (!custodians.has(item.custodianId) || !validDay(item.receivedOn) ||
			item.receivedOn < from || item.receivedOn > through) return refuse('invalid-scope');
		if (!sameEntry(item, approved)) return refuse('scope-changed');
		const entry = auditEntry(item);
		if (!entry || !validId(entry.auditId) || audits.has(entry.auditId)) return refuse('audit-unverified');
		messages.add(entry.messageId);
		audits.add(entry.auditId);
		entries.push(entry);
		if (entry.action === 'redacted') redacted++;
		if (entry.action === 'exempt') exempt++;
	}
	if (exempt === items.length) return refuse('all-exempt');

	const receipt: ExportReceipt = Object.freeze({
		reviewedOn: asOf, requesterId, approverId: approval.approverId,
		approvalId: approval.approvalId, validThrough: approval.validThrough,
		scope: Object.freeze({ organizationId, caseId, caseRevision, searchId, from, through,
			custodianIds: Object.freeze([...custodianIds]) }),
		entries: Object.freeze(entries)
	});
	const log = Object.freeze({ status: 'reviewed', included: items.length - exempt, redacted, exempt } as const);
	return Object.freeze({ status: 'reviewed', preserveOriginal: true, receipt, log } as const);
}

/** Recheck against fresh evidence before reuse, even when the selected IDs are unchanged. */
export function isExportReceiptCurrent(receipt: ExportReceipt, input: ExportReview): boolean {
	const current = reviewExport(input).receipt;
	return current !== null && !!receipt?.scope && Array.isArray(receipt.entries) &&
		validDay(receipt.reviewedOn) && receipt.reviewedOn <= current.reviewedOn &&
		current.approvalId === receipt.approvalId && current.requesterId === receipt.requesterId &&
		current.approverId === receipt.approverId && current.validThrough === receipt.validThrough &&
		sameScope(current.scope, receipt.scope) && current.entries.length === receipt.entries.length &&
		current.entries.every((entry, index) => {
			const previous = receipt.entries[index];
			return previous && entry.auditId === previous.auditId && sameEntry(entry, previous);
		});
}
