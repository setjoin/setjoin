// A14 (#981). All inputs describe synthetic observations, never authority to connect.
export const standardClientVerification = Object.freeze({
	enabled: false,
	classicEquivalent: false,
	server: 'pending',
	ui: 'pending',
	liveClients: 'pending',
	secondDevice: 'pending',
	isolatedComparison: 'pending'
} as const);

export type MailProtocol = 'imap' | 'pop' | 'smtp' | 'jmap';
type Transfer = 'send' | 'receive' | 'bounce';
export type MailOperation = Transfer | 'subscribe' | 'readFlags' | 'writeFlags' | 'delete'
	| 'folders' | 'sentCopies' | 'attachment';

// Protocol roles, not claims of server support. Bounce means reading a returned
// notice. SMTP can carry attachments but cannot read back a message or file Sent.
const retrieval = ['receive', 'attachment', 'delete', 'bounce'] as const;
const sync = [...retrieval, 'subscribe', 'readFlags', 'writeFlags', 'folders', 'sentCopies'] as const;
export const standardClientOperations: Readonly<Record<MailProtocol, readonly MailOperation[]>> =
	Object.freeze({
		imap: Object.freeze(sync),
		pop: Object.freeze(retrieval),
		smtp: Object.freeze(['send', 'attachment'] as const),
		jmap: Object.freeze([...sync, 'send'] as const)
	});

export interface SyntheticMailAccess {
	readonly mail?: boolean;
	readonly 'feature.imap'?: boolean;
	readonly 'feature.smtp_submission'?: boolean;
	readonly 'urn:ietf:params:jmap:mail'?: boolean;
	readonly 'urn:ietf:params:jmap:submission'?: boolean;
}

export function standardClientAccess(
	protocol: MailProtocol, operation: MailOperation, access: SyntheticMailAccess = {}
) {
	if (!standardClientOperations[protocol].includes(operation)) return 'unsupported';
	// POP retrieval and DELE/QUIT are comparison targets only. No POP listener or switch.
	if (protocol === 'pop') return 'unavailable';
	const required = [access.mail];
	if (protocol === 'imap') required.push(access['feature.imap']);
	if (protocol === 'smtp') required.push(access['feature.smtp_submission']);
	if (protocol === 'jmap') {
		required.push(access['urn:ietf:params:jmap:mail']);
		if (operation === 'send') required.push(access['urn:ietf:params:jmap:submission']);
	}
	if (required.includes(false)) return 'disabled';
	return required.every(value => value === true) ? 'synthetic' : 'pending';
}

// Normalized outcomes only. A timeout after submission cannot justify another send.
export const standardMailHints = Object.freeze({
	disabled: 'check-admin-policy-and-account-access',
	unsupported: 'choose-a-capable-protocol',
	unavailable: 'verify-service-availability',
	authDenied: 'reauthenticate-before-retry',
	quotaExceeded: 'free-space-or-request-quota-before-retry',
	temporaryRejection: 'retry-with-backoff',
	unknownSubmission: 'reconcile-receipt-before-resubmitting',
	recipientRejected: 'correct-recipient-before-resubmitting',
	bounced: 'review-return-notice-before-resubmitting',
	attachmentMismatch: 'discard-unverified-copy-and-check-source',
	unknown: 'review-failure-without-automatic-retry'
} as const);

interface Sample {
	readonly accountId: string;
	/** Stable fixture key across clients, or the original key for a return notice. */
	readonly sampleId: string;
}

interface Attachment {
	readonly partId: string;
	readonly bytes: number;
	readonly sha256: string;
}

export interface TransferSample extends Sample {
	readonly operation: Transfer;
	readonly attachments: readonly Attachment[];
}

type TransferFailure = 'authDenied' | 'quotaExceeded' | 'temporaryRejection'
	| 'unknownSubmission' | 'recipientRejected' | 'unknown';
export type TransferObservation = Sample & Readonly<
	| { outcome: 'failure'; reason: TransferFailure }
	| { outcome: 'accepted' | 'received' | 'bounced'; count: number; attachments: readonly Attachment[] }
>;

function sameSample(expected: Sample, actual: Sample): boolean {
	return !!expected.accountId.trim() && !!expected.sampleId.trim() &&
		expected.accountId === actual.accountId && expected.sampleId === actual.sampleId;
}

// Compare supplied decoded-part fingerprints. No message content enters the report.
function sameAttachments(expected: readonly Attachment[], actual: readonly Attachment[]): boolean {
	if (expected.length !== actual.length) return false;
	const remaining = new Map(expected.map(part => [part.partId, part]));
	if (remaining.size !== expected.length) return false;
	for (const { partId, bytes, sha256 } of actual) {
		const part = remaining.get(partId);
		if (!part || !partId.trim() || !Number.isSafeInteger(bytes) || bytes < 0 ||
			bytes !== part.bytes || !/^[a-f0-9]{64}$/.test(sha256) || sha256 !== part.sha256) return false;
		remaining.delete(partId);
	}
	return true;
}

export function checkStandardTransfer(
	protocol: MailProtocol, access: SyntheticMailAccess, expected: TransferSample,
	actual: TransferObservation | null
) {
	const gate = standardClientAccess(protocol, expected.operation, access);
	if (gate !== 'synthetic') return gate;
	if (!actual) return 'pending';
	if (!sameSample(expected, actual)) return 'wrong-sample';
	if (actual.outcome === 'failure') return actual.reason;
	if (actual.count !== 1) return 'count-mismatch';
	if (actual.outcome === 'bounced' && expected.operation !== 'bounce') return 'bounced';
	const outcomes = { send: 'accepted', receive: 'received', bounce: 'bounced' } as const;
	if (actual.outcome !== outcomes[expected.operation]) return 'unexpected-outcome';
	if (!sameAttachments(expected.attachments, actual.attachments)) return 'attachmentMismatch';
	// Acceptance proves neither delivery nor the presence of a Sent copy.
	return actual.outcome === 'bounced' ? 'notice-received' : actual.outcome;
}

interface Folder {
	readonly id: string;
	readonly count: number;
	readonly subscribed: boolean | null;
	readonly containsSample: boolean;
}

// One normalized post-operation snapshot. An expunged sample has no memberships
// and no flags. A deletion mark alone is still observable on a present sample.
export interface MailboxSnapshot extends Sample {
	readonly folders: readonly Folder[];
	readonly flags: Readonly<{ seen: boolean; flagged: boolean; deleted: boolean }> | null;
	readonly sentCopies: number;
}

export interface ReconnectedClient {
	readonly clientId: string;
	readonly protocol: MailProtocol;
	readonly reconnected: boolean;
	readonly snapshot: MailboxSnapshot | null;
}

function validReconciliationId(id: string): boolean {
	return id.length > 0 && id === id.trim();
}

function validSnapshot(snapshot: MailboxSnapshot): boolean {
	const { folders, flags, sentCopies } = snapshot;
	return folders.length > 0 && new Set(folders.map(folder => folder.id)).size === folders.length &&
		folders.every(folder => validReconciliationId(folder.id) && Number.isSafeInteger(folder.count) &&
			folder.count >= (folder.containsSample ? 1 : 0)) &&
		folders.some(folder => folder.containsSample) === (flags !== null) &&
		Number.isSafeInteger(sentCopies) && sentCopies >= 0;
}

function compareMailbox(expected: MailboxSnapshot, actual: MailboxSnapshot) {
	if (!sameSample(expected, actual)) return 'wrong-sample';
	if (!validSnapshot(actual)) return 'invalid-snapshot';
	if (expected.sentCopies !== actual.sentCopies) return 'sent-copies';
	const byId = new Map(actual.folders.map(folder => [folder.id, folder]));
	if (byId.size !== expected.folders.length) return 'folders';
	let incomplete = false;
	for (const folder of expected.folders) {
		const observed = byId.get(folder.id);
		if (!observed || observed.containsSample !== folder.containsSample) return 'folders';
		if (observed.count !== folder.count) return 'count-mismatch';
		// SUBSCRIBE OK without readback does not establish persisted subscription.
		if (observed.subscribed === null || folder.subscribed === null) incomplete = true;
		else if (observed.subscribed !== folder.subscribed) return 'subscription';
	}
	if (expected.flags?.seen !== actual.flags?.seen || expected.flags?.flagged !== actual.flags?.flagged ||
		expected.flags?.deleted !== actual.flags?.deleted) return 'flags';
	return incomplete ? 'pending' : 'consistent';
}

export function reconcileStandardClients(
	access: SyntheticMailAccess, expected: MailboxSnapshot, clients: readonly ReconnectedClient[]
) {
	const ids = new Set<string>();
	const validReference = validSnapshot(expected) && expected.sentCopies <= 1;
	const results = clients.map(client => {
		if (!validReference) return 'invalid-reference';
		const gate = standardClientAccess(client.protocol, 'folders', access);
		if (gate !== 'synthetic') return gate;
		if (!validReconciliationId(client.clientId) || ids.has(client.clientId)) return 'invalid-client';
		ids.add(client.clientId);
		if (!client.reconnected || !client.snapshot) return 'pending';
		return compareMailbox(expected, client.snapshot);
	});
	const consistent = ids.size >= 2 && ids.size === clients.length && results.every(result => result === 'consistent');
	return Object.freeze({ consistent, results: Object.freeze(results) });
}
