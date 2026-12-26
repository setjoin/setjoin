// Synthetic comparison model for #1014. No transport, persistence or client detection.
export const classicLiveVerification = Object.freeze({
	client: 'Windows Outlook Classic',
	existingProfile: 'pending',
	redownloadedCache: 'pending'
} as const);

export type ClassicCursor = Readonly<{
	mailboxId: string;
	epoch: string;
	watermark: number;
}>;

type Folder = Readonly<{ id: string; name: string }>;
type Message = Readonly<{
	id: string;
	folderId: string;
	read: boolean;
	attachmentIds: readonly string[];
}>;
type Tombstone = Readonly<{ target: 'folder' | 'message'; id: string; watermark: number }>;

export type ClassicReplica = Readonly<{
	cursor: ClassicCursor;
	folders: readonly Folder[];
	messages: readonly Message[];
	tombstones: readonly Tombstone[];
}>;

export function startClassicSync(mailboxId: string, epoch: string): ClassicReplica {
	if (!mailboxId.trim() || !epoch.trim()) throw new RangeError('Missing Classic sync scope');
	return Object.freeze({
		cursor: Object.freeze({ mailboxId, epoch, watermark: 0 }),
		folders: Object.freeze([]),
		messages: Object.freeze([]),
		tombstones: Object.freeze([])
	});
}

type Failure = 'disconnected' | 'throttled' | 'session-expired' | 'admin-required' | 'unsupported';

// Zero-based retry count. Only reads and confirmed non-acceptance may use backoff.
export function classicRecovery(failure: Failure | 'cursor-expired', retries: number) {
	switch (failure) {
		case 'cursor-expired': return Object.freeze({ action: 'resync' } as const);
		case 'session-expired': return Object.freeze({ action: 'reauthenticate' } as const);
		case 'admin-required': return Object.freeze({ action: 'admin-required' } as const);
		case 'unsupported': return Object.freeze({ action: 'unsupported' } as const);
		case 'disconnected':
		case 'throttled':
			if (!Number.isSafeInteger(retries) || retries < 0 || retries >= 6) {
				return Object.freeze({ action: 'stop' } as const);
			}
			return Object.freeze({ action: 'retry', delayMs: Math.min(30_000, 1000 * 2 ** retries) } as const);
	}
}

export type ClassicDelta = Readonly<{ watermark: number } & (
	| ({ kind: 'folder' } & Folder)
	| ({ kind: 'message' } & Message)
	| { kind: 'read'; id: string; read: boolean }
	| { kind: 'move'; id: string; from: string; to: string }
	| { kind: 'tombstone'; target: Tombstone['target']; id: string }
	| { kind: 'failed'; failure: Failure | 'cursor-expired'; retries: number }
)>;

export type ClassicPage = Readonly<{
	after: ClassicCursor;
	highWatermark: number;
	deltas: readonly ClassicDelta[];
}>;

type SyncIssue = 'wrong-mailbox' | 'stale-epoch' | 'invalid-range' | 'gap' | 'conflict';
type SyncResult = Readonly<{
	replica: ClassicReplica;
	issue: SyncIssue | ReturnType<typeof classicRecovery> | null;
}>;

// Each fixture stream is immutable and densely numbered within one mailbox epoch.
// Commit only the contiguous prefix. Other mailboxes and submissions have separate state.
export function applyClassicPage(replica: ClassicReplica, page: ClassicPage): SyncResult {
	const { cursor } = replica;
	const { after, highWatermark, deltas } = page;
	const reject = (issue: SyncIssue) => Object.freeze({ replica, issue });
	if (after.mailboxId !== cursor.mailboxId) return reject('wrong-mailbox');
	if (after.epoch !== cursor.epoch) return reject('stale-epoch');
	if (!Number.isSafeInteger(after.watermark) || after.watermark < 0 ||
		!Number.isSafeInteger(highWatermark) || highWatermark !== after.watermark + deltas.length) {
		return reject('invalid-range');
	}
	if (after.watermark > cursor.watermark) return reject('gap');
	if (highWatermark <= cursor.watermark) return Object.freeze({ replica, issue: null });

	const folders = new Map(replica.folders.map(folder => [folder.id, folder]));
	const messages = new Map(replica.messages.map(message => [message.id, message]));
	const tombstones = [...replica.tombstones];
	let watermark = cursor.watermark;
	function finish(issue: SyncResult['issue']): SyncResult {
		if (watermark === cursor.watermark) return Object.freeze({ replica, issue });
		const next = Object.freeze({
			cursor: Object.freeze({ ...cursor, watermark }),
			folders: Object.freeze([...folders.values()]),
			messages: Object.freeze([...messages.values()]),
			tombstones: Object.freeze(tombstones)
		});
		return Object.freeze({ replica: next, issue });
	}

	for (const [index, delta] of deltas.entries()) {
		if (delta.watermark !== after.watermark + index + 1) return finish('gap');
		if (delta.watermark <= cursor.watermark) continue;
		if (delta.kind === 'failed') return finish(classicRecovery(delta.failure, delta.retries));
		const { id } = delta;
		if (!id.trim()) return finish('conflict');
		const message = messages.get(id);
		switch (delta.kind) {
			case 'folder':
				if (!delta.name.trim() || tombstones.some(t => t.target === 'folder' && t.id === id)) {
					return finish('conflict');
				}
				folders.set(id, Object.freeze({ id, name: delta.name }));
				break;
			case 'message': {
				const { folderId, read, attachmentIds } = delta;
				if (!folders.has(folderId) || tombstones.some(t => t.target === 'message' && t.id === id) ||
					attachmentIds.some(key => !key.trim()) || new Set(attachmentIds).size !== attachmentIds.length) {
					return finish('conflict');
				}
				messages.set(id, Object.freeze({ id, folderId, read, attachmentIds: Object.freeze([...attachmentIds]) }));
				break;
			}
			case 'read':
				if (!message) return finish('conflict');
				messages.set(id, Object.freeze({ ...message, read: delta.read }));
				break;
			case 'move':
				if (!message || message.folderId !== delta.from || !folders.has(delta.to)) return finish('conflict');
				messages.set(id, Object.freeze({ ...message, folderId: delta.to }));
				break;
			case 'tombstone':
				if (delta.target === 'folder') {
					if ([...messages.values()].some(item => item.folderId === id)) return finish('conflict');
					folders.delete(id);
				} else {
					messages.delete(id);
				}
				if (!tombstones.some(t => t.target === delta.target && t.id === id)) {
					tombstones.push(Object.freeze({ target: delta.target, id, watermark: delta.watermark }));
				}
				break;
		}
		watermark = delta.watermark;
	}
	return finish(null);
}

// The caller supplies a digest of the entire envelope, body and attachments.
export type ClassicSend = Readonly<{ mailboxId: string; key: string; payloadDigest: string }>;
export type ClassicReceipt = ClassicSend & Readonly<
	| { status: 'unconfirmed' }
	| { status: 'accepted'; messageId: string }
	| { status: 'not-accepted'; failure: Failure; retries: number }
>;

// null means a confirmed unused key. Reserve atomically before dispatch. A lost
// response leaves that reservation unconfirmed until an authoritative lookup.
export function planClassicSend(request: ClassicSend, receipt: ClassicReceipt | null) {
	const { mailboxId, key, payloadDigest } = request;
	if (!mailboxId.trim() || !key.trim() || !payloadDigest.trim() ||
		(receipt && (receipt.mailboxId !== mailboxId || receipt.key !== key || receipt.payloadDigest !== payloadDigest))) {
		return Object.freeze({ action: 'conflict' } as const);
	}
	if (receipt?.status === 'unconfirmed') return Object.freeze({ action: 'reconcile' } as const);
	if (receipt?.status === 'accepted') {
		if (!receipt.messageId.trim()) return Object.freeze({ action: 'reconcile' } as const);
		return Object.freeze({ action: 'reuse', messageId: receipt.messageId } as const);
	}
	let delayMs = 0;
	if (receipt) {
		const recovery = classicRecovery(receipt.failure, receipt.retries);
		if (recovery.action !== 'retry') return recovery;
		delayMs = recovery.delayMs;
	}
	const reservation = Object.freeze({ mailboxId, key, payloadDigest, status: 'unconfirmed' } as const);
	return Object.freeze({ action: 'submit', reservation, delayMs } as const);
}
