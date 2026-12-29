import { composeStore, MAX_COMPOSE_SESSIONS, type ComposeLiveSnapshot } from '$lib/stores/compose';
import { isPositiveBigIntId } from '$lib/jmap/calendarAvailability';
import type { EncryptionMode } from '$lib/mail/protectedMail';
import { isAdvisoryLabel, type SensitivityChoice } from '$lib/mail/sensitivity';

export const DRAFT_RECOVERY_STORAGE_KEY = 'sj-401-draft-recovery';
export const DRAFT_RECOVERY_VERSION = 1 as const;
export const DRAFT_RECOVERY_TTL_MS = 30 * 60 * 1000;
export const DRAFT_RECOVERY_MAX_BYTES = 512 * 1024;

export interface RecoveredDraft {
	to?: string;
	cc?: string;
	bcc?: string;
	from?: string;
	accountId?: string;
	delegateMode?: ComposeLiveSnapshot['delegateMode'];
	replyToAddr?: string;
	replyTo?: string;
	replyAccountId?: string;
	subject?: string;
	body?: string;
	priority?: 'high' | 'normal' | 'low';
	sensitivity?: SensitivityChoice;
	encryptionMode?: EncryptionMode;
	categories?: string[];
	scheduledAt?: string;
	readReceipt?: boolean;
	voteOptions?: string[];
	voteResponse?: string;
	draftId?: string;
	recoveryDraftAccountId?: string | null;
}

export interface DraftRecoverySnapshot {
	version: typeof DRAFT_RECOVERY_VERSION;
	ownerIdentity: string;
	expiresAt: number;
	drafts: RecoveredDraft[];
}

export interface DraftRecoveryAuthContext {
	authenticated: boolean;
	user: {
		email: string;
		hasMailbox: boolean;
		accountType?: 'member' | 'guest';
	} | null;
	ownerIdentity: string | null;
	impersonating: boolean;
	isGuestSession: boolean;
}

let authContextProvider: (() => DraftRecoveryAuthContext) | null = null;

/**
 * Registers the live auth/session context reader from auth.ts without
 * introducing a static import cycle between http.ts and auth.ts.
 */
export function registerDraftRecoveryAuthContext(provider: () => DraftRecoveryAuthContext): void {
	authContextProvider = provider;
}

/** Strips ephemeral `blob:` image tags and `blob:` attributes from draft HTML. */
export function stripBlobUrlsFromHtml(html: string): string {
	if (!html) return '';
	return html
		.replace(/<img\b[^>]*\bsrc\s*=\s*(?:"\s*blob:[^"]*"|'\s*blob:[^']*'|blob:[^\s>]+)[^>]*\/?>/gi, '')
		.replace(/\b(?:src|srcset|href)\s*=\s*(?:"\s*blob:[^"]*"|'\s*blob:[^']*'|blob:[^\s>]+)/gi, '');
}

function hasMeaningfulHtmlBody(html: string): boolean {
	if (!html) return false;
	if (/<img\b/i.test(html)) return true;
	const text = html
		.replace(/<[^>]*>/g, ' ')
		.replace(/&nbsp;/gi, ' ')
		.trim();
	return text.length > 0;
}

function getStorage(): Storage | null {
	try {
		if (typeof window !== 'undefined' && window.sessionStorage) {
			return window.sessionStorage;
		}
		if (typeof sessionStorage !== 'undefined') {
			return sessionStorage;
		}
	} catch {
		/* storage disabled */
	}
	return null;
}

function utf8ByteLength(value: string): number {
	if (typeof TextEncoder !== 'undefined') {
		return new TextEncoder().encode(value).length;
	}
	return value.length;
}

// A numeric local Email ID is meaningful only in its original mailbox.
// Never reinterpret a header or an incomplete shared scope as a personal reply.
function keepReply(draft: RecoveredDraft, parent: unknown, account: unknown, storedDraftId?: unknown) {
	if (!isPositiveBigIntId(parent) || parent === draft.draftId || parent === storedDraftId ||
		!isPositiveBigIntId(account) ||
		(draft.accountId !== undefined && draft.accountId !== account)) return;
	draft.replyTo = parent;
	draft.replyAccountId = account;
}

function toRecoveredDraft(live: ComposeLiveSnapshot): RecoveredDraft | null {
	const cleanedBody = stripBlobUrlsFromHtml(live.body ?? '');
	const hasRecipients = Boolean(live.to.trim() || live.cc.trim() || live.bcc.trim());
	const hasSubject = Boolean(live.subject.trim());
	const hasBody = hasMeaningfulHtmlBody(cleanedBody);
	if (!hasRecipients && !hasSubject && !hasBody) {
		return null;
	}

	const draft: RecoveredDraft = {};
	if (live.to.trim()) draft.to = live.to;
	if (live.cc.trim()) draft.cc = live.cc;
	if (live.bcc.trim()) draft.bcc = live.bcc;
	if (live.from.trim()) draft.from = live.from;
	if (live.accountId) draft.accountId = live.accountId;
	if (live.accountId && live.delegateMode) draft.delegateMode = live.delegateMode;
	if (live.replyToAddr.trim()) draft.replyToAddr = live.replyToAddr;
	if (live.subject.trim()) draft.subject = live.subject;
	if (hasBody) draft.body = cleanedBody;
	if (live.priority && live.priority !== 'normal') draft.priority = live.priority;
	if (live.encryptionMode && live.encryptionMode !== 'standard') draft.encryptionMode = live.encryptionMode;
	if (live.sensitivity && live.sensitivity !== 'normal') draft.sensitivity = live.sensitivity;
	if (Array.isArray(live.categories) && live.categories.length > 0) {
		draft.categories = live.categories.filter((c) => typeof c === 'string' && c.length > 0);
	}
	if (live.scheduledAt) draft.scheduledAt = live.scheduledAt;
	if (live.readReceipt) draft.readReceipt = true;
	if (live.useVoting && Array.isArray(live.voteOptions)) {
		const opts = live.voteOptions.map((v) => v.trim()).filter(Boolean);
		if (opts.length > 0) draft.voteOptions = opts;
		if (live.voteResponse) draft.voteResponse = live.voteResponse;
	}
	if (live.editingDraftId) draft.draftId = live.editingDraftId;
	else if (live.recoveryDraft) {
		draft.draftId = live.recoveryDraft.id;
		if (live.recoveryDraft.accountId !== live.accountId) draft.recoveryDraftAccountId = live.recoveryDraft.accountId;
	}
	// New discovery may name a different personal mailbox by the time the 401 arrives.
	keepReply(draft, live.replyTo, live.replyAccountId ?? live.accountId);
	return draft;
}

function sanitizeStoredDraft(raw: unknown): RecoveredDraft | null {
	if (!raw || typeof raw !== 'object' || Array.isArray(raw)) return null;
	const item = raw as Record<string, unknown>;
	const cleanedBody = typeof item.body === 'string' ? stripBlobUrlsFromHtml(item.body) : '';
	const hasBody = hasMeaningfulHtmlBody(cleanedBody);
	const to = typeof item.to === 'string' ? item.to : '';
	const cc = typeof item.cc === 'string' ? item.cc : '';
	const bcc = typeof item.bcc === 'string' ? item.bcc : '';
	const subject = typeof item.subject === 'string' ? item.subject : '';
	if (!to.trim() && !cc.trim() && !bcc.trim() && !subject.trim() && !hasBody) {
		return null;
	}

	const draft: RecoveredDraft = {};
	if (to.trim()) draft.to = to;
	if (cc.trim()) draft.cc = cc;
	if (bcc.trim()) draft.bcc = bcc;
	if (typeof item.from === 'string' && item.from.trim()) draft.from = item.from;
	if (typeof item.accountId === 'string' && item.accountId) draft.accountId = item.accountId;
	if (draft.accountId && (item.delegateMode === 'send_as' || item.delegateMode === 'send_on_behalf')) {
		draft.delegateMode = item.delegateMode;
	}
	if (typeof item.replyToAddr === 'string' && item.replyToAddr.trim()) draft.replyToAddr = item.replyToAddr;
	if (subject.trim()) draft.subject = subject;
	if (hasBody) draft.body = cleanedBody;
	if (item.priority === 'high' || item.priority === 'normal' || item.priority === 'low') {
		draft.priority = item.priority;
	}
	if (item.encryptionMode !== undefined) {
		const mode = item.encryptionMode;
		if (mode !== 'standard' && mode !== 'smime' && mode !== 'pgp' && mode !== 'ome' && mode !== 'purview') return null;
		draft.encryptionMode = mode;
	}
	if (isAdvisoryLabel(item.sensitivity) || item.sensitivity === 'restricted') {
		draft.sensitivity = item.sensitivity;
	}
	if (Array.isArray(item.categories)) {
		const cats = item.categories.filter((c): c is string => typeof c === 'string' && c.length > 0);
		if (cats.length > 0) draft.categories = cats;
	}
	if (typeof item.scheduledAt === 'string' && item.scheduledAt) draft.scheduledAt = item.scheduledAt;
	if (item.readReceipt === true) draft.readReceipt = true;
	if (Array.isArray(item.voteOptions)) {
		const opts = item.voteOptions.filter((v): v is string => typeof v === 'string' && v.trim().length > 0);
		if (opts.length > 0) draft.voteOptions = opts;
	}
	if (typeof item.voteResponse === 'string' && item.voteResponse) draft.voteResponse = item.voteResponse;
	if (typeof item.draftId === 'string' && item.draftId) {
		if (item.recoveryDraftAccountId === undefined) draft.draftId = item.draftId;
		else if (item.recoveryDraftAccountId === null || isPositiveBigIntId(item.recoveryDraftAccountId)) {
			draft.draftId = item.draftId;
			draft.recoveryDraftAccountId = item.recoveryDraftAccountId;
		}
	}
	// An invalid recovery mailbox can strip the draft ID before the self-reply check.
	if (item.accountId === draft.accountId) keepReply(draft, item.replyTo, item.replyAccountId, item.draftId);
	return draft;
}

function writeSnapshotSafely(snapshot: DraftRecoverySnapshot): boolean {
	const storage = getStorage();
	if (!storage) return false;
	try {
		const drafts: RecoveredDraft[] = [];
		let serialized: string | null = null;
		// Keep editor order and try later drafts even when one exceeds the remaining budget.
		for (const draft of snapshot.drafts) {
			const candidate = JSON.stringify({ ...snapshot, drafts: [...drafts, draft] });
			if (utf8ByteLength(candidate) > DRAFT_RECOVERY_MAX_BYTES) continue;
			drafts.push(draft);
			serialized = candidate;
		}
		if (serialized === null) return false;
		storage.setItem(DRAFT_RECOVERY_STORAGE_KEY, serialized);
		return true;
	} catch {
		return false;
	}
}

/** Removes any stored 401 draft recovery snapshot from sessionStorage. */
export function purgeDraftSnapshot(): void {
	const storage = getStorage();
	if (!storage) return;
	try {
		storage.removeItem(DRAFT_RECOVERY_STORAGE_KEY);
	} catch {
		/* ignore storage errors */
	}
}

/**
 * Purges the stored snapshot if it is malformed, expired, or belongs to a
 * different user than `ownerIdentity`.
 */
export function purgeDraftSnapshotIfNotOwner(ownerIdentity: string, now = Date.now()): void {
	readValidDraftSnapshotForOwner(ownerIdentity, now);
}

/**
 * Captures live non-empty compose drafts into sessionStorage before a terminal
 * 401 redirect. Enforces all identity, guest, impersonation, and quota guards.
 */
export function captureDraftSnapshotBeforeRedirect(now = Date.now()): boolean {
	try {
		if (!authContextProvider) return false;
		const ctx = authContextProvider();
		if (
			!ctx.authenticated ||
			!ctx.user ||
			!ctx.ownerIdentity ||
			ctx.impersonating ||
			ctx.user.accountType === 'guest' ||
			ctx.isGuestSession ||
			ctx.user.hasMailbox === false
		) {
			return false;
		}
		if (typeof composeStore?.collectLiveSnapshots !== 'function') {
			return false;
		}
		const maxSessions = typeof MAX_COMPOSE_SESSIONS === 'number' && MAX_COMPOSE_SESSIONS > 0 ? MAX_COMPOSE_SESSIONS : 3;
		const live = composeStore.collectLiveSnapshots();
		const drafts = live
			.map(toRecoveredDraft)
			.filter((d): d is RecoveredDraft => d !== null)
			.slice(0, maxSessions);

		// Parallel 401s or empty drafts must not overwrite an existing valid snapshot.
		if (drafts.length === 0) {
			return false;
		}

		return writeSnapshotSafely({
			version: DRAFT_RECOVERY_VERSION,
			ownerIdentity: ctx.ownerIdentity,
			expiresAt: now + DRAFT_RECOVERY_TTL_MS,
			drafts
		});
	} catch {
		return false;
	}
}

/**
 * Reads and validates a stored recovery snapshot for `ownerIdentity`.
 * Auto-purges malformed JSON, invalid schema, expired TTL, or mismatched owner.
 */
export function readValidDraftSnapshotForOwner(
	ownerIdentity: string,
	now = Date.now()
): DraftRecoverySnapshot | null {
	const storage = getStorage();
	if (!storage || !ownerIdentity) return null;
	let raw: string | null;
	try {
		raw = storage.getItem(DRAFT_RECOVERY_STORAGE_KEY);
	} catch {
		return null;
	}
	if (!raw) return null;

	try {
		const parsed = JSON.parse(raw) as Partial<DraftRecoverySnapshot> | null;
		if (
			!parsed ||
			typeof parsed !== 'object' ||
			Array.isArray(parsed) ||
			parsed.version !== DRAFT_RECOVERY_VERSION ||
			typeof parsed.ownerIdentity !== 'string' ||
			!parsed.ownerIdentity ||
			typeof parsed.expiresAt !== 'number' ||
			!Number.isFinite(parsed.expiresAt) ||
			!Array.isArray(parsed.drafts)
		) {
			purgeDraftSnapshot();
			return null;
		}

		if (parsed.expiresAt <= now || parsed.ownerIdentity !== ownerIdentity) {
			purgeDraftSnapshot();
			return null;
		}

		const maxSessions = typeof MAX_COMPOSE_SESSIONS === 'number' && MAX_COMPOSE_SESSIONS > 0 ? MAX_COMPOSE_SESSIONS : 3;
		const drafts = parsed.drafts
			.map((item) => sanitizeStoredDraft(item))
			.filter((d): d is RecoveredDraft => d !== null)
			.slice(0, maxSessions);

		if (drafts.length === 0) {
			purgeDraftSnapshot();
			return null;
		}

		return {
			version: DRAFT_RECOVERY_VERSION,
			ownerIdentity: parsed.ownerIdentity,
			expiresAt: parsed.expiresAt,
			drafts
		};
	} catch {
		purgeDraftSnapshot();
		return null;
	}
}

/** Updates sessionStorage with remaining unrestored drafts after a partial restore. */
export function updateRemainingDraftSnapshot(
	snapshot: DraftRecoverySnapshot,
	remainingDrafts: RecoveredDraft[]
): DraftRecoverySnapshot | null {
	if (remainingDrafts.length === 0) {
		purgeDraftSnapshot();
		return null;
	}
	const updated: DraftRecoverySnapshot = {
		version: DRAFT_RECOVERY_VERSION,
		ownerIdentity: snapshot.ownerIdentity,
		expiresAt: snapshot.expiresAt,
		drafts: remainingDrafts
	};
	return writeSnapshotSafely(updated) ? updated : null;
}
