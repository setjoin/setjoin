// ComposeStore — the compose surface's draft-content state owner (Svelte 5 $state
// rune class, instantiated per mount — NOT a singleton).
//
// Slices 1 + 4 of the A6 ComposeScreen extraction:
//   - Slice 1: the draft-content group (addressing/subject/body/attachments/
//     signature/schedule/priority/S-MIME fields + `mailboxes`) + the pure-ish
//     helpers that read only those fields (`parseAddrList`, `getDraftsId`/
//     `getSentId`, `getBodyHTML`/`getBodyText`, `buildMsg`).
//   - Slice 4: GAL / recipient-autocomplete + mailtips (the `gal*` combobox
//     state + `mailtipsWarnings`, and `onGalInput`/`pickContact`/`pickGroup`/
//     `fetchMailTips`/… — the recipient-writing methods live here because they
//     mutate the store-owned to/cc/bcc/replyTo). Debounce timers are private +
//     cleared by `teardown()` (the component's onDestroy calls it).
//   - Slice 3: attachment upload — `uploading`/`uploadErrors` + `handleFiles`
//     (returns the over-cap-SKIPPED names so the VIEW toasts them; the store
//     imports no toast/i18n) + `removeAttachment` + the `MAX_ATTACH_BYTES` const.
//     WAVE-5 #2 extends this to inline body images: `stageInlineImage` reuses
//     the same #uploadOne machinery (an inline row is just a `ComposeAttachment`
//     with `inline: true`), so uploading/failedUploads/attachmentBytes and the
//     Send gate cover it for free; `buildMsg` rewrites its `blob:` preview URL to
//     `cid:` and adds the `{cid, disposition:'inline'}` attachment entry.
//     `pruneOrphanedInlineImages` drops the row if its <img> is deleted from
//     the body directly (RichTextEditor never owns store state — see the
//     editor-seam note below).
//   - Slice 2a: draft autosave — `draftSaving`/`draftSaved`/`draftSaveError` +
//     `editingDraftId` (the draft lifecycle id, shared with the still-in-component
//     send path) + `saveDraft(editor, userEmail)`.
//   - Slice 2b: `buildSubmission` — the pure core of handleSend (the
//     EmailSubmission envelope + scheduled-send + S/MIME intents),
//     now unit-testable. The rest of `handleSend` (i18n/toast/undo-timer/
//     view-actions) stays in the component pending a deliberate view/logic split.
// The component instantiates one `new ComposeStore()`, binds the template to
// `compose.*`, and keeps the rest (send/draft/attachment-upload/signature-load/
// UI-toggle logic + the $effects) — later slices continue the extraction.
//
// Editor seam (arch-A3 echo-loop hazard): the RichTextEditor's `content` prop is
// read ONCE at mount; body writes/reads go IMPERATIVELY through the editor handle.
// This store does NOT own the `bind:this` ref — the body-reading methods take the
// editor handle as a PARAMETER (`getBodyHTML(editor)` / `getBodyText(editor)` /
// `buildMsg(editor, …)`), so the seam stays explicit at every call site and the
// store carries no editor lifecycle.

import { get } from 'svelte/store';
import { encryptionFailure, type Certificate, type EncryptionMode } from '$lib/mail/protectedMail';
import { requestedPolicy, submissionRefusal, type SensitivityChoice } from '$lib/mail/sensitivity';
import { SvelteDate, SvelteMap, SvelteSet } from 'svelte/reactivity';
import { typedFetch } from '$lib/http';
import { sanitizeOutboundHTML } from '$lib/sanitize';
import { getSharedCriticalActivity } from '$lib/offline/criticalScope';
import { offline } from '$lib/offline/state.svelte';
import { captureMailLogin, mailLoginSignal, personalPrimary } from '$lib/offline/personalSession';
import { checkAccount, confirmedEdit, createdItem, MailWriteIssue, requireCurrent, type Current, type DraftOutcome } from './mailWrite';
import { isJmapMethodError, galSearch, contactQuery, contactGet, sha256Hex, putBlob, loadSession, emailGet } from '$lib/jmap/client';
import { emailSet, emailSubmissionSet, mailWriteOnline } from '$lib/jmap/offline-client';
import { isPositiveBigIntId } from '$lib/jmap/calendarAvailability';
import { mailDraftLease, mailDraftOpen, mailDraftReplace, type MailDraftSession } from '$lib/mail/mailDraft';
import { SentCopy, SentCopyUnavailable } from '$lib/mail/sentCopy.svelte';
import { isSystemLocation, isUserTag } from './tagHelpers';
import {
	suggestRecipients,
	removeRecipient,
	recordSend,
	requiresDirectoryValidation,
	cardPrimaryEmail,
	collectCardPrimaryEmailSet,
	collectLocalOrgDomains,
	extractCardEmails,
	emailDomain,
	isEmailInDomainSet
} from '$lib/utils/contactRanking';
import type { RecipientCacheSource, RecipientSuggestion } from '$lib/utils/contactRanking';
import { contactGroups, expandGroup } from '$lib/stores/contactGroups';
import type { Mailbox, EmailAddress, ContactCard, ContactGroup, JmapMethodResponse } from '$lib/types/jmap';

import { INLINE_IMAGE_TYPES, MAX_ATTACH_BYTES } from '$lib/mail/attachmentLimits';
export { INLINE_IMAGE_TYPES, MAX_ATTACH_BYTES };

type ComposePriority = 'high' | 'normal' | 'low';

function priorityValue(priority: ComposePriority): number {
	if (priority === 'high') return 1;
	if (priority === 'low') return -1;
	return 0;
}

/** Minimal shape of the RichTextEditor handle the store reads body content through. */
export interface EditorHandle {
	getHTML(): string;
	getText(): string;
}

/** A user signature row as returned by `/settings/signatures`. */
export interface ComposeSignature {
	id: number;
	alias_email: string;
	signature_html: string;
	signature_text: string;
	is_default: boolean;
	default_for: 'new' | 'reply' | 'both' | 'none';
}

export type RecipientSource = 'local' | 'directory' | 'group' | 'external';
export type RecipientVisibility = 'local' | 'org' | 'members';

type RecipientField = 'to' | 'cc' | 'bcc' | 'replyTo';
type RecipientEdit = { target: RecipientField; value: string; start: number; end: number };

function checkWriteAccount(response: JmapMethodResponse, account: string | null, personalAccountId: string | null) {
	checkAccount(response, account);
	if (personalAccountId !== null && response.accountId !== personalAccountId) throw new MailWriteIssue('unknown');
}

function singleAddress(email: string): boolean {
	return typeof email === 'string' && !/[,;<>]/.test(email) && !!emailDomain(email);
}

// The editable list uses commas and angle brackets as syntax. Keep ambiguous
// labels in confirmation metadata only so they cannot introduce recipients.
function recipientText(email: string, name?: string | null): string {
	return name && !/[,<>\r\n]/.test(name) ? `${name} <${email}>` : email;
}

export function draftRecipients(addresses?: EmailAddress[] | null): string {
	return addresses?.map(({ email, name }) => recipientText(email, name)).join(', ') ?? '';
}

export function ignoreComposeShortcut(event: KeyboardEvent): boolean {
	return event.defaultPrevented || event.isComposing || event.key === 'Process' || event.keyCode === 229;
}

export interface RecipientConfirmationEntry {
	displayName: string;
	email: string;
	source: RecipientSource;
	visibility: RecipientVisibility;
}

export interface RecipientConfirmationSnapshot {
	to: RecipientConfirmationEntry[];
	cc: RecipientConfirmationEntry[];
	bcc: RecipientConfirmationEntry[];
}

export interface ComposeHydrationTicket {
	generation: number;
	fingerprint: string;
}

/** Per-chip upload lifecycle (WAVE-5 #3). Absent status (prefilled/restored
 *  attachments, forward hand-offs) means 'done'. */
export type UploadStatus = 'preparing' | 'uploading' | 'done' | 'failed';

/** A staged attachment reference (uploaded, or upload in flight). */
export interface ComposeAttachment {
	name: string;
	size: number;
	/** SHA-256 blob id — '' until the pre-upload hash completes. */
	blobId: string;
	type: string;
	status?: UploadStatus;
	/** 0–100 while uploading; 100 when done. */
	progress?: number;
	/** Chip identity for the in-flight abort/retry bookkeeping. */
	uploadId?: string;
	/** WAVE-5 #2: true for an inline body image (paste/drag/toolbar-upload) — it
	 *  shares the upload/budget/gate machinery with file attachments below but is
	 *  excluded from the file-attachment chip list (it renders inline in the body
	 *  instead) and carries a stable Content-ID + the live preview URL used to
	 *  find/rewrite its <img> tag at submit time. */
	inline?: boolean;
	/** Content-ID (bare token, no angle brackets — the assembler adds those). */
	cid?: string;
	/** The `blob:` object URL inserted as the <img src>; used to rewrite the tag
	 *  to `cid:` at submit time and to prune the row if the image is deleted
	 *  from the body directly (backspace). */
	previewUrl?: string;
}

/**
 * Thrown by createAndSubmit when EmailSubmission/set reports a notCreated marker
 * (S/MIME sign/encrypt failures etc.). The store never localizes — the view maps
 * `.code` to a message (and NAMES `.addresses` for the encrypt-no-cert case),
 * never rendering the raw server description.
 */
export class SubmissionMarkerError extends Error {
	constructor(
		public code: string | undefined,
		public addresses?: string[]
	) {
		super(code ?? 'send_failed');
		this.name = 'SubmissionMarkerError';
	}
}

type StagedMessage = Record<string, unknown> & {
	from: [{ email: string }];
	attachments?: Pick<ComposeAttachment, 'name' | 'size' | 'type' | 'blobId'>[];
};

// Tags and an optional Sent move must succeed together on the confirmed copy.
// Keep the same picker and filing-only retry, including fresh permission checks.
class ComposeSentCopy extends SentCopy {
	#labels: string[] = [];
	#message = '';
	readonly #login = captureMailLogin();

	constructor(shared: string | null, private readonly mailbox: AbortSignal) {
		super(shared, mailbox);
	}

	canLabel(id: string) {
		return this.folders.some(folder => folder.id === id && (!folder.role || folder.role === 'archive') && isUserTag(folder));
	}

	checkLabels(labels: string[]) {
		if (labels.some(id => !this.canLabel(id))) throw new SentCopyUnavailable();
	}

	override accept(messageId: string, labels: string[] = []) {
		this.#message = messageId;
		this.#labels = [...labels];
		super.accept(messageId);
	}

	override async file(allowed: Current) {
		if (!this.#labels.length) return super.file(allowed);
		const current = () => !this.mailbox.aborted && this.#login() && allowed();
		if (!this.sent || this.filed || this.busy || !current()) return;
		this.failed = false;
		try {
			await this.verify(current);
			requireCurrent(current);
			this.busy = true;
			this.checkLabels(this.#labels);
			const path = (id: string) => 'mailboxIds/' + id.replaceAll('~', '~0').replaceAll('/', '~1');
			const patch: Record<string, true | null> = {};
			for (const id of this.#labels) patch[path(id)] = true;
			if (this.custom) {
				const sent = this.folders.find(folder => folder.role === 'sent' && isSystemLocation(folder));
				if (!sent || !this.destination) throw new SentCopyUnavailable();
				patch[path(sent.id)] = null;
				patch[path(this.destination)] = true;
			}
			const result = await emailSet(null, { [this.#message]: patch }, null, this.accountId, { onlineOnly: true, current });
			requireCurrent(current);
			if (result.kind !== 'online' || result.response.accountId !== this.accountId) throw new SentCopyUnavailable();
			confirmedEdit(result, [this.#message], this.accountId);
			this.filed = true;
		} catch {
			this.failed = true;
		} finally {
			this.busy = false;
		}
	}
}

function validLease(lease: MailDraftSession, account: string) {
	return !!lease && typeof lease === 'object' && 'accountId' in lease && lease.accountId === account &&
		typeof lease.id === 'string' && !!lease.id.trim() &&
		typeof lease.leaseEpoch === 'string' && /^[1-9]\d*$/.test(lease.leaseEpoch) &&
		typeof lease.contentRevision === 'string' && /^[1-9]\d*$/.test(lease.contentRevision) &&
		typeof lease.leaseExpiresAt === 'string' && Date.parse(lease.leaseExpiresAt) > Date.now();
}

export class ComposeStore {
	#login = mailLoginSignal();
	#mailbox = new AbortController();
	get mailboxSignal() { return this.#mailbox.signal; }

	constructor() {
		this.#login.addEventListener('abort', this.#retire, { once: true });
	}

	#retire = () => {
		this.teardown();
		this.resetOwnedState();
		this.primaryId = '';
		this.mailboxes = [];
		this.fromEmail = '';
		this.signature = '';
		this.signatures = [];
		this.localDomains = [];
	};

	// A deliberate From change in a new message keeps the user's text.
	// Its folder IDs and suggestion provenance belong to the old mailbox.
	switchSenderMailbox(account: string | null) {
		if (this.#closed || this.sharedAccountId === account) return;
		this.#mailbox.abort();
		this.#mailbox = new AbortController();
		this.sharedAccountId = account;
		this.inReplyTo = '';
		this.replyAccountId = null;
		// A restriction follows the retained text until explicit reselection.
		if (!this.sensitivityRefusal) this.sensitivity = 'normal';
		this.mailboxes = [];
		this.sendTags = [];
		this.invalidateHydration();
		this.#clearSuggestions();
	}

	#hydrationGeneration = 0;
	// ── Draft-content $state (the addressing/subject/body group formerly in
	//    ComposeScreen.svelte) ──
	fromEmail = $state('');
	to = $state('');
	cc = $state('');
	bcc = $state('');
	replyTo = $state('');
	// Mailbox-scoped source message ID, independent of the Reply-To address.
	inReplyTo = $state('');
	// A restored personal reply pins its original mailbox across discovery refreshes.
	replyAccountId = $state<string | null>(null);
	subject = $state('');
	bodyHtml = $state('');
	bodyText = $state('');
	categories = $state<string[]>([]);
	newCategory = $state('');
	attachments = $state<ComposeAttachment[]>([]);
	signature = $state('');
	useSignature = $state(true);
	signatures = $state<ComposeSignature[]>([]);
	selectedSignatureId = $state<number | null>(null);
	scheduledAt = $state('');
	readReceipt = $state(false);
	voteOptions = $state<string[]>(['']);
	voteResponse = $state('');
	useVoting = $state(false);
	priority = $state<ComposePriority>('normal');
	sensitivity = $state<SensitivityChoice>('normal');
	get sensitivityRefusal() {
		const policy = requestedPolicy(this.sensitivity);
		if (policy.kind === 'advisory') return null;
		// Neither GAL membership nor S/MIME availability grants usage rights.
		return submissionRefusal(policy, [this.to, this.cc, this.bcc].flatMap((raw) => this.parseAddrList(raw)));
	}
	#checkProtection() {
		const error = this.encryptionError;
		if (error) throw error;
		if (this.sensitivityRefusal) {
			throw new MailWriteIssue('unavailable', 'Protected submission is unavailable', 'sensitivity');
		}
	}
	sendTags = $state<string[]>([]);
	plainTextOnly = $state(false);
	encryptionMode = $state<EncryptionMode>('standard');
	certificates = $state<Certificate[]>([]);
	get encryptionError() {
		return encryptionFailure(this.encryptionMode, this.certificates);
	}
	smimeSign = $state(false);
	primaryId = $state('');
	mailboxes = $state<Mailbox[]>([]);
	/** #13 shared-mailbox use-surface: the delegated mailbox's accountId when
	 *  composing FROM a shared-mailbox workspace (compose.ts opts.accountId).
	 *  Null = personal (the module-singleton accountId in jmap/client.ts). */
	sharedAccountId = $state<string | null>(null);
	sentCopy = $derived(new ComposeSentCopy(this.sharedAccountId, this.mailboxSignal));
	sharedDraftsEnabled = $state(false);

	// ── GAL / recipient autocomplete + mailtips (slice 4) ──
	galError = $state(false);
	galQuery = $state('');
	galResults = $state<ContactCard[]>([]);
	personalResults = $state<ContactCard[]>([]);
	personalError = $state(false);
	localDomains = $state<string[]>([]);
	galValidated = $state(false);
	galTarget = $state<RecipientField>('to');
	galShow = $state(false);
	galActive = $state(-1);
	cacheSuggestions = $state<RecipientSuggestion[]>([]);
	groupSuggestions = $state<ContactGroup[]>([]);
	mailtipsWarnings = $state<any[]>([]);
	// ── DLP policy tip (compose dry-run of send-time DLP, mirrors mailtips) ──
	dlpTip = $state<{ violated: boolean; policyId?: number; policyName?: string; action?: string; reasonKind?: string }>({ violated: false });
	// Debounce handles — plain (non-reactive) fields; cleared in teardown().
	#galTimer: ReturnType<typeof setTimeout> | null = null;
	#galSeq = 0;
	#recipientEdit: RecipientEdit | null = null;
	// Equal text can represent a later edit or a different group selection.
	#pendingGroups = new SvelteMap<RecipientField, symbol>();
	// Cancelling a lookup does not resolve the query left in the draft.
	#unresolvedGroups = new SvelteSet<string>();
	get expandingGroup() {
		return this.#pendingGroups.size > 0 || this.#unresolvedGroups.size > 0;
	}
	#validatedDirectoryEmails = new SvelteSet<string>();
	#observedOrgDomains = new SvelteSet<string>();
	#recipientSources = new SvelteMap<string, RecipientCacheSource>();
	#recipientMeta = new SvelteMap<string, { displayName: string; source: RecipientSource; visibility: RecipientVisibility }>();
	#mailtipsTimer: ReturnType<typeof setTimeout> | null = null;
	#mailtipsSeq = 0;
	#dlpTimer: ReturnType<typeof setTimeout> | null = null;
	#dlpSeq = 0;

	// ── Attachment upload state (slice 3, reworked WAVE-5 #3) ──
	// Per-chip lifecycle lives ON the attachment rows; these are the derived
	// aggregates the view gates on. The current-batch counters drive the
	// "Uploading N of M…" send-gate copy and reset when the batch drains.
	batchDone = $state(0);
	batchTotal = $state(0);
	/** True while any chip is hashing or uploading — gates Send. */
	uploading = $derived(
		this.attachments.some((a) => a.status === 'preparing' || a.status === 'uploading')
	);
	/** Names of chips whose upload failed (retry per chip; Send blocked). */
	failedUploads = $derived(
		this.attachments.filter((a) => a.status === 'failed').map((a) => a.name)
	);
	// Non-reactive in-flight bookkeeping, keyed by uploadId. #files also backs
	// per-chip retry (a failed chip re-uploads the original File).
	#files = new Map<string, File>();
	#aborts = new Map<string, AbortController>();
	#nextUploadId = 0;

	// ── Draft autosave (slice 2a) ──
	draftSaving = $state(false);
	draftSaved = $state(false);
	draftSaveError = $state(false);
	// The id of the draft being edited. Personal drafts retain the legacy
	// destroy/recreate flow; shared drafts are retargeted atomically by the
	// reducer while this stable collaboration session remains constant.
	// Shared with the send path (handleSend, still in the component until its own
	// slice) — it belongs here with the draft lifecycle it drives.
	// Keep the server id out of all write paths until both hydration phases finish.
	provisionalDraftId = $state<string | null>(null);
	editingDraftId = $state<string | null>(null);
	sharedDraftSession = $state<MailDraftSession | null>(null);
	sharedDraftReadOnly = $state(false);
	sharedDraftConflict = $state(false);

	// ── $derived ──
	/** Total size in bytes of the staged attachments. */
	attachmentBytes = $derived(this.attachments.reduce((n, a) => n + a.size, 0));

	// ── Pure helper: address-list parsing ──
	parseAddrList(s: string): EmailAddress[] {
		return s
			.split(',')
			.map((e) => e.trim())
			.filter(Boolean)
			.map((e) => {
				const match = e.match(/^(.*?)\s*<(.+?)>$/);
				if (match) return { name: match[1].trim(), email: match[2].trim() };
				return { email: e };
			});
	}

	// ── Mailbox lookups (read `mailboxes`) ──
	#systemMailboxId(role: string): string | null {
		// mailboxGet scopes the list before it reaches the editor. Never use
		// submission rights or list order to break a tie between system tags.
		const account = this.sharedAccountId ?? this.primaryId;
		const candidates = this.mailboxes.filter(m => m.role === role && isSystemLocation(m) &&
			(m.accountId === account || (!this.primaryId && m.accountId === undefined)));
		return candidates.length === 1 ? candidates[0].id : null;
	}

	getDraftsId(): string | null {
		return this.#systemMailboxId('drafts');
	}

	getSentId(): string | null {
		return this.#systemMailboxId('sent');
	}

	// ── Body reads through the editor seam (handle passed in — see header note) ──
	getBodyHTML(editor: EditorHandle | null): string {
		return this.bodyHtml || editor?.getHTML() || '';
	}

	getBodyText(editor: EditorHandle | null): string {
		return this.bodyText || editor?.getText()?.trim() || '';
	}

	// ── Build the JMAP Email/set create object from the draft fields ──
	// `userEmail` is the caller's session email (a component $derived off the auth
	// store); it is only the `from`-address fallback when `fromEmail` is empty, so
	// it stays a parameter rather than coupling the store to the auth store.
	buildMsg(editor: EditorHandle | null, userEmail = ''): StagedMessage {
		this.#checkProtection();
		const bodyTextVal = this.getBodyText(editor);
		let bodyHTMLVal = this.plainTextOnly ? '' : this.getBodyHTML(editor);
		const draftsId = this.getDraftsId();

		// WAVE-5 #2: rewrite inline-image `blob:` object URLs to `cid:` references.
		// MUST run before sanitizeHTML below — DOMPurify's default URI allowlist has
		// no `blob:` scheme (it would strip the src entirely) but does allow `cid:`.
		// Only a DONE image still referenced in the CURRENT body qualifies: an
		// in-flight upload has no blobId yet (excluded, like a non-inline in-flight
		// attachment below), and one whose previewUrl no longer appears in the body
		// (the user deleted the <img> directly) is a stale row — skip it rather
		// than attach an orphan (pruneOrphanedInlineImages normally clears these
		// reactively, but buildMsg re-checks independently rather than trust that).
		const inlineDone = this.attachments.filter(
			(a) => a.inline && a.previewUrl && (a.status ?? 'done') === 'done' && bodyHTMLVal.includes(a.previewUrl)
		);
		for (const a of inlineDone) {
			bodyHTMLVal = bodyHTMLVal.replaceAll(a.previewUrl as string, `cid:${a.cid}`);
		}

		const msg: StagedMessage = {
			from: [{ email: this.fromEmail || userEmail || 'unknown@unknown' }],
			to: this.parseAddrList(this.to),
			subject: this.subject,
			bodyValues: { text: { value: bodyTextVal, partId: 'text' } },
			textBody: [{ partId: 'text', type: 'text/plain' }],
			mailboxIds: draftsId ? { [draftsId]: true } : {},
			priority: priorityValue(this.priority),
			// The offline writer validates before JSON serialization. Omit defaults
			// just as the online JSON encoder omits an absent optional field.
			...(this.sensitivity !== 'normal' ? { sensitivity: this.sensitivity } : {}),
			...(this.readReceipt ? { readReceiptRequested: true } : {})
		};

		if (this.cc) msg.cc = this.parseAddrList(this.cc);
		if (this.bcc) msg.bcc = this.parseAddrList(this.bcc);
		if (this.replyTo) msg.replyTo = [{ email: this.replyTo }];
		if (this.inReplyTo) msg.inReplyTo = this.inReplyTo;
		if (bodyHTMLVal) {
			// Defense-in-depth: sanitize the outbound HTML independently of the
			// editor's runtime schema before it is persisted/sent to recipients.
			// Plain-text-only drops the HTML part entirely (recipients get text only).
			// C2: sanitizeOutboundHTML (allowRemoteImages=true), NOT the bare inbound
			// sanitizeHTML default — the user's own inserted remote images must survive.
			msg.bodyValues = {
				...(msg.bodyValues as object),
				html: { value: sanitizeOutboundHTML(bodyHTMLVal), partId: 'html' },
			};
		}
		if (this.scheduledAt) msg.scheduledAt = new Date(this.scheduledAt).toISOString();
		if (this.useVoting && this.voteOptions.some((v) => v.trim())) {
			msg.voteOptions = this.voteOptions.filter((v) => v.trim());
		}
		if (this.voteResponse) (msg as Record<string, unknown>).voteResponse = this.voteResponse;
		if (this.encryptionMode === 'smime') msg.smimeEncrypt = true;
		// Staged (already-uploaded) attachments → the Email/set create object the
		// reducer reads at jmap_email_set_create (v_obj->'attachments' → message_attachments).
		// Omitting this silently drops every outbound attachment (regression the e2e
		// attachment round-trip caught). Shape = {blobId,name,type,size}; cid/disposition
		// default server-side.
		// Only fully-uploaded chips go on the message (absent status = prefilled/
		// restored = done). In-flight chips gate Send; failed chips block it in
		// handleSend — neither may silently ride along with an empty blobId.
		// Inline images use `inlineDone` (computed above) instead of a fresh status
		// check, so a since-deleted placeholder never rides along as a stray
		// regular attachment.
		const nonInlineDone = this.attachments.filter((a) => !a.inline && (a.status ?? 'done') === 'done');
		const allDone = [...nonInlineDone, ...inlineDone];
		if (allDone.length > 0) {
			msg.attachments = allDone.map((a) => ({
				blobId: a.blobId,
				name: a.name,
				type: a.type,
				size: a.size,
				...(a.inline ? { cid: a.cid, disposition: 'inline' } : {})
			}));
		}

		return msg;
	}

	// Build the EmailSubmission/set create object with schedule and S/MIME
	// intents. Filing needs the Sent receipt. Deliberately omit `envelope`
	// so `jmap_email_submission_set` preserves distinct to/cc/bcc columns on Sent,
	// delivers to all three lists, and lets S/MIME encryption check Cc/Bcc certs.
	buildSubmission(
		emailId: string,
		userEmail: string,
		scheduleMode: string,
		undoWindowSeconds: number
	): Record<string, unknown> {
		this.#checkProtection();
		void userEmail;
		const sub: Record<string, unknown> = {
			emailId,
			onSendUndoWindowSeconds: undoWindowSeconds
		};
		if (this.scheduledAt && scheduleMode !== 'now') {
			sub.sendAt = new Date(this.scheduledAt).toISOString();
		} else if (scheduleMode === 'now' && !this.sharedAccountId && this.encryptionMode === 'standard' && undoWindowSeconds > 0) {
			// The legacy personal path delays only external delivery. A future
			// sendAt creates the scheduled action required by EmailSubmission/cancel.
			sub.sendAt = new SvelteDate(Date.now() + undoWindowSeconds * 1000).toISOString();
		}
		// C3 / P4-5: carry the sign/encrypt intents so the submission handler runs
		// S/MIME signing / the fail-closed encrypt cert-availability check.
		if (this.smimeSign) sub.signSMIME = true;
		if (this.encryptionMode === 'smime') sub.encryptSMIME = true;
		if (this.sharedDraftSession) {
			sub.draftSessionId = this.sharedDraftSession.id;
			sub.draftLeaseEpoch = this.sharedDraftSession.leaseEpoch;
			sub.draftRevision = this.sharedDraftSession.contentRevision;
		}
		return sub;
	}

	#closed = false;
	#activeWrite: symbol | null = null;
	#editRevision = 0;
	#draftSavedTimer: ReturnType<typeof setTimeout> | null = null;
	pendingStageId = $state<string | null>(null);
	queuedSummary = $state.raw<{ sender: string; files: { name: string; size: number }[] } | null>(null);
	pendingDelivery = $state<'unknown' | 'draft' | 'queued' | null>(null);

	noteEdit() {
		this.#editRevision++;
		this.draftSaved = false;
	}

	async openSharedDraft(messageId: string, receivedAt: string, sender: string, current: Current, actor?: number) {
		const accountId = this.sharedAccountId;
		const previous = this.sharedDraftSession;
		const signal = this.mailboxSignal;
		const login = captureMailLogin();
		const owned = () => !signal.aborted && login() && current() && this.sharedAccountId === accountId &&
			this.sharedDraftSession === previous && this.fromEmail === sender;
		if (!accountId || !sender || !Number.isFinite(Date.parse(receivedAt))) throw new MailWriteIssue('rejected');
		requireCurrent(owned);
		const lease = await mailDraftOpen({ accountId, messageId, receivedAt, finalSenderAddress: sender });
		requireCurrent(owned);
		if (!validLease(lease, accountId) || lease.messageId !== messageId ||
			Date.parse(lease.receivedAt) !== Date.parse(receivedAt) || typeof lease.leaseHolderUserId !== 'string' ||
			!lease.leaseHolderUserId.trim() || (actor !== undefined && lease.leaseHolderUserId !== String(actor)) ||
			lease.finalSenderAddress?.toLowerCase() !== sender.toLowerCase() ||
			(previous && (lease.id !== previous.id || lease.contentRevision !== previous.contentRevision ||
				BigInt(lease.leaseEpoch) <= BigInt(previous.leaseEpoch)))) throw new MailWriteIssue('rejected');
		return lease;
	}

	#renewalGeneration = 0;

	async renewSharedDraft(current: Current) {
		const session = this.sharedDraftSession;
		const accountId = this.sharedAccountId;
		if (!session || !accountId || this.sharedDraftReadOnly) return;
		if (!('accountId' in session) || session.accountId !== accountId) return;
		const epoch = session.leaseEpoch;
		const signal = this.mailboxSignal;
		const login = captureMailLogin();
		const owned = () => !signal.aborted && login() && current() && !this.sharedDraftReadOnly &&
			this.sharedAccountId === accountId && this.sharedDraftSession === session && session.leaseEpoch === epoch;
		if (!owned()) return;
		const renewalGeneration = ++this.#renewalGeneration;
		try {
			const renewal = await mailDraftLease({ accountId, session, action: 'renew', reason: 'Active compose editor' });
			if (renewalGeneration !== this.#renewalGeneration || !owned()) return;
			if (!validLease(renewal, accountId) || renewal.id !== session.id || renewal.leaseEpoch !== epoch ||
				renewal.contentRevision !== session.contentRevision || renewal.leaseHolderUserId !== session.leaseHolderUserId ||
				Date.parse(renewal.leaseExpiresAt) <= Date.parse(session.leaseExpiresAt)) throw new MailWriteIssue('rejected');
			// Lease receipts omit the message tuple and the pinned sender.
			session.leaseExpiresAt = renewal.leaseExpiresAt;
		} catch {
			if (renewalGeneration === this.#renewalGeneration && owned()) this.sharedDraftReadOnly = this.sharedDraftConflict = true;
		}
	}

	// A committed replacement advances the lease even if the user typed
	// during the request. Only a matching content snapshot can be marked clean.
	#captureWrite(allowed: Current) {
		const login = captureMailLogin();
		const account = this.sharedAccountId;
		const folder = this.getDraftsId();
		const replyAccountId = this.replyAccountId;
		const primary = this.primaryId;
		const personalAccountId = account === null && isPositiveBigIntId(primary) ? primary : null;
		const fingerprint = () => JSON.stringify([
			this.#hydrationGeneration, this.#hydrationFingerprint(),
			this.fromEmail, this.sendTags, this.plainTextOnly, this.smimeSign,
			this.attachments,
		]);
		const original = fingerprint();
		const ticket = Symbol();
		let draft = this.editingDraftId;
		let shared = this.sharedDraftSession;
		const generation = this.#hydrationGeneration;
		const sender = this.fromEmail;
		let epoch = shared?.leaseEpoch;
		let baseRevision = shared?.contentRevision;
		const ownsDraft = () => !this.#closed && login() && allowed() && !this.sharedDraftReadOnly &&
			!this.provisionalDraftId && this.#hydrationGeneration === generation && this.fromEmail === sender &&
			this.sharedAccountId === account && (!folder || this.getDraftsId() === folder) &&
			(account !== null || this.primaryId === primary) &&
			this.editingDraftId === draft && this.sharedDraftSession === shared &&
			(!shared || (shared.leaseEpoch === epoch && shared.contentRevision === baseRevision)) &&
			(!account || !draft || shared?.messageId === draft);
		const current = () => ownsDraft() && original === fingerprint();
		requireCurrent(current);
		const setDraft = (id: string, session: MailDraftSession | null) => {
			requireCurrent(session ? ownsDraft : current);
			this.editingDraftId = draft = id;
			this.sharedDraftSession = session;
			shared = this.sharedDraftSession;
			epoch = shared?.leaseEpoch;
			baseRevision = shared?.contentRevision;
		};
		const replace = async (msg: StagedMessage) => {
			if (!shared || !account) throw new MailWriteIssue('stale');
			try {
				const next = await mailDraftReplace({ accountId: account, session: shared, draft: msg });
				requireCurrent(ownsDraft);
				if (!validLease(next, account) || next.id !== shared.id || next.leaseEpoch !== shared.leaseEpoch ||
					BigInt(next.contentRevision) !== BigInt(shared.contentRevision) + 1n ||
					(next.leaseHolderUserId !== undefined && next.leaseHolderUserId !== shared.leaseHolderUserId) ||
					(next.finalSenderAddress !== undefined && next.finalSenderAddress !== shared.finalSenderAddress) ||
					typeof next.messageId !== 'string' || !next.messageId.trim() ||
					next.messageId === shared.messageId || !Number.isFinite(Date.parse(next.receivedAt))) {
					throw new MailWriteIssue('rejected');
				}
				setDraft(next.messageId, { ...shared, ...next });
				return next.messageId;
			} catch (error) {
				if (ownsDraft()) this.sharedDraftReadOnly = this.sharedDraftConflict = true;
				throw error;
			}
		};
		const verifySession = (discovery: Awaited<ReturnType<typeof loadSession>> | null, queueOnly = false) => {
			requireCurrent(current);
			if (shared && (!account || !('accountId' in shared) || shared.accountId !== account)) {
				this.sharedDraftReadOnly = this.sharedDraftConflict = true;
				throw new MailWriteIssue('stale');
			}
			if ((replyAccountId !== null && (!this.inReplyTo || personalAccountId !== replyAccountId)) ||
				(queueOnly && account === null && !personalAccountId) ||
				(personalAccountId && !queueOnly && (!discovery || personalPrimary(discovery) !== personalAccountId))) {
				throw new MailWriteIssue('stale');
			}
		};
		this.#activeWrite = ticket;
		return { current, ownsDraft, account, draft, shared, ticket, setDraft, replace, personalAccountId, verifySession };
	}

	// Cleanup is best effort and strictly online. A lost first receipt must
	// never turn a later retry into an unexpected permanent deletion.
	async #cleanup(id: string, account: string | null, current: Current, steps: 1 | 2, personalAccountId: string | null) {
		try {
			for (let step = 0; step < steps && current(); step++) {
				const result = await emailSet(null, null, [id], account ?? personalAccountId, { onlineOnly: true, current });
				if (result.kind !== 'online') return;
				checkWriteAccount(result.response, account, personalAccountId);
				const { type, destroyed, created, updated, notCreated, notUpdated, notDestroyed } = result.response;
				if (type !== undefined || !Array.isArray(destroyed) || destroyed.length !== 1 || destroyed[0] !== id) return;
				// Only an unambiguous first destroy permits the permanent second one.
				for (const bucket of [created, updated, notCreated, notUpdated, notDestroyed]) {
					if (bucket == null) continue;
					if (typeof bucket !== 'object' || Array.isArray(bucket) || Object.keys(bucket).length) return;
					const prototype = Object.getPrototypeOf(bucket);
					if (prototype !== Object.prototype && prototype !== null) return;
				}
			}
		} catch {
			/* Preserve the original submission outcome. */
		}
	}

	async createAndSubmit(
		editor: EditorHandle | null,
		userEmail: string,
		scheduleMode: string,
		undoWindowSeconds: number,
		allowed: Current = () => true,
		trackDraft?: (id: string) => void,
		delegation?: { mode: 'send_as' | 'send_on_behalf'; submitOnly: boolean },
	): Promise<{ emailId: string; held: boolean; undoUntil?: number; copy?: SentCopy } | { emailId: string; queued: true }> {
		this.#checkProtection();
		if (this.provisionalDraftId || this.expandingGroup || this.#activeWrite || this.draftSaving ||
			this.uploading || this.failedUploads.length || this.pendingDelivery || this.sentCopy.sent) throw new MailWriteIssue('busy');
		const copy = !this.sendTags.length && this.sentCopy.choice === null ? null : this.sentCopy;
		const filing = copy && (copy.custom || this.sendTags.length > 0);
		const expectedAccount = this.sharedAccountId ?? this.primaryId;
		if (copy && (!copy.accountId || (expectedAccount && copy.accountId !== expectedAccount) ||
			copy.invalid || (filing && scheduleMode !== 'now'))) {
			throw new SentCopyUnavailable();
		}
		// Only the offline writer can confirm a personal lease. A reconnect
		// retires this attempt before it can become an unchecked online send.
		const queueOnly = this.replyAccountId !== null ? !mailWriteOnline() : offline.effectiveOffline;
		const { ticket, current, account: sender, draft, shared, replace, personalAccountId, verifySession } = this.#captureWrite(
			() => !this.expandingGroup && allowed() && (!queueOnly || !mailWriteOnline())
		);
		const account = copy?.accountId ?? sender;
		const inline = delegation?.submitOnly;
		const options = {
			current,
			...(inline || copy || this.encryptionMode !== 'standard' ? { onlineOnly: true } : {}),
			...(personalAccountId && account === null ? { personalAccountId } : {}),
		};
		let staged: string | null = null;
		// Preempt optional sync before discovery and keep it paused through draft cleanup.
		const activity = getSharedCriticalActivity().begin('interactive-send');
		try {
			if (queueOnly && (options.onlineOnly || shared)) throw new MailWriteIssue('unavailable');
			verifySession(queueOnly ? null : await loadSession(personalAccountId ? { fresh: true, stillCurrent: current } : undefined), queueOnly);
			if (delegation && (!sender || sender !== account || !this.fromEmail)) throw new MailWriteIssue('stale');
			if (!inline && !this.getDraftsId()) throw new Error('Drafts folder not found');
			const msg = this.buildMsg(editor, userEmail);
			let emailId = '';
			if (inline) {
				// V017 accepts a narrow message shape. Never discard requested
				// protection, reply references, delivery options or a pre-existing draft.
				if (draft || shared || copy || this.priority !== 'normal' || this.sensitivity !== 'normal' ||
					this.readReceipt || this.replyTo || this.inReplyTo || msg.voteOptions || msg.voteResponse ||
					this.sendTags.length || this.smimeSign || this.encryptionMode !== 'standard') throw new MailWriteIssue('rejected');
			} else if (account && shared) {
				emailId = await replace(msg);
				requireCurrent(current);
			} else {
				const created = await emailSet({ 'email-1': msg }, null, null, account, options);
				// A late ambiguous receipt must still block a retry. Verify the
				// receipt first, then recheck the editor before any side effects.
				if (created.kind === 'queued' && created.operation === 'create') {
					throw new MailWriteIssue(current() ? 'draft' : 'unknown');
				}
				if (!created.kind) throw new MailWriteIssue('unavailable');
				if (created.kind !== 'online') throw new MailWriteIssue('unknown');
				checkWriteAccount(created.response, account, personalAccountId);
				emailId = createdItem(created.response, 'email-1', 'Failed to create email').id;
				if (emailId === draft) throw new MailWriteIssue('unknown');
				requireCurrent(current);
				staged = emailId;
			}

			// A second window can open this server ID while submission is in flight.
			if (!inline) trackDraft?.(emailId);
			const submission = this.buildSubmission(emailId, userEmail, scheduleMode, filing ? 0 : undoWindowSeconds);
			if (delegation) submission.delegateMode = delegation.mode;
			if (inline) {
				delete submission.emailId;
				const { from, to, cc, bcc, subject, bodyValues, attachments } = msg;
				submission.inlineEmail = { from, to, cc, bcc, subject, bodyValues, attachments };
			}
			let held = false;
			let undoUntil: number | undefined;
			try {
				if (copy) {
					await copy.verify(current);
					copy.checkLabels(this.sendTags);
				}
				requireCurrent(current);
				const sent = await emailSubmissionSet({ 'sub-1': submission }, account, options);
				if (!inline && sent.kind === 'queued' && sent.operation === 'submission') {
					if (!current()) throw new MailWriteIssue('unknown');
					this.pendingStageId = emailId;
					// Only the staged payload describes what will be sent. The editor
					// can still change while the submission is waiting for delivery.
					if (account == null) {
						this.queuedSummary = {
							sender: msg.from[0].email,
							files: (msg.attachments ?? []).map(({ name, size }) => ({ name, size })),
						};
					}
					this.pendingDelivery = 'queued';
					return { emailId, queued: true };
				}
				if (!sent.kind) throw new MailWriteIssue('unavailable');
				if (sent.kind !== 'online') throw new MailWriteIssue('unknown');
				checkWriteAccount(sent.response, account, personalAccountId);
				const receipt = createdItem(sent.response, 'sub-1', 'Unconfirmed submission',
					entry => new SubmissionMarkerError(entry.type, entry.addresses));
				if (inline) {
					// A held submission has no cancel target. Pending undo and
					// scheduled sends must return the shared message ID.
					if (sent.response.accountId !== sender || (receipt.heldForApproval !== true &&
						(typeof receipt.emailId !== 'string' || !receipt.emailId.trim()))) throw new MailWriteIssue('unknown');
					emailId = receipt.emailId ?? receipt.id;
				} else if (receipt.emailId !== undefined && receipt.emailId !== emailId) throw new MailWriteIssue('unknown');
				requireCurrent(current);
				held = receipt.heldForApproval === true;
				const status = receipt as { undoStatus?: unknown; sendAt?: unknown };
				if (!held && status.undoStatus === 'pending') {
					const deadline = typeof status.sendAt === 'string' ? Date.parse(status.sendAt) : NaN;
					if (filing || (expectedAccount && sent.response.accountId !== expectedAccount) ||
						receipt.emailId !== emailId || receipt.id !== emailId || !Number.isFinite(deadline) ||
						(typeof submission.sendAt === 'string' && deadline !== Date.parse(submission.sendAt))) {
						throw new MailWriteIssue('unknown');
					}
					if (deadline > Date.now()) undoUntil = deadline;
				} else if (!held && filing && copy) {
					// Only an immediate receipt identifies a distinct Sent copy.
					if (receipt.id === emailId || sent.response.accountId !== account) throw new MailWriteIssue('unknown');
					copy.accept(receipt.id, this.sendTags);
				}
			} catch (error) {
				if (staged && current() && (error instanceof SentCopyUnavailable || error instanceof SubmissionMarkerError || isJmapMethodError(error))) {
					await this.#cleanup(staged, account, current, 2, personalAccountId);
				}
				throw error;
			}

			if (draft && !shared) await this.#cleanup(draft, account, current, 1, personalAccountId);
			requireCurrent(current);
			this.editingDraftId = null;
			this.sharedDraftSession = null;
			this.sharedDraftReadOnly = false;
			this.sharedDraftConflict = false;
			const recordAddr = (addr: EmailAddress) => {
				const norm = addr.email.toLowerCase().trim();
				const tracked = this.#recipientSources.get(norm);
				recordSend(addr.email, addr.name, tracked, sender);
			};
			for (const addr of msg.to as EmailAddress[]) recordAddr(addr);
			if (msg.cc) for (const addr of msg.cc as EmailAddress[]) recordAddr(addr);
			if (msg.bcc) for (const addr of msg.bcc as EmailAddress[]) recordAddr(addr);
			return { emailId, held, ...(undoUntil ? { undoUntil } : {}), ...(copy?.sent ? { copy } : {}) };
		} catch (error) {
			if (current() && error instanceof MailWriteIssue && (error.reason === 'unknown' || error.reason === 'draft')) {
				this.pendingDelivery = error.reason;
				this.pendingStageId = staged;
			}
			throw error;
		} finally {
			if (this.#activeWrite === ticket) this.#activeWrite = null;
			activity.end();
		}
	}

	// ── GAL / recipient autocomplete + mailtips (slice 4) ─────────────────────
	// The recipient-writing methods target this.to/cc/bcc/replyTo (already owned
	// by the store), so this logic naturally lives beside the fields it mutates.

	contactPrimaryEmail(c: ContactCard): string {
		return cardPrimaryEmail(c);
	}

	#contactDisplayName(c: ContactCard): string {
		return c.displayName?.trim() || [c.firstName, c.lastName].filter(Boolean).join(' ').trim();
	}

	#metaKey(field: RecipientField, email: string): string {
		return `${field}\0${email.toLowerCase().trim()}`;
	}

	#localOrgDomains(): Set<string> {
		return collectLocalOrgDomains(
			[...this.localDomains, ...this.#observedOrgDomains],
			[this.fromEmail],
			this.galResults.filter((card) => card.source !== 'local')
		);
	}

	#pruneUnresolvedGroups(field: RecipientField, raw: string) {
		if (!this.#unresolvedGroups.size) return;
		const present = this.parseAddrList(raw).map(({ email }) => this.#metaKey(field, email));
		for (const key of this.#unresolvedGroups) {
			if (key.startsWith(`${field}\0`) && !present.includes(key)) this.#unresolvedGroups.delete(key);
		}
	}

	#pruneFieldMeta(field: RecipientField, raw: string) {
		const present = this.parseAddrList(raw).map((addr) => addr.email.toLowerCase().trim());
		const prefix = `${field}\0`;
		for (const key of [...this.#recipientMeta.keys()]) {
			if (key.startsWith(prefix) && !present.includes(key.slice(prefix.length))) {
				this.#recipientMeta.delete(key);
			}
		}
	}

	#isLocalOrgDomain(email: string): boolean {
		return isEmailInDomainSet(email, this.#localOrgDomains());
	}

	#isValidatedDirectoryEmail(email: string): boolean {
		return this.galValidated && this.#validatedDirectoryEmails.has(email.toLowerCase().trim());
	}

	#recordRecipientSource(norm: string, source: RecipientCacheSource | undefined) {
		if (!source) return;
		if (this.#recipientSources.get(norm) === 'directory') return;
		this.#recipientSources.set(norm, source);
	}

	cacheSuggestionSource(s: RecipientSuggestion): RecipientCacheSource {
		if (s.source === 'local') return 'local';
		if (s.source === 'directory') return 'directory';
		if (s.source === 'external') return 'external';
		return this.#isLocalOrgDomain(s.email) ? 'directory' : 'external';
	}

	cacheSuggestionVisibility(s: RecipientSuggestion): 'local' | 'org' {
		return this.cacheSuggestionSource(s) === 'directory' ? 'org' : 'local';
	}

	confirmationSnapshot(): RecipientConfirmationSnapshot {
		const mapList = (field: 'to' | 'cc' | 'bcc', raw: string): RecipientConfirmationEntry[] =>
			this.parseAddrList(raw).map((addr) => {
				const meta = this.#recipientMeta.get(this.#metaKey(field, addr.email));
				if (meta) {
					return {
						displayName: addr.name || meta.displayName || addr.email,
						email: addr.email,
						source: meta.source,
						visibility: meta.source === 'external' ? 'local' : meta.visibility
					};
				}
				return {
					displayName: addr.name || addr.email,
					email: addr.email,
					source: 'external',
					visibility: 'local'
				};
			});
		return {
			to: mapList('to', this.to),
			cc: mapList('cc', this.cc),
			bcc: mapList('bcc', this.bcc)
		};
	}

	focusRecipient(target: RecipientField) {
		if (target !== this.galTarget) this.#dismissGalDropdown();
		this.galTarget = target;
	}

	onGalInput(target: RecipientField, val: string, selectionStart?: number | null) {
		this.#pendingGroups.delete(target);
		this.#pruneUnresolvedGroups(target, val);
		const caret = selectionStart ?? val.length;
		this.galTarget = target;
		const start = val.slice(0, caret).lastIndexOf(',') + 1;
		const comma = val.indexOf(',', caret);
		const end = comma < 0 ? val.length : comma;
		this.#recipientEdit = { target, value: val, start, end };
		this.galQuery = val.slice(start, end).trim();
		this.galActive = -1;
		this.#pruneFieldMeta(target, val);
		const signal = this.mailboxSignal;
		if (signal.aborted) return;
		const seq = ++this.#galSeq;
		if (this.#galTimer) clearTimeout(this.#galTimer);
		// Any query change clears prior remote results and invalidates the previous
		// GAL validation set so stale directory/personal entries cannot be picked
		// while the replacement search is pending or debouncing.
		this.galResults = [];
		this.personalResults = [];
		this.galError = false;
		this.personalError = false;
		this.galValidated = false;
		this.#validatedDirectoryEmails.clear();
		const q = this.galQuery;
		// Cache + group suggestions resolve instantly (localStorage / in-memory),
		// minus unvalidated directory / legacy local-org-domain entries.
		this.refreshLocalSuggestions(q);
		if (!q || q.length < 2) {
			this.galShow = this.cacheSuggestions.length > 0 || this.groupSuggestions.length > 0;
			return;
		}
		this.galShow = true;
		this.#galTimer = setTimeout(() => {
			void (async () => {
				const [galRes, personalRes] = await Promise.allSettled([
					galSearch(q, 10, signal),
					(async () => {
						const queryRes = await contactQuery({ text: q }, null, 0, 10, signal);
						if (this.#closed || seq !== this.#galSeq || !queryRes.ids || queryRes.ids.length === 0) return [] as ContactCard[];
						return contactGet(queryRes.ids, undefined, signal);
					})()
				]);
				if (this.#closed || seq !== this.#galSeq) return;
				if (galRes.status === 'fulfilled') {
					this.galResults = galRes.value;
					this.galError = false;
					this.galValidated = true;
					this.#validatedDirectoryEmails.clear();
					for (const card of galRes.value) {
						if (card.source === 'local') continue;
						for (const addr of extractCardEmails(card)) {
							this.#validatedDirectoryEmails.add(addr);
							const domain = emailDomain(addr);
							if (domain) this.#observedOrgDomains.add(domain);
						}
					}
				} else {
					this.galResults = [];
					this.galError = true;
					this.galValidated = false;
					this.#validatedDirectoryEmails.clear();
				}
				if (personalRes.status === 'fulfilled') {
					this.personalResults = personalRes.value;
					this.personalError = false;
				} else {
					this.personalResults = [];
					this.personalError = true;
				}
				this.refreshLocalSuggestions(q);
				this.galActive = -1;
				this.galShow =
					this.galError ||
					this.galResults.length > 0 ||
					this.personalResults.length > 0 ||
					this.cacheSuggestions.length > 0 ||
					this.groupSuggestions.length > 0;
			})();
		}, 200);
	}

	#dismissGalDropdown() {
		this.#recipientEdit = null;
		if (this.#galTimer) {
			clearTimeout(this.#galTimer);
			this.#galTimer = null;
		}
		this.#galSeq += 1;
		this.galShow = false;
		this.galQuery = '';
		this.galActive = -1;
	}

	// Recompute the instant (non-GAL) suggestion lists for the current query.
	// Unvalidated directory entries (and legacy un-sourced entries on known local
	// org domains) are withheld until a fresh galSearch confirms them.
	refreshLocalSuggestions(q: string) {
		const lower = q.toLowerCase();
		this.groupSuggestions = q
			? get(contactGroups).filter((g) => g.name.toLowerCase().includes(lower))
			: [];
		const localDomains = this.#localOrgDomains();
		const activeGalEmails = collectCardPrimaryEmailSet(
			this.galValidated ? this.galResults.filter((card) => card.source !== 'local') : []
		);
		const activePersonalEmails = collectCardPrimaryEmailSet(this.personalResults);
		// Apply the five-row limit after filtering the bounded cache. Matches already shown
		// as contacts or waiting for directory validation must not use a suggestion slot.
		const raw = suggestRecipients(q, Infinity, this.sharedAccountId);
		this.cacheSuggestions = raw.filter((s) => {
			const norm = s.email.toLowerCase().trim();
			if (requiresDirectoryValidation(s, localDomains)) {
				if (!this.#isValidatedDirectoryEmail(norm)) return false;
				// Already surfaced directly by the fresh GAL result with org metadata.
				if (activeGalEmails.has(norm)) return false;
			}
			if (s.source === 'local' && activePersonalEmails.has(norm)) return false;
			return true;
		}).slice(0, 5);
	}

	// Total count of dropdown options (groups → personal contacts → cache → GAL) for keyboard nav.
	suggestionCount(): number {
		return (
			this.groupSuggestions.length +
			this.personalResults.length +
			this.cacheSuggestions.length +
			this.galResults.length
		);
	}

	// Activate the option at flat index `i` across the merged dropdown.
	async pickAt(i: number) {
		if (!this.galShow || i < 0) return;
		if (i < this.groupSuggestions.length) {
			await this.pickGroup(this.groupSuggestions[i]);
			return;
		}
		const pi = i - this.groupSuggestions.length;
		if (pi < this.personalResults.length) {
			this.pickPersonalContact(this.personalResults[pi]);
			return;
		}
		const ci = pi - this.personalResults.length;
		if (ci < this.cacheSuggestions.length) {
			this.pickCacheSuggestion(this.cacheSuggestions[ci]);
			return;
		}
		const gi = ci - this.cacheSuggestions.length;
		if (gi < this.galResults.length) this.pickContact(this.galResults[gi]);
	}

	#appendRecipientTo(target: RecipientField, display: string) {
		if (target === 'to') this.to = this.to ? this.to + ', ' + display : display;
		else if (target === 'cc') this.cc = this.cc ? this.cc + ', ' + display : display;
		else if (target === 'bcc') this.bcc = this.bcc ? this.bcc + ', ' + display : display;
		else if (target === 'replyTo') {
			this.replyTo = display;
			this.#pruneUnresolvedGroups(target, '');
		}
	}

	appendRecipient(display: string) {
		this.#pendingGroups.delete(this.galTarget);
		this.#appendRecipientTo(this.galTarget, display);
	}

	#insertSuggestion(target: RecipientField, display: string, edit: RecipientEdit | null) {
		if (edit && (edit.target !== target || this[target] !== edit.value)) return false;
		this.#pendingGroups.delete(target);
		if (edit && target !== 'replyTo') {
			const prefix = edit.value.slice(0, edit.start);
			const suffix = edit.value.slice(edit.end);
			// Only the replaced entry is resolved, even if a member has the same address.
			this.#pruneUnresolvedGroups(target, prefix + suffix);
			this[target] = (prefix ? prefix + ' ' : '') + display + suffix;
			this.#pruneFieldMeta(target, this[target]);
		} else {
			this.#appendRecipientTo(target, display);
		}
		return true;
	}

	// A body mention ends the recipient search even when To already has focus.
	mentionRecipient(label: string, email: string) {
		this.#dismissGalDropdown();
		this.galTarget = 'to';
		if (!singleAddress(email)) return;
		this.appendRecipient(recipientText(email, label));
	}

	pickCacheSuggestion(s: RecipientSuggestion) {
		if (!singleAddress(s.email)) return;
		const norm = s.email.toLowerCase().trim();
		if (requiresDirectoryValidation(s, this.#localOrgDomains()) && !this.#isValidatedDirectoryEmail(norm)) {
			return;
		}
		const target = this.galTarget;
		const source = this.cacheSuggestionSource(s);
		const visibility = source === 'directory' ? 'org' : 'local';
		const display = target === 'replyTo' ? s.email : recipientText(s.email, s.name);
		if (!this.#insertSuggestion(target, display, this.#recipientEdit)) return;
		const recordedSource = this.#isValidatedDirectoryEmail(s.email) ? 'directory' : s.source;
		this.#recordRecipientSource(norm, recordedSource);
		this.#recipientMeta.set(this.#metaKey(target, norm), { displayName: s.name || s.email, source, visibility });
		this.#dismissGalDropdown();
	}

	// "Send to group" (Outlook behavior): expand the group and append every member.
	async pickGroup(g: ContactGroup) {
		const target = this.galTarget;
		const edit = this.#recipientEdit;
		const original = this[target];
		if (edit && edit.target === target && edit.value === original) {
			const [query] = this.parseAddrList(original.slice(edit.start, edit.end));
			if (query) this.#unresolvedGroups.add(this.#metaKey(target, query.email));
		}
		const ticket = Symbol();
		this.#pendingGroups.set(target, ticket);
		this.#dismissGalDropdown();
		try {
			const recipients = await expandGroup(g.id);
			if (this.#closed || this.#pendingGroups.get(target) !== ticket || this[target] !== original) return;
			if (!recipients.length || recipients.some((r) => !singleAddress(r.email))) return;
			const display = recipients.map((r) => recipientText(r.email, r.name)).join(', ');
			if (!this.#insertSuggestion(target, display, edit)) return;
			for (const r of recipients) {
				const norm = r.email.toLowerCase().trim();
				this.#recipientMeta.set(this.#metaKey(target, norm), {
					displayName: r.name || r.email,
					source: 'group',
					visibility: 'members'
				});
			}
		} catch {
			// Expansion failed — leave the field untouched rather than inserting a bad token.
		} finally {
			if (this.#pendingGroups.get(target) === ticket) this.#pendingGroups.delete(target);
		}
	}

	// Forget a cached recipient (the per-row X) and refresh the dropdown in place.
	forgetSuggestion(email: string, e: Event) {
		e.stopPropagation();
		removeRecipient(email, this.sharedAccountId);
		this.refreshLocalSuggestions(this.galQuery.trim());
		if (this.suggestionCount() === 0) return this.#dismissGalDropdown();
		this.galShow = true;
		this.galActive = -1;
	}

	// Keyboard navigation for the GAL combobox (ArrowDown/Up/Enter/Escape).
	onGalKeydown(target: RecipientField, e: KeyboardEvent) {
		if (!this.galShow || ignoreComposeShortcut(e)) return;
		if (e.key === 'Escape') {
			e.preventDefault();
			this.#dismissGalDropdown();
			return;
		}
		const total = this.suggestionCount();
		if (this.galTarget !== target || total === 0) return;
		if (e.key === 'ArrowDown') {
			e.preventDefault();
			this.galActive = (this.galActive + 1) % total;
		} else if (e.key === 'ArrowUp') {
			e.preventDefault();
			this.galActive = (this.galActive - 1 + total) % total;
		} else if (e.key === 'Enter' && this.galActive >= 0) {
			e.preventDefault();
			void this.pickAt(this.galActive);
		}
	}

	pickPersonalContact(c: ContactCard) {
		this.#pickCard(c, 'local', 'local');
	}

	pickContact(c: ContactCard) {
		const source = c.source === 'local' ? 'local' : 'directory';
		const visibility =
			c.visibility === 'local' || c.visibility === 'org'
				? c.visibility
				: source === 'directory'
					? 'org'
					: 'local';
		if (source === 'directory') {
			const addr = this.contactPrimaryEmail(c);
			if (!addr || !this.#isValidatedDirectoryEmail(addr)) return;
		}
		this.#pickCard(c, source, visibility);
	}

	#pickCard(c: ContactCard, source: 'local' | 'directory', visibility: 'local' | 'org') {
		const addr = this.contactPrimaryEmail(c);
		if (!singleAddress(addr)) return;
		const target = this.galTarget;
		const name = this.#contactDisplayName(c);
		const display = target === 'replyTo' ? addr : recipientText(addr, name);
		if (!this.#insertSuggestion(target, display, this.#recipientEdit)) return;
		const norm = addr.toLowerCase().trim();
		this.#recordRecipientSource(norm, source);
		this.#recipientMeta.set(this.#metaKey(target, norm), { displayName: name || addr, source, visibility });
		this.#dismissGalDropdown();
	}

	async fetchMailTips() {
		const seq = ++this.#mailtipsSeq;
		const signal = this.mailboxSignal;
		const allRecipients = [this.to, this.cc, this.bcc].filter(Boolean).join(',');
		if (!allRecipients && !this.fromEmail) {
			this.mailtipsWarnings = [];
			return;
		}
		const params = new URLSearchParams();
		params.set('recipients', allRecipients);
		if (this.fromEmail) params.set('from', this.fromEmail);
		try {
			const data = await typedFetch<{ warnings?: any[] }>(
				`/auth/me/mailtips?${params.toString()}`,
				{ loginRedirect: null, signal },
			);
			if (signal.aborted || seq !== this.#mailtipsSeq) return;
			this.mailtipsWarnings = data.warnings ?? [];
		} catch {
			if (!signal.aborted && seq === this.#mailtipsSeq) this.mailtipsWarnings = [];
		}
	}

	debounceMailTips() {
		const seq = ++this.#mailtipsSeq;
		if (this.#mailtipsTimer) clearTimeout(this.#mailtipsTimer);
		this.#mailtipsTimer = setTimeout(() => {
			if (seq === this.#mailtipsSeq) void this.fetchMailTips();
		}, 500);
	}

	// Compose-time DLP dry-run (Purview-style policy tip): dry-runs the SAME
	// dlp_evaluate_draft seam send() enforces via dlp_check, so the tip can
	// never disagree with enforcement. #dlpSeq drops a stale in-flight response
	// (fast typing can reorder two in-flight checks — a stale "clean" must
	// never overwrite a fresher "block").
	async fetchDlpCheck() {
		const seq = ++this.#dlpSeq;
		if (!this.subject && !this.bodyText) return;
		const recipients = [this.to, this.cc, this.bcc]
			.filter(Boolean)
			.join(',')
			.split(',')
			.map((s) => s.trim())
			.filter(Boolean);
		try {
			const tip = await typedFetch<{
				violated: boolean;
				policyId?: number;
				policyName?: string;
				action?: string;
				reasonKind?: string;
			}>('/auth/me/dlp-check', {
				signal: this.mailboxSignal,
				method: 'POST',
				headers: { 'Content-Type': 'application/json' },
				body: JSON.stringify({
					recipients,
					subject: this.subject,
					bodyText: this.bodyText,
					bodyHtml: this.bodyHtml
				}),
				loginRedirect: null,
			});
			if (seq === this.#dlpSeq) this.dlpTip = tip;
		} catch {
			/* advisory: keep the last known tip */
		}
	}

	// Body payload (vs mailtips' recipient-only GET) → a longer 1s debounce.
	debounceDlpCheck() {
		const seq = ++this.#dlpSeq;
		if (this.#dlpTimer) clearTimeout(this.#dlpTimer);
		this.#dlpTimer = setTimeout(() => {
			if (seq === this.#dlpSeq) void this.fetchDlpCheck();
		}, 1000);
	}

	// ── Attachment upload (slice 3, reworked WAVE-5 #3) ──────────────────────
	// Stage the given files as chips immediately (status 'preparing'), then
	// upload each sequentially over XHR with real progress. Returns the names of
	// files SKIPPED for exceeding the 25 MiB cap so the caller (the view) can
	// toast them — the store stays UI-agnostic (no toast/i18n import). Per-chip
	// failures set status 'failed' (retryUpload re-runs them).
	async handleFiles(files: FileList | File[] | null): Promise<string[]> {
		if (!files) return [];
		const skipped: string[] = [];
		const accepted: string[] = [];
		let total = this.attachmentBytes;
		for (const file of Array.from(files)) {
			// Refuse anything that would push the total over the server cap — skip
			// rather than upload a blob the send reducer will reject.
			if (total + file.size > MAX_ATTACH_BYTES) {
				skipped.push(file.name);
				continue;
			}
			total += file.size;
			const id = `up-${this.#nextUploadId++}`;
			this.#files.set(id, file);
			this.attachments = [
				...this.attachments,
				{
					name: file.name,
					size: file.size,
					blobId: '',
					type: file.type,
					status: 'preparing',
					progress: 0,
					uploadId: id
				}
			];
			accepted.push(id);
		}
		this.batchTotal += accepted.length;
		// Sequential like the old loop — one PUT at a time keeps the progress and
		// the "N of M" copy honest.
		for (const id of accepted) await this.#uploadOne(id);
		return skipped;
	}

	// ── Inline body images (WAVE-5 #2) ───────────────────────────────────────
	// Stage a pasted/dropped/toolbar-picked image as an INLINE attachment.
	// Synchronous: creates the local preview URL + attachment row and kicks off
	// the upload in the BACKGROUND (reusing #uploadOne — the same hash/dedupe/
	// XHR-progress path as file attachments, so it naturally shares the
	// uploading/failedUploads/attachmentBytes derived state), so the caller
	// (RichTextEditor) can insert the placeholder <img> immediately without
	// awaiting the upload. Returns null — caller falls back to the ordinary
	// file-attachment path — when the mime type isn't whitelisted or the shared
	// 25 MiB budget is exceeded; that path independently re-checks both and
	// shows the SAME toast copy, so there is no separate error path to build here.
	stageInlineImage(file: File): { previewUrl: string; uploadId: string; cid: string } | null {
		if (!INLINE_IMAGE_TYPES.includes(file.type)) return null;
		if (this.attachmentBytes + file.size > MAX_ATTACH_BYTES) return null;
		const id = `up-${this.#nextUploadId++}`;
		const cid = `${id}@setjoin.inline`;
		const previewUrl = URL.createObjectURL(file);
		this.#files.set(id, file);
		this.attachments = [
			...this.attachments,
			{
				name: file.name,
				size: file.size,
				blobId: '',
				type: file.type,
				status: 'preparing',
				progress: 0,
				uploadId: id,
				inline: true,
				previewUrl,
				cid
			}
		];
		this.batchTotal += 1;
		void this.#uploadOne(id);
		return { previewUrl, uploadId: id, cid };
	}

	/** Drop an inline image's attachment row when the user deletes its <img> node
	 *  directly from the body (backspace) — otherwise the row survives invisibly
	 *  (no body placeholder, not shown in the file-chip list) yet still eats the
	 *  shared budget and, if still uploading, keeps Send gated forever. Call on
	 *  every editor update with the CURRENT body html (cheap: a substring search
	 *  per staged inline image, typically 0–2 rows). */
	pruneOrphanedInlineImages(html: string) {
		for (const a of [...this.attachments]) {
			if (a.inline && a.previewUrl && !html.includes(a.previewUrl)) {
				// ComposeScreen removes the placeholder on failure. Keep the File
				// and chip for Retry, which now uploads a regular attachment.
				if (a.status === 'failed') {
					this.#revokeInlinePreview(a);
					delete a.inline;
					delete a.previewUrl;
					delete a.cid;
					continue;
				}
				this.removeAttachment(this.attachments.indexOf(a));
			}
		}
	}

	/** Index of the chip with this uploadId, or -1 (removed by cancel). */
	#chipIndex(id: string): number {
		return this.attachments.findIndex((a) => a.uploadId === id);
	}

	#patchChip(id: string, patch: Partial<ComposeAttachment>) {
		const i = this.#chipIndex(id);
		if (i >= 0) this.attachments[i] = { ...this.attachments[i], ...patch };
	}

	// One chip's upload: hash ('preparing', indeterminate — the whole-file digest
	// blocks before progress can move) → dedupe fast-path → XHR PUT ('uploading',
	// real onprogress) → 'done' at 100 / 'failed'. A cancelled chip was already
	// removed from the batch by cancelUpload and must not count as done.
	async #uploadOne(id: string): Promise<void> {
		const file = this.#files.get(id);
		if (!file || this.#chipIndex(id) < 0) return;
		try {
			const blobId = await sha256Hex(file);
			if (this.#chipIndex(id) < 0) return; // cancelled during the hash
			// Dedupe fast-path: the same bytes are already staged → the blob exists
			// server-side, no second PUT. Jump straight to 100 (no fake curve).
			const dupe = this.attachments.some(
				(a) => a.uploadId !== id && a.blobId === blobId && (a.status ?? 'done') === 'done'
			);
			if (dupe) {
				this.#patchChip(id, { blobId, status: 'done', progress: 100 });
				return;
			}
			const ctrl = new AbortController();
			this.#aborts.set(id, ctrl);
			this.#patchChip(id, { blobId, status: 'uploading' });
			await putBlob(blobId, file, {
				signal: ctrl.signal,
				onProgress: (frac) => this.#patchChip(id, { progress: Math.round(frac * 100) })
			});
			this.#patchChip(id, { status: 'done', progress: 100 });
		} catch (e) {
			if (this.#chipIndex(id) < 0) return; // aborted → chip already removed
			console.error('Upload failed', file.name, e);
			this.#patchChip(id, { status: 'failed' });
		} finally {
			this.#aborts.delete(id);
			if (this.#chipIndex(id) >= 0) this.batchDone += 1;
			if (!this.uploading) {
				// Batch drained (all done/failed/cancelled) — reset the N-of-M copy.
				this.batchDone = 0;
				this.batchTotal = 0;
			}
		}
	}

	/** Cancel an in-flight chip: abort the XHR AND remove the chip (un-gates Send). */
	cancelUpload(id: string) {
		const chip = this.attachments.find((a) => a.uploadId === id);
		if (!chip) return;
		this.#revokeInlinePreview(chip);
		this.#aborts.get(id)?.abort();
		this.#aborts.delete(id);
		this.#files.delete(id);
		this.attachments = this.attachments.filter((a) => a.uploadId !== id);
		if (chip.status === 'preparing' || chip.status === 'uploading') {
			this.batchTotal = Math.max(0, this.batchTotal - 1);
		}
		if (!this.uploading) {
			this.batchDone = 0;
			this.batchTotal = 0;
		}
	}

	/** Re-run a failed chip's upload from the retained File. */
	async retryUpload(id: string): Promise<void> {
		const i = this.#chipIndex(id);
		if (i < 0 || this.attachments[i].status !== 'failed' || !this.#files.has(id)) return;
		this.#patchChip(id, { status: 'preparing', progress: 0 });
		this.batchTotal += 1;
		await this.#uploadOne(id);
	}

	removeAttachment(idx: number) {
		const a = this.attachments[idx];
		if (a?.uploadId && (a.status === 'preparing' || a.status === 'uploading')) {
			this.cancelUpload(a.uploadId);
			return;
		}
		this.#revokeInlinePreview(a);
		if (a?.uploadId) this.#files.delete(a.uploadId);
		this.attachments = this.attachments.filter((_, i) => i !== idx);
	}

	/** Reset only draft state owned by this store after a successful send, held
	 * acceptance, or explicit discard. The view remains responsible for editor
	 * DOM, focus, toast/undo timers, menus, window close and responsive layout. */
	resetOwnedState() {
		this.#hydrationGeneration += 1;
		this.pendingDelivery = null;
		this.pendingStageId = null;
		this.queuedSummary = null;
		this.draftSaved = false;
		for (const attachment of [...this.attachments]) {
			if (attachment.uploadId) this.cancelUpload(attachment.uploadId);
			else this.#revokeInlinePreview(attachment);
		}
		this.to = '';
		this.cc = '';
		this.bcc = '';
		this.replyTo = '';
		this.inReplyTo = '';
		this.replyAccountId = null;
		this.subject = '';
		this.bodyHtml = '';
		this.bodyText = '';
		this.categories = [];
		this.newCategory = '';
		this.attachments = [];
		this.priority = 'normal';
		this.sensitivity = 'normal';
		this.scheduledAt = '';
		this.readReceipt = false;
		this.useVoting = false;
		this.voteOptions = [''];
		this.voteResponse = '';
		this.sendTags = [];
		this.plainTextOnly = false;
		this.encryptionMode = 'standard';
		this.smimeSign = false;
		this.provisionalDraftId = null;
		this.editingDraftId = null;
		this.sharedDraftSession = null;
		this.sharedDraftReadOnly = false;
		this.sharedDraftConflict = false;
		this.sharedAccountId = null;
		this.sentCopy = new ComposeSentCopy(null, this.mailboxSignal);
		this.draftSaveError = false;
		this.#unresolvedGroups.clear();
		this.#clearSuggestions();
		this.batchDone = 0;
		this.batchTotal = 0;
	}

	#clearSuggestions() {
		this.#recipientEdit = null;
		this.#mailtipsSeq++;
		this.mailtipsWarnings = [];
		this.#dlpSeq++;
		this.dlpTip = { violated: false };
		if (this.#galTimer) {
			clearTimeout(this.#galTimer);
			this.#galTimer = null;
		}
		this.galError = false;
		this.personalError = false;
		this.galShow = false;
		this.galQuery = '';
		this.galActive = -1;
		this.galResults = [];
		this.personalResults = [];
		this.cacheSuggestions = [];
		this.groupSuggestions = [];
		this.galValidated = false;
		this.#galSeq += 1;
		this.#pendingGroups.clear();
		this.#validatedDirectoryEmails.clear();
		this.#observedOrgDomains.clear();
		this.#recipientSources.clear();
		this.#recipientMeta.clear();
	}

	/** Starts one guarded async draft hydration. The fingerprint covers edits
	 * whose background loaders never legitimately change them. From is excluded
	 * because mailbox/account discovery may initialize it; the view explicitly
	 * invalidates hydration for a user-driven From selection instead. */
	beginHydration(): ComposeHydrationTicket {
		this.#hydrationGeneration += 1;
		return {
			generation: this.#hydrationGeneration,
			fingerprint: this.#hydrationFingerprint()
		};
	}

	/** Explicit user intent that cannot be inferred from the field fingerprint.
	 * From is initialized/corrected by background mailbox/account discovery, so
	 * only the view's user-driven From selector may invalidate hydration. */
	invalidateHydration(): void {
		this.#hydrationGeneration += 1;
	}

	canApplyHydration(ticket: ComposeHydrationTicket): boolean {
		return ticket.generation === this.#hydrationGeneration && ticket.fingerprint === this.#hydrationFingerprint();
	}

	/** Atomically validates and applies the synchronous store portion of a draft
	 * hydration, then returns a new ticket for any delayed view-side work (for
	 * example the editor write after tick()). */
	applyHydration(ticket: ComposeHydrationTicket, apply: () => void): ComposeHydrationTicket | null {
		if (!this.canApplyHydration(ticket)) return null;
		apply();
		return {
			generation: this.#hydrationGeneration,
			fingerprint: this.#hydrationFingerprint()
		};
	}

	#hydrationFingerprint(): string {
		return JSON.stringify([
			this.#editRevision,
			this.to,
			this.cc,
			this.bcc,
			this.replyTo,
			this.inReplyTo,
			this.replyAccountId,
			this.subject,
			this.bodyHtml,
			this.bodyText,
			this.priority,
			this.sensitivity,
			this.encryptionMode,
			this.scheduledAt,
			this.readReceipt,
			this.useVoting,
			this.voteOptions,
			this.voteResponse
		]);
	}

	// ponytail: revokes eagerly on remove/cancel rather than only at teardown() —
	// a long single-page compose session (paste+remove many images) would
	// otherwise leak object URLs for its whole lifetime. Ceiling: if the SAME
	// node were ever duplicated within the body (copy-paste of an in-flight
	// image, sharing one previewUrl across two <img> tags — not a flow this UI
	// offers today), the surviving copy would break; revisit if that lands.
	#revokeInlinePreview(a: ComposeAttachment | undefined) {
		if (a?.inline && a.previewUrl) {
			try {
				URL.revokeObjectURL(a.previewUrl);
			} catch {
				/* already revoked / unsupported */
			}
		}
	}

	// ── Draft autosave (slice 2a) ─────────────────────────────────────────────
	// Debounced by the component (handleUpdate schedules this). Takes the editor
	// handle (to read the current body) + userEmail (the from-fallback, a component
	// $derived off the auth store) as params, so the store stays decoupled from the
	// editor ref and the auth store. Banners are just state the view reads.
	async saveDraft(
		editor: EditorHandle | null,
		userEmail = '',
		allowed: Current = () => true,
		trackDraft?: (id: string) => void,
		actor?: number,
	): Promise<DraftOutcome> {
		// Ordinary saved drafts cannot round-trip the encryption request.
		if (this.sensitivityRefusal || this.encryptionMode !== 'standard' || this.uploading || this.failedUploads.length) return 'skipped';
		// The reopen path restores bodyText. A recipient or subject cannot
		// make a body consisting only of non-text content recoverable.
		if (!this.getBodyText(editor).trim()) {
			if (!this.subject && !this.to) return 'skipped';
			if (/<(?:img|table|hr)\b/i.test(this.getBodyHTML(editor))) return 'skipped';
		}
		if (this.provisionalDraftId || this.expandingGroup || this.#closed || this.#activeWrite || this.pendingDelivery || this.draftSaving ||
			(this.sharedAccountId && this.editingDraftId && this.sharedDraftSession?.messageId !== this.editingDraftId) ||
			this.sharedDraftReadOnly || !allowed()) return 'skipped';
		const { current, ownsDraft, account, ticket, draft, shared, setDraft, replace, personalAccountId, verifySession } =
			this.#captureWrite(allowed);
		this.draftSaving = true;
		this.draftSaved = false;
		if (this.#draftSavedTimer) clearTimeout(this.#draftSavedTimer);
		try {
			const unavailable = () => offline.effectiveOffline ||
				((this.replyAccountId !== null || shared !== null) && !mailWriteOnline());
			if (unavailable()) throw new MailWriteIssue('unavailable');
			verifySession(await loadSession(personalAccountId ? { fresh: true, stillCurrent: current } : undefined));
			// A group pick can start during discovery without changing the address text.
			if (this.expandingGroup) return 'skipped';
			if (unavailable() || !this.getDraftsId()) throw new MailWriteIssue('unavailable');
			const msg = this.buildMsg(editor, userEmail);
			if (account && shared) {
				const id = await replace(msg);
				trackDraft?.(id);
			} else {
				// Never queue a destroy-before-create replacement. Only a proven
				// replacement may trigger separate cleanup of the captured old ID.
				const result = await emailSet({ 'draft-1': msg }, null, null, account, {
					onlineOnly: true, current, ...(personalAccountId ? { personalAccountId } : {}),
				});
				if (result.kind === 'unknown') throw new MailWriteIssue('unknown');
				if (result.kind !== 'online') throw new MailWriteIssue('unavailable');
				checkWriteAccount(result.response, account, personalAccountId);
				const id = createdItem(result.response, 'draft-1', 'Failed to save draft').id;
				if (id === draft) throw new MailWriteIssue('unknown');
				requireCurrent(account && this.sharedDraftsEnabled ? ownsDraft : current);
				trackDraft?.(id);
				let session: MailDraftSession | null = null;
				if (account && this.sharedDraftsEnabled) {
					const [created] = await emailGet([id], ['id', 'receivedAt'], undefined, account);
					requireCurrent(ownsDraft);
					if (!created?.receivedAt || created.id !== id) throw new MailWriteIssue('unknown');
					session = await this.openSharedDraft(id, created.receivedAt, this.fromEmail, ownsDraft, actor);
				}
				setDraft(id, session);
				if (draft && draft !== id) await this.#cleanup(draft, account, current, 1, personalAccountId);
			}
			if (!current()) return 'skipped';
			this.draftSaveError = false;
			this.sharedDraftConflict = false;
			this.draftSaved = true;
			this.#draftSavedTimer = setTimeout(() => { if (current()) this.draftSaved = false; }, 2000);
			return 'saved';
		} catch (error) {
			// Settle the original ticket even if this revision can no longer
			// update the editor or its banners.
			const outcome = error instanceof MailWriteIssue && error.reason === 'unknown' ? 'unknown' : 'failed';
			if (!current()) return outcome;
			if (outcome === 'unknown') this.pendingDelivery = 'unknown';
			// A failure persists until a confirmed save, reset, or teardown.
			this.draftSaveError = true;
			return outcome;
		} finally {
			if (this.#activeWrite === ticket) {
				this.#activeWrite = null;
				this.draftSaving = false;
			}
		}
	}

	// Clear the autocomplete/mailtips debounce timers — the component's onDestroy
	// calls this so they never fire after unmount.
	teardown() {
		this.#pendingGroups.clear();
		this.#unresolvedGroups.clear();
		this.#closed = true;
		this.#login.removeEventListener('abort', this.#retire);
		this.#mailbox.abort();
		this.#dlpSeq++;
		this.invalidateHydration();
		if (this.#draftSavedTimer) clearTimeout(this.#draftSavedTimer);
		this.draftSaveError = false;
		for (const a of [...this.attachments]) {
			if (a.uploadId) this.cancelUpload(a.uploadId);
			else this.#revokeInlinePreview(a);
		}
		if (this.#galTimer) {
			clearTimeout(this.#galTimer);
			this.#galTimer = null;
		}
		if (this.#mailtipsTimer) {
			clearTimeout(this.#mailtipsTimer);
			this.#mailtipsTimer = null;
		}
		if (this.#dlpTimer) {
			clearTimeout(this.#dlpTimer);
			this.#dlpTimer = null;
		}
	}
}
