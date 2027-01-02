<svelte:options runes={true} />

<script lang="ts">
	import { onDestroy, tick } from 'svelte';
	import type { Editor } from '@tiptap/core';
	import RichTextEditor from './RichTextEditor.svelte';
	import RichTextEditorToolbar from './RichTextEditorToolbar.svelte';
	import { composeStore, recoveryDraftFor } from '$lib/stores/compose';
	import { replyRecipients } from '$lib/stores/inboxModel';
	import { captureMailLogin, mailLoginSignal, personalPrimary } from '$lib/offline/personalSession';
	import { isPositiveBigIntId } from '$lib/jmap/calendarAvailability';
	import { beginSend, MailWriteIssue, sendState, type Current, type DraftOutcome, type ReplyOutcome } from '$lib/stores/mailWrite';
	import type { ComposeLiveSnapshot, ComposeOpts, ComposeSession } from '$lib/stores/compose';
	import { user } from '$lib/stores/auth';
	import { typedFetch } from '$lib/http';
	import { createEdgeClient } from '$lib/edge/client';
	import { isJmapMethodError, loadSession, mailboxGet, emailGet, FULL_EMAIL_PROPS, emailSubmissionCancel, assistComplete, getDelegatedAccounts } from '$lib/jmap/client';
	import type { DelegatedAccount } from '$lib/jmap/client';
	import { emailTemplateList } from '$lib/jmap/emailTemplates';
	import type { EmailTemplate } from '$lib/types/jmap';
	import OrganizationTemplatePicker from './mail/OrganizationTemplatePicker.svelte';
	import { organizationTemplates } from '$lib/stores/organizationTemplates';
	import type { OrganizationTemplate } from '$lib/mail/organizationTemplates';
	import { sanitizeHTML, escapeHTML } from '$lib/sanitize';
	import { stripBlobUrlsFromHtml } from '$lib/stores/draftRecovery';
	import { validate, required, maxLength } from '$lib/validation';
	import { formatBytes } from '$lib/utils/display';
	import { loadGroups } from '$lib/stores/contactGroups';
	import { mentionsAttachment } from '$lib/utils/attachmentReminder';
	import SensitivityPicker from './mail/SensitivityPicker.svelte';
	import { isCiphertext, ProtectionError, type Certificate, type EncryptionMode } from '$lib/mail/protectedMail';
	import { composeSensitivity } from '$lib/mail/sensitivity';
	import type { Email, EmailAddress } from '$lib/types/jmap';
	import { t, formatDate, formatDateTime } from '$lib/i18n';
	import Icon from './Icon.svelte';
	import IconButton from './ui/IconButton.svelte';
	import Button from './ui/Button.svelte';
	import Switch from './ui/Switch.svelte';
	import Select from './ui/Select.svelte';
	import Tag from './ui/Tag.svelte';
	import Spinner from './ui/Spinner.svelte';
	import Progress from './ui/Progress.svelte';
	import { showToast, type TagColor } from '$lib/components/ui';
	import Dialog from './ui/Dialog.svelte';
	import { hasActiveEscapeLayer } from '$lib/actions/focusTrap';
	import Input from './ui/Input.svelte';
	import { effectiveCaps } from '$lib/stores/session';
	import { isFuture } from './ui/datetime';
	import DateTimePicker from './ui/DateTimePicker.svelte';
	import { userTags } from '$lib/stores/tagHelpers';
	import { locale } from '$lib/i18n';
	import { ComposeStore, draftRecipients, ignoreComposeShortcut, INLINE_IMAGE_TYPES, MAX_ATTACH_BYTES, SubmissionMarkerError, type ComposeAttachment, type RecipientSource, type RecipientVisibility } from '$lib/stores/composeStore.svelte';
	import { emailDomain } from '$lib/utils/contactRanking';
	import { mailIdentity, type MailIdentityKind } from '$lib/mail/identity';
	import { mailDraftLease } from '$lib/mail/mailDraft';
	import { SentCopyUnavailable, type SentCopy } from '$lib/mail/sentCopy.svelte';
	import SentCopyPicker from './mail/SentCopyPicker.svelte';
	import { directorySearch, setDirectoryAccountId, type DirectoryMember } from '$lib/stores/directory';

	// Multi-compose (QoL #18): each open compose window is a ComposeSession in the
	// composeStore, and each session mounts its OWN ComposeScreen (keyed by id in
	// +layout) — so every window keeps its own live ComposeStore + editor. When
	// minimized the panel is CSS-hidden (display:none), NEVER unmounted, so in-flight
	// uploads and unsaved edits survive. `session` is the window this instance drives;
	// it falls back to the sole/first session when rendered standalone (unit tests,
	// single-compose).
	let { session: sessionProp }: { session?: ComposeSession } = $props();
	let session = $derived(sessionProp ?? $composeStore.sessions[0] ?? null);
	// Per-window id prefix so the field ids (cmp-to/cmp-from/…) stay UNIQUE across
	// concurrently-mounted compose windows — a bare `cmp-to` would collide and make
	// getElementById()/label-for target the wrong (possibly hidden) window's field.
	let uid = $derived(`cmp-${session?.id ?? 'x'}`);

	// Draft-content state (from/to/cc/bcc/replyTo/subject/body/categories/attachments/
	// signatures/schedule/priority/sensitivity/vote/S-MIME/plainText/sendTags + mailboxes)
	// lives in ComposeStore — a per-mount runes instance. Everything else on this
	// component (send/draft/GAL/mailtips/upload/UI-toggle logic + all $effects) stays
	// here; later A6 slices continue the extraction.
	const compose = new ComposeStore();
	compose.sharedDraftsEnabled = true;

	// -- Core fields --
	let sending = $state(false);
	const mountedLogin = captureMailLogin();
	let closed = false;
	let revision = 0;
	// Revision pair of our own programmatic reply-quote write. #947 routes that
	// write through programmaticSetEditorContent(), so handleUpdate normally
	// leaves the revision unchanged; the pair is kept so that if an editor
	// update is still reported for the call, only the signature fence may
	// cross this exact own insertion and never a real user edit.
	let replyQuoteRevision: { before: number; after: number } | null = null;
	let closeTimer: ReturnType<typeof setTimeout> | null = null;
	let cancelTicket = $state.raw<{
		id: string; account: string | null; cancelAccountId: string; from: string; parent: string;
		replyAccountId: string | null; deadline: number;
		mode: ComposeOpts['delegateMode']; encryptionMode: EncryptionMode; current: Current;
	} | null>(null);
	// Keep the window identity stable through edits. Server IDs are scoped to
	// their mailbox and can be opened independently in another compose window.
	const draftKey = (account: string | null, id: string) => JSON.stringify(['compose-draft', account, id]);
	let editorKey = $derived(JSON.stringify(['compose-editor', session?.id]));
	let initialDraftKey = $state<string | null>(null);
	let recoveryDraft: ComposeLiveSnapshot['recoveryDraft'];
	let draftKeys = $derived.by(() => {
		const keys = initialDraftKey ? [initialDraftKey] : [];
		for (const id of [compose.editingDraftId, compose.sharedDraftSession?.messageId, compose.pendingStageId]) {
			if (id) keys.push(draftKey(compose.sharedAccountId, id));
		}
		return keys;
	});
	let writeState = $derived.by(() => {
		for (const key of [editorKey, ...draftKeys]) {
			const state = sendState(key);
			if (state) return state;
		}
		return compose.pendingDelivery;
	});
	let filing = $state<SentCopy | null>(null);
	let sentCopyPicker = $state<SentCopyPicker>();
	// Cancelling a submit-only send deletes its temporary server row. Keep
	// the original editor (including attachment previews) until Undo settles.
	let pendingInline = $state(false);
	let unknownDraftWrite = false;
	let cancellingInline = $state(false);
	let acquiringLease = $state(false);
	let handingOff = $state(false);
	let originalReceivedAt = $state('');
	const directFiling = $derived(compose.sentCopy.custom || compose.sendTags.length > 0);
	// Repeated 401s can occur before discovery. Keep the original scope until confirmed.
	let pendingReply = $state.raw<{ id: string; account: string; quoteAt?: number } | null>(null);
	let checkingReply = $state(false);
	const writeBlocked = $derived(!!compose.provisionalDraftId || !!pendingReply || acquiringLease || handingOff ||
		sending || compose.draftSaving || !!writeState || !!filing || pendingInline);
	const sensitivityBlocked = $derived(!!compose.sensitivityRefusal);
	const encryptionRequested = $derived(compose.encryptionMode !== 'standard');
	const encryptionError = $derived(compose.encryptionError);
	let error = $state('');
	let formErrors = $state<Record<string, string>>({});
	let sent = $state(false);
	let undoSendEmailId = $state<string | null>(null);
	let undoCountdown = $state(30);
	let undoInterval = $state<ReturnType<typeof setInterval> | null>(null);
	let draftTimer = $state<ReturnType<typeof setTimeout> | null>(null);
	let confirmedRevision = $state(0);
	let pristineRevision = $state(0);
	let recoveredUnacknowledged = $state(false);
	let localSaveError = $state(false);
	let programmaticEditorWrite = false;
	let exitPromptOpen = $state(false);
	let exitSaveBusy = $state(false);
	let exitSaveOutcome = $state<'idle' | 'failed' | 'unknown' | 'blocked'>('idle');
	let exitCloseIntent = 0;
	let exitKeepEditingWrap = $state<HTMLSpanElement | null>(null);


	let mailboxError = $state('');
	let replyContextFailed = $state(false);
	let draftLoadError = $state('');
	let showDraftHandoff = $state(false);
	let draftHandoffQuery = $state('');
	let draftHandoffResults = $state<DirectoryMember[]>([]);
	let draftHandoffTarget = $state<DirectoryMember | null>(null);
	let draftHandoffBusy = $state(false);
	let draftHandoffError = $state('');

	let editorRef = $state<RichTextEditor | null>(null);
	let tipTapEditor = $state<Editor | null>(null);

	let handoffQueryRevision = 0;
	async function searchDraftHandoff() {
		const ticket = ++handoffQueryRevision;
		const signal = compose.mailboxSignal;
		const current = () => !signal.aborted && mountedLogin() && ticket === handoffQueryRevision;
		draftHandoffResults = [];
		draftHandoffTarget = null;
		if (draftHandoffQuery.trim().length < 2) { draftHandoffBusy = false; return; }
		draftHandoffBusy = true; draftHandoffError = '';
		try {
			setDirectoryAccountId('-1');
			const matches = await directorySearch(draftHandoffQuery.trim(), 8);
			if (current()) draftHandoffResults = matches;
		} catch { if (current()) draftHandoffError = t('compose.sharedDraftHandoffSearchError'); }
		finally { if (current()) draftHandoffBusy = false; }
	}

	async function handoffSharedDraft() {
		const lease = compose.sharedDraftSession;
		const target = draftHandoffTarget;
		if (!compose.sharedAccountId || !lease || !target || draftHandoffBusy || writeBlocked || compose.sharedDraftReadOnly) return;
		handingOff = true; draftHandoffError = '';
		const current = captureOwner();
		try {
			const next = await mailDraftLease({ accountId: compose.sharedAccountId,
				session: lease, action: 'handoff', targetUserId: target.id,
				reason: 'Explicit compose handoff' });
			if (!current() || compose.sharedDraftSession !== lease) return;
			compose.sharedDraftSession = { ...lease, ...next };
			compose.sharedDraftReadOnly = true;
			showDraftHandoff = false;
			showToast(t('compose.sharedDraftHandoffDone', { name: target.displayName || target.email }), { variant: 'success' });
		} catch { if (current()) draftHandoffError = t('compose.sharedDraftHandoffError'); }
		finally { if (current()) handingOff = false; }
	}

	// A minimized editor still owns its draft. A replacement extends expiry
	// itself, so let it settle before scheduling another renewal.
	$effect(() => {
		const lease = compose.sharedDraftSession;
		if (!lease || compose.sharedDraftReadOnly || writeBlocked) return;
		const current = captureOwner();
		const delay = Math.max(0, Date.parse(lease.leaseExpiresAt) - Date.now() - 60_000);
		const timer = setTimeout(() => {
			if (current() && compose.sharedDraftSession === lease) {
				void compose.renewSharedDraft(() => !writeBlocked && current());
			}
		}, Math.min(delay, 60_000));
		return () => clearTimeout(timer);
	});

	async function acquireLease() {
		const previous = compose.sharedDraftSession;
		const message = previous?.messageId ?? compose.provisionalDraftId;
		const received = previous?.receivedAt ?? originalReceivedAt;
		const authorized = draftOnlyMailbox ? compose.fromEmail === draftOnlyMailbox.name :
			activeSender?.account === compose.sharedAccountId && activeSender?.email === compose.fromEmail;
		if (!message || !received || acquiringLease || !authorized ||
			!sharedAccount?.grants.includes('full_access') || sharedAccount.isReadOnly !== false) return;
		const current = captureOwner();
		acquiringLease = true;
		try {
			const lease = await compose.openSharedDraft(message, received, compose.fromEmail, current, $user?.userId);
			if (!current() || compose.sharedDraftSession !== previous ||
				(!previous && compose.provisionalDraftId !== message)) return;
			compose.sharedDraftSession = lease;
			compose.editingDraftId = message;
			compose.provisionalDraftId = null;
			compose.sharedDraftReadOnly = compose.sharedDraftConflict = false;
			if (isDirty()) scheduleDraftSave();
		} catch {
			if (current() && compose.sharedDraftSession === previous) {
				compose.sharedDraftReadOnly = compose.sharedDraftConflict = true;
			}
		} finally {
			if (current()) acquiringLease = false;
		}
	}

	let userEmail = $derived($user?.email ?? '');
	let aliases = $state<EmailAddress[]>([]);

	// Only discovery binds a delegated sender to a mailbox and its grants.
	// Both modes can coexist and produce distinct recipient headers.
	let sharedAccounts = $state<DelegatedAccount[]>([]);
	const sharedAccount = $derived(sharedAccounts.find(a => a.id === compose.sharedAccountId));
	const submitOnly = $derived(compose.sharedAccountId !== null && !compose.sharedDraftSession &&
		!sharedAccount?.grants.includes('full_access'));
	// EX13-05: the draft can belong to this mailbox without a delegated sender.
	const draftOnlyMailbox = $derived(sharedAccount?.grants.includes('full_access') &&
		!sharedAccount.grants.includes('send_as') && !sharedAccount.grants.includes('send_on_behalf') ? sharedAccount : null);
	let sendAsShared = $derived(
		sharedAccounts.filter(a => a.grants.includes('send_as')),
	);
	let onBehalfShared = $derived(
		sharedAccounts.filter(a => a.grants.includes('send_on_behalf')),
	);
	// Only a current sender option can supply the mailbox and From address.
	// A personal sender and an on-behalf sender have distinct values even
	// when both use the same address.
	type SenderOption = {
		kind: MailIdentityKind;
		displayAddress?: string;
		value: string;
		account: string | null;
		email: string;
		label: string;
		caption?: string;
	};
	const nonempty = (value: string) => typeof value === 'string' && value.trim().length > 0;
	let fromSelectValue = $state('own');
	const sendingLocked = $derived(sending && (submitOnly || directFiling || !!compose.sharedDraftSession));
	const closeBlocked = $derived(cancellingInline || sendingLocked);
	const discardBlocked = $derived(exitSaveBusy || compose.draftSaving || sending || pendingInline || cancellingInline || writeState === 'queued');
	let senderSelection = $state<'default' | 'restore' | 'reselect'>('default');
	let recoveredMode = $state<ComposeOpts['delegateMode']>();
	const draftBlocked = $derived(sensitivityBlocked || encryptionRequested || submitOnly ||
		(!fromSelectValue && (!draftOnlyMailbox || !!recoveredMode)));
	const delegateMode = (kind: MailIdentityKind) => kind === 'behalf' ? 'send_on_behalf' : 'send_as';
	let senderOptions = $derived.by(() => {
		const options: SenderOption[] = [];
		if (nonempty(userEmail)) options.push({ kind: 'primary', value: 'own', account: null, email: userEmail, label: userEmail });
		for (const { email } of aliases) {
			if (nonempty(email)) options.push({ kind: 'alias', value: 'a:' + email, account: null, email, label: email });
		}
		for (const { id, name, sendAsAliases } of sendAsShared) {
			options.push({
				kind: 'shared', value: `s:${id}:as`, account: id, email: name, label: name,
				caption: t('compose.sendingAsShared', { name }),
			});
			for (const email of sendAsAliases) {
				if (nonempty(email)) options.push({
					kind: 'alias', value: `s:${id}:alias:${encodeURIComponent(email)}`, account: id, email, label: email,
					caption: t('compose.sendingAsShared', { name: email }),
				});
			}
		}
		for (const { id, name } of onBehalfShared) {
			if (nonempty(userEmail)) options.push({
				kind: 'behalf', value: `s:${id}:onbehalf`, account: id, email: userEmail, displayAddress: name,
				label: t('compose.on_behalf_of', { name }), caption: t('compose.sendingOnBehalf', { name }),
			});
		}
		// A repeated grant or alias must not create a duplicate option key.
		return options.filter((option, index) => options.findIndex(other => other.value === option.value) === index)
			.map(option => ({
				...option,
				identity: mailIdentity(option.kind, option.account ?? compose.primaryId, option.displayAddress ?? option.email, option.value)
			}));
	});
	const activeSender = $derived(senderOptions.find(option => option.value === fromSelectValue));

	// MailDraft/replace pins the final sender from the first save.
	const awaitingSender = $derived(!!compose.provisionalDraftId && !!originalReceivedAt && !fromSelectValue && !draftOnlyMailbox);
	const sharedSenderLocked = $derived(!!compose.sharedAccountId && !awaitingSender &&
		((!!compose.editingDraftId && !!fromSelectValue) || writeBlocked));

	function canSelectSender(sender: SenderOption) {
		if (sharedSenderLocked) return false;
		// A rejected leased draft can only be reauthorized for its pinned identity.
		if (compose.sharedDraftSession) {
			return senderSelection === 'reselect' && sender.account === compose.sharedAccountId &&
				sender.email === compose.fromEmail && delegateMode(sender.kind) === recoveredMode;
		}
		return sender.account === compose.sharedAccountId || (!compose.provisionalDraftId && !compose.editingDraftId && !writeBlocked);
	}

	function handleFromSelectChange(select: HTMLSelectElement) {
		const sender = senderOptions.find(option => option.value === select.value);
		// A sender alias may change within a mailbox. Never transfer a draft
		// ID, lease or outstanding operation to another mailbox via From.
		if (!sender || !canSelectSender(sender)) {
			select.value = fromSelectValue;
			return;
		}
		senderSelection = 'default';
		recoveredMode = undefined;
		fromSelectValue = sender.value;
		// An explicit sender change also retires the prior Undo and delayed
		// close, even when the user immediately switches back to the same From.
		edited();
		compose.invalidateHydration();
		compose.fromEmail = sender.email;
		if (compose.sharedAccountId !== sender.account) {
			compose.switchSenderMailbox(sender.account);
			void loadMailboxes(true);
		}
		if (compose.provisionalDraftId && compose.sharedAccountId) void acquireLease();
		else pickSignatureForAlias(compose.fromEmail);
	}

	let showCc = $state(false);
	let showBcc = $state(false);

	async function revealRecipient(field: 'cc' | 'bcc') {
		if (field === 'cc') showCc = true;
		else showBcc = true;
		await tick();
		if (closed || !session || session.minimized || exitPromptOpen || hasActiveEscapeLayer()) return;
		document.getElementById(`${uid}-${field}`)?.focus();
	}

	let recipientConfirmation = $derived(compose.confirmationSnapshot());
	let hasAnyRecipient = $derived(
		recipientConfirmation.to.length > 0 ||
		recipientConfirmation.cc.length > 0 ||
		recipientConfirmation.bcc.length > 0
	);

	$effect(() => {
		const domains: string[] = [];
		for (const addr of [userEmail, ...aliases.map((a) => a.email)]) {
			const d = emailDomain(addr);
			if (d) domains.push(d);
		}
		compose.localDomains = domains;
	});

	function recipientSourceLabel(source: RecipientSource): string {
		switch (source) {
			case 'local': return t('compose.recipient_source.local');
			case 'directory': return t('compose.recipient_source.directory');
			case 'group': return t('compose.recipient_source.group');
			case 'external': return t('compose.recipient_source.external');
		}
	}

	function recipientVisibilityLabel(visibility: RecipientVisibility): string {
		switch (visibility) {
			case 'local': return t('compose.recipient_visibility.local');
			case 'org': return t('compose.recipient_visibility.org');
			case 'members': return t('compose.recipient_visibility.members');
		}
	}

	function recipientBadgeText(source: RecipientSource, visibility: RecipientVisibility): string {
		if (source === 'external') return recipientSourceLabel(source);
		return `${recipientSourceLabel(source)} · ${recipientVisibilityLabel(visibility)}`;
	}

	// The attachment cap + upload state (compose.uploading/compose.uploadErrors) + handleFiles live
	// in ComposeStore now; MAX_ATTACH_BYTES is imported for the over-cap indicator.
	let dragActive = $state(false); // dashed scrim over the compose main while a file is dragged over it
	const hasDefaultCert = $derived(compose.certificates.some(c => c?.isDefault));
	let showSignatureMenu = $state(false);
	let showTemplateMenu = $state(false);
	let showOrganizationTemplates = $state(false);
	let templates = $state<EmailTemplate[]>([]);
	let attachmentWarningShown = $state(false);

	// -- Focus management (a11y: focus trap + return on close) --
	let composeRootEl = $state<HTMLDivElement | null>(null);
	let previousFocus: HTMLElement | null = null;
	let wasOpen = false;

	// -- Options sidebar state --
	let showMore = $state(false);
	let scheduleMode = $state<'now' | 'mon8' | 'fri17' | 'custom'>('now');
	const scheduledLabels = $derived(scheduleMode !== 'now' && compose.sendTags.length > 0);
	const unsupportedReply = $derived(sharedAccount && submitOnly && !!compose.inReplyTo);

	// -- Assist state --
	let assistBusy = $state(false);
	let assistHint = $state('');

	// -- OOO advisory (QoL #7) -- split the mailtips stream into the consolidated
	// out-of-office banner and the rest (inline badges). oooDismissed is per compose
	// session: once dismissed it STAYS dismissed for this window, so the mailtips
	// refetch on refocus never re-nags.
	let oooExpanded = $state(false);
	let oooDismissed = $state(false);
	let oooWarnings = $derived(
		compose.mailtipsWarnings.filter((w) => w.type === 'ooo') as Array<{ recipient: string; until: string | null }>
	);
	let externalLabelsEnabled = $derived($effectiveCaps.externalLabels);
	let otherWarnings = $derived(
		compose.mailtipsWarnings.filter(
			(w) => w.type !== 'ooo' && (w.type !== 'external_recipient' || externalLabelsEnabled),
		),
	);

	// -- DLP compose-time policy tip (dry-run of send-time DLP) -- dismissible
	// per policy hit: dismissing a warn tip suppresses THIS policyId only — a
	// NEW policy hit (different policyId) re-surfaces. Block is never
	// dismissible (it's a hard send-gate, not an advisory).
	let dlpDismissed = $state(false);
	let lastDlpPolicyId: number | undefined;
	$effect(() => {
		// Compare the PRIMITIVE id, not just re-run on every response: dlpTip is
		// replaced wholesale on each fetch (new object identity every time), so
		// gating on identity alone would re-surface a dismissed SAME-policy tip
		// on the very next debounce tick.
		const pid = compose.dlpTip.policyId;
		if (pid !== lastDlpPolicyId) {
			dlpDismissed = false;
			lastDlpPolicyId = pid;
		}
	});
	// quarantine/notify_admin still deliver (with a consequence) — only 'block'
	// refuses Send, so both render at the warn tier.
	let dlpTier = $derived(compose.dlpTip.action === 'block' ? 'block' : 'warn');
	let dlpShown = $derived(compose.dlpTip.violated && !(dlpDismissed && dlpTier !== 'block'));

	// `until` is a bare YYYY-MM-DD date from the reducer; anchor it at local midday so
	// a timezone offset never shifts it a day, then render it in the active locale.
	function formatOooDate(until: string): string {
		const d = new Date(`${until}T12:00:00`);
		return isNaN(d.getTime()) ? until : formatDate(d, 'medium');
	}

	// -- Undo window from user preference --
	let onSendUndoWindowSeconds = $state(30);

	function loadUndoWindowPref() {
		try {
			if (typeof localStorage !== 'undefined') {
				const v = localStorage.getItem('sj-undo-window');
				if (v) { const n = parseInt(v, 10); if (n >= 5 && n <= 300) onSendUndoWindowSeconds = n; }
			}
		} catch { /* ignore */ }
	}

	let scheduledAtDate = $derived(Number.isFinite(Date.parse(compose.scheduledAt))
		? new Date(compose.scheduledAt) : undefined);

	function setScheduledAt(d: Date) {
		// Both staging and submission parse this string again. Keep the UTC designator.
		compose.scheduledAt = d.toISOString();
	}

	function restoreSchedule(value?: string) {
		compose.scheduledAt = value ?? '';
		scheduleMode = value ? 'custom' : 'now';
	}

	let scheduleOptions = $derived([
		{ value: 'now', label: t('compose.sendNow') },
		{ value: 'mon8', label: t('compose.mon8') },
		{ value: 'fri17', label: t('compose.fri17') },
		{ value: 'custom', label: t('compose.custom') },
	]);

	// One-time initialization from this session's opts. Under the sessions model a
	// ComposeScreen is mounted once per window (opts are fixed at open()), so this
	// runs exactly once — not on every store change as the old open-gated effect did.
	let personalSendersReady: Promise<void> | undefined;
	let initialized = false;
	$effect(() => {
		if (initialized || !session || !mountedLogin()) return;
		initialized = true;
		const opts = session.opts;
		// Pin the workspace immediately. Only discovery can select a shared sender.
		const sharedId = opts.accountId ?? null;
		compose.sharedAccountId = sharedId;
		senderSelection = opts.from && (opts.isRecoveredSnapshot || (sharedId && opts.restored)) ? 'restore' : 'default';
		recoveredMode = senderSelection === 'restore' ? opts.delegateMode : undefined;
		fromSelectValue = sharedId ? '' : 'own';
		compose.fromEmail = opts.from || (sharedId ? '' : userEmail || '');
		compose.to = opts.to ?? '';
		compose.cc = opts.cc ?? '';
		compose.bcc = opts.bcc ?? '';
		showCc = Boolean(compose.cc);
		showBcc = Boolean(compose.bcc);
		compose.replyTo = opts.replyToAddr ?? '';
		if (opts.isRecoveredSnapshot) {
			if (isPositiveBigIntId(opts.replyTo) && opts.replyTo !== opts.draftId && isPositiveBigIntId(opts.replyAccountId) &&
				(!sharedId || sharedId === opts.replyAccountId)) {
				pendingReply = { id: opts.replyTo, account: opts.replyAccountId };
			}
		} else if (!sharedId && !opts.draftId && opts.replyTo && isPositiveBigIntId(opts.replyAccountId)) {
			pendingReply = { id: opts.replyTo, account: opts.replyAccountId };
		} else {
			compose.inReplyTo = opts.replyTo ?? '';
			if (opts.restored && opts.replyTo && !sharedId) compose.replyAccountId = opts.replyAccountId ?? null;
		}
		compose.subject = opts.subject ?? '';
		compose.priority = opts.priority ?? 'normal';
		compose.sensitivity = opts.sensitivity ?? 'normal';
		compose.encryptionMode = opts.encryptionMode ?? 'standard';
		compose.categories = opts.categories ?? [];
		compose.attachments = opts.attachments ?? [];
		// Older snapshots stored UTC minutes with the trailing Z stripped.
		const schedule = opts.scheduledAt;
		restoreSchedule(opts.isRecoveredSnapshot && schedule && /^\d{4}-\d\d-\d\dT\d\d:\d\d$/.test(schedule)
			? schedule + 'Z' : schedule);
		compose.readReceipt = opts.readReceipt ?? false;
		compose.useVoting = (opts.voteOptions?.length ?? 0) > 0;
		compose.voteOptions = opts.voteOptions?.length ? opts.voteOptions : [''];
		compose.voteResponse = opts.voteResponse ?? '';
		error = '';
		mailboxError = '';
		replyContextFailed = false;
		draftLoadError = '';
		compose.draftSaveError = false;
		localSaveError = false;
		exitPromptOpen = false;
		exitSaveBusy = false;
		exitSaveOutcome = 'idle';
		recoveredUnacknowledged = Boolean(opts.isRecoveredSnapshot);
		pristineRevision = revision;
		confirmedRevision = revision;
		compose.galError = false;
		sent = false;
		// Recovery snapshots lack attachments and a lease revision. Save
		// separately, keeping the original key for pending-write checks only.
		compose.provisionalDraftId = opts.isRecoveredSnapshot ? null : opts.draftId ?? null;
		recoveryDraft = recoveryDraftFor(opts);
		initialDraftKey = opts.draftId ? draftKey(recoveryDraft ? recoveryDraft.accountId : sharedId, opts.draftId) : null;
		showMore = compose.encryptionMode !== 'standard';
		compose.sendTags = [];
		assistBusy = false;
		assistHint = '';
		compose.certificates = [];

		if (opts.isRecoveredSnapshot) {
			const safeBody = sanitizeHTML(stripBlobUrlsFromHtml(opts.body ?? ''));
			compose.bodyHtml = safeBody;
			if (safeBody) {
				tick().then(() => { if (!closed && mountedLogin()) programmaticSetEditorContent(safeBody); });
			}
		} else if (opts.body) {
			// The inbox expands an inline reply with the author's plain text.
			// Forward and template prefills continue to supply HTML.
			const authored = opts.expanded && opts.replyTo;
			const prefill = authored ? '<p>' + escapeHTML(opts.body).replace(/\r\n?|\n/g, '<br>') + '</p>' : opts.body;
			compose.bodyHtml = prefill;
			if (authored) {
				compose.bodyText = opts.body;
				edited();
			}
			const edit = revision;
			tick().then(() => {
				if (closed || !mountedLogin() || edit !== revision) return;
				programmaticSetEditorContent(prefill);
				if (authored) scheduleDraftSave();
			});
		}

		// Record the revision before the first discovery wait, including an inline prefill.
		if (pendingReply && !opts.isRecoveredSnapshot && !opts.omitReplyQuote) {
			pendingReply = { ...pendingReply, quoteAt: revision };
		}
		loadUndoWindowPref();
		personalSendersReady = loadPersonalSenders();
		const discovery = loadMailboxes();
		loadSignatures();
		loadTemplates();
		// No certificate evidence means no encrypted submission.
		typedFetch<{ certs?: Certificate[] }>('/auth/me/smime/certs', {
			signal: mailLoginSignal(), stillCurrent: mountedLogin, loginRedirect: null
		})
			.then((data) => {
				if (closed || !mountedLogin()) return;
				compose.certificates = Array.isArray(data.certs) ? data.certs : [];
			})
			.catch(() => {});
		// Load personal contact groups so "send to group" is searchable in the
		// recipient autocomplete. Non-critical — a failure just omits groups.
		loadGroups().catch(() => {});

		if (opts.isRecoveredSnapshot) {
			showToast(t('compose.draftRestored'));
		} else {
			if (!pendingReply && opts.replyTo && !opts.omitReplyQuote && !opts.draftId) {
				void loadReplyContext(opts.replyTo);
			}
			if (opts.draftId) {
				void loadDraft(opts.draftId, discovery);
			}
		}
	});

	function readSnapshot(): ComposeLiveSnapshot | null {
		if (pendingInline) return null;
		// Navigation needs the mailbox even when recovery must skip the draft.
		// An empty snapshot is discarded by draftRecovery. A submission ticket
		// (including one found via a draft alias) cannot survive a new login.
		if (sending || compose.pendingStageId || writeState === 'sending' || writeState === 'queued' ||
			(writeState === 'unknown' && !unknownDraftWrite)) {
			return {
				accountId: compose.sharedAccountId, editingDraftId: compose.editingDraftId,
				to: '', cc: '', bcc: '', from: '', replyToAddr: '', subject: '', body: '',
				priority: 'normal', sensitivity: 'normal', categories: [], scheduledAt: '',
				readReceipt: false, useVoting: false, voteOptions: [], voteResponse: ''
			};
		}
		const parent = pendingReply?.id ?? compose.inReplyTo;
		const replyAccountId = pendingReply?.account ?? compose.replyAccountId ?? compose.sharedAccountId ?? undefined;
		return {
			to: compose.to,
			cc: compose.cc,
			bcc: compose.bcc,
			from: compose.fromEmail,
			delegateMode: compose.sharedAccountId && activeSender ? delegateMode(activeSender.kind) : recoveredMode,
			accountId: compose.sharedAccountId,
			replyToAddr: compose.replyTo,
			...(parent ? { replyTo: parent, replyAccountId } : {}),
			subject: compose.subject,
			body: editorRef?.getHTML() || compose.bodyHtml,
			priority: compose.priority,
			sensitivity: compose.sensitivity,
			encryptionMode: compose.encryptionMode,
			categories: [...compose.categories],
			scheduledAt: compose.scheduledAt,
			readReceipt: compose.readReceipt,
			useVoting: compose.useVoting,
			voteOptions: [...compose.voteOptions],
			voteResponse: compose.voteResponse,
			editingDraftId: compose.editingDraftId,
			recoveryDraft
		};
	}

	// Register a live state reader for 401 draft recovery snapshotting (covers both
	// maximized and minimized mounted sessions without relying on initial opts).
	$effect(() => {
		const currentSession = session;
		if (!currentSession) return;
		return composeStore.registerSnapshotReader?.(currentSession.id, readSnapshot);
	});

	// Push dock-bar display metadata to this session so the minimized dock can render
	// subject/recipient + the autosave-error badge (design fix, binding). setMeta
	// dedupes (returns the same array when unchanged) so this never loops.
	$effect(() => {
		if (!session) return;
		composeStore.setMeta(session.id, {
			subject: compose.subject,
			recipient: compose.to,
			saveError: compose.draftSaveError || localSaveError
		});
	});
	$effect(() => {
		const currentSession = session;
		if (!currentSession) return;
		return composeStore.registerCloseRequest(currentSession.id, () => requestClose('dock'));
	});

	// Hydration may supply an alias after discovery. Keep explicit choices
	// stable even when another option has the same address.
	$effect(() => {
		const id = compose.sharedAccountId;
		if (!mountedLogin() || closed || senderSelection === 'reselect') return;
		const choices = senderOptions.filter(option => option.account === id);
		const matches = choices.filter(option => option.email.toLowerCase() === compose.fromEmail.toLowerCase() &&
			(!recoveredMode || delegateMode(option.kind) === recoveredMode));
		const sender = senderSelection === 'restore' && matches.length !== 1 ? undefined :
			matches.find(option => option.value === fromSelectValue) ?? matches[0] ?? (id ? choices[0] : undefined);
		if (!sender) {
			if (id || senderSelection === 'restore') fromSelectValue = '';
			if (draftOnlyMailbox && !recoveredMode) compose.fromEmail = draftOnlyMailbox.name;
			return;
		}
		fromSelectValue = sender.value;
		compose.fromEmail = sender.email;
	});

	// Focus management: when this window becomes the maximized one (initial open OR
	// a restore-swap, incl. the auto-minimize path where opening a NEW compose
	// minimizes this one and maximizes the new — the new instance's own effect fires
	// here), capture the trigger and move focus into the To field (binding: "move
	// focus into the new maximized compose"). Focus is RETURNED to the trigger on
	// CLOSE only (onDestroy) — NOT on minimize, so a swap hands focus to the newly
	// maximized window rather than yanking it back.
	$effect(() => {
		const isMax = !!session && !session.minimized;
		if (isMax && !wasOpen) {
			previousFocus = (typeof document !== 'undefined' ? (document.activeElement as HTMLElement) : null);
			tick().then(() => {
				if (exitPromptOpen || hasActiveEscapeLayer()) return;
				if (!session || session.minimized || closed) return;
				document.getElementById(`${uid}-to`)?.focus();
			});
		}
		wasOpen = isMax;
	});

	function nestedLayerOpen(event: KeyboardEvent): boolean {
		if (hasActiveEscapeLayer() || compose.galShow) return true;
		const target = event.target;
		if (!(target instanceof Element)) return false;
		if (target.closest('[role="menu"], [role="listbox"]')) return true;
		const dialog = target.closest('[role="dialog"]');
		return !!dialog && dialog !== composeRootEl;
	}

	function programmaticSetEditorContent(html: string) {
		const target = editorRef;
		if (!target) return;
		programmaticEditorWrite = true;
		try {
			target.setContent(html);
		} finally {
			programmaticEditorWrite = false;
		}
	}

	function draftFingerprint(): string {
		return JSON.stringify([
			compose.sharedAccountId,
			compose.fromEmail,
			compose.to,
			compose.cc,
			compose.bcc,
			compose.replyTo,
			compose.inReplyTo,
			compose.replyAccountId,
			compose.subject,
			editorRef?.getHTML() ?? compose.bodyHtml,
			compose.bodyText,
			compose.priority,
			compose.sensitivity,
			compose.encryptionMode,
			compose.categories,
			compose.attachments.map((a) => [a.name, a.size, a.blobId, a.uploadId, a.status, a.inline]),
			compose.scheduledAt,
			compose.readReceipt,
			compose.useVoting,
			compose.voteOptions,
			compose.voteResponse
		]);
	}

	function isDirty(): boolean {
		if (pendingInline) return false;
		return recoveredUnacknowledged || (revision !== pristineRevision && revision !== confirmedRevision);
	}

	function focusDraftAfterPrompt() {
		tick().then(() => {
			if (closed || !session || session.minimized || exitPromptOpen) return;
			document.getElementById(`${uid}-subject`)?.focus();
		});
	}

	function focusExitKeepEditing() {
		const keepButton = exitKeepEditingWrap?.querySelector<HTMLElement>('button, [role="button"]');
		if (keepButton) {
			keepButton.focus();
			return;
		}
		exitKeepEditingWrap?.closest<HTMLElement>('[role="dialog"]')?.focus();
	}

	function requestClose(source: 'escape' | 'close' | 'dock') {
		const currentSession = session;
		if (!currentSession || closed || !mountedLogin()) return;
		if (closeBlocked) return;
		if (exitPromptOpen) {
			if (source !== 'dock' || !currentSession.minimized) return;
			composeStore.restore(currentSession.id);
			tick().then(() => {
				if (closed || !exitPromptOpen || !session || session.minimized) return;
				focusExitKeepEditing();
			});
			return;
		}
		// A confirmed draft has no local text to discard. Submission state
		// remains attached to the original draft aliases after close.
		if (!isDirty() && !exitSaveBusy && !compose.draftSaving && !compose.uploading &&
			compose.failedUploads.length === 0 && !compose.draftSaveError && !localSaveError) {
			composeStore.close(currentSession.id);
			return;
		}
		if (draftTimer) {
			clearTimeout(draftTimer);
			draftTimer = null;
		}
		if (exitSaveOutcome === 'blocked') exitSaveOutcome = 'idle';
		// A save can finish after Keep editing or Minimize and a second close
		// request. That old completion can update save status, but cannot close
		// an editor on behalf of the newer prompt.
		exitCloseIntent += 1;
		exitPromptOpen = true;
		if (currentSession.minimized || source === 'dock') composeStore.restore(currentSession.id);
		tick().then(() => {
			if (closed || !exitPromptOpen || !session || session.minimized) return;
			focusExitKeepEditing();
		});
	}

	function keepEditing() {
		exitPromptOpen = false;
		focusDraftAfterPrompt();
	}

	function minimizeExitPrompt() {
		exitPromptOpen = false;
		if (session) composeStore.minimize(session.id);
	}

	function discardExitPrompt() {
		if (discardBlocked) return;
		exitPromptOpen = false;
		exitSaveOutcome = 'idle';
		localSaveError = false;
		recoveredUnacknowledged = false;
		resetForm();
		if (session) composeStore.close(session.id);
	}

	const exitSaveForbidden = $derived(
		submitOnly || compose.sharedDraftReadOnly || compose.sharedDraftConflict ||
		(compose.sharedAccountId !== null && !sharedAccounts.some((a) => a.id === compose.sharedAccountId))
	);
	const exitRetryBlocked = $derived(draftBlocked || exitSaveForbidden || compose.uploading || compose.failedUploads.length > 0 || writeBlocked);

	async function attemptExitSave() {
		if (exitSaveBusy || !session || closed) return;
		if (exitSaveOutcome === 'unknown' || exitSaveOutcome === 'blocked') return;
		const targetSession = session;
		const targetId = targetSession.id;
		const current = captureEditor();
		if (!current() || exitRetryBlocked) {
			if (writeState === 'unknown' || compose.pendingDelivery === 'unknown') {
				exitSaveOutcome = 'unknown';
			} else {
				exitSaveOutcome = 'blocked';
			}
			localSaveError = true;
			return;
		}
		if (!isDirty() && !localSaveError && !compose.draftSaveError) {
			exitPromptOpen = false;
			composeStore.close(targetId);
			return;
		}
		if (draftTimer) {
			clearTimeout(draftTimer);
			draftTimer = null;
		}
		const edit = revision;
		const snapshot = draftFingerprint();
		const closeIntent = exitCloseIntent;
		const stillCurrent = () => !closed && mountedLogin() && session?.id === targetId &&
			$composeStore.sessions.some((entry) => entry.id === targetId);
		exitSaveBusy = true;
		try {
			const outcome = await saveDraft(current);
			if (!stillCurrent() || exitCloseIntent !== closeIntent || !exitPromptOpen || session?.minimized) return;
			const exact = current() && revision === edit && draftFingerprint() === snapshot;
			if (outcome === 'saved') {
				if (exact) {
					exitSaveOutcome = 'idle';
					localSaveError = false;
					exitPromptOpen = false;
					composeStore.close(targetId);
				} else {
					exitSaveOutcome = 'blocked';
					localSaveError = true;
				}
			} else if (outcome === 'unknown') {
				exitSaveOutcome = exact ? 'unknown' : 'blocked';
				localSaveError = true;
			} else if (outcome === 'failed' && exact) {
				exitSaveOutcome = exitSaveForbidden ? 'blocked' : 'failed';
				localSaveError = true;
			} else {
				exitSaveOutcome = 'blocked';
				localSaveError = true;
			}
		} finally {
			if (stillCurrent()) exitSaveBusy = false;
		}
	}

	function focusableEls(): HTMLElement[] {
		if (!composeRootEl) return [];
		return Array.from(
			composeRootEl.querySelectorAll<HTMLElement>(
				'a[href], button:not([disabled]), input:not([disabled]), select:not([disabled]), textarea:not([disabled]), [tabindex]:not([tabindex="-1"])'
			)
		).filter((el) => el.offsetParent !== null || el === document.activeElement);
	}

	function handleDialogKeydown(e: KeyboardEvent) {
		if (ignoreComposeShortcut(e)) return;
		if (exitPromptOpen) return;
		if (e.key === 'Escape' && compose.galShow && !hasActiveEscapeLayer() &&
			e.target instanceof Element && e.target.closest('.gal-dropdown')) {
			compose.onGalKeydown(compose.galTarget, e);
			e.stopPropagation();
			document.getElementById(`${uid}-${compose.galTarget}`)?.focus();
			return;
		}
		if (nestedLayerOpen(e)) return;
		if ((showSignatureMenu || showTemplateMenu) && (e.key === 'Escape' || e.key === 'Enter')) {
			if (e.key === 'Escape') {
				e.preventDefault();
				showSignatureMenu = showTemplateMenu = false;
			}
			return;
		}
		if (e.key === 'Enter' && (e.ctrlKey || e.metaKey)) {
			if (e.repeat) return;
			e.preventDefault();
			void handleSend();
			return;
		}
		if (e.key === 'Escape') {
			if (e.repeat) return;
			e.preventDefault();
			e.stopPropagation();
			requestClose('escape');
			return;
		}
		if (e.key !== 'Tab') return;
		const els = focusableEls();
		if (els.length === 0) return;
		const first = els[0];
		const last = els[els.length - 1];
		const active = document.activeElement as HTMLElement;
		if (e.shiftKey && active === first) {
			e.preventDefault();
			last.focus();
		} else if (!e.shiftKey && active === last) {
			e.preventDefault();
			first.focus();
		}
	}

	onDestroy(() => {
		closed = true;
		exitPromptOpen = false;
		exitSaveBusy = false;
		exitSaveOutcome = 'idle';
		localSaveError = false;
		cancelTicket = null;
		if (closeTimer) clearTimeout(closeTimer);
		if (draftTimer) clearTimeout(draftTimer);
		compose.teardown(); // clears the store-owned GAL + mailtips debounce timers
		if (undoInterval) clearInterval(undoInterval); // else the undo-send countdown ticks on after unmount
		// Return focus to the trigger only on real close (window unmount) — minimize
		// keeps the instance mounted, so this never fires on a minimize/swap.
		if (wasOpen) previousFocus?.focus?.();
	});

	// --- All async functions (loadMailboxes, loadSignatures, pickSignatureForAlias,
	//      loadReplyContext, loadDraft, handleSend, clearUndoInterval,
	//      undoSend, saveDraft, resetForm, handleEditorReady, handleUpdate,
	//      onFiles, triggerFilePicker, discard, addCategory,
	//      removeCategory, addVoteOption, updateVoteOption, removeVoteOption) ---
	// (GAL/mailtips autocomplete moved to ComposeStore — compose.onGalInput etc.)

	// Personal sender discovery belongs to the login. A From change cancels
	// folder reads but must leave this initial alias list available.
	async function loadPersonalSenders() {
		const edge = createEdgeClient({ loginRedirect: null, allowStatuses: [401, 403, 500] });
		try {
			const { data, error, response } = await edge.GET('/auth/me', {
				credentials: 'include', signal: mailLoginSignal()
			});
			if (closed || !mountedLogin()) return;
			if (response.ok && error === undefined && data) {
				aliases = (data.aliases ?? []) as typeof aliases;
				if (!compose.fromEmail && !compose.sharedAccountId && data.email) compose.fromEmail = data.email;
			}
		} catch {
			if (!closed && mountedLogin()) mailboxError = t('compose.mailboxLoadError');
		}
	}

	async function loadMailboxes(foldersOnly = false) {
		const account = compose.sharedAccountId;
		const signal = compose.mailboxSignal;
		const owner = session?.id;
		const reply = pendingReply;
		const current = () => !closed && mountedLogin() && !signal.aborted && session?.id === owner &&
			compose.sharedAccountId === account;
		if (!current() || (reply && (checkingReply || foldersOnly))) return;
		if (reply) checkingReply = true;
		else mailboxError = '';
		try {
			if (!foldersOnly) {
				const discovery = await loadSession({ signal, fresh: !!reply || senderSelection !== 'default' });
				if (!current() || reply !== pendingReply) return;
				if (reply) {
					const confirmed = account === null ? personalPrimary(discovery) === reply.account :
						account === reply.account && discovery.accounts?.[account]?.isPersonal === false;
					if (!confirmed) throw new MailWriteIssue('unavailable');
				}
				compose.primaryId = discovery.primaryAccounts?.['urn:ietf:params:jmap:mail'] ?? '';
				// Use the same discovery as the primary ID. A folder error
				// must not suppress the session's authorized From choices.
				const senders = loadSenders(discovery, current);
				if (account && compose.provisionalDraftId) {
					await senders;
					if (!current()) return;
				}
			}
			const folders = await mailboxGet(undefined, reply ?
				{ accountId: reply.account, errorPolicy: 'throw', stillCurrent: current } : account ?? (compose.primaryId || null), signal);
			if (!current() || reply !== pendingReply) return;
			compose.mailboxes = folders;
			if (reply) {
				if (account === null && !compose.getDraftsId()) throw new MailWriteIssue('unavailable');
				compose.inReplyTo = reply.id;
				if (account === null) compose.replyAccountId = reply.account;
				pendingReply = null;
				mailboxError = '';
				if (reply.quoteAt === revision) void loadReplyContext(reply.id);
			}
			if (foldersOnly) return;
			if (!compose.signature) {
				compose.signature = '--\n' + (userEmail || '') + '\n';
			}
		} catch (e) {
			if (!current() || reply !== pendingReply) return;
			console.error('Failed to load mailboxes', e);
			mailboxError = t('compose.mailboxLoadError');
		} finally {
			if (reply) checkingReply = false;
		}
	}

	async function loadSenders(discovery: Awaited<ReturnType<typeof loadSession>>, current: Current) {
		try {
			const all = await getDelegatedAccounts(discovery);
			if (!current()) return;
			// Keep draft workspaces here even when they supply no From options.
			sharedAccounts = all.filter(a => nonempty(a.id) && nonempty(a.name) &&
				(a.grants.includes('full_access') || a.grants.includes('send_as') || a.grants.includes('send_on_behalf')));
		} catch {
			if (current()) sharedAccounts = [];
		}
	}

	async function loadSignatures() {
		const source = session?.id;
		const current = captureEditor(true);
		const sender = compose.fromEmail;
		try {
			const data = await typedFetch<unknown>('/api/settings/signatures-list', { loginRedirect: null, signal: compose.mailboxSignal });
			if (closed || !mountedLogin() || !source || session?.id !== source) return;
			compose.signatures = Array.isArray(data) ? data : [];
		} catch { return; }
		// Late metadata can populate Insert without overwriting current editing or restored content.
		if (current() && (!sender || sender === compose.fromEmail) &&
			!session?.opts.draftId && !session?.opts.isRecoveredSnapshot) {
			pickSignatureForAlias(compose.fromEmail);
		}
	}

	type SignatureEntry = (typeof compose.signatures)[number];

	function signatureMatchesMode(sig: SignatureEntry, isReply: boolean) {
		return isReply
			? sig.default_for === 'reply' || sig.default_for === 'both'
			: sig.default_for === 'new' || sig.default_for === 'both';
	}

	function isTrueLegacyDefault(sig: SignatureEntry) {
		return sig.is_default === true || String(sig.is_default).toLowerCase() === 'true';
	}

	function signatureContent(sig: { signature_html?: string | null; signature_text?: string | null }) {
		if (sig.signature_html) return sanitizeHTML(sig.signature_html);
		return escapeHTML(sig.signature_text || '').replace(/\n/g, '<br>');
	}

	function pickSignatureForAlias(email: string) {
		if (compose.signatures.length === 0) {
			compose.signature = '--\n' + (userEmail || '') + '\n';
			compose.selectedSignatureId = null;
			return;
		}
		const isReply = !!session?.opts.replyTo;
		// Only records without a mode use the pre-default_for convention.
		const legacy = compose.signatures.filter((sig) => sig.default_for == null);
		const eligible = compose.signatures.filter((sig) => signatureMatchesMode(sig, isReply));
		const matchesSender = (sig: SignatureEntry) => !!email && sig.alias_email === email;
		const chosen = eligible.find(matchesSender) ?? eligible[0] ??
			legacy.find(matchesSender) ?? legacy.find(isTrueLegacyDefault);
		if (chosen) {
			compose.signature = chosen.signature_text || '';
			compose.selectedSignatureId = chosen.id;
			if (compose.useSignature && editorRef) {
				const signatureText = (chosen.signature_text || '').trim();
				const html = signatureContent(chosen);
				// A signature with HTML but no plain-text fallback must use the HTML
				// check too; otherwise every From change appends another copy.
				const alreadyInserted = signatureText
					? editorRef.getText().includes(signatureText)
					: !!html && editorRef.getHTML().includes(html);
				if (html && !alreadyInserted) {
					// #947: an auto-selected signature is programmatic body content, not a
					// user edit — do not bump the draft revision or trigger the dirty-exit
					// prompt. Manual Insert→Signature (insertSignature) still uses the raw
					// editorRef.setContent() path and IS recorded as a user edit.
					programmaticSetEditorContent(editorRef.getHTML() + '<p><br></p>' + html);
				}
			}
			return;
		}
		compose.signature = '--\n' + (userEmail || '') + '\n';
		compose.selectedSignatureId = null;
	}

	// Insert→Signature: append the chosen signature to the current body. HTML is
	// sanitized (mirrors the reply-context path) before it enters the editor.
	function insertSignature(sig: { signature_html: string; signature_text: string }) {
		if (editorRef) {
			editorRef.setContent(editorRef.getHTML() + '<p><br></p>' + signatureContent(sig));
		}
		showSignatureMenu = false;
	}

	// Compose templates / Quick Parts. Loaded on open; a failure leaves the list
	// empty (menu shows the empty state).
	async function loadTemplates() {
		try {
			const list = await emailTemplateList();
			if (!closed && mountedLogin()) templates = list;
		} catch { /* unavailable */ }
	}

	// Insert→Template: drop the template body at the cursor. The body is user-authored
	// HTML that flows into the editor + outbound mail, so it MUST pass through
	// sanitizeHTML before it enters the editor (never insert raw). Subject fills in
	// only when the compose subject is still empty (never clobbers a typed subject).
	function insertTemplate(tpl: EmailTemplate) {
		edited();
		editorRef?.getEditor()?.commands.insertContent(sanitizeHTML(tpl.bodyHtml));
		if (tpl.subject && !compose.subject.trim()) compose.subject = tpl.subject;
		showTemplateMenu = false;
	}

	function insertOrganizationTemplate(template: OrganizationTemplate) {
		if (!editorRef || compose.sharedDraftReadOnly) return;
		editorRef.insertOrganizationTemplate(template);
		showOrganizationTemplates = false;
	}

	function applyOwnReplyQuote(quoteHTML: string) {
		if (!editorRef) return;
		const before = revision;
		// #947: the reply quote is programmatic body content, not a user edit.
		// Write it through the same helper as prefills/restores so it neither
		// bumps the draft revision nor marks an unedited reply dirty.
		programmaticSetEditorContent(editorRef.getHTML() + quoteHTML);
		// Keep the exact own-write revision pair: if an editor update is still
		// reported around this call, captureEditor(true) accepts only this quote
		// insertion and never a real user edit.
		replyQuoteRevision = { before, after: revision };
	}

	async function loadReplyContext(replyToId: string) {
		const signal = compose.mailboxSignal;
		const owner = session?.id;
		const account = compose.sharedAccountId;
		const primary = compose.replyAccountId;
		const edit = revision;
		const current = () => !signal.aborted && !closed && mountedLogin() && session?.id === owner &&
			session?.opts.replyTo === replyToId && compose.sharedAccountId === account && revision === edit &&
			compose.replyAccountId === primary && (!primary || compose.primaryId === primary);
		try {
			if (!primary) await loadSession({ signal });
			if (!current()) return;
			const [email] = await emailGet([replyToId], FULL_EMAIL_PROPS, signal,
				primary ? { accountId: primary, errorPolicy: 'throw', stillCurrent: current } : account);
			if (current() && email?.id === replyToId) {
				if (isCiphertext(email)) {
					compose.sensitivity = 'restricted';
					error = t('protection.reply');
					return;
				}
				if (!compose.to) compose.to = replyRecipients(email, userEmail).to.join(', ');
				const sensitivity = composeSensitivity(email);
				if (sensitivity === 'restricted') return;
				if (compose.sensitivity === 'normal') compose.sensitivity = sensitivity;
				const replyBodyHTML = email.bodyHTML || '';
				const replyBodyText = email.bodyText || email.preview || '';
				if (editorRef) {
					if (replyBodyHTML) {
						const safeHTML = sanitizeHTML(replyBodyHTML);
						applyOwnReplyQuote('<p><br></p><blockquote>' + safeHTML + '</blockquote>');
					} else {
						// Plain-text boundary (occ_b60bbe1192d7e36f597f1d56): the text
						// body is attacker-controlled plain TEXT — entity-encode it
						// BEFORE the newline→<br> pass, or embedded markup
						// (`<img src="https://…">`) becomes real HTML in the editor
						// and bypasses the remote-image gate sanitizeHTML enforces on
						// the HTML branch above.
						applyOwnReplyQuote('<p></p><p>--- Original message ---</p><p>' + escapeHTML(replyBodyText).replace(/\n/g, '<br>') + '</p>');
					}
				}
			}
		} catch (e) {
			if (!current()) return;
			console.error('Failed to load reply context', e);
			replyContextFailed = true;
		}
	}

	function draftContent(email: Email) {
		// Never parse a text/plain fallback as markup, even in a saved draft.
		const html = (email.bodyHTML && sanitizeHTML(email.bodyHTML)) ||
			escapeHTML(email.bodyText ?? '').replace(/\n/g, '<br>');
		const template = document.createElement('template');
		template.innerHTML = html;
		const images = Array.from(template.content.querySelectorAll('img[src]'));
		const attachments = (email.attachments ?? []).map((part, index): ComposeAttachment => {
			const file: ComposeAttachment = {
				blobId: part.blobId,
				name: part.name || 'attachment',
				type: part.type || 'application/octet-stream',
				size: part.size ?? 0,
				status: 'done',
				uploadId: `draft-${index}`,
			};
			// Match only actual image sources. Unreferenced parts stay visible as files.
			const source = `cid:${part.cid}`;
			if (part.disposition !== 'inline' || !part.cid || email.inlineImages?.[source] !== file.blobId ||
				!INLINE_IMAGE_TYPES.includes(file.type) || !/^[a-f0-9]{64}$/.test(file.blobId)) return file;
			const refs = images.filter(img => img.getAttribute('src') === source);
			if (!refs.length) return file;
			// buildMsg rewrites the preview back to a CID. Keep restored images
			// distinct from new uploads and from other references to the same blob.
			const cid = `draft-${index}@setjoin.inline`;
			const previewUrl = `/api/blobs/${file.blobId}#${cid}`;
			for (const img of refs) img.setAttribute('src', previewUrl);
			return { ...file, inline: true, cid, previewUrl };
		});
		return { html: template.innerHTML, attachments };
	}

	async function loadDraft(draftId: string, discovery: Promise<void>) {
		const signal = compose.mailboxSignal;
		const hydration = compose.beginHydration();
		// The store's hydration fingerprint excludes attachment rows.
		const initialAttachments = compose.attachments;
		try {
			const source = await loadSession({ signal });
			if (signal.aborted || !mountedLogin()) return;
			const primary = compose.sharedAccountId === null ? personalPrimary(source) : null;
			if (compose.replyAccountId && compose.replyAccountId !== primary) throw new MailWriteIssue('stale');
			const stillCurrent = () => !closed && !signal.aborted && mountedLogin() && compose.sharedAccountId === null &&
				compose.provisionalDraftId === draftId && (!compose.primaryId || compose.primaryId === primary);
			const [email] = await emailGet([draftId], primary ? [...FULL_EMAIL_PROPS, 'replyParentId'] : FULL_EMAIL_PROPS,
				signal, primary ? { accountId: primary, stillCurrent } : compose.sharedAccountId);
			if (signal.aborted || !mountedLogin()) return;
			if (compose.attachments !== initialAttachments || !compose.canApplyHydration(hydration)) return;
			if (!email || email.id !== draftId || (email.hasAttachment && !email.attachments?.length)) {
				throw new MailWriteIssue('unavailable');
			}
			if (compose.sharedAccountId || primary) {
				await discovery;
				if (signal.aborted || !mountedLogin()) return;
				if (compose.attachments !== initialAttachments || compose.provisionalDraftId !== draftId ||
					!compose.canApplyHydration(hydration)) return;
				if (primary && primary !== compose.primaryId) throw new MailWriteIssue('stale');
				if (compose.sharedAccountId &&
					(!email.receivedAt || !sharedAccount?.grants.includes('full_access') || sharedAccount.isReadOnly !== false)) {
					throw new MailWriteIssue('rejected');
				}
			}
			if (isCiphertext(email)) {
				compose.sharedDraftReadOnly = true;
				draftLoadError = t('protection.blocked');
				return;
			}
			if (!compose.canApplyHydration(hydration)) return;
			const content = draftContent(email);
			const editorHydration = compose.applyHydration(hydration, () => {
				// On-behalf mail can have the shared From header but uses the actor selector.
				if (senderSelection === 'default') {
					compose.fromEmail = draftOnlyMailbox?.name || email.from?.[0]?.email || (compose.sharedAccountId ? '' : userEmail);
					if (compose.sharedAccountId && !draftOnlyMailbox && compose.fromEmail &&
						!senderOptions.some(option => option.account === compose.sharedAccountId &&
							option.email.toLowerCase() === compose.fromEmail.toLowerCase())) {
						senderSelection = 'reselect';
						fromSelectValue = '';
					}
				}
				compose.to = draftRecipients(email.to);
				compose.cc = draftRecipients(email.cc);
				compose.bcc = draftRecipients(email.bcc);
				showCc = Boolean(compose.cc);
				showBcc = Boolean(compose.bcc);
				compose.replyTo = email.replyTo?.[0]?.email || '';
				// Undo already carries an exact parent. Never use a wire header or a thread as a local ID.
				if (primary && !compose.inReplyTo && email.keywords?.['$draft'] === true &&
					isPositiveBigIntId(email.replyParentId) && email.replyParentId !== draftId) {
					compose.inReplyTo = email.replyParentId;
					compose.replyAccountId = primary;
				}
				compose.subject = email.subject || '';
				compose.priority = email.priority === 1 ? 'high' : email.priority === -1 ? 'low' : 'normal';
				compose.sensitivity = composeSensitivity(email);
				compose.readReceipt = email.readReceiptRequested || false;
				restoreSchedule(email.scheduledAt);
				if (email.voteOptions?.length) { compose.useVoting = true; compose.voteOptions = email.voteOptions; }
				compose.attachments = content.attachments;
				compose.bodyHtml = content.html;
			});
			if (!editorHydration) return;
			await tick();
			if (closed || signal.aborted || !mountedLogin() || !compose.canApplyHydration(editorHydration) ||
				compose.provisionalDraftId !== draftId) return;
			if (content.html) {
				if (!editorRef) throw new MailWriteIssue('unavailable');
				programmaticSetEditorContent(content.html);
			}
			if (compose.sharedAccountId) {
				originalReceivedAt = email.receivedAt ?? '';
				await acquireLease();
				if (compose.provisionalDraftId) return;
			} else {
				compose.editingDraftId = draftId;
				compose.provisionalDraftId = null;
			}
			if (session?.opts.restored) showToast(t('compose.draftRestored'));
		} catch (e) {
			if (signal.aborted || !mountedLogin()) return;
			console.error('Failed to load draft', e);
			if (compose.canApplyHydration(hydration)) draftLoadError = t('compose.draftLoadError');
		} finally {
			if (!closed && !signal.aborted && mountedLogin() && compose.provisionalDraftId === draftId &&
				!draftLoadError && !originalReceivedAt) draftLoadError = t('compose.exit_blocked');
		}
	}

	// parseAddrList / getDraftsId / getSentId / getBodyHTML / getBodyText / buildMsg
	// moved to ComposeStore (A6 slice 1). Body-reading methods take the editor handle
	// as a parameter — the store never owns the `bind:this` editor ref.

	function captureOwner() {
		const id = session?.id;
		const account = compose.sharedAccountId;
		const signal = compose.mailboxSignal;
		const grant = sharedAccounts.find((a) => a.id === account);
		const permission = grant?.grants.join(',');
		return () => !closed && !signal.aborted && mountedLogin() && id !== undefined && session?.id === id &&
			$composeStore.sessions.some((entry) => entry.id === id) && compose.sharedAccountId === account &&
			(account === null || (!!grant && sharedAccounts.some((a) => a.id === account && a.grants.join(',') === permission)));
	}

	function captureEditor(acceptReplyQuote = false) {
		const owner = captureOwner();
		const edit = revision;
		return () => owner() && (edit === revision || (acceptReplyQuote && replyQuoteRevision !== null &&
			replyQuoteRevision.before === edit && replyQuoteRevision.after === revision));
	}

	function edited() {
		revision++;
		if (exitSaveOutcome !== 'unknown') exitSaveOutcome = 'idle';
		compose.noteEdit();
		clearUndoInterval();
		cancelTicket = null;
		undoSendEmailId = null;
		if (closeTimer) clearTimeout(closeTimer);
		sent = false;
	}

	function beginWrite(phase: 'saving' | 'sending') {
		const account = compose.sharedAccountId;
		const finish = beginSend(editorKey, draftKeys, phase);
		if (!finish) return null;
		// A failed save or staging request can leave an unknown draft write
		// without ever reaching submission. Only inline sends skip trackDraft.
		let submissionPossible = phase === 'sending' && submitOnly;
		return {
			trackDraft(id: string) {
				finish.addAlias(draftKey(account, id));
				submissionPossible = phase === 'sending';
			},
			finish(outcome: ReplyOutcome | DraftOutcome) {
				unknownDraftWrite = outcome === 'unknown' && !submissionPossible;
				finish(outcome);
			}
		};
	}

	async function saveDraft(current = captureEditor()): Promise<DraftOutcome | undefined> {
		// buildMsg omits incomplete attachments. A receipt for that partial
		// payload must never mark the editor as safe to close.
		if (draftBlocked || writeBlocked || !current() || compose.uploading || compose.failedUploads.length > 0) return undefined;
		const edit = revision;
		const snapshot = draftFingerprint();
		const write = beginWrite('saving');
		if (!write) return undefined;
		let outcome: DraftOutcome = 'failed';
		try {
			const owner = captureOwner();
			outcome = await compose.saveDraft(editorRef, userEmail, owner, write.trackDraft, $user?.userId);
			if (owner() && compose.sharedDraftSession && edit !== revision && !compose.sharedDraftReadOnly) {
				scheduleDraftSave();
			}
			const exact = current() && revision === edit && draftFingerprint() === snapshot;
			if (outcome === 'saved') {
				if (recoveryDraft && owner() && compose.editingDraftId) {
					recoveryDraft = undefined;
					initialDraftKey = null;
				}
				if (exact) {
					confirmedRevision = edit;
					recoveredUnacknowledged = false;
					localSaveError = false;
					exitSaveOutcome = 'idle';
				}
			} else if (exact && (outcome === 'failed' || outcome === 'unknown')) {
				localSaveError = true;
				exitSaveOutcome = outcome;
			}
			return outcome;
		} finally {
			write.finish(outcome);
		}
	}

	async function handleSend() {
		if (scheduledLabels || unsupportedReply || !fromSelectValue || sensitivityBlocked || encryptionError ||
			writeBlocked || exitSaveBusy || compose.uploading || compose.expandingGroup || compose.sharedDraftReadOnly ||
			(compose.dlpTip.violated && compose.dlpTip.action === 'block')) return;
		error = '';
		formErrors = {};
		const validationResult = validate({
			to: [required('At least one recipient is required')],
			subject: [required('Subject is required'), maxLength(998, 'Subject is too long (maximum 998 characters)')],
		}, { to: compose.to.trim(), subject: compose.subject.trim() });
		if (!validationResult.valid) { formErrors = validationResult.errors; return; }

		// Don't silently drop an attachment that failed to upload. (The Send button is
		// already disabled while compose.uploading; this covers the failed-upload case.)
		if (compose.failedUploads.length > 0) {
			error = t('compose.uploadFailedBlocking', { count: String(compose.failedUploads.length) });
			return;
		}

		// Attachment reminder: the body/subject mentions an attachment but none is
		// attached. Warn once; a second Send (warning already shown) goes through.
		if (compose.attachments.length === 0 && !attachmentWarningShown &&
			mentionsAttachment(compose.subject, compose.getBodyText(editorRef), $locale)) {
			attachmentWarningShown = true;
			error = t('compose.attachmentReminder');
			return;
		}

		const current = captureEditor();
		if (!current()) { error = t('compose.send_failed'); return; }
		// Never stage a message with a placeholder sender while /auth/me is
		// still resolving. Recheck the editor before acquiring the write.
		if (!compose.fromEmail) {
			await personalSendersReady;
			if (!current() || writeBlocked) return;
			if (!compose.fromEmail) { error = t('compose.send_failed'); return; }
		}
		const sender = activeSender;
		if ((compose.sharedAccountId || session?.opts.isRecoveredSnapshot) && (!sender || sender.account !== compose.sharedAccountId ||
			sender.email !== compose.fromEmail)) {
			error = t('compose.send_failed');
			return;
		}
		// A missing or expired sendAt would take the immediate delivery path.
		if (scheduleMode !== 'now' && (!scheduledAtDate || !isFuture(scheduledAtDate))) {
			scheduleMode = 'custom';
			error = t('tasks.form.invalidDate');
			return;
		}
		const write = beginWrite('sending');
		if (!write) return;
		const account = compose.sharedAccountId;
		const from = compose.fromEmail;
		const inline = submitOnly;
		const mode = account && sender ? delegateMode(sender.kind) : undefined;
		const encryptionMode = compose.encryptionMode;
		const parent = compose.inReplyTo;
		const replyAccountId = compose.replyAccountId;
		const cancelAccountId = account ?? replyAccountId ?? compose.primaryId;
		let outcome: ReplyOutcome = 'failed';
		sending = true;
		if (draftTimer) clearTimeout(draftTimer);
		try {
			const result = await compose.createAndSubmit(
				editorRef, userEmail, scheduleMode, onSendUndoWindowSeconds, current, write.trackDraft,
				mode ? { mode, submitOnly: inline } : undefined,
			);
			if ('queued' in result) {
				outcome = 'queued';
				return;
			}
			if (!current()) return;
			const { emailId, held } = result;
			outcome = held ? 'held' : 'accepted';

			// Held for external-send approval: the message is parked as an approval_request,
			// not queued/sent — so there is nothing to undo. Show a distinct "held" toast,
			// do NOT arm the undo-send timer (undoSend → message_cancel would no-op against a
			// non-existent scheduled/undo row), then close.
			if (held) {
				resetForm();
				showToast(t('compose.messageHeld'), { durationMs: 6000 });
				if (session) composeStore.close(session.id);
				return;
			}

			const scheduled = scheduleMode !== 'now' && result.undoUntil;
			const deadline = Math.min(result.undoUntil ?? 0, Date.now() + onSendUndoWindowSeconds * 1000);
			const remaining = deadline - Date.now();
			pendingInline = inline && remaining > 0;
			if (pendingInline) exitPromptOpen = false;
			else resetForm();
			filing = result.copy ?? null;

			// resetForm clears the From selection. Keep the accepted identity and
			// mailbox on the original Cancel gesture, even if another editor opens.
			const afterReset = captureEditor();
			const grant = sharedAccounts.find((entry) => entry.id === account);
			const valid = () => afterReset() && (!account || (!!grant && sharedAccounts.includes(grant)));
			const ticket = { id: emailId, account, cancelAccountId, from, mode, parent, replyAccountId,
				deadline, encryptionMode, current: valid } as const;
			if (filing) {
				cancelTicket = ticket;
				void fileSentCopy();
				return;
			}
			if (remaining <= 0) {
				showToast(t('compose.sent'));
				if (session) composeStore.close(session.id);
				return;
			}
			cancelTicket = ticket;
			undoSendEmailId = emailId;
			undoCountdown = Math.ceil(remaining / 1000);
			undoInterval = setInterval(() => {
				if (!valid() || cancelTicket !== ticket) {
					clearUndoInterval();
					return;
				}
				undoCountdown = Math.ceil((deadline - Date.now()) / 1000);
				if (undoCountdown <= 0) {
					clearUndoInterval();
					undoSendEmailId = null;
					sent = true;
					closeTimer = setTimeout(() => {
						if (!valid() || cancelTicket !== ticket) return;
						sent = false;
						if (session) composeStore.close(session.id);
					}, 1500);
				}
			}, 1000);

			const toastMsg = scheduled
				? t('compose.messageScheduled') + ' · ' + t('compose.scheduledFor', { time: formatDateTime(new Date(scheduled)) })
				: t('compose.sendingIn', { n: String(undoCountdown) });
			showToast(toastMsg, {
				actionLabel: scheduled ? t('compose.undo') : t('compose.cancel'),
				onAction: () => undoSend(ticket), durationMs: remaining
			});
		} catch (e) {
			if (e instanceof SentCopyUnavailable) {
				if (current()) {
					if (compose.sendTags.length) error = t('compose.sentCopyInvalid');
					void sentCopyPicker?.focusDestination();
				}
				return;
			}
			if (e instanceof MailWriteIssue && (e.reason === 'unknown' || e.reason === 'draft')) {
				outcome = e.reason;
				return;
			}
			if (!current()) return;
			if (account && ((e instanceof SubmissionMarkerError && e.code === 'forbidden') || isJmapMethodError(e, 'forbidden'))) {
				// Even unchanged discovery cannot authorize an automatic retry.
				senderSelection = 'reselect';
				recoveredMode = mode;
				fromSelectValue = '';
				sharedAccounts = [];
				void loadMailboxes();
			}
			if (e instanceof ProtectionError) {
				error = t(`protection.${e.code}`);
			} else if (e instanceof MailWriteIssue && e.reason === 'unavailable') {
				error = e.code === 'sensitivity' ? t('sensitivity.unavailable') : t('mail.write_offline');
			} else {
				error = e instanceof SubmissionMarkerError ? mapSubmissionMarker(e) : t('compose.send_failed');
			}
		} finally {
			write.finish(outcome);
			if (!closed) sending = false;
		}
	}

	async function fileSentCopy() {
		const copy = filing;
		const ticket = cancelTicket;
		if (!copy || !ticket) return;
		const current = () => filing === copy && cancelTicket === ticket && ticket.current();
		await copy.file(current);
		if (current() && copy.filed && !undoSendEmailId && session) {
			showToast(t('compose.sentCopyFiled'));
			composeStore.close(session.id);
		}
	}

	// F1/F4: map a submission notCreated marker to localized copy. The encrypt-no-cert
	// case NAMES every offending recipient; unknown markers fall to a generic message.
	function mapSubmissionMarker(e: SubmissionMarkerError): string {
		switch (e.code) {
			case 'overQuota':
				// RFC 8621 SetError from the submission reducer (BZ004: daily
				// sending quota). Generic "try again" copy is actively wrong here —
				// the quota resets tomorrow.
				return t('compose.quota_exceeded');
			case 'smime_no_cert':
				return t('compose.smime_no_cert');
			case 'smime_no_matching_cert':
				return t('compose.smime_no_matching_cert', { from: compose.fromEmail });
			case 'smime_sign_failed':
				return t('compose.smime_sign_failed');
			case 'smime_encrypt_no_cert': {
				const addrs = (e.addresses ?? []).join(', ');
				return t('compose.smime_encrypt_no_cert', { addresses: addrs || t('compose.smime_encrypt_some_recipients') });
			}
			case 'smime_encrypt_no_sender_cert':
				return t('compose.smime_encrypt_no_sender_cert');
			case 'smime_encrypt_no_journal_cert':
				return t('compose.smime_encrypt_no_journal_cert');
			default:
				return t('compose.send_failed');
		}
	}

	function clearUndoInterval() {
		if (undoInterval) { clearInterval(undoInterval); undoInterval = null; }
	}

	async function undoSend(ticket = cancelTicket) {
		if (!ticket || ticket !== cancelTicket || !undoSendEmailId || !ticket.current()) return;
		if (Date.now() >= ticket.deadline) {
			showToast(t('mail.cancel_failed'));
			return;
		}
		clearUndoInterval();
		cancelTicket = null;
		undoSendEmailId = null;
		try {
			cancellingInline = pendingInline;
			if (!nonempty(ticket.cancelAccountId)) throw new MailWriteIssue('unavailable');
			if (ticket.replyAccountId) {
				const discovery = await loadSession({ signal: mailLoginSignal(), fresh: true });
				if (!ticket.current()) return;
				if (personalPrimary(discovery) !== ticket.replyAccountId || Date.now() >= ticket.deadline) {
					throw new MailWriteIssue('stale');
				}
			}
			const result = await emailSubmissionCancel(ticket.id, ticket.cancelAccountId);
			if (!ticket.current()) return;
			if (result?.cancelled !== true) throw new MailWriteIssue('rejected');
			if (pendingInline) {
				pendingInline = false;
				showToast(t('compose.draftRestored'));
				return;
			}
			composeStore.open({
				draftId: ticket.id, restored: true,
				...(ticket.parent ? { replyTo: ticket.parent } : {}),
				...(ticket.replyAccountId ? { replyAccountId: ticket.replyAccountId } : {}),
				...(ticket.account ? { accountId: ticket.account, from: ticket.from, delegateMode: ticket.mode } : {}),
				...(ticket.encryptionMode !== 'standard' ? { encryptionMode: ticket.encryptionMode } : {}),
			});
		} catch {
			if (ticket.current()) {
				error = t('mail.cancel_failed');
			}
		} finally {
			cancellingInline = false;
		}
	}

	// saveDraft moved to ComposeStore (slice 2a) — it takes the editor handle +
	// userEmail as params. Callers: handleUpdate's debounce + the retry button.

	function resetForm() {
		edited();
		if (draftTimer) {
			clearTimeout(draftTimer);
			draftTimer = null;
		}
		exitPromptOpen = false;
		exitSaveBusy = false;
		exitSaveOutcome = 'idle';
		localSaveError = false;
		const wasShared = compose.sharedAccountId !== null;
		compose.resetOwnedState();
		recoveryDraft = undefined;
		pendingReply = null;
		if (wasShared) {
			// The accepted Sent copy still needs the original mailbox signal for retries.
			compose.mailboxes = [];
			void loadMailboxes(true);
		}
		initialDraftKey = null;
		originalReceivedAt = '';
		mailboxError = ''; draftLoadError = ''; replyContextFailed = false;
		showMore = false; scheduleMode = 'now';
		showSignatureMenu = false; showTemplateMenu = false; attachmentWarningShown = false;
		showOrganizationTemplates = false;
		senderSelection = 'default';
		recoveredMode = undefined;
		fromSelectValue = 'own';
		compose.fromEmail = userEmail;
		editorRef?.clearContent();
		pristineRevision = revision;
		confirmedRevision = revision;
		recoveredUnacknowledged = false;
	}

	function handleEditorReady(ed: Editor) { tipTapEditor = ed; }

	function handleUpdate(html: string, text: string) {
		if (undoSendEmailId && !text.trim()) return;
		if (programmaticEditorWrite) {
			compose.bodyHtml = html; compose.bodyText = text;
			return;
		}
		edited();
		compose.bodyHtml = html; compose.bodyText = text;
		// WAVE-5 #2: drop any inline-image row whose <img> the user deleted from the
		// body directly (backspace) — otherwise it would survive invisibly, still
		// eating the shared attachment budget (and, if still uploading, the gate).
		compose.pruneOrphanedInlineImages(html);
		scheduleDraftSave();
	}

	function handleFieldInput(event: Event) {
		if (filing) return;
		if (event.target instanceof HTMLSelectElement || event.target instanceof HTMLTextAreaElement) {
			edited();
			return;
		}
		if (!(event.target instanceof HTMLInputElement)) return;
		// Record a subject edit once, then capture its revision for autosave.
		edited();
		if (event.target.id === `${uid}-subject`) scheduleDraftSave();
	}

	function scheduleDraftSave() {
		if (draftTimer) clearTimeout(draftTimer);
		if (exitPromptOpen) return;
		if (recoveredUnacknowledged && revision === pristineRevision) return;
		const current = captureEditor();
		draftTimer = setTimeout(() => { void saveDraft(current); }, 5000);
	}

	// WAVE-5 #2: bridges RichTextEditor's (store-agnostic) inline-image props to
	// the store — same shape as onFiles/handleUpdate above.
	function stageInlineImage(file: File) {
		return compose.stageInlineImage(file);
	}

	// A file RichTextEditor did NOT inline (a non-whitelisted type, or one over
	// the shared budget) is forwarded here rather than silently dropped — it
	// rides the ordinary file-attachment path (same toast copy either way).
	function onNonInlineFiles(files: File[]) {
		void onFiles(files);
	}

	// The live status/progress RichTextEditor's upload overlay tracks. Only the
	// still-in-flight rows: 'done' needs no overlay, and 'failed' strips its own
	// placeholder from the body (the $effect below) rather than showing one.
	let inlineUploads = $derived(
		compose.attachments
			.filter((a) => a.inline && a.uploadId && (a.status === 'preparing' || a.status === 'uploading'))
			.map((a) => ({ uploadId: a.uploadId as string, status: a.status, progress: a.progress ?? 0 }))
	);

	// A failed inline image's placeholder is stripped from the body — the row
	// survives as an ordinary failed file-attachment chip (retry/remove already
	// built for that list below) rather than a separate in-body error state.
	// removeInlineImage no-ops once the node is gone, so re-running this while
	// the row is still 'failed' (any later attachments change re-triggers it)
	// costs nothing.
	$effect(() => {
		for (const a of compose.attachments) {
			if (a.inline && a.status === 'failed' && a.uploadId) editorRef?.removeInlineImage(a.uploadId);
		}
	});


	$effect(() => {
		// Read recipient fields so this effect re-runs when any of them change.
		void compose.to; void compose.cc; void compose.bcc; void compose.fromEmail;
		compose.debounceMailTips();
		// The debounce timer is owned + torn down by the store (compose.teardown()
		// in onDestroy); compose.debounceMailTips clears the prior timer on each call.
	});

	// DLP dry-run: the recipient seam above PLUS subject/body — a DLP hit is
	// content-driven, not recipient-driven. #dlpTimer is owned + torn down by
	// the store the same way #mailtipsTimer is.
	$effect(() => {
		void compose.to; void compose.cc; void compose.bcc;
		void compose.subject; void compose.bodyText;
		compose.debounceDlpCheck();
	});

	// Upload the given files through the store, then surface any over-cap skips as a
	// toast — the store returns the skipped names and stays UI-agnostic (no toast/
	// i18n import). Upload feedback (compose.uploading / compose.failedUploads) lives on the store.
	async function onFiles(files: FileList | File[] | null) {
		if (files?.length) edited();
		const skipped = await compose.handleFiles(files);
		for (const name of skipped) {
			showToast(t('compose.attachmentTooLarge', { name }), { durationMs: 5000 });
		}
	}

	// Paste-to-attach (Gmail parity): when the clipboard carries files (e.g. a
	// screenshot), route them through onFiles instead of the default text paste.
	function handlePaste(e: ClipboardEvent) {
		if (filing || compose.sharedDraftReadOnly || compose.provisionalDraftId || sendingLocked) return;
		const files = e.clipboardData?.files;
		if (files && files.length > 0) {
			e.preventDefault();
			void onFiles(files);
		}
	}

	// Clear the drag scrim only when the pointer actually leaves the compose main —
	// dragleave bubbles from every descendant, so ignore moves between children.
	function handleMainDragLeave(e: DragEvent) {
		const related = e.relatedTarget as Node | null;
		if (!related || !(e.currentTarget as HTMLElement).contains(related)) dragActive = false;
	}

	// Re-arm the attachment reminder whenever the attachment set changes (adding a
	// file after the warning should not skip a fresh check on the next Send).
	$effect(() => { void compose.attachments.length; attachmentWarningShown = false; });

	function triggerFilePicker() { document.getElementById(`${uid}-file`)?.click(); }

	function discard() {
		if (discardBlocked) return;
		resetForm();
		error = '';
		if (session) composeStore.close(session.id);
	}

	function addCategory() {
		const cat = compose.newCategory.trim();
		if (cat && !compose.categories.includes(cat)) { compose.categories = [...compose.categories, cat]; compose.newCategory = ''; }
	}

	function removeCategory(cat: string) { edited(); compose.categories = compose.categories.filter((c) => c !== cat); }

	function addVoteOption() { compose.voteOptions = [...compose.voteOptions, '']; }
	function updateVoteOption(i: number, val: string) { compose.voteOptions = compose.voteOptions.map((v, idx) => (idx === i ? val : v)); }
	function removeVoteOption(i: number) { edited(); compose.voteOptions = compose.voteOptions.filter((_, idx) => idx !== i); }

	// -- Tag on send helpers --
	function toggleSendTag(id: string) {
		if (compose.sendTags.includes(id)) {
			compose.sendTags = compose.sendTags.filter((t) => t !== id);
		} else {
			compose.sendTags = [...compose.sendTags, id];
		}
	}

	// -- Assist (Task 9) --
	async function runAssist(action: string) {
		const signal = compose.mailboxSignal;
		const current = () => !closed && mountedLogin() && !signal.aborted;
		if (!current()) return;
		assistBusy = true;
		assistHint = t('compose.assistThinking');
		try {
			const body = compose.getBodyText(editorRef) || compose.subject;
			const replyLang = $locale === 'zh' ? '用中文回复。' : 'Reply in English.';
			let prompt = '';
			if (action === 'draft') {
				prompt = `You are the writing assistant in setjoin Mail. Draft a concise, plain, professional email body (no subject line, plain text only, no markdown) for the subject: "${compose.subject}". ${replyLang}`;
			} else if (action === 'polish') {
				prompt = `Polish this email body, keep the meaning and tone calm and plain. Reply with the body only, plain text, no markdown:\n\n${body}`;
			} else if (action === 'translate') {
				const targetLang = $locale === 'zh' ? 'English' : 'Simplified Chinese';
				prompt = `Translate this email body to ${targetLang}, body only, plain text:\n\n${body}`;
			} else if (action === 'shorten') {
				prompt = `Shorten this email body to its essentials. Body only, plain text, no markdown:\n\n${body}`;
			}
			const content = await assistComplete([{ role: 'user', content: prompt }], $locale);
			if (current() && content && editorRef) {
				// Assist output is a semi-untrusted channel (LLM output influenced by
				// quoted attacker email text); sanitize before writing into the editor,
				// mirroring the reply-context path.
				editorRef.setContent(sanitizeHTML(content));
			}
		} catch {
			if (current()) showToast(t('compose.assistUnavailable'), { durationMs: 5000 });
		} finally {
			if (!closed && mountedLogin()) {
				assistBusy = false;
				assistHint = '';
			}
		}
	}
</script>

<!-- Multi-compose (QoL #18): the window is CSS-hidden (display:none) when minimized —
     NEVER unmounted — so the editor + in-flight uploads survive. The minimized dock
     bar is rendered by ComposeDock. -->
{#if session}
	<div
		bind:this={composeRootEl}
		style="position: absolute; inset: 0; z-index: 100; display: {session.minimized ? 'none' : 'flex'}; flex-direction: column; background: var(--surface-card)"
		class="sj-compose-screen"
		data-testid="compose-screen"
		role="dialog"
		aria-modal="true"
		aria-label={t('compose.title')}
		tabindex="-1"
		onkeydown={handleDialogKeydown}
		oninput={handleFieldInput}
		onpaste={handlePaste}
	>
		<div class="sj-compose-header">
			<Icon name="Pencil" size={16} style="color: var(--accent)" />
			<span class="sj-compose-title">{t('compose.title')}</span>
			<span class="sj-compose-spacer"></span>
			<IconButton label={t('compose.minimize')} variant="ghost" size="sm" onclick={() => session && composeStore.minimize(session.id)}>
				<Icon name="Minus" size={16} />
			</IconButton>
			<IconButton label={t('compose.close')} disabled={closeBlocked} variant="ghost" size="sm" onclick={() => requestClose('close')}>
				<Icon name="X" size={16} />
			</IconButton>
		</div>

		{#snippet undoBar()}
			{#if undoSendEmailId}
				<div class="undo-toast">
					<span>{t('compose.sentCopyUndo', { n: String(undoCountdown) })}</span>
					<button class="undo-btn" onclick={() => undoSend()}>{t('compose.undo')}</button>
				</div>
			{/if}
		{/snippet}
		{#if filing}
			<div class="sj-compose-main">
				<SentCopyPicker copy={filing} retry={() => void fileSentCopy()} disabled={!cancelTicket} />
				{#if error}<p class="compose-error-text" role="alert">{error}</p>{/if}
			</div>
		{/if}
		{#if pendingInline}
			{@render undoBar()}
			{#if error}<p class="compose-error-text" role="alert">{error}</p>{/if}
		{/if}
		{#if compose.sharedDraftConflict}
			<div class="compose-banner compose-banner--error" role="alert">
				{t('compose.sharedDraftConflict')}
				<Button size="sm" variant="ghost" disabled={acquiringLease} onclick={() => void acquireLease()}>
					{t('common.retry')}
				</Button>
			</div>
		{/if}
		{#if draftLoadError}<div class="compose-banner compose-banner--error" role="alert">{draftLoadError}</div>{/if}
		<div class="sj-compose-body" hidden={!!filing} inert={handingOff || pendingInline || !!filing || compose.sharedDraftReadOnly ||
			(!!compose.provisionalDraftId && !!compose.sharedAccountId && !awaitingSender) || sendingLocked}>
			<!-- svelte-ignore a11y_no_static_element_interactions -->
			<!-- Drag over the whole column is a supplementary visual affordance; the
			     accessible attach path is the role="button" drop-zone + file input below. -->
			<div class="sj-compose-main"
				ondragenter={(e) => { e.preventDefault(); dragActive = true; }}
				ondragover={(e) => { e.preventDefault(); dragActive = true; }}
				ondragleave={handleMainDragLeave}
				ondrop={async (e) => { e.preventDefault(); dragActive = false; await onFiles(e.dataTransfer?.files ?? null); }}>
				{#if dragActive}
					<div class="compose-drop-overlay" aria-hidden="true">
						<span class="drop-zone-label"><Icon name="Paperclip" size={18} />{t('compose.dropFiles')}</span>
					</div>
				{/if}
				{#if sent}<div class="compose-banner compose-banner--success">{t('compose.sent')}</div>{/if}
				{#if compose.draftSaved && !writeBlocked}<div class="compose-banner compose-banner--draft">{t('compose.draftSaved')}</div>{/if}
				{#if compose.sharedDraftSession}
					<div class="compose-banner compose-banner--draft compose-shared-lease" role="status">
						<span>{t('compose.sharedDraftLease', {
							holder: compose.sharedDraftSession.leaseHolderUserId ?? t('compose.sharedDraftYou'),
							expires: formatDateTime(compose.sharedDraftSession.leaseExpiresAt),
							sender: compose.sharedDraftSession.finalSenderAddress ?? compose.fromEmail,
						})}</span>
						{#if !compose.sharedDraftReadOnly}
							<Button size="sm" variant="ghost" onclick={() => (showDraftHandoff = !showDraftHandoff)}>
								{t('compose.sharedDraftHandoff')}
							</Button>
						{/if}
					</div>
					{#if showDraftHandoff && !compose.sharedDraftReadOnly}
						<div class="compose-draft-handoff" aria-label={t('compose.sharedDraftHandoff')}>
							<label for={`${uid}-draft-handoff`}>{t('compose.sharedDraftHandoffTo')}</label>
							<input id={`${uid}-draft-handoff`} type="search" bind:value={draftHandoffQuery}
								placeholder={t('compose.sharedDraftHandoffSearch')} oninput={() => void searchDraftHandoff()} />
							{#if draftHandoffBusy}<Spinner size={16} />{/if}
							{#each draftHandoffResults as member (member.id)}
								<button type="button" class:selected={draftHandoffTarget?.id === member.id}
									onclick={() => (draftHandoffTarget = member)}>
									<strong>{member.displayName || member.email}</strong><span>{member.email}</span>
								</button>
							{/each}
							<Button size="sm" variant="primary" disabled={!draftHandoffTarget || draftHandoffBusy || writeBlocked} onclick={handoffSharedDraft}>
								{t('compose.sharedDraftHandoffConfirm')}
							</Button>
							{#if draftHandoffError}<p class="compose-draft-handoff__error" role="alert">{draftHandoffError}</p>{/if}
						</div>
					{/if}
				{/if}
				{#if mailboxError}
					<div class="compose-banner compose-banner--error" role="alert">
						<span>{mailboxError}</span>
						{#if pendingReply}
							<Button size="sm" variant="ghost" disabled={checkingReply} onclick={() => void loadMailboxes()}>
								{t('common.retry')}
							</Button>
						{/if}
					</div>
				{/if}

				<div class="cp-field">
					<label class="cp-label" for={`${uid}-from`}>{t('compose.from_label')}</label>
					<select id={`${uid}-from`} class="cp-input cp-input--select" value={fromSelectValue} disabled={sharedSenderLocked} aria-describedby={`${uid}-sender`}
						onchange={(event) => handleFromSelectChange(event.currentTarget)}>
						{#if draftOnlyMailbox}
							<option disabled value="">{t('inbox.view.drafts')} · {draftOnlyMailbox.name}</option>
						{:else if !fromSelectValue}
							<option disabled value="">{t('compose.reselect_sender')}</option>
						{/if}
						{#each senderOptions as sender (sender.identity.key)}
							<optgroup label={sender.identity.label}>
								<option value={sender.value} disabled={!canSelectSender(sender)}>{sender.label}</option>
							</optgroup>
						{/each}
					</select>
					<svg class="cp-select-caret" width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" aria-hidden="true"><path d="m6 9 6 6 6-6"></path></svg>
				</div>
				<p class="cp-from-caption" id={`${uid}-sender`} role="status" aria-live="polite" aria-atomic="true">
					{#if draftOnlyMailbox}
						{t('compose.mailtip.no_send_as', { address: draftOnlyMailbox.name })}
					{:else if activeSender}
						<span data-identity={activeSender.identity.key}>{activeSender.identity.label}</span>
						{#if activeSender.caption}<span>{activeSender.caption}</span>{/if}
					{/if}
				</p>

				{#snippet galDropdown(target: 'to' | 'cc' | 'bcc')}
					{#if compose.galShow && compose.galTarget === target}
						<div class="gal-dropdown" id={`cmp-gal-${target}`} role="listbox">
							<!-- Personal contact groups (flat index 0..G) -->
							{#each compose.groupSuggestions as g, gi (g)}
								<button type="button" class="gal-item gal-item--group" id={`cmp-gal-${target}-${gi}`} role="option" aria-selected={compose.galActive === gi} class:gal-item--active={compose.galActive === gi} data-source="group" data-visibility="members" onclick={() => compose.pickGroup(g)}>
									<span class="gal-group-mark"><Icon name="Users" size={14} /></span>
									<strong>{g.name}</strong>
									<span class="gal-item-meta">{t('contacts.group.member_count', { count: String(g.memberCount) })}</span>
									<span class="recipient-badge recipient-badge--group">{recipientBadgeText('group', 'members')}</span>
								</button>
							{/each}
							<!-- Personal contacts (flat index G..G+P) -->
							{#each compose.personalResults as c, pi (c)}
								{@const idx = compose.groupSuggestions.length + pi}
								<button type="button" class="gal-item" id={`cmp-gal-${target}-${idx}`} role="option" aria-selected={compose.galActive === idx} class:gal-item--active={compose.galActive === idx} data-source="local" data-visibility="local" onclick={() => compose.pickPersonalContact(c)}>
									<span class="gal-item-row">
										<strong>{c.displayName || `${c.firstName ?? ''} ${c.lastName ?? ''}`.trim()}</strong>
										<span class="recipient-badge recipient-badge--local">{recipientBadgeText('local', 'local')}</span>
									</span>
									<span>{compose.contactPrimaryEmail(c)}</span>
								</button>
							{/each}
							<!-- Cached past recipients (flat index G+P..G+P+C), each with a remove (X) -->
							{#each compose.cacheSuggestions as s, ci (s)}
								{@const idx = compose.groupSuggestions.length + compose.personalResults.length + ci}
								{@const src = compose.cacheSuggestionSource(s)}
								{@const vis = compose.cacheSuggestionVisibility(s)}
								<div class="gal-item gal-item--cache" id={`cmp-gal-${target}-${idx}`} role="option" aria-selected={compose.galActive === idx} class:gal-item--active={compose.galActive === idx} data-source={src} data-visibility={vis}>
									<button type="button" class="gal-cache-pick" onclick={() => compose.pickCacheSuggestion(s)}>
										<span class="gal-item-row">
											<strong>{s.name || s.email}</strong>
											<span class="recipient-badge" class:recipient-badge--directory={src === 'directory'} class:recipient-badge--local={src === 'local'} class:recipient-badge--external={src === 'external'}>{recipientBadgeText(src, vis)}</span>
										</span>
										{#if s.name}<span>{s.email}</span>{/if}
									</button>
									<button type="button" class="gal-cache-x" aria-label={t('compose.removeRecipient', { email: s.email })} onclick={(e) => compose.forgetSuggestion(s.email, e)}>
										<Icon name="X" size={13} />
									</button>
								</div>
							{/each}
							<!-- GAL results (flat index G+P+C..end) -->
							{#if compose.galError}
								<div class="gal-item gal-item-error">{t('compose.searchUnavailable')}</div>
							{:else}
								{#each compose.galResults as c, ri (c)}
									{@const idx = compose.groupSuggestions.length + compose.personalResults.length + compose.cacheSuggestions.length + ri}
									{@const src = c.source === 'local' ? 'local' : 'directory'}
									{@const vis = c.visibility === 'local' || c.visibility === 'org' ? c.visibility : src === 'directory' ? 'org' : 'local'}
									<button type="button" class="gal-item" id={`cmp-gal-${target}-${idx}`} role="option" aria-selected={compose.galActive === idx} class:gal-item--active={compose.galActive === idx} data-source={src} data-visibility={vis} onclick={() => compose.pickContact(c)}>
										<span class="gal-item-row">
											<strong>{c.displayName || `${c.firstName ?? ''} ${c.lastName ?? ''}`.trim()}</strong>
											<span class="recipient-badge" class:recipient-badge--directory={src === 'directory'} class:recipient-badge--local={src === 'local'}>{recipientBadgeText(src, vis)}</span>
										</span>
										<span>{compose.contactPrimaryEmail(c)}</span>
									</button>
								{/each}
							{/if}
						</div>
					{/if}
				{/snippet}

				<div class="compose-fields" inert={awaitingSender}>
				<div class="cp-field gal-wrap">
					<label class="cp-label" for={`${uid}-to`}>{t('compose.to')}</label>
					<input id={`${uid}-to`} class="cp-input" class:cp-input--error={formErrors.to} type="text" bind:value={compose.to} maxlength="254" placeholder={t('compose.to_placeholder')}
						role="combobox" aria-autocomplete="list" aria-expanded={compose.galShow && compose.galTarget === 'to'} aria-controls="cmp-gal-to" aria-activedescendant={compose.galShow && compose.galTarget === 'to' && compose.galActive >= 0 ? `cmp-gal-to-${compose.galActive}` : undefined}
						oninput={(e) => compose.onGalInput('to', e.currentTarget.value, e.currentTarget.selectionStart)} onfocus={() => compose.focusRecipient('to')} onkeydown={(e) => compose.onGalKeydown('to', e)} />
					{#if formErrors.to}<span class="cp-field-error">{formErrors.to}</span>{/if}
					{#if !showCc || !showBcc}
						<span class="cp-reveal-btns">
							{#if !showCc}
								<button type="button" class="cp-reveal-btn" onclick={() => revealRecipient('cc')}>{t('compose.cc')}</button>
							{/if}
							{#if !showBcc}
								<button type="button" class="cp-reveal-btn" onclick={() => revealRecipient('bcc')}>{t('compose.bcc')}</button>
							{/if}
						</span>
					{/if}
					{@render galDropdown('to')}
				</div>

				{#if showCc}
					<div class="cp-field gal-wrap">
						<label class="cp-label" for={`${uid}-cc`}>{t('compose.cc')}</label>
						<input id={`${uid}-cc`} class="cp-input" type="text" bind:value={compose.cc}
							role="combobox" aria-autocomplete="list" aria-expanded={compose.galShow && compose.galTarget === 'cc'} aria-controls="cmp-gal-cc" aria-activedescendant={compose.galShow && compose.galTarget === 'cc' && compose.galActive >= 0 ? `cmp-gal-cc-${compose.galActive}` : undefined}
							oninput={(e) => compose.onGalInput('cc', e.currentTarget.value, e.currentTarget.selectionStart)} onfocus={() => compose.focusRecipient('cc')} onkeydown={(e) => compose.onGalKeydown('cc', e)} />
						{@render galDropdown('cc')}
					</div>
				{/if}

				{#if showBcc}
					<div class="cp-field gal-wrap">
						<label class="cp-label" for={`${uid}-bcc`}>{t('compose.bcc')}</label>
						<input id={`${uid}-bcc`} class="cp-input" type="text" bind:value={compose.bcc}
							role="combobox" aria-autocomplete="list" aria-expanded={compose.galShow && compose.galTarget === 'bcc'} aria-controls="cmp-gal-bcc" aria-activedescendant={compose.galShow && compose.galTarget === 'bcc' && compose.galActive >= 0 ? `cmp-gal-bcc-${compose.galActive}` : undefined}
							oninput={(e) => compose.onGalInput('bcc', e.currentTarget.value, e.currentTarget.selectionStart)} onfocus={() => compose.focusRecipient('bcc')} onkeydown={(e) => compose.onGalKeydown('bcc', e)} />
						{@render galDropdown('bcc')}
					</div>
				{/if}

				{#if hasAnyRecipient}
					<section class="cp-confirm-summary" data-testid="recipient-confirmation" aria-label={t('compose.confirm_recipients')}>
						{#if recipientConfirmation.to.length > 0}
							<div class="cp-confirm-row" data-recipient-section="to">
								<span class="cp-confirm-label">{t('compose.to')}</span>
								<div class="cp-confirm-chips">
									{#each recipientConfirmation.to as r, i (`to-${r.email}-${i}`)}
										<span class="cp-confirm-chip" data-source={r.source} data-visibility={r.visibility}>
											<span class="cp-confirm-name">{r.displayName}</span>
											{#if r.displayName !== r.email}<span class="cp-confirm-email">{r.email}</span>{/if}
											<span class="recipient-badge" class:recipient-badge--directory={r.source === 'directory'} class:recipient-badge--local={r.source === 'local'} class:recipient-badge--group={r.source === 'group'} class:recipient-badge--external={r.source === 'external'}>{recipientBadgeText(r.source, r.visibility)}</span>
										</span>
									{/each}
								</div>
							</div>
						{/if}
						{#if recipientConfirmation.cc.length > 0}
							<div class="cp-confirm-row" data-recipient-section="cc">
								<span class="cp-confirm-label">{t('compose.cc')}</span>
								<div class="cp-confirm-chips">
									{#each recipientConfirmation.cc as r, i (`cc-${r.email}-${i}`)}
										<span class="cp-confirm-chip" data-source={r.source} data-visibility={r.visibility}>
											<span class="cp-confirm-name">{r.displayName}</span>
											{#if r.displayName !== r.email}<span class="cp-confirm-email">{r.email}</span>{/if}
											<span class="recipient-badge" class:recipient-badge--directory={r.source === 'directory'} class:recipient-badge--local={r.source === 'local'} class:recipient-badge--group={r.source === 'group'} class:recipient-badge--external={r.source === 'external'}>{recipientBadgeText(r.source, r.visibility)}</span>
										</span>
									{/each}
								</div>
							</div>
						{/if}
						{#if recipientConfirmation.bcc.length > 0}
							<div class="cp-confirm-bcc" data-recipient-section="bcc">
								<div class="cp-confirm-row">
									<span class="cp-confirm-label cp-confirm-label--bcc">{t('compose.bcc')}</span>
									<div class="cp-confirm-chips">
										{#each recipientConfirmation.bcc as r, i (`bcc-${r.email}-${i}`)}
											<span class="cp-confirm-chip cp-confirm-chip--bcc" data-source={r.source} data-visibility={r.visibility}>
												<span class="cp-confirm-name">{r.displayName}</span>
												{#if r.displayName !== r.email}<span class="cp-confirm-email">{r.email}</span>{/if}
												<span class="recipient-badge" class:recipient-badge--directory={r.source === 'directory'} class:recipient-badge--local={r.source === 'local'} class:recipient-badge--group={r.source === 'group'} class:recipient-badge--external={r.source === 'external'}>{recipientBadgeText(r.source, r.visibility)}</span>
											</span>
										{/each}
									</div>
								</div>
								<span class="cp-confirm-bcc-note">{t('compose.confirm_bcc_note')}</span>
							</div>
						{/if}
					</section>
				{/if}

				{#if otherWarnings.length > 0}
					<div class="mailtips">
						{#each otherWarnings as w, i (`${w.type}-${i}`)}
							<div class="mailtip-badge" class:mailtip-warn={w.type === 'large_audience'} class:mailtip-ext={w.type === 'external_recipient'} class:mailtip-err={w.type === 'no_send_as'}>
								{#if w.type === 'large_audience'}{w.message}
								{:else if w.type === 'external_recipient'}{t('compose.mailtip.external', { recipient: w.recipient })}
								{:else if w.type === 'no_send_as'}{w.message}
								{/if}
							</div>
						{/each}
					</div>
				{/if}

				<!-- QoL #7: ONE consolidated out-of-office advisory. Expandable per-person,
				     polite live region, dismissible per compose session (no re-nag on
				     refocus), never blocks Send. -->
				{#if oooWarnings.length > 0 && !oooDismissed}
					<div class="ooo-advisory" role="status" aria-live="polite">
						<button class="ooo-advisory__head" aria-expanded={oooExpanded} onclick={() => (oooExpanded = !oooExpanded)}>
							<Icon name={oooExpanded ? 'ChevronDown' : 'ChevronRight'} size={14} />
							<span>{t('compose.ooo_summary', { count: String(oooWarnings.length) })}</span>
						</button>
						<IconButton label={t('compose.ooo_dismiss')} variant="ghost" size="sm" onclick={() => (oooDismissed = true)}>
							<Icon name="X" size={13} />
						</IconButton>
						{#if oooExpanded}
							<ul class="ooo-advisory__list">
								{#each oooWarnings as w, i (`${w.recipient}-${i}`)}
									<li>
										{#if w.until}
											{t('compose.ooo_person_until', { recipient: w.recipient, date: formatOooDate(w.until) })}
										{:else}
											{t('compose.ooo_person_indefinite', { recipient: w.recipient })}
										{/if}
									</li>
								{/each}
							</ul>
						{/if}
					</div>
				{/if}

				<!-- DLP compose-time policy tip: dry-run of the SAME dlp_check seam
				     send() enforces (dlp_evaluate_draft), so this can never disagree
				     with the send-time verdict. warn/quarantine/notify_admin render
				     as an advisory (dismissible per policy hit); only 'block' disables
				     Send below and is never dismissible. -->
				{#if dlpShown}
					<div class="dlp-tip" class:dlp-tip--block={dlpTier === 'block'}
						role={dlpTier === 'block' ? 'alert' : 'status'}
						aria-live={dlpTier === 'block' ? 'assertive' : 'polite'}>
						<Icon name={dlpTier === 'block' ? 'ShieldAlert' : 'Shield'} size={14} />
						<span>
							{dlpTier === 'block'
								? t('compose.dlp_blocked', { policy: compose.dlpTip.policyName ?? '' })
								: t('compose.dlp_warn', { policy: compose.dlpTip.policyName ?? '' })}
						</span>
						{#if dlpTier !== 'block'}
							<IconButton label={t('compose.dlp_dismiss')} variant="ghost" size="sm" onclick={() => (dlpDismissed = true)}>
								<Icon name="X" size={13} />
							</IconButton>
						{/if}
					</div>
				{/if}

				<div class="cp-field">
					<label class="cp-label" for={`${uid}-subject`}>{t('compose.subject')}</label>
					<input id={`${uid}-subject`} class="cp-input cp-input--subject" class:cp-input--error={formErrors.subject} type="text" bind:value={compose.subject} maxlength="998" />
					{#if formErrors.subject}<span class="cp-field-error">{formErrors.subject}</span>{/if}
				</div>

				<!-- WAVE-5 #2: a DONE inline image renders in the body itself (no chip —
				     it would be a confusing duplicate); a FAILED one strips its body
				     placeholder (ComposeScreen's $effect above) and lands here instead,
				     reusing this list's retry/remove UI unchanged. -->
				{#if compose.attachments.some((a) => !a.inline || a.status === 'failed')}
					<div class="attachments-list">
						{#each compose.attachments.filter((a) => !a.inline || a.status === 'failed') as att (att.uploadId ?? `${att.blobId}-${att.name}`)}
							{@const status = att.status ?? 'done'}
							{@const i = compose.attachments.indexOf(att)}
							<div class="att-item" class:att-item--failed={status === 'failed'}>
								<div class="att-item__row">
									<span class="att-name">{att.name}</span>
									<span class="att-size">{formatBytes(att.size)}</span>
									{#if status === 'failed'}
										<span class="att-failed-label">{t('compose.uploadChipFailed')}</span>
										<button type="button" class="att-retry"
											onclick={() => att.uploadId && compose.retryUpload(att.uploadId)}>
											{t('compose.uploadRetry')}
										</button>
									{/if}
									<!-- Cancel-X while in flight (aborts the XHR + removes the chip,
									     un-gating Send); plain remove once done/failed. -->
									<button type="button" class="att-remove"
										aria-label={status === 'preparing' || status === 'uploading'
											? t('compose.uploadCancel', { name: att.name })
											: t('compose.removeAttachment', { name: att.name })}
										onclick={() => { edited(); compose.removeAttachment(i); }}>×</button>
								</div>
								{#if status === 'preparing'}
									<!-- Whole-file SHA-256 digest blocks before progress can start. -->
									<Progress value={0} indeterminate label={t('compose.uploadPreparing', { name: att.name })} />
								{:else if status === 'uploading'}
									<Progress value={att.progress ?? 0} label={t('compose.uploadProgressOf', { name: att.name })} />
								{/if}
							</div>
						{/each}
					</div>
					<span class="attach-total" class:attach-total--over={compose.attachmentBytes > MAX_ATTACH_BYTES}>{t('compose.attachmentTotal', { used: formatBytes(compose.attachmentBytes) })}</span>
				{/if}

				<div class="drop-zone" role="button" tabindex="0"
					onclick={() => document.getElementById(`${uid}-file`)?.click()}
					onkeydown={(e) => { if (e.key === 'Enter' || e.key === ' ') { e.preventDefault(); document.getElementById(`${uid}-file`)?.click(); } }}
					ondragover={(e) => e.preventDefault()}
					ondrop={async (e) => { e.preventDefault(); e.stopPropagation(); dragActive = false; await onFiles(e.dataTransfer?.files ?? null); }}>
					{#if compose.uploading}
						<span class="drop-zone-label"><Spinner size={16} />{t('compose.uploading')}</span>
					{:else}
						<span class="drop-zone-label"><Icon name="Paperclip" size={14} />{t('compose.dropFiles')}</span>
					{/if}
					<input id={`${uid}-file`} type="file" multiple hidden disabled={compose.uploading}
						onchange={async (e) => await onFiles((e.target as HTMLInputElement).files)} />
				</div>

				{#if compose.failedUploads.length > 0}<p class="compose-error-text">{t('compose.uploadFailed', { names: compose.failedUploads.join(', ') })}</p>{/if}

				<div class="editor-container">
					<RichTextEditorToolbar editor={tipTapEditor} onInlineImageFile={stageInlineImage} />
					<RichTextEditor bind:this={editorRef} content={compose.bodyHtml} placeholder={t('compose.body_placeholder')}
						onUpdate={handleUpdate} onEditorReady={handleEditorReady} onEditorEscape={handleDialogKeydown}
						onMentionPick={(label, email) => compose.mentionRecipient(label, email)}
						onInlineImageFile={stageInlineImage} onNonInlineFiles={onNonInlineFiles} inlineUploads={inlineUploads} />
				</div>

				{#if replyContextFailed}<span class="reply-context-indicator">{t('compose.replyContextUnavailable')}</span>{/if}
				{#if unsupportedReply}<p class="compose-error-text" role="alert">{t('compose.replyContextUnavailable')}</p>{/if}
				{#if error && !filing && !pendingInline}<p class="compose-error-text" role="alert">{error}</p>{/if}

				{#if writeState === 'queued' && compose.queuedSummary}
					<div role="status" class="queued-summary">
						<span>{t('mail.submission_queued')}</span>
						<span>{t('compose.from_label')} <bdi>{compose.queuedSummary.sender}</bdi></span>
						{#each compose.queuedSummary.files as file (file)}
							<span><Icon name="Paperclip" size={14} /> <bdi>{file.name}</bdi> ({formatBytes(file.size)})</span>
						{/each}
					</div>
				{/if}
				<div class="sj-send-bar">
					<Button variant="primary" size="sm"
						disabled={scheduledLabels || unsupportedReply || !fromSelectValue || sensitivityBlocked || !!encryptionError || !compose.to.trim() || writeBlocked || exitSaveBusy || compose.uploading || compose.expandingGroup || compose.sharedDraftReadOnly || (compose.dlpTip.violated && compose.dlpTip.action === 'block')}
						onclick={handleSend}>

						<Icon name="Send" size={14} />
						{sending || writeState === 'sending' ? t('compose.sending') : scheduleMode !== 'now' ? t('compose.scheduleSend') : t('compose.send')}
					</Button>
					{#if sensitivityBlocked}
						<span class="send-upload-gate" role="status">{t('sensitivity.refused')}</span>
					{:else if compose.uploading && compose.batchTotal > 0}
						<span class="send-upload-gate" role="status">
							{t('compose.uploadingOf', {
								n: String(Math.min(compose.batchDone + 1, compose.batchTotal)),
								m: String(compose.batchTotal)
							})}
						</span>
					{:else if compose.dlpTip.violated && compose.dlpTip.action === 'block'}
						<span class="send-upload-gate" role="status">{t('compose.dlp_send_gate')}</span>
					{/if}
					<IconButton label={t('compose.attach')} onclick={triggerFilePicker} variant="ghost" size="sm">
						<Icon name="Paperclip" size={16} />
					</IconButton>
					<span class="cp-sig-anchor">
						<IconButton label={t('compose.insertSignature')} data-testid="insert-signature-btn" variant="ghost" size="sm"
							onclick={() => (showSignatureMenu = !showSignatureMenu)}>
							<Icon name="PenTool" size={16} />
						</IconButton>
						{#if showSignatureMenu}
							<div class="cp-sig-menu" role="menu">
								{#if compose.signatures.length === 0}
									<span class="cp-sig-empty">{t('compose.noSignatures')}</span>
								{:else}
									{#each compose.signatures as sig (sig.id)}
										<button type="button" class="cp-sig-item" role="menuitem"
											data-testid="sig-item-{sig.id}"
											aria-current={compose.selectedSignatureId === sig.id ? 'true' : undefined}
											onclick={() => insertSignature(sig)}>{sig.alias_email}</button>
									{/each}
								{/if}
							</div>
						{/if}
					</span>
					<span class="cp-sig-anchor">
						<IconButton label={t('templates.insert')} data-testid="insert-template-btn" variant="ghost" size="sm"
							onclick={() => (showTemplateMenu = !showTemplateMenu)}>
							<Icon name="FileText" size={16} />
						</IconButton>
						{#if showTemplateMenu}
							<div class="cp-sig-menu" role="menu">
								{#if templates.length === 0}
									<span class="cp-sig-empty">{t('templates.none')}</span>
								{:else}
									{#each templates as tpl (tpl.id)}
										<button type="button" class="cp-sig-item" role="menuitem"
											data-testid="tpl-item-{tpl.id}"
											onclick={() => insertTemplate(tpl)}>{tpl.name}</button>
									{/each}
								{/if}
							</div>
						{/if}
					</span>
					<span class="send-bar-spacer"></span>
					{#if (writeState === 'queued' && !compose.queuedSummary) || writeState === 'draft' || writeState === 'unknown'}
						<span role="status" class="send-upload-gate">
							{writeState === 'queued' ? t('mail.submission_queued')
								: writeState === 'draft' ? t('mail.draft_queued') : t('mail.write_unknown')}
						</span>
					{:else if writeState !== 'queued' && (compose.draftSaveError || localSaveError)}
						<span class="draft-save-error" role="button" tabindex="0" onclick={() => { void saveDraft(); }} onkeydown={(e) => { if (e.key === 'Enter' || e.key === ' ') { e.preventDefault(); void saveDraft(); } }}>
							{t('compose.draftNotSaved')}</span>
					{/if}
					<IconButton label={t('compose.discard')} onclick={discard} disabled={discardBlocked} variant="ghost" size="sm">
						<Icon name="Trash2" size={16} />
					</IconButton>
				</div>

				{#if !filing && !pendingInline}{@render undoBar()}{/if}
				</div>
			</div>

			<!-- ─── Options Sidebar ─── -->
			<div class="sj-compose-options" inert={awaitingSender} data-testid="compose-options">
				{#if $organizationTemplates.length && tipTapEditor && !compose.sharedDraftReadOnly}
					<Button variant="secondary" aria-haspopup="dialog"
						onclick={() => (showOrganizationTemplates = true)}>
						{t('orgTemplates.title')}
					</Button>
				{/if}

				<!-- Task 5: Delivery -->
				<h3 class="cp-section-head">{t('compose.delivery')}</h3>
				{#if !filing && !submitOnly && !draftOnlyMailbox}
					{#key compose.sentCopy}
						<SentCopyPicker bind:this={sentCopyPicker} copy={compose.sentCopy} disabled={writeBlocked} scheduled={scheduleMode !== 'now'} />
					{/key}
				{/if}
				<label class="cp-opt-row">
					<span class="cp-opt-cap">{t('compose.when')}</span>
					<Select options={scheduleOptions} value={scheduleMode} onchange={(e) => {
						const v = e.currentTarget.value;
						if (v !== 'now' && v !== 'mon8' && v !== 'fri17' && v !== 'custom') return;
						scheduleMode = v;
						if (v === 'now') {
							compose.scheduledAt = '';
						} else if (v === 'mon8') {
							const d = new Date();
							d.setDate(d.getDate() + ((8 - d.getDay() + 7) % 7 || 7));
							d.setHours(8, 0, 0, 0);
							setScheduledAt(d);
						} else if (v === 'fri17') {
							const d = new Date();
							d.setDate(d.getDate() + ((5 - d.getDay() + 7) % 7 || 7));
							d.setHours(17, 0, 0, 0);
							setScheduledAt(d);
						}
					}} />
				</label>
				{#if scheduleMode === 'custom'}
					<div class="cp-custom-picker">
						<DateTimePicker value={scheduledAtDate} onConfirm={setScheduledAt} confirmLabel={t('compose.setSchedule')} />
					</div>
				{/if}
				<Switch label={t('compose.read_receipt')} checked={compose.readReceipt} onchange={() => (compose.readReceipt = !compose.readReceipt)} />
				<SensitivityPicker {compose} disabled={writeBlocked || exitSaveBusy} onChange={edited} />
				{#if encryptionRequested}
					<p class="cp-smime-hint" role={encryptionError ? 'alert' : 'status'}>
						{encryptionError ? t(`protection.${encryptionError.code}`) : t('protection.requested')}
						{t('protection.draft')}
					</p>
				{/if}

				<!-- Mail submission cannot create a calendar invitation or book a room. -->
				<h3 class="cp-section-head">{t('compose.meeting')}</h3>
				<Switch label={t('compose.includeMeeting')} checked={false} disabled />

				<!-- Task 7: Tag on send -->
				<h3 class="cp-section-head">{t('compose.tagOnSend')}</h3>
				{#if scheduledLabels}<p role="alert">{t('compose.tagOnSend')} · {t('compose.sentCopySchedule')}</p>{/if}
				<div class="cp-tag-chips">
					{#each userTags(compose.mailboxes).filter(tag => !tag.parentId) as tag (tag.id)}
						{@const selected = compose.sendTags.includes(tag.id)}
						<button type="button" aria-pressed={selected} class="cp-tag-chip-btn"
							disabled={submitOnly || !!draftOnlyMailbox || writeBlocked ||
								(!selected && (scheduleMode !== 'now' || !compose.sentCopy.canLabel(tag.id)))}
							style="outline: {selected ? '1.5px solid var(--border-accent)' : 'none'}" onclick={() => toggleSendTag(tag.id)}>
							<Tag label={tag.name} color={tag.color as TagColor | undefined} dot={false} size="sm" />
						</button>
					{/each}
				</div>

				<!-- Task 8: More disclosure -->
				<button class="cp-disclosure" onclick={() => (showMore = !showMore)} aria-expanded={showMore}>
					{t('compose.moreOptions')}
					<Icon name={showMore ? 'ChevronUp' : 'ChevronDown'} size={14} />
				</button>
				{#if showMore}
					<div class="cp-more-panel">
						<Select label={t('compose.priority')}
							options={[{ value: 'high', label: 'High' }, { value: 'normal', label: 'Normal' }, { value: 'low', label: 'Low' }]}
							value={compose.priority}
							onchange={(e) => { compose.priority = (e.target as HTMLSelectElement).value as 'high' | 'normal' | 'low'; }} />
						<Switch label={t('compose.votingButtons')} checked={compose.useVoting} onchange={() => (compose.useVoting = !compose.useVoting)} />
	{#if compose.useVoting}
		<div class="cp-voting">
			<label class="cp-cat-label" for={`${uid}-vote-0`}>{t('compose.votingButtons')}</label>
			{#each compose.voteOptions as opt, i (i)}
				<div class="cp-vote-row">
					<Input id={i === 0 ? `${uid}-vote-0` : undefined} aria-label={t('compose.votingOption', { n: String(i + 1) })} value={opt} onchange={(e) => updateVoteOption(i, (e.target as HTMLInputElement).value)} placeholder={t('compose.voting_option_placeholder', { n: String(i + 1) })} />
					{#if compose.voteOptions.length > 1}
						<IconButton label={t('compose.removeOption')} variant="ghost" size="sm" onclick={() => removeVoteOption(i)}>
							<Icon name="X" size={13} />
						</IconButton>
					{/if}
					{#if i === compose.voteOptions.length - 1}
						<IconButton label={t('compose.voting_add')} variant="ghost" size="sm" onclick={addVoteOption}>
							<Icon name="PlusCircle" size={13} />
						</IconButton>
					{/if}
				</div>
			{/each}
		</div>
	{/if}
						<Switch label={t('compose.smime_encrypt')} description={t('protection.modes')}
							checked={compose.encryptionMode === 'smime'} disabled={writeBlocked || exitSaveBusy || encryptionError?.code === 'unsupported'}
							onchange={(event) => {
								compose.encryptionMode = event.currentTarget.checked ? 'smime' : 'standard';
								edited();
							}} />
						<Switch label={t('compose.smime_sign')} checked={compose.smimeSign} onchange={() => (compose.smimeSign = !compose.smimeSign)} />
						{#if compose.smimeSign && !hasDefaultCert}
							<p class="cp-smime-hint">{t('compose.smime_no_cert_hint')}</p>
						{/if}
						<Switch label={t('compose.plainTextOnly')} checked={compose.plainTextOnly} onchange={() => (compose.plainTextOnly = !compose.plainTextOnly)} />
						<div class="cp-categories">
							<label class="cp-cat-label" for={`${uid}-categories`}>{t('compose.categories')}</label>
							<div class="cp-cat-list">
								{#each compose.categories as cat (cat)}
									<span class="cp-cat-pill">{cat} <button type="button" aria-label={t('compose.removeCategory', { cat })} onclick={() => removeCategory(cat)}>×</button></span>
								{/each}
								<input id={`${uid}-categories`} type="text" placeholder={t('compose.addCategory')} bind:value={compose.newCategory}
									onkeydown={(e) => e.key === 'Enter' && (e.preventDefault(), addCategory())} />
							</div>
						</div>
					</div>
				{/if}

				<!-- Task 9: Assist panel -->
				<div class="cp-assist-section">
					<h3 class="cp-section-head">
						<Icon name="Sparkles" size={11} style="vertical-align:-1px;margin-right:4px;color:var(--accent)" />
						{t('compose.assist')}
					</h3>
					<div class="cp-assist-btns">
						<Button variant="secondary" size="sm" disabled={assistBusy} onclick={() => runAssist('draft')}>
							<Icon name="PenLine" size={13} />{t('compose.draftIt')}
						</Button>
						<Button variant="secondary" size="sm" disabled={assistBusy} onclick={() => runAssist('polish')}>
							<Icon name="Wand2" size={13} />{t('compose.polish')}
						</Button>
						<Button variant="secondary" size="sm" disabled={assistBusy} onclick={() => runAssist('translate')}>
							<Icon name="Languages" size={13} />{t('compose.translate')}
						</Button>
						<Button variant="secondary" size="sm" disabled={assistBusy} onclick={() => runAssist('shorten')}>
							<Icon name="AlignVerticalSpaceAround" size={13} />{t('compose.shorten')}
						</Button>
					</div>
					<p class="cp-assist-hint">{assistHint || t('compose.assistHint')}</p>
				</div>
			</div>
		</div>
	</div>
{/if}
{#if showOrganizationTemplates && session && !session.minimized && !exitPromptOpen && tipTapEditor && $organizationTemplates.length && !compose.sharedDraftReadOnly}
	<OrganizationTemplatePicker templates={$organizationTemplates} schema={tipTapEditor.schema}
		plainTextOnly={compose.plainTextOnly} onInsert={insertOrganizationTemplate}
		onClose={() => (showOrganizationTemplates = false)} />
{/if}
<Dialog
	open={!!session && !session.minimized && exitPromptOpen}
	title={t('compose.exit_title')}
	onClose={keepEditing}
>
	<p>{t('compose.exit_reason')}</p>
	{#if sensitivityBlocked}
		<p role="alert">{t('sensitivity.unavailable')}</p>
	{:else if encryptionRequested}
		<p role="alert">{t('protection.draft')}</p>
	{:else if exitSaveBusy}
		<p role="status">{t('compose.exit_saving')}</p>
	{:else if compose.provisionalDraftId || submitOnly || exitSaveOutcome !== 'idle'}
		<p class="compose-error-text" role="alert">
			{exitSaveOutcome === 'unknown' ? t('compose.exit_unknown')
				: exitSaveOutcome === 'blocked' || compose.provisionalDraftId || exitSaveForbidden ? t('compose.exit_blocked')
				: t('compose.exit_saveFailed')}
		</p>
	{/if}
	{#snippet footer()}
		<div class="draft-exit-actions">
		<Button variant="primary" size="sm" disabled={draftBlocked || exitSaveBusy || exitSaveOutcome !== 'idle' || writeBlocked || compose.uploading} onclick={() => { void attemptExitSave(); }}>
			{t('compose.exit_saveAndClose')}
		</Button>
		{#if exitSaveOutcome === 'failed' && !exitRetryBlocked}
			<Button variant="primary" size="sm" disabled={exitSaveBusy} onclick={() => { void attemptExitSave(); }}>
				{t('compose.exit_retrySave')}
			</Button>
		{/if}
		<span bind:this={exitKeepEditingWrap}>
			<Button variant="secondary" size="sm" onclick={keepEditing}>
				{t('compose.exit_keepEditing')}
			</Button>
		</span>
		<Button variant="secondary" size="sm" onclick={minimizeExitPrompt}>
			{t('compose.exit_minimize')}
		</Button>
		<Button variant="ghost" size="sm" disabled={discardBlocked} onclick={discardExitPrompt}>
			{t('compose.exit_discard')}
		</Button>
		</div>
	{/snippet}
</Dialog>

<!-- The minimized dock (bars for every minimized window, roving tabindex) is rendered
     ONCE by ComposeDock in +layout — not per compose instance. -->

<style>
	.draft-exit-actions {
		display: flex;
		flex-wrap: wrap;
		gap: var(--space-2);
		justify-content: flex-end;
		width: 100%;
	}
	.draft-exit-actions :global(button) { min-height: var(--touch-target-min); }

	.sj-compose-header { height: var(--topbar-height); flex: none; display: flex; align-items: center; gap: 10px; padding: 0 16px; border-bottom: 1px solid var(--border-default); }
	.sj-compose-title { font-size: var(--text-md); font-weight: 600; color: var(--text-primary); }
	.sj-compose-spacer { flex: 1; }
	.sj-compose-body { flex: 1; min-height: 0; display: flex; flex-direction: column; overflow-y: auto; }
	.sj-compose-body[hidden] { display: none; }
	.compose-fields { display: contents; }
	.sj-compose-main { position: relative; display: flex; flex-direction: column; padding: 8px clamp(12px, 3vw, 24px) 16px; }
	.sj-compose-options { width: 100%; border-top: 1px solid var(--border-default); background: var(--surface-sidebar); padding: 16px 16px 24px; display: flex; flex-direction: column; gap: 20px; }

	.compose-drop-overlay { position: absolute; inset: 8px; z-index: 20; display: flex; align-items: center; justify-content: center; border: 2px dashed var(--border-accent); background: var(--accent-subtle); border-radius: var(--radius-md); color: var(--text-accent); font-size: var(--text-md); font-weight: 500; pointer-events: none; }

	@media (min-width: 1024px) {
		.sj-compose-body { flex-direction: row; overflow: hidden; }
		.sj-compose-main { flex: 1; min-width: 0; overflow-y: auto; }
		.sj-compose-options { width: 312px; flex: none; border-top: none; border-left: 1px solid var(--border-default); overflow-y: auto; }
	}

	.cp-field { display: flex; align-items: center; gap: 10px; min-height: 38px; border-bottom: 1px solid var(--border-subtle); padding: 0 2px; position: relative; }
	.cp-label { width: 64px; flex: none; font-size: var(--text-sm); color: var(--text-caption); }
	.cp-input { flex: 1; border: none; outline: none; background: transparent; font-family: var(--font-sans); font-size: var(--text-sm); color: var(--text-primary); padding: 8px 0; border-radius: var(--radius-sm); }
	.cp-input:focus-visible { outline: none; box-shadow: var(--focus-ring); }
	.cp-input--select { cursor: pointer; appearance: none; font-family: var(--font-mono); font-size: var(--text-xs); padding-right: 22px; }
	.cp-input--select:focus-visible { outline: none; box-shadow: var(--focus-ring); }
	.cp-select-caret { position: absolute; right: 4px; top: 50%; transform: translateY(-50%); pointer-events: none; color: var(--text-tertiary); }
	.cp-input--subject { font-weight: 500; }
	.cp-input--error { border-color: var(--danger-solid) !important; }
	.cp-field-error { color: var(--danger-fg); font-size: var(--text-xs); display: block; margin-top: 2px; }
	.cp-from-caption {
		color: var(--text-secondary);
		font-size: var(--text-sm);
		margin: 0 0 var(--space-1);
		overflow-wrap: anywhere;
	}

	.cp-from-caption span { display: block; }
	.cp-reveal-btns { display: flex; gap: var(--space-2); }
	.cp-field:has(.cp-reveal-btns) .cp-input { min-width: 0; }
	.cp-reveal-btn { min-width: var(--space-6); min-height: var(--space-6); border: none; background: none; color: var(--text-accent); font-size: var(--text-xs); cursor: pointer; border-radius: var(--radius-sm); }

	@media (max-width: 767px), (pointer: coarse) {
		.cp-reveal-btn { min-width: var(--touch-target-min); min-height: var(--touch-target-min); }
	}
	.cp-reveal-btn:hover { text-decoration: underline; }
	.cp-reveal-btn:focus-visible { outline: none; box-shadow: var(--focus-ring); }

	.compose-banner { padding: 6px 12px; border-radius: var(--radius-md); font-size: var(--text-sm); font-weight: 500; margin-bottom: 4px; }
	.compose-banner--success { background: var(--success-bg); color: var(--success-fg); }
	.compose-banner--draft { background: var(--accent-subtle); color: var(--accent-fg-on-subtle); }
	.compose-banner--error { background: var(--danger-bg); color: var(--danger-fg); }
	.compose-shared-lease { display:flex; align-items:center; justify-content:space-between; gap:var(--space-2); }
	.compose-draft-handoff { display:grid; gap:var(--space-2); padding:var(--space-2); margin-bottom:var(--space-2); border:1px solid var(--border-default); border-radius:var(--radius-md); background:var(--surface-card); }
	.compose-draft-handoff input { min-height:36px; padding:0 var(--space-2); border:1px solid var(--border-default); border-radius:var(--radius-sm); background:var(--surface-card); color:var(--text-primary); }
	.compose-draft-handoff > button { display:grid; gap:var(--space-1); padding:var(--space-2); text-align:left; border:1px solid var(--border-default); border-radius:var(--radius-sm); background:var(--surface-card); color:var(--text-primary); }
	.compose-draft-handoff > button.selected { border-color:var(--border-accent); background:var(--surface-selected); }
	.compose-draft-handoff > button span { color:var(--text-secondary); font-size:var(--text-xs); }
	.compose-draft-handoff__error { color:var(--danger-fg); }
	.compose-error-text { color: var(--danger-fg); font-size: var(--text-sm); margin: 0; }

	.gal-wrap { position: relative; }
	.gal-dropdown { position: absolute; top: 100%; left: 0; right: 0; background: var(--surface-card); border: 1px solid var(--border-default); border-radius: var(--radius-md); box-shadow: var(--shadow-md); z-index: 10; max-height: 200px; overflow-y: auto; }
	.gal-item { display: flex; flex-direction: column; padding: 8px 12px; background: none; border: none; border-bottom: 1px solid var(--border-subtle); cursor: pointer; width: 100%; text-align: left; }
	.gal-item:hover, .gal-item--active { background: var(--surface-hover); }
	.gal-item:focus-visible { outline: none; box-shadow: var(--focus-ring); }
	.gal-item strong { font-size: var(--text-sm); color: var(--text-primary); }
	.gal-item span { font-size: var(--text-xs); color: var(--text-secondary); }
	.gal-item-row { display: inline-flex; align-items: center; gap: var(--space-2); width: 100%; }
	.gal-item-row strong { flex: 1; min-width: 0; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
	.gal-item-meta { font-size: var(--text-xs); color: var(--text-secondary); }
	.gal-item-error { padding: 8px 12px; color: var(--text-secondary); font-style: italic; font-size: var(--text-sm); cursor: default; }
	.gal-item--group { flex-direction: row; align-items: center; gap: 6px; }
	.gal-item--group strong { flex: 1; min-width: 0; }
	.gal-group-mark { display: inline-flex; color: var(--text-tertiary); }
	.gal-item--cache { flex-direction: row; align-items: center; gap: 4px; padding: 0; }
	.gal-cache-pick { flex: 1; min-width: 0; display: flex; flex-direction: column; align-items: flex-start; background: none; border: none; padding: 8px 4px 8px 12px; cursor: pointer; text-align: left; }
	.gal-cache-pick strong { font-size: var(--text-sm); color: var(--text-primary); }
	.gal-cache-pick span { font-size: var(--text-xs); color: var(--text-secondary); }
	.gal-cache-x { display: inline-flex; align-items: center; justify-content: center; width: 26px; height: 26px; margin-right: 6px; background: none; border: none; border-radius: var(--radius-sm); color: var(--text-tertiary); cursor: pointer; flex: none; }
	.gal-cache-x:hover { background: var(--surface-hover); color: var(--text-primary); }
	.gal-cache-x:focus-visible { outline: none; box-shadow: var(--focus-ring); }

	.recipient-badge { display: inline-flex; align-items: center; flex: none; padding: var(--space-0-5) var(--space-1); border-radius: var(--radius-sm); font-size: var(--text-2xs); font-weight: 500; line-height: 1.3; background: var(--surface-sidebar); color: var(--text-secondary); border: 1px solid var(--border-subtle); }
	.recipient-badge--directory { background: var(--accent-subtle); color: var(--accent-fg-on-subtle); border-color: var(--border-accent); }
	.recipient-badge--local { background: var(--surface-sidebar); color: var(--text-secondary); }
	.recipient-badge--group { background: var(--info-bg); color: var(--info-fg); border-color: transparent; }
	.recipient-badge--external { background: var(--warning-bg); color: var(--warning-fg); border-color: transparent; }

	.cp-confirm-summary { display: flex; flex-direction: column; gap: var(--space-1); padding: var(--space-2) 0; border-bottom: 1px solid var(--border-subtle); }
	.cp-confirm-row { display: flex; align-items: flex-start; gap: var(--space-2); }
	.cp-confirm-label { width: var(--space-16); flex: none; font-size: var(--text-2xs); font-weight: 600; color: var(--text-caption); text-transform: uppercase; letter-spacing: var(--tracking-caps); padding-top: var(--space-0-5); }
	.cp-confirm-label--bcc { color: var(--warning-fg); }
	.cp-confirm-chips { display: flex; flex-wrap: wrap; gap: var(--space-1); flex: 1; min-width: 0; }
	.cp-confirm-chip { display: inline-flex; align-items: center; gap: var(--space-1); padding: var(--space-0-5) var(--space-2); border-radius: var(--radius-sm); background: var(--surface-sidebar); border: 1px solid var(--border-subtle); font-size: var(--text-xs); color: var(--text-primary); }
	.cp-confirm-email { color: var(--text-secondary); }
	.cp-confirm-bcc { display: flex; flex-direction: column; gap: var(--space-0-5); margin-top: var(--space-1); padding: var(--space-1) var(--space-2); border-radius: var(--radius-sm); border: 1px dashed var(--border-default); background: var(--warning-bg); }
	.cp-confirm-chip--bcc { background: var(--surface-card); border-color: var(--border-default); }
	.cp-confirm-bcc-note { margin-left: calc(var(--space-16) + var(--space-2)); font-size: var(--text-2xs); color: var(--warning-fg); }

	.mailtips { display: flex; flex-wrap: wrap; gap: 4px; padding: 4px 0; }
	.mailtip-badge { font-size: var(--text-xs); padding: 2px 8px; border-radius: var(--radius-sm); line-height: 1.3; }
	.mailtip-warn { background: var(--warning-bg); color: var(--warning-fg); }
	.mailtip-ext { background: var(--info-bg); color: var(--info-fg); }
	.mailtip-err { background: var(--danger-bg); color: var(--danger-fg); }

	.attachments-list { display: flex; flex-wrap: wrap; gap: 4px; padding: 4px 0; }
	.att-item { display: inline-flex; flex-direction: column; gap: 2px; padding: 3px 8px; background: var(--surface-sidebar); border-radius: var(--radius-md); font-size: var(--text-xs); min-width: 140px; }
	.att-item--failed { border: 1px solid var(--danger-solid); }
	.att-item__row { display: inline-flex; align-items: center; gap: 4px; }
	.att-name { color: var(--text-primary); max-width: 150px; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
	.att-size { color: var(--text-secondary); }
	.att-failed-label { color: var(--danger-fg); }
	.att-retry { background: none; border: none; cursor: pointer; color: var(--text-accent); font-size: var(--text-xs); border-radius: var(--radius-sm); padding: 0 2px; }
	.att-retry:hover { text-decoration: underline; }
	.att-retry:focus-visible { outline: none; box-shadow: var(--focus-ring); }
	.send-upload-gate { font-size: var(--text-xs); color: var(--text-caption); }
	.queued-summary {
		display: flex;
		flex-wrap: wrap;
		gap: var(--space-2);
		overflow-wrap: anywhere;
		max-block-size: 6em;
		overflow: auto;
		color: var(--text-primary);
	}
	.att-remove { background: none; border: none; cursor: pointer; color: var(--text-secondary); font-size: var(--text-xs); border-radius: var(--radius-sm); }
	.att-remove:hover { color: var(--danger-fg); }
	.att-remove:focus-visible { outline: none; box-shadow: var(--focus-ring); }
	.attach-total { display: block; font-size: var(--text-xs); color: var(--text-caption); padding: 0 0 2px; }
	.attach-total--over { color: var(--danger-fg); }

	.drop-zone { padding: 6px; border: 2px dashed var(--border-default); border-radius: var(--radius-md); text-align: center; font-size: var(--text-sm); color: var(--text-secondary); cursor: pointer; margin: 4px 0; }
	.drop-zone:hover { border-color: var(--accent); background: var(--accent-subtle); }
	.drop-zone-label { display: inline-flex; align-items: center; gap: 6px; }
	.drop-zone:focus-visible { outline: none; box-shadow: var(--focus-ring); }

	.editor-container { flex: 1; display: flex; flex-direction: column; border: 1px solid var(--border-subtle); border-radius: var(--radius-md); overflow: hidden; min-height: 200px; margin-top: 4px; }
	.reply-context-indicator { color: var(--text-secondary); font-size: var(--text-xs); font-style: italic; padding: 4px 8px; display: block; }

	.sj-send-bar { display: flex; align-items: center; gap: 8px; padding-top: 10px; border-top: 1px solid var(--border-subtle); flex-wrap: wrap; flex: none; }
	.send-bar-spacer { flex: 1; }

	.cp-sig-anchor { position: relative; display: inline-flex; }
	.cp-sig-menu { position: absolute; bottom: 100%; left: 0; margin-bottom: 4px; min-width: 180px; display: flex; flex-direction: column; padding: 4px; background: var(--surface-card); border: 1px solid var(--border-default); border-radius: var(--radius-md); box-shadow: var(--shadow-md); z-index: 20; }
	.cp-sig-item { display: block; width: 100%; text-align: left; padding: 6px 10px; border: none; background: none; cursor: pointer; font-family: var(--font-mono); font-size: var(--text-xs); color: var(--text-primary); border-radius: var(--radius-sm); }
	.cp-sig-item:hover { background: var(--surface-hover); }
	.cp-sig-item:focus-visible { outline: none; box-shadow: var(--focus-ring); }
	.cp-sig-empty { padding: 6px 10px; font-size: var(--text-xs); color: var(--text-caption); }
	.cp-smime-hint { font-size: var(--text-sm); color: var(--text-caption); margin: var(--space-1) 0 0; }
	.draft-save-error { color: var(--danger-fg); font-size: var(--text-xs); font-weight: 500; cursor: pointer; text-decoration: underline; text-decoration-style: dotted; }

	.undo-toast { display: flex; align-items: center; gap: 8px; padding: 8px 12px; background: var(--surface-card); border: 1px solid var(--border-default); border-radius: var(--radius-md); box-shadow: var(--shadow-md); font-size: var(--text-sm); margin-top: 8px; }
	.undo-btn { border: none; background: none; color: var(--text-accent); font-size: var(--text-sm); font-weight: 500; cursor: pointer; }

	/* ─── Options sidebar styles ─── */
	.cp-section-head { font-size: var(--text-2xs); letter-spacing: var(--tracking-caps); text-transform: uppercase; color: var(--text-caption); font-weight: 600; padding: 0 0 8px; margin: 0; }
	.cp-opt-row { display: flex; align-items: center; gap: 8px; font-size: var(--text-sm); }
	.cp-opt-cap { width: 80px; color: var(--text-secondary); }

	.cp-custom-picker { margin-top: 8px; }

	.cp-tag-chips { display: flex; flex-wrap: wrap; gap: 6px; }
	.cp-tag-chip-btn { border: none; background: none; padding: 0; cursor: pointer; border-radius: var(--radius-sm); }
		.cp-tag-chip-btn:hover { opacity: 0.85; }
		.cp-tag-chip-btn:focus-visible { outline: none; box-shadow: var(--focus-ring); }

	.cp-disclosure { display: flex; align-items: center; gap: 6px; border: none; background: none; cursor: pointer; font-size: var(--text-sm); color: var(--text-secondary); padding: 2px 0; width: 100%; font-family: var(--font-sans); border-radius: var(--radius-sm); }
	.cp-disclosure:hover { color: var(--text-primary); }
	.cp-disclosure:focus-visible { outline: none; box-shadow: var(--focus-ring); }

	.cp-more-panel { display: flex; flex-direction: column; gap: 12px; }
	.cp-categories { display: flex; flex-direction: column; gap: 4px; }
	.cp-cat-label { font-size: var(--text-sm); color: var(--text-caption); display: block; margin-bottom: 4px; }
	.cp-cat-list { display: flex; flex-wrap: wrap; gap: 4px; align-items: center; }
	.cp-cat-pill { display: inline-flex; align-items: center; gap: 2px; padding: 2px 8px; background: var(--accent-subtle); color: var(--accent-fg-on-subtle); border-radius: var(--radius-full); font-size: var(--text-xs); font-weight: 500; }
	.cp-cat-pill button { background: none; border: none; cursor: pointer; color: inherit; font-size: var(--text-xs); padding: 0; border-radius: var(--radius-sm); }
	.cp-cat-pill button:focus-visible { outline: none; box-shadow: var(--focus-ring); }

		.cp-voting { display: flex; flex-direction: column; gap: 6px; }
		.cp-vote-row { display: flex; align-items: center; gap: 6px; }

	.cp-assist-section { border-top: 1px solid var(--border-subtle); padding-top: 16px; }
	.cp-assist-btns { display: flex; flex-wrap: wrap; gap: 6px; }
	.cp-assist-hint { font-size: var(--text-2xs); color: var(--text-caption); margin-top: 8px; line-height: 1.5; }

	/* QoL #7: consolidated out-of-office advisory banner. */
	.ooo-advisory { display: flex; align-items: center; flex-wrap: wrap; gap: 4px; padding: 6px 10px; margin: 4px 0; background: var(--info-bg); color: var(--info-fg); border-radius: var(--radius-md); font-size: var(--text-sm); }
	.ooo-advisory__head { display: inline-flex; align-items: center; gap: 6px; flex: 1; min-width: 0; border: none; background: none; cursor: pointer; color: inherit; font-family: var(--font-sans); font-size: var(--text-sm); text-align: left; padding: 0; border-radius: var(--radius-sm); }
	.ooo-advisory__head:focus-visible { outline: none; box-shadow: var(--focus-ring); }
	.ooo-advisory__list { flex-basis: 100%; margin: 4px 0 0; padding: 0 0 0 20px; display: flex; flex-direction: column; gap: 2px; font-size: var(--text-sm); }

	.dlp-tip { display: flex; align-items: center; gap: 6px; padding: 6px 10px; margin: 4px 0; background: var(--info-bg); color: var(--info-fg); border-radius: var(--radius-md); font-size: var(--text-sm); }
	.dlp-tip span { flex: 1; min-width: 0; }
	.dlp-tip--block { background: var(--danger-bg); color: var(--danger-fg); }

	@media (forced-colors: active) {
		.cp-input:focus-visible,
		.cp-input--select:focus-visible,
		.cp-reveal-btn:focus-visible {
			outline: 2px solid Highlight;
			outline-offset: -2px;
		}
	}
</style>
