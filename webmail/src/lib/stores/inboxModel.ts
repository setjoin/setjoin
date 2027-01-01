import type { Email, EmailAddress, Mailbox } from '$lib/types/jmap';
import { NO_MATCH_SENTINEL, type SearchFilter } from '$lib/stores/searchQuery';
import type { ViewId } from '$lib/components/mail/MailSidebar.svelte';
import { isSystemLocation, isUserTag } from '$lib/stores/tagHelpers';
import { composeSensitivity, type SensitivityChoice } from '$lib/mail/sensitivity';
import { escapeHTML, sanitizeHTML } from '$lib/sanitize';

/** A personal task may carry only the selected primary mailbox's full message key. */
export function taskFromEmail(email: Pick<Email, 'id' | 'receivedAt' | 'subject' | 'flagDueAt' | 'flagReminderAt'>, shared: boolean) {
	if (shared || !email.receivedAt) return null;
	return {
		title: email.subject || '(no subject)',
		linkedMessageId: email.id,
		linkedMessageReceivedAt: email.receivedAt,
		dueAt: email.flagDueAt,
		reminderAt: email.flagReminderAt,
	};
}

/** The Archive view id (A2). Archived mail = no location-group tag, not deleted. */
export const ARCHIVE_VIEW: ViewId = 'archive';

// Email/set accepts at most 1,000 recipients. Refuse an ambiguous projection
// as a whole: a comma in one address must never create another recipient.
const MAX_REPLY_RECIPIENTS = 1_000;

/** Pass only a full Email/get projection. A list row omits Reply-To and Cc. */
export function replyRecipients(
	email: Email,
	selfEmail: string,
	aliases: readonly string[] = [],
	all = false,
): { to: string[]; cc: string[] } {
	const empty = { to: [], cc: [] };
	const seen = new Set([selfEmail.trim().toLowerCase()]);
	for (const alias of aliases) {
		if (typeof alias === 'string') seen.add(alias.trim().toLowerCase());
	}
	const to: string[] = [];
	const cc: string[] = [];
	let hasDestination = false;
	function append(list: EmailAddress[] | undefined, target: string[]) {
		if (list == null) return true;
		if (!Array.isArray(list) || list.length > MAX_REPLY_RECIPIENTS) return false;
		for (const addr of list) {
			if (typeof addr?.email !== 'string' || addr.email.length > 998 || /[\r\n]/.test(addr.email)) return false;
			const value = addr.email.trim();
			if (!value) continue;
			if (!/^[^@\s,;<>"]+@[^@\s,;<>"]+$/.test(value)) return false;
			if (target === to) hasDestination = true;
			const key = value.toLowerCase();
			if (seen.has(key)) continue;
			seen.add(key);
			target.push(value);
			if (to.length + cc.length > MAX_REPLY_RECIPIENTS) return false;
		}
		return true;
	}
	if (!append(email.replyTo, to) || (!hasDestination && !append(email.from, to))) return empty;
	if (all) {
		if (!append(email.to, cc) || !append(email.cc, cc)) return empty;
		// On our own sent message, put the first other recipient in To.
		if (hasDestination && !to.length && cc.length) to.push(cc.shift()!);
	}
	return { to, cc };
}

export function replyAllRecipients(email: Email, selfEmail: string, aliases?: readonly string[]) {
	return replyRecipients(email, selfEmail, aliases, true);
}

function prefillBody(email: Email, action: 'forward' | 'resend') {
	const sensitivity = composeSensitivity(email);
	// Compose accepts HTML. Never seed restricted content, even if the user later changes the label.
	let body = '';
	if (sensitivity !== 'restricted') {
		const preview = action === 'forward' ? email.preview : '';
		body = (email.bodyHTML && sanitizeHTML(email.bodyHTML)) ||
			escapeHTML(email.bodyText || preview || '').replace(/\r\n?|\n/g, '<br>');
	}
	return { body, sensitivity };
}

export function forwardPrefill(email: Email) {
	return {
		subject: 'Fwd: ' + (email.subject ?? ''),
		...prefillBody(email, 'forward'),
	};
}

/**
 * Prefill for "Resend after NDR/bounce": a FRESH compose seeded with the
 * original message's recipients, subject (verbatim — NO Re:/Fwd: prefix), and
 * body (HTML preferred, else text). Deliberately carries NO original id: a
 * resend is a brand-new submission, never an un-bounce of the immutable (BZ012)
 * bounced queue row — reusing the Message-ID would collide dedup_key. Original
 * attachments are not re-attached (forward skips these too — out of scope).
 */
export function resendPrefill(email: Email): {
	to: string;
	cc: string;
	bcc: string;
	subject: string;
	body: string;
	sensitivity: SensitivityChoice;
} {
	const addrs = (list: EmailAddress[] | undefined): string =>
		(list ?? []).map((a) => a.email).filter(Boolean).join(', ');
	return {
		to: addrs(email.to),
		cc: addrs(email.cc),
		bcc: addrs(email.bcc),
		subject: email.subject ?? '',
		...prefillBody(email, 'resend'),
	};
}

/**
 * Sender-domain/local-part markers for machine-generated mail (monitoring
 * alerts, CI, delivery reports). Used as a fallback when the backend has not
 * set the explicit `mono` flag on the email.
 */
const MONO_SENDER_MARKERS = ['monitoring', 'alerts@', 'alert@', 'no-reply@', 'noreply@', '@ci.', 'mailer-daemon'];

/**
 * Whether the reading-pane body should render in mono (machine-generated mail
 * per mail-kit §6). Prefers the backend `mono` flag; falls back to a
 * sender-address heuristic for monitoring/CI/no-reply senders.
 */
export function isMonoBody(email: Email | null | undefined): boolean {
	if (!email) return false;
	if (email.mono === true) return true;
	const fromEmail = email.from?.[0]?.email?.toLowerCase();
	if (!fromEmail) return false;
	return MONO_SENDER_MARKERS.some((m) => fromEmail.includes(m));
}

/**
 * Input for computeListFilter — bundles all state needed to produce
 * the JMAP Email/query filter object for the current view + tag + search state.
 */
export interface ListFilterInput {
	view: ViewId;
	tagFilter: string | null;
	mailboxes: Mailbox[];
	searchFilter: SearchFilter;
	/**
	 * Focused/Other inbox-split tab (V078). Optional: when omitted the split is not
	 * applied (keeps the plain-view tests unchanged). Applied ONLY to the plain
	 * Inbox view — see the focus block in computeListFilter.
	 */
	focusTab?: 'focused' | 'other';
}

/** Counts computed from mailboxes for the MailSidebar (mail-kit §3). */
export interface MailCounts {
	inboxUnread: number;
	snoozedTotal: number;
	tagCounts: Record<string, number>;
}

/** System mailbox names that should not appear in tagCounts. `Other` is the
 *  Focused/Other split pile (V078) — surfaced via the list tabs, not a sidebar count. */
const SYSTEM_NAMES = new Set(['Snoozed', 'Scheduled', 'Muted', 'Other']);

/**
 * Compute sidebar counts from the mailbox list.
 *
 * Rules (mail-kit §3):
 * - inboxUnread = Inbox (role=inbox) unreadEmails count
 * - snoozedTotal = Snoozed (name='Snoozed') totalEmails (total, not unread)
 * - tagCounts[id] = totalEmails for each user label, excluding system tags.
 */
export function computeCounts(mailboxes: Mailbox[]): MailCounts {
	const inboxUnread = resolveViewMailbox('inbox', mailboxes)?.unreadEmails ?? 0;
	const snoozedTotal = mailboxes.find((m) => m.name === 'Snoozed')?.totalEmails ?? 0;
	const tagCounts: Record<string, number> = {};

	for (const mb of mailboxes) {
		if (!isUserTag(mb)) continue;
		if (SYSTEM_NAMES.has(mb.name)) continue;
		if (mb.totalEmails != null && mb.totalEmails > 0) {
			tagCounts[mb.id] = mb.totalEmails;
		}
	}

	return { inboxUnread, snoozedTotal, tagCounts };
}

/** Minimal thread shape for selectionFromUrl. */
export interface ThreadItem {
	id: string;
	emails: Array<{ id: string }>;
	expanded: boolean;
	muted: boolean;
}

/**
 * Map a ViewId to its corresponding mailbox.
 *
 * Rules (mail-kit reference *3, *4):
 * - inbox / sent / drafts / trash  lookup by role
 * - snoozed / scheduled            lookup by name
 * - archive / all                  no mailbox (filtered server-side: archive =
 *                                   no location-group tag; All Mail = unfiltered)
 */
export function resolveViewMailbox(view: ViewId, mailboxes: Mailbox[]): Mailbox | null {
	switch (view) {
		case 'inbox':
		case 'sent':
		case 'drafts':
		case 'trash':
			return mailboxes.find((m) => m.role === view && isSystemLocation(m)) ?? null;
		case 'snoozed':
			return mailboxes.find((m) => m.name === 'Snoozed') ?? null;
		case 'scheduled':
			return mailboxes.find((m) => m.name === 'Scheduled') ?? null;
		case 'starred':
		case 'archive':
		case 'all':
			return null;
	}
}

/**
 * Whether a selected mailbox is an explicit destination that replaces the All
 * Mail scope (e.g. `in:Trash` or `in:Spam`).
 *
 * `role` is derived from the tag name only, so an ordinary user label named
 * "Archive" reports role="archive" even though it is not a system location.
 * `tag_type='user'` is visible as mayRename/mayDelete on the JMAP Mailbox; and
 * Archive itself is not a destination here — the Archive view is `inArchive`
 * (the absence of a location tag), never a mailbox. Such labels must narrow
 * All Mail instead of escaping its scope.
 */
function isExplicitAllMailDestination(mailbox: Mailbox | undefined): boolean {
	return mailbox?.role !== 'archive' && isSystemLocation(mailbox);
}

/**
 * Compute the JMAP Email/query filter implementing mail-kit *4 precedence:
 *
 * 1. Search-operator `tag:<name>` (`searchFilter.inMailbox`) wins over everything.
 * 2. Sidebar tag filter (`tagFilter`) wins over the view, **except** that it
 *    does **not** override the Trash view (Trash always shows its own mailbox).
 * 3. Otherwise, resolve the view to a mailbox via `resolveViewMailbox`.
 * 4. All Mail uses its own server scope. Labels narrow it, while an explicit
 *    location (including Trash or Spam) selects that destination instead.
 * 5. Bare text and `from:` search fragments are AND-merged into the filter.
 */
export function computeListFilter(input: ListFilterInput): Record<string, unknown> {
	const { view, tagFilter, mailboxes, searchFilter, focusTab } = input;

	let inMailbox: string | undefined;
	// Archive (A2) is filtered by tag-absence, not a backing mailbox, so it cannot
	// set inMailbox. It applies only when neither a search tag: nor a sidebar tag
	// filter overrides the view (both take precedence, like every other view).
	// It also keeps the All Mail scope so quarantined mail (which has no location
	// tag) cannot surface here while All Mail excludes it.
	let inArchive = false;
	// Starred: an always-on flag view, backed by the `$flagged` keyword (not a
	// location mailbox). Like archive, it applies only when neither search nor a
	// sidebar tag filter overrides the view.
	let starred = false;

	if (searchFilter.inMailbox) {
		// search `tag:` operator always wins
		inMailbox = searchFilter.inMailbox;
	} else if (tagFilter && view !== 'trash') {
		// sidebar tag selection wins over view, but never over Trash
		inMailbox = tagFilter;
	} else if (view === 'archive') {
		inArchive = true;
	} else if (view === 'starred') {
		starred = true;
	} else if (view !== 'all') {
		// A missing system folder must not turn a folder view into an unfiltered query.
		inMailbox = resolveViewMailbox(view, mailboxes)?.id || NO_MATCH_SENTINEL;
	}

	const filter: Record<string, unknown> = {};

	if (inMailbox) {
		filter.inMailbox = inMailbox;
	}

	if (view === 'all') {
		if (!isExplicitAllMailDestination(mailboxes.find(m => m.id === inMailbox))) {
			filter.inAllMail = true;
		}
	}

	if (inArchive) {
		filter.inArchive = true;
		// The Archive view is a slice of the visible mailbox: quarantine removes the
		// location tag, so absence-of-location alone would surface quarantined mail in
		// Archive while All Mail hides it. Pair it with the same All Mail scope
		// (system Trash/Spam/Quarantined tags, quarantine group and active ledger).
		filter.inAllMail = true;
	}

	// Starred view → `$flagged` keyword. Set BEFORE the SEARCH_KEYS loop so an
	// explicit `is:flagged`/`is:unread` search operator (searchFilter.hasKeyword)
	// still wins (precedence: search > sidebar tag > view).
	if (starred) {
		filter.hasKeyword = '$flagged';
	}

	// Forward every search-operator key the reducer understands. inMailbox/inArchive
	// are handled above (view/tag precedence); the rest pass straight through.
	const SEARCH_KEYS = [
		'text', 'from', 'to', 'cc', 'bcc', 'subject',
		'hasAttachment', 'hasKeyword', 'before', 'after', 'minSize', 'maxSize',
	] as const;
	for (const key of SEARCH_KEYS) {
		const v = searchFilter[key];
		if (v !== undefined) filter[key] = v;
	}

	// Focused/Other split (V078): applies ONLY to the plain Inbox view — the resolved
	// query is the Inbox mailbox with no tag override (search `tag:` or sidebar) and no
	// search operator. Any search, tag view, archive/trash/sent/etc. is left un-split
	// (so `Other` mail is still findable via search and the tabs never leak elsewhere).
	// focus='focused' (the default tab) hides the Other pile; 'other' shows only it.
	if (
		focusTab &&
		view === 'inbox' &&
		!searchFilter.inMailbox &&
		!tagFilter &&
		!SEARCH_KEYS.some((k) => searchFilter[k] !== undefined)
	) {
		filter.focus = focusTab;
	}

	return filter;
}

/**
 * Find the thread matching a deep-linked id and return the email to open.
 * The id is a threadId (in-app navigation writes ?t=<threadId>), but a message
 * id is also accepted — task linkage (tasks.linkedMessageId) deep-links by
 * message id — resolving to that message's thread, preferring the exact email.
 * Returns null when nothing in the loaded thread list matches.
 */
export function selectionFromUrl(
	threadList: ThreadItem[],
	threadId: string,
): { id: string } | null {
	const thread =
		threadList.find((t) => t.id === threadId) ??
		threadList.find((t) => t.emails.some((e) => e.id === threadId));
	if (!thread || thread.emails.length === 0) return null;
	return thread.emails.find((e) => e.id === threadId) ?? thread.emails[0];
}

// Email/query owns ordering, including sort ties and search relevance.
// Email/get may reorder rows or omit a message deleted since the query.
export function inQueryOrder(ids: readonly string[], rows: readonly Email[]): Email[] {
	const messages = new Map(rows.map(email => [String(email.id), email]));
	return ids.map(id => messages.get(String(id))).filter(email => email !== undefined);
}
