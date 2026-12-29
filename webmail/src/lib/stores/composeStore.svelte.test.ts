import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';
import { SvelteDate } from 'svelte/reactivity';
import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import type { JmapMethodResponse, Mailbox } from '$lib/types/jmap';
import { ComposeStore, MAX_ATTACH_BYTES, INLINE_IMAGE_TYPES, SubmissionMarkerError, type EditorHandle } from './composeStore.svelte';
import { MailWriteIssue } from './mailWrite';
import { galSearch, contactQuery, contactGet, JmapMethodError, loadSession, sha256Hex, putBlob, emailGet, mailboxGet } from '$lib/jmap/client';
import { emailSet, emailSubmissionSet, mailWriteOnline } from '$lib/jmap/offline-client';
import { offline } from '$lib/offline/state.svelte';
import { assertQueueInput } from '$lib/offline/personalQueueRecords';
import { mailDraftLease, mailDraftOpen, mailDraftReplace } from '$lib/mail/mailDraft';
import { contactGroups, expandGroup } from '$lib/stores/contactGroups';
import { recordSend, removeRecipient, suggestRecipients } from '$lib/utils/contactRanking';

// The store's upload path (WAVE-5 #3) hashes then PUTs through the client seam;
// mock both so the transitions are controllable. Other client exports the store
// touches stay inert stubs.
let login = 1;
vi.mock('$lib/offline/personalSession', async (original) => ({
	...await original<typeof import('$lib/offline/personalSession')>(),
	captureMailLogin: () => {
		const ticket = login;
		return () => ticket === login;
	},
}));
const guarded = { onlineOnly: true, current: expect.any(Function) };

vi.mock('$lib/jmap/client', async (original) => ({
	...await original<typeof import('$lib/jmap/client')>(),
	galSearch: vi.fn(async () => []),
	contactQuery: vi.fn(async () => ({ ids: [] })),
	contactGet: vi.fn(async () => []),
	loadSession: vi.fn(async () => ({})),
	sha256Hex: vi.fn(async () => 'sha-default'),
	putBlob: vi.fn(async () => undefined),
	emailGet: vi.fn(async () => []),
	mailboxGet: vi.fn(async () => [])
}));

vi.mock('$lib/mail/mailDraft', () => ({
	mailDraftLease: vi.fn(),
	mailDraftOpen: vi.fn(),
	mailDraftReplace: vi.fn(),
}));

vi.mock('$lib/jmap/offline-client', () => ({
	mailWriteOnline: vi.fn(() => true),
	emailSet: vi.fn(),
	emailSubmissionSet: vi.fn(),
}));

vi.mock('$lib/stores/contactGroups', async () => {
	const { writable } = await import('svelte/store');
	return { contactGroups: writable([]), expandGroup: vi.fn() };
});

vi.mock('$lib/utils/contactRanking', async (original) => ({
	...await original<typeof import('$lib/utils/contactRanking')>(),
	suggestRecipients: vi.fn(() => []),
	removeRecipient: vi.fn(),
	recordSend: vi.fn(),
}));

const MAILBOXES: Mailbox[] = [
	{ id: 'mb-drafts', name: 'Drafts', role: 'drafts' },
	{ id: 'mb-sent', name: 'Sent', role: 'sent' },
];

function sharedSession(messageId = '100', contentRevision = '1', leaseEpoch = '1') {
	return {
		accountId: '42', id: 'session', messageId, contentRevision, leaseEpoch, leaseHolderUserId: '19',
		receivedAt: '2030-01-01T00:00:00Z', leaseExpiresAt: new Date(Date.now() + 120_000).toISOString(),
		finalSenderAddress: 'team@example.test',
	};
}

/** Minimal editor stand-in — the store reads body content through this seam. */
function editor(html: string, text: string): EditorHandle {
	return { getHTML: () => html, getText: () => text };
}

describe('ComposeStore.parseAddrList', () => {
	it('parses "Name <email>" and bare addresses, trimming and dropping blanks', () => {
		const c = new ComposeStore();
		expect(c.parseAddrList('Alice <a@x.test>, b@y.test , ')).toEqual([
			{ name: 'Alice', email: 'a@x.test' },
			{ email: 'b@y.test' },
		]);
	});
});

describe('ComposeStore mailbox lookups', () => {
	it('resolves the drafts + sent mailbox ids from `mailboxes`', () => {
		const c = new ComposeStore();
		c.mailboxes = MAILBOXES;
		expect(c.getDraftsId()).toBe('mb-drafts');
		expect(c.getSentId()).toBe('mb-sent');
	});

	it.each([null, 'draft-only', 'both'])('selects Drafts and Sent by account with V025 rights (shared = %s)', shared => {
		const c = new ComposeStore();
		c.primaryId = 'own';
		c.sharedAccountId = shared;
		c.mailboxes = ['draft-only', 'both', 'own'].flatMap(accountId => MAILBOXES.map(folder => ({
			...folder, accountId, id: accountId + '-' + folder.role,
			myRights: {
				mayReadItems: true, mayAddItems: true, mayRemoveItems: true, maySetSeen: true, maySetKeywords: true,
				mayCreateChild: true, mayRename: false, mayDelete: false, maySubmit: accountId !== 'draft-only',
			},
		})));
		expect(c.getDraftsId()).toBe((shared ?? 'own') + '-drafts');
		expect(c.getSentId()).toBe((shared ?? 'own') + '-sent');
	});

	it('excludes user labels from Drafts and Sent even when the system folder is missing', () => {
		const c = new ComposeStore();
		const labels: Mailbox[] = [
			{ ...MAILBOXES[0], id: 'label-drafts', tagType: 'user' },
			{ ...MAILBOXES[1], id: 'label-sent', myRights: { mayRename: true } }
		];
		c.mailboxes = labels;
		expect(c.getDraftsId()).toBeNull();
		expect(c.getSentId()).toBeNull();
		c.mailboxes = [...labels, ...MAILBOXES];
		expect(c.getDraftsId()).toBe('mb-drafts');
		expect(c.getSentId()).toBe('mb-sent');
	});

	it('refuses foreign or ambiguous system folders instead of choosing the first role', () => {
		const c = new ComposeStore();
		c.primaryId = 'own';
		c.mailboxes = [
			{ ...MAILBOXES[0], accountId: 'team' },
			{ ...MAILBOXES[1], accountId: 'own' }, { ...MAILBOXES[1], accountId: 'own', id: 'other-sent' },
		];
		expect(c.getDraftsId()).toBeNull();
		expect(c.getSentId()).toBeNull();
		c.mailboxes = MAILBOXES;
		expect(c.getDraftsId()).toBeNull();
	});
});

describe('ComposeStore.attachmentBytes', () => {
	it('sums the staged attachment sizes', () => {
		const c = new ComposeStore();
		c.attachments = [
			{ name: 'a', size: 10, blobId: 'b1', type: 't' },
			{ name: 'b', size: 32, blobId: 'b2', type: 't' },
		];
		expect(c.attachmentBytes).toBe(42);
	});
});

describe('ComposeStore.resetOwnedState', () => {
	it('clears only store-owned draft state and preserves identity/signature configuration', () => {
		const c = new ComposeStore();
		c.fromEmail = 'sender@example.test';
		c.signatures = [{ id: 1, alias_email: '', signature_html: '<p>sig</p>', signature_text: 'sig', is_default: true, default_for: 'both' }];
		c.selectedSignatureId = 1;
		c.to = 'recipient@example.test';
		c.subject = 'subject';
		c.bodyHtml = '<p>body</p>';
		c.attachments = [{ name: 'a.txt', size: 1, blobId: 'sha', type: 'text/plain' }];
		c.editingDraftId = 'draft-1';
		c.sharedAccountId = 'shared-1';
		c.scheduledAt = '2026-08-13T12:00:00Z';

		c.resetOwnedState();

		expect(c).toMatchObject({
			to: '', subject: '', bodyHtml: '', attachments: [], editingDraftId: null,
			sharedAccountId: null, scheduledAt: '', priority: 'normal', voteOptions: ['']
		});
		expect(c.fromEmail).toBe('sender@example.test');
		expect(c.selectedSignatureId).toBe(1);
		expect(c.signatures).toHaveLength(1);
	});

	it('drops stale draft hydration after the user edits and isolates store instances', () => {
		const first = new ComposeStore();
		const second = new ComposeStore();
		first.subject = 'before';
		second.subject = 'other window';

		const firstTicket = first.beginHydration();
		const secondTicket = second.beginHydration();
		first.subject = 'typed while loading';

		expect(first.canApplyHydration(firstTicket)).toBe(false);
		expect(second.canApplyHydration(secondTicket)).toBe(true);
	});

	it('allows background From changes but explicitly invalidates for user From intent and delayed view hydration', () => {
		const c = new ComposeStore();
		c.fromEmail = 'first@example.test';
		const staleFromTicket = c.beginHydration();
		c.fromEmail = 'chosen@example.test';
		// Background From initialization/correction is allowed; the view calls the
		// explicit invalidator only for a user selector change.
		expect(c.canApplyHydration(staleFromTicket)).toBe(true);
		c.invalidateHydration();
		expect(c.canApplyHydration(staleFromTicket)).toBe(false);

		const current = c.beginHydration();
		const applied = c.applyHydration(current, () => {
			c.subject = 'loaded draft';
			c.bodyHtml = '<p>loaded</p>';
		});
		expect(applied).not.toBeNull();
		expect(c.canApplyHydration(applied!)).toBe(true);

		c.subject = 'typed before editor tick';
		expect(c.canApplyHydration(applied!)).toBe(false);
	});

	it('invalidates an outstanding hydration when owned state resets', () => {
		const c = new ComposeStore();
		const ticket = c.beginHydration();
		c.resetOwnedState();
		expect(c.canApplyHydration(ticket)).toBe(false);
	});

	it('does not clear draft state on a failed submission', async () => {
		const c = new ComposeStore();
		c.mailboxes = MAILBOXES;
		c.to = 'recipient@example.test';
		c.subject = 'keep me';
		c.bodyText = 'keep body';
		vi.mocked(loadSession).mockResolvedValueOnce({} as never);
		vi.mocked(emailSet).mockResolvedValueOnce({ kind: 'online', response: { created: { 'email-1': { id: 'staged-1' } } } } as never);
		vi.mocked(emailSubmissionSet).mockRejectedValueOnce(new Error('send failed'));
		vi.mocked(emailSet).mockResolvedValue({} as never);

		await expect(c.createAndSubmit(null, 'sender@example.test', 'now', 10)).rejects.toThrow('send failed');
		expect(c.to).toBe('recipient@example.test');
		expect(c.subject).toBe('keep me');
		expect(c.bodyText).toBe('keep body');
	});
});

// Machine guard (C2): buildMsg's outbound HTML MUST route through the pinned
// sanitizeOutboundHTML profile, not the bare inbound-default sanitizeHTML —
// a source-level check so a future edit that reintroduces the bare call fails
// CI even if it happens to pass the behavioral test above by luck.
describe('ComposeStore source — outbound sanitize profile invariant', () => {
	it('imports sanitizeOutboundHTML, not the bare inbound sanitizeHTML, from $lib/sanitize', () => {
		const path = fileURLToPath(new URL('./composeStore.svelte.ts', String(import.meta.url)));
		const src = readFileSync(path, 'utf-8');
		expect(src).toMatch(/import\s*\{\s*sanitizeOutboundHTML\s*\}\s*from\s*'\$lib\/sanitize'/);
		expect(src).not.toMatch(/\bsanitizeHTML\s*\(/);
	});
});

describe('ComposeStore.buildMsg', () => {
	it('preserves the same JSON fields on the wire and at the strict queue boundary', () => {
		const c = new ComposeStore();
		c.mailboxes = MAILBOXES;
		c.to = 'recipient@example.test';
		c.subject = 'Queue test';
		const standard = c.buildMsg(null, 'sender@example.test');
		expect(standard).not.toHaveProperty('sensitivity');
		expect(standard).not.toHaveProperty('readReceiptRequested');
		expect(() => assertQueueInput({ create: { 'email-1': standard }, update: null, destroy: null })).not.toThrow();
		expect(() => assertQueueInput({ ...standard, sensitivity: undefined })).toThrow();

		c.sensitivity = 'confidential';
		c.readReceipt = true;
		const explicit = c.buildMsg(null, 'sender@example.test');
		expect(explicit).toEqual({ ...standard, sensitivity: 'confidential', readReceiptRequested: true });
		expect(() => assertQueueInput(explicit)).not.toThrow();
	});

	it('builds a JMAP Email/set create object from the draft fields (representative draft)', () => {
		const c = new ComposeStore();
		c.mailboxes = MAILBOXES;
		c.fromEmail = 'me@corp.test';
		c.to = 'Alice <a@x.test>, b@y.test';
		c.cc = 'c@z.test';
		c.replyTo = 'reply@corp.test';
		c.subject = 'Hi there';
		c.priority = 'high';
		c.readReceipt = true;
		c.bodyText = 'plain body';
		c.bodyHtml = '<p>rich body</p>';

		// A stale editor handle is passed but must be ignored — cached body wins.
		const msg = c.buildMsg(editor('<p>ignored</p>', 'ignored'), 'fallback@corp.test');

		expect(msg.from).toEqual([{ email: 'me@corp.test' }]);
		expect(msg.to).toEqual([{ name: 'Alice', email: 'a@x.test' }, { email: 'b@y.test' }]);
		expect(msg.cc).toEqual([{ email: 'c@z.test' }]);
		expect(msg.replyTo).toEqual([{ email: 'reply@corp.test' }]);
		expect(msg.subject).toBe('Hi there');
		expect(msg.priority).toBe(1);
		expect(msg.readReceiptRequested).toBe(true);
		expect(msg.mailboxIds).toEqual({ 'mb-drafts': true });
		const bv = msg.bodyValues as Record<string, { value: string }>;
		expect(bv.text.value).toBe('plain body');
		expect(bv.html.value).toContain('rich body');
	});

	// C2 regression guard: buildMsg's outbound sanitize pass must NOT reuse the
	// inbound display sanitizer's allowRemoteImages=false default — that silently
	// drops every remote <img> the user inserted into the compose body, while
	// still stripping actual XSS vectors (script/handler).
	it('keeps a user-inserted remote <img> in the outbound HTML (still strips scripts/handlers)', () => {
		const c = new ComposeStore();
		c.mailboxes = MAILBOXES;
		c.to = 'a@x.test';
		c.subject = 'Hi';
		c.bodyText = 'text';
		c.bodyHtml = '<p>look <img src="https://example.com/photo.png"> <script>alert(1)</script><div onclick="bad()">click</div></p>';

		const bv = c.buildMsg(null).bodyValues as Record<string, { value: string }>;
		expect(bv.html.value).toContain('<img src="https://example.com/photo.png">');
		expect(bv.html.value).not.toContain('<script');
		expect(bv.html.value).not.toContain('onclick');
	});

	it('drops the HTML body part when plainTextOnly is set', () => {
		const c = new ComposeStore();
		c.mailboxes = MAILBOXES;
		c.to = 'a@x.test';
		c.subject = 'Hi';
		c.bodyText = 'text';
		c.bodyHtml = '<p>rich</p>';
		c.plainTextOnly = true;

		const bv = c.buildMsg(null).bodyValues as Record<string, unknown>;
		expect(bv.text).toBeDefined();
		expect(bv.html).toBeUndefined();
	});

	it('reads body content through the editor handle when the cached body is empty', () => {
		const c = new ComposeStore();
		c.mailboxes = MAILBOXES;
		c.to = 'a@x.test';
		c.subject = 'Hi';
		// bodyText/bodyHtml empty → falls back to the passed-in editor seam.
		const bv = c.buildMsg(editor('<p>from editor</p>', 'from editor'))
			.bodyValues as Record<string, { value: string }>;
		expect(bv.text.value).toBe('from editor');
		expect(bv.html.value).toContain('from editor');
	});

	it('falls back to `unknown@unknown` when neither fromEmail nor userEmail is set', () => {
		const c = new ComposeStore();
		c.to = 'a@x.test';
		expect(c.buildMsg(null)).toMatchObject({ from: [{ email: 'unknown@unknown' }], mailboxIds: {} });
	});

	// Regression guard (e2e caught it): buildMsg MUST carry staged attachments into the
	// Email/set object or the reducer writes zero message_attachments — silently dropping
	// every outbound attachment.
	it('includes staged attachments in the create object', () => {
		const c = new ComposeStore();
		c.mailboxes = MAILBOXES;
		c.to = 'a@x.test';
		c.attachments = [{ name: 'report.pdf', size: 1234, blobId: 'sha-abc', type: 'application/pdf' }];
		expect(c.buildMsg(null).attachments).toEqual([
			{ blobId: 'sha-abc', name: 'report.pdf', type: 'application/pdf', size: 1234 }
		]);
	});

	it('omits attachments when none are staged', () => {
		const c = new ComposeStore();
		c.mailboxes = MAILBOXES;
		c.to = 'a@x.test';
		expect(c.buildMsg(null).attachments).toBeUndefined();
	});
});

describe('ComposeStore GAL recipient logic (slice 4)', () => {
	beforeEach(() => {
		vi.mocked(galSearch).mockReset().mockResolvedValue([]);
		vi.mocked(expandGroup).mockReset().mockResolvedValue([]);
		vi.mocked(suggestRecipients).mockReset().mockReturnValue([]);
		vi.mocked(removeRecipient).mockReset();
		contactGroups.set([]);
	});

	afterEach(() => {
		vi.useRealTimers();
		vi.unstubAllGlobals();
	});

	it('appendRecipient targets the field named by galTarget, comma-joining', () => {
		const c = new ComposeStore();
		c.to = 'first@x.test';
		c.galTarget = 'to';
		c.appendRecipient('Second <second@x.test>');
		expect(c.to).toBe('first@x.test, Second <second@x.test>');

		c.galTarget = 'bcc';
		c.appendRecipient('b@x.test');
		expect(c.bcc).toBe('b@x.test');

		c.galTarget = 'replyTo';
		c.appendRecipient('r@x.test');
		expect(c.replyTo).toBe('r@x.test');
	});

	it('suggestionCount sums the groups + cache + GAL result lists', () => {
		const c = new ComposeStore();
		c.groupSuggestions = [{ id: 'g1', name: 'Team' }] as never;
		c.cacheSuggestions = [{ email: 'a@x.test' }, { email: 'b@x.test' }] as never;
		c.galResults = [{ email: 'c@x.test' }] as never;
		expect(c.suggestionCount()).toBe(4);
	});

	it('pickContact appends a validated directory contact to the target field and closes the dropdown', async () => {
		vi.useFakeTimers();
		const c = new ComposeStore();
		vi.mocked(galSearch).mockResolvedValueOnce([{ id: 'c1', displayName: 'Carol', email: 'carol@x.test' }]);
		c.to = 'carol';
		c.onGalInput('to', c.to);
		await vi.advanceTimersByTimeAsync(200);
		c.pickContact(c.galResults[0]);
		expect(c.to).toBe('Carol <carol@x.test>');
		expect(c.galShow).toBe(false);

		// Unvalidated directory card is refused.
		c.to = '';
		c.pickContact({ id: 'stale', displayName: 'Stale', email: 'stale@x.test', source: 'directory' });
		expect(c.to).toBe('');
	});

	it('debounces GAL search, exposes success and failure, and handles short queries locally', async () => {
		vi.useFakeTimers();
		const c = new ComposeStore();
		contactGroups.set([{ id: 'g1', name: 'Alpha Team' }] as never);
		vi.mocked(suggestRecipients).mockReturnValue([{ email: 'cached@x.test' }] as never);
		vi.mocked(galSearch).mockResolvedValueOnce([{ displayName: 'Alice', email: 'alice@x.test' }] as never);

		c.onGalInput('cc', 'a');
		expect(c.galTarget).toBe('cc');
		expect(c.galShow).toBe(true);
		expect(c.groupSuggestions).toHaveLength(1);
		c.onGalInput('cc', 'alice');
		await vi.advanceTimersByTimeAsync(200);
		expect(galSearch).toHaveBeenCalledWith('alice', 10, expect.any(AbortSignal));
		expect(c.galResults).toHaveLength(1);
		expect(c.galError).toBe(false);

		vi.mocked(galSearch).mockRejectedValueOnce(new Error('directory offline'));
		vi.mocked(suggestRecipients).mockReturnValue([]);
		contactGroups.set([]);
		c.onGalInput('to', 'broken');
		await vi.advanceTimersByTimeAsync(200);
		expect(c.galError).toBe(true);
		expect(c.galShow).toBe(true); // prior result remains usable

		c.onGalInput('to', ' ');
		expect(c.galResults).toEqual([]);
		expect(c.galShow).toBe(false);
	});

	it('picks group, personal, cache, and validated GAL options by their flat dropdown index', async () => {
		vi.useFakeTimers();
		const c = new ComposeStore();
		contactGroups.set([{ id: 'g1', name: 'Team', memberCount: 1 }]);
		vi.mocked(contactQuery).mockResolvedValueOnce({ ids: ['p1'] });
		vi.mocked(contactGet).mockResolvedValueOnce([{ id: 'p1', displayName: 'Personal', email: 'personal@x.test' }]);
		vi.mocked(suggestRecipients).mockReturnValue([{ name: 'Cached', email: 'cached@external.test', count: 1, source: 'external' }]);
		vi.mocked(galSearch).mockResolvedValueOnce([{ id: 'd1', displayName: 'Directory', email: 'dir@x.test' }]);
		vi.mocked(expandGroup).mockResolvedValue([{ name: 'Group User', email: 'group@x.test' }] as never);

		c.to = 'team';
		c.onGalInput('to', c.to);
		await vi.advanceTimersByTimeAsync(200);

		await c.pickAt(-1);
		await c.pickAt(0);
		expect(c.to).toBe('Group User <group@x.test>');
		c.galShow = true;
		await c.pickAt(1);
		expect(c.to).toContain('Personal <personal@x.test>');
		c.galShow = true;
		await c.pickAt(2);
		expect(c.to).toContain('Cached <cached@external.test>');
		c.galShow = true;
		await c.pickAt(3);
		expect(c.to).toContain('Directory <dir@x.test>');
		await c.pickAt(99);
	});

	it('expands groups with named and bare members and leaves recipients intact on failure', async () => {
		const c = new ComposeStore();
		c.galTarget = 'bcc';
		vi.mocked(expandGroup).mockResolvedValueOnce([
			{ name: 'Named', email: 'named@x.test' },
			{ name: '', email: 'bare@x.test' },
		] as never).mockRejectedValueOnce(new Error('forbidden'));
		await c.pickGroup({ id: 'g1', name: 'Team' } as never);
		expect(c.bcc).toBe('Named <named@x.test>, bare@x.test');
		await c.pickGroup({ id: 'g2', name: 'Private' } as never);
		expect(c.bcc).toBe('Named <named@x.test>, bare@x.test');
	});

	it('supports cache selection, forgetting, and every recipient field', () => {
		const c = new ComposeStore();
		for (const target of ['to', 'cc', 'bcc'] as const) {
			c.galTarget = target;
			c.pickCacheSuggestion({ email: `${target}@x.test` } as never);
		}
		c.galTarget = 'replyTo';
		c.pickCacheSuggestion({ name: 'Reply', email: 'reply@x.test' } as never);
		expect(c.to).toBe('to@x.test');
		expect(c.cc).toBe('cc@x.test');
		expect(c.bcc).toBe('bcc@x.test');
		expect(c.replyTo).toBe('reply@x.test');

		vi.mocked(suggestRecipients).mockReturnValue([{ email: 'other@x.test' }] as never);
		c.galQuery = 'other';
		const event = { stopPropagation: vi.fn() } as unknown as Event;
		c.forgetSuggestion('reply@x.test', event);
		expect(removeRecipient).toHaveBeenCalledWith('reply@x.test', null);
		expect(event.stopPropagation).toHaveBeenCalled();
		expect(c.galShow).toBe(true);
	});

	it('handles keyboard navigation wraparound, selection, escape, and inactive targets', async () => {
		vi.useFakeTimers();
		const c = new ComposeStore();
		vi.mocked(galSearch).mockResolvedValueOnce([
			{ id: '1', email: 'one@x.test' },
			{ id: '2', email: 'two@x.test' },
		]);
		c.to = 'one';
		c.onGalInput('to', c.to);
		await vi.advanceTimersByTimeAsync(200);
		const key = (value: string, shiftKey = false) => ({ key: value, shiftKey, preventDefault: vi.fn() } as unknown as KeyboardEvent);
		c.onGalKeydown('to', key('ArrowUp'));
		expect(c.galActive).toBe(0);
		c.onGalKeydown('to', key('ArrowDown'));
		expect(c.galActive).toBe(1);
		c.onGalKeydown('to', key('Enter'));
		await Promise.resolve();
		expect(c.to).toBe('two@x.test');
		c.galShow = true;
		c.onGalKeydown('to', key('Escape'));
		expect(c.galShow).toBe(false);
		c.galShow = true;
		c.onGalKeydown('cc', key('Escape'));
		expect(c.galShow).toBe(false);
	});

	it('uses fallback contact addresses, ignores addressless cards, and writes all targets', () => {
		const c = new ComposeStore();
		c.pickPersonalContact({ id: '0', displayName: 'Nobody' });
		expect(c.to).toBe('');
		for (const target of ['to', 'cc', 'bcc', 'replyTo'] as const) {
			c.galTarget = target;
			c.pickPersonalContact({ id: target, emails: [{ type: 'work', address: `${target}@x.test` }] });
		}
		expect(c.to).toBe('to@x.test');
		expect(c.cc).toBe('cc@x.test');
		expect(c.bcc).toBe('bcc@x.test');
		expect(c.replyTo).toBe('replyTo@x.test');
	});

	it('loads mailtips with from/recipient parameters and clears them on network failure', async () => {
		const fetchMock = vi.fn()
			.mockResolvedValueOnce({ ok: true, json: async () => ({ warnings: [{ type: 'ooo' }] }) })
			.mockResolvedValueOnce({ ok: true, json: async () => ({}) })
			.mockRejectedValueOnce(new Error('offline'));
		vi.stubGlobal('fetch', fetchMock);
		const c = new ComposeStore();
		await c.fetchMailTips();
		expect(fetchMock).not.toHaveBeenCalled();
		c.fromEmail = 'me@x.test';
		c.to = 'a@x.test';
		c.cc = 'b@x.test';
		await c.fetchMailTips();
		expect(String(fetchMock.mock.calls[0][0])).toContain('from=me%40x.test');
		expect(c.mailtipsWarnings).toEqual([{ type: 'ooo' }]);
		await c.fetchMailTips();
		expect(c.mailtipsWarnings).toEqual([]);
		c.mailtipsWarnings = [{ type: 'old' }];
		await c.fetchMailTips();
		expect(c.mailtipsWarnings).toEqual([]);
	});

	it.each(['success', 'failure'])('ignores late MailTips %s for superseded recipients', async outcome => {
		const first = Promise.withResolvers<Response>();
		vi.stubGlobal('fetch', vi.fn()
			.mockReturnValueOnce(first.promise)
			.mockResolvedValueOnce(Response.json({ warnings: [{ type: 'current' }] })));
		const c = new ComposeStore();
		c.to = 'old@example.test';
		const pending = c.fetchMailTips();
		c.to = 'new@example.test';
		await c.fetchMailTips();
		expect(c.mailtipsWarnings).toEqual([{ type: 'current' }]);
		if (outcome === 'success') first.resolve(Response.json({ warnings: [{ type: 'old' }] }));
		else first.reject(new Error('offline'));
		await pending;
		expect(c.mailtipsWarnings).toEqual([{ type: 'current' }]);
	});

	it('does not run queued MailTips or DLP checks under a replacement mailbox', async () => {
		vi.useFakeTimers();
		const fetchMock = vi.fn().mockResolvedValue(Response.json({ warnings: [] }));
		vi.stubGlobal('fetch', fetchMock);
		const c = new ComposeStore();
		c.to = 'old@example.test';
		c.subject = 'previous mailbox';
		c.debounceMailTips();
		c.debounceDlpCheck();
		c.switchSenderMailbox('new');
		await vi.advanceTimersByTimeAsync(1000);
		expect(fetchMock).not.toHaveBeenCalled();
		c.teardown();
	});

	it.each(['reset', 'debounce', 'empty'])('retires pending MailTips on %s before another request', async action => {
		vi.useFakeTimers();
		const first = Promise.withResolvers<Response>();
		const fetchMock = vi.fn().mockReturnValueOnce(first.promise);
		vi.stubGlobal('fetch', fetchMock);
		const c = new ComposeStore();
		c.to = 'old@example.test';
		const pending = c.fetchMailTips();
		if (action === 'reset') c.resetOwnedState();
		else if (action === 'debounce') {
			c.to = 'new@example.test';
			c.debounceMailTips();
		} else {
			c.to = '';
			c.mailtipsWarnings = [{ type: 'old' }];
			await c.fetchMailTips();
		}
		first.resolve(Response.json({ warnings: [{ type: 'late' }] }));
		await pending;
		expect(fetchMock).toHaveBeenCalledOnce();
		expect(c.mailtipsWarnings).toEqual([]);
		c.teardown();
	});
});

describe('ComposeStore.mentionRecipient (@-mention in the body)', () => {
	it('forces galTarget to "to" and appends there, even when Cc had focus', () => {
		const c = new ComposeStore();
		c.galTarget = 'cc'; // a stray Cc focus must NOT leak the mention into Cc
		c.mentionRecipient('Alice', 'alice@x.test');
		expect(c.galTarget).toBe('to');
		expect(c.to).toBe('Alice <alice@x.test>');
		expect(c.cc).toBe('');
	});

	it('comma-joins onto an existing To and uses a bare address when no label', () => {
		const c = new ComposeStore();
		c.to = 'first@x.test';
		c.mentionRecipient('', 'bob@x.test');
		expect(c.to).toBe('first@x.test, bob@x.test');
	});

	it('still forces "to" but touches no field when the person has no address', () => {
		const c = new ComposeStore();
		c.galTarget = 'bcc';
		c.mentionRecipient('Nobody', '');
		expect(c.galTarget).toBe('to');
		expect(c.to).toBe('');
	});
});

describe('ComposeStore.buildSubmission (slice 2b)', () => {
	it.each(['smime', 'pgp', 'ome', 'purview'] as const)('never stages or falls back to plaintext for unavailable %s', async mode => {
		vi.clearAllMocks();
		const c = new ComposeStore();
		c.encryptionMode = mode;
		c.mailboxes = MAILBOXES;
		c.to = 'a@example.test';
		c.bodyText = 'secret';
		const code = mode === 'smime' ? 'missing' : 'unsupported';
		expect(() => c.buildMsg(null)).toThrow(code);
		expect(() => c.buildSubmission('E9', '', 'now', 30)).toThrow(code);
		await expect(c.saveDraft(null, '')).resolves.toBe('skipped');
		await expect(c.createAndSubmit(null, '', 'now', 30)).rejects.toMatchObject({ operation: 'send', code });
		expect(emailSet).not.toHaveBeenCalled();
		expect(emailSubmissionSet).not.toHaveBeenCalled();
		c.switchSenderMailbox('shared');
		expect(c.encryptionMode).toBe(mode);
	});
	it('omits envelope so server preserves to/cc/bcc, and carries scheduled-send and S/MIME intents without patching the source draft', ({ onTestFinished }) => {
		const c = new ComposeStore();
		c.fromEmail = 'me@corp.test';
		c.to = 'a@x.test, b@y.test';
		c.cc = 'c@x.test';
		c.bcc = 'b@secret.test';
		c.scheduledAt = '2024-06-15T09:00';
		c.sendTags = ['tag1', 'tag2'];
		c.smimeSign = true;
		c.encryptionMode = 'smime';
		vi.setSystemTime(new Date('2024-06-15'));
		onTestFinished(() => { vi.useRealTimers(); });
		c.certificates = [{ issuedAt: '2024-06-14', expiresAt: '2024-06-16', isDefault: true }];

		const msg = c.buildMsg(null, 'fallback@corp.test');
		expect(msg.from).toEqual([{ email: 'me@corp.test' }]);
		expect(msg.to).toEqual([{ email: 'a@x.test' }, { email: 'b@y.test' }]);
		expect(msg.cc).toEqual([{ email: 'c@x.test' }]);
		expect(msg.bcc).toEqual([{ email: 'b@secret.test' }]);

		const sub = c.buildSubmission('E9', 'fallback@corp.test', 'custom', 42);

		expect(sub.emailId).toBe('E9');
		expect(sub.envelope).toBeUndefined();
		expect(sub.onSendUndoWindowSeconds).toBe(42);
		expect(sub.sendAt).toBe(new Date('2024-06-15T09:00').toISOString());
		expect(sub.onSuccessUpdateEmail).toBeUndefined();
		expect(sub.signSMIME).toBe(true);
		expect(sub.encryptSMIME).toBe(true);
	});

	it('schedules ordinary personal mail for the actual Undo window', ({ onTestFinished }) => {
		vi.useFakeTimers();
		onTestFinished(() => { vi.useRealTimers(); });
		const c = new ComposeStore();
		c.to = 'a@x.test';
		c.scheduledAt = '2024-06-15T09:00'; // ignored because scheduleMode is 'now'
		const msg = c.buildMsg(null, 'fallback@corp.test');
		expect(msg.from).toEqual([{ email: 'fallback@corp.test' }]);
		const sub = c.buildSubmission('E1', 'fallback@corp.test', 'now', 30);
		expect(sub.envelope).toBeUndefined();
		expect(sub.sendAt).toBe(new Date(Date.now() + 30_000).toISOString());
		expect(sub.onSuccessUpdateEmail).toBeUndefined();
		expect(sub.signSMIME).toBeUndefined();
		expect(sub.encryptSMIME).toBeUndefined();
	});
});

describe('ComposeStore A05 recipient resolution & disambiguation', () => {
	beforeEach(() => {
		vi.useFakeTimers();
		vi.mocked(galSearch).mockReset().mockResolvedValue([]);
		vi.mocked(contactQuery).mockReset().mockResolvedValue({ ids: [] });
		vi.mocked(contactGet).mockReset().mockResolvedValue([]);
		vi.mocked(suggestRecipients).mockReset().mockReturnValue([]);
		contactGroups.set([]);
	});

	afterEach(() => {
		vi.useRealTimers();
	});

	it('searches only the edited entry and submits the selected primary address between existing recipients', async () => {
		const c = new ComposeStore();
		vi.mocked(contactQuery).mockResolvedValueOnce({ ids: ['c1', 'c2'] });
		vi.mocked(contactGet).mockResolvedValueOnce([
			{ id: 'c1', displayName: 'Lee, Alex', email: 'other@example.test' },
			{ id: 'c2', displayName: 'Lee, Alex', emails: [
				{ type: 'home', address: 'secondary@example.test' },
				{ type: 'work', address: 'chosen@example.test', is_primary: true },
			] },
		]);
		c.to = 'first@example.test, Alex, last@example.test';
		c.onGalInput('to', c.to, c.to.indexOf(', last'));
		await vi.advanceTimersByTimeAsync(200);
		expect(galSearch).toHaveBeenCalledWith('Alex', 10, expect.any(AbortSignal));
		expect(contactQuery).toHaveBeenCalledWith({ text: 'Alex' }, null, 0, 10, expect.any(AbortSignal));
		await c.pickAt(1);
		expect(c.confirmationSnapshot().to[1]).toEqual({
			displayName: 'Lee, Alex', email: 'chosen@example.test', source: 'local', visibility: 'local',
		});
		expect(c.buildMsg(null).to).toEqual([
			{ email: 'first@example.test' }, { email: 'chosen@example.test' }, { email: 'last@example.test' },
		]);
	});

	it.each([
		['to', 'A'], ['to', 'B'], ['bcc', 'A'], ['bcc', 'B'],
	] as const)('keeps the newer group in %s when Team %s resolves first', async (field, first) => {
		const c = new ComposeStore();
		const a = Promise.withResolvers<Awaited<ReturnType<typeof expandGroup>>>();
		const b = Promise.withResolvers<Awaited<ReturnType<typeof expandGroup>>>();
		vi.mocked(expandGroup).mockReturnValueOnce(a.promise).mockReturnValueOnce(b.promise);
		c[field] = 'prior@example.test, Team';
		c.onGalInput(field, c[field]);
		const pickA = c.pickGroup({ id: 'a', name: 'Team A', memberCount: 1 });
		c.onGalInput(field, c[field]);
		const pickB = c.pickGroup({ id: 'b', name: 'Team B', memberCount: 1 });
		c.onGalInput('cc', 'another search');
		if (first === 'A') {
			a.resolve([{ name: '', email: 'a@example.test' }]);
			await pickA;
			expect(c[field]).toBe('prior@example.test, Team');
			expect(c.expandingGroup).toBe(true);
		}
		b.resolve([{ name: '', email: 'b@example.test' }]);
		await pickB;
		expect(c.expandingGroup).toBe(false);
		if (first === 'B') {
			a.resolve([{ name: '', email: 'a@example.test' }]);
			await pickA;
		}
		expect(c[field]).toBe('prior@example.test, b@example.test');
		expect(c.confirmationSnapshot()[field][1]).toMatchObject({ source: 'group', visibility: 'members' });
		expect(c[field === 'to' ? 'bcc' : 'to']).toBe('');
		c.teardown();
	});

	it('invalidates a pending group even if the user restores the same query', async () => {
		const c = new ComposeStore();
		c.bcc = 'Team';
		c.onGalInput('bcc', c.bcc);
		vi.mocked(expandGroup).mockResolvedValueOnce([{ name: '', email: 'old@example.test' }]);
		const pick = c.pickGroup({ id: 'a', name: 'Team A', memberCount: 1 });
		c.bcc = 'Tea';
		c.onGalInput('bcc', c.bcc);
		expect(c.expandingGroup).toBe(false);
		c.bcc = 'Team';
		c.onGalInput('bcc', c.bcc);
		await pick;
		expect(c.bcc).toBe('Team');
		c.teardown();
	});

	it('dismisses an active To search on a body mention and ignores a stale dropdown pick', async () => {
		const c = new ComposeStore();
		vi.mocked(suggestRecipients).mockReturnValue([{ name: 'Alex', email: 'alex@example.test', count: 1 }]);
		c.to = 'Al';
		c.onGalInput('to', c.to);
		expect(c.suggestionCount()).toBe(1);
		c.mentionRecipient('Bob', 'bob@example.test');
		expect(c.galShow).toBe(false);
		expect(c.galQuery).toBe('');
		await c.pickAt(0);
		await vi.advanceTimersByTimeAsync(200);
		expect(galSearch).not.toHaveBeenCalled();
		expect(c.to).toBe('Al, Bob <bob@example.test>');
	});

	it('rejects a suggestion if the bound field changed outside the search', () => {
		const c = new ComposeStore();
		c.to = 'Al';
		c.onGalInput('to', c.to);
		c.to = 'other@example.test';
		c.pickPersonalContact({ id: 'a', email: 'alex@example.test' });
		expect(c.to).toBe('other@example.test');
		c.teardown();
	});

	it.each([false, true])('forgetting the last suggestion cancels search (in flight=%s)', async (started) => {
		const c = new ComposeStore();
		const search = Promise.withResolvers<Awaited<ReturnType<typeof galSearch>>>();
		vi.mocked(galSearch).mockReturnValueOnce(search.promise);
		vi.mocked(suggestRecipients).mockReturnValueOnce([
			{ name: 'Alex', email: 'alex@vendor.test', count: 1, source: 'external' }
		]);
		c.to = 'alex';
		c.onGalInput('to', c.to);
		expect(c.suggestionCount()).toBe(1);
		if (started) await vi.advanceTimersByTimeAsync(200);
		c.forgetSuggestion('alex@vendor.test', new Event('click'));
		expect(c.galShow).toBe(false);
		search.resolve([{ id: 'a', email: 'alex@example.test' }]);
		await vi.advanceTimersByTimeAsync(200);
		expect(galSearch).toHaveBeenCalledTimes(started ? 1 : 0);
		expect(c.galShow).toBe(false);
		expect(c.galResults).toEqual([]);
	});

	it.each([false, true])('Escape cancels a debounced search with local results=%s', async (local) => {
		const c = new ComposeStore();
		if (local) contactGroups.set([{ id: 'a', name: 'Team A', memberCount: 1 }]);
		vi.mocked(galSearch).mockResolvedValueOnce([{ id: 'a', email: 'team@example.test' }]);
		c.to = 'Team';
		c.onGalInput('to', c.to);
		expect(c.galShow).toBe(true);
		c.onGalKeydown('to', new KeyboardEvent('keydown', { key: 'Escape' }));
		await vi.advanceTimersByTimeAsync(200);
		expect(galSearch).not.toHaveBeenCalled();
		expect(contactQuery).not.toHaveBeenCalled();
		expect(c.galShow).toBe(false);
		expect(c.galQuery).toBe('');
	});

	it('replaces a Bcc query with the complete group and rejects malformed or superseded expansions', async () => {
		const c = new ComposeStore();
		const group = { id: 'g1', name: 'Team', memberCount: 2 };
		const members = [{ name: 'Lee, Alex', email: 'one@example.test' }, { name: '', email: 'two@example.test' }];
		c.bcc = 'prior@example.test, Team';
		c.onGalInput('bcc', c.bcc);
		vi.mocked(expandGroup).mockResolvedValueOnce([members[0], { name: '', email: 'a@example.test,b@example.test' }]);
		await c.pickGroup(group);
		expect(c.bcc).toBe('prior@example.test, Team');

		c.onGalInput('bcc', c.bcc);
		vi.mocked(expandGroup).mockResolvedValueOnce(members);
		await c.pickGroup(group);
		expect(c.buildMsg(null).bcc).toEqual([
			{ email: 'prior@example.test' }, { email: 'one@example.test' }, { email: 'two@example.test' },
		]);
		expect(c.confirmationSnapshot().bcc.map((r) => r.source)).toEqual(['external', 'group', 'group']);

		c.bcc = 'Team';
		c.onGalInput('bcc', c.bcc);
		const pending = Promise.withResolvers<typeof members>();
		vi.mocked(expandGroup).mockReturnValueOnce(pending.promise);
		const pick = c.pickGroup(group);
		c.bcc = 'replacement@example.test';
		c.onGalInput('bcc', c.bcc);
		pending.resolve(members);
		await pick;
		expect(c.bcc).toBe('replacement@example.test');
		c.teardown();
	});

	it('A05-01: disambiguates same-name C1 (local), D1 (directory/org), G1 (group/members), and E1 (external/never org)', async () => {
		const c = new ComposeStore();
		c.fromEmail = 'me@corp.test';
		contactGroups.set([{ id: 'g1', name: 'Alex', memberCount: 3 }]);
		vi.mocked(contactQuery).mockResolvedValueOnce({ ids: ['c1'] });
		vi.mocked(contactGet).mockResolvedValueOnce([
			{ id: 'c1', displayName: 'Alex', emails: [{ type: 'work', address: 'c1@personal.test' }] },
		]);
		vi.mocked(suggestRecipients).mockReturnValue([
			{ email: 'e1@external.test', name: 'Alex', count: 2, source: 'external' },
		]);
		vi.mocked(galSearch).mockResolvedValueOnce([
			{ id: 'd1', displayName: 'Alex', email: 'd1@corp.test', source: 'directory', visibility: 'org' },
		]);

		c.to = 'alex';
		c.onGalInput('to', c.to);
		await vi.advanceTimersByTimeAsync(200);

		expect(contactQuery).toHaveBeenCalledWith({ text: 'alex' }, null, 0, 10, expect.any(AbortSignal));
		expect(contactGet).toHaveBeenCalledWith(['c1'], undefined, expect.any(AbortSignal));
		expect(galSearch).toHaveBeenCalledWith('alex', 10, expect.any(AbortSignal));

		expect(c.groupSuggestions).toHaveLength(1);
		expect(c.personalResults).toHaveLength(1);
		expect(c.cacheSuggestions).toHaveLength(1);
		expect(c.galResults).toHaveLength(1);
		expect(c.suggestionCount()).toBe(4);
		expect(c.cacheSuggestionSource(c.cacheSuggestions[0])).toBe('external');
		expect(c.cacheSuggestionVisibility(c.cacheSuggestions[0])).toBe('local');
		expect(c.cacheSuggestionVisibility(c.cacheSuggestions[0])).not.toBe('org');

		c.galTarget = 'to';
		c.pickPersonalContact(c.personalResults[0]);
		c.galTarget = 'cc';
		c.pickContact(c.galResults[0]);
		c.galTarget = 'bcc';
		c.pickCacheSuggestion(c.cacheSuggestions[0]);

		const snapshot = c.confirmationSnapshot();
		expect(snapshot.to).toEqual([
			{ displayName: 'Alex', email: 'c1@personal.test', source: 'local', visibility: 'local' },
		]);
		expect(snapshot.cc).toEqual([
			{ displayName: 'Alex', email: 'd1@corp.test', source: 'directory', visibility: 'org' },
		]);
		expect(snapshot.bcc).toEqual([
			{ displayName: 'Alex', email: 'e1@external.test', source: 'external', visibility: 'local' },
		]);
	});

	it('A05-02: rejects stale disabled D1 (sourced & legacy local-domain) while preserving external E1', async () => {
		const c = new ComposeStore();
		c.fromEmail = 'me@corp.test';
		const disabledSourced = { email: 'd1-disabled@corp.test', name: 'Alex', count: 5, source: 'directory' as const };
		const disabledLegacy = { email: 'd1-legacy@corp.test', name: 'Alex', count: 4 };
		const externalLegacy = { email: 'e1@vendor.test', name: 'Alex', count: 1 };
		vi.mocked(suggestRecipients).mockReturnValue([disabledSourced, disabledLegacy, externalLegacy]);
		vi.mocked(galSearch).mockResolvedValueOnce([]);

		c.to = 'alex';
		c.onGalInput('to', c.to);
		// Before fresh GAL completes, unvalidated directory & legacy local-domain entries stay hidden.
		expect(c.cacheSuggestions.map((s) => s.email)).toEqual(['e1@vendor.test']);

		await vi.advanceTimersByTimeAsync(200);
		// Fresh GAL returned [] -> disabled D1 entries remain withheld, E1 remains selectable.
		expect(c.cacheSuggestions.map((s) => s.email)).toEqual(['e1@vendor.test']);
		expect(c.cacheSuggestionSource(c.cacheSuggestions[0])).toBe('external');
		expect(c.cacheSuggestionVisibility(c.cacheSuggestions[0])).toBe('local');

		// Direct selection of unvalidated directory / legacy local-domain entries is refused.
		c.pickCacheSuggestion(disabledSourced);
		c.pickCacheSuggestion(disabledLegacy);
		expect(c.to).toBe('alex');

		// External E1 remains selectable.
		c.pickCacheSuggestion(externalLegacy);
		expect(c.to).toBe('Alex <e1@vendor.test>');
	});

	it('A05-04: preserves distinct to/cc/bcc on emailSet and omits envelope on emailSubmissionSet', async () => {
		vi.useRealTimers();
		vi.mocked(loadSession).mockResolvedValue({} as never);
		vi.mocked(emailSet).mockResolvedValueOnce({
			kind: 'online',
			response: { created: { 'email-1': { id: 'new-msg' } }, notCreated: {} },
		} as never);
		vi.mocked(emailSubmissionSet).mockResolvedValueOnce({
			kind: 'online',
			response: { created: { 'sub-1': { id: 'sub-ok' } } },
		} as never);

		const c = new ComposeStore();
		c.mailboxes = MAILBOXES;
		c.fromEmail = 'me@corp.test';
		c.to = 'to@corp.test';
		c.cc = 'cc@corp.test';
		c.bcc = 'bcc@vendor.test';

		await expect(c.createAndSubmit(null, 'me@corp.test', 'now', 30)).resolves.toEqual({
			emailId: 'new-msg',
			held: false,
		});
		const emailPayload = vi.mocked(emailSet).mock.calls.at(-1)?.[0]?.['email-1'] as Record<string, unknown>;
		expect(emailPayload.from).toEqual([{ email: 'me@corp.test' }]);
		expect(emailPayload.to).toEqual([{ email: 'to@corp.test' }]);
		expect(emailPayload.cc).toEqual([{ email: 'cc@corp.test' }]);
		expect(emailPayload.bcc).toEqual([{ email: 'bcc@vendor.test' }]);

		const subPayload = vi.mocked(emailSubmissionSet).mock.calls.at(-1)?.[0]?.['sub-1'] as Record<string, unknown>;
		expect(subPayload.emailId).toBe('new-msg');
		expect('envelope' in subPayload).toBe(false);
	});

	it('clears stale GAL/personal results during replacement search debounce and refuses unvalidated directory picks', async () => {
		const c = new ComposeStore();
		c.fromEmail = 'me@corp.test';
		vi.mocked(galSearch).mockResolvedValueOnce([
			{ id: 'd1', displayName: 'Alex', email: 'd1@corp.test', source: 'directory', visibility: 'org' },
		]);
		vi.mocked(contactQuery).mockResolvedValueOnce({ ids: ['c1'] });
		vi.mocked(contactGet).mockResolvedValueOnce([
			{ id: 'c1', displayName: 'Alex Local', email: 'c1@personal.test' },
		]);

		c.onGalInput('to', 'alex');
		await vi.advanceTimersByTimeAsync(200);
		expect(c.galResults).toHaveLength(1);
		expect(c.personalResults).toHaveLength(1);
		const staleDir = c.galResults[0];

		// Start replacement search; before debounce finishes, stale results must already be cleared.
		c.onGalInput('to', 'bob');
		expect(c.galResults).toEqual([]);
		expect(c.personalResults).toEqual([]);
		expect(c.galValidated).toBe(false);
		c.pickContact(staleDir);
		expect(c.to).toBe('');
	});

	it('drops late out-of-order galSearch response so stale D1 cannot resurrect', async () => {
		const c = new ComposeStore();
		c.fromEmail = 'me@corp.test';
		const first = Promise.withResolvers<Awaited<ReturnType<typeof galSearch>>>();
		const second = Promise.withResolvers<Awaited<ReturnType<typeof galSearch>>>();
		vi.mocked(galSearch)
			.mockReturnValueOnce(first.promise)
			.mockReturnValueOnce(second.promise);
		vi.mocked(suggestRecipients).mockReturnValue([
			{ email: 'd1@corp.test', name: 'Alex', count: 5, source: 'directory' },
		]);

		c.onGalInput('to', 'al');
		await vi.advanceTimersByTimeAsync(200);
		c.onGalInput('to', 'alex');
		await vi.advanceTimersByTimeAsync(200);

		second.resolve([]);
		await Promise.resolve();
		await Promise.resolve();
		expect(c.galResults).toEqual([]);
		expect(c.cacheSuggestions).toEqual([]);

		// Late response containing disabled D1 must be ignored.
		first.resolve([{ id: 'd1', displayName: 'Alex', email: 'd1@corp.test', source: 'directory', visibility: 'org' }]);
		await Promise.resolve();
		await Promise.resolve();
		expect(c.galResults).toEqual([]);
		expect(c.cacheSuggestions).toEqual([]);
	});

	it('withholds disabled D1 when galSearch rejects while keeping external E1 selectable', async () => {
		const c = new ComposeStore();
		c.fromEmail = 'me@corp.test';
		const dirEntry = { email: 'd1@corp.test', name: 'Alex', count: 4, source: 'directory' as const };
		const extEntry = { email: 'e1@vendor.test', name: 'Alex', count: 1, source: 'external' as const };
		vi.mocked(suggestRecipients).mockReturnValue([dirEntry, extEntry]);
		vi.mocked(galSearch).mockRejectedValueOnce(new Error('offline'));

		c.to = 'alex';
		c.onGalInput('to', c.to);
		await vi.advanceTimersByTimeAsync(200);

		expect(c.galError).toBe(true);
		expect(c.galResults).toEqual([]);
		expect(c.cacheSuggestions.map((s) => s.email)).toEqual(['e1@vendor.test']);
		c.pickCacheSuggestion(dirEntry);
		expect(c.to).toBe('alex');
		c.pickCacheSuggestion(extEntry);
		expect(c.to).toBe('Alex <e1@vendor.test>');
	});

	it('records pickGroup recipients with source=group/visibility=members and aborts late expandGroup after reset or teardown', async () => {
		const c = new ComposeStore();
		c.galTarget = 'cc';
		vi.mocked(expandGroup).mockResolvedValueOnce([{ name: 'Team Member', email: 'm1@corp.test' }]);
		await c.pickGroup({ id: 'g1', name: 'Engineering', memberCount: 1 });
		expect(c.confirmationSnapshot().cc).toEqual([
			{ displayName: 'Team Member', email: 'm1@corp.test', source: 'group', visibility: 'members' },
		]);

		// Reset while expandGroup is in flight -> drop late write.
		const pendingReset = Promise.withResolvers<Awaited<ReturnType<typeof expandGroup>>>();
		vi.mocked(expandGroup).mockReturnValueOnce(pendingReset.promise);
		c.galTarget = 'to';
		const resetCall = c.pickGroup({ id: 'g2', name: 'Late Reset', memberCount: 1 });
		c.resetOwnedState();
		pendingReset.resolve([{ name: 'Ghost', email: 'ghost@corp.test' }]);
		await resetCall;
		expect(c.to).toBe('');
		expect(c.confirmationSnapshot().to).toEqual([]);
		expect(c.galShow).toBe(false);
		expect(c.galQuery).toBe('');

		// Teardown while expandGroup is in flight -> drop late write.
		const pendingTeardown = Promise.withResolvers<Awaited<ReturnType<typeof expandGroup>>>();
		vi.mocked(expandGroup).mockReturnValueOnce(pendingTeardown.promise);
		c.galTarget = 'bcc';
		const teardownCall = c.pickGroup({ id: 'g3', name: 'Late Close', memberCount: 1 });
		c.teardown();
		pendingTeardown.resolve([{ name: 'Ghost2', email: 'ghost2@corp.test' }]);
		await teardownCall;
		expect(c.bcc).toBe('');
		expect(c.confirmationSnapshot().bcc).toEqual([]);
	});

	it('keeps independent confirmation provenance per To/Cc/Bcc field for the same address', async () => {
		const c = new ComposeStore();
		c.fromEmail = 'me@corp.test';
		vi.mocked(galSearch).mockResolvedValueOnce([
			{ id: 'd1', displayName: 'Alex Dir', email: 'alex@corp.test', source: 'directory', visibility: 'org' },
		]);
		c.to = 'alex';
		c.onGalInput('to', c.to);
		await vi.advanceTimersByTimeAsync(200);
		c.pickContact(c.galResults[0]);

		c.galTarget = 'cc';
		c.pickPersonalContact({ id: 'c1', displayName: 'Alex Local', email: 'alex@corp.test' });

		vi.mocked(expandGroup).mockResolvedValueOnce([{ name: 'Alex Group', email: 'alex@corp.test' }]);
		c.galTarget = 'bcc';
		await c.pickGroup({ id: 'g1', name: 'Alex Group', memberCount: 1 });

		const snap = c.confirmationSnapshot();
		expect(snap.to[0]).toMatchObject({ email: 'alex@corp.test', source: 'directory', visibility: 'org' });
		expect(snap.cc[0]).toMatchObject({ email: 'alex@corp.test', source: 'local', visibility: 'local' });
		expect(snap.bcc[0]).toMatchObject({ email: 'alex@corp.test', source: 'group', visibility: 'members' });
	});

	it('never stamps untracked recipients as external in recordSend', async () => {
		vi.useRealTimers();
		vi.mocked(recordSend).mockReset();
		vi.mocked(loadSession).mockResolvedValue({} as never);
		vi.mocked(emailSet).mockResolvedValueOnce({
			kind: 'online',
			response: { created: { 'email-1': { id: 'm-untracked' } }, notCreated: {} },
		} as never);
		vi.mocked(emailSubmissionSet).mockResolvedValueOnce({
			kind: 'online',
			response: { created: { 'sub-1': { id: 's-untracked' } } },
		} as never);

		const c = new ComposeStore();
		c.mailboxes = MAILBOXES;
		c.fromEmail = 'me@corp.test';
		c.to = 'other-org-user@sister-corp.test';

		await c.createAndSubmit(null, 'me@corp.test', 'now', 30);
		expect(recordSend).toHaveBeenCalledWith('other-org-user@sister-corp.test', undefined, undefined, null);
	});

	it('retains observed secondary org domains across replacement searches until resetOwnedState', async () => {
		const c = new ComposeStore();
		c.fromEmail = 'me@corp.test';
		vi.mocked(galSearch).mockResolvedValueOnce([
			{ id: 'd2', displayName: 'Sister User', email: 'u1@sister-corp.test', source: 'directory', visibility: 'org' },
		]);
		c.onGalInput('to', 'sister');
		await vi.advanceTimersByTimeAsync(200);
		expect(c.galResults).toHaveLength(1);

		// Subsequent search clears galResults, but sister-corp.test remains observed.
		const legacySecondary = { email: 'legacy-d2@sister-corp.test', name: 'Legacy', count: 3 };
		vi.mocked(suggestRecipients).mockReturnValue([legacySecondary]);
		c.onGalInput('to', 'legacy');
		expect(c.galResults).toEqual([]);
		expect(c.cacheSuggestions).toEqual([]);
		c.pickCacheSuggestion(legacySecondary);
		expect(c.to).toBe('');

		// Reset clears observed org domains.
		c.resetOwnedState();
		c.onGalInput('to', 'legacy');
		expect(c.cacheSuggestions.map((s) => s.email)).toEqual(['legacy-d2@sister-corp.test']);
	});

	it('prunes recipientMeta when an address is removed from a field so manual re-typing does not resurrect stale provenance', async () => {
		const c = new ComposeStore();
		c.fromEmail = 'me@corp.test';
		vi.mocked(galSearch).mockResolvedValueOnce([
			{ id: 'd1', displayName: 'Alex Dir', email: 'alex@corp.test', source: 'directory', visibility: 'org' },
		]);
		c.to = 'alex';
		c.onGalInput('to', c.to);
		await vi.advanceTimersByTimeAsync(200);
		c.pickContact(c.galResults[0]);
		expect(c.confirmationSnapshot().to[0]).toMatchObject({ source: 'directory', visibility: 'org' });

		// User clears To field and manually types the address back.
		c.to = '';
		c.onGalInput('to', '');
		c.to = 'alex@corp.test';
		expect(c.confirmationSnapshot().to[0]).toMatchObject({
			email: 'alex@corp.test',
			source: 'external',
			visibility: 'local',
		});
	});

	it('keeps session directory source sticky and avoids stamping unsourced cache picks as external', async () => {
		vi.useFakeTimers();
		vi.mocked(recordSend).mockReset();
		vi.mocked(loadSession).mockResolvedValue({} as never);
		vi.mocked(emailSet).mockResolvedValueOnce({
			kind: 'online',
			response: { created: { 'email-1': { id: 'm-sticky' } }, notCreated: {} },
		} as never);
		vi.mocked(emailSubmissionSet).mockResolvedValueOnce({
			kind: 'online',
			response: { created: { 'sub-1': { id: 's-sticky' } } },
		} as never);

		const c = new ComposeStore();
		c.mailboxes = MAILBOXES;
		c.fromEmail = 'me@corp.test';
		vi.mocked(galSearch).mockResolvedValueOnce([
			{ id: 'd1', displayName: 'Alex Dir', email: 'alex@corp.test', source: 'directory', visibility: 'org' },
			{ id: 'l1', displayName: 'Local Only', email: 'local@third-party.test', source: 'local', visibility: 'local' },
		]);
		c.to = 'alex';
		c.onGalInput('to', c.to);
		await vi.advanceTimersByTimeAsync(200);
		// Pick directory entry in To, then pick same address as personal contact in Cc -> source stays 'directory'.
		c.pickContact(c.galResults[0]);
		c.galTarget = 'cc';
		c.pickPersonalContact({ id: 'c1', displayName: 'Alex Local', email: 'alex@corp.test' });
		// Pick unsourced cache entry in Bcc -> source stays undefined (not stamped 'external').
		c.galTarget = 'bcc';
		c.pickCacheSuggestion({ email: 'unsourced@sister-corp.test', name: 'Unsourced', count: 1 });
		// GAL card with source='local' must NOT enter observed org domains or validated directory set.
		const legacyThirdParty = { email: 'legacy@third-party.test', name: 'Third Party', count: 1 };
		vi.mocked(suggestRecipients).mockReturnValue([legacyThirdParty]);
		c.onGalInput('replyTo', 'third');
		expect(c.cacheSuggestions.map((s) => s.email)).toEqual(['legacy@third-party.test']);

		vi.useRealTimers();
		await c.createAndSubmit(null, 'me@corp.test', 'now', 30);
		expect(recordSend).toHaveBeenCalledWith('alex@corp.test', 'Alex Dir', 'directory', null);
		expect(recordSend).toHaveBeenCalledWith('unsourced@sister-corp.test', 'Unsourced', undefined, null);
	});

	it('filters local GAL cards from #localOrgDomains, dedupes cache only by primary email, honors card.visibility, and cancels pending GAL on pick', async () => {
		vi.useFakeTimers();
		const c = new ComposeStore();
		c.fromEmail = 'me@corp.test';
		// (1) local card inside galResults does NOT add third-party.test to #localOrgDomains
		vi.mocked(galSearch).mockResolvedValueOnce([
			{ id: 'd1', displayName: 'Alex Dir', email: 'primary@corp.test', addresses: [{ email: 'primary@corp.test', type: 'primary', isPrimary: true }, { email: 'alias@corp.test', type: 'alias', isPrimary: false }], source: 'directory', visibility: 'local' },
			{ id: 'l1', displayName: 'Local', email: 'local@third-party.test', source: 'local', visibility: 'local' },
		]);
		vi.mocked(suggestRecipients).mockReturnValue([
			{ email: 'alias@corp.test', name: 'Alex Alias', count: 2, source: 'directory' },
			{ email: 'unsourced@third-party.test', name: 'Third Party', count: 1 },
		]);
		c.to = 'alex';
		c.onGalInput('to', c.to);
		await vi.advanceTimersByTimeAsync(200);
		// (2) secondary alias@corp.test is NOT suppressed because cardPrimaryEmail is primary@corp.test,
		// and (1) unsourced@third-party.test is NOT promoted to directory/org.
		expect(c.cacheSuggestions.map((s) => s.email)).toEqual(['alias@corp.test', 'unsourced@third-party.test']);
		expect(c.cacheSuggestionSource(c.cacheSuggestions[1])).toBe('external');

		// (3) card.visibility='local' is honored on pickContact.
		c.pickContact(c.galResults[0]);
		expect(c.confirmationSnapshot().to[0]).toMatchObject({
			email: 'primary@corp.test',
			source: 'directory',
			visibility: 'local',
		});

		// (4) picking a cache suggestion cancels pending galTimer / bumps galSeq so dropdown does not reopen.
		const lateGal = Promise.withResolvers<Awaited<ReturnType<typeof galSearch>>>();
		vi.mocked(galSearch).mockReturnValueOnce(lateGal.promise);
		c.cc = 'third';
		c.onGalInput('cc', c.cc);
		c.pickCacheSuggestion({ email: 'unsourced@third-party.test', name: 'Third Party', count: 1, source: 'external' });
		expect(c.galShow).toBe(false);
		await vi.advanceTimersByTimeAsync(200);
		expect(galSearch).toHaveBeenCalledTimes(1); // timer was cancelled
		lateGal.resolve([{ id: 'ghost', displayName: 'Ghost', email: 'ghost@corp.test' }]);
		await Promise.resolve();
		expect(c.galShow).toBe(false);
	});

	it('promotes a legacy unsourced alias confirmed by fresh GAL to sticky directory source', async () => {
		vi.useFakeTimers();
		vi.mocked(recordSend).mockReset();
		vi.mocked(loadSession).mockResolvedValue({} as never);
		vi.mocked(emailSet).mockResolvedValueOnce({
			kind: 'online',
			response: { created: { 'email-1': { id: 'm-alias' } }, notCreated: {} },
		} as never);
		vi.mocked(emailSubmissionSet).mockResolvedValueOnce({
			kind: 'online',
			response: { created: { 'sub-1': { id: 's-alias' } } },
		} as never);

		const c = new ComposeStore();
		c.mailboxes = MAILBOXES;
		c.fromEmail = 'me@corp.test';
		vi.mocked(galSearch).mockResolvedValueOnce([
			{
				id: 'd1',
				displayName: 'Alex',
				email: 'alex@corp.test',
				addresses: [
					{ email: 'alex@corp.test', type: 'primary', isPrimary: true },
					{ email: 'alias@corp.test', type: 'alias', isPrimary: false },
				],
				source: 'directory',
				visibility: 'org',
			},
		]);
		c.to = 'alias';
		c.onGalInput('to', c.to);
		await vi.advanceTimersByTimeAsync(200);
		c.pickCacheSuggestion({ email: 'alias@corp.test', name: 'Alex Alias', count: 1 });

		vi.useRealTimers();
		await c.createAndSubmit(null, 'me@corp.test', 'now', 30);
		expect(recordSend).toHaveBeenCalledWith('alias@corp.test', 'Alex Alias', 'directory', null);
	});
});

describe('ComposeStore.createAndSubmit orchestration', () => {
	beforeEach(() => {
		vi.mocked(mailWriteOnline).mockReset().mockReturnValue(true);
		vi.mocked(loadSession).mockReset().mockResolvedValue({} as never);
		vi.mocked(emailSet).mockReset();
		vi.mocked(emailGet).mockReset();
		vi.mocked(mailDraftOpen).mockReset();
		vi.mocked(mailDraftReplace).mockReset();
		vi.mocked(emailSubmissionSet).mockReset();
		vi.mocked(recordSend).mockReset();
	});

	// #767. A primary refresh may change the default while the editor and
	// login are still live. Keep the original saved draft until confirmed.
	function restoredReply() {
		const c = new ComposeStore();
		c.primaryId = '71';
		c.mailboxes = MAILBOXES.map(folder => ({ ...folder, accountId: '71' }));
		c.editingDraftId = '81';
		c.subject = 'Edited reply';
		c.bodyText = 'Keep this text';
		c.inReplyTo = '52';
		c.replyAccountId = '71';
		c.replyTo = 'replies@example.test';
		c.to = 'recipient@example.test';
		return c;
	}

	function personalDiscovery(primary: string): Awaited<ReturnType<typeof loadSession>> {
		const name = 'owner@example.test';
		return {
			apiUrl: '/jmap', downloadUrl: '', uploadUrl: '', eventSourceUrl: '', state: 'fixture', username: name,
			capabilities: {}, primaryAccounts: { 'urn:ietf:params:jmap:mail': primary },
			accounts: { [primary]: { name, isPersonal: true, accountCapabilities: {} } },
		};
	}

	it.each(['owner', '71'])('sends ordinary personal mail without a transport probe and pins only a numeric primary (%s)', async primary => {
		const c = new ComposeStore();
		c.primaryId = primary;
		c.mailboxes = MAILBOXES.map(folder => ({ ...folder, accountId: primary }));
		c.to = 'recipient@example.test';
		c.editingDraftId = '81';
		vi.mocked(loadSession).mockResolvedValue(personalDiscovery(primary));
		vi.mocked(emailSet)
			.mockResolvedValueOnce({ kind: 'online', response: { accountId: primary, created: { 'email-1': { id: '82' } } } })
			.mockResolvedValueOnce({ kind: 'online', response: { accountId: primary, destroyed: ['81'] } });
		vi.mocked(emailSubmissionSet).mockResolvedValueOnce({
			kind: 'online', response: { accountId: primary, created: { 'sub-1': { id: '83' } } },
		});
		await expect(c.createAndSubmit(null, 'owner@example.test', 'now', 5)).resolves.toEqual({ emailId: '82', held: false });
		expect(mailWriteOnline).not.toHaveBeenCalled();
		const pin = primary === '71' ? { personalAccountId: '71' } : {};
		const options = { current: expect.any(Function), ...pin };
		expect(emailSet).toHaveBeenNthCalledWith(1, expect.any(Object), null, null, null, options);
		expect(emailSubmissionSet).toHaveBeenCalledWith(expect.any(Object), null, options);
		expect(emailSet).toHaveBeenNthCalledWith(2, null, null, ['81'], primary === '71' ? primary : null, guarded);
		c.teardown();
	});

	it.each(['preparing', 'uploading', 'failed'] as const)('keeps the original draft while an attachment is %s', async status => {
		const c = restoredReply();
		c.attachments = [{ name: 'report.pdf', type: 'application/pdf', size: 12, blobId: '', status }];
		vi.mocked(loadSession).mockResolvedValue(personalDiscovery('71'));
		await expect(c.saveDraft(null)).resolves.toBe('skipped');
		await expect(c.createAndSubmit(null, 'owner@example.test', 'now', 5)).rejects.toMatchObject({ reason: 'busy' });
		expect(c.draftSaved).toBe(false);
		expect(c.editingDraftId).toBe('81');
		expect(loadSession).not.toHaveBeenCalled();
		expect(emailSet).not.toHaveBeenCalled();
		expect(emailSubmissionSet).not.toHaveBeenCalled();
		c.teardown();
	});

	it.each(['save', 'send'])('does not %s a shared draft under the personal mailbox after a sender switch', async operation => {
		const c = restoredReply();
		c.switchSenderMailbox('42');
		c.sharedDraftSession = sharedSession('81');
		c.switchSenderMailbox(null);
		c.mailboxes = MAILBOXES.map(folder => ({ ...folder, accountId: '71' }));
		vi.mocked(loadSession).mockResolvedValue(personalDiscovery('71'));

		if (operation === 'save') await expect(c.saveDraft(null)).resolves.toBe('failed');
		else await expect(c.createAndSubmit(null, 'owner@example.test', 'now', 5)).rejects.toMatchObject({ reason: 'stale' });
		expect(c.sharedDraftReadOnly).toBe(true);
		expect(c.editingDraftId).toBe('81');
		expect(mailDraftReplace).not.toHaveBeenCalled();
		expect(emailSet).not.toHaveBeenCalled();
		expect(emailSubmissionSet).not.toHaveBeenCalled();
		c.teardown();
	});

	it('refuses to replace or send an ordinary draft after the primary changes', async () => {
		const c = restoredReply();
		c.inReplyTo = '';
		c.replyAccountId = null;
		vi.mocked(loadSession).mockResolvedValue(personalDiscovery('72'));
		await expect(c.saveDraft(null)).resolves.toBe('failed');
		await expect(c.createAndSubmit(null, 'owner@example.test', 'now', 5)).rejects.toMatchObject({ reason: 'stale' });
		expect(emailSet).not.toHaveBeenCalled();
		expect(emailSubmissionSet).not.toHaveBeenCalled();
		expect(c.editingDraftId).toBe('81');
		c.teardown();
	});

	it.each(['ordinary', 'reply', 'shared'])('stops a %s draft save when connectivity changes during discovery', async kind => {
		const c = restoredReply();
		if (kind === 'ordinary') {
			c.inReplyTo = '';
			c.replyAccountId = null;
		} else if (kind === 'shared') {
			c.switchSenderMailbox('42');
			c.mailboxes = MAILBOXES.map(folder => ({ ...folder, accountId: '42' }));
			c.fromEmail = 'team@example.test';
			c.sharedDraftSession = sharedSession('81');
		}
		const previous = offline.workOffline;
		vi.mocked(loadSession).mockImplementationOnce(async () => {
			if (kind === 'ordinary') offline.setWorkOffline(true);
			else vi.mocked(mailWriteOnline).mockReturnValue(false);
			return personalDiscovery('71');
		});
		try {
			await expect(c.saveDraft(null)).resolves.toBe('failed');
			expect(loadSession).toHaveBeenCalledOnce();
			if (kind === 'ordinary') expect(mailWriteOnline).not.toHaveBeenCalled();
			expect(emailSet).not.toHaveBeenCalled();
			expect(mailDraftReplace).not.toHaveBeenCalled();
			expect(c.editingDraftId).toBe('81');
			expect(c.draftSaveError).toBe(true);
			expect(c.sharedDraftConflict).toBe(false);
		} finally {
			offline.setWorkOffline(previous);
			c.teardown();
		}
	});

	it.each([false, true])('fails offline saves before discovery and keeps Send queue-only (reply: %s)', async reply => {
		const c = restoredReply();
		if (!reply) {
			c.inReplyTo = '';
			c.replyAccountId = null;
		}
		const previous = offline.workOffline;
		offline.setWorkOffline(true);
		vi.mocked(mailWriteOnline).mockReturnValue(false);
		try {
			await expect(c.saveDraft(null)).resolves.toBe('failed');
			expect(c.draftSaveError).toBe(true);
			expect(c.draftSaving).toBe(false);
			expect(emailSet).not.toHaveBeenCalled();
			vi.mocked(emailSet).mockResolvedValueOnce({ kind: 'queued', operation: 'create', offline: true });
			await expect(c.createAndSubmit(null, 'owner@example.test', 'now', 5)).rejects.toMatchObject({ reason: 'draft' });
			expect(loadSession).not.toHaveBeenCalled();
			expect(emailSet).toHaveBeenCalledWith(expect.any(Object), null, null, null,
				{ current: expect.any(Function), personalAccountId: '71' });
			expect(emailSubmissionSet).not.toHaveBeenCalled();
			expect(c.editingDraftId).toBe('81');
		} finally {
			offline.setWorkOffline(previous);
			c.teardown();
		}
	});

	it.each(['', 'owner', '01', '9223372036854775808'])('never queues personal mail under an invalid primary (%s)', async id => {
		const c = restoredReply();
		c.primaryId = id;
		c.replyAccountId = id;
		c.mailboxes = MAILBOXES.map(folder => ({ ...folder, accountId: id }));
		const previous = offline.workOffline;
		offline.setWorkOffline(true);
		vi.mocked(mailWriteOnline).mockReturnValue(false);
		try {
			const send = () => c.createAndSubmit(null, 'owner@example.test', 'now', 5);
			await expect(send()).rejects.toMatchObject({ reason: 'stale' });
			c.replyAccountId = null;
			c.inReplyTo = '';
			await expect(send()).rejects.toMatchObject({ reason: 'stale' });
			expect(loadSession).not.toHaveBeenCalled();
			expect(emailSet).not.toHaveBeenCalled();
			expect(emailSubmissionSet).not.toHaveBeenCalled();
		} finally {
			offline.setWorkOffline(previous);
			c.teardown();
		}
	});

	it('never stages or cleans up after a live discovery 503 even with the right cached primary', async () => {
		const actual = await vi.importActual<typeof import('$lib/jmap/client')>('$lib/jmap/client');
		const discovery = personalDiscovery('71');
		const transport = vi.fn()
			.mockResolvedValueOnce({ ok: true, status: 200, json: async () => discovery })
			.mockResolvedValue({ ok: false, status: 503 });
		const c = restoredReply();
		vi.stubGlobal('fetch', transport);
		actual.resetJmapAuthContext();
		try {
			expect(await actual.loadSession()).toEqual(discovery);
			// A normal refresh on this same transport can still return the cache.
			expect(await actual.loadSession()).toEqual(discovery);
			vi.mocked(loadSession).mockImplementation(actual.loadSession);
			await expect(c.saveDraft(null)).resolves.toBe('failed');
			await expect(c.createAndSubmit(null, 'owner@example.test', 'now', 5)).rejects.toThrow('Session load failed');
			expect(transport).toHaveBeenCalledTimes(4);
			expect(emailSet).not.toHaveBeenCalled();
			expect(emailSubmissionSet).not.toHaveBeenCalled();
			expect(c.editingDraftId).toBe('81');
			expect(c.inReplyTo).toBe('52');
			expect(c.bodyText).toBe('Keep this text');
			expect(c.pendingDelivery).toBeNull();
		} finally {
			c.teardown();
			actual.resetJmapAuthContext();
			vi.unstubAllGlobals();
		}
	});

	it('allows only the pinned personal queue while offline and invalidates the write on reconnect', async () => {
		const c = restoredReply();
		vi.mocked(mailWriteOnline).mockReturnValue(false);
		vi.mocked(emailSet).mockImplementationOnce(async (_create, _update, _destroy, account, options) => {
			expect(account).toBeNull();
			expect(options?.personalAccountId).toBe('71');
			expect(options?.current?.()).toBe(true);
			return { kind: 'queued', operation: 'create', offline: true };
		});
		await expect(c.createAndSubmit(null, 'owner@example.test', 'now', 5)).rejects.toMatchObject({ reason: 'draft' });
		expect(loadSession).not.toHaveBeenCalled();
		expect(emailSubmissionSet).not.toHaveBeenCalled();
		expect(c.editingDraftId).toBe('81');
		c.teardown();

		const reconnected = restoredReply();
		vi.mocked(emailSet).mockImplementationOnce(async (_create, _update, _destroy, _account, options) => {
			vi.mocked(mailWriteOnline).mockReturnValue(true);
			expect(options?.current?.()).toBe(false);
			throw new MailWriteIssue('stale');
		});
		await expect(reconnected.createAndSubmit(null, 'owner@example.test', 'now', 5)).rejects.toMatchObject({ reason: 'stale' });
		expect(loadSession).not.toHaveBeenCalled();
		expect(emailSubmissionSet).not.toHaveBeenCalled();
		expect(reconnected.editingDraftId).toBe('81');
		reconnected.teardown();
	});

	it.each(['changed', 'missing', 'nonpersonal'] as const)('refuses a %s primary at Save and Send and retries only in the original mailbox', async reason => {
		const c = restoredReply();
		const discovery = personalDiscovery(reason === 'changed' ? '72' : '71');
		if (reason === 'missing') discovery.primaryAccounts = {};
		if (reason === 'nonpersonal') discovery.accounts['71'].isPersonal = false;
		vi.mocked(loadSession).mockResolvedValue(discovery);
		await expect(c.saveDraft(null)).resolves.toBe('failed');
		await expect(c.createAndSubmit(null, 'owner@example.test', 'now', 5)).rejects.toMatchObject({ reason: 'stale' });
		expect(emailSet).not.toHaveBeenCalled();
		expect(emailSubmissionSet).not.toHaveBeenCalled();
		expect(c.editingDraftId).toBe('81');
		expect(c.bodyText).toBe('Keep this text');
		expect(c.inReplyTo).toBe('52');

		vi.mocked(loadSession).mockResolvedValue(personalDiscovery('71'));
		vi.mocked(emailSet)
			.mockResolvedValueOnce({ kind: 'online', response: { accountId: '71', created: { 'draft-1': { id: '82' } } } })
			.mockResolvedValueOnce({ kind: 'online', response: { accountId: '71', destroyed: ['81'] } })
			.mockResolvedValueOnce({ kind: 'online', response: { accountId: '71', created: { 'email-1': { id: '83' } } } })
			.mockResolvedValueOnce({ kind: 'online', response: { accountId: '71', destroyed: ['82'] } });
		vi.mocked(emailSubmissionSet).mockResolvedValueOnce({
			kind: 'online', response: { accountId: '71', created: { 'sub-1': { id: '84' } } },
		});
		const expected = expect.objectContaining({
			inReplyTo: '52', replyTo: [{ email: 'replies@example.test' }],
			bodyValues: expect.objectContaining({ text: { value: 'Keep this text', partId: 'text' } }),
		});
		await expect(c.saveDraft(null)).resolves.toBe('saved');
		expect(c.editingDraftId).toBe('82');
		expect(emailSet).toHaveBeenNthCalledWith(1, { 'draft-1': expected }, null, null, null,
			{ ...guarded, personalAccountId: '71' });
		expect(emailSet).toHaveBeenNthCalledWith(2, null, null, ['81'], '71', guarded);
		await expect(c.createAndSubmit(null, 'owner@example.test', 'now', 5)).resolves.toMatchObject({ emailId: '83' });
		const options = { current: expect.any(Function), personalAccountId: '71' };
		expect(emailSet).toHaveBeenNthCalledWith(3, { 'email-1': expected }, null, null, null, options);
		expect(emailSubmissionSet).toHaveBeenCalledWith({ 'sub-1': expect.objectContaining({ emailId: '83' }) }, null, options);
		expect(emailSet).toHaveBeenNthCalledWith(4, null, null, ['82'], '71', guarded);
		c.resetOwnedState();
		expect(c.replyAccountId).toBeNull();
		c.teardown();
	});

	it.each(['save', 'stage', 'submit'] as const)('retains the original draft on an unconfirmed %s receipt', async phase => {
		const c = restoredReply();
		vi.mocked(loadSession).mockResolvedValue(personalDiscovery('71'));
		if (phase === 'save') {
			vi.mocked(emailSet).mockResolvedValueOnce({ kind: 'online', response: { created: { 'draft-1': { id: '82' } } } });
			await expect(c.saveDraft(null)).resolves.toBe('unknown');
		} else {
			vi.mocked(emailSet).mockResolvedValueOnce({
				kind: 'online', response: { accountId: phase === 'stage' ? '72' : '71', created: { 'email-1': { id: '82' } } },
			});
			if (phase === 'submit') vi.mocked(emailSubmissionSet).mockResolvedValueOnce({
				kind: 'online', response: { accountId: '72', created: { 'sub-1': { id: '83' } } },
			});
			await expect(c.createAndSubmit(null, 'owner@example.test', 'now', 5)).rejects.toMatchObject({ reason: 'unknown' });
		}
		expect(emailSet).toHaveBeenCalledTimes(1);
		expect(emailSubmissionSet).toHaveBeenCalledTimes(phase === 'submit' ? 1 : 0);
		expect(c.editingDraftId).toBe('81');
		expect(c.inReplyTo).toBe('52');
		expect(c.pendingDelivery).toBe('unknown');
		c.teardown();
	});

	it('clears the parent on a mailbox switch and rejects unsupported submit-only replies', async () => {
		const c = new ComposeStore();
		c.inReplyTo = 'original';
		c.replyAccountId = '71';
		expect(c.buildMsg(null).inReplyTo).toBe('original');
		c.switchSenderMailbox('42');
		expect(c.replyAccountId).toBeNull();
		expect(c.buildMsg(null).inReplyTo).toBeUndefined();
		c.inReplyTo = 'shared-parent';
		c.fromEmail = 'team@example.test';
		await expect(c.createAndSubmit(null, '', 'now', 30, () => true, undefined, {
			mode: 'send_as', submitOnly: true,
		})).rejects.toMatchObject({ reason: 'rejected' });
		expect(emailSet).not.toHaveBeenCalled();
		expect(emailSubmissionSet).not.toHaveBeenCalled();
	});

	it.each(['matching', 'wrong target', 'expired', 'missing deadline'])('checks a %s pending Undo receipt', async (kind) => {
		const c = new ComposeStore();
		c.mailboxes = MAILBOXES;
		vi.mocked(emailSet).mockResolvedValueOnce({ kind: 'online', response: { created: { 'email-1': { id: 'stage' } } } });
		vi.mocked(emailSubmissionSet).mockImplementationOnce(async create => {
			const { sendAt } = create['sub-1'] as { sendAt: string };
			const receipt = {
				id: kind === 'wrong target' ? 'other' : 'stage', emailId: 'stage', undoStatus: 'pending',
				sendAt: kind === 'missing deadline' ? undefined : kind === 'expired' ? '2001-01-01T00:00:00Z' : sendAt,
			};
			return { kind: 'online', response: { created: { 'sub-1': receipt } } };
		});
		const result = c.createAndSubmit(null, 'me@example.test', 'now', 5);
		if (kind === 'matching') {
			await expect(result).resolves.toMatchObject({ emailId: 'stage', undoUntil: expect.any(Number) });
		} else {
			await expect(result).rejects.toMatchObject({ reason: 'unknown' });
			expect(c.pendingDelivery).toBe('unknown');
		}
	});

	it.each([
		{ id: 'tag', name: 'Project' },
		{ id: 'tag', name: 'Archive', role: 'archive' },
	])('files $name on the accepted Sent id and retries only filing after an unconfirmed patch', async label => {
		const c = new ComposeStore();
		c.primaryId = 'owner';
		c.mailboxes = [...MAILBOXES, label].map(folder => ({
			...folder, accountId: 'owner',
			myRights: { mayAddItems: true, mayRemoveItems: true, mayRename: folder.id === label.id }
		}));
		vi.mocked(loadSession).mockResolvedValue({
			primaryAccounts: { 'urn:ietf:params:jmap:mail': 'owner' }, accounts: { owner: { isPersonal: true } },
		} as never);
		vi.mocked(mailboxGet).mockResolvedValue(c.mailboxes);
		expect(await c.sentCopy.refresh()).toBe(true);
		c.sendTags = ['tag'];
		await expect(c.createAndSubmit(null, '', 'custom', 30)).rejects.toThrow();
		expect(emailSet).not.toHaveBeenCalled();
		vi.mocked(emailSet)
			.mockResolvedValueOnce({ kind: 'online', response: { accountId: 'owner', created: { 'email-1': { id: 'stage' } } } })
			.mockResolvedValueOnce({ kind: 'online', response: { accountId: 'owner', updated: { other: null } } })
			.mockResolvedValueOnce({ kind: 'online', response: { accountId: 'owner', updated: { sent: null } } });
		vi.mocked(emailSubmissionSet).mockResolvedValueOnce({
			kind: 'online', response: { accountId: 'owner', created: { 'sub-1': { id: 'sent' } } },
		});
		const result = await c.createAndSubmit(null, 'me@example.test', 'now', 30);
		if (!('copy' in result) || !result.copy) throw new Error('Missing filing receipt');
		expect(vi.mocked(emailSubmissionSet).mock.calls[0][0]['sub-1']).toEqual({ emailId: 'stage', onSendUndoWindowSeconds: 0 });
		c.resetOwnedState();
		await result.copy.file(() => true);
		expect(result.copy.failed).toBe(true);
		// A retry must recheck the accepted label before patching the Sent copy.
		vi.mocked(mailboxGet).mockResolvedValueOnce(c.mailboxes.filter(folder => folder.id !== 'tag'));
		await result.copy.file(() => true);
		expect(result.copy.failed).toBe(true);
		expect(result.copy.filed).toBe(false);
		expect(emailSet).toHaveBeenCalledTimes(2);
		await result.copy.file(() => true);
		expect(result.copy.filed).toBe(true);
		expect(emailSubmissionSet).toHaveBeenCalledTimes(1);
		for (const attempt of [2, 3]) {
			expect(emailSet).toHaveBeenNthCalledWith(attempt, null, { sent: { 'mailboxIds/tag': true } }, null, 'owner', guarded);
		}
	});

	describe.each(['to', 'bcc'] as const)('unresolved group in %s', (field) => {
		const query = 'team@example.test';
		const group = { id: 'g', name: query, memberCount: 1 };

		function startGroup() {
			const c = new ComposeStore();
			c.mailboxes = MAILBOXES;
			c.to = 'other@example.test';
			c[field] = query;
			c.onGalInput(field, query);
			return { c, pick: c.pickGroup(group) };
		}

		async function expectBlocked(c: ComposeStore) {
			expect(c[field]).toContain(query);
			await expect(c.saveDraft(null)).resolves.toBe('skipped');
			await expect(c.createAndSubmit(null, 'me@x.test', 'now', 30)).rejects.toMatchObject({ reason: 'busy' });
			expect(emailSet).not.toHaveBeenCalled();
			expect(mailDraftReplace).not.toHaveBeenCalled();
			expect(emailSubmissionSet).not.toHaveBeenCalled();
		}

		it.each(['rejected', 'empty', 'malformed'])('blocks after a %s expansion until retry succeeds', async (failure) => {
			const member = { name: '', email: 'member@example.test' };
			if (failure === 'rejected') vi.mocked(expandGroup).mockRejectedValueOnce(new Error('offline'));
			else vi.mocked(expandGroup).mockResolvedValueOnce(failure === 'empty' ? [] : [
				member, { name: '', email: 'bad,address@example.test' }
			]);
			const { c, pick } = startGroup();
			await pick;
			expect(c[field]).toBe(query);
			await expectBlocked(c);

			c.onGalInput(field, query);
			vi.mocked(expandGroup).mockResolvedValueOnce([member]);
			await c.pickGroup(group);
			expect(c[field]).toBe(member.email);
			expect(c.expandingGroup).toBe(false);
			c.teardown();
		});

		it.each(['edit', 'mention', 'mailbox switch'])('keeps blocking across an unrelated %s', async (change) => {
			const pending = Promise.withResolvers<Awaited<ReturnType<typeof expandGroup>>>();
			vi.mocked(expandGroup).mockReturnValueOnce(pending.promise);
			const { c, pick } = startGroup();
			if (change === 'edit') {
				c[field] = `another@example.test, ${query}`;
				c.onGalInput(field, c[field], 3);
			} else if (change === 'mention') {
				c.mentionRecipient('Another', 'another@example.test');
			} else {
				c.switchSenderMailbox('shared');
				c.mailboxes = MAILBOXES;
			}
			await expectBlocked(c);
			pending.resolve([{ name: '', email: 'member@example.test' }]);
			await pick;
			if (change === 'mention' && field === 'bcc') {
				// A To mention leaves the Bcc lookup current.
				expect(c.bcc).toBe('member@example.test');
			} else {
				await expectBlocked(c);
				c[field] = 'replacement@example.test';
				c.onGalInput(field, c[field]);
			}
			expect(c.expandingGroup).toBe(false);
			c.teardown();
		});
	});

	it('skips draft replacement when a group is picked during discovery', async () => {
		const c = new ComposeStore();
		c.mailboxes = MAILBOXES;
		c.editingDraftId = 'original';
		c.to = 'team@example.test';
		c.onGalInput('to', c.to);
		const saving = c.saveDraft(null);
		vi.mocked(expandGroup).mockResolvedValueOnce([]);
		await c.pickGroup({ id: 'g', name: c.to, memberCount: 1 });
		await expect(saving).resolves.toBe('skipped');
		expect(c.editingDraftId).toBe('original');
		expect(c.draftSaving).toBe(false);
		expect(emailSet).not.toHaveBeenCalled();
		c.teardown();
	});

	it('blocks submission of an address-shaped group query until members replace it', async () => {
		const c = new ComposeStore();
		c.mailboxes = MAILBOXES;
		c.to = 'team@example.test';
		c.onGalInput('to', c.to);
		const pending = Promise.withResolvers<Awaited<ReturnType<typeof expandGroup>>>();
		vi.mocked(expandGroup).mockReturnValueOnce(pending.promise);
		const pick = c.pickGroup({ id: 'g', name: c.to, memberCount: 1 });
		const send = () => c.createAndSubmit(null, 'me@x.test', 'now', 30);
		await expect(send()).rejects.toMatchObject({ reason: 'busy' });
		expect(emailSet).not.toHaveBeenCalled();
		expect(emailSubmissionSet).not.toHaveBeenCalled();

		pending.resolve([{ name: '', email: 'member@example.test' }]);
		await pick;
		vi.mocked(emailSet).mockResolvedValueOnce({
			kind: 'online', response: { created: { 'email-1': { id: 'new-email' } } }
		} as never);
		vi.mocked(emailSubmissionSet).mockResolvedValueOnce({
			kind: 'online', response: { created: { 'sub-1': { id: 'ok' } } }
		});
		await send();
		expect(vi.mocked(emailSet).mock.calls[0][0]).toMatchObject({
			'email-1': { to: [{ email: 'member@example.test' }] }
		});
	});

	it('refuses to send without a drafts mailbox', async () => {
		const c = new ComposeStore();
		await expect(c.createAndSubmit(null, 'me@x.test', 'now', 30)).rejects.toThrow(/Drafts folder/i);
		expect(emailSet).not.toHaveBeenCalled();
	});

	it('rejects offline and failed Email/set creates with bounded errors', async () => {
		const c = new ComposeStore();
		c.mailboxes = MAILBOXES;
		vi.mocked(emailSet).mockResolvedValueOnce({ offline: true } as never);
		await expect(c.createAndSubmit(null, 'me@x.test', 'now', 30)).rejects.toThrow(/offline/i);

		vi.mocked(emailSet).mockResolvedValueOnce({ kind: 'online', response: { created: {}, notCreated: { 'email-1': { type: 'overQuota', description: 'mailbox quota' } } } });
		await expect(c.createAndSubmit(null, 'me@x.test', 'now', 30)).rejects.toThrow('mailbox quota');
		vi.mocked(emailSet).mockResolvedValueOnce({ kind: 'online', response: { created: {}, notCreated: {} } } as never);
		await expect(c.createAndSubmit(null, 'me@x.test', 'now', 30)).rejects.toThrow(/Failed to create email/i);
	});

	it('returns held status, cleans the prior draft, and records To/Cc/Bcc recipients', async () => {
		const c = new ComposeStore();
		c.mailboxes = MAILBOXES;
		c.editingDraftId = 'old-draft';
		c.to = 'Alice <a@x.test>';
		c.cc = 'c@x.test';
		c.bcc = 'b@x.test';
		vi.mocked(emailSet)
			.mockResolvedValueOnce({ kind: 'online', response: { created: { 'email-1': { id: 'new-email' } }, notCreated: {} } } as never)
			.mockResolvedValueOnce({ kind: 'online', response: { updated: {} } } as never);
		vi.mocked(emailSubmissionSet).mockResolvedValueOnce({ kind: 'online', response: { created: { 'sub-1': { id: 's1', heldForApproval: true } } } } as never);

		await expect(c.createAndSubmit(null, 'me@x.test', 'custom', 60)).resolves.toEqual({ emailId: 'new-email', held: true });
		expect(emailSubmissionSet).toHaveBeenCalledWith(expect.objectContaining({ 'sub-1': expect.objectContaining({ emailId: 'new-email' }) }), null, { current: expect.any(Function) });
		expect(emailSet).toHaveBeenLastCalledWith(null, null, ['old-draft'], null, guarded);
		expect(c.editingDraftId).toBeNull();
		expect(recordSend).toHaveBeenCalledTimes(3);
	});

	it('tolerates old-draft cleanup failure after a confirmed online submission', async () => {
		const c = new ComposeStore();
		c.mailboxes = MAILBOXES;
		c.editingDraftId = 'old-draft';
		c.to = 'a@x.test';
		vi.mocked(emailSet)
			.mockResolvedValueOnce({ kind: 'online', response: { created: { 'email-1': { id: 'new-email' } } } } as never)
			.mockRejectedValueOnce(new Error('cleanup unavailable'));
		vi.mocked(emailSubmissionSet).mockResolvedValueOnce({
			kind: 'online', response: { created: { 'sub-1': { id: 'ok' } } },
		});
		await expect(c.createAndSubmit(null, 'me@x.test', 'now', 30)).resolves.toEqual({ emailId: 'new-email', held: false });
		expect(c.editingDraftId).toBeNull();
		expect(emailSet).toHaveBeenLastCalledWith(null, null, ['old-draft'], null, guarded);
	});

	// A conflicting response cannot authorize the two-stage cleanup.
	it.each([
		{ notCreated: { 'sub-1': { type: 'overQuota', description: '' } }, updated: { other: null } },
		{ notCreated: { 'sub-1': { type: '  ', description: '' } } },
		{ notCreated: { 'sub-1': { type: 'forbidden', description: '' } }, destroyed: ['other'] }
	])('preserves the staged draft on an ambiguous submission rejection, case %#', async response => {
		const c = new ComposeStore();
		c.to = 'a@x.test';
		c.mailboxes = MAILBOXES;
		vi.mocked(emailSet).mockResolvedValueOnce({
			kind: 'online', response: { created: { 'email-1': { id: 'stage' } } }
		});
		vi.mocked(emailSubmissionSet).mockResolvedValueOnce({ kind: 'online', response });
		await expect(c.createAndSubmit(null, 'me@x.test', 'now', 5)).rejects.toMatchObject({ reason: 'unknown' });
		expect(emailSet).toHaveBeenCalledOnce();
		expect(c.pendingStageId).toBe('stage');
		expect(recordSend).not.toHaveBeenCalled();
	});

	// #756. Creating a draft and accepting its submission are distinct receipts.
	it.each([
		{ kind: 'queued', offline: true, operation: 'submission' },
		{ kind: 'unknown' },
	] as const)('retains draft references without resubmitting a $kind result', async (outcome) => {
		const c = new ComposeStore();
		c.to = 'a@x.test';
		c.editingDraftId = 'prior';
		c.mailboxes = MAILBOXES;
		vi.mocked(emailSet).mockResolvedValueOnce({ kind: 'online', response: { created: { 'email-1': { id: 'stage' } } } });
		vi.mocked(emailSubmissionSet).mockResolvedValueOnce(outcome);
		const send = () => c.createAndSubmit(null, 'me@x.test', 'now', 5);
		if (outcome.kind === 'queued') {
			await expect(send()).resolves.toEqual({ emailId: 'stage', queued: true });
		} else {
			await expect(send()).rejects.toMatchObject({ reason: 'unknown' });
		}
		await expect(send()).rejects.toThrow();
		expect(c.to).toBe('a@x.test');
		expect(c.editingDraftId).toBe('prior');
		expect(c.pendingStageId).toBe('stage');
		expect(emailSet).toHaveBeenCalledTimes(1);
		expect(emailSubmissionSet).toHaveBeenCalledTimes(1);
		expect(recordSend).not.toHaveBeenCalled();
	});

	it.each(['no write', 'local refusal', 'logout', 'replacement edit'])('never destroys a staged or edited draft on %s', async (reason) => {
		const c = new ComposeStore();
		c.to = 'a@x.test';
		c.editingDraftId = 'prior';
		c.mailboxes = MAILBOXES;
		vi.mocked(emailSet).mockResolvedValueOnce({ kind: 'online', response: { created: { 'email-1': { id: 'stage' } } } });
		vi.mocked(emailSubmissionSet).mockImplementationOnce(async () => {
			if (reason === 'no write') return { offline: true } as const;
			if (reason === 'local refusal') throw new Error('local refusal');
			if (reason === 'logout') login++;
			if (reason === 'replacement edit') c.subject = 'newer';
			return { kind: 'online', response: { notCreated: { 'sub-1': { type: 'overQuota', description: '' } } } } as const;
		});
		await expect(c.createAndSubmit(null, 'me@x.test', 'now', 5)).rejects.toThrow();
		expect(c.editingDraftId).toBe('prior');
		expect(emailSet).toHaveBeenCalledTimes(1);
		expect(recordSend).not.toHaveBeenCalled();
	});

	it.each([
		{ destroyed: ['stage', 'other'] },
		{ destroyed: ['stage', 'stage'] },
		{ destroyed: 'stage-suffix' },
		{ destroyed: ['stage'], updated: { other: null } },
		{ destroyed: ['stage'], notDestroyed: { stage: null } },
		{ destroyed: ['stage'], notUpdated: [] },
		{ destroyed: ['stage'], type: 'forbidden' },
	])('stops before permanent deletion on an ambiguous staged destroy, case %#', async response => {
		const c = new ComposeStore();
		c.to = 'a@x.test';
		c.mailboxes = MAILBOXES;
		vi.mocked(emailSet)
			.mockResolvedValueOnce({ kind: 'online', response: { created: { 'email-1': { id: 'stage' } } } })
			.mockResolvedValueOnce({ kind: 'online', response: response as JmapMethodResponse });
		vi.mocked(emailSubmissionSet).mockResolvedValueOnce({
			kind: 'online', response: { notCreated: { 'sub-1': { type: 'overQuota', description: '' } } },
		});
		await expect(c.createAndSubmit(null, 'me@x.test', 'now', 5)).rejects.toBeInstanceOf(SubmissionMarkerError);
		expect(emailSet).toHaveBeenCalledTimes(2);
		expect(emailSet).toHaveBeenLastCalledWith(null, null, ['stage'], null, guarded);
	});

	it('rechecks the same login after the first staged destroy', async () => {
		const c = new ComposeStore();
		c.to = 'a@x.test';
		c.editingDraftId = 'prior';
		c.mailboxes = MAILBOXES;
		vi.mocked(emailSet)
			.mockResolvedValueOnce({ kind: 'online', response: { created: { 'email-1': { id: 'stage' } } } })
			.mockImplementationOnce(async () => {
				login++;
				return { kind: 'online' as const, response: { destroyed: ['stage'] } };
			});
		vi.mocked(emailSubmissionSet).mockResolvedValueOnce({
			kind: 'online', response: { notCreated: { 'sub-1': { type: 'overQuota', description: '' } } },
		});
		await expect(c.createAndSubmit(null, 'me@x.test', 'now', 5)).rejects.toBeInstanceOf(SubmissionMarkerError);
		expect(emailSet).toHaveBeenCalledTimes(2);
		expect(emailSet).toHaveBeenLastCalledWith(null, null, ['stage'], null, guarded);
		expect(c.editingDraftId).toBe('prior');
	});

	it('turns submission markers into typed errors and purges the staged message twice', async () => {
		const c = new ComposeStore();
		c.mailboxes = MAILBOXES;
		c.to = 'a@x.test';
		vi.mocked(emailSet)
			.mockResolvedValueOnce({ kind: 'online', response: { created: { 'email-1': { id: 'staged' } } } } as never)
			.mockResolvedValue({ kind: 'online', response: { destroyed: ['staged'] } });
		vi.mocked(emailSubmissionSet).mockResolvedValueOnce({ kind: 'online', response: {
			notCreated: { 'sub-1': { type: 'smime_encrypt_no_cert', addresses: ['a@x.test'] } },
		} } as never);
		try {
			await c.createAndSubmit(null, 'me@x.test', 'now', 30);
			throw new Error('expected failure');
		} catch (error) {
			expect(error).toBeInstanceOf(SubmissionMarkerError);
			expect(error).toMatchObject({ code: 'smime_encrypt_no_cert', addresses: ['a@x.test'] });
		}
		expect(emailSet).toHaveBeenNthCalledWith(2, null, null, ['staged'], null, guarded);
		expect(emailSet).toHaveBeenNthCalledWith(3, null, null, ['staged'], null, guarded);
	});

	it('preserves the submission error when staged-message cleanup also fails', async () => {
		const c = new ComposeStore();
		c.mailboxes = MAILBOXES;
		vi.mocked(emailSet)
			.mockResolvedValueOnce({ kind: 'online', response: { created: { 'email-1': { id: 'staged' } } } } as never)
			.mockRejectedValue(new Error('cleanup failure'));
		const rejected = new JmapMethodError('forbidden');
		vi.mocked(emailSubmissionSet).mockRejectedValueOnce(rejected);
		await expect(c.createAndSubmit(null, 'me@x.test', 'now', 30)).rejects.toBe(rejected);
		expect(emailSet).toHaveBeenCalledTimes(2);
		expect(emailSet).toHaveBeenLastCalledWith(null, null, ['staged'], null, guarded);
	});

	it('does not resubmit a queued draft or report it as a submission', async () => {
		const c = new ComposeStore();
		c.mailboxes = MAILBOXES;
		c.to = 'one@example.test';
		vi.mocked(emailSet).mockResolvedValueOnce({ kind: 'queued', offline: true, operation: 'create' });
		await expect(c.createAndSubmit(null, 'me@x.test', 'now', 5)).rejects.toMatchObject({ reason: 'draft' });
		expect(c.to).toBe('one@example.test');
		expect(emailSubmissionSet).not.toHaveBeenCalled();
		expect(recordSend).not.toHaveBeenCalled();
	});

	it('rejects overlap and suppresses late cleanup on a closed composer', async () => {
		const c = new ComposeStore();
		c.mailboxes = MAILBOXES;
		c.editingDraftId = 'existing';
		let finish!: () => void;
		vi.mocked(emailSet).mockResolvedValueOnce({
			kind: 'online', response: { created: { 'email-1': { id: 'stage' } } },
		});
		vi.mocked(emailSubmissionSet).mockImplementationOnce(() => new Promise((resolve) => {
			finish = () => resolve({ kind: 'online', response: { created: { 'sub-1': { id: 'ok' } } } });
		}));
		const send = () => c.createAndSubmit(null, 'me@x.test', 'now', 5);
		const first = send();
		await vi.waitFor(() => expect(emailSubmissionSet).toHaveBeenCalledTimes(1));
		await expect(send()).rejects.toMatchObject({ reason: 'busy' });
		c.teardown();
		finish();
		await expect(first).rejects.toMatchObject({ reason: 'stale' });
		expect(c.editingDraftId).toBe('existing');
		expect(emailSet).toHaveBeenCalledTimes(1);
		expect(recordSend).not.toHaveBeenCalled();
	});

	it('submits the atomically replaced shared draft tuple without staging a second email', async () => {
		const c = new ComposeStore();
		c.mailboxes = [{ id: 'shared-drafts', name: 'Drafts', role: 'drafts', myRights: { maySubmit: true } }];
		c.sharedAccountId = '42';
		c.sharedDraftsEnabled = true;
		c.to = 'a@x.test';
		c.sharedDraftSession = sharedSession('100', '1', '2');
		vi.mocked(mailDraftReplace).mockResolvedValueOnce(sharedSession('101', '2', '2'));
		vi.mocked(emailSubmissionSet).mockResolvedValueOnce({ kind: 'online', response: { created: { 'sub-1': { id: 'submission' } } } } as never);
		await expect(c.createAndSubmit(null, 'me@x.test', 'now', 30)).resolves.toEqual({ emailId: '101', held: false });
		expect(emailSet).not.toHaveBeenCalled();
		expect(emailSubmissionSet).toHaveBeenCalledWith({ 'sub-1': expect.objectContaining({
			emailId: '101', draftSessionId: 'session', draftLeaseEpoch: '2', draftRevision: '2',
		}) }, '42', { current: expect.any(Function) });
	});
});

describe('ComposeStore.saveDraft (slice 2a)', () => {
	beforeEach(() => {
		vi.mocked(loadSession).mockReset().mockResolvedValue({} as never);
		vi.mocked(emailSet).mockReset();
		vi.mocked(mailDraftReplace).mockReset();
		vi.mocked(mailDraftLease).mockReset();
		vi.mocked(mailDraftOpen).mockReset();
	});

	afterEach(() => {
		vi.useRealTimers();
	});

	it('no-ops when the draft is empty (no subject/body/recipients) — no network call', async () => {
		const c = new ComposeStore();
		// Empty draft → returns before loadSession/emailSet, so nothing is mocked.
		await c.saveDraft(null);
		expect(c.draftSaving).toBe(false);
		expect(c.draftSaved).toBe(false);
	});

	it('skips a concurrent save and a non-empty draft without a drafts mailbox', async () => {
		const c = new ComposeStore();
		c.subject = 'Subject';
		c.draftSaving = true;
		await c.saveDraft(null);
		expect(loadSession).not.toHaveBeenCalled();
		c.draftSaving = false;
		await c.saveDraft(null);
		expect(emailSet).not.toHaveBeenCalled();
		expect(c.draftSaving).toBe(false);
	});

	it('creates a draft, replaces an old draft id, and clears the saved flash', async () => {
		vi.useFakeTimers();
		const c = new ComposeStore();
		c.mailboxes = MAILBOXES;
		c.subject = 'Subject';
		c.editingDraftId = 'old';
		vi.mocked(emailSet).mockResolvedValueOnce({ kind: 'online', response: { created: { 'draft-1': { id: 'new' } } } } as never);
		await c.saveDraft(null, 'me@x.test');
		expect(emailSet).toHaveBeenNthCalledWith(1, expect.any(Object), null, null, null, guarded);
		expect(emailSet).toHaveBeenNthCalledWith(2, null, null, ['old'], null, guarded);
		expect(c.editingDraftId).toBe('new');
		expect(c.draftSaved).toBe(true);
		await vi.advanceTimersByTimeAsync(2000);
		expect(c.draftSaved).toBe(false);
	});

	it('reports a zero-write offline draft as unsaved and retains the original draft', async () => {
		vi.useFakeTimers();
		const c = new ComposeStore();
		c.mailboxes = MAILBOXES;
		c.to = 'a@x.test';
		c.editingDraftId = 'old';
		vi.mocked(emailSet).mockResolvedValueOnce({ offline: true } as never);
		await c.saveDraft(null);
		expect(c.draftSaved).toBe(false);
		expect(c.draftSaveError).toBe(true);
		expect(c.editingDraftId).toBe('old');
		expect(emailSet).toHaveBeenCalledTimes(1);
		expect(emailSet).toHaveBeenCalledWith(expect.any(Object), null, null, null, guarded);

		vi.mocked(emailSet).mockRejectedValueOnce(new Error('db offline'));
		await c.saveDraft(null);
		expect(c.draftSaveError).toBe(true);
		await vi.advanceTimersByTimeAsync(3000);
		expect(c.draftSaveError).toBe(true);
		expect(c.editingDraftId).toBe('old');
		vi.mocked(emailSet).mockResolvedValueOnce({ kind: 'online', response: { created: { 'draft-1': { id: 'new' } } } } as never);
		expect(await c.saveDraft(null)).toBe('saved');
		expect(c.draftSaveError).toBe(false);
		expect(c.editingDraftId).toBe('new');
	});

	it.each(['offline', 'unknown', 'edited', 'login', 'closed'])('keeps a prior draft through %s save', async (mode) => {
		const c = new ComposeStore();
		c.mailboxes = MAILBOXES;
		c.editingDraftId = 'old';
		c.subject = 'original';
		vi.mocked(emailSet).mockImplementationOnce(async () => {
			if (mode === 'offline') throw new Error('no local authority');
			if (mode === 'unknown') return { kind: 'unknown' } as const;
			if (mode === 'edited') c.subject = 'replacement';
			if (mode === 'login') login++;
			if (mode === 'closed') c.teardown();
			return { kind: 'online', response: { created: { 'draft-1': { id: 'new' } } } } as const;
		});
		await c.saveDraft(null, 'me@example.test');
		expect(c.editingDraftId).toBe('old');
		expect(c.draftSaved).toBe(false);
		expect(c.subject).toBe(mode === 'edited' ? 'replacement' : 'original');
		if (mode === 'unknown') await c.saveDraft(null);
		expect(emailSet).toHaveBeenCalledTimes(1);
		expect(emailSet).toHaveBeenCalledWith(expect.any(Object), null, null, null, guarded);
		c.teardown();
	});

	it.each([
		{ accountId: 'other' }, { messageId: 'other' }, { id: '' }, { leaseHolderUserId: '20' },
		{ leaseEpoch: '0' }, { finalSenderAddress: 'other@example.test' }, { receivedAt: '2000-01-01T00:00:00Z' },
		{ leaseExpiresAt: '2000-01-01T00:00:00Z' },
	])('refuses an invalid original lease, case %#', async mismatch => {
		const c = new ComposeStore();
		c.sharedAccountId = '42';
		c.fromEmail = 'team@example.test';
		c.provisionalDraftId = '100';
		const lease = sharedSession();
		const response = { ...lease, ...mismatch };
		vi.mocked(mailDraftOpen).mockResolvedValueOnce(response);
		await expect(c.openSharedDraft('100', lease.receivedAt, c.fromEmail, () => true, 19))
			.rejects.toMatchObject({ reason: 'rejected' });
		expect(c.editingDraftId).toBeNull();
		expect(c.sharedDraftSession).toBeNull();
		expect(emailSet).not.toHaveBeenCalled();
	});

	it.each(['personal', 'shared'])('blocks writes for a provisional %s draft', async mode => {
		const c = new ComposeStore();
		c.mailboxes = MAILBOXES;
		c.subject = 'partial';
		c.provisionalDraftId = 'original';
		if (mode === 'shared') c.sharedAccountId = '42';
		await expect(c.saveDraft(null)).resolves.toBe('skipped');
		await expect(c.createAndSubmit(null, '', 'now', 30)).rejects.toMatchObject({ reason: 'busy' });
		expect(emailSet).not.toHaveBeenCalled();
	});

	it('adopts a committed replacement while keeping newer text dirty for the next save', async () => {
		const c = new ComposeStore();
		c.mailboxes = MAILBOXES;
		c.sharedAccountId = '42';
		c.sharedDraftsEnabled = true;
		c.sharedDraftSession = sharedSession();
		c.editingDraftId = '100';
		c.fromEmail = 'team@example.test';
		c.subject = 'first';
		const replacing = Promise.withResolvers<ReturnType<typeof sharedSession>>();
		vi.mocked(mailDraftReplace).mockReturnValueOnce(replacing.promise).mockResolvedValueOnce(sharedSession('102', '3'));
		const saving = c.saveDraft(null);
		await vi.waitFor(() => expect(mailDraftReplace).toHaveBeenCalledOnce());
		c.subject = 'second';
		c.noteEdit();
		replacing.resolve(sharedSession('101', '2'));
		await expect(saving).resolves.toBe('skipped');
		expect(c.editingDraftId).toBe('101');
		expect(c.draftSaved).toBe(false);
		expect(c.sharedDraftReadOnly).toBe(false);
		await expect(c.saveDraft(null)).resolves.toBe('saved');
		expect(mailDraftReplace).toHaveBeenLastCalledWith(expect.objectContaining({
			session: expect.objectContaining({ messageId: '101', contentRevision: '2' }),
			draft: expect.objectContaining({ subject: 'second' }),
		}));
		expect(emailSet).not.toHaveBeenCalled();
		c.teardown();
	});

	it('does not renew a shared draft lease in another shared mailbox', async () => {
		const c = new ComposeStore();
		c.sharedAccountId = '42';
		c.sharedDraftSession = sharedSession();
		c.switchSenderMailbox('43');
		await c.renewSharedDraft(() => true);
		expect(mailDraftLease).not.toHaveBeenCalled();
		c.teardown();
	});

	it.each(['failure', 'shorter expiry'])('ignores a late %s after a newer renewal of the same lease', async outcome => {
		const c = new ComposeStore();
		c.sharedAccountId = '42';
		c.sharedDraftSession = sharedSession();
		const older = Promise.withResolvers<ReturnType<typeof sharedSession>>();
		const expiry = new SvelteDate(Date.now() + 300_000).toISOString();
		vi.mocked(mailDraftLease).mockReturnValueOnce(older.promise)
			.mockResolvedValueOnce({ ...sharedSession(), leaseExpiresAt: expiry });
		const pending = c.renewSharedDraft(() => true);
		await c.renewSharedDraft(() => true);
		if (outcome === 'failure') older.reject(new Error('late'));
		else older.resolve({ ...sharedSession(), leaseExpiresAt: new SvelteDate(Date.now() + 180_000).toISOString() });
		await pending;
		expect(c.sharedDraftSession.leaseExpiresAt).toBe(expiry);
		expect(c.sharedDraftReadOnly).toBe(false);
		expect(c.sharedDraftConflict).toBe(false);
	});

	it('ignores a renewal from an older lease epoch and rejects reacquiring a different revision', async () => {
		const c = new ComposeStore();
		c.sharedAccountId = '42';
		c.sharedDraftSession = sharedSession();
		c.fromEmail = 'team@example.test';
		const renewing = Promise.withResolvers<ReturnType<typeof sharedSession>>();
		vi.mocked(mailDraftLease).mockReturnValueOnce(renewing.promise);
		const done = c.renewSharedDraft(() => true);
		c.sharedDraftSession = sharedSession('100', '1', '2');
		renewing.reject(new Error('stale'));
		await done;
		expect(c.sharedDraftReadOnly).toBe(false);
		expect(c.sharedDraftSession.leaseEpoch).toBe('2');
		vi.mocked(mailDraftOpen).mockResolvedValueOnce(sharedSession('100', '2', '3'));
		await expect(c.openSharedDraft('100', c.sharedDraftSession.receivedAt, c.fromEmail, () => true))
			.rejects.toMatchObject({ reason: 'rejected' });
		expect(c.sharedDraftSession.contentRevision).toBe('1');
	});

	it('opens one stable shared session and atomically retargets later saves', async () => {
		const c = new ComposeStore();
		c.mailboxes = [{ id: 'shared-drafts', name: 'Drafts', role: 'drafts', myRights: { maySubmit: true } }];
		c.sharedAccountId = '42';
		c.sharedDraftsEnabled = true;
		c.fromEmail = 'team@example.test';
		c.subject = 'Shared';
		vi.mocked(emailSet).mockResolvedValueOnce({ kind: 'online', response: { created: { 'draft-1': { id: '100' } } } } as never);
		vi.mocked(emailGet).mockResolvedValueOnce([{ id: '100', mailboxIds: {}, receivedAt: '2030-01-01T00:00:00Z' }]);
		vi.mocked(mailDraftOpen).mockResolvedValueOnce(sharedSession());
		await c.saveDraft(null, 'me@example.test');
		expect(mailDraftOpen).toHaveBeenCalledWith(expect.objectContaining({ accountId: '42', messageId: '100', finalSenderAddress: 'team@example.test' }));

		vi.mocked(mailDraftReplace).mockResolvedValueOnce(sharedSession('101', '2'));
		await c.saveDraft(null, 'me@example.test');
		expect(mailDraftReplace).toHaveBeenCalled();
		expect(emailSet).toHaveBeenCalledTimes(1);
		expect(c.editingDraftId).toBe('101');
	});

	it('preserves content and becomes read-only after a stale shared save', async () => {
		const c = new ComposeStore();
		c.mailboxes = [{ id: 'shared-drafts', name: 'Drafts', role: 'drafts', myRights: { maySubmit: true } }];
		c.sharedAccountId = '42';
		c.sharedDraftsEnabled = true;
		c.subject = 'Keep me';
		c.sharedDraftSession = sharedSession();
		vi.mocked(mailDraftReplace).mockRejectedValueOnce(new Error('shared draft revision or lease is stale'));
		await c.saveDraft(null, 'me@example.test');
		expect(mailDraftReplace).toHaveBeenCalledOnce();
		expect(c.subject).toBe('Keep me');
		expect(c.sharedDraftReadOnly).toBe(true);
		expect(c.sharedDraftConflict).toBe(true);
	});
});

describe('ComposeStore.handleFiles (slice 3)', () => {
	it('returns over-cap file names skipped, without uploading them', async () => {
		const c = new ComposeStore();
		// Pre-fill to just under the cap so the next file overflows it.
		c.attachments = [{ name: 'existing', size: MAX_ATTACH_BYTES - 100, blobId: 'b0', type: 't' }];
		const bigFile = { name: 'huge.bin', size: 200 } as File;
		const files = { 0: bigFile, length: 1 } as unknown as FileList;

		// The over-cap file is skipped (never calls uploadBlob), so it is returned
		// for the view to toast and the attachment list is unchanged.
		const skipped = await c.handleFiles(files);
		expect(skipped).toEqual(['huge.bin']);
		expect(c.attachments).toHaveLength(1);
	});
});

// ── WAVE-5 #3: per-chip upload transitions + send gating ──
describe('ComposeStore upload lifecycle (WAVE-5 #3)', () => {
	const file = (name: string, size = 10, type = 't') => ({ name, size, type }) as File;
	const fileList = (...fs: File[]) =>
		Object.assign({ length: fs.length }, fs) as unknown as FileList;

	beforeEach(() => {
		vi.mocked(sha256Hex).mockReset().mockResolvedValue('sha-default');
		vi.mocked(putBlob).mockReset().mockResolvedValue(undefined);
	});

	it('uploading → done: chip walks preparing → uploading (real progress) → done at 100', async () => {
		const c = new ComposeStore();
		vi.mocked(sha256Hex).mockResolvedValue('sha-1');
		vi.mocked(putBlob).mockImplementation(async (blobId, _file, opts) => {
			// Mid-PUT: the chip is 'uploading' under the hashed blob id, Send gated.
			expect(blobId).toBe('sha-1');
			expect(c.attachments[0].status).toBe('uploading');
			expect(c.uploading).toBe(true);
			opts?.onProgress?.(0.5);
			expect(c.attachments[0].progress).toBe(50);
		});

		await c.handleFiles(fileList(file('a.txt')));

		expect(c.attachments).toHaveLength(1);
		expect(c.attachments[0]).toMatchObject({ blobId: 'sha-1', status: 'done', progress: 100 });
		expect(c.uploading).toBe(false);
		expect(c.batchTotal).toBe(0); // batch drained → N-of-M copy reset
	});

	it('uploading → failed: chip gets a per-chip failed state; retryUpload re-runs it', async () => {
		const c = new ComposeStore();
		vi.mocked(putBlob).mockRejectedValueOnce(new Error('boom'));

		await c.handleFiles(fileList(file('b.txt')));
		expect(c.attachments[0].status).toBe('failed');
		expect(c.failedUploads).toEqual(['b.txt']);
		expect(c.uploading).toBe(false);

		// Retry from the retained File → done.
		await c.retryUpload(c.attachments[0].uploadId!);
		expect(c.attachments[0].status).toBe('done');
		expect(c.failedUploads).toEqual([]);
	});

	it('uploading → cancelled: cancelUpload aborts the XHR, removes the chip, un-gates Send', async () => {
		const c = new ComposeStore();
		let seenSignal: AbortSignal | undefined;
		vi.mocked(putBlob).mockImplementation(
			(_blobId, _file, opts) =>
				new Promise<void>((_resolve, reject) => {
					seenSignal = opts?.signal;
					opts?.signal?.addEventListener('abort', () =>
						reject(new DOMException('Aborted', 'AbortError'))
					);
				})
		);

		const done = c.handleFiles(fileList(file('c.txt')));
		await vi.waitFor(() => expect(c.attachments[0]?.status).toBe('uploading'));
		expect(c.uploading).toBe(true);

		c.cancelUpload(c.attachments[0].uploadId!);
		expect(seenSignal?.aborted).toBe(true); // the XHR was really aborted
		expect(c.attachments).toHaveLength(0); // chip removed
		expect(c.uploading).toBe(false); // Send un-gated
		await done;
		expect(c.batchTotal).toBe(0);
	});

	it('counts a cancelled upload only once when the remaining file starts', async () => {
		const c = new ComposeStore();
		const hash = Promise.withResolvers<string>();
		vi.mocked(sha256Hex).mockReturnValueOnce(hash.promise);
		const seen: number[][] = [];
		vi.mocked(putBlob).mockImplementation(async () => {
			seen.push([c.batchDone, c.batchTotal]);
		});
		const done = c.handleFiles(fileList(file('cancel.txt'), file('keep.txt')));
		const id = c.attachments[0].uploadId!;
		c.cancelUpload(id);
		c.cancelUpload(id);
		expect(c.batchTotal).toBe(1);
		hash.resolve('sha-cancel');
		await done;
		expect(seen).toEqual([[0, 1]]);
		expect(c.attachments).toMatchObject([{ name: 'keep.txt', status: 'done' }]);
		expect([c.batchDone, c.batchTotal]).toEqual([0, 0]);
	});

	it('dedupe fast-path: an already-staged blob skips the PUT and jumps to 100', async () => {
		const c = new ComposeStore();
		c.attachments = [{ name: 'orig', size: 10, blobId: 'sha-dupe', type: 't' }]; // status absent = done
		vi.mocked(sha256Hex).mockResolvedValue('sha-dupe');

		await c.handleFiles(fileList(file('copy.txt')));

		expect(putBlob).not.toHaveBeenCalled();
		expect(c.attachments[1]).toMatchObject({ blobId: 'sha-dupe', status: 'done', progress: 100 });
	});

	it('gating copy counters: a 2-file batch counts N of M, then resets when drained', async () => {
		const c = new ComposeStore();
		const seen: Array<{ done: number; total: number }> = [];
		// Distinct hashes per file — identical hashes would take the dedupe fast-path.
		vi.mocked(sha256Hex).mockImplementation(async (f) => `sha-${f.name}`);
		vi.mocked(putBlob).mockImplementation(async () => {
			seen.push({ done: c.batchDone, total: c.batchTotal });
		});

		await c.handleFiles(fileList(file('one.txt'), file('two.txt')));

		// During chip 1: 0 done of 2 ("Uploading 1 of 2…"); during chip 2: 1 of 2.
		expect(seen).toEqual([
			{ done: 0, total: 2 },
			{ done: 1, total: 2 }
		]);
		expect(c.batchDone).toBe(0);
		expect(c.batchTotal).toBe(0);
	});

	it('buildMsg carries only fully-uploaded chips (in-flight/failed never ride along)', () => {
		const c = new ComposeStore();
		c.mailboxes = MAILBOXES;
		c.to = 'a@x.test';
		c.attachments = [
			{ name: 'done.txt', size: 5, blobId: 'sha-d', type: 't' }, // absent status = done
			{ name: 'up.txt', size: 5, blobId: 'sha-u', type: 't', status: 'uploading', uploadId: 'u1' },
			{ name: 'bad.txt', size: 5, blobId: '', type: 't', status: 'failed', uploadId: 'u2' }
		];
		const msg = c.buildMsg(null);
		expect(msg.attachments).toEqual([{ blobId: 'sha-d', name: 'done.txt', type: 't', size: 5 }]);
	});
});

// ── WAVE-5 #2: inline body images ──
describe('ComposeStore.stageInlineImage', () => {
	beforeEach(() => {
		// Real URL.createObjectURL requires an actual Blob; these tests use plain
		// duck-typed { name, size, type } File stand-ins (matching this file's
		// existing convention), so the browser API is stubbed rather than fed a
		// value it would reject.
		vi.stubGlobal('URL', { ...URL, createObjectURL: vi.fn(() => `blob:mock-${Math.random()}`), revokeObjectURL: vi.fn() });
	});

	afterEach(() => {
		vi.unstubAllGlobals();
	});

	it('rejects a non-whitelisted mime type (e.g. SVG) — caller falls back to a normal attachment', () => {
		const c = new ComposeStore();
		const svg = { name: 'evil.svg', size: 10, type: 'image/svg+xml' } as File;
		expect(c.stageInlineImage(svg)).toBeNull();
		expect(c.attachments).toHaveLength(0);
	});

	it('accepts every whitelisted type', () => {
		for (const type of INLINE_IMAGE_TYPES) {
			const c = new ComposeStore();
			const file = { name: 'pic', size: 10, type } as File;
			expect(c.stageInlineImage(file)).not.toBeNull();
		}
	});

	it('rejects when staging would exceed the shared 25 MiB budget', () => {
		const c = new ComposeStore();
		c.attachments = [{ name: 'existing', size: MAX_ATTACH_BYTES - 100, blobId: 'b0', type: 't' }];
		const big = { name: 'big.png', size: 200, type: 'image/png' } as File;
		expect(c.stageInlineImage(big)).toBeNull();
		expect(c.attachments).toHaveLength(1); // no row added
	});

	it('stages a row synchronously (preparing) and kicks off the upload in the background', () => {
		const c = new ComposeStore();
		const file = { name: 'shot.png', size: 100, type: 'image/png' } as File;
		const staged = c.stageInlineImage(file);
		expect(staged).toMatchObject({ uploadId: expect.stringContaining('up-') });
		expect(staged?.cid).toContain(staged?.uploadId);
		expect(c.attachments).toHaveLength(1);
		expect(c.attachments[0]).toMatchObject({
			inline: true,
			status: 'preparing',
			previewUrl: staged?.previewUrl,
			cid: staged?.cid,
		});
		expect(c.uploading).toBe(true); // shares the Send gate with file attachments
	});
});

describe('ComposeStore.pruneOrphanedInlineImages', () => {
	it('drops an inline row whose previewUrl no longer appears in the body (the <img> was deleted)', () => {
		const c = new ComposeStore();
		c.attachments = [
			{ name: 'a.png', size: 5, blobId: 'sha-a', type: 'image/png', inline: true, previewUrl: 'blob:a', cid: 'a@x' },
			{ name: 'b.png', size: 5, blobId: 'sha-b', type: 'image/png', inline: true, previewUrl: 'blob:b', cid: 'b@x' },
			{ name: 'file.pdf', size: 5, blobId: 'sha-f', type: 'application/pdf' }, // never inline — untouched
		];
		c.pruneOrphanedInlineImages('<p>only <img src="blob:a"> remains</p>');
		expect(c.attachments.map((a) => a.name)).toEqual(['a.png', 'file.pdf']);
	});

	it('cancels (aborts) an orphaned inline image still mid-upload rather than leaving Send stuck', () => {
		const c = new ComposeStore();
		c.attachments = [
			{ name: 'a.png', size: 5, blobId: '', type: 'image/png', inline: true, previewUrl: 'blob:a',
			  cid: 'a@x', status: 'uploading', uploadId: 'up-9' },
		];
		c.pruneOrphanedInlineImages('<p>body has no image anymore</p>');
		expect(c.attachments).toHaveLength(0);
		expect(c.uploading).toBe(false);
	});
});

describe('ComposeStore.buildMsg — inline image blob:→cid: rewrite', () => {
	it('omits inline images with the HTML part in plain text mode and keeps regular files', () => {
		const c = new ComposeStore();
		const file = { name: 'note.txt', size: 5, blobId: 'note', type: 'text/plain' };
		c.bodyHtml = '<p>Hello<img src="blob:one"></p>';
		c.bodyText = 'Hello';
		c.attachments = [
			file,
			{ name: 'one.png', size: 5, blobId: 'sha-1', type: 'image/png', inline: true, previewUrl: 'blob:one', cid: 'up-1@setjoin.inline' },
		];
		c.plainTextOnly = true;
		const msg = c.buildMsg(null);
		expect(msg.bodyValues).toEqual({ text: { value: 'Hello', partId: 'text' } });
		expect(msg.attachments).toEqual([file]);
		c.plainTextOnly = false;
		expect(c.buildMsg(null).attachments).toEqual([file, expect.objectContaining({ disposition: 'inline' })]);
	});

	it('rewrites multiple inline images to cid: refs, in stable order, and adds their attachment entries', () => {
		const c = new ComposeStore();
		c.mailboxes = MAILBOXES;
		c.to = 'a@x.test';
		c.bodyHtml = '<p><img src="blob:one" data-upload-id="up-1"> and <img src="blob:two" data-upload-id="up-2"></p>';
		c.attachments = [
			{ name: 'one.png', size: 5, blobId: 'sha-1', type: 'image/png', inline: true, previewUrl: 'blob:one', cid: 'up-1@setjoin.inline' },
			{ name: 'two.png', size: 5, blobId: 'sha-2', type: 'image/png', inline: true, previewUrl: 'blob:two', cid: 'up-2@setjoin.inline' },
		];

		const msg = c.buildMsg(null);

		const html = (msg.bodyValues as Record<string, { value: string }>).html.value;
		expect(html).toContain('cid:up-1@setjoin.inline');
		expect(html).toContain('cid:up-2@setjoin.inline');
		expect(html).not.toContain('blob:');
		// Order stable: attachments follow the order they were staged in.
		expect(msg.attachments).toEqual([
			{ blobId: 'sha-1', name: 'one.png', type: 'image/png', size: 5, cid: 'up-1@setjoin.inline', disposition: 'inline' },
			{ blobId: 'sha-2', name: 'two.png', type: 'image/png', size: 5, cid: 'up-2@setjoin.inline', disposition: 'inline' },
		]);
	});

	it('excludes an inline image still uploading (no blobId yet) and one whose <img> was deleted from the body', () => {
		const c = new ComposeStore();
		c.mailboxes = MAILBOXES;
		c.to = 'a@x.test';
		c.bodyHtml = '<p>text only, no images left</p>';
		c.attachments = [
			{ name: 'uploading.png', size: 5, blobId: '', type: 'image/png', inline: true,
			  previewUrl: 'blob:uploading', cid: 'up-1@setjoin.inline', status: 'uploading', uploadId: 'up-1' },
			{ name: 'deleted.png', size: 5, blobId: 'sha-d', type: 'image/png', inline: true,
			  previewUrl: 'blob:deleted', cid: 'up-2@setjoin.inline' }, // status done, but no longer in the body
		];

		const msg = c.buildMsg(null);
		expect(msg.attachments).toBeUndefined();
	});

	it('a non-whitelisted-type image pasted as a plain attachment (never staged inline) sends as a regular attachment', () => {
		const c = new ComposeStore();
		c.mailboxes = MAILBOXES;
		c.to = 'a@x.test';
		c.attachments = [{ name: 'evil.svg', size: 5, blobId: 'sha-svg', type: 'image/svg+xml' }]; // inline undefined
		const msg = c.buildMsg(null);
		expect(msg.attachments).toEqual([{ blobId: 'sha-svg', name: 'evil.svg', type: 'image/svg+xml', size: 5 }]);
	});
});

// ── DLP compose-tip: fetchDlpCheck / debounceDlpCheck (mirrors mailtips, 1s debounce) ──
describe('ComposeStore.fetchDlpCheck / debounceDlpCheck', () => {
	afterEach(() => {
		vi.unstubAllGlobals();
		vi.useRealTimers();
	});

	it('does not fetch when subject and body are both empty', async () => {
		const fetchMock = vi.fn();
		vi.stubGlobal('fetch', fetchMock);
		const c = new ComposeStore();
		await c.fetchDlpCheck();
		expect(fetchMock).not.toHaveBeenCalled();
		expect(c.dlpTip).toEqual({ violated: false });
	});

	it('POSTs recipients/subject/bodyText/bodyHtml and sets dlpTip from the response', async () => {
		const fetchMock = vi.fn(async (_url: string, _init: RequestInit) => ({
			ok: true,
			json: async () => ({ violated: true, policyId: 3, policyName: 'ssn-block', action: 'block', reasonKind: 'content' })
		}));
		vi.stubGlobal('fetch', fetchMock);
		const c = new ComposeStore();
		c.to = 'bob@x.test';
		c.cc = 'carol@x.test';
		c.subject = 'subj';
		c.bodyText = 'my ssn is 123-45-6789';
		c.bodyHtml = '<p>my ssn is 123-45-6789</p>';

		await c.fetchDlpCheck();

		expect(fetchMock).toHaveBeenCalledTimes(1);
		const [url, init] = fetchMock.mock.calls[0];
		expect(url).toBe('/auth/me/dlp-check');
		expect(init!.method).toBe('POST');
		expect(JSON.parse(init!.body as string)).toEqual({
			recipients: ['bob@x.test', 'carol@x.test'],
			subject: 'subj',
			bodyText: 'my ssn is 123-45-6789',
			bodyHtml: '<p>my ssn is 123-45-6789</p>'
		});
		expect(c.dlpTip).toEqual({ violated: true, policyId: 3, policyName: 'ssn-block', action: 'block', reasonKind: 'content' });
	});

	it('a network failure keeps the last tip rather than throwing', async () => {
		vi.stubGlobal('fetch', vi.fn(async () => { throw new Error('offline'); }));
		const c = new ComposeStore();
		c.subject = 'subj';
		c.dlpTip = { violated: true, action: 'warn' };
		await expect(c.fetchDlpCheck()).resolves.toBeUndefined();
		expect(c.dlpTip).toEqual({ violated: true, action: 'warn' });
	});

	it('ignores an older clean verdict during the debounce for an edited draft', async () => {
		vi.useFakeTimers();
		const reply = Promise.withResolvers<Response>();
		vi.stubGlobal('fetch', vi.fn().mockReturnValueOnce(reply.promise));
		const c = new ComposeStore();
		c.subject = 'first';
		c.dlpTip = { violated: true, action: 'warn' };
		const pending = c.fetchDlpCheck();
		c.subject = 'second';
		c.debounceDlpCheck();
		reply.resolve(Response.json({ violated: false }));
		await pending;
		expect(c.dlpTip).toEqual({ violated: true, action: 'warn' });
		c.teardown();
	});

	it('debounceDlpCheck coalesces rapid calls into exactly one fetch after 1s', () => {
		vi.useFakeTimers();
		const fetchMock = vi.fn(async () => ({ ok: true, json: async () => ({ violated: false }) }));
		vi.stubGlobal('fetch', fetchMock);
		const c = new ComposeStore();
		c.subject = 'a';
		c.debounceDlpCheck();
		c.subject = 'ab';
		c.debounceDlpCheck();
		c.subject = 'abc';
		c.debounceDlpCheck();

		vi.advanceTimersByTime(999);
		expect(fetchMock).not.toHaveBeenCalled();
		vi.advanceTimersByTime(1);
		expect(fetchMock).toHaveBeenCalledTimes(1);
	});

	it('a stale in-flight response is dropped when a newer request has since resolved (#dlpSeq guard)', async () => {
		// First call resolves LATE with a stale "clean" verdict; second call
		// resolves FIRST with "block". The stale clean must never overwrite it.
		let resolveFirst!: (v: unknown) => void;
		const firstPromise = new Promise((resolve) => { resolveFirst = resolve; });
		const fetchMock = vi.fn()
			.mockImplementationOnce(async () => { await firstPromise; return { ok: true, json: async () => ({ violated: false }) }; })
			.mockImplementationOnce(async () => ({ ok: true, json: async () => ({ violated: true, action: 'block', policyName: 'p' }) }));
		vi.stubGlobal('fetch', fetchMock);
		const c = new ComposeStore();
		c.subject = 'first';

		const firstCall = c.fetchDlpCheck();
		c.subject = 'second';
		const secondCall = c.fetchDlpCheck();
		await secondCall;
		expect(c.dlpTip).toEqual({ violated: true, action: 'block', policyName: 'p' });

		resolveFirst(undefined);
		await firstCall;
		expect(c.dlpTip).toEqual({ violated: true, action: 'block', policyName: 'p' }); // NOT overwritten by the stale clean
	});

	it('teardown clears the debounce timer so it never fires after unmount', () => {
		vi.useFakeTimers();
		const fetchMock = vi.fn(async () => ({ ok: true, json: async () => ({ violated: false }) }));
		vi.stubGlobal('fetch', fetchMock);
		const c = new ComposeStore();
		c.subject = 'a';
		c.debounceDlpCheck();
		c.teardown();
		vi.advanceTimersByTime(5000);
		expect(fetchMock).not.toHaveBeenCalled();
	});
});
