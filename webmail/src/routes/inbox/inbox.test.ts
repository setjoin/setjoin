import { describe, it, expect } from 'vitest';
import { taskFromEmail, computeListFilter, computeCounts, selectionFromUrl, isMonoBody, forwardPrefill, resendPrefill } from '$lib/stores/inboxModel';
import { parseSearch } from '$lib/stores/searchQuery';
import type { Mailbox, Email } from '$lib/types/jmap';
import { tagChangeConfirmed, type TagChange } from './tagReceipt';

describe('inbox tag changes', () => {
	const create: TagChange = { create: { newTag: { name: 'Finance' } } };
	const rename: TagChange = { update: { finance: { name: 'Budget' } } };
	const remove: TagChange = { destroy: ['finance'] };
	function confirmed(change: TagChange, result: object) {
		return tagChangeConfirmed({ methodResponses: [['Mailbox/set', { accountId: 'primary', ...result }, 't1']] }, 'primary', change);
	}

	it('requires the requested creation key and a new ID', () => {
		expect(confirmed(create, { created: { newTag: { id: 'finance' } } })).toBe(true);
		expect(confirmed(create, { created: { other: { id: 'finance' } } })).toBe(false);
		expect(confirmed(create, { created: { newTag: { id: 'a-_'.repeat(85) } } })).toBe(true);
		for (const id of ['', ' finance', 'a/b', 'a'.repeat(256)]) {
			expect(confirmed(create, { created: { newTag: { id } } })).toBe(false);
		}
	});

	it('rejects extra operations in a single-tag receipt but allows empty result collections', () => {
		const created = { newTag: { id: 'other' } };
		const updated = { finance: null };
		const destroyed = ['finance'];
		expect(confirmed(create, { created, updated, destroyed: [] })).toBe(false);
		expect(confirmed(rename, { updated, destroyed })).toBe(false);
		expect(confirmed(remove, { destroyed, created })).toBe(false);
		expect(confirmed(create, { created, updated: {}, destroyed: [] })).toBe(true);
		expect(confirmed(remove, { destroyed, created: null, updated: {} })).toBe(true);
	});

	it('accepts null and object update patches only for the exact tag', () => {
		expect(confirmed(rename, { updated: { finance: null } })).toBe(true);
		expect(confirmed(rename, { updated: { finance: { name: 'Budget' } } })).toBe(true);
		expect(confirmed(rename, { updated: { other: null } })).toBe(false);
		expect(confirmed(rename, { updated: { finance: false } })).toBe(false);
		expect(confirmed(rename, { updated: { finance: null }, notUpdated: { finance: { type: 'forbidden' } } })).toBe(false);
	});

	it('rejects missing, conflicting and foreign deletion receipts', () => {
		expect(confirmed(remove, { destroyed: ['finance'] })).toBe(true);
		expect(confirmed(remove, { notDestroyed: { finance: { type: 'mailboxHasEmail' } } })).toBe(false);
		expect(confirmed(remove, { destroyed: ['other'] })).toBe(false);
		expect(confirmed(remove, { destroyed: ['finance', 'other'] })).toBe(false);
		expect(confirmed(remove, { accountId: 'shared', destroyed: ['finance'] })).toBe(false);
	});

	it('rejects method errors, mismatched call IDs and ambiguous envelopes', () => {
		const result = { accountId: 'primary', destroyed: ['finance'] };
		const call = ['Mailbox/set', result, 't1'];
		for (const methodResponses of [[], [['error', { type: 'forbidden' }, 't1']], [['Mailbox/set', result, 't2']], [call, call]]) {
			expect(tagChangeConfirmed({ methodResponses }, 'primary', remove)).toBe(false);
		}
	});
});

it('keeps shared message IDs out of personal tasks and carries personal follow-up times', () => {
	const email = {
		id: '17', subject: 'Review', receivedAt: '2026-07-01T03:00:00Z',
		flagDueAt: '2026-07-02T03:00:00Z', flagReminderAt: '2026-07-02T02:00:00Z',
	};
	expect(taskFromEmail(email, true)).toBeNull();
	expect(taskFromEmail(email, false)).toEqual({
		title: email.subject, linkedMessageId: email.id, linkedMessageReceivedAt: email.receivedAt,
		dueAt: email.flagDueAt, reminderAt: email.flagReminderAt,
	});
});

// ── Fixtures ──
function makeMailbox(id: string, overrides: Partial<Mailbox> = {}): Mailbox {
	return { id, name: id, ...overrides };
}

const MAILBOXES: Mailbox[] = [
	makeMailbox('mb-inbox', { role: 'inbox', name: 'Inbox', unreadEmails: 5 }),
	makeMailbox('mb-sent', { role: 'sent', name: 'Sent' }),
	makeMailbox('mb-drafts', { role: 'drafts', name: 'Drafts' }),
	makeMailbox('mb-trash', { role: 'trash', name: 'Trash' }),
	makeMailbox('mb-spam', { role: 'spam', name: 'Spam' }),
	makeMailbox('mb-snoozed', { name: 'Snoozed', totalEmails: 3 }),
	makeMailbox('mb-scheduled', { name: 'Scheduled' }),
	makeMailbox('mb-finance', { name: 'Finance', color: 'green' }),
];

describe('inbox coordinator — filter precedence', () => {
	it('tag filter wins over view (inbox with Finance tag selected)', () => {
		const result = computeListFilter({
			view: 'inbox',
			tagFilter: 'mb-finance',
			mailboxes: MAILBOXES,
			searchFilter: {},
		});
		expect(result.inMailbox).toBe('mb-finance');
	});

	it('tag filter does NOT override trash view', () => {
		const result = computeListFilter({
			view: 'trash',
			tagFilter: 'mb-finance',
			mailboxes: MAILBOXES,
			searchFilter: {},
		});
		expect(result.inMailbox).toBe('mb-trash');
	});

	it('all view has no inMailbox restriction', () => {
		const result = computeListFilter({
			view: 'all',
			tagFilter: null,
			mailboxes: MAILBOXES,
			searchFilter: {},
		});
		expect(result.inMailbox).toBeUndefined();
	});

	it('snoozed view resolves to Snoozed mailbox', () => {
		const result = computeListFilter({
			view: 'snoozed',
			tagFilter: null,
			mailboxes: MAILBOXES,
			searchFilter: {},
		});
		expect(result.inMailbox).toBe('mb-snoozed');
	});

	it('scheduled view resolves to Scheduled mailbox', () => {
		const result = computeListFilter({
			view: 'scheduled',
			tagFilter: null,
			mailboxes: MAILBOXES,
			searchFilter: {},
		});
		expect(result.inMailbox).toBe('mb-scheduled');
	});

	it('search from: operator AND-merges with view filter', () => {
		const searchFilter = parseSearch('from:alice report', MAILBOXES);
		const result = computeListFilter({
			view: 'inbox',
			tagFilter: null,
			mailboxes: MAILBOXES,
			searchFilter,
		});
		expect(result.inMailbox).toBe('mb-inbox');
		expect(result.from).toBe('alice');
		expect(result.text).toBe('report');
	});

	it('search tag: operator takes precedence over view', () => {
		const searchFilter = parseSearch('tag:Finance urgent', MAILBOXES);
		const result = computeListFilter({
			view: 'inbox',
			tagFilter: null,
			mailboxes: MAILBOXES,
			searchFilter,
		});
		expect(result.inMailbox).toBe('mb-finance');
		expect(result.text).toBe('urgent');
	});
});

describe('inbox coordinator — deep links', () => {
	it('selectionFromUrl returns first email of matched thread', () => {
		const threads = [{ id: 't1', emails: [{ id: 'e1' }, { id: 'e2' }], expanded: false, muted: false }];
		expect(selectionFromUrl(threads, 't1')).toEqual({ id: 'e1' });
	});

	it('selectionFromUrl returns null for unknown threadId', () => {
		const threads = [{ id: 't1', emails: [{ id: 'e1' }], expanded: false, muted: false }];
		expect(selectionFromUrl(threads, 't2')).toBeNull();
	});
});

describe('inbox coordinator — count rules (mail-kit §3)', () => {
	it('Snoozed badge shows totalEmails (not unread) from the Snoozed mailbox', () => {
		const mailboxes: Mailbox[] = [
			makeMailbox('mb-inbox', { role: 'inbox', name: 'Inbox', unreadEmails: 5 }),
			makeMailbox('mb-snoozed', { name: 'Snoozed', totalEmails: 4, unreadEmails: 1 }),
		];
		const result = computeCounts(mailboxes);
		// §3: Snoozed count must be total (4), not unread (1)
		expect(result.snoozedTotal).toBe(4);
		expect(result.inboxUnread).toBe(5);
	});

	it('Snoozed badge is zero when no Snoozed mailbox exists', () => {
		const mailboxes: Mailbox[] = [
			makeMailbox('mb-inbox', { role: 'inbox', name: 'Inbox' }),
		];
		const result = computeCounts(mailboxes);
		expect(result.snoozedTotal).toBe(0);
	});

	it('tagCounts includes only user-tag mailboxes (excludes location roles and system names)', () => {
		const mailboxes: Mailbox[] = [
			makeMailbox('mb-inbox', { role: 'inbox', name: 'Inbox', totalEmails: 50 }),
			makeMailbox('mb-sent', { role: 'sent', name: 'Sent', totalEmails: 10 }),
			makeMailbox('mb-snoozed', { name: 'Snoozed', totalEmails: 4 }),
			makeMailbox('mb-scheduled', { name: 'Scheduled', totalEmails: 2 }),
			makeMailbox('mb-muted', { name: 'Muted', totalEmails: 1 }),
			makeMailbox('mb-finance', { name: 'Finance', color: 'green', totalEmails: 8 }),
		];
		const result = computeCounts(mailboxes);
		expect(result.tagCounts).toEqual({ 'mb-finance': 8 });
	});
});

describe('isMonoBody (machine-mail detection)', () => {
	function makeEmail(overrides: Partial<Email> = {}): Email {
		return { id: 'e1', mailboxIds: { mb1: true }, ...overrides };
	}

	it('returns false for a null email', () => {
		expect(isMonoBody(null)).toBe(false);
	});

	it('returns false for ordinary human mail', () => {
		expect(isMonoBody(makeEmail({ from: [{ email: 'alice@example.com' }] }))).toBe(false);
	});

	it('returns true when the backend flags the email as machine-generated', () => {
		expect(isMonoBody(makeEmail({ mono: true }))).toBe(true);
	});

	it('returns true for a monitoring/no-reply sender heuristic', () => {
		expect(isMonoBody(makeEmail({ from: [{ email: 'alerts@monitoring.example.com' }] }))).toBe(true);
		expect(isMonoBody(makeEmail({ from: [{ email: 'no-reply@ci.example.com' }] }))).toBe(true);
	});
});

describe('parseSearch integration', () => {
	it('tag: operator resolves case-insensitively', () => {
		const result = parseSearch('tag:FINANCE', MAILBOXES);
		expect(result.inMailbox).toBe('mb-finance');
	});

	it('tag: operator returns sentinel for unknown tag', () => {
		const result = parseSearch('tag:Nonexistent', MAILBOXES);
		expect(result.inMailbox).toBe('__no_match__');
	});

	it('empty query returns empty filter', () => {
		const result = parseSearch('', MAILBOXES);
		expect(result).toEqual({});
	});
});

describe('resendPrefill (resend after NDR)', () => {
	const bounced: Email = {
		id: 'bounced-1',
		mailboxIds: { 'mb-sent': true },
		subject: 'Q3 report',
		to: [{ email: 'bob@bigcorp.com' }, { name: 'Carol', email: 'carol@x.com' }],
		cc: [{ email: 'cc@x.com' }],
		bcc: [{ email: 'bcc@x.com' }],
		bodyHTML: '<p>see attached</p>',
		bodyText: 'see attached',
	};

	it('seeds recipients + subject (no prefix) + body, and carries NO id (fresh submission)', () => {
		const opts = resendPrefill(bounced);
		expect(opts.to).toBe('bob@bigcorp.com, carol@x.com');
		expect(opts.cc).toBe('cc@x.com');
		expect(opts.bcc).toBe('bcc@x.com');
		// original subject verbatim — never a Re:/Fwd: prefix
		expect(opts.subject).toBe('Q3 report');
		// HTML body preferred over text
		expect(opts.body).toBe('<p>see attached</p>');
		// must not reuse the bounced queue row's id / Message-ID
		expect(opts).not.toHaveProperty('replyTo');
		expect(opts).not.toHaveProperty('draftId');
		expect(opts).not.toHaveProperty('id');
	});

	it('falls back to bodyText when no HTML, and tolerates missing cc/bcc', () => {
		const opts = resendPrefill({ id: 'x', mailboxIds: {}, subject: 'Hi', to: [{ email: 'a@x.com' }], bodyText: 'plain' });
		expect(opts.body).toBe('plain');
		expect(opts.cc).toBe('');
		expect(opts.bcc).toBe('');
	});

	it.each([
		{ reason: 'missing', bodyHTML: undefined },
		{ reason: 'empty', bodyHTML: '' },
		{ reason: 'removed by sanitization', bodyHTML: '<script>discard()</script>' },
	])('preserves literal text and line breaks when HTML is $reason', ({ bodyHTML }) => {
		const bodyText = 'Use <strong> & </strong>\r\none\rtwo\nthree';
		const opts = resendPrefill({ ...bounced, bodyHTML, bodyText, preview: 'Use…' });
		expect(opts.body).toBe('Use &lt;strong&gt; &amp; &lt;/strong&gt;<br>one<br>two<br>three');
	});

	it('prefers sanitized HTML over plain text', () => {
		const bodyHTML = '<p onclick="discard()">See <strong>report</strong></p>';
		expect(resendPrefill({ ...bounced, bodyHTML }).body).toBe('<p>See <strong>report</strong></p>');
	});

	it('uses a preview only when forwarding', () => {
		const email = { id: 'preview-only', mailboxIds: {}, preview: 'Q3 <draft> & notes\n…' };
		expect(resendPrefill(email).body).toBe('');
		expect(forwardPrefill(email).body).toBe('Q3 &lt;draft&gt; &amp; notes<br>…');
	});

	it.each([
		{ kind: 'encrypted', fields: { cryptoType: 'smime-encrypted', decryptState: 'decrypted' } },
		{ kind: 'restricted', fields: { sensitivityPolicy: { kind: 'enforceable', blocked: ['print'] } } },
	] as const)('leaves the body blank for $kind mail', ({ fields }) => {
		const email = { ...bounced, ...fields, preview: 'private' };
		expect(resendPrefill(email)).toMatchObject({ body: '', sensitivity: 'restricted' });
		expect(forwardPrefill(email).body).toBe('');
	});
});
