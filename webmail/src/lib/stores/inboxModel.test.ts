import { describe, it, expect } from 'vitest';
import {
	computeListFilter,
	computeCounts,
	resolveViewMailbox,
	selectionFromUrl,
	replyRecipients,
	replyAllRecipients,
} from './inboxModel';
import type { Email, Mailbox } from '$lib/types/jmap';
import { parseSearch } from './searchQuery';

function makeMailbox(id: string, overrides: Partial<Mailbox> = {}): Mailbox {
	return { id, name: id, ...overrides };
}

const FIXTURE: Mailbox[] = [
	makeMailbox('mb1', { role: 'inbox', name: 'Inbox' }),
	makeMailbox('mb2', { role: 'sent', name: 'Sent' }),
	makeMailbox('mb3', { role: 'drafts', name: 'Drafts' }),
	makeMailbox('mb4', { role: 'trash', name: 'Trash' }),
	makeMailbox('mb5', { role: 'spam', name: 'Spam' }),
	makeMailbox('mb6', { name: 'Snoozed' }),
	makeMailbox('mb7', { name: 'Scheduled' }),
	makeMailbox('mb8', { name: 'Finance', color: 'green' }),
	makeMailbox('mb9', { name: 'Work', parentId: 'mb8', color: 'amber' }),
];

describe('resolveViewMailbox', () => {
	it.each(['inbox', 'sent', 'drafts', 'trash'] as const)('ignores a user label with the %s role', (view) => {
		const label = makeMailbox('label', { role: view, myRights: { mayRename: true } });
		const folder = makeMailbox('system', { role: view });
		expect(resolveViewMailbox(view, [label, folder])).toBe(folder);
		expect(resolveViewMailbox(view, [label])).toBeNull();
		expect(computeListFilter({
			view, mailboxes: [label], tagFilter: null, searchFilter: {},
		})).toEqual({ inMailbox: '__no_match__' });
	});

	it('maps inbox to role=inbox mailbox', () => {
		const mb = resolveViewMailbox('inbox', FIXTURE);
		expect(mb?.id).toBe('mb1');
	});

	it('maps sent to role=sent mailbox', () => {
		const mb = resolveViewMailbox('sent', FIXTURE);
		expect(mb?.id).toBe('mb2');
	});

	it('maps drafts to role=drafts mailbox', () => {
		const mb = resolveViewMailbox('drafts', FIXTURE);
		expect(mb?.id).toBe('mb3');
	});

	it('maps trash to role=trash mailbox', () => {
		const mb = resolveViewMailbox('trash', FIXTURE);
		expect(mb?.id).toBe('mb4');
	});

	it('maps snoozed to name=Snoozed mailbox', () => {
		const mb = resolveViewMailbox('snoozed', FIXTURE);
		expect(mb?.id).toBe('mb6');
	});

	it('maps scheduled to name=Scheduled mailbox', () => {
		const mb = resolveViewMailbox('scheduled', FIXTURE);
		expect(mb?.id).toBe('mb7');
	});

	it('returns null for all view', () => {
		expect(resolveViewMailbox('all', FIXTURE)).toBeNull();
	});

	it('returns null when mailbox not found', () => {
		expect(resolveViewMailbox('inbox', [])).toBeNull();
	});
});

describe('computeListFilter', () => {
	it('view=inbox with no tagFilter → inMailbox of inbox role', () => {
		const result = computeListFilter({
			view: 'inbox',
			tagFilter: null,
			mailboxes: FIXTURE,
			searchFilter: {},
		});
		expect(result).toEqual({ inMailbox: 'mb1' });
	});

	it('view=all with no tagFilter → no inMailbox', () => {
		const result = computeListFilter({
			view: 'all',
			tagFilter: null,
			mailboxes: FIXTURE,
			searchFilter: {},
		});
		expect(result.inMailbox).toBeUndefined();
		expect(result).toEqual({ inAllMail: true });
	});

	it('tagFilter wins over view (inbox)', () => {
		const result = computeListFilter({
			view: 'inbox',
			tagFilter: 'mb8',
			mailboxes: FIXTURE,
			searchFilter: {},
		});
		expect(result).toEqual({ inMailbox: 'mb8' });
	});

	it('tagFilter does NOT win over trash view', () => {
		const result = computeListFilter({
			view: 'trash',
			tagFilter: 'mb8',
			mailboxes: FIXTURE,
			searchFilter: {},
		});
		expect(result).toEqual({ inMailbox: 'mb4' });
	});

	it('snoozed view resolves to Snoozed mailbox', () => {
		const result = computeListFilter({
			view: 'snoozed',
			tagFilter: null,
			mailboxes: FIXTURE,
			searchFilter: {},
		});
		expect(result).toEqual({ inMailbox: 'mb6' });
	});

	it('scheduled view resolves to Scheduled mailbox', () => {
		const result = computeListFilter({
			view: 'scheduled',
			tagFilter: null,
			mailboxes: FIXTURE,
			searchFilter: {},
		});
		expect(result).toEqual({ inMailbox: 'mb7' });
	});

	it('AND-merges text from searchFilter', () => {
		const result = computeListFilter({
			view: 'inbox',
			tagFilter: null,
			mailboxes: FIXTURE,
			searchFilter: { text: 'quarterly report' },
		});
		expect(result).toEqual({ inMailbox: 'mb1', text: 'quarterly report' });
	});

	it('AND-merges from from searchFilter', () => {
		const result = computeListFilter({
			view: 'inbox',
			tagFilter: null,
			mailboxes: FIXTURE,
			searchFilter: { from: 'mark' },
		});
		expect(result).toEqual({ inMailbox: 'mb1', from: 'mark' });
	});

	it('searchFilter inMailbox (tag: operator) takes precedence over view', () => {
		const result = computeListFilter({
			view: 'inbox',
			tagFilter: null,
			mailboxes: FIXTURE,
			searchFilter: { inMailbox: 'mb8', text: 'report' },
		});
		expect(result).toEqual({ inMailbox: 'mb8', text: 'report' });
	});

	it('empty search returns only inMailbox', () => {
		const result = computeListFilter({
			view: 'drafts',
			tagFilter: null,
			mailboxes: FIXTURE,
			searchFilter: {},
		});
		expect(result).toEqual({ inMailbox: 'mb3' });
	});

	it('keeps text searches inside All Mail without requiring any tag', () => {
		const result = computeListFilter({
			view: 'all',
			tagFilter: null,
			mailboxes: FIXTURE,
			searchFilter: { text: 'hello' },
		});
		expect(result).toEqual({ inAllMail: true, text: 'hello' });
	});

	it('narrows All Mail by a sidebar label, sender, received dates and keyword together', () => {
		const result = computeListFilter({
			view: 'all',
			tagFilter: 'mb8',
			mailboxes: FIXTURE,
			searchFilter: parseSearch('from:team after:2026-01-01 before:2026-02-01 is:unread', FIXTURE),
			focusTab: 'other',
		});
		expect(result).toEqual({
			inAllMail: true, inMailbox: 'mb8', from: 'team', after: '2026-01-01',
			before: '2026-02-01', hasKeyword: '$unseen',
		});
	});

	it.each([
		['label:Work', 'mb9'],
		['tag:missing', '__no_match__'],
		['in:Quarantined', 'mb10'],
	])('keeps %s inside All Mail when it overrides a sidebar label', (term, id) => {
		const mailboxes = [...FIXTURE, makeMailbox('mb10', { name: 'Quarantined' })];
		const result = computeListFilter({
			view: 'all', tagFilter: 'mb8', mailboxes, searchFilter: parseSearch(term, mailboxes),
		});
		expect(result).toEqual({ inAllMail: true, inMailbox: id });
	});

	it.each([
		['Trash', 'mb4'],
		['Spam', 'mb5'],
		['Junk', 'mb10'],
	])('allows an explicit %s destination to replace All Mail', (name, id) => {
		const mailboxes = [...FIXTURE, makeMailbox('mb10', { name: 'Junk', role: 'junk' })];
		const result = computeListFilter({
			view: 'all', tagFilter: 'mb8', mailboxes,
			searchFilter: parseSearch(`in:${name} report`, mailboxes),
		});
		expect(result).toEqual({ inMailbox: id, text: 'report' });
	});

	it('keeps a user label named Archive inside All Mail when it is searched or selected', () => {
		// The server derives `role` from the tag name only; tag_type='user' is
		// visible as mayRename/mayDelete. A normal label named Archive must not
		// become an explicit destination that drops the All Mail scope.
		const userArchive = makeMailbox('mb11', {
			name: 'Archive',
			role: 'archive',
			myRights: { mayRename: true, mayDelete: true },
			totalEmails: 12,
		});
		const mailboxes = [...FIXTURE, userArchive];
		expect(computeCounts(mailboxes).tagCounts.mb11).toBe(12);
		expect(computeListFilter({
			view: 'all', tagFilter: null, mailboxes,
			searchFilter: parseSearch('in:Archive Harbor', mailboxes),
		})).toEqual({ inAllMail: true, inMailbox: 'mb11', text: 'Harbor' });
		expect(computeListFilter({
			view: 'all', tagFilter: 'mb11', mailboxes, searchFilter: {},
		})).toEqual({ inAllMail: true, inMailbox: 'mb11' });
	});

	// ── Focused/Other split (V078) ──
	it('plain inbox + focusTab=other → adds focus:other', () => {
		const result = computeListFilter({
			view: 'inbox',
			tagFilter: null,
			mailboxes: FIXTURE,
			searchFilter: {},
			focusTab: 'other',
		});
		expect(result).toEqual({ inMailbox: 'mb1', focus: 'other' });
	});

	it('plain inbox + focusTab=focused → adds focus:focused (default hides Other pile)', () => {
		const result = computeListFilter({
			view: 'inbox',
			tagFilter: null,
			mailboxes: FIXTURE,
			searchFilter: {},
			focusTab: 'focused',
		});
		expect(result).toEqual({ inMailbox: 'mb1', focus: 'focused' });
	});

	it('inbox with no focusTab → no focus key (backward compatible)', () => {
		const result = computeListFilter({
			view: 'inbox',
			tagFilter: null,
			mailboxes: FIXTURE,
			searchFilter: {},
		});
		expect(result).toEqual({ inMailbox: 'mb1' });
	});

	it('does NOT add focus to a tag-filtered inbox', () => {
		const result = computeListFilter({
			view: 'inbox',
			tagFilter: 'mb8',
			mailboxes: FIXTURE,
			searchFilter: {},
			focusTab: 'other',
		});
		expect(result).toEqual({ inMailbox: 'mb8' });
	});

	it('does NOT add focus to a search (text) within inbox', () => {
		const result = computeListFilter({
			view: 'inbox',
			tagFilter: null,
			mailboxes: FIXTURE,
			searchFilter: { text: 'report' },
			focusTab: 'other',
		});
		expect(result).toEqual({ inMailbox: 'mb1', text: 'report' });
	});

	it('does NOT add focus to a search tag: operator (inMailbox)', () => {
		const result = computeListFilter({
			view: 'inbox',
			tagFilter: null,
			mailboxes: FIXTURE,
			searchFilter: { inMailbox: 'mb8' },
			focusTab: 'other',
		});
		expect(result).toEqual({ inMailbox: 'mb8' });
	});

	it('does NOT add focus to archive/trash/sent views', () => {
		expect(
			computeListFilter({ view: 'archive', tagFilter: null, mailboxes: FIXTURE, searchFilter: {}, focusTab: 'other' }),
		).toEqual({ inArchive: true, inAllMail: true });
		expect(
			computeListFilter({ view: 'trash', tagFilter: null, mailboxes: FIXTURE, searchFilter: {}, focusTab: 'other' }),
		).toEqual({ inMailbox: 'mb4' });
		expect(
			computeListFilter({ view: 'sent', tagFilter: null, mailboxes: FIXTURE, searchFilter: {}, focusTab: 'other' }),
		).toEqual({ inMailbox: 'mb2' });
	});
});

describe('computeCounts', () => {
	it('counts a user label with the Inbox role separately from Inbox unread mail', () => {
		const label = makeMailbox('label', { role: 'inbox', tagType: 'user', unreadEmails: 9, totalEmails: 12 });
		const folder = makeMailbox('system', { role: 'inbox', unreadEmails: 2 });
		expect(computeCounts([label, folder])).toEqual({
			inboxUnread: 2, snoozedTotal: 0, tagCounts: { label: 12 },
		});
	});

	it('inboxUnread from Inbox mailbox unreadEmails', () => {
		const mailboxes: Mailbox[] = [
			makeMailbox('mb-inbox', { role: 'inbox', name: 'Inbox', unreadEmails: 7 }),
		];
		const result = computeCounts(mailboxes);
		expect(result.inboxUnread).toBe(7);
	});

	it('snoozedTotal from Snoozed mailbox totalEmails (total, not unread)', () => {
		const mailboxes: Mailbox[] = [
			makeMailbox('mb-snoozed', { name: 'Snoozed', totalEmails: 4, unreadEmails: 1 }),
		];
		const result = computeCounts(mailboxes);
		// §3: Snoozed badge shows totalEmails, NOT unreadEmails
		expect(result.snoozedTotal).toBe(4);
	});

	it('snoozedTotal is 0 when Snoozed mailbox not found', () => {
		const mailboxes: Mailbox[] = [
			makeMailbox('mb-inbox', { role: 'inbox', name: 'Inbox' }),
		];
		const result = computeCounts(mailboxes);
		expect(result.snoozedTotal).toBe(0);
	});

	it('inboxUnread is 0 when Inbox mailbox not found', () => {
		const mailboxes: Mailbox[] = [
			makeMailbox('mb-other', { name: 'Other' }),
		];
		const result = computeCounts(mailboxes);
		expect(result.inboxUnread).toBe(0);
	});

	it('tagCounts maps tag mailbox id to totalEmails for non-location mailboxes', () => {
		const mailboxes: Mailbox[] = [
			makeMailbox('mb-inbox', { role: 'inbox', name: 'Inbox', totalEmails: 50 }),
			makeMailbox('mb-finance', { name: 'Finance', color: 'green', totalEmails: 12 }),
			makeMailbox('mb-work', { name: 'Work', color: 'amber', totalEmails: 3 }),
			makeMailbox('mb-snoozed', { name: 'Snoozed', totalEmails: 4 }),
		];
		const result = computeCounts(mailboxes);
		expect(result.tagCounts).toEqual({
			'mb-finance': 12,
			'mb-work': 3,
		});
	});

	it('tagCounts excludes location-role mailboxes and system-named mailboxes', () => {
		const mailboxes: Mailbox[] = [
			makeMailbox('mb-inbox', { role: 'inbox', name: 'Inbox', totalEmails: 50 }),
			makeMailbox('mb-sent', { role: 'sent', name: 'Sent', totalEmails: 10 }),
			makeMailbox('mb-trash', { role: 'trash', name: 'Trash', totalEmails: 5 }),
			makeMailbox('mb-snoozed', { name: 'Snoozed', totalEmails: 4 }),
			makeMailbox('mb-scheduled', { name: 'Scheduled', totalEmails: 2 }),
			makeMailbox('mb-muted', { name: 'Muted', totalEmails: 1 }),
			makeMailbox('mb-other', { name: 'Other', totalEmails: 9 }),
			makeMailbox('mb-finance', { name: 'Finance', color: 'green', totalEmails: 8 }),
		];
		const result = computeCounts(mailboxes);
		// Only user tags (Finance) should appear in tagCounts — the Other split pile (V078)
		// is surfaced via the list tabs, never as a sidebar count.
		expect(result.tagCounts).toEqual({
			'mb-finance': 8,
		});
	});

	it('returns zeros and empty tagCounts for empty mailboxes', () => {
		const result = computeCounts([]);
		expect(result).toEqual({
			inboxUnread: 0,
			snoozedTotal: 0,
			tagCounts: {},
		});
	});
});

describe('selectionFromUrl', () => {
	it('returns first email of matched thread', () => {
		const threads = [{ id: 't1', emails: [{ id: 'e1' }, { id: 'e2' }], expanded: false, muted: false }];
		expect(selectionFromUrl(threads, 't1')).toEqual({ id: 'e1' });
	});

	it('returns null for unknown threadId', () => {
		const threads = [{ id: 't1', emails: [{ id: 'e1' }], expanded: false, muted: false }];
		expect(selectionFromUrl(threads, 't2')).toBeNull();
	});

	it('returns null for empty thread emails', () => {
		const threads = [{ id: 't1', emails: [], expanded: false, muted: false }];
		expect(selectionFromUrl(threads, 't1')).toBeNull();
	});

	it('resolves a message id inside a thread to that exact email (task linkage deep link)', () => {
		const threads = [
			{ id: 't1', emails: [{ id: 'e1' }, { id: 'e2' }], expanded: false, muted: false },
			{ id: 't2', emails: [{ id: 'e3' }], expanded: false, muted: false },
		];
		expect(selectionFromUrl(threads, 'e2')).toEqual({ id: 'e2' });
		expect(selectionFromUrl(threads, 'e3')).toEqual({ id: 'e3' });
	});

	it('prefers an exact thread-id match over a same-valued email id', () => {
		const threads = [
			{ id: 'x', emails: [{ id: 'e1' }], expanded: false, muted: false },
			{ id: 't9', emails: [{ id: 'x' }], expanded: false, muted: false },
		];
		expect(selectionFromUrl(threads, 'x')).toEqual({ id: 'e1' });
	});
});

describe('replyAllRecipients (A2)', () => {
	const base: Email = {
		id: '1',
		threadId: 't1',
		mailboxIds: {},
		from: [{ email: 'alice@example.com', name: 'Alice' }],
		to: [{ email: 'me@example.com' }, { email: 'bob@example.com' }],
		cc: [{ email: 'carol@example.com' }],
	};

	it('puts the original sender in To', () => {
		const r = replyAllRecipients(base, 'me@example.com');
		expect(r.to).toEqual(['alice@example.com']);
	});

	it('moves other original recipients to Cc and drops self', () => {
		const r = replyAllRecipients(base, 'me@example.com');
		expect(r.cc.sort()).toEqual(['bob@example.com', 'carol@example.com']);
		expect(r.cc).not.toContain('me@example.com');
		expect(r.to).not.toContain('me@example.com');
	});

	it('dedupes and is case-insensitive on self', () => {
		const r = replyAllRecipients(
			{ ...base, cc: [{ email: 'bob@example.com' }, { email: 'ME@example.com' }] },
			'me@example.com',
		);
		expect(r.cc).toEqual(['bob@example.com']);
	});

	it('returns empty To when there is no sender', () => {
		const r = replyAllRecipients({ ...base, from: [] }, 'me@example.com');
		expect(r.to).toEqual([]);
	});

	it('keeps all Reply-To addresses in order and removes duplicates, the actor and shared identities', () => {
		const message = {
			...base,
			replyTo: [
				{ email: ' ' }, { email: ' Alice+desk@example.com ' }, { email: 'me@example.com' },
				{ email: 'bob@example.com' }, { email: 'ALICE+desk@example.com' },
			],
			cc: [{ email: 'SHARED@example.com' }, { email: ' Alias@example.com ' }, { email: 'carol@example.com' }],
			bcc: [{ email: 'blind@example.com' }],
		};
		const aliases = ['shared@example.com', 'alias@example.com'];
		const to = ['Alice+desk@example.com', 'bob@example.com'];
		expect(replyRecipients(message, ' ME@example.com ', aliases)).toEqual({ to, cc: [] });
		expect(replyAllRecipients(message, 'me@example.com', aliases)).toEqual({ to, cc: ['carol@example.com'] });
		expect(message.from).toBe(base.from);
	});

	it('falls back only for absent or blank Reply-To, never for self or an ambiguous recipient', () => {
		const actor = 'me@example.com';
		expect(replyRecipients({ ...base, replyTo: [{ email: ' ' }] }, actor).to).toEqual(['alice@example.com']);
		for (const bad of ['ME@example.com', 'a@example.com,b@example.com', 'a@example.com\r\nCc: b@example.com']) {
			expect(replyRecipients({ ...base, replyTo: [{ email: bad }] }, actor).to).toEqual([]);
		}
		const oversized = Array.from({ length: 1001 }, (_, i) => ({ email: i + '@example.com' }));
		expect(replyAllRecipients({ ...base, cc: oversized }, actor)).toEqual({ to: [], cc: [] });
		expect(replyAllRecipients({ ...base, from: [{ email: actor }] }, actor)).toEqual({
			to: ['bob@example.com'], cc: ['carol@example.com'],
		});
	});
});

describe('computeListFilter — Archive view (A2)', () => {
	it('emits inArchive and the All Mail scope for the archive view and no inMailbox', () => {
		const mailboxes = [...FIXTURE, makeMailbox('mb10', { name: 'Quarantined' })];
		const f = computeListFilter({ view: 'archive', tagFilter: null, mailboxes, searchFilter: {} });
		expect(f.inArchive).toBe(true);
		expect(f.inAllMail).toBe(true);
		expect(f.inMailbox).toBeUndefined();
		expect(f).toEqual({ inArchive: true, inAllMail: true });
	});

	it('an Archive text search keeps the All Mail quarantine exclusion', () => {
		const f = computeListFilter({
			view: 'archive', tagFilter: null, mailboxes: FIXTURE, searchFilter: { text: 'Harbor' },
		});
		expect(f).toEqual({ inArchive: true, inAllMail: true, text: 'Harbor' });
	});

	it('a sidebar tag filter overrides the archive view', () => {
		const f = computeListFilter({ view: 'archive', tagFilter: 'mb8', mailboxes: FIXTURE, searchFilter: {} });
		expect(f.inArchive).toBeUndefined();
		expect(f.inMailbox).toBe('mb8');
	});

	it('a search tag: operator overrides the archive view', () => {
		const f = computeListFilter({ view: 'archive', tagFilter: null, mailboxes: FIXTURE, searchFilter: { inMailbox: 'mb8' } });
		expect(f.inArchive).toBeUndefined();
		expect(f.inMailbox).toBe('mb8');
	});

	it('non-archive views never set inArchive', () => {
		const f = computeListFilter({ view: 'inbox', tagFilter: null, mailboxes: FIXTURE, searchFilter: {} });
		expect(f.inArchive).toBeUndefined();
	});
});

describe('computeListFilter — Starred view', () => {
	it('emits hasKeyword=$flagged and no inMailbox', () => {
		const f = computeListFilter({ view: 'starred', tagFilter: null, mailboxes: FIXTURE, searchFilter: {} });
		expect(f).toEqual({ hasKeyword: '$flagged' });
	});

	it('an explicit search hasKeyword overrides the starred default', () => {
		const f = computeListFilter({
			view: 'starred',
			tagFilter: null,
			mailboxes: FIXTURE,
			searchFilter: { hasKeyword: '$unseen' },
		});
		expect(f).toEqual({ hasKeyword: '$unseen' });
	});

	it('a sidebar tag filter overrides the starred view', () => {
		const f = computeListFilter({ view: 'starred', tagFilter: 'mb8', mailboxes: FIXTURE, searchFilter: {} });
		expect(f.hasKeyword).toBeUndefined();
		expect(f.inMailbox).toBe('mb8');
	});
});

describe('resolveViewMailbox — Archive (A2)', () => {
	it('archive resolves to no backing mailbox', () => {
		expect(resolveViewMailbox('archive', FIXTURE)).toBeNull();
	});
});
