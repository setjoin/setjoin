import { describe, expect, it } from 'vitest';
import {
	emptyMailView, moveToTrash, notificationClick, openDraft, selectMailView, updateDraft,
	updateSearch, usableGuidance, usableTouchTargets, validMailTags, webmail12,
	type Discovery, type MailItem, type MailReceipt, type SearchDialog,
} from './webmail12MailOperations';

const editor = { accountId: '42', windowId: 'one', draftId: null, subject: '', body: '' } as const;
const edit = { kind: 'edit', field: 'subject', value: 'Latest subject' } as const;
const saved = {
	kind: 'receipt', accountId: '42', windowId: 'one', revision: 1, attempt: 1, savedId: 'd1',
} as const;

describe('W12 T19 · draft exit before the first autosave tick', () => {
	it('never reuses an exhausted draft revision or save attempt', () => {
		const draft = { ...openDraft(editor), revision: Number.MAX_SAFE_INTEGER };
		expect(updateDraft(draft, edit)).toEqual(draft);
		const dirty = { ...updateDraft(openDraft(editor), edit), attempt: Number.MAX_SAFE_INTEGER };
		expect(updateDraft(dirty, 'save')).toEqual(dirty);
	});

	for (const draftId of [null, 'existing']) {
		for (const exit of ['escape', 'close'] as const) {
			it(`protects ${draftId ?? 'new'} on ${exit} until explicit discard`, () => {
				const original = openDraft({ ...editor, draftId });
				const subject = updateDraft(original, edit);
				const body = updateDraft(subject, { kind: 'edit', field: 'body', value: 'Last line' });
				const guarded = updateDraft(body, exit);
				expect(guarded).toMatchObject({ view: 'confirm-exit', revision: 2, attempt: 0 });
				expect(updateDraft(guarded, 'restore')).toEqual(body);
				expect(updateDraft(body, 'discard')).toEqual(body);
				const discarded = updateDraft(guarded, 'discard');
				expect(discarded).toMatchObject({ view: 'discarded', subject: '', body: '' });
				expect(updateDraft(discarded, 'restore')).toEqual(discarded);
				expect(original.subject).toBe('');
				expect(Object.isFrozen(guarded)).toBe(true);
			});
		}
	}

	it('rejects edits to draft identity and requires a receipt to close a pending save', () => {
		const original = openDraft(editor);
		for (const field of ['accountId', 'windowId', 'draftId']) {
			expect(updateDraft(original, { ...edit, field: field as 'subject' })).toEqual(original);
		}
		const pending = updateDraft(updateDraft(updateDraft(original, edit), 'save'), 'close');
		expect(updateDraft(pending, { ...saved, kind: 'unknown' as 'receipt' })).toEqual(pending);
		expect(updateDraft(pending, { ...saved, savedId: 1 as unknown as string }))
			.toMatchObject({ view: 'confirm-exit', save: 'failed', subject: edit.value });
	});

	it('keeps a failed save recoverable and closes only on the matching retry', () => {
		const pending = updateDraft(updateDraft(openDraft(editor), edit), 'save');
		expect(updateDraft(pending, 'save')).toEqual(pending);
		const failed = updateDraft(updateDraft(pending, 'escape'), { ...saved, savedId: null });
		expect(failed).toMatchObject({ save: 'failed', view: 'confirm-exit', subject: edit.value });
		const minimized = updateDraft(failed, 'minimize');
		expect(minimized.view).toBe('minimized');
		const retry = updateDraft(updateDraft(minimized, 'restore'), 'retry');
		expect(updateDraft(retry, saved)).toEqual(retry);
		const closing = updateDraft(retry, 'close');
		expect(updateDraft(closing, { ...saved, attempt: 2 })).toMatchObject({
			draftId: 'd1', view: 'closed', save: 'clean', subject: edit.value,
		});
	});

	it('isolates concurrent editors, source accounts and later edits from delayed replies', () => {
		const a = updateDraft(updateDraft(openDraft(editor), edit), 'save');
		const other = openDraft({ ...editor, windowId: 'two', accountId: '7', draftId: 'd2' });
		const b = updateDraft(updateDraft(other, { ...edit, value: 'Other' }), 'save');
		const minimized = updateDraft(b, 'minimize');
		expect(updateDraft(minimized, { ...saved, accountId: '7' })).toEqual(minimized);
		expect(updateDraft(minimized, { ...saved, windowId: 'two' })).toEqual(minimized);
		const latest = updateDraft(updateDraft(a, { ...edit, value: 'Newer' }), 'save');
		expect(updateDraft(latest, { ...saved, attempt: 2 })).toEqual(latest);
		expect(updateDraft(updateDraft(latest, 'close'), saved)).toMatchObject({
			view: 'confirm-exit', subject: 'Newer', accountId: '42', draftId: null,
		});
		expect(updateDraft(minimized, 'restore')).toMatchObject({
			subject: 'Other', accountId: '7', draftId: 'd2', view: 'open',
		});
	});
});

const target = { accountId: '42', messageId: 'm1' } as const;
const inbox = { id: 'i', role: 'inbox' } as const;
const preserved = [
	{ id: 'work', role: null }, { id: 'blue', role: null }, { id: 'later', role: 'snoozed' },
] as const;
const mail = [
	{ ...target, tags: [inbox, ...preserved] },
	{ ...target, messageId: 'm2', tags: [inbox] },
	{ ...target, accountId: '7', tags: [inbox] },
] as const;
const trash = { id: 'bin', role: 'trash' } as const;
const moved: MailReceipt = { ...target, action: 'move-to-trash', result: 'confirmed' };

describe('W12 T19 · move to Trash only', () => {
	it('replaces location, keeps labels and snooze, then hides even a stale delete', () => {
		const result = moveToTrash(mail, target, true, ['bin'], moved);
		expect(result).toMatchObject({ write: 'move-to-trash', outcome: 'confirmed' });
		expect(result.items).toEqual([{ ...target, tags: [...preserved, trash] }, mail[1], mail[2]]);
		expect(moveToTrash(result.items, target, true, ['bin'], moved)).toMatchObject({
			outcome: 'hidden', write: null, items: result.items,
		});
	});

	it('requires a grant and a unique destination and never invents a successful receipt', () => {
		expect(moveToTrash(mail, target, false, ['bin'], moved).write).toBeNull();
		for (const result of [
			moveToTrash(mail, target, 'false' as unknown as boolean, ['bin'], moved),
			moveToTrash(mail, target, true, 'x' as unknown as string[], moved),
			moveToTrash(mail, target, true, [42] as unknown as string[], moved),
		]) {
			expect(result).toMatchObject({ outcome: 'hidden', write: null, items: mail });
		}
		for (const ids of [[], ['bin', 'other']]) {
			expect(moveToTrash(mail, target, true, ids, moved).write).toBeNull();
		}
		for (const result of ['denied', 'retained', 'queued', 'unconfirmed'] as const) {
			expect(moveToTrash(mail, target, true, ['bin'], { ...moved, result }))
				.toMatchObject({ outcome: result, items: mail });
		}
		expect(moveToTrash(mail, target, true, ['bin'], null).outcome).toBe('unconfirmed');
	});
});

const query = 'from:alex@example.test  after:2024-06-15';
const dialog: SearchDialog = {
	accountId: '42', dialogId: 'dialog', name: 'Alex', query, attempt: 0, status: 'editing', savedId: null,
};
const created = { id: 's1', name: dialog.name, query } as const;
const response = { accountId: '42', dialogId: 'dialog', attempt: 1, created } as const;

describe('W12 T20 · personal saved searches and mail navigation', () => {
	it('stops retrying after the last distinct attempt', () => {
		const max = Number.MAX_SAFE_INTEGER;
		const pending = updateSearch({ ...dialog, attempt: max - 1 }, 'save');
		const failed = updateSearch(pending, { ...response, attempt: max, created: null });
		expect(failed).toMatchObject({ status: 'failed', attempt: max });
		expect(updateSearch(failed, 'retry')).toEqual(failed);
	});

	it('keeps the name and raw operators through rejection, retries the save once and reopens', () => {
		const pending = updateSearch(dialog, 'enter');
		expect(updateSearch(pending, 'save')).toEqual(pending);
		const failed = updateSearch(pending, { ...response, created: null });
		expect(failed).toMatchObject({ status: 'failed', name: 'Alex', query });
		const retry = updateSearch(failed, 'retry');
		expect(retry).toMatchObject({ status: 'saving', attempt: 2, name: 'Alex', query });
		expect(updateSearch(retry, response)).toEqual(retry);
		const search = updateSearch(retry, { ...response, attempt: 2 });
		expect(search).toMatchObject({ status: 'saved', savedId: 's1' });
		expect(Object.isFrozen(search)).toBe(true);
		expect(selectMailView(320, '42', [], { kind: 'saved', search }))
			.toMatchObject({ scope: 'all', query, current: 'Alex', pane: 'list' });
		expect(selectMailView(320, '7', [], { kind: 'saved', search })).toBeNull();
	});

	it('rejects mismatched rows and ignores retired dialogs and other accounts', () => {
		expect(updateSearch(dialog, 'unknown' as 'save')).toEqual(dialog);
		const pending = updateSearch(dialog, 'save');
		expect(updateSearch(pending, { ...response, accountId: '7' })).toEqual(pending);
		expect(updateSearch(pending, { ...response, dialogId: 'old' })).toEqual(pending);
		for (const row of [
			{ ...created, name: 'Bob' }, { ...created, query: 'other' }, { ...created, id: '' },
			{ ...created, id: 1 as unknown as string }
		]) {
			expect(updateSearch(pending, { ...response, created: row }).status).toBe('failed');
		}
		for (const event of ['cancel', 'escape'] as const) {
			const cancelled = updateSearch(dialog, event);
			expect(cancelled).toMatchObject({ status: 'cancelled', attempt: 0, query });
			expect(updateSearch(cancelled, response)).toEqual(cancelled);
		}
	});

	it('returns to the chosen list at each width and fences shared mailboxes', () => {
		const search = updateSearch(updateSearch(dialog, 'save'), response);
		for (const width of webmail12.widths) {
			const navigation = width === 1280 ? 'sidebar' : 'drawer';
			for (const destination of [
				{ kind: 'folder', id: 'drafts' }, { kind: 'label', id: 'work' },
				{ kind: 'saved', search }, { kind: 'shared', accountId: '7' },
			] as const) {
				const result = selectMailView(width, '42', ['7'], destination);
				const current = destination.kind === 'shared' ? '7'
					: destination.kind === 'saved' ? 'Alex' : destination.id;
				expect(result).toMatchObject({ navigation, pane: 'list', current,
					accountId: destination.kind === 'shared' ? '7' : '42',
					query: destination.kind === 'saved' ? query : '' });
			}
			expect(selectMailView(width, '42', [], { kind: 'shared', accountId: '7' })).toBeNull();
		}
	});

	it('requires an explicit nonblank shared mailbox ID in a grant list', () => {
		const scalar = '17' as unknown as readonly string[];
		expect(selectMailView(320, '42', scalar, { kind: 'shared', accountId: '7' })).toBeNull();
		expect(selectMailView(320, '42', [' '], { kind: 'shared', accountId: ' ' })).toBeNull();
	});

	it('distinguishes empty folders from filters and retains the original scope for Clear', () => {
		for (const scope of ['inbox', 'drafts']) {
			expect(emptyMailView(scope, '', '')).toEqual({ reason: scope, clearTo: null });
		}
		expect(emptyMailView('work', query, '')).toEqual({ reason: 'no-match', clearTo: 'work' });
		expect(emptyMailView('7', '', 'mine')).toEqual({ reason: 'shared-filter', clearTo: '7' });
	});

	it('checks synthetic target sizes, names, contrast, overlap and tour alignment after resize', () => {
		const skip = { x: 0, y: 0, width: 44, height: 44 };
		const filter = { ...skip, x: 44 };
		expect(usableTouchTargets(320, skip, [filter])).toBe(true);
		expect(usableTouchTargets(320, skip, new Array<typeof filter>(1))).toBe(false);
		expect(usableTouchTargets(88, skip, [filter])).toBe(true);
		for (const width of [87, -1, NaN, Infinity, -Infinity]) {
			expect(usableTouchTargets(width, skip, [filter])).toBe(false);
		}
		expect(usableTouchTargets(320, { ...skip, x: -1 }, [filter])).toBe(false);
		expect(usableTouchTargets(320, skip, [{ ...filter, y: Infinity }])).toBe(false);
		expect(usableTouchTargets(320, skip, [{ ...filter, y: Number.MAX_VALUE, height: Number.MAX_VALUE }]))
			.toBe(false);
		expect(usableTouchTargets(320, { ...skip, width: 43 }, [filter])).toBe(false);
		expect(usableTouchTargets(320, skip, [{ ...filter, height: 43 }])).toBe(false);
		expect(usableTouchTargets(320, skip, [filter, { ...filter, x: 87 }])).toBe(false);
		const sample = {
			compose: { ...skip, name: 'Compose' }, sortField: { ...filter, name: 'Date' },
			direction: { ...skip, x: 88, name: 'Newest' }, view: { ...skip, x: 132, name: 'Threads' },
			currentFilterVisible: true, arrowAttached: true, searchLabel: 'Search', copyableOperator: 'from:',
			lightContrast: 4.5, darkContrast: 7, tourTarget: skip, pointer: { x: 20, y: 20 },
		};
		expect(usableGuidance(sample)).toBe(true);
		expect(usableGuidance({ ...sample, pointer: { x: 0, y: 0 } })).toBe(true);
		for (const value of [-1, NaN, Infinity, -Infinity]) {
			expect(usableGuidance({ ...sample, compose: { ...sample.compose, x: value } })).toBe(false);
			expect(usableGuidance({ ...sample, view: { ...sample.view, height: value } })).toBe(false);
			expect(usableGuidance({ ...sample, tourTarget: { ...skip, y: value } })).toBe(false);
			expect(usableGuidance({ ...sample, tourTarget: { ...skip, width: value } })).toBe(false);
			expect(usableGuidance({ ...sample, pointer: { x: value, y: 20 } })).toBe(false);
			expect(usableGuidance({ ...sample, lightContrast: value })).toBe(false);
		}
		for (const change of [
			{ arrowAttached: false }, { darkContrast: 4.49 }, { lightContrast: 4 }, { searchLabel: '' },
			{ currentFilterVisible: false }, { copyableOperator: '' }, { tourTarget: filter },
			{ view: { ...sample.view, name: '' } }, { direction: sample.compose },
		]) expect(usableGuidance({ ...sample, ...change })).toBe(false);
		expect(webmail12.tourReplay).toBe('/settings/appearance');
	});
});

const capability = 'urn:ietf:params:jmap:mail';
const origin = 'https://mail.example.test';
const account = { isPersonal: true, isReadOnly: false, accountCapabilities: { [capability]: {} } };
const session: Discovery = {
	path: '/.well-known/jmap', redirected: false, apiUrl: '/jmap',
	primaryAccounts: { [capability]: '42' },
	accounts: { '7': { ...account, isPersonal: false }, '42': account },
};
const click = { action: 'archive', messageId: 'm1' } as const;
const archived: MailReceipt = { ...target, action: 'archive', result: 'confirmed' };

function archive(items: readonly MailItem[], discovery: Discovery | null, receipt: MailReceipt | null) {
	return notificationClick(items, click, [], origin, discovery, receipt);
}

describe('W12 T73 · synthetic notification archive', () => {
	it('uses current discovery and primary mail, strips only location and freezes every output layer', () => {
		expect(webmail12.enabled).toBe(false);
		for (const apiUrl of ['/jmap', origin + '/jmap']) {
			const result = archive(mail, { ...session, apiUrl }, archived);
			expect(result).toEqual({
				items: [{ ...target, tags: preserved }, mail[1], mail[2]],
				outcome: 'confirmed', write: 'archive', focus: null,
			});
			expect(mail[0].tags).toEqual([inbox, ...preserved]);
			expect(Object.isFrozen(result)).toBe(true);
			expect(Object.isFrozen(result.items)).toBe(true);
			for (const item of result.items) {
				expect(Object.isFrozen(item)).toBe(true);
				expect(Object.isFrozen(item.tags)).toBe(true);
				expect(item.tags.every(tag => Object.isFrozen(tag))).toBe(true);
			}
			expect(archive(result.items, session, null)).toEqual({
				...result, outcome: 'outside-inbox', write: null,
			});
		}
	});

	it('refuses ambiguous locations, snooze conflicts, duplicate tag IDs and duplicate messages', () => {
		expect(validMailTags([inbox, ...preserved])).toBe(true);
		const incomplete = [inbox];
		incomplete.length = 2;
		expect(validMailTags(incomplete)).toBe(false);
		expect(archive([{ ...target, tags: incomplete }], session, archived))
			.toMatchObject({ outcome: 'invalid', write: null });
		for (const tags of [
			[inbox, trash], [inbox, ...preserved, { id: 'scheduled', role: 'scheduled' }],
			[inbox, { id: 'i', role: null }],
		] as const) {
			expect(validMailTags(tags)).toBe(false);
			const items = [{ ...target, tags }];
			expect(archive(items, session, archived)).toMatchObject({ outcome: 'invalid', write: null, items });
		}
		expect(archive([...mail, mail[0]], session, archived).outcome).toBe('invalid');
	});

	it('cannot establish a unique target from an incomplete mailbox snapshot', () => {
		const items = [mail[0]];
		items.length = 2;
		for (const incomplete of [items, [...items]]) {
			expect(archive(incomplete, session, archived)).toEqual({
				items: incomplete, outcome: 'invalid', write: null, focus: '/inbox?t=m1',
			});
			expect(moveToTrash(incomplete, target, true, ['bin'], moved)).toEqual({
				items: incomplete, outcome: 'invalid', write: null, focus: null,
			});
		}
	});

	it('does not move a non-Inbox message or resubmit an in-flight notification', () => {
		const items = [{ ...target, tags: [trash, ...preserved] }];
		expect(archive(items, session, archived)).toEqual({
			items, outcome: 'outside-inbox', write: null, focus: null,
		});
		expect(notificationClick(mail, click, ['m1'], origin, null, null))
			.toEqual({ items: mail, outcome: 'in-flight', write: null, focus: null });
		expect(notificationClick(mail, click, new Array<string>(1), origin, session, archived))
			.toEqual({ items: mail, outcome: 'invalid', write: null, focus: '/inbox?t=m1' });
	});

	it('falls back to opening mail on failed, obsolete, redirected or incomplete discovery', () => {
		const failures: readonly (Discovery | null)[] = [
			null, { ...session, path: '/jmap/session' }, { ...session, redirected: true },
			{ ...session, apiUrl: '' }, { ...session, apiUrl: 'https://other.example.test/jmap' },
			{ ...session, apiUrl: '/jmap?other' }, { ...session, primaryAccounts: {} },
			{ ...session, accounts: {} }, { ...session, primaryAccounts: { [capability]: '7' } },
			{ ...session, accounts: { '42': { ...account, isReadOnly: true } } },
			{ ...session, accounts: { '42': { ...account, accountCapabilities: {} } } },
			{ ...session, primaryAccounts: { [capability]: 42 as unknown as string } },
			...['false', []].map(value => ({
				...session, accounts: { '42': { ...account, accountCapabilities: {
					[capability]: value as unknown as Record<string, unknown>
				} } }
			})),
		];
		for (const discovery of failures) {
			expect(archive(mail, discovery, archived)).toEqual({
				items: mail, outcome: 'session-failed', write: null, focus: '/inbox?t=m1',
			});
		}
	});

	it('never reports completion for missing mail, refusal, missing or mismatched receipts', () => {
		const other = mail.slice(1);
		expect(archive(other, session, archived)).toEqual({
			items: other, outcome: 'missing', write: null, focus: '/inbox?t=m1',
		});
		const failures: readonly (MailReceipt | null)[] = [
			null, moved, { ...archived, result: 'denied' }, { ...archived, result: 'unconfirmed' },
			{ ...archived, accountId: '7' }, { ...archived, messageId: 'm2' },
		];
		for (const receipt of failures) {
			expect(archive(mail, session, receipt)).toEqual({
				items: mail, outcome: receipt?.result === 'denied' ? 'denied' : 'unconfirmed',
				write: 'archive', focus: '/inbox?t=m1',
			});
		}
	});

	it('rejects unpaired surrogates without archiving or breaking valid focus links', () => {
		for (const event of [
			{ action: 'open', threadId: '\uD800' }, { action: 'archive', messageId: '\uDFFF' }
		] as const) {
			expect(notificationClick(mail, event, [], origin, session, archived)).toEqual({
				items: mail, outcome: 'invalid', write: null, focus: '/inbox?t=',
			});
		}
		const paired = { action: 'reply', threadId: '\uD83D\uDCE8' } as const;
		expect(notificationClick(mail, paired, [], origin, null, null).focus).toBe('/inbox?t=%F0%9F%93%A8');
	});

	it('trims message IDs before encoding focus links and leaves blank IDs empty', () => {
		for (const action of ['open', 'reply', 'archive'] as const) {
			const blank = { action, messageId: ' \t ' } as const;
			expect(notificationClick(mail, blank, [], origin, session, archived)).toEqual({
				items: mail, outcome: 'focus', write: null, focus: '/inbox?t=',
			});
			const padded = { action, messageId: '  a/b c  ' } as const;
			expect(notificationClick(mail, padded, [], origin, null, null).focus).toBe('/inbox?t=a%2Fb%20c');
		}
		const paddedArchive = { ...click, messageId: ' m1 ' } as const;
		expect(notificationClick(mail, paddedArchive, [], origin, session, archived)).toEqual({
			items: mail, outcome: 'missing', write: null, focus: '/inbox?t=m1',
		});
	});

	it('keeps ordinary clicks, reply and missing message IDs on the focus path', () => {
		for (const action of ['open', 'reply', 'archive'] as const) {
			const event = action === 'archive' ? { action, threadId: 'a/b' }
				: { action, threadId: 'a/b', messageId: 'm1' };
			expect(notificationClick(mail, event, [], origin, null, null)).toEqual({
				items: mail, outcome: 'focus', write: null, focus: '/inbox?t=a%2Fb',
			});
		}
	});
});
