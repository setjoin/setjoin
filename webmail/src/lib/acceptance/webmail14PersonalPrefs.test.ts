import { describe, expect, it } from 'vitest';
import {
	accessFindings, changeReceipt, dirty, discard, edit, finishRead, finishSave, finishSearch,
	finishTrusted, homeFindings, invalidFields, loadTrusted, openForm, pushSummary, retryRead,
	review, search, settingsNavigation, submit, undoDiscard, webmail14Enabled,
	type AccessObservation, type AutoReply, type Delegation, type HomeObservation,
	type Notifications, type PreferenceForm
} from './webmail14PersonalPrefs';

const delegate = { id: '12', name: 'Ada Example', email: 'ada@example.test' };
const delegation: Delegation = {
	kind: 'delegation', enabled: true, delegate, start: '2024-06-15T09:00', end: '2024-06-16T09:00'
};
const reply: AutoReply = {
	kind: 'reply', enabled: true, duration: 'range', start: '2024-06-15', end: '2024-06-16',
	subject: 'Away', internal: 'Back on Monday', external: 'Out of office', audience: 'contacts'
};
const prefs: Notifications = {
	kind: 'notifications', push: true, sound: 'chime', mail: 'important', calendar: false,
	tasks: true, stopWhenOnline: true, dndDays: 5, dndStart: '21:00', dndEnd: '07:00', receipts: 'ask'
};

function loaded(value: NonNullable<PreferenceForm['baseline']>, mailbox = 'box-a'): PreferenceForm {
	const read = openForm(mailbox, value.kind);
	return finishRead(read, read, value);
}

describe('W14 T26 — effective device preferences', () => {
	const home: HomeObservation = {
		active: 'zh', selected: 'zh', descriptionRegion: 'zh-CN', dateRegion: 'zh-CN', numberRegion: 'zh-CN',
		today: '2024-06-15', morning: 8, quick: '2024-06-16T08:00', preset: '2024-06-16T08:00',
		scheduled: '2024-06-16T08:00', shortcuts: false, persistedShortcuts: false, archiveCountForOneKey: 0
	};

	it('keeps the active catalog on failure and checks the target, retry and refreshed locale', () => {
		expect(webmail14Enabled).toBe(false);
		const switching = {
			previous: 'zh', target: 'de', displayedTarget: 'de', status: 'loading',
			pagePreserved: true, retryInPlace: false, reportedFallback: null
		} as const;
		expect(homeFindings(home)).toEqual([]);
		expect(homeFindings({ ...home, switching })).toEqual([]);
		expect(homeFindings({ ...home, switching: { ...switching, displayedTarget: 'zh' } }))
			.toEqual(['language-switch']);
		const failed = { ...switching, status: 'failed', retryInPlace: true, reportedFallback: 'zh' } as const;
		expect(homeFindings({ ...home, switching: failed })).toEqual([]);
		expect(homeFindings({ ...home, switching: { ...failed, reportedFallback: null } }))
			.toEqual(['language-switch']);
		expect(homeFindings({ ...home, switching: { ...failed, pagePreserved: false } }))
			.toEqual(['language-switch']);
		const german: HomeObservation = {
			...home, active: 'de', selected: 'de', descriptionRegion: 'de-DE', dateRegion: 'de-DE', numberRegion: 'de-DE'
		};
		expect(homeFindings({ ...german, switching: { ...switching, status: 'complete' } })).toEqual([]);
		expect(homeFindings(german)).toEqual([]);
		expect(homeFindings({ ...german, selected: 'zh', numberRegion: 'en-US' })).toEqual(['locale']);
	});

	it('checks both presets and actual local scheduling across a leap day', () => {
		for (const morning of [7, 8, 9] as const) {
			const time = '2024-02-29T0' + morning + ':00';
			const sample = { ...home, today: '2024-02-28', morning, quick: time, preset: time, scheduled: time };
			expect(homeFindings(sample)).toEqual([]);
			expect(homeFindings({ ...sample, scheduled: home.scheduled })).toEqual(['snooze']);
		}
	});

	it('requires persistent disablement and exactly one archive after re-enabling', () => {
		expect(homeFindings({ ...home, archiveCountForOneKey: 1 })).toEqual(['shortcuts']);
		expect(homeFindings({ ...home, persistedShortcuts: true })).toEqual(['shortcuts']);
		const on = { ...home, shortcuts: true, persistedShortcuts: true, archiveCountForOneKey: 1 };
		expect(homeFindings(on)).toEqual([]);
		expect(homeFindings({ ...on, archiveCountForOneKey: 2 })).toEqual(['shortcuts']);
	});

	it('shares eligible entries and avoids unverified management and inbox links', () => {
		const help = {
			password: 'managed', 'app-passwords': { allowed: false, destinationAction: 'app-passwords' },
			webhooks: { allowed: true, destinationAction: 'webhooks' }
		} as const;
		const limited = settingsNavigation(['notifications', 'about'], false, help);
		expect(limited.commands).toEqual(limited.home);
		expect(limited).toMatchObject({
			replay: '/apps', password: 'contact-organization', appPasswords: 'hidden', webhooks: 'manage'
		});
		expect(settingsNavigation([], true, {
			...help, webhooks: { allowed: true, destinationAction: 'password' }
		}).webhooks).toBe('hidden');
		expect(settingsNavigation([], true, {
			...help, webhooks: { allowed: 'false' as unknown as boolean, destinationAction: 'webhooks' }
		}).webhooks).toBe('hidden');
		const full = settingsNavigation([
			'signatures', 'automatic-replies', 'approval-delegation', 'booking', 'storage',
			'migration', 'notifications', 'about'
		], true, help);
		expect(full.commands.map(item => item.path))
			.toEqual(['/settings/migration', '/settings/notifications', '/settings/about']);
		expect(full.home.slice(0, 5).map(item => item.group))
			.toEqual(['compose', 'receive', 'sharing', 'sharing', 'capacity']);
		expect(full.home.every(item => item.back === '/settings' && Object.isFrozen(item))).toBe(true);
		expect(Object.isFrozen(full.commands)).toBe(true);
	});
});

describe('W14 T29 and T33 — reviewed versions and mailbox isolation', () => {
	for (const initial of [delegation, reply, prefs]) {
		it('blocks ' + initial.kind + ' until the current read succeeds', () => {
			const loading = openForm('box-a', initial.kind);
			const failed = finishRead(loading, loading, 'failed');
			const retry = retryRead(failed);
			for (const state of [loading, failed, retry]) {
				expect(state.baseline).toBeNull();
				expect(edit(state, initial)).toBe(state);
				expect(submit(state)).toBe(state);
			}
			expect(failed.status).toBe('read-failed');
			expect(finishRead(retry, loading, initial)).toBe(retry);
			expect(finishRead(retry, retry, initial).draft).toEqual(initial);
		});
	}

	it('rejects blank scope, wrong records and stale reads, saves and confirmations after A → B → A', () => {
		expect(loaded(reply, ' ').status).toBe('read-failed');
		const read = openForm('box-a', 'reply');
		expect(finishRead(read, read, delegation).status).toBe('read-failed');
		expect(finishRead(read, read, 'absent').status).toBe('read-failed');
		const edited = edit(loaded(reply), { ...reply, internal: 'Private draft' });
		const request = submit(edited);
		for (const box of ['box-b', 'box-a']) {
			const fresh = openForm(box, 'reply');
			expect(finishRead(fresh, read, reply)).toBe(fresh);
			const next = edit(finishRead(fresh, fresh, reply), { ...reply, enabled: false });
			expect(discard(next, edited)).toBe(next);
			const saving = submit(next);
			expect(finishSave(saving, request, 'saved')).toBe(saving);
		}
	});

	it('keeps only current candidates, distinguishes empty from failure and retries the same query', () => {
		const first = search(loaded(delegation), 'Ad');
		const second = search(first, 'Be');
		const empty = finishSearch(second, second, []);
		expect(empty.directory).toMatchObject({ status: 'empty', query: 'Be' });
		expect(finishSearch(empty, first, [delegate])).toBe(empty);
		const again = search(empty, 'Be');
		const failed = finishSearch(again, again, 'failed');
		expect(failed.directory).toMatchObject({ status: 'failed', query: 'Be', rows: [] });
		const retry = search(failed, failed.directory?.query ?? '');
		expect(finishSearch(retry, again, [delegate])).toBe(retry);
		const bea = { id: '23', name: 'Bea Example', email: 'bea@example.test' };
		const found = finishSearch(retry, retry, [bea]);
		const choice = found.directory?.rows[0];
		if (!choice) throw new Error('Expected a current candidate');
		expect(edit(found, { ...delegation, delegate: bea })).toBe(found);
		const picked = edit(found, { ...delegation, delegate: choice });
		expect(review(picked)).toEqual({ ...delegation, delegate: bea });
		expect(Object.isFrozen(choice)).toBe(true);
		expect(Object.isFrozen(found.directory?.rows)).toBe(true);
		expect(Object.isFrozen(bea)).toBe(false);
		expect(finishSearch(retry, retry, [{ ...bea, id: '0' }]).directory?.status).toBe('failed');
		for (const field of ['name', 'email']) {
			expect(finishSearch(retry, retry, [{ ...bea, [field]: null }]).directory?.status).toBe('failed');
		}
		expect(finishSearch(retry, retry, new Array<typeof bea>(1)).directory?.status).toBe('failed');
	});

	it('withholds delegate choices when one ID identifies different people', () => {
		const request = search(loaded(delegation), 'Example');
		const bea = { id: '23', name: 'Bea Example', email: 'bea@example.test' };
		for (const id of [bea.id, 23 as unknown as string]) {
			expect(finishSearch(request, request, [bea, { ...delegate, id }]).directory)
				.toMatchObject({ status: 'failed', rows: [] });
		}
	});

	it('requires valid local minutes and a positive delegation interval', () => {
		expect(invalidFields({ ...delegation, delegate: null, start: '', end: '' }))
			.toEqual(['delegate', 'start', 'end']);
		expect(invalidFields({ ...delegation, start: '2024-06-15T24:00' })).toEqual(['start']);
		const equal = { ...delegation, end: delegation.start };
		expect(invalidFields(equal)).toEqual(['end']);
		const invalid = edit(loaded(delegation), equal);
		expect(submit(invalid)).toBe(invalid);
		expect(review(edit(loaded(delegation), { ...delegation, enabled: false })))
			.toMatchObject({ enabled: false, delegate: null, start: '', end: '' });
	});

	it('requires explicit indefinite duration or an inclusive, real calendar range', () => {
		expect(invalidFields({ ...reply, duration: null })).toEqual(['duration']);
		expect(invalidFields({ ...reply, start: '', end: '' })).toEqual(['start', 'end']);
		expect(invalidFields({ ...reply, end: '2024-06-14' })).toEqual(['end']);
		expect(invalidFields({ ...reply, end: reply.start })).toEqual([]);
		expect(loaded({ ...reply, start: '2024-02-30' }).status).toBe('read-failed');
		const invalid = edit(loaded(reply), { ...reply, start: '' });
		expect(review(invalid)).toBeNull();
		expect(submit(invalid)).toBe(invalid);
		const forever = edit(invalid, { ...reply, duration: 'indefinite' });
		expect(review(forever)).toMatchObject({ duration: 'indefinite', start: '', end: '' });
		expect(submit(forever).pending?.submitted).toEqual(review(forever));
	});

	it('requires separate internal and external replies before submission', () => {
		for (const change of [
			{ internal: ' ' }, { external: ' ' }, { internal: 'Away\r\nToday', external: ' Away\nToday ' },
			{ duration: undefined as unknown as AutoReply['duration'] },
			{ audience: 'unknown' as AutoReply['audience'] }
		]) {
			const form = edit(loaded(reply), { ...reply, ...change });
			expect(review(form)).toBeNull();
			expect(submit(form)).toBe(form);
		}
	});

	it('clears external delivery in the reviewed and submitted copy when switched off', () => {
		for (const change of [{ enabled: false }, { audience: 'none' }] as const) {
			const form = edit(loaded(reply), { ...reply, ...change, duration: 'indefinite' });
			const expected = { ...reply, ...change, duration: 'indefinite', start: '', end: '', audience: 'none', external: '' };
			expect(review(form)).toEqual(expected);
			expect(submit(form).pending?.submitted).toEqual(expected);
			expect(form.draft).toMatchObject({ external: reply.external });
		}
	});

	it('skips saves when review clears the only changes to inactive dates', () => {
		const indefinite: AutoReply = { ...reply, duration: 'indefinite', start: '', end: '' };
		const disabled: Delegation = { ...delegation, enabled: false, delegate: null, start: '', end: '' };
		for (const form of [
			edit(loaded(indefinite), { ...indefinite, start: reply.start, end: reply.end }),
			edit(loaded(disabled), { ...disabled, start: delegation.start, end: delegation.end })
		]) {
			expect(dirty(form)).toBe(true);
			expect(review(form)).toEqual(form.baseline);
			expect(submit(form)).toBe(form);
		}
	});

	for (const [initial, sent, later] of [
		[delegation, { ...delegation, end: '2024-06-17T09:00' }, { ...delegation, end: '2024-06-18T09:00' }],
		[reply, { ...reply, internal: 'Submitted' }, { ...reply, internal: 'New draft' }],
		[prefs, { ...prefs, push: false }, { ...prefs, push: false, sound: 'silent' }]
	] as const) {
		it('serializes ' + initial.kind + ' writes and preserves edits through failures and receipts', () => {
			const request = submit(edit(loaded(initial), sent));
			expect(request.status).toBe('saving');
			expect(submit(request)).toBe(request);
			expect(discard(request, request)).toBe(request);
			const failed = finishSave(request, request, 'failed');
			expect(failed).toMatchObject({ status: 'save-failed', baseline: initial, draft: sent });
			const retry = submit(failed);
			expect(finishSave(retry, request, 'saved')).toBe(retry);
			const changed = edit(retry, later);
			const done = finishSave(changed, retry, 'saved');
			expect(done).toMatchObject({ baseline: sent, draft: later, status: 'ready' });
			expect(dirty(done)).toBe(true);
			expect(finishSave(changed, retry, 'failed').draft).toEqual(later);
			expect(discard(done, done).draft).toEqual(sent);
			expect(Object.isFrozen(done)).toBe(true);
			expect(Object.isFrozen(done.baseline)).toBe(true);
			expect(Object.isFrozen(done.draft)).toBe(true);
			if (!done.baseline) throw new Error('Missing confirmed settings');
			expect(loaded(done.baseline).draft).toEqual(sent);
		});
	}
});

describe('W14 T33 — independent device, account and privacy state', () => {
	it('accepts empty DND times and requires HH:MM for each populated field', () => {
		expect(invalidFields({ ...prefs, dndStart: '', dndEnd: '00:00' })).toEqual([]);
		expect(invalidFields({ ...prefs, dndStart: '23:59', dndEnd: '' })).toEqual([]);
		expect(invalidFields({ ...prefs, dndStart: '9:00' })).toEqual(['dndStart']);
		expect(invalidFields({ ...prefs, dndEnd: '07:00:00' })).toEqual(['dndEnd']);
		const invalid = { ...prefs, dndStart: '24:00', dndEnd: '12:60' };
		expect(invalidFields(invalid)).toEqual(['dndStart', 'dndEnd']);
		expect(loaded(invalid).status).toBe('read-failed');
		const edited = edit(loaded(prefs), invalid);
		expect(submit(edited)).toBe(edited);
	});

	it('uses entry defaults only for a successful empty read and scopes undo to one discard', () => {
		const read = openForm('box-a', 'notifications');
		const first = finishRead(read, read, 'absent');
		expect(first.baseline).toMatchObject({ sound: 'default', dndDays: 127, mail: 'all', push: true });
		const edited = edit(first, prefs);
		const canceled = discard(edited, edited);
		expect(canceled.draft).toEqual(first.baseline);
		expect(dirty(canceled)).toBe(false);
		const restored = undoDiscard(canceled, canceled);
		expect(restored.draft).toEqual(prefs);
		expect(undoDiscard(restored, canceled)).toBe(restored);
		const changed = changeReceipt(canceled, 'never');
		expect(undoDiscard(changed, canceled)).toBe(changed);
		const request = submit(restored);
		const saved = finishSave(request, request, 'saved');
		expect(saved.status).toBe('saved');
		expect(dirty(saved)).toBe(false);
		const newer = changeReceipt(saved, 'always');
		expect(discard(newer, newer).draft).toEqual(prefs);
	});

	it('does not write defaults through privacy and lets the list retry without losing edits', () => {
		const read = openForm('box-a', 'notifications');
		const failed = finishRead(read, read, 'failed');
		expect(submit(changeReceipt(failed, 'never'))).toBe(failed);
		expect(pushSummary(failed, 'granted', true)).toMatchObject({ account: null, canReceive: false });
		const edited = changeReceipt(loaded(prefs), 'never');
		const list = loadTrusted(edited.mailboxId);
		expect(finishTrusted(list, list, 'failed')).toMatchObject({ status: 'failed', focusAfterRetry: 'retry' });
		expect(finishTrusted(list, list, new Array<string>(1)))
			.toMatchObject({ status: 'failed', focusAfterRetry: 'retry', senders: [] });
		const retry = loadTrusted(edited.mailboxId);
		expect(finishTrusted(retry, list, ['stale@example.test'])).toBe(retry);
		expect(finishTrusted(retry, retry, ['sender@example.test']))
			.toMatchObject({ status: 'ready', focusAfterRetry: 'list' });
		expect(submit(edited).pending?.submitted).toEqual({ ...prefs, receipts: 'never' });
	});

	it('distinguishes account and event preferences from device delivery', () => {
		const form = loaded(prefs);
		expect(pushSummary(form, 'denied', true)).toMatchObject({
			account: true, permission: 'denied', mail: 'important', calendar: false, tasks: true, canReceive: false
		});
		expect(pushSummary(form, 'granted', false).canReceive).toBe(false);
		const unsaved = edit(form, { ...prefs, push: false });
		expect(pushSummary(unsaved, 'granted', true).canReceive).toBe(true);
		const request = submit(unsaved);
		expect(pushSummary(finishSave(request, request, 'saved'), 'granted', true).canReceive).toBe(false);
	});

	it('keeps the latest offline choice distinct from confirmed values through caps, failures and retries', () => {
		const initial = loaded({ kind: 'offline', window: '7d' });
		const first = submit(edit(initial, { kind: 'offline', window: '90d' }));
		const latest = edit(edit(first, { kind: 'offline', window: '180d' }), { kind: 'offline', window: '365d' });
		expect(submit(latest)).toBe(latest);
		expect(finishSave(latest, first, 'saved').status).toBe('save-failed');
		const capped = finishSave(latest, first, '30d');
		expect(capped).toMatchObject({ baseline: { window: '30d' }, draft: { window: '365d' } });
		const second = submit(capped);
		expect(finishSave(second, first, '90d')).toBe(second);
		const failed = finishSave(second, second, 'failed');
		expect(failed).toMatchObject({ baseline: { window: '30d' }, draft: { window: '365d' } });
		const retry = submit(failed);
		const done = finishSave(retry, retry, '180d');
		expect(done).toMatchObject({ status: 'saved', baseline: { window: '180d' }, draft: { window: '180d' } });
		for (const reason of ['device', 'organization', 'unavailable'] as const) {
			const read = openForm('box-a', 'offline', reason);
			const blocked = finishRead(read, read, { kind: 'offline', window: '7d' });
			expect(blocked.restriction).toBe(reason);
			expect(submit(edit(blocked, { kind: 'offline', window: 'all' }))).toBe(blocked);
		}
	});

	it('checks full localized weekday names, keyboard state, focus and contrast in both themes', () => {
		const weekdays = ['Montag', 'Dienstag', 'Mittwoch', 'Donnerstag', 'Freitag', 'Samstag', 'Sonntag']
			.map((name, i) => ({ name, pressed: i === 1 || i === 6, keyboard: true }));
		const view: AccessObservation = {
			focusVisible: true, forcedColorsOutline: true, focusRestored: true, statusAnnounced: true,
			fullIdentityAt320: true, appearanceAndDensityTitle: true, lightContrast: 4.5, darkContrast: 7,
			groupLabel: 'Wochentage', weekdays, soundLocale: 'de', mailLocale: 'de'
		};
		expect(accessFindings(view, 'de', prefs.dndDays)).toEqual([]);
		const sunday = weekdays.map(day => ({ ...day, pressed: day.name === 'Sonntag' }));
		expect(accessFindings({ ...view, weekdays: sunday }, 'de', 1)).toEqual([]);
		expect(accessFindings({ ...view, weekdays: sunday }, 'de', 2)).toEqual(['weekdays']);
		const incomplete = weekdays.slice(0, 6);
		incomplete.length = 7;
		expect(accessFindings({ ...view, weekdays: incomplete }, 'de', prefs.dndDays)).toEqual(['weekdays']);
		expect(accessFindings(view, 'zh', prefs.dndDays)).toEqual(['weekdays', 'option-language']);
		expect(accessFindings(view, 'de', 127)).toEqual(['weekdays']);
		expect(accessFindings({ ...view, weekdays: weekdays.map(day => ({ ...day, keyboard: false })) }, 'de', 5))
			.toEqual(['weekdays']);
		expect(accessFindings({
			...view, focusVisible: false, statusAnnounced: false, fullIdentityAt320: false,
			appearanceAndDensityTitle: false, darkContrast: 4.49, groupLabel: ''
		}, 'de', 5)).toEqual(['focus-visible', 'status', 'identity', 'appearance', 'contrast', 'weekdays']);
		expect(accessFindings({ ...view, forcedColorsOutline: false, lightContrast: NaN }, 'de', 5))
			.toEqual(['focus-visible', 'contrast']);
	});
});
