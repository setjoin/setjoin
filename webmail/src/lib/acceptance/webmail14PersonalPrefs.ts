/** W14 (#904). Synthetic Stage-0 observations and transitions only. */
import { SvelteSet } from 'svelte/reactivity';
import type { OfflineWindow } from '../offline/window';
import { hasMissingEntry } from './evidenceBounds';

export const webmail14Enabled = false;

export type Delegate = Readonly<{ id: string; name: string; email: string }>;
export type Delegation = Readonly<{
	kind: 'delegation';
	enabled: boolean;
	delegate: Delegate | null;
	start: string;
	end: string;
}>;
export type AutoReply = Readonly<{
	kind: 'reply';
	enabled: boolean;
	duration: 'range' | 'indefinite' | null;
	start: string;
	end: string;
	subject: string;
	internal: string;
	external: string;
	audience: 'all' | 'contacts' | 'none';
}>;
export type Notifications = Readonly<{
	kind: 'notifications';
	push: boolean;
	sound: 'default' | 'chime' | 'ping' | 'silent';
	stopWhenOnline: boolean;
	dndStart: string;
	dndEnd: string;
	dndDays: number;
	mail: 'all' | 'important' | 'off';
	calendar: boolean;
	tasks: boolean;
	receipts: 'ask' | 'always' | 'never';
}>;
type Preference = Delegation | AutoReply | Notifications
	| Readonly<{ kind: 'offline'; window: OfflineWindow }>;
type Restriction = 'device' | 'organization' | 'unavailable';
type Lookup = Readonly<{
	query: string;
	status: 'loading' | 'failed' | 'empty' | 'found';
	rows: readonly Delegate[];
}>;

export interface PreferenceForm {
	readonly mailboxId: string;
	readonly kind: Preference['kind'];
	readonly restriction: Restriction | null;
	readonly status: 'loading' | 'read-failed' | 'ready' | 'saving' | 'save-failed' | 'saved';
	readonly baseline: Preference | null;
	readonly draft: Preference | null;
	readonly pending: Readonly<{ source: Preference; submitted: Preference }> | null;
	readonly discarded: Preference | null;
	readonly directory: Lookup | null;
}

// A new visit always gets a new read token, including A → B → A and retries.
// Mailbox identity scopes observations only. It never goes in a write body.
export function openForm(
	mailboxId: string, kind: Preference['kind'], restriction: Restriction | null = null
): PreferenceForm {
	return Object.freeze({
		mailboxId, kind, restriction: mailboxId.trim() ? restriction : 'unavailable',
		status: 'loading', baseline: null, draft: null, pending: null, discarded: null, directory: null
	});
}

function snapshot(value: Preference): Preference {
	if (value.kind === 'delegation' && value.delegate) {
		return Object.freeze({ ...value, delegate: Object.freeze({ ...value.delegate }) });
	}
	return Object.freeze({ ...value });
}

function calendarDay(value: string): boolean {
	if (!/^\d{4}-\d{2}-\d{2}$/.test(value) || value.startsWith('0000')) return false;
	const day = new Date(value + 'T00:00:00Z');
	return Number.isFinite(day.getTime()) && day.toISOString().slice(0, 10) === value;
}

function localMinute(value: string): boolean {
	return /^\d{4}-\d{2}-\d{2}T(?:[01]\d|2[0-3]):[0-5]\d$/.test(value)
		&& calendarDay(value.slice(0, 10));
}

function validDelegate(row: Delegate): boolean {
	return typeof row.id === 'string' && /^[1-9]\d*$/.test(row.id) && Number.isSafeInteger(Number(row.id))
		&& typeof row.name === 'string' && !!row.name.trim() && typeof row.email === 'string' && !!row.email.trim();
}

type Field = 'delegate' | 'duration' | 'start' | 'end' | 'dndDays' | 'dndStart' | 'dndEnd';

/** Ordered for field descriptions and focus on the first invalid control. */
export function invalidFields(value: Preference): readonly Field[] {
	const errors: Field[] = [];
	if (value.kind === 'notifications') {
		const time = /^(?:[01]\d|2[0-3]):[0-5]\d$/;
		if (!Number.isInteger(value.dndDays) || value.dndDays < 0 || value.dndDays > 127) errors.push('dndDays');
		if (value.dndStart !== '' && !time.test(value.dndStart)) errors.push('dndStart');
		if (value.dndEnd !== '' && !time.test(value.dndEnd)) errors.push('dndEnd');
	}
	if (value.kind === 'delegation' && value.enabled) {
		if (!value.delegate || !validDelegate(value.delegate)) errors.push('delegate');
		if (!localMinute(value.start)) errors.push('start');
		if (!localMinute(value.end) || (localMinute(value.start) && value.end <= value.start)) {
			errors.push('end');
		}
	}
	if (value.kind === 'reply') {
		if (value.enabled && value.duration !== 'range' && value.duration !== 'indefinite') errors.push('duration');
		if (value.duration === 'range') {
			if (!calendarDay(value.start)) errors.push('start');
			if (!calendarDay(value.end) || (calendarDay(value.start) && value.end < value.start)) {
				errors.push('end');
			}
		}
	}
	return Object.freeze(errors);
}

const firstUse: Notifications = Object.freeze({
	kind: 'notifications', push: true, sound: 'default', stopWhenOnline: false,
	dndStart: '', dndEnd: '', dndDays: 127, mail: 'all', calendar: true, tasks: true, receipts: 'ask'
});

// Inputs are decoded synthetic records. Only a confirmed empty account row admits defaults.
export function finishRead(
	form: PreferenceForm, request: PreferenceForm, result: Preference | 'absent' | 'failed'
): PreferenceForm {
	if (form !== request || form.status !== 'loading') return form;
	const value = result === 'absent' ? firstUse : result;
	if (!form.mailboxId.trim() || value === 'failed' || value.kind !== form.kind || invalidFields(value).length) {
		return Object.freeze({ ...form, status: 'read-failed' });
	}
	const baseline = snapshot(value);
	return Object.freeze({ ...form, status: 'ready', baseline, draft: baseline });
}

export function retryRead(form: PreferenceForm): PreferenceForm {
	return form.status === 'read-failed' ? openForm(form.mailboxId, form.kind, form.restriction) : form;
}

function sameDelegate(a: Delegate | null, b: Delegate | null): boolean {
	return a?.id === b?.id && a?.name === b?.name && a?.email === b?.email;
}

function sameFields<T extends object>(a: T, b: T): boolean {
	for (const key in a) {
		if (a[key] !== b[key]) return false;
	}
	return true;
}

export function dirty({ baseline, draft }: PreferenceForm): boolean {
	if (!baseline || !draft) return false;
	if (baseline.kind === 'delegation' && draft.kind === 'delegation') {
		return !sameDelegate(baseline.delegate, draft.delegate) || baseline.enabled !== draft.enabled
			|| baseline.start !== draft.start || baseline.end !== draft.end;
	}
	return !sameFields(baseline, draft);
}

export function edit(form: PreferenceForm, value: Preference): PreferenceForm {
	if (!form.draft || form.restriction || form.kind !== value.kind) return form;
	if (value.kind === 'delegation' && form.draft.kind === 'delegation' && value.delegate
		&& !sameDelegate(value.delegate, form.draft.delegate)
		&& !form.directory?.rows.includes(value.delegate)) return form;
	return Object.freeze({
		...form, draft: snapshot(value), status: form.pending ? 'saving' : 'ready', discarded: null
	});
}

export function changeReceipt(form: PreferenceForm, receipts: Notifications['receipts']): PreferenceForm {
	return form.draft?.kind === 'notifications' ? edit(form, { ...form.draft, receipts }) : form;
}

export function search(form: PreferenceForm, term: string): PreferenceForm {
	if (form.draft?.kind !== 'delegation' || form.restriction) return form;
	const query = term.trim();
	const directory: Lookup | null = query
		? Object.freeze({ query, status: 'loading', rows: Object.freeze([]) }) : null;
	return Object.freeze({ ...form, directory });
}

export function finishSearch(
	form: PreferenceForm, request: PreferenceForm, results: readonly Delegate[] | 'failed'
): PreferenceForm {
	const current = form.directory;
	if (!current || current !== request.directory || current.status !== 'loading') return form;
	const rows = results !== 'failed' && !hasMissingEntry(results) && results.every(validDelegate)
		&& new SvelteSet(results.map(row => row.id)).size === results.length
		? results.map(row => Object.freeze({ ...row })) : null;
	const directory: Lookup = Object.freeze({
		query: current.query, status: !rows ? 'failed' : rows.length ? 'found' : 'empty',
		rows: Object.freeze(rows ?? [])
	});
	return Object.freeze({ ...form, directory });
}

/** The review and submission use the same period, even after switching duration. */
export function review(form: PreferenceForm): Preference | null {
	const { draft } = form;
	if (!draft || form.restriction || form.pending || invalidFields(draft).length) return null;
	if (draft.kind === 'reply') {
		const reply = draft.duration === 'indefinite' ? Object.freeze({ ...draft, start: '', end: '' }) : draft;
		if (reply.enabled === false) return Object.freeze({ ...reply, audience: 'none' as const, external: '' });
		if (reply.enabled !== true || typeof reply.internal !== 'string' || !reply.internal.trim()) return null;
		if (reply.audience === 'none') return Object.freeze({ ...reply, external: '' });
		if (reply.audience !== 'contacts' && reply.audience !== 'all') return null;
		const normalize = (message: string) => message.trim().replace(/\r\n?/g, '\n');
		if (typeof reply.external !== 'string' || !reply.external.trim()
			|| normalize(reply.external) === normalize(reply.internal)) return null;
		return reply;
	}
	if (draft.kind === 'delegation' && !draft.enabled) {
		return Object.freeze({ ...draft, delegate: null, start: '', end: '' });
	}
	return draft;
}

// Save is serialized. The draft may keep changing while the exact submitted version is pending.
export function submit(form: PreferenceForm): PreferenceForm {
	const submitted = review(form);
	if (!form.draft || !submitted || !dirty({ ...form, draft: submitted })) return form;
	return Object.freeze({
		...form, status: 'saving', pending: Object.freeze({ source: form.draft, submitted }), discarded: null
	});
}

export function finishSave(
	form: PreferenceForm, request: PreferenceForm, result: 'failed' | 'saved' | OfflineWindow
): PreferenceForm {
	if (!form.pending || request.pending !== form.pending) return form;
	const { submitted, source } = form.pending;
	// Offline windows require the actual server-confirmed value, including policy caps.
	let baseline: Preference;
	if (submitted.kind === 'offline' && result !== 'saved' && result !== 'failed') {
		baseline = Object.freeze({ ...submitted, window: result });
	} else if (submitted.kind !== 'offline' && result === 'saved') {
		baseline = submitted;
	} else {
		return Object.freeze({ ...form, pending: null, status: 'save-failed' });
	}
	const draft = form.draft === source ? baseline : form.draft;
	const next = { ...form, baseline, draft, pending: null };
	return Object.freeze({ ...next, status: dirty(next) ? 'ready' : 'saved' });
}

// Confirmation and one-step undo expire on edits, writes, or a different visit.
export function discard(form: PreferenceForm, reviewed: PreferenceForm): PreferenceForm {
	if (form !== reviewed || form.pending || !dirty(form)) return form;
	return Object.freeze({
		...form, draft: form.baseline, discarded: form.draft, directory: null, status: 'ready'
	});
}

export function undoDiscard(form: PreferenceForm, receipt: PreferenceForm): PreferenceForm {
	if (form !== receipt || !form.discarded) return form;
	return Object.freeze({ ...form, draft: form.discarded, discarded: null });
}

// The trusted-senders list owns its retry and focus independently of the receipt draft.
type TrustedList = Readonly<{
	mailboxId: string;
	status: 'loading' | 'failed' | 'ready';
	focusAfterRetry: 'list' | 'retry' | null;
	senders: readonly string[];
}>;

export function loadTrusted(mailboxId: string): TrustedList {
	return Object.freeze({ mailboxId, status: 'loading', focusAfterRetry: null, senders: Object.freeze([]) });
}

export function finishTrusted(
	list: TrustedList, request: TrustedList, result: readonly string[] | 'failed'
): TrustedList {
	if (list !== request || list.status !== 'loading') return list;
	if (!list.mailboxId.trim() || result === 'failed' || hasMissingEntry(result)) {
		return Object.freeze({ ...list, status: 'failed', focusAfterRetry: 'retry' });
	}
	return Object.freeze({ ...list, status: 'ready', focusAfterRetry: 'list', senders: Object.freeze([...result]) });
}

type Permission = 'not-asked' | 'denied' | 'unsupported' | 'granted';

/** Both entry points report the confirmed account policy independently of this browser. */
export function pushSummary(form: PreferenceForm, permission: Permission, subscribed: boolean) {
	const prefs = form.baseline?.kind === 'notifications' ? form.baseline : null;
	return Object.freeze({
		account: prefs?.push ?? null, permission, subscribed,
		mail: prefs?.mail ?? null, calendar: prefs?.calendar ?? null, tasks: prefs?.tasks ?? null,
		canReceive: prefs?.push === true && permission === 'granted' && subscribed
	});
}

type Locale = 'en' | 'zh' | 'de';
const regions = Object.freeze({ en: 'en-US', zh: 'zh-CN', de: 'de-DE' });

export interface HomeObservation {
	readonly active: Locale;
	readonly selected: Locale;
	readonly descriptionRegion: string;
	readonly dateRegion: string;
	readonly numberRegion: string;
	readonly switching?: Readonly<{
		previous: Locale;
		target: Locale;
		displayedTarget: Locale | null;
		reportedFallback: Locale | null;
		status: 'loading' | 'failed' | 'complete';
		pagePreserved: boolean;
		retryInPlace: boolean;
	}>;
	readonly today: string;
	readonly morning: 7 | 8 | 9;
	readonly quick: string;
	readonly preset: string;
	readonly scheduled: string;
	readonly shortcuts: boolean;
	readonly persistedShortcuts: boolean;
	readonly archiveCountForOneKey: number;
}

/** Compare local civil times, without assuming that tomorrow is 24 elapsed hours away. */
export function homeFindings(view: HomeObservation): readonly string[] {
	const issues: string[] = [];
	const region = regions[view.active];
	if (view.selected !== view.active || view.descriptionRegion !== region
		|| view.dateRegion !== region || view.numberRegion !== region) issues.push('locale');
	const change = view.switching;
	if (change) {
		const expected = change.status === 'complete' ? change.target : change.previous;
		if (view.active !== expected || !change.pagePreserved
			|| (change.status === 'loading' && change.displayedTarget !== change.target)
			|| (change.status === 'failed' && (!change.retryInPlace || change.reportedFallback !== expected))) {
			issues.push('language-switch');
		}
	}
	if (!calendarDay(view.today)) {
		issues.push('snooze');
	} else {
		const tomorrow = new Date(view.today + 'T00:00:00Z');
		tomorrow.setUTCDate(tomorrow.getUTCDate() + 1);
		const expected = tomorrow.toISOString().slice(0, 10) + 'T0' + view.morning + ':00';
		if (view.quick !== expected || view.preset !== expected || view.scheduled !== expected) {
			issues.push('snooze');
		}
	}
	if (view.persistedShortcuts !== view.shortcuts
		|| view.archiveCountForOneKey !== Number(view.shortcuts)) issues.push('shortcuts');
	return Object.freeze(issues);
}

const groups = Object.freeze({
	signatures: 'compose', 'automatic-replies': 'receive', notifications: 'receive',
	'approval-delegation': 'sharing', booking: 'sharing', storage: 'capacity',
	migration: 'account', about: 'account', appearance: 'display'
});
type Entry = keyof typeof groups;
type Help = 'password' | 'app-passwords' | 'webhooks';
type HelpAccess = 'managed' | Readonly<{ allowed: boolean; destinationAction: Help | null }>;

/** A route alone does not prove that a member can perform the advertised action. */
export function settingsNavigation(
	available: readonly Entry[], mail: boolean, help: Readonly<Record<Help, HelpAccess>>
) {
	const home = Object.freeze(available.map(entry => Object.freeze({
		group: groups[entry], path: '/settings/' + entry, back: '/settings'
	})));
	const commands = Object.freeze(home.filter(item =>
		['/settings/migration', '/settings/notifications', '/settings/about'].includes(item.path)));
	function guidance(action: Help) {
		const access = help[action];
		if (access === 'managed') return 'contact-organization';
		return access.allowed === true && access.destinationAction === action ? 'manage' : 'hidden';
	}
	return Object.freeze({
		home, commands, replay: mail ? '/inbox' : '/apps',
		password: guidance('password'), appPasswords: guidance('app-passwords'), webhooks: guidance('webhooks')
	});
}

export interface AccessObservation {
	readonly focusVisible: boolean;
	readonly forcedColorsOutline: boolean;
	readonly focusRestored: boolean;
	readonly statusAnnounced: boolean;
	readonly fullIdentityAt320: boolean;
	readonly appearanceAndDensityTitle: boolean;
	readonly lightContrast: number;
	readonly darkContrast: number;
	readonly groupLabel: string;
	readonly weekdays: readonly Readonly<{ name: string; pressed: boolean; keyboard: boolean }>[];
	readonly soundLocale: Locale;
	readonly mailLocale: Locale;
}

export function accessFindings(
	view: AccessObservation, active: Locale, dndDays: number
): readonly string[] {
	const issues: string[] = [];
	if (!view.focusVisible || !view.forcedColorsOutline || !view.focusRestored) issues.push('focus-visible');
	if (!view.statusAnnounced) issues.push('status');
	if (!view.fullIdentityAt320) issues.push('identity');
	if (!view.appearanceAndDensityTitle) issues.push('appearance');
	if (![view.lightContrast, view.darkContrast].every(ratio =>
		Number.isFinite(ratio) && ratio >= 4.5 && ratio <= 21)) issues.push('contrast');
	const full = new Intl.DateTimeFormat(regions[active], { weekday: 'long', timeZone: 'UTC' });
	// January 1, 2024 was a Monday. PostgreSQL DOW starts at Sunday.
	if (!view.groupLabel.trim() || view.weekdays.length !== 7
		|| !Number.isInteger(dndDays) || dndDays < 0 || dndDays > 127
		|| [...view.weekdays].some((day, index) => day?.keyboard !== true
			|| day.name !== full.format(Date.UTC(2024, 0, index + 1))
			|| day.pressed !== Boolean(dndDays & (1 << ((index + 1) % 7))))) issues.push('weekdays');
	if (view.soundLocale !== active || view.mailLocale !== active) issues.push('option-language');
	return Object.freeze(issues);
}
