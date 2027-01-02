/** W12 (#902). Pure Stage-0 transitions over synthetic snapshots and normalized receipts. */
import { SvelteSet } from 'svelte/reactivity';
import { LOCATION_ROLES, type LocationRole } from '../stores/tagHelpers';
import { canIncrement, hasGrant, hasMissingEntry } from './evidenceBounds';

export const webmail12 = Object.freeze({
	enabled: false,
	discovery: '/.well-known/jmap',
	tourReplay: '/settings/appearance',
	widths: Object.freeze([320, 360, 390, 768, 1279, 1280]),
});

// T19. A window ID is unique for the lifetime of an editor, including new drafts.
type Editor = Readonly<{
	accountId: string;
	windowId: string;
	draftId: string | null;
	subject: string;
	body: string;
}>;

export type Draft = Editor & Readonly<{
	revision: number;
	attempt: number;
	save: 'clean' | 'dirty' | 'pending' | 'failed';
	view: 'open' | 'minimized' | 'confirm-exit' | 'closed' | 'discarded';
}>;

export function openDraft(editor: Editor): Draft {
	return Object.freeze({ ...editor, revision: 0, attempt: 0, save: 'clean', view: 'open' });
}

type DraftEvent =
	| 'escape' | 'close' | 'minimize' | 'restore' | 'discard' | 'save' | 'retry'
	| Readonly<{ kind: 'edit'; field: 'subject' | 'body'; value: string }>
	| Readonly<{
		kind: 'receipt';
		accountId: string;
		windowId: string;
		revision: number;
		attempt: number;
		savedId: string | null;
	}>;

export function updateDraft(draft: Draft, event: DraftEvent): Draft {
	const next = (patch: Partial<Draft>) => Object.freeze({ ...draft, ...patch });
	if (draft.view === 'discarded' || draft.view === 'closed') return next({});
	switch (event) {
		case 'escape':
		case 'close':
			return next({ view: draft.save === 'clean' ? 'closed' : 'confirm-exit' });
		case 'discard':
			return draft.view === 'confirm-exit'
				? next({ view: 'discarded', subject: '', body: '' }) : next({});
		case 'minimize':
			return next({ view: 'minimized' });
		case 'restore':
			return next({ view: 'open' });
		case 'save':
		case 'retry':
			return canIncrement(draft.attempt) && draft.save === (event === 'save' ? 'dirty' : 'failed')
				? next({ save: 'pending', attempt: draft.attempt + 1 }) : next({});
	}
	if (event.kind === 'edit') {
		if ((event.field !== 'subject' && event.field !== 'body') || typeof event.value !== 'string') return next({});
		if (draft.view !== 'open' || draft[event.field] === event.value || !canIncrement(draft.revision)) return next({});
		return next({ [event.field]: event.value, revision: draft.revision + 1, save: 'dirty' });
	}
	if (event.kind !== 'receipt' || draft.save !== 'pending' || event.accountId !== draft.accountId ||
		event.windowId !== draft.windowId || event.revision !== draft.revision ||
		event.attempt !== draft.attempt) return next({});
	if (typeof event.savedId !== 'string' || !event.savedId.trim()) return next({ save: 'failed' });
	return next({
		save: 'clean', draftId: event.savedId,
		view: draft.view === 'confirm-exit' ? 'closed' : draft.view,
	});
}

// T20. Each dialog captures a personal mailbox and raw query once.
export type SearchDialog = Readonly<{
	accountId: string;
	dialogId: string;
	name: string;
	query: string;
	attempt: number;
	status: 'editing' | 'saving' | 'failed' | 'cancelled' | 'saved';
	savedId: string | null;
}>;

type SearchReceipt = Readonly<{
	accountId: string;
	dialogId: string;
	attempt: number;
	created: Readonly<{ id: string; name: string; query: string }> | null;
}>;

export function updateSearch(
	dialog: SearchDialog,
	event: 'save' | 'enter' | 'retry' | 'cancel' | 'escape' | SearchReceipt,
): SearchDialog {
	const next = (patch: Partial<SearchDialog>) => Object.freeze({ ...dialog, ...patch });
	if (dialog.status === 'saved' || dialog.status === 'cancelled') return next({});
	if (typeof event === 'string') {
		if (event === 'cancel' || event === 'escape') return next({ status: 'cancelled' });
		if (event !== 'save' && event !== 'enter' && event !== 'retry') return next({});
		if (dialog.status !== (event === 'retry' ? 'failed' : 'editing') ||
			!dialog.name.trim() || !dialog.query.trim() || !canIncrement(dialog.attempt)) return next({});
		return next({ status: 'saving', attempt: dialog.attempt + 1 });
	}
	if (dialog.status !== 'saving' || event.accountId !== dialog.accountId ||
		event.dialogId !== dialog.dialogId || event.attempt !== dialog.attempt) return next({});
	const row = event.created;
	return typeof row?.id === 'string' && row.id.trim() && row.name === dialog.name && row.query === dialog.query
		? next({ status: 'saved', savedId: row.id }) : next({ status: 'failed' });
}

type Destination =
	| Readonly<{ kind: 'folder' | 'label'; id: string }>
	| Readonly<{ kind: 'saved'; search: SearchDialog }>
	| Readonly<{ kind: 'shared'; accountId: string }>;

export function selectMailView(
	width: number, personalId: string, allowedShared: readonly string[], destination: Destination,
) {
	const navigation = width < 1280 ? 'drawer' : 'sidebar';
	const list = (accountId: string, scope: string, current: string, query = '') =>
		Object.freeze({ navigation, pane: 'list', kind: destination.kind, accountId, scope, current, query });
	switch (destination.kind) {
		case 'shared':
			return hasGrant(allowedShared, destination.accountId)
				? list(destination.accountId, 'inbox', destination.accountId) : null;
		case 'saved': {
			const search = destination.search;
			return search.status === 'saved' && search.savedId && search.accountId === personalId
				? list(personalId, 'all', search.name, search.query) : null;
		}
		case 'folder':
		case 'label':
			return list(personalId, destination.id, destination.id);
	}
}

export function emptyMailView(scope: string, appliedQuery: string, sharedFilter: string) {
	const reason = appliedQuery.trim() ? 'no-match' : sharedFilter ? 'shared-filter'
		: scope === 'inbox' || scope === 'drafts' ? scope : 'empty';
	return Object.freeze({ reason, clearTo: appliedQuery.trim() || sharedFilter ? scope : null });
}

type Rect = Readonly<{ x: number; y: number; width: number; height: number }>;

function nonNegative(value: number): boolean {
	return Number.isFinite(value) && value >= 0;
}

function validRect({ x, y, width, height }: Rect): boolean {
	return nonNegative(x) && nonNegative(y) &&
		Number.isFinite(width) && width > 0 && Number.isFinite(height) && height > 0 &&
		Number.isFinite(x + width) && Number.isFinite(y + height);
}

function separate(a: Rect, b: Rect): boolean {
	return a.x + a.width <= b.x || b.x + b.width <= a.x ||
		a.y + a.height <= b.y || b.y + b.height <= a.y;
}

/** Synthetic CSS-pixel measurements for Skip and the visible quick filters. */
export function usableTouchTargets(width: number, skip: Rect, filters: readonly Rect[]): boolean {
	if (!nonNegative(width) || filters.length === 0 || hasMissingEntry(filters)) return false;
	const targets = [skip, ...filters];
	return targets.every((a, i) =>
		validRect(a) && a.width >= 44 && a.height >= 44 && a.x + a.width <= width &&
		targets.slice(i + 1).every(b => separate(a, b)));
}

type Control = Rect & Readonly<{ name: string }>;
type Guidance = Readonly<{
	compose: Control;
	sortField: Control;
	direction: Control;
	view: Control;
	arrowAttached: boolean;
	currentFilterVisible: boolean;
	searchLabel: string;
	copyableOperator: string;
	lightContrast: number;
	darkContrast: number;
	tourTarget: Rect;
	pointer: Readonly<{ x: number; y: number }>;
}>;

/** Re-evaluate with fresh target bounds after each resize. */
export function usableGuidance(sample: Guidance): boolean {
	const controls = [sample.compose, sample.sortField, sample.direction, sample.view];
	const { pointer, tourTarget: target } = sample;
	if (!validRect(target) || !nonNegative(pointer.x) || !nonNegative(pointer.y)) return false;
	return controls.every((control, i) => control.name.trim() && validRect(control) &&
		controls.slice(i + 1).every(other => separate(control, other))) &&
		sample.arrowAttached && sample.currentFilterVisible && !!sample.searchLabel.trim() &&
		!!sample.copyableOperator.trim() && [sample.lightContrast, sample.darkContrast].every(
			ratio => Number.isFinite(ratio) && ratio >= 4.5 && ratio <= 21) &&
		pointer.x >= target.x && pointer.x < target.x + target.width &&
		pointer.y >= target.y && pointer.y < target.y + target.height;
}

// T19/T73. Only the supplied synthetic mailbox snapshot can change.
type Role = LocationRole | 'scheduled' | 'snoozed' | 'templates' | null;
export type MailTag = Readonly<{ id: string; role: Role }>;
type Target = Readonly<{ accountId: string; messageId: string }>;
export type MailItem = Target & Readonly<{ tags: readonly MailTag[] }>;
type Write = 'move-to-trash' | 'archive';
export type MailReceipt = Target & Readonly<{
	action: Write;
	result: 'confirmed' | 'denied' | 'retained' | 'queued' | 'unconfirmed';
}>;

function location(tag: MailTag): boolean {
	return LOCATION_ROLES.some(role => role === tag.role);
}

export function validMailTags(tags: readonly MailTag[]): boolean {
	return [...tags].every(tag => !!tag?.id.trim()) && new SvelteSet(tags.map(tag => tag.id)).size === tags.length &&
		tags.filter(location).length <= 1 &&
		tags.filter(tag => tag.role === 'scheduled' || tag.role === 'snoozed').length <= 1;
}

function sameTarget(a: Target, b: Target): boolean {
	return a.accountId === b.accountId && a.messageId === b.messageId;
}

function snapshot(items: readonly MailItem[]) {
	return Object.freeze(items.map(item => item && Object.freeze({
		...item, tags: Object.freeze(item.tags.map(tag => Object.freeze({ ...tag }))),
	})));
}

type Outcome = 'confirmed' | 'denied' | 'retained' | 'queued' | 'unconfirmed'
	| 'hidden' | 'outside-inbox' | 'missing' | 'invalid' | 'focus' | 'in-flight' | 'session-failed';

function report(items: readonly MailItem[], outcome: Outcome, write: Write | null = null,
	focus: string | null = null) {
	return Object.freeze({ items: snapshot(items), outcome, write, focus });
}

function move(
	items: readonly MailItem[], target: Target, destination: MailTag | null,
	receipt: MailReceipt | null, fallback: string | null,
) {
	if (hasMissingEntry(items)) return report(items, 'invalid', null, fallback);
	const [item, duplicate] = items.filter(row => sameTarget(row, target));
	if (!item) return report(items, 'missing', null, fallback);
	if (!target.accountId.trim() || !target.messageId.trim() || duplicate || !validMailTags(item.tags)) {
		return report(items, 'invalid', null, fallback);
	}
	if (destination) {
		if (item.tags.some(tag => tag.role === 'trash')) return report(items, 'hidden');
		if (item.tags.some(tag => tag.id === destination.id)) return report(items, 'invalid');
	} else if (!item.tags.some(tag => tag.role === 'inbox')) {
		return report(items, 'outside-inbox');
	}
	const tags = item.tags.filter(tag => !location(tag));
	if (destination) tags.push(destination);
	if (!validMailTags(tags)) return report(items, 'invalid', null, fallback);
	const write = destination ? 'move-to-trash' : 'archive';
	const result = receipt && sameTarget(receipt, target) && receipt.action === write
		? receipt.result : 'unconfirmed';
	if (result !== 'confirmed') return report(items, result, write, fallback);
	return report(items.map(row => row === item ? { ...item, tags } : row), result, write);
}

/** Reading pane has no permanent purge capability. */
export function moveToTrash(
	items: readonly MailItem[], target: Target, writable: boolean,
	trashIds: readonly string[], receipt: MailReceipt | null,
) {
	if (writable !== true || !Array.isArray(trashIds) || trashIds.length !== 1) return report(items, 'hidden');
	const [id] = trashIds;
	if (typeof id !== 'string' || !id.trim()) return report(items, 'hidden');
	return move(items, target, { id, role: 'trash' }, receipt, null);
}

const MAIL = 'urn:ietf:params:jmap:mail';
export type Discovery = Readonly<{
	path: string;
	redirected: boolean;
	apiUrl?: string;
	primaryAccounts?: Readonly<Record<string, string>>;
	accounts?: Readonly<Record<string, Readonly<{
		isPersonal: boolean;
		isReadOnly: boolean;
		accountCapabilities?: Readonly<Record<string, Readonly<Record<string, unknown>>>>;
	}>>>;
}>;

type Click = Readonly<{ action: 'archive' | 'reply' | 'open'; messageId?: string; threadId?: string }>;

/** A null discovery represents a failed read. Receipts are already decoded by the fixture. */
export function notificationClick(
	items: readonly MailItem[], click: Click, inFlight: readonly string[],
	origin: string, discovery: Discovery | null, receipt: MailReceipt | null,
) {
	const id = click.messageId;
	const focusId = id?.trim() ?? '';
	const focus = click.action === 'archive' && focusId ? focusId : click.threadId ?? focusId;
	// In Unicode mode this range matches only unpaired surrogates, which cannot be URI encoded.
	if (/[\uD800-\uDFFF]/u.test(focus)) return report(items, 'invalid', null, '/inbox?t=');
	const link = `/inbox?t=${encodeURIComponent(focus)}`;
	if (click.action !== 'archive' || !id || !focusId) {
		return report(items, 'focus', null, link);
	}
	if (inFlight.includes(id)) return report(items, 'in-flight');
	if (hasMissingEntry(inFlight)) return report(items, 'invalid', null, link);
	const accountId = discovery?.primaryAccounts?.[MAIL];
	const account = typeof accountId === 'string' ? discovery?.accounts?.[accountId] : undefined;
	const mail = account?.accountCapabilities?.[MAIL];
	if (!discovery || discovery.path !== webmail12.discovery || discovery.redirected !== false ||
		(discovery.apiUrl !== '/jmap' && discovery.apiUrl !== origin + '/jmap') ||
		typeof accountId !== 'string' || !/^[1-9]\d{0,18}$/.test(accountId) ||
		(accountId.length === 19 && accountId > '9223372036854775807') ||
		!account || account.isPersonal !== true || account.isReadOnly !== false ||
		!mail || typeof mail !== 'object' || Array.isArray(mail)) return report(items, 'session-failed', null, link);
	return move(items, { accountId, messageId: id }, null, receipt, link);
}
