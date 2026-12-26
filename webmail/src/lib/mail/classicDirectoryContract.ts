import type { DelegatePermission, SharingLevel } from '$lib/api/sharing';
import { isEmail } from '$lib/validation';

// Synthetic projections only. Compare the captured login with the current
// snapshot on every use. Rotate the revision on revocation, including regrant.
export interface ClassicScope {
	readonly orgId: string;
	readonly actorId: string;
	readonly loginId: string;
	readonly revision: number;
}

export type ClassicOperation = Extract<DelegatePermission,
	'read' | 'send_as' | 'send_on_behalf' | 'manage_calendar'>;

export interface ClassicTarget {
	readonly scope: ClassicScope;
	readonly mailboxId: string;
}

export interface ClassicGrant extends ClassicTarget {
	readonly active: boolean;
	readonly permissions: readonly ClassicOperation[];
	readonly calendar: SharingLevel;
}

interface GalMatch {
	readonly mailboxId: string;
	readonly displayName: string;
	readonly email: string;
	readonly kind: 'person' | 'shared' | 'resource';
}

export interface ClassicDirectory {
	readonly scope: ClassicScope;
	readonly active: boolean;
	readonly actorEmail: string;
	readonly entries: readonly (GalMatch & {
		readonly orgId: string;
		readonly visible: boolean;
	})[];
	readonly grants: readonly ClassicGrant[];
}

type Refusal = Readonly<{ ok: false; reason: 'stale-session' | 'unavailable' | 'denied' | 'unknown' }>;

function refuse(reason: Refusal['reason']): Refusal {
	return Object.freeze({ ok: false, reason });
}

// Keep the declared readonly element types through runtime shape checks.
const isList: (value: unknown) => boolean = Array.isArray;

function clean(value: string): boolean {
	if (typeof value !== 'string' || !value || value.trim() !== value) return false;
	for (const character of value) {
		const code = character.charCodeAt(0);
		if (code < 32 || code === 127) return false;
	}
	return true;
}

const validateEmail = isEmail();
function address(value: string): boolean {
	return clean(value) && !/[<>,;:"]/.test(value) && validateEmail(value) === null;
}

function matches(current: ClassicScope, captured: ClassicScope): boolean {
	return !!current && !!captured && clean(current.orgId) && clean(current.actorId) &&
		clean(current.loginId) && Number.isSafeInteger(current.revision) && current.revision >= 0 &&
		current.orgId === captured.orgId && current.actorId === captured.actorId &&
		current.loginId === captured.loginId && current.revision === captured.revision;
}

function visibleEntries(current: ClassicDirectory, captured: ClassicScope) {
	if (current?.active !== true || !matches(current.scope, captured)) return refuse('stale-session');
	if (!isList(current.entries)) return refuse('unavailable');
	const entries = new Map<string, GalMatch>();
	for (const row of current.entries) {
		if (row?.orgId !== captured.orgId || row.visible !== true) continue;
		const { mailboxId, displayName, email, kind } = row;
		if (!clean(mailboxId) || !clean(displayName) || !address(email) || entries.has(mailboxId) ||
			(kind !== 'person' && kind !== 'shared' && kind !== 'resource')) return refuse('unavailable');
		entries.set(mailboxId, Object.freeze({ mailboxId, displayName, email, kind }));
	}
	return { ok: true as const, entries };
}

// A name is a search term only. Preserve every match for explicit selection.
export function searchClassicGal(current: ClassicDirectory, captured: ClassicScope, query: string) {
	const visible = visibleEntries(current, captured);
	if (!visible.ok) return visible;
	if (!clean(query)) return refuse('unavailable');
	const term = query.toLowerCase();
	const matches = [...visible.entries.values()].filter(row =>
		row.displayName.toLowerCase().includes(term) || row.email.toLowerCase().includes(term));
	return Object.freeze({ ok: true, matches: Object.freeze(matches) });
}

const operations: readonly ClassicOperation[] = ['read', 'send_as', 'send_on_behalf', 'manage_calendar'];

function selection(current: ClassicDirectory, target: ClassicTarget) {
	const visible = visibleEntries(current, target?.scope);
	if (!visible.ok) return visible;
	const entry = visible.entries.get(target.mailboxId);
	if (!entry) return refuse('unavailable');
	if (!isList(current.grants)) return refuse('denied');
	const grants = current.grants.filter(g => g?.mailboxId === entry.mailboxId);
	const grant = grants[0];
	if (grants.length !== 1 || grant?.active !== true || !matches(current.scope, grant.scope) ||
		!isList(grant.permissions) || !grant.permissions.every(p => operations.includes(p)) ||
		!['none', 'freebusy', 'read'].includes(grant.calendar)) return refuse('denied');
	return { ok: true as const, entry, grant };
}

export function classicDelegateAccess(
	current: ClassicDirectory, target: ClassicTarget, operation: ClassicOperation
) {
	const selected = selection(current, target);
	if (!selected.ok) return selected;
	const { entry, grant } = selected;
	if (!operations.includes(operation) || !grant.permissions.includes(operation)) return refuse('denied');
	const { mailboxId, email } = entry;
	if (operation === 'manage_calendar') return Object.freeze({ ok: true, operation, mailboxId });
	if (entry.kind === 'resource') return refuse('denied');
	if (operation === 'read') return Object.freeze({ ok: true, operation, mailboxId });

	// Expected recipient view only. A null Sender means no distinct delegate.
	if (operation === 'send_on_behalf' && (!address(current.actorEmail) ||
		current.actorEmail.toLowerCase() === email.toLowerCase())) {
		return refuse('denied');
	}
	const sender = operation === 'send_on_behalf' ? current.actorEmail : null;
	return Object.freeze({ ok: true, operation, mailboxId, from: email, sender });
}

interface Interval {
	readonly start: string;
	readonly end: string;
}

interface EventSlot extends Interval {
	readonly status: 'busy' | 'tentative' | 'free';
	readonly privacy: 'public' | 'private' | 'secret';
	readonly subject: string;
}

export interface ClassicCalendarWindow extends ClassicTarget, Interval {
	readonly complete: boolean;
	// One expanded original per instance, including moves into the window.
	// An exception fully replaces the original, including privacy.
	readonly occurrences: readonly (EventSlot & {
		readonly occurrenceId: string;
		readonly exception?: EventSlot | 'cancelled';
	})[];
}

// Fixed-width UTC seconds make lexical ordering and half-open clipping exact.
function instant(value: string): boolean {
	if (typeof value !== 'string' || !/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$/.test(value)) return false;
	const ms = Date.parse(value);
	return Number.isFinite(ms) && new Date(ms).toISOString() === value.slice(0, -1) + '.000Z';
}

function validInterval(span: Interval): boolean {
	return !!span && instant(span.start) && instant(span.end) && span.start < span.end;
}

// Match the per-person limits of the verified availability projection.
const MAX_OCCURRENCES = 4096;
const MAX_BUSY_SPANS = 256;

function mergeBusy(spans: readonly Interval[]) {
	const busy: Interval[] = [];
	for (const { start, end } of spans) {
		const last = busy[busy.length - 1];
		if (!last || last.end < start) busy.push(Object.freeze({ start, end }));
		else if (last.end < end) busy[busy.length - 1] = Object.freeze({ start: last.start, end });
	}
	return Object.freeze(busy);
}

export function classicCalendarView(
	current: ClassicDirectory, target: ClassicTarget & Interval,
	view: 'freebusy' | 'details', window: ClassicCalendarWindow
) {
	const selected = selection(current, target);
	if (!selected.ok) return selected;
	const { calendar } = selected.grant;
	const allowed = view === 'freebusy' ? calendar !== 'none' : view === 'details' && calendar === 'read';
	if (!allowed) return refuse('denied');
	if (window?.complete !== true || !matches(current.scope, window.scope) ||
		window.mailboxId !== target.mailboxId || !validInterval(window) ||
		window.start !== target.start || window.end !== target.end ||
		!isList(window.occurrences) || window.occurrences.length > MAX_OCCURRENCES) return refuse('unknown');

	const seen = new Set<string>();
	const spans: (Interval & { readonly subject?: string })[] = [];
	for (const original of window.occurrences) {
		if (!validInterval(original) || !clean(original.occurrenceId) || seen.has(original.occurrenceId)) {
			return refuse('unknown');
		}
		seen.add(original.occurrenceId);
		if (original.exception === 'cancelled') continue;
		const slot = original.exception === undefined ? original : original.exception;
		if (!validInterval(slot) || !['busy', 'tentative', 'free'].includes(slot.status) ||
			!['public', 'private', 'secret'].includes(slot.privacy)) return refuse('unknown');
		if (slot.end <= window.start || slot.start >= window.end) continue;
		if (view === 'freebusy' && slot.status === 'free') continue;
		const start = slot.start < window.start ? window.start : slot.start;
		const end = slot.end > window.end ? window.end : slot.end;
		if (view === 'details' && slot.privacy === 'public') {
			if (typeof slot.subject !== 'string') return refuse('unknown');
			spans.push(Object.freeze({ start, end, subject: slot.subject }));
		} else {
			spans.push(Object.freeze({ start, end }));
		}
	}
	spans.sort((a, b) => a.start < b.start ? -1 : a.start > b.start ? 1 : 0);
	if (view === 'details') return Object.freeze({ ok: true, view, events: Object.freeze(spans) });
	const busy = mergeBusy(spans);
	if (busy.length > MAX_BUSY_SPANS) return refuse('unknown');
	return Object.freeze({ ok: true, view, busy });
}
