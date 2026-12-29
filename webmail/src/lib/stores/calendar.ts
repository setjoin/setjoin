import { registerAuthSessionTeardown, user } from '$lib/stores/auth';
import { mailLoginSignal } from '$lib/offline/mailLogin';
import { isPositiveBigIntId } from '$lib/jmap/calendarAvailability';
import { writable, derived, get } from 'svelte/store';
import { SvelteMap, SvelteSet } from 'svelte/reactivity';
import {
	calendarGet,
	calendarEventGet,
	calendarEventSet,
	calendarEventImport,
	calendarEventRsvp,
	calendarEventCounter,
	calendarEventQueryFreeSlots,
	identityGet,
	loadSession,
	calendarGetShared,
	calendarShareGet,
	calendarShareSet,
	calendarDelegateList,
	calendarEventSetOccurrence,
	calendarEventResourceList,
	calendarEventSendUpdate,
	calendarEventRsvpOnBehalf,
	calendarEventQueryAvailability,
	calendarDirectorySearch
} from '$lib/jmap/client';
import { calendarEvents } from '$lib/stores/calendarEvents.svelte';
import type {
	Calendar,
	CalendarEvent,
	FreeSlot,
	JmapMethodResponse,
	Identity,
	CalendarShare,
	CalendarResource,
	Delegation,
	CalendarShareLevel,
	ContactCard,
	AvailabilityQuery,
	AvailabilityResult
} from '$lib/types/jmap';

export type ViewMode = 'month' | 'week' | 'workweek' | 'day' | 'agenda';

export const calendars = writable<Calendar[]>([]);
// The events bag lives in CalendarEventsStore (stores/calendarEvents.svelte.ts) —
// a $state rune class consumed directly by CalendarApp and, via the
// CalendarActionHost seam, by CalendarActionStore.
export const selectedDate = writable<Date>(new Date());
export const selectedCalendarIds = writable<string[]>([]);
export const viewMode = writable<ViewMode>('month');
export const identities = writable<Identity[]>([]);

export const visibleCalendars = derived(
	[calendars, selectedCalendarIds],
	([$calendars, $selectedCalendarIds]) => $calendars.filter((c) => $selectedCalendarIds.includes(c.id))
);

export const visibleCalendarIds = derived(visibleCalendars, ($cals) => $cals.map((c) => c.id));

let calendarsLoadSeq = 0;
let resetRevision = 0;
let selectionKey: string | undefined;
// null means the default (every personal calendar). An empty set is explicit.
let personalSelection: ReadonlySet<string> | null = null;

function readSelection(key: string, list: Calendar[]): ReadonlySet<string> | null {
	try {
		const stored = localStorage.getItem(key);
		const raw = stored ?? localStorage.getItem('selected_calendar_ids');
		if (raw === null) return null;
		const ids: unknown = JSON.parse(raw);
		if (!Array.isArray(ids) || !ids.every((id) => typeof id === 'string' && id.trim())) return null;
		// Pre-existing preferences were global. Don't apply another mailbox's IDs.
		if (stored === null && ids.length && !list.some((calendar) => ids.includes(calendar.id))) return null;
		return new Set(ids);
	} catch {
		return null;
	}
}

let sharedRequestSeq = 0;
const sharedRequests = new SvelteMap<string, number>();
// Keep generations even after revocation so an older, previously unknown alias
// cannot restore permissions after the primary address has finished refreshing.
const permissionGeneration = new SvelteMap<string, number>();

export async function loadCalendars(): Promise<void> {
	const seq = ++calendarsLoadSeq;
	const session = await loadSession();
	if (seq !== calendarsLoadSeq) return;
	const list = await calendarGet();
	if (seq !== calendarsLoadSeq) return;
	const owners = get(sharedOwners);
	if (owners.length) {
		await Promise.allSettled(owners.map((owner) => refreshSharedOwner(owner, false)));
		if (seq !== calendarsLoadSeq) return;
	}
	const account = session.primaryAccounts?.['urn:ietf:params:jmap:mail'] ?? session.primaryAccounts?.[CALENDAR_CAPABILITY];
	const key = account ? 'selected_calendar_ids:' + account : undefined;
	if (selectionKey !== key) {
		selectionKey = key;
		personalSelection = key ? readSelection(key, list) : null;
	}
	// Keep owners opened while the refresh was pending. Only their own
	// selections carry over from the current visit.
	const selected = get(selectedCalendarIds);
	const merged = mergeCalendars(list, get(calendars).filter((c) => c.isShared && c.ownerEmail));
	calendars.set(merged);
	selectedCalendarIds.set(merged.filter((c) => c.isShared && c.ownerEmail
		? selected.includes(c.id)
		: personalSelection === null || personalSelection.has(c.id)).map((c) => c.id));
}

export function reset() {
	resetRevision++;
	calendarsLoadSeq += 1;
	selectionKey = undefined;
	personalSelection = null;
	sharedRequests.clear();
	permissionGeneration.clear();
	identitiesLoadSeq += 1;
	calendars.set([]);
	calendarEvents.reset();
	selectedDate.set(new Date());
	selectedCalendarIds.set([]);
	viewMode.set('month');
	identities.set([]);
}

let identitiesLoadSeq = 0;

registerAuthSessionTeardown(reset);

export async function loadIdentities(): Promise<void> {
	const seq = ++identitiesLoadSeq;
	await loadSession();
	if (seq !== identitiesLoadSeq) return;
	try {
		const idents = await identityGet();
		if (seq !== identitiesLoadSeq) return;
		identities.set(idents || []);
	} catch {
		if (seq === identitiesLoadSeq) {
			identities.set([]);
		}
	}
}

/** Throw when a CalendarEvent/set item-level failure comes back in an otherwise-200
 *  response. Without this the editor closed as if saved while the server had
 *  rejected the event (notCreated) — a silent data-loss path. */
function assertSetApplied(result: JmapMethodResponse, key: 'notCreated' | 'notUpdated' | 'notDestroyed'): JmapMethodResponse {
	const failures = result[key] as Record<string, { description?: string; type?: string }> | undefined;
	const first = failures && Object.values(failures)[0];
	if (first) throw new Error(first.description || first.type || 'The calendar rejected the change');
	return result;
}

async function withCalendarSession<T>(operation: () => Promise<T>): Promise<T> {
	const signal = mailLoginSignal();
	const revision = resetRevision;
	const current = () => revision === resetRevision && !signal.aborted;
	await loadSession({ signal, stillCurrent: current });
	assertStillCurrent(current, signal);
	const result = await operation();
	assertStillCurrent(current, signal);
	return result;
}

export async function createEvent(
	eventData: Partial<CalendarEvent>
): Promise<JmapMethodResponse> {
	const result = await withCalendarSession(() => calendarEventSet({ k1: eventData as CalendarEvent }, null, null));
	return assertSetApplied(result, 'notCreated');
}

export async function updateEvent(
	id: string,
	patch: Partial<CalendarEvent>
): Promise<JmapMethodResponse> {
	const result = await withCalendarSession(() => calendarEventSet(null, { [id]: patch }, null));
	return assertSetApplied(result, 'notUpdated');
}

export async function deleteEvent(id: string): Promise<JmapMethodResponse> {
	const result = await withCalendarSession(() => calendarEventSet(null, null, [id]));
	return assertSetApplied(result, 'notDestroyed');
}

// Import a .ics file into one owned calendar. Ownership + conflict handling live in
// the calendar_import_ics reducer; the client only ships the raw file text.
export async function importEvents(
	calendarId: string,
	ics: string,
	strategy: 'skip' | 'overwrite' | 'rename'
): Promise<{ imported: number; skipped: number }> {
	return withCalendarSession(() => calendarEventImport(calendarId, ics, strategy));
}

export async function rsvpEvent(id: string, status: string): Promise<JmapMethodResponse> {
	return withCalendarSession(() => calendarEventRsvp(id, status));
}

// Propose a new time to the organizer (iTIP COUNTER). start/end are ISO strings.
export async function proposeNewTime(
	id: string,
	start: string,
	end: string
): Promise<JmapMethodResponse> {
	return withCalendarSession(() => calendarEventCounter(id, start, end));
}

export async function findFreeSlots(params: {
	userIds: string[];
	start: string;
	end: string;
	durationMinutes?: number;
	slotIntervalMinutes?: number;
	workingStartTime?: string;
	workingEndTime?: string;
	maxSlots?: number;
}): Promise<FreeSlot[]> {
	const result = await withCalendarSession(() => calendarEventQueryFreeSlots(params));
	// The calendar method returns a ranked array. Older clients also wrap it in list.
	const slots = Array.isArray(result) ? result : result.list;
	if (!Array.isArray(slots)) throw new Error(result.description || 'Invalid free slot response');
	return slots as FreeSlot[];
}

/** Read back a single confirmed event after an uncertain meeting response. */
export async function readCalendarEvent(id: string): Promise<CalendarEvent | undefined> {
	return (await withCalendarSession(() => calendarEventGet([id]))).find((event) => event.id === id);
}

// ── A3: sharing, shared reads, occurrence edit, delegate, rooms, send update ──

// Tracks which owner emails the user has opened shared calendars for, so refreshes can
// re-merge their events alongside the user's own.
export const sharedOwners = calendarEvents.sharedOwners;

export async function shareCalendar(
	calendarId: string,
	userEmail: string,
	level: CalendarShareLevel
): Promise<void> {
	await withCalendarSession(() => calendarShareSet(calendarId, [{ userEmail, level }], []));
}

export async function revokeShare(calendarId: string, userEmail: string): Promise<void> {
	await withCalendarSession(() => calendarShareSet(calendarId, [], [{ userEmail }]));
}

export async function loadShares(calendarId: string): Promise<CalendarShare[]> {
	const res = await withCalendarSession(() => calendarShareGet(calendarId));
	return (res.list as CalendarShare[]) ?? [];
}

function mergeCalendars(personal: Calendar[], shared: Calendar[]): Calendar[] {
	const byId = new Map(personal.map((c) => [c.id, c]));
	for (const calendar of shared) {
		if (!byId.has(calendar.id)) {
			byId.set(calendar.id, { ...calendar, isShared: true, isReadOnly: true });
		}
	}
	return [...byId.values()];
}

// The view's next refresh fetches the events for its actual date range.
export async function openSharedCalendar(ownerEmail: string): Promise<Calendar[]> {
	return refreshSharedOwner(ownerEmail.trim().toLowerCase(), true);
}

async function refreshSharedOwner(owner: string, opening: boolean): Promise<Calendar[]> {
	const request = ++sharedRequestSeq;
	sharedRequests.set(owner, request);
	for (const calendar of get(calendars)) {
		if (calendar.isShared && calendar.ownerEmail === owner) {
			permissionGeneration.set(calendar.id, request);
		}
	}
	try {
		if (opening) await loadSession();
		if (sharedRequests.get(owner) !== request) return [];
		const viewerId = get(user)?.userId;
		const result = await calendarGetShared(owner, viewerId).catch((error) => {
			// Purge only the failed owner's grants before reconnect reloads events.
			if (sharedRequests.get(owner) === request) applySharedCalendars(owner, [], request, opening);
			throw error;
		});
		if (sharedRequests.get(owner) !== request) return [];
		if (result.some((c) => (permissionGeneration.get(c.id) ?? 0) > request)) return [];
		applySharedCalendars(owner, result, request, opening);
		return result;
	} finally {
		if (sharedRequests.get(owner) === request) sharedRequests.delete(owner);
	}
}

function applySharedCalendars(owner: string, result: Calendar[], request: number, opening: boolean) {
	for (const calendar of result) permissionGeneration.set(calendar.id, request);
	const shared = result.map((c) => ({ ...c, ownerEmail: owner }));
	const previous = get(calendars);
	// getShared returns the owner's full list. A matching calendar ID also
	// identifies a previously opened address for the same owner.
	const aliases = new SvelteSet([owner]);
	for (const calendar of previous) {
		if (calendar.isShared && calendar.ownerEmail && shared.some((c) => c.id === calendar.id)) {
			aliases.add(calendar.ownerEmail);
		}
	}
	for (const alias of aliases) {
		if ((sharedRequests.get(alias) ?? request) < request) sharedRequests.delete(alias);
	}
	const retained = previous.filter((c) => !c.isShared || !c.ownerEmail || !aliases.has(c.ownerEmail));
	const merged = mergeCalendars(retained, shared);
	const ids = new Set(merged.map((c) => c.id));
	const invalidated = new SvelteSet<string>();
	for (const calendar of previous) {
		if (!calendar.isShared || !calendar.ownerEmail || !aliases.has(calendar.ownerEmail)) continue;
		permissionGeneration.set(calendar.id, request);
		const next = shared.find((c) => c.id === calendar.id);
		if (!next || (next.shareLevel === 'freebusy') !== (calendar.shareLevel === 'freebusy')) {
			invalidated.add(calendar.id);
		}
	}
	if (invalidated.size) calendarEvents.removeCalendars(invalidated);
	calendars.set(merged);
	selectedCalendarIds.update((selected) => {
		const kept = selected.filter((id) => ids.has(id));
		if (!opening || !shared.length) return kept;
		return [...new Set([...kept, ...shared.map((c) => c.id)])];
	});
	sharedOwners.update((owners) => {
		const active = owners.filter((email) => !aliases.has(email) || (email === owner && shared.length));
		return shared.length && !active.includes(owner) ? [...active, owner] : active;
	});
}

export async function listDelegations(): Promise<Delegation[]> {
	const res = await withCalendarSession(() => calendarDelegateList());
	return (res.list as Delegation[]) ?? [];
}

export async function rsvpOnBehalf(
	eventId: string,
	status: string,
	onBehalfOf: string
): Promise<JmapMethodResponse> {
	return withCalendarSession(() => calendarEventRsvpOnBehalf(eventId, status, onBehalfOf));
}

export async function updateOccurrence(
	masterId: string,
	recurrenceId: string,
	scope: 'this' | 'following' | 'series',
	patch: Record<string, unknown>
): Promise<JmapMethodResponse> {
	return withCalendarSession(() => calendarEventSetOccurrence(masterId, recurrenceId, scope, patch));
}

export async function listResources(): Promise<CalendarResource[]> {
	const res = await withCalendarSession(() => calendarEventResourceList());
	return (res.list as CalendarResource[]) ?? [];
}

export async function sendMeetingUpdate(eventId: string): Promise<JmapMethodResponse> {
	return withCalendarSession(() => calendarEventSendUpdate(eventId));
}

export function toggleCalendarVisibility(calendarId: string): void {
	selectedCalendarIds.update((ids) => {
		if (ids.includes(calendarId)) {
			ids = ids.filter((id) => id !== calendarId);
		} else {
			ids = [...ids, calendarId];
		}
		const personal = get(calendars).filter((c) => !(c.isShared && c.ownerEmail));
		if (personal.some((c) => c.id === calendarId)) {
			personalSelection = new Set(personal.filter((c) => ids.includes(c.id)).map((c) => c.id));
			try {
				if (selectionKey) localStorage.setItem(selectionKey, JSON.stringify([...personalSelection]));
			} catch {
				// Private browsing may deny storage. Keep the current selection in memory.
			}
		}
		return ids;
	});
}

export function getViewRange(date: Date, mode: ViewMode): { start: Date; end: Date } {
	const d = new Date(date);
	switch (mode) {
		case 'month': {
			const start = new Date(d.getFullYear(), d.getMonth(), 1);
			start.setDate(start.getDate() - start.getDay());
			const end = new Date(start);
			end.setDate(end.getDate() + 42);
			return { start, end };
		}
		case 'week': {
			const start = new Date(d);
			start.setDate(start.getDate() - start.getDay());
			start.setHours(0, 0, 0, 0);
			const end = new Date(start);
			end.setDate(end.getDate() + 7);
			return { start, end };
		}
		case 'workweek': {
			// Monday-start, Mon–Fri. (getDay()+6)%7 maps Sun→6 (prior Monday), Mon→0, …
			const start = new Date(d);
			start.setDate(start.getDate() - ((start.getDay() + 6) % 7));
			start.setHours(0, 0, 0, 0);
			const end = new Date(start);
			end.setDate(end.getDate() + 5);
			return { start, end };
		}
		case 'day': {
			const start = new Date(d);
			start.setHours(0, 0, 0, 0);
			const end = new Date(start);
			end.setDate(end.getDate() + 1);
			return { start, end };
		}
		case 'agenda': {
			const start = new Date(d);
			start.setHours(0, 0, 0, 0);
			const end = new Date(start);
			end.setDate(end.getDate() + 30);
			return { start, end };
		}
		default:
			return getViewRange(d, 'month');
	}
}

const CALENDAR_CAPABILITY = 'urn:ietf:params:jmap:calendars';
const CONTACTS_CAPABILITY = 'urn:ietf:params:jmap:contacts';

function assertStillCurrent(stillCurrent?: () => boolean, signal?: AbortSignal): void {
	signal?.throwIfAborted();
	if (stillCurrent && !stillCurrent()) {
		const error = new Error('Calendar request is no longer current');
		error.name = 'AbortError';
		throw error;
	}
}

function hasAccountCapability(
	account: Awaited<ReturnType<typeof loadSession>>['accounts'][string],
	capability: string
): boolean {
	const capabilities = account.accountCapabilities;
	return !!capabilities && Object.prototype.hasOwnProperty.call(capabilities, capability);
}

type CalendarActor = {
	readonly accountId: string;
	readonly username: string;
};

function calendarActorAccountId(
	session: Awaited<ReturnType<typeof loadSession>>,
	actor: CalendarActor
): string {
	const accountId = session.primaryAccounts?.[CALENDAR_CAPABILITY];
	const mail = session.primaryAccounts?.['urn:ietf:params:jmap:mail'];
	if (!isPositiveBigIntId(accountId) || actor.accountId !== accountId ||
		(mail !== undefined && mail !== accountId) ||
		session.primaryAccounts?.[CONTACTS_CAPABILITY] !== accountId) {
		throw new Error('Primary calendar account is unavailable');
	}
	const account = session.accounts?.[accountId];
	const apps = session.effectiveCapabilities?.apps;
	if (!account || account.isPersonal !== true ||
		!hasAccountCapability(account, CALENDAR_CAPABILITY) ||
		!hasAccountCapability(account, CONTACTS_CAPABILITY) ||
		apps?.calendar !== true || apps.contacts !== true) {
		throw new Error('Calendar and contacts capabilities are unavailable');
	}
	if (typeof actor.username !== 'string' || !actor.username.trim() ||
		actor.username !== session.username) {
		throw new Error('Calendar account identity does not match');
	}
	return accountId;
}

export async function readCalendarAvailability(
	query: AvailabilityQuery,
	signal: AbortSignal | undefined,
	stillCurrent: (() => boolean) | undefined,
	actor: CalendarActor
): Promise<AvailabilityResult> {
	assertStillCurrent(stillCurrent, signal);
	const session = await loadSession({ fresh: true, signal, stillCurrent });
	assertStillCurrent(stillCurrent, signal);
	const accountId = calendarActorAccountId(session, actor);
	const result = await calendarEventQueryAvailability(accountId, query, signal, stillCurrent);
	assertStillCurrent(stillCurrent, signal);
	return result;
}

export async function searchCalendarPeople(
	text: string,
	signal: AbortSignal | undefined,
	stillCurrent: (() => boolean) | undefined,
	actor: CalendarActor
): Promise<ContactCard[]> {
	if (typeof text !== 'string' || text.trim().length === 0) {
		throw new Error('Enter a name to search the directory');
	}
	assertStillCurrent(stillCurrent, signal);
	const session = await loadSession({ fresh: true, signal, stillCurrent });
	assertStillCurrent(stillCurrent, signal);
	const accountId = calendarActorAccountId(session, actor);
	const people = await calendarDirectorySearch(accountId, text, signal, stillCurrent);
	assertStillCurrent(stillCurrent, signal);
	return people;
}
