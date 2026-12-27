// CalendarEventsStore — the calendar's reactive events bag (Svelte 5 $state rune class).
//
// Replaces the legacy `events` writable in stores/calendar.ts. Owns the loaded
// event window, the loading flag, and the mutation-support patches (optimistic
// drag preview/rollback + shared-calendar merge). Consumed by CalendarApp
// directly and by CalendarActionStore through its `CalendarActionHost` seam
// (mirroring how InboxStore backs EmailActionStore's ActionHost).

import { SvelteSet } from 'svelte/reactivity';
import { get, writable } from 'svelte/store';
import { calendarEventQuery, calendarEventGet, calendarEventGetShared } from '$lib/jmap/client';
import type { CalendarEvent } from '$lib/types/jmap';

export interface PatchEventTimesGuard {
	expectedStart?: string;
	expectedEnd?: string;
	expectedVersion?: number;
	occurrenceToken?: symbol;
}

export class CalendarEventsStore {
	readonly sharedOwners = writable<string[]>([]);
	events = $state.raw<CalendarEvent[]>([]);
	loading = $state(false);

	// Monotonic load token: concurrent loads (post-save refresh racing a push-triggered
	// one) can resolve OUT OF ORDER, letting a query that STARTED pre-commit land last
	// and overwrite the store with stale results. Only the newest load may write.
	#loadSeq = 0;
	#invalidatedCalendars = new SvelteSet<string>();
	#dataVersion = 0;
	#lastRange: { start: Date; end: Date } | null = null;
	#loadedRangeKey: string | null = null;
	#lastIsActive: (() => boolean) | undefined = undefined;
	#occurrenceTokens = new WeakMap<CalendarEvent, symbol>();

	get loadSeq(): number {
		return this.#loadSeq;
	}

	get dataVersion(): number {
		return this.#dataVersion;
	}

	occurrenceToken(event: CalendarEvent): symbol {
		let tok = this.#occurrenceTokens.get(event);
		if (!tok) {
			tok = Symbol('cal-occ');
			this.#occurrenceTokens.set(event, tok);
		}
		return tok;
	}

	/** Load the events overlapping [startDate, endDate). Session must be loaded by the caller. */
	async load(startDate: Date, endDate: Date, opts?: { isActive?: () => boolean }): Promise<void> {
		this.#lastRange = { start: startDate, end: endDate };
		this.#lastIsActive = opts?.isActive;
		const rangeKey = `${startDate.toISOString()}..${endDate.toISOString()}`;
		const seq = ++this.#loadSeq;
		const isCurrent = () => seq === this.#loadSeq && (opts?.isActive ? opts.isActive() : true);
		if (this.#loadedRangeKey !== null && this.#loadedRangeKey !== rangeKey) {
			this.events = [];
			this.#loadedRangeKey = null;
		}
		this.loading = true;
		try {
			const filter = {
				after: startDate.toISOString(),
				before: endDate.toISOString()
			};
			const ids = await calendarEventQuery(filter, 500);
			if (!isCurrent()) return; // superseded or caller unmounted
			const list = ids && ids.length > 0 ? (await calendarEventGet(ids)) || [] : [];
			if (!isCurrent()) return; // superseded or caller unmounted
			// iTIP series cancellation retains attendee rows with a terminal status.
			this.events = list.filter((event) => event.status !== 'cancelled');
			this.#loadedRangeKey = rangeKey;
			this.#dataVersion += 1;
			// Both bounds are required for server-side occurrence expansion. Replace
			// the previous overlay even when the new window is empty or revoked.
			const owners = get(this.sharedOwners);
			if (owners.length) {
				this.#invalidatedCalendars.clear();
				const windows = await Promise.allSettled(owners.map((owner) =>
					calendarEventGetShared(owner, filter.after, filter.before)
				));
				if (!isCurrent()) return;
				const active = get(this.sharedOwners);
				const current = windows.filter((_, index) => active.includes(owners[index]));
				this.mergeShared(current.flatMap((window) => {
					if (window.status === 'rejected') return [];
					return window.value.filter((event) => !this.#invalidatedCalendars.has(event.calendarId));
				}));
				const failure = current.find((window) => window.status === 'rejected');
				if (failure) throw failure.reason;
			}
		} catch (err) {
			if (!isCurrent()) return;
			throw err;
		} finally {
			if (seq === this.#loadSeq) {
				this.loading = false;
			}
		}
	}

	/** Re-run the last load range (post-mutation refresh; the view owns range changes). */
	async reload(): Promise<void> {
		if (this.#lastRange) {
			await this.load(
				this.#lastRange.start,
				this.#lastRange.end,
				this.#lastIsActive ? { isActive: this.#lastIsActive } : undefined
			);
		}
	}

	/**
	 * Patch one event's times in the grid (optimistic drag preview + the drag rollback paths).
	 * When `guard` is supplied, matches the occurrence token (if given) and still-expected
	 * dataVersion and current start/end instants so late failures cannot clobber newer data.
	 */
	patchEventTimes(id: string, start: string, end: string, guard?: PatchEventTimesGuard): boolean {
		if (guard?.expectedVersion !== undefined && this.#dataVersion !== guard.expectedVersion) {
			return false;
		}
		let patched = false;
		this.events = this.events.map((x) => {
			if (x.id !== id) return x;
			if (!guard) {
				patched = true;
				const next = { ...x, start, end };
				const tok = this.#occurrenceTokens.get(x);
				if (tok) this.#occurrenceTokens.set(next, tok);
				return next;
			}
			if (patched) return x;
			if (guard.occurrenceToken !== undefined && this.#occurrenceTokens.get(x) !== guard.occurrenceToken) {
				return x;
			}
			if (guard.expectedStart !== undefined && x.start !== guard.expectedStart) return x;
			if (guard.expectedEnd !== undefined && (x.end ?? x.start) !== guard.expectedEnd) return x;
			patched = true;
			const next = { ...x, start, end };
			const tok = this.#occurrenceTokens.get(x);
			if (tok) this.#occurrenceTokens.set(next, tok);
			return next;
		});
		return patched;
	}

	/** Expanded occurrences share a master id. Keep each distinct start once. */
	mergeShared(shared: CalendarEvent[]): void {
		const existing = new Set(this.events.map((e) => e.id));
		const seen = new SvelteSet<string>();
		const merged = shared
			.filter((e) => {
				const key = `${e.id}/${e.start}`;
				if (existing.has(e.id) || seen.has(key)) return false;
				seen.add(key);
				return true;
			})
			.map((e) => ({ ...e, isReadOnly: true }));
		if (merged.length > 0) {
			this.events = [...this.events, ...merged];
		}
	}

	removeCalendars(ids: ReadonlySet<string>): void {
		// Fence only stale occurrences in the current window. Other calendars still load.
		for (const id of ids) this.#invalidatedCalendars.add(id);
		this.events = this.events.filter((event) => !ids.has(event.calendarId));
	}

	reset(): void {
		this.#loadSeq++; // invalidate any in-flight load so it can't resurrect cleared events
		this.sharedOwners.set([]);
		this.#invalidatedCalendars.clear();
		this.#dataVersion++;
		this.#lastRange = null;
		this.#loadedRangeKey = null;
		this.#lastIsActive = undefined;
		this.events = [];
		this.loading = false;
	}
}

// Module singleton shared by CalendarApp and the calendar actions.
export const calendarEvents = new CalendarEventsStore();
