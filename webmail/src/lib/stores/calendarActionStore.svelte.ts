// CalendarActionStore — the calendar's mutation/intent seam (Svelte 5 $state rune class).
//
// Mirrors EmailActionStore (the inbox's proven mutation store): a typed
// `CalendarAction` union behind one async `dispatch(action)`. CalendarApp keeps
// presentation, drag geometry, modal/toast copy, and form state; every event
// mutation (create/update/delete, RSVP, drag-commit, occurrence-scope) routes
// through here. Errors are RETHROWN so the view owns the error banner.
//
// SCOPE: rollback-on-failure only — EmailActionStore's Snapshot/undo-toast
// contract is deliberately NOT copied (no undo surface for calendar mutations).
//
// Reactive event state lives in the CalendarEventsStore, reached through the
// small `CalendarActionHost` interface (mirroring ActionHost) so the two stores
// stay decoupled and this store is unit-testable against a plain host object.

import {
	createEvent,
	updateEvent,
	deleteEvent,
	rsvpEvent,
	updateOccurrence
} from '$lib/stores/calendar';
import type { CalendarEvent } from '$lib/types/jmap';
import { occurrencePatch, originalSlot, type CalendarOccurrence } from '$lib/calendar/occurrence';

export interface DragSnapshotGuard {
	expectedStart?: string;
	expectedEnd?: string;
	expectedVersion?: number;
	occurrenceToken?: symbol;
}

/** The slice of CalendarEventsStore this store needs (mirrors the inbox ActionHost). */
export interface CalendarActionHost {
	/** Re-run the current view-range load after a committed mutation. */
	reload(): Promise<void>;
	/** Patch one event's times in the visible grid (the three drag rollback paths). */
	patchEventTimes(id: string, start: string, end: string, guard?: DragSnapshotGuard): void;
}

/** Pre-drag display times for rollback and the first move of an ordinary slot. */
export interface DragSnapshot {
	id: string;
	start: string;
	end: string;
	expectedStart?: string;
	expectedEnd?: string;
	expectedVersion?: number;
	occurrenceToken?: symbol;
}

export type ApplyScope = 'this' | 'following' | 'series';

/**
 * The typed calendar mutation union.
 *
 * `applyScope.eventData` is a THUNK, not a value: the store resolves
 * `dragPatch ?? eventData()` lazily, exactly like the component's old
 * `dragPatch ?? buildEventData()` — on the drag entry path the editor form may
 * never have been opened (empty dates would throw in the builder), so the form
 * builder must only run on the edit-form entry path.
 */
export type CalendarAction =
	| { type: 'create'; eventData: Partial<CalendarEvent> }
	| { type: 'update'; id: string; eventData: Partial<CalendarEvent> }
	| { type: 'delete'; event: CalendarEvent }
	| { type: 'rsvp'; id: string; status: string }
	| { type: 'dragCommit'; event: CalendarEvent; patch: Partial<CalendarEvent>; snapshot: DragSnapshot }
	| { type: 'applyScope'; scope: ApplyScope; eventData: () => Partial<CalendarEvent> }
	| { type: 'cancelScope' };

/** `dragCommit`/`delete` on a recurring event answer this; the view opens the scope dialog.
 *  `create` answers with the new event's id (Meet B1 Task 16's calendar hook needs it to
 *  bind a just-created meeting via calendarEventId) — every OTHER action's return is
 *  unaffected (a plain string was never a valid result for them before). */
export type CalendarDispatchResult = { scopeRequired: true } | string | null;

/** Pending occurrence-vs-series context (a recurring drag, edit-form save, or delete). */
interface ScopePending {
	event: CalendarOccurrence;
	/** Which action the chosen scope finishes — drives the applyScope branch + dialog copy. */
	intent: 'edit' | 'delete';
	/** Set only on the drag entry path — wins over the form-built eventData. */
	dragPatch: Partial<CalendarEvent> | null;
	/** Pre-drag times; null on the edit-form entry path. */
	snapshot: DragSnapshot | null;
}

interface PendingDragState {
	key: symbol | string;
	id: string;
	token: symbol | undefined;
	version: number | undefined;
	confirmedStart: string;
	confirmedEnd: string;
	rolledBackStart: string | null;
	rolledBackEnd: string | null;
	latestSeq: number;
	latestSucceededSeq: number;
	inFlight: number;
}

interface PendingScopeDrag {
	id: string;
	token?: symbol;
	version?: number;
}

export class CalendarActionStore {
	#host: CalendarActionHost;
	#dragSeq = 0;
	#activeDrags: PendingDragState[] = [];
	#applyingScopeDrag: PendingScopeDrag | null = null;

	// INVARIANT (d) — re-entrancy boundary: `saving` is the store-owned guard and
	// spans BOTH the editor save (create/update) AND applyScope, exactly like the
	// component's single `saving` flag did — a second dispatch while one is in
	// flight is a no-op (today's behavior; nothing is queued). `justDragged`
	// (click-suppression after a real drag) is deliberately NOT here: it belongs
	// to the view/drag boundary and stays in CalendarApp.svelte.
	saving = $state(false);
	deleting = $state(false);
	/** RSVP in flight — holds the status string so the view can label the busy button. */
	responding = $state<string | null>(null);

	/** Pending occurrence-vs-series context; non-null while the scope dialog is relevant. */
	scopePending = $state<ScopePending | null>(null);

	constructor(host: CalendarActionHost) {
		this.#host = host;
	}

	/**
	 * Perform a calendar mutation. `create` resolves with the new event's ID (or
	 * `null` if unavailable); `delete` on a recurring event resolves
	 * `{ scopeRequired: true }`; `dragCommit` on a recurring event resolves
	 * `{ scopeRequired: true }` when no pending recurring drag scope context
	 * (`scopePending?.dragPatch` or `#applyingScopeDrag`) is active (the view opens
	 * the occurrence-vs-series dialog), or defensively rolls back via
	 * `patchEventTimes` and resolves `null` when a stray recurring `dragCommit`
	 * arrives while one is active; all other actions resolve `null`. Errors are
	 * rethrown so the view owns the error banner.
	 */
	async dispatch(action: CalendarAction): Promise<CalendarDispatchResult> {
		switch (action.type) {
			case 'create':
				return this.create(action.eventData);
			case 'update':
				return this.update(action.id, action.eventData);
			case 'delete':
				return this.deleteAction(action.event);
			case 'rsvp':
				return this.rsvp(action.id, action.status);
			case 'dragCommit':
				return this.dragCommit(action.event, action.patch, action.snapshot);
			case 'applyScope':
				return this.applyScope(action.scope, action.eventData);
			case 'cancelScope':
				return this.cancelScope();
		}
	}

	/**
	 * Stash the event a recurring EDIT-FORM save must scope (no drag context).
	 * The view opens the occurrence-vs-series dialog and later dispatches
	 * `applyScope` (with its form-built eventData) or `cancelScope`.
	 */
	requestScope(event: CalendarEvent): void {
		this.scopePending = { event, intent: 'edit', dragPatch: null, snapshot: null };
	}

	// ── Individual mutations ──

	private async create(eventData: Partial<CalendarEvent>): Promise<string | null> {
		if (this.saving) return null; // re-entrancy no-op — INVARIANT (d)
		this.saving = true;
		try {
			// INVARIANT (e): createEvent/updateEvent/deleteEvent (stores/calendar.ts)
			// THROW on a notCreated/notUpdated/notDestroyed item-level failure inside
			// an otherwise-200 response (assertSetApplied). The throw propagates out
			// of dispatch so the view shows the banner and keeps the editor open —
			// never a silent close over rejected data.
			const res = await createEvent(eventData);
			await this.#host.reload();
			// jmap_calendar_event_set_create's own wire shape: `created.k1` is the
			// raw id STRING (unlike mail/contacts/tasks' `{id: string}` — this repo's
			// generic JmapMethodResponse.created type doesn't fit calendar exactly).
			return (res?.created as unknown as Record<string, string> | undefined)?.k1 ?? null;
		} finally {
			this.saving = false;
			this.#applyingScopeDrag = null;
		}
	}

	private async update(id: string, eventData: Partial<CalendarEvent>): Promise<null> {
		if (this.saving) return null; // re-entrancy no-op — INVARIANT (d)
		this.saving = true;
		try {
			// INVARIANT (e): notUpdated → throw → banner + editor stays open (see create).
			await updateEvent(id, eventData);
			await this.#host.reload();
			return null;
		} finally {
			this.saving = false;
			this.#applyingScopeDrag = null;
		}
	}

	/**
	 * Delete a non-recurring event directly. A recurring event's delete is NOT
	 * committed here: like a recurring drag, the choice is stashed
	 * (intent: 'delete') and the view is told to ask occurrence-vs-series —
	 * an override row (no recurrenceRule) deletes just that one row directly.
	 */
	private async deleteAction(event: CalendarEvent): Promise<CalendarDispatchResult> {
		if (event.recurrenceRule) {
			this.scopePending = { event, intent: 'delete', dragPatch: null, snapshot: null };
			return { scopeRequired: true };
		}
		if (this.deleting) return null;
		this.deleting = true;
		try {
			// INVARIANT (e): notDestroyed → throw → banner + dialog stays open (see create).
			await deleteEvent(event.id);
			await this.#host.reload();
			return null;
		} finally {
			this.deleting = false;
		}
	}

	private async rsvp(id: string, status: string): Promise<null> {
		if (this.responding) return null;
		this.responding = status;
		try {
			await rsvpEvent(id, status);
			await this.#host.reload();
			return null;
		} finally {
			this.responding = null;
		}
	}

	/**
	 * Whether a drag commit or recurring-drag scope prompt/apply (including its
	 * post-mutation reload) is active for this occurrence — matching by event `id`
	 * across reloads (`currentVersion` mismatch) and by `occurrenceToken` on the
	 * same version — or for any recurring drag while a pending recurring drag
	 * scope context (`scopePending?.dragPatch` or `#applyingScopeDrag`) is active
	 * (edit-form and delete prompts do not block recurring drags).
	 */
	isDragBusy(
		id: string,
		occurrenceToken?: symbol,
		currentVersion?: number,
		isRecurring = false
	): boolean {
		if (
			this.#activeDrags.some(
				(d) =>
					d.inFlight > 0 &&
					this.matchesPendingDrag(d.id, d.token, d.version, id, occurrenceToken, currentVersion)
			)
		) {
			return true;
		}
		if (
			this.scopePending?.dragPatch &&
			(isRecurring ||
				this.matchesPendingDrag(
					this.scopePending.event.id,
					this.scopePending.snapshot?.occurrenceToken,
					this.scopePending.snapshot?.expectedVersion,
					id,
					occurrenceToken,
					currentVersion
				))
		) {
			return true;
		}
		if (
			this.#applyingScopeDrag &&
			(isRecurring ||
				this.matchesPendingDrag(
					this.#applyingScopeDrag.id,
					this.#applyingScopeDrag.token,
					this.#applyingScopeDrag.version,
					id,
					occurrenceToken,
					currentVersion
				))
		) {
			return true;
		}
		return false;
	}

	private matchesPendingDrag(
		entryId: string,
		entryToken: symbol | undefined,
		entryVersion: number | undefined,
		id: string,
		occurrenceToken?: symbol,
		currentVersion?: number
	): boolean {
		if (entryId !== id) return false;
		if (occurrenceToken === undefined || entryToken === undefined) return true;
		if (entryToken === occurrenceToken) return true;
		return currentVersion !== undefined && entryVersion !== undefined && entryVersion !== currentVersion;
	}

	/**
	 * Commit a finished drag (move/resize). A recurring event is NOT committed
	 * here: its patch + pre-drag snapshot are stashed and the view is told to ask
	 * occurrence-vs-series. A plain event commits directly; success does NOT
	 * reload (the optimistic move already matches the server).
	 */
	private async dragCommit(
		event: CalendarEvent,
		patch: Partial<CalendarEvent>,
		snapshot: DragSnapshot
	): Promise<CalendarDispatchResult> {
		if (event.recurrenceRule) {
			if (this.scopePending?.dragPatch || this.#applyingScopeDrag) {
				this.rollbackDrag(snapshot, patch);
				return null;
			}
			this.scopePending = { event, intent: 'edit', dragPatch: patch, snapshot };
			return { scopeRequired: true };
		}
		const key = snapshot.occurrenceToken ?? snapshot.id;
		let entry = this.#activeDrags.find((d) => d.key === key && d.version === snapshot.expectedVersion);
		if (!entry) {
			entry = {
				key,
				id: snapshot.id,
				token: snapshot.occurrenceToken,
				version: snapshot.expectedVersion,
				confirmedStart: snapshot.start,
				confirmedEnd: snapshot.end,
				rolledBackStart: null,
				rolledBackEnd: null,
				latestSeq: 0,
				latestSucceededSeq: 0,
				inFlight: 0
			};
			this.#activeDrags.push(entry);
		}
		const seq = ++this.#dragSeq;
		entry.latestSeq = seq;
		entry.inFlight += 1;
		entry.rolledBackStart = null;
		entry.rolledBackEnd = null;
		try {
			await updateEvent(event.id, patch);
			if (seq > entry.latestSucceededSeq && patch.start && patch.end) {
				const prevRolledStart = entry.rolledBackStart;
				const prevRolledEnd = entry.rolledBackEnd;
				entry.confirmedStart = patch.start;
				entry.confirmedEnd = patch.end;
				entry.latestSucceededSeq = seq;
				if (prevRolledStart !== null && prevRolledEnd !== null) {
					const hasGuard =
						snapshot.expectedStart !== undefined ||
						snapshot.expectedEnd !== undefined ||
						snapshot.expectedVersion !== undefined ||
						snapshot.occurrenceToken !== undefined;
					if (hasGuard) {
						this.#host.patchEventTimes(snapshot.id, patch.start, patch.end, {
							expectedStart: prevRolledStart,
							expectedEnd: prevRolledEnd,
							expectedVersion: snapshot.expectedVersion,
							occurrenceToken: snapshot.occurrenceToken
						});
					} else {
						this.#host.patchEventTimes(snapshot.id, patch.start, patch.end);
					}
					entry.rolledBackStart = patch.start;
					entry.rolledBackEnd = patch.end;
				}
			}
		} catch (e) {
			// INVARIANT (a) — drag rollback path 1 of 3: only the latest overlapping
			// drag restores the last server-confirmed times for that occurrence so an
			// earlier rejection cannot revert to an uncommitted intermediate drag time.
			if (seq === entry.latestSeq) {
				this.rollbackDrag(
					{ ...snapshot, start: entry.confirmedStart, end: entry.confirmedEnd },
					patch
				);
				entry.rolledBackStart = entry.confirmedStart;
				entry.rolledBackEnd = entry.confirmedEnd;
			}
			throw e;
		} finally {
			entry.inFlight -= 1;
			if (entry.inFlight === 0) {
				this.#activeDrags = this.#activeDrags.filter((d) => d !== entry);
			}
		}
		return null;
	}

	private async applyScope(scope: ApplyScope, eventData: () => Partial<CalendarEvent>): Promise<null> {
		const pending = this.scopePending;
		if (!pending || this.saving) return null; // shared `saving` guard — INVARIANT (d)
		this.saving = true;
		const dragPatch = pending.dragPatch;
		const snap = pending.snapshot;
		const original = pending.event[originalSlot];
		let committed = false;
		if (dragPatch && snap) {
			this.#applyingScopeDrag = {
				id: snap.id,
				token: snap.occurrenceToken,
				version: snap.expectedVersion
			};
		}
		try {
			if (pending.intent === 'delete') {
				// Delete-intent: 'this'/'following' exclude the occurrence (no patch —
				// {excluded:true}); 'series' destroys the whole series (the same
				// orphan-free destroy jmap_calendar_event_set_destroy performs).
				if (scope === 'series') {
					await deleteEvent(pending.event.id);
				} else {
					await updateOccurrence(pending.event.id, original ?? pending.event.start, scope, { excluded: true });
				}
			} else {
				// INVARIANT (c) — dual scope-dialog entry: a drag commit stashed its
				// {start,end} patch and it wins; otherwise the eventData the VIEW built
				// from its form is evaluated (`dragPatch ?? buildEventData()` semantics —
				// the store takes eventData as a parameter and never reads the form).
				const data = dragPatch ?? eventData();
				if (scope === 'series') {
					await updateEvent(pending.event.id, data);
				} else {
					// An existing exception keeps the original series slot even on
					// its second move. The snapshot still owns the rollback times.
					const recurrenceId = original ?? (dragPatch && snap ? snap.start : pending.event.start);
					const patch = original && scope === 'this'
						? occurrencePatch(pending.event, data, !!dragPatch) : data;
					await updateOccurrence(pending.event.id, recurrenceId, scope, patch);
				}
			}
			committed = true;
			if (this.scopePending === pending) this.scopePending = null;
			await this.#host.reload();
			return null;
		} catch (e) {
			if (committed) throw e; // A failed refresh cannot undo the write.
			// INVARIANT (a) — drag rollback path 2 of 3: a rejected scope-apply for a
			// dragged occurrence restores the pre-drag times. Rethrown for the banner.
			if (dragPatch && snap) {
				this.rollbackDrag(snap, dragPatch);
			}
			if (this.scopePending === pending) this.scopePending = null;
			throw e;
		} finally {
			this.saving = false;
			this.#applyingScopeDrag = null;
		}
	}

	private cancelScope(): null {
		const pending = this.scopePending;
		if (pending?.dragPatch && this.#applyingScopeDrag) return null;
		this.scopePending = null;
		if (pending?.dragPatch && pending.snapshot) {
			// INVARIANT (a) — drag rollback path 3 of 3: dismissing the recurring-scope
			// dialog cancels the drag, restoring the pre-drag times.
			this.rollbackDrag(pending.snapshot, pending.dragPatch);
		}
		return null;
	}

	private rollbackDrag(snapshot: DragSnapshot, dragPatch?: Partial<CalendarEvent> | null): void {
		if (
			snapshot.expectedStart !== undefined ||
			snapshot.expectedEnd !== undefined ||
			snapshot.expectedVersion !== undefined ||
			snapshot.occurrenceToken !== undefined
		) {
			this.#host.patchEventTimes(snapshot.id, snapshot.start, snapshot.end, {
				expectedStart: snapshot.expectedStart ?? dragPatch?.start,
				expectedEnd: snapshot.expectedEnd ?? dragPatch?.end,
				expectedVersion: snapshot.expectedVersion,
				occurrenceToken: snapshot.occurrenceToken
			});
			return;
		}
		this.#host.patchEventTimes(snapshot.id, snapshot.start, snapshot.end);
	}
}
