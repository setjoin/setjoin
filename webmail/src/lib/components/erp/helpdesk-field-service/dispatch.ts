import { SvelteDate, SvelteMap, SvelteSet } from 'svelte/reactivity';

/** One immutable, server-filtered CompanyTx projection. Replace it on scope or access changes. */
export interface DispatchBoard {
	/** Opaque session/company generation supplied by the host, never an authorization input. */
	readonly scopeKey: string;
	readonly tickets: readonly Ticket[];
	readonly slots: readonly CalendarSlot[];
}

export interface Ticket {
	readonly id: string;
	readonly subject: string;
	readonly dueUtc: string;
}

export interface CalendarSlot {
	readonly id: string;
	readonly technicianId: string;
	readonly technicianName: string;
	readonly startUtc: string;
	readonly endUtc: string;
	/** Busy Calendar entries need not disclose the linked ticket. */
	readonly busy: boolean;
	readonly ticketId?: string;
}

export interface DispatchPreview {
	readonly ticketId: string;
	readonly slotId: string;
	readonly technicianId: string;
	readonly startUtc: string;
	readonly endUtc: string;
}

// Require a UTC instant with seconds. Date.parse alone normalizes impossible days and 24:00.
export function utcMillis(value: string): number {
	if (typeof value !== 'string' || !/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,3})?Z$/.test(value)) return NaN;
	const ms = Date.parse(value);
	if (!Number.isFinite(ms) || new SvelteDate(ms).toISOString().slice(0, 19) !== value.slice(0, 19)) {
		return NaN;
	}
	return ms;
}

export function slaCountdown(dueMs: number, nowMs: number) {
	const delta = dueMs - nowMs;
	const seconds = Math.ceil(Math.abs(delta) / 1000);
	const hours = Math.floor(seconds / 3600);
	const clock = [hours, Math.floor(seconds / 60) % 60, seconds % 60]
		.map((part) => String(part).padStart(2, '0')).join(':');
	const state: 'remaining' | 'overdue' | 'due' = delta > 0 ? 'remaining' : delta < 0 ? 'overdue' : 'due';
	return { state, clock } as const;
}

function hasText(value: unknown): value is string {
	return typeof value === 'string' && value.trim() !== '';
}

function uniqueIds(rows: readonly { id: string }[]): boolean {
	if (!Array.isArray(rows)) return false;
	const ids: string[] = [];
	for (const row of rows) {
		if (!hasText(row?.id)) return false;
		ids.push(row.id);
	}
	return new SvelteSet(ids).size === ids.length;
}

/** Fail closed on ambiguous rows or invalid Calendar bounds. Never reorder the source arrays. */
export function prepareBoard(scopeKey: string | null, source: DispatchBoard | null) {
	if (!hasText(scopeKey) || !source || source.scopeKey !== scopeKey) return null;
	if (!uniqueIds(source.tickets) || !uniqueIds(source.slots)) return null;
	const tickets = source.tickets.map((ticket) => ({ ...ticket, due: utcMillis(ticket.dueUtc) }));
	const slots = source.slots.map((slot) => ({
		...slot, start: utcMillis(slot.startUtc), end: utcMillis(slot.endUtc)
	}));
	if (tickets.some((ticket) => !hasText(ticket.subject) || !Number.isFinite(ticket.due))) return null;
	if (slots.some((slot) =>
		!hasText(slot.technicianId) || !hasText(slot.technicianName) || !(slot.start < slot.end) ||
		typeof slot.busy !== 'boolean' ||
		(slot.ticketId !== undefined && (!slot.busy || !hasText(slot.ticketId)))
	)) return null;

	tickets.sort((a, b) => a.due - b.due);
	slots.sort((a, b) => a.start - b.start);
	return { tickets, slots };
}

type Board = NonNullable<ReturnType<typeof prepareBoard>>;

/** Calendar intervals are half-open. Local previews block competing slots in this view only. */
export function availability(board: Board, previews: readonly DispatchPreview[]) {
	const bySlot = new SvelteMap(previews.map((p) => [p.slotId, p] as const));
	const proposed = new SvelteSet(previews.map((p) => p.ticketId));
	const assigned = new SvelteSet(board.slots.map((slot) => slot.ticketId));
	const reserved = board.slots.filter((slot) => slot.busy || bySlot.has(slot.id));
	return {
		tickets: board.tickets.map((ticket) => ({
			...ticket, assigned: assigned.has(ticket.id), proposed: proposed.has(ticket.id)
		})),
		slots: board.slots.map((slot) => ({
			...slot,
			preview: bySlot.get(slot.id),
			blocked: reserved.some((other) => other.technicianId === slot.technicianId &&
				other.start < slot.end && slot.start < other.end)
		}))
	};
}

/** Presentation checks only. Calendar authority and conflict decisions stay with CompanyTx. */
export function validateDispatch(
	view: ReturnType<typeof availability>,
	ticketId: string,
	slotId: string,
	nowMs: number
): DispatchPreview | null {
	const ticket = view.tickets.find((row) => row.id === ticketId);
	const slot = view.slots.find((row) => row.id === slotId);
	if (!ticket || ticket.assigned || ticket.proposed || !slot || slot.blocked ||
		!Number.isFinite(nowMs) || slot.start <= nowMs) {
		return null;
	}
	return {
		ticketId: ticket.id,
		slotId: slot.id,
		technicianId: slot.technicianId,
		startUtc: slot.startUtc,
		endUtc: slot.endUtc
	};
}
