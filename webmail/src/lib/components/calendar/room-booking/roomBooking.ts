import type { AvailabilityInterval, CalendarResource } from '$lib/types/jmap';

/** Current server projection. The key binds the tenant, viewer, ABP and directory revision. */
export interface BookingScope {
	readonly scopeKey: string;
	readonly roomListId: string;
	readonly roomIds: readonly string[];
	/** Equipment requires its own grant. ABP room lists contain rooms only. */
	readonly equipmentIds?: readonly string[];
}

/** One row per original start after expansion in the series time zone. All times need a zone offset. */
export type BookingOccurrence =
	| { kind: 'scheduled' | 'cancelled'; original: AvailabilityInterval }
	| { kind: 'moved'; original: AvailabilityInterval; replacement: AvailabilityInterval };

export interface BookingSnapshot {
	readonly scopeKey: string;
	readonly roomListId: string;
	readonly resource: Pick<CalendarResource, 'id' | 'resourceType' | 'name' | 'capacity'>;
	/** Attendees including the organizer, or equipment units. */
	readonly quantity: number;
	readonly occurrences: readonly BookingOccurrence[];
	/** Complete occupied intervals for this resource, including holds. Null means unknown. */
	readonly availability: {
		resourceId: string;
		coverage: AvailabilityInterval;
		busy: readonly AvailabilityInterval[];
	} | null;
}

interface Span {
	start: number;
	end: number;
}

interface PreviewRow {
	original: Span;
	replacement: Span | null;
	kind: BookingOccurrence['kind'];
	conflict: boolean;
}

export type BookingPreview =
	| { status: 'unavailable' | 'invalidQuantity' | 'unknownCapacity' }
	| {
		status: 'clear' | 'conflict' | 'overCapacity' | 'allCancelled';
		name: string;
		resourceType: CalendarResource['resourceType'];
		quantity: number;
		capacity: number;
		activeCount: number;
		conflictCount: number;
		rows: PreviewRow[];
	};

// Match resource_conflict_window_guard and the calendar expansion/free-busy limits.
export const MAX_QUANTITY = 2_147_483_647;
const MAX_INTERVALS = 4096;
const MAX_COVERAGE_MS = 366 * 86_400_000;

export function validId(value: string): boolean {
	return typeof value === 'string' && value.length > 0 && value === value.trim() &&
		!/[\p{Cc}\p{Cf}]/u.test(value);
}

function inScope(scope: BookingScope, booking: BookingSnapshot): boolean {
	if (!validId(scope.scopeKey) || booking.scopeKey !== scope.scopeKey ||
		!validId(scope.roomListId) || booking.roomListId !== scope.roomListId) return false;

	const resource = booking.resource;
	if (!resource || !validId(resource.id)) return false;
	const ids = resource.resourceType === 'room' ? scope.roomIds :
		resource.resourceType === 'equipment' ? scope.equipmentIds : undefined;
	return Array.isArray(ids) && ids.includes(resource.id);
}

function validQuantity(value: number | null | undefined): value is number {
	return typeof value === 'number' && Number.isInteger(value) && value >= 1 && value <= MAX_QUANTITY;
}

// Only compare absolute instants. Date.parse alone normalizes invalid days and local times.
function instant(value: string): number {
	if (typeof value !== 'string' || value.length > 29 ||
		!/^\d{4}-\d{2}-\d{2}T(?:[01]\d|2[0-3]):[0-5]\d(?::[0-5]\d(?:\.0{1,3})?)?(?:Z|[+-](?:[01]\d|2[0-3]):[0-5]\d)$/.test(value)) {
		return NaN;
	}
	const day = value.slice(0, 10);
	const midnight = Date.parse(day);
	return Number.isFinite(midnight) && new Date(midnight).toISOString().startsWith(day)
		? Date.parse(value) : NaN;
}

function span(interval: AvailabilityInterval): Span | null {
	const start = instant(interval?.start);
	const end = instant(interval?.end);
	return start < end ? { start, end } : null;
}

function boundedList(values: readonly unknown[]): boolean {
	return Array.isArray(values) && values.length <= MAX_INTERVALS;
}

function checkTimes(
	occurrences: readonly BookingOccurrence[],
	availability: NonNullable<BookingSnapshot['availability']>
) {
	const coverage = span(availability.coverage);
	if (!coverage || coverage.end - coverage.start > MAX_COVERAGE_MS ||
		!boundedList(availability.busy) || !boundedList(occurrences) || !occurrences.length) return null;

	const busy: Span[] = [];
	for (const hold of availability.busy) {
		const range = span(hold);
		if (!range) return null;
		busy.push(range);
	}

	const rows: PreviewRow[] = [];
	const active: { time: Span; row: PreviewRow }[] = [];
	const starts = new Set<number>();
	for (const occurrence of occurrences) {
		const original = span(occurrence?.original);
		if (!original || starts.has(original.start)) return null;
		starts.add(original.start);
		const { kind } = occurrence;
		if (kind !== 'scheduled' && kind !== 'cancelled' && kind !== 'moved') return null;
		const replacement = kind === 'moved' ? span(occurrence.replacement) : null;
		if (kind === 'moved' && !replacement) return null;
		const row: PreviewRow = { original, replacement, kind, conflict: false };
		rows.push(row);
		if (kind === 'cancelled') continue;
		const time = replacement ?? original;
		if (time.start < coverage.start || time.end > coverage.end) return null;
		active.push({ time, row });
	}

	// Sweep effective times, preserving original dates for the exception preview.
	// Under [start, end) a hold that ends exactly at the requested start is harmless.
	active.sort((a, b) => a.time.start - b.time.start);
	busy.sort((a, b) => a.start - b.start);
	let cursor = 0;
	let furthest: (typeof active)[number] | undefined;
	for (const current of active) {
		const { row, time } = current;
		while (cursor < busy.length && busy[cursor].end <= time.start) cursor++;
		if (cursor < busy.length && busy[cursor].start < time.end) row.conflict = true;
		// A moved occurrence can also collide with another date in this draft.
		if (furthest && time.start < furthest.time.end) {
			row.conflict = true;
			furthest.row.conflict = true;
		}
		if (!furthest || time.end > furthest.time.end) furthest = current;
	}
	rows.sort((a, b) => a.original.start - b.original.start);
	return { rows, activeCount: active.length, conflictCount: rows.filter(row => row.conflict).length };
}

/** Display only. The server must recheck rights and availability when saving. */
export function previewRoomBooking(scope: BookingScope | null, booking: BookingSnapshot | null): BookingPreview {
	if (!scope || !booking || !inScope(scope, booking)) return { status: 'unavailable' };
	const { resource, quantity, occurrences, availability } = booking;
	if (!availability || availability.resourceId !== resource.id ||
		typeof resource.name !== 'string' || resource.name.length > 512) return { status: 'unavailable' };
	const name = resource.name.replace(/[\p{Cc}\p{Cf}\p{Zl}\p{Zp}]/gu, '').trim();
	if (!name) return { status: 'unavailable' };
	if (!validQuantity(quantity)) return { status: 'invalidQuantity' };
	if (!validQuantity(resource.capacity)) return { status: 'unknownCapacity' };

	const times = checkTimes(occurrences, availability);
	if (!times) return { status: 'unavailable' };
	return {
		name, resourceType: resource.resourceType, quantity, capacity: resource.capacity, ...times,
		status: !times.activeCount ? 'allCancelled' : quantity > resource.capacity ? 'overCapacity' :
			times.conflictCount ? 'conflict' : 'clear'
	};
}
