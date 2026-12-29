import type { AvailabilityInterval, AvailabilityWindow } from '$lib/types/jmap';

export interface FreeBusySlot extends AvailabilityInterval {
	status: 'free' | 'busy';
}

export interface FreeBusyDay {
	date: string;
	slots: FreeBusySlot[];
}

// Preserve fractional busy boundaries. Rounding an end down to the minute
// (or even the millisecond) could incorrectly open the following slot.
const NS_PER_MS = BigInt(1_000_000);
export const MINUTE = BigInt(60_000) * NS_PER_MS;
// Match the directory availability limits (organizer plus up to 32 peers).
export const MAX_PEOPLE = 33;
export const MAX_WINDOW = BigInt(26 * 60) * MINUTE;
const UTC = /^(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2})(?:\.(\d{1,9}))?Z$/;

interface Span {
	start: bigint;
	end: bigint;
}

function instant(value: string): bigint | null {
	if (typeof value !== 'string') return null;
	const match = UTC.exec(value);
	if (!match) return null;
	const seconds = match[1];
	const ms = Date.parse(seconds + 'Z');
	// Date.parse normalizes dates like February 30 and clocks like 24:00.
	if (!Number.isFinite(ms) || new Date(ms).toISOString() !== seconds + '.000Z') return null;
	return BigInt(ms) * NS_PER_MS + BigInt((match[2] ?? '').padEnd(9, '0'));
}

export function span(interval: AvailabilityInterval): Span | null {
	const start = instant(interval?.start);
	const end = instant(interval?.end);
	return start !== null && end !== null && start < end ? { start, end } : null;
}

function mergedBusy(availability: AvailabilityWindow, range: Span): Span[] | null {
	const { people } = availability;
	if (!Array.isArray(people) || !people.length || people.length > MAX_PEOPLE) return null;
	const busy: Span[] = [];
	for (const [index, person] of people.entries()) {
		if (person?.state !== 'known' || person.index !== index || !Array.isArray(person.busy)) return null;
		for (const interval of person.busy) {
			const block = span(interval);
			if (!block) return null;
			if (block.end <= range.start || block.start >= range.end) continue;
			busy.push({
				start: block.start < range.start ? range.start : block.start,
				end: block.end > range.end ? range.end : block.end
			});
		}
	}

	busy.sort((a, b) => a.start < b.start ? -1 : a.start > b.start ? 1 : 0);
	const merged: Span[] = [];
	for (const block of busy) {
		const last = merged.at(-1);
		// Touching half-open spans have no free gap, so their union is continuous.
		if (!last || block.start > last.end) merged.push(block);
		else if (last.end < block.end) last.end = block.end;
	}
	return merged;
}

function iso(time: bigint): string {
	return new Date(Number(time / NS_PER_MS)).toISOString();
}

/**
 * Display one server-authorized, UTC, minute-aligned availability window.
 * Only bucket boundaries and group status leave this projection. Null means
 * availability cannot be established, unlike a known empty list of conflicts.
 */
export function buildFreeBusyGrid(
	availability: AvailabilityWindow | null,
	slotMinutes: number
): FreeBusyDay[] | null {
	if (!availability || !Number.isInteger(slotMinutes) || slotMinutes < 1 || slotMinutes > 24 * 60) {
		return null;
	}
	const range = span(availability);
	if (!range || range.start % MINUTE || range.end % MINUTE || range.end - range.start > MAX_WINDOW) {
		return null;
	}
	const busy = mergedBusy(availability, range);
	if (!busy) return null;

	const days: FreeBusyDay[] = [];
	const step = BigInt(slotMinutes) * MINUTE;
	let cursor = 0;
	for (let start = range.start; start < range.end; start += step) {
		const end = start + step < range.end ? start + step : range.end;
		// In [start, end), an exact boundary match on either side is free.
		while (cursor < busy.length && busy[cursor].end <= start) cursor++;
		const blocked = cursor < busy.length && busy[cursor].start < end;
		const startText = iso(start);
		const date = startText.slice(0, 10);
		let day = days.at(-1);
		if (day?.date !== date) {
			day = { date, slots: [] };
			days.push(day);
		}
		day.slots.push({ start: startText, end: iso(end), status: blocked ? 'busy' : 'free' });
	}
	return days;
}
