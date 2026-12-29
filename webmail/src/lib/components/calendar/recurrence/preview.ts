import { parseRrule, WEEKDAYS } from '$lib/calendar/rrule';
import type { CalendarEvent } from '$lib/types/jmap';
import type { CalendarAclRole } from '../SharedCalendarAclDialog.svelte';

export const MAX_OCCURRENCES = 100;

/** Supply the master event and the original, pre-move RECURRENCE-ID for each exception. */
export type Series = Pick<CalendarEvent, 'calendarId' | 'uid' | 'start' | 'timeZone' | 'recurrenceRule'>;

// Keep exceptions as rows until after validation. A dictionary would erase duplicate IDs.
export interface RecurrenceOverride {
	uid?: string;
	recurrenceId?: string;
	start?: string;
	status?: CalendarEvent['status'];
}

/** Explicit calendar permissions supplied by the caller. A role alone implies no extra grants. */
export interface DelegateScope {
	calendarId: string;
	email: string;
	role: CalendarAclRole;
	canViewPrivate: boolean;
	canRespondOnBehalf: boolean;
}

// null is a confirmed empty grant. Missing or unrelated evidence stays unknown.
export function previewDelegate(calendarId: string, scope?: DelegateScope | null) {
	if (scope === null) return null;
	if (!scope || typeof calendarId !== 'string' || !calendarId.trim() || scope.calendarId !== calendarId ||
		typeof scope.email !== 'string' || !scope.email.trim() ||
		!['free_busy', 'limited_details', 'read', 'write', 'delegate'].includes(scope.role) ||
		typeof scope.canRespondOnBehalf !== 'boolean' || typeof scope.canViewPrivate !== 'boolean') {
		return undefined;
	}
	return scope;
}

type Expansion = {
	starts: Set<string>;
	state: 'complete' | 'limited' | 'unsupported';
	until?: string;
};

// Accept iCalendar DATE / UTC DATE-TIME and ISO instants. Keep dates distinct from midnight.
function canonical(value: string): string | null {
	if (typeof value !== 'string' || value.length > 32) return null;
	const iso = value
		.replace(/^(\d{4})(\d{2})(\d{2})$/, '$1-$2-$3')
		.replace(/^(\d{4})(\d{2})(\d{2})T(\d{2})(\d{2})(\d{2})Z$/, '$1-$2-$3T$4:$5:$6Z');
	if (!/^\d{4}-\d{2}-\d{2}(?:T(?:[01]\d|2[0-3]):[0-5]\d:[0-5]\d(?:\.\d{1,3})?(?:Z|[+-](?:[01]\d|2[0-3]):[0-5]\d))?$/.test(iso)) {
		return null;
	}
	const day = iso.slice(0, 10);
	const midnight = new Date(day);
	if (!Number.isFinite(midnight.getTime()) || !midnight.toISOString().startsWith(day)) return null;
	if (iso === day) return day;
	const instant = new Date(iso);
	return instant.getUTCFullYear() >= 0 && instant.getUTCFullYear() <= 9999 ? instant.toISOString() : null;
}

function previewRule(raw: string, first: string) {
	if (raw.length > 512) return null;
	const rule = raw.trim().toUpperCase().replace(/^RRULE:/, '');
	const parts = parseRrule(rule);
	if (!parts) return null;

	// The editor parser tolerates unknown parts and repairs counts. Neither is safe for matching.
	const seen = new Set<string>();
	let until: string | undefined;
	for (const segment of rule.split(';')) {
		const [key, value, extra] = segment.split('=');
		if (seen.has(key) || !value || extra !== undefined) return null;
		seen.add(key);
		switch (key) {
			case 'FREQ':
				break;
			case 'INTERVAL':
			case 'COUNT':
				if (!/^\d+$/.test(value) || Number(value) < 1 || Number(value) > 2_147_483_647) return null;
				break;
			case 'UNTIL':
				until = canonical(value) ?? undefined;
				if (!until || until.length !== first.length || until < first) return null;
				break;
			case 'BYDAY':
				if (parts.freq !== 'WEEKLY' ||
					value.split(',').some(day => !WEEKDAYS.some(({ token }) => token === day))) return null;
				break;
			default:
				return null;
		}
	}
	if (until && seen.has('COUNT')) return null;
	return { parts, until };
}

function expand(series: Series): Expansion {
	const starts = new Set<string>();
	const unsupported = { starts, state: 'unsupported' } as const;
	const first = canonical(series.start);
	// Named-zone recurrences need server expansion across DST transitions.
	if (!first || typeof series.recurrenceRule !== 'string' || !series.recurrenceRule ||
		(series.timeZone && series.timeZone !== 'UTC')) {
		return unsupported;
	}
	const rule = previewRule(series.recurrenceRule, first);
	if (!rule) return unsupported;
	const { parts, until } = rule;
	const anchor = new Date(first);
	const mondayIndex = (anchor.getUTCDay() + 6) % 7;
	const days = parts.byDay
		? WEEKDAYS.flatMap(({ token }, day) => parts.byDay?.includes(token) ? [(day + 6) % 7] : []).sort((a, b) => a - b)
		: [mondayIndex];
	if (!days.includes(mondayIndex)) return unsupported;
	const count = parts.end.type === 'count' ? parts.end.count : Infinity;

	// Bound candidate periods too, including skipped month ends and leap days.
	for (let period = 0; period < MAX_OCCURRENCES * 8; period++) {
		const step = period * parts.interval;
		for (const day of days) {
			const candidate = new Date(first);
			switch (parts.freq) {
				case 'DAILY':
					candidate.setUTCDate(anchor.getUTCDate() + step);
					break;
				case 'WEEKLY':
					candidate.setUTCDate(anchor.getUTCDate() + step * 7 + day - mondayIndex);
					break;
				case 'MONTHLY':
					candidate.setUTCMonth(anchor.getUTCMonth() + step);
					break;
				case 'YEARLY':
					candidate.setUTCFullYear(anchor.getUTCFullYear() + step);
					break;
			}
			if (!Number.isFinite(candidate.getTime()) || candidate.getUTCFullYear() > 9999) {
				return { starts, state: 'limited', until };
			}
			if (candidate < anchor) continue;
			if ((parts.freq === 'MONTHLY' || parts.freq === 'YEARLY') &&
				candidate.getUTCDate() !== anchor.getUTCDate()) continue;
			const id = candidate.toISOString().slice(0, first.length);
			if (until && id > until) return { starts, state: 'complete' };
			if (starts.size === MAX_OCCURRENCES) return { starts, state: 'limited', until };
			starts.add(id);
			if (starts.size === count || id === until) return { starts, state: 'complete' };
		}
	}
	return { starts, state: 'limited', until };
}

export function previewRecurrence(series: Series, overrides: readonly RecurrenceOverride[]) {
	const { starts, state, until } = expand(series);
	const last = Array.from(starts).at(-1);
	const uid = typeof series.uid === 'string' && series.uid.trim() ? series.uid : null;
	const counts = new Map<string, number>();
	const rows = overrides.map((input) => {
		const row: RecurrenceOverride = input ?? {};
		const recurrenceId = typeof row.recurrenceId === 'string' ? row.recurrenceId : undefined;
		const id = canonical(recurrenceId ?? '');
		const key = typeof row.uid === 'string' && row.uid.trim() && recurrenceId?.trim()
			? JSON.stringify([row.uid, id ?? recurrenceId])
			: null;
		if (key) counts.set(key, (counts.get(key) ?? 0) + 1);
		return { row, recurrenceId, id, key };
	});
	const exceptions = rows.map(({ row, recurrenceId, id, key }, index) => {
		const duplicate = key !== null && (counts.get(key) ?? 0) > 1;
		let match: 'orphan' | 'unchecked' | 'matched' = 'orphan';
		if (uid && row.uid === uid && key) {
			if (id && starts.has(id)) match = 'matched';
			else if (state === 'unsupported' || (state === 'limited' && id && last &&
				id.length === last.length && id > last && (!until || id <= until))) {
				match = 'unchecked';
			}
		}
		const invalidStatus = row.status != null && typeof row.status !== 'string';
		if (invalidStatus && match === 'matched') match = 'unchecked';
		const cancelled = typeof row.status === 'string' && row.status.toLowerCase() === 'cancelled';
		const moved = row.start && !cancelled ? canonical(row.start) : null;
		return {
			index, recurrenceId, original: id, duplicate, match,
			cancelled,
			movedTo: moved && moved !== id ? moved : null
		};
	});
	return { uid, state, occurrenceCount: starts.size, exceptions };
}
