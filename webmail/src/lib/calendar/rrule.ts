// rrule.ts — pure RFC 5545 RRULE compose/parse helpers for the recurrence editor.
// The single home for RRULE string logic (no RRULE assembly lives in components).

import { SvelteDate, SvelteMap, SvelteSet } from 'svelte/reactivity';

export type Freq = 'DAILY' | 'WEEKLY' | 'MONTHLY' | 'YEARLY';

export type RecurrenceEnd =
	| { type: 'never' }
	| { type: 'count'; count: number }
	| { type: 'until'; until: string };

export interface RecurrenceParts {
	freq: Freq;
	interval: number;
	byDay?: string[];
	end: RecurrenceEnd;
}

const SUPPORTED_FREQS = new SvelteSet<string>(['DAILY', 'WEEKLY', 'MONTHLY', 'YEARLY']);
const UNSUPPORTED_PARTS = new SvelteSet<string>(['BYHOUR', 'BYMINUTE', 'BYSECOND', 'BYEASTER']);

// Format an ISO date (YYYY-MM-DD) as an RFC 5545 UTC UNTIL value (YYYYMMDDT000000Z).
function formatUntil(isoDate: string): string {
	const compact = isoDate.replaceAll('-', '');
	return `${compact}T000000Z`;
}

// Date-only projection for the editor. parseEditableRrule checks for lost precision.
function parseUntil(value: string): string {
	const m = /^(\d{4})(\d{2})(\d{2})(?:T|$)/.exec(value);
	if (!m) return value;
	return `${m[1]}-${m[2]}-${m[3]}`;
}

function validUntil(value: string): boolean {
	if (!/^\d{8}(?:T(?:[01]\d|2[0-3])[0-5]\d(?:[0-5]\d|60)Z?)?$/.test(value)) return false;
	if (value.startsWith('0000')) return false;
	// Check the calendar date independently of the viewer's time zone and DST.
	const day = parseUntil(value);
	const date = new SvelteDate(`${day}T00:00:00Z`);
	return Number.isFinite(date.getTime()) && date.toISOString().slice(0, 10) === day;
}

function stripRrulePrefix(trimmed: string): string {
	return trimmed.slice(0, 6).toUpperCase() === 'RRULE:' ? trimmed.slice(6).trim() : trimmed;
}

// Validate an RFC 5545 RRULE string against the supported date-level subset.
// Returns null when empty/valid, or a human-readable error message when unsupported.
export function validateRrule(rrule: string | null | undefined): string | null {
	if (!rrule) return null;
	const initial = rrule.trim();
	if (initial === '') return null;
	const trimmed = stripRrulePrefix(initial);
	if (!trimmed) return 'RRULE missing required FREQ part';

	let freq: string | undefined;
	let ordinalDay = false;
	const seen = new SvelteSet<string>();
	for (const rawSegment of trimmed.split(';')) {
		const segment = rawSegment.trim();
		const eqIdx = segment.indexOf('=');
		if (eqIdx < 1) return 'Invalid RRULE part';
		const key = segment.slice(0, eqIdx).trim().toUpperCase();
		const value = segment.slice(eqIdx + 1).trim().toUpperCase();
		if (!value) return 'Empty RRULE value';
		if (seen.has(key)) return `Duplicate ${key} part in RRULE`;
		seen.add(key);
		if (key === 'FREQ') {
			freq = value;
		} else if (key === 'COUNT' || key === 'INTERVAL') {
			// RFC 5545 integers are signed 32-bit. Both parts require positive digits.
			if (!/^\d+$/.test(value) || Number(value) < 1 || Number(value) > 2147483647) {
				return `Invalid RRULE ${key}`;
			}
		} else if (key === 'UNTIL' && !validUntil(value)) {
			return 'Invalid RRULE UNTIL';
		} else if (key === 'BYDAY') {
			for (const day of value.split(',')) {
				const match = /^([+-]?(?:0?[1-9]|[1-4]\d|5[0-3]))?(?:SU|MO|TU|WE|TH|FR|SA)$/.exec(day.trim());
				if (!match) return 'Invalid RRULE BYDAY';
				if (match[1]) ordinalDay = true;
			}
		} else if (UNSUPPORTED_PARTS.has(key)) {
			return `Unsupported RRULE part: ${key} (only DAILY, WEEKLY, MONTHLY, YEARLY date-level rules are supported)`;
		}
	}

	if (seen.has('COUNT') && seen.has('UNTIL')) return 'RRULE cannot contain both COUNT and UNTIL';
	if (!freq) {
		return 'RRULE missing required FREQ part';
	}
	if (!SUPPORTED_FREQS.has(freq)) {
		return `Unsupported RRULE frequency: ${freq} (supported: DAILY, WEEKLY, MONTHLY, YEARLY)`;
	}
	if (ordinalDay && (freq === 'DAILY' || freq === 'WEEKLY' || seen.has('BYWEEKNO'))) {
		return 'Invalid ordinal BYDAY in RRULE';
	}
	return null;
}

// buildRrule composes a verbatim RRULE string from structured parts.
// INTERVAL=1 is omitted; BYDAY is emitted only when byDay is non-empty.
export function buildRrule(parts: RecurrenceParts): string {
	const segments: string[] = [`FREQ=${parts.freq}`];

	if (parts.interval && parts.interval > 1) {
		segments.push(`INTERVAL=${parts.interval}`);
	}

	if (parts.byDay && parts.byDay.length > 0) {
		segments.push(`BYDAY=${parts.byDay.join(',')}`);
	}

	if (parts.end.type === 'count') {
		segments.push(`COUNT=${parts.end.count}`);
	} else if (parts.end.type === 'until') {
		segments.push(`UNTIL=${formatUntil(parts.end.until)}`);
	}

	return segments.join(';');
}

// parseRrule decomposes an RRULE string into structured parts. Returns null for empty,
// 'none', null, or unsupported RRULE input (e.g. FREQ=HOURLY, BYHOUR/BYMINUTE/BYSECOND/BYEASTER).
export function parseRrule(rrule: string | null | undefined): RecurrenceParts | null {
	if (!rrule || rrule === 'none') return null;
	if (validateRrule(rrule) !== null) return null;

	const normalized = stripRrulePrefix(rrule.trim());
	const map = new SvelteMap<string, string>();
	for (const segment of normalized.split(';')) {
		const eqIdx = segment.indexOf('=');
		if (eqIdx < 0) continue;
		const key = segment.slice(0, eqIdx).trim().toUpperCase();
		const value = segment.slice(eqIdx + 1).trim().toUpperCase();
		if (key) map.set(key, value);
	}

	const freq = map.get('FREQ')?.toUpperCase() as Freq | undefined;
	if (!freq || !SUPPORTED_FREQS.has(freq)) return null;

	const interval = Number(map.get('INTERVAL') ?? 1);

	let end: RecurrenceEnd = { type: 'never' };
	if (map.has('COUNT')) {
		end = { type: 'count', count: Number(map.get('COUNT')) };
	} else if (map.has('UNTIL')) {
		end = { type: 'until', until: parseUntil(map.get('UNTIL')!) };
	}

	const parts: RecurrenceParts = { freq, interval, end };

	if (map.has('BYDAY')) {
		const byDay = map
			.get('BYDAY')!
			.split(',')
			.map((d) => d.trim())
			.filter(Boolean);
		if (byDay.length > 0) parts.byDay = byDay;
	}

	return parts;
}

// The server accepts more rules than the controls can express. Only offer
// editing when the controls can reproduce every clause, including UNTIL.
export function parseEditableRrule(rule: string | null | undefined): RecurrenceParts | null {
	if (!rule) return null;
	const source = stripRrulePrefix(rule.trim()).toUpperCase();
	const parts = parseRrule(source);
	if (!parts) return null;
	if (parts.byDay) {
		if (parts.freq !== 'WEEKLY') return null;
		if (!parts.byDay.every((day) => WEEKDAYS.some(({ token }) => token === day))) return null;
	}

	const clauses = source.split(';').map((part) => part.trim());
	const rebuilt = buildRrule(parts).split(';');
	if (parts.interval === 1 && clauses.includes('INTERVAL=1')) rebuilt.push('INTERVAL=1');
	return clauses.sort().join(';') === rebuilt.sort().join(';') ? parts : null;
}

// Weekday tokens in RFC 5545 order (Sunday-first to match the calendar grid).
export const WEEKDAYS: { token: string; labelKey: string }[] = [
	{ token: 'SU', labelKey: 'calendar.recurrence.day.su' },
	{ token: 'MO', labelKey: 'calendar.recurrence.day.mo' },
	{ token: 'TU', labelKey: 'calendar.recurrence.day.tu' },
	{ token: 'WE', labelKey: 'calendar.recurrence.day.we' },
	{ token: 'TH', labelKey: 'calendar.recurrence.day.th' },
	{ token: 'FR', labelKey: 'calendar.recurrence.day.fr' },
	{ token: 'SA', labelKey: 'calendar.recurrence.day.sa' }
];
