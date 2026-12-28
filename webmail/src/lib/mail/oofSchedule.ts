import { normalize } from '../validation';

/** The settings API takes calendar days. Exchange takes precise UTC instants. */
export function isIsoCalendarDate(value: unknown): value is string {
	if (typeof value !== 'string' || !/^\d{4}-\d{2}-\d{2}$/.test(value)) return false;
	const year = Number(value.slice(0, 4));
	const month = Number(value.slice(5, 7));
	const day = Number(value.slice(8));
	if (!year || month < 1 || month > 12 || day < 1) return false;
	const leap = year % 4 === 0 && (year % 100 !== 0 || year % 400 === 0);
	const days = [31, leap ? 29 : 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31];
	return day <= days[month - 1];
}

// Match ews_oof_settings.rs. Keep all nine fractional digits without rounding
// through Date or interpreting a missing zone in the browser's local time.
function utcKey(value: unknown): string | null {
	if (typeof value !== 'string' || !isIsoCalendarDate(value.slice(0, 10))) return null;
	const time = /^T(?:[01]\d|2[0-3]):[0-5]\d:[0-5]\d(?:\.(\d{1,9}))?Z$/.exec(value.slice(10));
	if (!time) return null;
	return value.slice(0, 19) + (time[1] ?? '').padEnd(9, '0');
}

function compareBounds(start: string | null, end: string | null) {
	const outOfOrder = start !== null && end !== null && start >= end;
	return {
		invalidStart: start === null,
		invalidEnd: end === null,
		outOfOrder,
		valid: start !== null && end !== null && !outOfOrder
	};
}

export function validateUtcWindow(start: unknown, end: unknown) {
	return compareBounds(utcKey(start), utcKey(end));
}

export function validateDateWindow(start: unknown, end: unknown) {
	return compareBounds(isIsoCalendarDate(start) ? start : null, isIsoCalendarDate(end) ? end : null);
}

export type ExternalAudience = 'none' | 'contacts' | 'all';

// The server's empty, disabled record defaults to "all". It conveys no opt-in.
export function externalAudience(enabled: boolean, value: unknown): ExternalAudience {
	return enabled === true && (value === 'contacts' || value === 'all') ? value : 'none';
}

function comparableReply(value: string) {
	return normalize(value).replace(/\r\n?/g, '\n');
}

/** Compare normalized text without changing the user's actual message. */
export function replyIssue(reply: string, internal?: string): 'required' | 'duplicate' | null {
	const text = comparableReply(reply);
	if (!text) return 'required';
	return internal !== undefined && text === comparableReply(internal) ? 'duplicate' : null;
}
