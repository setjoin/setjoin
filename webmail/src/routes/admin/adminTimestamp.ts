import { SvelteDate } from 'svelte/reactivity';

export function validCalendarDay(day: string): boolean {
	const date = new SvelteDate(day + 'T00:00:00Z');
	return Number.isFinite(date.getTime()) && date.toISOString().slice(0, 10) === day;
}

export function parseAdminTimestamp(value: unknown): number {
	if (typeof value !== 'string') return Number.NaN;
	const match = /^(\d{4}-\d{2}-\d{2})T(?:[01]\d|2[0-3]):[0-5]\d:[0-5]\d(?:\.\d+)?(?:Z|[+-](?:[01]\d|2[0-3]):[0-5]\d)$/.exec(value);
	return match && validCalendarDay(match[1]) ? Date.parse(value) : Number.NaN;
}
