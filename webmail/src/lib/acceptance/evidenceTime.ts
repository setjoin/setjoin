import { SvelteDate } from 'svelte/reactivity';

/** Require an explicit offset and reject calendar days normalized by Date.parse. */
export function instant(iso: string): number {
	if (typeof iso !== 'string') return NaN;
	const match = /^(\d{4}-\d{2}-\d{2})T([01]\d|2[0-3]):[0-5]\d:[0-5]\d(?:\.\d{1,9})?(?:Z|[+-](?:[01]\d|2[0-3]):[0-5]\d)$/.exec(iso);
	if (!match) return NaN;
	const day = new SvelteDate(match[1] + 'T00:00:00Z');
	if (!Number.isFinite(day.getTime()) || !day.toISOString().startsWith(match[1])) return NaN;
	return Date.parse(iso);
}

// Compare against a deadline without dropping the last six fractional digits.
export function compareInstants(left: string, right: string | number, graceMs = 0): number {
	const delta = instant(left) - (typeof right === 'number' ? right : instant(right)) - graceMs;
	if (delta !== 0) return delta;
	const remainder = (iso: string) => Number((/\.\d{3}(\d+)/.exec(iso)?.[1] ?? '').padEnd(6, '0'));
	return remainder(left) - (typeof right === 'number' ? 0 : remainder(right));
}
