// Pure calendar formatting helpers — kept out of the .svelte component so the
// CSS-injection guard (safeColor) and the timezone day-key (localDayKey) are
// unit-testable without a DOM.

import { SvelteDate } from 'svelte/reactivity';

// cal.color is unconstrained `text` and, for a SHARED calendar, set by another
// user (attacker-controlled). It is interpolated into inline
// style="background:{...}" — Svelte escapes the attribute quote but not the CSS
// grammar inside it, so a value like
// 'red;position:fixed;inset:0;width:100vw;height:100vh' would inject arbitrary
// declarations (overlay/clickjacking) and url() would leak the viewer's IP.
// Only #hex passes; anything else falls back to the design-system token.
const HEX_COLOR = /^#(?:[0-9a-f]{3}|[0-9a-f]{4}|[0-9a-f]{6}|[0-9a-f]{8})$/i;

export function safeColor(c: string | undefined | null): string {
	return c && HEX_COLOR.test(c.trim()) ? c.trim() : 'var(--app-calendar)';
}

// The event's LOCAL calendar day. start_at is TIMESTAMPTZ rendered with offset;
// a UTC date slice (substring(0,10) / toISOString()) is off-by-one for a
// negative-UTC-offset user (an evening event renders under the next UTC day).
// Month/week views already group by local start date, so keying the
// day view locally keeps all three views in agreement.
export function localDayKey(d: Date): string {
	const y = String(d.getFullYear()).padStart(4, '0');
	const m = String(d.getMonth() + 1).padStart(2, '0');
	const day = String(d.getDate()).padStart(2, '0');
	return `${y}-${m}-${day}`;
}

/** A datetime-local control has no offset. Use both parts of the same local clock. */
export function localMinute(date: Date): string {
	return `${localDayKey(date)}T${date.toTimeString().slice(0, 5)}`;
}

/** Reject normalized dates and DST gaps. Keep the exact instant (including
 * seconds and the autumn fold) when an existing value was not edited. */
export function readLocalMinute(value: string, original?: string): Date | null {
	if (!/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}$/.test(value) || value.startsWith('0000')) return null;
	if (original) {
		const date = new SvelteDate(original);
		if (localMinute(date) === value) return date;
	}
	const date = new SvelteDate(value);
	return localMinute(date) === value ? date : null;
}
