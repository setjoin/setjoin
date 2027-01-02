import { SvelteDate } from 'svelte/reactivity';
import { describe, expect, it, vi } from 'vitest';
import type { CalendarEvent } from '$lib/types/jmap';
import { openPrintWindow } from '$lib/utils/printWindow';
import { printAgenda } from './printAgenda';

vi.mock('$lib/i18n', () => ({
	localeCode: () => 'en-US',
	t: (key: string) => key
}));
vi.mock('$lib/utils/printWindow', async (importOriginal) => ({
	...await importOriginal<typeof import('$lib/utils/printWindow')>(),
	openPrintWindow: vi.fn()
}));

function event(start: string, end: string, isAllDay = false): CalendarEvent {
	return { id: start, calendarId: 'cal', title: 'Review', start, end, isAllDay } as CalendarEvent;
}

function printedTimes(...events: CalendarEvent[]): string[] {
	vi.mocked(openPrintWindow).mockClear();
	printAgenda(events, 'Agenda');
	expect(openPrintWindow).toHaveBeenCalledTimes(1);
	const html = vi.mocked(openPrintWindow).mock.calls[0][0];
	return Array.from(html.matchAll(/<th scope="row" class="sj-agenda-when">([^<]*)<\/th>/g), m => m[1]);
}

describe('printed agenda times', () => {
	it('shows both local dates across midnight and uses 00 for midnight', () => {
		expect(printedTimes(event('2026-06-01T23:30:00', '2026-06-02T00:00:00')))
			.toEqual(['Mon, Jun 1, 2026, 23:30 – Tue, Jun 2, 2026, 00:00']);
	});

	it('prints and sorts a date-only event between the previous evening and the same morning', () => {
		expect(printedTimes(
			event('2026-06-01T00:15:00', '2026-06-01T01:00:00'),
			event('2026-06-01', '2026-06-02', true),
			event('2026-05-31T23:00:00', '2026-05-31T23:45:00')
		)).toEqual([
			'Sun, May 31, 2026, 23:00 – 23:45',
			'Mon, Jun 1, 2026 (calendar.print_all_day)',
			'Mon, Jun 1, 2026, 00:15 – 01:00'
		]);
	});

	it('distinguishes the repeated hour in America/New_York', () => {
		const start = '2026-11-01T01:45:00-04:00';
		const end = '2026-11-01T01:15:00-05:00';
		const from = new SvelteDate(start);
		const to = new SvelteDate(end);
		const labels = printedTimes(event(start, end));
		if (from.getTimezoneOffset() !== to.getTimezoneOffset()) {
			expect(labels).toEqual(['Sun, Nov 1, 2026, 01:45 GMT-4 – 01:15 GMT-5']);
		} else {
			expect(labels).toEqual([expect.stringContaining(from.toTimeString().slice(0, 5))]);
			expect(labels[0]).toContain(to.toTimeString().slice(0, 5));
			expect(labels[0]).not.toContain('GMT');
		}
	});
});
