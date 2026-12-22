import type { BookingSlot } from '$lib/api/publicBooking';

/** Seven calendar days in the visitor's zone, even over a 23- or 25-hour day. */
export function localWeek(anchor: number, offset: number) {
	const day = new Date(anchor);
	day.setHours(0, 0, 0, 0);
	const start = day.setDate(day.getDate() + offset * 7);
	const end = new Date(day.getFullYear(), day.getMonth(), day.getDate() + 7).getTime();
	return { start, end };
}

/** The server wants inclusive dates in the page's zone. The first and last
 * instants displayed can span eight page dates. Trim by start after reading. */
export function queryDates(week: ReturnType<typeof localWeek>, zone: string, locale: string) {
	const formatter = new Intl.DateTimeFormat(locale, {
		timeZone: zone, calendar: 'gregory', numberingSystem: 'latn',
		year: 'numeric', month: '2-digit', day: '2-digit'
	});
	function dateKey(ms: number) {
		const parts = formatter.formatToParts(ms);
		return ['year', 'month', 'day'].map((type) => parts.find((p) => p.type === type)?.value).join('-');
	}
	return { from: dateKey(week.start), to: dateKey(week.end - 1) };
}

export function bookingTimes(locale: string) {
	const day = new Intl.DateTimeFormat(locale, { dateStyle: 'full' });
	const date = new Intl.DateTimeFormat(locale, { dateStyle: 'medium' });
	const options = { hourCycle: 'h23', hour: '2-digit', minute: '2-digit' } as const;
	const time = new Intl.DateTimeFormat(locale, options);
	const withOffset = new Intl.DateTimeFormat(locale, { ...options, timeZoneName: 'shortOffset' });

	function interval(slot: BookingSlot) {
		const start = new Date(slot.start);
		const end = new Date(slot.end);
		const first = start.getTimezoneOffset() === end.getTimezoneOffset() ? time : withOffset;
		const lastDay = day.format(start) === day.format(end) ? '' : day.format(end) + ' ';
		return `${day.format(start)} · ${first.format(start)} – ${lastDay}${withOffset.format(end)}`;
	}

	function group(slots: BookingSlot[]) {
		const days = new Map<string, BookingSlot[]>();
		for (const slot of slots) {
			const key = day.format(Date.parse(slot.start));
			const entries = days.get(key) ?? [];
			entries.push(slot);
			days.set(key, entries);
		}
		return Array.from(days, ([label, entries]) => {
			// During the autumn clock change, keep both choices distinguishable.
			const clocks = new Set(entries.map((slot) => time.format(Date.parse(slot.start))));
			const clock = clocks.size === entries.length ? time : withOffset;
			return {
				label,
				choices: entries.map((slot) => ({ slot, time: clock.format(Date.parse(slot.start)) }))
			};
		});
	}

	return { date, interval, group };
}
