import { SvelteDate } from 'svelte/reactivity';
import { localeCode, t } from '$lib/i18n';
import { escapeHtml, openPrintWindow } from '$lib/utils/printWindow';
import type { CalendarEvent } from '$lib/types/jmap';

// EVERY event field (title/location/description/attendee names) is user- or
// shared-calendar-controlled, so nothing is ever written raw — escapeHtml escapes
// every interpolated field.

const DATE_ONLY = /^\d{4}-\d{2}-\d{2}$/;

function startTime(iso: string): number {
	// Sort a floating calendar day at local midnight alongside timed events.
	return Date.parse(DATE_ONLY.test(iso) ? `${iso}T00:00:00` : iso);
}

function fmtDate(date: Date, dateOnly = false): string {
	return date.toLocaleDateString(localeCode(), {
		weekday: 'short', month: 'short', day: 'numeric', year: 'numeric',
		// ISO date-only strings parse at UTC midnight and have no local offset.
		timeZone: dateOnly ? 'UTC' : undefined
	});
}

function fmtTime(date: Date, showOffset: boolean): string {
	return date.toLocaleTimeString(localeCode(), {
		hour: '2-digit', minute: '2-digit', hourCycle: 'h23',
		timeZoneName: showOffset ? 'shortOffset' : undefined
	});
}

function whenLabel(ev: CalendarEvent): string {
	const start = new SvelteDate(ev.start);
	const startDay = fmtDate(start, DATE_ONLY.test(ev.start));
	if (ev.isAllDay) return `${startDay} (${t('calendar.print_all_day')})`;
	const end = ev.end ? new SvelteDate(ev.end) : null;
	// A repeated local hour can otherwise make the end appear earlier than the start.
	const showOffset = end !== null && start.getTimezoneOffset() !== end.getTimezoneOffset();
	const label = `${startDay}, ${fmtTime(start, showOffset)}`;
	if (!end) return label;
	const endDay = fmtDate(end);
	return `${label} – ${endDay === startDay ? '' : endDay + ', '}${fmtTime(end, showOffset)}`;
}

/**
 * Open a bare browser window and print an agenda of the given events. Must be
 * called synchronously from a user click so the popup blocker allows window.open.
 *
 * Pure client-side: `events` is already in memory (RLS-gated at JMAP) and should be
 * pre-filtered to the visible calendars + current view range by the caller. Every
 * field is escaped — no event text is ever written raw into the document.
 */
export function printAgenda(events: CalendarEvent[], title: string): void {
	const rows = events
		.slice()
		.sort((a, b) => startTime(a.start) - startTime(b.start))
		.map((ev) => {
			const attendees = (ev.attendees ?? [])
				.map((a) => a.name || a.email || '')
				.filter(Boolean)
				.join(', ');
			return `<tr>
  <th scope="row" class="sj-agenda-when">${escapeHtml(whenLabel(ev))}</th>
  <td>
    <div class="sj-agenda-title">${escapeHtml(ev.title || t('calendar.print_untitled'))}</div>
    ${ev.location ? `<div class="sj-agenda-loc">${escapeHtml(ev.location)}</div>` : ''}
    ${ev.description ? `<div class="sj-agenda-desc">${escapeHtml(ev.description)}</div>` : ''}
    ${attendees ? `<div class="sj-agenda-att">${escapeHtml(attendees)}</div>` : ''}
  </td>
</tr>`;
		})
		.join('\n');

	const body = rows
		? `<table class="sj-agenda" aria-labelledby="agenda-range">${rows}</table>`
		: `<p class="sj-agenda-empty">${escapeHtml(t('calendar.print_empty'))}</p>`;

	const doc = `<!doctype html>
<html lang="${localeCode()}">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>${escapeHtml(title)}</title>
<style>
  body { font-family: system-ui, sans-serif; color: #111; margin: 24px; }
  h1 { font-size: 18px; margin: 0 0 16px; }
  table.sj-agenda { width: 100%; border-collapse: collapse; }
  table.sj-agenda th, table.sj-agenda td { border-bottom: 1px solid #ccc; padding: 8px 10px; vertical-align: top; font-size: 13px; }
  .sj-agenda-when { text-align: start; font-weight: normal; color: #555; width: 220px; }
  .sj-agenda-title { font-weight: 600; }
  .sj-agenda-loc, .sj-agenda-att { font-size: 12px; color: #555; }
  .sj-agenda-desc { font-size: 12px; color: #333; white-space: pre-wrap; margin-top: 2px; }
  .sj-agenda-empty { color: #555; }
  @media screen and (max-width: 767px), print and (max-width: 30rem) {
    body { margin: 16px; overflow-wrap: anywhere; }
    table.sj-agenda { table-layout: fixed; }
    .sj-agenda-when { white-space: normal; width: 42%; }
  }
</style>
</head>
<body>
<main>
<h1 id="agenda-range">${escapeHtml(title)}</h1>
${body}
</main>
</body>
</html>`;

	openPrintWindow(doc);
}
