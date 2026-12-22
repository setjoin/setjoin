import { afterEach, describe, expect, it, vi } from 'vitest';
import { setLocale, switchLocale } from '$lib/i18n';
import { printAgenda } from '$lib/calendar/printAgenda';
import { printMessage } from '$lib/mail/printMessage';
import type { CalendarEvent, Email } from '$lib/types/jmap';

const message: Email = {
	id: 'sample',
	mailboxIds: {},
	subject: 'Status <May> & June',
	from: [{ name: 'Sample sender', email: 'sender@example.test' }],
	receivedAt: '2026-05-01T09:00:00Z',
	bodyText: 'First line\nSecond line <literal>'
};

// Capture the real output at the browser boundary. No printer or real window is opened.
function preview(open: () => void): Document {
	const write = vi.fn();
	const close = vi.fn();
	const listen = vi.fn();
	vi.spyOn(window, 'open').mockReturnValue({
		document: { write, close },
		addEventListener: listen
	} as unknown as Window);
	open();
	expect(write).toHaveBeenCalledOnce();
	expect(close).toHaveBeenCalledOnce();
	expect(listen).toHaveBeenCalledWith('load', expect.any(Function), { once: true });
	return new DOMParser().parseFromString(write.mock.calls[0][0] as string, 'text/html');
}

function expectDocument(doc: Document, lang: string, title: string) {
	expect(doc.documentElement.lang).toBe(lang);
	expect(doc.title).toBe(title);
	expect(doc.querySelector('meta[name="viewport"]')?.getAttribute('content')).toContain('width=device-width');
	expect(doc.querySelectorAll('main')).toHaveLength(1);
	expect(doc.querySelector('main h1')?.textContent).toBe(title);
	expect(doc.querySelector('script')).toBeNull();
}

describe('print document semantics and contents', () => {
	afterEach(() => {
		vi.restoreAllMocks();
		setLocale('en');
	});

	it('retains the sender, date and escaped plain body under the message heading', () => {
		const doc = preview(() => printMessage(message));
		expectDocument(doc, 'en-US', 'Status <May> & June');
		const main = doc.querySelector('main')!;
		expect(main.textContent).toContain('Sample sender <sender@example.test>');
		expect(main.textContent).toContain(new Date('2026-05-01T09:00:00Z').toLocaleString());
		expect(main.querySelector('pre')?.textContent).toBe(message.bodyText);
		expect(main.textContent?.match(/First line/g)).toHaveLength(1);
		expect(main.querySelector('literal')).toBeNull();
	});

	it.each([
		['en', 'en-US', '(no subject)'],
		['de', 'de-DE', '(kein Betreff)'],
		['zh', 'zh-CN', '（无主题）']
	] as const)('prints an empty subject in the active %s catalog', async (locale, lang, title) => {
		await switchLocale(locale);
		const doc = preview(() => printMessage({ ...message, subject: '' }));
		expectDocument(doc, lang, title);
		expect(doc.querySelector('main pre')?.textContent).toBe(message.bodyText);
	});

	it('preserves the sanitized HTML branch without duplicating the text alternative', () => {
		setLocale('de');
		const doc = preview(() => printMessage({ ...message, bodyHTML: '<p>Freitag <strong>12</strong></p>' }));
		expectDocument(doc, 'de-DE', 'Status <May> & June');
		expect(doc.querySelector('main strong')?.textContent).toBe('12');
		expect(doc.body.textContent).not.toContain('First line');
		expect(doc.querySelector('meta[http-equiv="Content-Security-Policy"]')?.getAttribute('content'))
			.toBe("default-src 'none'; style-src 'unsafe-inline'; img-src data: blob:");
	});

	it('names the empty range without fabricating appointment rows', () => {
		setLocale('zh');
		const doc = preview(() => printAgenda([], '五月日程'));
		expectDocument(doc, 'zh-CN', '五月日程');
		expect(doc.querySelector('main p')?.textContent).toMatch(/日程|活动/);
		expect(doc.querySelector('tr')).toBeNull();
	});

	it('reads each time before the corresponding event, in order, without changing the source', () => {
		const entries: CalendarEvent[] = [
			{ calendarId: 'one', id: 'later', start: '2026-05-02T12:00:00Z', title: 'Second', isAllDay: true },
			{
				calendarId: 'one', id: 'early', start: '2026-05-01T12:00:00Z', end: '2026-05-01T13:00:00Z',
				title: 'Review <A>', location: 'Room B', description: 'One & two',
				attendees: [{ name: 'Reviewer', email: 'reviewer@example.test' }]
			}
		];
		const doc = preview(() => printAgenda(entries, 'May 1–2 <Agenda>'));
		expectDocument(doc, 'en-US', 'May 1–2 <Agenda>');
		const rows = doc.querySelectorAll('main table tr');
		expect(rows).toHaveLength(2);
		const time = rows[0].querySelector('th[scope="row"]');
		expect(time?.textContent).toMatch(/2026.*–/);
		expect(rows[0].firstElementChild).toBe(time);
		expect(rows[0].textContent).toMatch(/Review <A>\s+Room B\s+One & two\s+Reviewer/);
		expect(rows[1].textContent).toMatch(/all day.*Second/is);
		expect(entries.map(e => e.id)).toEqual(['later', 'early']);
	});

	it('leaves the current document alone when a popup is unavailable', () => {
		vi.spyOn(window, 'open').mockReturnValue(null);
		const write = vi.spyOn(document, 'write');
		printAgenda([], 'Empty calendar');
		printMessage(message);
		expect(write).not.toHaveBeenCalled();
	});
});
