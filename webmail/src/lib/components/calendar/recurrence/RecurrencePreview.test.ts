import { render, screen, within } from '@testing-library/svelte/svelte5';
import { tick } from 'svelte';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { setLocale } from '$lib/i18n';
import RecurrencePreview from './RecurrencePreview.svelte';
import type { DelegateScope } from './preview';

const series = {
	calendarId: 'work', uid: 'weekly-sync', start: '20260112T090000Z',
	recurrenceRule: 'FREQ=WEEKLY;COUNT=5'
};
const delegate: DelegateScope = {
	calendarId: 'work', email: 'delegate@example.test', role: 'delegate',
	canViewPrivate: false, canRespondOnBehalf: true
};
const row = { uid: series.uid, recurrenceId: '20260119T090000Z' };

afterEach(() => setLocale('en'));

describe('RecurrencePreview', () => {
	it('shows the series UID and every conflicting exception without picking a winner', () => {
		render(RecurrencePreview, {
			series, delegate: null,
			overrides: [
				{ ...row, start: '20260119T100000Z' },
				{ ...row, status: 'cancelled' },
				{ ...row, uid: 'different' }
			]
		});
		const panel = screen.getByRole('region', { name: 'Recurring meeting preview' });
		expect(panel).toHaveAttribute('lang', 'en');
		expect(within(panel).getByText(series.uid)).toBeVisible();
		expect(screen.getByRole('status')).toHaveTextContent('Occurrences checked 5');
		expect(screen.getByRole('status')).toHaveTextContent('Exceptions to review 3');
		const list = screen.getByRole('list', { name: 'Exceptions' });
		const rows = within(list).getAllByRole('listitem');
		expect(rows).toHaveLength(3);
		expect(Array.from(rows[0].querySelectorAll('time'), time => time.dateTime)).toEqual([
			'2026-01-19T09:00:00.000Z', '2026-01-19T10:00:00.000Z'
		]);
		expect(rows[0]).toHaveTextContent('Duplicate RECURRENCE-ID');
		expect(rows[1]).toHaveTextContent('Cancelled');
		expect(rows[1]).toHaveTextContent('Duplicate RECURRENCE-ID');
		expect(rows[2]).toHaveTextContent('Orphaned exception');
		expect(rows[2]).not.toHaveTextContent('Duplicate');
		expect(screen.getByText('No delegate for this calendar')).toBeVisible();
		expect(within(panel).queryByRole('button')).toBeNull();
	});

	it('distinguishes a move between the two local 01:30 starts during a clock rollback', () => {
		const Formatter = Intl.DateTimeFormat;
		const local = vi.spyOn(Intl, 'DateTimeFormat').mockImplementation(function (
			locales?: Intl.LocalesArgument, options?: Intl.DateTimeFormatOptions
		) {
			return new Formatter(locales, { timeZone: 'America/New_York', ...options });
		});
		try {
			const start = '2026-11-01T05:30:00Z';
			render(RecurrencePreview, {
				series: { ...series, start },
				overrides: [{ uid: series.uid, recurrenceId: start, start: '2026-11-01T06:30:00Z' }]
			});
			const [original, moved] = screen.getByRole('listitem').querySelectorAll('time');
			expect(original).toHaveTextContent('01:30:00 GMT-4');
			expect(moved).toHaveTextContent('01:30:00 GMT-5');
		} finally {
			local.mockRestore();
		}
	});

	it('shows a move within the same second at the precision of the exception', () => {
		const start = '2026-01-12T09:00:00.125Z';
		render(RecurrencePreview, {
			series: { ...series, start },
			overrides: [{ uid: series.uid, recurrenceId: start, start: '2026-01-12T09:00:00.750Z' }]
		});
		const [original, moved] = screen.getByRole('listitem').querySelectorAll('time');
		expect(original).toHaveTextContent('.125');
		expect(moved).toHaveTextContent('.750');
	});

	it('distinguishes unverified occurrences from orphans and clears stale scope on a calendar change', async () => {
		const { rerender } = render(RecurrencePreview, {
			series: { ...series, recurrenceRule: 'FREQ=DAILY' },
			delegate, overrides: [{ ...row, recurrenceId: '20270119T090000Z' }]
		});
		expect(screen.getByRole('status')).toHaveTextContent('Occurrences checked 100');
		expect(screen.getByRole('listitem')).toHaveTextContent('Occurrence not verified');
		expect(screen.getByRole('listitem')).not.toHaveTextContent('Orphaned');
		expect(screen.getByText(delegate.email)).toBeVisible();
		expect(screen.getByText('Calendar delegate')).toBeVisible();
		expect(screen.getByText('View private events').parentElement).toHaveTextContent('Not allowed');
		expect(screen.getByText('Respond on your behalf').parentElement).toHaveTextContent('Allowed');

		await rerender({ series: { ...series, calendarId: 'personal' }, overrides: [] });
		expect(screen.queryByText(delegate.email)).toBeNull();
		expect(screen.getByText('Access not verified for this calendar')).toBeVisible();
		expect(screen.getByText('No exceptions')).toBeVisible();
		expect(screen.queryByRole('list')).toBeNull();
	});

	it('updates the accessible name, language and formal permission text in place', async () => {
		render(RecurrencePreview, { series, delegate, overrides: [row, row] });
		const panel = screen.getByRole('region');
		setLocale('zh');
		await tick();
		expect(panel).toHaveAttribute('lang', 'zh');
		expect(panel).toHaveAccessibleName('定期会议预览');
		expect(panel).toHaveTextContent('您可以在此查看权限');
		expect(screen.getAllByText('此 UID 下的 RECURRENCE-ID 重复')).toHaveLength(2);

		setLocale('de');
		await tick();
		expect(panel).toHaveAttribute('lang', 'de');
		expect(panel).toHaveAccessibleName('Vorschau der Terminserie');
		expect(panel).toHaveTextContent('Hier können Sie die Rechte prüfen');
		expect(screen.getAllByText('Doppelte RECURRENCE-ID für diese UID')).toHaveLength(2);
	});
});
