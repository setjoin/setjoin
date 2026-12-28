import { render, screen, within } from '@testing-library/svelte/svelte5';
import { tick } from 'svelte';
import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import { setLocale } from '$lib/i18n';
import type { AvailabilityWindow } from '$lib/types/jmap';
import FreeBusyGrid from './FreeBusyGrid.svelte';
import { copy } from './copy';

const event = {
	start: '2028-02-29T09:37:00Z',
	end: '2028-02-29T09:51:00Z',
	privacy: 'private',
	title: 'Restricted appointment',
	notes: 'Confidential agenda',
	attendees: ['Hidden attendee']
};
const availability: AvailabilityWindow = {
	start: '2028-02-29T09:00:00Z',
	end: '2028-02-29T10:00:00Z',
	people: [{ index: 0, state: 'known', busy: [event] }]
};

describe('FreeBusyGrid', () => {
	beforeEach(() => setLocale('en'));
	afterEach(() => setLocale('en'));

	it('shows only UTC slots and group status, including in accessible names and attributes', () => {
		const { container } = render(FreeBusyGrid, { props: { availability } });
		const region = screen.getByRole('region', { name: copy.en.title });
		const list = within(region).getByRole('list', { name: /February 29, 2028/ });
		const slots = within(list).getAllByRole('listitem');
		expect(slots).toHaveLength(2);
		expect(slots[0]).toHaveTextContent('09:00–09:30');
		expect(slots[0]).toHaveTextContent('Free');
		expect(slots[1]).toHaveTextContent('09:30–10:00');
		expect(slots[1]).toHaveTextContent('Busy');
		for (const detail of [event.title, event.notes, ...event.attendees, '09:37', '09:51']) {
			expect(container.innerHTML).not.toContain(detail);
		}
	});

	it('removes previous slots when access is unknown, invalid or cleared', async () => {
		const { rerender } = render(FreeBusyGrid, { props: { availability } });
		expect(screen.getAllByRole('listitem')).toHaveLength(2);
		await rerender({ availability: { ...availability, people: [{ index: 0, state: 'unknown' }] } });
		expect(screen.queryByRole('list')).toBeNull();
		expect(screen.getByRole('status')).toHaveTextContent(copy.en.unavailable);
		await rerender({ availability: { ...availability, end: event.notes } });
		expect(screen.queryByText(event.notes)).toBeNull();
		expect(screen.queryByRole('list')).toBeNull();
		await rerender({ availability: null });
		expect(screen.getByRole('status')).toHaveTextContent(copy.en.unavailable);
		await rerender({ availability, slotMinutes: 60 });
		expect(screen.getByRole('listitem')).toHaveTextContent('Busy');
	});

	it('updates date, status and formal privacy copy on a live locale change', async () => {
		render(FreeBusyGrid, { props: { availability } });
		setLocale('zh');
		await tick();
		expect(screen.getByRole('region', { name: copy.zh.title })).toHaveTextContent('您');
		expect(screen.getByRole('list', { name: /2月29日/ })).toHaveTextContent('忙碌');
		setLocale('de');
		await tick();
		expect(screen.getByRole('region', { name: copy.de.title })).toHaveTextContent('Sie');
		expect(screen.getByRole('list', { name: /29\. Februar/ })).toHaveTextContent('Belegt');
		expect(screen.getByText('Frei')).toBeVisible();
	});

	it('marks midnight and keeps day labels independent between instances', () => {
		const overnight = {
			...availability,
			start: '2028-02-29T23:30:00Z',
			end: '2028-03-01T00:30:00Z'
		};
		render(FreeBusyGrid, { props: { availability: overnight } });
		render(FreeBusyGrid, { props: { availability } });
		expect(screen.getByText(/next day/)).toHaveTextContent('23:30–00:00');
		expect(screen.getByRole('list', { name: /March 1, 2028/ })).toHaveTextContent('00:00–00:30');
		const ids = screen.getAllByRole('heading').map(heading => heading.id);
		expect(new Set(ids).size).toBe(ids.length);
	});
});
