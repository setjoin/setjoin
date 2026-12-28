import { fireEvent, render, screen } from '@testing-library/svelte/svelte5';
import { tick } from 'svelte';
import { afterEach, describe, expect, it } from 'vitest';
import { localeCode, setLocale } from '$lib/i18n';
import RoomBookingPreview from './RoomBookingPreview.svelte';
import { copy } from './copy';
import type { BookingScope, BookingSnapshot } from './roomBooking';

const scope: BookingScope = { scopeKey: 'viewer-v4', roomListId: 'east', roomIds: ['oak'] };
const original = { start: '2026-12-03T10:00Z', end: '2026-12-03T11:00Z' };
const replacement = { start: '2026-12-11T23:30Z', end: '2026-12-12T00:30Z' };
const cancelled = { start: '2026-12-17T10:00Z', end: '2026-12-17T11:00Z' };
const availability = {
	resourceId: 'oak',
	coverage: { start: '2026-12-01T00:00Z', end: '2027-01-01T00:00Z' },
	busy: [replacement, cancelled]
};
const booking: BookingSnapshot = {
	scopeKey: scope.scopeKey, roomListId: scope.roomListId,
	resource: { id: 'oak', resourceType: 'room', name: 'Oak Hall', capacity: 12 },
	quantity: 12, availability,
	occurrences: [
		{ kind: 'moved', original, replacement },
		{ kind: 'cancelled', original: cancelled }
	]
};

afterEach(() => setLocale('en'));

describe('RoomBookingPreview', () => {
	it('shows both dates of a move, marks the collision and excludes the cancelled date', () => {
		render(RoomBookingPreview, { scope, booking });
		expect(screen.getByRole('heading', { name: /Oak Hall/ })).toBeVisible();
		expect(screen.getByRole('status')).toHaveTextContent(copy.en.conflict);
		const [move, cancellation] = screen.getAllByRole('listitem');
		const format = new Intl.DateTimeFormat(localeCode(), { dateStyle: 'medium' });
		for (const time of [original.start, replacement.start, replacement.end]) {
			expect(move).toHaveTextContent(format.format(Date.parse(time)));
		}
		expect(move).toHaveTextContent(copy.en.replacement);
		expect(move).toHaveTextContent(copy.en.overlap);
		expect(cancellation).toHaveTextContent(copy.en.cancelled);
		expect(cancellation).not.toHaveTextContent(copy.en.overlap);
	});

	it('removes the previous name, counts and dates immediately on scope loss', async () => {
		const { rerender } = render(RoomBookingPreview, { scope, booking });
		const panel = screen.getByRole('region');
		await rerender({ scope: { ...scope, roomIds: [] } });
		expect(panel).not.toHaveTextContent('Oak Hall');
		expect(panel).not.toHaveTextContent(copy.en.capacity);
		expect(screen.queryByRole('list')).toBeNull();
		expect(screen.getByRole('status')).toHaveTextContent(copy.en.unavailable);
		await rerender({ scope: { ...scope, scopeKey: 'viewer-v5' } });
		expect(panel).not.toHaveTextContent('Oak Hall');
		await rerender({ scope, booking: null });
		expect(screen.getByRole('status')).toHaveTextContent(copy.en.unavailable);
	});

	it('reports simultaneous problems and reacts to corrected quantity and coverage', async () => {
		const single: BookingSnapshot = {
			...booking, quantity: 13, occurrences: [{ kind: 'scheduled', original: replacement }]
		};
		const { rerender } = render(RoomBookingPreview, { scope, booking: single });
		const status = screen.getByRole('status');
		expect(status).toHaveTextContent(copy.en.overCapacity);
		expect(status).toHaveTextContent(copy.en.conflict);
		expect(screen.getByText('13')).toBeVisible();
		expect(screen.getByText('12')).toBeVisible();
		await rerender({ booking: { ...single, quantity: 12, availability: null } });
		expect(status).toHaveTextContent(copy.en.unavailable);
		await rerender({ booking: { ...single, quantity: 12, availability: { ...availability, busy: [] } } });
		expect(status).toHaveTextContent(copy.en.clear);
		expect(screen.getByRole('list', { name: copy.en.requested })).toBeVisible();
	});

	it('keeps formal copy and disclosure state across locale switches, then restores focus on revocation', async () => {
		const series: BookingSnapshot = {
			...booking,
			occurrences: Array.from({ length: 7 }, (_, index) => ({
				kind: 'cancelled' as const,
				original: {
					start: '2026-12-0' + (index + 1) + 'T10:00Z',
					end: '2026-12-0' + (index + 1) + 'T11:00Z'
				}
			}))
		};
		const { rerender } = render(RoomBookingPreview, { scope, booking: series });
		const button = screen.getByRole('button', { name: copy.en.showAll });
		expect(screen.getByRole('status')).toHaveTextContent(copy.en.allCancelled);
		expect(screen.getAllByRole('listitem')).toHaveLength(6);
		expect(button).toHaveAttribute('aria-controls', screen.getByRole('list').id);
		button.focus();
		await fireEvent.click(button);
		for (const language of ['zh', 'de'] as const) {
			setLocale(language);
			await tick();
			expect(screen.getByRole('region')).toHaveAttribute('lang', language);
			expect(button).toHaveAccessibleName(copy[language].showLess);
			expect(button).toHaveAttribute('aria-expanded', 'true');
			expect(screen.getAllByRole('listitem')).toHaveLength(7);
			expect(button).toHaveFocus();
		}
		await rerender({ scope: null });
		expect(screen.getByRole('region')).toHaveFocus();
		expect(screen.queryByRole('button')).toBeNull();
		expect(screen.getByRole('status')).toHaveTextContent('Bitte prüfen Sie');
		setLocale('zh');
		await tick();
		expect(screen.getByRole('status')).toHaveTextContent('请您');
	});
});
