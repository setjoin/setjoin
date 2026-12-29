import { fireEvent, render, screen, within } from '@testing-library/svelte/svelte5';
import { tick } from 'svelte';
import { fromStore, writable } from 'svelte/store';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { setLocale } from '$lib/i18n';
import type { AvailabilityInterval } from '$lib/types/jmap';
import CalendarRoomConflictPanel, { type RoomConflicts } from './CalendarRoomConflictPanel.svelte';
import source from './CalendarRoomConflictPanel.svelte?raw';

function interval(start: string, end: string): AvailabilityInterval {
	return { start: '2026-12-03T' + start + ':00Z', end: '2026-12-03T' + end + ':00Z' };
}

const later = interval('11:00', '11:30');
const alternative = { ...later, available: true };
const conflicts: RoomConflicts = {
	roomName: 'Cedar',
	capacity: 8,
	attendeeCount: 8,
	requested: interval('10:00', '10:30'),
	setupMinutes: 15,
	teardownMinutes: 10,
	nowMs: Date.parse('2026-12-03T08:00:00Z'),
	busy: [interval('10:15', '10:30')],
	alternatives: [alternative]
};

function setup(overrides: Partial<RoomConflicts> = {}) {
	const onSelect = vi.fn<(slot: AvailabilityInterval) => void>();
	const result = render(CalendarRoomConflictPanel, { conflicts: { ...conflicts, ...overrides }, onSelect });
	return { ...result, onSelect };
}

afterEach(() => setLocale('en'));

describe('CalendarRoomConflictPanel', () => {
	it('pads wrapped actions and preserves conflict and status boundaries in forced colors', () => {
		const sheet = new CSSStyleSheet();
		sheet.replaceSync(source.split('<style>')[1].split('</style>')[0]);
		const button = Array.from(sheet.cssRules).find((rule): rule is CSSStyleRule =>
			rule instanceof CSSStyleRule && rule.selectorText === '.room-conflict :global(button)');
		expect(button?.style).toMatchObject({
			height: 'auto', paddingBlock: 'var(--space-1)', whiteSpace: 'normal'
		});
		const forced = Array.from(sheet.cssRules).find((rule): rule is CSSMediaRule =>
			rule instanceof CSSMediaRule && rule.conditionText === '(forced-colors: active)');
		const rules = Array.from(forced?.cssRules ?? []).filter(rule => rule instanceof CSSStyleRule);
		const style = (selector: string) => rules.find(rule => rule.selectorText.split(', ').includes(selector))?.style;
		expect(style('strong')?.border).toBe('1px solid buttonborder');
		expect(style("[role='status']")?.border).toBe('1px solid buttonborder');
		expect(style("[role='status']::before")?.border).toBe('1px solid canvastext');
	});

	it('isolates the room name, shows capacity and distinguishes all three kinds of overlap', () => {
		setup({
			roomName: '  \u202eCe\u0000d\u2067ar\u0085\u2028  ',
			busy: [interval('09:30', '10:00'), interval('10:00', '10:30'), interval('10:30', '11:00')]
		});
		const panel = screen.getByRole('region', { name: 'Room conflicts' });
		expect(panel.querySelector('bdi[dir="auto"]')?.textContent).toBe('Cedar');
		expect(screen.getByText('Setup').nextElementSibling).toHaveTextContent('15 min');
		expect(screen.getByText('Teardown').nextElementSibling).toHaveTextContent('10 min');
		expect(screen.getByText('Capacity').nextElementSibling).toHaveTextContent('8');
		expect(screen.getByText('Attendees').nextElementSibling).toHaveTextContent('8');
		const list = screen.getByRole('list', { name: 'Conflicting reservations' });
		const rows = within(list).getAllByRole('listitem');
		expect(rows).toHaveLength(3);
		expect(rows[0]).toHaveTextContent(/Setup overlap$/);
		expect(rows[1]).toHaveTextContent(/Double booking$/);
		expect(rows[2]).toHaveTextContent(/Teardown overlap$/);
		expect(list.querySelectorAll('strong')).toHaveLength(3);
		expect(screen.getByText(/No suitable alternative/)).toBeVisible();
	});

	it('reports every affected segment for one reservation spanning the meeting', () => {
		setup({ busy: [interval('09:59', '10:31')] });
		const row = within(screen.getByRole('list', { name: 'Conflicting reservations' })).getByRole('listitem');
		expect(row).toHaveTextContent(/Double booking.*Setup overlap.*Teardown overlap/);
	});

	it.each([
		[interval('09:30', '09:46'), 'Setup overlap'],
		[interval('10:39', '10:45'), 'Teardown overlap']
	] as const)('offers a resolution for a buffer-only conflict with %j', (hold, reason) => {
		setup({ busy: [hold] });
		expect(screen.getByText(reason)).toBeVisible();
		expect(screen.queryByText('Double booking')).toBeNull();
		expect(screen.getByRole('button', { name: /Use this time/ })).toBeEnabled();
	});

	it('allows touching endpoints and never offers a change for a clear request', async () => {
		const { rerender } = setup({ busy: [interval('09:00', '09:45'), interval('10:40', '11:00')] });
		const status = screen.getByRole('status');
		expect(status).toHaveTextContent('No room conflicts found.');
		expect(screen.queryByRole('button')).toBeNull();
		await rerender({ conflicts: {
			...conflicts, setupMinutes: 0, teardownMinutes: 0,
			busy: [interval('09:59', '10:00'), interval('10:30', '10:31')]
		} });
		expect(status).toHaveTextContent('No room conflicts found.');
		expect(screen.queryByRole('list')).toBeNull();
	});

	it('checks both buffers, duration, clock and availability before suggesting a time', async () => {
		const { onSelect } = setup({
			busy: [
				...conflicts.busy, interval('10:40', '10:45'), interval('11:40', '11:45'),
				{ start: '2026-12-03T15:00:00+02:00', end: '2026-12-03T15:30:00+02:00' }
			],
			alternatives: [
				alternative,
				{ ...interval('10:59', '11:29'), available: true },
				{ ...interval('11:01', '11:31'), available: true },
				{ ...interval('13:00', '13:30'), available: true },
				{ ...interval('14:00', '14:15'), available: true },
				{ ...interval('08:10', '08:40'), available: true },
				{ ...interval('09:00', '09:30'), available: false },
				{ ...alternative, start: '2026-12-03T11:00:00' }
			]
		});
		const button = screen.getByRole('button');
		expect(button).toHaveAccessibleName(/Use this time .*:\d\d.*GMT/);
		expect(button).toHaveAttribute('type', 'button');
		expect(onSelect).not.toHaveBeenCalled();
		await fireEvent.click(button);
		expect(onSelect).toHaveBeenCalledExactlyOnceWith(later);
	});

	it('refuses contradictory offers for the same instant even across offsets', () => {
		setup({ alternatives: [alternative, {
			start: '2026-12-03T12:00:00+01:00', end: '2026-12-03T12:30:00+01:00', available: false
		}] });
		expect(screen.queryByRole('button')).toBeNull();
		expect(screen.getByText(/No suitable alternative/)).toBeVisible();
	});

	it('keeps an unknown capacity distinct from an empty booking calendar', () => {
		setup({ busy: [], capacity: null });
		expect(screen.getByText('Capacity').nextElementSibling).toHaveTextContent('Unknown');
		expect(screen.getByRole('status')).toHaveTextContent('Please check the room capacity.');
		expect(screen.getByRole('status')).not.toHaveTextContent(/No room conflicts/);
		expect(screen.queryByRole('button')).toBeNull();
	});

	it.each([[7, /larger room/], [0, /larger room/], [null, /check the room capacity/]] as const)(
		'blocks same-room alternatives for capacity %s', (capacity, message) => {
			setup({ capacity });
			expect(screen.getByRole('status')).toHaveTextContent(message);
			expect(screen.getByText('Double booking')).toBeVisible();
			expect(screen.queryByRole('button')).toBeNull();
		}
	);

	it.each([
		{ roomName: '\u202e\n' }, { capacity: NaN }, { attendeeCount: -1 }, { nowMs: Infinity },
		{ capacity: 2_147_483_648 }, { attendeeCount: 2_147_483_648 },
		{ setupMinutes: 0.5 }, { teardownMinutes: -1 }, { setupMinutes: 1441 },
		{ requested: interval('10:30', '10:30') }, { busy: [interval('10:30', '10:10')] },
		{ busy: [{ ...later, start: '2026-02-30T10:00:00Z' }] },
		{ busy: [{ ...later, end: '2026-12-03T12:00:00' }] },
		{ busy: Array<AvailabilityInterval>(257).fill(later) },
		{ alternatives: Array<typeof alternative>(65).fill(alternative) }
	])('withholds incomplete or malformed snapshots %#', invalid => {
		setup(invalid);
		expect(screen.getByRole('status')).toHaveTextContent(/unavailable/);
		expect(screen.queryByRole('button')).toBeNull();
		expect(screen.queryByText('Cedar')).toBeNull();
	});

	it('keeps one status node, clears stale details and moves focus before losing either action', async () => {
		const onRetry = vi.fn();
		const { rerender } = setup();
		const panel = screen.getByRole('region');
		const status = screen.getByRole('status');
		screen.getByRole('button').focus();
		await rerender({ conflicts: null, onRetry });
		expect(panel).toHaveFocus();
		expect(screen.getByRole('status')).toBe(status);
		expect(status).toHaveTextContent(/unavailable/);
		expect(panel).not.toHaveTextContent(/Cedar|Double booking|Use this time/);
		const retry = screen.getByRole('button', { name: 'Try again' });
		await fireEvent.click(retry);
		expect(onRetry).toHaveBeenCalledOnce();
		retry.focus();
		await rerender({ conflicts });
		expect(panel).toHaveFocus();
		expect(status).toHaveTextContent(/occupied/);
		screen.getByRole('button').focus();
		await rerender({ onSelect: undefined });
		expect(panel).toHaveFocus();
		expect(screen.queryByRole('button')).toBeNull();
	});

	it('moves focus before disabling, suppresses repeated clicks and ignores a stale failure', async () => {
		let reject!: (err: Error) => void;
		const onSelect = vi.fn(() => new Promise<void>((_, fail) => { reject = fail; }));
		const { rerender } = render(CalendarRoomConflictPanel, { conflicts, onSelect });
		const button = screen.getByRole('button');
		button.focus();
		await fireEvent.click(button);
		expect(screen.getByRole('region')).toHaveFocus();
		expect(button).toBeDisabled();
		await fireEvent.click(button);
		expect(onSelect).toHaveBeenCalledOnce();
		await rerender({ conflicts: null });
		reject(new Error('private detail'));
		await tick();
		expect(screen.getByRole('status')).toHaveTextContent(/unavailable/);
		expect(screen.getByRole('status')).not.toHaveTextContent(/failed|private detail|wait/);
	});

	it('keeps a pending selection locked when only the retry callback changes', async () => {
		const request = Promise.withResolvers<void>();
		const onSelect = vi.fn(() => request.promise);
		const retry = fromStore(writable<() => void>(() => {}));
		const { rerender } = render(CalendarRoomConflictPanel, { props: {
			conflicts, onSelect, get onRetry() { return retry.current; }
		} });
		const button = screen.getByRole('button');
		await fireEvent.click(button);
		retry.current = vi.fn();
		await tick();
		expect(button).toBeDisabled();
		await rerender({ onRetry: vi.fn() });
		expect(button).toBeDisabled();
		await fireEvent.click(button);
		expect(onSelect).toHaveBeenCalledOnce();
		request.resolve();
		await request.promise;
		await tick();
		expect(button).toBeEnabled();
	});

	it('clears pending selection feedback when the callback is revoked without a new snapshot', async () => {
		const request = Promise.withResolvers<void>();
		const select = fromStore(writable<(() => Promise<void>) | undefined>(() => request.promise));
		render(CalendarRoomConflictPanel, { props: { conflicts, get onSelect() { return select.current; } } });
		const status = screen.getByRole('status');
		await fireEvent.click(screen.getByRole('button'));
		expect(status).toHaveTextContent('Please wait…');
		select.current = undefined;
		await tick();
		expect(screen.queryByRole('button')).toBeNull();
		expect(status).not.toHaveTextContent('Please wait…');
		request.reject(new Error('obsolete'));
		await Promise.allSettled([request.promise]);
		await tick();
		expect(status).not.toHaveTextContent(/wait|failed/);
	});

	it('lets a replacement retry run immediately and ignores the previous rejection', async () => {
		const previous = Promise.withResolvers<void>();
		const current = Promise.withResolvers<void>();
		const { rerender } = render(CalendarRoomConflictPanel, { conflicts: null, onRetry: () => previous.promise });
		const status = screen.getByRole('status');
		const button = screen.getByRole('button');
		await fireEvent.click(button);
		expect(button).toBeDisabled();
		await rerender({ onSelect: vi.fn() });
		expect(button).toBeDisabled();
		await rerender({ onRetry: () => current.promise });
		expect(button).toBeEnabled();
		expect(status).not.toHaveTextContent('Please wait…');
		await fireEvent.click(button);
		previous.reject(new Error('obsolete'));
		await Promise.allSettled([previous.promise]);
		await tick();
		expect(button).toBeDisabled();
		expect(status).toHaveTextContent('Please wait…');
		expect(status).not.toHaveTextContent('failed');
		current.resolve();
		await current.promise;
		await tick();
		expect(button).toBeEnabled();
		expect(status).not.toHaveTextContent(/wait|failed/);
	});

	it('shows a generic failure without exposing callback details and allows retry', async () => {
		const onSelect = vi.fn<() => Promise<void>>()
			.mockRejectedValueOnce(new Error('private detail')).mockResolvedValue(undefined);
		render(CalendarRoomConflictPanel, { conflicts, onSelect });
		const button = screen.getByRole('button');
		await fireEvent.click(button);
		expect(screen.getByRole('status')).toHaveTextContent(/request failed/);
		expect(screen.getByRole('region')).not.toHaveTextContent('private detail');
		await fireEvent.click(button);
		expect(onSelect).toHaveBeenCalledTimes(2);
		expect(screen.getByRole('status')).not.toHaveTextContent(/failed/);
	});

	it('switches formal copy in place and preserves focus until attendance exceeds capacity', async () => {
		const { rerender } = setup();
		const button = screen.getByRole('button');
		button.focus();
		setLocale('zh');
		await tick();
		expect(screen.getByRole('status')).toHaveTextContent('您申请的时段');
		expect(screen.getByText('重复预订')).toBeVisible();
		expect(button).toHaveAccessibleName(/使用此时段/);
		setLocale('de');
		await tick();
		expect(screen.getByRole('region')).toHaveAttribute('lang', 'de');
		expect(screen.getByText('Doppelbuchung')).toBeVisible();
		expect(button).toHaveAccessibleName(/Zeit übernehmen/);
		expect(button).toHaveFocus();
		await rerender({ conflicts: { ...conflicts, attendeeCount: 9 } });
		expect(screen.getByRole('status')).toHaveTextContent('Bitte wählen Sie');
		expect(screen.getByRole('region')).toHaveFocus();
		expect(screen.queryByRole('button')).toBeNull();
	});
});
