import { describe, it, expect, vi, beforeEach } from 'vitest';
import { render, screen, fireEvent } from '@testing-library/svelte/svelte5';
import { SvelteDate } from 'svelte/reactivity';
import AvailabilityResults from './AvailabilityResults.svelte';
import { setLocale } from '$lib/i18n';
import type { AvailabilityResult, AvailabilitySlot } from '$lib/types/jmap';

const ZONE = 'America/New_York';
const EDT_START = '2026-11-01T05:15:00Z';
const EDT_END = '2026-11-01T05:45:00Z';
const EST_START = '2026-11-01T06:15:00Z';
const EST_END = '2026-11-01T06:45:00Z';

function offsetLabel(iso: string, zone = ZONE): string {
	const parts = new Intl.DateTimeFormat('en-US', {
		timeZone: zone,
		timeZoneName: 'shortOffset'
	}).formatToParts(new SvelteDate(iso));
	return parts.find((part) => part.type === 'timeZoneName')?.value ?? '';
}

const edtSlot: AvailabilitySlot = {
	windowIndex: 0,
	start: EDT_START,
	end: EDT_END,
	score: 2,
	contiguousFreeMinutes: 30,
	conflictCount: 0
};
const estSlot: AvailabilitySlot = {
	windowIndex: 0,
	start: EST_START,
	end: EST_END,
	score: 1,
	contiguousFreeMinutes: 30,
	conflictCount: 0
};
const result: AvailabilityResult = {
	accountId: '93',
	durationMinutes: 30,
	windows: [
		{
			start: '2026-11-01T04:00:00Z',
			end: '2026-11-01T08:00:00Z',
			people: [{ index: 0, state: 'known', busy: [] }]
		}
	],
	slots: [edtSlot, estSlot]
};

function renderResults(overrides: { loading?: boolean; pickingKey?: string } = {}) {
	const onPick = vi.fn();
	render(AvailabilityResults, {
		props: {
			result,
			labels: [],
			checkedAt: null,
			zone: ZONE,
			loading: false,
			pickingKey: '',
			onPick,
			...overrides
		}
	});
	return { onPick };
}

beforeEach(() => {
	setLocale('en');
});

describe('AvailabilityResults', () => {
	it('labels both fallback 01:15 options and picks the chosen slot', async () => {
		const { onPick } = renderResults();
		const buttons = screen.getAllByRole('button');
		expect(buttons).toHaveLength(2);
		expect(offsetLabel(EDT_START)).not.toBe(offsetLabel(EST_START));
		const firstText = buttons[0].textContent ?? '';
		const secondText = buttons[1].textContent ?? '';
		expect(firstText).toContain(`01:15 (${offsetLabel(EDT_START)})`);
		expect(secondText).toContain(`01:15 (${offsetLabel(EST_START)})`);
		expect(firstText).not.toBe(secondText);
		await fireEvent.click(buttons[0]);
		expect(onPick).toHaveBeenCalledTimes(1);
		expect(onPick).toHaveBeenCalledWith(edtSlot);
	});

	it('distinguishes both 01:15 slots across a two-hour rollback', async () => {
		const zone = 'Antarctica/Troll';
		const early = { ...edtSlot, start: '2026-10-24T23:15:00Z', end: '2026-10-24T23:45:00Z' };
		const late = { ...estSlot, start: '2026-10-25T01:15:00Z', end: '2026-10-25T01:45:00Z' };
		const onPick = vi.fn();
		render(AvailabilityResults, {
			result: {
				...result, slots: [early, late],
				windows: [{ ...result.windows[0], start: '2026-10-24T22:00:00Z', end: '2026-10-25T03:00:00Z' }]
			},
			labels: [], checkedAt: null, zone, onPick
		});
		const buttons = screen.getAllByRole('button');
		expect(offsetLabel(early.start, zone)).not.toBe(offsetLabel(late.start, zone));
		expect(buttons[0]).toHaveTextContent(`01:15 (${offsetLabel(early.start, zone)})`);
		expect(buttons[1]).toHaveTextContent(`01:15 (${offsetLabel(late.start, zone)})`);
		await fireEvent.click(buttons[1]);
		expect(onPick).toHaveBeenCalledExactlyOnceWith(late);
	});

	it('labels both 01:15 slots across the three-hour Casey rollback', () => {
		const zone = 'Antarctica/Casey';
		const early = { ...edtSlot, start: '2020-03-07T14:15:00Z', end: '2020-03-07T14:45:00Z' };
		const late = { ...estSlot, start: '2020-03-07T17:15:00Z', end: '2020-03-07T17:45:00Z' };
		render(AvailabilityResults, {
			result: {
				...result, slots: [early, late],
				windows: [{ ...result.windows[0], start: '2020-03-07T13:00:00Z', end: '2020-03-07T19:00:00Z' }]
			},
			labels: [], checkedAt: null, zone, onPick: vi.fn()
		});
		const buttons = screen.getAllByRole('button');
		expect(buttons[0]).toHaveTextContent('01:15 (GMT+11)');
		expect(buttons[1]).toHaveTextContent('01:15 (GMT+8)');
	});

	it('dates overnight slots, conflicts and gaps in the selected zone and updates them in place', async () => {
		const busy = [{ start: '2026-06-16T04:15:00Z', end: '2026-06-16T04:30:00Z' }];
		const slot = { ...edtSlot, start: '2026-06-16T03:45:00Z', end: busy[0].start, contiguousFreeMinutes: 45 };
		const onPick = vi.fn();
		const { rerender } = render(AvailabilityResults, {
			result: {
				...result, slots: [slot],
				windows: [{
					start: '2026-06-16T03:30:00Z', end: '2026-06-16T05:00:00Z',
					people: [{ index: 0, state: 'known', busy }]
				}]
			},
			labels: [], checkedAt: null, zone: ZONE, onPick
		});
		expect(screen.getByRole('heading', { name: /Mon, Jun 15/ })).toHaveTextContent('23:30 – Tue, Jun 16 01:00');
		expect(screen.getByText(/^Busy:/)).toHaveTextContent('Busy: Tue, Jun 16 00:15 – 00:30');
		expect(screen.getByText(/^Free:/)).toHaveTextContent('Free: 23:30 – Tue, Jun 16 00:15, Tue, Jun 16 00:30 – 01:00');
		const button = screen.getByRole('button');
		expect(button).toHaveTextContent('23:45 – Tue, Jun 16 00:15');
		await rerender({ zone: 'UTC' });
		expect(button).toHaveTextContent('03:45 – 04:15');
		expect(screen.getByText(/^Busy:/)).toHaveTextContent('Busy: 04:15 – 04:30');
		await fireEvent.click(button);
		expect(onPick).toHaveBeenCalledExactlyOnceWith(slot);
	});

	it('disables slot buttons while rechecking and marks the picking slot', () => {
		const pickingKey = `${edtSlot.windowIndex}-${edtSlot.start}-${edtSlot.end}`;
		renderResults({ loading: true, pickingKey });
		const buttons = screen.getAllByRole('button');
		expect(buttons).toHaveLength(2);
		expect(buttons.every((button) => button.hasAttribute('disabled'))).toBe(true);
		expect(buttons[0].textContent).toContain('Rechecking…');
		expect(buttons[1].textContent).not.toContain('Rechecking…');
	});
	it('shows mixed free, busy and unknown availability as read-only results with gaps', () => {
		const mixed: AvailabilityResult = {
			accountId: '93', durationMinutes: 30,
			windows: [
				{
					start: '2026-06-15T09:00:00Z',
					end: '2026-06-15T12:00:00Z',
					people: [
						{
							index: 0,
							state: 'known',
							busy: [
								{ start: '2026-06-15T09:30:00Z', end: '2026-06-15T10:00:00Z' },
								{ start: '2026-06-15T11:00:00Z', end: '2026-06-15T11:30:00Z' }
							]
						},
						{ index: 1, state: 'known', busy: [] },
						{ index: 2, state: 'unknown' }
					]
				}
			],
			slots: []
		};
		render(AvailabilityResults, {
			props: {
				result: mixed,
				labels: ['Ada Fixture', 'Grace Fixture', 'Hidden Fixture'],
				checkedAt: Date.UTC(2026, 5, 15, 8, 5, 9),
				zone: 'UTC',
				onPick: vi.fn()
			}
		});

		expect(screen.getByRole('heading', { name: /Mon, Jun 15/ })).toBeInTheDocument();
		const people = screen.getByRole('list', { name: 'People' });
		const rows = Array.from(people.querySelectorAll('li'));
		const rowText = (name: string) => rows.find((row) => row.textContent?.includes(name))?.textContent ?? '';
		expect(rowText('Ada Fixture')).toContain('Busy');
		expect(rowText('Ada Fixture')).toContain('Busy: 09:30 – 10:00, 11:00 – 11:30');
		expect(rowText('Ada Fixture')).toContain('Free: 09:00 – 09:30, 10:00 – 11:00, 11:30 – 12:00');
		expect(rowText('Grace Fixture')).toContain('Free');
		expect(rowText('Grace Fixture')).toContain('Free: 09:00 – 12:00');
		expect(rowText('Hidden Fixture')).toContain('Unknown');
		expect(screen.getByText('Last checked 08:05:09')).toBeInTheDocument();
		expect(screen.getByRole('status')).toHaveTextContent('Times are hidden because availability is unknown for at least one person.');
		expect(screen.getByRole('heading', { name: 'Read-only conflicts' })).toBeInTheDocument();
		const conflicts = screen.getAllByRole('list')[1];
		expect(conflicts).toHaveTextContent(/Ada Fixture\s*09:30 – 10:00/);
		expect(conflicts).toHaveTextContent(/Ada Fixture\s*11:00 – 11:30/);
		expect(conflicts.querySelectorAll('button, a')).toHaveLength(0);
		expect(screen.queryAllByRole('button')).toHaveLength(0);
		expect(screen.queryAllByRole('link')).toHaveLength(0);
		expect(screen.queryByRole('heading', { name: /Recommended times/ })).not.toBeInTheDocument();
	});

	it('removes previous suggestions when a participant becomes unknown even if slots remain', async () => {
		const { rerender } = render(AvailabilityResults, {
			result, labels: [], checkedAt: null, zone: ZONE, onPick: vi.fn()
		});
		expect(screen.getAllByRole('button')).toHaveLength(2);
		await rerender({ result: {
			...result,
			windows: [{ ...result.windows[0], people: [{ index: 0, state: 'unknown' }] }]
		} });
		expect(screen.getByRole('status')).toHaveTextContent('Times are hidden');
		expect(screen.queryByRole('button')).toBeNull();
	});

	it('withholds suggestions for an unrecognized state or missing busy list', async () => {
		const { rerender } = render(AvailabilityResults, {
			result, labels: [], checkedAt: null, zone: 'UTC', onPick: vi.fn()
		});
		expect(screen.getAllByRole('button')).toHaveLength(2);
		for (const person of [{ index: 0, state: 'unavailable', busy: [] }, { index: 0, state: 'known' }]) {
			await rerender({ result: {
				...result, windows: [{ ...result.windows[0], people: [person] }]
			} as AvailabilityResult });
			expect(screen.getByText('Unknown')).toBeVisible();
			expect(screen.getByRole('status')).toHaveTextContent('Times are hidden');
			expect(screen.queryByRole('button')).toBeNull();
			expect(screen.queryByText('Free')).toBeNull();
		}
	});

	it('withholds stale options for missing windows or incomplete and ambiguous rosters', async () => {
		const { rerender } = render(AvailabilityResults, {
			result, labels: [], checkedAt: null, zone: 'UTC', onPick: vi.fn()
		});
		const window = result.windows[0];
		const organizer = window.people[0];
		const peer = { ...organizer, index: 1 };
		for (const windows of [
			[], [{ ...window, people: [] }], [{ ...window, people: [peer] }],
			[{ ...window, start: EST_START }], [{ ...window, end: EDT_END }],
			[{ ...window, people: [organizer, organizer] }],
			[window, { ...window, people: [organizer, peer] }]
		]) {
			await rerender({ result: { ...result, windows } });
			expect(screen.getByRole('status')).toHaveTextContent('Times are hidden');
			expect(screen.queryByRole('button')).toBeNull();
		}
		await rerender({ result: { ...result, slots: [{ ...edtSlot, windowIndex: 1 }] } });
		expect(screen.queryByRole('button')).toBeNull();
		await rerender({ result: { ...result, windows: [{ ...window, people: [peer, organizer] }] } });
		expect(screen.getAllByRole('button')).toHaveLength(2);
	});

	it('withholds suggestions beyond the directory window and participant limits', async () => {
		const window = result.windows[0];
		const days = Array.from({ length: 8 }, (_, index) => ({
			...window, start: `2026-11-0${index + 1}T04:00:00Z`, end: `2026-11-0${index + 1}T08:00:00Z`
		}));
		const people = Array.from({ length: 34 }, (_, index) => ({ ...window.people[0], index }));
		const { rerender } = render(AvailabilityResults, {
			result, labels: [], checkedAt: null, zone: 'UTC', onPick: vi.fn()
		});
		for (const [valid, oversized] of [
			[days.slice(0, 7), days],
			[[{ ...window, people: people.slice(0, 33) }], [{ ...window, people }]],
			[[{ ...window, end: '2026-11-02T06:00:00Z' }], [{ ...window, end: '2026-11-02T06:00:00.000000001Z' }]]
		]) {
			await rerender({ result: { ...result, windows: valid } });
			expect(screen.getAllByRole('button')).toHaveLength(2);
			await rerender({ result: { ...result, windows: oversized } });
			expect(screen.getByRole('status')).toHaveTextContent('Times are hidden');
			expect(screen.queryByRole('button')).toBeNull();
		}
	});

	it('withholds suggestions when every window omits the last named participant', async () => {
		const window = result.windows[0];
		const people = [window.people[0], { ...window.people[0], index: 1 }];
		const { rerender } = render(AvailabilityResults, {
			result: { ...result, windows: [{ ...window, people }] },
			labels: ['Organizer', 'Peer'], checkedAt: null, zone: 'UTC', onPick: vi.fn()
		});
		expect(screen.getAllByRole('button')).toHaveLength(2);
		await rerender({ result });
		expect(screen.getByRole('status')).toHaveTextContent('Times are hidden');
		expect(screen.queryByRole('button')).toBeNull();
	});

	it('withholds suggestions when a result collection is missing', async () => {
		const { rerender } = render(AvailabilityResults, {
			result, labels: [], checkedAt: null, zone: 'UTC', onPick: vi.fn()
		});
		for (const missing of [{ windows: null }, { slots: null }]) {
			await rerender({ result: { ...result, ...missing } as unknown as AvailabilityResult });
			expect(screen.getByRole('status')).toHaveTextContent('Times are hidden');
			expect(screen.queryByRole('button')).toBeNull();
		}
	});

	it('withholds inconsistent free blocks and invalid rankings until a valid refresh', async () => {
		const onPick = vi.fn();
		const { rerender } = render(AvailabilityResults, {
			result, labels: [], checkedAt: null, zone: 'UTC', onPick
		});
		for (const invalid of [
			{ contiguousFreeMinutes: 29 }, { contiguousFreeMinutes: NaN }, { score: Infinity }
		]) {
			await rerender({ result: { ...result, slots: [{ ...edtSlot, ...invalid }, estSlot] } });
			expect(screen.getByRole('status')).toHaveTextContent('Times are hidden');
			expect(screen.queryByRole('button')).toBeNull();
		}
		await rerender({ result: { ...result, durationMinutes: 0, slots: [] } });
		expect(screen.getByRole('status')).toHaveTextContent('Times are hidden');
		await rerender({ result });
		await fireEvent.click(screen.getAllByRole('button')[0]);
		expect(onPick).toHaveBeenCalledExactlyOnceWith(edtSlot);
	});

	it('checks a suggested time against busy evidence in overlapping windows', async () => {
		const availability = (start: string): AvailabilityResult => ({
			...result,
			windows: [result.windows[0], {
				start: EDT_START, end: EST_END,
				people: [{ index: 0, state: 'known', busy: [{ start, end: EST_START }] }]
			}]
		});
		const onPick = vi.fn();
		const { rerender } = render(AvailabilityResults, {
			result: availability(EDT_START), labels: [], checkedAt: null, zone: 'UTC', onPick
		});
		expect(screen.getByRole('status')).toHaveTextContent('Times are hidden');
		expect(screen.queryByRole('button')).toBeNull();
		await rerender({ result: availability(EDT_END) });
		expect(screen.getAllByRole('button')).toHaveLength(2);
		await fireEvent.click(screen.getAllByRole('button')[0]);
		expect(onPick).toHaveBeenCalledExactlyOnceWith(edtSlot);
	});

	it('retires stale recommendations even for a one-nanosecond overlap with a peer', async () => {
		const availability = (end: string): AvailabilityResult => ({
			...result,
			windows: [{ ...result.windows[0], people: [
				result.windows[0].people[0],
				{ index: 1, state: 'known', busy: [{ start: EDT_END, end }] }
			] }]
		});
		const onPick = vi.fn();
		const { rerender } = render(AvailabilityResults, {
			result: availability(EST_START), labels: [], checkedAt: null, zone: 'UTC', onPick
		});
		expect(screen.getAllByRole('button')).toHaveLength(2);
		await rerender({ result: availability('2026-11-01T06:15:00.000000001Z') });
		expect(screen.getByRole('status')).toHaveTextContent('Times are hidden');
		expect(screen.queryByRole('button')).toBeNull();
		expect(screen.getByText(/^Busy:/)).toHaveTextContent('05:45 – 06:15:00.000000001');
		const conflicting = { ...estSlot, conflictCount: 1 };
		await rerender({ result: { ...result, slots: [conflicting as AvailabilitySlot] } });
		expect(screen.queryByRole('button')).toBeNull();
		await rerender({ result: availability(EST_START) });
		await fireEvent.click(screen.getAllByRole('button')[1]);
		expect(onPick).toHaveBeenCalledExactlyOnceWith(estSlot);
	});

	it('withholds malformed window, conflict and slot times and requires the exact duration', async () => {
		const window = result.windows[0];
		const invalid = '2026-10-32T05:00:00Z';
		const { rerender } = render(AvailabilityResults, {
			result, labels: [], checkedAt: null, zone: 'UTC', onPick: vi.fn()
		});
		await rerender({ result: { ...result, windows: [{ ...window, start: invalid }] } });
		expect(screen.queryByRole('region')).toBeNull();
		expect(screen.queryByRole('button')).toBeNull();
		await rerender({ result: { ...result, windows: [{ ...window, people: [{
			index: 0, state: 'known', busy: [{ start: '2026-09-31T05:00:00Z', end: '2026-10-01T06:00:00Z' }]
		}] }] } });
		expect(screen.getByText('Unknown')).toBeVisible();
		expect(screen.queryByRole('button')).toBeNull();
		for (const end of ['2026-11-01T05:30:00Z', '2026-11-01T05:45:00.000000001Z', '2026-11-01 05:45:00Z']) {
			await rerender({ result: { ...result, slots: [{ ...edtSlot, end }] } });
			expect(screen.getByRole('status')).toHaveTextContent('Times are hidden');
			expect(screen.queryByRole('button')).toBeNull();
		}
	});

	it('bounds gaps to the window and excludes unsorted, overlapping and duplicate busy intervals', () => {
		const late = { start: EST_START, end: EST_END };
		const busy = [
			late, { start: EDT_START, end: EDT_END }, late,
			{ start: '2026-11-01T05:30:00Z', end: '2026-11-01T06:00:00Z' },
			{ start: '2026-11-01T09:00:00Z', end: '2026-11-01T10:00:00Z' }
		];
		render(AvailabilityResults, {
			result: { ...result, slots: [], windows: [
				{ ...result.windows[0], people: [{ index: 0, state: 'known', busy }] }
			] },
			labels: [], checkedAt: null, zone: 'UTC', onPick: vi.fn()
		});
		expect(screen.getByText(/^Free:/)).toHaveTextContent(/^Free: 04:00 – 05:15, 06:00 – 06:15, 06:45 – 08:00$/);
		expect(screen.queryByText(/09:00 – 10:00/)).toBeNull();
		expect(busy[0]).toBe(late);
	});

	it('ignores boundary-only conflicts and withholds suggestions for invalid busy evidence', async () => {
		const availability = (start: string): AvailabilityResult => ({
			...result,
			windows: [{ ...result.windows[0], people: [{
				index: 0, state: 'known', busy: [{ start, end: result.windows[0].start }]
			}] }]
		});
		const { rerender } = render(AvailabilityResults, {
			result: availability('2026-11-01T03:00:00Z'), labels: [], checkedAt: null, zone: 'UTC', onPick: vi.fn()
		});
		expect(screen.getByText('Free')).toBeVisible();
		expect(screen.getByText('Free: 04:00 – 08:00')).toBeVisible();
		expect(screen.queryByText(/03:00/)).toBeNull();
		await rerender({ result: availability('2026-11-01T07:00:00Z') });
		expect(screen.getByRole('status')).toHaveTextContent('Times are hidden');
		expect(screen.queryByText(/^Free:/)).toBeNull();
		expect(screen.queryByRole('button')).toBeNull();
	});

	it('preserves sub-millisecond conflicts at the window boundary and between free gaps', () => {
		const busy = [
			{ start: '2026-11-01T04:00:00.000000003Z', end: '2026-11-01T04:00:00.000000004Z' },
			{ start: '2026-11-01T03:00:00Z', end: '2026-11-01T04:00:00.000000001Z' }
		];
		render(AvailabilityResults, {
			result: { ...result, slots: [], windows: [
				{ ...result.windows[0], people: [{ index: 0, state: 'known', busy }] }
			] },
			labels: [], checkedAt: null, zone: 'UTC', onPick: vi.fn()
		});
		expect(screen.getByText('Busy')).toBeVisible();
		expect(screen.getByText(/^Busy:/)).toHaveTextContent('Busy: 04:00 – 04:00:00.000000001, 04:00:00.000000003 – 04:00:00.000000004');
		expect(screen.getByText(/^Free:/)).toHaveTextContent('Free: 04:00:00.000000001 – 04:00:00.000000003, 04:00:00.000000004 – 08:00');
	});

	it('identifies a fully busy window without inventing a free gap', () => {
		const covered: AvailabilityResult = {
			accountId: '93', durationMinutes: 30,
			windows: [{
				start: '2026-06-15T09:00:00Z',
				end: '2026-06-15T12:00:00Z',
				people: [{
					index: 0,
					state: 'known',
					busy: [
						{ start: '2026-06-15T09:00:00Z', end: '2026-06-15T12:00:00Z' }
					]
				}]
			}],
			slots: []
		};
		render(AvailabilityResults, {
			props: {
				result: covered,
				labels: ['Covered Fixture'],
				checkedAt: Date.UTC(2026, 5, 15, 8, 5, 9),
				zone: 'UTC',
				onPick: vi.fn()
			}
		});
		const people = screen.getByRole('list', { name: 'People' });
		expect(people).toHaveTextContent('Covered Fixture');
		expect(people).toHaveTextContent('Busy');
		expect(people).toHaveTextContent('No free gaps');
		expect(people).not.toHaveTextContent(/Free:/);
	});
});
