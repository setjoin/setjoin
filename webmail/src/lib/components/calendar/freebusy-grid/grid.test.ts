import { describe, expect, it } from 'vitest';
import type { AvailabilityInterval, AvailabilityWindow } from '$lib/types/jmap';
import { buildFreeBusyGrid } from './grid';

function interval(start: string, end: string): AvailabilityInterval {
	return { start: `2028-02-29T${start}Z`, end: `2028-02-29T${end}Z` };
}

function availability(...busy: AvailabilityInterval[]): AvailabilityWindow {
	return {
		...interval('09:00:00', '11:00:00'),
		people: [{ index: 0, state: 'known', busy }]
	};
}

function statuses(input: AvailabilityWindow) {
	return buildFreeBusyGrid(input, 30)?.flatMap(day => day.slots.map(slot => slot.status));
}

describe('buildFreeBusyGrid', () => {
	it('combines unsorted, nested, duplicate and touching conflicts across people without mutating them', () => {
		const input = availability(
			interval('10:00:00', '10:30:00'),
			interval('09:30:00', '10:00:00'),
			interval('09:30:00', '10:00:00')
		);
		input.people.push({
			index: 1, state: 'known',
			busy: [interval('09:35:00', '09:40:00'), interval('09:55:00', '10:10:00')]
		});
		const before = structuredClone(input);
		expect(statuses(input)).toEqual(['free', 'busy', 'busy', 'free']);
		expect(input).toEqual(before);
	});

	it('clips spills at both ends and ignores intervals touching only the outside', () => {
		const input = availability(interval('08:00:00', '09:00:00'), interval('11:00:00', '12:00:00'));
		expect(statuses(input)).toEqual(['free', 'free', 'free', 'free']);
		expect(statuses(availability(
			interval('08:30:00', '09:30:00'), interval('10:30:00', '11:30:00')
		))).toEqual(['busy', 'free', 'free', 'busy']);
	});

	it('keeps both sides of a half-open boundary precise below a millisecond', () => {
		expect(statuses(availability(interval('09:30:00.000', '10:00:00.000000000'))))
			.toEqual(['free', 'busy', 'free', 'free']);
		expect(statuses(availability(interval('09:59:59.999999999', '10:00:00.000000001'))))
			.toEqual(['free', 'busy', 'busy', 'free']);
	});

	it('groups by UTC start day and clips the final slot to the checked range', () => {
		const input = {
			...availability(),
			start: '2028-02-29T23:30:00Z',
			end: '2028-03-01T00:10:00Z'
		};
		expect(buildFreeBusyGrid(input, 30)).toEqual([
			{ date: '2028-02-29', slots: [{
				start: '2028-02-29T23:30:00.000Z', end: '2028-03-01T00:00:00.000Z', status: 'free'
			}] },
			{ date: '2028-03-01', slots: [{
				start: '2028-03-01T00:00:00.000Z', end: '2028-03-01T00:10:00.000Z', status: 'free'
			}] }
		]);
	});

	it('reads only the authorized interval endpoints and emits only bucket times and status', () => {
		const event = {
			...interval('09:08:31', '09:12:52'),
			privacy: 'private',
			get title() { throw new Error('title accessed'); },
			get notes() { throw new Error('notes accessed'); },
			get attendees() { throw new Error('attendees accessed'); }
		};
		expect(buildFreeBusyGrid(availability(event), 120)).toStrictEqual([{
			date: '2028-02-29',
			slots: [{ start: '2028-02-29T09:00:00.000Z', end: '2028-02-29T11:00:00.000Z', status: 'busy' }]
		}]);
	});

	it.each([
		'2027-02-29T09:00:00Z', '2028-02-30T09:00:00Z', '2028-02-29T24:00:00Z',
		'2028-02-29T09:00:60Z', '2028-02-29T09:00:00', '2028-02-29T09:00:00+00:00',
		'2028-02-29T09:00:00-05:00', '2028-02-29T09:00:00.0000000001Z',
		'2028-02-29T09:00Z', '2028-02-29', ' 2028-02-29T09:00:00Z', ''
	])('rejects invalid or non-UTC input %s in windows and conflicts', start => {
		expect(buildFreeBusyGrid({ ...availability(), start }, 30)).toBeNull();
		expect(buildFreeBusyGrid(availability({ start, end: '2028-03-02T10:00:00Z' }), 30)).toBeNull();
	});

	it('withholds the grid for missing, unknown, incomplete or invalid availability', () => {
		const input = availability();
		expect(buildFreeBusyGrid(null, 30)).toBeNull();
		expect(buildFreeBusyGrid({ ...input, people: [] }, 30)).toBeNull();
		input.people.push({ index: 1, state: 'unknown' });
		expect(buildFreeBusyGrid(input, 30)).toBeNull();
		input.people[1] = { index: 0, state: 'known', busy: [] };
		expect(buildFreeBusyGrid(input, 30)).toBeNull();
		expect(buildFreeBusyGrid(availability(interval('10:00:00', '10:00:00')), 30)).toBeNull();
		expect(buildFreeBusyGrid(availability(interval('10:00:00', '09:30:00')), 30)).toBeNull();
	});

	it('rejects nonpositive, unaligned or unbounded windows and invalid steps', () => {
		const input = availability();
		for (const end of [input.start, '2028-02-29T08:00:00Z', '2028-02-29T10:00:01Z', '2028-03-01T11:01:00Z']) {
			expect(buildFreeBusyGrid({ ...input, end }, 30)).toBeNull();
		}
		for (const step of [0, -1, 1.5, NaN, Infinity, 1441]) {
			expect(buildFreeBusyGrid(input, step)).toBeNull();
		}
	});

	it('accepts a full directory window and refuses an oversized roster', () => {
		const input = availability();
		input.end = '2028-03-01T11:00:00Z';
		for (let index = 1; index <= 32; index++) {
			input.people.push({ index, state: 'known', busy: [] });
		}
		expect(statuses(input)).toHaveLength(52);
		input.people.push({ index: 33, state: 'known', busy: [] });
		expect(buildFreeBusyGrid(input, 30)).toBeNull();
	});
});
