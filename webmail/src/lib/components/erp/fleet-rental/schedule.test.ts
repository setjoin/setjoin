import { SvelteMap } from 'svelte/reactivity';
import { describe, expect, it } from 'vitest';
import { validateBooking, visibleSchedule, type Booking, type ScheduleSnapshot } from './schedule';

const assets = new SvelteMap([['van', 'Van'], ['truck', 'Truck']]);
const maintenance: Booking = {
	assetId: 'van',
	kind: 'maintenance',
	startUtc: '2028-02-29T10:00:00Z',
	endUtc: '2028-02-29T12:00:00Z'
};
const rental: Booking = { ...maintenance, kind: 'rental' };

describe('UTC asset bookings', () => {
	it.each([
		['09:00', '10:00', null],
		['12:00', '13:00', null],
		['09:00', '10:00:01', 'overlap'],
		['11:59:59', '13:00', 'overlap'],
		['10:00', '12:00', 'overlap'],
		['10:30', '11:30', 'overlap'],
		['09:00', '13:00', 'overlap'],
		['12:00', '12:00', 'invalidOrder'],
		['13:00', '12:00', 'invalidOrder']
	])('checks the half-open window %s to %s', (start, end, expected) => {
		const proposed = {
			...rental,
			startUtc: `2028-02-29T${start}Z`,
			endUtc: `2028-02-29T${end}Z`
		};
		expect(validateBooking(proposed, assets, [maintenance])).toBe(expected);
	});

	it('shares capacity between kinds only for the same asset', () => {
		expect(validateBooking(maintenance, assets, [rental])).toBe('overlap');
		expect(validateBooking(maintenance, assets, [maintenance])).toBe('overlap');
		expect(validateBooking(rental, assets, [rental])).toBe('overlap');
		expect(validateBooking({ ...rental, assetId: 'truck' }, assets, [maintenance])).toBeNull();
		expect(validateBooking({ ...rental, assetId: 'other' }, assets, [])).toBe('assetRequired');
		expect(validateBooking({ ...rental, assetId: '' }, assets, [])).toBe('assetRequired');
	});

	it.each([
		'',
		'2028-02-29',
		'2028-02-29T10:00',
		'2028-02-29T10:00:00+02:00',
		'2027-02-29T10:00:00Z',
		'2028-02-30T10:00:00Z',
		'2028-02-28T24:00Z',
		'2028-02-29T10:60Z'
	])('rejects invalid or ambiguous time %s on either endpoint', (value) => {
		expect(validateBooking({ ...rental, startUtc: value }, assets, [])).toBe('invalidTime');
		expect(validateBooking({ ...rental, endUtc: value }, assets, [])).toBe('invalidTime');
	});

	it('checks every window across UTC midnight without changing the input', () => {
		const overnight = {
			...maintenance,
			startUtc: '2028-02-28T23:30:00.000Z',
			endUtc: '2028-02-29T00:30:00.000Z'
		};
		const existing = Object.freeze([maintenance, overnight]);
		expect(validateBooking({
			...rental,
			startUtc: '2028-02-29T00:15Z',
			endUtc: '2028-02-29T01:00Z'
		}, assets, existing)).toBe('overlap');
	});

	it('does not treat an unreadable reservation as free time', () => {
		const invalid = { ...maintenance, endUtc: '' };
		expect(validateBooking(rental, assets, [invalid])).toBe('unavailable');
		expect(validateBooking(rental, assets, [{ ...maintenance, assetId: '' }])).toBe('unavailable');
		expect(validateBooking({ ...rental, assetId: null } as unknown as Booking, assets, []))
			.toBe('assetRequired');
	});
});

describe('company schedule visibility', () => {
	const scope = { tenantId: 't1', companyId: 'c1', identityId: 'i1' };
	const snapshot = {
		state: 'available' as const,
		scope,
		assets: [{ id: 'van', name: 'Van' }],
		bookings: [maintenance]
	};

	it('requires matching tenant, company, identity, capability and snapshot', () => {
		expect(visibleSchedule(scope, 'read', snapshot)?.bookings).toEqual([maintenance]);
		expect(visibleSchedule(undefined, 'schedule', snapshot)).toBeNull();
		expect(visibleSchedule(scope, 'schedule', undefined)).toBeNull();
		expect(visibleSchedule(scope, 'revoked', snapshot)).toBeNull();
		expect(visibleSchedule(scope, 'read', { state: 'revoked' })).toBeNull();
		for (const key of ['identityId', 'companyId', 'tenantId']) {
			expect(visibleSchedule({ ...scope, [key]: 'other' }, 'read', snapshot)).toBeNull();
			const blank = { ...scope, [key]: ' ' };
			expect(visibleSchedule(blank, 'read', { ...snapshot, scope: blank })).toBeNull();
		}
	});

	it('fails closed for invalid or ambiguous schedule data', () => {
		expect(visibleSchedule(scope, 'read', { ...snapshot, assets: [] })).toBeNull();
		expect(visibleSchedule(scope, 'read', {
			...snapshot, assets: [...snapshot.assets, ...snapshot.assets]
		})).toBeNull();
		expect(visibleSchedule(scope, 'schedule', {
			...snapshot, bookings: [{ ...rental, endUtc: rental.startUtc }]
		})).toBeNull();
	});

	it('rejects incomplete snapshots and non-string fields without throwing or coercing them', () => {
		const incomplete = { ...scope, companyId: null } as unknown as typeof scope;
		expect(visibleSchedule(incomplete, 'read', { ...snapshot, scope: incomplete })).toBeNull();
		for (const fields of [
			{ scope: null },
			{ assets: null },
			{ assets: [null] },
			{ assets: [{ id: 'van', name: 42 }] },
			{ bookings: '' },
			{ bookings: [null] },
			{ bookings: [{ ...maintenance, startUtc: [maintenance.startUtc] }] }
		]) {
			const malformed = { ...snapshot, ...fields } as unknown as ScheduleSnapshot;
			expect(visibleSchedule(scope, 'schedule', malformed)).toBeNull();
		}
	});

	it('rejects duplicates and same-asset conflicts while preserving unsorted adjacent windows', () => {
		const fleet = { ...snapshot, assets: [...snapshot.assets, { id: 'truck', name: 'Truck' }] };
		const truck = { ...rental, assetId: 'truck' };
		const next = { ...rental, startUtc: '2028-02-29T12:00Z', endUtc: '2028-02-29T13:00Z' };
		const bookings = Object.freeze([next, truck, maintenance]);
		expect(visibleSchedule(scope, 'read', { ...fleet, bookings })?.bookings).toEqual(bookings);

		for (const conflict of [maintenance, rental, { ...next, startUtc: '2028-02-29T11:59:59Z' }]) {
			expect(visibleSchedule(scope, 'read', {
				...fleet, bookings: [conflict, truck, maintenance]
			})).toBeNull();
		}
	});
});
