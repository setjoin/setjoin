import { describe, expect, it } from 'vitest';
import { validateAllocation, type Allocation } from './capacity';

const room = { id: 'room', name: 'Studio', capacity: 1 };
const pool = { id: 'pool', name: 'Workstations', capacity: 6 };
const resources = [room, pool];
const utc = (time: string) => `2028-02-29T${time}Z`;

function slot(start: string, end: string, units = 1, resourceId = room.id): Allocation {
	return { resourceId, startUtc: utc(start), endUtc: utc(end), units };
}

const request = slot('10:00', '11:00');
const check = (allocations: readonly Allocation[], candidate = request) =>
	validateAllocation({ resources, allocations }, candidate);

describe('validateAllocation', () => {
	it.each([
		['10:00', '11:00'], ['09:00', '10:01'], ['10:59', '12:00'],
		['09:00', '12:00'], ['10:15', '10:45'], ['09:50', '10:00:00.001']
	])('rejects an exclusive booking intersecting %s–%s', (from, until) => {
		expect(check([slot(from, until)])).toMatchObject({ kind: 'conflict', available: 0 });
	});

	it('permits both touching boundaries and simultaneous use of a different resource', () => {
		expect(check([
			slot('09:00', '10:00'), slot('11:00', '13:00'), slot('10:00', '11:00', 6, pool.id)
		])).toEqual({ kind: 'available', available: 1 });
	});

	it('sums simultaneous demand even when every pair would fit', () => {
		const bookings = Object.freeze([
			slot('10:20', '11:30', 3, pool.id),
			slot('09:00', '10:40', 2, pool.id)
		]);
		expect(check(bookings, slot('10:00', '11:00', 2, pool.id))).toEqual({
			kind: 'conflict', available: 1, peakAt: Date.parse(utc('10:20'))
		});
		expect(check(bookings, slot('10:00', '11:00', 1, pool.id)))
			.toEqual({ kind: 'available', available: 1 });
	});

	it('releases capacity at tied endpoints and never sums disjoint time slices', () => {
		const bookings = [
			slot('10:30', '11:30', 4, pool.id),
			slot('09:15', '10:30', 4, pool.id),
			slot('09:00', '11:15', 1, pool.id)
		];
		expect(check(bookings, slot('10:00', '11:00', 1, pool.id)))
			.toEqual({ kind: 'available', available: 1 });
	});

	it('reports the first actual peak even when capacity was reached earlier', () => {
		const bookings = [
			slot('10:40', '10:50'),
			slot('09:00', '11:00'),
			slot('10:15', '10:30')
		];
		expect(check(bookings)).toEqual({
			kind: 'conflict', available: 0, peakAt: Date.parse(utc('10:15'))
		});
	});

	it('distinguishes successive peaks above the safe integer limit', () => {
		const capacity = Number.MAX_SAFE_INTEGER;
		expect(validateAllocation({
			resources: [{ ...room, capacity }],
			allocations: [
				slot('10:00', '11:00', capacity),
				slot('10:05', '10:30'),
				slot('10:10', '10:20')
			]
		}, request)).toEqual({
			kind: 'conflict', available: 0, peakAt: Date.parse(utc('10:10'))
		});
	});

	it('handles UTC day boundaries and requests larger than an idle resource', () => {
		const overnight = { ...slot('23:30', '23:59'), endUtc: '2028-03-01T00:30:00.000Z' };
		expect(check([overnight], { ...overnight, startUtc: '2028-03-01T00:00Z' }).kind)
			.toBe('conflict');
		expect(check([], { ...request, units: 2 })).toEqual({
			kind: 'conflict', available: 1, peakAt: Date.parse(request.startUtc)
		});
	});

	it.each([0, -1, 0.5, NaN, Infinity, Number.MAX_SAFE_INTEGER + 1])(
		'rejects invalid units or capacity %s', (units) => {
			expect(check([], { ...request, units }).kind).toBe('invalidUnits');
			expect(check([{ ...request, units }]).kind).toBe('invalidSchedule');
			expect(validateAllocation({
				resources: [{ ...room, capacity: units }], allocations: []
			}, request).kind).toBe('invalidSchedule');
		}
	);

	it.each([
		'', 'invalid', '2027-02-29T10:00Z', '2028-02-28T24:00Z', '2028-02-29T10:00',
		'2028-02-29T10:00+01:00', utc('11:00'), utc('11:01')
	])('rejects invalid, ambiguous, empty or reversed intervals starting at %s', (startUtc) => {
		const invalid = { ...request, startUtc };
		expect(check([], invalid).kind).toBe('invalidRange');
		expect(check([invalid]).kind).toBe('invalidSchedule');
	});

	it('treats a revoked ID as absent even with stale resource and booking details', () => {
		const snapshot = {
			resources: [room, pool, { id: room.id, revoked: true } as const],
			allocations: [request]
		};
		expect(validateAllocation(snapshot, request)).toEqual({ kind: 'unknownResource' });
		expect(validateAllocation(snapshot, { ...request, resourceId: pool.id }))
			.toEqual({ kind: 'available', available: pool.capacity });
	});

	it('rejects absent or ambiguous resources', () => {
		expect(check([], { ...request, resourceId: 'missing' }).kind).toBe('unknownResource');
		expect(validateAllocation({ resources: [room, room], allocations: [] }, request).kind)
			.toBe('invalidSchedule');
	});
});
