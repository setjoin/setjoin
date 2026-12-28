import { describe, expect, it } from 'vitest';
import type { AvailabilityInterval } from '$lib/types/jmap';
import { previewRoomBooking, type BookingScope, type BookingSnapshot } from './roomBooking';

const scope: BookingScope = { scopeKey: 'viewer-a-v2', roomListId: 'north', roomIds: ['cedar'] };
const room = { id: 'cedar', name: 'Cedar', resourceType: 'room', capacity: 8 } as const;

function slot(start: string, end: string): AvailabilityInterval {
	return { start: '2026-12-03T' + start + 'Z', end: '2026-12-03T' + end + 'Z' };
}

const original = slot('10:00', '11:00');
const later = slot('12:00', '13:00');
const availability = { resourceId: room.id, coverage: slot('09:00', '18:00'), busy: [] };
const booking: BookingSnapshot = {
	scopeKey: scope.scopeKey, roomListId: scope.roomListId, resource: room, quantity: 8,
	occurrences: [{ kind: 'scheduled', original }], availability
};

function check(overrides: Partial<BookingSnapshot>) {
	return previewRoomBooking(scope, { ...booking, ...overrides });
}

describe('room-list scope', () => {
	it('returns no resource details for a missing, foreign, stale or incomplete scope', () => {
		const scopes = [
			null, { ...scope, scopeKey: 'viewer-b-v2' }, { ...scope, scopeKey: 'viewer-a-v3' },
			{ ...scope, roomListId: 'south' }, { ...scope, roomIds: [] },
			{ ...scope, roomIds: ['Cedar', 'cedar-2'] }, { ...scope, roomIds: [], equipmentIds: ['cedar'] }
		];
		for (const current of scopes) {
			expect(previewRoomBooking(current, booking)).toStrictEqual({ status: 'unavailable' });
		}
		expect(previewRoomBooking({ ...scope, roomListId: '' }, { ...booking, roomListId: '' }))
			.toStrictEqual({ status: 'unavailable' });
		expect(check({ availability: { ...availability, resourceId: 'oak' } }))
			.toStrictEqual({ status: 'unavailable' });
	});

	it('checks membership before reading a restricted resource name or returning capacity errors', () => {
		const resource = {
			...room, id: 'other',
			get name(): string { throw new Error('Out-of-scope name read'); }
		};
		expect(check({ resource, quantity: 0 })).toStrictEqual({ status: 'unavailable' });
	});

	it('requires a separate equipment grant and treats even a partial request as exclusive', () => {
		const equipment: BookingSnapshot = {
			...booking, resource: { ...room, resourceType: 'equipment' }, quantity: 1,
			availability: { ...availability, busy: [original] }
		};
		expect(previewRoomBooking(scope, equipment)).toStrictEqual({ status: 'unavailable' });
		expect(previewRoomBooking({ ...scope, roomIds: [], equipmentIds: [room.id] }, equipment))
			.toMatchObject({ status: 'conflict', conflictCount: 1 });
	});
});

describe('capacity bounds', () => {
	it.each([1, 8, 2_147_483_647])('allows exactly %i places', capacity => {
		expect(check({ resource: { ...room, capacity }, quantity: capacity }).status).toBe('clear');
	});

	it.each([0, -1, 1.5, NaN, Infinity, 2_147_483_648])('refuses %s as either bound', value => {
		expect(check({ quantity: value }).status).toBe('invalidQuantity');
		expect(check({ resource: { ...room, capacity: value } }).status).toBe('unknownCapacity');
	});

	it('distinguishes unknown capacity from an oversized request with an overlap', () => {
		expect(check({ resource: { ...room, capacity: null } }).status).toBe('unknownCapacity');
		expect(check({ quantity: 9, availability: { ...availability, busy: [original] } }))
			.toMatchObject({ status: 'overCapacity', quantity: 9, capacity: 8, conflictCount: 1 });
	});
});

describe('conflicts and recurrence exceptions', () => {
	it('allows touching endpoints, compares offsets and counts a date only once', () => {
		const busy = [slot('11:00', '11:30'), slot('09:30', '10:00')];
		expect(check({ availability: { ...availability, busy } }).status).toBe('clear');
		const second = { start: '2026-12-03T11:59:59+01:00', end: '2026-12-03T12:00:00+01:00' };
		expect(check({ availability: { ...availability, busy: [second] } }).status).toBe('conflict');
		expect(check({ availability: { ...availability, busy: [...busy, second, original] } }))
			.toMatchObject({ status: 'conflict', conflictCount: 1 });
	});

	it('checks only the replacement and keeps cancelled dates in original order without mutating the draft', () => {
		const occurrences = Object.freeze([
			{ kind: 'cancelled', original: later },
			{ kind: 'moved', original, replacement: slot('14:00', '15:00') }
		] as const);
		const result = check({ occurrences, availability: { ...availability, busy: [original, later] } });
		expect(result).toMatchObject({
			status: 'clear', activeCount: 1, conflictCount: 0,
			rows: [
				{ kind: 'moved', replacement: { start: Date.parse('2026-12-03T14:00Z') }, conflict: false },
				{ kind: 'cancelled', conflict: false }
			]
		});
		expect(check({ occurrences, availability: { ...availability, busy: [slot('14:45', '16:00')] } }))
			.toMatchObject({ status: 'conflict', conflictCount: 1 });
	});

	it('flags both sides when a moved date collides with the series itself', () => {
		expect(check({ occurrences: [
			{ kind: 'scheduled', original },
			{ kind: 'moved', original: later, replacement: slot('09:30', '11:30') }
		] })).toMatchObject({ status: 'conflict', activeCount: 2, conflictCount: 2 });
	});

	it('never presents an empty or entirely cancelled series as available', () => {
		expect(check({ occurrences: [] }).status).toBe('unavailable');
		expect(check({ occurrences: [{ kind: 'cancelled', original }] }))
			.toMatchObject({ status: 'allCancelled', activeCount: 0, conflictCount: 0 });
	});

	it('rejects ambiguous duplicate originals, malformed times and incomplete coverage', () => {
		const duplicate = { ...original, start: '2026-12-03T11:00+01:00' };
		expect(check({ occurrences: [...booking.occurrences, { kind: 'cancelled', original: duplicate }] }).status)
			.toBe('unavailable');
		for (const start of ['2026-02-30T10:00Z', '2026-12-03T10:00', original.end, 'invalid']) {
			expect(check({ availability: { ...availability, busy: [{ ...original, start }] } }).status)
				.toBe('unavailable');
		}
		expect(check({ availability: null }).status).toBe('unavailable');
		expect(check({ occurrences: [{ kind: 'moved', original, replacement: slot('17:30', '18:30') }] }).status)
			.toBe('unavailable');
		expect(check({ availability: { ...availability, busy: Array.from({ length: 4097 }, () => original) } }).status)
			.toBe('unavailable');
	});
});
