import { describe, expect, it } from 'vitest';
import {
	availability, prepareBoard, slaCountdown, utcMillis, validateDispatch,
	type CalendarSlot, type Ticket
} from './dispatch';

const scopeKey = 'session-a';
const now = Date.parse('2026-12-28T08:00:00Z');
const ticket: Ticket = { id: 'T1', subject: 'Inspect pump', dueUtc: '2026-12-28T09:00:00Z' };
const slot: CalendarSlot = {
	id: 'A', technicianId: 'tech-1', technicianName: 'Lee', busy: false,
	startUtc: '2026-12-28T09:00:00Z', endUtc: '2026-12-28T10:00:00Z'
};

describe('UTC deadlines', () => {
	it.each([
		'2026-12-28', '2026-12-28T08:00:00', '2026-12-28T08:00:00+01:00',
		'2026-02-29T08:00:00Z', '2026-12-28T24:00:00Z', '2026-12-28T08:60:00Z',
		'2026-12-28T08:00:00.0001Z', 'invalid'
	])('rejects %s', (value) => {
		expect(utcMillis(value)).toBeNaN();
		expect(prepareBoard(scopeKey, { scopeKey, tickets: [{ ...ticket, dueUtc: value }], slots: [] })).toBeNull();
	});

	it('accepts leap days and preserves milliseconds', () => {
		expect(utcMillis('2028-02-29T00:00:00Z')).toBe(Date.UTC(2028, 1, 29));
		expect(utcMillis('2026-12-28T08:00:00.125Z')).toBe(now + 125);
	});

	it('counts past midnight without wrapping and distinguishes the exact deadline', () => {
		expect(slaCountdown(now + 90_061_000, now)).toEqual({ state: 'remaining', clock: '25:01:01' });
		expect(slaCountdown(now + 1, now)).toEqual({ state: 'remaining', clock: '00:00:01' });
		expect(slaCountdown(now, now)).toEqual({ state: 'due', clock: '00:00:00' });
		expect(slaCountdown(now - 1000, now)).toEqual({ state: 'overdue', clock: '00:00:01' });
	});
});

describe('Calendar dispatch validation', () => {
	it('rejects stale, empty and missing company context', () => {
		const source = { scopeKey, tickets: [ticket], slots: [slot] };
		expect(prepareBoard(null, source)).toBeNull();
		expect(prepareBoard('session-b', source)).toBeNull();
		expect(prepareBoard('', { ...source, scopeKey: '' })).toBeNull();
		expect(prepareBoard(scopeKey, null)).toBeNull();
	});

	it('rejects ambiguous IDs, invalid bounds and inconsistent assignments', () => {
		expect(prepareBoard(scopeKey, { scopeKey, tickets: [ticket, ticket], slots: [] })).toBeNull();
		expect(prepareBoard(scopeKey, { scopeKey, tickets: [], slots: [slot, slot] })).toBeNull();
		for (const change of [
			{ technicianId: ' ' }, { startUtc: slot.endUtc }, { endUtc: 'invalid' },
			{ endUtc: '2026-12-28T07:00:00Z' }, { ticketId: ticket.id }
		]) {
			expect(prepareBoard(scopeKey, { scopeKey, tickets: [ticket], slots: [{ ...slot, ...change }] })).toBeNull();
		}
	});

	it('sorts without mutating and emits only the Calendar assignment fields', () => {
		const earlier = { ...ticket, id: 'T2', dueUtc: '2026-12-28T08:30:00Z' };
		const source = { scopeKey, tickets: [ticket, earlier], slots: [slot] };
		const board = prepareBoard(scopeKey, source);
		expect(board?.tickets[0].id).toBe('T2');
		expect(source.tickets[0].id).toBe('T1');
		if (!board) throw new Error('Invalid fixture');
		const view = availability(board, []);
		expect(validateDispatch(view, 'T1', 'A', now)).toEqual({
			ticketId: 'T1', slotId: 'A', technicianId: 'tech-1',
			startUtc: slot.startUtc, endUtc: slot.endUtc
		});
		expect(validateDispatch(view, 'missing', 'A', now)).toBeNull();
		expect(validateDispatch(view, 'T1', 'missing', now)).toBeNull();
		expect(validateDispatch(view, 'T1', 'A', NaN)).toBeNull();
		expect(validateDispatch(view, 'T1', 'A', Date.parse(slot.startUtc) - 1)).not.toBeNull();
		expect(validateDispatch(view, 'T1', 'A', Date.parse(slot.startUtc))).toBeNull();
		expect(validateDispatch(view, 'T1', 'A', Date.parse(slot.startUtc) + 1)).toBeNull();
	});

	it('respects existing and proposed assignments, adjacent slots and separate technicians', () => {
		const slots = [
			{ ...slot, busy: true, ticketId: 'T1' },
			{ ...slot, id: 'overlap', startUtc: '2026-12-28T09:30:00Z' },
			{ ...slot, id: 'next', startUtc: slot.endUtc, endUtc: '2026-12-28T11:00:00Z' },
			{ ...slot, id: 'other', technicianId: 'tech-2' }
		];
		const board = prepareBoard(scopeKey, { scopeKey, tickets: [ticket, { ...ticket, id: 'T2' }], slots });
		if (!board) throw new Error('Invalid fixture');
		const view = availability(board, []);
		expect(validateDispatch(view, 'T1', 'next', now)).toBeNull();
		expect(validateDispatch(view, 'T2', 'A', now)).toBeNull();
		expect(validateDispatch(view, 'T2', 'overlap', now)).toBeNull();
		expect(validateDispatch(view, 'T2', 'next', now)).not.toBeNull();
		const visit = validateDispatch(view, 'T2', 'other', now);
		if (!visit) throw new Error('Expected the second technician to be available');
		const after = availability(board, [visit]);
		expect(validateDispatch(after, 'T2', 'next', now)).toBeNull();
		expect(after.slots.find((row) => row.id === 'other')?.blocked).toBe(true);
		expect(view.slots.find((row) => row.id === 'other')?.blocked).toBe(false);
	});
});
