import { describe, expect, it, vi } from 'vitest';
import { validateMessageTracking, type MessageTrackingEvent } from './messageTracking';

const event: MessageTrackingEvent = {
	tenantId: 'north',
	messageId: 'message-1',
	recipient: 'sales@example.com',
	kind: 'receive',
	timestamp: '2026-01-12T12:00:00Z'
};

function validate(events: unknown) {
	return validateMessageTracking(event.tenantId, event.messageId, events);
}

describe('validateMessageTracking', () => {
	it('checks exact own scope fields before inspecting payloads or producing groups', () => {
		const read = vi.fn(() => { throw new Error('Unexpected payload read'); });
		const other = { ...event, messageId: 'message-10', get recipient() { return read(); } };
		const inheritedTenant = Object.create({ tenantId: event.tenantId }, {
			messageId: { value: event.messageId }, recipient: { get: read }
		});
		const inheritedMessage = Object.create({ messageId: event.messageId }, {
			tenantId: { value: event.tenantId }, recipient: { get: read }
		});
		const excluded = [
			{ ...event, tenantId: 'south', get messageId() { return read(); } },
			...['North', 'north ', 'north-east', '', null, undefined, 1].map(tenantId => ({
				tenantId, messageId: event.messageId, get recipient() { return read(); }
			})),
			other, inheritedTenant, inheritedMessage, null, {}, []
		];
		expect(validate(excluded)).toEqual([]);
		expect(validate([...excluded, event])).toEqual(validate([event]));
		expect(read).not.toHaveBeenCalled();
	});

	it('rejects ambiguous scope and unavailable snapshots without inferring the tenant from rows', () => {
		for (const invalid of ['', ' ', 'north ', '\nnorth', 'no\u200brth', null, undefined, 42, {}]) {
			expect(validateMessageTracking(invalid, event.messageId, [{ ...event, tenantId: invalid }])).toBeNull();
			expect(validateMessageTracking(event.tenantId, invalid, [{ ...event, messageId: invalid }])).toBeNull();
		}
		for (const invalid of [null, undefined, {}, event, '']) expect(validate(invalid)).toBeNull();
		expect(validate([])).toEqual([]);
	});

	it('sorts by instant per recipient, preserving ties and retries without mutating input', () => {
		const retry = { ...event, kind: 'retry', timestamp: '2026-01-12T07:01:00-05:00' };
		const rows = Object.freeze([
			{ ...event, kind: 'deliver', timestamp: '2026-01-12T12:01:00.001Z' },
			{ ...event, recipient: 'Sales@example.com', kind: 'fail' },
			retry, retry,
			{ ...event, kind: 'redirect', timestamp: '2026-01-12T12:01:00Z' },
			Object.freeze(event)
		]);
		const groups = validate(rows);
		expect(groups?.map(group => group.recipient)).toEqual(['sales@example.com', 'Sales@example.com']);
		expect(groups?.[0].events.map(entry => entry.kind)).toEqual([
			'receive', 'retry', 'retry', 'redirect', 'deliver'
		]);
		expect(groups?.[1].events.map(entry => entry.kind)).toEqual(['fail']);
		expect(groups?.[0].events[1].timestamp).toBe('2026-01-12T12:01:00.000Z');
		expect(rows[0].kind).toBe('deliver');
	});

	it('keeps only timeline fields and never reads unrelated metadata', () => {
		const read = vi.fn();
		const result = validate([{ ...event, get subject() { return read(); }, extra: 'ignored' }]);
		expect(result).toEqual([{
			recipient: event.recipient,
			events: [{ kind: 'receive', time: Date.parse(event.timestamp), timestamp: '2026-01-12T12:00:00.000Z' }]
		}]);
		expect(read).not.toHaveBeenCalled();
	});

	it('withholds partial histories on invalid matching payloads and unreadable fields', () => {
		for (const kind of ['Deliver', 'delete', 'constructor', '__proto__', null, 1]) {
			expect(validate([event, { ...event, kind }])).toBeNull();
		}
		for (const recipient of ['', 'no-address', 'a@@example.com', 'a b@example.com',
			'a\u202e@example.com', 'a\n@example.com', '<a@example.com>', null]) {
			expect(validate([event, { ...event, recipient }])).toBeNull();
		}
		const inherited = Object.setPrototypeOf({ tenantId: event.tenantId, messageId: event.messageId }, event);
		expect(validate([inherited])).toBeNull();
		expect(validate([{ ...event, get kind() { throw new Error('Unreadable event'); } }])).toBeNull();
	});

	it('rejects ambiguous or impossible dates, including dates that would roll over', () => {
		for (const timestamp of [
			'2026-02-29T12:00:00Z', '2026-01-12', '2026-01-12T12:00:00',
			'2026-01-12T24:00:00Z', '2026-01-12T12:00:00+26:00', 'yesterday', 0, null
		]) expect(validate([{ ...event, timestamp }])).toBeNull();
		expect(validate([{ ...event, timestamp: '2024-02-29T23:59:59Z' }])).toHaveLength(1);
	});
});
