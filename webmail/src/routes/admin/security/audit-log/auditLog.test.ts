import { describe, expect, it } from 'vitest';
import { auditPage, confirmedExport, displayTime, metadata, utcTimestamp, type AuditEvent } from './auditLog';

const event = {
	id: 1,
	occurredAt: '2026-06-18T12:45:01.000Z',
	actor: 'administrator',
	action: 'grantRole',
	target: 'role',
	outcome: 'success'
} satisfies AuditEvent;
const query = { page: 1, pageSize: 5, action: 'all', outcome: 'all' };

describe('audit metadata boundary', () => {
	it('projects only the six approved scalars without reading unrelated fields', () => {
		const raw = {
			...event,
			body: 'excluded',
			token: null,
			credentials: {},
			html: '<b>excluded</b>',
			details: { message: 'excluded' },
			get extra() { throw new Error('Unexpected field access'); }
		};
		const row = metadata(raw);
		expect(row).toStrictEqual(event);
		expect(row !== raw).toBe(true);
		expect(Object.isFrozen(row)).toBe(true);
		raw.id = 99;
		expect(row?.id).toBe(1);
	});

	it.each([
		{ id: 0 }, { id: -1 }, { id: 1.1 }, { id: '1' }, { id: Number.MAX_SAFE_INTEGER + 1 },
		{ actor: '<b>member</b>' }, { actor: 'constructor' }, { action: 'grantRole ' },
		{ action: ['grantRole'] }, { target: { name: 'role' } }, { outcome: 'unknown' },
		{ occurredAt: '2026-06-18T12:45:01Z extra' }
	])('rejects unsafe values inside allowed fields %o', patch => {
		expect(metadata({ ...event, ...patch })).toBeNull();
	});

	it('ignores inherited fields and never executes accessors', () => {
		expect(metadata(null)).toBeNull();
		expect(metadata([])).toBeNull();
		expect(metadata(Object.create(event))).toBeNull();
		expect(metadata({
			...event,
			get actor() { throw new Error('Accessor evaluated'); }
		})).toBeNull();
	});
});

describe('UTC timestamps', () => {
	it('shows canonical UTC seconds and retains nonzero milliseconds', () => {
		expect(displayTime(event)).toBe('2026-06-18 12:45:01');
		expect(displayTime({ ...event, occurredAt: '2026-06-18T12:45:01.007Z' })).toBe('2026-06-18 12:45:01.007');
	});

	it('normalizes explicit offsets across days and preserves milliseconds', () => {
		expect(utcTimestamp('2024-03-01T01:00:00+02:00')).toBe('2024-02-29T23:00:00.000Z');
		expect(utcTimestamp('2025-12-31T22:30:07.032-03:00')).toBe('2026-01-01T01:30:07.032Z');
		expect(utcTimestamp(event.occurredAt)).toBe(event.occurredAt);
	});

	it.each([
		'', '2026-06-18', '2026-06-18T12:45:01', '2026-02-29T12:00:00Z',
		'2026-04-31T09:00:00+01:00', '2026-06-18T24:00:00Z', '2026-01-01T01:00:00+24:00',
		'2026-06-18T12:45:01Z\n', null, 0
	])('rejects ambiguous or invalid input %o', value => {
		expect(utcTimestamp(value)).toBeNull();
	});
});

describe('checked audit pages', () => {
	const source = Object.freeze(Array.from({ length: 11 }, (_, i) => ({ ...event, id: i + 1 })));

	it('sorts by UTC instant then descending ID without changing the source', () => {
		const earlier = { ...event, id: 12, occurredAt: '2026-06-18T13:00:00+02:00' };
		const page = auditPage([...source, earlier], { ...query, page: 3 });
		expect(page?.total).toBe(12);
		expect(page?.rows.map(row => row.id)).toEqual([1, 12]);
		expect(source[0].id).toBe(1);
		expect(Object.isFrozen(page)).toBe(true);
		expect(Object.isFrozen(page?.rows)).toBe(true);
	});

	it('covers every event exactly once and rejects pages after an exact boundary', () => {
		const ids = [1, 2, 3].flatMap(page => auditPage(source, { ...query, page })?.rows.map(row => row.id) ?? []);
		expect(ids).toEqual([11, 10, 9, 8, 7, 6, 5, 4, 3, 2, 1]);
		expect(auditPage(source.slice(1), { ...query, page: 3 })).toBeNull();
		expect(auditPage(source, { ...query, pageSize: 10, page: 2 })?.rows).toEqual([event]);
		expect(auditPage(source, { ...query, pageSize: 25 })?.rows).toHaveLength(11);
	});

	it.each([0, -1, 1.5, NaN, Infinity, Number.MAX_SAFE_INTEGER, Number.MAX_SAFE_INTEGER + 1])(
		'rejects invalid page or size %o', value => {
			expect(auditPage(source, { ...query, page: value })).toBeNull();
			expect(auditPage(source, { ...query, pageSize: value })).toBeNull();
		}
	);

	it('applies both filters before paging and accepts only page one for no matches', () => {
		const denied = { ...event, id: 12, outcome: 'denied' };
		const other = { ...denied, id: 13, action: 'signIn' };
		const filter = { ...query, action: 'grantRole', outcome: 'denied' };
		expect(auditPage([...source, denied, other], filter)?.rows).toEqual([denied]);
		expect(auditPage(source, filter)).toStrictEqual({ rows: [], total: 0, page: 1, pageSize: 5 });
		expect(auditPage(source, { ...filter, page: 2 })).toBeNull();
		expect(auditPage(source, { ...query, action: 'unknown' })).toBeNull();
		expect(auditPage(source, { ...query, outcome: 'unknown' })).toBeNull();
	});

	it('fails closed on duplicate IDs or malformed records even outside the visible page', () => {
		expect(auditPage([...source, event], query)).toBeNull();
		expect(auditPage([...source, {}], query)).toBeNull();
	});
});

describe('confirmed page export', () => {
	it('requires a nonempty current snapshot and rejects stale confirmation', () => {
		const page = auditPage([event], query);
		const empty = auditPage([], query);
		expect(confirmedExport(page, null)).toBeNull();
		expect(confirmedExport(page, auditPage([event], query))).toBeNull();
		expect(confirmedExport(empty, empty)).toBeNull();
		expect(confirmedExport(null, null)).toBeNull();
	});

	it('exports only visible metadata and reapplies the allowlist before serialization', () => {
		const raw = { ...event, body: 'excluded', toJSON: () => 'excluded' };
		const source = Array.from({ length: 6 }, (_, i) => ({ ...raw, id: i + 1 }));
		const page = auditPage(source, { ...query, page: 2 });
		const expected = JSON.stringify([event], null, 2) + '\n';
		expect(confirmedExport(page, page)).toBe(expected);
		const extended = { ...query, rows: [raw], total: 1 };
		expect(confirmedExport(extended, extended)).toBe(expected);
	});
});
