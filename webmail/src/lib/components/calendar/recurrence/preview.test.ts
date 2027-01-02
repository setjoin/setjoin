import { describe, expect, it } from 'vitest';
import {
	MAX_OCCURRENCES,
	previewDelegate,
	previewRecurrence,
	type DelegateScope,
	type RecurrenceOverride,
	type Series
} from './preview';

const series = {
	calendarId: 'work',
	uid: 'Staff-sync',
	start: '20260112T090000Z',
	recurrenceRule: 'RRULE:FREQ=WEEKLY;COUNT=5'
} satisfies Series;

function exception(recurrenceId: string, uid = series.uid): RecurrenceOverride {
	return { uid, recurrenceId };
}

describe('UID and RECURRENCE-ID matching', () => {
	it('keeps the original slots for moved and cancelled events, including a move beyond COUNT', () => {
		const rows = Object.freeze([
			Object.freeze({ ...exception('20260119T090000Z'), start: '20260601T100000Z' }),
			Object.freeze({ ...exception('20260126T090000Z'), status: 'CANCELLED' })
		]);
		expect(previewRecurrence(series, rows)).toEqual({
			uid: 'Staff-sync', state: 'complete', occurrenceCount: 5,
			exceptions: [
				{
					index: 0, recurrenceId: '20260119T090000Z', original: '2026-01-19T09:00:00.000Z',
					duplicate: false, match: 'matched',
					cancelled: false, movedTo: '2026-06-01T10:00:00.000Z'
				},
				{
					index: 1, recurrenceId: '20260126T090000Z', original: '2026-01-26T09:00:00.000Z',
					duplicate: false, match: 'matched',
					cancelled: true, movedTo: null
				}
			]
		});
	});

	it('flags every collision on the same UID and instant without merging different UIDs', () => {
		const { exceptions } = previewRecurrence(series, [
			exception('20260119T090000Z'),
			exception('2026-01-19T10:00:00+01:00'),
			exception('20260119T090000Z', 'staff-sync'),
			exception('20260120T090000Z'),
			exception('20260120T090000Z')
		]);
		expect(exceptions.map(row => [row.match, row.duplicate])).toEqual([
			['matched', true], ['matched', true], ['orphan', false], ['orphan', true], ['orphan', true]
		]);
	});

	it('rejects impossible dates, missing IDs, and off-schedule starts even if the new time fits', () => {
		const { exceptions } = previewRecurrence(series, [
			exception('20260230T090000Z'), exception(''), exception(series.start, ''),
			exception('20260216T090000Z'), { ...exception('20260112T100000Z'), start: series.start }
		]);
		expect(exceptions.map(row => row.match)).toEqual(Array(5).fill('orphan'));
		expect(previewRecurrence({ ...series, uid: ' ' }, [exception(series.start, ' ')]))
			.toMatchObject({ uid: null, exceptions: [{ match: 'orphan' }] });
	});

	it('does not repair mixed date and time formats into a matching exception', () => {
		const { exceptions } = previewRecurrence(series, [
			exception('20260119T09:00:00Z'), exception('2026-01-19T090000Z'), exception('20260119T090000Z')
		]);
		expect(exceptions.map(row => [row.match, row.duplicate])).toEqual([
			['orphan', false], ['orphan', false], ['matched', false]
		]);
	});

	it('withholds matches for non-string identifiers without losing valid neighbors', () => {
		const invalid = { uid: series.uid, recurrenceId: 20260112 } as unknown as RecurrenceOverride;
		const { exceptions } = previewRecurrence(series, [invalid, invalid, exception(series.start)]);
		expect(exceptions.map(row => [row.match, row.duplicate])).toEqual([
			['orphan', false], ['orphan', false], ['matched', false]
		]);
	});

	it('keeps valid exceptions visible beside a missing row and a malformed cancellation', () => {
		const rows = [
			null, { ...exception(series.start), status: ['CANCELLED'] }, exception('20260119T090000Z')
		] as unknown as RecurrenceOverride[];
		expect(previewRecurrence(series, rows).exceptions).toMatchObject([
			{ match: 'orphan' }, { match: 'unchecked', cancelled: false }, { match: 'matched' }
		]);
	});

	it('does not treat absent identifiers as a duplicate series key', () => {
		const missing = { uid: series.uid };
		const result = previewRecurrence(series, [missing, missing]);
		expect(result.exceptions.map(row => [row.match, row.duplicate])).toEqual([
			['orphan', false], ['orphan', false]
		]);
	});
});

describe('bounded RRULE expansion', () => {
	it.each(['FREQ=DAILY', 'FREQ=DAILY;COUNT=2147483647'])('caps %s without false orphans', rule => {
		const result = previewRecurrence({ ...series, recurrenceRule: rule }, [
			exception('20260421T090000Z'), exception('20260422T090000Z'),
			exception('20260112T090001Z'), exception('20270101T090000Z', 'other')
		]);
		expect(result.state).toBe('limited');
		expect(result.occurrenceCount).toBe(MAX_OCCURRENCES);
		expect(result.exceptions.map(row => row.match)).toEqual(['matched', 'unchecked', 'orphan', 'orphan']);
	});

	it('distinguishes a complete series at the limit from a clipped one', () => {
		const exact = previewRecurrence({ ...series, recurrenceRule: 'FREQ=DAILY;COUNT=100' }, [
			exception('20260422T090000Z')
		]);
		expect(exact).toMatchObject({
			state: 'complete', occurrenceCount: 100, exceptions: [{ match: 'orphan' }]
		});
		const clipped = previewRecurrence({ ...series, recurrenceRule: 'FREQ=DAILY;UNTIL=20260501T090000Z' },
			[exception('20260502T090000Z')]);
		expect(clipped).toMatchObject({ state: 'limited', exceptions: [{ match: 'orphan' }] });
	});

	it('orders weekly BYDAY within Monday-based intervals and includes the exact UNTIL instant', () => {
		const result = previewRecurrence({
			...series, recurrenceRule: 'FREQ=WEEKLY;INTERVAL=2;BYDAY=SU,MO;UNTIL=20260126T090000Z'
		}, [
			exception('20260118T090000Z'), exception('20260119T090000Z'),
			exception('20260126T090000Z'), exception('20260201T090000Z')
		]);
		expect(result.occurrenceCount).toBe(3);
		expect(result.exceptions.map(row => row.match)).toEqual(['matched', 'orphan', 'matched', 'orphan']);
	});

	it.each([
		['MONTHLY', '20260131', '20260331'],
		['YEARLY', '20240229', '20280229']
	])('skips nonexistent %s dates without changing all-day identity', (freq, start, next) => {
		const result = previewRecurrence({ ...series, start, recurrenceRule: 'FREQ=' + freq + ';COUNT=2' },
			[exception(next), exception(next + 'T000000Z')]);
		expect(result).toMatchObject({
			state: 'complete', occurrenceCount: 2, exceptions: [{ match: 'matched' }, { match: 'orphan' }]
		});
	});

	it.each([
		'FREQ=HOURLY', 'FREQ=WEEKLY;BYDAY=ZZ', 'FREQ=DAILY;COUNT=0',
		'FREQ=DAILY;COUNT=1x', 'FREQ=DAILY;INTERVAL=-1', 'FREQ=DAILY;COUNT=2;COUNT=5',
		'FREQ=MONTHLY;BYSETPOS=1', 'FREQ=DAILY;COUNT=1;UNTIL=20260201T000000Z',
		'FREQ=DAILY;UNTIL=20260230T000000Z'
	])('does not guess membership or lose duplicates for %s', recurrenceRule => {
		const row = exception(series.start);
		expect(previewRecurrence({ ...series, recurrenceRule }, [row, row])).toMatchObject({
			state: 'unsupported', occurrenceCount: 0,
			exceptions: [{ match: 'unchecked', duplicate: true }, { match: 'unchecked', duplicate: true }]
		});
	});

	it('leaves exception membership unchecked for a non-string rule', () => {
		const malformed = { ...series, recurrenceRule: [series.recurrenceRule] } as unknown as Series;
		expect(previewRecurrence(malformed, [exception(series.start)]))
			.toMatchObject({ state: 'unsupported', occurrenceCount: 0, exceptions: [{ match: 'unchecked' }] });
	});

	it('defers named-zone rules instead of simulating DST with fixed UTC offsets', () => {
		expect(previewRecurrence({ ...series, timeZone: 'Europe/Berlin' }, [exception('20260119T090000')]))
			.toMatchObject({ state: 'unsupported', exceptions: [{ match: 'unchecked' }] });
	});
});

describe('calendar delegate scope', () => {
	const grant: DelegateScope = {
		calendarId: series.calendarId, email: 'delegate@example.test', role: 'delegate',
		canViewPrivate: false, canRespondOnBehalf: true
	};

	it('withholds permissions for missing delegate identity or a non-role label key', () => {
		expect(previewDelegate('work', { ...grant, email: null } as unknown as DelegateScope)).toBeUndefined();
		expect(previewDelegate('work', { ...grant, role: 'allowed' as DelegateScope['role'] })).toBeUndefined();
	});

	it('preserves each explicit permission and distinguishes missing evidence from no grant', () => {
		expect(previewDelegate('work', grant)).toEqual(grant);
		expect(previewDelegate('work', null)).toBeNull();
		expect(previewDelegate('work')).toBeUndefined();
		expect(previewDelegate('other', grant)).toBeUndefined();
		expect(previewDelegate('work', { ...grant, email: ' ' })).toBeUndefined();
	});
});
