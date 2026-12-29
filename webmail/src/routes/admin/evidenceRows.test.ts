import { describe, expect, it } from 'vitest';
import { id, readCases, readHold, readJob, readPurge, readRows, readSearch, record, statusOf, type MailRow } from './evidenceRows';

const row: MailRow = { id: 11, subject: 'Renewal terms', from: 'billing@example.test', mailbox: 'legal@example.test', receivedAt: '2026-01-15T10:30:00Z' };
const otherRow: MailRow = { id: 12, subject: 'Delivery schedule', from: 'ops@example.test', mailbox: 'legal@example.test', receivedAt: '2026-01-16T11:00:00Z' };
const filters = { keywords: 'renewal', fromAddr: 'billing@example.test', dateFrom: '2026-01-01', dateTo: '2026-01-31' };
const searchMeta = { id: 41, name: 'Query', caseId: 7, status: 'complete', resultCount: 1, ...filters, createdAt: '2026-02-01T00:00:00Z' };

function job(changes: Record<string, unknown> = {}, results: MailRow[] | null = [row]) {
	return readJob({ search: { ...searchMeta, ...changes }, results }, 41, 7, filters);
}

describe('evidenceRows', () => {
	it('validates primitive guards and action receipt status', () => {
		expect(record({})).toBe(true);
		expect(record([])).toBe(false);
		expect(id(11)).toBe(true);
		expect(id('11')).toBe(false);
		expect(statusOf({ status: 200 })).toBe(200);
		expect(statusOf({ status: '200' })).toBeUndefined();
		expect(statusOf(null)).toBeUndefined();
	});

	it('rejects malformed and duplicate rows and cases', () => {
		expect(readRows([row, otherRow])).toEqual([row, otherRow]);
		expect(() => readRows([{ ...row, subject: null }])).toThrow();
		expect(() => readRows([row, { ...row, subject: 'Duplicate' }])).toThrow();
		const cases = [{ id: 101, name: 'Case Alpha' }, { id: 102, name: 'Case Beta' }];
		const active = cases.map((entry) => ({ ...entry, status: 'active' }));
		expect(readCases([...active, { id: 103, name: 'Retired', status: 'closed' }])).toEqual(cases);
		expect(() => readCases([{ id: 101, name: 7, status: 'active' }])).toThrow();
		expect(() => readCases([active[0], { ...active[0], name: 'Duplicate' }])).toThrow();
	});

	it('limits actions to the complete list returned for this query', () => {
		expect(readSearch({ results: [row], total: 1 })).toEqual([row]);
		expect(readSearch({ results: [], total: 0 })).toEqual([]);
		expect(() => readSearch({ results: null, total: 0 })).toThrow();
		expect(() => readSearch({ results: [row], total: 2 })).toThrow();
		expect(() => readSearch({ results: [row] })).toThrow();
		expect(() => readSearch({ results: [{ ...row, id: Number.MAX_SAFE_INTEGER + 1 }], total: 1 })).toThrow();
		expect(() => readSearch({ results: [{ ...row, receivedAt: 'unknown' }], total: 1 })).toThrow();
		expect(() => readSearch({ results: [{ ...row, mailbox: '' }], total: 1 })).toThrow();
	});

	it('checks the received calendar day before applying the time zone offset', () => {
		const leapDay = { ...row, receivedAt: '2028-02-29T23:30:00.123456-02:00' };
		expect(readRows([leapDay])).toEqual([leapDay]);
		expect(() => readRows([{ ...row, receivedAt: '2026-02-29T10:30:00Z' }])).toThrow();
	});

	it('validates mixed purge and partial hold receipts', () => {
		const purge = { deleted: 2, held: 1, notFound: 1 };
		expect(readPurge(purge, 4)).toEqual(purge);
		expect(() => readPurge(purge, 3)).toThrow();
		expect(() => readPurge({ deleted: 2, held: 1, notFound: 0 }, 4)).toThrow();
		const hold = { held: 2, total: 5, legal_hold_objects: 2 };
		expect(readHold(hold, 5)).toEqual({ held: 2, total: 5 });
		expect(() => readHold(hold, 4)).toThrow();
		expect(() => readHold({ held: 6, total: 5 }, 5)).toThrow();
	});

	it('matches job, case, filters and the precise count before offering evidence', () => {
		expect(job()).toEqual({ status: 'complete', rows: [row], total: 1 });
		expect(job({ resultCount: 0 }, null)).toEqual({ status: 'complete', rows: [], total: 0 });
		for (const change of [{ id: 42 }, { caseId: 8 }, { keywords: 'other' }, { dateFrom: undefined },
				{ dateTo: '2028-02-01' }, { fromAddr: 'other@example.test' }, { kql: 'different' }, { mailboxIds: [9] }]) {
			expect(() => job(change)).toThrow();
		}
		expect(() => job({ resultCount: 0 })).toThrow();
		expect(() => job({ status: 'paused' }, null)).toThrow();
		expect(() => job({ status: 'failed' })).toThrow();
		expect(() => readJob(null, 41, 7, filters)).toThrow();
		expect(job({ resultCount: undefined }, null)).toMatchObject({ status: 'unavailable', rows: [] });
		expect(job({}, null)).toMatchObject({ status: 'unavailable', rows: [] });
		expect(job({}, [])).toMatchObject({ status: 'unavailable', rows: [] });
		expect(readJob({ search: { ...searchMeta, caseId: undefined }, results: null }, 41, null, filters))
			.toMatchObject({ status: 'unavailable', rows: [], total: 1 });
	});

	it.each(['pending', 'running', 'failed', 'cancelled'])('shows %s without actionable rows', (status) => {
		expect(job({ status, resultCount: undefined }, null)).toEqual({ status, rows: [] });
	});
});
