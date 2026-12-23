import { describe, expect, it } from 'vitest';
import { parseLatestReceipt } from './latestReceipt';

const MAX_SAFE_COUNT = 9007199254740991;
const MAX_JOB_ID = '9223372036854775807';

const completed = {
	projection: 'latest',
	status: 'completed',
	id: '71',
	sources: ['imap', 'ics'],
	progress: {
		connector: { imported: 2, items_done: 4 },
		ics: { imported: 1, skipped: 0 },
	},
};

const receiptWith = (overrides: Record<string, unknown>) => ({ ...completed, ...overrides });

describe('parseLatestReceipt', () => {
	it('returns the exact opt-in none receipt', () => {
		const value = { projection: 'latest', status: 'none' };
		expect(parseLatestReceipt(value)).toEqual(value);
	});

	it('returns a valid completed receipt without inferring totals', () => {
		expect(parseLatestReceipt(completed)).toEqual(completed);
	});

	it.each([
		'pending',
		'testing',
		'fetching',
		'importing',
		'paused',
		'completed',
		'failed',
		'cancelled',
	])('accepts supported status %s', (status) => {
		const value = receiptWith({ status });
		expect(parseLatestReceipt(value)).toEqual(value);
	});

	it('accepts unknown-scope sources with meaningful counters', () => {
		const value = receiptWith({
			status: 'importing',
			sources: [],
			progress: { connector: { items_done: 1 }, ics: { imported: MAX_SAFE_COUNT } },
		});
		expect(parseLatestReceipt(value)).toEqual(value);
	});

	it('accepts legitimate empty progress and each canonical source', () => {
		const value = receiptWith({
			status: 'fetching',
			sources: ['imap', 'ics', 'vcf', 'ews', 'm365'],
			progress: {},
		});
		expect(parseLatestReceipt(value)).toEqual(value);
	});

	it('accepts canonical subsets and the maximum positive bigint id', () => {
		const value = receiptWith({
			status: 'completed',
			id: MAX_JOB_ID,
			sources: ['vcf', 'm365'],
			progress: { vcf: { imported: 0, skipped: MAX_SAFE_COUNT } },
		});
		expect(parseLatestReceipt(value)).toEqual(value);
	});

	it.each([
		['stale legacy response', { status: 'completed', id: '71', sources: [], progress: {} }],
		['wrong projection', receiptWith({ projection: 'legacy' })],
		['unsupported status', receiptWith({ status: 'running' })],
		['none with extra fields', { projection: 'latest', status: 'none', id: '71' }],
		['top-level extra key', receiptWith({ extra: true })],
		['unknown category', receiptWith({ progress: { thread_reconcile: { imported: 1 } } })],
		['non-object category', receiptWith({ progress: { ics: [] } })],
		['unsafe total', receiptWith({ progress: { connector: { imported: 1, items_total: 2 } } })],
		['unsupported ics counter', receiptWith({ progress: { ics: { items_done: 1 } } })],
		['unsupported connector counter', receiptWith({ progress: { connector: { skipped: 1 } } })],
		['unsupported vcf counter', receiptWith({ progress: { vcf: { items_failed: 1 } } })],
		['zero id', receiptWith({ id: '0' })],
		['leading-zero id', receiptWith({ id: '071' })],
		['negative id', receiptWith({ id: '-1' })],
		['fractional id', receiptWith({ id: '1.5' })],
		['overflowing bigint id', receiptWith({ id: '9223372036854775808' })],
		['numeric id', receiptWith({ id: 71 })],
		['empty id', receiptWith({ id: '' })],
		['non-canonical source order', receiptWith({ sources: ['ics', 'imap'] })],
		['duplicate source', receiptWith({ sources: ['imap', 'imap'] })],
		['unknown source', receiptWith({ sources: ['gmail'] })],
		['non-string source', receiptWith({ sources: [1] })],
		['missing sources', receiptWith({ sources: undefined })],
		['missing progress', receiptWith({ progress: undefined })],
		['null progress', receiptWith({ progress: null })],
		['array progress', receiptWith({ progress: [] })],
		['stringified count', receiptWith({ progress: { connector: { imported: '2' } } })],
		['negative count', receiptWith({ progress: { connector: { imported: -1 } } })],
		['fractional count', receiptWith({ progress: { ics: { imported: 1.5 } } })],
		['count above safe integer', receiptWith({ progress: { vcf: { imported: MAX_SAFE_COUNT + 1 } } })],
		['object count', receiptWith({ progress: { connector: { imported: {} } } })],
		['array count', receiptWith({ progress: { connector: { imported: [] } } })],
		['boolean count', receiptWith({ progress: { connector: { imported: true } } })],
		['non-finite count', receiptWith({ progress: { connector: { imported: Infinity } } })],
	])('returns null for %s', (_label, value) => {
		expect(parseLatestReceipt(value)).toBeNull();
	});

	it.each([[null], [undefined], [true], [1], ['latest'], [[]]])(
		'returns null for non-object response %#',
		(value) => {
			expect(parseLatestReceipt(value)).toBeNull();
		},
	);
});
