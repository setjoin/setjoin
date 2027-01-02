import { describe, expect, it } from 'vitest';
import { validateBankFeeds, type BankFeed, type BankFeedSnapshot, type BankTransaction } from './bankFeeds';

const row: BankTransaction = {
	externalId: 'line-1', currency: 'EUR', bookingDate: '2024-03-01', amountMinor: -1234n
};
const feed: BankFeed = {
	accountId: 'a', name: 'North', currency: 'EUR', lastSuccessAt: '2024-03-01T00:00:00Z',
	syncFailed: false, importedIds: [], transactions: [row]
};
const scope = { companyId: 'company-a', identityId: 'user-a', capabilityId: 'grant-a', scopeId: 'v1' };
const access = { ...scope, canPreview: true };
const snapshot: BankFeedSnapshot = {
	status: 'available', scope,
	lockDate: '2024-02-29', asOf: '2024-03-01T12:00:00Z', feeds: [feed]
};

function review(change: Partial<BankFeed>) {
	const result = validateBankFeeds({ ...snapshot, feeds: [{ ...feed, ...change }] }, access);
	if (!result) throw new Error('Expected a valid feed snapshot');
	return result.feeds[0];
}

describe('validateBankFeeds', () => {
	it('rejects absent, denied and revoked access before reading financial fields', () => {
		const unreadable = {
			...snapshot,
			get feeds(): readonly BankFeed[] { throw new Error('Unexpected feed read'); }
		};
		expect(validateBankFeeds(unreadable, null)).toBeNull();
		expect(validateBankFeeds(unreadable, { ...access, canPreview: false })).toBeNull();
		expect(validateBankFeeds({ status: 'revoked' }, access)).toBeNull();
	});

	it.each(['companyId', 'identityId', 'capabilityId', 'scopeId'] as const)(
		'requires a valid matching %s', (key) => {
			expect(validateBankFeeds(snapshot, { ...access, [key]: 'other' })).toBeNull();
			const invalid = { ...scope, [key]: ' ' };
			expect(validateBankFeeds({ ...snapshot, scope: invalid }, { ...invalid, canPreview: true })).toBeNull();
		}
	);

	it.each([0n, 9007199254740993n, -900719925474099312345n])('keeps exact minor units %s', (amountMinor) => {
		const result = review({ transactions: [{ ...row, amountMinor }] });
		expect(result.rows[0]).toMatchObject({ amount: amountMinor, eligible: true });
	});

	it('excludes both copies of a repeated reference and previously imported rows without consuming the input', () => {
		const transactions = Object.freeze([
			row, { ...row, externalId: 'already' }, { ...row, amountMinor: 700n },
			{ ...row, externalId: 'new' }
		]);
		const input = { transactions, importedIds: ['already'] };
		const result = review(input);
		expect(result.rows.map((entry) => entry.blockers)).toEqual([
			['duplicate'], ['duplicate'], ['duplicate'], []
		]);
		expect(result.eligibleIds).toEqual(['new']);
		expect(review(input)).toEqual(result);
	});

	it('rejects a missing import history entry even between valid references', () => {
		const importedIds = ['prior'];
		importedIds[2] = 'later';
		const incomplete = { ...feed, importedIds };
		expect(validateBankFeeds({ ...snapshot, feeds: [incomplete] }, access)).toBeNull();
	});

	it('keeps duplicate history per account and never nets distinct currencies', () => {
		const other = {
			...feed, accountId: 'b', currency: 'JPY', transactions: [{ ...row, currency: 'JPY' }]
		};
		const result = validateBankFeeds({
			...snapshot, feeds: [{ ...feed, importedIds: [row.externalId] }, other]
		}, access);
		expect(result?.feeds.map((item) => item.eligibleIds)).toEqual([[], ['line-1']]);
		expect(result?.feeds[1].rows[0].amount).toBe(-1234n);
	});

	it('locks through the last closed day, retaining independent duplicate findings', () => {
		const transactions = [
			{ ...row, externalId: 'before', bookingDate: '2024-02-28' },
			{ ...row, externalId: 'on', bookingDate: '2024-02-29' },
			row
		];
		const result = review({ transactions, importedIds: ['on'] });
		expect(result.rows.map((entry) => entry.blockers)).toEqual([
			['locked'], ['duplicate', 'locked'], []
		]);
		expect(result.eligibleIds).toEqual(['line-1']);
		const open = validateBankFeeds({ ...snapshot, lockDate: null, feeds: [{ ...feed, transactions }] }, access);
		expect(open?.feeds[0].eligibleIds).toEqual(['before', 'on', 'line-1']);
	});

	it.each([
		{ bookingDate: '2024-02-30' }, { bookingDate: '2024-3-1' },
		{ bookingDate: '2024-03-01T00:00:00Z' }, { amountMinor: Number.NaN },
		{ amountMinor: 1234 }, { amountMinor: 1.5 },
		{ externalId: ' ' }, { externalId: ' line-1' }
	])('refuses malformed transaction %o', (change) => {
		const result = review({ transactions: [{ ...row, ...change } as BankTransaction] });
		expect(result.rows[0].blockers).toEqual(['invalid']);
		expect(result.eligibleIds).toEqual([]);
	});

	it('does not relabel a mismatched amount or allow currency changes to bypass duplicates', () => {
		const result = review({ transactions: [row, { ...row, currency: 'JPY' }] });
		expect(result.rows[1]).toMatchObject({ amount: null, blockers: ['currencyMismatch', 'duplicate'] });
		expect(result.eligibleIds).toEqual([]);
	});

	it.each([
		['2024-02-29T12:00:00.001Z', false, 'current'],
		['2024-02-29T12:00:00Z', false, 'stale'],
		['2024-03-01T11:59:59Z', true, 'failed'],
		[null, true, 'failed'],
		[null, false, 'never']
	] as const)('checks last success %s and failure %s', (lastSuccessAt, syncFailed, health) => {
		const result = review({ lastSuccessAt, syncFailed });
		expect(result.health).toBe(health);
		expect(result.eligibleIds).toEqual(health === 'current' ? ['line-1'] : []);
	});

	it.each([
		{ asOf: '2024-03-01T12:00:00' }, { lockDate: '2023-02-29' }, { lockDate: '' },
		{ feeds: [feed, feed] }, { feeds: [{ ...feed, currency: 'ZZZ' }] },
		{ feeds: [{ ...feed, importedIds: [''] }] },
		{ feeds: [{ ...feed, lastSuccessAt: '2024-03-01T12:00:01Z' }] },
		{ feeds: [{ ...feed, lastSuccessAt: '2024-02-30T12:00:00Z' }] }
	])('fails closed on an invalid snapshot %o', (change) => {
		expect(validateBankFeeds({ ...snapshot, ...change }, access)).toBeNull();
	});

	it('distinguishes an empty snapshot from missing lock or history data', () => {
		expect(validateBankFeeds({ ...snapshot, feeds: [] }, access)?.feeds).toEqual([]);
		expect(validateBankFeeds(null, access)).toBeNull();
		expect(validateBankFeeds({ ...snapshot, lockDate: undefined } as unknown as BankFeedSnapshot, access)).toBeNull();
		const incomplete = { ...feed, importedIds: undefined } as unknown as BankFeed;
		expect(validateBankFeeds({ ...snapshot, feeds: [incomplete] }, access)).toBeNull();
	});
});
