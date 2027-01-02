import { describe, expect, it, vi } from 'vitest';
import { httpRequest } from '$lib/http';
import { createV031AccountingClient, type JournalEntryPostRequest } from '$lib/api/erp/v031Accounting';
import {
	createErpCardT43, type T43Context, type T43Post, type T43Receipt, type T43Reverse
} from '$lib/erp/erpCardT43';
import { validateBankFeeds, type BankFeed, type BankFeedSnapshot } from '../bank-feeds/bankFeeds';
import { parseStatement } from '../bank-reconciliation/statement';
import { canPost, transitionPeriod, type FiscalPeriod, type FxSnapshot } from '../fiscal-periods/validator';

vi.mock('$lib/http', async (importOriginal) => {
	const actual = await importOriginal<typeof import('$lib/http')>();
	return { ...actual, httpRequest: vi.fn() };
});

const companyId = '9007199254740993';
const actorId = 'accountant';
const scope = { companyId, identityId: actorId, capabilityId: 'bank-preview', scopeId: 'grant-1' };
const access = { ...scope, canPreview: true };
const march: FiscalPeriod = {
	companyId, id: '3', state: 'open', start: '2026-03-01', end: '2026-03-31'
};
const asOf = '2026-04-01T01:00:00Z';

function statementFeed(accountId: string, currency: string, rows: string[]): BankFeed {
	const statement = parseStatement('CSV', ['id,date,amount,currency', ...rows].join('\n'));
	if (!statement.ok) throw new Error(statement.error);
	return {
		accountId, currency, name: currency + ' deposits', lastSuccessAt: asOf,
		syncFailed: false, importedIds: [],
		transactions: statement.lines.map(line => ({
			externalId: line.id, bookingDate: line.date, currency: line.currency, amountMinor: line.amountMinor
		}))
	};
}

const euro = statementFeed('101', 'EUR', [
	'prior,2026-03-30,-1.25,EUR',
	'month-end,2026-03-31,20.00,EUR',
	'deposit,2026-04-01,12.05,EUR',
	'foreign,2026-04-01,1205,JPY'
]);
const yen = statementFeed('102', 'JPY', [
	'month-end,2026-03-31,2000,JPY',
	'deposit,2026-04-01,1205,JPY'
]);
const snapshot: BankFeedSnapshot = {
	status: 'available', scope, asOf, lockDate: march.end, feeds: [euro, yen]
};

describe('multi-currency bank feeds and hard lock dates (#1977)', () => {
	it('locks both accounts through month end and keeps equal minor amounts in their own currency', () => {
		const result = validateBankFeeds(snapshot, access);
		expect(result?.feeds).toMatchObject([
			{
				accountId: '101', currency: 'EUR', eligibleIds: ['deposit'],
				rows: [
					{ amount: -125n, blockers: ['locked'], eligible: false },
					{ amount: 2000n, blockers: ['locked'], eligible: false },
					{ amount: 1205n, blockers: [], eligible: true },
					{ amount: null, blockers: ['currencyMismatch'], eligible: false }
				]
			},
			{
				accountId: '102', currency: 'JPY', eligibleIds: ['deposit'],
				rows: [
					{ amount: 2000n, blockers: ['locked'], eligible: false },
					{ amount: 1205n, blockers: [], eligible: true }
				]
			}
		]);
		const imported = { ...euro, importedIds: ['month-end', 'deposit'] };
		const updated = validateBankFeeds({ ...snapshot, feeds: [imported, yen] }, access);
		expect(updated?.feeds[0].rows[1].blockers).toEqual(['duplicate', 'locked']);
		expect(updated?.feeds.map(feed => feed.eligibleIds)).toEqual([[], ['deposit']]);
	});

	it('only treats an explicit null lock date as unlocked for the current grant', () => {
		const unlocked = { ...snapshot, lockDate: null };
		expect(validateBankFeeds(unlocked, access)?.feeds.map(feed => feed.eligibleIds)).toEqual([
			['prior', 'month-end', 'deposit'], ['month-end', 'deposit']
		]);
		expect(validateBankFeeds({ ...snapshot, lockDate: '2026-02-29' }, access)).toBeNull();
		expect(validateBankFeeds(unlocked, { ...access, scopeId: 'grant-2' })).toBeNull();
	});

	it('requires current quotes for both feed currencies before closing the posting period', () => {
		const member = { activeCompanyId: companyId, actorId, membership: { companyId, actorId, revoked: false } };
		const change = { ...member, enabled: true, at: asOf };
		const lastInstant = '2026-03-31T23:59:59.999Z';
		expect(canPost(march, lastInstant, true, member)).toBe(true);
		const closing = transitionPeriod({ ...change, period: march, to: 'closing' });
		if (!closing.ok) throw new Error(closing.issue.code);
		expect(canPost(closing.period, lastInstant, true, member)).toBe(false);

		const eur = { currency: 'EUR', rate: '1.08', quotedAt: asOf };
		const jpy = { currency: 'JPY', rate: '0.0067', quotedAt: '2026-04-01T00:00:00Z' };
		const fx: FxSnapshot = {
			companyId, baseCurrency: 'USD', requiredCurrencies: snapshot.feeds.map(feed => feed.currency),
			asOf, maxAgeMs: 3_600_000, rates: [eur, jpy]
		};
		const close = { ...change, period: closing.period, to: 'closed' } as const;
		expect(transitionPeriod({ ...close, fx: { ...fx, rates: [jpy] } })).toEqual({
			ok: false, issue: { code: 'missingRate', currency: 'EUR' }
		});
		expect(transitionPeriod({ ...close, fx: { ...fx, maxAgeMs: fx.maxAgeMs - 1 } })).toEqual({
			ok: false, issue: { code: 'staleRate', currency: 'JPY' }
		});
		const closed = transitionPeriod({ ...close, fx });
		if (!closed.ok) throw new Error(closed.issue.code);
		expect(closed.audit).toMatchObject({ companyId, periodId: '3', from: 'closing', to: 'closed' });
		expect(canPost(closed.period, lastInstant, true, member)).toBe(false);
		const locked = validateBankFeeds({ ...snapshot, lockDate: closed.period.end }, access);
		expect(locked?.feeds.map(feed => feed.eligibleIds)).toEqual([['deposit'], ['deposit']]);
	});

	it('enforces an advanced hard lock on posts and reversals even with a soft exception', () => {
		const current = { ...snapshot, asOf: '2026-04-02T00:00:00Z' };
		const report = validateBankFeeds(current, access);
		expect(report?.feeds.map(feed => feed.eligibleIds)).toEqual([['deposit'], ['deposit']]);
		const deposit = yen.transactions.find(row => row.externalId === report?.feeds[1].eligibleIds[0]);
		if (!deposit) throw new Error('Missing JPY deposit');
		const journal = { companyId, journalId: '7' };
		const book = createErpCardT43({
			...journal, currency: yen.currency, precision: 0, accountIds: [yen.accountId, '201']
		});
		const context: T43Context = {
			actorId, asOf: '2026-04-02',
			grant: {
				...journal, actorId, role: 'accountant', partnerId: '9', canReverse: true,
				revoked: false, expiresOn: '2026-05-01', softLockExceptionId: 'adjustment'
			},
			period: {
				...journal, start: '2026-04-01', end: '2026-04-30',
				hardThrough: snapshot.lockDate, softThrough: deposit.bookingDate
			}
		};
		const amount = deposit.amountMinor.toString();
		const post: T43Post = {
			...journal, action: 'post', number: 'J1', expectedRevision: 0, currency: deposit.currency,
			businessDate: deposit.bookingDate, sourceId: deposit.externalId, partnerId: context.grant.partnerId,
			lines: [
				{ lineId: 'a', accountId: yen.accountId, debit: amount, credit: '0' },
				{ lineId: 'b', accountId: '201', debit: '0', credit: amount }
			]
		};
		const receipt: T43Receipt = {
			receiptId: 'r1', auditId: 'a1', actorId, revision: 1, outcome: 'committed', command: post
		};
		const posted = book.apply(post, context, receipt);
		expect(posted.original).toMatchObject({
			totalMinor: 1205, currency: 'JPY', audit: { softLockExceptionId: 'adjustment' }
		});

		const lockDate = deposit.bookingDate;
		const locked = { ...context, period: { ...context.period, hardThrough: lockDate } };
		const refreshed = validateBankFeeds({ ...current, lockDate }, access);
		expect(refreshed?.feeds.map(feed => feed.eligibleIds)).toEqual([[], []]);
		expect(refreshed?.feeds[1].rows[1].blockers).toEqual(['locked']);
		expect(() => book.apply(post, locked, receipt)).toThrow('Hard lock');
		const reverse: T43Reverse = {
			...journal, action: 'reverse', number: 'J2', expectedRevision: 1, currency: post.currency,
			businessDate: lockDate, originalNumber: post.number, reasonCode: 'correction'
		};
		const reversal = { ...receipt, receiptId: 'r2', auditId: 'a2', revision: 2, command: reverse };
		expect(() => posted.apply(reverse, locked, reversal)).toThrow('Hard lock');
		expect(posted).toMatchObject({ status: 'posted', revision: 1, reversal: null });
		const nextDay = { ...reverse, businessDate: '2026-04-02' };
		expect(posted.apply(nextDay, locked, { ...reversal, command: nextDay }).reversal)
			.toMatchObject({ businessDate: '2026-04-02', originalNumber: 'J1', totalMinor: 1205 });
	});

	it('rejects a lock override and sends the original booking date and currency to V031', async () => {
		const client = createV031AccountingClient({
			erp_account_create: '/api/fixtures/accounts',
			erp_journal_create: '/api/fixtures/journals',
			erp_party_create: '/api/fixtures/parties',
			erp_sequence_next: '/api/fixtures/sequences',
			erp_fiscal_period_transition: '/api/fixtures/periods',
			erp_journal_entry_post: '/api/fixtures/post',
			erp_journal_entry_reverse: '/api/fixtures/reverse'
		});
		const feed = validateBankFeeds(snapshot, access)?.feeds[0];
		const deposit = feed?.rows.find(row => row.eligible);
		if (!feed || !deposit || deposit.amount === null || deposit.day === null) {
			throw new Error('Missing EUR deposit');
		}
		const request: JournalEntryPostRequest = {
			tenantId: '1', companyId, journalId: '6', periodId: '4', currencyCode: feed.currency,
			postingDate: new Date(deposit.day).toISOString().slice(0, 10),
			lines: [
				{ account_id: feed.accountId, debit_minor: deposit.amount },
				{ account_id: '201', credit_minor: deposit.amount }
			]
		};
		const send = vi.mocked(httpRequest).mockReset();
		const override = { ...request, lockDate: null };
		await expect(client.journalEntryPost(override, { enabled: true }))
			.rejects.toThrow('Unexpected accounting field');
		expect(send).not.toHaveBeenCalled();
		send.mockResolvedValueOnce(Response.json('8'));
		await expect(client.journalEntryPost(request, { enabled: true })).resolves.toBe('8');
		expect(send).toHaveBeenCalledOnce();
		expect(JSON.parse(String(send.mock.calls[0][1]?.body))).toStrictEqual({
			tenantId: '1', companyId, journalId: '6', periodId: '4', currencyCode: 'EUR',
			postingDate: '2026-04-01',
			lines: [{ account_id: '101', debit_minor: 1205 }, { account_id: '201', credit_minor: 1205 }]
		});
	});
});
