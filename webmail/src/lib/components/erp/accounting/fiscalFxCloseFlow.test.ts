import { beforeEach, describe, expect, it, vi } from 'vitest';
import { createV031AccountingClient, type V031AccountingRoutes } from '$lib/api/erp/v031Accounting';
import { httpRequest } from '$lib/http';
import {
	canAccessPeriod, canPost, transitionPeriod, validateFxRates,
	type FiscalPeriod, type FxSnapshot, type Transition
} from '../fiscal-periods/validator';

vi.mock('$lib/http', async (importOriginal) => {
	const actual = await importOriginal<typeof import('$lib/http')>();
	return { ...actual, httpRequest: vi.fn() };
});

const send = vi.mocked(httpRequest);
const routes = {
	erp_account_create: '/api/fixtures/accounts',
	erp_journal_create: '/api/fixtures/journals',
	erp_party_create: '/api/fixtures/parties',
	erp_sequence_next: '/api/fixtures/sequences',
	erp_fiscal_period_transition: '/api/fixtures/periods',
	erp_journal_entry_post: '/api/fixtures/post',
	erp_journal_entry_reverse: '/api/fixtures/reverse'
} satisfies V031AccountingRoutes;
const client = createV031AccountingClient(routes);
const tenantId = '9007199254740992';
const companyId = '9007199254740993';
const period: FiscalPeriod = Object.freeze({
	companyId, id: '9223372036854775807', start: '2026-12-01', end: '2026-12-31', state: 'open'
});
const postedAt = '2026-12-31T23:59:59.999Z';
const asOf = '2027-01-01T00:00:00Z';
const usd = { currency: 'USD', rate: '7.1250', quotedAt: '2026-12-31T23:59:00Z' };
const eur = { currency: 'EUR', rate: 7.5, quotedAt: asOf };
const fx: FxSnapshot = {
	companyId, baseCurrency: 'CNY', requiredCurrencies: ['CNY', 'USD', 'EUR'],
	rates: [usd, eur], asOf, maxAgeMs: 60_000
};

function scope(actorId: string) {
	return { enabled: true, activeCompanyId: companyId, actorId, membership: { companyId, actorId, revoked: false } };
}

const accountant = scope('accountant');
const admin = scope('admin');
const start: Transition = { ...accountant, period, to: 'closing', at: asOf };
const closeAt = '2027-01-01T00:01:00Z';
const reopenAt = '2027-01-01T00:02:00Z';
const ids = { tenantId, companyId, periodId: period.id };

function advance(change: Transition) {
	const result = transitionPeriod(change);
	if (!result.ok) throw new Error(result.issue.code);
	expect(Object.isFrozen(result.audit)).toBe(true);
	return result;
}

function closePeriod() {
	const closing = advance({ ...start, reason: 'Discard this draft' });
	const closed = advance({ ...accountant, period: closing.period, to: 'closed', at: closeAt, fx });
	return { closing, closed };
}

beforeEach(() => {
	send.mockReset();
});

describe('fiscal close and reopening (#1938)', () => {
	it('preserves each audit event and sends only the V031 fields for its transition', async () => {
		const { closing, closed } = closePeriod();
		const reopened = advance({
			...admin, period: closed.period, to: 'open', at: reopenAt,
			canReopen: true, reason: '  Correct year-end accrual  '
		});

		expect(closing.period).toStrictEqual({ ...period, state: 'closing' });
		expect(closed.period).toStrictEqual({ ...period, state: 'closed' });
		expect(reopened.period).toStrictEqual(period);
		expect([period, closing.period, closed.period, reopened.period].map(current =>
			canPost(current, postedAt, true, accountant)
		)).toStrictEqual([true, false, false, true]);
		expect(canPost(reopened.period, asOf, true, accountant)).toBe(false);

		const history = [closing.audit, closed.audit, reopened.audit];
		const target = { companyId, periodId: period.id };
		expect(history).toStrictEqual([
			{ ...target, from: 'open', to: 'closing', actorId: 'accountant', at: asOf, reason: null },
			{ ...target, from: 'closing', to: 'closed', actorId: 'accountant', at: closeAt, reason: null },
			{ ...target, from: 'closed', to: 'open', actorId: 'admin', at: reopenAt, reason: 'Correct year-end accrual' }
		]);

		for (const entry of history) {
			send.mockResolvedValueOnce(Response.json(null));
			await expect(client.fiscalPeriodTransition({
				tenantId, companyId: entry.companyId, periodId: entry.periodId, state: entry.to, reason: entry.reason
			}, { enabled: true })).resolves.toBeNull();
		}
		expect(send.mock.calls.map(([path, options]) => {
			expect(path).toBe(routes.erp_fiscal_period_transition);
			expect(options?.method).toBe('POST');
			expect(options?.headers).toMatchObject({ 'X-Tenant-Id': tenantId, 'X-Company-Id': companyId });
			return JSON.parse(String(options?.body));
		})).toStrictEqual([
			{ ...ids, state: 'closing' },
			{ ...ids, state: 'closed' },
			{ ...ids, state: 'open', reason: 'Correct year-end accrual' }
		]);
	});

	it('cannot skip closing with valid rates or finish closing without a snapshot', () => {
		expect(transitionPeriod({ ...start, to: 'closed', fx })).toStrictEqual({
			ok: false, issue: { code: 'invalidTransition' }
		});
		const closing = advance(start);
		expect(transitionPeriod({ ...accountant, period: closing.period, to: 'closed', at: closeAt }))
			.toStrictEqual({ ok: false, issue: { code: 'invalidSnapshot' } });
	});

	it('requires fresh quotes again after reopening and accepts a refresh at the age limit', () => {
		const { closed } = closePeriod();
		const reopened = advance({
			...admin, period: closed.period, to: 'open', at: reopenAt, canReopen: true, reason: 'Revalue USD'
		});
		const stale = { ...fx, asOf: reopenAt, rates: [usd, { ...eur, quotedAt: reopenAt }] };
		const retry = advance({ ...start, period: reopened.period, at: reopenAt, fx: stale });
		const at = '2027-01-01T00:03:00Z';
		const finish: Transition = { ...accountant, period: retry.period, to: 'closed', at };
		expect(transitionPeriod({ ...finish, fx: stale })).toStrictEqual({
			ok: false, issue: { code: 'staleRate', currency: 'USD' }
		});
		expect(canPost(retry.period, postedAt, true, accountant)).toBe(false);
		const refreshed = { ...stale, rates: [{ ...usd, quotedAt: closeAt }, stale.rates[1]] };
		const final = advance({ ...finish, fx: refreshed });
		expect(final.period).toStrictEqual(closed.period);
		expect(final.audit).toStrictEqual({ ...closed.audit, at });
		expect(closed.audit.at).toBe(closeAt);
		expect(reopened.audit.reason).toBe('Revalue USD');
	});

	it.each([
		{ rates: [usd], code: 'missingRate' },
		{ rates: [usd, eur, eur], code: 'duplicateRate' },
		{ rates: [usd, { ...eur, rate: '0.00' }], code: 'invalidRate' },
		{ rates: [usd, { ...eur, quotedAt: '2027-01-01T00:00:00.001Z' }], code: 'futureRate' }
	])('blocks final close without an audit event on $code', ({ rates, code }) => {
		const snapshot = { ...fx, rates };
		const closing = advance({ ...start, fx: snapshot });
		const finish: Transition = { ...accountant, period: closing.period, to: 'closed', at: closeAt };
		const issue = { code, currency: 'EUR' };
		expect(validateFxRates(snapshot)).toStrictEqual(issue);
		expect(transitionPeriod({ ...finish, fx: snapshot })).toStrictEqual({ ok: false, issue });
		expect(transitionPeriod({ ...finish, fx: { ...snapshot, companyId: '42' } })).toStrictEqual({
			ok: false, issue: { code: 'unavailable' }
		});
		expect(closing.period.state).toBe('closing');
	});

	it('keeps the closed period and its audit intact through rejected reopens', () => {
		const { closed } = closePeriod();
		const reopen: Transition = {
			...admin, period: closed.period, to: 'open', at: reopenAt, canReopen: true, reason: 'Adjust accrual'
		};
		for (const { patch, code } of [
			{ patch: { canReopen: false }, code: 'reopenDenied' },
			{ patch: { reason: ' \t ' }, code: 'reasonRequired' },
			{ patch: { at: '2027-01-01T00:02:00' }, code: 'invalidAuditTime' },
			{ patch: { membership: { ...admin.membership, revoked: true } }, code: 'unavailable' }
		]) {
			expect(transitionPeriod({ ...reopen, ...patch })).toStrictEqual({ ok: false, issue: { code } });
			expect(closed.period.state).toBe('closed');
			expect(closed.audit.reason).toBeNull();
		}
	});

	it('rejects preview evidence in a V031 command or in place of a null receipt', async () => {
		const { closed } = closePeriod();
		const request = { ...ids, state: closed.period.state };
		for (const extra of [{ fx }, { audit: closed.audit }, { actorId: closed.audit.actorId }]) {
			await expect(client.fiscalPeriodTransition({ ...request, ...extra }, { enabled: true }))
				.rejects.toThrow('Unexpected accounting field');
		}
		expect(send).not.toHaveBeenCalled();
		send.mockResolvedValueOnce(Response.json(closed.audit));
		await expect(client.fiscalPeriodTransition(request, { enabled: true }))
			.rejects.toThrow('Expected a null fiscal transition result');
		expect(send).toHaveBeenCalledOnce();
	});

	it('discards an in-flight close receipt after membership revocation', async () => {
		const closing = advance(start);
		const current = scope('accountant');
		const stillCurrent = () => canAccessPeriod(current, closing.period, fx);
		expect(stillCurrent()).toBe(true);
		send.mockResolvedValueOnce(Response.json(null));
		const pending = client.fiscalPeriodTransition({ ...ids, state: 'closed' }, {
			enabled: true, stillCurrent
		});
		expect(send).toHaveBeenCalledOnce();
		current.membership.revoked = true;
		await expect(pending).rejects.toMatchObject({ name: 'AbortError' });
	});
});
