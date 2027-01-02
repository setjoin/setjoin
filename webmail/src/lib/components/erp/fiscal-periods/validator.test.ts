import { describe, expect, it } from 'vitest';
import { canPost, transitionPeriod, validateFxRates, validateTransition, validPeriod } from './validator';
import type { FiscalPeriod, FxRate, FxSnapshot, Transition } from './validator';

const companyId = 'company-a';
const actorId = 'reviewer';
const membership = { companyId, actorId, revoked: false };
const scope = { activeCompanyId: companyId, actorId, membership };
const period: FiscalPeriod = Object.freeze({
	companyId, id: 'FY24-02', start: '2024-02-01', end: '2024-02-29', state: 'open'
});
const asOf = '2024-03-01T00:00:00.000Z';
const euro: FxRate = { currency: 'EUR', rate: '1.0840', quotedAt: '2024-02-29T23:00:00Z' };
const yen: FxRate = { currency: 'JPY', rate: 0.0067, quotedAt: asOf };
const fx: FxSnapshot = {
	companyId, baseCurrency: 'USD', requiredCurrencies: ['USD', 'EUR', 'JPY'],
	rates: [euro, yen], asOf, maxAgeMs: 3_600_000
};
const change: Transition = {
	...scope, enabled: true, period, to: 'closing', at: asOf, fx
};
const reopen: Transition = {
	...change, period: { ...period, state: 'closed' }, to: 'open',
	canReopen: true, reason: '  Correct accrual  '
};

describe('company access', () => {
	it('denies transitions before reading inaccessible period details', () => {
		const restricted = {
			...period,
			get state(): FiscalPeriod['state'] { throw new Error('Period details are unavailable'); }
		};
		expect(transitionPeriod({ ...change, period: restricted, enabled: false }))
			.toEqual({ ok: false, issue: { code: 'disabled' } });
		expect(transitionPeriod({ ...change, period: restricted, membership: { ...membership, revoked: true } }))
			.toEqual({ ok: false, issue: { code: 'unavailable' } });
		expect(transitionPeriod({ ...change, period: restricted, fx: { ...fx, companyId: 'company-b' } }))
			.toEqual({ ok: false, issue: { code: 'unavailable' } });
	});

	it('does not treat enablement as membership', () => {
		expect(canPost(period, euro.quotedAt, true)).toBe(false);
		expect(transitionPeriod({ enabled: true, period, to: 'closing', actorId, at: asOf }))
			.toEqual({ ok: false, issue: { code: 'unavailable' } });
	});

	it.each([
		{ activeCompanyId: undefined },
		{ activeCompanyId: ' ' },
		{ activeCompanyId: 'company-b' },
		{ membership: undefined },
		{ membership: { ...membership, companyId: 'company-b' } },
		{ membership: { ...membership, actorId: 'other' } },
		{ membership: { ...membership, revoked: true } },
		{ actorId: '' }
	])('denies posting and every transition with scope patch %o', (patch) => {
		const access = { ...scope, ...patch };
		expect(canPost(period, euro.quotedAt, true, access)).toBe(false);
		for (const request of [
			change, { ...change, period: { ...period, state: 'closing' }, to: 'closed' }, reopen
		] as const) {
			const denied = { ...request, ...access };
			expect(validateTransition(denied)).toEqual({ code: 'unavailable' });
			expect(transitionPeriod(denied)).toEqual({ ok: false, issue: { code: 'unavailable' } });
		}
	});

	it.each(['\u200b', '\u0000'])('rejects matching but blank actor and company IDs %j', (id) => {
		const actor = { ...scope, actorId: id, membership: { ...membership, actorId: id } };
		expect(canPost(period, euro.quotedAt, true, actor)).toBe(false);
		expect(transitionPeriod({ ...change, ...actor })).toEqual({ ok: false, issue: { code: 'unavailable' } });

		const company = { ...scope, activeCompanyId: id, membership: { ...membership, companyId: id } };
		const scopedPeriod = { ...period, companyId: id };
		expect(canPost(scopedPeriod, euro.quotedAt, true, company)).toBe(false);
		expect(transitionPeriod({ ...change, ...company, period: scopedPeriod, fx: { ...fx, companyId: id } }))
			.toEqual({ ok: false, issue: { code: 'unavailable' } });
	});

	it.each(['', ' ', 'company-b'])('rejects a period or snapshot scoped to "%s"', (other) => {
		const foreign = { ...period, companyId: other };
		expect(canPost(foreign, euro.quotedAt, true, scope)).toBe(false);
		expect(transitionPeriod({ ...change, period: foreign })).toEqual({
			ok: false, issue: { code: 'unavailable' }
		});
		expect(transitionPeriod({
			...change, period: { ...period, state: 'closing' }, to: 'closed',
			fx: { ...fx, companyId: other, maxAgeMs: 0 }
		})).toEqual({ ok: false, issue: { code: 'unavailable' } });
	});
});

describe('UTC posting boundaries', () => {
	it('includes the entire last UTC day and excludes adjacent instants', () => {
		expect(canPost(period, '2024-01-31T23:59:59.999Z', true, scope)).toBe(false);
		expect(canPost(period, '2024-02-01T00:00:00Z', true, scope)).toBe(true);
		expect(canPost(period, '2024-02-29T23:59:59.999Z', true, scope)).toBe(true);
		expect(canPost(period, asOf, true, scope)).toBe(false);
		expect(canPost({ ...period, start: period.end }, euro.quotedAt, true, scope)).toBe(true);
	});

	it('requires explicit enablement and an open period', () => {
		expect(canPost(period, euro.quotedAt, undefined, scope)).toBe(false);
		expect(canPost({ ...period, state: 'closing' }, euro.quotedAt, true, scope)).toBe(false);
		expect(canPost(reopen.period, euro.quotedAt, true, scope)).toBe(false);
	});

	it('does not admit a closed period if a later state read returns open', () => {
		function changingPeriod(): FiscalPeriod {
			let reads = 0;
			return { ...period, get state(): FiscalPeriod['state'] { return reads++ === 0 ? 'closed' : 'open'; } };
		}
		expect(canPost(changingPeriod(), euro.quotedAt, true, scope)).toBe(false);
		expect(validateTransition({ ...change, period: changingPeriod() })).toEqual({ code: 'invalidTransition' });
	});

	it.each(['2024-02-30', '2023-02-29', '2024-2-1', '2024-02-01T00:00:00Z', '0000-01-01'])(
		'rejects invalid calendar boundary %s', (end) => {
			expect(validPeriod({ ...period, start: end, end })).toBe(false);
		}
	);

	it.each(['2024-02-12', '2024-02-12T10:00:00', '2024-02-12T24:00:00Z', '2024-02-12T10:00:00+01:00'])(
		'rejects noncanonical posting instant %s', (value) => {
			expect(canPost(period, value, true, scope)).toBe(false);
		}
	);
});

describe('period transitions and audit', () => {
	it('blocks posting and audit entries for a visually blank period ID', () => {
		const blank = { ...period, id: ' \u200b\u2060 ' };
		expect(canPost(blank, euro.quotedAt, true, scope)).toBe(false);
		expect(transitionPeriod({ ...change, period: blank })).toEqual({
			ok: false, issue: { code: 'invalidPeriod' }
		});
	});

	it('fails closed without enablement and rejects a reversed range', () => {
		expect(transitionPeriod({ ...change, enabled: undefined })).toEqual({
			ok: false, issue: { code: 'disabled' }
		});
		expect(transitionPeriod({ ...change, period: { ...period, start: '2024-03-01' } })).toEqual({
			ok: false, issue: { code: 'invalidPeriod' }
		});
	});

	it('advances through closing and closed without mutating the input', () => {
		const start = transitionPeriod(change);
		expect(start.ok).toBe(true);
		if (!start.ok) throw new Error(start.issue.code);
		expect(start.period.state).toBe('closing');
		expect(start.audit).toMatchObject({ from: 'open', to: 'closing', reason: null });
		expect(period.state).toBe('open');
		expect(transitionPeriod({ ...change, period: start.period, to: 'closed' })).toMatchObject({
			ok: true, period: { state: 'closed' }, audit: { from: 'closing', to: 'closed' }
		});
	});

	it('preserves inherited company and posting boundaries when reopening', () => {
		const model = Object.create(reopen.period) as FiscalPeriod;
		const opened = transitionPeriod({ ...reopen, period: model });
		if (!opened.ok) throw new Error(opened.issue.code);
		expect(opened.period).toEqual(period);
		expect(opened.audit).toMatchObject({ companyId, periodId: period.id, to: 'open' });
		expect(canPost(opened.period, '2024-02-29T23:59:59.999Z', true, scope)).toBe(true);
		expect(canPost(opened.period, asOf, true, scope)).toBe(false);
	});

	it('rejects a foreign period even if a later read would match the active company', () => {
		const foreign = { ...period, companyId: 'company-b' };
		let reads = 0;
		expect(transitionPeriod({
			...change, get period() { return reads++ === 0 ? foreign : period; }
		})).toEqual({ ok: false, issue: { code: 'unavailable' } });
	});

	it('records the same period and reopening reason that passed validation', () => {
		let companyReads = 0;
		let reasonReads = 0;
		const result = transitionPeriod({
			...reopen,
			period: {
				...reopen.period,
				get companyId() { return companyReads++ === 0 ? companyId : 'company-b'; }
			},
			get reason() { return reasonReads++ === 0 ? '  Correct accrual  ' : ''; }
		});
		expect(result).toMatchObject({
			ok: true, period, audit: { companyId, reason: 'Correct accrual' }
		});
	});

	it('rejects skipped, backward and repeated transitions even with reopening permission', () => {
		for (const state of ['open', 'closing', 'closed'] as const) {
			const illegal = {
				open: ['open', 'closed'], closing: ['open', 'closing'], closed: ['closing', 'closed']
			} as const;
			for (const to of illegal[state]) {
				expect(transitionPeriod({ ...reopen, period: { ...period, state }, to })).toEqual({
					ok: false, issue: { code: 'invalidTransition' }
				});
			}
		}
	});

	it('blocks final close if one required rate is stale', () => {
		expect(transitionPeriod({
			...change, period: { ...period, state: 'closing' }, to: 'closed', fx: { ...fx, maxAgeMs: 1 }
		})).toEqual({ ok: false, issue: { code: 'staleRate', currency: 'EUR' } });
	});

	it('applies the validated age limit even if a later read would allow stale quotes', () => {
		let reads = 0;
		expect(transitionPeriod({
			...change, period: { ...period, state: 'closing' }, to: 'closed',
			fx: { ...fx, get maxAgeMs() { return reads++ === 0 ? 1 : fx.maxAgeMs; } }
		})).toEqual({ ok: false, issue: { code: 'staleRate', currency: 'EUR' } });
	});

	it('checks quote age on the same snapshot used for company access', () => {
		const stale = { ...fx, maxAgeMs: 1 };
		const foreign = { ...fx, companyId: 'company-b' };
		let reads = 0;
		expect(validateTransition({
			...change, period: { ...period, state: 'closing' }, to: 'closed',
			get fx() { return reads++ === 0 ? stale : foreign; }
		})).toEqual({ code: 'staleRate', currency: 'EUR' });
	});

	it('rejects final close if the FX company changes before quote validation', () => {
		let reads = 0;
		expect(transitionPeriod({
			...change, period: { ...period, state: 'closing' }, to: 'closed',
			fx: { ...fx, get companyId() { return reads++ === 0 ? companyId : 'company-b'; } }
		})).toEqual({ ok: false, issue: { code: 'unavailable' } });
	});

	it.each([
		{ patch: { canReopen: undefined }, code: 'reopenDenied' },
		{ patch: { canReopen: false }, code: 'reopenDenied' },
		{ patch: { reason: undefined }, code: 'reasonRequired' },
		{ patch: { reason: '   ' }, code: 'reasonRequired' },
		{ patch: { reason: ' \u200b\u200d\u2060 ' }, code: 'reasonRequired' },
		{ patch: { reason: '\u0000' }, code: 'reasonRequired' },
		{ patch: { actorId: ' ' }, code: 'unavailable' },
		{ patch: { at: '2024-02-30T12:00:00Z' }, code: 'invalidAuditTime' }
	])('leaves the closed period untouched on $code', ({ patch, code }) => {
		expect(transitionPeriod({ ...reopen, ...patch })).toEqual({ ok: false, issue: { code } });
		expect(reopen.period.state).toBe('closed');
	});

	it('preserves joiners within a nonblank reopening reason', () => {
		const reason = 'اصلاح هزینه\u200cها';
		expect(transitionPeriod({ ...reopen, reason })).toMatchObject({ ok: true, audit: { reason } });
	});

	it('returns reopening and the immutable audit entry together', () => {
		const result = transitionPeriod(reopen);
		expect(result).toEqual({
			ok: true, period,
			audit: {
				companyId, periodId: period.id, from: 'closed', to: 'open', actorId: 'reviewer',
				at: asOf, reason: 'Correct accrual'
			}
		});
		if (!result.ok) throw new Error(result.issue.code);
		expect(Object.isFrozen(result.audit)).toBe(true);
	});
});

describe('multi-currency FX snapshot', () => {
	it('checks coverage against the original required list and rejects a changing base quote', () => {
		let listReads = 0;
		expect(validateFxRates({
			...fx, rates: [yen], get requiredCurrencies() { return listReads++ === 0 ? fx.requiredCurrencies : []; }
		})).toEqual({ code: 'missingRate', currency: 'EUR' });

		let codeReads = 0;
		const quote = { ...euro, get currency() { return codeReads++ === 0 ? fx.baseCurrency : euro.currency; } };
		expect(validateFxRates({ ...fx, rates: [quote, yen] })).toEqual({ code: 'invalidCurrency' });
	});

	it('accepts a quote exactly at the age limit and a simultaneous quote', () => {
		expect(validateFxRates(fx)).toBeNull();
		expect(validateFxRates({ ...fx, maxAgeMs: 0, requiredCurrencies: ['JPY'], rates: [yen] })).toBeNull();
		expect(validateFxRates({ ...fx, requiredCurrencies: ['USD'], rates: [] })).toBeNull();
	});

	it.each([0, -1, NaN, Infinity, -Infinity, '', '0.000', '-1', '1e2', '0x10', ' 1 ', '1,2', '1.2x', '9'.repeat(310)])(
		'rejects invalid rate %s in the second quote', (rate) => {
			expect(validateFxRates({ ...fx, rates: [euro, { ...yen, rate }] })).toEqual({
				code: 'invalidRate', currency: 'JPY'
			});
		}
	);

	it('distinguishes a stale quote from a future quote by one millisecond', () => {
		expect(validateFxRates({ ...fx, maxAgeMs: fx.maxAgeMs - 1 })).toEqual({
			code: 'staleRate', currency: 'EUR'
		});
		expect(validateFxRates({
			...fx, rates: [euro, { ...yen, quotedAt: '2024-03-01T00:00:00.001Z' }]
		})).toEqual({ code: 'futureRate', currency: 'JPY' });
	});

	it.each([-1, NaN, Infinity, 1.5, Number.MAX_SAFE_INTEGER + 1])('rejects invalid age %s', (maxAgeMs) => {
		expect(validateFxRates({ ...fx, maxAgeMs })).toEqual({ code: 'invalidSnapshot' });
	});

	it('rejects malformed valuation and quote timestamps', () => {
		expect(validateFxRates()).toEqual({ code: 'invalidSnapshot' });
		expect(validateFxRates({ ...fx, asOf: '2024-03-01T00:00:00' })).toEqual({ code: 'invalidSnapshot' });
		expect(validateFxRates({ ...fx, rates: [{ ...euro, quotedAt: '2024-02-30T00:00:00Z' }] }))
			.toEqual({ code: 'invalidQuoteTime', currency: 'EUR' });
	});

	it('requires unambiguous coverage without base currency quotes', () => {
		expect(validateFxRates({ ...fx, rates: [yen] })).toEqual({ code: 'missingRate', currency: 'EUR' });
		expect(validateFxRates({ ...fx, rates: [yen, yen] })).toEqual({ code: 'duplicateRate', currency: 'JPY' });
		expect(validateFxRates({ ...fx, baseCurrency: 'EUR' })).toEqual({ code: 'invalidCurrency' });
		expect(validateFxRates({ ...fx, requiredCurrencies: ['eur'] })).toEqual({ code: 'invalidCurrency' });
	});
});
