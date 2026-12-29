import { describe, expect, it } from 'vitest';
import {
	previewPriceChange, prorate, transition, validateSubscription,
	type LifecycleAction, type Subscription, type SubscriptionSnapshot
} from './subscription';

const identity = { tenantId: 'tenant-a', companyId: 'company-a', identityId: 'user-a' };
const scope = { ...identity, canPreview: true, revoked: false };
const snapshot: SubscriptionSnapshot = {
	...identity, revoked: false, status: 'active', cadence: 'monthly', anchor: '2028-01-31', periodIndex: 0,
	currency: 'EUR', priceMinor: 1000n, failedPayments: 0, pauseAfter: 2
};

function valid(overrides: Partial<SubscriptionSnapshot> = {}): Subscription {
	const result = validateSubscription(scope, { ...snapshot, ...overrides });
	if (!result || result === 'revoked') throw new Error('Invalid subscription fixture');
	return result;
}

describe('subscription projection', () => {
	it('requires a matching identity and session capability and strips access fields', () => {
		const row = { ...snapshot, canPreview: true, notes: 'private' };
		expect(validateSubscription(null, row)).toBeNull();
		expect(validateSubscription(scope, null)).toBeNull();
		expect(validateSubscription({ ...scope, tenantId: 'tenant-b' }, row)).toBeNull();
		expect(validateSubscription({ ...scope, companyId: 'company-b' }, row)).toBeNull();
		expect(validateSubscription({ ...scope, companyId: ' ' }, { ...row, companyId: ' ' })).toBeNull();
		expect(validateSubscription({ ...scope, identityId: 'user-b' }, row)).toBeNull();
		expect(validateSubscription({ ...scope, identityId: ' ' }, { ...row, identityId: ' ' })).toBeNull();
		expect(validateSubscription({ ...scope, canPreview: false }, row)).toBeNull();
		const projection = validateSubscription(scope, row);
		expect(projection).toMatchObject({ priceMinor: 1000n });
		expect(projection).not.toHaveProperty('tenantId');
		expect(projection).not.toHaveProperty('companyId');
		expect(projection).not.toHaveProperty('identityId');
		expect(projection).not.toHaveProperty('canPreview');
		expect(projection).not.toHaveProperty('revoked');
		expect(projection).not.toHaveProperty('notes');
	});

	it('projects only the revocation marker without reading stale billing data', () => {
		const stale = {
			...snapshot,
			get priceMinor(): bigint { throw new Error('Read revoked data'); }
		};
		expect(validateSubscription({ ...scope, revoked: true }, stale)).toBe('revoked');
		const tombstone = { ...identity, revoked: true } as const;
		expect(validateSubscription(scope, tombstone)).toBe('revoked');
		expect(validateSubscription({ ...scope, identityId: 'user-b' }, tombstone)).toBeNull();
		expect(validateSubscription({ ...scope, canPreview: false }, tombstone)).toBeNull();
	});

	it.each([
		{ priceMinor: -1n }, { currency: 'eur' }, { anchor: '2027-02-29' },
		{ anchor: '2028-01-31T00:00:00Z' }, { anchor: '9999-12-01' },
		{ periodIndex: -1 }, { periodIndex: Number.MAX_SAFE_INTEGER },
		{ failedPayments: 1.5 }, { failedPayments: -1 }, { pauseAfter: 0 },
		{ pauseAfter: Infinity }, { status: 'draft', failedPayments: 1 }
	] satisfies Partial<SubscriptionSnapshot>[])('rejects invalid data %o', (overrides) => {
		expect(validateSubscription(scope, { ...snapshot, ...overrides })).toBeNull();
	});

	it('clamps monthly boundaries independently and restores leap day for annual terms', () => {
		const january = valid();
		expect(january.periodEnd).toBe('2028-02-29');
		expect(transition(january, 'renew')).toMatchObject({
			periodIndex: 1, periodStart: '2028-02-29', periodEnd: '2028-03-31'
		});
		const annual = valid({ anchor: '2028-02-29', cadence: 'yearly', periodIndex: 3 });
		expect(annual).toMatchObject({ periodStart: '2031-02-28', periodEnd: '2032-02-29' });
		expect(transition(valid({ anchor: '9999-11-01' }), 'renew')).toBeNull();
	});

	it('preserves four-digit UTC years across December and a leap February', () => {
		const december = valid({ anchor: '0095-12-31' });
		expect(transition(december, 'renew')).toMatchObject({
			periodStart: '0096-01-31', periodEnd: '0096-02-29'
		});
	});
});

describe('lifecycle and dunning', () => {
	const actions: LifecycleAction[] = ['activate', 'renew', 'pause', 'resume', 'cancel', 'fail', 'settle'];

	it('limits draft, active, paused and terminal actions without mutating the input', () => {
		const draft = Object.freeze(valid({ status: 'draft' }));
		expect(transition(draft, 'activate')).toEqual(valid());
		expect(actions.filter(action => transition(draft, action))).toEqual(['activate', 'cancel']);
		const active = Object.freeze(valid());
		expect(actions.filter(action => transition(active, action))).toEqual(['renew', 'pause', 'cancel', 'fail']);
		const paused = valid({ status: 'paused' });
		expect(transition(active, 'pause')).toEqual(paused);
		expect(actions.filter(action => transition(paused, action))).toEqual(['resume', 'cancel']);
		expect(transition(paused, 'resume')).toEqual(active);
		const cancelled = valid({ status: 'cancelled' });
		expect(transition(paused, 'cancel')).toEqual(cancelled);
		expect(actions.filter(action => transition(cancelled, action))).toEqual([]);
	});

	it('rejects a draft with a price change before activation', () => {
		const draft = valid({ status: 'draft' });
		const inconsistent = { ...draft, priceSince: draft.periodEnd };
		expect(transition(inconsistent, 'activate')).toBeNull();
		expect(transition(inconsistent, 'cancel')).toBeNull();
	});

	it('holds at the threshold, also on initial load, until settlement and explicit resume', () => {
		const first = valid({ failedPayments: 1 });
		expect(transition(valid(), 'fail')).toEqual(first);
		const held = valid({ failedPayments: 2 });
		expect(transition(first, 'fail')).toEqual(held);
		expect(held.status).toBe('paused');
		expect(valid({ failedPayments: 3 }).status).toBe('paused');
		expect(actions.filter(action => transition(held, action))).toEqual(['cancel', 'settle']);
		expect(prorate(held, '2000', held.periodStart)).toBeNull();
		expect(transition(held, 'settle')).toEqual(valid({ status: 'paused' }));
	});

	it.each([
		{ periodIndex: 1 }, { periodIndex: -1 }, { cadence: 'yearly' },
		{ anchor: '2028-01-30' }, { periodStart: '2028-01-30' }, { periodEnd: '2028-03-01' },
		{ priceSince: '2028-01-30' }, { priceSince: '2028-03-01' }, { priceSince: '2028-02-30' },
		{ failedPayments: NaN }, { failedPayments: 2 }, { pauseAfter: 1.5 }, { priceMinor: -1n }
	] satisfies Partial<Subscription>[])('rejects inconsistent billing data %o before renewal or proration', overrides => {
		const state = { ...valid(), ...overrides };
		expect(transition(state, 'renew')).toBeNull();
		expect(prorate(state, '1500', '2028-02-15')).toBeNull();
	});

	it('keeps cancellation final even after a price change at the renewal boundary', () => {
		const state = valid();
		const change = previewPriceChange(state, '1500', state.periodEnd);
		if (!change) throw new Error('Expected a boundary price change');
		expect(change.proration.adjustmentMinor).toBe(0n);
		expect(transition(change.next, 'renew')).toMatchObject({ periodStart: state.periodEnd, priceMinor: 1500n });
		const cancelled = transition(change.next, 'cancel');
		if (!cancelled) throw new Error('Expected cancellation');
		expect(cancelled.status).toBe('cancelled');
		expect(transition(cancelled, 'renew')).toBeNull();
		expect(previewPriceChange(cancelled, '2000', state.periodEnd)).toBeNull();
	});
});

describe('UTC proration', () => {
	const state = valid({ anchor: '2028-04-01' });

	it('rounds the signed net difference only once, with symmetric half ties', () => {
		const middle = '2028-04-16';
		expect(prorate(state, '1001', middle)?.adjustmentMinor).toBe(1n);
		expect(prorate(state, '999', middle)?.adjustmentMinor).toBe(-1n);
		expect(prorate(state, '999', '2028-04-17')?.adjustmentMinor).toBe(0n);
		expect(prorate(valid({ anchor: state.anchor, priceMinor: 1001n }), '1002', middle)
			?.adjustmentMinor).toBe(1n);
	});

	it('preserves large amounts and uses actual calendar days at both boundaries', () => {
		const large = '9007199254741993';
		expect(prorate(state, large, state.periodStart)?.adjustmentMinor).toBe(9007199254740993n);
		expect(prorate(state, large, '2028-04-16')?.adjustmentMinor).toBe(4503599627370497n);
		expect(prorate(state, '0', state.periodEnd)?.adjustmentMinor).toBe(0n);
		expect(prorate(valid(), '0', '2028-02-28')).toMatchObject({
			totalDays: 29, remainingDays: 1, adjustmentMinor: -34n
		});
	});

	it.each(['', ' ', '-1', '+1', '01', '1.0', '1e3', '0x10', ' 10'])('rejects price "%s"', price => {
		expect(prorate(state, price, state.periodStart)).toBeNull();
	});

	it.each(['', '2028-03-31', '2028-04-31', '2028-05-02', '2028-04-16T00:00Z'])(
		'rejects invalid or out-of-period dates "%s"', day => {
			expect(prorate(state, '1500', day)).toBeNull();
		}
	);

	it('rejects empty, reversed and malformed period boundaries', () => {
		for (const periodEnd of [state.periodStart, '2028-03-31', '2028-04-31']) {
			expect(prorate({ ...state, periodEnd }, '1500', state.periodStart)).toBeNull();
		}
	});

	it('keeps the date floor on an unchanged quote even at the renewal boundary', () => {
		const quote = previewPriceChange(state, '1000', state.periodEnd);
		if (!quote) throw new Error('Expected a valid unchanged quote');
		expect(quote.proration).toMatchObject({ effectiveOn: state.periodEnd, adjustmentMinor: 0n });
		expect(quote.next).toEqual(state);
		expect(previewPriceChange(quote.next, '1500', '2028-04-16')?.proration.adjustmentMinor).toBe(250n);
	});

	it('prevents backdating a second change and resets the date floor on renewal', () => {
		const change = previewPriceChange(state, '1500', '2028-04-16');
		if (!change) throw new Error('Expected a valid change');
		expect(change.next.priceMinor).toBe(1500n);
		expect(previewPriceChange(change.next, '2000', '2028-04-15')).toBeNull();
		expect(transition(change.next, 'renew')).toMatchObject({ priceSince: '2028-05-01', priceMinor: 1500n });
	});
});
