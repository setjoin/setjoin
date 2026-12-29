import { describe, expect, it } from 'vitest';
import {
	inspectSession,
	validateReconciliation,
	type CommerceContext,
	type SessionSnapshot
} from './reconciliation';

const scope = { tenantId: 'tenant', companyId: 'company', identityId: 'operator' };
const context: CommerceContext = { ...scope, canReconcile: true };
const queue = { ...scope, sessionId: 'shift', revision: 'r1', outstanding: 0 };
const session: SessionSnapshot = {
	...scope,
	state: 'open',
	sessionId: queue.sessionId,
	revision: queue.revision,
	register: 'Front desk',
	openedAt: '2026-12-28T08:00:00Z',
	currency: 'EUR',
	minorDigits: 2,
	openingMinor: '10000',
	paidInMinor: '1000',
	paidOutMinor: '1500',
	payments: [
		{ id: 'p1', channel: 'pos', tender: 'cash', kind: 'sale', amountMinor: '4200' },
		{ id: 'p2', channel: 'pos', tender: 'cash', kind: 'refund', amountMinor: '200' },
		{ id: 'p3', channel: 'online', tender: 'cash', kind: 'sale', amountMinor: '300' },
		{ id: 'p4', channel: 'online', tender: 'nonCash', kind: 'sale', amountMinor: '999' },
		{ id: 'p5', channel: 'online', tender: 'nonCash', kind: 'refund', amountMinor: '99' }
	],
	offlineQueue: queue
};

function check(counted: string, changes: Partial<SessionSnapshot> = {}) {
	return validateReconciliation(inspectSession(context, { ...session, ...changes }), counted);
}

describe('cash drawer reconciliation', () => {
	it('nets refunds and cash movements and separates prepaid orders from pickup cash', () => {
		expect(inspectSession(context, session)).toMatchObject({
			status: 'ready',
			totals: {
				opening: 10000n, movements: -500n, cash: { pos: 4000n, online: 300n },
				nonCash: 900n, expected: 13800n
			}
		});
		expect(check('138,0')).toEqual({
			status: 'balanced',
			preview: {
				sessionId: 'shift', revision: 'r1', currency: 'EUR', minorDigits: 2,
				expectedMinor: 13800n, countedMinor: 13800n
			}
		});
		expect(check('137.99')).toEqual({ status: 'mismatch', difference: -1n });
		expect(check('138.01')).toEqual({ status: 'mismatch', difference: 1n });
	});

	it('preserves single minor units above the safe integer limit', () => {
		const changes = { openingMinor: '9007199254740993', payments: [], paidOutMinor: '1000' };
		expect(check('90071992547409.93', changes)).toMatchObject({
			status: 'balanced', preview: { countedMinor: 9007199254740993n }
		});
		expect(check('90071992547409.92', changes)).toEqual({ status: 'mismatch', difference: -1n });
	});

	it('rejects a drawer whose net total cannot fit in the count field', () => {
		const max = '9'.repeat(38);
		const drawer = {
			currency: 'JPY', minorDigits: 0, openingMinor: max, paidInMinor: '1', paidOutMinor: '0',
			payments: []
		};
		expect(inspectSession(context, { ...session, ...drawer })).toEqual({ status: 'invalid' });
		expect(check(max, { ...drawer, paidOutMinor: '1' })).toMatchObject({
			status: 'balanced', preview: { countedMinor: BigInt(max) }
		});
		expect(check('1' + '0'.repeat(36), { ...drawer, currency: 'EUR', minorDigits: 2 })).toMatchObject({
			status: 'balanced', preview: { countedMinor: 10n ** 38n }
		});
	});

	it('distinguishes empty from zero and respects the currency precision', () => {
		const empty = { payments: [], openingMinor: '500', currency: 'JPY', minorDigits: 0 };
		expect(check('', empty)).toEqual({ status: 'empty' });
		expect(check('0', empty).status).toBe('balanced');
		expect(check('0.0', empty).status).toBe('invalidCount');
		expect(check('13.800', { currency: 'KWD', minorDigits: 3 }).status).toBe('balanced');
	});

	it.each(['-1', '+1', '1e2', '01', ' 138', '138 ', '1,38.00', '138.', '138.001', '0x8a', '9'.repeat(39)])(
		'rejects ambiguous or malformed counts (%s)', (value) => {
			expect(check(value)).toEqual({ status: 'invalidCount' });
		}
	);

	it('fails closed on duplicate postings, malformed values and impossible totals', () => {
		const payment = session.payments[0];
		const invalid: Partial<SessionSnapshot>[] = [
			{ payments: [payment, payment] },
			{ payments: [{ ...payment, amountMinor: '-1' }] },
			{ openingMinor: '1.20' }, { paidInMinor: '1e2' }, { paidOutMinor: '99999' },
			{ currency: 'usd' }, { minorDigits: -1 }, { minorDigits: 1.5 },
			{ openedAt: '2026-12-28T08:00:00' }, { openedAt: '2026-02-30T00:00:00Z' }, { revision: '' }
		];
		for (const changes of invalid) expect(check('138', changes)).toEqual({ status: 'invalid' });
	});
});

describe('scope and offline queue', () => {
	it('returns only a tombstone on denied, absent, revoked or mismatched access', () => {
		const unavailable = { status: 'unavailable' };
		expect(inspectSession()).toEqual(unavailable);
		expect(inspectSession(context, { state: 'revoked' })).toEqual(unavailable);
		expect(inspectSession({ ...context, canReconcile: false }, session)).toEqual(unavailable);
		for (const field of ['tenantId', 'companyId', 'identityId'] as const) {
			expect(inspectSession({ ...context, [field]: 'other' }, session)).toEqual(unavailable);
			expect(check('138', { offlineQueue: { ...queue, [field]: 'other' } })).toEqual(unavailable);
			expect(inspectSession({ ...context, [field]: '' }, { ...session, [field]: '' })).toEqual(unavailable);
		}
	});

	it('never releases a balanced preview for closed sessions or outstanding orders', () => {
		expect(check('138', { state: 'closed' })).toEqual({ status: 'closed' });
		expect(check('138', { offlineQueue: { ...queue, outstanding: 2 } })).toEqual({
			status: 'queued', count: 2
		});
	});

	it('requires a current, session-bound, verified empty queue', () => {
		const stale = [
			null, { ...queue, sessionId: 'another' }, { ...queue, revision: 'old' },
			...[-1, 0.5, NaN, Infinity, Number.MAX_SAFE_INTEGER + 1].map((outstanding) => ({ ...queue, outstanding }))
		];
		for (const offlineQueue of stale) {
			expect(check('138', { offlineQueue })).toEqual({ status: 'unknownQueue' });
		}
	});
});
