import { describe, expect, it } from 'vitest';
import { validateReorderingRule, type RuleDraft } from './reorderingRules';

const draft: RuleDraft = Object.freeze({
	minimum: '10', maximum: '30', safetyStock: '4',
	onHand: '18', reserved: '3', demand: '5',
	planningDate: '2028-02-29'
});

describe('reordering rule preview', () => {
	it('leaves stock exactly at the minimum alone and anchors the day at UTC midnight', () => {
		expect(validateReorderingRule(draft)).toEqual({
			ok: true, dateUtc: Date.UTC(2028, 1, 29),
			reserveNow: 5, unfilled: 0, projected: 10, reorder: 0
		});
	});

	it.each([
		// New demand, reservable now, still outstanding, projected stock, order.
		['0', 0, 0, 15, 0],
		['6', 6, 0, 9, 21],
		['11', 11, 0, 4, 26],
		['12', 11, 1, 3, 27],
		['18', 11, 7, -3, 33]
	] as const)('protects safety stock and counts demand of %s only once',
		(demand, reserveNow, unfilled, projected, reorder) => {
			expect(validateReorderingRule({ ...draft, demand })).toMatchObject({
				ok: true, reserveNow, unfilled, projected, reorder
			});
		}
	);

	it('does not release existing reservations when stock is below the buffer', () => {
		expect(validateReorderingRule({ ...draft, reserved: '18' })).toMatchObject({
			ok: true, reserveNow: 0, unfilled: 5, projected: -5, reorder: 35
		});
	});

	it('allows equal bounds and a safety stock equal to the minimum', () => {
		expect(validateReorderingRule({ ...draft, maximum: '10', safetyStock: '10', demand: '6' }))
			.toMatchObject({ ok: true, reserveNow: 5, unfilled: 1, projected: 9, reorder: 1 });
	});

	it('accepts zero bounds without suggesting a negative order above the maximum', () => {
		expect(validateReorderingRule({ ...draft, minimum: '0', maximum: '0', safetyStock: '0' }))
			.toMatchObject({ ok: true, projected: 10, reorder: 0 });
	});

	it.each(['minimum', 'maximum', 'safetyStock', 'onHand', 'reserved', 'demand'] as const)(
		'rejects negative %s without returning a partial plan', (field) => {
			expect(validateReorderingRule({ ...draft, [field]: '-1' }))
				.toEqual({ ok: false, field, issue: 'quantity' });
		}
	);

	it.each(['', ' ', '1.5', '0x10', '2e2', 'NaN', 'Infinity', '4 pcs'])(
		'does not coerce malformed quantities (%s)', (onHand) => {
			expect(validateReorderingRule({ ...draft, onHand }))
				.toEqual({ ok: false, field: 'onHand', issue: 'quantity' });
		}
	);

	it.each([
		['demand', 5, 'quantity'],
		['demand', ['5'], 'quantity'],
		['planningDate', ['2028-02-29'], 'date']
	] as const)('rejects non-string %s without coercion or throwing (%j)', (field, value, issue) => {
		const malformed = { ...draft, [field]: value } as unknown as RuleDraft;
		expect(validateReorderingRule(malformed)).toEqual({ ok: false, field, issue });
	});

	it.each([
		['maximum', '9', 'inverted'],
		['safetyStock', '11', 'safety'],
		['reserved', '19', 'overReserved'],
		['onHand', '9007199254740992', 'tooLarge'],
		['demand', String(Number.MAX_SAFE_INTEGER), 'overflow']
	] as const)('rejects inconsistent or out-of-range %s', (field, value, issue) => {
		expect(validateReorderingRule({ ...draft, [field]: value })).toEqual({ ok: false, field, issue });
	});

	it.each(['', '0000-01-01', '2027-02-29', '2028-04-31', '2028-13-01', '2028-02-29T00:00:00Z'])(
		'rejects missing or normalized dates (%s)', (planningDate) => {
			expect(validateReorderingRule({ ...draft, planningDate }))
				.toEqual({ ok: false, field: 'planningDate', issue: 'date' });
		}
	);
});
