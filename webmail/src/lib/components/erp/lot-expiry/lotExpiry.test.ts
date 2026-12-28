import { describe, expect, it } from 'vitest';
import { scopedLots, validateLots, type TrackedStock } from './lotExpiry';

const today = '2028-02-29';
const scope = { companyId: 'company-a', identityId: 'picker-a' };
const lot: TrackedStock = {
	...scope, revoked: false, tracking: 'lot', number: 'B', available: 2.5, expiresOn: today,
};
const serial: TrackedStock = { ...lot, tracking: 'serial', number: 'S', available: 1, expiresOn: '2028-03-01' };

describe('scopedLots', () => {
	it('excludes foreign and revoked records before duplicate detection and FEFO ranking', () => {
		const revoked = { ...lot, revoked: true } as const;
		expect(scopedLots([
			{ ...lot, companyId: 'company-b' }, { ...lot, identityId: 'picker-b' },
			{ ...revoked, companyId: 'company-b' }, revoked, { ...scope, revoked: true }, lot,
		], scope, today)).toEqual({ choices: validateLots([lot], today), revokedCount: 2 });
	});
});

describe('validateLots', () => {
	it('ranks eligible stock by expiry, breaks ties by number and leaves the input untouched', () => {
		const stock = Object.freeze([
			{ ...lot, number: 'Old', expiresOn: '2028-02-28' },
			serial,
			lot,
			{ ...lot, number: 'A' },
			{ ...lot, number: 'Empty', available: 0 },
		]);
		const result = validateLots(stock, today);
		expect(result?.map(row => [row.stock.number, row.blocked])).toEqual([
			['A', null], ['B', null], ['S', null], ['Old', 'expired'], ['Empty', 'unavailable'],
		]);
		expect(result?.[0].expiry).toBe(Date.UTC(2028, 1, 29));
		expect(validateLots([...stock].reverse(), today)).toEqual(result);
	});

	it('keeps the expiry day eligible and blocks it on the next UTC day', () => {
		expect(validateLots([lot], today)?.[0].blocked).toBeNull();
		expect(validateLots([lot], '2028-03-01')?.[0].blocked).toBe('expired');
		expect(validateLots([], today)).toEqual([]);
	});

	it.each([
		'', '0000-01-01', '2027-02-29', '2100-02-29', '2028-04-31', '2028-13-01',
		'2028-3-01', '2028-03-01 ', '2028-03-01T00:00:00Z', '2028-03-01+01:00',
	])('rejects %j as an expiry or evaluation date', day => {
		const choices = validateLots([{ ...lot, expiresOn: day }, serial], today);
		expect(choices?.[0].stock).toBe(serial);
		expect(choices?.[1]).toMatchObject({ expiry: null, blocked: 'invalidExpiry' });
		expect(validateLots([lot], day)).toBeNull();
	});

	it.each([-1, NaN, Infinity])('blocks invalid available stock %s', available => {
		expect(validateLots([{ ...lot, available }], today)?.[0].blocked).toBe('invalidQuantity');
	});

	it('allows only a single available unit per serial number', () => {
		for (const available of [0.5, 2]) {
			expect(validateLots([{ ...serial, available }], today)?.[0].blocked).toBe('invalidQuantity');
		}
		expect(validateLots([{ ...serial, available: 0 }], today)?.[0].blocked).toBe('unavailable');
	});

	it('rejects ambiguous numbers within a tracking type', () => {
		for (const item of [lot, serial]) {
			expect(validateLots([item, { ...item, expiresOn: '2029-12-31' }], today)).toBeNull();
			for (const number of ['', ' ', ' A', 'A ']) {
				expect(validateLots([{ ...item, number }], today)).toBeNull();
			}
		}
		expect(validateLots([lot, { ...serial, number: lot.number }], today)).toHaveLength(2);
	});
});
