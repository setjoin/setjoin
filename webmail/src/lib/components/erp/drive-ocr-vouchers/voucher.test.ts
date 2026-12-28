import { describe, expect, it } from 'vitest';
import { reviewableVouchers, validateVoucher, voucherFields, type VoucherField } from './voucher';
import { voucher } from './voucher.fixture';

const scope = voucher.scopeKey;

function replaceField(key: VoucherField, changes: { value?: string; confidenceBps?: number }) {
	return {
		...voucher,
		fields: { ...voucher.fields, [key]: { ...voucher.fields[key], ...changes } },
	};
}

describe('DriveSet voucher review', () => {
	it('requires confirmation even on the inclusive confidence boundary', () => {
		expect(validateVoucher(voucher, scope)).toEqual({
			status: 'unconfirmed', issues: {}, draft: null,
		});
		expect(validateVoucher(voucher, scope, 9000, true)).toEqual({
			status: 'ready',
			issues: {},
			draft: {
				extractionId: 'scan-17', sha256: voucher.sha256, supplier: 'Sample Supplies',
				reference: 'V-17', date: '2024-02-29', currency: 'EUR', total: '147.50',
			},
		});
		expect(validateVoucher(voucher, scope, 9001, true).draft).toBeNull();
	});

	it.each(voucherFields)('blocks a single low %s score even when confirmed', (key) => {
		const low = replaceField(key, { confidenceBps: 8999 });
		expect(validateVoucher(low, scope, 9000, true)).toEqual({
			status: 'low', issues: { [key]: 'low' }, draft: null,
		});
	});

	it.each([-1, 9000.5, 10001, NaN, Infinity])('rejects invalid confidence or policy %s', (value) => {
		const broken = replaceField('reference', { confidenceBps: value });
		expect(validateVoucher(broken, scope, 9000, true)).toMatchObject({
			status: 'invalid', issues: { reference: 'invalid' }, draft: null,
		});
		expect(validateVoucher(voucher, scope, value, true)).toMatchObject({
			status: 'invalid', draft: null,
		});
	});

	it('distinguishes zero confidence from an invalid zero minimum', () => {
		const zero = replaceField('total', { confidenceBps: 0 });
		expect(validateVoucher(zero, scope, 1, true).status).toBe('low');
		expect(validateVoucher(voucher, scope, 0, true).status).toBe('invalid');
	});

	const invalidValues: [VoucherField, string][] = [
		['supplier', '  '], ['reference', ''], ['date', '2023-02-29'], ['date', '2026-13-01'],
		['currency', 'EU'], ['currency', 'eur'], ['currency', 'ZZZ'], ['total', '0.00'], ['total', '-1'],
		['total', '0.001'], ['total', '1.000'], ['total', '9007199254740993.0100'],
		['total', '1e3'], ['total', '12,00'], ['total', 'NaN'],
	];
	it.each(invalidValues)('rejects malformed %s (%s)', (key, value) => {
		expect(validateVoucher(replaceField(key, { value }), scope, 9000, true)).toEqual({
			status: 'invalid', issues: { [key]: 'invalid' }, draft: null,
		});
	});

	it.each(['-1', '0.00', '1e3'])('reports an invalid currency and invalid total %s together', (value) => {
		const source = replaceField('currency', { value: 'EU' });
		const fields = { ...source.fields, total: { ...source.fields.total, value } };
		expect(validateVoucher({ ...source, fields }, scope, 9000, true)).toEqual({
			status: 'invalid', issues: { currency: 'invalid', total: 'invalid' }, draft: null,
		});
	});

	it.each<[string, string, string | null]>([
		['EUR', '9007199254740993.01', '9007199254740993.01'],
		['EUR', '0.1', '0.10'],
		['JPY', '123', '123'],
		['JPY', '123.0', null],
		['KWD', '0.001', '0.001'],
		['KWD', '0.0001', null],
		['CLF', '1', '1.0000'],
	])('checks %s minor units for %s without mutating the source', (currency, value, expected) => {
		const source = replaceField('currency', { value: currency });
		const fields = { ...source.fields, total: { value, confidenceBps: 9000 } };
		const extraction = { ...source, fields };
		const before = JSON.stringify(extraction);
		const result = validateVoucher(extraction, scope, 9000, true);
		if (expected === null) {
			expect(result).toEqual({ status: 'invalid', issues: { total: 'invalid' }, draft: null });
		} else {
			expect(result.draft?.total).toBe(expected);
		}
		expect(JSON.stringify(extraction)).toBe(before);
	});

	it('requires a SHA-256 Drive reference and unambiguous access within the active scope', () => {
		const revoked = { scopeKey: scope, extractionId: voucher.extractionId, access: 'revoked' } as const;
		const other = { ...voucher, scopeKey: 'session-b' };
		for (const item of [undefined, revoked, other, { ...voucher, extractionId: '' }]) {
			expect(validateVoucher(item, scope, 9000, true)).toEqual({
				status: 'unavailable', issues: {}, draft: null,
			});
		}
		expect(validateVoucher({ ...voucher, sha256: 'x'.repeat(64) }, scope, 9000, true).draft).toBeNull();
		expect(reviewableVouchers([voucher, other, revoked], scope)).toEqual([]);
		expect(reviewableVouchers([revoked, voucher], scope)).toEqual([]);
		expect(reviewableVouchers([voucher, { ...revoked, scopeKey: other.scopeKey }], scope)).toEqual([voucher]);
		expect(reviewableVouchers([voucher, { ...voucher }], scope)).toEqual([]);
		expect(reviewableVouchers([{ ...voucher, scopeKey: '' }], '')).toEqual([]);
	});
});
