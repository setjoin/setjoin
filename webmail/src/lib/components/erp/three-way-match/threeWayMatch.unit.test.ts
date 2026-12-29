import { describe, expect, it } from 'vitest';
import { companyId, documents } from './fixture';
import { validateThreeWayMatch } from './threeWayMatch';

const sources = ['purchaseOrder', 'receipt', 'vendorBill'] as const;

describe('validateThreeWayMatch', () => {
	it('requires a valid active company and an explicit live snapshot before reading documents', () => {
		const unavailable = { result: 'unavailable', canRelease: false, rows: [] };
		const input = {
			...documents(),
			get purchaseOrder(): never {
				throw new Error('Protected document accessed');
			}
		};
		for (const company of [undefined, null, '', ' ', 'C-18', ' C-17']) {
			expect(validateThreeWayMatch(input, company)).toEqual(unavailable);
		}
		for (const company of [
			' ', '\u0085', '\u200B', '\u034F \uFE0F', 'C-17\u0085', '\u200BC-17', 'C\u0000-17', 'C\uD800-17',
			'\u2800', 'C\u2800-17', 'C\u2028-17', 'C\u2029-17',
			'\u034F C-17', 'C-17 \uFE0F'
		]) {
			input.companyId = company;
			expect(validateThreeWayMatch(input, company)).toEqual(unavailable);
		}
		input.companyId = companyId;
		expect(validateThreeWayMatch({ revoked: true }, companyId)).toEqual(unavailable);
		// Simulate an incomplete snapshot at the runtime boundary.
		Reflect.deleteProperty(input, 'revoked');
		expect(validateThreeWayMatch(input, companyId)).toEqual(unavailable);
	});

	it.each(['revoked', 'companyId'] as const)('rejects inherited %s before reading documents', field => {
		const input = {
			...documents(),
			get purchaseOrder(): never {
				throw new Error('Protected document accessed');
			}
		};
		Object.setPrototypeOf(input, { [field]: input[field] });
		Reflect.deleteProperty(input, field);
		expect(validateThreeWayMatch(input, companyId)).toStrictEqual({
			result: 'unavailable', canRelease: false, rows: []
		});
	});

	it.each(sources)('does not fill a missing %s from another company’s snapshot', source => {
		const input = documents();
		Object.setPrototypeOf(input, { ...documents(), companyId: 'C-18' });
		Reflect.deleteProperty(input, source);
		expect(validateThreeWayMatch(input, companyId)).toStrictEqual({
			result: 'invalid', canRelease: false, rows: []
		});
	});

	it('does not apply an inherited tolerance to an overpriced bill', () => {
		const input = documents();
		input.vendorBill.lines[0].unitPriceMinor = 20_000;
		Object.setPrototypeOf(input, { toleranceBps: 10_000 });
		Reflect.deleteProperty(input, 'toleranceBps');
		expect(validateThreeWayMatch(input, companyId)).toStrictEqual({
			result: 'tolerance', canRelease: false, rows: []
		});
	});

	it('rejects inherited bill details, links, lines and amounts', () => {
		for (const [field, result] of [
			['id', 'invalid'], ['orderId', 'documents'], ['lines', 'lines'],
			['quantity', 'lines'], ['lineId', 'lines'], ['unitPriceMinor', 'invalid']
		] as const) {
			const input = documents();
			const bill = input.vendorBill;
			const target = Object.hasOwn(bill, field) ? bill : bill.lines[0];
			Object.setPrototypeOf(target, { ...target });
			Reflect.deleteProperty(target, field);
			expect(validateThreeWayMatch(input, companyId)).toStrictEqual({
				result, canRelease: false, rows: []
			});
		}
	});

	it('blocks a missing receipt line even when the array inherits a matching entry', () => {
		const input = documents();
		const lines = input.receipt.lines;
		Object.setPrototypeOf(lines, [...lines]);
		Reflect.deleteProperty(lines, 0);
		expect(validateThreeWayMatch(input, companyId)).toStrictEqual({
			result: 'lines', canRelease: false, rows: []
		});
	});

	it('joins by PO line, preserves PO order and leaves the input untouched', () => {
		const input = documents();
		input.receipt.lines.reverse();
		input.vendorBill.lines.reverse();
		const before = structuredClone(input);
		const check = validateThreeWayMatch(input, companyId);
		expect(check).toMatchObject({ result: 'matched', canRelease: true });
		expect(check.rows.map(row => row.lineId)).toEqual(['A', 'B']);
		expect(input).toEqual(before);
	});

	it.each([
		{ price: 10_000, bps: 0, allowed: true },
		{ price: 10_001, bps: 0, allowed: false },
		{ price: 9_875, bps: 125, allowed: true },
		{ price: 10_125, bps: 125, allowed: true },
		{ price: 9_874, bps: 125, allowed: false },
		{ price: 10_126, bps: 125, allowed: false },
		{ price: 20_000, bps: 10_000, allowed: true },
		{ price: 20_001, bps: 10_000, allowed: false }
	])('compares $price minor units at $bps bps inclusively', ({ price, bps, allowed }) => {
		const input = documents();
		input.toleranceBps = bps;
		input.vendorBill.lines[0].unitPriceMinor = price;
		expect(validateThreeWayMatch(input, companyId)).toMatchObject({
			canRelease: allowed, result: allowed ? 'matched' : 'price'
		});
	});

	it('does not round a fractional allowance up to one minor unit', () => {
		const input = documents();
		input.toleranceBps = 12;
		input.vendorBill.lines[1].unitPriceMinor = 826;
		expect(validateThreeWayMatch(input, companyId).canRelease).toBe(false);
	});

	it('preserves a one-unit difference at the largest safe order price', () => {
		const input = documents();
		input.purchaseOrder.lines[0].unitPriceMinor = Number.MAX_SAFE_INTEGER;
		input.toleranceBps = 5000;
		input.vendorBill.lines[0].unitPriceMinor = 4_503_599_627_370_495;
		expect(validateThreeWayMatch(input, companyId).canRelease).toBe(false);
		input.vendorBill.lines[0].unitPriceMinor += 1;
		expect(validateThreeWayMatch(input, companyId).canRelease).toBe(true);
	});

	it.each(sources)('requires exact %s quantities even at maximum price tolerance', source => {
		const input = documents();
		input.toleranceBps = 10_000;
		input[source].lines[0].quantity -= 1;
		input[source].lines[1].quantity += 1;
		expect(validateThreeWayMatch(input, companyId)).toMatchObject({ result: 'quantity', canRelease: false });
	});

	it('reports both reasons and rejects offsetting price differences', () => {
		const input = documents();
		input.receipt.lines[0].quantity += 1;
		input.vendorBill.lines[1].unitPriceMinor -= 12;
		const check = validateThreeWayMatch(input, companyId);
		expect(check).toMatchObject({ result: 'both', canRelease: false });
		expect(check.rows.map(row => row.result)).toEqual(['quantity', 'price']);
		input.toleranceBps = 0;
		input.vendorBill.lines[0].unitPriceMinor += 7;
		expect(validateThreeWayMatch(input, companyId).rows.map(row => row.result)).toEqual(['both', 'price']);
		input.receipt.lines[0].quantity -= 1;
		expect(validateThreeWayMatch(input, companyId)).toMatchObject({ result: 'price', canRelease: false });
	});

	it.each([-1, 0.1, 10_001, NaN, Infinity])('blocks invalid tolerance %s', toleranceBps => {
		expect(validateThreeWayMatch({ ...documents(), toleranceBps }, companyId)).toMatchObject({
			result: 'tolerance', canRelease: false
		});
	});

	it.each([0, -1, 1.25, NaN, Infinity, Number.MAX_SAFE_INTEGER + 1])(
		'fails closed even if the documents agree on invalid value %s',
		value => {
			const input = documents();
			input.purchaseOrder.lines[0].unitPriceMinor = value;
			input.vendorBill.lines[0].unitPriceMinor = value;
			expect(validateThreeWayMatch(input, companyId).canRelease).toBe(false);
			const quantities = documents();
			for (const source of sources) quantities[source].lines[0].quantity = value;
			expect(validateThreeWayMatch(quantities, companyId).canRelease).toBe(false);
		}
	);

	it.each(sources)('rejects duplicate, unrelated, missing and empty %s lines', source => {
		const input = documents();
		const lines = input[source].lines;
		lines[1].lineId = lines[0].lineId;
		expect(validateThreeWayMatch(input, companyId).canRelease).toBe(false);
		lines[1].lineId = 'C';
		expect(validateThreeWayMatch(input, companyId).canRelease).toBe(false);
		lines.pop();
		expect(validateThreeWayMatch(input, companyId).canRelease).toBe(false);
		lines.pop();
		expect(validateThreeWayMatch(input, companyId).canRelease).toBe(false);
	});

	it('rejects absent data, blank identifiers and impossible dates', () => {
		expect(validateThreeWayMatch().canRelease).toBe(false);
		expect(validateThreeWayMatch(null, companyId).canRelease).toBe(false);
		const input = documents();
		input.vendorBill.issuedOn = '2026-02-29';
		expect(validateThreeWayMatch(input, companyId).canRelease).toBe(false);
		input.vendorBill.issuedOn = '2028-02-29';
		expect(validateThreeWayMatch(input, companyId).canRelease).toBe(true);
		input.receipt.id = ' ';
		expect(validateThreeWayMatch(input, companyId).canRelease).toBe(false);
	});

	it.each([
		['zero-width characters', '\u200B', '\u2060'],
		['padding hidden by ignorable marks', 'B-37 \uFE0F', '\u034F A-1'],
		['Braille blank', '\u2800', 'A\u2800-1'],
		['embedded line separator', 'B\u2028-37', 'A\u2028-1'],
		['embedded paragraph separator', 'B\u2029-37', 'A\u2029-1']
	])('blocks bill and matching line IDs with %s', (_, billId, lineId) => {
		const input = documents();
		input.vendorBill.id = billId;
		expect(validateThreeWayMatch(input, companyId)).toStrictEqual({
			result: 'invalid', canRelease: false, rows: []
		});
		const lines = documents();
		for (const source of sources) lines[source].lines[0].lineId = lineId;
		expect(validateThreeWayMatch(lines, companyId)).toStrictEqual({
			result: 'lines', canRelease: false, rows: []
		});
	});

	it('rejects a bill ID that reverses its displayed digits while preserving valid Unicode IDs', () => {
		const input = documents();
		input.vendorBill.id = 'B-\u202E73\u202C-A';
		expect(validateThreeWayMatch(input, companyId)).toStrictEqual({
			result: 'invalid', canRelease: false, rows: []
		});
		input.vendorBill.id = 'B-\u{20000}-37';
		expect(validateThreeWayMatch(input, companyId).canRelease).toBe(true);
	});

	it.each(['XXX', 'XTS'])('blocks the reserved code %s even when both documents agree', currency => {
		const input = documents();
		input.purchaseOrder.currency = currency;
		input.vendorBill.currency = currency;
		expect(validateThreeWayMatch(input, companyId)).toStrictEqual({
			result: 'invalid', canRelease: false, rows: []
		});
	});

	it('requires the same PO, vendor and currency', () => {
		const input = documents();
		for (const change of [{ orderId: 'PO-105' }, { vendorId: 'V-32' }, { currency: 'USD' }]) {
			expect(validateThreeWayMatch({
				...input, vendorBill: { ...input.vendorBill, ...change }
			}, companyId)).toMatchObject({ result: 'documents', canRelease: false, rows: [] });
		}
		input.receipt.orderId = 'PO-105';
		expect(validateThreeWayMatch(input, companyId).canRelease).toBe(false);
	});
});
