import { describe, expect, it } from 'vitest';
import { documents } from './fixture';
import { validateThreeWayMatch } from './threeWayMatch';

const sources = ['purchaseOrder', 'receipt', 'vendorBill'] as const;

describe('validateThreeWayMatch', () => {
	it('joins by PO line, preserves PO order and leaves the input untouched', () => {
		const input = documents();
		input.receipt.lines.reverse();
		input.vendorBill.lines.reverse();
		const before = structuredClone(input);
		const check = validateThreeWayMatch(input);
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
		expect(validateThreeWayMatch(input)).toMatchObject({
			canRelease: allowed, result: allowed ? 'matched' : 'price'
		});
	});

	it('does not round a fractional allowance up to one minor unit', () => {
		const input = documents();
		input.toleranceBps = 12;
		input.vendorBill.lines[1].unitPriceMinor = 826;
		expect(validateThreeWayMatch(input).canRelease).toBe(false);
	});

	it('preserves a one-unit difference at the largest safe order price', () => {
		const input = documents();
		input.purchaseOrder.lines[0].unitPriceMinor = Number.MAX_SAFE_INTEGER;
		input.toleranceBps = 5000;
		input.vendorBill.lines[0].unitPriceMinor = 4_503_599_627_370_495;
		expect(validateThreeWayMatch(input).canRelease).toBe(false);
		input.vendorBill.lines[0].unitPriceMinor += 1;
		expect(validateThreeWayMatch(input).canRelease).toBe(true);
	});

	it.each(sources)('requires exact %s quantities even at maximum price tolerance', source => {
		const input = documents();
		input.toleranceBps = 10_000;
		input[source].lines[0].quantity -= 1;
		input[source].lines[1].quantity += 1;
		expect(validateThreeWayMatch(input)).toMatchObject({ result: 'quantity', canRelease: false });
	});

	it('reports both reasons and rejects offsetting price differences', () => {
		const input = documents();
		input.receipt.lines[0].quantity += 1;
		input.vendorBill.lines[1].unitPriceMinor -= 12;
		const check = validateThreeWayMatch(input);
		expect(check).toMatchObject({ result: 'both', canRelease: false });
		expect(check.rows.map(row => row.result)).toEqual(['quantity', 'price']);
		input.toleranceBps = 0;
		input.vendorBill.lines[0].unitPriceMinor += 7;
		expect(validateThreeWayMatch(input).rows.map(row => row.result)).toEqual(['both', 'price']);
		input.receipt.lines[0].quantity -= 1;
		expect(validateThreeWayMatch(input)).toMatchObject({ result: 'price', canRelease: false });
	});

	it.each([-1, 0.1, 10_001, NaN, Infinity])('blocks invalid tolerance %s', toleranceBps => {
		expect(validateThreeWayMatch({ ...documents(), toleranceBps })).toMatchObject({
			result: 'tolerance', canRelease: false
		});
	});

	it.each([0, -1, 1.25, NaN, Infinity, Number.MAX_SAFE_INTEGER + 1])(
		'fails closed even if the documents agree on invalid value %s',
		value => {
			const input = documents();
			input.purchaseOrder.lines[0].unitPriceMinor = value;
			input.vendorBill.lines[0].unitPriceMinor = value;
			expect(validateThreeWayMatch(input).canRelease).toBe(false);
			const quantities = documents();
			for (const source of sources) quantities[source].lines[0].quantity = value;
			expect(validateThreeWayMatch(quantities).canRelease).toBe(false);
		}
	);

	it.each(sources)('rejects duplicate, unrelated, missing and empty %s lines', source => {
		const input = documents();
		const lines = input[source].lines;
		lines[1].lineId = lines[0].lineId;
		expect(validateThreeWayMatch(input).canRelease).toBe(false);
		lines[1].lineId = 'C';
		expect(validateThreeWayMatch(input).canRelease).toBe(false);
		lines.pop();
		expect(validateThreeWayMatch(input).canRelease).toBe(false);
		lines.pop();
		expect(validateThreeWayMatch(input).canRelease).toBe(false);
	});

	it('rejects absent data, blank identifiers and impossible dates', () => {
		expect(validateThreeWayMatch().canRelease).toBe(false);
		expect(validateThreeWayMatch(null).canRelease).toBe(false);
		const input = documents();
		input.vendorBill.issuedOn = '2026-02-29';
		expect(validateThreeWayMatch(input).canRelease).toBe(false);
		input.vendorBill.issuedOn = '2028-02-29';
		expect(validateThreeWayMatch(input).canRelease).toBe(true);
		input.receipt.id = ' ';
		expect(validateThreeWayMatch(input).canRelease).toBe(false);
	});

	it('requires the same PO, vendor and currency', () => {
		const input = documents();
		for (const change of [{ orderId: 'PO-105' }, { vendorId: 'V-32' }, { currency: 'USD' }]) {
			expect(validateThreeWayMatch({
				...input, vendorBill: { ...input.vendorBill, ...change }
			})).toMatchObject({ result: 'documents', canRelease: false, rows: [] });
		}
		input.receipt.orderId = 'PO-105';
		expect(validateThreeWayMatch(input).canRelease).toBe(false);
	});
});
