import { describe, expect, it } from 'vitest';
import { availableLists, validateQuotation, type PriceList } from './quotation';
import { quote, retail, standard } from './quotation.fixture';

const line = { sku: 'A', quantity: '2', discountPercent: '10' };
const input = { enabled: true, quote, priceListId: standard.id, lines: [line] };

function calculate(changes: Partial<Parameters<typeof validateQuotation>[0]> = {}) {
	const result = validateQuotation({ ...input, ...changes });
	if (!result.ok) throw new Error(result.issue);
	return result;
}

describe('ERP-07 quotation pricing', () => {
	it('requires explicit enablement before inspecting terms', () => {
		for (const enabled of [undefined, false]) {
			expect(validateQuotation({ ...input, enabled })).toMatchObject({
				ok: false, issue: 'disabled', canProceed: false
			});
		}
	});

	it('discounts extended prices before adding or extracting tax', () => {
		const exclusive = calculate();
		const inclusive = calculate({ priceListId: retail.id });
		expect(exclusive.calculation.totals).toEqual({
			listMinor: 20_000n, discountMinor: 2_000n, netMinor: 18_000n, taxMinor: 2_340n, grossMinor: 20_340n
		});
		expect(inclusive.calculation.totals).toEqual({
			listMinor: 22_600n, discountMinor: 2_260n, netMinor: 18_000n, taxMinor: 2_340n, grossMinor: 20_340n
		});
		expect(exclusive.canProceed).toBe(true);
		expect(exclusive.gate).toBe('withinLimit');
	});

	it('selects the highest applicable quantity break and sums mixed tax rates', () => {
		const lines = [
			{ ...line, quantity: '9', discountPercent: '0' },
			{ ...line, quantity: '10', discountPercent: '0' },
			{ ...line, sku: 'B', quantity: '1', discountPercent: '0' }
		];
		const { calculation } = calculate({ lines });
		expect(calculation.lines.map(row => row.unitMinor)).toEqual([10_000n, 9_000n, 125n]);
		expect(calculation.totals).toEqual({
			listMinor: 180_125n, discountMinor: 0n, netMinor: 180_125n, taxMinor: 23_400n, grossMinor: 203_525n
		});
	});

	it('rounds half up per line, preserving the tax-inclusive gross at ties', () => {
		const product = { ...standard.products[0], taxBps: 1000, prices: [{ minQuantity: 1n, unitMinor: 5n }] };
		const single = { ...line, quantity: '1', discountPercent: '0' };
		const priced = calculate({
			quote: { ...quote, priceLists: [{ ...standard, products: [product] }] },
			lines: [single, single, { ...single, discountPercent: '10' }]
		}).calculation;
		expect(priced.totals).toEqual({
			listMinor: 15n, discountMinor: 1n, netMinor: 14n, taxMinor: 2n, grossMinor: 16n
		});
		const included = { ...standard, taxMode: 'inclusive', products: [{ ...product, taxBps: 10_000 }] } as const;
		expect(calculate({ quote: { ...quote, priceLists: [included] }, lines: [single] })
			.calculation.totals).toMatchObject({ netMinor: 2n, taxMinor: 3n, grossMinor: 5n });
	});

	it('keeps exact values beyond the safe integer range and handles a full discount', () => {
		const quantity = '9007199254740993';
		const { totals } = calculate({ lines: [{ ...line, quantity, discountPercent: '0' }] }).calculation;
		expect(totals.grossMinor).toBe(91_603_216_420_715_898_810n);
		const free = calculate({ lines: [{ ...line, discountPercent: '100' }] });
		expect(free.calculation.totals).toMatchObject({ netMinor: 0n, taxMinor: 0n, grossMinor: 0n });
		expect(free.canProceed).toBe(false);
	});

	it('rejects malformed terms without returning partial totals', () => {
		const reject = (changes: Partial<Parameters<typeof validateQuotation>[0]>, issue: string) => {
			const result = validateQuotation({ ...input, ...changes });
			expect(result).toMatchObject({ ok: false, issue, canProceed: false });
			expect(result).not.toHaveProperty('calculation');
		};
		reject({ lines: [] }, 'empty');
		reject({ lines: [line, { ...line, sku: 'unknown' }] }, 'product');
		for (const quantity of ['', '0', '-1', '1.2', ' 3', '1e3', '9'.repeat(19)]) {
			reject({ lines: [{ ...line, quantity }] }, 'quantity');
		}
		for (const discountPercent of ['', '-1', '100.01', '0.001', '5%', '0x10', '1e2', 'NaN']) {
			reject({ lines: [{ ...line, discountPercent }] }, 'discount');
		}
		for (const change of [
			{ customerId: ' ' }, { revision: 0 }, { currency: 'cny' }, { asOf: '2026-02-29' },
			{ validUntil: '2026-11-30' }, { maxDiscountBps: -1 }, { maxDiscountBps: 10001 }
		]) reject({ quote: { ...quote, ...change } }, 'quotation');
	});

	it('rejects out-of-scope, expired, ambiguous and malformed prices', () => {
		const a = standard.products[0];
		const unavailable: PriceList[] = [
			{ ...standard, companyId: 'south' }, { ...standard, currency: 'EUR' },
			{ ...standard, validUntil: '2026-11-30' }, { ...standard, validFrom: '2026-12-02' },
			{ ...standard, products: [a, a] }, { ...standard, products: [{ ...a, taxBps: 1.5 }] },
			{ ...standard, products: [{ ...a, prices: [a.prices[1]] }] },
			{ ...standard, products: [{ ...a, prices: [a.prices[0], a.prices[0]] }] },
			{ ...standard, products: [{ ...a, prices: [{ minQuantity: 1n, unitMinor: -1n }] }] }
		];
		for (const priceLists of [[standard, standard], ...unavailable.map(list => [list])]) {
			expect(validateQuotation({ ...input, quote: { ...quote, priceLists } }))
				.toMatchObject({ ok: false, issue: 'priceList' });
		}
		expect(availableLists({ ...quote, asOf: standard.validUntil })).toEqual([standard, retail]);
	});
});

describe('native discount escalation', () => {
	const lines = [line, { ...line, discountPercent: '10,01' }];
	const request = calculate({ lines }).calculation;
	const approval = { id: 7, termsKey: request.termsKey, status: 'applied' } as const;

	it('gates even one basis point above the limit on a later line', () => {
		expect(calculate({ lines })).toMatchObject({ gate: 'required', canProceed: false });
		for (const status of ['pending', 'approved', 'denied', 'cancelled', 'expired', 'skipped', 'apply_failed'] as const) {
			expect(calculate({ lines, approval: { ...approval, status } }).canProceed).toBe(false);
		}
		expect(calculate({ lines, approval: { ...approval, id: 0 } }).canProceed).toBe(false);
		expect(calculate({ lines, approval })).toMatchObject({ gate: 'applied', canProceed: true });
	});

	it('invalidates an applied request on changes to scope, prices, policy or terms', () => {
		const changedProduct = { ...standard.products[0], taxBps: 900 };
		for (const change of [
			{ revision: 3 }, { customerId: 'customer-b' }, { quotationId: 'Q-18' }, { maxDiscountBps: 999 },
			{ companyId: 'south', priceLists: [{ ...standard, companyId: 'south' }] },
			{ priceLists: [{ ...standard, products: [changedProduct] }] },
			{ priceLists: [{ ...standard, taxMode: 'inclusive' as const }] }
		]) {
			expect(calculate({ lines, approval, quote: { ...quote, ...change } }).gate).toBe('required');
		}
		expect(calculate({ approval, lines: [{ ...line, quantity: '3' }, lines[1]] }).canProceed).toBe(false);
		expect(calculate({ lines, approval, priceListId: retail.id }).canProceed).toBe(false);
	});
});
