import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { cleanup, fireEvent, render, screen, within } from '@testing-library/svelte/svelte5';
import { tick } from 'svelte';
import { setLocale } from '$lib/i18n';
import QuotationCalculator from './QuotationCalculator.svelte';
import { quote, standard } from './quotation.fixture';
import type { DiscountRequest } from './quotation';

const network = vi.fn<typeof fetch>();
const props = { enabled: true, quote };
const status = () => screen.getByRole('status');
const button = (name: string) => screen.getByRole('button', { name });
const type = (name: string, value: string) => fireEvent.input(screen.getByLabelText(name), { target: { value } });
const selectList = (value: string) => fireEvent.change(screen.getByLabelText('Price list'), { target: { value } });

beforeEach(() => {
	network.mockClear();
	vi.stubGlobal('fetch', network);
	setLocale('en');
});

afterEach(() => {
	cleanup();
	setLocale('en');
	vi.unstubAllGlobals();
	expect(network).not.toHaveBeenCalled();
});

describe('QuotationCalculator', () => {
	it('renders nothing until enabled and removes the draft on revocation', async () => {
		const { rerender, container } = render(QuotationCalculator, { quote });
		expect(container.childElementCount).toBe(0);
		expect(container.textContent).toBe('');
		await rerender({ enabled: true });
		await type('Quantity', '9');
		await rerender({ enabled: false });
		expect(container.childElementCount).toBe(0);
		expect(container.textContent).toBe('');
		await rerender({ enabled: true });
		expect(screen.getByLabelText('Quantity')).toHaveValue('1');
	});

	it('hides foreign prices and handles invalid context without rendering a date or controls', async () => {
		const { rerender } = render(QuotationCalculator, {
			...props, quote: { ...quote, priceLists: [{ ...standard, companyId: 'south', name: 'Private list' }] }
		});
		expect(status()).toHaveTextContent('No valid price list');
		expect(screen.queryByText('Private list')).toBeNull();
		expect(screen.queryByRole('combobox')).toBeNull();
		await rerender({ quote: { ...quote, validUntil: '2026-02-30' } });
		expect(status()).toHaveTextContent('Please check the quotation');
		expect(screen.queryByText(/Valid through/)).toBeNull();
	});

	it('updates one live region across quantity tiers, validation failures and price lists', async () => {
		render(QuotationCalculator, props);
		const live = status();
		expect(live).toHaveAttribute('aria-live', 'polite');
		expect(live).toHaveAttribute('aria-atomic', 'true');
		expect(live).toHaveTextContent('CNY 113.00');
		await type('Quantity', '10');
		expect(live).toHaveTextContent('CNY 1,017.00');
		await type('Discount (%)', '10');
		expect(live).toHaveTextContent('CNY 915.30');
		expect(live).toHaveTextContent('No discount approval');
		await type('Quantity', '-2');
		expect(live).toHaveTextContent('positive whole number');
		expect(live).not.toHaveTextContent('915.30');
		expect(screen.getByLabelText('Quantity')).toHaveAttribute('aria-invalid', 'true');
		await type('Quantity', '2');
		await selectList('retail');
		expect(screen.getByText(/Tax included/)).toBeInTheDocument();
		expect(screen.getByLabelText('Discount (%)')).toHaveValue('10');
		expect(live).toHaveTextContent('CNY 203.40');
		expect(screen.getByText('CNY 23.40')).toBeInTheDocument();
		expect(status()).toBe(live);
	});

	it('keeps line identity and requires a replacement for an unlisted product', async () => {
		render(QuotationCalculator, props);
		await fireEvent.click(button('Add line'));
		const second = within(screen.getByRole('group', { name: 'Line 2' }));
		await fireEvent.change(second.getByLabelText('Product'), { target: { value: 'B' } });
		expect(status()).toHaveTextContent('CNY 114.25');
		await selectList('retail');
		expect(status()).toHaveTextContent('Please select a product');
		expect(second.getByLabelText('Product')).toHaveAttribute('aria-invalid', 'true');
		await selectList('standard');
		expect(second.getByLabelText('Product')).toHaveValue('B');
		await fireEvent.click(button('Remove line 1'));
		expect(status()).toHaveTextContent('CNY 1.25');
		expect(screen.getByLabelText('Product')).toHaveValue('B');
	});

	it('only clears an escalation on matching native application and rechecks after edits', async () => {
		const onRequestApproval = vi.fn<(request: DiscountRequest) => void>();
		const { rerender } = render(QuotationCalculator, { ...props, onRequestApproval });
		await type('Discount (%)', '10.001');
		expect(status()).toHaveTextContent('up to two decimal places');
		expect(screen.queryByRole('button', { name: 'Request approval' })).toBeNull();
		await type('Discount (%)', '10.01');
		expect(status()).toHaveTextContent('Please request a discount review in Approvals');
		await fireEvent.click(button('Request approval'));
		expect(button('Request approval')).toBeDisabled();
		expect(onRequestApproval).toHaveBeenCalledTimes(1);
		const [request] = onRequestApproval.mock.calls[0];
		expect(request.lines[0]).toMatchObject({ discountBps: 1001, unitMinor: 10_000n });
		const approval = { id: 42, termsKey: request.termsKey, status: 'pending' } as const;
		await rerender({ approval });
		expect(status()).toHaveTextContent('pending in Approvals');
		expect(screen.queryByRole('button', { name: 'Request approval' })).toBeNull();
		await rerender({ approval: { ...approval, status: 'applied' } });
		expect(status()).toHaveTextContent('Approvals has applied the discount');
		await type('Quantity', '3');
		expect(status()).toHaveTextContent('Please request a discount review');
		expect(button('Request approval')).toBeEnabled();
		await rerender({ enabled: false });
		expect(screen.queryByRole('status')).toBeNull();
	});

	it('contains handoff failures without disclosing details or granting the discount', async () => {
		const onRequestApproval = vi.fn<() => Promise<void>>().mockRejectedValue(new Error('detail'));
		render(QuotationCalculator, { ...props, onRequestApproval });
		await type('Discount (%)', '25');
		await fireEvent.click(button('Request approval'));
		expect(status()).toHaveTextContent('could not be confirmed');
		expect(status()).not.toHaveTextContent('detail');
		expect(button('Request approval')).toBeEnabled();
	});

	it('prevents duplicate requests and ignores late results for earlier terms', async () => {
		let finish!: () => void;
		const pending = new Promise<void>(resolve => { finish = resolve; });
		const onRequestApproval = vi.fn(() => pending);
		render(QuotationCalculator, { ...props, onRequestApproval });
		await type('Discount (%)', '25');
		await fireEvent.click(button('Request approval'));
		expect(status()).toHaveTextContent('Opening Approvals');
		expect(button('Request approval')).toBeDisabled();
		await fireEvent.click(button('Request approval'));
		expect(onRequestApproval).toHaveBeenCalledTimes(1);
		await type('Quantity', '2');
		finish();
		await pending;
		await tick();
		expect(status()).toHaveTextContent('Please request a discount review');
		expect(button('Request approval')).toBeEnabled();
	});

	it('switches EN, ZH and DE in place with a UTC day, exact amounts and formal guidance', async () => {
		render(QuotationCalculator, props);
		const region = screen.getByRole('region', { name: 'Sales quotation' });
		const live = status();
		const quantity = screen.getByLabelText('Quantity');
		expect(region).toHaveAttribute('lang', 'en');
		expect(screen.getByText('Dec 31, 2026')).toHaveAttribute('datetime', '2026-12-31');
		await type('Quantity', '2');
		await type('Discount (%)', '15');
		expect(live).toHaveTextContent('CNY 192.10');
		setLocale('zh');
		await tick();
		expect(region).toHaveAttribute('lang', 'zh');
		expect(screen.getByText('2026年12月31日')).toBeInTheDocument();
		expect(screen.getByLabelText('数量')).toBe(quantity);
		expect(live).toHaveTextContent('请您');
		setLocale('de');
		await tick();
		expect(region).toHaveAttribute('lang', 'de');
		expect(screen.getByText('31.12.2026')).toBeInTheDocument();
		expect(screen.getByLabelText('Menge')).toHaveValue('2');
		expect(live).toHaveTextContent('192,10 CNY');
		expect(live).toHaveTextContent('Bitte beantragen Sie');
		await type('Rabatt (%)', '10,00');
		expect(live).toHaveTextContent('203,40 CNY');
		expect(live).toHaveTextContent('keine Genehmigung');
	});

	it('displays minor units exactly above the safe integer range', () => {
		const product = { ...standard.products[0], taxBps: 0, prices: [{ minQuantity: 1n, unitMinor: 9_007_199_254_740_993n }] };
		render(QuotationCalculator, {
			...props, quote: { ...quote, priceLists: [{ ...standard, products: [product] }] }
		});
		expect(status()).toHaveTextContent('CNY 90,071,992,547,409.93');
	});
});
