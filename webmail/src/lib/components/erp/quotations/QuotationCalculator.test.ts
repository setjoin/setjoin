import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { cleanup, fireEvent, render, screen, waitFor, within } from '@testing-library/svelte/svelte5';
import { tick } from 'svelte';
import { setLocale } from '$lib/i18n';
import QuotationCalculator from './QuotationCalculator.svelte';
import { access, quote, retail, standard } from './quotation.fixture';
import type { DiscountRequest } from './quotation';

const network = vi.fn<typeof fetch>();
const props = { enabled: true, access, quote };
const status = () => screen.getByRole('status');
const button = (name: string) => screen.getByRole('button', { name });
const type = (name: string, value: string) => fireEvent.input(screen.getByLabelText(name), { target: { value } });
const selectList = (value: string) => fireEvent.change(screen.getByLabelText('Price list'), { target: { value } });

function expectUnavailable() {
	const region = screen.getByRole('region', { name: 'Sales quotation' });
	expect(region.textContent?.trim()).toBe('This quotation is unavailable.');
	expect(status()).toHaveAttribute('aria-live', 'polite');
	expect(region.querySelector('input, select, button, time, dl, fieldset')).toBeNull();
	expect(region.innerHTML).not.toMatch(/Standard|Retail|CNY|2026-12|customer-a|Q-17|north/);
}

function expectFreshDraft() {
	expect(screen.getByLabelText('Price list')).toHaveValue('standard');
	expect(screen.getAllByRole('group')).toHaveLength(1);
	expect(screen.getByLabelText('Quantity')).toHaveValue('1');
	expect(screen.getByLabelText('Discount (%)')).toHaveValue('0');
	expect(status()).toHaveTextContent('CNY 113.00');
}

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
	it('renders nothing until enabled and forgets the draft when disabled', async () => {
		const { rerender, container } = render(QuotationCalculator, { quote, access });
		expect(container.childElementCount).toBe(0);
		expect(container.textContent).toBe('');
		await rerender({ enabled: true });
		await type('Quantity', '9');
		await rerender({ enabled: false });
		expect(container.childElementCount).toBe(0);
		expect(container.textContent).toBe('');
		await rerender({ enabled: true });
		expectFreshDraft();
	});

	it('withholds the snapshot without independent session context and localizes the tombstone', async () => {
		const { rerender } = render(QuotationCalculator, { enabled: true, quote });
		expectUnavailable();
		setLocale('zh');
		await tick();
		expect(status()).toHaveTextContent('此报价不可用。');
		setLocale('de');
		await tick();
		expect(status()).toHaveTextContent('Dieses Angebot ist nicht verfügbar.');
		await rerender({ access });
		expect(screen.getByLabelText('Preisliste')).toHaveValue('standard');
		expect(status()).not.toHaveTextContent('Dieses Angebot ist nicht verfügbar.');
	});

	it.each([
		{ reason: 'active company change', denied: { ...access, activeCompanyId: 'south' } },
		{ reason: 'identity change', denied: { ...access, actorUserId: 18 } },
		{ reason: 'capability loss', denied: { ...access, canQuote: false } },
		{ reason: 'explicit revocation', denied: { ...access, revoked: true } }
	])('replaces all data with an opaque tombstone on $reason', async ({ denied }) => {
		const onRequestApproval = vi.fn<(request: DiscountRequest) => void>();
		const { rerender } = render(QuotationCalculator, { ...props, onRequestApproval });
		await selectList('retail');
		await type('Quantity', '9');
		await type('Discount (%)', '25');
		await fireEvent.click(button('Add line'));
		expect(button('Request approval')).toBeEnabled();
		await rerender({ access: denied });
		expectUnavailable();
		await rerender({ access });
		expectFreshDraft();
		expect(onRequestApproval).not.toHaveBeenCalled();
	});

	it('resets on direct authorized actor and company replacements with identical quotation IDs', async () => {
		const { rerender } = render(QuotationCalculator, { ...props });
		const previousQuantity = screen.getByLabelText('Quantity');
		await selectList('retail');
		await type('Quantity', '7');
		await type('Discount (%)', '20');
		const replacement = { ...access, actorUserId: 18 };
		await rerender({ access: replacement, quote: { ...quote, actorUserId: 18 } });
		expect(previousQuantity).not.toBeInTheDocument();
		expectFreshDraft();
		await type('Quantity', '5');
		await rerender({
			access: { ...replacement, activeCompanyId: 'south' },
			quote: {
				...quote, actorUserId: 18, companyId: 'south',
				priceLists: quote.priceLists.map(list => ({ ...list, companyId: 'south' }))
			}
		});
		expectFreshDraft();
	});

	it('keeps the first available list and product when prices arrive late and then reorder', async () => {
		const { rerender } = render(QuotationCalculator, { ...props, quote: { ...quote, priceLists: [] } });
		expect(status()).toHaveTextContent('No valid price list');
		const other = { ...retail, products: [standard.products[1]] };
		await rerender({ quote: { ...quote, priceLists: [standard, other] } });
		expect(screen.getByLabelText('Product')).toHaveValue('A');
		await rerender({ quote: { ...quote, priceLists: [other, standard] } });
		expect(screen.getByLabelText('Product')).toHaveValue('A');
		expectFreshDraft();
	});

	it('preserves the selected price list and draft when lists temporarily become empty', async () => {
		const { rerender } = render(QuotationCalculator, { ...props });
		await selectList('retail');
		await type('Quantity', '10');
		await rerender({ quote: { ...quote, priceLists: [] } });
		expect(status()).toHaveTextContent('No valid price list');

		await rerender({ quote });
		expect(screen.getByLabelText('Price list')).toHaveValue('retail');
		expect(screen.getByLabelText('Quantity')).toHaveValue('10');
		expect(status()).toHaveTextContent('CNY 1,130.00');
	});

	it('keeps the draft and in-flight approval when price lists change order within a scope', async () => {
		let finish!: () => void;
		const pending = new Promise<void>(resolve => { finish = resolve; });
		const onRequestApproval = vi.fn(() => pending);
		const { rerender } = render(QuotationCalculator, { ...props, onRequestApproval });
		await type('Quantity', '10');
		await type('Discount (%)', '25');
		await fireEvent.click(button('Request approval'));
		expect(status()).toHaveTextContent('Opening Approvals');

		const reordered = { ...quote, priceLists: [retail, standard] };
		await rerender({ quote: reordered });
		expect(screen.getByLabelText('Price list')).toHaveValue('standard');
		expect(screen.getByLabelText('Quantity')).toHaveValue('10');
		expect(screen.getByLabelText('Discount (%)')).toHaveValue('25');
		expect(status()).toHaveTextContent('CNY 762.75');
		expect(status()).toHaveTextContent('Opening Approvals');
		expect(button('Request approval')).toBeDisabled();
		finish();
		await pending;
		await tick();
		expect(status()).toHaveTextContent('Please check the request in Approvals');
		expect(button('Request approval')).toBeDisabled();
		expect(onRequestApproval).toHaveBeenCalledTimes(1);

		await rerender({ quote: { ...reordered, revision: quote.revision + 1 } });
		expect(screen.getByLabelText('Price list')).toHaveValue('retail');
		expect(screen.getByLabelText('Quantity')).toHaveValue('1');
		expect(screen.getByLabelText('Discount (%)')).toHaveValue('0');
		expect(status()).toHaveTextContent('No discount approval');
	});

	it('pins the fallback list when the selection disappears and the remaining lists reorder during approval', async () => {
		let finish!: () => void;
		const pending = new Promise<void>(resolve => { finish = resolve; });
		const promo = { ...retail, id: 'promo', name: 'Promo' };
		const { rerender } = render(QuotationCalculator, {
			...props, quote: { ...quote, priceLists: [standard, retail, promo] }, onRequestApproval: () => pending
		});
		await selectList('promo');
		await type('Quantity', '10');
		await type('Discount (%)', '25');
		await rerender({ quote });
		expect(screen.getByLabelText('Price list')).toHaveValue('standard');
		expect(status()).toHaveTextContent('CNY 762.75');
		await fireEvent.click(button('Request approval'));

		await rerender({ quote: { ...quote, priceLists: [retail, standard] } });
		expect(screen.getByLabelText('Price list')).toHaveValue('standard');
		expect(status()).toHaveTextContent('CNY 762.75');
		expect(status()).toHaveTextContent('Opening Approvals');
		expect(button('Request approval')).toBeDisabled();
		finish();
		await pending;
		await tick();
		expect(status()).toHaveTextContent('Please check the request in Approvals');
	});

	it('ignores a late handoff even after re-entering the same terms following revocation', async () => {
		let finish!: () => void;
		const pending = new Promise<void>(resolve => { finish = resolve; });
		const { rerender } = render(QuotationCalculator, { ...props, onRequestApproval: () => pending });
		await type('Discount (%)', '25');
		await fireEvent.click(button('Request approval'));
		expect(status()).toHaveTextContent('Opening Approvals');
		await rerender({ access: { ...access, revoked: true } });
		expectUnavailable();
		await rerender({ access });
		expectFreshDraft();
		await type('Discount (%)', '25');
		finish();
		await pending;
		await tick();
		expect(button('Request approval')).toBeEnabled();
		expect(status()).toHaveTextContent('Please request a discount review');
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

	it('rejects a malformed revision before serializing the draft scope', async () => {
		const { rerender } = render(QuotationCalculator, { ...props, onRequestApproval: vi.fn() });
		await type('Discount (%)', '25');
		expect(button('Request approval')).toBeEnabled();
		await rerender({ quote: { ...quote, revision: 2n as unknown as number } });
		expect(status()).toHaveTextContent('Please check the quotation');
		expect(screen.queryByRole('button')).toBeNull();
		expect(screen.queryByRole('combobox')).toBeNull();
		expect(screen.queryByText(/CNY/)).toBeNull();
		await rerender({ quote });
		expectFreshDraft();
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
		const approval = {
			id: 42, termsKey: request.termsKey, status: 'pending', requesterUserId: access.actorUserId,
			approverKind: 'user', approverRef: 21
		} as const;
		await rerender({ approval });
		expect(status()).toHaveTextContent('pending in Approvals');
		expect(screen.queryByRole('button', { name: 'Request approval' })).toBeNull();
		const applied = { ...approval, status: 'applied', decidedByUserId: 21 } as const;
		for (const change of [
			{ requesterUserId: undefined }, { requesterUserId: 18 }, { decidedByUserId: undefined },
			{ decidedByUserId: 22 }, { approverRef: access.actorUserId, decidedByUserId: access.actorUserId },
			{ approverKind: 'role_group' as const, decidedByUserId: access.actorUserId }
		]) {
			await rerender({ approval: { ...applied, ...change } });
			expect(status()).toHaveTextContent('Please request a discount review');
			expect(button('Request approval')).toBeEnabled();
		}
		await rerender({ approval: applied });
		expect(status()).toHaveTextContent('Approvals has applied the discount');
		await rerender({
			access: { ...access, actorUserId: 18 }, quote: { ...quote, actorUserId: 18 },
			approval: { ...applied, requesterUserId: 18 }
		});
		await type('Discount (%)', '10.01');
		expect(status()).toHaveTextContent('Please request a discount review');
		await rerender({ access, quote, approval: applied });
		await type('Discount (%)', '10.01');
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

	it('keeps duplicate protection per request when edits return to earlier terms', async () => {
		let finish!: () => void;
		const pending = new Promise<void>(resolve => { finish = resolve; });
		const onRequestApproval = vi.fn<() => Promise<void>>()
			.mockReturnValueOnce(pending).mockResolvedValue(undefined);
		render(QuotationCalculator, { ...props, onRequestApproval });
		await type('Discount (%)', '25');
		await fireEvent.click(button('Request approval'));
		await type('Quantity', '2');
		await fireEvent.click(button('Request approval'));
		expect(status()).toHaveTextContent('Please check the request in Approvals');

		await type('Quantity', '1');
		expect(status()).toHaveTextContent('Opening Approvals');
		expect(button('Request approval')).toBeDisabled();
		await fireEvent.click(button('Request approval'));
		expect(onRequestApproval).toHaveBeenCalledTimes(2);
		finish();
		await pending;
		await tick();
		expect(status()).toHaveTextContent('Please check the request in Approvals');

		await type('Quantity', '');
		await type('Quantity', '2');
		expect(status()).toHaveTextContent('Please check the request in Approvals');
		expect(button('Request approval')).toBeDisabled();
	});

	it('allows retry after native cancellation while different terms were visible', async () => {
		const onRequestApproval = vi.fn<(request: DiscountRequest) => void>();
		const { rerender } = render(QuotationCalculator, { ...props, onRequestApproval });
		await type('Discount (%)', '25');
		await fireEvent.click(button('Request approval'));
		const [request] = onRequestApproval.mock.calls[0];
		await type('Quantity', '2');
		await fireEvent.click(button('Request approval'));
		const approval = {
			id: 42, termsKey: request.termsKey, status: 'pending', requesterUserId: access.actorUserId,
			approverKind: 'user', approverRef: 21
		} as const;
		await rerender({ approval });
		await rerender({ approval: { ...approval, status: 'cancelled' } });
		expect(button('Request approval')).toBeDisabled();
		await type('Quantity', '1');
		expect(button('Request approval')).toBeEnabled();
		await fireEvent.click(button('Request approval'));
		expect(onRequestApproval).toHaveBeenCalledTimes(3);
		expect(onRequestApproval.mock.calls[2][0].termsKey).toBe(request.termsKey);
	});

	it('ignores a revoked attempt settling during a new attempt for the same terms and allows retry', async () => {
		let finish!: () => void;
		let fail!: () => void;
		const first = new Promise<void>(resolve => { finish = resolve; });
		const second = new Promise<void>((_, reject) => { fail = () => reject(new Error('failed')); });
		const onRequestApproval = vi.fn<() => Promise<void>>()
			.mockReturnValueOnce(first).mockReturnValueOnce(second).mockResolvedValue(undefined);
		const { rerender } = render(QuotationCalculator, { ...props, onRequestApproval });
		await type('Discount (%)', '25');
		await fireEvent.click(button('Request approval'));
		await rerender({ access: { ...access, revoked: true } });
		expectUnavailable();
		await rerender({ access });
		await type('Discount (%)', '25');
		await fireEvent.click(button('Request approval'));
		expect(onRequestApproval).toHaveBeenCalledTimes(2);

		finish();
		await first;
		await tick();
		expect(status()).toHaveTextContent('Opening Approvals');
		expect(button('Request approval')).toBeDisabled();
		fail();
		await waitFor(() => expect(status()).toHaveTextContent('could not be confirmed'));
		expect(button('Request approval')).toBeEnabled();
		await fireEvent.click(button('Request approval'));
		expect(onRequestApproval).toHaveBeenCalledTimes(3);
		expect(status()).toHaveTextContent('Please check the request in Approvals');
	});

	it('switches EN, ZH and DE in place with a UTC day, exact amounts and formal guidance', async () => {
		render(QuotationCalculator, props);
		const region = screen.getByRole('region', { name: 'Sales quotation' });
		const live = status();
		const quantity = screen.getByLabelText('Quantity');
		expect(region.tagName).toBe('SECTION');
		expect(region).toHaveAttribute('aria-label', 'Sales quotation');
		expect(region.firstElementChild).toHaveClass('card');
		expect(region.firstElementChild).toContainElement(quantity);
		expect(region).toHaveAttribute('lang', 'en');
		expect(screen.getByText('Dec 31, 2026')).toHaveAttribute('datetime', '2026-12-31');
		await type('Quantity', '2');
		await type('Discount (%)', '15');
		expect(live).toHaveTextContent('CNY 192.10');
		setLocale('zh');
		await tick();
		expect(region).toHaveAttribute('lang', 'zh');
		expect(region).toHaveAttribute('aria-label', '销售报价');
		expect(screen.getByText('2026年12月31日')).toBeInTheDocument();
		expect(screen.getByLabelText('数量')).toBe(quantity);
		expect(live).toHaveTextContent('请您');
		setLocale('de');
		await tick();
		expect(region).toHaveAttribute('lang', 'de');
		expect(region).toHaveAttribute('aria-label', 'Verkaufsangebot');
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
