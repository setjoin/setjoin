import { cleanup, fireEvent, render, screen, within } from '@testing-library/svelte/svelte5';
import { afterEach, describe, expect, it, vi } from 'vitest';
import CnExpenseTravel from './CnExpenseTravel.svelte';
import { copy } from './copy';
import type { CardCharge, ClaimPreview, ExpenseSnapshot } from './validator';

const text = copy.en;
const scope = { tenantId: 'tenant-a', companyId: 'company-a', identityId: 'viewer-a' };
const outbound: CardCharge = {
	id: 'outbound', reference: 'Outbound rail', transactionDate: '2028-02-29',
	amountFen: 1234, currency: 'CNY', status: 'posted'
};
const inbound: CardCharge = {
	...outbound, id: 'inbound', reference: 'Return rail', transactionDate: '2028-03-01'
};
const snapshot: ExpenseSnapshot = {
	...scope, kind: 'available', dailyLimitFen: 5000, usedFapiao: [], charges: [outbound, inbound]
};
const invoice = '00123456789012345678';
const secondInvoice = '00123456789012345679';

afterEach(() => {
	cleanup();
});

const button = (name: string) => screen.getByRole('button', { name });
const preview = () => button(text.action);
const receipt = (index: number) => within(screen.getByRole('group', { name: `Receipt ${index}` }));
const payment = (index: number) => receipt(index).getByLabelText(text.payment);
const input = (field: HTMLElement, value: string) => fireEvent.input(field, { target: { value } });
const payWith = (index: number, value: string) => fireEvent.change(payment(index), { target: { value } });

async function openTrip(charges = snapshot.charges) {
	const onPreview = vi.fn<(claim: ClaimPreview) => void>();
	const { rerender } = render(CnExpenseTravel, {
		enabled: true, canPreview: true, scope, snapshot: { ...snapshot, charges }, onPreview
	});
	await input(screen.getByLabelText(text.start), outbound.transactionDate);
	await input(screen.getByLabelText(text.end), inbound.transactionDate);
	await input(screen.getByLabelText(text.rate), '50');
	return { onPreview, rerender };
}

async function fillReceipt(index: number, amount: string, fapiao: string, chargeId?: string) {
	const row = receipt(index);
	await input(row.getByLabelText(text.amount), amount);
	await input(row.getByLabelText(text.fapiao), fapiao);
	if (chargeId) await payWith(index, chargeId);
}

function expectBlocked(reason: RegExp) {
	expect(screen.getByRole('status')).toHaveTextContent(reason);
	expect(preview()).toBeDisabled();
	expect(screen.queryByText(text.total)).toBeNull();
}

describe('CN travel corporate card reconciliation (#1988)', () => {
	it('deducts distinct equal fares on both trip endpoints once and reimburses personal spending', async () => {
		const { onPreview } = await openTrip();
		await fillReceipt(1, '12.34', invoice, outbound.id);
		await fireEvent.click(button(text.add));
		await fillReceipt(2, '12.34', secondInvoice, outbound.id);
		expectBlocked(/Receipt 2.*already linked/);
		expect(payment(2)).toHaveAttribute('aria-invalid', 'true');
		await payWith(2, inbound.id);
		await fireEvent.click(button(text.add));
		await fillReceipt(3, '0,01', '0012345678-12345680');
		expect(preview()).toBeEnabled();
		await fireEvent.click(preview());
		expect(onPreview).toHaveBeenCalledTimes(1);
		expect(onPreview).toHaveBeenCalledWith({
			start: '2028-02-29', end: '2028-03-01', days: 2, dailyFen: 5000n, allowanceFen: 10000n,
			expensesFen: 2469n, cardFen: 2468n, reimbursementFen: 10001n,
			lines: [
				{ fapiao: invoice, amountFen: 1234n, chargeId: 'outbound' },
				{ fapiao: secondInvoice, amountFen: 1234n, chargeId: 'inbound' },
				{ fapiao: '001234567812345680', amountFen: 1n, chargeId: null }
			]
		});
		expect(screen.getByText(text.deduct).nextElementSibling).toHaveTextContent(/^-.*24\.68$/);
		expect(screen.getByRole('status')).toHaveTextContent('100.01');
		expect(preview()).toBeDisabled();
	});

	it('rechecks a reviewed charge when its date or amount changes under the same ID', async () => {
		const { onPreview, rerender } = await openTrip();
		await fillReceipt(1, '12.34', invoice, outbound.id);
		await fireEvent.click(preview());
		expect(screen.getByText(text.total)).toBeVisible();
		for (const transactionDate of ['2028-02-28', '2028-03-02']) {
			await rerender({ snapshot: { ...snapshot, charges: [{ ...outbound, transactionDate }] } });
			expectBlocked(/Receipt 1.*outside the trip/);
			expect(payment(1)).toHaveAttribute('aria-invalid', 'true');
		}
		await rerender({ snapshot: { ...snapshot, charges: [{ ...outbound, amountFen: 1235 }] } });
		expectBlocked(/Receipt 1.*must match/);
		expect(onPreview).toHaveBeenCalledTimes(1);
		await input(receipt(1).getByLabelText(text.amount), '12.35');
		await fireEvent.click(preview());
		expect(onPreview).toHaveBeenCalledTimes(2);
		expect(onPreview).toHaveBeenLastCalledWith(expect.objectContaining({
			expensesFen: 1235n, cardFen: 1235n, reimbursementFen: 10000n
		}));
	});

	it('withdraws an ambiguous or reconciled ID without silently choosing an equal fare', async () => {
		const { onPreview, rerender } = await openTrip();
		await fillReceipt(1, '12.34', invoice, outbound.id);
		await fireEvent.click(preview());
		expect(onPreview).toHaveBeenCalledTimes(1);
		const pending: CardCharge = { ...outbound, status: 'pending', reference: 'Pending rail' };
		const excluded: CardCharge[] = [
			{ ...outbound, status: 'reconciled' },
			{ ...pending, id: 'pending' },
			{ ...outbound, id: 'foreign', currency: 'EUR' },
			{ ...outbound, id: 'fractional', amountFen: 1234.5 },
			{ ...outbound, id: 'zero', amountFen: 0 },
			{ ...outbound, id: 'bad-date', transactionDate: '2028-02-30' },
			{ ...outbound, id: ' ' }
		];
		const conflicting: CardCharge = {
			...outbound, id: outbound.id + ' ', currency: 'USD', status: 'reconciled'
		};
		for (const charges of [
			[outbound, conflicting, inbound], [outbound, pending, inbound], [...excluded, inbound]
		]) {
			await rerender({ snapshot: { ...snapshot, charges } });
			expectBlocked(/Receipt 1.*unmatched corporate card charge/);
			expect(payment(1)).toHaveValue('');
			const options = within(payment(1)).getAllByRole('option');
			expect(options).toHaveLength(2);
			expect(options[0]).toHaveTextContent(text.missing);
			expect(options[1]).toHaveTextContent(inbound.reference);
		}
		await payWith(1, inbound.id);
		await fireEvent.click(preview());
		expect(onPreview).toHaveBeenCalledTimes(2);
		expect(onPreview).toHaveBeenLastCalledWith(expect.objectContaining({
			lines: [{ fapiao: invoice, amountFen: 1234n, chargeId: 'inbound' }],
			cardFen: 1234n, reimbursementFen: 10000n
		}));
	});

	it('rechecks the allowance cap and prior fapiao use without losing the card selection', async () => {
		const { onPreview, rerender } = await openTrip();
		await fillReceipt(1, '12.34', invoice, outbound.id);
		await fireEvent.click(preview());
		expect(onPreview).toHaveBeenCalledTimes(1);

		const updated = { ...snapshot, dailyLimitFen: 4999, usedFapiao: ['001234567890-12345678'] };
		await rerender({ snapshot: updated });
		expectBlocked(/company limit/);
		const rate = screen.getByLabelText(text.rate);
		expect(rate).toHaveAttribute('aria-invalid', 'true');
		await input(rate, '49.99');
		expectBlocked(/Receipt 1.*already in use/);
		const fapiao = receipt(1).getByLabelText(text.fapiao);
		expect(fapiao).toHaveAttribute('aria-invalid', 'true');
		await input(fapiao, secondInvoice);
		expect(payment(1)).toHaveValue(outbound.id);
		await fireEvent.click(preview());
		expect(onPreview).toHaveBeenCalledTimes(2);
		expect(onPreview).toHaveBeenLastCalledWith(expect.objectContaining({
			lines: [{ fapiao: secondInvoice, amountFen: 1234n, chargeId: 'outbound' }],
			allowanceFen: 9998n, cardFen: 1234n, reimbursementFen: 9998n
		}));
	});

	it('allows the exact gross ceiling and blocks one extra fen before deducting the card', async () => {
		const { onPreview } = await openTrip([{ ...outbound, amountFen: 9_007_199_254_740_990 }]);
		await input(screen.getByLabelText(text.end), outbound.transactionDate);
		await input(screen.getByLabelText(text.rate), '0.01');
		await fillReceipt(1, '90071992547409.90', invoice, outbound.id);
		await fireEvent.click(preview());
		expect(onPreview).toHaveBeenCalledWith(expect.objectContaining({
			days: 1, allowanceFen: 1n, expensesFen: 9_007_199_254_740_990n,
			cardFen: 9_007_199_254_740_990n, reimbursementFen: 1n
		}));
		expect(screen.getByRole('status')).toHaveTextContent('0.01');
		await input(screen.getByLabelText(text.rate), '0.02');
		expectBlocked(/total is too large/);
		await fireEvent.click(preview());
		expect(onPreview).toHaveBeenCalledTimes(1);
	});
});
