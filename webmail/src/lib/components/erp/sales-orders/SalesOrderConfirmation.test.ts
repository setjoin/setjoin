import { cleanup, fireEvent, render, screen } from '@testing-library/svelte/svelte5';
import { mount, tick, unmount } from 'svelte';
import { SvelteSet } from 'svelte/reactivity';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { localeCode, setLocale } from '$lib/i18n';
import { access, discounted, draft, fulfillment, order } from './fixtures';
import type { ConfirmationRequest } from './salesOrder';
import SalesOrderConfirmation from './SalesOrderConfirmation.svelte';

const network = vi.fn();

beforeEach(() => {
	setLocale('en');
	vi.stubGlobal('fetch', network);
});

afterEach(() => {
	try {
		cleanup();
		expect(network).not.toHaveBeenCalled();
	} finally {
		network.mockClear();
		vi.unstubAllGlobals();
		setLocale('en');
	}
});

describe('SalesOrderConfirmation', () => {
	it('renders nothing by default and removes order data when disabled again', async () => {
		const { container, rerender } = render(SalesOrderConfirmation, { access, order, fulfillment });
		expect(container.childElementCount).toBe(0);
		expect(container.textContent).toBe('');
		await rerender({ enabled: true });
		expect(screen.getByText(order.orderId)).toBeInTheDocument();
		await rerender({ enabled: false });
		expect(container.childElementCount).toBe(0);
		expect(container.textContent).toBe('');
	});

	it('previews linked records and amounts locally without claiming a saved order', async () => {
		render(SalesOrderConfirmation, draft);
		const status = screen.getByRole('status');
		expect(status).toHaveAttribute('aria-live', 'polite');
		expect(status).toHaveTextContent('All lines cover their cost');
		for (const value of ['SO-42', 'DL-12', 'INV-5', 'USD 46.00', 'USD 34.00', 'USD 12.00']) {
			expect(screen.getByText(value)).toBeInTheDocument();
		}
		await fireEvent.click(screen.getByRole('button', { name: 'Check order' }));
		expect(status).toHaveTextContent('Confirmation checks passed. No changes were saved.');
	});

	it('preserves the sign of a subunit loss and the last cent of a large total', async () => {
		const { rerender } = render(SalesOrderConfirmation, {
			...draft, order: { ...order, lines: [discounted.lines[1]] }
		});
		expect(screen.getByText('-USD 0.02')).toBeInTheDocument();
		const line = { ...order.lines[0], quantity: 1, unitPriceMinor: Number.MAX_SAFE_INTEGER };
		await rerender({ order: { ...order, lines: [line] } });
		expect(screen.getByText('USD 90,071,992,547,409.91')).toBeInTheDocument();
		expect(screen.getByRole('button')).toBeEnabled();
	});

	it('displays exact sales, cost and margin even beyond the safe range in whole dollars', async () => {
		const line = {
			...order.lines[0], quantity: 1001,
			unitPriceMinor: Number.MAX_SAFE_INTEGER, unitCostMinor: 4_503_599_627_370_492
		};
		const onConfirm = vi.fn();
		render(SalesOrderConfirmation, { ...draft, order: { ...order, lines: [line, order.lines[1]] }, onConfirm });
		expect(screen.getByText('USD 90,162,064,539,957,329.91')).toBeInTheDocument();
		expect(screen.getByText('USD 45,081,032,269,978,634.92')).toBeInTheDocument();
		expect(screen.getByText('USD 45,081,032,269,978,694.99')).toBeInTheDocument();
		await fireEvent.click(screen.getByRole('button'));
		expect(onConfirm).toHaveBeenCalledExactlyOnceWith({
			orderId: 'SO-42', deliveryId: 'DL-12', invoiceId: 'INV-5'
		});
	});

	it('blocks a loss, honors an explicit grant and removes it immediately on revocation', async () => {
		const onConfirm = vi.fn();
		const { rerender } = render(SalesOrderConfirmation, { ...draft, order: discounted, onConfirm });
		const status = screen.getByRole('status');
		const button = screen.getByRole('button', { name: 'Request confirmation' });
		expect(status).toHaveTextContent('Confirmation blocked');
		expect(screen.getByText('L-2')).toBeInTheDocument();
		expect(button).toBeDisabled();
		await fireEvent.click(button);
		expect(onConfirm).not.toHaveBeenCalled();

		await rerender({ access: { ...access, canConfirmBelowCost: true } });
		expect(status).toHaveTextContent('authorized to confirm below cost');
		expect(button).toBeEnabled();
		await fireEvent.click(button);
		expect(onConfirm).toHaveBeenCalledExactlyOnceWith({
			orderId: 'SO-42', deliveryId: 'DL-12', invoiceId: 'INV-5'
		});
		expect(status).toHaveTextContent('Confirmation requested.');
		expect(button).toBeDisabled();

		await rerender({ access });
		expect(status).toHaveTextContent('Confirmation blocked');
		await fireEvent.click(button);
		expect(onConfirm).toHaveBeenCalledTimes(1);
	});

	it('keeps mismatched fulfillment and revoked company data opaque', async () => {
		const { container, rerender } = render(SalesOrderConfirmation, draft);
		const status = screen.getByRole('status');
		await rerender({ fulfillment: { ...fulfillment, orderId: 'SO-99' } });
		expect(status).toHaveTextContent('check the delivery link');
		expect(container).not.toHaveTextContent(/SO-99|DL-12|INV-5/);
		expect(screen.queryByRole('button')).toBeNull();
		await rerender({ fulfillment, access: { ...access, companyId: 'other' } });
		expect(status).toHaveTextContent('unavailable');
		expect(container).not.toHaveTextContent(/SO-42|DL-12|INV-5|USD/);
		expect(screen.queryByRole('button')).toBeNull();
	});

	it('updates the live message, date, currency and controls in place across locales', async () => {
		render(SalesOrderConfirmation, { ...draft, order: discounted });
		const region = screen.getByRole('region', { name: 'Sales order confirmation' });
		const status = screen.getByRole('status');
		for (const [language, message, button] of [
			['en', 'Confirmation blocked', 'Check order'],
			['zh', '请您将各行售价提高', '检查订单'],
			['de', 'Bitte erhöhen Sie die Preise', 'Auftrag prüfen']
		] as const) {
			setLocale(language);
			await tick();
			expect(region).toHaveAttribute('lang', language);
			expect(screen.getByRole('status')).toBe(status);
			expect(status).toHaveTextContent(message);
			expect(screen.getByRole('button', { name: button })).toBeDisabled();
			const date = new Intl.DateTimeFormat(localeCode(), { timeZone: 'UTC', dateStyle: 'medium' });
			expect(screen.getByText(date.format(Date.UTC(2028, 1, 29)))).toHaveAttribute('datetime', '2028-02-29');
			expect(region).toHaveTextContent(language === 'de' ? '11,98' : '11.98');
		}
	});

	it('resets a local check on a company switch or a line edit with unchanged totals', async () => {
		const { rerender } = render(SalesOrderConfirmation, draft);
		const button = screen.getByRole('button');
		await fireEvent.click(button);
		expect(button).toBeDisabled();
		const companyId = 'company-b';
		await rerender({
			access: { ...access, companyId },
			order: { ...order, companyId },
			fulfillment: { ...fulfillment, companyId }
		});
		expect(button).toBeEnabled();
		await fireEvent.click(button);
		expect(button).toBeDisabled();
		const lines = order.lines.map(line => ({ ...line, lineId: line.lineId + '-new' }));
		await rerender({ order: { ...order, companyId, lines } });
		expect(button).toBeEnabled();
		expect(screen.getByRole('status')).toHaveTextContent('All lines cover their cost');
	});

	it.each(['before submission', 'while pending'])('rechecks a grant revoked in place %s', async timing => {
		const grant = { ...access };
		const pending = Promise.withResolvers<void>();
		const onConfirm = vi.fn(() => pending.promise);
		const component = mount(SalesOrderConfirmation, {
			target: document.body, props: { ...draft, access: grant, onConfirm }
		});
		try {
			await tick();
			const button = screen.getByRole('button');
			if (timing === 'while pending') {
				await fireEvent.click(button);
				expect(screen.getByRole('status')).toHaveTextContent('Requesting confirmation');
			}
			grant.revoked = true;
			if (timing === 'before submission') await fireEvent.click(button);
			pending.resolve();
			await pending.promise;
			await tick();
			expect(onConfirm).toHaveBeenCalledTimes(timing === 'while pending' ? 1 : 0);
			expect(screen.getByRole('status')).toHaveTextContent('unavailable');
			expect(screen.queryByText(order.orderId)).toBeNull();
			expect(screen.queryByRole('button')).toBeNull();
		} finally {
			await unmount(component);
		}
	});

	it('requires another click after an in-place price edit changes the review', async () => {
		const line = { ...order.lines[0] };
		const onConfirm = vi.fn();
		const component = mount(SalesOrderConfirmation, {
			target: document.body, props: { ...draft, order: { ...order, lines: [line] }, onConfirm }
		});
		try {
			await tick();
			expect(screen.getByText('USD 36.00')).toBeInTheDocument();
			line.unitPriceMinor = 1300;
			await fireEvent.click(screen.getByRole('button'));
			expect(onConfirm).not.toHaveBeenCalled();
			expect(screen.getByText('USD 39.00')).toBeInTheDocument();
			await fireEvent.click(screen.getByRole('button'));
			expect(onConfirm).toHaveBeenCalledExactlyOnceWith({
				orderId: 'SO-42', deliveryId: 'DL-12', invoiceId: 'INV-5'
			});
		} finally {
			await unmount(component);
		}
	});

	it('shows an in-place price drop before a new below-cost grant permits submission', async () => {
		const line = { ...order.lines[0] };
		const grants = new SvelteSet<string>();
		const grant = { ...access, get canConfirmBelowCost() { return grants.has('override'); } };
		const onConfirm = vi.fn();
		const component = mount(SalesOrderConfirmation, {
			target: document.body,
			props: { ...draft, access: grant, order: { ...order, lines: [line] }, onConfirm }
		});
		try {
			await tick();
			expect(screen.getByText('USD 36.00')).toBeInTheDocument();
			line.unitPriceMinor = 799;
			grants.add('override');
			await tick();
			expect(screen.getByRole('status')).toHaveTextContent('authorized to confirm below cost');
			expect(screen.getByText('L-1')).toBeInTheDocument();
			expect(screen.getByText('-USD 0.03')).toBeInTheDocument();
			expect(onConfirm).not.toHaveBeenCalled();
			await fireEvent.click(screen.getByRole('button'));
			expect(onConfirm).toHaveBeenCalledTimes(1);
		} finally {
			await unmount(component);
		}
	});

	it('ignores clicks before the new action or delivery is rendered', async () => {
		const changes = new SvelteSet<string>();
		const onConfirm = vi.fn();
		const next = { ...fulfillment, deliveryId: 'DL-99' };
		const component = mount(SalesOrderConfirmation, {
			target: document.body,
			props: {
				...draft,
				get onConfirm() { return changes.has('submit') ? onConfirm : undefined; },
				get fulfillment() { return changes.has('delivery') ? next : fulfillment; }
			}
		});
		try {
			await tick();
			const check = screen.getByRole('button', { name: 'Check order' });
			changes.add('submit');
			check.click();
			expect(onConfirm).not.toHaveBeenCalled();
			await tick();

			const submit = screen.getByRole('button', { name: 'Request confirmation' });
			expect(screen.getByText(fulfillment.deliveryId)).toBeInTheDocument();
			changes.add('delivery');
			submit.click();
			expect(onConfirm).not.toHaveBeenCalled();
			await tick();

			expect(screen.getByText(next.deliveryId)).toBeInTheDocument();
			await fireEvent.click(screen.getByRole('button', { name: 'Request confirmation' }));
			expect(onConfirm).toHaveBeenCalledExactlyOnceWith({
				orderId: 'SO-42', deliveryId: 'DL-99', invoiceId: 'INV-5'
			});
		} finally {
			await unmount(component);
		}
	});

	it('relabels a local check before a callback added to plain props can run', async () => {
		const onConfirm = vi.fn();
		let attached = false;
		const component = mount(SalesOrderConfirmation, {
			target: document.body,
			props: { ...draft, get onConfirm() { return attached ? onConfirm : undefined; } }
		});
		try {
			await tick();
			const check = screen.getByRole('button', { name: 'Check order' });
			attached = true;
			await fireEvent.click(check);
			expect(onConfirm).not.toHaveBeenCalled();
			await fireEvent.click(screen.getByRole('button', { name: 'Request confirmation' }));
			expect(onConfirm).toHaveBeenCalledExactlyOnceWith({
				orderId: 'SO-42', deliveryId: 'DL-12', invoiceId: 'INV-5'
			});
		} finally {
			await unmount(component);
		}
	});

	it('allows submission after a local check but keeps the request locked across callback changes', async () => {
		const pending = Promise.withResolvers<void>();
		const onConfirm = vi.fn(() => pending.promise);
		const { rerender } = render(SalesOrderConfirmation, draft);
		await fireEvent.click(screen.getByRole('button', { name: 'Check order' }));
		await rerender({ onConfirm });
		await fireEvent.click(screen.getByRole('button', { name: 'Request confirmation' }));
		expect(onConfirm).toHaveBeenCalledTimes(1);

		await rerender({ onConfirm: undefined });
		await rerender({ onConfirm });
		expect(screen.getByRole('status')).toHaveTextContent('Requesting confirmation');
		expect(screen.getByRole('button')).toBeDisabled();
		await fireEvent.click(screen.getByRole('button'));
		expect(onConfirm).toHaveBeenCalledTimes(1);

		pending.resolve();
		await pending.promise;
		await tick();
		await rerender({ onConfirm: undefined });
		await rerender({ onConfirm });
		expect(screen.getByRole('status')).toHaveTextContent('Confirmation requested.');
		expect(screen.getByRole('button')).toBeDisabled();
	});

	it('keeps a single pending and completed request across equivalent refreshes and line reordering', async () => {
		const pending = Promise.withResolvers<void>();
		const onConfirm = vi.fn(() => pending.promise);
		const { rerender } = render(SalesOrderConfirmation, { ...draft, onConfirm });
		await fireEvent.click(screen.getByRole('button'));
		const reversed = order.lines.slice().reverse();
		for (const snapshot of [
			{ access: { ...access, canConfirmBelowCost: false } },
			{ order: { ...order, lines: order.lines.map(line => ({ ...line })) } },
			{ order: { ...order, lines: reversed } },
			{ fulfillment: { ...fulfillment } }
		]) {
			await rerender(snapshot);
			expect(screen.getByRole('status')).toHaveTextContent('Requesting confirmation');
			expect(screen.getByRole('button')).toBeDisabled();
			await fireEvent.click(screen.getByRole('button'));
			expect(onConfirm).toHaveBeenCalledTimes(1);
		}
		expect(reversed.map(line => line.lineId)).toEqual(['L-2', 'L-1']);
		pending.resolve();
		await pending.promise;
		await tick();
		await rerender({ access: { ...access }, order: { ...order } });
		expect(screen.getByRole('status')).toHaveTextContent('Confirmation requested.');
		expect(screen.getByRole('button')).toBeDisabled();
		await fireEvent.click(screen.getByRole('button'));
		expect(onConfirm).toHaveBeenCalledTimes(1);
	});

	it.each([
		{ ...access, identityKey: 'user:b' },
		{ ...access, sessionGeneration: 2 },
		{ ...access, canConfirmBelowCost: true }
	])('resets on a same-company identity, session or capability change (%#)', async nextAccess => {
		const first = Promise.withResolvers<void>();
		const second = Promise.withResolvers<void>();
		const onConfirm = vi.fn<() => Promise<void>>()
			.mockReturnValueOnce(first.promise).mockReturnValueOnce(second.promise);
		const { rerender } = render(SalesOrderConfirmation, { ...draft, onConfirm });
		const status = screen.getByRole('status');
		const button = screen.getByRole('button');
		await fireEvent.click(button);
		await rerender({ access: nextAccess });
		expect(status).toHaveTextContent('All lines cover their cost');
		expect(button).toBeEnabled();
		await fireEvent.click(button);
		expect(onConfirm).toHaveBeenCalledTimes(2);
		first.resolve();
		await first.promise;
		await tick();
		expect(status).toHaveTextContent('Requesting confirmation');
		expect(button).toBeDisabled();
		second.resolve();
		await second.promise;
		await tick();
		expect(status).toHaveTextContent('Confirmation requested.');
		await rerender({ access });
		expect(status).toHaveTextContent('All lines cover their cost');
		expect(button).toBeEnabled();
	});

	it.each([
		{ access: { ...access, revoked: true } },
		{ access: { ...access, canConfirm: false } },
		{ access: { ...access, identityKey: '' } },
		{ order: { ...order, revoked: true } },
		{ fulfillment: { ...fulfillment, revoked: true } }
	])('hides revoked data and ignores a stale failure after access returns (%#)', async change => {
		const pending = Promise.withResolvers<void>();
		const onConfirm = vi.fn(() => pending.promise);
		const { container, rerender } = render(SalesOrderConfirmation, { ...draft, onConfirm });
		await fireEvent.click(screen.getByRole('button'));
		await rerender(change);
		expect(screen.getByRole('status')).toHaveTextContent('unavailable');
		expect(container.querySelector('dl')).toBeNull();
		expect(screen.queryByRole('button')).toBeNull();
		await rerender(draft);
		pending.reject(new Error());
		await tick();
		expect(screen.getByRole('status')).toHaveTextContent('All lines cover their cost');
		expect(screen.getByRole('button')).toBeEnabled();
	});

	it('prevents duplicate submissions and ignores late completion after a price change', async () => {
		const pending = Promise.withResolvers<void>();
		const onConfirm = vi.fn(() => pending.promise);
		const { rerender } = render(SalesOrderConfirmation, { ...draft, onConfirm });
		const status = screen.getByRole('status');
		const button = screen.getByRole('button');
		await fireEvent.click(button);
		expect(status).toHaveTextContent('Requesting confirmation');
		expect(button).toBeDisabled();
		await fireEvent.click(button);
		expect(onConfirm).toHaveBeenCalledTimes(1);
		setLocale('de');
		await tick();
		expect(status).toHaveTextContent('Bestätigung wird angefordert');
		expect(button).toBeDisabled();
		setLocale('en');
		await rerender({ order: discounted });
		pending.resolve();
		await pending.promise;
		await tick();
		expect(status).toHaveTextContent('Confirmation blocked');
		expect(button).toBeDisabled();
	});

	it('retries with only the reviewed references after a failed callback mutates its argument', async () => {
		const onConfirm = vi.fn<(request: ConfirmationRequest) => void>()
			.mockImplementationOnce(request => {
				Object.assign(request, { deliveryId: 'DL-99', companyId: 'company-b' });
				throw new Error();
			});
		render(SalesOrderConfirmation, { ...draft, onConfirm });
		const button = screen.getByRole('button');
		await fireEvent.click(button);
		expect(screen.getByRole('status')).toHaveTextContent('The request failed');
		await fireEvent.click(button);
		expect(onConfirm).toHaveBeenCalledTimes(2);
		expect(onConfirm.mock.calls[1][0]).toStrictEqual({
			orderId: 'SO-42', deliveryId: 'DL-12', invoiceId: 'INV-5'
		});
	});

	it('allows a retry after a failed handoff without showing private error details', async () => {
		const onConfirm = vi.fn<() => Promise<void>>()
			.mockRejectedValueOnce(new Error('private error'))
			.mockResolvedValueOnce(undefined);
		render(SalesOrderConfirmation, { ...draft, onConfirm });
		const status = screen.getByRole('status');
		const button = screen.getByRole('button');
		await fireEvent.click(button);
		expect(status).toHaveTextContent('The request failed');
		expect(status).not.toHaveTextContent('private error');
		expect(button).toBeEnabled();
		await fireEvent.click(button);
		expect(status).toHaveTextContent('Confirmation requested.');
		expect(onConfirm).toHaveBeenCalledTimes(2);
	});
});
