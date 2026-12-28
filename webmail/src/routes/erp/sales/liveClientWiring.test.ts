import { cleanup, fireEvent, render, screen, within } from '@testing-library/svelte/svelte5';
import { tick } from 'svelte';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { TradeError, type createV032TradeClient, type SalesOrderConfirmRequest } from '$lib/api/erp/v032Trade';
import { draft } from '$lib/components/erp/sales-orders/fixtures';
import { setLocale } from '$lib/i18n';
import Page from './+page.svelte';

type TradeClient = ReturnType<typeof createV032TradeClient>;
const network = vi.fn();

function liveSales(companyId = '21', orderId = '9007199254740993') {
	const scope = { tenantId: '11', companyId };
	return {
		enabled: true,
		activeCompanyId: companyId,
		liveClient: { salesOrderConfirm: vi.fn<TradeClient['salesOrderConfirm']>() },
		salesOrder: {
			access: { ...draft.access, ...scope },
			order: { ...draft.order, ...scope, orderId },
			fulfillment: { ...draft.fulfillment, ...scope, orderId }
		}
	};
}

function confirmation() {
	return within(screen.getByRole('region', { name: 'Sales order confirmation' }));
}

function submit() {
	return fireEvent.click(confirmation().getByRole('button', { name: 'Request confirmation' }));
}

function expectEmpty(container: HTMLElement) {
	expect(container.childElementCount).toBe(0);
	expect(container.textContent).toBe('');
}

beforeEach(() => {
	setLocale('en');
	vi.stubGlobal('fetch', network.mockClear());
});

afterEach(() => {
	cleanup();
	vi.unstubAllGlobals();
	expect(network).not.toHaveBeenCalled();
});

describe('Sales live confirmation', () => {
	it('stays empty and makes no calls without a literal opt-in', async () => {
		const data = liveSales();
		const { container, rerender } = render(Page, { props: {} });
		expectEmpty(container);
		for (const enabled of [undefined, false, 1, 'true']) {
			await rerender({ data: { ...data, enabled } });
			expectEmpty(container);
		}
		expect(data.liveClient.salesOrderConfirm).not.toHaveBeenCalled();
	});

	it('sends only the trade fields on submit, guards duplicates and reuses the key on retry', async () => {
		const data = liveSales();
		const send = data.liveClient.salesOrderConfirm;
		const pending = Promise.withResolvers<void>();
		send.mockReturnValueOnce(pending.promise).mockResolvedValueOnce(undefined);
		const { container, rerender } = render(Page, { props: { data } });
		expect(send).not.toHaveBeenCalled();
		await submit();
		const request: SalesOrderConfirmRequest = { tenantId: '11', companyId: '21', orderId: '9007199254740993' };
		const [sent, options] = send.mock.calls[0];
		expect(sent).toStrictEqual(request);
		expect(options.enabled).toBe(true);
		expect(options.stillCurrent()).toBe(true);
		expect(options.signal?.aborted).toBe(false);
		expect(options.idempotencyKey).toMatch(/^[!-~]{1,128}$/);
		await rerender({ data: { ...data, salesOrder: { ...data.salesOrder } } });
		expect(confirmation().getByRole('status')).toHaveTextContent('Requesting confirmation');
		expect(confirmation().getByRole('button')).toBeDisabled();
		await submit();
		expect(send).toHaveBeenCalledTimes(1);

		pending.reject(new Error('internal detail'));
		expect(await confirmation().findByText(/The request failed/)).toBeVisible();
		expect(container).not.toHaveTextContent('internal detail');
		await submit();
		expect(send).toHaveBeenCalledTimes(2);
		expect(send.mock.calls[1][1].idempotencyKey).toBe(options.idempotencyKey);
		expect(await confirmation().findByText('Confirmation requested.')).toBeVisible();
		expect(confirmation().getByRole('button')).toBeDisabled();
	});

	it('cancels a pending command when disabled and starts clean on re-enable', async () => {
		const data = liveSales();
		const pending = Promise.withResolvers<void>();
		const send = data.liveClient.salesOrderConfirm.mockReturnValueOnce(pending.promise);
		const { container, rerender } = render(Page, { props: { data } });
		await submit();
		const [, options] = send.mock.calls[0];
		await rerender({ data: { ...data, enabled: false } });
		expectEmpty(container);
		expect(options.signal?.aborted).toBe(true);
		await rerender({ data });
		pending.resolve();
		await pending.promise;
		await tick();
		expect(options.stillCurrent()).toBe(false);
		expect(confirmation().getByRole('status')).toHaveTextContent('All lines cover their cost');
		expect(send).toHaveBeenCalledTimes(1);
	});

	it('withdraws the old company immediately and ignores a late success during another submission', async () => {
		const data = liveSales();
		const next = liveSales('22', '42');
		const first = Promise.withResolvers<void>();
		const second = Promise.withResolvers<void>();
		const send = data.liveClient.salesOrderConfirm;
		send.mockReturnValueOnce(first.promise).mockReturnValueOnce(second.promise);
		const { container, rerender } = render(Page, { props: { data } });
		await submit();
		const [, options] = send.mock.calls[0];
		await rerender({ data: { ...data, activeCompanyId: next.activeCompanyId } });
		expect(options.signal?.aborted).toBe(true);
		expect(options.stillCurrent()).toBe(false);
		expect(container).not.toHaveTextContent(data.salesOrder.order.orderId);
		expect(confirmation().getByRole('status')).toHaveTextContent(/unavailable/);
		await rerender({ data: { ...next, liveClient: data.liveClient } });
		await submit();
		expect(send.mock.calls[1][0]).toStrictEqual({ tenantId: '11', companyId: '22', orderId: '42' });
		expect(send.mock.calls[1][1].idempotencyKey).not.toBe(options.idempotencyKey);
		first.resolve();
		await first.promise;
		await tick();
		expect(confirmation().getByRole('status')).toHaveTextContent('Requesting confirmation');
		second.resolve();
		expect(await confirmation().findByText('Confirmation requested.')).toBeVisible();
	});

	it('discards a late denial even when the same company grant is restored', async () => {
		const data = liveSales();
		const pending = Promise.withResolvers<void>();
		const send = data.liveClient.salesOrderConfirm.mockReturnValueOnce(pending.promise);
		const { container, rerender } = render(Page, { props: { data } });
		await submit();
		const [, options] = send.mock.calls[0];
		const access = { ...data.salesOrder.access, revoked: true };
		await rerender({ data: { ...data, salesOrder: { ...data.salesOrder, access } } });
		expect(confirmation().queryByRole('button')).toBeNull();
		expect(container).not.toHaveTextContent(data.salesOrder.order.orderId);
		expect(options.signal?.aborted).toBe(true);
		await rerender({ data });
		pending.reject(new TradeError({ status: 403 }));
		await pending.promise.catch(() => undefined);
		await tick();
		expect(options.stillCurrent()).toBe(false);
		expect(confirmation().getByRole('status')).toHaveTextContent('All lines cover their cost');
		expect(confirmation().getByRole('button')).toBeEnabled();
	});

	it('hides the order after a current permission denial', async () => {
		const data = liveSales();
		data.liveClient.salesOrderConfirm.mockRejectedValueOnce(new TradeError({ status: 403 }));
		const { container } = render(Page, { props: { data } });
		await submit();
		expect(await confirmation().findByText(/unavailable/)).toBeVisible();
		expect(container).not.toHaveTextContent(data.salesOrder.order.orderId);
		expect(confirmation().queryByRole('button')).toBeNull();
	});

	it('keeps snapshot checks local without a client and respects explicit withdrawal', async () => {
		const data = { enabled: true, snapshot: { salesOrder: draft } };
		const { container, rerender } = render(Page, { props: { data } });
		expect(confirmation().getByText(draft.order.orderId)).toBeVisible();
		await fireEvent.click(confirmation().getByRole('button', { name: 'Check order' }));
		expect(confirmation().getByRole('status')).toHaveTextContent('No changes were saved.');
		await rerender({ data: { enabled: true, snapshot: null, salesOrder: draft } });
		expect(container).not.toHaveTextContent(draft.order.orderId);
		expect(confirmation().queryByRole('button')).toBeNull();
	});
});
