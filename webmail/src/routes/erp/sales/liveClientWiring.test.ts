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

	it('ignores inherited opt-in and never invokes flag or payload getters while off', async () => {
		const { enabled, ...fields } = liveSales();
		const read = vi.fn(() => { throw new Error('Unexpected getter'); });
		const inherited = { ...fields };
		Object.setPrototypeOf(inherited, { enabled });
		const { container, rerender } = render(Page, { props: { data: inherited } });
		expectEmpty(container);

		const prototype = {};
		for (const key of ['enabled', 'liveClient', 'snapshot', 'activeCompanyId', 'revoked', 'salesOrder']) {
			Object.defineProperty(prototype, key, { get: read });
		}
		const getters = { liveClient: fields.liveClient };
		Object.setPrototypeOf(getters, prototype);
		await rerender({ data: getters });
		expectEmpty(container);
		const disabled = { enabled: false };
		Object.setPrototypeOf(disabled, prototype);
		await rerender({ data: disabled });
		expectEmpty(container);
		await rerender({ data: Object.defineProperty({ ...fields }, 'enabled', { get: read }) });
		expectEmpty(container);
		expect(read).not.toHaveBeenCalled();
		expect(fields.liveClient.salesOrderConfirm).not.toHaveBeenCalled();
	});

	it('isolates inherited clients, snapshots and nested scope even with an own opt-in', async () => {
		const data = liveSales();
		const read = vi.fn(() => { throw new Error('Unexpected getter'); });
		const prototype = { liveClient: data.liveClient };
		for (const key of ['snapshot', 'activeCompanyId', 'revoked']) {
			Object.defineProperty(prototype, key, { get: read });
		}
		const local = { enabled: true, salesOrder: data.salesOrder };
		Object.setPrototypeOf(local, prototype);
		const { container, rerender } = render(Page, { props: { data: local } });
		await fireEvent.click(confirmation().getByRole('button', { name: 'Check order' }));
		expect(confirmation().getByRole('status')).toHaveTextContent('No changes were saved.');

		const withGetter = { enabled: true, snapshot: { salesOrder: data.salesOrder } };
		Object.setPrototypeOf(withGetter, Object.defineProperty({}, 'liveClient', { get: read }));
		await rerender({ data: withGetter });
		expect(confirmation().getByRole('button', { name: 'Check order' })).toBeVisible();

		const pipeline = {};
		Object.setPrototypeOf(pipeline, Object.defineProperty({}, 'scope', { get: read }));
		const salesOrder = { order: data.salesOrder.order, fulfillment: data.salesOrder.fulfillment };
		Object.setPrototypeOf(salesOrder, Object.defineProperty({}, 'access', { get: read }));
		await rerender({ data: { ...data, snapshot: { pipeline, salesOrder } } });
		expect(confirmation().queryByRole('button')).toBeNull();
		expect(container).not.toHaveTextContent(data.salesOrder.order.orderId);
		expect(read).not.toHaveBeenCalled();
		expect(data.liveClient.salesOrderConfirm).not.toHaveBeenCalled();
	});

	it('withholds live confirmation when the grant and order share an out-of-range company ID', () => {
		const data = liveSales('9223372036854775808');
		const { container } = render(Page, { props: { data } });
		expect(confirmation().queryByRole('button')).toBeNull();
		expect(container).not.toHaveTextContent(data.salesOrder.order.orderId);
		expect(data.liveClient.salesOrderConfirm).not.toHaveBeenCalled();
	});

	it('withholds confirmation for a cyclic order panel', () => {
		const data = liveSales();
		Reflect.set(data.salesOrder, 'self', data.salesOrder);
		const { container } = render(Page, { props: { data } });
		expect(confirmation().queryByRole('button')).toBeNull();
		expect(container).not.toHaveTextContent(data.salesOrder.order.orderId);
		expect(data.liveClient.salesOrderConfirm).not.toHaveBeenCalled();
	});

	it.each(['accessor', 'function'])('withholds an order with a symbol-keyed %s without invoking it', kind => {
		const data = liveSales();
		const read = vi.fn(() => { throw new Error('Unexpected order read'); });
		const descriptor = kind === 'accessor' ? { get: read } : { value: read };
		Object.defineProperty(data.salesOrder.order, Symbol('extra'), descriptor);
		const { container } = render(Page, { props: { data } });
		expect(confirmation().queryByRole('button')).toBeNull();
		expect(container).not.toHaveTextContent(data.salesOrder.order.orderId);
		expect(read).not.toHaveBeenCalled();
		expect(data.liveClient.salesOrderConfirm).not.toHaveBeenCalled();
	});

	it.each(['revoked', 'snapshot'])('withdraws a pending inline order when %s becomes an accessor', async key => {
		const data = liveSales();
		const pending = Promise.withResolvers<void>();
		const send = data.liveClient.salesOrderConfirm.mockReturnValueOnce(pending.promise);
		const { container, rerender } = render(Page, { props: { data } });
		await submit();
		const [, options] = send.mock.calls[0];
		const read = vi.fn(() => { throw new Error('Unexpected host read'); });
		await rerender({ data: Object.defineProperty({ ...data }, key, { get: read }) });
		expect(read).not.toHaveBeenCalled();
		expect(options.signal?.aborted).toBe(true);
		expect(options.stillCurrent()).toBe(false);
		expect(container).not.toHaveTextContent(data.salesOrder.order.orderId);
		expect(confirmation().queryByRole('button')).toBeNull();
		pending.resolve();
		await tick();
		expect(container).not.toHaveTextContent('Confirmation requested.');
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

	it('keeps the confirmation lock and retry key when only the client wrapper changes', async () => {
		const data = liveSales();
		const pending = Promise.withResolvers<void>();
		const send = data.liveClient.salesOrderConfirm.mockReturnValueOnce(pending.promise).mockResolvedValueOnce(undefined);
		const { rerender } = render(Page, { props: { data } });
		await submit();
		const [, options] = send.mock.calls[0];
		await rerender({ data: { ...data, liveClient: { ...data.liveClient } } });
		expect(options.signal?.aborted).toBe(false);
		expect(options.stillCurrent()).toBe(true);
		expect(confirmation().getByRole('button')).toBeDisabled();
		await submit();
		expect(send).toHaveBeenCalledOnce();
		pending.reject(new Error('unconfirmed'));
		expect(await confirmation().findByText(/The request failed/)).toBeVisible();
		await rerender({ data });
		await submit();
		expect(send.mock.calls[1][1].idempotencyKey).toBe(options.idempotencyKey);
		expect(await confirmation().findByText('Confirmation requested.')).toBeVisible();

		await rerender({ data: { ...data, liveClient: liveSales().liveClient } });
		expect(options.signal?.aborted).toBe(true);
		expect(confirmation().getByRole('button')).toBeEnabled();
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

	it('withdraws a retained live order and fences late success when company scope disappears', async () => {
		const data = liveSales();
		const pending = Promise.withResolvers<void>();
		const send = data.liveClient.salesOrderConfirm.mockReturnValueOnce(pending.promise);
		const { container, rerender } = render(Page, { props: { data } });
		await submit();
		const [, options] = send.mock.calls[0];
		expect(options.stillCurrent()).toBe(true);
		await rerender({ data: { ...data, activeCompanyId: undefined } });
		expect(options.signal?.aborted).toBe(true);
		expect(options.stillCurrent()).toBe(false);
		expect(container).not.toHaveTextContent(data.salesOrder.order.orderId);
		expect(confirmation().queryByRole('button')).toBeNull();

		const { activeCompanyId, ...missing } = data;
		Object.setPrototypeOf(missing, { activeCompanyId });
		await rerender({ data: missing });
		expect(container).not.toHaveTextContent(data.salesOrder.order.orderId);
		expect(confirmation().queryByRole('button')).toBeNull();
		await rerender({ data });
		pending.resolve();
		await pending.promise;
		await tick();
		expect(options.stillCurrent()).toBe(false);
		expect(confirmation().getByRole('status')).toHaveTextContent('All lines cover their cost');
		expect(confirmation().getByRole('button')).toBeEnabled();
		expect(send).toHaveBeenCalledTimes(1);
	});

	it('treats an explicitly empty company as withdrawn even on the first local render', async () => {
		const { salesOrder, activeCompanyId } = liveSales();
		const local = { enabled: true, snapshot: { salesOrder } };
		const { container, rerender } = render(Page, { props: { data: { ...local, activeCompanyId: undefined } } });
		expect(container).not.toHaveTextContent(salesOrder.order.orderId);
		await rerender({ data: local });
		expect(confirmation().queryByRole('button')).toBeNull();
		await rerender({ data: { ...local, activeCompanyId } });
		expect(confirmation().getByRole('button', { name: 'Check order' })).toBeEnabled();
	});

	it('does not recover a retained order as a local preview after losing the company', async () => {
		const { salesOrder, activeCompanyId } = liveSales();
		const local = { enabled: true, snapshot: { salesOrder } };
		const { container, rerender } = render(Page, { props: { data: local } });
		expect(container).toHaveTextContent(salesOrder.order.orderId);
		await rerender({ data: { ...local, activeCompanyId: '22' } });
		expect(container).not.toHaveTextContent(salesOrder.order.orderId);
		await rerender({ data: local });
		expect(container).not.toHaveTextContent(salesOrder.order.orderId);
		expect(confirmation().queryByRole('button')).toBeNull();
		await rerender({ data: { ...local, activeCompanyId } });
		expect(confirmation().getByRole('button', { name: 'Check order' })).toBeEnabled();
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

	it.each([
		{ source: 'trade', status: 401 }, { source: 'trade', status: 403 },
		{ source: 'transport', status: 401 }, { source: 'transport', status: 403 }
	])('keeps a $source $status denial across client replacements until a fresh grant', async ({ source, status }) => {
		const data = liveSales();
		const denial = source === 'trade' ? new TradeError({ status }) : { status };
		const send = data.liveClient.salesOrderConfirm.mockRejectedValueOnce(denial);
		const { container, rerender } = render(Page, { props: { data } });
		await submit();
		expect(await confirmation().findByText(/unavailable/)).toBeVisible();
		expect(send).toHaveBeenCalledTimes(1);
		expect(send.mock.calls[0][1].stillCurrent()).toBe(false);
		expect(container).not.toHaveTextContent(data.salesOrder.order.orderId);
		expect(confirmation().queryByRole('button')).toBeNull();

		const { liveClient } = liveSales();
		await rerender({ data: { ...data, liveClient } });
		expect(container).not.toHaveTextContent(data.salesOrder.order.orderId);
		expect(confirmation().queryByRole('button')).toBeNull();
		const changed = liveSales('21', '42');
		await rerender({ data: { ...changed, liveClient } });
		expect(confirmation().getByRole('status')).toHaveTextContent(/unavailable/);
		expect(confirmation().queryByRole('button')).toBeNull();
		expect(liveClient.salesOrderConfirm).not.toHaveBeenCalled();

		const access = { ...data.salesOrder.access, sessionGeneration: data.salesOrder.access.sessionGeneration + 1 };
		liveClient.salesOrderConfirm.mockResolvedValueOnce(undefined);
		await rerender({ data: { ...data, liveClient, salesOrder: { ...data.salesOrder, access } } });
		await submit();
		expect(liveClient.salesOrderConfirm).toHaveBeenCalledTimes(1);
		expect(await confirmation().findByText('Confirmation requested.')).toBeVisible();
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
