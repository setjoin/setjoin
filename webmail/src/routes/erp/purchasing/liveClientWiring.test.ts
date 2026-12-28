import { cleanup, fireEvent, render, screen } from '@testing-library/svelte/svelte5';
import { tick } from 'svelte';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import {
	TradeError, type createV032TradeClient, type PurchaseOrderApproveRequest
} from '$lib/api/erp/v032Trade';
import { companyId, documents } from '$lib/components/erp/three-way-match/fixture';
import { setLocale } from '$lib/i18n';
import Page from './+page.svelte';

const network = vi.fn<typeof fetch>();
const request = {
	tenantId: '7', companyId: '21', poId: '9007199254740993'
} satisfies PurchaseOrderApproveRequest;

function purchasing() {
	const purchaseOrderApprove = vi.fn<ReturnType<typeof createV032TradeClient>['purchaseOrderApprove']>();
	return {
		enabled: true, tenantId: request.tenantId, activeCompanyId: request.companyId, revoked: false,
		liveClient: { purchaseOrderApprove },
		approval: { request, idempotencyKey: 'approve-21-1', stillCurrent: vi.fn(() => true) }
	};
}

const approve = () => screen.getByRole('button', { name: 'Approve' });

function expectStale() {
	expect(screen.getByRole('status')).toHaveTextContent('We could not verify your company access.');
	expect(screen.queryByText(request.poId)).toBeNull();
	expect(screen.queryByRole('button')).toBeNull();
	expect(screen.queryByRole('alert')).toBeNull();
}

beforeEach(() => {
	setLocale('en');
	vi.stubGlobal('fetch', network.mockClear());
});

afterEach(() => {
	try {
		cleanup();
		expect(network).not.toHaveBeenCalled();
	} finally {
		vi.unstubAllGlobals();
	}
});

describe('Purchasing live approval', () => {
	it.each([undefined, false, 1, 'true'])('ignores the client with enabled = %j', (enabled) => {
		const data = { ...purchasing(), enabled };
		const { container } = render(Page, { props: { data } });
		expect(container.childElementCount).toBe(0);
		expect(container.textContent).toBe('');
		expect(data.approval.stillCurrent).not.toHaveBeenCalled();
		expect(data.liveClient.purchaseOrderApprove).not.toHaveBeenCalled();
	});

	it('dispatches the scoped command only once and waits for the unit response', async () => {
		const data = purchasing();
		const pending = Promise.withResolvers<void>();
		const send = data.liveClient.purchaseOrderApprove.mockReturnValue(pending.promise);
		const { rerender } = render(Page, { props: { data } });
		expect(send).not.toHaveBeenCalled();
		expect(screen.getByText(request.poId)).toBeVisible();
		await fireEvent.click(approve());
		expect(approve()).toBeDisabled();
		expect(screen.getByRole('status')).toHaveTextContent('Approving…');
		await fireEvent.click(approve());
		expect(send).toHaveBeenCalledTimes(1);
		const [order, options] = send.mock.calls[0];
		expect(order).toEqual(request);
		expect(options).toMatchObject({ enabled: true, idempotencyKey: data.approval.idempotencyKey });
		expect(options.signal?.aborted).toBe(false);
		expect(options.stillCurrent()).toBe(true);

		pending.resolve();
		expect(await screen.findByText('Approved')).toBeVisible();
		expect(approve()).toBeDisabled();
		await rerender({ data: { ...data, revoked: true } });
		expectStale();
		expect(options.stillCurrent()).toBe(false);
	});

	it('reports an unconfirmed decision without echoing error details and clears it on tenant change', async () => {
		const data = purchasing();
		data.liveClient.purchaseOrderApprove.mockRejectedValue(new Error('internal detail'));
		const { container, rerender } = render(Page, { props: { data } });
		await fireEvent.click(approve());
		expect(await screen.findByRole('alert')).toHaveTextContent('We could not confirm your decision.');
		expect(container).not.toHaveTextContent(/internal detail|Approved/);
		await rerender({ data: { ...data, tenantId: '8' } });
		expectStale();
	});

	it('retires a denied order instead of offering another approval', async () => {
		const data = purchasing();
		data.liveClient.purchaseOrderApprove.mockRejectedValue(new TradeError({ status: 403 }));
		render(Page, { props: { data } });
		await fireEvent.click(approve());
		expectStale();
	});

	it('discards a late success even after switching back to the original company', async () => {
		const data = purchasing();
		const pending = Promise.withResolvers<void>();
		const send = data.liveClient.purchaseOrderApprove.mockReturnValue(pending.promise);
		const { rerender } = render(Page, { props: { data } });
		await fireEvent.click(approve());
		const [, options] = send.mock.calls[0];
		await rerender({ data: { ...data, activeCompanyId: '22' } });
		expectStale();
		expect(options.signal?.aborted).toBe(true);
		await rerender({ data });
		expect(options.stillCurrent()).toBe(false);
		pending.resolve();
		await tick();
		expect(screen.queryByText('Approved')).toBeNull();
		expect(approve()).toBeEnabled();
	});

	it('cancels pending work and stays empty after disable', async () => {
		const data = purchasing();
		const pending = Promise.withResolvers<void>();
		const send = data.liveClient.purchaseOrderApprove.mockReturnValue(pending.promise);
		const { container, rerender } = render(Page, { props: { data } });
		await fireEvent.click(approve());
		const [, options] = send.mock.calls[0];
		await rerender({ data: { ...data, enabled: false } });
		expect(container.childElementCount).toBe(0);
		expect(options.signal?.aborted).toBe(true);
		expect(options.stillCurrent()).toBe(false);
		pending.resolve();
		await tick();
		expect(container.textContent).toBe('');
		expect(send).toHaveBeenCalledTimes(1);
	});

	it('withdraws the order on grant revocation before a late rejection arrives', async () => {
		const data = purchasing();
		const grant = new AbortController();
		const pending = Promise.withResolvers<void>();
		const send = data.liveClient.purchaseOrderApprove.mockReturnValue(pending.promise);
		render(Page, { props: { data: { ...data, approval: { ...data.approval, signal: grant.signal } } } });
		await fireEvent.click(approve());
		grant.abort();
		await tick();
		expectStale();
		expect(send.mock.calls[0][1].signal?.aborted).toBe(true);
		pending.reject(new Error('late rejection'));
		await tick();
		expectStale();
	});

	it('rechecks the original session even if the client resolves without checking', async () => {
		const data = purchasing();
		const pending = Promise.withResolvers<void>();
		data.liveClient.purchaseOrderApprove.mockReturnValue(pending.promise);
		render(Page, { props: { data } });
		await fireEvent.click(approve());
		data.approval.stillCurrent.mockReturnValue(false);
		pending.resolve();
		await tick();
		expectStale();
	});

	it('keeps the company-scoped snapshot preview local without a client', async () => {
		const match = documents();
		const snapshot = { threeWayMatch: { activeCompanyId: companyId, match } };
		const data = { enabled: true, snapshot };
		const { rerender } = render(Page, { props: { data } });
		expect(screen.getByText(match.purchaseOrder.id)).toBeVisible();
		expect(screen.queryByRole('button')).toBeNull();
		await rerender({ data: { ...data, activeCompanyId: null } });
		expect(screen.queryByText(match.purchaseOrder.id)).toBeNull();
	});
});
