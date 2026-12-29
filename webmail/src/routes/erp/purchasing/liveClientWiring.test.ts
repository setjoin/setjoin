import { cleanup, fireEvent, render, screen, waitFor } from '@testing-library/svelte/svelte5';
import { tick } from 'svelte';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import {
	TradeError, type createV032TradeClient, type PurchaseOrderApproveRequest
} from '$lib/api/erp/v032Trade';
import { companyId, documents } from '$lib/components/erp/three-way-match/fixture';
import { setLocale } from '$lib/i18n';
import Page from './+page.svelte';

// Plain .ts tests cannot use runes. Use the proxy Svelte generates for $state objects.
const { proxy } = await vi.importActual<{ proxy<T extends object>(value: T): T }>('svelte/internal/client');
const network = vi.fn<typeof fetch>();
const request = {
	tenantId: '7', companyId: '21', poId: '9007199254740993'
} satisfies PurchaseOrderApproveRequest;

function purchasing() {
	const purchaseOrderApprove = vi.fn<ReturnType<typeof createV032TradeClient>['purchaseOrderApprove']>();
	const grant = new AbortController();
	return {
		enabled: true, tenantId: request.tenantId, activeCompanyId: request.companyId, revoked: false,
		liveClient: { purchaseOrderApprove }, grant,
		approval: { request, idempotencyKey: 'approve-21-1', stillCurrent: vi.fn(() => true), signal: grant.signal }
	};
}

const approve = () => screen.getByRole('button', { name: 'Approve' });

function expectStale() {
	expect(screen.getByRole('status')).toHaveTextContent('We could not verify your company access.');
	expect(screen.queryByText(request.companyId)).toBeNull();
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
	it.each(['inherited true', 'throwing inherited', 'throwing own'])('ignores enabled getters (%s)', (kind) => {
		const host = purchasing();
		const enabled = vi.fn(() => {
			if (kind === 'inherited true') return true;
			throw new Error('unexpected enabled read');
		});
		const liveClient = vi.fn(() => {
			if (kind === 'inherited true') return host.liveClient;
			throw new Error('unexpected client read');
		});
		const snapshot = vi.fn(() => { throw new Error('unexpected snapshot read'); });
		const data: Partial<typeof host> = { ...host };
		delete data.enabled;
		delete data.liveClient;
		const prototype = Object.defineProperties({}, {
			liveClient: { get: liveClient }, snapshot: { get: snapshot }
		});
		Object.defineProperty(kind === 'throwing own' ? data : prototype, 'enabled', { get: enabled });
		Object.setPrototypeOf(data, prototype);
		const previousTitle = document.title;
		try {
			document.title = 'Unchanged';
			const { container } = render(Page, { props: { data } });
			expect(container.childElementCount).toBe(0);
			expect(container.textContent).toBe('');
			expect(document.title).toBe('Unchanged');
			expect(enabled).not.toHaveBeenCalled();
			expect(liveClient).not.toHaveBeenCalled();
			expect(snapshot).not.toHaveBeenCalled();
			expect(host.approval.stillCurrent).not.toHaveBeenCalled();
			expect(host.liveClient.purchaseOrderApprove).not.toHaveBeenCalled();
		} finally {
			document.title = previousTitle;
		}
	});

	it('ignores inherited client, snapshot and nested scope getters even when enabled', () => {
		const host = purchasing();
		const liveClient = vi.fn(() => { throw new Error('unexpected client read'); });
		const snapshot = vi.fn(() => { throw new Error('unexpected snapshot read'); });
		const scope = vi.fn(() => { throw new Error('unexpected scope read'); });
		const rfq = {};
		Object.setPrototypeOf(rfq, Object.defineProperty({}, 'scope', { get: scope }));
		const data = { enabled: true, rfq, approval: host.approval };
		Object.setPrototypeOf(data, Object.defineProperties({}, {
			liveClient: { get: liveClient }, snapshot: { get: snapshot }
		}));
		render(Page, { props: { data } });
		expect(screen.getByRole('heading', { level: 1, name: 'Purchasing' })).toBeVisible();
		expect(screen.queryByRole('button')).toBeNull();
		expect(liveClient).not.toHaveBeenCalled();
		expect(snapshot).not.toHaveBeenCalled();
		expect(scope).not.toHaveBeenCalled();
		expect(host.approval.stillCurrent).not.toHaveBeenCalled();
		expect(host.liveClient.purchaseOrderApprove).not.toHaveBeenCalled();
	});

	it.each([undefined, false, 1, 'true'])('ignores the client with enabled = %j', (enabled) => {
		const data = { ...purchasing(), enabled };
		const { container } = render(Page, { props: { data } });
		expect(container.childElementCount).toBe(0);
		expect(container.textContent).toBe('');
		expect(data.approval.stillCurrent).not.toHaveBeenCalled();
		expect(data.liveClient.purchaseOrderApprove).not.toHaveBeenCalled();
	});

	it('tracks an initially absent enabled flag added and removed in place', async () => {
		const data = proxy<{ enabled?: boolean }>({});
		const { container } = render(Page, { props: { data } });
		expect(container.childElementCount).toBe(0);
		data.enabled = true;
		await tick();
		expect(screen.getByRole('heading', { level: 1, name: 'Purchasing' })).toBeVisible();
		delete data.enabled;
		await tick();
		expect(container.childElementCount).toBe(0);
	});

	it.each(['tenantId', 'companyId'])('withholds approval when matching %s values are blank', key => {
		const data = purchasing();
		const input = { ...request, [key]: ' ' };
		render(Page, { props: { data: {
			...data, tenantId: input.tenantId, activeCompanyId: input.companyId,
			approval: { ...data.approval, request: input }
		} } });
		expectStale();
		expect(data.approval.stillCurrent).not.toHaveBeenCalled();
		expect(data.liveClient.purchaseOrderApprove).not.toHaveBeenCalled();
	});

	it.each(['poId', 'idempotencyKey'])('withholds approval for blank or non-string %s', async key => {
		const data = purchasing();
		const { rerender } = render(Page, { props: { data } });
		expect(approve()).toBeEnabled();
		for (const value of [' ', true]) {
			const approval = { ...data.approval, request: { ...request } };
			Reflect.set(key === 'poId' ? approval.request : approval, key, value);
			await rerender({ data: { ...data, approval } });
			expectStale();
		}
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
		await rerender({ data: { ...data } });
		await rerender({ data: { ...data, approval: { ...data.approval, request: { ...request } } } });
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
		await rerender({ data });
		expect(approve()).toBeDisabled();
		await rerender({ data: { ...data, revoked: true } });
		expectStale();
		expect(options.stillCurrent()).toBe(false);
	});

	it('keeps pending and approved orders locked when the host replaces only the session check', async () => {
		const data = purchasing();
		const pending = Promise.withResolvers<void>();
		const send = data.liveClient.purchaseOrderApprove.mockReturnValue(pending.promise);
		const { rerender } = render(Page, { props: { data } });
		await fireEvent.click(approve());
		const [, options] = send.mock.calls[0];
		await rerender({ data: { ...data, approval: { ...data.approval, stillCurrent: () => true } } });
		expect(options.signal?.aborted).toBe(false);
		expect(options.stillCurrent()).toBe(true);
		expect(approve()).toBeDisabled();
		await fireEvent.click(approve());
		expect(send).toHaveBeenCalledOnce();
		pending.resolve();
		expect(await screen.findByText('Approved')).toBeVisible();
		await rerender({ data });
		expect(approve()).toBeDisabled();
		expect(screen.getByText('Approved')).toBeVisible();
	});

	it.each(['original', 'replacement'])('withdraws a pending approval if the %s session check expires', async which => {
		const data = purchasing();
		const pending = Promise.withResolvers<void>();
		const send = data.liveClient.purchaseOrderApprove.mockReturnValue(pending.promise);
		const { rerender } = render(Page, { props: { data } });
		await fireEvent.click(approve());
		const replacement = vi.fn(() => true);
		await rerender({ data: { ...data, approval: { ...data.approval, stillCurrent: replacement } } });
		const check = which === 'original' ? data.approval.stillCurrent : replacement;
		check.mockReturnValue(false);
		expect(send.mock.calls[0][1].stillCurrent()).toBe(false);
		pending.resolve();
		await waitFor(expectStale);
		expect(screen.queryByText('Approved')).toBeNull();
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

	it.each([
		new TradeError({ status: 403 }), { status: 401 }, { status: 403 }
	])('retires a denied order instead of offering another approval (%s)', async denial => {
		const data = purchasing();
		data.liveClient.purchaseOrderApprove.mockRejectedValue(denial);
		const { rerender } = render(Page, { props: { data } });
		await fireEvent.click(approve());
		expectStale();
		await rerender({ data: { ...data, approval: { ...data.approval, request: { ...request } } } });
		expectStale();
		await rerender({ data: { ...data, approval: { ...data.approval, stillCurrent: () => true } } });
		expectStale();
		const { liveClient } = purchasing();
		await rerender({ data: { ...data, liveClient } });
		expectStale();
		await rerender({ data: { ...data, liveClient, approval: {
			...data.approval, request: { ...request, poId: '42' }
		} } });
		expect(approve()).toBeEnabled();
		await rerender({ data });
		expectStale();
		expect(liveClient.purchaseOrderApprove).not.toHaveBeenCalled();
		const grant = new AbortController();
		await rerender({ data: { ...data, approval: { ...data.approval, signal: grant.signal } } });
		expect(approve()).toBeEnabled();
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

	it.each([
		{ enabled: false }, { tenantId: '8' }, { activeCompanyId: '22' }, { revoked: true }
	])('withdraws a pending order on an in-place scope change %j', async (change) => {
		const data = proxy(purchasing());
		const pending = Promise.withResolvers<void>();
		const send = data.liveClient.purchaseOrderApprove.mockReturnValue(pending.promise);
		const { container } = render(Page, { props: { data } });
		await fireEvent.click(approve());
		expect(screen.getByText(request.poId)).toBeVisible();
		expect(screen.getByRole('status')).toHaveTextContent('Approving…');
		const [, options] = send.mock.calls[0];
		expect(options.signal?.aborted).toBe(false);

		Object.assign(data, change);
		await tick();
		if ('enabled' in change) expect(container.childElementCount).toBe(0);
		else expectStale();
		expect(options.signal?.aborted).toBe(true);
		expect(options.stillCurrent()).toBe(false);
		pending.resolve();
		await tick();
		expect(screen.queryByText('Approved')).toBeNull();
	});

	it.each(['missing', 'inherited'])('withholds callback-only approvals with a %s signal', (kind) => {
		const data = purchasing();
		const signal = vi.fn(() => { throw new Error('unexpected signal read'); });
		Reflect.deleteProperty(data.approval, 'signal');
		if (kind === 'inherited') {
			Object.setPrototypeOf(data.approval, Object.defineProperty({}, 'signal', { get: signal }));
		}
		render(Page, { props: { data } });
		expectStale();
		expect(signal).not.toHaveBeenCalled();
		expect(data.approval.stillCurrent).not.toHaveBeenCalled();
		expect(data.liveClient.purchaseOrderApprove).not.toHaveBeenCalled();
	});

	it.each(['render', 'submit', 'receipt'])('withdraws the order when the session check throws at %s', async stage => {
		const data = purchasing();
		const pending = Promise.withResolvers<void>();
		const send = data.liveClient.purchaseOrderApprove.mockReturnValue(pending.promise);
		const fail = () => { throw new Error('session detail'); };
		if (stage === 'render') data.approval.stillCurrent.mockImplementation(fail);
		const { container } = render(Page, { props: { data } });
		if (stage !== 'render') {
			expect(approve()).toBeEnabled();
			if (stage === 'submit') data.approval.stillCurrent.mockImplementation(fail);
			await fireEvent.click(approve());
		}
		if (stage === 'receipt') {
			expect(approve()).toBeDisabled();
			data.approval.stillCurrent.mockImplementation(fail);
			pending.resolve();
			await waitFor(expectStale);
			expect(send.mock.calls[0][1].stillCurrent()).toBe(false);
		}
		expectStale();
		expect(container).not.toHaveTextContent(/session detail|Approved/);
		expect(send).toHaveBeenCalledTimes(stage === 'receipt' ? 1 : 0);
	});

	it('withdraws an idle order as soon as the grant is aborted', async () => {
		const data = purchasing();
		render(Page, { props: { data } });
		expect(screen.getByText(request.poId)).toBeVisible();
		expect(approve()).toBeEnabled();
		data.grant.abort();
		await tick();
		expectStale();
		expect(data.liveClient.purchaseOrderApprove).not.toHaveBeenCalled();
	});

	it.each(['success', 'failure'])('withdraws pending details before a late %s', async (outcome) => {
		const data = purchasing();
		const pending = Promise.withResolvers<void>();
		const send = data.liveClient.purchaseOrderApprove.mockReturnValue(pending.promise);
		render(Page, { props: { data } });
		await fireEvent.click(approve());
		expect(send).toHaveBeenCalledTimes(1);
		expect(screen.getByText(request.poId)).toBeVisible();
		expect(screen.getByRole('status')).toHaveTextContent('Approving…');
		data.approval.stillCurrent.mockReturnValue(false);
		data.grant.abort();
		await tick();
		expectStale();
		const [, options] = send.mock.calls[0];
		expect(options.signal?.aborted).toBe(true);
		expect(options.stillCurrent()).toBe(false);
		if (outcome === 'success') pending.resolve();
		else pending.reject(new Error('late rejection'));
		await tick();
		expectStale();
		expect(screen.queryByText('Approved')).toBeNull();
	});

	it('rechecks the original session even if the client resolves without checking', async () => {
		const data = purchasing();
		const pending = Promise.withResolvers<void>();
		data.liveClient.purchaseOrderApprove.mockReturnValue(pending.promise);
		render(Page, { props: { data } });
		await fireEvent.click(approve());
		data.approval.stillCurrent.mockReturnValue(false);
		pending.resolve();
		await waitFor(() => {
			expectStale();
		});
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

	it.each(['raw', 'reactive'])('rejects a cyclic %s panel without rejecting shared records', async kind => {
		const match = documents();
		const panel = { activeCompanyId: companyId, match };
		const cycle = { ...panel };
		Reflect.set(cycle, 'self', cycle);
		const data = { enabled: true, threeWayMatch: cycle };
		const { rerender } = render(Page, { props: { data: kind === 'reactive' ? proxy(data) : data } });
		expect(screen.queryByText(match.purchaseOrder.id)).toBeNull();

		const shared = { ...panel, copy: match };
		await rerender({ data: proxy({ enabled: true, threeWayMatch: shared }) });
		expect(screen.getByText(match.purchaseOrder.id)).toBeVisible();
	});

	it.each(['revoked', 'snapshot'])('withholds inline documents when an explicit %s is unreadable', async key => {
		const match = documents();
		const data = { enabled: true, tenantId: '7', activeCompanyId: companyId,
			threeWayMatch: { activeCompanyId: companyId, match } };
		const { rerender } = render(Page, { props: { data } });
		expect(screen.getByText(match.purchaseOrder.id)).toBeVisible();
		const read = vi.fn(() => { throw new Error('Unexpected host read'); });
		for (const descriptor of [{ get: read }, { value: undefined }]) {
			await rerender({ data: Object.defineProperty({ ...data }, key, descriptor) });
			expect(screen.queryByText(match.purchaseOrder.id)).toBeNull();
			expect(screen.queryByText(match.receipt.id)).toBeNull();
			expect(screen.queryByText(match.vendorBill.id)).toBeNull();
		}
		expect(read).not.toHaveBeenCalled();
		await rerender({ data: { ...data, revoked: false, snapshot: { threeWayMatch: data.threeWayMatch } } });
		expect(screen.getByText(match.purchaseOrder.id)).toBeVisible();
	});

	it('withdraws a legacy preview when company scope is added and then removed in place', async () => {
		const match = documents();
		const data = proxy({ enabled: true, threeWayMatch: { activeCompanyId: companyId, match } });
		render(Page, { props: { data } });
		expect(screen.getByText(match.purchaseOrder.id)).toBeVisible();
		Object.assign(data, { activeCompanyId: companyId });
		await tick();
		expect(screen.getByText(match.purchaseOrder.id)).toBeVisible();
		Reflect.deleteProperty(data, 'activeCompanyId');
		await tick();
		expect(screen.queryByText(match.purchaseOrder.id)).toBeNull();
	});

	it.each(['nested', 'inline'])('withdraws retained %s documents when route scope is removed', async (shape) => {
		const match = documents();
		const snapshot = { threeWayMatch: { activeCompanyId: companyId, match } };
		const legacy = { enabled: true, ...(shape === 'nested' ? { snapshot } : snapshot) };
		const data = { ...legacy, tenantId: '7', activeCompanyId: companyId };
		const { rerender } = render(Page, { props: { data: legacy } });
		expect(screen.getByText(match.purchaseOrder.id)).toBeVisible();
		await rerender({ data });
		expect(screen.getByText(match.purchaseOrder.id)).toBeVisible();
		await rerender({ data: { ...legacy, tenantId: '7' } });
		expect(screen.queryByText(match.purchaseOrder.id)).toBeNull();
		await rerender({ data });
		expect(screen.getByText(match.purchaseOrder.id)).toBeVisible();
		await rerender({ data: { ...legacy, activeCompanyId: companyId } });
		expect(screen.queryByText(match.purchaseOrder.id)).toBeNull();
		await rerender({ data: legacy });
		expect(screen.queryByText(match.purchaseOrder.id)).toBeNull();
	});

	it('rejects a retained order under a different tenant with the same company ID', async () => {
		const match = documents();
		const threeWayMatch = { activeCompanyId: companyId, match };
		const data = { enabled: true, tenantId: '7', activeCompanyId: companyId, snapshot: { threeWayMatch } };
		const { rerender } = render(Page, { props: { data } });
		expect(screen.getByText(match.purchaseOrder.id)).toBeVisible();
		const next = { ...data, tenantId: '8' };
		await rerender({ data: next });
		expect(screen.queryByText(match.purchaseOrder.id)).toBeNull();
		await rerender({ data: { ...next, snapshot: { threeWayMatch: { ...threeWayMatch } } } });
		expect(screen.queryByText(match.purchaseOrder.id)).toBeNull();
		const copied = { ...threeWayMatch, match: { ...match } };
		await rerender({ data: { ...next, snapshot: { threeWayMatch: copied } } });
		expect(screen.queryByText(match.purchaseOrder.id)).toBeNull();
		expect(screen.queryByText(match.receipt.id)).toBeNull();
		expect(screen.queryByText(match.vendorBill.id)).toBeNull();
		const fresh = documents();
		fresh.purchaseOrder.id = 'PO-105';
		fresh.receipt.orderId = fresh.purchaseOrder.id;
		fresh.vendorBill.orderId = fresh.purchaseOrder.id;
		await rerender({ data: { ...next, snapshot: { threeWayMatch: { activeCompanyId: companyId, match: fresh } } } });
		expect(screen.getByText(fresh.purchaseOrder.id)).toBeVisible();
		expect(screen.queryByText(match.purchaseOrder.id)).toBeNull();
	});

	it('does not bind a receipt added to a retained match while another tenant is active', async () => {
		const match = proxy({ ...documents() });
		const threeWayMatch = { activeCompanyId: companyId, match };
		const data = { enabled: true, tenantId: '7', activeCompanyId: companyId, threeWayMatch };
		const { rerender } = render(Page, { props: { data } });
		expect(screen.getByText(match.receipt.id)).toBeVisible();

		const next = { ...data, tenantId: '8' };
		await rerender({ data: next });
		const receipt = { ...match.receipt };
		match.receipt = receipt;
		await tick();
		expect(screen.queryByText(receipt.id)).toBeNull();

		await rerender({ data });
		expect(screen.getByText(receipt.id)).toBeVisible();
		const mixed = { ...documents(), receipt };
		await rerender({ data: { ...next, threeWayMatch: { activeCompanyId: companyId, match: mixed } } });
		expect(screen.queryByText(receipt.id)).toBeNull();
	});

	it.each(['purchaseOrder', 'receipt', 'vendorBill'] as const)(
		'rejects a match retaining only the %s from the previous tenant', async (key) => {
			const match = documents();
			const threeWayMatch = { activeCompanyId: companyId, match };
			const data = { enabled: true, tenantId: '7', activeCompanyId: companyId, threeWayMatch };
			const { rerender } = render(Page, { props: { data } });
			expect(screen.getByText(match[key].id)).toBeVisible();
			const next = { ...data, tenantId: '8' };
			const mixed = { ...documents(), [key]: match[key] };
			await rerender({ data: { ...next, threeWayMatch: { activeCompanyId: companyId, match: mixed } } });
			expect(screen.queryByText(match[key].id)).toBeNull();
			await rerender({ data: { ...data, threeWayMatch: { ...threeWayMatch, match: mixed } } });
			expect(screen.getByText(mixed.receipt.id)).toBeVisible();
			const siblings = { ...mixed, [key]: documents()[key] };
			await rerender({ data: { ...next, threeWayMatch: { ...threeWayMatch, match: siblings } } });
			expect(screen.queryByText(mixed.receipt.id)).toBeNull();
			await rerender({ data: { ...next, threeWayMatch: { activeCompanyId: companyId, match: documents() } } });
			expect(screen.getByText(match[key].id)).toBeVisible();
		}
	);

	it.each(['raw', 'reactive'])(
		'withdraws a shallow copy of the %s match assigned into reactive state on tenant change', async (source) => {
			const match = documents();
			const threeWayMatch = { activeCompanyId: companyId, match };
			const data = proxy({ enabled: true, tenantId: '7', activeCompanyId: companyId, snapshot: { threeWayMatch } });
			render(Page, { props: { data } });
			expect(screen.getByText(match.purchaseOrder.id)).toBeVisible();

			const panel = data.snapshot.threeWayMatch;
			data.tenantId = '8';
			panel.match = source === 'raw' ? { ...match } : { ...panel.match };
			await tick();
			expect(screen.queryByText(match.purchaseOrder.id)).toBeNull();
			expect(screen.queryByText(match.receipt.id)).toBeNull();
			expect(screen.queryByText(match.vendorBill.id)).toBeNull();
		}
	);

	it.each([
		['reactive', 'reactive'], ['plain', 'reactive'], ['reactive', 'plain']
	])('keeps the original tenant across a %s to %s wrapper change', async (from, to) => {
		const match = documents();
		const snapshot = { threeWayMatch: { activeCompanyId: companyId, match } };
		const initial = { enabled: true, tenantId: '7', activeCompanyId: companyId, snapshot };
		const data = from === 'reactive' ? proxy(initial) : initial;
		const { rerender } = render(Page, { props: { data } });
		expect(screen.getByText(match.purchaseOrder.id)).toBeVisible();
		const next = { ...initial, tenantId: '8', snapshot: { ...snapshot } };
		await rerender({ data: to === 'reactive' ? proxy(next) : next });
		expect(screen.queryByText(match.purchaseOrder.id)).toBeNull();
		await rerender({ data });
		expect(screen.getByText(match.purchaseOrder.id)).toBeVisible();
	});

	it.each(['purchaseOrder', 'receipt', 'vendorBill'] as const)(
		'rejects a new proxy for just the original raw %s after an in-place tenant switch', async (key) => {
			const match = documents();
			const threeWayMatch = { activeCompanyId: companyId, match };
			const data = proxy({ enabled: true, tenantId: '7', activeCompanyId: companyId, threeWayMatch });
			const original = data.threeWayMatch.match[key];
			render(Page, { props: { data } });
			expect(screen.getByText(match[key].id)).toBeVisible();

			data.tenantId = '8';
			data.threeWayMatch.match = { ...documents(), [key]: match[key] };
			expect(data.threeWayMatch.match[key]).not.toBe(original);
			await tick();
			expect(screen.queryByText(match[key].id)).toBeNull();

			// A new tenant can independently issue documents with the same IDs.
			data.threeWayMatch.match = documents();
			await tick();
			expect(screen.getByText(match[key].id)).toBeVisible();
		}
	);
});
