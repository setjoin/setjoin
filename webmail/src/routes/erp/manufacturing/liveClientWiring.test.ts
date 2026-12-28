import { act, cleanup, fireEvent, render, screen } from '@testing-library/svelte/svelte5';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import type { BomEdgeAddRequest, createV033OpsCnClient } from '$lib/api/erp/v033OpsCn';
import { setLocale } from '$lib/i18n';
import Page from './+page.svelte';

const activeCompany = { tenantId: 1, companyId: 2 };
const access = { companyId: '2', identityKey: 'operator', capabilityKey: 'production', scopeKey: 'plant' };
const context = { enabled: true, access, identityKey: access.identityKey, hasPreviewCapability: true, activeCompany };
const snapshot = {
	workOrder: { reference: 'WO-17', productId: 'Assembly', quantity: 1, edges: [] },
	order: {
		...activeCompany, orderId: 'MO-17', state: 'released', asOf: '2026-01-01', currency: 'USD',
		materials: [
			{ ...activeCompany, materialId: 'Pin', unit: 'pc', available: 10n, unitCostMinor: 5n, currency: 'USD' }
		]
	}
} as const;
const request: BomEdgeAddRequest = {
	tenantId: '1', companyId: '2', parentProductId: '11', componentProductId: '9007199254740993', qtyMilli: 1250n
};
const network = vi.fn<typeof fetch>();
const bomEdgeAdd = vi.fn<ReturnType<typeof createV033OpsCnClient>['bomEdgeAdd']>();
const data = { ...context, liveClient: { bomEdgeAdd } };
const save = () => screen.getByRole('button', { name: 'Save component' });

async function submit() {
	await fireEvent.input(screen.getByLabelText('Parent product ID'), { target: { value: request.parentProductId } });
	await fireEvent.input(screen.getByLabelText('Component product ID'), { target: { value: request.componentProductId } });
	await fireEvent.input(screen.getByLabelText('Quantity in thousandths'), { target: { value: String(request.qtyMilli) } });
	await fireEvent.click(save());
}

beforeEach(() => {
	setLocale('en');
	bomEdgeAdd.mockReset();
	vi.stubGlobal('fetch', network.mockClear());
});

afterEach(() => {
	cleanup();
	vi.unstubAllGlobals();
	expect(network).not.toHaveBeenCalled();
});

describe('manufacturing live client', () => {
	it('renders nothing and never dispatches without literal opt-in', async () => {
		const { container, rerender } = render(Page, { props: {} });
		expect(container.childElementCount).toBe(0);
		expect(container.textContent).toBe('');
		for (const enabled of [undefined, false, 1, 'true']) {
			await rerender({ data: { ...data, snapshot, enabled } });
			expect(container.childElementCount).toBe(0);
			expect(container.textContent).toBe('');
		}
		expect(bomEdgeAdd).not.toHaveBeenCalled();
	});

	it('submits one exact command only on request and waits for confirmation', async () => {
		const pending = Promise.withResolvers<null>();
		bomEdgeAdd.mockReturnValue(pending.promise);
		render(Page, { props: { data } });
		expect(bomEdgeAdd).not.toHaveBeenCalled();
		await submit();
		expect(save()).toBeDisabled();
		expect(screen.getByText('Saving component…')).toBeVisible();
		await fireEvent.click(save());
		expect(bomEdgeAdd).toHaveBeenCalledTimes(1);
		const [body, options] = bomEdgeAdd.mock.calls[0];
		expect(body).toEqual(request);
		expect(options?.enabled).toBe(true);
		expect(options?.signal?.aborted).toBe(false);
		expect(options?.stillCurrent?.()).toBe(true);
		await act(() => pending.resolve(null));
		expect(await screen.findByText(/Component saved/)).toBeVisible();
		expect(save()).toBeDisabled();
	});

	it('reports an unconfirmed write safely and clears the error on a company change', async () => {
		bomEdgeAdd.mockRejectedValue(new Error('private detail'));
		const next = {
			...data, activeCompany: { ...activeCompany, companyId: 3 }, access: { ...access, companyId: '3' }
		};
		const { container, rerender } = render(Page, { props: { data: { ...data, snapshot } } });
		await submit();
		expect(await screen.findByRole('alert')).toHaveTextContent('Save unconfirmed');
		expect(container).not.toHaveTextContent('private detail');
		await rerender({ data: { ...next, snapshot } });
		expect(screen.queryByRole('alert')).toBeNull();
		expect(container).not.toHaveTextContent(/WO-17|MO-17/);
		expect(screen.getByLabelText('Parent product ID')).toHaveValue('');
		await rerender({ data: { ...next, workOrder: { ...snapshot.workOrder, reference: 'WO-18' } } });
		expect(screen.getByText('WO-18')).toBeVisible();
		expect(bomEdgeAdd).toHaveBeenCalledTimes(1);
	});

	it.each([
		{ activeCompany: { ...activeCompany, companyId: 3 } },
		{ access: 'revoked' as const },
		{ identityKey: null },
		{ hasPreviewCapability: false }
	])('withdraws stale data and ignores late success after restoring access %o', async change => {
		const pending = Promise.withResolvers<null>();
		bomEdgeAdd.mockReturnValue(pending.promise);
		const { container, rerender } = render(Page, { props: { data: { ...data, snapshot } } });
		expect(container).toHaveTextContent('WO-17');
		expect(container).toHaveTextContent('MO-17');
		await submit();
		const options = bomEdgeAdd.mock.calls[0][1];
		await rerender({ data: { ...data, snapshot, ...change } });
		expect(options?.signal?.aborted).toBe(true);
		expect(options?.stillCurrent?.()).toBe(false);
		expect(container).not.toHaveTextContent(/WO-17|MO-17|Saving component/);
		expect(screen.queryByRole('button', { name: 'Save component' })).toBeNull();
		expect(screen.getByText(/Check the active company and your access/)).toBeVisible();
		await rerender({ data });
		await act(() => pending.resolve(null));
		expect(options?.stillCurrent?.()).toBe(false);
		expect(container).not.toHaveTextContent(/Component saved|Save unconfirmed/);
		expect(screen.getByLabelText('Component product ID')).toHaveValue('');
	});

	it('aborts on disable and ignores a late rejection after re-enabling', async () => {
		const pending = Promise.withResolvers<null>();
		bomEdgeAdd.mockReturnValue(pending.promise);
		const { container, rerender } = render(Page, { props: { data } });
		await submit();
		await rerender({ data: { ...data, enabled: false } });
		expect(container.childElementCount).toBe(0);
		expect(bomEdgeAdd.mock.calls[0][1]?.signal?.aborted).toBe(true);
		await rerender({ data });
		await act(() => pending.reject(new Error('obsolete')));
		expect(screen.queryByRole('alert')).toBeNull();
		expect(save()).toBeEnabled();
	});

	it('keeps both snapshot previews local and requires independent grants', async () => {
		const { container, rerender } = render(Page, { props: { data: { ...context, snapshot } } });
		expect(screen.getByText('WO-17')).toBeVisible();
		expect(screen.getByText('MO-17')).toBeVisible();
		expect(screen.queryByRole('button', { name: 'Save component' })).toBeNull();
		await fireEvent.input(screen.getByLabelText('Component ID'), { target: { value: 'Wheel' } });
		await fireEvent.click(screen.getByRole('button', { name: 'Add component' }));
		expect(screen.getByText('Component added to the preview.')).toBeVisible();
		await rerender({ data: { enabled: true, snapshot } });
		expect(container).not.toHaveTextContent(/WO-17|MO-17|Wheel/);
		expect(bomEdgeAdd).not.toHaveBeenCalled();
	});
});
