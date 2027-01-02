import { act, cleanup, fireEvent, render, screen } from '@testing-library/svelte/svelte5';
import { SvelteSet } from 'svelte/reactivity';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { V033ProblemError, type BomEdgeAddRequest, type createV033OpsCnClient } from '$lib/api/erp/v033OpsCn';
import { ProblemError } from '$lib/http';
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

function withInheritedGetter<T extends object>(value: T, key: string, get: () => unknown) {
	Reflect.deleteProperty(value, key);
	Object.setPrototypeOf(value, Object.defineProperty({}, key, { get }));
	return value;
}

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

	it.each([false, true])('stays off when the enabled descriptor (%s) and proxy read disagree', enabled => {
		const host = new Proxy({ ...data, snapshot, enabled }, {
			get(target, key, receiver) {
				return key === 'enabled' ? !enabled : Reflect.get(target, key, receiver);
			}
		});
		const { container } = render(Page, { props: { data: host } });
		expect(container.childElementCount).toBe(0);
		expect(container.textContent).toBe('');
		expect(bomEdgeAdd).not.toHaveBeenCalled();
	});

	it('never evaluates inherited or own accessors to opt in', async () => {
		const inherited = vi.fn(() => true);
		const throwing = vi.fn(() => { throw new Error('unexpected access'); });
		const fields = { ...data, snapshot };
		const { container, rerender } = render(Page, {
			props: { data: withInheritedGetter({ ...fields }, 'enabled', inherited) }
		});
		expect(inherited).not.toHaveBeenCalled();
		expect(container.childElementCount).toBe(0);
		expect(container.textContent).toBe('');
		for (const input of [
			withInheritedGetter({ ...fields }, 'enabled', throwing),
			Object.defineProperty({ ...fields }, 'enabled', { get: throwing }),
			withInheritedGetter({ enabled: false }, 'liveClient', throwing)
		]) {
			await rerender({ data });
			expect(save()).toBeEnabled();
			await rerender({ data: input });
			expect(throwing).not.toHaveBeenCalled();
			expect(container.childElementCount).toBe(0);
			expect(container.textContent).toBe('');
			expect(bomEdgeAdd).not.toHaveBeenCalled();
		}
	});

	it('ignores inherited client, grant and snapshot fields even while enabled', async () => {
		const throwing = vi.fn(() => { throw new Error('unexpected access'); });
		const { container, rerender } = render(Page, { props: {
			data: withInheritedGetter({ ...context, snapshot }, 'liveClient', throwing)
		} });
		expect(screen.getByText('WO-17')).toBeVisible();
		expect(screen.queryByRole('button', { name: 'Save component' })).toBeNull();
		await rerender({ data: withInheritedGetter({ ...context }, 'snapshot', throwing) });
		expect(container).not.toHaveTextContent(/WO-17|MO-17/);
		await rerender({ data: { ...context, snapshot: withInheritedGetter({ ...snapshot }, 'scope', throwing) } });
		expect(container).not.toHaveTextContent('WO-17');
		expect(screen.getByText('MO-17')).toBeVisible();
		const workOrder = withInheritedGetter({ ...snapshot.workOrder }, 'reference', throwing);
		const material = withInheritedGetter({ ...snapshot.order.materials[0] }, 'companyId', throwing);
		const order = { ...snapshot.order, materials: [material] };
		await rerender({ data: { ...context, snapshot: { workOrder, order } } });
		expect(container).not.toHaveTextContent(/WO-17|MO-17/);
		const liveClient = withInheritedGetter({ ...data.liveClient }, 'bomEdgeAdd', throwing);
		await rerender({ data: { ...context, liveClient } });
		expect(screen.queryByRole('button', { name: 'Save component' })).toBeNull();
		const grant = withInheritedGetter({ ...access }, 'scopeKey', throwing);
		await rerender({ data: { ...data, access: grant, snapshot } });
		expect(screen.getByText(/Check the active company and your access/)).toBeVisible();
		expect(container).not.toHaveTextContent('WO-17');
		expect(screen.getByText('MO-17')).toBeVisible();
		expect(throwing).not.toHaveBeenCalled();
		expect(bomEdgeAdd).not.toHaveBeenCalled();
	});

	it('submits one exact command only on request and waits for confirmation', async () => {
		const pending = Promise.withResolvers<null>();
		bomEdgeAdd.mockReturnValue(pending.promise);
		const { rerender } = render(Page, { props: { data } });
		expect(bomEdgeAdd).not.toHaveBeenCalled();
		await submit();
		await rerender({ data: { ...data, liveClient: { bomEdgeAdd } } });
		expect(screen.getByLabelText('Parent product ID')).toHaveValue(request.parentProductId);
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
		await rerender({ data });
		expect(save()).toBeDisabled();
	});

	it.each([new V033ProblemError(new ProblemError({ status: 403, code: 'denied', detail: 'denied' })), { status: 401 }])(
		'withdraws the denied write but keeps independent previews (%s)', async error => {
			bomEdgeAdd.mockRejectedValueOnce(error);
			const { rerender } = render(Page, { props: { data: { ...data, snapshot } } });
			await submit();
			expect(await screen.findByText(/Check the active company and your access/)).toBeVisible();
			expect(screen.getByText('WO-17')).toBeVisible();
			expect(screen.getByText('MO-17')).toBeVisible();
			expect(bomEdgeAdd.mock.calls[0][1]?.stillCurrent?.()).toBe(false);
			await rerender({ data: { ...data, access: { ...access }, liveClient: { bomEdgeAdd } } });
			expect(screen.queryByRole('button', { name: 'Save component' })).toBeNull();
			await rerender({ data: { ...data, access: { ...access, capabilityKey: 'next' } } });
			expect(save()).toBeEnabled();
			expect(screen.getByLabelText('Parent product ID')).toHaveValue('');
			expect(bomEdgeAdd).toHaveBeenCalledOnce();
		}
	);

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
		await rerender({ data: {
			...next, scope: { ...next.access, tenantId: next.activeCompany.tenantId },
			workOrder: { ...snapshot.workOrder, reference: 'WO-18' }
		} });
		expect(screen.getByText('WO-18')).toBeVisible();
		expect(bomEdgeAdd).toHaveBeenCalledTimes(1);
	});

	it.each([
		{ change: { activeCompany: { ...activeCompany, companyId: 3 } }, hidden: /WO-17|MO-17/, visible: null },
		{ change: { identityKey: null }, hidden: /WO-17|MO-17/, visible: null },
		{ change: { access: 'revoked' as const }, hidden: /WO-17/, visible: 'MO-17' },
		{ change: { hasPreviewCapability: false }, hidden: /MO-17/, visible: 'WO-17' }
	])('aborts writes on $change and ignores late success after restoration', async ({ change, hidden, visible }) => {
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
		expect(container).not.toHaveTextContent('Saving component');
		expect(container).not.toHaveTextContent(hidden);
		if (visible) expect(screen.getByText(visible)).toBeVisible();
		expect(screen.queryByRole('button', { name: 'Save component' })).toBeNull();
		expect(screen.getByText(/Check the active company and your access/)).toBeVisible();
		await rerender({ data });
		await act(() => pending.resolve(null));
		expect(options?.stillCurrent?.()).toBe(false);
		expect(container).not.toHaveTextContent(/Component saved|Save unconfirmed/);
		expect(screen.getByLabelText('Component product ID')).toHaveValue('');
	});

	it.each([
		{ key: 'activeCompany', value: { ...activeCompany, companyId: 3 } },
		{ key: 'identityKey', value: null }
	])('hides the cached BOM when a conflicting $key is added in place', async ({ key, value }) => {
		const initial = { enabled: true, access, workOrder: snapshot.workOrder };
		// Like Svelte state, only key enumeration subscribes to additions here.
		const keys = new SvelteSet(Reflect.ownKeys(initial));
		const host = new Proxy(initial, {
			ownKeys: () => [...keys],
			set(target, property, next) {
				if (!Reflect.set(target, property, next)) return false;
				keys.add(property);
				return true;
			}
		});
		expect(Object.hasOwn(host, key)).toBe(false);
		const { container } = render(Page, { props: { data: host } });
		expect(screen.getByText('WO-17')).toBeVisible();
		await act(() => { Reflect.set(host, key, value); });
		expect(Object.hasOwn(host, key)).toBe(true);
		expect(container).not.toHaveTextContent('WO-17');
		expect(bomEdgeAdd).not.toHaveBeenCalled();
	});

	it('tracks grant changes on the same live host without a prop replacement', async () => {
		// Only property reads subscribe to revocation. Descriptor checks see the original fields.
		const revoked = new SvelteSet<PropertyKey>();
		const host = new Proxy({ ...data, snapshot }, {
			get(target, key, receiver) {
				if ((key === 'access' || key === 'hasPreviewCapability') && revoked.has(key)) return undefined;
				return Reflect.get(target, key, receiver);
			}
		});
		const { container } = render(Page, { props: { data: host } });
		expect(save()).toBeEnabled();
		expect(screen.getByText('WO-17')).toBeVisible();
		expect(screen.getByText('MO-17')).toBeVisible();
		await act(() => { revoked.add('hasPreviewCapability'); });
		expect(screen.queryByRole('button', { name: 'Save component' })).toBeNull();
		expect(container).not.toHaveTextContent('MO-17');
		expect(screen.getByText('WO-17')).toBeVisible();
		await act(() => { revoked.clear(); });
		expect(save()).toBeEnabled();
		await act(() => { revoked.add('access'); });
		expect(screen.queryByRole('button', { name: 'Save component' })).toBeNull();
		expect(container).not.toHaveTextContent('WO-17');
		expect(screen.getByText('MO-17')).toBeVisible();
		expect(bomEdgeAdd).not.toHaveBeenCalled();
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

	it('rejects cloned work orders on a company switch until the snapshot carries the new grant', async () => {
		const { container, rerender } = render(Page, { props: { data: { ...data, snapshot } } });
		expect(screen.getByText('WO-17')).toBeVisible();
		const next = { ...data, activeCompany: { tenantId: 1, companyId: 3 }, access: { ...access, companyId: '3' } };
		const clone = { ...snapshot, workOrder: { ...snapshot.workOrder } };
		await rerender({ data: { ...next, snapshot: clone } });
		expect(save()).toBeEnabled();
		expect(container).not.toHaveTextContent(/WO-17|MO-17/);
		await rerender({ data: { ...next, workOrder: { ...clone.workOrder } } });
		expect(container).not.toHaveTextContent('WO-17');
		for (const scope of [{ ...access, tenantId: 1 }, { ...next.access, tenantId: 2 }]) {
			await rerender({ data: { ...next, snapshot: { ...clone, scope } } });
			expect(container).not.toHaveTextContent('WO-17');
		}
		const fresh = { scope: { ...next.access, tenantId: 1 }, workOrder: { ...clone.workOrder, reference: 'WO-19' } };
		await rerender({ data: { ...next, snapshot: fresh } });
		expect(screen.getByText('WO-19')).toBeVisible();
		await rerender({ data: { ...data, snapshot: clone } });
		expect(container).not.toHaveTextContent('WO-17');
		expect(bomEdgeAdd).not.toHaveBeenCalled();
	});

	it('fences retained and cloned BOM-only records without a live client or consumption grant', async () => {
		const initial = { enabled: true, access, workOrder: snapshot.workOrder };
		const { container, rerender } = render(Page, { props: { data: initial } });
		expect(screen.getByText('WO-17')).toBeVisible();
		const next = { ...initial, access: { ...access, companyId: '3' } };
		await rerender({ data: next });
		expect(container).not.toHaveTextContent('WO-17');
		await rerender({ data: { ...next, workOrder: { ...initial.workOrder } } });
		expect(container).not.toHaveTextContent('WO-17');
		await rerender({ data: {
			...next, scope: next.access, workOrder: { ...initial.workOrder, reference: 'WO-20' }
		} });
		expect(screen.getByText('WO-20')).toBeVisible();
		expect(bomEdgeAdd).not.toHaveBeenCalled();
	});

	it.each([false, true])('preserves the other preview and its edits on revocation (live client: %s)', async live => {
		const both = { ...(live ? data : context), snapshot: { ...snapshot, scope: { ...access, tenantId: 1 } } };
		const consumptionOnly = { ...both, access: undefined };
		const { container, rerender } = render(Page, { props: { data: consumptionOnly } });
		expect(screen.getByText('MO-17')).toBeVisible();
		expect(container).not.toHaveTextContent('WO-17');
		await fireEvent.input(screen.getByLabelText('Consumed'), { target: { value: '4' } });
		await rerender({ data: both });
		expect(screen.getByText('WO-17')).toBeVisible();
		expect(screen.getByText('MO-17')).toBeVisible();
		expect(screen.getByLabelText('Consumed')).toHaveValue('4');
		await fireEvent.input(screen.getByLabelText('Component ID'), { target: { value: 'Wheel' } });
		await rerender({ data: { ...both, hasPreviewCapability: false } });
		expect(container).not.toHaveTextContent('MO-17');
		expect(screen.getByText('WO-17')).toBeVisible();
		expect(screen.getByLabelText('Component ID')).toHaveValue('Wheel');
		await rerender({ data: both });
		expect(screen.getByLabelText('Component ID')).toHaveValue('Wheel');
		await fireEvent.input(screen.getByLabelText('Consumed'), { target: { value: '6' } });
		await rerender({ data: consumptionOnly });
		expect(container).not.toHaveTextContent('WO-17');
		expect(screen.getByText('MO-17')).toBeVisible();
		expect(screen.getByLabelText('Consumed')).toHaveValue('6');
		expect(bomEdgeAdd).not.toHaveBeenCalled();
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
