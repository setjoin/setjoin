import { cleanup, fireEvent, render, screen, within } from '@testing-library/svelte/svelte5';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { setLocale } from '$lib/i18n';
import Page from './+page.svelte';

const activeCompany = { tenantId: 1, companyId: 2 };
const identityKey = 'operator';
const data = {
	enabled: true,
	access: { companyId: '2', identityKey, capabilityKey: 'production', scopeKey: 'plant' },
	workOrder: {
		reference: 'WO-42', productId: 'Cart', quantity: 3,
		edges: [
			{ parentId: 'Cart', componentId: 'Axle', quantity: 2 },
			{ parentId: 'Axle', componentId: 'Wheel', quantity: 2 }
		]
	},
	identityKey,
	hasPreviewCapability: true,
	activeCompany,
	order: {
		...activeCompany, orderId: 'MO-42', state: 'released', asOf: '2026-01-01', currency: 'USD',
		materials: [
			{ ...activeCompany, materialId: 'Wheel', unit: 'pc', available: 20n, unitCostMinor: 50n, currency: 'USD' },
			{ ...activeCompany, materialId: 'Pin', unit: 'pc', available: 20n, unitCostMinor: 5n, currency: 'USD' }
		]
	}
} as const;

const network = vi.fn<typeof fetch>();

beforeEach(() => {
	setLocale('en');
	vi.stubGlobal('fetch', network.mockClear());
});

afterEach(() => {
	cleanup();
	vi.unstubAllGlobals();
	expect(network).not.toHaveBeenCalled();
});

describe('manufacturing route', () => {
	it('renders nothing by default or with a non-boolean flag', async () => {
		const { container, rerender } = render(Page, { props: {} });
		expect(container.childElementCount).toBe(0);
		expect(container.textContent).toBe('');

		await rerender({ data: { ...data, enabled: 'true' } });
		expect(container.childElementCount).toBe(0);
		expect(container.textContent).toBe('');
	});

	it('mounts both previews without granting access to cached orders', () => {
		render(Page, { props: { data: { enabled: true, workOrder: data.workOrder, order: data.order } } });
		expect(screen.getByRole('region', { name: 'Bill of materials preview' })).toBeVisible();
		expect(screen.getByRole('region', { name: 'Raw material consumption' })).toBeVisible();
		expect(screen.queryByText('WO-42')).toBeNull();
		expect(screen.queryByText('MO-42')).toBeNull();
	});

	it('shows multi-level requirements and rolls up consumed material costs locally', async () => {
		render(Page, { props: { data } });
		expect(screen.getByText('WO-42')).toBeVisible();
		const tree = screen.getByRole('list', { name: 'Assembly and components' });
		expect(within(tree).getByText('Wheel')).toBeVisible();
		expect(within(tree).getByText('12')).toBeVisible();

		expect(screen.getByText('MO-42')).toBeVisible();
		for (const [material, value] of [['Wheel', '12'], ['Pin', '6']]) {
			const group = screen.getByRole('group', { name: material });
			const field = within(group).getByRole('textbox', { name: 'Consumed' });
			await fireEvent.input(field, { target: { value } });
		}
		const costs = screen.getByRole('region', { name: 'Raw material consumption' });
		expect(within(costs).getByRole('status')).toHaveTextContent(/Total material cost\s*630/);
	});

	it('clears both previews when disabled even if the orders remain cached', async () => {
		const { container, rerender } = render(Page, { props: { data } });
		expect(screen.getByRole('heading', { name: 'Manufacturing' })).toBeVisible();
		await rerender({ data: { ...data, enabled: false } });
		expect(container.childElementCount).toBe(0);
		expect(container.textContent).toBe('');
	});
});
