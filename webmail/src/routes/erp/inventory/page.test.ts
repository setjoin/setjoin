import { cleanup, fireEvent, render, screen } from '@testing-library/svelte/svelte5';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { scope, snapshot } from '$lib/components/erp/warehouses/fixtures';
import { setLocale } from '$lib/i18n';
import Page from './+page.svelte';

const fetchSpy = vi.fn<typeof fetch>();
const { companyId, actorId } = scope;
const identityId = 'picker-a';
const identityKey = 'session-a';
const data = {
	enabled: true,
	activeCompanyId: companyId,
	actorId,
	identityId,
	warehouseScope: scope,
	warehouseSnapshot: snapshot,
	moveGrant: { companyId, actorId, canPost: true, revoked: false },
	stock: [{
		companyId, identityId, revoked: false, tracking: 'lot', number: 'LOT-42',
		available: 4, expiresOn: '2030-12-31'
	}],
	valuationCapability: { companyId, identityId, revoked: false },
	countAccess: { activeCompanyId: companyId, identityKey, revoked: false },
	count: {
		companyId, identityKey, countId: 'CC-17', warehouse: 'Central', bin: 'Bin 4',
		sku: 'PART-12', expected: 4, asOf: '2026-12-28T00:05:00Z'
	},
	reorderingScope: { companyId, identityKey, capabilityKey: 'preview', canPreview: true, revoked: false }
} as const;

beforeEach(() => {
	vi.stubGlobal('fetch', fetchSpy.mockClear());
	setLocale('en');
});

afterEach(() => {
	cleanup();
	vi.unstubAllGlobals();
	expect(fetchSpy).not.toHaveBeenCalled();
});

describe('/erp/inventory', () => {
	it('renders nothing by default', () => {
		const { container } = render(Page, { props: {} });
		expect(container.childElementCount).toBe(0);
		expect(container.textContent).toBe('');
	});

	it('keeps scoped controls hidden when only the route is enabled', () => {
		render(Page, { props: { data: { enabled: true } } });
		expect(screen.getByRole('heading', { level: 1, name: 'Inventory' })).toBeInTheDocument();
		expect(screen.getByRole('region', { name: 'Warehouse routing' })).toBeInTheDocument();
		expect(screen.queryByRole('textbox')).toBeNull();
		expect(screen.queryByRole('button')).toBeNull();
	});

	it('renders the six inventory previews with their supplied access and records', () => {
		render(Page, { props: { data } });
		for (const name of [
			'Warehouse routing', 'Stock move ledger', 'Lot and serial selection',
			'Inventory valuation', 'Warehouse cycle count', 'Reordering rule'
		]) {
			expect(screen.getByRole('region', { name })).toBeInTheDocument();
		}
		expect(screen.getByRole('combobox', { name: 'Source location' })).toBeEnabled();
		expect(screen.getByRole('region', { name: 'Lot and serial selection' })).toHaveTextContent('LOT-42');
		expect(screen.getByRole('region', { name: 'Warehouse cycle count' })).toHaveTextContent('CC-17');
	});

	it('hides retained records when the active company changes', async () => {
		const { container, rerender } = render(Page, { props: { data } });
		expect(container).toHaveTextContent('Central');
		await rerender({ data: { ...data, activeCompanyId: 'company-b' } });
		expect(container).not.toHaveTextContent(/Central|LOT-42|CC-17/);
		expect(screen.queryByRole('textbox')).toBeNull();
	});

	it('withdraws all company previews when the active tenant is cleared or omitted', async () => {
		const scoped = { ...data, activeTenantId: scope.tenantId };
		const { container, rerender } = render(Page, { props: { data: scoped } });
		for (const withdrawn of [{ ...data, activeTenantId: null }, data]) {
			expect(container).toHaveTextContent('LOT-42');
			expect(container).toHaveTextContent('CC-17');
			await rerender({ data: withdrawn });
			expect(container).not.toHaveTextContent(/Central|LOT-42|CC-17/);
			expect(screen.queryByRole('textbox')).toBeNull();
			await rerender({ data: scoped });
		}
	});

	it('keeps lots, counts and move drafts with their tenant when company IDs coincide', async () => {
		const scoped = { ...data, activeTenantId: scope.tenantId };
		const { container, rerender } = render(Page, { props: { data: scoped } });
		const reference = () => screen.getByRole('textbox', { name: 'Move reference' });
		await fireEvent.input(reference(), { target: { value: 'MOVE-1' } });
		const next = {
			...data, activeTenantId: 'another-tenant', stock: [...data.stock],
			countAccess: { ...data.countAccess }, moveGrant: { ...data.moveGrant }
		};
		await rerender({ data: next });
		expect(container).not.toHaveTextContent(/LOT-42|CC-17/);
		expect(reference()).toHaveValue('');
		await rerender({ data: { ...next, stock: [{ ...data.stock[0] }], count: { ...data.count } } });
		expect(container).toHaveTextContent('LOT-42');
		expect(container).toHaveTextContent('CC-17');
	});

	it('does not bind an unseen lot from a list containing another tenant’s lot', async () => {
		const scoped = { ...data, activeTenantId: scope.tenantId };
		const { container, rerender } = render(Page, { props: { data: scoped } });
		expect(container).toHaveTextContent('LOT-42');

		const unseen = { ...data.stock[0], number: 'LOT-43' };
		const next = { ...scoped, activeTenantId: 'another-tenant' };
		await rerender({ data: { ...next, stock: [unseen, ...data.stock] } });
		expect(container).not.toHaveTextContent(/LOT-42|LOT-43/);

		await rerender({ data: { ...scoped, stock: [unseen] } });
		expect(container).toHaveTextContent('LOT-43');
		await rerender({ data: { ...next, stock: [unseen] } });
		expect(container).not.toHaveTextContent('LOT-43');
	});

	it('clears all output and discards the move draft when switched off', async () => {
		const { container, rerender } = render(Page, { props: { data } });
		const reference = screen.getByRole('textbox', { name: 'Move reference' });
		await fireEvent.input(reference, { target: { value: 'MOVE-1' } });
		expect(reference).toHaveValue('MOVE-1');

		await rerender({ data: { ...data, enabled: false } });
		expect(container.childElementCount).toBe(0);
		expect(container.textContent).toBe('');

		await rerender({ data });
		expect(screen.getByRole('textbox', { name: 'Move reference' })).toHaveValue('');
	});
});
