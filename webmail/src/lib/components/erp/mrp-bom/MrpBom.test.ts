import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { cleanup, fireEvent, render, screen, within } from '@testing-library/svelte/svelte5';
import { tick } from 'svelte';
import { localeCode, setLocale } from '$lib/i18n';
import MrpBom from './MrpBom.svelte';
import type { WorkOrder } from './bom';

const access = {
	companyId: 'company-a',
	identityKey: 'viewer-a',
	capabilityKey: 'grant-a',
	scopeKey: 'plant-a'
};
const dueAt = Date.UTC(2026, 11, 31, 23, 55);
const workOrder: WorkOrder = {
	reference: 'WO-42',
	productId: 'Cart',
	quantity: 3,
	dueAt,
	edges: [
		{ parentId: 'Cart', componentId: 'Axle', quantity: 2 },
		{ parentId: 'Axle', componentId: 'Wheel', quantity: 2 }
	]
};

const network = vi.fn<typeof fetch>();

beforeEach(() => {
	setLocale('en');
	network.mockClear();
	vi.stubGlobal('fetch', network);
});

afterEach(() => {
	cleanup();
	vi.unstubAllGlobals();
	setLocale('en');
	expect(network).not.toHaveBeenCalled();
});

const component = () => screen.getByLabelText('Component ID');
const quantity = () => screen.getByLabelText('Quantity per assembly');
const add = () => screen.getByRole('button', { name: 'Add component' });

describe('MrpBom preview', () => {
	it('renders nothing unless explicitly enabled and handles an absent order', async () => {
		const view = render(MrpBom, { props: { access, workOrder } });
		expect(view.container.childElementCount).toBe(0);
		expect(view.container.textContent).toBe('');
		await view.rerender({ enabled: true, workOrder: undefined });
		expect(screen.getByRole('status')).toHaveTextContent('Please select a work order.');
		expect(screen.queryByRole('button')).toBeNull();
	});

	it('renders the order as nested lists with cumulative requirements', () => {
		render(MrpBom, { props: { enabled: true, access, workOrder } });
		const tree = screen.getByRole('list', { name: 'Assembly and components' });
		const axles = within(tree).getByText('Axle').closest('li');
		if (!axles) throw new Error('Missing assembly');
		expect(within(axles).getByText('6')).toBeInTheDocument();
		const wheels = within(axles).getByRole('list');
		expect(within(wheels).getByText('Wheel')).toBeInTheDocument();
		expect(within(wheels).getByText('12')).toBeInTheDocument();
	});

	it('preserves significant digits in the root, factors and required quantities', async () => {
		const order = {
			...workOrder,
			quantity: 1_000_000_000_000_001,
			edges: [{ parentId: 'Cart', componentId: 'Axle', quantity: 2 }]
		};
		const view = render(MrpBom, { props: { enabled: true, access, workOrder: order } });
		const tree = screen.getByRole('list', { name: 'Assembly and components' });
		expect(within(tree).getByText('1,000,000,000,000,001')).toBeInTheDocument();
		expect(tree).toHaveTextContent('1,000,000,000,000,001 × 2 =');
		expect(within(tree).getByText('2,000,000,000,000,002')).toBeInTheDocument();

		await view.rerender({ workOrder: { ...workOrder, quantity: 1, edges: [] } });
		await fireEvent.input(component(), { target: { value: 'Rim' } });
		await fireEvent.input(quantity(), { target: { value: '1.0000000000000002' } });
		await fireEvent.click(add());
		const updated = screen.getByRole('list', { name: 'Assembly and components' });
		expect(updated).toHaveTextContent('1 × 1.0000000000000002 =');
		expect(within(updated).getByText('1.0000000000000002')).toBeInTheDocument();
	});

	it('keeps the draft intact when the entered quantity or its product would round', async () => {
		const onPreview = vi.fn<(order: WorkOrder) => void>();
		render(MrpBom, { props: { enabled: true, access, workOrder, onPreview } });
		await fireEvent.input(component(), { target: { value: 'Rim' } });
		for (const value of ['9007199254740993', '3002399751580331']) {
			await fireEvent.input(quantity(), { target: { value } });
			await fireEvent.click(add());
			expect(screen.getByRole('status')).toHaveTextContent('outside the supported range');
			expect(screen.getByRole('status')).toHaveTextContent('Cart → Rim');
			expect(quantity()).toHaveAttribute('aria-invalid', 'true');
			expect(component()).toHaveValue('Rim');
			expect(screen.getAllByRole('listitem')).toHaveLength(3);
			expect(screen.queryByRole('button', { name: 'Undo last addition' })).toBeNull();
			expect(onPreview).not.toHaveBeenCalled();
		}

		await fireEvent.input(quantity(), { target: { value: '0.10' } });
		await fireEvent.click(add());
		expect(screen.getByText('0.3')).toBeInTheDocument();
		expect(onPreview).toHaveBeenCalledTimes(1);
		expect(onPreview).toHaveBeenCalledWith({
			...workOrder,
			edges: [...workOrder.edges, { parentId: 'Cart', componentId: 'Rim', quantity: 0.1 }]
		});
	});

	it('blocks a cyclic snapshot before rendering the tree or enabling additions', () => {
		const edges = [...workOrder.edges, { parentId: 'Wheel', componentId: 'Cart', quantity: 1 }];
		render(MrpBom, { props: { enabled: true, access, workOrder: { ...workOrder, edges } } });
		expect(screen.getByRole('status')).toHaveTextContent('Cart → Axle → Wheel → Cart');
		expect(screen.queryByRole('list')).toBeNull();
		expect(screen.queryByRole('button')).toBeNull();
	});

	it('announces rejected edits and sends the accepted selection before clearing it', async () => {
		const onPreview = vi.fn<(order: WorkOrder) => void>();
		render(MrpBom, { props: { enabled: true, access, workOrder, onPreview } });
		const status = screen.getByRole('status');
		expect(status).toHaveAttribute('aria-live', 'polite');
		expect(status).toHaveTextContent('No cycles detected.');
		await fireEvent.change(screen.getByLabelText('Parent assembly'), { target: { value: 'Wheel' } });
		await fireEvent.input(component(), { target: { value: 'Wheel' } });
		await fireEvent.click(add());
		expect(status).toHaveTextContent('An assembly cannot contain itself.');
		await fireEvent.input(component(), { target: { value: 'Cart' } });
		await fireEvent.click(add());
		expect(status).toHaveTextContent('Cart → Axle → Wheel → Cart');
		expect(component()).toHaveValue('Cart');
		await fireEvent.input(component(), { target: { value: ' Rim ' } });
		await fireEvent.input(quantity(), { target: { value: '0' } });
		await fireEvent.click(add());
		expect(status).toHaveTextContent('Please enter a quantity greater than zero.');
		expect(quantity()).toHaveAttribute('aria-invalid', 'true');
		expect(onPreview).not.toHaveBeenCalled();
		expect(screen.getAllByRole('listitem')).toHaveLength(3);

		await fireEvent.input(quantity(), { target: { value: '1.5' } });
		await fireEvent.click(add());
		expect(status).toHaveTextContent('Component added to the preview.');
		expect(onPreview).toHaveBeenCalledTimes(1);
		expect(onPreview).toHaveBeenCalledWith({
			...workOrder,
			edges: [...workOrder.edges, { parentId: 'Wheel', componentId: 'Rim', quantity: 1.5 }]
		});
		expect(component()).toHaveValue('');
		expect(quantity()).toHaveValue(1);
		expect(screen.getByText('18')).toBeInTheDocument();

		await fireEvent.click(screen.getByRole('button', { name: 'Undo last addition' }));
		expect(status).toHaveTextContent('Last addition removed.');
		expect(onPreview).toHaveBeenLastCalledWith(workOrder);
		expect(screen.queryByText('Rim')).toBeNull();
		expect(workOrder.edges).toHaveLength(2);
	});

	it('updates the section, card title, date and live feedback without losing the draft', async () => {
		render(MrpBom, { props: { enabled: true, access, workOrder } });
		const region = screen.getByRole('region', { name: 'Bill of materials preview' });
		const status = screen.getByRole('status');
		expect(region).toHaveAttribute('lang', 'en');
		await fireEvent.input(component(), { target: { value: 'Spoke' } });
		await fireEvent.input(quantity(), { target: { value: '-1' } });
		await fireEvent.click(add());
		for (const [lang, title, label, error] of [
			['zh', '物料清单预览', '组件编号', '请输入大于零的数量。'],
			['de', 'Stücklistenvorschau', 'Komponenten-ID', 'Bitte geben Sie eine Menge größer als null ein.'],
			['en', 'Bill of materials preview', 'Component ID', 'Please enter a quantity greater than zero.']
		] as const) {
			setLocale(lang);
			await tick();
			expect(region).toHaveAttribute('lang', lang);
			expect(region).toHaveAccessibleName(title);
			expect(within(region).getByRole('heading', { name: title })).toBeInTheDocument();
			const date = new Intl.DateTimeFormat(localeCode(), { timeZone: 'UTC', dateStyle: 'medium' });
			expect(region).toHaveTextContent(date.format(dueAt));
			expect(status).toHaveTextContent(error);
			expect(screen.getByLabelText(label)).toHaveValue('Spoke');
		}
	});

	it.each(['companyId', 'identityKey', 'capabilityKey', 'scopeKey'] as const)(
		'resets all draft state when only %s changes on the same snapshot',
		async (key) => {
			const onPreview = vi.fn<(order: WorkOrder) => void>();
			const view = render(MrpBom, { props: { enabled: true, access, workOrder, onPreview } });
			await fireEvent.input(component(), { target: { value: 'Handle' } });
			await fireEvent.click(add());
			await fireEvent.change(screen.getByLabelText('Parent assembly'), { target: { value: 'Wheel' } });
			await fireEvent.input(component(), { target: { value: 'Cart' } });
			await fireEvent.input(quantity(), { target: { value: '7' } });
			await fireEvent.click(add());

			await view.rerender({ access: { ...access } });
			expect(screen.getByRole('option', { name: 'Handle' })).toBeInTheDocument();
			expect(screen.getByRole('status')).toHaveTextContent('Cart → Axle → Wheel → Cart');
			expect(quantity()).toHaveValue(7);

			await view.rerender({ access: { ...access, [key]: 'changed' } });
			expect(screen.getByText(workOrder.reference)).toBeInTheDocument();
			expect(screen.queryByRole('option', { name: 'Handle' })).toBeNull();
			expect(screen.getAllByRole('listitem')).toHaveLength(3);
			expect(screen.queryByRole('button', { name: 'Undo last addition' })).toBeNull();
			expect(screen.getByLabelText('Parent assembly')).toHaveValue('Cart');
			expect(component()).toHaveValue('');
			expect(quantity()).toHaveValue(1);
			expect(screen.getByRole('status')).toHaveTextContent('No cycles detected.');
			expect(onPreview).toHaveBeenCalledTimes(1);
		}
	);

	it('shows only an opaque status on revocation and starts fresh after a new grant', async () => {
		const onPreview = vi.fn<(order: WorkOrder) => void>();
		const view = render(MrpBom, { props: { enabled: true, access, workOrder, onPreview } });
		await fireEvent.input(component(), { target: { value: 'Handle' } });
		await fireEvent.click(add());
		await fireEvent.input(component(), { target: { value: 'Pending' } });

		await view.rerender({ access: 'revoked' });
		expect(screen.getByRole('status')).toHaveTextContent('Preview unavailable.');
		expect(view.container.innerHTML).not.toMatch(/WO-42|Cart|Axle|Wheel|Handle|Pending|2026|company-a|viewer-a|grant-a|plant-a/);
		expect(screen.queryByRole('list')).toBeNull();
		expect(screen.queryByRole('button')).toBeNull();
		expect(screen.queryByRole('combobox')).toBeNull();
		expect(screen.queryByRole('textbox')).toBeNull();
		expect(screen.queryByRole('spinbutton')).toBeNull();

		await view.rerender({ access });
		expect(screen.getByText(workOrder.reference)).toBeInTheDocument();
		expect(screen.queryByText('Handle')).toBeNull();
		expect(component()).toHaveValue('');
		expect(onPreview).toHaveBeenCalledTimes(1);
	});

	it('withholds a cached order when the access context is absent or incomplete', async () => {
		const view = render(MrpBom, { props: { enabled: true, workOrder } });
		expect(screen.getByRole('status')).toHaveTextContent('Preview unavailable.');
		expect(screen.queryByText(workOrder.reference)).toBeNull();
		await view.rerender({ access: { ...access, identityKey: ' ' } });
		expect(screen.getByRole('status')).toHaveTextContent('Preview unavailable.');
		expect(screen.queryByText(workOrder.reference)).toBeNull();
	});

	it('hides the cached order and discards the draft on a non-string company key', async () => {
		const view = render(MrpBom, { props: { enabled: true, access, workOrder } });
		await fireEvent.input(component(), { target: { value: 'Pending' } });

		// Simulate a malformed grant crossing the host boundary.
		await view.rerender({ access: { ...access, companyId: 42 as unknown as string } });
		expect(screen.getByRole('status')).toHaveTextContent('Preview unavailable.');
		expect(screen.queryByText(workOrder.reference)).toBeNull();
		expect(screen.queryByRole('list')).toBeNull();
		expect(screen.queryByRole('textbox')).toBeNull();

		await view.rerender({ access });
		expect(component()).toHaveValue('');
	});

	it('discards local edits on snapshot replacement and when disabled', async () => {
		const view = render(MrpBom, { props: { enabled: true, access, workOrder } });
		await fireEvent.input(component(), { target: { value: 'Handle' } });
		await fireEvent.click(add());
		expect(screen.getAllByRole('listitem')).toHaveLength(4);
		await view.rerender({ workOrder: { ...workOrder, edges: [] } });
		expect(screen.getAllByRole('listitem')).toHaveLength(1);
		expect(screen.queryByText('Handle')).toBeNull();
		await fireEvent.input(component(), { target: { value: 'Draft' } });
		await view.rerender({ enabled: false });
		expect(view.container.childElementCount).toBe(0);
		expect(view.container.textContent).toBe('');
		await view.rerender({ enabled: true });
		expect(component()).toHaveValue('');
	});
});
