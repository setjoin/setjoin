import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { cleanup, fireEvent, render, screen, within } from '@testing-library/svelte/svelte5';
import { tick } from 'svelte';
import { localeCode, setLocale } from '$lib/i18n';
import { route, scope, snapshot } from './fixtures';
import WarehouseRouting from './WarehouseRouting.svelte';

const props = { enabled: true, scope, snapshot };
const network = vi.fn();

beforeEach(() => {
	network.mockClear();
	vi.stubGlobal('fetch', network);
	setLocale('en');
});

afterEach(() => {
	cleanup();
	setLocale('en');
	vi.unstubAllGlobals();
	expect(network).not.toHaveBeenCalled();
});

async function choose(name: string, value: string) {
	await fireEvent.change(screen.getByRole('combobox', { name }), { target: { value } });
}

function timestamp() {
	return new Intl.DateTimeFormat(localeCode(), {
		timeZone: 'UTC', dateStyle: 'medium', timeStyle: 'short', hourCycle: 'h23'
	}).format(snapshot.asOfMs);
}

describe('WarehouseRouting', () => {
	it('renders nothing by default and discards drafts when the gate closes', async () => {
		const { container, rerender } = render(WarehouseRouting, { scope, snapshot });
		expect(container.childElementCount).toBe(0);
		expect(container.textContent).toBe('');
		await rerender({ enabled: true });
		await choose('Source location', 'Dock');
		await rerender({ enabled: false });
		expect(container.childElementCount).toBe(0);
		expect(container.textContent).toBe('');
		await rerender({ enabled: true });
		expect(screen.getByRole('combobox', { name: 'Source location' })).toHaveValue('');
	});

	it('shows both hierarchies and validates the entire preview before adding a route', async () => {
		render(WarehouseRouting, props);
		expect(screen.getByText('Central / North')).toBeVisible();
		expect(screen.getByText('Aisle A / Bin 4')).toBeVisible();
		const routes = screen.getByRole('list', { name: 'Routes' });
		const status = screen.getByRole('status');
		const add = screen.getByRole('button', { name: 'Add to preview' });
		expect(status).toHaveAttribute('aria-live', 'polite');
		expect(status).toHaveAttribute('aria-atomic', 'true');
		expect(status).toHaveTextContent('Please select a source and a destination.');
		expect(add).toBeDisabled();

		await choose('Source location', 'Bin 4');
		expect(status).toHaveTextContent('Please select a destination.');
		await choose('Destination location', 'Bin 4');
		expect(status).toHaveTextContent('two different locations');
		await choose('Destination location', 'Dock');
		expect(status).toHaveTextContent('already exists');
		expect(add).toBeDisabled();
		await choose('Source location', 'Dock');
		await choose('Destination location', 'Bay');
		expect(status).toHaveTextContent('can be added');
		expect(add).toBeEnabled();
		await fireEvent.click(add);
		expect(status).toHaveTextContent('Route added');
		expect(within(routes).getAllByRole('listitem')).toHaveLength(2);
		expect(within(routes).getByText('Preview')).toBeVisible();

		await choose('Source location', 'Bay');
		await choose('Destination location', 'Aisle A');
		expect(status).toHaveTextContent('cycle');
		expect(add).toBeDisabled();
		await fireEvent.click(add);
		expect(within(routes).getAllByRole('listitem')).toHaveLength(2);
		await fireEvent.click(screen.getByRole('button', { name: 'Clear preview' }));
		expect(within(routes).getAllByRole('listitem')).toHaveLength(1);
		expect(screen.getByRole('status')).toBe(status);
		expect(status).toHaveTextContent('Please select a source and a destination.');
		expect(snapshot.routes).toEqual([route('Bin 4', 'Dock')]);
	});

	it('withholds invalid snapshots and clears selections on a company change', async () => {
		const { container, rerender } = render(WarehouseRouting, props);
		const status = screen.getByRole('status');
		await choose('Source location', 'Dock');
		await rerender({ scope: { ...scope, companyId: 'c2' } });
		expect(status).toHaveTextContent('active company');
		expect(container).not.toHaveTextContent(/Central|North|Dock/);
		expect(screen.queryByRole('combobox')).toBeNull();
		await rerender({ scope });
		expect(screen.getByRole('combobox', { name: 'Source location' })).toHaveValue('');

		await rerender({ snapshot: { ...snapshot, routes: [...snapshot.routes, route('Dock', 'Bin 4')] } });
		expect(status).toHaveTextContent('cycle');
		expect(container).not.toHaveTextContent(/Central|Dock/);
		expect(screen.queryByRole('button')).toBeNull();
		await rerender({ snapshot: { ...snapshot, warehouses: [], locations: [], routes: [] } });
		expect(status).toHaveTextContent('No warehouses are available.');
		await rerender({ snapshot: { ...snapshot, locations: [], routes: [] } });
		expect(status).toHaveTextContent('At least two storage locations');
		expect(screen.queryByRole('combobox')).toBeNull();
	});

	it('switches language and UTC dates in place while preserving a blocked draft', async () => {
		render(WarehouseRouting, props);
		const region = screen.getByRole('region', { name: 'Warehouse routing' });
		const status = within(region).getByRole('status');
		expect(region).toHaveAttribute('lang', 'en');
		expect(region).toHaveTextContent(`${timestamp()} UTC`);
		await choose('Source location', 'Dock');
		await choose('Destination location', 'Bin 4');
		expect(status).toHaveTextContent('cycle');

		setLocale('zh');
		await tick();
		expect(region).toHaveAttribute('lang', 'zh');
		expect(region).toHaveTextContent(`${timestamp()} UTC`);
		expect(status).toHaveTextContent('请您检查各段调拨方向');
		expect(screen.getByRole('combobox', { name: '调出库位' })).toHaveValue('Dock');
		expect(screen.getByRole('button', { name: '添加到预览' })).toBeDisabled();

		setLocale('de');
		await tick();
		expect(region).toHaveAttribute('lang', 'de');
		expect(region).toHaveTextContent(`${timestamp()} UTC`);
		expect(status).toHaveTextContent('Bitte prüfen Sie die Richtung');
		expect(screen.getByRole('combobox', { name: 'Ziellagerplatz' })).toHaveValue('Bin 4');
		await choose('Ziellagerplatz', 'Bay');
		expect(status).toHaveTextContent('Sie können diese Route');
		expect(screen.getByRole('button', { name: 'Zur Vorschau hinzufügen' })).toBeEnabled();
	});
});
