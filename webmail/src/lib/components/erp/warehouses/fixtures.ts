import type { CompanyScope, StorageLocation, Warehouse, WarehouseRoute, WarehouseSnapshot } from './warehouses';

export const scope: CompanyScope = { tenantId: 't1', companyId: 'c1' };

export function warehouse(id: string, parentId: string | null = null): Warehouse {
	return { ...scope, id, name: id, parentId };
}

export function location(id: string, warehouseId: string, parentId: string | null = null): StorageLocation {
	return { ...scope, id, name: id, warehouseId, parentId };
}

export function route(fromLocationId: string, toLocationId: string): WarehouseRoute {
	return { ...scope, fromLocationId, toLocationId };
}

export const snapshot: WarehouseSnapshot = {
	asOfMs: Date.UTC(2026, 11, 28, 0, 5),
	warehouses: [warehouse('North', 'Central'), warehouse('Central'), warehouse('West')],
	locations: [
		location('Bin 4', 'Central', 'Aisle A'),
		location('Aisle A', 'Central'),
		location('Dock', 'North'),
		location('Shelf', 'North'),
		location('Bay', 'West')
	],
	routes: [route('Bin 4', 'Dock')]
};
