import type { CompanyScope, StorageLocation, Warehouse, WarehouseRoute, WarehouseSnapshot } from './warehouses';

const company = { tenantId: 't1', companyId: 'c1', revoked: false };
const context = { ...company, actorId: 'keeper-1', capabilityVersion: 1 };
export const scope: CompanyScope = { ...context, canPreview: true };

export function warehouse(id: string, parentId: string | null = null): Warehouse {
	return { ...company, id, name: id, parentId };
}

export function location(id: string, warehouseId: string, parentId: string | null = null): StorageLocation {
	return { ...company, id, name: id, warehouseId, parentId };
}

export function route(fromLocationId: string, toLocationId: string): WarehouseRoute {
	return { ...company, fromLocationId, toLocationId };
}

export const snapshot: WarehouseSnapshot = {
	...context,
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
