import { describe, expect, it } from 'vitest';
import { location, route, scope, snapshot, warehouse } from './fixtures';
import { validateWarehouses, warehousePreview } from './warehouses';

describe('warehouse hierarchy and storage locations', () => {
	it('resolves unordered parents without modifying input or projecting unrelated records', () => {
		const before = structuredClone(snapshot);
		const { data } = warehousePreview(scope, snapshot);
		expect(data?.labels.get('Bin 4')).toBe('Central / Aisle A / Bin 4');
		expect(data?.labels.get('Dock')).toBe('Central / North / Dock');
		expect(data?.warehouses[0].locations).toEqual(['Dock', 'Shelf']);
		expect(snapshot).toEqual(before);
	});

	it('rejects empty identifiers, ambiguous IDs, malformed dates and dangling links', () => {
		const { warehouses, locations } = snapshot;
		expect(validateWarehouses({ ...scope, companyId: ' ' }, snapshot)).toBe('invalidData');
		expect(validateWarehouses(scope, { ...snapshot, asOfMs: Infinity })).toBe('invalidData');
		expect(validateWarehouses(scope, { ...snapshot, warehouses: [warehouse('')] })).toBe('invalidData');
		expect(validateWarehouses(scope, { ...snapshot, warehouses: [...warehouses, warehouse('West')] }))
			.toBe('duplicateId');
		expect(validateWarehouses(scope, { ...snapshot, locations: [...locations, location('Dock', 'West')] }))
			.toBe('duplicateId');
		expect(validateWarehouses(scope, { ...snapshot, warehouses: [warehouse('West', 'Missing')] }))
			.toBe('warehouseParent');
		for (const row of [location('X', 'Missing'), location('X', 'West', 'Missing'), location('X', 'West', 'Dock')]) {
			expect(validateWarehouses(scope, { ...snapshot, locations: [...locations, row] })).toBe('locationParent');
		}
	});

	it('rejects self-parenting and cycles even in a disconnected branch', () => {
		for (const branch of [[warehouse('A', 'A')], [warehouse('A', 'B'), warehouse('B', 'C'), warehouse('C', 'A')]]) {
			const warehouses = [...snapshot.warehouses, ...branch];
			expect(warehousePreview(scope, { ...snapshot, warehouses })).toEqual({ issue: 'warehouseCycle', data: null });
		}
		for (const branch of [[location('A', 'West', 'A')], [location('A', 'West', 'B'), location('B', 'West', 'A')]]) {
			const locations = [...snapshot.locations, ...branch];
			expect(validateWarehouses(scope, { ...snapshot, locations })).toBe('locationCycle');
		}
	});

	it('checks deep hierarchies without recursive calls', () => {
		const warehouses = Array.from({ length: 12000 }, (_, i) => warehouse(String(i), i ? String(i - 1) : null));
		expect(validateWarehouses(scope, { ...snapshot, warehouses, locations: [], routes: [] })).toBeNull();
	});

	it('requires explicit, current access even for an empty snapshot', () => {
		const empty = { ...snapshot, warehouses: [], locations: [], routes: [] };
		const tombstone = { issue: 'revoked', data: null };
		for (const change of [{ actorId: '' }, { capabilityVersion: -1 }, { capabilityVersion: 1.5 }]) {
			expect(warehousePreview({ ...scope, ...change }, { ...empty, ...change })).toEqual(tombstone);
		}
		expect(warehousePreview({ ...scope, canPreview: false }, empty)).toEqual(tombstone);
		expect(warehousePreview({ ...scope, revoked: true }, empty)).toEqual(tombstone);
		expect(warehousePreview(scope, { ...empty, revoked: true })).toEqual(tombstone);
		expect(warehousePreview(scope, { ...empty, companyId: 'c2' })).toEqual({ issue: 'outsideCompany', data: null });
	});

	it('withholds structural errors and labels when any link is revoked', () => {
		const broken = { ...snapshot, warehouses: [warehouse('West', 'Missing')] };
		const revoked = { ...route('Dock', 'Bay'), revoked: true };
		expect(warehousePreview(scope, { ...broken, routes: [...snapshot.routes, revoked] }))
			.toEqual({ issue: 'revoked', data: null });
		expect(validateWarehouses(scope, snapshot, revoked)).toBe('revoked');
	});

	it.each(['warehouses', 'locations', 'routes'])('prioritizes revocation when %s is missing', missing => {
		const input = structuredClone(snapshot);
		Reflect.deleteProperty(input, missing);
		expect(warehousePreview(scope, input)).toEqual({ issue: 'invalidData', data: null });

		const revoked = { ...route('Dock', 'Bay'), revoked: true };
		expect(validateWarehouses(scope, input, revoked)).toBe('revoked');
		const change = missing === 'routes'
			? { warehouses: [{ ...warehouse('West'), revoked: true }] }
			: { routes: [revoked] };
		expect(warehousePreview(scope, { ...input, ...change })).toEqual({ issue: 'revoked', data: null });
	});

	it('fails closed when revocation evidence is absent', () => {
		const input = structuredClone(snapshot);
		Reflect.deleteProperty(input.locations[0], 'revoked');
		expect(warehousePreview(scope, input)).toEqual({ issue: 'revoked', data: null });
		const active = { ...scope };
		Reflect.deleteProperty(active, 'revoked');
		expect(warehousePreview(active, snapshot)).toEqual({ issue: 'revoked', data: null });
	});

	it.each([{ companyId: 'c2' }, { tenantId: 't2' }])('fails closed on foreign scope %o', foreign => {
		const { warehouses, locations, routes } = snapshot;
		for (const input of [
			{ ...snapshot, warehouses: [{ ...warehouses[0], ...foreign }, ...warehouses.slice(1)] },
			{ ...snapshot, locations: [{ ...locations[0], ...foreign }, ...locations.slice(1)] },
			{ ...snapshot, routes: [{ ...routes[0], ...foreign }] }
		]) {
			expect(warehousePreview(scope, input)).toEqual({ issue: 'outsideCompany', data: null });
		}
		expect(validateWarehouses({ ...scope, ...foreign }, snapshot)).toBe('outsideCompany');
		expect(validateWarehouses(scope, snapshot, { ...route('Dock', 'Bay'), ...foreign })).toBe('outsideCompany');
	});
});

describe('directed routes', () => {
	it('accepts local transfers, parallel warehouse legs and converging paths', () => {
		const routes = [...snapshot.routes, route('Aisle A', 'Shelf'), route('Dock', 'Shelf'), route('Shelf', 'Bay')];
		expect(validateWarehouses(scope, { ...snapshot, routes }, route('Bin 4', 'Bay'))).toBeNull();
	});

	it('blocks missing, identical and duplicate endpoints', () => {
		expect(validateWarehouses(scope, snapshot, route('Missing', 'Bay'))).toBe('unknownEndpoint');
		expect(validateWarehouses(scope, snapshot, route('Dock', 'Missing'))).toBe('unknownEndpoint');
		expect(validateWarehouses(scope, snapshot, route('Dock', 'Dock'))).toBe('sameLocation');
		expect(validateWarehouses(scope, snapshot, route('Bin 4', 'Dock'))).toBe('duplicateRoute');
	});

	it('rejects existing and proposed location cycles within a single warehouse', () => {
		const routes = [route('Shelf', 'Dock')];
		const back = route('Dock', 'Shelf');
		expect(validateWarehouses(scope, { ...snapshot, routes }, back)).toBe('routeCycle');
		expect(validateWarehouses(scope, { ...snapshot, routes: [...routes, back] })).toBe('routeCycle');
	});

	it('detects indirect returns even when inbound and outbound locations differ', () => {
		const routes = [...snapshot.routes, route('Dock', 'Bay')];
		const input = { ...snapshot, routes };
		expect(validateWarehouses(scope, input, route('Bay', 'Bin 4'))).toBe('routeCycle');
		expect(validateWarehouses(scope, input, route('Bay', 'Aisle A'))).toBe('routeCycle');
		expect(routes).toHaveLength(2);
	});
});
