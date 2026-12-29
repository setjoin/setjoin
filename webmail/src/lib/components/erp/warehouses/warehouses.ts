import { SvelteMap, SvelteSet } from 'svelte/reactivity';

type CompanyRecord = Readonly<{ tenantId: string; companyId: string; revoked: boolean }>;

/** The host binds snapshots to the actor and advances the version when grants change. */
type WarehouseContext = CompanyRecord & Readonly<{ actorId: string; capabilityVersion: number }>;

/** ERP-16 preview only. The host supplies active CompanyTx access independently of the snapshot. */
export type CompanyScope = WarehouseContext & Readonly<{ canPreview: boolean }>;

type HierarchyNode = CompanyRecord & Readonly<{
	id: string;
	name: string;
	parentId: string | null;
}>;

export type Warehouse = HierarchyNode;
export type StorageLocation = HierarchyNode & Readonly<{ warehouseId: string }>;
export type WarehouseRoute = CompanyRecord & Readonly<{
	fromLocationId: string;
	toLocationId: string;
}>;

export type WarehouseSnapshot = WarehouseContext & Readonly<{
	asOfMs: number;
	warehouses: readonly Warehouse[];
	/** Location IDs are unique across the active company. */
	locations: readonly StorageLocation[];
	routes: readonly WarehouseRoute[];
}>;

export type WarehouseIssue =
	| 'revoked'
	| 'invalidData'
	| 'outsideCompany'
	| 'duplicateId'
	| 'warehouseParent'
	| 'warehouseCycle'
	| 'locationParent'
	| 'locationCycle'
	| 'unknownEndpoint'
	| 'sameLocation'
	| 'duplicateRoute'
	| 'routeCycle';

function validText(value: string): boolean {
	return typeof value === 'string' && value.length > 0 && value === value.trim();
}

function inCompany(scope: CompanyScope, row: CompanyRecord): boolean {
	return row.tenantId === scope.tenantId && row.companyId === scope.companyId;
}

type Graph = SvelteMap<string, SvelteSet<string>>;

function connect(graph: Graph, from: string, to: string): boolean {
	let targets = graph.get(from);
	if (!targets) {
		targets = new SvelteSet<string>();
		graph.set(from, targets);
	}
	if (targets.has(to)) return false;
	targets.add(to);
	return true;
}

// Kahn's algorithm also covers disconnected components and deep, unordered input.
function cyclic(graph: Graph): boolean {
	const incoming = new SvelteMap<string, number>();
	for (const [from, targets] of graph) {
		if (!incoming.has(from)) incoming.set(from, 0);
		for (const to of targets) incoming.set(to, (incoming.get(to) ?? 0) + 1);
	}
	const ready: string[] = [];
	for (const [id, count] of incoming) {
		if (count === 0) ready.push(id);
	}
	for (const id of ready) {
		for (const to of graph.get(id) ?? []) {
			const count = (incoming.get(to) ?? 0) - 1;
			incoming.set(to, count);
			if (count === 0) ready.push(to);
		}
	}
	return ready.length !== incoming.size;
}

/** Returns the first blocking issue, or null. No result authorizes a stock movement. */
export function validateWarehouses(
	scope: CompanyScope,
	snapshot: WarehouseSnapshot,
	proposed?: WarehouseRoute
): WarehouseIssue | null {
	if (scope?.revoked !== false || scope.canPreview !== true || snapshot?.revoked !== false ||
		!validText(scope.actorId) || scope.actorId !== snapshot.actorId ||
		!Number.isSafeInteger(scope.capabilityVersion) || scope.capabilityVersion < 0 ||
		scope.capabilityVersion !== snapshot.capabilityVersion) return 'revoked';
	if (!validText(scope.tenantId) || !validText(scope.companyId)) return 'invalidData';
	if (!inCompany(scope, snapshot)) return 'outsideCompany';

	const { warehouses, locations, routes } = snapshot;
	// A single revoked link hides the whole graph, including diagnostics about its structure.
	let malformed = false;
	let outsideCompany = false;
	for (const rows of [warehouses, locations, routes, proposed === undefined ? [] : [proposed]]) {
		if (!Array.isArray(rows)) {
			malformed = true;
			continue;
		}
		for (const row of rows) {
			if (row?.revoked !== false) return 'revoked';
			if (!inCompany(scope, row)) outsideCompany = true;
		}
	}
	if (malformed) return 'invalidData';
	if (outsideCompany) return 'outsideCompany';
	if (!Number.isSafeInteger(snapshot.asOfMs) || Math.abs(snapshot.asOfMs) > 8.64e15) return 'invalidData';

	const sites = new SvelteSet<string>();
	const bins = new SvelteMap<string, StorageLocation>();
	for (const row of warehouses) {
		if (!validText(row.id) || !validText(row.name)) return 'invalidData';
		if (sites.has(row.id)) return 'duplicateId';
		sites.add(row.id);
	}
	const warehouseParents: Graph = new SvelteMap();
	for (const { id, parentId } of warehouses) {
		if (parentId === null) continue;
		if (!sites.has(parentId)) return 'warehouseParent';
		connect(warehouseParents, id, parentId);
	}
	if (cyclic(warehouseParents)) return 'warehouseCycle';

	for (const row of locations) {
		if (!validText(row.id) || !validText(row.name)) return 'invalidData';
		if (bins.has(row.id)) return 'duplicateId';
		if (!sites.has(row.warehouseId)) return 'locationParent';
		bins.set(row.id, row);
	}
	const locationParents: Graph = new SvelteMap();
	for (const { id, parentId, warehouseId } of locations) {
		if (parentId === null) continue;
		if (bins.get(parentId)?.warehouseId !== warehouseId) return 'locationParent';
		connect(locationParents, id, parentId);
	}
	if (cyclic(locationParents)) return 'locationCycle';

	const transfers: Graph = new SvelteMap();
	const replenishment: Graph = new SvelteMap();
	const allRoutes = proposed === undefined ? routes : [...routes, proposed];
	for (const route of allRoutes) {
		const from = bins.get(route.fromLocationId);
		const to = bins.get(route.toLocationId);
		if (!from || !to) return 'unknownEndpoint';
		if (from === to) return 'sameLocation';
		if (!connect(transfers, from.id, to.id)) return 'duplicateRoute';
		// A return leg can use different bins. Parallel outbound legs share one warehouse edge.
		if (from.warehouseId !== to.warehouseId) {
			connect(replenishment, from.warehouseId, to.warehouseId);
		}
	}
	return cyclic(transfers) || cyclic(replenishment) ? 'routeCycle' : null;
}

// Walk validated chains once, including when children arrive before their parents.
function paths(rows: readonly HierarchyNode[]): SvelteMap<string, string> {
	const index = new SvelteMap(rows.map((row): [string, HierarchyNode] => [row.id, row]));
	const labels = new SvelteMap<string, string>();
	for (const row of rows) {
		const branch: HierarchyNode[] = [];
		let node: HierarchyNode | undefined = row;
		while (node && !labels.has(node.id)) {
			branch.push(node);
			node = node.parentId === null ? undefined : index.get(node.parentId);
		}
		let path = node && labels.get(node.id);
		for (const part of branch.reverse()) {
			path = path ? `${path} / ${part.name}` : part.name;
			labels.set(part.id, path);
		}
	}
	return labels;
}

export function warehousePreview(scope: CompanyScope, snapshot: WarehouseSnapshot) {
	const issue = validateWarehouses(scope, snapshot);
	if (issue) return { issue, data: null };

	const sites = paths(snapshot.warehouses);
	const bins = paths(snapshot.locations);
	const labels = new SvelteMap<string, string>();
	const groups = new SvelteMap<string, string[]>();
	for (const { id } of snapshot.warehouses) groups.set(id, []);
	for (const { id, warehouseId } of snapshot.locations) {
		groups.get(warehouseId)?.push(id);
		labels.set(id, `${sites.get(warehouseId)} / ${bins.get(id)}`);
	}
	const warehouses = Array.from(groups, ([id, locations]) => ({ id, name: sites.get(id), locations }));
	const options = Array.from(labels, ([value, label]) => ({ value, label }));
	return { issue: null, data: { scope, snapshot, warehouses, bins, labels, options } };
}
