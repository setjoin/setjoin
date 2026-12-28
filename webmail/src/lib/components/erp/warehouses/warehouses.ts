/** ERP-16 preview only. The host supplies the active CompanyTx scope independently of the rows. */
export type CompanyScope = Readonly<{ tenantId: string; companyId: string }>;

type HierarchyNode = CompanyScope & Readonly<{
	id: string;
	name: string;
	parentId: string | null;
}>;

export type Warehouse = HierarchyNode;
export type StorageLocation = HierarchyNode & Readonly<{ warehouseId: string }>;
export type WarehouseRoute = CompanyScope & Readonly<{
	fromLocationId: string;
	toLocationId: string;
}>;

export type WarehouseSnapshot = Readonly<{
	asOfMs: number;
	warehouses: readonly Warehouse[];
	/** Location IDs are unique across the active company. */
	locations: readonly StorageLocation[];
	routes: readonly WarehouseRoute[];
}>;

export type WarehouseIssue =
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

function inScope(scope: CompanyScope, row: CompanyScope): boolean {
	return row?.tenantId === scope.tenantId && row.companyId === scope.companyId;
}

type Graph = Map<string, Set<string>>;

function connect(graph: Graph, from: string, to: string): boolean {
	let targets = graph.get(from);
	if (!targets) {
		targets = new Set();
		graph.set(from, targets);
	}
	if (targets.has(to)) return false;
	targets.add(to);
	return true;
}

// Kahn's algorithm also covers disconnected components and deep, unordered input.
function cyclic(graph: Graph): boolean {
	const incoming = new Map<string, number>();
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
	if (!validText(scope?.tenantId) || !validText(scope.companyId) ||
		!Number.isSafeInteger(snapshot?.asOfMs) || Math.abs(snapshot.asOfMs) > 8.64e15) return 'invalidData';

	const { warehouses, locations, routes } = snapshot;
	if (![warehouses, locations, routes].every(Array.isArray)) return 'invalidData';
	const sites = new Set<string>();
	const bins = new Map<string, StorageLocation>();
	for (const row of warehouses) {
		if (!inScope(scope, row)) return 'outsideCompany';
		if (!validText(row.id) || !validText(row.name)) return 'invalidData';
		if (sites.has(row.id)) return 'duplicateId';
		sites.add(row.id);
	}
	const warehouseParents: Graph = new Map();
	for (const { id, parentId } of warehouses) {
		if (parentId === null) continue;
		if (!sites.has(parentId)) return 'warehouseParent';
		connect(warehouseParents, id, parentId);
	}
	if (cyclic(warehouseParents)) return 'warehouseCycle';

	for (const row of locations) {
		if (!inScope(scope, row)) return 'outsideCompany';
		if (!validText(row.id) || !validText(row.name)) return 'invalidData';
		if (bins.has(row.id)) return 'duplicateId';
		if (!sites.has(row.warehouseId)) return 'locationParent';
		bins.set(row.id, row);
	}
	const locationParents: Graph = new Map();
	for (const { id, parentId, warehouseId } of locations) {
		if (parentId === null) continue;
		if (bins.get(parentId)?.warehouseId !== warehouseId) return 'locationParent';
		connect(locationParents, id, parentId);
	}
	if (cyclic(locationParents)) return 'locationCycle';

	const transfers: Graph = new Map();
	const replenishment: Graph = new Map();
	for (const route of proposed === undefined ? routes : [...routes, proposed]) {
		if (!inScope(scope, route)) return 'outsideCompany';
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
function paths(rows: readonly HierarchyNode[]): Map<string, string> {
	const index = new Map(rows.map(row => [row.id, row]));
	const labels = new Map<string, string>();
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
	const labels = new Map<string, string>();
	const groups = new Map<string, string[]>();
	for (const { id } of snapshot.warehouses) groups.set(id, []);
	for (const { id, warehouseId } of snapshot.locations) {
		groups.get(warehouseId)?.push(id);
		labels.set(id, `${sites.get(warehouseId)} / ${bins.get(id)}`);
	}
	const warehouses = Array.from(groups, ([id, locations]) => ({ id, name: sites.get(id), locations }));
	const options = Array.from(labels, ([value, label]) => ({ value, label }));
	return { issue: null, data: { scope, snapshot, warehouses, bins, labels, options } };
}
