import { SvelteMap, SvelteSet } from 'svelte/reactivity';

export interface BomEdge {
	readonly parentId: string;
	readonly componentId: string;
	/** Units of the component per unit of the parent. */
	readonly quantity: number;
}

/** One already-authorized snapshot. CompanyTx owns scope and all persisted decisions. */
export interface WorkOrder {
	readonly reference: string;
	readonly productId: string;
	readonly quantity: number;
	/** Epoch milliseconds. */
	readonly dueAt?: number;
	readonly edges: readonly BomEdge[];
}

export interface BomNode {
	readonly id: string;
	readonly quantity: number;
	readonly required: number;
	readonly children: BomNode[];
}

export type BomFailure = {
	ok: false;
	issue: 'missingPart' | 'quantity' | 'self' | 'cycle' | 'tooLarge' | 'range';
	path: string[];
};

type Graph = Map<string, BomEdge[]>;
type Plan = { ok: true; root: BomNode; parents: string[] } | BomFailure;

function failure(issue: BomFailure['issue'], path: string[] = []): BomFailure {
	return { ok: false, issue, path };
}

function positive(value: number): boolean {
	return Number.isFinite(value) && value > 0;
}

// Normalize decimal and exponent notation without rounding the significant digits.
function decimalParts(text: string) {
	const [base, exponent = '0'] = text.toLowerCase().split('e');
	const [whole, fraction = ''] = base.split('.');
	const digits = (whole + fraction).replace(/^0+/, '');
	let end = digits.length;
	while (end && digits[end - 1] === '0') end--;
	return {
		digits: digits.slice(0, end),
		power: Number(exponent) - fraction.length + (digits.length - end)
	};
}

/** Reject a decimal that would be shown or emitted as a different quantity. */
export function parseQuantity(text: string): number | BomFailure {
	const value = Number(text);
	if (!(value > 0)) return failure('quantity');
	if (!Number.isFinite(value)) return failure('range');
	const input = decimalParts(text);
	const output = decimalParts(String(value));
	return input.digits === output.digits && input.power === output.power ? value : failure('range');
}

function multiplyQuantities(parent: number, factor: number) {
	const a = decimalParts(String(parent));
	const b = decimalParts(String(factor));
	// Both coefficients come from finite numbers, so each has at most 17 digits.
	const product = BigInt(a.digits) * BigInt(b.digits);
	return parseQuantity(`${product}e${a.power + b.power}`);
}

/** Inspect even disconnected subassemblies before expanding the requested root. */
export function validateBom(edges: readonly BomEdge[]): { ok: true; graph: Graph } | BomFailure {
	const graph: Graph = new SvelteMap();
	for (const edge of edges) {
		const parentId = edge.parentId.trim();
		const componentId = edge.componentId.trim();
		if (!parentId || !componentId) return failure('missingPart');
		if (!positive(edge.quantity)) return failure('quantity', [parentId, componentId]);
		if (parentId === componentId) return failure('self', [parentId, componentId]);

		const children = graph.get(parentId) ?? [];
		children.push({ parentId, componentId, quantity: edge.quantity });
		graph.set(parentId, children);
	}

	// Only an edge into the current DFS path closes a cycle. A finished
	// subassembly can be shared by separate branches of the same order.
	const finished = new SvelteSet<string>();
	const active = new SvelteMap<string, number>();
	for (const start of graph.keys()) {
		if (finished.has(start)) continue;
		const stack = [{ id: start, next: 0 }];
		active.set(start, 0);
		while (stack.length) {
			const frame = stack[stack.length - 1];
			const edge = graph.get(frame.id)?.[frame.next++];
			if (!edge) {
				finished.add(frame.id);
				active.delete(frame.id);
				stack.pop();
				continue;
			}
			const child = edge.componentId;
			const index = active.get(child);
			if (index !== undefined) {
				const cycle = stack.slice(index).map(({ id }) => id);
				return failure('cycle', [...cycle, child]);
			}
			if (finished.has(child)) continue;
			active.set(child, stack.length);
			stack.push({ id: child, next: 0 });
		}
	}
	return { ok: true, graph };
}

// A small acyclic graph can expand to exponentially many occurrences.
// Bound the local DOM preview independently of graph validity.
const MAX_NODES = 2000;
const MAX_DEPTH = 64;

export function planWorkOrder(order: WorkOrder): Plan {
	const id = order.productId.trim();
	if (!id) return failure('missingPart');
	if (!positive(order.quantity)) return failure('quantity', [id]);
	const result = validateBom(order.edges);
	if (!result.ok) return result;

	const root: BomNode = { id, quantity: 1, required: order.quantity, children: [] };
	const parents = new SvelteSet([id]);
	const queue = [{ node: root, depth: 0 }];
	for (const { node, depth } of queue) {
		for (const edge of result.graph.get(node.id) ?? []) {
			if (queue.length >= MAX_NODES || depth >= MAX_DEPTH) return failure('tooLarge');
			const required = multiplyQuantities(node.required, edge.quantity);
			if (typeof required !== 'number') return failure('range', [node.id, edge.componentId]);

			const child: BomNode = {
				id: edge.componentId,
				quantity: edge.quantity,
				required,
				children: []
			};
			node.children.push(child);
			parents.add(child.id);
			queue.push({ node: child, depth: depth + 1 });
		}
	}
	return { ok: true, root, parents: [...parents] };
}
