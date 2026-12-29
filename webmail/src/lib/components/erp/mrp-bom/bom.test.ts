import { describe, expect, it } from 'vitest';
import { parseQuantity, planWorkOrder, validateBom, type BomEdge, type WorkOrder } from './bom';

function edge(parentId: string, componentId: string, quantity = 1): BomEdge {
	return { parentId, componentId, quantity };
}

function order(edges: readonly BomEdge[], quantity = 2): WorkOrder {
	return { reference: 'WO-1', productId: 'A', quantity, edges };
}

describe('parseQuantity', () => {
	it('accepts equivalent decimal spellings and rejects lost significant digits', () => {
		expect(parseQuantity('001.5000e-1')).toBe(0.15);
		expect(parseQuantity('1.0000000000000002')).toBe(1.0000000000000002);
		for (const text of ['1.0000000000000001', '9007199254740993', '6e-324']) {
			expect(parseQuantity(text)).toEqual({ ok: false, issue: 'range', path: [] });
		}
	});
});

describe('validateBom', () => {
	it('rejects empty identifiers and self references after trimming', () => {
		expect(validateBom([edge(' ', 'A')])).toMatchObject({ ok: false, issue: 'missingPart' });
		expect(validateBom([edge('A', '')])).toMatchObject({ ok: false, issue: 'missingPart' });
		expect(validateBom([edge(' X ', 'X')])).toEqual({
			ok: false, issue: 'self', path: ['X', 'X']
		});
	});

	it('reports only the closed path, including a back edge below a noncyclic root', () => {
		const edges = [edge('A', 'B'), edge('B', 'C'), edge('C', 'D'), edge('D', ' B ')];
		expect(validateBom(edges)).toEqual({
			ok: false, issue: 'cycle', path: ['B', 'C', 'D', 'B']
		});
	});

	it('detects a return to the root after revisiting a finished subassembly', () => {
		const edges = [
			edge('A', 'B'), edge('B', 'D'), edge('D', 'E'),
			edge('A', 'C'), edge('C', 'D'), edge('C', 'F'), edge('F', ' A ')
		];
		expect(planWorkOrder(order(edges))).toEqual({
			ok: false, issue: 'cycle', path: ['A', 'C', 'F', 'A']
		});
	});

	it('rejects a cycle outside the selected assembly', () => {
		const edges = [edge('A', 'B'), edge('Y', 'Z'), edge('Z', 'Y')];
		expect(planWorkOrder(order(edges))).toEqual({
			ok: false, issue: 'cycle', path: ['Y', 'Z', 'Y']
		});
	});

	it.each([0, -1, NaN, Infinity, -Infinity])('rejects %s on both edges and orders', (quantity) => {
		expect(validateBom([edge('A', 'B', quantity)])).toMatchObject({ ok: false, issue: 'quantity' });
		expect(planWorkOrder(order([], quantity))).toMatchObject({ ok: false, issue: 'quantity' });
	});

	it('finds a late back edge without using the call stack', () => {
		const chain = Array.from({ length: 12000 }, (_, i) => edge(String(i), String(i + 1)));
		expect(validateBom(chain).ok).toBe(true);
		expect(validateBom([...chain, edge('12000', '11999')])).toEqual({
			ok: false, issue: 'cycle', path: ['11999', '12000', '11999']
		});
	});
});

describe('planWorkOrder', () => {
	it('starts an empty BOM at the ordered quantity', () => {
		expect(planWorkOrder(order([]))).toEqual({
			ok: true, parents: ['A'], root: { id: 'A', quantity: 1, required: 2, children: [] }
		});
		expect(planWorkOrder({ ...order([]), productId: ' ' })).toMatchObject({
			ok: false, issue: 'missingPart'
		});
	});

	it('expands a shared component independently on both paths without changing the input', () => {
		const edges = Object.freeze([
			Object.freeze(edge('A', 'B', 3)), edge('A', 'C', 4),
			edge('B', 'D', 0.5), edge('C', 'D', 2), edge('D', 'E', 2)
		]);
		const result = planWorkOrder(Object.freeze(order(edges)));
		expect(result).toMatchObject({
			ok: true,
			parents: ['A', 'B', 'C', 'D', 'E'],
			root: {
				children: [
					{ id: 'B', required: 6, children: [
						{ id: 'D', required: 3, children: [{ id: 'E', required: 6 }] }
					] },
					{ id: 'C', required: 8, children: [
						{ id: 'D', required: 16, children: [{ id: 'E', required: 32 }] }
					] }
				]
			}
		});
	});

	it('multiplies decimal quantities without carrying binary rounding into the next level', () => {
		const edges = [edge('A', 'B', 0.1), edge('B', 'C', 10)];
		expect(planWorkOrder(order(edges, 3))).toMatchObject({
			ok: true,
			root: { children: [{ required: 0.3, children: [{ required: 3 }] }] }
		});
	});

	it('rejects a rounded whole-unit product but keeps an exact product above the same boundary', () => {
		const edges = [edge('A', 'B', 3), edge('B', 'C', 3_002_399_751_580_331)];
		expect(planWorkOrder(order(edges, 1))).toEqual({
			ok: false, issue: 'range', path: ['B', 'C']
		});
		expect(planWorkOrder(order([edge('A', 'B', 2)], 2 ** 52))).toMatchObject({
			ok: true, root: { children: [{ required: 2 ** 53 }] }
		});
	});

	it('rejects overflow and underflow in cumulative requirements', () => {
		for (const quantity of [Number.MAX_VALUE, Number.MIN_VALUE]) {
			expect(planWorkOrder(order([edge('A', 'B', quantity)], quantity))).toMatchObject({
				ok: false, issue: 'range'
			});
		}
	});

	it('counts every occurrence of a shared subassembly toward the preview limit', () => {
		const edges: BomEdge[] = [];
		let parent = 'A';
		for (let i = 1; i <= 9; i++) {
			const shared = `part-${i}`;
			edges.push(
				edge(parent, `left-${i}`), edge(parent, `right-${i}`),
				edge(`left-${i}`, shared), edge(`right-${i}`, shared)
			);
			parent = shared;
		}
		// Nine branching levels expand 28 distinct parts into 2,045 occurrences.
		expect(validateBom(edges).ok).toBe(true);
		expect(planWorkOrder(order(edges))).toEqual({ ok: false, issue: 'tooLarge', path: [] });
	});

	it('bounds preview expansion separately from cycle detection', () => {
		const edges = Array.from({ length: 2000 }, (_, i) => edge('A', String(i)));
		expect(validateBom(edges).ok).toBe(true);
		expect(planWorkOrder(order(edges))).toMatchObject({ ok: false, issue: 'tooLarge' });
		const chain = Array.from({ length: 65 }, (_, i) => edge(String(i), String(i + 1)));
		expect(planWorkOrder({ ...order(chain), productId: '0' })).toMatchObject({
			ok: false, issue: 'tooLarge'
		});
	});
});
