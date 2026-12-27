import { describe, expect, it, vi } from 'vitest';
import {
	projectDiscoveryView, suggestDiscovery,
	type DiscoveryNode, type DiscoveryRef, type DiscoveryRequest, type DiscoverySource,
} from './discoveryViews';

const ref: DiscoveryRef = { accountId: 'member-a', spaceId: 7, nodeId: 11 };
const file: DiscoveryNode = {
	...ref, name: 'Report.txt', parentId: 4, kind: 'file', headVersionId: 32,
	deletedAt: null, traverseOnly: false, capabilities: ['read_metadata', 'preview'],
	lastOpenedAtMs: 100, sharedWithMe: true, sharedByMe: false, favorite: true,
};
const search: DiscoveryRequest = { view: 'search', query: ' REPORT ', limit: 10 };

function sourceFor(nodes: readonly DiscoveryNode[]): DiscoverySource {
	return {
		accountId: ref.accountId,
		references: nodes,
		readLive: (id) => nodes.find((node) => node.accountId === id.accountId
			&& node.spaceId === id.spaceId && node.nodeId === id.nodeId),
	};
}

describe('Drive discovery (#1002, synthetic)', () => {
	it('deduplicates before lookup in every view and gets the current location from live metadata', () => {
		const stale = { ...ref, name: 'Old title', parentId: 99, sharedByMe: true };
		const readLive = vi.fn((_id: DiscoveryRef) => file);
		const source = { accountId: ref.accountId, references: [stale, ref, ref], readLive };
		for (const view of ['recent', 'shared', 'favorites', 'search'] as const) {
			const page = projectDiscoveryView(source, { ...search, view });
			expect(page).toEqual({
				items: [{ ...ref, name: 'Report.txt', parentId: 4, kind: 'file', canPreview: true, canThumbnail: true }],
				total: 1, next: null, restarted: false,
			});
			expect(Object.isFrozen(page) && Object.isFrozen(page.items) && Object.isFrozen(page.items[0])).toBe(true);
		}
		expect(readLive).toHaveBeenCalledTimes(4);
		expect(readLive).toHaveBeenCalledWith(ref);
		expect(projectDiscoveryView(source, { ...search, query: 'Old' }).total).toBe(0);
		expect(projectDiscoveryView(source, { ...search, view: 'shares' }).total).toBe(0);
	});

	it('separates incoming and outgoing grants even when metadata access survives a revocation', () => {
		let live = file;
		const source = { ...sourceFor([file]), readLive: () => live };
		const count = (view: DiscoveryRequest['view']) => projectDiscoveryView(source, { view, limit: 2 }).total;
		expect(count('shared')).toBe(1);
		live = { ...file, sharedWithMe: false, sharedByMe: true, favorite: false, lastOpenedAtMs: null };
		expect(count('shared')).toBe(0);
		expect(count('shares')).toBe(1);
		expect(count('recent')).toBe(0);
		expect(count('favorites')).toBe(0);
		expect(projectDiscoveryView(source, search).total).toBe(1);
	});

	it('never resolves foreign references or discloses names on denied or mismatched live rows', () => {
		const foreign = { ...ref, accountId: 'member-b' };
		const readLive = vi.fn(() => file);
		projectDiscoveryView({ accountId: ref.accountId, references: [foreign], readLive }, search);
		expect(readLive).not.toHaveBeenCalled();
		const denied: Partial<DiscoveryNode>[] = [
			foreign, { spaceId: 8 }, { nodeId: 30 }, { capabilities: ['preview'] },
			{ deletedAt: '2026-01-01' }, { traverseOnly: true },
		];
		for (const change of denied) {
			const source = {
				accountId: ref.accountId, references: [ref],
				readLive: () => ({
					...file, ...change,
					get name(): string { throw new Error('Denied name was read'); },
				}),
			};
			expect(projectDiscoveryView(source, search)).toEqual(projectDiscoveryView(sourceFor([]), search));
			expect(suggestDiscovery(source, search)).toEqual([]);
		}
	});

	it('rechecks stale results and suggestions on rename, preview loss and full revocation', () => {
		let live: DiscoveryNode | null = file;
		const source = { ...sourceFor([file]), readLive: () => live };
		const previous = projectDiscoveryView(source, search);
		const replay = { ...source, references: previous.items };
		expect(suggestDiscovery(replay, search)).toEqual(previous.items);
		live = { ...file, name: 'Renamed', parentId: null };
		expect(suggestDiscovery(replay, search)).toEqual([]);
		expect(projectDiscoveryView(replay, { ...search, query: 'renamed' }).items[0].parentId).toBeNull();
		live = { ...file, capabilities: ['read_metadata', 'download'] };
		expect(suggestDiscovery(replay, search)[0]).toMatchObject({ canPreview: false, canThumbnail: false });
		live = null;
		for (const view of ['recent', 'shared', 'shares', 'favorites', 'search'] as const) {
			const request = { ...search, view };
			expect(projectDiscoveryView(replay, request)).toEqual(projectDiscoveryView(sourceFor([]), request));
			expect(suggestDiscovery(replay, request)).toEqual([]);
		}
	});

	it('never enables preview or thumbnail for folders or files without a current version', () => {
		const source = sourceFor([{ ...file, kind: 'folder' }, { ...file, nodeId: 12, headVersionId: null }]);
		expect(projectDiscoveryView(source, search).items).toMatchObject([
			{ canPreview: false, canThumbnail: false }, { canPreview: false, canThumbnail: false },
		]);
	});

	it('uses the same scoped, normalized matches for totals, suggestions and each page', () => {
		const nodes = [
			{ ...file, nodeId: 13, name: 'Café Z' }, { ...file, nodeId: 12, name: 'Café A' },
			{ ...file, spaceId: 8, name: 'Café A' }, { ...file, name: 'Café A' },
			{ ...file, nodeId: 14, name: 'Café B', favorite: false },
			{ ...file, nodeId: 15, name: 'Café B', capabilities: [] },
			{ ...file, nodeId: 16, name: 'Tea' },
		];
		const source = sourceFor([...nodes, ...nodes]);
		const request: DiscoveryRequest = { view: 'favorites', spaceId: 7, query: 'CAFE\u0301', limit: 2 };
		const first = projectDiscoveryView(source, request);
		expect(first.total).toBe(3);
		expect(first.items.map((row) => row.nodeId)).toEqual([11, 12]);
		expect(first.next).toEqual({ ...ref, nodeId: 12 });
		expect(Object.isFrozen(first.next)).toBe(true);
		const nextRequest = { ...request, after: first.next };
		const second = projectDiscoveryView(sourceFor([...nodes].reverse()), nextRequest);
		expect(second.total).toBe(3);
		expect(second.items.map((row) => row.nodeId)).toEqual([13]);
		expect(second.next).toBeNull();
		expect(suggestDiscovery(source, nextRequest)).toEqual(first.items);
		const all = projectDiscoveryView(source, { ...request, spaceId: undefined, limit: 10 });
		expect(all.items.map((row) => [row.spaceId, row.nodeId])).toEqual([[7, 11], [7, 12], [8, 11], [7, 13]]);
	});

	it('sorts recent by last open and restarts when the page anchor disappears', () => {
		const newest = { ...file, nodeId: 14, lastOpenedAtMs: 101 };
		const other = { ...file, nodeId: 12 };
		const request: DiscoveryRequest = { view: 'recent', limit: 1 };
		const first = projectDiscoveryView(sourceFor([other, file, newest]), request);
		expect(first.items[0].nodeId).toBe(14);
		const next = { ...request, after: first.next };
		const source = sourceFor([other, file]);
		expect(projectDiscoveryView(source, next)).toEqual({
			...projectDiscoveryView(source, request), restarted: true,
		});
		expect(projectDiscoveryView(source, next).items[0].nodeId).toBe(11);
	});

	it('fails closed on invalid identities, controls, blank search and invalid paging', () => {
		const source = sourceFor([file]);
		for (const change of [
			{ query: ' ' }, { query: 'report\n' }, { spaceId: 0 }, { after: { ...ref, accountId: 'member-b' } },
			{ limit: 0 }, { limit: 1.5 }, { limit: Infinity },
		]) {
			expect(projectDiscoveryView(source, { ...search, ...change }).total).toBe(0);
		}
		expect(suggestDiscovery(source, { view: 'recent', limit: 2 })).toEqual([]);
		expect(projectDiscoveryView(sourceFor([
			{ ...file, accountId: 'member-b' }, { ...file, nodeId: Number.MAX_SAFE_INTEGER + 1 },
			{ ...file, name: 'Report\u007f' },
		]), search).total).toBe(0);
	});
});
