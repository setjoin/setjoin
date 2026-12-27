import type { DriveCapability, DriveNodeMeta } from './api';

/** Candidate references carry no display data or authority. */
export interface DiscoveryRef {
	readonly accountId: string;
	readonly spaceId: number;
	readonly nodeId: number;
}

/** Current, viewer-specific facts, including membership after grant changes. */
export interface DiscoveryNode extends DiscoveryRef, Readonly<Pick<DriveNodeMeta,
	'name' | 'kind' | 'parentId' | 'deletedAt' | 'traverseOnly' | 'headVersionId'
>> {
	readonly capabilities: readonly DriveCapability[];
	readonly lastOpenedAtMs: number | null;
	readonly sharedWithMe: boolean;
	readonly sharedByMe: boolean;
	readonly favorite: boolean;
}

export interface DiscoverySource {
	readonly accountId: string;
	readonly references: readonly DiscoveryRef[];
	/** Resolve against one current visibility snapshot per projection. */
	readonly readLive: (ref: DiscoveryRef) => DiscoveryNode | null | undefined;
}

export interface DiscoveryRequest {
	readonly view: 'recent' | 'shared' | 'shares' | 'favorites' | 'search';
	readonly spaceId?: number;
	readonly query?: string;
	readonly limit: number;
	/** Use only within the same view, space and query. */
	readonly after?: DiscoveryRef | null;
}

export interface DiscoveryItem extends DiscoveryRef {
	readonly name: string;
	readonly kind: DriveNodeMeta['kind'];
	readonly parentId: number | null;
	readonly canPreview: boolean;
	readonly canThumbnail: boolean;
}

export interface DiscoveryPage {
	readonly items: readonly DiscoveryItem[];
	readonly total: number;
	readonly next: DiscoveryRef | null;
	readonly restarted: boolean;
}

function validId(id: number): boolean {
	return Number.isSafeInteger(id) && id > 0;
}

function clean(value: string): boolean {
	if (typeof value !== 'string') return false;
	for (let i = 0; i < value.length; i++) {
		const code = value.charCodeAt(i);
		if (code < 32 || (code >= 127 && code <= 159)) return false;
	}
	return true;
}

function fold(text: string): string {
	return text.normalize('NFC').toLowerCase();
}

function sameNode(a: DiscoveryRef, b: DiscoveryRef): boolean {
	return a.accountId === b.accountId && a.spaceId === b.spaceId && a.nodeId === b.nodeId;
}

function inView(node: DiscoveryNode, view: DiscoveryRequest['view']): boolean {
	switch (view) {
		case 'recent':
			return node.lastOpenedAtMs !== null && Number.isSafeInteger(node.lastOpenedAtMs)
				&& node.lastOpenedAtMs >= 0;
		case 'shared': return node.sharedWithMe === true;
		case 'shares': return node.sharedByMe === true;
		case 'favorites': return node.favorite === true;
		case 'search': return true;
		default: return false;
	}
}

const emptyPage: DiscoveryPage = Object.freeze({
	items: Object.freeze([]), total: 0, next: null, restarted: false,
});

/** Rebuild on every read. A removed anchor restarts the page so callers can
 * replace earlier rows without skipping a survivor or retaining a stale name. */
export function projectDiscoveryView(source: DiscoverySource, request: DiscoveryRequest): DiscoveryPage {
	const { accountId } = source;
	const { view, spaceId, query = '', limit, after } = request;
	if (!clean(accountId) || !accountId.trim() || !clean(query) || !validId(limit)
		|| (spaceId !== undefined && !validId(spaceId))
		|| (after && after.accountId !== accountId)) return emptyPage;
	const term = fold(query.trim());
	if (view === 'search' && !term) return emptyPage;

	const seen = new Set<string>();
	const matches: { item: DiscoveryItem; nameKey: string; opened: number }[] = [];
	for (const ref of source.references) {
		if (ref.accountId !== accountId || !validId(ref.spaceId) || !validId(ref.nodeId)
			|| (spaceId !== undefined && ref.spaceId !== spaceId)) continue;
		const key = `${ref.spaceId}:${ref.nodeId}`;
		if (seen.has(key)) continue;
		seen.add(key);

		const identity = Object.freeze({ accountId, spaceId: ref.spaceId, nodeId: ref.nodeId });
		const node = source.readLive(identity);
		if (!node || !sameNode(identity, node) || node.deletedAt !== null || node.traverseOnly !== false
			|| !Array.isArray(node.capabilities) || !node.capabilities.includes('read_metadata')
			|| !inView(node, view)) continue;

		const { name, kind, parentId, headVersionId } = node;
		if (!clean(name) || !name.trim() || (kind !== 'file' && kind !== 'folder')
			|| (parentId !== null && !validId(parentId))) continue;
		const nameKey = fold(name);
		if (!nameKey.includes(term)) continue;
		const canPreview = kind === 'file' && headVersionId !== null && validId(headVersionId)
			&& node.capabilities.includes('preview');
		const item = Object.freeze({ ...identity, name, kind, parentId, canPreview, canThumbnail: canPreview });
		matches.push({ item, nameKey, opened: view === 'recent' ? node.lastOpenedAtMs ?? 0 : 0 });
	}

	matches.sort((a, b) => b.opened - a.opened
		|| (a.nameKey < b.nameKey ? -1 : a.nameKey > b.nameKey ? 1 : 0)
		|| a.item.spaceId - b.item.spaceId || a.item.nodeId - b.item.nodeId);
	const start = after ? matches.findIndex(({ item }) => sameNode(item, after)) + 1 : 0;
	const items = Object.freeze(matches.slice(start, start + limit).map(({ item }) => item));
	const last = items[items.length - 1];
	const next = last && start + items.length < matches.length
		? Object.freeze({ accountId, spaceId: last.spaceId, nodeId: last.nodeId }) : null;
	return Object.freeze({ items, total: matches.length, next, restarted: !!after && start === 0 });
}

/** Suggestions are the first matching page in the same scope, never cached labels. */
export function suggestDiscovery(source: DiscoverySource, request: DiscoveryRequest): readonly DiscoveryItem[] {
	if (!request.query?.trim()) return emptyPage.items;
	return projectDiscoveryView(source, { ...request, after: null }).items;
}
