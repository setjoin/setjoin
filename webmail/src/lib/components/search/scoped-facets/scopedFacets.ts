import { SvelteMap } from 'svelte/reactivity';

const kinds = ['file', 'folder', 'recording', 'transcript'] as const;
export type SearchKind = (typeof kinds)[number];

interface SearchRef {
	readonly kind: SearchKind;
	/** Unique within this kind and scope, including the space or meeting. */
	readonly id: string;
	readonly version: string;
}

export interface SearchHit extends SearchRef {
	readonly title: string;
	readonly snippet?: string;
}

export interface SearchPage {
	readonly scopeKey: string;
	readonly hits: readonly SearchHit[];
}

export interface SearchGrant extends SearchRef {
	readonly canReadTitle: boolean;
	readonly canReadSnippet: boolean;
}

export interface SearchAclSnapshot {
	readonly scopeKey: string;
	readonly canSearch: boolean;
	readonly grants: readonly SearchGrant[];
}

interface VisibleHit {
	readonly key: string;
	readonly kind: SearchKind;
	readonly title: string;
	readonly snippet?: string;
}

interface ScopedResults {
	readonly rows: readonly VisibleHit[];
	readonly facets: readonly { kind: SearchKind; count: number }[];
}

function validKey(value: unknown): value is string {
	return typeof value === 'string' && value.length > 0 && value === value.trim();
}

function itemKey(ref: SearchRef): { key: string; kind: SearchKind; explicit: boolean } | null {
	if (!ref) return null;
	// Inherited keys can invalidate conflicting grants, but can never authorize a hit.
	const ownKind = Object.hasOwn(ref, 'kind');
	const kind = ref.kind;
	if (!kinds.includes(kind)) return null;
	const ownId = Object.hasOwn(ref, 'id');
	const id = ref.id;
	return validKey(id) ? { key: `${kind}:${id}`, kind, explicit: ownKind && ownId } : null;
}

function hasOwnRef(ref: SearchRef): boolean {
	return Object.hasOwn(ref, 'kind') && Object.hasOwn(ref, 'id') && Object.hasOwn(ref, 'version');
}

function own<T extends object, K extends keyof T>(record: T, field: K): T[K] | undefined {
	return Object.hasOwn(record, field) ? record[field] : undefined;
}

function canSearchScope(scopeKey: string, page: SearchPage, acl: SearchAclSnapshot): boolean {
	return own(acl, 'scopeKey') === scopeKey && own(acl, 'canSearch') === true
		&& own(page, 'scopeKey') === scopeKey;
}

/**
 * The caller supplies the active scope independently of both responses and
 * rotates it on viewer, account, query or permission-generation changes.
 * Grants are current server decisions. This projection only controls display.
 */
export function projectScopedFacets(
	scopeKey: string,
	page: SearchPage,
	acl?: SearchAclSnapshot | null,
): ScopedResults {
	if (!validKey(scopeKey) || !acl || !page || !canSearchScope(scopeKey, page, acl)) {
		return { rows: [], facets: [] };
	}
	const decisions = own(acl, 'grants');
	if (!Array.isArray(decisions)) return { rows: [], facets: [] };
	const hits = own(page, 'hits');
	if (!Array.isArray(hits)) return { rows: [], facets: [] };

	// A conflicting decision must never be resolved by grant order.
	const decisionCount = decisions.length;
	const snapshot: SearchGrant[] = [];
	for (let i = 0; i < decisionCount; i++) {
		if (!Object.hasOwn(decisions, i)) return { rows: [], facets: [] };
		snapshot.push(decisions[i]);
	}

	const grants = new SvelteMap<string, Pick<SearchGrant, 'version' | 'canReadSnippet'> | null>();
	for (const grant of snapshot) {
		const identity = itemKey(grant);
		if (!identity) continue;
		const { key, explicit } = identity;
		const version = !grants.has(key) && explicit && hasOwnRef(grant) && own(grant, 'canReadTitle') === true
			? own(grant, 'version') : undefined;
		grants.set(key, validKey(version)
			? { version, canReadSnippet: own(grant, 'canReadSnippet') === true }
			: null);
	}
	if (decisions.length !== decisionCount
		|| snapshot.some((grant, i) => !Object.hasOwn(decisions, i) || decisions[i] !== grant)
		|| own(acl, 'grants') !== decisions || own(page, 'hits') !== hits
		|| !canSearchScope(scopeKey, page, acl)) {
		return { rows: [], facets: [] };
	}

	const rows: VisibleHit[] = [];
	const counts = new SvelteMap<SearchKind, number>();
	for (let i = 0; i < hits.length; i++) {
		if (!Object.hasOwn(hits, i)) return { rows: [], facets: [] };
		const hit = hits[i];
		if (!hit || !hasOwnRef(hit)) continue;
		const identity = itemKey(hit);
		if (!identity?.explicit) continue;
		const { key, kind } = identity;
		const grant = grants.get(key);
		if (!grant || grant.version !== own(hit, 'version')) continue;
		const title = own(hit, 'title');
		if (typeof title !== 'string' || !title.trim()) continue;

		// Consume each grant once. Never copy raw hits, counts or denied fields.
		grants.delete(key);
		const snippet = grant.canReadSnippet && kind !== 'folder' ? own(hit, 'snippet') : undefined;
		rows.push({
			key, kind, title,
			...(typeof snippet === 'string' && snippet.trim() ? { snippet } : {}),
		});
		counts.set(kind, (counts.get(kind) ?? 0) + 1);
	}

	// Preserve search rank for rows. Equal counts use a locale-independent key.
	const facets = Array.from(counts, ([kind, count]) => ({ kind, count }));
	facets.sort((a, b) => b.count - a.count || (a.kind < b.kind ? -1 : a.kind > b.kind ? 1 : 0));
	return { rows, facets };
}
