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

function matchesKey(ref: SearchRef, key: string): boolean {
	const identity = itemKey(ref);
	return identity?.explicit === true && identity.key === key;
}

function canSearchScope(scopeKey: string, page: SearchPage, acl: SearchAclSnapshot): boolean {
	return own(acl, 'scopeKey') === scopeKey && own(acl, 'canSearch') === true
		&& own(page, 'scopeKey') === scopeKey;
}

function snapshotItems<T>(items: readonly T[]): T[] | null {
	const count = items.length;
	const snapshot: T[] = [];
	for (let i = 0; i < count; i++) {
		if (!Object.hasOwn(items, i)) return null;
		snapshot.push(items[i]);
	}
	return snapshot;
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

	const snapshot = snapshotItems<SearchGrant>(decisions);
	if (!snapshot) return { rows: [], facets: [] };
	const hitSnapshot = snapshotItems<SearchHit>(hits);
	if (!hitSnapshot) return { rows: [], facets: [] };
	const grantIdentities = snapshot.map(itemKey);
	const scopeIsCurrent = () => own(acl, 'grants') === decisions && own(page, 'hits') === hits
		&& canSearchScope(scopeKey, page, acl)
		&& decisions.length === snapshot.length && hits.length === hitSnapshot.length;
	const snapshotIsCurrent = () => snapshot.every((grant, i) => itemKey(grant)?.key === grantIdentities[i]?.key)
		&& scopeIsCurrent()
		&& snapshot.every((grant, i) => Object.hasOwn(decisions, i) && decisions[i] === grant)
		&& hitSnapshot.every((hit, i) => Object.hasOwn(hits, i) && hits[i] === hit);

	// A conflicting decision must never be resolved by grant order.
	const grants = new SvelteMap<string, { index: number; version: string; canReadSnippet: boolean } | null>();
	for (const [index, grant] of snapshot.entries()) {
		const identity = grantIdentities[index];
		if (!identity) continue;
		const { key, explicit } = identity;
		const version = !grants.has(key) && explicit && hasOwnRef(grant) && own(grant, 'canReadTitle') === true
			? own(grant, 'version') : undefined;
		grants.set(key, validKey(version)
			? { index, version, canReadSnippet: own(grant, 'canReadSnippet') === true }
			: null);
	}
	if (!snapshotIsCurrent()) return { rows: [], facets: [] };

	const rows: VisibleHit[] = [];
	const counts = new SvelteMap<SearchKind, number>();
	const grantChecks: (() => boolean)[] = [];
	for (const [i, hit] of hitSnapshot.entries()) {
		if (!hit || !hasOwnRef(hit)) continue;
		const identity = itemKey(hit);
		if (!identity?.explicit) continue;
		const { key, kind } = identity;
		const grant = grants.get(key);
		if (!grant || grant.version !== own(hit, 'version')) continue;
		const decision = snapshot[grant.index];
		const readSnippet = grant.canReadSnippet && kind !== 'folder';
		const grantIsCurrent = () => matchesKey(decision, key) && own(decision, 'version') === grant.version
			&& own(decision, 'canReadTitle') === true
			&& (!readSnippet || own(decision, 'canReadSnippet') === true);
		const rowIsCurrent = () => own(hit, 'version') === grant.version && matchesKey(hit, key) && grantIsCurrent()
			&& snapshotIsCurrent() && own(hits, i) === hit && own(decisions, grant.index) === decision;
		if (!rowIsCurrent()) return { rows: [], facets: [] };
		const title = own(hit, 'title');
		if (typeof title !== 'string' || !title.trim()) continue;

		// Consume each grant once. Never copy raw hits, counts or denied fields.
		grants.delete(key);
		let snippet: string | undefined;
		if (readSnippet) {
			if (!rowIsCurrent()) return { rows: [], facets: [] };
			snippet = own(hit, 'snippet');
		}
		grantChecks.push(() => own(hit, 'version') === grant.version && grantIsCurrent());
		rows.push({
			key, kind, title,
			...(typeof snippet === 'string' && snippet.trim() ? { snippet } : {}),
		});
		counts.set(kind, (counts.get(kind) ?? 0) + 1);
	}
	if (!grantChecks.every((check) => check()) || !snapshotIsCurrent()) return { rows: [], facets: [] };

	// Preserve search rank for rows. Equal counts use a locale-independent key.
	const facets = Array.from(counts, ([kind, count]) => ({ kind, count }));
	facets.sort((a, b) => b.count - a.count || (a.kind < b.kind ? -1 : a.kind > b.kind ? 1 : 0));
	return { rows, facets };
}
