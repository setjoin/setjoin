import { SvelteMap, SvelteSet } from 'svelte/reactivity';

/** An ambiguous ID cannot identify any of its candidates, even the first one. */
export function uniqueBindings<T>(items: readonly T[], key: (item: T) => string): T[] {
	const byId = new SvelteMap<string, T | null>();
	for (const item of items) {
		const id = key(item);
		if (typeof id !== 'string' || !id.trim()) continue;
		byId.set(id, byId.has(id) ? null : item);
	}
	return [...byId.values()].filter((item): item is T => item !== null);
}

export function uniqueRevisionIds(ids: readonly number[]) {
	const valid = ids.filter(id => Number.isSafeInteger(id) && id >= 0);
	return new SvelteSet(uniqueBindings(valid, String));
}
