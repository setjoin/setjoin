import { SvelteSet } from 'svelte/reactivity';

type Target = { participantId: number; displayName: string };

export function eligibleHandoffTargets(rows: readonly Target[], self: number | null | undefined): Target[] {
	if (!Array.isArray(rows) || !Number.isSafeInteger(self) || !self || self < 1) return [];
	const seen = new SvelteSet<number>();
	const targets: Target[] = [];
	for (const row of rows) {
		if (!row || !Number.isSafeInteger(row.participantId) || row.participantId < 1 || row.participantId === self) continue;
		if (seen.has(row.participantId)) return [];
		seen.add(row.participantId);
		if (typeof row.displayName === 'string') targets.push(row);
	}
	return targets;
}
