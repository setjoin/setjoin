export const ACTION_ORDER = ['block', 'quarantine', 'audit', 'allow'] as const;
export type Action = (typeof ACTION_ORDER)[number];

export interface Policy {
	readonly id: number;
	readonly action: Action;
	readonly priority: number;
	readonly matched: boolean;
}

type Evaluation =
	| { ok: false; error: 'invalidPriority' | 'duplicatePriority' | 'invalidRule'; ids: number[] }
	| { ok: true; ordered: Policy[]; winner: Policy | null };

// Transport reserves slots 0–100 across the entire policy, even for non-matches.
export function evaluatePolicies(rules: readonly Policy[]): Evaluation {
	const priorities = new Map<number, number>();
	const duplicates = new Set<number>();
	for (const rule of rules) {
		if (!ACTION_ORDER.includes(rule.action) || typeof rule.matched !== 'boolean') {
			return { ok: false, error: 'invalidRule', ids: [rule.id] };
		}
		if (!Number.isInteger(rule.priority) || rule.priority < 0 || rule.priority > 100) {
			return { ok: false, error: 'invalidPriority', ids: [rule.id] };
		}
		const previous = priorities.get(rule.priority);
		if (previous !== undefined) {
			duplicates.add(previous);
			duplicates.add(rule.id);
		}
		priorities.set(rule.priority, rule.id);
	}
	if (duplicates.size) {
		return { ok: false, error: 'duplicatePriority', ids: [...duplicates] };
	}

	// Only equal actions use priority. Never let an early allow short-circuit a block.
	const ordered = rules.filter(rule => rule.matched).sort((a, b) =>
		ACTION_ORDER.indexOf(a.action) - ACTION_ORDER.indexOf(b.action) || a.priority - b.priority
	);
	return { ok: true, ordered, winner: ordered[0] ?? null };
}

export const PREVIEW_BYTES = 4096;

// The hex column is lossless. Only printable ASCII reaches the reading column.
export function formatBytes(bytes: Uint8Array): string {
	const lines: string[] = [];
	for (let offset = 0; offset < bytes.length; offset += 16) {
		const row = bytes.subarray(offset, offset + 16);
		const hex = Array.from(row, byte => byte.toString(16).padStart(2, '0')).join(' ');
		const ascii = Array.from(row, byte => byte >= 32 && byte <= 126 ? String.fromCharCode(byte) : '.').join('');
		lines.push(offset.toString(16).padStart(8, '0') + '  ' + hex.padEnd(47) + '  ' + ascii);
	}
	return lines.join('\n');
}
