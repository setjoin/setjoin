import type { versionProtection } from '$lib/drive/versionProtection';

export type Protection = ReturnType<typeof versionProtection>;

const sources = ['tagged', 'held', 'locked'] as const;

// versionProtection validates the OR against the server result. Keep reported
// protections visible even if the aggregate disagrees or the list is stale.
export function summarizeProtection(protection: Protection) {
	const { confirmed, blocked } = protection;
	function state(active: boolean): 'active' | 'inactive' | 'reported' | 'unknown' {
		if (confirmed) return active ? 'active' : 'inactive';
		return active ? 'reported' : 'unknown';
	}

	return {
		outcome: !confirmed ? 'unconfirmed' : blocked ? 'blocked' : 'clear',
		rows: sources.map(source => ({ source, state: state(protection[source]) })),
	} as const;
}
