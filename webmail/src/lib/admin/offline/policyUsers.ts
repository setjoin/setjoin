import type { AdminUser } from '$lib/admin/client';

export type SelectableUser = Pick<AdminUser, 'id' | 'email' | 'displayName'>;

export function validateUsers(raw: unknown): SelectableUser[] | null {
	if (!Array.isArray(raw)) return null;
	const seen = new Set<number>();
	const verified: SelectableUser[] = [];
	for (const entry of raw) {
		if (typeof entry !== 'object' || entry === null) return null;
		const record = entry as Record<string, unknown>;
		const id = record.id;
		if (typeof id !== 'number' || !Number.isSafeInteger(id) || id <= 0 || seen.has(id)) {
			return null;
		}
		const email = record.email;
		if (typeof email !== 'string' || email.trim() === '') return null;
		const displayName = record.displayName;
		if (typeof displayName !== 'string') return null;
		seen.add(id);
		verified.push({ id, email, displayName });
	}
	return verified.slice(0, 20);
}
