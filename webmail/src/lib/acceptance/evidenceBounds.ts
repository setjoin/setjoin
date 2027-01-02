export function hasGrant(grants: readonly string[] | undefined, key: string): boolean {
	return Array.isArray(grants) && typeof key === 'string' && key.trim() !== '' && grants.includes(key);
}

export function hasMissingEntry(rows: readonly unknown[]): boolean {
	if (!Array.isArray(rows)) return true;
	for (let i = 0; i < rows.length; i++) {
		if (!Object.hasOwn(rows, i) || rows[i] == null) return true;
	}
	return false;
}

export function canIncrement(value: number): boolean {
	return Number.isSafeInteger(value) && value >= 0 && value < Number.MAX_SAFE_INTEGER;
}
