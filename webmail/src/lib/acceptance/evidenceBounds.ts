export function hasMissingEntry(rows: readonly unknown[]): boolean {
	for (let i = 0; i < rows.length; i++) {
		if (!Object.hasOwn(rows, i) || rows[i] == null) return true;
	}
	return false;
}

export function canIncrement(value: number): boolean {
	return Number.isSafeInteger(value) && value >= 0 && value < Number.MAX_SAFE_INTEGER;
}
