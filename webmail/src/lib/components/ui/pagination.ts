// Pagination math — kept in a plain module so it is unit-testable without the DOM.

function fmt(n: number): string {
	// Legacy English helper used by unit tests/old callers; the rendered UI localizes via Pagination.svelte.
	return n.toLocaleString('en-US');
}

/** Total number of pages; never less than 1. */
export function pageCount(total: number, pageSize: number): number {
	if (pageSize <= 0) return 1;
	return Math.max(1, Math.ceil(total / pageSize));
}

export interface RangeBounds {
	start: number;
	end: number;
	total: number;
	empty: boolean;
}

/** Inclusive 1-based bounds for the current page; an empty result has the empty flag set. */
export function rangeBounds(page: number, pageSize: number, total: number): RangeBounds {
	if (total <= 0) return { start: 0, end: 0, total: 0, empty: true };
	const start = (page - 1) * pageSize + 1;
	const end = Math.min(page * pageSize, total);
	return { start, end, total, empty: false };
}

/** Legacy English range label ("1–50 of 1,283", en dash) kept for its pure unit tests. */
export function formatRange(page: number, pageSize: number, total: number): string {
	const bounds = rangeBounds(page, pageSize, total);
	if (bounds.empty) return '0 of 0';
	return `${fmt(bounds.start)}–${fmt(bounds.end)} of ${fmt(bounds.total)}`;
}
