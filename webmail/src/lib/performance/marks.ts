export type SetjoinPerformanceMark =
	| 'public-visible'
	| 'public-interactive'
	| 'shell-visible'
	| 'inbox-list-visible'
	| 'inbox-interactive';

/**
 * Record a product-readiness mark once per document. These names describe
 * useful UI states, not arbitrary timers, and intentionally contain no user
 * or mailbox data.
 */
export function markProductReady(name: SetjoinPerformanceMark): void {
	const timing = globalThis.performance;
	if (typeof timing?.mark !== 'function' || typeof timing.getEntriesByName !== 'function') return;
	if (timing.getEntriesByName(name, 'mark').length > 0) return;
	timing.mark(name);
}

/** Record interactivity after the browser has had one opportunity to paint. */
export function markProductInteractive(name: SetjoinPerformanceMark): () => void {
	if (typeof requestAnimationFrame !== 'function') {
		markProductReady(name);
		return () => {};
	}
	let cancelled = false;
	const frame = requestAnimationFrame(() => {
		if (!cancelled) markProductReady(name);
	});
	return () => {
		cancelled = true;
		if (typeof cancelAnimationFrame === 'function') cancelAnimationFrame(frame);
	};
}
