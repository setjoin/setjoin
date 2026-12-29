export function createDeadlineClock() {
	// Keep counting elapsed time from the furthest wall-clock advance, even after rollback.
	let offset = -Infinity;
	return () => {
		const elapsed = Math.floor(performance.now());
		offset = Math.max(offset, Date.now() - elapsed);
		return offset + elapsed;
	};
}
