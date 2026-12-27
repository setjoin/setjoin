import { PHASES, flattenPlaywrightReport } from './playwright-report.mjs';

export function instant(value) {
	const ms = Date.parse(value);
	if (!Number.isFinite(ms)) return NaN;
	const utc = new Date(ms).toISOString();
	return value === utc || value === utc.replace('.000Z', 'Z') ? ms : NaN;
}

function phaseCounts(report, expected, phase, start, elapsed) {
	const tests = flattenPlaywrightReport(report, { requireInitialAttempt: true });
	const stats = report.stats;
	// Keep fractional durations relative to the workflow start to avoid rounding
	// them when adding them to a large Unix timestamp.
	const began = instant(stats?.startTime) - start;
	if (!Array.isArray(report.errors) || report.errors.length || !expected ||
		!(began >= 0 && Number.isFinite(stats.duration) && stats.duration > 0 && began + stats.duration < elapsed + 1000) ||
		stats.flaky !== 0 || stats.unexpected !== 0) return null;
	const seen = new Set();
	let passed = 0;
	for (const test of tests) {
		if (![test.project, test.file, test.title].every((field) => typeof field === 'string' && field.trim()) ||
			![test.line, test.column].every((field) => Number.isSafeInteger(field) && field > 0)) return null;
		const key = JSON.stringify([test.project, test.file, test.line, test.column, test.title]);
		if (seen.has(key) || test.retryFlake || test.status === 'failed') return null;
		seen.add(key);
		if (test.status === 'passed') passed++;
	}
	const skipped = tests.length - passed;
	if (passed === 0 || (phase !== 'main' && skipped !== 0) ||
		tests.length !== expected.expected || passed !== expected.passed || skipped !== expected.skipped ||
		stats.expected !== passed || stats.skipped !== skipped) return null;
	return { passed, skipped, began, duration: stats.duration };
}

// #707 and #797 use the same six original reports in CI and offline.
// The hosted step sees only the matrix. A completed run also supplies
// the workflow bounds and a verified archive index.
export function inspectBrowserMatrix(read, { start, elapsed } = {}) {
	const verdict = read('verdict');
	if (verdict?.status !== 'pass' || verdict.manifest !== 'webmail/e2e/browser-complete-coverage.json' ||
		Object.keys(verdict.phases ?? {}).length !== PHASES.length) {
		return { reason: 'invalid-artifact' };
	}
	const matrixSeconds = read('timing')?.wallClockSeconds;
	if (!Number.isSafeInteger(matrixSeconds) || matrixSeconds <= 0 ||
		(elapsed !== undefined && matrixSeconds > elapsed / 1000)) {
		return { reason: 'invalid-timing' };
	}
	const phases = {};
	let first = Infinity;
	let last = -Infinity;
	let activeMs = 0;
	for (const phase of PHASES) {
		const report = read(phase);
		start ??= instant(report?.stats?.startTime);
		const counts = phaseCounts(report, verdict.phases[phase], phase, start, elapsed ?? matrixSeconds * 1000);
		if (!counts) return { reason: 'invalid-phase:' + phase };
		// The six invocations run serially. Start times have millisecond
		// precision, so only a fractional millisecond can appear to overlap.
		if (counts.began + 1 <= last) return { reason: 'invalid-timing' };
		first = Math.min(first, counts.began);
		last = Math.max(last, counts.began + counts.duration);
		activeMs += counts.duration;
		phases[phase] = { passed: counts.passed, skipped: counts.skipped };
	}
	// The runner subtracts whole-second timestamps. Both the observed span
	// and the sum of all six durations must fit that single rounding margin.
	if (Math.max(last - first, activeMs) >= (matrixSeconds + 1) * 1000) {
		return { reason: 'invalid-timing' };
	}
	return { matrixSeconds, phases };
}
