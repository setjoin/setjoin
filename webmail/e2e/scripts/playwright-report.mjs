export const PHASES = ['main', 'user-parallel', 'ca', 'csp', 'onboarding', 'meet'];

function normalizeFile(file) {
	if (typeof file !== 'string') return '';
	return file.replaceAll('\\', '/').replace(/^\.\//, '');
}

/**
 * Flatten a Playwright JSON report into per-test records with normalized
 * file paths, status, attempts, duration, and retry-flake flags.
 */
export function flattenPlaywrightReport(report, { listed = false, allowEmpty = false, requireInitialAttempt = false } = {}) {
	const tests = [];
	const visit = (suites = []) => {
		for (const suite of suites) {
			for (const spec of suite.specs ?? []) {
				for (const testCase of spec.tests ?? []) {
					const results = Array.isArray(testCase.results) ? testCase.results : [];
					const attempts = results.map((result) => result.status);
					let durationMs = 0;
					for (const result of results) {
						if (typeof result.duration === 'number' && Number.isFinite(result.duration)) {
							durationMs += result.duration;
						}
					}
					const status = listed
						? 'listed'
						: attempts.includes('passed')
							? 'passed'
							: attempts.length > 0 && attempts.every((attempt) => attempt === 'skipped')
								? 'skipped'
								: 'failed';
					const hadBadAttemptBeforePass =
						status === 'passed' && attempts.some((attempt) => attempt !== 'passed' && attempt !== 'skipped');
					const retryFlake = !listed && (
						results.length > 1 || hadBadAttemptBeforePass || (requireInitialAttempt && results[0]?.retry !== 0)
					);

					tests.push({
						file: normalizeFile(spec.file),
						line: Number.isSafeInteger(spec.line) ? spec.line : 0,
						column: Number.isSafeInteger(spec.column) ? spec.column : 0,
						title: spec.title,
						project: testCase.projectName ?? testCase.projectId,
						status,
						attempts,
						skipReasons: (testCase.annotations ?? [])
							.filter(({ type }) => type === 'skip')
							.map(({ description }) => description),
						durationMs,
						retryFlake,
						id: testCase.id ?? spec.id,
					});
				}
			}
			visit(suite.suites);
		}
	};
	visit(report?.suites);
	if (!allowEmpty && tests.length === 0) {
		throw new Error('Playwright report contains no tests');
	}
	return tests;
}
