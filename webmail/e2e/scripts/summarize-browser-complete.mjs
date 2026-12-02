#!/usr/bin/env node

import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

export const PHASES = ['main', 'user-parallel', 'ca', 'csp', 'onboarding', 'meet'];
const TARGET_RUNTIME_MS = 35 * 60 * 1000;

function readOptionalJson(filePath) {
	if (!fs.statSync(filePath, { throwIfNoEntry: false })?.isFile()) {
		return { state: 'missing', data: null };
	}
	try {
		return { state: 'ok', data: JSON.parse(fs.readFileSync(filePath, 'utf8')) };
	} catch (error) {
		return { state: 'invalid', data: null, error: error.message };
	}
}

export function formatDuration(ms) {
	if (!Number.isFinite(ms) || ms < 0) return '-';
	if (ms < 1000) return `${Math.round(ms)}ms`;
	if (ms < 60_000) return `${(ms / 1000).toFixed(1)}s`;
	const totalSeconds = Math.round(ms / 1000);
	const minutes = Math.floor(totalSeconds / 60);
	const seconds = totalSeconds % 60;
	return `${minutes}m ${String(seconds).padStart(2, '0')}s`;
}

function summarizePhase(phase, reportPath, verdictPhase, timingData) {
	const parsed = readOptionalJson(reportPath);
	const timingMs =
		typeof timingData?.phasesMs?.[phase] === 'number' && Number.isFinite(timingData.phasesMs[phase])
			? timingData.phasesMs[phase]
			: typeof timingData?.phasesSeconds?.[phase] === 'number' && Number.isFinite(timingData.phasesSeconds[phase])
				? timingData.phasesSeconds[phase] * 1000
				: null;
	if (parsed.state !== 'ok') {
		return {
			phase,
			state: parsed.state,
			expected: verdictPhase?.expected ?? 0,
			passed: 0,
			skipped: 0,
			failed: 0,
			retryFlakes: 0,
			durationMs: timingMs ?? 0,
		};
	}

	let expected = 0;
	let passed = 0;
	let skipped = 0;
	let failed = 0;
	let retryFlakes = 0;
	let fallbackDurationMs = 0;

	const visitSuites = (suites = []) => {
		for (const suite of suites) {
			for (const spec of suite.specs ?? []) {
				for (const testCase of spec.tests ?? []) {
					expected += 1;
					const results = Array.isArray(testCase.results) ? testCase.results : [];
					const attempts = results.map((result) => result.status);
					for (const result of results) {
						if (typeof result.duration === 'number' && Number.isFinite(result.duration)) {
							fallbackDurationMs += result.duration;
						}
					}
					const status = attempts.includes('passed')
						? 'passed'
						: attempts.length > 0 && attempts.every((attempt) => attempt === 'skipped')
							? 'skipped'
							: 'failed';
					if (status === 'passed') passed += 1;
					else if (status === 'skipped') skipped += 1;
					else failed += 1;

					const hadBadAttemptBeforePass =
						status === 'passed' && attempts.some((attempt) => attempt !== 'passed' && attempt !== 'skipped');
					if (results.length > 1 || hadBadAttemptBeforePass) {
						retryFlakes += 1;
					}
				}
			}
			visitSuites(suite.suites);
		}
	};
	visitSuites(parsed.data?.suites);

	const durationMs =
		timingMs !== null
			? timingMs
			: typeof parsed.data?.stats?.duration === 'number' && Number.isFinite(parsed.data.stats.duration)
				? parsed.data.stats.duration
				: fallbackDurationMs;

	return {
		phase,
		state: expected > 0 ? 'ok' : 'empty',
		expected: verdictPhase?.expected ?? expected,
		passed,
		skipped,
		failed,
		retryFlakes,
		durationMs,
	};
}

function resolveWallClockMs(timingData, phases, wallClockSeconds) {
	if (typeof wallClockSeconds === 'number' && Number.isFinite(wallClockSeconds) && wallClockSeconds >= 0) {
		return wallClockSeconds * 1000;
	}
	const envSeconds = Number(process.env.BROWSER_COMPLETE_WALL_SECONDS);
	if (process.env.BROWSER_COMPLETE_WALL_SECONDS && Number.isFinite(envSeconds) && envSeconds >= 0) {
		return envSeconds * 1000;
	}
	if (timingData) {
		if (typeof timingData.wallClockMs === 'number' && Number.isFinite(timingData.wallClockMs)) {
			return timingData.wallClockMs;
		}
		if (typeof timingData.wallClockSeconds === 'number' && Number.isFinite(timingData.wallClockSeconds)) {
			return timingData.wallClockSeconds * 1000;
		}
	}
	return phases.reduce((acc, item) => acc + item.durationMs, 0);
}

/**
 * Summarize the 6 browser-complete Playwright phase reports and optional
 * verdict/timing metadata into structured counts and GitHub Step Summary Markdown.
 */
export function summarizeBrowserComplete({ resultsDir, wallClockSeconds, requireVerdict = false } = {}) {
	const resolvedDir = resultsDir ?? process.env.BROWSER_COMPLETE_RESULTS_DIR ?? path.resolve('webmail/test-results/browser-complete');
	const verdict = readOptionalJson(path.join(resolvedDir, 'verdict.json'));
	const timing = readOptionalJson(path.join(resolvedDir, 'timing.json'));
	const timingData = timing.state === 'ok' ? timing.data : null;
	const phases = PHASES.map((phase) =>
		summarizePhase(phase, path.join(resolvedDir, `${phase}.json`), verdict.data?.phases?.[phase], timingData),
	);

	const totals = phases.reduce(
		(acc, item) => ({
			expected: acc.expected + item.expected,
			passed: acc.passed + item.passed,
			skipped: acc.skipped + item.skipped,
			failed: acc.failed + item.failed,
			retryFlakes: acc.retryFlakes + item.retryFlakes,
			phaseDurationMs: acc.phaseDurationMs + item.durationMs,
		}),
		{ expected: 0, passed: 0, skipped: 0, failed: 0, retryFlakes: 0, phaseDurationMs: 0 },
	);
	const wallClockMs = resolveWallClockMs(timingData, phases, wallClockSeconds);
	totals.wallClockMs = wallClockMs;

	const allPhasesOk = phases.every((item) => item.state === 'ok');
	const unexpectedDedicatedSkips = phases.some((item) => item.phase !== 'main' && item.skipped > 0);
	const verdictOk =
		verdict.state === 'ok'
			? verdict.data?.status === 'pass'
			: verdict.state === 'missing'
				? !requireVerdict
				: false;
	const status =
		allPhasesOk && verdictOk && !unexpectedDedicatedSkips && totals.failed === 0 && totals.retryFlakes === 0
			? 'PASS'
			: 'FAIL';

	const runtimeWithinBudget = status === 'PASS' && wallClockMs <= TARGET_RUNTIME_MS;
	const zeroRetryFlakes = status === 'PASS' && totals.retryFlakes === 0;

	const rows = phases.map((item) => {
		if (item.state === 'missing' || item.state === 'invalid' || item.state === 'empty') {
			return `| \`${item.phase}\` | ${item.state} | - | - | - | - |`;
		}
		return `| \`${item.phase}\` | ${item.passed} | ${item.skipped} | ${item.failed} | ${item.retryFlakes} | ${formatDuration(item.durationMs)} |`;
	});

	const lines = [
		`## Browser Complete E2E Summary: **${status}**`,
		'',
		`| Phase | Passed | Skipped | Failed | Retry Flakes | Duration |`,
		`| --- | ---: | ---: | ---: | ---: | ---: |`,
		...rows,
		`| **Total** | **${totals.passed}** | **${totals.skipped}** | **${totals.failed}** | **${totals.retryFlakes}** | **${formatDuration(wallClockMs)}** |`,
		'',
		'### Merge-Queue Graduation Criteria (`#707`)',
		`- [${runtimeWithinBudget ? 'x' : ' '}] Total wall-clock runtime within 35m budget (${formatDuration(wallClockMs)} / ${formatDuration(TARGET_RUNTIME_MS)})`,
		`- [${zeroRetryFlakes ? 'x' : ' '}] Zero retry-flakes across all 6 phases (${totals.retryFlakes})`,
		'- [ ] >= 7 consecutive green nightly runs on `main` & human approval (#707)',
		'',
	];

	return {
		status,
		verdictState: verdict.state,
		phases,
		totals,
		graduation: {
			runtimeWithinBudget,
			zeroRetryFlakes,
		},
		markdown: lines.join('\n'),
	};
}

function cli() {
	const args = process.argv.slice(2);
	const requireVerdict = args.includes('--require-verdict');
	const positional = args.filter((arg) => !arg.startsWith('--'));
	const resultsDir = positional[0] ?? process.env.BROWSER_COMPLETE_RESULTS_DIR ?? path.resolve('webmail/test-results/browser-complete');
	const summary = summarizeBrowserComplete({ resultsDir, requireVerdict });
	const summaryFile = process.env.GITHUB_STEP_SUMMARY;
	if (summaryFile) {
		fs.mkdirSync(path.dirname(summaryFile), { recursive: true });
		fs.appendFileSync(summaryFile, `${summary.markdown}\n`);
	}
	process.stdout.write(summary.markdown);
}

if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
	cli();
}
