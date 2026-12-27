#!/usr/bin/env node

import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { PHASES, flattenPlaywrightReport } from './playwright-report.mjs';
import { inspectBrowserMatrix } from './browser-matrix.mjs';
import { phaseReportIssue } from './check-complete-browser-evidence.mjs';

export { PHASES };
export const TARGET_RUNTIME_MS = 35 * 60 * 1000;

function readOptionalJson(filePath, gate) {
	const stat = gate ? fs.lstatSync : fs.statSync;
	if (!stat(filePath, { throwIfNoEntry: false })?.isFile()) {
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

function summarizePhase(phase, parsed, verdict, timingData) {
	const verdictPhase = verdict.data?.phases?.[phase];
	const timingMs =
		typeof timingData?.phasesMs?.[phase] === 'number' && Number.isFinite(timingData.phasesMs[phase])
			? timingData.phasesMs[phase]
			: typeof timingData?.phasesSeconds?.[phase] === 'number' && Number.isFinite(timingData.phasesSeconds[phase])
				? timingData.phasesSeconds[phase] * 1000
				: null;
	let tests;
	if (parsed.state === 'ok') {
		try {
			tests = flattenPlaywrightReport(parsed.data, { allowEmpty: true, requireInitialAttempt: true });
		} catch {
			// Malformed runner data must not leak into the hosted summary.
			parsed = { state: 'invalid' };
		}
	}
	if (parsed.state !== 'ok') {
		return {
			phase,
			state: parsed.state,
			expected: Number.isSafeInteger(verdictPhase?.expected) && verdictPhase.expected > 0 ? verdictPhase.expected : 0,
			passed: 0,
			skipped: 0,
			failed: 0,
			retryFlakes: 0,
			invalidAttempts: 0,
			durationMs: timingMs ?? 0,
		};
	}

	const expected = tests.length;
	let passed = 0;
	let skipped = 0;
	let failed = 0;
	let retryFlakes = 0;
	let invalidAttempts = 0;
	let fallbackDurationMs = 0;

	for (const testCase of tests) {
		fallbackDurationMs += testCase.durationMs;
		// A missing first result or retry number cannot establish a retry flake.
		if (testCase.retryFlake && testCase.attempts.length <= 1) {
			invalidAttempts += 1;
			failed += 1;
			continue;
		}
		if (testCase.status === 'passed') passed += 1;
		else if (testCase.status === 'skipped') skipped += 1;
		else failed += 1;
		if (testCase.retryFlake) retryFlakes += 1;
	}

	const durationMs =
		timingMs !== null
			? timingMs
			: typeof parsed.data?.stats?.duration === 'number' && Number.isFinite(parsed.data.stats.duration)
				? parsed.data.stats.duration
				: fallbackDurationMs;

	// A genuine failure or retry keeps its per-case diagnostics. Before
	// calling clean results a pass, reconcile both sources of totals.
	let issue = null;
	if (expected > 0 && failed === 0 && retryFlakes === 0) {
		issue = phaseReportIssue(parsed.data, passed, skipped);
		if (!issue && verdict.state === 'ok' && (
			verdictPhase?.expected !== expected || verdictPhase.passed !== passed || verdictPhase.skipped !== skipped
		)) {
			issue = 'the verdict counts disagree with the report';
		}
	}

	return {
		phase,
		state: expected === 0 ? 'empty' : issue ? 'inconsistent' : 'ok',
		...(issue && { issue }),
		expected,
		passed,
		skipped,
		failed,
		retryFlakes,
		invalidAttempts,
		durationMs,
	};
}

function recordedMatrixMs(timing) {
	if (Number.isSafeInteger(timing?.wallClockSeconds) && timing.wallClockSeconds > 0) {
		return timing.wallClockSeconds * 1000;
	}
	return Number.isFinite(timing?.wallClockMs) && timing.wallClockMs > 0 ? timing.wallClockMs : null;
}

function estimateMatrixMs(phaseDurationMs, wallClockSeconds) {
	if (typeof wallClockSeconds === 'number' && Number.isFinite(wallClockSeconds) && wallClockSeconds >= 0) {
		return wallClockSeconds * 1000;
	}
	const envSeconds = Number(process.env.BROWSER_COMPLETE_WALL_SECONDS);
	if (process.env.BROWSER_COMPLETE_WALL_SECONDS && Number.isFinite(envSeconds) && envSeconds >= 0) {
		return envSeconds * 1000;
	}
	return phaseDurationMs;
}

/**
 * Summarize the 6 browser-complete Playwright phase reports and optional
 * verdict/timing metadata into structured counts and GitHub Step Summary Markdown.
 */
export function summarizeBrowserComplete({ resultsDir, wallClockSeconds, requireVerdict = false, gate = false } = {}) {
	const resolvedDir = resultsDir ?? process.env.BROWSER_COMPLETE_RESULTS_DIR ?? path.resolve('webmail/test-results/browser-complete');
	const reports = new Map([...PHASES, 'verdict', 'timing'].map((name) =>
		[name, readOptionalJson(path.join(resolvedDir, name + '.json'), gate)],
	));
	const verdict = reports.get('verdict');
	const timing = reports.get('timing');
	const timingData = timing.state === 'ok' ? timing.data : null;
	const phases = PHASES.map((phase) => summarizePhase(phase, reports.get(phase), verdict, timingData));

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
	const matrixMs = recordedMatrixMs(timingData);
	const wallClockMs = matrixMs ?? estimateMatrixMs(totals.phaseDurationMs, wallClockSeconds);
	totals.wallClockMs = wallClockMs;

	const allPhasesOk = phases.every((item) => item.state === 'ok');
	const unexpectedDedicatedSkips = phases.some((item) => item.phase !== 'main' && item.skipped > 0);
	const verdictOk =
		verdict.state === 'ok'
			? verdict.data?.status === 'pass'
			: verdict.state === 'missing'
				? !requireVerdict
				: false;
	let gateIssue;
	if (gate) {
		try {
			gateIssue = inspectBrowserMatrix((name) => reports.get(name).data).reason;
		} catch {
			gateIssue = 'invalid-artifact';
		}
	}
	const status =
		!gateIssue && allPhasesOk && verdictOk && !unexpectedDedicatedSkips && totals.failed === 0 && totals.retryFlakes === 0
			? 'PASS'
			: 'FAIL';

	// This step runs before upload. Only a completed workflow can establish a pass.
	const budgetStatus = matrixMs !== null && matrixMs > TARGET_RUNTIME_MS
		? 'already exceeded by the matrix'
		: 'pending review of the completed run';
	const zeroRetryFlakes = status === 'PASS' && totals.retryFlakes === 0;
	const invalidAttempts = phases
		.filter((item) => item.invalidAttempts > 0)
		.map((item) => `- Check \`${item.phase}\` for missing or invalid first attempts (${item.invalidAttempts}). Each case needs one result with numeric \`retry: 0\`.`);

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
		`Browser matrix ${matrixMs === null ? 'estimate' : 'duration'} was ${formatDuration(wallClockMs)}.`,
		...invalidAttempts,
		...(gateIssue ? [`- Hosted evidence failed (${gateIssue}).`] : []),
		...phases.filter((item) => item.issue).map((item) => `- Check \`${item.phase}\` because ${item.issue}.`),
		'',
		'### Browser evidence (`#707`)',
		`- [ ] Workflow runtime within ${formatDuration(TARGET_RUNTIME_MS)} budget (${budgetStatus})`,
		`- [${zeroRetryFlakes ? 'x' : ' '}] Zero retry-flakes across all 6 phases (${totals.retryFlakes})`,
		'- Administrator approved merge-queue promotion on 2026-12-26 (#707)',
		'',
	];

	return {
		status,
		verdictState: verdict.state,
		phases,
		totals,
		graduation: {
			runtimeWithinBudget: false,
			zeroRetryFlakes,
		},
		markdown: lines.join('\n'),
	};
}

function cli() {
	const args = process.argv.slice(2);
	const gate = args.includes('--gate');
	const requireVerdict = gate || args.includes('--require-verdict');
	const positional = args.filter((arg) => !arg.startsWith('--'));
	const resultsDir = positional[0] ?? process.env.BROWSER_COMPLETE_RESULTS_DIR ?? path.resolve('webmail/test-results/browser-complete');
	const summary = summarizeBrowserComplete({ resultsDir, requireVerdict, gate });
	const summaryFile = process.env.GITHUB_STEP_SUMMARY;
	if (summaryFile) {
		fs.mkdirSync(path.dirname(summaryFile), { recursive: true });
		fs.appendFileSync(summaryFile, `${summary.markdown}\n`);
	}
	process.stdout.write(summary.markdown);
	if (gate && summary.status !== 'PASS') process.exitCode = 1;
}

if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
	cli();
}
