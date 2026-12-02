import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';
import { fileURLToPath } from 'node:url';

import { summarizeBrowserComplete } from './summarize-browser-complete.mjs';

function makePlaywrightReport(cases, { statsDurationMs } = {}) {
	const report = {
		suites: cases.map((item) => ({
			specs: [
				{
					file: item.file ?? 'sample.spec.ts',
					line: item.line ?? 10,
					column: 1,
					title: item.title ?? 'sample test',
					tests: [
						{
							projectName: item.project ?? 'chromium',
							results: item.results ?? [{ status: item.status ?? 'passed', duration: item.durationMs ?? 100 }],
						},
					],
				},
			],
		})),
	};
	if (statsDurationMs !== undefined) {
		report.stats = { duration: statsDurationMs };
	}
	return report;
}

function writeJSON(file, value) {
	fs.writeFileSync(file, `${JSON.stringify(value, null, 2)}\n`);
}

function createFullFixture() {
	const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'setjoin-browser-summary-'));
	const phaseCases = {
		main: [
			{ title: 'inbox load', project: 'chromium', status: 'passed', durationMs: 1200 },
			{ title: 'admin settings', project: 'admin-chromium', status: 'passed', durationMs: 1800 },
			{ title: 'gated ca skip', project: 'chromium', status: 'skipped', durationMs: 0 },
		],
		'user-parallel': [
			{ title: 'parallel 1', project: 'user-parallel', status: 'passed', durationMs: 900 },
			{ title: 'parallel 2', project: 'user-parallel', status: 'passed', durationMs: 1100 },
		],
		ca: [{ title: 'ca enforce', project: 'chromium', status: 'passed', durationMs: 2500 }],
		csp: [{ title: 'csp meta', project: 'chromium', status: 'passed', durationMs: 600 }],
		onboarding: [{ title: 'first boot', project: 'onboarding-chromium', status: 'passed', durationMs: 4200 }],
		meet: [{ title: 'livekit sfu', project: 'chromium', status: 'passed', durationMs: 65000 }],
	};
	const durations = {
		main: 3000,
		'user-parallel': 2000,
		ca: 2500,
		csp: 600,
		onboarding: 4200,
		meet: 65000,
	};
	for (const [phase, cases] of Object.entries(phaseCases)) {
		writeJSON(path.join(dir, `${phase}.json`), makePlaywrightReport(cases, { statsDurationMs: durations[phase] }));
	}
	writeJSON(path.join(dir, 'verdict.json'), {
		status: 'pass',
		phases: {
			main: { expected: 3, passed: 2, skipped: 1 },
			'user-parallel': { expected: 2, passed: 2, skipped: 0 },
			ca: { expected: 1, passed: 1, skipped: 0 },
			csp: { expected: 1, passed: 1, skipped: 0 },
			onboarding: { expected: 1, passed: 1, skipped: 0 },
			meet: { expected: 1, passed: 1, skipped: 0 },
		},
	});
	writeJSON(path.join(dir, 'timing.json'), { wallClockSeconds: 1200 });
	return dir;
}

test('summarizes a passing 6-phase browser-complete run with graduation checklist', () => {
	const dir = createFullFixture();
	try {
		const summary = summarizeBrowserComplete({ resultsDir: dir });
		assert.equal(summary.status, 'PASS');
		assert.equal(summary.totals.passed, 8);
		assert.equal(summary.totals.skipped, 1);
		assert.equal(summary.totals.failed, 0);
		assert.equal(summary.totals.retryFlakes, 0);
		assert.equal(summary.totals.wallClockMs, 1_200_000);

		assert.match(summary.markdown, /\*\*PASS\*\*/);
		assert.match(summary.markdown, /\| Phase \| Passed \| Skipped \| Failed \| Retry Flakes \| Duration \|/);
		assert.match(summary.markdown, /\| `main` \| 2 \| 1 \| 0 \| 0 \| 3\.0s \|/);
		assert.match(summary.markdown, /\| `meet` \| 1 \| 0 \| 0 \| 0 \| 1m 05s \|/);
		assert.match(summary.markdown, /\| \*\*Total\*\* \| \*\*8\*\* \| \*\*1\*\* \| \*\*0\*\* \| \*\*0\*\* \| \*\*20m 00s\*\* \|/);
		assert.match(summary.markdown, /- \[x\] Total wall-clock runtime within 35m budget \(20m 00s \/ 35m 00s\)/);
		assert.match(summary.markdown, /- \[x\] Zero retry-flakes across all 6 phases \(0\)/);
		assert.match(summary.markdown, /- \[ \] >= 7 consecutive green nightly runs on `main` & human approval \(#707\)/);
	} finally {
		fs.rmSync(dir, { recursive: true, force: true });
	}
});

test('detects retry-flakes and direct failures and marks summary FAIL', () => {
	const dir = createFullFixture();
	try {
		writeJSON(
			path.join(dir, 'ca.json'),
			makePlaywrightReport(
				[
					{
						title: 'flaky ca test',
						project: 'chromium',
						results: [
							{ status: 'failed', duration: 400 },
							{ status: 'passed', duration: 600 },
						],
					},
					{
						title: 'hard failing ca test',
						project: 'chromium',
						results: [{ status: 'failed', duration: 500 }],
					},
				],
				{ statsDurationMs: 1500 },
			),
		);
		fs.rmSync(path.join(dir, 'verdict.json'), { force: true });

		const summary = summarizeBrowserComplete({ resultsDir: dir });
		assert.equal(summary.status, 'FAIL');
		const caPhase = summary.phases.find((item) => item.phase === 'ca');
		assert.equal(caPhase.passed, 1);
		assert.equal(caPhase.failed, 1);
		assert.equal(caPhase.retryFlakes, 1);
		assert.equal(summary.totals.retryFlakes, 1);
		assert.equal(summary.totals.failed, 1);
		assert.equal(summary.graduation.zeroRetryFlakes, false);

		assert.match(summary.markdown, /\*\*FAIL\*\*/);
		assert.match(summary.markdown, /\| `ca` \| 1 \| 0 \| 1 \| 1 \| 1\.5s \|/);
		assert.match(summary.markdown, /- \[ \] Zero retry-flakes across all 6 phases \(1\)/);
	} finally {
		fs.rmSync(dir, { recursive: true, force: true });
	}
});

test('handles missing and invalid reports gracefully and falls back to test result durations', () => {
	const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'setjoin-browser-summary-missing-'));
	try {
		// Only main.json (without stats.duration) and corrupt csp.json exist; remaining phases and verdict.json are missing.
		writeJSON(
			path.join(dir, 'main.json'),
			makePlaywrightReport([
				{ title: 'a', project: 'chromium', status: 'passed', durationMs: 1250 },
				{ title: 'b', project: 'admin-chromium', status: 'passed', durationMs: 750 },
			]),
		);
		fs.writeFileSync(path.join(dir, 'csp.json'), '{not-valid-json');

		const summary = summarizeBrowserComplete({ resultsDir: dir });
		assert.equal(summary.status, 'FAIL');
		assert.equal(summary.totals.passed, 2);
		assert.equal(summary.totals.wallClockMs, 2000);
		assert.equal(summary.graduation.runtimeWithinBudget, false);
		assert.equal(summary.graduation.zeroRetryFlakes, false);

		assert.match(summary.markdown, /\| `main` \| 2 \| 0 \| 0 \| 0 \| 2\.0s \|/);
		assert.match(summary.markdown, /\| `csp` \| invalid \| - \| - \| - \| - \|/);
		assert.match(summary.markdown, /\| `meet` \| missing \| - \| - \| - \| - \|/);
	} finally {
		fs.rmSync(dir, { recursive: true, force: true });
	}
});

test('marks FAIL when a dedicated non-main phase skips a test without verdict', () => {
	const dir = createFullFixture();
	try {
		fs.rmSync(path.join(dir, 'verdict.json'), { force: true });
		writeJSON(
			path.join(dir, 'user-parallel.json'),
			makePlaywrightReport([{ title: 'skipped parallel', project: 'user-parallel', status: 'skipped', durationMs: 0 }], {
				statsDurationMs: 100,
			}),
		);

		const summary = summarizeBrowserComplete({ resultsDir: dir });
		assert.equal(summary.status, 'FAIL');
	} finally {
		fs.rmSync(dir, { recursive: true, force: true });
	}
});

test('marks runtime graduation criterion unchecked when total exceeds 35m and applies timing.json phase durations', () => {
	const dir = createFullFixture();
	try {
		writeJSON(path.join(dir, 'timing.json'), {
			wallClockSeconds: 2225,
			phasesMs: { onboarding: 95_000 },
		});
		const summary = summarizeBrowserComplete({ resultsDir: dir });
		assert.equal(summary.status, 'PASS');
		assert.equal(summary.graduation.runtimeWithinBudget, false);
		assert.equal(summary.graduation.zeroRetryFlakes, true);
		assert.match(summary.markdown, /\| `onboarding` \| 1 \| 0 \| 0 \| 0 \| 1m 35s \|/);
		assert.match(summary.markdown, /- \[ \] Total wall-clock runtime within 35m budget \(37m 05s \/ 35m 00s\)/);
		assert.match(summary.markdown, /- \[x\] Zero retry-flakes across all 6 phases \(0\)/);
	} finally {
		fs.rmSync(dir, { recursive: true, force: true });
	}
});

test('CLI appends markdown summary to GITHUB_STEP_SUMMARY', () => {
	const dir = createFullFixture();
	const summaryFile = path.join(dir, 'step-summary.md');
	const scriptPath = path.join(path.dirname(fileURLToPath(import.meta.url)), 'summarize-browser-complete.mjs');
	try {
		const res = spawnSync(process.execPath, [scriptPath, dir], {
			env: { ...process.env, GITHUB_STEP_SUMMARY: summaryFile },
			encoding: 'utf8',
		});
		assert.equal(res.status, 0, res.stderr);
		const written = fs.readFileSync(summaryFile, 'utf8');
		assert.match(written, /## Browser Complete E2E Summary: \*\*PASS\*\*/);
		assert.match(written, /\| \*\*Total\*\* \| \*\*8\*\* \| \*\*1\*\* \| \*\*0\*\* \| \*\*0\*\* \| \*\*20m 00s\*\* \|/);

		fs.rmSync(path.join(dir, 'verdict.json'), { force: true });
		const summaryNoVerdict = path.join(dir, 'step-summary-no-verdict.md');
		const resStrict = spawnSync(process.execPath, [scriptPath, '--require-verdict', dir], {
			env: { ...process.env, GITHUB_STEP_SUMMARY: summaryNoVerdict },
			encoding: 'utf8',
		});
		assert.equal(resStrict.status, 0, resStrict.stderr);
		assert.match(fs.readFileSync(summaryNoVerdict, 'utf8'), /## Browser Complete E2E Summary: \*\*FAIL\*\*/);
	} finally {
		fs.rmSync(dir, { recursive: true, force: true });
	}
});
