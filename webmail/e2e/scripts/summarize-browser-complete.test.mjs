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
							results: item.results ?? [{ status: item.status ?? 'passed', retry: 0, duration: item.durationMs ?? 100 }],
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

// #707 measures the completed workflow from run_started_at to updated_at.
// The summary runs before artifact upload and only has matrix measurements.
function assertWorkflowPending(markdown) {
	assert.match(markdown, /- \[ \] .*workflow.*35m.*(?:pending|review|complet)/i);
	assert.doesNotMatch(markdown, /- \[x\] .*(?:35m|runtime|workflow)/i);
}

test('a passing six-phase matrix leaves the workflow budget pending', () => {
	const dir = createFullFixture();
	try {
		const summary = summarizeBrowserComplete({ resultsDir: dir });
		assert.equal(summary.status, 'PASS');
		assert.equal(summary.totals.passed, 8);
		assert.equal(summary.totals.skipped, 1);
		assert.equal(summary.totals.failed, 0);
		assert.equal(summary.totals.retryFlakes, 0);
		assert.equal(summary.totals.wallClockMs, 1_200_000);
		assert.equal(summary.graduation.runtimeWithinBudget, false);

		assert.match(summary.markdown, /\*\*PASS\*\*/);
		assert.match(summary.markdown, /\| Phase \| Passed \| Skipped \| Failed \| Retry Flakes \| Duration \|/);
		assert.match(summary.markdown, /\| `main` \| 2 \| 1 \| 0 \| 0 \| 3\.0s \|/);
		assert.match(summary.markdown, /\| `meet` \| 1 \| 0 \| 0 \| 0 \| 1m 05s \|/);
		assert.match(summary.markdown, /\| \*\*Total\*\* \| \*\*8\*\* \| \*\*1\*\* \| \*\*0\*\* \| \*\*0\*\* \| \*\*20m 00s\*\* \|/);
		assert.match(summary.markdown, /matrix.*20m 00s/i);
		assertWorkflowPending(summary.markdown);
		assert.match(summary.markdown, /- \[x\] Zero retry-flakes across all 6 phases \(0\)/);
		assert.match(summary.markdown, /- \[ \] >= 7 consecutive green nightly runs on `main` & human approval \(#707\)/);
	} finally {
		fs.rmSync(dir, { recursive: true, force: true });
	}
});

for (const [name, index, results] of [
	['missing retry number', 0, [{ status: 'passed' }]],
	['only the passing retry', 0, [{ status: 'passed', retry: 1 }]],
	['duplicate passes', 0, [{ status: 'passed', retry: 0 }, { status: 'passed', retry: 0 }]],
	['a declared skip on retry', 2, [{ status: 'skipped', retry: 1 }]],
	['no initial attempt', 0, []],
	...[null, false, '', '0', -1, 0.5].map((retry) => [
		'invalid retry number ' + JSON.stringify(retry), 0, [{ status: 'passed', retry }],
	]),
]) {
	test('a passing verdict cannot hide ' + name, (t) => {
		const dir = createFullFixture();
		t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
		const file = path.join(dir, 'main.json');
		const report = JSON.parse(fs.readFileSync(file, 'utf8'));
		report.suites[index].specs[0].tests[0].results = results;
		writeJSON(file, report);
		const summary = summarizeBrowserComplete({ resultsDir: dir, requireVerdict: true });
		assert.equal(summary.status, 'FAIL');
		const main = summary.phases.find((item) => item.phase === 'main');
		if (results.length <= 1) {
			assert.equal(main.invalidAttempts, 1);
			assert.equal(summary.totals.failed, 1);
			assert.equal(summary.totals.retryFlakes, 0);
			assert.match(summary.markdown, /`main`.*missing or invalid first attempt/);
		} else {
			assert.equal(main.invalidAttempts, 0);
			assert.equal(summary.totals.retryFlakes, 1);
		}
		assert.equal(summary.graduation.zeroRetryFlakes, false);
		assert.match(summary.markdown, /- \[ \] Zero retry-flakes across all 6 phases/);
	});
}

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
							{ status: 'failed', retry: 0, duration: 400 },
							{ status: 'passed', retry: 1, duration: 600 },
						],
					},
					{
						title: 'hard failing ca test',
						project: 'chromium',
						results: [{ status: 'failed', retry: 0, duration: 500 }],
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

for (const [source, timing, wallClockSeconds, expectedMs, label] of [
	['matrix at the limit', { wallClockSeconds: 2100 }, undefined, 2_100_000, /matrix duration/i],
	['matrix milliseconds', { wallClockMs: 800_000 }, undefined, 800_000, /matrix duration/i],
	['explicit duration', undefined, 60, 60_000, /matrix estimate/i],
	['over-budget estimate with invalid timing', { wallClockSeconds: -1 }, 2101, 2_101_000, /matrix estimate/i],
	['sum of phase durations', undefined, undefined, 77_300, /matrix estimate/i],
]) {
	test(source + ' cannot certify the full workflow runtime', (t) => {
		const dir = createFullFixture();
		t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
		const file = path.join(dir, 'timing.json');
		if (timing) writeJSON(file, timing);
		else fs.unlinkSync(file);
		const summary = summarizeBrowserComplete({ resultsDir: dir, wallClockSeconds });
		assert.equal(summary.status, 'PASS');
		assert.equal(summary.totals.wallClockMs, expectedMs);
		assert.match(summary.markdown, label);
		assert.equal(summary.graduation.runtimeWithinBudget, false);
		assertWorkflowPending(summary.markdown);
	});
}

test('a matrix over 35m already exceeds the workflow budget and retains timing.json phase durations', () => {
	const dir = createFullFixture();
	try {
		writeJSON(path.join(dir, 'timing.json'), {
			wallClockSeconds: 2225,
			phasesMs: { onboarding: 95_000 },
		});
		const summary = summarizeBrowserComplete({ resultsDir: dir, wallClockSeconds: 1 });
		assert.equal(summary.status, 'PASS');
		assert.equal(summary.graduation.runtimeWithinBudget, false);
		assert.equal(summary.graduation.zeroRetryFlakes, true);
		assert.match(summary.markdown, /\| `onboarding` \| 1 \| 0 \| 0 \| 0 \| 1m 35s \|/);
		assert.equal(summary.totals.wallClockMs, 2_225_000);
		assert.match(summary.markdown, /matrix.*37m 05s/i);
		assert.match(summary.markdown, /- \[ \] .*workflow.*35m.*(?:exceed|over budget)/i);
		assert.match(summary.markdown, /- \[x\] Zero retry-flakes across all 6 phases \(0\)/);
	} finally {
		fs.rmSync(dir, { recursive: true, force: true });
	}
});

test('a local timing override cannot certify a workflow in the hosted step summary', (t) => {
	const dir = createFullFixture();
	t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
	const script = fileURLToPath(new URL('./summarize-browser-complete.mjs', import.meta.url));
	const file = path.join(dir, 'summary.md');
	fs.unlinkSync(path.join(dir, 'timing.json'));
	const result = spawnSync(process.execPath, [script, '--require-verdict', dir], {
		env: { ...process.env, GITHUB_STEP_SUMMARY: file, BROWSER_COMPLETE_WALL_SECONDS: '1' },
		encoding: 'utf8',
	});
	assert.equal(result.status, 0, result.stderr);
	assert.match(result.stdout, /\*\*PASS\*\*/);
	assert.match(result.stdout, /matrix estimate.*1\.0s/i);
	// The CLI appends one extra newline to separate hosted summary entries.
	assert.match(result.stdout, /\(#707\)\n$/);
	assert.equal(fs.readFileSync(file, 'utf8'), `${result.stdout}\n`);
	assertWorkflowPending(result.stdout);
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
