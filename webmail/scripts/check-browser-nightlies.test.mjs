import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';
import { fileURLToPath } from 'node:url';

const checker = fileURLToPath(new URL('./check-browser-nightlies.mjs', import.meta.url));
const phases = ['main', 'user-parallel', 'ca', 'csp', 'onboarding', 'meet'];
const sha = (bytes) => createHash('sha256').update(bytes).digest('hex');

function week(t, dates) {
	const root = fs.mkdtempSync(path.join(os.tmpdir(), 'setjoin-nights-'));
	t.after(() => fs.rmSync(root, { recursive: true, force: true }));
	const runs = [];
	function store(run, name, value) {
		const bytes = JSON.stringify(value);
		fs.writeFileSync(path.join(root, String(run.id), name + '.json'), bytes);
		run.files[name] = sha(bytes);
	}
	for (let day = 1; day <= 7; day++) {
		const date = dates?.[day - 1] ?? '2026-12-0' + day;
		const run = {
			id: day,
			html_url: 'https://github.com/setjoin/setjoin/actions/runs/' + day,
			path: '.github/workflows/browser-complete.yml',
			head_sha: 'a'.repeat(40),
			event: 'schedule',
			head_branch: 'main',
			run_attempt: 1,
			created_at: date + 'T04:00:00Z',
			run_started_at: date + 'T04:00:00Z',
			updated_at: date + 'T04:35:00Z',
			status: 'completed',
			conclusion: 'success',
			artifact_id: 100 + day,
			zip_sha256: 'sha256:' + sha(date),
			files: {},
		};
		fs.mkdirSync(path.join(root, String(run.id)));
		const verdict = { status: 'pass', manifest: 'webmail/e2e/browser-complete-coverage.json', phases: {} };
		for (const [index, phase] of phases.entries()) {
			const specs = [{
				file: phase + '.spec.ts', line: 1, column: 1, title: 'ordinary case',
				tests: [{ projectName: 'chromium', results: [{ status: 'passed', retry: 0 }] }],
			}];
			if (phase === 'main') {
				specs.push({
					...specs[0], line: 2, title: 'declared skip',
					tests: [{ projectName: 'chromium', results: [{ status: 'skipped', retry: 0 }] }],
				});
			}
			const skipped = specs.length - 1;
			verdict.phases[phase] = { expected: specs.length, passed: 1, skipped };
			store(run, phase, {
				errors: [], suites: [{ specs }],
				stats: {
					startTime: date + 'T04:0' + (index + 1) + ':00.000Z',
					duration: 1000, expected: 1, skipped, unexpected: 0, flaky: 0,
				},
			});
		}
		store(run, 'timing', { wallClockSeconds: 600 });
		store(run, 'verdict', verdict);
		runs.push(run);
	}
	function check(through = '2026-12-07', ...args) {
		const index = path.join(root, 'runs.json');
		fs.writeFileSync(index, JSON.stringify(runs));
		return spawnSync(process.execPath, [checker, through, ...args, index], { cwd: root, encoding: 'utf8' });
	}
	return { root, runs, store, check };
}

test('seven first-attempt nights at the budget boundary qualify only for administrator review', (t) => {
	const { check } = week(t);
	const result = check();
	assert.equal(result.status, 0, result.stderr);
	const summary = JSON.parse(result.stdout);
	assert.equal(summary.streak, 7);
	assert.equal(summary.status, 'administrator-review-required');
	assert.equal(summary.nights.length, 7);
	assert.deepEqual(summary.nights[0].phases.main, { passed: 1, skipped: 1 });
	assert.equal(summary.nights[0].workflowSeconds, 2100);
	assert.equal(summary.nights[0].matrixSeconds, 600);
});

function held(result, streak, day, reason) {
	assert.equal(result.status, 1, result.stderr);
	const summary = JSON.parse(result.stdout);
	assert.equal(summary.status, 'hold');
	assert.equal(summary.streak, streak);
	assert.equal(summary.nights[day - 1].reason, reason);
}

test('an explicit UTC window cannot borrow an old pass, a manual run, a branch run or a rerun', (t) => {
	const { runs, check } = week(t);
	runs[1].head_branch = 'test';
	runs[2].event = 'workflow_dispatch';
	runs[3].run_attempt = 2;
	const result = check();
	held(result, 3, 4, 'missing-first-attempt');
	assert.deepEqual(JSON.parse(result.stdout).nights.slice(1, 3).map((row) => row.reason),
		['missing-first-attempt', 'missing-first-attempt']);
	held(check('2026-12-08'), 0, 7, 'missing-first-attempt');
});

test('a duplicate night is ambiguous even if one run reports success', (t) => {
	const { runs, check } = week(t);
	runs.push({ ...runs[5], conclusion: 'failure' });
	runs.reverse();
	held(check(), 1, 6, 'multiple-first-attempts');
});

test('the full run must complete successfully within 35 minutes', (t) => {
	const { runs, check } = week(t);
	runs[0].conclusion = 'failure';
	runs[1].status = 'in_progress';
	runs[2].updated_at = '2026-12-03T04:35:01Z';
	runs[3].updated_at = '2026-12-04T03:15:00Z';
	const result = check();
	held(result, 3, 3, 'over-budget');
	const rows = JSON.parse(result.stdout).nights;
	assert.equal(rows[0].reason, 'unsuccessful');
	assert.equal(rows[1].reason, 'unsuccessful');
	assert.equal(rows[3].reason, 'invalid-timing');
});

test('changed, missing or malformed retained files break the streak without exposing report contents', (t) => {
	const { root, runs, store, check } = week(t);
	fs.appendFileSync(path.join(root, '1', 'main.json'), ' ');
	fs.unlinkSync(path.join(root, '2', 'onboarding.json'));
	store(runs[2], 'meet', { confidential: 'must-not-appear' });
	delete runs[3].files.verdict;
	runs[4].zip_sha256 = 'missing';
	const result = check();
	held(result, 2, 4, 'invalid-artifact');
	const rows = JSON.parse(result.stdout).nights;
	assert.deepEqual(rows.slice(0, 5).map((r) => r.reason), Array(5).fill('invalid-artifact'));
	assert.doesNotMatch(result.stdout + result.stderr, /must-not-appear/);
});

test('run and artifact identities cannot be relabelled, reused or used as paths', (t) => {
	const { runs, check } = week(t);
	runs[0].id = '../elsewhere';
	runs[1].html_url = runs[6].html_url;
	runs[2].head_sha = 'a'.repeat(8);
	runs[3].artifact_id = runs[4].artifact_id;
	const result = check();
	held(result, 2, 5, 'invalid-artifact');
	assert.deepEqual(JSON.parse(result.stdout).nights.slice(0, 5).map((r) => r.reason), Array(5).fill('invalid-artifact'));
	assert.doesNotMatch(result.stdout, /elsewhere/);
});

test('the same immutable ZIP cannot count for two nights', (t) => {
	const { runs, check } = week(t);
	runs[0].zip_sha256 = runs[6].zip_sha256;
	held(check(), 0, 7, 'invalid-artifact');
});

function change(week, day, name, mutate) {
	const report = JSON.parse(fs.readFileSync(path.join(week.root, String(day), name + '.json'), 'utf8'));
	mutate(report);
	week.store(week.runs[day - 1], name, report);
}

test('a passing summary cannot cover retries, absent attempts, runner errors or skipped dedicated cases', (t) => {
	const sample = week(t);
	const attempts = (day, results) => change(sample, day, 'meet', (r) => {
		r.suites[0].specs[0].tests[0].results = results;
	});
	attempts(1, [{ status: 'failed', retry: 0 }, { status: 'passed', retry: 1 }]);
	attempts(2, []);
	attempts(3, [{ status: 'passed', retry: 1 }]);
	attempts(4, [{ status: 'skipped', retry: 0 }]);
	change(sample, 5, 'main', (r) => r.errors.push({ message: 'private diagnostic' }));
	change(sample, 6, 'ca', (r) => { r.stats.flaky = 1; });
	const result = sample.check();
	held(result, 1, 1, 'invalid-phase:meet');
	assert.deepEqual(JSON.parse(result.stdout).nights.slice(0, 6).map((night) => night.reason),
		['meet', 'meet', 'meet', 'meet', 'main', 'ca'].map((name) => 'invalid-phase:' + name));
	assert.doesNotMatch(result.stdout + result.stderr, /private diagnostic/);
});

test('counts must reconcile against the retained verdict for every phase and actual source identities', (t) => {
	const sample = week(t);
	change(sample, 1, 'verdict', (v) => { v.phases.main.expected--; });
	change(sample, 2, 'verdict', (v) => { delete v.phases.csp; });
	change(sample, 3, 'verdict', (v) => { v.phases.meet.passed = 2; });
	change(sample, 4, 'main', (r) => { r.stats.skipped = 0; });
	change(sample, 5, 'main', (r) => {
		r.suites[0].specs[1] = { ...r.suites[0].specs[0], tests: r.suites[0].specs[1].tests };
	});
	change(sample, 6, 'meet', (r) => { r.stats.startTime = '2026-12-03T04:01:00.000Z'; });
	const result = sample.check();
	held(result, 1, 1, 'invalid-phase:main');
	assert.ok(JSON.parse(result.stdout).nights.slice(0, 6).every((night) => night.reason));
});

test('a missing or impossible matrix duration cannot use a local timing override', (t) => {
	const sample = week(t);
	for (const [index, duration] of [null, 0, -1, '60', 2101].entries()) {
		sample.store(sample.runs[index], 'timing', { wallClockSeconds: duration });
	}
	const result = sample.check();
	held(result, 2, 5, 'invalid-timing');
	assert.ok(JSON.parse(result.stdout).nights.slice(0, 5).every((night) => night.reason === 'invalid-timing'));
});

test('a delayed schedule belongs to its UTC creation day even when the job crosses midnight', (t) => {
	const sample = week(t);
	const run = sample.runs[6];
	run.created_at = '2026-12-07T23:58:00Z';
	run.run_started_at = '2026-12-07T23:59:00Z';
	run.updated_at = '2026-12-08T00:09:00Z';
	for (const [index, phase] of phases.entries()) {
		change(sample, 7, phase, (r) => { r.stats.startTime = '2026-12-08T00:0' + index + ':00.000Z'; });
	}
	const result = sample.check();
	assert.equal(result.status, 0, result.stderr);
	assert.equal(JSON.parse(result.stdout).nights[6].date, '2026-12-07');
	assert.equal(sample.check('2026-02-29').status, 2);
	assert.equal(sample.check('2026-12-7').status, 2);
});

test('the UTC window includes leap day and a schedule created at midnight', (t) => {
	const dates = ['2024-02-26', '2024-02-27', '2024-02-28', '2024-02-29', '2024-03-01', '2024-03-02', '2024-03-03'];
	const sample = week(t, dates);
	sample.runs[3].created_at = '2024-02-29T00:00:00Z';
	const result = sample.check('2024-03-03');
	assert.equal(result.status, 0, result.stderr);
	assert.deepEqual(JSON.parse(result.stdout).nights.map((night) => night.date), dates);
});

test('a four-digit end date must yield seven distinct four-digit UTC dates', (t) => {
	// An expanded ISO year would truncate all seven dates to one month prefix.
	const sample = week(t, ['+010000-01-03']);
	sample.runs.splice(1);
	for (const through of ['+010000-01-07', '-000001-12-31', '0000-01-06']) {
		const result = sample.check(through);
		assert.equal(result.status, 2, through);
		assert.equal(result.stdout, '');
	}
	const earliest = sample.check('0000-01-07');
	held(earliest, 0, 1, 'missing-first-attempt');
	assert.equal(JSON.parse(earliest.stdout).nights[0].date, '0000-01-01');
});

test('a wrong workflow, reused ID, missing test identity or unrelated verdict cannot supply a night', (t) => {
	const sample = week(t);
	sample.runs[0].path = '.github/workflows/other.yml';
	sample.runs[1].id = 3;
	sample.runs[1].html_url = sample.runs[2].html_url;
	change(sample, 4, 'csp', (r) => { delete r.suites[0].specs[0].title; });
	change(sample, 5, 'verdict', (v) => { v.manifest = 'other.json'; });
	change(sample, 6, 'ca', (r) => { r.suites[0].specs[0].line = 0; });
	const result = sample.check();
	held(result, 1, 1, 'missing-first-attempt');
	const rows = JSON.parse(result.stdout).nights;
	assert.deepEqual(rows.slice(1, 6).map((n) => n.reason),
		['invalid-artifact', 'invalid-artifact', 'invalid-phase:csp', 'invalid-artifact', 'invalid-phase:ca']);
});

test('read-only replay keeps the source files and never writes a hosted step summary', (t) => {
	const sample = week(t);
	const file = path.join(sample.root, '7', 'main.json');
	const original = fs.readFileSync(file);
	const summary = path.join(sample.root, 'summary.md');
	const index = path.join(sample.root, 'runs.json');
	fs.writeFileSync(index, JSON.stringify(sample.runs));
	const result = spawnSync(process.execPath, [checker, '2026-12-07', index], {
		encoding: 'utf8', env: { ...process.env, GITHUB_STEP_SUMMARY: summary, BROWSER_COMPLETE_WALL_SECONDS: '1' },
	});
	assert.equal(result.status, 0, result.stderr);
	assert.equal(JSON.parse(result.stdout).nights[6].matrixSeconds, 600);
	assert.deepEqual(fs.readFileSync(file), original);
	assert.equal(fs.existsSync(summary), false);
});

test('matrix duration must cover the observed span of all six phases', (t) => {
	const sample = week(t);
	change(sample, 6, 'meet', (r) => { r.stats.startTime = '2026-12-06T04:21:00.000Z'; });
	held(sample.check(), 1, 6, 'invalid-timing');
});

test('serial phases cannot overlap, run out of order or collectively exceed matrix time', (t) => {
	const sample = week(t);
	// The runner waits for one Playwright invocation to exit before starting the next.
	for (const phase of phases) {
		change(sample, 1, phase, (r) => {
			r.stats.startTime = '2026-12-01T04:01:00.000Z';
			r.stats.duration = 200_000;
		});
	}
	change(sample, 2, 'main', (r) => { r.stats.duration = 60_250; });
	change(sample, 3, 'ca', (r) => { r.stats.startTime = '2026-12-03T04:04:30.000Z'; });
	// Even if each individual gap can be explained by millisecond precision,
	// the 6,999 ms span hides 7,001.5 ms of work in a six-second matrix.
	sample.store(sample.runs[4], 'timing', { wallClockSeconds: 6 });
	for (const [index, phase] of phases.entries()) {
		change(sample, 5, phase, (r) => {
			r.stats.startTime = '2026-12-05T04:01:0' + index + '.000Z';
			r.stats.duration = phase === 'meet' ? 1999 : 1000.5;
		});
	}
	const result = sample.check();
	for (const day of [1, 2, 3, 5]) held(result, 2, day, 'invalid-timing');
});

test('fractional milliseconds and whole-second matrix clocks keep their own precision', (t) => {
	const sample = week(t);
	change(sample, 7, 'main', (r) => { r.stats.duration = 60_000.5; });
	change(sample, 7, 'meet', (r) => { r.stats.startTime = '2026-12-07T04:10:59.999Z'; });
	const valid = sample.check();
	assert.equal(valid.status, 0, valid.stderr);
	// A complete extra second exceeds the matrix clock's rounding allowance.
	change(sample, 7, 'meet', (r) => { r.stats.duration = 1001; });
	held(sample.check(), 0, 7, 'invalid-timing');
});

test('successful rows retain their exact artifact identities without requiring a current checkout', (t) => {
	const { runs, check } = week(t);
	runs.reverse();
	const result = check();
	assert.equal(result.status, 0, result.stderr);
	const { nights } = JSON.parse(result.stdout);
	assert.equal(nights[0].run, runs[6].html_url);
	assert.equal(nights[0].revision, runs[6].head_sha);
	assert.equal(nights[0].artifactId, runs[6].artifact_id);
	assert.equal(nights[0].zipSha256, runs[6].zip_sha256);
});

test('incomplete source locations cannot become valid test identities through type coercion', (t) => {
	const sample = week(t);
	change(sample, 2, 'ca', (r) => { delete r.suites[0].specs[0].file; });
	change(sample, 3, 'main', (r) => { r.suites[0].specs[0].file = null; });
	change(sample, 4, 'csp', (r) => { r.suites[0].specs[0].file = {}; });
	change(sample, 5, 'meet', (r) => { r.suites[0].specs[0].line = true; });
	change(sample, 6, 'onboarding', (r) => { r.suites[0].specs[0].column = '1'; });
	const result = sample.check();
	held(result, 1, 2, 'invalid-phase:ca');
	assert.ok(JSON.parse(result.stdout).nights.slice(1, 6).every((n) => n.reason?.startsWith('invalid-phase:')));
});

test('incomplete runs break the streak even when no duration is available yet', (t) => {
	const { runs, check } = week(t);
	Object.assign(runs[0], { status: 'queued', conclusion: null, run_started_at: null });
	Object.assign(runs[1], { status: 'in_progress', conclusion: null, updated_at: runs[1].run_started_at });
	Object.assign(runs[2], { conclusion: 'cancelled', run_started_at: null });
	runs[3].conclusion = 'failure';
	runs[4].run_started_at = null;
	const result = check();
	held(result, 2, 5, 'invalid-timing');
	const { nights } = JSON.parse(result.stdout);
	for (const night of nights.slice(0, 3)) {
		assert.equal(night.reason, 'unsuccessful');
		assert.equal(night.workflowSeconds, undefined);
	}
	assert.equal(nights[3].reason, 'unsuccessful');
	assert.equal(nights[3].workflowSeconds, 2100);
});

// #707 and #797. Three independent dispatches can trigger review, never a
// scheduled-night credit or an automatic merge-queue rule change.
function candidate(t) {
	const ctx = week(t);
	ctx.runs.splice(3);
	const numbers = [10, 14, 19]; // unrelated branches may interleave
	for (const [i, run] of ctx.runs.entries()) {
		run.event = 'workflow_dispatch';
		run.head_branch = 'fix/candidate';
		run.run_number = numbers[i];
	}
	return { ...ctx, review: (revision = 'a'.repeat(40)) => ctx.check('--candidate', revision) };
}

test('three first-attempt runs of one candidate on the same date permit only review', (t) => {
	const { root, runs, store, review, check } = candidate(t);
	for (const [i, run] of runs.entries()) {
		const start = Date.parse('2026-12-01T04:00:00Z') + i * 35 * 60_000;
		run.created_at = new Date(start).toISOString();
		run.run_started_at = run.created_at;
		run.updated_at = new Date(start + 35 * 60_000).toISOString();
		for (const [p, phase] of phases.entries()) {
			const file = path.join(root, String(run.id), phase + '.json');
			const report = JSON.parse(fs.readFileSync(file, 'utf8'));
			report.stats.startTime = new Date(start + (p + 1) * 60_000).toISOString();
			store(run, phase, report);
		}
	}
	const result = review();
	assert.equal(result.status, 0, result.stderr);
	const summary = JSON.parse(result.stdout);
	assert.equal(summary.mode, 'candidate');
	assert.equal(summary.revision, 'a'.repeat(40));
	assert.equal(summary.branch, 'fix/candidate');
	assert.equal(summary.status, 'administrator-review-required');
	assert.equal(summary.streak, undefined);
	assert.equal(summary.nights, undefined);
	assert.deepEqual(summary.runs.map((run) => run.runNumber), [10, 14, 19]);
	assert.equal(summary.runs[0].workflowSeconds, 2100);
	assert.equal(summary.runs[0].matrixSeconds, 600);
	assert.deepEqual(summary.runs[0].phases.main, { passed: 1, skipped: 1 });
	held(check(), 0, 1, 'missing-first-attempt');
});

test('candidate branch names follow Git ref rules without rejecting non-ASCII text', (t) => {
	const { runs, review } = candidate(t);
	for (const branch of ['fix/前端\u3000修复', 'fix..candidate', 'fix/.local', 'tmp.lock/one',
		'team//topic', 'refs/tail.', 'topic/', '-topic', 'HEAD', 'bad name', 'bad@{ref',
		'bad\\name', 'bad[ref', 'bad\u007fref', 'topic\u0000suffix']) {
		for (const run of runs) run.head_branch = branch;
		const result = review();
		assert.equal(result.status, branch === 'fix/前端\u3000修复' ? 0 : 2, JSON.stringify(branch));
	}
});

test('candidate cannot select around missing, reordered, mixed or rerun workflows', (t) => {
	const { runs, review } = candidate(t);
	const reject = (patch) => {
		const original = runs[1];
		runs[1] = { ...original, ...patch };
		try {
			assert.equal(review().status, 2, JSON.stringify(patch));
		} finally {
			runs[1] = original;
		}
	};
	for (const patch of [
		{ event: 'schedule' }, { run_attempt: 2 }, { head_sha: 'b'.repeat(40) },
		{ head_branch: 'main' }, { path: '.github/workflows/other.yml' },
		{ run_number: 10 }, { run_number: 22 }, { run_number: 13.5 }, { run_number: undefined },
		{ created_at: 'invalid' }, { run_started_at: null }, { updated_at: '2026-12-02T04:00:00Z' },
		{ status: 'queued', conclusion: null, run_started_at: null, updated_at: 'invalid' },
		{ created_at: '2026-12-01T04:34:59Z', run_started_at: '2026-12-01T04:34:59Z' },
	]) reject(patch);
	assert.equal(review('b'.repeat(40)).status, 2);
	assert.equal(review('a'.repeat(8)).status, 2);
	runs.push({ ...runs[2], run_number: 20 });
	assert.equal(review().status, 2);
	runs.splice(2);
	assert.equal(review().status, 2);
});

test('unfinished or instantly cancelled dispatches produce a structured hold without a duration', (t) => {
	const { runs, review } = candidate(t);
	Object.assign(runs[0], { status: 'queued', conclusion: null, run_started_at: null, updated_at: null });
	Object.assign(runs[1], { status: 'in_progress', conclusion: null, updated_at: runs[1].run_started_at });
	Object.assign(runs[2], { conclusion: 'cancelled', updated_at: runs[2].run_started_at });
	const result = review();
	assert.equal(result.status, 1, result.stderr);
	const summary = JSON.parse(result.stdout);
	assert.equal(summary.status, 'hold');
	assert.deepEqual(summary.runs.map((run) => run.reason), ['unsuccessful', 'unsuccessful', 'unsuccessful']);
	assert.ok(summary.runs.every((run) => run.workflowSeconds === undefined));
});

test('a candidate batch holds on failure, overrun, duplicated or altered evidence and retries', (t) => {
	const { runs, store, root, review } = candidate(t);
	const checkHold = (reason) => {
		const result = review();
		assert.equal(result.status, 1, result.stderr);
		const summary = JSON.parse(result.stdout);
		assert.equal(summary.status, 'hold');
		assert.equal(summary.runs[1].reason, reason);
	};
	const run = runs[1];
	for (const [field, value, reason] of [
		['status', 'in_progress', 'unsuccessful'],
		['conclusion', 'failure', 'unsuccessful'],
		['updated_at', '2026-12-02T04:35:01Z', 'over-budget'],
		['id', runs[0].id, 'invalid-artifact'],
		['artifact_id', runs[0].artifact_id, 'invalid-artifact'],
		['zip_sha256', runs[0].zip_sha256, 'invalid-artifact'],
	]) {
		runs[1] = { ...run, [field]: value };
		checkHold(reason);
	}
	runs[1] = run;
	const file = path.join(root, String(run.id), 'meet.json');
	const report = JSON.parse(fs.readFileSync(file, 'utf8'));
	report.suites[0].specs[0].tests[0].results = [{ status: 'failed', retry: 0 }, { status: 'passed', retry: 1 }];
	store(run, 'meet', report);
	checkHold('invalid-phase:meet');
	fs.writeFileSync(file, '{}');
	checkHold('invalid-artifact');
	fs.unlinkSync(file);
	checkHold('invalid-artifact');
});
