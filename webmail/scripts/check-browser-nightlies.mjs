#!/usr/bin/env node
// Offline review of a trusted first-attempt index and the retained browser reports.
import { createHash } from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { PHASES, flattenPlaywrightReport } from '../e2e/scripts/playwright-report.mjs';
import { TARGET_RUNTIME_MS } from '../e2e/scripts/summarize-browser-complete.mjs';

const NIGHTS = 7;
const DAY = 86_400_000;

function instant(value) {
	const ms = Date.parse(value);
	if (!Number.isFinite(ms)) return NaN;
	const utc = new Date(ms).toISOString();
	return value === utc || value === utc.replace('.000Z', 'Z') ? ms : NaN;
}

function readReport(directory, files, name) {
	const file = path.join(directory, name + '.json');
	if (!fs.lstatSync(file).isFile()) throw new Error('invalid report file');
	const bytes = fs.readFileSync(file);
	if (createHash('sha256').update(bytes).digest('hex') !== files[name]) throw new Error('report mismatch');
	return JSON.parse(bytes.toString('utf8'));
}

function repeated(values) {
	const seen = new Set();
	const duplicates = new Set();
	for (const value of values) {
		if (seen.has(value)) duplicates.add(value);
		seen.add(value);
	}
	return duplicates;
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

function inspect(root, date, runs, duplicates) {
	if (runs.length !== 1) {
		return { date, reason: runs.length ? 'multiple-first-attempts' : 'missing-first-attempt' };
	}
	const [run] = runs;
	if (!Number.isSafeInteger(run.id) || run.id <= 0 ||
		run.html_url !== 'https://github.com/setjoin/setjoin/actions/runs/' + run.id ||
		typeof run.head_sha !== 'string' || !/^[a-f0-9]{40}$/.test(run.head_sha) ||
		duplicates.ids.has(run.id)) return { date, reason: 'invalid-artifact' };
	const start = instant(run.run_started_at);
	const elapsed = instant(run.updated_at) - start;
	const night = { date, run: run.html_url, revision: run.head_sha };
	const validTiming = elapsed > 0 && start >= instant(run.created_at);
	if (validTiming) night.workflowSeconds = elapsed / 1000;
	if (run.status !== 'completed' || run.conclusion !== 'success') return { ...night, reason: 'unsuccessful' };
	if (!validTiming) return { ...night, reason: 'invalid-timing' };
	if (elapsed > TARGET_RUNTIME_MS) return { ...night, reason: 'over-budget' };
	if (!Number.isSafeInteger(run.artifact_id) || run.artifact_id <= 0 ||
		typeof run.zip_sha256 !== 'string' || !/^sha256:[a-f0-9]{64}$/.test(run.zip_sha256) ||
		duplicates.artifacts.has(run.artifact_id) || duplicates.digests.has(run.zip_sha256)) {
		return { ...night, reason: 'invalid-artifact' };
	}
	try {
		const directory = path.join(root, String(run.id));
		if (!fs.lstatSync(directory).isDirectory()) throw new Error('invalid run directory');
		const read = (name) => readReport(directory, run.files, name);
		const verdict = read('verdict');
		if (verdict.status !== 'pass' || verdict.manifest !== 'webmail/e2e/browser-complete-coverage.json') {
			return { ...night, reason: 'invalid-artifact' };
		}
		const matrixSeconds = read('timing').wallClockSeconds;
		if (!Number.isSafeInteger(matrixSeconds) || matrixSeconds <= 0 || matrixSeconds > night.workflowSeconds) {
			return { ...night, reason: 'invalid-timing' };
		}
		const phases = {};
		let first = Infinity;
		let last = -Infinity;
		let activeMs = 0;
		for (const phase of PHASES) {
			const counts = phaseCounts(read(phase), verdict.phases[phase], phase, start, elapsed);
			if (!counts) return { ...night, reason: 'invalid-phase:' + phase };
			// The six invocations run serially. Start times have millisecond
			// precision, so only a fractional millisecond can appear to overlap.
			if (counts.began + 1 <= last) return { ...night, reason: 'invalid-timing' };
			first = Math.min(first, counts.began);
			last = Math.max(last, counts.began + counts.duration);
			activeMs += counts.duration;
			phases[phase] = { passed: counts.passed, skipped: counts.skipped };
		}
		// The runner subtracts whole-second timestamps. Both the observed span
		// and the sum of all six durations must fit that single rounding margin.
		if (Math.max(last - first, activeMs) >= (matrixSeconds + 1) * 1000) {
			return { ...night, reason: 'invalid-timing' };
		}
		return { ...night, artifactId: run.artifact_id, zipSha256: run.zip_sha256, matrixSeconds, phases };
	} catch {
		return { ...night, reason: 'invalid-artifact' };
	}
}

function duplicateEvidence(runs) {
	return {
		ids: repeated(runs.map((r) => r.id)),
		artifacts: repeated(runs.map((r) => r.artifact_id)),
		digests: repeated(runs.map((r) => r.zip_sha256)),
	};
}

function audit(through, index) {
	const end = instant(through + 'T00:00:00Z');
	// Every date used as a ten-character prefix must have a four-digit year.
	if (!/^\d{4}-\d{2}-\d{2}$/.test(through) || !Number.isFinite(end) ||
		new Date(end - (NIGHTS - 1) * DAY).getUTCFullYear() < 0) throw new Error('invalid date');
	const runs = JSON.parse(fs.readFileSync(index, 'utf8')).filter((run) =>
		run.event === 'schedule' && run.head_branch === 'main' &&
		run.path === '.github/workflows/browser-complete.yml' && run.run_attempt === 1
	);
	const duplicates = duplicateEvidence(runs);
	const nights = [];
	let streak = 0;
	for (let offset = NIGHTS - 1; offset >= 0; offset--) {
		const date = new Date(end - offset * DAY).toISOString().slice(0, 10);
		const night = inspect(path.dirname(index), date, runs.filter((run) => run.created_at.startsWith(date)), duplicates);
		nights.push(night);
		streak = night.reason ? 0 : streak + 1;
	}
	return { through, status: streak === NIGHTS ? 'administrator-review-required' : 'hold', streak, nights };
}

// Git branch refs prohibit specific ASCII characters, not Unicode whitespace.
// Keep the offline checker independent of a Git executable or checkout.
function validBranch(name) {
	if (typeof name !== 'string' || !name.isWellFormed() || name === 'HEAD' ||
		name.startsWith('-') || name.endsWith('.') || name.includes('..') || name.includes('@{')) return false;
	for (const ch of name) {
		if (ch <= ' ' || ch === '\x7f' || '~^:?*[\\'.includes(ch)) return false;
	}
	return name.split('/').every((part) => part && !part.startsWith('.') && !part.endsWith('.lock'));
}

function auditCandidate(revision, index) {
	if (!/^[a-f0-9]{40}$/.test(revision)) throw new Error('invalid revision');
	const batch = JSON.parse(fs.readFileSync(index, 'utf8'));
	if (!Array.isArray(batch) || batch.length !== 3) throw new Error('expected three runs');
	const branch = batch[0]?.head_branch;
	if (!validBranch(branch)) throw new Error('invalid branch');

	// The trusted index contains the complete batch, including failures. Never
	// filter for success or sort away an out-of-order or overlapping dispatch.
	let previousNumber = 0;
	let previousEnd = -Infinity;
	for (const run of batch) {
		if (run.event !== 'workflow_dispatch' || run.path !== '.github/workflows/browser-complete.yml' ||
			run.head_sha !== revision || run.head_branch !== branch || run.run_attempt !== 1 ||
			!Number.isSafeInteger(run.run_number) || run.run_number <= previousNumber) {
			throw new Error('invalid candidate run');
		}
		// A queued run can lack timestamps. A cancellation may be instantaneous.
		// Bound ordering without inventing a duration in inspect()'s hold report.
		const success = run.status === 'completed' && run.conclusion === 'success';
		const created = instant(run.created_at);
		const started = !success && run.run_started_at == null ? created : instant(run.run_started_at);
		const ended = !success && run.updated_at == null ? started : instant(run.updated_at);
		if (!(created >= previousEnd && started >= created && (success ? ended > started : ended >= started))) {
			throw new Error('invalid candidate timing');
		}
		previousNumber = run.run_number;
		previousEnd = ended;
	}

	const duplicates = duplicateEvidence(batch);
	const runs = batch.map((run) => ({
		runNumber: run.run_number,
		...inspect(path.dirname(index), run.created_at.slice(0, 10), [run], duplicates),
	}));
	return {
		mode: 'candidate', revision, branch,
		status: runs.every((run) => !run.reason) ? 'administrator-review-required' : 'hold',
		runs,
	};
}

try {
	const [mode, arg, index] = process.argv.slice(2);
	const candidate = mode === '--candidate';
	if (process.argv.length !== (candidate ? 5 : 4)) throw new Error('missing arguments');
	const summary = candidate ? auditCandidate(arg, index) : audit(mode, arg);
	console.log(JSON.stringify(summary, null, 2));
	if (summary.status === 'hold') process.exitCode = 1;
} catch {
	console.error('Expected a UTC end date (YYYY-MM-DD) and a valid local runs.json index, or --candidate <40-char-sha> <runs.json>.');
	process.exitCode = 2;
}
