import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import fs from 'node:fs';
import { fileURLToPath } from 'node:url';
import os from 'node:os';
import path from 'node:path';
import test, { after } from 'node:test';
import { verifyCompleteBrowserEvidence } from './check-complete-browser-evidence.mjs';

function reportFor(cases, listed = false) {
  return {
    // Discovery has no executed outcomes. Playwright counts only expected
    // passes in stats.expected, unlike the verdict's full inventory count.
    ...(!listed && {
      errors: [],
      stats: {
        startTime: '2026-12-20T04:01:00.000Z', duration: 1000,
        expected: cases.filter((item) => item.status === 'passed').length,
        skipped: cases.filter((item) => item.status === 'skipped').length,
        unexpected: 0, flaky: 0,
      },
    }),
    suites: cases.map((item) => ({
      specs: [{
        file: item.file,
        line: item.line,
        column: item.column,
        title: item.title,
        tests: [{
          projectName: item.project,
          annotations: item.annotations ?? [],
          results: listed ? [] : [{ status: item.status, retry: 0 }],
        }],
      }],
    })),
  };
}

function writeJSON(file, value) {
  fs.writeFileSync(file, `${JSON.stringify(value, null, 2)}\n`);
}

const fixtures = fs.mkdtempSync(path.join(os.tmpdir(), 'setjoin-browser-evidence-'));
after(() => fs.rmSync(fixtures, { recursive: true, force: true }));

function fixture() {
  const root = fs.mkdtempSync(path.join(fixtures, 'case-'));
  const cases = {
    main: [
      { file: 'mail.spec.ts', line: 10, column: 1, title: 'same title', project: 'chromium', status: 'skipped' },
      { file: 'mail.spec.ts', line: 10, column: 1, title: 'same title', project: 'admin-chromium', status: 'skipped' },
      { file: 'plain.spec.ts', line: 20, column: 1, title: 'plain pass', project: 'chromium', status: 'passed' },
      { file: 'plain.spec.ts', line: 20, column: 1, title: 'plain pass', project: 'admin-chromium', status: 'passed' },
    ],
    'user-parallel': [
      { file: 'parallel.spec.ts', line: 15, column: 1, title: 'parallel pass', project: 'user-parallel', status: 'passed' },
      { file: 'parallel.spec.ts', line: 25, column: 1, title: 'parallel second pass', project: 'user-parallel', status: 'passed' },
    ],
    ca: [{ file: 'mail.spec.ts', line: 10, column: 1, title: 'same title', project: 'chromium', status: 'passed' }],
    meet: [{ file: 'meet.spec.ts', line: 30, column: 1, title: 'meet pass', project: 'chromium', status: 'passed' }],
    onboarding: [{ file: 'onboarding.spec.ts', line: 40, column: 1, title: 'boot pass', project: 'onboarding-chromium', status: 'passed' }],
    csp: [{ file: 'csp.spec.ts', line: 50, column: 1, title: 'csp pass', project: 'chromium', status: 'passed' }],
  };
  const manifest = {
    schemaVersion: 1,
    phases: Object.fromEntries(Object.entries(cases).map(([phase, phaseCases]) => [phase, {
      inventory: `${phase}.expected.json`,
      projects: [...new Set(phaseCases.map((item) => item.project))],
    }])),
    mainSkipRules: [
      { file: 'mail.spec.ts', project: 'chromium', type: 'gate', gate: 'ca', reason: 'fixture gate' },
      { file: 'mail.spec.ts', project: 'admin-chromium', type: 'not-applicable', reason: 'fixture project boundary' },
    ],
    externalGates: [],
  };
  const reports = {};
  for (const [phase, phaseCases] of Object.entries(cases)) {
    reports[phase] = path.join(root, `${phase}.json`);
    writeJSON(reports[phase], reportFor(phaseCases));
    writeJSON(path.join(root, `${phase}.expected.json`), reportFor(phaseCases, true));
  }
  const manifestPath = path.join(root, 'manifest.json');
  writeJSON(manifestPath, manifest);
  return { root, cases, reports, manifestPath };
}

function run(fixtureData, overrides = {}) {
  const reportPaths = { ...fixtureData.reports };
  for (const [phase, cases] of Object.entries(overrides)) {
    writeJSON(reportPaths[phase], reportFor(cases));
  }
  return verifyCompleteBrowserEvidence({
    reportPaths,
    manifestPath: fixtureData.manifestPath,
    quiet: true,
  });
}

function externalFixture() {
  const data = fixture();
  const manifest = JSON.parse(fs.readFileSync(data.manifestPath, 'utf8'));
  const entry = data.cases.main[3];
  const { file, title, project } = entry;
  const skipReason = 'dedicated installer runtime required';
  const gate = {
    id: 'installer', command: 'bash scripts/dev/installer.sh', includedIn: [], requires: ['Docker'],
    reason: 'Dedicated Docker host', browserCase: { file, project, title, skipReason },
  };
  manifest.externalGates.push(gate);
  entry.status = 'skipped';
  entry.annotations = [{ type: 'skip', description: skipReason }];
  writeJSON(data.manifestPath, manifest);
  return { data, manifest, entry, gate };
}

test('external installer remains a named exclusion and does not count as a browser pass', () => {
  const { data, gate } = externalFixture();
  const verdict = run(data, { main: data.cases.main });
  assert.equal(verdict.phases.main.skipped, 3);
  assert.equal(verdict.phases.main.passed, 1);
  assert.deepEqual(verdict.externalGates, [gate]);
});

test('external installer requires an exact source, project, title, reason and separate command', () => {
  for (const mutate of [
    ({ gate }) => { gate.browserCase.project = '*'; },
    ({ gate }) => { gate.browserCase.title = '*'; },
    ({ gate }) => { gate.browserCase.file = 'other.spec.ts'; },
    ({ gate }) => { gate.command = ''; },
    ({ gate }) => { gate.includedIn = ['main']; },
    ({ entry }) => { entry.annotations = []; },
    ({ entry }) => { entry.annotations[0].description = 'another reason'; },
    ({ manifest, gate }) => { manifest.externalGates.push(gate); },
  ]) {
    const f = externalFixture();
    mutate(f);
    writeJSON(f.data.manifestPath, f.manifest);
    assert.throws(() => run(f.data, { main: f.data.cases.main }), /external|main skip/);
  }
});

test('complete-browser evidence accepts the exact source/project inventory', () => {
  const data = fixture();
  const verdict = run(data);
  assert.equal(verdict.status, 'pass');
  assert.deepEqual(verdict.phases.main, { expected: 4, passed: 2, skipped: 2 });
  assert.equal(verdict.phases['user-parallel'].expected, 2);
  assert.equal(verdict.phases['user-parallel'].passed, 2);
  assert.equal(verdict.phases['user-parallel'].skipped, 0);
});

// #797. A retained run must also satisfy the nightly report checks even
// when every individually selected case has its expected first result.
for (const [name, phase, change] of [
  ['a runner error', 'meet', (r) => { r.errors.push({ message: 'private runner diagnostic' }); }],
  ['missing errors', 'main', (r) => { delete r.errors; }],
  ['malformed errors', 'ca', (r) => { r.errors = {}; }],
  ['a missing stats object', 'csp', (r) => { delete r.stats; }],
  ['a reported failure', 'onboarding', (r) => { r.stats.unexpected = 1; }],
  ['a reported flake', 'user-parallel', (r) => { r.stats.flaky = 1; }],
  ['string zero', 'meet', (r) => { r.stats.unexpected = '0'; }],
  ['boolean false', 'ca', (r) => { r.stats.flaky = false; }],
  ['skips counted as passes', 'main', (r) => { r.stats.expected = 4; }],
  ['underreported skips', 'main', (r) => { r.stats.skipped = 1; }],
  ['swapped classifications with the same total', 'main', (r) => {
    r.stats.expected = 3;
    r.stats.skipped = 1;
  }],
  ...['unexpected', 'flaky', 'expected', 'skipped'].map((key) =>
    ['missing stats.' + key, 'user-parallel', (r) => { delete r.stats[key]; }]),
]) {
  test('browser verdict rejects ' + name, () => {
    const data = fixture();
    const report = reportFor(data.cases[phase]);
    change(report);
    writeJSON(data.reports[phase], report);
    assert.throws(() => run(data), (error) => {
      assert.match(error.message, new RegExp(phase + '.*(report|error|stats|count)', 'i'));
      assert.doesNotMatch(error.message, /private runner diagnostic/);
      return true;
    });
  });
}

test('declared skips cannot replace every actual pass in main', () => {
  const data = fixture();
  const manifest = JSON.parse(fs.readFileSync(data.manifestPath, 'utf8'));
  for (const entry of data.cases.main.filter((item) => item.status === 'passed')) {
    entry.status = 'skipped';
    manifest.mainSkipRules.push({
      file: entry.file, project: entry.project, title: entry.title, type: 'not-applicable', reason: 'fixture boundary',
    });
  }
  writeJSON(data.manifestPath, manifest);
  assert.throws(() => run(data, { main: data.cases.main }), /main.*(pass|report|count)/i);
});

test('the verifier CLI cannot publish a passing verdict after a runner error', () => {
  const data = fixture();
  const report = reportFor(data.cases.meet);
  report.errors.push({ message: 'private runner diagnostic' });
  writeJSON(data.reports.meet, report);
  const script = fileURLToPath(new URL('./check-complete-browser-evidence.mjs', import.meta.url));
  const verdict = path.join(data.root, 'verdict.json');
  const result = spawnSync(process.execPath, [
    script, data.reports.main, data.reports['user-parallel'], data.reports.ca,
    data.reports.meet, data.reports.onboarding, data.reports.csp, verdict, data.manifestPath,
  ], { encoding: 'utf8' });
  assert.ifError(result.error);
  assert.equal(result.status, 1);
  assert.match(result.stderr, /FAIL.*meet/i);
  assert.doesNotMatch(result.stdout + result.stderr, /private runner diagnostic/);
  assert.equal(fs.existsSync(verdict), false);
});

// #707 requires a single initial result for every selected case, including
// main skips discharged by another phase. Keep the source inventory intact.
for (const [name, phase, results] of [
  ['missing first attempt', 'meet', []],
  ['missing retry number', 'meet', [{ status: 'passed' }]],
  ['only the passing retry', 'meet', [{ status: 'passed', retry: 1 }]],
  ['duplicate initial passes', 'ca', [{ status: 'passed', retry: 0 }, { status: 'passed', retry: 0 }]],
  ['failure followed by a pass', 'ca', [{ status: 'failed', retry: 0 }, { status: 'passed', retry: 1 }]],
  ['declared skip on retry', 'main', [{ status: 'skipped', retry: 1 }]],
  ['repeated declared skip', 'main', [{ status: 'skipped', retry: 0 }, { status: 'skipped', retry: 1 }]],
  ...[null, false, '', '0', -1, 0.5].map((retry) => [
    'invalid retry number ' + JSON.stringify(retry), 'user-parallel', [{ status: 'passed', retry }],
  ]),
]) {
  test('browser verdict rejects ' + name, () => {
    const data = fixture();
    const report = reportFor(data.cases[phase]);
    report.suites[0].specs[0].tests[0].results = results;
    writeJSON(data.reports[phase], report);
    assert.throws(() => run(data), new RegExp(phase + '.*(retry|attempt|flaky)', 'i'));
  });
}

test('mutant: removing one listed user-parallel case is rejected instead of producing a narrowed green', () => {
  const data = fixture();
  const narrowed = data.cases['user-parallel'].slice(1);
  assert.throws(
    () => run(data, { 'user-parallel': narrowed }),
    /does not match the source\/project inventory.*missing/s,
  );
});

test('mutant: a skipped user-parallel case is rejected fail-closed', () => {
  const data = fixture();
  const skipped = data.cases['user-parallel'].map((item, idx) =>
    idx === 0 ? { ...item, status: 'skipped' } : item,
  );
  assert.throws(
    () => run(data, { 'user-parallel': skipped }),
    /user-parallel phase unexpectedly skipped tests/,
  );
});

test('mutant: removing one listed case is rejected instead of producing a narrowed green', () => {
  const data = fixture();
  const narrowed = data.cases.main.slice(1);
  assert.throws(
    () => run(data, { main: narrowed }),
    /does not match the source\/project inventory.*missing/s,
  );
});

test('mutant: a same-title pass in another project cannot discharge a skipped case', () => {
  const data = fixture();
  const manifest = JSON.parse(fs.readFileSync(data.manifestPath, 'utf8'));
  manifest.mainSkipRules = manifest.mainSkipRules.filter((rule) => rule.project !== 'admin-chromium');
  writeJSON(data.manifestPath, manifest);
  assert.throws(
    () => run(data),
    /main skip has no exact manifest rule: admin-chromium mail\.spec\.ts:10:1/,
  );
});

test('mutant: a skipped dedicated-phase case is rejected even when its report is non-empty', () => {
  const data = fixture();
  const skipped = data.cases.ca.map((item) => ({ ...item, status: 'skipped' }));
  assert.throws(
    () => run(data, { ca: skipped }),
    /ca phase unexpectedly skipped tests/,
  );
});

// Exercise the entry point without spawning services. The Playwright adapter
// records the phase, publishes one report and returns a controlled exit code.
test('browser-complete retains all six fresh reports and a failure from any phase', (t) => {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'browser-evidence-'));
  t.after(() => fs.rmSync(root, { recursive: true, force: true }));
  const put = (name, content) => {
    const file = path.join(root, name);
    fs.mkdirSync(path.dirname(file), { recursive: true });
    fs.writeFileSync(file, content, { mode: 0o700 });
    return file;
  };
  const source = fileURLToPath(new URL('../../../scripts/dev/e2e-browser-complete.sh', import.meta.url));
  put('scripts/dev/e2e-browser-complete.sh', fs.readFileSync(source));
  put('scripts/dev/e2e-stack.sh', fs.readFileSync(path.join(path.dirname(source), 'e2e-stack.sh')));
  // The Windows bash.exe alias launches WSL, which cannot use this Windows fixture.
  const gitBash = path.join(process.env.ProgramFiles ?? 'C:/Program Files', 'Git/bin/bash.exe');
  const bash = process.platform === 'win32' && fs.existsSync(gitBash) ? gitBash : 'bash';
  put('bin/curl', '#!/usr/bin/env bash\nexit 0\n');
  put('webmail/e2e/scripts/start-test-stack.sh', [
    'echo "stack $E2E_BROWSER_COMPLETE $E2E_MEET_LIVE" >> "$LOG"',
    'if [[ "$FAULT" == stale ]]; then exit 7; fi',
    'if [[ "$FAULT" == foreign ]]; then echo 0 >&3; sleep 0.25; exit 5; fi',
    'trap \'exit 0\' TERM',
    'if [[ "$FAULT" == cleanup ]]; then trap \'exit 9\' TERM; fi',
    'if [[ "$E2E_STACK_NOTIFY" == 1 ]]; then echo "$$" >&3; fi',
    'while true; do sleep 0.1; done',
  ].join('\n'));
  const record = [
    'name=$(basename "$PLAYWRIGHT_JSON_OUTPUT_FILE" .json)',
    'echo "$name" >> "$LOG"',
    'if [[ "$name" == meet ]]; then echo "$E2E_SERVER $MEET_LIVE_UI_BASE" > "$LOG.origins"; fi',
    // Model how Playwright replaces the contents of its output directory.
    'if [[ "$name" != csp && "$name" != onboarding ]]; then',
    '  results=$(dirname "$PLAYWRIGHT_JSON_OUTPUT_FILE")',
    '  dir="$results/default"',
    '  for arg in "$@"; do case "$arg" in --output=*) dir="${arg#--output=}" ;; esac; done',
    '  [[ "$dir" == "$results/"* ]] || exit 11',
    '  mkdir -p "$dir"',
    '  echo "$name:$FAIL" > "$dir/trace.zip"',
    'fi',
    'if [[ "$name" != "$OMIT" ]]; then echo "{}" > "$PLAYWRIGHT_JSON_OUTPUT_FILE"; fi',
    'if [[ "$name" == "$FAIL" ]]; then exit 7; fi',
    'test "$E2E_DB_DSN" = "user=mail host=127.0.0.1 port=15473 dbname=matrix_e2e sslmode=disable" || exit 9',
    'if [[ "$name" == meet ]]; then test "$MEET_LIVE_UI_DSN" = "$E2E_DB_DSN" || exit 10; fi',
    'exit 0',
  ].join('\n');
  put('scripts/ci/playwright-supported.sh', record);
  put('scripts/dev/e2e-onboarding.sh', record);
  put('webmail/e2e/scripts/check-complete-browser-evidence.mjs', [
    'import fs from "node:fs";',
    'fs.appendFileSync(process.env.LOG, "verify\\n");',
    'if (process.argv.slice(2, 8).some(p => !fs.existsSync(p))) process.exit(11);',
  ].join('\n'));
  const log = path.join(root, 'log');
  const run = (fail = '', omit = '', fault = '') => {
    fs.writeFileSync(log, '');
    fs.rmSync(log + '.origins', { force: true });
    const result = spawnSync(bash, ['--noprofile', '--norc', '-c',
      'export PATH="$PWD/bin:/usr/bin:$PATH"; exec bash scripts/dev/e2e-browser-complete.sh',
    ], {
      cwd: root, encoding: 'utf8', timeout: 15000,
      env: {
        PATH: process.env.PATH, TMPDIR: root.replaceAll('\\', '/'),
        LOG: log.replaceAll('\\', '/'), FAIL: fail, OMIT: omit, FAULT: fault,
        E2E_GATEWAY_PORT: '17493', MEET_LIVE_UI_BASE: 'stale',
        E2E_DB_NAME: 'matrix_e2e', E2E_PGPORT: '15473', E2E_PGUSER: 'mail',
        E2E_DB_DSN: 'stale', MEET_LIVE_UI_DSN: 'stale',
      },
    });
    assert.ifError(result.error);
    assert.equal(result.signal, null, result.stderr);
    assert.deepEqual(fs.readdirSync(root).filter((file) => file.startsWith('setjoin-stack.')), []);
    const events = fs.readFileSync(log, 'utf8').trim().split('\n');
    if (fault) {
      assert.notEqual(result.status, 0, result.stdout);
      assert.ok(!result.stdout.includes('browser-complete] PASS'));
      if (fault === 'stale' || fault === 'foreign') {
        assert.deepEqual(events, ['stack 1 0'], 'a stale response or mismatched supervisor cannot start a phase');
      }
      if (fault === 'cleanup') assert.ok(events.includes('csp') && !events.includes('onboarding'), 'failed cleanup must stop the run');
      return;
    }
    assert.deepEqual(events.filter(line => !line.startsWith('stack ')),
      ['main', 'user-parallel', 'ca', 'csp', 'onboarding', 'meet', 'verify']);
    assert.deepEqual(events.filter(line => line.startsWith('stack ')), ['stack 1 0', 'stack 0 1']);
    assert.equal(fs.readFileSync(log + '.origins', 'utf8').trim(), 'http://127.0.0.1:17493 http://127.0.0.1:17493',
      'Meet setup and the live UI must use the same disposable gateway');
    for (const phase of ['main', 'user-parallel', 'ca', 'meet']) {
      const artifact = path.join(root, 'webmail/test-results/browser-complete/artifacts', phase, 'trace.zip');
      assert.equal(fs.readFileSync(artifact, 'utf8').trim(), phase + ':' + fail);
    }
    assert.equal(result.status === 0, !fail && !omit);
    assert.equal(result.stdout.includes('browser-complete] PASS'), !fail && !omit);
  };
  run();
  run('main');
  run('user-parallel');
  run('ca');
  run('meet');
  run('csp');
  run('onboarding');
  run('', 'ca'); // the previous report must not count as fresh evidence
  run('', '', 'stale');
  run('', '', 'foreign');
  run('', '', 'cleanup');
});
