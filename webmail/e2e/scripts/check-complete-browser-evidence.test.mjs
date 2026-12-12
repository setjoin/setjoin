import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import fs from 'node:fs';
import { fileURLToPath } from 'node:url';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';
import { verifyCompleteBrowserEvidence } from './check-complete-browser-evidence.mjs';

function reportFor(cases, listed = false) {
  return {
    suites: cases.map((item) => ({
      specs: [{
        file: item.file,
        line: item.line,
        column: item.column,
        title: item.title,
        tests: [{
          projectName: item.project,
          results: listed ? [] : [{ status: item.status }],
        }],
      }],
    })),
  };
}

function writeJSON(file, value) {
  fs.writeFileSync(file, `${JSON.stringify(value, null, 2)}\n`);
}

function fixture() {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'setjoin-browser-evidence-'));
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

test('complete-browser evidence accepts the exact source/project inventory', () => {
  const data = fixture();
  const verdict = run(data);
  assert.equal(verdict.status, 'pass');
  assert.equal(verdict.phases['user-parallel'].expected, 2);
  assert.equal(verdict.phases['user-parallel'].passed, 2);
  assert.equal(verdict.phases['user-parallel'].skipped, 0);
});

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
  const command = put('scripts/dev/e2e-browser-complete.sh', fs.readFileSync(source));
  put('bin/curl', '#!/usr/bin/env bash\nexit 0\n');
  put('webmail/e2e/scripts/start-test-stack.sh', 'echo "stack $E2E_BROWSER_COMPLETE $E2E_MEET_LIVE" >> "$LOG"\nexec sleep 20\n');
  const record = [
    'name=$(basename "$PLAYWRIGHT_JSON_OUTPUT_FILE" .json)',
    'echo "$name" >> "$LOG"',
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
  const run = (fail = '', omit = '') => {
    fs.writeFileSync(log, '');
    const result = spawnSync('bash', [command], {
      encoding: 'utf8', timeout: 15000,
      env: {
        PATH: path.join(root, 'bin') + path.delimiter + process.env.PATH,
        LOG: log, FAIL: fail, OMIT: omit,
        E2E_DB_NAME: 'matrix_e2e', E2E_PGPORT: '15473', E2E_PGUSER: 'mail',
        E2E_DB_DSN: 'stale', MEET_LIVE_UI_DSN: 'stale',
      },
    });
    assert.ifError(result.error);
    const events = fs.readFileSync(log, 'utf8').trim().split('\n');
    assert.deepEqual(events.filter(line => !line.startsWith('stack ')),
      ['main', 'user-parallel', 'ca', 'csp', 'onboarding', 'meet', 'verify']);
    assert.deepEqual(events.filter(line => line.startsWith('stack ')), ['stack 1 0', 'stack 0 1']);
    assert.equal(result.status === 0, !fail && !omit);
    assert.equal(result.stdout.includes('browser-complete] PASS'), !fail && !omit);
  };
  run();
  run('main');
  run('csp');
  run('onboarding');
  run('', 'ca'); // the previous report must not count as fresh evidence
});
