#!/usr/bin/env node

import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { spawnSync } from 'node:child_process';
import { PHASES, flattenPlaywrightReport } from './playwright-report.mjs';

const SCRIPT_DIR = path.dirname(fileURLToPath(import.meta.url));
const DEFAULT_MANIFEST = path.resolve(SCRIPT_DIR, '..', 'browser-complete-coverage.json');

function fail(message) {
  throw new Error(message);
}

function readJSON(file, label) {
  if (!file || !fs.statSync(file, { throwIfNoEntry: false })?.isFile()) {
    fail(`${label} missing: ${file ?? '<unset>'}`);
  }
  try {
    return JSON.parse(fs.readFileSync(file, 'utf8'));
  } catch (error) {
    fail(`${label} is not valid JSON (${file}): ${error.message}`);
  }
}

function normalizeFile(file) {
  return String(file).replaceAll('\\', '/').replace(/^\.\//, '');
}

function readExecution(file) {
  const report = readJSON(file, 'Playwright report');
  const tests = flattenPlaywrightReport(report, { requireInitialAttempt: true });
  return { report, tests };
}

export function readTests(file) {
  return readExecution(file).tests;
}

// #797. Check executed reports against the same outcome counts as the
// archived nightly review. Never include runner diagnostics in the summary.
export function phaseReportIssue(report, passed, skipped) {
  if (!Array.isArray(report?.errors) || report.errors.length !== 0) {
    return 'the report needs an empty errors array';
  }
  const stats = report.stats;
  if (stats?.unexpected !== 0 || stats.flaky !== 0) {
    return 'the report must show zero unexpected and flaky tests';
  }
  if (stats.expected !== passed || stats.skipped !== skipped) {
    return 'the report counts disagree with the individual results';
  }
  if (passed === 0) return 'the report contains no passing cases';
  return null;
}

function testKey(test) {
  return [test.project, test.file, `${test.line}:${test.column}`, test.title].join('\u0000');
}

function caseWithoutProject(test) {
  return [test.file, `${test.line}:${test.column}`, test.title].join('\u0000');
}

function describeTest(test) {
  return `${test.project} ${test.file}:${test.line}:${test.column} ${JSON.stringify(test.title)}`;
}

function assertUnique(tests, label) {
  const seen = new Set();
  const duplicates = [];
  for (const test of tests) {
    const key = testKey(test);
    if (seen.has(key)) duplicates.push(describeTest(test));
    seen.add(key);
  }
  if (duplicates.length > 0) {
    fail(`${label} contains duplicate source/project cases: ${duplicates.join(', ')}`);
  }
}

const nodeTestImportGuard = `
import { registerHooks } from 'node:module';
registerHooks({
  resolve(specifier, context, nextResolve) {
    if (specifier === 'node:test' || specifier.startsWith('node:test/')) {
      throw new Error('Browser discovery imported ' + specifier + ' from ' + context.parentURL);
    }
    return nextResolve(specifier, context);
  },
});
`;
const discoveryPreload = 'data:text/javascript,' + encodeURIComponent(nodeTestImportGuard);

export function listBrowserPhase(phase, config, manifestPath) {
  if (!Array.isArray(config?.listArgs) || config.listArgs.length === 0) {
    fail(`${phase} manifest entry must provide listArgs`);
  }
  const webmailRoot = path.resolve(path.dirname(manifestPath), '..');
  const playwright = path.join(webmailRoot, 'node_modules', '@playwright', 'test', 'cli.js');
  if (!fs.statSync(playwright, { throwIfNoEntry: false })?.isFile()) {
    fail(`${phase} expected inventory requires ${playwright}; install Webmail dependencies`);
  }
  const env = { ...process.env, ...(config.env ?? {}) };
  // The list command is deliberately source/config-only. Never let a prior
  // run's JSON reporter redirect this inventory into a mutable result file.
  delete env.PLAYWRIGHT_JSON_OUTPUT_FILE;
  env.E2E_SERVER ??= 'http://127.0.0.1:8080';
  env.E2E_BASE_URL ??= env.E2E_SERVER;
  const args = [...config.listArgs, '--list', '--reporter=json'];
  const result = spawnSync(
    process.execPath,
    ['--import', discoveryPreload, playwright, ...args],
    { cwd: webmailRoot, env, encoding: 'utf8', timeout: 30_000, maxBuffer: 8 * 1024 * 1024 },
  );
  if (result.error || result.status !== 0) {
    fail(`${phase} Playwright --list failed (exit ${result.status}): ${result.error?.message ?? (result.stderr || result.stdout).trim()}`);
  }
  try {
    return { report: JSON.parse(result.stdout), args };
  } catch (error) {
    fail(`${phase} Playwright --list did not return clean JSON: ${error.message}`);
  }
}

function readExpectedInventory(phase, config, manifestPath) {
  if (config.inventory) {
    const inventoryPath = path.resolve(path.dirname(manifestPath), config.inventory);
    return flattenPlaywrightReport(readJSON(inventoryPath, `${phase} expected inventory`), { listed: true });
  }
  const { report } = listBrowserPhase(phase, config, manifestPath);
  return flattenPlaywrightReport(report, { listed: true });
}

function validateManifest(manifest, manifestPath) {
  if (manifest?.schemaVersion !== 1) fail(`unsupported browser coverage manifest schema: ${manifestPath}`);
  for (const phase of PHASES) {
    const config = manifest.phases?.[phase];
    if (!config) fail(`browser coverage manifest missing phase ${phase}`);
    if (!Array.isArray(config.projects) || config.projects.length === 0) {
      fail(`${phase} manifest entry must declare projects`);
    }
  }
  for (const rule of manifest.mainSkipRules ?? []) {
    if (!rule.file || !rule.project || !rule.type || !rule.reason) {
      fail(`mainSkipRules require file, project, type, and reason: ${JSON.stringify(rule)}`);
    }
    if (rule.type === 'gate' && (!rule.gate || !PHASES.includes(rule.gate))) {
      fail(`mainSkipRules gate is not a browser-complete phase: ${JSON.stringify(rule)}`);
    }
    if (!['gate', 'native', 'not-applicable'].includes(rule.type)) {
      fail(`mainSkipRules has unknown type ${rule.type}: ${JSON.stringify(rule)}`);
    }
  }
}

function matchesRule(test, rule) {
  if (normalizeFile(rule.file) !== test.file) return false;
  if (rule.project !== '*' && rule.project !== test.project) return false;
  if (rule.title && rule.title !== '*' && rule.title !== test.title) return false;
  return true;
}

function sameCase(left, right) {
  return caseWithoutProject(left) === caseWithoutProject(right);
}

function compareInventory(phase, actual, expected, config) {
  assertUnique(actual, `${phase} report`);
  assertUnique(expected, `${phase} expected inventory`);
  const actualByKey = new Map(actual.map((test) => [testKey(test), test]));
  const expectedByKey = new Map(expected.map((test) => [testKey(test), test]));
  const missing = expected.filter((test) => !actualByKey.has(testKey(test)));
  const unexpected = actual.filter((test) => !expectedByKey.has(testKey(test)));
  if (missing.length > 0 || unexpected.length > 0) {
    fail(
      `${phase} report does not match the source/project inventory: ` +
        JSON.stringify({
          missing: missing.map(describeTest),
          unexpected: unexpected.map(describeTest),
        }, null, 2),
    );
  }
  const expectedProjects = [...new Set(expected.map((test) => test.project))].sort();
  const declaredProjects = [...new Set(config.projects)].sort();
  if (JSON.stringify(expectedProjects) !== JSON.stringify(declaredProjects)) {
    fail(`${phase} Playwright --list projects ${expectedProjects.join(', ')} do not match manifest ${declaredProjects.join(', ')}`);
  }
  const actualProjects = [...new Set(actual.map((test) => test.project))].sort();
  if (JSON.stringify(actualProjects) !== JSON.stringify(declaredProjects)) {
    fail(`${phase} report projects ${actualProjects.join(', ')} do not match manifest ${declaredProjects.join(', ')}`);
  }
}

function assertStatuses(phase, tests) {
  const invalidAttempts = tests.filter((test) => test.retryFlake);
  if (invalidAttempts.length > 0) {
    fail(`${phase} requires exactly one attempt with numeric retry=0 for each case. Check ${invalidAttempts.map(describeTest).join(', ')}`);
  }
  const bad = tests.filter((test) => !['passed', 'skipped'].includes(test.status));
  if (bad.length > 0) {
    fail(`${phase} contains non-passing tests: ${JSON.stringify(bad, null, 2)}`);
  }
}

function verifyMainSkips(mainTests, reports, manifest) {
  const rules = manifest.mainSkipRules ?? [];
  const external = new Set();
  for (const gate of manifest.externalGates ?? []) {
    const spec = gate.browserCase;
    if (!spec) continue;
    // An out-of-band installer is never counted as a completed browser case.
    const matches = mainTests.filter((test) =>
      test.project === spec.project && test.file === spec.file && test.title === spec.title,
    );
    if (!gate.command?.trim() || !gate.reason?.trim() || gate.includedIn?.length !== 0 ||
        !gate.requires?.length || !spec.skipReason?.trim() || matches.length !== 1 ||
        external.has(matches[0]) || rules.some((rule) => matchesRule(matches[0], rule))) {
      fail('invalid, ambiguous or missing external browser case for ' + gate.id);
    }
    const [test] = matches;
    if (test.status === 'skipped' &&
        (test.skipReasons.length !== 1 || test.skipReasons[0] !== spec.skipReason)) {
      fail('unexpected external browser skip reason for ' + gate.id);
    }
    external.add(test);
  }
  const skipped = mainTests.filter((test) => test.status === 'skipped');
  for (const test of skipped) {
    if (external.has(test)) continue;
    const rule = rules.find((candidate) => matchesRule(test, candidate));
    if (!rule) fail(`main skip has no exact manifest rule: ${describeTest(test)}`);
    if (rule.type === 'native' || rule.type === 'not-applicable') continue;
    const gateTests = reports[rule.gate];
    const gateProject = rule.gateProject ?? test.project;
    const passed = gateTests?.some(
      (candidate) => candidate.project === gateProject && sameCase(candidate, test) && candidate.status === 'passed',
    );
    if (!passed) {
      fail(`main skip was not discharged by its exact gate (${rule.gate}/${gateProject}): ${describeTest(test)}`);
    }
  }
}

export function verifyCompleteBrowserEvidence({ reportPaths, manifestPath = DEFAULT_MANIFEST, verdictPath, quiet = false }) {
  const manifest = readJSON(manifestPath, 'browser coverage manifest');
  validateManifest(manifest, manifestPath);
  const reports = {};
  const summary = {};
  for (const phase of PHASES) {
    const { report, tests } = readExecution(reportPaths[phase]);
    const inventory = readExpectedInventory(phase, manifest.phases[phase], manifestPath);
    compareInventory(phase, tests, inventory, manifest.phases[phase]);
    assertStatuses(phase, tests);
    const skipped = tests.filter((test) => test.status === 'skipped');
    if (phase !== 'main' && skipped.length > 0) {
      fail(`${phase} phase unexpectedly skipped tests: ${JSON.stringify(skipped, null, 2)}`);
    }
    const passed = tests.length - skipped.length;
    const issue = phaseReportIssue(report, passed, skipped.length);
    if (issue) fail(`${phase} evidence failed because ${issue}`);
    reports[phase] = tests;
    summary[phase] = { expected: inventory.length, passed, skipped: skipped.length };
  }
  verifyMainSkips(reports.main, reports, manifest);

  const verdict = {
    status: 'pass',
    manifest: path.relative(path.resolve(manifestPath, '..', '..', '..'), manifestPath),
    phases: summary,
    nativeBrowserExclusions: (manifest.mainSkipRules ?? [])
      .filter((rule) => rule.type === 'native')
      .map((rule) => ({ file: rule.file, project: rule.project, title: rule.title, reason: rule.reason })),
    externalGates: manifest.externalGates ?? [],
  };
  const output = `${JSON.stringify(verdict, null, 2)}\n`;
  if (verdictPath) fs.writeFileSync(verdictPath, output);
  if (!quiet) process.stdout.write(output);
  return verdict;
}

function cli() {
  const [
    mainPath,
    userParallelPath,
    caPath,
    meetPath,
    onboardingPath,
    cspPath,
    verdictPath,
    manifestPath = DEFAULT_MANIFEST,
  ] = process.argv.slice(2);
  if (![mainPath, userParallelPath, caPath, meetPath, onboardingPath, cspPath].every(Boolean)) {
    process.stderr.write(
      'usage: check-complete-browser-evidence.mjs MAIN.json USER_PARALLEL.json CA.json MEET.json ONBOARDING.json CSP.json [VERDICT.json] [MANIFEST.json]\n',
    );
    process.exitCode = 2;
    return;
  }
  try {
    verifyCompleteBrowserEvidence({
      reportPaths: {
        main: mainPath,
        'user-parallel': userParallelPath,
        ca: caPath,
        meet: meetPath,
        onboarding: onboardingPath,
        csp: cspPath,
      },
      manifestPath,
      verdictPath,
    });
  } catch (error) {
    process.stderr.write(`complete-browser-evidence: FAIL — ${error.message}\n`);
    process.exitCode = 1;
  }
}

if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) cli();
