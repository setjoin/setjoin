import assert from 'node:assert/strict';
import fs from 'node:fs';
import { fileURLToPath } from 'node:url';
import { listBrowserPhase } from './check-complete-browser-evidence.mjs';
import { PHASES, flattenPlaywrightReport } from './playwright-report.mjs';

const manifestPath = fileURLToPath(new URL('../browser-complete-coverage.json', import.meta.url));
const manifest = JSON.parse(fs.readFileSync(manifestPath, 'utf8'));
const setupMatch = {
  setup: '/global\\.setup\\.ts/',
  teardown: '/global\\.teardown\\.ts/',
};
const browserMatch = '**/*.@(spec|test).?(c|m)[jt]s?(x)';
const nodeOnlyFiles = [
  '**/e2e/scripts/check-complete-browser-evidence.test.mjs',
  '**/e2e/scripts/static-spa-server.test.mjs',
  '**/e2e/scripts/summarize-browser-complete.test.mjs',
];

for (const phase of PHASES) {
  const definition = manifest.phases[phase];
  const { report, args } = listBrowserPhase(phase, definition, manifestPath);
  assert.deepEqual(report.config.argv.slice(2), args, phase + ' selector arguments');
  const selected = flattenPlaywrightReport(report, { listed: true });
  const projects = [...new Set(selected.map((test) => test.project))].sort();
  assert.deepEqual(projects, [...definition.projects].sort(), phase + ' projects');
  if (phase === 'onboarding') {
    assert.deepEqual(
      report.config.projects.map((project) => project.retries),
      [0],
      'Onboarding must start once per disposable database',
    );
  }
  if (!definition.listArgs.includes('--config')) {
    for (const project of report.config.projects) {
      assert.deepEqual(project.testMatch, [setupMatch[project.name] ?? browserMatch], project.name + ' file matching');
      assert.deepEqual([...project.testIgnore].sort(), nodeOnlyFiles, project.name + ' exclusions');
    }
  }
  console.log(phase + ': playwright ' + args.join(' ') + ' (' + selected.length + ' listed)');
}
