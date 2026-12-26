import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { cp, mkdtemp, readFile, rm, writeFile } from 'node:fs/promises';
import { readFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import test from 'node:test';
import { checkSqlProjection } from './exchange-replacement-registry.mjs';

test('committed registry projections are deterministic and retain CJK labels', () => {
  const result = spawnSync(process.execPath, ['scripts/guards/exchange-replacement-registry.mjs', '--check'], { encoding: 'utf8' });
  assert.equal(result.status, 0, result.stderr);
  const projection = JSON.parse(readFileSync('config/exchange-replacement/generated/exchange-replacement-v1.json', 'utf8'));
  assert.match(projection.capabilities[0].outcome.zh, /[\u3400-\u9fff]/u);
  assert.equal(new Set(projection.capabilities.map((item) => item.id)).size, projection.capabilities.length);
  assert.ok(projection.sourceDigest.match(/^[a-f0-9]{64}$/));
});

test('checks the latest numeric migration for each registry version and prints caller-framed SQL', async (t) => {
  const dir = await mkdtemp(join(tmpdir(), 'exchange-registry-seed-'));
  t.after(() => rm(dir, { recursive: true, force: true }));
  const projection = JSON.parse(readFileSync('config/exchange-replacement/generated/exchange-replacement-v1.json', 'utf8'));
  const baseline = join(dir, 'V001__baseline.sql');
  const seed = (data) => {
    const escaped = JSON.stringify(data).replaceAll("'", "''");
    return [
      'INSERT INTO public.exchange_registry_snapshots (registry_version, source_digest, projection, installed_at)',
      "VALUES (" + data.registryVersion + ", '" + data.sourceDigest + "', '" + escaped + "', transaction_timestamp());",
      '',
    ].join('\n');
  };
  const run = (mode) => spawnSync(process.execPath, ['scripts/guards/exchange-replacement-registry.mjs', mode], {
    encoding: 'utf8',
    env: { ...process.env, EXCHANGE_REPLACEMENT_SCHEMA_DIR: dir },
  });
  const reordered = Object.fromEntries(Object.entries(projection).reverse());
  await writeFile(baseline, seed(reordered));
  let result = run('--check');
  assert.equal(result.status, 0, result.stderr);

  await writeFile(baseline, seed({ ...reordered, capabilities: [] }));
  result = run('--check');
  assert.notEqual(result.status, 0);
  assert.match(result.stderr, /generated SQL projection drift at V001/);

  const next = { ...reordered, registryVersion: 2 };
  await assert.rejects(checkSqlProjection(next, dir), /missing SQL projection for registry version 2/);
  await writeFile(baseline, seed(reordered) + seed(next));
  await checkSqlProjection(next, dir);
  await writeFile(join(dir, 'V999__older.sql'), seed({ ...reordered, capabilities: [] }));
  await assert.rejects(checkSqlProjection(projection, dir), /projection drift at V999/);
  await writeFile(join(dir, 'V1000__update.sql'), seed(projection));
  const latest = join(dir, 'V1001__next.sql');
  await writeFile(latest, seed({ ...next, sourceDigest: '0'.repeat(64) }));
  await checkSqlProjection(projection, dir);
  await assert.rejects(checkSqlProjection(next, dir), /projection drift at V1001/);
  await writeFile(latest, seed(next));
  await checkSqlProjection(next, dir);
  await writeFile(latest, seed(next) + seed(next));
  await assert.rejects(checkSqlProjection(next, dir), /duplicate SQL projection for registry version 2/);

  result = run('--print-sql');
  assert.equal(result.status, 0, result.stderr);
  assert.match(result.stdout, /INSERT INTO public\.exchange_registry_snapshots/);
  assert.doesNotMatch(result.stdout, /schema_migrations|^BEGIN;|^COMMIT;/m);
});

test('compiler is fail-closed on unsupported mode', () => {
  const result = spawnSync(process.execPath, ['scripts/guards/exchange-replacement-registry.mjs', '--unknown'], { encoding: 'utf8' });
  assert.notEqual(result.status, 0);
  assert.match(result.stderr, /E_EXCHANGE_REGISTRY_INVALID/);
});

// D-CONFIG-002 (GENERATED-ARTIFACT-INJECTION): registry/catalog versions and
// root enumerators are interpolated into executable SQL and the collector
// command allowlist, so the compiler must fail closed on any mutant of the
// version/type/version-contract invariants — a maintainer running `--write`
// can never project an unvalidated catalog field.
async function withMutatedSource(t, mutate, mode = '--write') {
  const dir = await mkdtemp(join(tmpdir(), 'exchange-registry-mutant-'));
  t.after(() => rm(dir, { recursive: true, force: true }));
  await cp('config/exchange-replacement', dir, { recursive: true });
  await mutate(dir);
  return spawnSync(process.execPath, ['scripts/guards/exchange-replacement-registry.mjs', mode], {
    encoding: 'utf8',
    env: { ...process.env, EXCHANGE_REPLACEMENT_SOURCE_DIR: dir },
  });
}

async function mutateJson(dir, file, mutator) {
  const path = join(dir, file);
  const doc = JSON.parse(await readFile(path, 'utf8'));
  mutator(doc);
  await writeFile(path, JSON.stringify(doc, null, 2));
}

const versionMutants = [
  { name: 'registry version as string', file: 'registry-v1.json', mutate: (doc) => { doc.registryVersion = '1'; } },
  { name: 'registry version as float', file: 'registry-v1.json', mutate: (doc) => { doc.registryVersion = 1.5; } },
  { name: 'registry version below range', file: 'registry-v1.json', mutate: (doc) => { doc.registryVersion = 0; } },
  { name: 'registry version outside accepted range', file: 'registry-v1.json', mutate: (doc) => { doc.registryVersion = 99; } },
  { name: 'catalog version as string', file: 'discovery-catalog-v1.json', mutate: (doc) => { doc.catalogVersion = '1'; } },
  { name: 'catalog version outside accepted range', file: 'discovery-catalog-v1.json', mutate: (doc) => { doc.catalogVersion = 99; } },
  { name: 'root enumerator not Get-*', file: 'discovery-catalog-v1.json', mutate: (doc) => { doc.roots[0].enumerator = 'Invoke-OrganizationConfig'; } },
  { name: 'root enumerator with shell metacharacters', file: 'discovery-catalog-v1.json', mutate: (doc) => { doc.roots[0].enumerator = 'Get-OrganizationConfig$(id)'; } },
  { name: 'cell collectorVersion outside accepted range', file: 'support-cells-v1.json', mutate: (doc) => { doc.cells[0].collectorVersion = '2'; } },
];

for (const mutant of versionMutants) {
  test(`compiler rejects ${mutant.name}`, async (t) => {
    const result = await withMutatedSource(t, (dir) => mutateJson(dir, mutant.file, mutant.mutate));
    assert.notEqual(result.status, 0, `mutant accepted: ${result.stdout}`);
    assert.match(result.stderr, /E_EXCHANGE_REGISTRY_INVALID/);
  });
}

test('compiler accepts the committed sources unmutated', async (t) => {
  const result = await withMutatedSource(t, async () => {}, '--print-sql');
  assert.equal(result.status, 0, result.stderr);
});
