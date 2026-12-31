import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';
import { fileURLToPath } from 'node:url';
import yaml from 'js-yaml';

const generator = fileURLToPath(new URL('./gen-rust-dtos.mjs', import.meta.url));
const spec = new URL('../openapi/edge.v1.yaml', import.meta.url);
const baseline = yaml.load(fs.readFileSync(spec, 'utf8'));

function generate(t, doc) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'edge-dtos-'));
  t.after(() => fs.rmSync(dir, { recursive: true }));
  const input = path.join(dir, 'input.yaml');
  const output = path.join(dir, 'generated.rs');
  fs.writeFileSync(input, JSON.stringify(doc));
  const { status, stderr } = spawnSync(process.execPath, [generator, input, output], { encoding: 'utf8' });
  return { status, stderr, output };
}

test('each scalar union serializes only finite floating-point values', (t) => {
  const doc = structuredClone(baseline);
  doc.components.schemas['Rules.AnotherValue'] = structuredClone(doc.components.schemas['Rules.RuleConditionValue']);
  const { status, stderr, output } = generate(t, doc);
  assert.equal(status, 0, stderr);
  const generated = fs.readFileSync(output, 'utf8');
  const floatingVariants = generated.split('\n').filter(line => line.trim().startsWith('Float64('));
  assert.equal(floatingVariants.length, 2);
  for (const variant of floatingVariants) assert.match(variant, /serialize_with = "crate::wire::finite_float"/);
});

test('the Edge schema regenerates the checked-in Rust DTOs', (t) => {
  const { status, stderr, output } = generate(t, baseline);
  assert.equal(status, 0, stderr);
  const committed = new URL('../../../server/crates/edge-contract/src/generated.rs', import.meta.url);
  assert.deepEqual(fs.readFileSync(output), fs.readFileSync(committed));
});

for (const [key, change] of [
  ['Rules.ApplyRetroRequest', (schema) => delete schema.properties.window],
  ['Rules.RuleTemplateParameter', (schema) => schema.required.push('required')],
  ['Rules.RuleAction', (schema) => delete schema.properties.params],
  ['Admin.GuestDetail', (schema) => delete schema.properties.appEntitlements],
  ['Rules.TemplateBindings', (schema) => delete schema.additionalProperties],
  ['Offline.ViewPreferences', (schema) => delete schema.additionalProperties],
  ['Health.ReadyVerdict', (schema) => schema.enum.push('failed')],
  ['Rules.RuleConditionValue', (schema) => schema.anyOf.push({ type: 'number', format: 'double' })],
]) {
  test('generator refuses a changed wire contract for ' + key + ' before writing', (t) => {
    const doc = structuredClone(baseline);
    change(doc.components.schemas[key]);
    const { status, stderr, output } = generate(t, doc);
    assert.equal(status, 1, stderr);
    assert.ok(stderr.includes(key), stderr);
    assert.equal(fs.existsSync(output), false);
  });
}
