// Selftests for #708 C1 ESLint ratchets (eslint-ratchets.mjs) and newly enabled
// quality/type-aware rules wired in eslint.config.mjs.

import { beforeAll, describe, expect, it } from 'vitest';
import { dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { ESLint, RuleTester } from 'eslint';
import svelte from 'eslint-plugin-svelte';
import tseslint from 'typescript-eslint';
import {
	PREFER_SVELTE_REACTIVITY_BASELINE,
	REQUIRE_EACH_KEY_BASELINE,
	assertRatchetBaselineFilesExist,
	assertRatchetBaselineWellFormed,
	ratchetedPreferSvelteReactivityRule,
	ratchetedRequireEachKeyRule,
	// eslint-ratchets.mjs is a plain .mjs config helper (allowJs:false).
	// @ts-expect-error — untyped .mjs import
} from '../../eslint-ratchets.mjs';

const here = dirname(fileURLToPath(import.meta.url));
const webmailRoot = resolve(here, '../..');

const svelteParser = svelte.configs['flat/recommended'].find(
	(cfg) => cfg.languageOptions?.parser,
)?.languageOptions?.parser;

if (!svelteParser) {
	throw new Error('Could not resolve svelte-eslint-parser from eslint-plugin-svelte');
}

const svelteTester = new RuleTester({
	languageOptions: {
		parser: svelteParser,
		parserOptions: {
			parser: tseslint.parser,
		},
	},
});

const PLANTED_SVELTE = '/proj/src/lib/PlantedRatchet.svelte';

svelteTester.run('setjoin-ratchet/require-each-key', ratchetedRequireEachKeyRule, {
	valid: [
		{
			code: `<script lang="ts">let items = [{ id: 1 }];</script>{#each items as item (item.id)}<span>{item.id}</span>{/each}`,
			filename: PLANTED_SVELTE,
			options: [{ baseline: {} }],
		},
		{
			// Files outside src/ are outside ratchet scope.
			code: `{#each [1, 2] as n}<span>{n}</span>{/each}`,
			filename: '/proj/e2e/fixture.svelte',
			options: [{ baseline: {} }],
		},
		{
			// Outer workspace directories named src/ never confuse repo-relative src/ resolution.
			code: `<script>let items = ['a'];</script>{#each items as item}<span>{item}</span>{/each}`,
			filename: '/outer/src/repo/webmail/src/lib/PlantedRatchet.svelte',
			options: [
				{
					baseline: {
						'src/lib/PlantedRatchet.svelte': {
							occurrences: ['{#each items as item}'],
							reason: 'outer src directory edge case test',
						},
					},
				},
			],
		},
		{
			// Exact baseline match passes even when loop body markup changes.
			code: `<script>let items = ['a'];</script>{#each items as item}<div class="updated">{item}</div>{/each}`,
			filename: PLANTED_SVELTE,
			options: [
				{
					baseline: {
						'src/lib/PlantedRatchet.svelte': {
							occurrences: ['{#each items as item}'],
							reason: 'grandfathered static test entry',
						},
					},
				},
			],
		},
		{
			// Multiset semantics allow duplicates only up to frozen count.
			code: `{#each a as x}<span>{x}</span>{/each}{#each a as x}<b>{x}</b>{/each}`,
			filename: PLANTED_SVELTE,
			options: [
				{
					baseline: {
						'src/lib/PlantedRatchet.svelte': {
							occurrences: ['{#each a as x}', '{#each a as x}'],
							reason: 'two grandfathered loops with identical headers',
						},
					},
				},
			],
		},
	],
	invalid: [
		{
			// New unkeyed loop in a clean file fails with noBaseline.
			code: `{#each items as item}<span>{item}</span>{/each}`,
			filename: PLANTED_SVELTE,
			options: [{ baseline: {} }],
			errors: [{ messageId: 'noBaseline' }],
		},
		{
			// Adding a second unkeyed loop exceeds baseline multiset -> unknownOccurrence.
			code: `{#each items as item}<span>{item}</span>{/each}{#each more as m}<span>{m}</span>{/each}`,
			filename: PLANTED_SVELTE,
			options: [
				{
					baseline: {
						'src/lib/PlantedRatchet.svelte': {
							occurrences: ['{#each items as item}'],
							reason: 'single legacy loop',
						},
					},
				},
			],
			errors: [{ messageId: 'unknownOccurrence' }],
		},
		{
			// Replacing an old unkeyed loop with a new one at equal count fails BOTH unknownOccurrence and staleBaseline.
			code: `{#each replacement as r}<span>{r}</span>{/each}`,
			filename: PLANTED_SVELTE,
			options: [
				{
					baseline: {
						'src/lib/PlantedRatchet.svelte': {
							occurrences: ['{#each legacyItems as item}'],
							reason: 'old loop must be shrunk cleanly',
						},
					},
				},
			],
			errors: [{ messageId: 'unknownOccurrence' }, { messageId: 'staleBaseline' }],
		},
		{
			// Removing the last violation without shrinking the baseline fails staleBaseline.
			code: `{#each items as item, i (i)}<span>{item}</span>{/each}`,
			filename: PLANTED_SVELTE,
			options: [
				{
					baseline: {
						'src/lib/PlantedRatchet.svelte': {
							occurrences: ['{#each items as item}'],
							reason: 'now resolved; baseline entry must be deleted',
						},
					},
				},
			],
			errors: [{ messageId: 'staleBaseline' }],
		},
	],
});

svelteTester.run('setjoin-ratchet/prefer-svelte-reactivity', ratchetedPreferSvelteReactivityRule, {
	valid: [
		{
			code: `<script lang="ts">import { SvelteSet } from 'svelte/reactivity'; const seen = new SvelteSet<string>(); seen.add('a');</script>{seen.size}`,
			filename: PLANTED_SVELTE,
			options: [{ baseline: {} }],
		},
		{
			code: `<script>const seen = new Set(); seen.add('a');</script>{seen.size}`,
			filename: PLANTED_SVELTE,
			options: [
				{
					baseline: {
						'src/lib/PlantedRatchet.svelte': {
							occurrences: ['new Set()'],
							reason: 'grandfathered non-reactive Set literal',
						},
					},
				},
			],
		},
	],
	invalid: [
		{
			code: `<script>const items = new Map(); items.set('k', 1);</script>{items.size}`,
			filename: PLANTED_SVELTE,
			options: [{ baseline: {} }],
			errors: [{ messageId: 'noBaseline' }],
		},
		{
			code: `<script>const d = new Date(); d.setHours(12);</script>{d.getHours()}`,
			filename: PLANTED_SVELTE,
			options: [
				{
					baseline: {
						'src/lib/PlantedRatchet.svelte': {
							occurrences: ['new Map()'],
							reason: 'replaced without removing baseline entry',
						},
					},
				},
			],
			errors: [{ messageId: 'unknownOccurrence' }, { messageId: 'staleBaseline' }],
		},
		{
			code: `<script>import { SvelteSet } from 'svelte/reactivity'; const seen = new SvelteSet(); seen.add('a');</script>{seen.size}`,
			filename: PLANTED_SVELTE,
			options: [
				{
					baseline: {
						'src/lib/PlantedRatchet.svelte': {
							occurrences: ['new Set()'],
							reason: 'migrated to SvelteSet; baseline must shrink',
						},
					},
				},
			],
			errors: [{ messageId: 'staleBaseline' }],
		},
	],
});

describe('assertRatchetBaselineWellFormed', () => {
	it('accepts production REQUIRE_EACH_KEY_BASELINE and PREFER_SVELTE_REACTIVITY_BASELINE', () => {
		expect(() => assertRatchetBaselineWellFormed(REQUIRE_EACH_KEY_BASELINE, 'require-each-key')).not.toThrow();
		expect(() =>
			assertRatchetBaselineWellFormed(PREFER_SVELTE_REACTIVITY_BASELINE, 'prefer-svelte-reactivity'),
		).not.toThrow();
	});

	it('rejects malformed baseline keys, empty arrays, and missing reasons', () => {
		expect(() =>
			assertRatchetBaselineWellFormed(
				{ 'src\\lib\\Foo.svelte': { occurrences: ['x'], reason: 'valid reason' } },
				'test',
			),
		).toThrow(/POSIX/);
		expect(() =>
			assertRatchetBaselineWellFormed(
				{ 'components/Foo.svelte': { occurrences: ['x'], reason: 'valid reason' } },
				'test',
			),
		).toThrow(/src\//);
		expect(() =>
			assertRatchetBaselineWellFormed(
				{ 'src/lib/Foo.svelte': { occurrences: [], reason: 'valid reason' } },
				'test',
			),
		).toThrow(/occurrences/);
		expect(() =>
			assertRatchetBaselineWellFormed(
				{ 'src/lib/Foo.svelte': { occurrences: ['x'], reason: 'short' } },
				'test',
			),
		).toThrow(/reason/);
	});

	it('accepts existing baselined files and rejects missing or deleted paths', () => {
		expect(() =>
			assertRatchetBaselineFilesExist(REQUIRE_EACH_KEY_BASELINE, webmailRoot, 'require-each-key'),
		).not.toThrow();
		expect(() =>
			assertRatchetBaselineFilesExist(PREFER_SVELTE_REACTIVITY_BASELINE, webmailRoot, 'prefer-svelte-reactivity'),
		).not.toThrow();
		expect(() =>
			assertRatchetBaselineFilesExist(
				{ 'src/lib/__deleted_or_renamed__.svelte': { occurrences: ['x'], reason: 'stale entry' } },
				webmailRoot,
				'test',
			),
		).toThrow(/missing file/);
	});
});

describe('live eslint.config.mjs ratchets & type-aware rules', () => {
	const eslint = new ESLint({
		cwd: webmailRoot,
		overrideConfigFile: resolve(webmailRoot, 'eslint.config.mjs'),
	});

	async function lintSnippet(code: string, relativePath: string) {
		const [result] = await eslint.lintText(code, {
			filePath: resolve(webmailRoot, relativePath),
		});
		return result.messages;
	}

	beforeAll(async () => {
		await lintSnippet('export {};\n', 'src/planted-type-aware.ts');
	}, 60_000);

	it('rejects unused svelte-ignore directives (svelte/no-unused-svelte-ignore)', async () => {
		const msgs = await lintSnippet(
			`<!-- svelte-ignore a11y_click_events_have_key_events -->\n<div>plain</div>\n`,
			'src/lib/PlantedRatchet.svelte',
		);
		expect(msgs.some((m) => m.ruleId === 'svelte/no-unused-svelte-ignore' && m.severity === 2)).toBe(true);
	});

	it('rejects unused vars while allowing _-prefixed parameters (@typescript-eslint/no-unused-vars)', async () => {
		const msgs = await lintSnippet(
			`export function demo(_allowed: number): number {\n\tconst dead = 1;\n\treturn 42;\n}\n`,
			'src/planted-type-aware.ts',
		);
		const unused = msgs.filter((m) => m.ruleId === '@typescript-eslint/no-unused-vars');
		expect(unused.some((m) => m.message.includes('dead'))).toBe(true);
		expect(unused.some((m) => m.message.includes('_allowed'))).toBe(false);
	});

	it('rejects unkeyed {#each} and non-reactive collections in new Svelte files via ratchets', async () => {
		const msgs = await lintSnippet(
			`<script>let rows = ['a']; const m = new Map(); m.set('k', 1);</script>\n{#each rows as row}<span>{row}</span>{/each}\n{m.size}\n`,
			'src/lib/PlantedRatchet.svelte',
		);
		expect(msgs.some((m) => m.ruleId === 'setjoin-ratchet/require-each-key' && m.severity === 2)).toBe(true);
		expect(msgs.some((m) => m.ruleId === 'setjoin-ratchet/prefer-svelte-reactivity' && m.severity === 2)).toBe(true);
	});

	it('rejects floating and misused promises in src/**/*.ts (projectService)', async () => {
		const msgs = await lintSnippet(
			[
				`async function work(): Promise<void> {}`,
				`function runSync(cb: () => void): void { cb(); }`,
				`export function entry(): void {`,
				`\twork();`,
				`\trunSync(async () => { await Promise.resolve(); });`,
				`}`,
				``,
			].join('\n'),
			'src/planted-type-aware.ts',
		);
		expect(msgs.some((m) => m.ruleId === '@typescript-eslint/no-floating-promises' && m.severity === 2)).toBe(true);
		expect(msgs.some((m) => m.ruleId === '@typescript-eslint/no-misused-promises' && m.severity === 2)).toBe(true);
	});

	it('rejects floating and misused promises in e2e/**/*.ts (e2e/tsconfig.json)', async () => {
		const msgs = await lintSnippet(
			[
				`import { test } from './fixtures/test';`,
				`function register(cb: () => void): void { cb(); }`,
				`test('planted promise regression', async () => {`,
				`\tPromise.resolve(1);`,
				`\tregister(async () => { await Promise.resolve(); });`,
				`});`,
				``,
			].join('\n'),
			'e2e/planted.spec.ts',
		);
		expect(msgs.some((m) => m.ruleId === '@typescript-eslint/no-floating-promises' && m.severity === 2)).toBe(true);
		expect(msgs.some((m) => m.ruleId === '@typescript-eslint/no-misused-promises' && m.severity === 2)).toBe(true);
	}, 30_000);
});
