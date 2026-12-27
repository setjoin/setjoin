import { beforeAll, describe, expect, it } from 'vitest';
import { dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { ESLint } from 'eslint';

const here = dirname(fileURLToPath(import.meta.url));
const webmailRoot = resolve(here, '../..');

const eslint = new ESLint({
	cwd: webmailRoot,
	overrideConfigFile: resolve(webmailRoot, 'eslint.config.mjs'),
});

async function lintSnippet(code: string, relativePath: string) {
	const [result] = await eslint.lintText(code, {
		filePath: resolve(webmailRoot, relativePath),
	});
	const fatal = result.messages.filter((m) => m.fatal === true);
	expect(fatal, `fatal lint/parse diagnostics for ${relativePath}`).toEqual([]);
	expect(result.warningCount === 1 && result.messages[0]?.message.includes('File ignored'), `file ignored: ${relativePath}`).toBe(false);
	return result.messages;
}

describe('ESLint Svelte safety guards (#1513 retro)', () => {
	beforeAll(async () => {
		await lintSnippet('export const warmup = 1;\n', 'src/lib/warmup.ts');
	}, 60_000);

	it('bans svelte/reactivity/window in both .svelte.ts and .svelte files', async () => {
		const tsMsgs = await lintSnippet(
			"import { online } from 'svelte/reactivity/window';\nexport const isOnline = () => online.current;\n",
			'src/lib/offline/state.svelte.ts'
		);
		expect(tsMsgs.some((m) => m.ruleId === 'no-restricted-imports' && m.severity === 2)).toBe(true);

		const svelteMsgs = await lintSnippet(
			"<script lang=\"ts\">\nimport { online } from 'svelte/reactivity/window';\nconst ok = online.current;\n</script>\n<p>{ok}</p>\n",
			'src/routes/sample/+page.svelte'
		);
		expect(svelteMsgs.some((m) => m.ruleId === 'no-restricted-imports' && m.severity === 2)).toBe(true);
	});

	it('allows non-window imports from svelte/reactivity', async () => {
		const msgs = await lintSnippet(
			"import { SvelteSet } from 'svelte/reactivity';\nexport const seen = new SvelteSet<string>();\n",
			'src/lib/offline/state.svelte.ts'
		);
		expect(msgs.filter((m) => m.ruleId === 'no-restricted-imports')).toEqual([]);
	});

	it('flags all six Svelte 5 runes inside plain .ts, .test.ts, .js, and .mjs files', async () => {
		const snippets = [
			'$effect(() => {});\n',
			'export const stop = $effect.root(() => {});\n',
			'export const count = $state(0);\n',
			'export const double = $derived.by(() => 2);\n',
			'export const props = $props();\n',
			'export const bound = $bindable(0);\n',
			'$inspect(1);\n',
		];
		for (const file of [
			'src/lib/sample.ts',
			'src/routes/sample.test.ts',
			'src/lib/sample.js',
			'src/lib/sample.mjs',
		]) {
			for (const code of snippets) {
				const msgs = await lintSnippet(code, file);
				expect(
					msgs.some((m) => m.ruleId === 'no-restricted-syntax' && m.severity === 2),
					`${file}: ${code.trim()}`
				).toBe(true);
			}
		}
	});

	it('allows Svelte 5 runes inside .svelte.ts, .svelte.test.ts, and .d.ts files', async () => {
		const runeCode = [
			'export const count = $state(0);',
			'export const double = $derived.by(() => count * 2);',
			'export const stop = $effect.root(() => { $effect(() => { void double; }); });',
			'export const props = $props();',
			'export const bound = $bindable(0);',
			'$inspect(count);',
			'',
		].join('\n');
		for (const file of ['src/lib/offline/state.svelte.ts', 'src/lib/offline/state.svelte.test.ts']) {
			const msgs = await lintSnippet(runeCode, file);
			expect(msgs.filter((m) => m.ruleId === 'no-restricted-syntax'), file).toEqual([]);
		}

		const dtsConfig = await eslint.calculateConfigForFile(resolve(webmailRoot, 'src/lib/edge/schema.d.ts'));
		const dtsRule = dtsConfig.rules?.['no-restricted-syntax'];
		expect(dtsRule === undefined || (Array.isArray(dtsRule) && dtsRule[0] === 0)).toBe(true);
	});

	it('keeps native popup ban active alongside the new syntax rule', async () => {
		const msgs = await lintSnippet("export function boom() { alert('x'); }\n", 'src/lib/sample.ts');
		expect(msgs.some((m) => m.ruleId === 'no-restricted-globals' && m.severity === 2)).toBe(true);
	});
});
