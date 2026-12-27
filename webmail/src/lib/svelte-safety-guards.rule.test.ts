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
	return result.messages;
}

describe('ESLint Svelte safety guards (#1513 retro)', () => {
	beforeAll(async () => {
		await lintSnippet('export const warmup = 1;\n', 'src/lib/warmup.ts');
	}, 60_000);

	it('bans svelte/reactivity/window in both .svelte.ts and .svelte files', async () => {
		const tsMsgs = await lintSnippet(
			"import { online } from 'svelte/reactivity/window';\nexport const isOnline = () => online.current;\n",
			'src/lib/sample.svelte.ts'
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
			'src/lib/sample.svelte.ts'
		);
		expect(msgs.filter((m) => m.ruleId === 'no-restricted-imports')).toEqual([]);
	});

	it('flags Svelte 5 runes inside plain .ts and .test.ts files', async () => {
		const snippets = [
			'$effect(() => {});\n',
			'export const stop = $effect.root(() => {});\n',
			'export const count = $state(0);\n',
			'export const double = $derived.by(() => 2);\n',
		];
		for (const file of ['src/lib/sample.ts', 'src/lib/sample.test.ts']) {
			for (const code of snippets) {
				const msgs = await lintSnippet(code, file);
				expect(
					msgs.some((m) => m.ruleId === 'no-restricted-syntax' && m.severity === 2),
					`${file}: ${code.trim()}`
				).toBe(true);
			}
		}
	});

	it('allows Svelte 5 runes inside .svelte.ts and .svelte.test.ts files', async () => {
		const code = 'export const count = $state(0);\nexport const double = $derived.by(() => count * 2);\nexport const stop = $effect.root(() => { $effect(() => { void double; }); });\n';
		for (const file of ['src/lib/sample.svelte.ts', 'src/lib/sample.svelte.test.ts']) {
			const msgs = await lintSnippet(code, file);
			expect(msgs.filter((m) => m.ruleId === 'no-restricted-syntax'), file).toEqual([]);
		}
	});

	it('keeps native popup ban active alongside the new syntax rule', async () => {
		const msgs = await lintSnippet("export function boom() { alert('x'); }\n", 'src/lib/sample.ts');
		expect(msgs.some((m) => m.ruleId === 'no-restricted-globals' && m.severity === 2)).toBe(true);
	});
});
