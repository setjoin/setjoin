import { beforeAll, describe, expect, it } from 'vitest';
import { readFileSync } from 'node:fs';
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

describe('ESLint native popup ban (no-restricted-globals + no-restricted-properties)', () => {
	beforeAll(async () => {
		await lintSnippet('export const warmup = 1;\n', 'src/lib/warmup.ts');
	}, 60_000);
	it('flags bare alert(), confirm(), and prompt() in production .ts files', async () => {
		for (const fn of ['alert', 'confirm', 'prompt']) {
			const msgs = await lintSnippet(`export function run() { return ${fn}('msg'); }\n`, 'src/lib/sample.ts');
			expect(msgs.some((m) => m.ruleId === 'no-restricted-globals' && m.severity === 2), `${fn}()`).toBe(true);
		}
	});

	it('flags window.* and globalThis.* alert/confirm/prompt in production .ts files', async () => {
		for (const obj of ['window', 'globalThis']) {
			for (const fn of ['alert', 'confirm', 'prompt']) {
				const msgs = await lintSnippet(
					`export function run() { return ${obj}.${fn}('msg'); }\n`,
					'src/lib/sample.ts'
				);
				expect(
					msgs.some((m) => m.ruleId === 'no-restricted-properties' && m.severity === 2),
					`${obj}.${fn}()`
				).toBe(true);
			}
		}
	});

	it('flags bare and window.confirm() inside production .svelte files', async () => {
		const bare = await lintSnippet(
			`<script lang="ts">\nfunction go() { return confirm('Delete?'); }\n</script>\n<button onclick={go}>Go</button>\n`,
			'src/routes/sample/+page.svelte'
		);
		expect(bare.some((m) => m.ruleId === 'no-restricted-globals' && m.severity === 2)).toBe(true);

		const win = await lintSnippet(
			`<script lang="ts">\nfunction go() { return window.confirm('Delete?'); }\n</script>\n<button onclick={go}>Go</button>\n`,
			'src/routes/sample/+page.svelte'
		);
		expect(win.some((m) => m.ruleId === 'no-restricted-properties' && m.severity === 2)).toBe(true);
	});

	it('allows local function confirm() shadowing in Svelte components and DateTimePicker.svelte', async () => {
		const localShadow = await lintSnippet(
			`<script lang="ts">\nfunction confirm() { return true; }\n</script>\n<button onclick={confirm}>Confirm</button>\n`,
			'src/lib/components/LocalConfirm.svelte'
		);
		expect(localShadow.filter((m) => m.ruleId === 'no-restricted-globals' || m.ruleId === 'no-restricted-properties')).toEqual([]);

		const dtpPath = resolve(webmailRoot, 'src/lib/components/ui/DateTimePicker.svelte');
		const dtpCode = readFileSync(dtpPath, 'utf8');
		const dtpMsgs = await lintSnippet(dtpCode, 'src/lib/components/ui/DateTimePicker.svelte');
		expect(dtpMsgs.filter((m) => m.severity === 2)).toEqual([]);
	});

	it('exempts test files (*.test.*, *.spec.*, __tests__/**)', async () => {
		const code = `confirm('ok'); window.alert('ok'); globalThis.prompt('ok');\n`;
		for (const file of [
			'src/routes/sample.test.ts',
			'src/lib/sample.spec.ts',
			'src/lib/__tests__/helper.ts',
		]) {
			const msgs = await lintSnippet(code, file);
			expect(
				msgs.filter((m) => m.ruleId === 'no-restricted-globals' || m.ruleId === 'no-restricted-properties'),
				file
			).toEqual([]);
		}
	}, 30_000);
});
