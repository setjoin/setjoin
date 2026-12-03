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

async function lintE2eSnippet(code: string, relativePath = 'e2e/planted.spec.ts') {
	const [result] = await eslint.lintText(code, {
		filePath: resolve(webmailRoot, relativePath),
	});
	return result.messages;
}

describe('ESLint Playwright rules (e2e/**/*.ts)', () => {
	beforeAll(async () => {
		// Warm up ESLint config/plugins once so the first test is not charged cold module-load time.
		await lintE2eSnippet('export {};\n');
	}, 15_000);
	it('rejects waitForTimeout (playwright/no-wait-for-timeout)', async () => {
		const msgs = await lintE2eSnippet(
			`import { test } from '@playwright/test';\ntest('planted', async ({ page }) => { await page.waitForTimeout(100); });\n`
		);
		expect(msgs.some((m) => m.ruleId === 'playwright/no-wait-for-timeout' && m.severity === 2)).toBe(true);
	});

	it('rejects force: true option (playwright/no-force-option)', async () => {
		const msgs = await lintE2eSnippet(
			`import { test } from '@playwright/test';\ntest('planted', async ({ page }) => { await page.getByRole('button').click({ force: true }); });\n`
		);
		expect(msgs.some((m) => m.ruleId === 'playwright/no-force-option' && m.severity === 2)).toBe(true);
	});

	it('rejects networkidle load state (playwright/no-networkidle)', async () => {
		const msgs = await lintE2eSnippet(
			`import { test } from '@playwright/test';\ntest('planted', async ({ page }) => { await page.waitForLoadState('networkidle'); });\n`
		);
		expect(msgs.some((m) => m.ruleId === 'playwright/no-networkidle' && m.severity === 2)).toBe(true);
	});

	it('rejects missing await on Playwright assertions (playwright/missing-playwright-await)', async () => {
		const msgs = await lintE2eSnippet(
			`import { test, expect } from '@playwright/test';\ntest('planted', async ({ page }) => { expect(page.getByText('ok')).toBeVisible(); });\n`
		);
		expect(msgs.some((m) => m.ruleId === 'playwright/missing-playwright-await' && m.severity === 2)).toBe(true);
	});

	it('rejects ElementHandle APIs (playwright/no-element-handle)', async () => {
		const msgs = await lintE2eSnippet(
			`import { test } from '@playwright/test';\ntest('planted', async ({ page }) => { await page.$('.btn'); });\n`
		);
		expect(msgs.some((m) => m.ruleId === 'playwright/no-element-handle' && m.severity === 2)).toBe(true);
	});

	it('rejects unconditional test.skip() (playwright/no-skipped-test)', async () => {
		const msgs = await lintE2eSnippet(
			`import { test } from '@playwright/test';\ntest.skip('planted', async ({ page }) => { await page.goto('/'); });\n`
		);
		expect(msgs.some((m) => m.ruleId === 'playwright/no-skipped-test' && m.severity === 2)).toBe(true);
	});

	it('rejects direct @playwright/test value imports in specs (no-restricted-imports)', async () => {
		const msgs = await lintE2eSnippet(
			`import { test, expect } from '@playwright/test';\ntest('planted', async ({ page }) => { await expect(page).toHaveURL('/'); });\n`
		);
		expect(msgs.some((m) => m.ruleId === 'no-restricted-imports' && m.severity === 2)).toBe(true);
	});

	it('allows conditional test.skip(!LIVE, ...) gates and compliant Playwright assertions', async () => {
		const msgs = await lintE2eSnippet(
			[
				`import { test, expect } from './fixtures/test';`,
				`const LIVE = Boolean(process.env.LIVE);`,
				`test.describe('gated suite @user', () => {`,
				`  test.skip(!LIVE, 'requires live stack');`,
				`  test('renders button cleanly', async ({ page }) => {`,
				`    await page.goto('/');`,
				`    await expect(page.getByRole('button', { name: 'Save' })).toBeVisible();`,
				`    await page.getByRole('button', { name: 'Save' }).click();`,
				`  });`,
				`});`,
				``,
			].join('\n')
		);
		expect(msgs).toEqual([]);
	});
});
