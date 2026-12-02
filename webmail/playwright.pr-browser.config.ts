import { defineConfig, devices } from '@playwright/test';

const PR_PORT = Number(process.env.E2E_PR_PORT ?? '8198');
if (!Number.isInteger(PR_PORT) || PR_PORT < 1024 || PR_PORT > 65535) {
	throw new Error('E2E_PR_PORT must be a decimal port from 1024 through 65535');
}
const BASE_URL = process.env.E2E_PR_BASE_URL ?? `http://127.0.0.1:${PR_PORT}`;
const JSON_REPORT = process.env.PLAYWRIGHT_JSON_OUTPUT_FILE ?? './test-results/playwright-pr-browser.json';
let prURL: URL;
try {
	prURL = new URL(BASE_URL);
} catch {
	throw new Error('E2E_PR_BASE_URL must be a valid loopback http(s) origin');
}
if (
	!['http:', 'https:'].includes(prURL.protocol) ||
	!['127.0.0.1', 'localhost', '[::1]'].includes(prURL.hostname) ||
	prURL.username ||
	prURL.password ||
	prURL.pathname !== '/' ||
	prURL.search ||
	prURL.hash ||
	Number(prURL.port) !== PR_PORT
) {
	throw new Error('E2E_PR_BASE_URL must be an exact loopback origin whose port matches E2E_PR_PORT');
}

// Self-contained PR browser gate: serves the static production build via
// e2e/scripts/static-spa-server.mjs (no Postgres or Rust backend) and runs
// unauthenticated UI/visual/a11y regressions.
export default defineConfig({
	testDir: './e2e',
	testMatch: ['guest-invite-accept-ui.spec.ts', 'a11y.spec.ts'],
	grep: /Guest invitation|Accessibility basics \(login page\)/,
	outputDir: './test-results/playwright-pr-artifacts',
	snapshotPathTemplate: '{testDir}/{testFilePath}-snapshots/{arg}-{projectName}{ext}',
	expect: {
		toHaveScreenshot: {
			animations: 'disabled',
			caret: 'hide',
			maxDiffPixelRatio: 0.015,
			threshold: 0.25,
		},
	},
	timeout: 30_000,
	retries: 0,
	reporter: [
		['list'],
		['json', { outputFile: JSON_REPORT }],
	],
	use: {
		baseURL: BASE_URL,
		headless: true,
		trace: 'retain-on-failure',
		screenshot: 'only-on-failure',
	},
	projects: [{ name: 'chromium', use: { ...devices['Desktop Chrome'] } }],
	webServer: {
		command: 'node e2e/scripts/static-spa-server.mjs',
		url: `${BASE_URL}/`,
		reuseExistingServer: false,
		timeout: 30_000,
		env: {
			E2E_PR_PORT: String(PR_PORT),
		},
	},
});
