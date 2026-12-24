import { defineConfig, devices } from '@playwright/test';
import { parseLoopbackPort } from './e2e/scripts/static-spa-server.mjs';

const PR_PORT = parseLoopbackPort();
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
// unauthenticated and mocked DB-free UI/visual/a11y regressions.
export default defineConfig({
	testDir: './e2e',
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
	projects: [
		{
			name: 'chromium',
			testMatch: ['restart-continuity.spec.ts', 'guest-invite-accept-ui.spec.ts', 'calendar-availability.spec.ts', 'a11y.spec.ts', 'agent-confirm.spec.ts', 'agent-oauth-authorize.spec.ts', 'connected-agents.spec.ts', 'offline-policy.spec.ts', 'migration-receipts.spec.ts'],
			grep: /Restart continuity|Guest invitation|Calendar directory availability|Accessibility basics \(login page\)|Agent Access confirmation|Agent OAuth 2\.1|Connected Agents Settings|Offline cache policy|Migration latest receipt/,
			use: { ...devices['Desktop Chrome'] },
		},
		{
			name: 'admin-chromium',
			testMatch: [
				'feature-registry.visual.spec.ts',
				'server-version.spec.ts',
				'design-system-patterns.spec.ts',
				'admin-agent-access.spec.ts',
				'admin-logs-review.spec.ts',
				'admin-evidence.spec.ts',
				'conditional-access-why-simulate.spec.ts',
				'exchange-replacement.spec.ts',
				'assessment-history.spec.ts',
				'mailbox-scopes.spec.ts',
				'migration-admin.spec.ts',
				'settings-editors-review.spec.ts',
				'mam-selection.spec.ts',
			],
			use: { ...devices['Desktop Chrome'] },
		},
	],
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
