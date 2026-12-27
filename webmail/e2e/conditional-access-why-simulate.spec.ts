/**
 * T42 browser evidence: Why-blocked trace + What-If simulator.
 *
 * Runs against the production static SPA with an empty storage state and
 * intercepted requests, so it does not require PostgreSQL or the Rust gateway.
 * The response shapes are copied from the real server contract:
 *   GET  /api/admin/conditional-access/why-lookup
 *   POST /api/admin/conditional-access/simulate
 *   GET  /api/admin/conditional-access/policies/{id}/impact?window=7d
 *
 * Covered: real evaluated trace fields (name/scope/first_failed/outcome),
 * report-only would-hit rows, old oracle report-only rows, default allow,
 * unknown decisions, incomplete/error/zero states, retries, stale responses,
 * sign-in seeding + from_signin, focus/keyboard and narrow-screen axe checks.
 */
import { test, expect, type Page, type Route } from './fixtures/test';
import AxeBuilder from '@axe-core/playwright';

const ADMIN = 'ca.admin@example.test';
const WCAG_TAGS = ['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa', 'wcag22a', 'wcag22aa'];
const FAILING_IMPACTS = new Set(['critical', 'serious', 'moderate']);

const json = (body: unknown, status = 200) => ({
	status,
	contentType: 'application/json',
	body: JSON.stringify(body),
});

const authMe = {
	user_id: 7,
	email: ADMIN,
	account_type: 'member',
	display_name: 'CA Admin',
	is_admin: true,
	has_mailbox: true,
	delegates: [],
	impersonating: false,
};

const caps = {
	isGuest: false,
	username: ADMIN,
	apiUrl: '/jmap',
	downloadUrl: '/blobs/{blobId}',
	uploadUrl: '/upload',
	eventSourceUrl: '/events',
	state: '1',
	primaryAccounts: { 'urn:ietf:params:jmap:mail': '71' },
	accounts: {
		'71': { name: ADMIN, isPersonal: true, accountCapabilities: { 'urn:ietf:params:jmap:mail': {} } },
	},
	capabilities: {
		'urn:setjoin:params:jmap:mail': {
			admin: {
				consoles: ['auth'],
				permissions: ['access.policy_read', 'access.policy_write'],
			},
		},
	},
	effectiveCapabilities: {
		apps: {
			mail: true,
			calendar: true,
			contacts: true,
			tasks: true,
			drive: true,
			approvals: true,
			chat: true,
			meet: true,
		},
		features: {},
	},
};

// ImpactCard's real response shape (window_has_data is load-bearing: NO-DATA != ZERO).
const impact = {
	window: '7d',
	window_has_data: true,
	matched: 3,
	would_block: 2,
	would_step_up: 1,
	would_notify: 0,
	distinct_users: 2,
	would_block_admins: 1,
};

type CaHandler = (route: Route, url: URL, method: string) => Promise<boolean>;

async function expectAccessible(page: Page, label: string): Promise<void> {
	const results = await new AxeBuilder({ page }).withTags(WCAG_TAGS).analyze();
	const violations = results.violations.filter(
		(v) => v.impact !== undefined && v.impact !== null && FAILING_IMPACTS.has(v.impact),
	);
	const diagnostics = violations.map((v) => ({
		id: v.id,
		impact: v.impact,
		help: v.help,
		nodes: v.nodes.map((n) => ({ target: n.target, failureSummary: n.failureSummary })),
	}));
	expect(
		violations,
		`Accessibility violations (${label}):\n${JSON.stringify(diagnostics, null, 2)}`,
	).toEqual([]);
}

async function flushFrames(page: Page): Promise<void> {
	await page.evaluate(
		() =>
			new Promise<void>((resolve) => {
				requestAnimationFrame(() => requestAnimationFrame(() => resolve()));
			}),
	);
}

async function installMocks(page: Page, baseURL: string | undefined, admin: CaHandler) {
	await page.routeWebSocket('**/*', () => {});
	if (!baseURL) throw new Error('Missing local fixture origin');
	const base = new URL(baseURL);
	if (
		!['127.0.0.1', 'localhost', '[::1]'].includes(base.hostname) ||
		!['https:', 'http:'].includes(base.protocol)
	) {
		throw new Error('Expected a local fixture origin');
	}
	await page.addInitScript((email) => {
		localStorage.setItem('locale', 'en');
		localStorage.setItem('sj-welcome-tour:' + email, '1');
	}, ADMIN);
	await page.route('**/*', async (route) => {
		const request = route.request();
		const url = new URL(request.url());
		const method = request.method();
		if (url.origin !== base.origin) throw new Error('Unexpected external request');
		const path = url.pathname;
		const staticType = ['document', 'script', 'stylesheet', 'image', 'font', 'media', 'manifest'].includes(
			request.resourceType(),
		);
		if (
			(method === 'GET' || method === 'HEAD') &&
			!/^\/(?:api|auth|jmap|events|setup|\.well-known)\b/.test(path) &&
			(staticType || path === '/favicon.ico')
		)
			return route.continue();
		if (method === 'GET' && path === '/auth/me') return route.fulfill(json(authMe));
		if (method === 'GET' && path === '/.well-known/jmap') return route.fulfill(json(caps));
		if (method === 'GET' && path === '/api/user/offline/caps') return route.fulfill(json({ allowed: false }));
		if (method === 'GET' && (path === '/api/user/vip-senders' || path === '/api/terms/pending'))
			return route.fulfill(json([]));
		if (method === 'GET' && path === '/api/admin/me/roles') return route.fulfill(json([]));
		if (method === 'GET' && path === '/api/me/approvals')
			return route.fulfill(json({ pendingForMe: [], myRequests: [] }));
		if (method === 'GET' && path === '/api/admin/queue/summary')
			return route.fulfill(json({ pending: 0, deferred: 0, bouncedToday: 0, stuck: 0, oldestMinutes: '0' }));
		if (method === 'GET' && /^\/api\/admin\/conditional-access\/policies\/\d+\/impact$/.test(path))
			return route.fulfill(json(impact));
		if (method === 'POST' && path === '/jmap') {
			const body = request.postDataJSON() as { methodCalls?: [string, { accountId?: string }, string][] };
			if (
				!Array.isArray(body.methodCalls) ||
				body.methodCalls.some(
					([name]) => !/\/(?:get|query|changes|queryChanges|list|delegateList|tasks)$/.test(name),
				)
			)
				throw new Error('Unexpected JMAP method');
			return route.fulfill(
				json({
					sessionState: '1',
					methodResponses: body.methodCalls.map(([name, args, id]) => [
						name,
						{
							accountId: args.accountId || '71',
							list: [],
							ids: [],
							notFound: [],
							total: 0,
							state: '1',
							queryState: '1',
							hasMoreChanges: false,
							position: 0,
						},
						id,
					]),
				}),
			);
		}
		if (await admin(route, url, method)) return;
		if (
			method === 'GET' &&
			/^\/(?:api|auth|jmap|events|setup)\b/.test(path) &&
			!path.startsWith('/api/admin/')
		) {
			return route.fulfill(json({}));
		}
		if (method === 'GET' && path.startsWith('/_app/')) return route.continue();
		throw new Error(`Unexpected request ${method} ${path}`);
	});
}

const whyRow = (overrides: Record<string, unknown> = {}) => ({
	id: 13,
	occurred_at: '2026-09-15T11:00:00Z',
	user_id: 71,
	protocol: 'imap',
	client_type: 'imap',
	device_fp: 'fp-1',
	country: 'US',
	source_ip: '203.0.113.7',
	matched_policy_id: 9402,
	decision: 'block',
	would_decision: null,
	report_only: false,
	correlation_id: 'CA-abc',
	evaluated: [
		{
			policy_id: 9400,
			name: 'Skip beta',
			priority: 20,
			scope: 'group',
			outcome: 'skipped',
			first_failed: 'scope:group',
		},
		{ policy_id: 9402, name: 'Block legacy IMAP', priority: 10, scope: 'global', outcome: 'applied' },
	],
	...overrides,
});

const blockedSimulate = {
	matched_policy: 9402,
	decision: 'block',
	grants: [{ type: 'block' }],
	evaluated: [
		{
			policy_id: 9400,
			name: 'Skip beta',
			priority: 20,
			scope: 'group',
			outcome: 'skipped',
			first_failed: 'scope:group',
		},
		{ policy_id: 9402, name: 'Block legacy IMAP', priority: 10, scope: 'global', outcome: 'applied' },
	],
};

test.describe('Conditional access trace and simulator (mocked built SPA) @admin', () => {
	test.describe.configure({ retries: 0 });
	test.use({ storageState: { cookies: [], origins: [] }, locale: 'en-US', serviceWorkers: 'block' });

	test('why deep link: real evaluated trace, ImpactCard, keyboard expand/collapse, axe', async ({
		page,
		baseURL,
	}) => {
		await installMocks(page, baseURL, async (route, url, method) => {
			if (method === 'GET' && url.pathname === '/api/admin/conditional-access/why-lookup') {
				expect(url.searchParams.get('correlation_id')).toBe('CA-abc');
				expect(url.searchParams.has('user')).toBe(false);
				await route.fulfill(json({ found: true, user_id: 71, rows: [whyRow()] }));
				return true;
			}
			return false;
		});

		await page.goto('/admin/conditional-access/why?correlation_id=CA-abc');
		await expect(page.getByRole('heading', { name: 'Why blocked' })).toBeVisible();
		await expect(page.getByTestId('result-state')).toBeVisible();

		const scope = page.getByTestId('lookup-scope');
		await expect(scope).toContainText('CA-abc');
		await expect(scope).toContainText('Last 7 days');

		const record = page.getByTestId('signin-record');
		await expect(record).toHaveCount(1);
		await expect(record).toHaveClass(/why-record--highlight/);
		await expect(page.getByTestId('decision-badge')).toHaveText('Blocked');
		await expect(page.getByTestId('decision-badge')).toHaveAttribute('data-decision', 'block');
		await expect(page.getByTestId('record-policy-name')).toHaveText('Block legacy IMAP');
		await expect(page.getByTestId('report-only-badge')).toHaveCount(0);

		const expand = page.getByTestId('expand-btn');
		await expect(expand).toHaveAttribute('aria-expanded', 'true');
		await expect(expand).toBeFocused();

		const rows = page.getByTestId('trace-row');
		await expect(rows).toHaveCount(2);
		await expect(rows.nth(0).locator('.ptr__name')).toHaveText('Skip beta');
		await expect(rows.nth(1).locator('.ptr__name')).toHaveText('Block legacy IMAP');
		await expect(rows.nth(0)).toHaveAttribute('data-outcome', 'skipped');
		await expect(rows.nth(1)).toHaveAttribute('data-outcome', 'applied');
		await expect(rows.nth(1)).toHaveClass(/ptr--matched/);
		await expect(rows.nth(0)).not.toHaveClass(/ptr--matched/);
		await expect(rows.nth(0).getByTestId('trace-row-reason')).toContainText('first failed: Scope');
		await expect(rows.nth(0).getByTestId('trace-row-reason')).toContainText('scope: group');
		await expect(rows.nth(1).locator('.ptr__scope')).toHaveText('global');

		// ImpactCard self-fetches the matched policy's measured impact.
		const card = record.getByTestId('impact-card');
		await expect(card.getByTestId('impact-tiles')).toBeVisible();
		await expect(card.getByTestId('impact-tile-matched')).toContainText('3');
		await expect(card.getByTestId('impact-tile-would-block')).toContainText('2');
		await expect(card.getByTestId('impact-tile-admins')).toContainText('1');

		await expectAccessible(page, 'why deep-linked trace (desktop)');

		// Enter collapses, Space expands again; focus stays on the row button.
		await page.keyboard.press('Enter');
		await expect(expand).toHaveAttribute('aria-expanded', 'false');
		await expect(page.getByTestId('trace-list')).toHaveCount(0);
		await expect(expand).toBeFocused();
		await page.keyboard.press('Space');
		await expect(expand).toHaveAttribute('aria-expanded', 'true');
		await expect(page.getByTestId('trace-list')).toBeVisible();
		await expect(expand).toBeFocused();
	});

	test('why lookup: report-only, default allow, old oracle row and unknown decision stay distinct', async ({
		page,
		baseURL,
	}) => {
		const reportOnly = whyRow({
			id: 14,
			occurred_at: '2026-09-15T11:05:00Z',
			correlation_id: 'CA-rep',
			matched_policy_id: null,
			decision: 'allow',
			would_decision: 'block',
			report_only: true,
			evaluated: [
				{ policy_id: 9400, name: 'Report block', priority: 20, scope: 'global', outcome: 'would_block' },
			],
		});
		const defaultAllow = whyRow({
			id: 16,
			occurred_at: '2026-09-15T11:15:00Z',
			correlation_id: 'CA-allow',
			matched_policy_id: null,
			decision: 'allow',
			would_decision: null,
			report_only: false,
			evaluated: [],
		});
		// Old oracle history shape: matched id set, evaluated only [{policy_id, matched}].
		const oracleRow = whyRow({
			id: 941101,
			occurred_at: '2026-09-15T10:00:00Z',
			correlation_id: 'ca2-corr-1',
			matched_policy_id: 941402,
			decision: 'allow',
			would_decision: 'block',
			report_only: true,
			evaluated: [{ policy_id: 941402, matched: true }],
		});
		const unknown = whyRow({
			id: 19,
			occurred_at: '2026-09-15T11:30:00Z',
			correlation_id: 'CA-unknown',
			matched_policy_id: null,
			decision: 'throttle',
			would_decision: null,
			report_only: false,
			evaluated: [],
		});

		await installMocks(page, baseURL, async (route, url, method) => {
			if (method === 'GET' && url.pathname === '/api/admin/conditional-access/why-lookup') {
				expect(url.searchParams.get('user')).toBe('71');
				await route.fulfill(
					json({ found: true, user_id: 71, rows: [reportOnly, oracleRow, defaultAllow, unknown] }),
				);
				return true;
			}
			return false;
		});

		await page.goto('/admin/conditional-access/why');
		await page.getByLabel('User (email or ID)').fill('71');
		await page.getByRole('button', { name: 'Look up' }).click();
		await expect(page.getByTestId('result-state')).toBeVisible();
		await expect(page.getByTestId('signin-record')).toHaveCount(4);

		const report = page.locator('[data-signin-id="14"]');
		await expect(report.getByText('Would block', { exact: true })).toBeVisible();
		await expect(report.getByTestId('report-only-badge')).toHaveText('Report-only');
		await expect(report.getByTestId('record-policy-name')).toHaveText('Report block');
		await expect(report.getByTestId('decision-badge')).toHaveCount(0);
		await report.getByTestId('expand-btn').click();
		const reportTrace = report.getByTestId('trace-row');
		await expect(reportTrace).toHaveCount(1);
		await expect(reportTrace).toHaveAttribute('data-outcome', 'would_block');
		await expect(reportTrace).toHaveClass(/ptr--matched/);
		// No enforced matched_policy_id → no ImpactCard for the would-hit row.
		await expect(report.getByTestId('impact-card')).toHaveCount(0);

		const allow = page.locator('[data-signin-id="16"]');
		await expect(allow.getByTestId('decision-badge')).toHaveText('Allowed');
		await expect(allow.getByTestId('default-allow')).toContainText('access allowed by default');
		await expect(allow.getByTestId('expand-btn')).toBeDisabled();

		const oracle = page.locator('[data-signin-id="941101"]');
		await expect(oracle.getByText('Would block', { exact: true })).toBeVisible();
		await expect(oracle.getByTestId('report-only-badge')).toHaveText('Report-only');
		await expect(oracle.getByTestId('record-policy-name')).toHaveText('Policy #941402');
		await oracle.getByTestId('expand-btn').click();
		await expect(oracle.getByTestId('trace-empty')).toContainText('No evaluation steps were recorded');
		await expect(oracle.getByTestId('impact-tiles')).toBeVisible();
		await expect(oracle.getByTestId('impact-tile-matched')).toContainText('3');

		const odd = page.locator('[data-signin-id="19"]');
		await expect(odd.getByTestId('decision-badge')).toHaveText('throttle');
		await expect(odd.getByTestId('decision-badge')).toHaveAttribute('data-decision', 'throttle');
		await expect(odd.getByTestId('unknown-decision')).toContainText(
			'Unrecognised decision value from a newer server.',
		);

		await expectAccessible(page, 'why report-only and default-allow results (desktop)');
	});

	test('why 30-day limit and Clear cancel a delayed lookup; the late response is ignored', async ({
		page,
		baseURL,
	}) => {
		let release!: () => void;
		const gate = new Promise<void>((resolve) => {
			release = resolve;
		});
		let markSettled!: () => void;
		const settled = new Promise<void>((resolve) => {
			markSettled = resolve;
		});
		let calls = 0;
		await installMocks(page, baseURL, async (route, url, method) => {
			if (method === 'GET' && url.pathname === '/api/admin/conditional-access/why-lookup') {
				calls += 1;
				await gate;
				try {
					await route.fulfill(json({ found: true, user_id: 71, rows: [whyRow()] }));
				} catch {
					// Clear aborts the delayed lookup before its response can be fulfilled.
				} finally {
					markSettled();
				}
				return true;
			}
			return false;
		});

		await page.goto('/admin/conditional-access/why');
		await page.getByLabel('User (email or ID)').fill('71');
		await page.getByLabel('Time window').selectOption('30d');
		await expect(page.getByTestId('window-limit')).toContainText('30-day limit reached');
		await page.getByRole('button', { name: 'Look up' }).click();
		await expect(page.getByTestId('loading-state')).toBeVisible();
		await expect.poll(() => calls).toBe(1);
		await expect(page.getByTestId('clear-btn')).toBeEnabled();

		await page.getByTestId('clear-btn').click();
		await expect(page.getByTestId('loading-state')).toHaveCount(0);
		await expect(page.getByTestId('result-state')).toHaveCount(0);
		await expect(page.getByLabel('User (email or ID)')).toHaveValue('');
		await expect(page.getByLabel('Correlation ID (optional)')).toHaveValue('');
		await expect(page.getByLabel('Time window')).toHaveValue('7d');
		await expect(page.getByTestId('window-limit')).toHaveCount(0);
		await expect(page.getByTestId('lookup-scope')).toHaveCount(0);
		await expect(page.getByText('Enter a user to see why their sign-ins were evaluated.')).toBeVisible();

		// Release the old response after the clear: the generation guard must ignore it.
		release();
		await settled;
		await flushFrames(page);
		expect(calls).toBe(1);
		await expect(page.getByTestId('signin-record')).toHaveCount(0);
		await expect(page.getByTestId('result-state')).toHaveCount(0);
		await expect(page.getByText('Enter a user to see why their sign-ins were evaluated.')).toBeVisible();
	});

	test('why deep-linked 503 keeps the original correlation through Retry, then shows zero records', async ({
		page,
		baseURL,
		allowExpectedErrors,
	}) => {
		allowExpectedErrors({
			reason: 'synthetic why-lookup 503 for retry coverage',
			http: { status: 503, url: /\/api\/admin\/conditional-access\/why-lookup\?/, method: 'GET' },
		});
		let calls = 0;
		await installMocks(page, baseURL, async (route, url, method) => {
			if (method === 'GET' && url.pathname === '/api/admin/conditional-access/why-lookup') {
				calls += 1;
				expect(url.searchParams.get('correlation_id')).toBe('CA-boom');
				expect(url.searchParams.has('user')).toBe(false);
				if (calls === 1) {
					await route.fulfill(json({ detail: 'temporarily unavailable' }, 503));
					return true;
				}
				await route.fulfill(json({ found: true, rows: [], user_id: 0 }));
				return true;
			}
			return false;
		});

		await page.goto('/admin/conditional-access/why?correlation_id=CA-boom');
		const errorState = page.getByTestId('error-state');
		await expect(errorState).toBeVisible();
		await expect(errorState).toContainText('503');
		await expect(page.getByLabel('User (email or ID)')).toHaveValue('');
		await expect(page.getByLabel('Correlation ID (optional)')).toHaveValue('CA-boom');
		await expect(page.getByTestId('lookup-scope')).toContainText('CA-boom');

		await errorState.getByRole('button', { name: 'Retry' }).click();
		await expect(page.getByTestId('zero-signins-state')).toBeVisible();
		await expect(page.getByTestId('error-state')).toHaveCount(0);
		await expect(page.getByTestId('signin-record')).toHaveCount(0);
		await expect(page.getByTestId('lookup-scope')).toContainText('CA-boom');
		expect(calls).toBe(2);
	});

	test('simulate: only supported fields, real decision/trace/ImpactCard, keyboard disclosure, axe', async ({
		page,
		baseURL,
	}) => {
		const bodies: Record<string, unknown>[] = [];
		await installMocks(page, baseURL, async (route, url, method) => {
			if (method === 'POST' && url.pathname === '/api/admin/conditional-access/simulate') {
				bodies.push(route.request().postDataJSON() as Record<string, unknown>);
				await route.fulfill(json(blockedSimulate));
				return true;
			}
			return false;
		});

		await page.goto('/admin/conditional-access/simulate');
		await expect(page.getByRole('heading', { name: 'Run simulation' })).toBeVisible();
		await expect(page.locator('.sim-form-pane')).toHaveAttribute('aria-label', 'Simulation context');
		await expect(page.getByTestId('results-pane')).toHaveAttribute('aria-label', 'Policy evaluation results');

		const userId = page.getByLabel('User ID (numeric)');
		await expect(userId).toBeVisible();
		await userId.fill('71');
		await page.keyboard.press('Tab');
		await expect(page.getByLabel('Client type')).toBeFocused();
		await page.getByLabel('Client type').selectOption('imap');
		await page.getByLabel('Protocol').selectOption('imap');
		await page.getByLabel('Country').fill('US');

		const more = page.getByTestId('more-conditions-btn');
		await more.focus();
		await page.keyboard.press('Enter');
		await expect(more).toHaveAttribute('aria-expanded', 'true');
		await expect(page.getByTestId('secondary-fields')).toBeVisible();
		await page.getByLabel('IP').fill('203.0.113.7');
		await page.getByLabel('User agent').fill('Mozilla/5.0');
		await page.getByLabel('Authentication method').selectOption('totp');

		await page.getByTestId('run-btn').click();
		await expect(page.getByTestId('result-state')).toBeVisible();

		expect(bodies).toHaveLength(1);
		expect(bodies[0]).toEqual({
			user_id: 71,
			client_type: 'imap',
			protocol: 'imap',
			country: 'US',
			ip: '203.0.113.7',
			user_agent: 'Mozilla/5.0',
			auth_method: 'totp',
		});
		for (const rejected of ['identity', 'platform', 'factors', 'acr', 'from_signin']) {
			expect(bodies[0]).not.toHaveProperty(rejected);
		}

		const banner = page.getByTestId('match-banner');
		await expect(banner).toContainText('Blocked');
		await expect(banner).toContainText('Block legacy IMAP');
		await expect(page.getByTestId('decision-badge')).toHaveAttribute('data-decision', 'block');
		await expect(page.getByTestId('result-announce')).toContainText('Result: Blocked by Block legacy IMAP.');

		const rows = page.getByTestId('trace-row');
		await expect(rows).toHaveCount(2);
		await expect(rows.nth(0).locator('.ptr__name')).toHaveText('Skip beta');
		await expect(rows.nth(1).locator('.ptr__name')).toHaveText('Block legacy IMAP');
		await expect(rows.nth(0).getByTestId('trace-row-reason')).toContainText('first failed: Scope');
		await expect(rows.nth(0).getByTestId('trace-row-reason')).toContainText('scope: group');
		await expect(rows.nth(1)).toHaveClass(/ptr--matched/);
		await expect(rows.nth(1).getByTestId('trace-row-name')).toHaveCount(0);
		await expect(rows.nth(1).getByTestId('trace-row-name-link')).toHaveAttribute(
			'href',
			'/admin/conditional-access#p9402',
		);

		await expect(page.getByTestId('impact-tiles')).toBeVisible();
		await expect(page.getByTestId('impact-tile-matched')).toContainText('3');
		await expect(page.getByTestId('impact-tile-admins')).toContainText('1');

		const summary = page.getByTestId('input-summary');
		for (const text of ['71', 'imap', 'US', '203.0.113.7', 'Mozilla/5.0', 'totp']) {
			await expect(summary).toContainText(text);
		}
		await expect(summary).not.toContainText('Seeded from sign-in');

		await expectAccessible(page, 'simulate matched result (desktop)');
	});

	test('simulate rejects a non-numeric user ID before any request and clears the error on edit', async ({
		page,
		baseURL,
	}) => {
		const bodies: Record<string, unknown>[] = [];
		await installMocks(page, baseURL, async (route, url, method) => {
			if (method === 'POST' && url.pathname === '/api/admin/conditional-access/simulate') {
				bodies.push(route.request().postDataJSON() as Record<string, unknown>);
				await route.fulfill(json(blockedSimulate));
				return true;
			}
			return false;
		});

		await page.goto('/admin/conditional-access/simulate');
		const userId = page.getByLabel('User ID (numeric)');
		await userId.fill('alice@example.test');
		await page.getByTestId('run-btn').click();

		await expect(page.getByText('Enter a positive numeric user ID, or leave it blank.')).toBeVisible();
		await expect(userId).toHaveAttribute('aria-invalid', 'true');
		await expect(page.getByTestId('loading-state')).toHaveCount(0);
		expect(bodies).toHaveLength(0);

		await userId.fill('71');
		await expect(page.getByText('Enter a positive numeric user ID, or leave it blank.')).toHaveCount(0);
		await expect(userId).not.toHaveAttribute('aria-invalid', 'true');
		await page.getByTestId('run-btn').click();
		await expect(page.getByTestId('result-state')).toBeVisible();
		expect(bodies).toEqual([{ user_id: 71 }]);
	});

	test('simulate report-only would-hit is distinct from no-match and would_allow; edits clear old results', async ({
		page,
		baseURL,
	}) => {
		const bodies: Record<string, unknown>[] = [];
		await installMocks(page, baseURL, async (route, url, method) => {
			if (method === 'POST' && url.pathname === '/api/admin/conditional-access/simulate') {
				const body = route.request().postDataJSON() as { country?: string };
				bodies.push(body as Record<string, unknown>);
				if (body.country === 'US') {
					await route.fulfill(
						json({
							matched_policy: null,
							decision: 'applied',
							evaluated: [
								{
									policy_id: 9400,
									name: 'Skip beta',
									priority: 20,
									scope: 'global',
									outcome: 'skipped',
									first_failed: 'country_in',
								},
								{
									policy_id: 9402,
									name: 'Report block',
									priority: 10,
									scope: 'global',
									outcome: 'would_block',
								},
							],
						}),
					);
				} else {
					await route.fulfill(
						json({
							matched_policy: null,
							decision: 'applied',
							evaluated: [
								{
									policy_id: 9403,
									name: 'Report allow',
									priority: 30,
									scope: 'global',
									outcome: 'would_allow',
								},
							],
						}),
					);
				}
				return true;
			}
			return false;
		});

		await page.goto('/admin/conditional-access/simulate');
		await page.getByLabel('Country').fill('US');
		await page.getByTestId('run-btn').click();

		const reportOnly = page.getByTestId('report-only-state');
		await expect(reportOnly).toBeVisible();
		await expect(reportOnly).toContainText('Report-only finding — no enforced policy matched:');
		await expect(page.getByTestId('report-only-outcome')).toContainText('Would block');
		await expect(page.getByTestId('report-only-name')).toHaveText('Report block');
		await expect(page.getByTestId('nomatch-state')).toHaveCount(0);
		await expect(page.getByTestId('result-state')).toHaveCount(0);
		await expect(page.getByTestId('match-banner')).toHaveCount(0);
		await expect(page.getByTestId('error-state')).toHaveCount(0);

		const rows = page.getByTestId('trace-row');
		await expect(rows).toHaveCount(2);
		await expect(rows.nth(0).locator('.ptr__name')).toHaveText('Skip beta');
		await expect(rows.nth(1).locator('.ptr__name')).toHaveText('Report block');
		await expect(rows.nth(0)).not.toHaveClass(/ptr--matched/);
		await expect(rows.nth(1)).toHaveAttribute('data-outcome', 'would_block');
		await expect(rows.nth(1)).toHaveClass(/ptr--matched/);
		await expect(page.getByTestId('result-announce')).toContainText(
			'Report-only: Would block for Report block.',
		);
		await expect(page.getByTestId('input-summary')).toContainText('US');

		await expectAccessible(page, 'simulate report-only would-hit (desktop)');

		// Editing any context field immediately discards the report-only conclusion and summary.
		await page.getByLabel('Country').fill('DE');
		await expect(page.getByTestId('report-only-state')).toHaveCount(0);
		await expect(page.getByTestId('input-summary')).toHaveCount(0);
		await expect(page.getByTestId('trace-list')).toHaveCount(0);
		await expect(page.getByText('Build a context and run a simulation to see which policy would apply.')).toBeVisible();

		await page.getByTestId('run-btn').click();
		const nomatch = page.getByTestId('nomatch-state');
		await expect(nomatch).toBeVisible();
		await expect(page.getByTestId('report-only-state')).toHaveCount(0);
		await expect(page.getByTestId('result-state')).toHaveCount(0);
		await expect(page.getByTestId('trace-row')).toHaveAttribute('data-outcome', 'would_allow');
		await expect(page.getByTestId('trace-row')).toHaveClass(/ptr--matched/);
		await expect(page.getByTestId('result-announce')).toContainText('No policy applied — allowed by default.');
		expect(bodies).toEqual([{ country: 'US' }, { country: 'DE' }]);
	});

	test('simulate distinguishes incomplete evidence, HTTP 503 and Retry, then succeeds', async ({
		page,
		baseURL,
		allowExpectedErrors,
	}) => {
		allowExpectedErrors({
			reason: 'synthetic simulate 503 for retry coverage',
			http: { status: 503, url: /\/api\/admin\/conditional-access\/simulate$/, method: 'POST' },
		});
		let calls = 0;
		await installMocks(page, baseURL, async (route, url, method) => {
			if (method === 'POST' && url.pathname === '/api/admin/conditional-access/simulate') {
				calls += 1;
				if (calls === 1) {
					// Missing evaluated → incomplete, not no-match.
					await route.fulfill(json({ matched_policy: 1, decision: 'block' }));
					return true;
				}
				if (calls === 2) {
					// Contradictory matched_policy/decision → incomplete.
					await route.fulfill(json({ matched_policy: null, decision: 'block', evaluated: [] }));
					return true;
				}
				if (calls === 3) {
					await route.fulfill(json({ detail: 'temporarily unavailable' }, 503));
					return true;
				}
				await route.fulfill(
					json({
						matched_policy: 1,
						decision: 'step_up',
						grants: [{ type: 'require_mfa' }],
						evaluated: [
							{ policy_id: 1, name: 'Require MFA', priority: 1, scope: 'global', outcome: 'applied' },
						],
					}),
				);
				return true;
			}
			return false;
		});

		await page.goto('/admin/conditional-access/simulate');
		await page.getByTestId('run-btn').click();
		await expect(page.getByTestId('incomplete-state')).toBeVisible();
		await expect(page.getByTestId('nomatch-state')).toHaveCount(0);
		await expect(page.getByTestId('result-state')).toHaveCount(0);
		await expect(page.getByTestId('error-state')).toHaveCount(0);

		await page.getByTestId('incomplete-state').getByRole('button', { name: 'Retry' }).click();
		await expect.poll(() => calls).toBe(2);
		await expect(page.getByTestId('incomplete-state')).toBeVisible();
		await expect(page.getByTestId('nomatch-state')).toHaveCount(0);

		await page.getByTestId('incomplete-state').getByRole('button', { name: 'Retry' }).click();
		const errorState = page.getByTestId('error-state');
		await expect(errorState).toBeVisible();
		await expect(errorState).toContainText('503');
		await expect(page.getByTestId('incomplete-state')).toHaveCount(0);

		await errorState.getByRole('button', { name: 'Retry' }).click();
		await expect(page.getByTestId('result-state')).toBeVisible();
		await expect(page.getByTestId('match-banner')).toContainText('Step-up required');
		await expect(page.getByTestId('match-banner')).toContainText('Require MFA');
		await expect(page.getByTestId('trace-row')).toHaveAttribute('data-outcome', 'applied');
		expect(calls).toBe(4);
	});

	test('simulate clears an in-flight conclusion on edit, aborts the old request and keeps the newer result', async ({
		page,
		baseURL,
	}) => {
		let releaseFirst!: () => void;
		const firstGate = new Promise<void>((resolve) => {
			releaseFirst = resolve;
		});
		let markFirstSettled!: () => void;
		const firstSettled = new Promise<void>((resolve) => {
			markFirstSettled = resolve;
		});
		let calls = 0;
		await installMocks(page, baseURL, async (route, url, method) => {
			if (method === 'POST' && url.pathname === '/api/admin/conditional-access/simulate') {
				calls += 1;
				if (calls === 1) {
					await firstGate;
					try {
						await route.fulfill(
							json({
								matched_policy: 1,
								decision: 'block',
								evaluated: [
									{ policy_id: 1, name: 'US only', priority: 1, scope: 'global', outcome: 'applied' },
								],
							}),
						);
					} catch {
						// Editing aborts the first simulation before its response can be fulfilled.
					} finally {
						markFirstSettled();
					}
					return true;
				}
				await route.fulfill(
					json({
						matched_policy: 2,
						decision: 'allow',
						evaluated: [{ policy_id: 2, name: 'DE only', priority: 5, scope: 'global', outcome: 'applied' }],
					}),
				);
				return true;
			}
			return false;
		});

		await page.goto('/admin/conditional-access/simulate');
		await page.getByLabel('Country').fill('US');
		await page.getByTestId('run-btn').click();
		await expect(page.getByTestId('loading-state')).toBeVisible();
		await expect.poll(() => calls).toBe(1);

		// Editing the context clears the loading conclusion and aborts fetch A.
		await page.getByLabel('Country').fill('DE');
		await expect(page.getByTestId('loading-state')).toHaveCount(0);
		await expect(page.getByTestId('input-summary')).toHaveCount(0);
		await expect(page.getByText('Build a context and run a simulation to see which policy would apply.')).toBeVisible();

		await page.getByTestId('run-btn').click();
		await expect(page.getByTestId('result-state')).toBeVisible();
		await expect(page.getByTestId('match-banner')).toContainText('DE only');
		await expect(page.getByTestId('input-summary')).toContainText('DE');
		await expect(page.getByTestId('input-summary')).not.toContainText('US');
		expect(calls).toBe(2);

		// Let the old response settle late: it must not replace the current DE result.
		releaseFirst();
		await firstSettled;
		await flushFrames(page);
		expect(calls).toBe(2);
		await expect(page.getByTestId('match-banner')).toContainText('DE only');
		await expect(page.getByTestId('match-banner')).not.toContainText('US only');
		await expect(page.getByTestId('input-summary')).toContainText('DE');
		await expect(page.getByTestId('error-state')).toHaveCount(0);
	});

	test('simulate seeds from why-lookup with progress, reports loaded/missing fields and from_signin, then drops it on edit', async ({
		page,
		baseURL,
	}) => {
		let releaseSeed!: () => void;
		const seedGate = new Promise<void>((resolve) => {
			releaseSeed = resolve;
		});
		const bodies: Record<string, unknown>[] = [];
		await installMocks(page, baseURL, async (route, url, method) => {
			if (method === 'GET' && url.pathname === '/api/admin/conditional-access/why-lookup') {
				expect(url.searchParams.get('correlation_id')).toBe('CA-abc');
				await seedGate;
				await route.fulfill(
					json({
						found: true,
						user_id: 71,
						rows: [
							{
								id: 13,
								correlation_id: 'CA-abc',
								occurred_at: '2026-09-15T11:00:00Z',
								user_id: 71,
								protocol: 'imap',
								client_type: 'imap',
								country: 'US',
								source_ip: '203.0.113.7',
								matched_policy_id: 9402,
								decision: 'block',
								report_only: false,
								evaluated: [],
							},
							{
								id: 12,
								occurred_at: '2026-09-14T09:00:00Z',
								user_id: 99,
								protocol: 'smtp',
								client_type: 'legacy',
								country: 'DE',
								source_ip: '192.0.2.44',
								matched_policy_id: null,
								decision: 'allow',
								report_only: false,
								evaluated: [],
							},
						],
					}),
				);
				return true;
			}
			if (method === 'POST' && url.pathname === '/api/admin/conditional-access/simulate') {
				bodies.push(route.request().postDataJSON() as Record<string, unknown>);
				await route.fulfill(json(blockedSimulate));
				return true;
			}
			return false;
		});

		await page.goto('/admin/conditional-access/simulate');
		await page.getByLabel('Sign-in correlation ID').fill('CA-abc');
		await page.getByTestId('seed-btn').click();
		const loading = page.getByTestId('seed-loading');
		await expect(loading).toBeVisible();
		await expect(loading).toHaveAttribute('aria-busy', 'true');
		await expect(page.getByTestId('seed-btn')).toBeDisabled();
		await expect(page.getByLabel('Sign-in correlation ID')).toBeDisabled();

		releaseSeed();
		const success = page.getByTestId('seed-success');
		await expect(success).toBeVisible();
		await expect(success).toContainText('Seeded from sign-in 13');
		await expect(page.getByTestId('seed-fields')).toContainText('71');
		await expect(page.getByTestId('seed-fields')).toContainText('imap');
		await expect(page.getByTestId('seed-fields')).toContainText('US');
		await expect(page.getByTestId('seed-fields')).toContainText('203.0.113.7');
		await expect(page.getByTestId('seed-missing')).toContainText('User agent');
		await expect(page.getByTestId('seed-missing')).toContainText('Authentication method');
		await expect(page.getByLabel('User ID (numeric)')).toHaveValue('71');
		await expect(page.getByLabel('Client type')).toHaveValue('imap');
		await expect(page.getByLabel('Protocol')).toHaveValue('imap');
		await expect(page.getByLabel('Country')).toHaveValue('US');
		await page.getByTestId('more-conditions-btn').click();
		await expect(page.getByLabel('IP')).toHaveValue('203.0.113.7');
		await expect(page.getByLabel('User agent')).toHaveValue('');
		await expect(page.getByLabel('Authentication method')).toHaveValue('');

		await expectAccessible(page, 'simulate seeded context (desktop)');

		await page.getByTestId('run-btn').click();
		await expect(page.getByTestId('result-state')).toBeVisible();
		expect(bodies).toHaveLength(1);
		expect(bodies[0]).toEqual({
			from_signin: 13,
			user_id: 71,
			client_type: 'imap',
			protocol: 'imap',
			country: 'US',
			ip: '203.0.113.7',
		});
		await expect(page.getByTestId('input-summary')).toContainText('Seeded from sign-in 13');

		// Clearing a seeded field drops from_signin so the server cannot refill it.
		await page.getByLabel('Country').fill('');
		await expect(page.getByTestId('seed-success')).toHaveCount(0);
		await expect(page.getByTestId('result-state')).toHaveCount(0);
		await expect(page.getByTestId('input-summary')).toHaveCount(0);
		await page.getByTestId('run-btn').click();
		await expect(page.getByTestId('result-state')).toBeVisible();
		expect(bodies).toHaveLength(2);
		expect(bodies[1]).toEqual({
			user_id: 71,
			client_type: 'imap',
			protocol: 'imap',
			ip: '203.0.113.7',
		});
		expect(bodies[1]).not.toHaveProperty('from_signin');
		expect(bodies[1]).not.toHaveProperty('country');
		const summary = page.getByTestId('input-summary');
		await expect(summary).not.toContainText('Country');
		await expect(summary).not.toContainText('Seeded from sign-in');
	});

	test.describe('narrow screens and keyboard', () => {
		test.use({ viewport: { width: 390, height: 844 }, hasTouch: true });

		test('why is usable at 390px without horizontal overflow, keyboard-expandable and axe-clean', async ({
			page,
			baseURL,
		}) => {
			await installMocks(page, baseURL, async (route, url, method) => {
				if (method === 'GET' && url.pathname === '/api/admin/conditional-access/why-lookup') {
					await route.fulfill(json({ found: true, user_id: 71, rows: [whyRow()] }));
					return true;
				}
				return false;
			});

			await page.goto('/admin/conditional-access/why?correlation_id=CA-abc');
			await expect(page.getByTestId('result-state')).toBeVisible();
			const expand = page.getByTestId('expand-btn');
			await expect(expand).toBeFocused();
			await expect(expand).toBeInViewport();

			const overflow = await page.evaluate(() => ({
				scrollWidth: document.documentElement.scrollWidth,
				innerWidth: window.innerWidth,
			}));
			expect(overflow.scrollWidth).toBeLessThanOrEqual(overflow.innerWidth + 1);

			const box = await expand.boundingBox();
			expect(box).not.toBeNull();
			expect(box!.height).toBeGreaterThanOrEqual(44);
			expect(box!.x).toBeGreaterThanOrEqual(0);
			expect(box!.x + box!.width).toBeLessThanOrEqual(390 + 1);

			await page.keyboard.press('Enter');
			await expect(expand).toHaveAttribute('aria-expanded', 'false');
			await page.keyboard.press('Space');
			await expect(expand).toHaveAttribute('aria-expanded', 'true');
			await expect(page.getByTestId('trace-list')).toBeVisible();
			await expect(page.getByTestId('trace-row-reason').nth(0)).toContainText('first failed: Scope');

			await expectAccessible(page, 'why deep-linked trace (390px)');

			// The page remains overflow-free with the trace expanded.
			const after = await page.evaluate(() => ({
				scrollWidth: document.documentElement.scrollWidth,
				innerWidth: window.innerWidth,
			}));
			expect(after.scrollWidth).toBeLessThanOrEqual(after.innerWidth + 1);
		});

		test('simulate is single-column, overflow-free and axe-clean at 320px after an enforced result', async ({
			page,
			baseURL,
		}) => {
			await installMocks(page, baseURL, async (route, url, method) => {
				if (method === 'POST' && url.pathname === '/api/admin/conditional-access/simulate') {
					await route.fulfill(json(blockedSimulate));
					return true;
				}
				return false;
			});

			await page.setViewportSize({ width: 320, height: 700 });
			await page.goto('/admin/conditional-access/simulate');
			await expect(page.getByRole('heading', { name: 'Run simulation' })).toBeVisible();

			const form = page.locator('.sim-form-pane');
			const results = page.getByTestId('results-pane');
			const formBox = await form.boundingBox();
			const resultsBox = await results.boundingBox();
			expect(formBox).not.toBeNull();
			expect(resultsBox).not.toBeNull();
			// Single column: results sit below the form, not beside it.
			expect(resultsBox!.y).toBeGreaterThan(formBox!.y + formBox!.height - 1);

			await page.getByLabel('Country').fill('US');
			await page.getByTestId('run-btn').click();
			await expect(page.getByTestId('result-state')).toBeVisible();
			await expect(page.getByTestId('trace-list')).toBeVisible();

			const overflow = await page.evaluate(() => ({
				scrollWidth: document.documentElement.scrollWidth,
				innerWidth: window.innerWidth,
			}));
			expect(overflow.scrollWidth).toBeLessThanOrEqual(overflow.innerWidth + 1);

			for (const locator of [
				page.getByTestId('run-btn'),
				page.getByTestId('match-banner'),
				page.getByTestId('input-summary'),
				page.getByTestId('trace-list'),
			]) {
				const box = await locator.boundingBox();
				expect(box).not.toBeNull();
				expect(box!.x).toBeGreaterThanOrEqual(0);
				expect(box!.x + box!.width).toBeLessThanOrEqual(320 + 1);
			}

			await expectAccessible(page, 'simulate matched result (320px)');
		});
	});
});
