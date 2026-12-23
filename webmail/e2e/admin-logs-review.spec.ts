import { expect, test, type Page } from './fixtures/test';
import AxeBuilder from '@axe-core/playwright';

/**
 * #907 browser review: real Chromium against the built SPA with route-mocked
 * admin envelopes. Covers the review surfaces at 320/390/768 with keyboard and
 * touch (hasTouch), plus live locale/time, restricted states, and the fixed
 * privacy/availability contracts. No backend is required.
 */

const NOW = '2026-08-02T10:00:00Z';
const WCAG_TAGS = ['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa', 'wcag22a', 'wcag22aa'];
const FAILING_IMPACTS = new Set(['critical', 'serious', 'moderate']);
const DEFAULT_PERMISSIONS = [
	'audit.read',
	'audit.export',
	'mail.export',
	'queue.read',
	'queue.write',
	'security.write',
	'system.config',
];

interface ReviewMocks {
	permissions?: string[];
	auditVerify?: 'intact' | 'denied-then-invalid';
}

function authEntry(id: number, email: string, event: string, provider: string, occurredAt = NOW) {
	return {
		id,
		userId: 10 + id,
		email,
		event,
		provider,
		ipAddress: `198.51.100.${10 + id}`,
		occurredAt,
	};
}

function auditItem(id: number, note: string) {
	return {
		id,
		occurredAt: `2026-05-16T12:40:${String(id).padStart(2, '0')}Z`,
		userId: 19,
		userEmail: `review-${id}@example.test`,
		ip: '192.0.2.27',
		action: 'account.update',
		targetType: 'account',
		targetId: 3800 + id,
		notes: note,
	};
}

function auditVerdict(id: number, valid: boolean) {
	const item = auditItem(id, '');
	return { id, valid, occurredAt: item.occurredAt, action: item.action };
}

async function tokenColor(page: Page, token: string): Promise<string> {
	return page.evaluate((name) => {
		const probe = document.createElement('span');
		probe.style.color = `var(${name})`;
		probe.style.position = 'absolute';
		document.body.appendChild(probe);
		const color = getComputedStyle(probe).color;
		probe.remove();
		return color;
	}, token);
}

async function expectNoPageOverflow(page: Page, label: string): Promise<void> {
	const sizes = await page.evaluate(() => ({
		doc: document.documentElement.scrollWidth,
		body: document.body.scrollWidth,
		win: window.innerWidth,
	}));
	expect(sizes.doc, `${label} document overflow`).toBeLessThanOrEqual(sizes.win + 1);
	expect(sizes.body, `${label} body overflow`).toBeLessThanOrEqual(sizes.win + 1);
}

async function expectNoAxeViolations(page: Page, label: string): Promise<void> {
	const results = await new AxeBuilder({ page }).include('main').withTags(WCAG_TAGS).analyze();
	const violations = results.violations.filter(
		(violation) => violation.impact !== undefined && FAILING_IMPACTS.has(violation.impact),
	);
	expect(violations, `${label} axe violations:\n${JSON.stringify(violations, null, 2)}`).toEqual([]);
}

async function expectMinHeight(page: Page, locator: ReturnType<Page['locator']>, label: string): Promise<void> {
	const box = await locator.boundingBox();
	expect(box, `${label} must have a box`).not.toBeNull();
	expect(box!.height, `${label} touch height`).toBeGreaterThanOrEqual(44);
}

function escapeRe(value: string): string {
	return value.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
}

async function installReviewMocks(page: Page, options: ReviewMocks = {}) {
	const permissions = options.permissions ?? DEFAULT_PERMISSIONS;
	const state = {
		verifyCalls: 0,
		alertSuppressed: false,
		alerts: [
			{
				checkName: 'database_primary',
				lastError: 'synthetic connection timeout',
				consecutive: 3,
				suppressed: false,
				lastChecked: NOW,
			},
		],
	};
	await page.addInitScript(() => {
		localStorage.setItem('locale', 'en');
		localStorage.setItem('sj-welcome-tour:admin@test.local', '1');
		localStorage.removeItem('density');
	});
	await page.routeWebSocket(/\/jmap\/ws(?:\?|$)/, () => {});
	await page.route(/\/auth\/me(?:\?|$)/, (route) =>
		route.fulfill({
			status: 200,
			contentType: 'application/json',
			body: JSON.stringify({
				email: 'admin@test.local',
				display_name: 'Admin',
				is_admin: true,
				has_mailbox: true,
				user_id: 1,
				account_type: 'member',
				totp_enabled: true,
				delegates: [],
				impersonating: false,
			}),
		}),
	);
	await page.route(/(?:\.well-known\/jmap|\/jmap\/session)(?:\?|$)/, (route) =>
		route.fulfill({
			status: 200,
			contentType: 'application/json',
			body: JSON.stringify({
				apiUrl: '/jmap',
				downloadUrl: '/blobs/{blobId}',
				uploadUrl: '/upload',
				eventSourceUrl: '/events',
				state: 'state-1',
				username: 'admin@test.local',
				accounts: {},
				primaryAccounts: {},
				effectiveCapabilities: { apps: { mail: true, drive: true }, features: {} },
				capabilities: {
					'urn:setjoin:params:jmap:mail': {
						admin: { consoles: ['mail', 'logs', 'system'], permissions },
					},
				},
			}),
		}),
	);
	await page.route(/^https?:\/\/[^/]+\/jmap(?:\?|$)/, (route) =>
		route.fulfill({
			status: 503,
			contentType: 'application/problem+json',
			body: '{"title":"mail warm-up unavailable"}',
		}),
	);
	await page.route(/\/api\/user\/vip-senders(?:\?|$)/, (route) =>
		route.fulfill({ status: 200, contentType: 'application/json', body: '{"list":[]}' }),
	);
	await page.route(/\/api\/user\/offline\/caps(?:\?|$)/, (route) =>
		route.fulfill({ status: 200, contentType: 'application/json', body: '{"allowed":false}' }),
	);

	await page.route(/\/api\/admin\/health(?:\?|$)/, (route) => {
		const checks = Array.from({ length: 32 }, (_, index) => ({
			check_name: index === 31 ? 'late_failure_check' : `synthetic_health_check_${String(index + 1).padStart(2, '0')}`,
			status: index === 31 ? 'error' : 'ok',
			value: index === 31 ? 0 : 1,
			details: index === 31 ? 'late failure detail visible after the first batch' : 'healthy',
			checked_at: NOW,
		}));
		return route.fulfill({
			status: 200,
			contentType: 'application/json',
			body: JSON.stringify({ status: 'warn', checks }),
		});
	});
	await page.route(/\/api\/admin\/monitor\/live(?:\?|$)/, (route) =>
		route.fulfill({
			status: 200,
			contentType: 'application/json',
			body: JSON.stringify({
				timestamp: NOW,
				volume: { received24h: 0, sent24h: 5, bytes24h: 1024 },
				threats: { rblBlocks: 0, authFailures: 2 },
				system: { goroutines: 44 },
			}),
		}),
	);

	await page.route(/\/api\/admin\/auth-log(?:\?|$)/, (route) => {
		const url = new URL(route.request().url());
		const entries = [
			authEntry(1, 'alice@example.test', 'login_failed', 'threat'),
			authEntry(2, 'bob@example.test', 'login', 'bcrypt'),
			authEntry(3, 'carol@example.test', 'login_failed', 'rate_limit'),
		].filter((entry) => {
			const provider = url.searchParams.get('provider');
			const event = url.searchParams.get('event');
			return (!provider || entry.provider === provider) && (!event || entry.event === event);
		});
		return route.fulfill({ status: 200, contentType: 'application/json', body: JSON.stringify(entries) });
	});

	await page.route(/\/api\/admin\/audit\/policy(?:\?|$)/, (route) =>
		route.fulfill({ json: { level: 'lean', reasonRequiredAreas: [] } }),
	);
	await page.route(/\/api\/admin\/audit\/verify(?:\?|$)/, (route) => {
		state.verifyCalls += 1;
		if (options.auditVerify === 'denied-then-invalid' && state.verifyCalls === 1) {
			return route.fulfill({ status: 403, contentType: 'application/json', body: '{}' });
		}
		const chain = options.auditVerify === 'denied-then-invalid'
			? [auditVerdict(5, true), auditVerdict(6, false), auditVerdict(7, true)]
			: [auditVerdict(5, true), auditVerdict(6, true), auditVerdict(7, true)];
		return route.fulfill({ status: 200, contentType: 'application/json', body: JSON.stringify({ chain }) });
	});
	await page.route(/\/api\/admin\/audit(?:\?|$)/, (route) =>
		route.fulfill({
			status: 200,
			contentType: 'application/json',
			body: JSON.stringify({
				items: [auditItem(7, 'Batch 7'), auditItem(6, 'Batch 6'), auditItem(5, 'Batch 5')],
				total: 3,
			}),
		}),
	);

	await page.route(/\/api\/admin\/threat\/attempts(?:\?|$)/, (route) => {
		const url = new URL(route.request().url());
		return route.fulfill({
			status: 200,
			contentType: 'application/json',
			body: JSON.stringify({
				rows: [
					{
						sourceIp: '198.51.100.7',
						targetUsername: 'alice@test.local',
						protocol: 'imap',
						outcome: 'threat_blocked',
						failureReason: 'bad_password',
						geoCountry: 'US',
						occurredAt: NOW,
					},
					{
						sourceIp: '198.51.100.8',
						targetUsername: 'bob@test.local',
						protocol: 'smtp',
						outcome: 'captcha_needed',
						failureReason: 'captcha_failed',
						geoCountry: 'DE',
						occurredAt: NOW,
					},
				],
				total: 2,
				limit: Number(url.searchParams.get('limit')),
				offset: Number(url.searchParams.get('offset')),
			}),
		});
	});

	await page.route(/\/api\/admin\/jobs\/summary\/[^/?]+(?:\?|$)/, (route) => {
		const url = new URL(route.request().url());
		const summary = url.pathname.endsWith('/journal')
			? { active: 0, failed: 500, dead: 202, done: 0, total: 702 }
			: { active: 0, failed: 0, dead: 0, done: 0, total: 0 };
		return route.fulfill({ status: 200, contentType: 'application/json', body: JSON.stringify(summary) });
	});
	await page.route(/\/api\/admin\/jobs\/journal(?:\?|$)/, (route) => {
		const url = new URL(route.request().url());
		const offset = Number(url.searchParams.get('offset') ?? '0');
		const rows = offset > 0
			? []
			: Array.from({ length: 100 }, (_, index) => ({
				id: `job-${String(index + 1).padStart(3, '0')}`,
				queue: 'journal',
				status: 'dead',
				normalized: 'dead',
				label: index === 0 ? `synthetic-job-${'a'.repeat(64)}` : `synthetic-job-${index + 1}`,
				attemptCount: 5,
				nextAttemptAt: null,
				lastError: index === 0 ? `synthetic failure ${'b'.repeat(70)}` : null,
				queuedAt: NOW,
			}));
		return route.fulfill({ status: 200, contentType: 'application/json', body: JSON.stringify(rows) });
	});
	await page.route(/\/api\/admin\/jobs\/(?:outbound|scheduled)(?:\?|$)/, (route) =>
		route.fulfill({ status: 200, contentType: 'application/json', body: '[]' }),
	);

	await page.route(/\/api\/admin\/alerts(?:\?|$)/, (route) =>
		route.fulfill({
			status: 200,
			contentType: 'application/json',
			body: JSON.stringify(state.alerts.map((row) => ({ ...row, suppressed: state.alertSuppressed }))),
		}),
	);
	await page.route(/\/api\/admin\/alerts\/ack(?:\?|$)/, (route) => {
		state.alertSuppressed = true;
		return route.fulfill({ status: 200, contentType: 'application/json', body: '{}' });
	});
	await page.route(/\/api\/admin\/alerts\/unsuppress(?:\?|$)/, (route) => {
		state.alertSuppressed = false;
		return route.fulfill({ status: 200, contentType: 'application/json', body: '{}' });
	});

	const at = (second: number) => `2026-07-22T10:00:${String(second).padStart(2, '0')}Z`;
	const traceMessageId = 'trace-a@example.test';
	const traceRecords = [
		{
			id: 1,
			messageId: traceMessageId,
			event: 'received',
			fromAddr: 'sender@example.test',
			rcptAddr: 'recipient@example.test',
			details: { route: 'mx-a', reason: 'synthetic delay' },
			occurredAt: at(0),
		},
		{
			id: 2,
			messageId: 'trace-b@example.test',
			event: 'delivered',
			fromAddr: 'sender@example.test',
			rcptAddr: 'other@example.test',
			details: null,
			occurredAt: at(1),
		},
	];
	const traceTimeline = {
		messageId: traceMessageId,
		events: [
			{
				event: 'received',
				rcptAddr: 'recipient@example.test',
				fromAddr: 'sender@example.test',
				remoteHost: 'mx.remote.test',
				details: { reason: 'synthetic delay' },
				occurredAt: at(0),
			},
			{
				event: 'delivered',
				rcptAddr: 'recipient@example.test',
				fromAddr: 'sender@example.test',
				remoteHost: null,
				details: { smtp: 250 },
				occurredAt: at(1),
			},
		],
		queue: null,
		multiRecipient: false,
	};
	await page.route(/\/api\/admin\/trace(?:\?|$)/, (route) =>
		route.fulfill({
			status: 200,
			contentType: 'application/json',
			body: JSON.stringify({ records: traceRecords, total: 2, limit: 50, offset: 0 }),
		}),
	);
	await page.route(/\/api\/admin\/trace\/[^/?]+(?:\?|$)/, (route) => {
		const path = decodeURIComponent(new URL(route.request().url()).pathname);
		const messageId = path.slice(path.lastIndexOf('/') + 1);
		return route.fulfill({
			status: 200,
			contentType: 'application/json',
			body: JSON.stringify({
				...traceTimeline,
				messageId,
				events: messageId === traceMessageId ? traceTimeline.events : [],
			}),
		});
	});
	return { traceMessageId, state };
}

test.use({
	storageState: { cookies: [], origins: [] },
	reducedMotion: 'reduce',
	serviceWorkers: 'block',
	hasTouch: true,
	isMobile: true,
	locale: 'en-US',
	timezoneId: 'UTC',
	viewport: { width: 390, height: 844 },
});

test.describe('Admin logs, audit and alert review at narrow widths @admin', () => {
	test('dashboard keeps all five live metrics inside 390/768 and offers a 320 jump to late problems', async ({
		page,
		allowExpectedErrors,
	}) => {
		allowExpectedErrors({
			reason: 'Mocked shell returns 503 for background /jmap warm-up',
			http: { status: 503, url: /\/jmap(?:\?|$)/ },
		});
		await installReviewMocks(page);
		for (const width of [390, 768]) {
			await page.setViewportSize({ width, height: 900 });
			await page.goto('/admin');
			await expect(page.getByRole('heading', { name: 'Dashboard' })).toBeVisible();
			await expect(page.locator('.sj-live-stat')).toHaveCount(5);
			for (const label of ['Received 24h', 'Sent 24h', 'Active tasks', 'RBL Blocks', 'Auth Failures']) {
				await expect(page.getByText(label, { exact: true })).toBeVisible();
			}
			const boxes = await page.locator('.sj-live-stat').evaluateAll((nodes) =>
				nodes.map((node) => {
					const rect = node.getBoundingClientRect();
					return { left: rect.left, right: rect.right, width: rect.width, height: rect.height };
				}),
			);
			for (const box of boxes) {
				expect(box.width).toBeGreaterThan(0);
				expect(box.height).toBeGreaterThan(0);
				expect(box.left).toBeGreaterThanOrEqual(0);
				expect(box.right).toBeLessThanOrEqual(width + 1);
			}
			if (width === 390) {
				const checkedAtColor = await page.locator('.sj-checked-cell').first().evaluate((node) => getComputedStyle(node).color);
				expect(checkedAtColor).toBe(await tokenColor(page, '--text-caption'));
				await page.evaluate(() => document.documentElement.setAttribute('data-theme', 'dark'));
				const darkCheckedAtColor = await page.locator('.sj-checked-cell').first().evaluate((node) => getComputedStyle(node).color);
				expect(darkCheckedAtColor).toBe(await tokenColor(page, '--text-caption'));
				expect(darkCheckedAtColor).not.toBe(checkedAtColor);
				await page.evaluate(() => document.documentElement.setAttribute('data-theme', 'light'));
			}
			await expectNoPageOverflow(page, `dashboard ${width}`);
			await expectNoAxeViolations(page, `dashboard ${width}`);
		}
		await page.setViewportSize({ width: 320, height: 900 });
		await page.goto('/admin');
		const jump = page.getByRole('link', { name: 'Jump to problems' });
		await expect(jump).toBeVisible();
		const geometry = await page.evaluate(() => {
			const jumpEl = document.querySelector('a.sj-jump-link') as HTMLElement;
			const grid = document.querySelector('.sj-stat-grid') as HTMLElement;
			return { jumpBottom: jumpEl.getBoundingClientRect().bottom, gridTop: grid.getBoundingClientRect().top };
		});
		expect(geometry.jumpBottom).toBeLessThanOrEqual(geometry.gridTop + 1);
		await jump.click();
		await expect(page).toHaveURL(/#health-problems$/);
		await expect(page.locator('#health-problems')).toBeVisible();
		await expect(page.getByText('late failure detail visible after the first batch')).toBeVisible();
		await expectNoPageOverflow(page, 'dashboard 320');
	});

	test('auth log uses the real auth-event vocabulary, expands details by touch and keeps the 320 layout readable', async ({
		page,
		allowExpectedErrors,
	}) => {
		allowExpectedErrors({
			reason: 'Mocked shell returns 503 for background /jmap warm-up',
			http: { status: 503, url: /\/jmap(?:\?|$)/ },
		});
		await installReviewMocks(page);
		await page.setViewportSize({ width: 320, height: 900 });
		const authRequests: string[] = [];
		page.on('request', (request) => {
			if (request.url().includes('/api/admin/auth-log')) authRequests.push(request.url());
		});
		await page.goto('/admin/logs');
		await expect(page.getByRole('heading', { name: 'Logs' })).toBeVisible();
		await expect(page.getByText(/System logs are unavailable/i)).toBeVisible();
		await expect(page.getByLabel('Search messages')).toBeDisabled();
		expect(authRequests).toHaveLength(0);

		const authTab = page.getByRole('tab', { name: 'Authentication' });
		await authTab.focus();
		await page.keyboard.press('Enter');
		await expect(page.getByRole('table')).toBeVisible();
		expect(authRequests).toHaveLength(1);
		await expect(page.getByText('alice@example.test')).toBeVisible();

		await page.getByLabel('Provider', { exact: true }).selectOption('threat');
		await page.getByLabel('Event', { exact: true }).selectOption('login_failed');
		const searchResponse = page.waitForResponse((response) => {
			const url = new URL(response.url());
			return url.pathname.endsWith('/api/admin/auth-log')
				&& url.searchParams.get('provider') === 'threat'
				&& url.searchParams.get('event') === 'login_failed';
		});
		await page.getByRole('button', { name: 'Search' }).click();
		await searchResponse;
		await expect(page.getByText('alice@example.test')).toBeVisible();
		const filtered = new URL(authRequests.at(-1)!);
		expect(filtered.searchParams.get('provider')).toBe('threat');
		expect(filtered.searchParams.get('event')).toBe('login_failed');
		expect(filtered.searchParams.get('limit')).toBe('200');

		const details = page.getByRole('button', { name: 'Details for alice@example.test' });
		await expectMinHeight(page, details, 'auth Details');
		await details.tap();
		await expect(page.getByText('198.51.100.11', { exact: true })).toBeVisible();
		await expect(page.getByText(/10:00:00/).first()).toBeVisible();
		expect((await tokenColor(page, '--text-caption'))).not.toBe('');
		const timeStyle = await page.locator('.sj-mono-cell').first().evaluate((node) => {
			const style = getComputedStyle(node);
			return { color: style.color, fontSize: parseFloat(style.fontSize) };
		});
		expect(timeStyle.color).toBe(await tokenColor(page, '--text-caption'));
		expect(timeStyle.fontSize).toBeGreaterThanOrEqual(12);
		const toggleStyle = await details.evaluate((node) => {
			const style = getComputedStyle(node);
			return { fontSize: parseFloat(style.fontSize) };
		});
		expect(toggleStyle.fontSize).toBeGreaterThanOrEqual(13);

		const region = page.locator('.auth-table-wrap');
		await expect(region).toHaveAttribute('role', 'region');
		await expect(region).toHaveAttribute('tabindex', '0');
		await expect(region).toHaveAttribute('aria-label', 'Authentication events table');
		await expectNoPageOverflow(page, 'auth logs 320');
		await expectNoAxeViolations(page, 'auth logs 320');
	});

	test('audit explains read-only export, preserves the list on a 403 verify and reports a complete invalid range as failed', async ({
		page,
		allowExpectedErrors,
	}) => {
		allowExpectedErrors(
			{
				reason: 'Mocked shell returns 503 for background /jmap warm-up',
				http: { status: 503, url: /\/jmap(?:\?|$)/ },
			},
			{
				reason: 'The audit test deliberately refuses the first verification with 403',
				http: { method: 'GET', status: 403, url: /\/api\/admin\/audit\/verify(?:\?|$)/ },
			},
		);
		await installReviewMocks(page, {
			permissions: DEFAULT_PERMISSIONS.filter((permission) => permission !== 'audit.export'),
			auditVerify: 'denied-then-invalid',
		});
		await page.setViewportSize({ width: 390, height: 900 });
		await page.goto('/admin/audit');
		await expect(page.getByRole('table')).toBeVisible();
		await expect(page.getByText('Batch 7')).toBeVisible();

		const exportButton = page.getByRole('button', { name: 'Export CSV' });
		await expect(exportButton).toBeDisabled();
		const note = page.getByText(/Export CSV requires audit\.export permission/i);
		await expect(note).toBeVisible();
		await expect(exportButton).toHaveAttribute('aria-describedby', 'audit-export-permission-note');
		const labelStyle = await page.locator('.filter-field .sj-field__label').first().evaluate((node) => {
			const style = getComputedStyle(node);
			return { fontSize: parseFloat(style.fontSize), color: style.color };
		});
		expect(labelStyle.fontSize).toBeGreaterThanOrEqual(13);
		const orderStyle = await page.locator('.audit-order').evaluate((node) => {
			const style = getComputedStyle(node);
			return { fontSize: parseFloat(style.fontSize), color: style.color };
		});
		expect(orderStyle.fontSize).toBeGreaterThanOrEqual(13);
		expect(orderStyle.color).toBe(await tokenColor(page, '--text-caption'));

		const filterInput = page.getByLabel('Filter events');
		const filteredAudit = page.waitForResponse((response) => {
			const url = new URL(response.url());
			return url.pathname.endsWith('/api/admin/audit') && url.searchParams.get('q') === 'Batch 7';
		});
		await filterInput.fill('Batch 7');
		await filteredAudit;
		await expect(filterInput).toHaveValue('Batch 7');
		await expect(page.getByText('Fixed order: newest first')).toBeVisible();

		await page.getByRole('button', { name: 'Verify integrity' }).click();
		const denied = page.getByRole('alert');
		await expect(denied).toContainText(/Verification was denied/i);
		await expect(page.getByText('Batch 7')).toBeVisible();
		await expect(page.getByRole('table')).toBeVisible();
		await expect(filterInput).toHaveValue('Batch 7');
		await expect(page.getByText('Fixed order: newest first')).toBeVisible();
		await denied.getByRole('button', { name: 'Retry' }).click();
		await expect(page.getByText(/Verification failed.*row 6/i)).toBeVisible();
		const resultAlert = page.getByRole('alert');
		await expect(resultAlert).toContainText(/full range was covered/i);
		await expect(resultAlert).not.toContainText(/incomplete|could not be confirmed/i);
		await expect(page.getByText('Batch 7')).toBeVisible();
		await expect(page.locator('.validity-cell--bad')).toHaveCount(1);
		await expect(page.getByRole('button', { name: 'Export evidence (CSV)' })).toBeDisabled();
		await expect(note).toBeVisible();
		await expect(filterInput).toHaveValue('Batch 7');
		await expect(page.getByText('Fixed order: newest first')).toBeVisible();
		await expectNoPageOverflow(page, 'audit 390');
		await expectNoAxeViolations(page, 'audit 390');
	});

	test('alerts renders a restricted state without a false empty result at 320', async ({
		page,
		allowExpectedErrors,
	}) => {
		allowExpectedErrors({
			reason: 'Mocked shell returns 503 for background /jmap warm-up',
			http: { status: 503, url: /\/jmap(?:\?|$)/ },
		});
		await installReviewMocks(page, { permissions: ['security.write'] });
		await page.setViewportSize({ width: 320, height: 844 });
		const alertRequests: string[] = [];
		page.on('request', (request) => {
			if (request.url().includes('/api/admin/alerts')) alertRequests.push(request.url());
		});
		await page.goto('/admin/alerts');
		await expect(page.getByText(/You do not have permission to view alerts/i)).toBeVisible();
		await expect(page.getByText(/No active alerts/i)).toHaveCount(0);
		await expect(page.getByRole('button', { name: 'Acknowledge' })).toHaveCount(0);
		expect(alertRequests).toHaveLength(0);
		await expectNoPageOverflow(page, 'alerts restricted 320');
	});
});

test.describe('Background jobs and trace review with touch and keyboard @admin', () => {
	test('jobs shows the summary total separately from 100 loaded rows and expands long errors by touch', async ({
		page,
		allowExpectedErrors,
	}) => {
		allowExpectedErrors({
			reason: 'Mocked shell returns 503 for background /jmap warm-up',
			http: { status: 503, url: /\/jmap(?:\?|$)/ },
		});
		await installReviewMocks(page);
		await page.setViewportSize({ width: 390, height: 900 });
		await page.goto('/admin/background-jobs');
		await expect(page.getByRole('heading', { name: 'Journal' })).toBeVisible();
		const journal = page.getByRole('heading', { name: 'Journal' }).locator('xpath=ancestor::section[1]');
		await expect(journal.getByText('Current jobs (all statuses): 702')).toBeVisible();
		await expect(journal.getByText('Loaded rows 1–100')).toBeVisible();
		await expect(journal.getByText('100 rows per page')).toBeVisible();
		await expect(journal.getByText('synthetic-job-1', { exact: false }).first()).toBeVisible();
		const errorToggle = journal.getByRole('button', { name: 'Show full Last error' }).first();
		await expectMinHeight(page, errorToggle, 'job error disclosure');
		await errorToggle.tap();
		await expect(journal.getByText(`synthetic failure ${'b'.repeat(70)}`)).toBeVisible();
		await expectNoPageOverflow(page, 'jobs 390');
		await expectNoAxeViolations(page, 'jobs 390');
	});

	test('trace renders seconds, keeps labels visible and opens one timeline by keyboard at 320 and touch at 390/768', async ({
		page,
		allowExpectedErrors,
	}) => {
		allowExpectedErrors({
			reason: 'Mocked shell returns 503 for background /jmap warm-up',
			http: { status: 503, url: /\/jmap(?:\?|$)/ },
		});
		const { traceMessageId } = await installReviewMocks(page);
		const triggerName = new RegExp(escapeRe(traceMessageId));

		for (const width of [320, 390, 768]) {
			await page.setViewportSize({ width, height: 900 });
			await page.goto('/admin/trace');
			await expect(page.getByRole('heading', { name: 'Message trace' })).toBeVisible();
			const caption = await tokenColor(page, '--text-caption');
			await expect(page.getByRole('table')).toBeVisible();
			const table = page.getByRole('table');
			await expect(table.getByText(/10:00:00/).first()).toBeVisible();
			await expect(table.getByText(/10:00:01/).first()).toBeVisible();
			for (const label of ['Time', 'Event', 'From', 'To', 'Message ID', 'Details']) {
				await expect(page.locator(`td[data-label="${label}"]`).first()).toBeVisible();
			}
			const cell = page.locator('td[data-label="Time"]').first();
			const pseudo = await cell.evaluate((node) => {
				const style = getComputedStyle(node, '::before');
				return { content: style.content, color: style.color, fontSize: parseFloat(style.fontSize) };
			});
			expect(pseudo.content).toContain('Time');
			expect(pseudo.color).toBe(caption);
			expect(pseudo.fontSize).toBeGreaterThanOrEqual(12);
			const header = page.locator('.sj-table th').first();
			const headerStyle = await header.evaluate((node) => {
				const style = getComputedStyle(node);
				return { color: style.color, fontSize: parseFloat(style.fontSize) };
			});
			expect(headerStyle.color).toBe(caption);
			expect(headerStyle.fontSize).toBeGreaterThanOrEqual(12);

			const trigger = page.getByRole('button', { name: triggerName }).first();
			if (width === 320) {
				await trigger.focus();
				await page.keyboard.press('Enter');
			} else {
				await expectMinHeight(page, trigger, 'trace Message ID trigger');
				await trigger.tap();
			}
			await expect(page.getByRole('list', { name: 'Delivery timeline' })).toHaveCount(1);
			await expect(page.getByRole('list', { name: 'Delivery timeline' }).getByText(/10:00:01/).first()).toBeVisible();
			await expectMinHeight(page, page.locator('.sj-detail-cell details summary').first(), 'trace detail summary');
			const lead = page.locator('.dtd-lead-item dt').first();
			const leadStyle = await lead.evaluate((node) => {
				const style = getComputedStyle(node);
				return { color: style.color, fontSize: parseFloat(style.fontSize) };
			});
			expect(leadStyle.color).toBe(caption);
			expect(leadStyle.fontSize).toBeGreaterThanOrEqual(13);
			if (width === 320) {
				await page.locator('.sj-detail-cell details summary').first().focus();
				await page.keyboard.press('Escape');
				await expect(page.getByRole('list', { name: 'Delivery timeline' })).toHaveCount(0);
				await expect(trigger).toBeFocused();
			} else {
				await page.getByRole('button', { name: triggerName }).first().tap();
				await expect(page.getByRole('list', { name: 'Delivery timeline' })).toHaveCount(0);
			}
			await expectNoPageOverflow(page, `trace ${width}`);
			await expectNoAxeViolations(page, `trace ${width}`);
		}
	});

	test('trace localizes pagination, sending status and the nested recipient timeline in Chinese', async ({
		page,
		allowExpectedErrors,
	}) => {
		allowExpectedErrors({
			reason: 'Mocked shell returns 503 for background /jmap warm-up',
			http: { status: 503, url: /\/jmap(?:\?|$)/ },
		});
		const { traceMessageId } = await installReviewMocks(page);
		await page.addInitScript(() => localStorage.setItem('locale', 'zh'));
		await page.route(/\/api\/admin\/trace\/[^/?]+(?:\?|$)/, (route) => {
			const path = decodeURIComponent(new URL(route.request().url()).pathname);
			const messageId = path.slice(path.lastIndexOf('/') + 1);
			return route.fulfill({
				status: 200,
				contentType: 'application/json',
				body: JSON.stringify({
					messageId,
					events: [
						{
							event: 'received',
							rcptAddr: 'bob@bigcorp.com',
							fromAddr: 'sender@example.test',
							remoteHost: 'mx.remote.test',
							details: null,
							occurredAt: '2026-07-22T10:00:00Z',
						},
					],
					queue: {
						status: 'sending',
						attemptCount: 2,
						nextAttemptAt: null,
						lastError: null,
						rcptAddrs: ['bob@bigcorp.com'],
						queuedAt: '2026-07-22T10:00:00Z',
					},
					multiRecipient: true,
					overallStatus: 'sending',
					recipients: [
						{
							email: 'bob@bigcorp.com',
							status: 'bounced',
							mxHost: 'mx.bigcorp.com',
							deliveredAt: null,
							nextAttemptAt: null,
							lastSmtpCode: 550,
							lastSmtpText: '5.1.1 User unknown',
							attempts: [
								{
									n: 1,
									at: '2026-07-22T10:00:00Z',
									mxHost: 'mx.bigcorp.com',
									smtpCode: 550,
									smtpText: '5.1.1 User unknown',
									outcome: 'rejected',
									tls: true,
								},
							],
						},
						{
							email: 'alice@example.test',
							status: 'delivered',
							mxHost: 'mx.example.test',
							deliveredAt: '2026-07-22T10:00:01Z',
							nextAttemptAt: null,
							lastSmtpCode: 250,
							lastSmtpText: '2.0.0 OK',
							attempts: [
								{
									n: 1,
									at: '2026-07-22T10:00:01Z',
									mxHost: 'mx.example.test',
									smtpCode: 250,
									smtpText: '2.0.0 OK',
									outcome: 'accepted',
									tls: true,
								},
							],
						},
					],
				}),
			});
		});
		await page.setViewportSize({ width: 390, height: 900 });
		await page.goto('/admin/trace');
		await expect(page.getByRole('heading', { name: '邮件跟踪' })).toBeVisible();
		await expect(page.getByText('第 1–2 条，共 2 条')).toBeVisible();
		await expect(page.getByLabel('每页行数')).toBeVisible();
		await expect(page.getByLabel('上一页')).toBeVisible();
		await expect(page.getByLabel('下一页')).toBeVisible();
		await expect(page.getByLabel('Previous page')).toHaveCount(0);
		await expect(page.getByLabel('Next page')).toHaveCount(0);
		await page.getByRole('button', { name: new RegExp(escapeRe(traceMessageId)) }).first().tap();
		await expect(page.getByText('按收件人投递')).toBeVisible();
		await expect(page.getByText('被 mx.bigcorp.com 拒收').first()).toBeVisible();
		const recipients = page.locator('.dtd-recipients');
		await expect(recipients.getByText('已退信', { exact: true }).first()).toBeVisible();
		await expect(recipients.getByText('已投递', { exact: true }).first()).toBeVisible();
		await expect(page.locator('.dtd-message').getByText('投递中').first()).toBeVisible();
		await expect(page.getByText('Per-recipient delivery')).toHaveCount(0);
		await expect(page.getByText('Bounced', { exact: true })).toHaveCount(0);
		await expect(page.getByText('Delivered', { exact: true })).toHaveCount(0);
		await expect(page.getByText('Retrying', { exact: true })).toHaveCount(0);
		await expect(page.getByText('Queued', { exact: true })).toHaveCount(0);
		await expectNoPageOverflow(page, 'trace zh 390');
		await expectNoAxeViolations(page, 'trace zh 390');
	});
});

test.describe('Threats and alerts interaction @admin', () => {
	test('threats shows a real high-risk block in the 320 summary, reveals the zoned time and reaches High/Medium filters', async ({
		page,
		allowExpectedErrors,
	}) => {
		allowExpectedErrors({
			reason: 'Mocked shell returns 503 for background /jmap warm-up',
			http: { status: 503, url: /\/jmap(?:\?|$)/ },
		});
		await installReviewMocks(page);
		await page.setViewportSize({ width: 320, height: 900 });
		await page.goto('/admin/threats');
		await expect(page.getByRole('table')).toBeVisible();
		const highRow = page.getByRole('row', { name: /198\.51\.100\.7/ });
		await expect(highRow).toContainText('Threat blocked');
		await expect(page.getByRole('row', { name: /198\.51\.100\.8/ })).toContainText('CAPTCHA required');

		const details = highRow.locator('details.row-details summary');
		await expectMinHeight(page, details, 'threat row details');
		await details.tap();
		await expect(highRow).toContainText('alice@test.local');
		await expect(highRow).toContainText('2026');
		await expect(highRow).toContainText('10:00:00');
		await expect(highRow).toContainText(/UTC|GMT/);
		const hint = page.locator('.row-details-hint').first();
		const hintStyle = await hint.evaluate((node) => {
			const style = getComputedStyle(node);
			return { color: style.color, fontSize: parseFloat(style.fontSize) };
		});
		expect(hintStyle.color).toBe(await tokenColor(page, '--text-caption'));
		expect(hintStyle.fontSize).toBeGreaterThanOrEqual(13);

		await page.getByRole('radio', { name: 'High' }).click();
		await expect(page.getByRole('row', { name: /198\.51\.100\.7/ })).toBeVisible();
		await expect(page.getByRole('row', { name: /198\.51\.100\.8/ })).toHaveCount(0);
		await expect(page.getByText(/Unrecognized outcome/i)).toHaveCount(0);
		await page.getByRole('radio', { name: 'Medium' }).click();
		await expect(page.getByRole('row', { name: /198\.51\.100\.8/ })).toBeVisible();
		await expect(page.getByRole('row', { name: /198\.51\.100\.7/ })).toHaveCount(0);
		await expectNoPageOverflow(page, 'threats 320');
		await expectNoAxeViolations(page, 'threats 320');
	});

	test('alerts keeps the list on acknowledge and flips the row to Suppressed via touch', async ({
		page,
		allowExpectedErrors,
	}) => {
		allowExpectedErrors({
			reason: 'Mocked shell returns 503 for background /jmap warm-up',
			http: { status: 503, url: /\/jmap(?:\?|$)/ },
		});
		await installReviewMocks(page);
		await page.setViewportSize({ width: 390, height: 844 });
		await page.goto('/admin/alerts');
		await expect(page.getByText(/database_primary/)).toBeVisible();
		await expect(page.getByText('Firing')).toBeVisible();
		await expect(page.getByText(/Aug 02, 2026.*10:00:00.*UTC|2026.*10:00:00/)).toBeVisible();
		const lightTimeColor = await page.locator('.alert-time').evaluate((node) => getComputedStyle(node).color);
		expect(lightTimeColor).toBe(await tokenColor(page, '--text-primary'));
		await page.evaluate(() => document.documentElement.setAttribute('data-theme', 'dark'));
		const darkTimeColor = await page.locator('.alert-time').evaluate((node) => getComputedStyle(node).color);
		expect(darkTimeColor).toBe(await tokenColor(page, '--text-primary'));
		expect(darkTimeColor).not.toBe(lightTimeColor);
		await page.evaluate(() => document.documentElement.setAttribute('data-theme', 'light'));
		const acknowledge = page.getByRole('button', { name: 'Acknowledge' });
		await expectMinHeight(page, acknowledge, 'alert acknowledge');
		const ack = page.waitForResponse((response) =>
			response.request().method() === 'POST' && response.url().endsWith('/api/admin/alerts/ack'),
		);
		await acknowledge.tap();
		await ack;
		await expect(page.getByText(/database_primary/)).toBeVisible();
		await expect(page.getByText('Suppressed')).toBeVisible();
		await expect(page.getByRole('button', { name: 'Undo' })).toBeVisible();
		await expectNoPageOverflow(page, 'alerts 390');
		await expectNoAxeViolations(page, 'alerts 390');
	});
});
