import { expect, test, type Locator, type Page } from './fixtures/test';
import { jmapCalls, teamPage, teamRequests, teamTasks } from './fixtures/team-actions';
import AxeBuilder from '@axe-core/playwright';
import { expectVisibleFocusOutline } from './a11y-helpers';

const NOW = '2026-08-02T00:00:00Z';

async function installShellMocks(page: Page, density: 'comfortable' | 'compact') {
	await page.addInitScript((d: 'comfortable' | 'compact') => {
		localStorage.setItem('locale', 'en');
		localStorage.setItem('sj-welcome-tour:admin@test.local', '1');
		if (d === 'compact') {
			localStorage.setItem('density', 'compact');
		} else {
			localStorage.removeItem('density');
		}
	}, density);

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
						admin: {
							consoles: ['access', 'logs'],
							permissions: ['roles.manage'],
						},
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

	// Admin threats
	await page.route(/\/api\/admin\/threat\/attempts(?:\?|$)/, (route) =>
		route.fulfill({
			status: 200,
			contentType: 'application/json',
			body: JSON.stringify({
				rows: [
					{
						sourceIp: '198.51.100.7',
						targetUsername: 'alice@test.local',
						protocol: 'imap',
						outcome: 'failure',
						failureReason: 'bad_password',
						geoCountry: 'US',
						occurredAt: NOW,
					},
				],
				total: 1,
			}),
		}),
	);

	// Admin user-risk
	await page.route(/\/api\/admin\/user-risk(?:\?|$)/, (route) =>
		route.fulfill({
			status: 200,
			contentType: 'application/json',
			body: JSON.stringify([
				{
					user_id: 1,
					email: 'alice@test.local',
					score: 85,
					level: 'high',
					signals: ['impossible_travel'],
					updated_at: NOW,
				},
			]),
		}),
	);

	// Admin roles
	await page.route(/\/api\/admin\/audit\/policy(?:\?|$)/, (route) =>
		route.fulfill({ json: { level: 'lean', reasonRequiredAreas: [] } }),
	);
	await page.route(/\/api\/admin\/permissions(?:\?|$)/, (route) =>
		route.fulfill({ status: 200, contentType: 'application/json', body: '[]' }),
	);
	await page.route(/\/api\/admin\/roles(?:\?|$)/, (route) =>
		route.fulfill({
			status: 200,
			contentType: 'application/json',
			body: JSON.stringify([
				{
					id: 1,
					name: 'Security Auditor',
					description: 'Read-only audit access',
					isBuiltin: false,
					sodClass: 'auditor',
					permissions: ['audit.read'],
					memberCount: 2,
				},
			]),
		}),
	);
	await page.route(/\/api\/admin\/domains(?:\?|$)/, (route) =>
		route.fulfill({ status: 200, contentType: 'application/json', body: '[]' }),
	);

	// Drive
	await page.route(/\/api\/drive\/spaces(?:\?|$)/, (route) =>
		route.fulfill({
			status: 200,
			contentType: 'application/json',
			body: JSON.stringify([
				{
					id: 1,
					name: 'Engineering',
					classification: 'regular',
					isPersonal: false,
					retentionDays: null,
					wormMode: null,
					rootCapabilities: ['read_metadata', 'list'],
				},
			]),
		}),
	);
	await page.route(/\/api\/drive\/spaces\/1\/tree(?:\?|$)/, (route) =>
		route.fulfill({
			status: 200,
			contentType: 'application/json',
			body: JSON.stringify([
				{
					id: 10,
					parentId: null,
					kind: 'file',
					name: 'architecture.pdf',
					size: 2048,
					branchCount: 0,
					lock: null,
					capabilities: ['read_metadata'],
				},
			]),
		}),
	);
	await page.route(/\/api\/drive\/changes(?:\?|$)/, (route) =>
		route.fulfill({ status: 200, contentType: 'application/json', body: JSON.stringify({ cursor: 1, events: [] }) }),
	);
	await page.route(/\/api\/drive\/watches(?:\?|$)/, (route) =>
		route.fulfill({ status: 200, contentType: 'application/json', body: '[]' }),
	);
}

async function measureRect(page: Page, selector: string) {
	return page.locator(selector).first().evaluate((el) => {
		const rect = el.getBoundingClientRect();
		const cs = getComputedStyle(el);
		return {
			height: Math.round(rect.height),
			width: Math.round(rect.width),
			paddingTop: cs.paddingTop,
			paddingBottom: cs.paddingBottom,
		};
	});
}

test.describe('Design system density rhythm and 44px touch floor @admin', () => {
	test.use({
		storageState: { cookies: [], origins: [] },
		reducedMotion: 'reduce',
		serviceWorkers: 'block',
	});

	test('fine-pointer desktop compact density tightens rows and sidebar items while keeping controls 32px', async ({ page, allowExpectedErrors }) => {
		allowExpectedErrors({
			reason: 'Mocked shell returns 503 for background /jmap warm-up',
			http: { status: 503, url: /\/jmap(?:\?|$)/ },
		});
		await page.setViewportSize({ width: 1280, height: 800 });

		// 1. Comfortable (default) baseline
		await installShellMocks(page, 'comfortable');
		await page.goto('/admin/threats');
		await expect(page.locator('.sj-table tbody tr').first()).toBeVisible();
		await expect(page.locator('html')).not.toHaveAttribute('data-density', 'compact');

		const comfySidebar = await measureRect(page, '.sbitem');
		const comfyTd = await measureRect(page, '.sj-table td');
		const comfyTh = await measureRect(page, '.sj-table th');
		const comfyInput = await measureRect(page, '.sj-input');
		expect(comfySidebar.height).toBe(30);
		expect(comfyTd.height).toBe(36);
		expect(comfyTh.height).toBe(36);
		expect(comfyTd.paddingTop).toBe('4px');
		expect(comfyTd.paddingBottom).toBe('4px');
		expect(comfyInput.height).toBe(32);

		await page.goto('/drive');
		await expect(page.locator('.fl-row__main').first()).toBeVisible();
		const comfyFileRow = await measureRect(page, '.fl-row__main');
		expect(comfyFileRow.height).toBe(36);

		// 2. Compact density on fine-pointer desktop (app.html reads localStorage['density'] pre-paint)
		await page.addInitScript(() => {
			localStorage.setItem('density', 'compact');
		});
		await page.goto('/admin/threats');
		await expect(page.locator('.sj-table tbody tr').first()).toBeVisible();
		await expect(page.locator('html')).toHaveAttribute('data-density', 'compact');

		const compactSidebar = await measureRect(page, '.sbitem');
		const compactTd = await measureRect(page, '.sj-table td');
		const compactTh = await measureRect(page, '.sj-table th');
		const compactInput = await measureRect(page, '.sj-input');
		expect(compactSidebar.height).toBe(26);
		expect(compactTd.height).toBe(30);
		expect(compactTh.height).toBe(30);
		expect(compactTd.paddingTop).toBe('0px');
		expect(compactTd.paddingBottom).toBe('0px');
		expect(compactInput.height).toBe(32);

		await page.goto('/admin/user-risk');
		await expect(page.locator('.sj-select').first()).toBeVisible();
		const compactSelect = await measureRect(page, '.sj-select');
		expect(compactSelect.height).toBe(32);

		await page.goto('/admin/roles');
		await expect(page.locator('.sj-btn--md').first()).toBeVisible();
		const compactBtn = await measureRect(page, '.sj-btn--md');
		expect(compactBtn.height).toBe(32);

		await page.goto('/drive');
		await expect(page.locator('.fl-row__main').first()).toBeVisible();
		const compactFileRow = await measureRect(page, '.fl-row__main');
		expect(compactFileRow.height).toBe(30);
	});

	test('compact mobile viewport (<=767px) preserves >=44px touch targets even when data-density=compact', async ({ page, allowExpectedErrors }) => {
		allowExpectedErrors({
			reason: 'Mocked shell returns 503 for background /jmap warm-up',
			http: { status: 503, url: /\/jmap(?:\?|$)/ },
		});
		await page.setViewportSize({ width: 390, height: 844 });
		await installShellMocks(page, 'compact');

		await page.goto('/admin/threats');
		await expect(page.locator('.sj-table tbody tr').first()).toBeVisible();
		await expect(page.locator('html')).toHaveAttribute('data-density', 'compact');

		expect((await measureRect(page, '.tab')).height).toBeGreaterThanOrEqual(44);
		expect((await measureRect(page, '.sj-input')).height).toBeGreaterThanOrEqual(44);
		expect((await measureRect(page, '.sj-table th')).height).toBeGreaterThanOrEqual(44);
		expect((await measureRect(page, '.sj-table td')).height).toBeGreaterThanOrEqual(44);
		expect((await measureRect(page, '.sj-table__sort')).height).toBeGreaterThanOrEqual(44);

		// Open mobile sidebar drawer and verify SidebarItem touch target
		await page.getByRole('button', { name: 'Open admin menu' }).click();
		await expect(page.locator('.sbitem').first()).toBeVisible();
		expect((await measureRect(page, '.sbitem')).height).toBeGreaterThanOrEqual(44);

		await page.goto('/admin/user-risk');
		await expect(page.locator('.sj-select').first()).toBeVisible();
		expect((await measureRect(page, '.sj-select')).height).toBeGreaterThanOrEqual(44);

		await page.goto('/admin/roles');
		await expect(page.locator('.sj-btn--md').first()).toBeVisible();
		expect((await measureRect(page, '.sj-btn--md')).height).toBeGreaterThanOrEqual(44);

		await page.goto('/drive');
		await expect(page.locator('.fl-row__main').first()).toBeVisible();
		expect((await measureRect(page, '.fl-row__main')).height).toBeGreaterThanOrEqual(44);
	});
});

test.describe('Design system coarse-pointer touch floor @admin', () => {
	test.use({
		storageState: { cookies: [], origins: [] },
		reducedMotion: 'reduce',
		serviceWorkers: 'block',
		hasTouch: true,
		isMobile: true,
		viewport: { width: 1280, height: 800 },
	});

	test('coarse-pointer device preserves >=44px touch targets at desktop width even when data-density=compact', async ({ page, allowExpectedErrors }) => {
		allowExpectedErrors({
			reason: 'Mocked shell returns 503 for background /jmap warm-up',
			http: { status: 503, url: /\/jmap(?:\?|$)/ },
		});
		await installShellMocks(page, 'compact');
		await page.goto('/admin/threats');
		await expect(page.locator('.sj-table tbody tr').first()).toBeVisible();
		await expect(page.locator('html')).toHaveAttribute('data-density', 'compact');

		const isCoarse = await page.evaluate(() => window.matchMedia('(pointer: coarse)').matches);
		expect(isCoarse).toBe(true);

		expect((await measureRect(page, '.sbitem')).height).toBeGreaterThanOrEqual(44);
		expect((await measureRect(page, '.tab')).height).toBeGreaterThanOrEqual(44);
		expect((await measureRect(page, '.sj-input')).height).toBeGreaterThanOrEqual(44);
		expect((await measureRect(page, '.sj-table th')).height).toBeGreaterThanOrEqual(44);
		expect((await measureRect(page, '.sj-table td')).height).toBeGreaterThanOrEqual(44);
		expect((await measureRect(page, '.sj-table__sort')).height).toBeGreaterThanOrEqual(44);

		await page.goto('/admin/user-risk');
		await expect(page.locator('.sj-select').first()).toBeVisible();
		expect((await measureRect(page, '.sj-select')).height).toBeGreaterThanOrEqual(44);

		await page.goto('/admin/roles');
		await expect(page.locator('.sj-btn--md').first()).toBeVisible();
		expect((await measureRect(page, '.sj-btn--md')).height).toBeGreaterThanOrEqual(44);

		await page.goto('/drive');
		await expect(page.locator('.fl-row__main').first()).toBeVisible();
		expect((await measureRect(page, '.fl-row__main')).height).toBeGreaterThanOrEqual(44);
	});
});

async function installInboxCommandBarMocks(page: Page) {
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
				accounts: {
					a1: { name: 'admin@test.local', isPersonal: true, accountCapabilities: {} },
				},
				primaryAccounts: { 'urn:ietf:params:jmap:mail': 'a1' },
				effectiveCapabilities: { apps: { mail: true, drive: true }, features: {} },
				capabilities: {
					'urn:ietf:params:jmap:core': {},
					'urn:setjoin:params:jmap:mail': {
						admin: { consoles: ['access', 'logs'], permissions: ['roles.manage'] },
					},
				},
			}),
		}),
	);

	const mockedEmail = {
		id: 'e-739',
		threadId: 't-739',
		mailboxIds: { mb1: true },
		from: [{ name: 'Alice Smith', email: 'alice@test.local' }],
		to: [
			{ name: 'Admin', email: 'admin@test.local' },
			{ name: 'Bob', email: 'bob@test.local' },
		],
		subject: 'Quarterly planning',
		preview: 'Please review the Q4 roadmap before Friday.',
		bodyText: 'Please review the Q4 roadmap before Friday.',
		receivedAt: NOW,
		keywords: { $seen: true },
	};

	await page.route(/^https?:\/\/[^/]+\/jmap(?:\?|$)/, async (route) => {
		const reqBody = route.request().postDataJSON() as { methodCalls?: Array<[string, Record<string, unknown>, string]> } | null;
		const calls = reqBody?.methodCalls ?? [];
		const methodResponses: Array<[string, Record<string, unknown>, string]> = [];
		for (const [name, _args, callId] of calls) {
			if (name === 'Mailbox/get') {
				methodResponses.push([
					name,
					{
						list: [
							{ id: 'mb1', name: 'Inbox', role: 'inbox', totalEmails: 1, unreadEmails: 0 },
							{ id: 'mb2', name: 'Trash', role: 'trash', totalEmails: 0, unreadEmails: 0 },
							{ id: 'mb3', name: 'Archive', role: 'archive', totalEmails: 0, unreadEmails: 0 },
						],
						state: 's1',
					},
					callId,
				]);
			} else if (name === 'Email/query') {
				methodResponses.push([name, { ids: ['e-739'], total: 1, position: 0 }, callId]);
			} else if (name === 'Email/get') {
				methodResponses.push([name, { list: [mockedEmail], state: 's1' }, callId]);
			} else {
				methodResponses.push([name, {}, callId]);
			}
		}
		await route.fulfill({
			status: 200,
			contentType: 'application/json',
			body: JSON.stringify({ methodResponses }),
		});
	});

	await page.route(/\/api\/quarantine\/count(?:\?|$)/, (route) =>
		route.fulfill({ status: 200, contentType: 'application/json', body: '{"count":0}' }),
	);
	await page.route(/\/api\/user\/vip-senders(?:\?|$)/, (route) =>
		route.fulfill({ status: 200, contentType: 'application/json', body: '{"list":[]}' }),
	);
	await page.route(/\/api\/user\/offline\/caps(?:\?|$)/, (route) =>
		route.fulfill({ status: 200, contentType: 'application/json', body: '{"allowed":false}' }),
	);
	await page.route(/\/api\/user\/notification-preferences(?:\?|$)/, (route) =>
		route.fulfill({ status: 200, contentType: 'application/json', body: '{}' }),
	);
	await page.route(/\/api\/settings\/trusted-senders(?:\?|$)/, (route) =>
		route.fulfill({ status: 200, contentType: 'application/json', body: '{"senders":[]}' }),
	);
	await page.route(/\/auth\/me\/smime\/certs(?:\?|$)/, (route) =>
		route.fulfill({ json: { certs: [] } }),
	);
	await page.route(/\/api\/mail\/quick-steps(?:\?|$)/, (route) =>
		route.fulfill({ status: 200, contentType: 'application/json', body: '[]' }),
	);
	await page.route(/\/api\/settings\/signatures-list(?:\?|$)/, (route) =>
		route.fulfill({ status: 200, contentType: 'application/json', body: '[]' }),
	);
	await page.route(/\/api\/mail\/templates(?:\?|$)/, (route) =>
		route.fulfill({ status: 200, contentType: 'application/json', body: '[]' }),
	);
	await page.route(/\/api\/mail\/sender-control\/lookup(?:\?|$)/, (route) =>
		route.fulfill({ status: 200, contentType: 'application/json', body: '{"status":"neutral"}' }),
	);
}

test.describe('CommandBar & SplitButton (#739) @admin', () => {
	test.use({
		storageState: { cookies: [], origins: [] },
		reducedMotion: 'reduce',
		serviceWorkers: 'block',
	});

	test('ReadingPane toolbar supports roving arrow keys, deterministic overflow, SplitButton Reply/Reply All, and zero axe violations', async ({
		page,
	}) => {
		await page.setViewportSize({ width: 1280, height: 800 });
		await installInboxCommandBarMocks(page);

		await page.goto('/inbox');
		await expect(page.getByText('Quarterly planning').first()).toBeVisible();
		await page.getByText('Quarterly planning').first().click();

		const toolbar = page.getByRole('toolbar', { name: 'Message actions' });
		await expect(toolbar).toBeVisible();

		// Single Tab stop in CommandBar + roving ArrowRight / End / Home
		const tabStops = await toolbar.locator('button[tabindex="0"]').count();
		expect(tabStops).toBe(1);

		const backBtn = toolbar.getByRole('button', { name: 'Back' });
		const archiveBtn = toolbar.getByRole('button', { name: 'Archive' });
		const snoozeBtn = toolbar.getByRole('button', { name: 'Snooze' });
		const starBtn = toolbar.getByRole('button', { name: 'Star' });

		await backBtn.focus();
		await page.keyboard.press('ArrowRight');
		await expect(archiveBtn).toBeFocused();
		await page.keyboard.press('ArrowRight');
		await expect(snoozeBtn).toBeFocused();
		await page.keyboard.press('End');
		await expect(starBtn).toBeFocused();
		await page.keyboard.press('Home');
		await expect(backBtn).toBeFocused();

		// SplitButton in MessageCard: primary Reply + attached More options -> Reply all
		const senderActions = page.locator('.sj-reading-body__sender-actions');
		const replyBtn = senderActions.getByRole('button', { name: 'Reply', exact: true });
		const splitMenuBtn = senderActions.getByRole('button', { name: 'More options', exact: true });
		await expect(replyBtn).toBeVisible();
		await expect(splitMenuBtn).toHaveAttribute('aria-haspopup', 'menu');
		await expect(splitMenuBtn).toHaveAttribute('aria-expanded', 'false');

		await splitMenuBtn.click();
		await expect(splitMenuBtn).toHaveAttribute('aria-expanded', 'true');
		const replyAllItem = page.getByRole('menuitem', { name: 'Reply all' });
		await expect(replyAllItem).toBeVisible();
		await replyAllItem.click();
		await expect(page.getByTestId('compose-screen')).toBeVisible();
		await page.getByTestId('compose-screen').getByRole('button', { name: 'Close' }).click();
		await expect(page.getByTestId('compose-screen')).toBeHidden();

		// Accessibility audit on CommandBar & SplitButton regions (wide state)
		const axeWide = await new AxeBuilder({ page })
			.include('.sj-reading-pane__toolbar')
			.include('.sj-reading-body__sender-actions')
			.withTags(['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa', 'wcag22a', 'wcag22aa'])
			.analyze();
		const wideViolations = axeWide.violations.filter((v) =>
			['critical', 'serious', 'moderate'].includes(v.impact ?? ''),
		);
		expect(wideViolations).toEqual([]);

		// Narrow viewport so ReadingPane CommandBar collapses lower-priority commands into overflow Menu
		await page.setViewportSize({ width: 360, height: 800 });
		const overflowBtn = toolbar.getByRole('button', { name: 'More actions' });
		await expect(overflowBtn).toBeVisible();
		await overflowBtn.click();
		await expect(page.getByRole('menuitem', { name: 'Create rule' })).toBeVisible();
		await page.keyboard.press('Escape');
		await expect(overflowBtn).toBeFocused();
	});
});

const WCAG_TAGS = ['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa', 'wcag22a', 'wcag22aa'];
const FAILING_IMPACTS = new Set(['critical', 'serious', 'moderate']);

async function expectNoForcedColorsAxeViolations(page: Page, label: string) {
	const results = await new AxeBuilder({ page }).withTags(WCAG_TAGS).analyze();
	const violations = results.violations.filter(
		(v) => v.impact !== undefined && v.impact !== null && FAILING_IMPACTS.has(v.impact),
	);
	expect(
		violations,
		`Forced-colors axe violations (${label}):\n${JSON.stringify(violations, null, 2)}`,
	).toEqual([]);
}

test.describe('Forced Colors (#734) @admin', () => {
	test.use({
		storageState: { cookies: [], origins: [] },
		reducedMotion: 'reduce',
		serviceWorkers: 'block',
	});

	test('mocked shell, admin, and form controls pass axe-core and preserve visible focus outlines under forced-colors: active', async ({
		page,
		allowExpectedErrors,
	}) => {
		allowExpectedErrors({
			reason: 'Mocked shell returns 503 for background /jmap warm-up',
			http: { status: 503, url: /\/jmap(?:\?|$)/ },
		});
		await page.setViewportSize({ width: 1280, height: 800 });
		await page.emulateMedia({ forcedColors: 'active' });
		await installShellMocks(page, 'comfortable');

		await page.goto('/admin/threats');
		await expect(page.locator('.sj-table tbody tr').first()).toBeVisible();

		const isForcedColors = await page.evaluate(
			() => window.matchMedia('(forced-colors: active)').matches,
		);
		expect(isForcedColors).toBe(true);

		await expectNoForcedColorsAxeViolations(page, '/admin/threats (forced-colors)');

		await expectVisibleFocusOutline(page, page.locator('.sbitem').first());
		await expectVisibleFocusOutline(page, page.locator('.tab').first());
		await expectVisibleFocusOutline(page, page.locator('.sj-input').first());
		await expectVisibleFocusOutline(page, page.locator('.sj-table__sort').first());

		const inputBorder = await page.locator('.sj-input').first().evaluate((el) => {
			const cs = getComputedStyle(el);
			return { style: cs.borderTopStyle, width: cs.borderTopWidth };
		});
		expect(inputBorder.style).not.toBe('none');
		expect(inputBorder.width).not.toBe('0px');

		await page.goto('/admin/user-risk');
		await expect(page.locator('.sj-select').first()).toBeVisible();
		await expectNoForcedColorsAxeViolations(page, '/admin/user-risk (forced-colors)');
		await expectVisibleFocusOutline(page, page.locator('.sj-select').first());

		await page.goto('/admin/roles');
		await expect(page.locator('.sj-btn--md').first()).toBeVisible();
		await expectNoForcedColorsAxeViolations(page, '/admin/roles (forced-colors)');
		await expectVisibleFocusOutline(page, page.locator('.sj-btn--md').first());
	});
});

test.describe('Enterprise Table Batch Selection (#737) @admin', () => {
	test.use({
		storageState: { cookies: [], origins: [] },
		reducedMotion: 'reduce',
		serviceWorkers: 'block',
	});

	test('supports zero-shift toolbar swap, page-scoped select-all, cross-page opt-in, bulk confirm scope, Escape/Cancel focus restoration, and zero axe violations', async ({ page, allowExpectedErrors }) => {
		allowExpectedErrors({
			reason: 'Mocked shell returns 503 for background /jmap warm-up',
			http: { status: 503, url: /\/jmap(?:\?|$)/ },
		});
		await page.setViewportSize({ width: 1280, height: 800 });
		await installShellMocks(page, 'comfortable');

		const thirtyUsers = Array.from({ length: 30 }, (_, i) => ({
			user_id: i + 1,
			email: `user${i + 1}@test.local`,
			score: 95 - i,
			level: 'high',
			signals: ['impossible_travel'],
			updated_at: NOW,
		}));
		const resetRequests: string[] = [];

		await page.route(/\/api\/admin\/user-risk(?:\?|$)/, (route) =>
			route.fulfill({
				status: 200,
				contentType: 'application/json',
				body: JSON.stringify(thirtyUsers),
			}),
		);
		await page.route(/\/api\/admin\/user-risk\/\d+\/reset(?:\?|$)/, (route) => {
			resetRequests.push(route.request().url());
			return route.fulfill({ status: 204 });
		});

		await page.goto('/admin/user-risk');
		await expect(page.locator('.sj-table tbody tr').first()).toBeVisible();

		// 1. Keyboard-scrollable table region + native button sortable header
		const scrollRegion = page.locator('.sj-table-scroll');
		await expect(scrollRegion).toHaveAttribute('role', 'region');
		await expect(scrollRegion).toHaveAttribute('tabindex', '0');
		await expect(scrollRegion).toHaveAttribute('aria-label', 'User risk table');

		const scoreSortTh = page.locator('th', { has: page.getByRole('button', { name: 'Score' }) });
		await expect(scoreSortTh).toHaveAttribute('aria-sort', 'descending');

		// 2. Measure toolbar slot height before selection
		const before = await measureRect(page, '.sj-table__toolbar-slot');
		await expect(page.locator('[data-utility-toolbar="true"]')).toBeVisible();
		await expect(page.locator('[data-batch-toolbar="true"]')).toBeHidden();

		// 3. Select first row via its visible Checkbox label -> zero-shift swap + indeterminate header
		const row1Checkbox = page.getByRole('checkbox', { name: /user1@test\.local/i });
		const headerCheckbox = page.getByRole('checkbox', { name: /select all rows on this page/i });
		await page.locator('label.sj-check', { has: row1Checkbox }).click();

		const batchBar = page.locator('[data-batch-toolbar="true"]');
		await expect(batchBar).toBeVisible();
		await expect(batchBar).toContainText('1 selected');
		await expect(page.locator('[data-utility-toolbar="true"]')).toBeHidden();
		await expect(page.locator('[data-cross-page-banner="true"]')).toBeHidden();

		const after = await measureRect(page, '.sj-table__toolbar-slot');
		expect(after.height).toBe(before.height);

		const isIndeterminate = await headerCheckbox.evaluate((el) => (el as HTMLInputElement).indeterminate);
		expect(isIndeterminate).toBe(true);

		// 4. Zero WCAG AA axe violations on the table & batch toolbar surface
		const axe = await new AxeBuilder({ page })
			.include('.risk-dash')
			.withTags(['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa', 'wcag22a', 'wcag22aa'])
			.analyze();
		const serious = axe.violations.filter((v) =>
			['critical', 'serious', 'moderate'].includes(v.impact ?? ''),
		);
		expect(serious).toEqual([]);

		// 5. Escape inside batch toolbar clears selection and restores focus
		await batchBar.locator('[data-batch-cancel="true"]').focus();
		await page.keyboard.press('Escape');
		await expect(batchBar).toBeHidden();
		await expect(page.locator('[data-utility-toolbar="true"]')).toBeVisible();
		await expect(row1Checkbox).toBeFocused();

		// 6. Header select-all selects ONLY the 25 current page rows and offers cross-page opt-in
		await page.locator('label.sj-check', { has: headerCheckbox }).click();
		await expect(batchBar).toBeVisible();
		await expect(batchBar).toContainText('25 selected');

		const banner = page.locator('[data-cross-page-banner="true"]');
		await expect(banner).toBeVisible();
		await expect(banner).toContainText('All 25 items on this page are selected.');

		// Cancel button restores focus cleanly to header select-all checkbox
		await batchBar.locator('[data-batch-cancel="true"]').click();
		await expect(batchBar).toBeHidden();
		await expect(headerCheckbox).toBeFocused();

		// 7. Re-select page, verify page-scoped confirm dialog, then opt in to all 30 and confirm
		await page.locator('label.sj-check', { has: headerCheckbox }).click();
		await batchBar.getByRole('button', { name: 'Reset selected' }).click();
		const pageDialog = page.getByRole('dialog');
		await expect(pageDialog).toBeVisible();
		await expect(pageDialog).toContainText('25 selected users');
		const dialogAxe = await new AxeBuilder({ page })
			.include('.sj-dialog')
			.withTags(['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa', 'wcag22a', 'wcag22aa'])
			.analyze();
		expect(
			dialogAxe.violations.filter((v) => ['critical', 'serious', 'moderate'].includes(v.impact ?? '')),
		).toEqual([]);
		await pageDialog.getByRole('button', { name: 'Cancel' }).click();
		await expect(pageDialog).toBeHidden();

		await banner.getByRole('button', { name: 'Select all 30 matching items' }).click();
		await expect(batchBar).toContainText('30 selected');
		await expect(banner).toContainText('All 30 matching items selected.');

		await batchBar.getByRole('button', { name: 'Reset selected' }).click();
		const allDialog = page.getByRole('dialog');
		await expect(allDialog).toBeVisible();
		await expect(allDialog).toContainText('all 30 matching users');
		await allDialog.getByRole('button', { name: 'Reset 30 users' }).click();
		await expect(allDialog).toBeHidden();
		await expect(batchBar).toBeHidden();
		expect(resetRequests.length).toBe(30);
	});
});

async function installDriveDrawerMocks(page: Page) {
	await page.route(/\/api\/drive\/spaces\/1\/tree(?:\?|$)/, (route) =>
		route.fulfill({
			status: 200,
			contentType: 'application/json',
			body: JSON.stringify([
				{
					id: 10,
					parentId: null,
					kind: 'file',
					name: 'architecture.pdf',
					size: 2048,
					headVersionId: 21,
					branchCount: 1,
					lock: null,
					capabilities: ['read_metadata', 'preview', 'download', 'modify_content'],
				},
			]),
		}),
	);
	await page.route(/\/api\/drive\/files\/10\/versions(?:\?|$)/, (route) =>
		route.fulfill({
			status: 200,
			contentType: 'application/json',
			body: JSON.stringify([
				{
					id: 21,
					parentVersionId: 20,
					conflictOf: null,
					sha256: 'b'.repeat(64),
					size: 2048,
					contentType: 'application/pdf',
					author: 1,
					createdAt: NOW,
					note: 'Updated diagram',
					previewStatus: 'ready',
					branchId: null,
					labels: [],
				},
				{
					id: 20,
					parentVersionId: null,
					conflictOf: null,
					sha256: 'a'.repeat(64),
					size: 1024,
					contentType: 'application/pdf',
					author: 1,
					createdAt: '2026-08-01T00:00:00Z',
					note: 'Initial draft',
					previewStatus: 'ready',
					branchId: null,
					labels: [],
				},
			]),
		}),
	);
	await page.route(/\/api\/drive\/files\/10\/history(?:\?|$)/, (route) =>
		route.fulfill({
			status: 200,
			contentType: 'application/json',
			body: JSON.stringify({
				items: [],
				coverage: {
					mode: 'full',
					coveredSources: ['versions'],
					omissions: [],
					freshnessSeconds: 0,
				},
				generatedAt: NOW,
				hasMore: false,
				nextCursor: null,
			}),
		}),
	);
	await page.route(/\/api\/drive\/files\/10\/office\/choices(?:\?|$)/, (route) =>
		route.fulfill({
			status: 200,
			contentType: 'application/json',
			body: JSON.stringify({
				fileFamily: 'word',
				platform: 'web',
				localOpenAllowed: false,
				choices: [],
			}),
		}),
	);
	await page.route(/\/api\/drive\/files\/10\/branches(?:\?|$)/, (route) =>
		route.fulfill({
			status: 200,
			contentType: 'application/json',
			body: JSON.stringify([
				{
					id: 1,
					name: 'budget-redo',
					status: 'open',
					autoCreated: false,
					headVersionId: 21,
					forkedFromVersionId: 20,
					createdBy: 1,
					createdAt: NOW,
					resolvedBy: null,
					resolvedAt: null,
					ffEligible: true,
				},
			]),
		}),
	);
	await page.route(/\/api\/drive\/files\/10\/lock(?:\?|$)/, (route) => {
		if (route.request().method() === 'DELETE') {
			return route.fulfill({ status: 204, body: '' });
		}
		return route.fulfill({
			status: 200,
			contentType: 'application/json',
			body: JSON.stringify({ status: 'acquired', mode: 'soft' }),
		});
	});
}

test.describe('Drawer & 3-Tier Responsive Shell (#736) @admin', () => {
	test.use({
		storageState: { cookies: [], origins: [] },
		reducedMotion: 'reduce',
		serviceWorkers: 'block',
	});

	test('three-tier shell collapse and Drawer inline/overlay/full-sheet transitions across Wide, Medium, and Compact viewports', async ({ page, allowExpectedErrors }) => {
		allowExpectedErrors({
			reason: 'Mocked shell returns 503 for background /jmap warm-up',
			http: { status: 503, url: /\/jmap(?:\?|$)/ },
		});
		await installShellMocks(page, 'comfortable');
		await installDriveDrawerMocks(page);

		// 1. Wide tier (>= 1280px): persistent rail, hidden burger, inline Drive drawers (360px)
		await page.setViewportSize({ width: 1280, height: 800 });
		await page.goto('/drive');
		const fileRow = page.getByRole('button', { name: /architecture\.pdf/ });
		await expect(fileRow).toBeVisible();
		await expect(page.getByRole('navigation', { name: 'Main navigation' })).toBeVisible();
		await expect(page.locator('.sj-burger-lg button')).toBeHidden();

		await fileRow.click();
		const versionAside = page.getByRole('complementary', { name: 'Version history' });
		await expect(versionAside).toBeVisible();
		await expect(versionAside).toHaveAttribute('data-drawer-mode', 'inline');
		await expect(page.locator('.sj-drawer-scrim')).toBeHidden();
		expect((await measureRect(page, '.sj-drawer[data-drawer-mode="inline"]')).width).toBe(360);

		await versionAside.getByRole('button', { name: 'Branches', exact: true }).click();
		const branchAside = page.getByRole('complementary', { name: 'Branches' });
		await expect(branchAside).toBeVisible();
		await expect(branchAside).toHaveAttribute('data-drawer-mode', 'inline');

		// 2. Medium tier (768-1279px): persistent rail + burger visible; drawers transition to overlay
		await page.setViewportSize({ width: 1024, height: 768 });
		await expect(page.getByRole('navigation', { name: 'Main navigation' })).toBeVisible();
		const burgerBtn = page.locator('.sj-burger-lg button');
		await expect(burgerBtn).toBeVisible();

		const versionOverlay = page.getByRole('dialog', { name: 'Version history' });
		const branchOverlay = page.getByRole('dialog', { name: 'Branches' });
		await expect(versionOverlay).toBeVisible();
		await expect(branchOverlay).toBeVisible();
		await expect(versionOverlay).toHaveAttribute('data-drawer-mode', 'overlay');
		await expect(branchOverlay).toHaveAttribute('data-drawer-mode', 'overlay');
		await expect(page.locator('.sj-drawer-scrim').first()).toBeVisible();
		expect((await measureRect(page, '.sj-drawer[data-drawer-mode="overlay"]')).width).toBe(360);

		// Escape pops only the topmost overlay drawer (Branches), then Version history
		await page.keyboard.press('Escape');
		await expect(branchOverlay).toBeHidden();
		await expect(versionOverlay).toBeVisible();

		await page.keyboard.press('Escape');
		await expect(versionOverlay).toBeHidden();

		// Medium tier burger opens GlobalDrawer overlay and Escape restores focus to burger
		await burgerBtn.click();
		const navDialog = page.getByRole('dialog', { name: 'Navigation menu' });
		await expect(navDialog).toBeVisible();
		await page.keyboard.press('Escape');
		await expect(navDialog).toBeHidden();
		await expect(burgerBtn).toBeFocused();

		// 3. Compact tier (<= 767px): rail hidden, full-sheet 100vw drawer, >= 44px touch targets
		await page.setViewportSize({ width: 390, height: 844 });
		await expect(page.getByRole('navigation', { name: 'Main navigation' })).toBeHidden();
		await expect(burgerBtn).toBeVisible();
		const compactBurgerRect = await measureRect(page, '.sj-burger-lg button');
		expect(compactBurgerRect.height).toBeGreaterThanOrEqual(44);
		expect(compactBurgerRect.width).toBeGreaterThanOrEqual(44);

		await fileRow.focus();
		await fileRow.click();
		await expect(versionOverlay).toBeVisible();
		await expect(versionOverlay).toHaveAttribute('data-drawer-mode', 'overlay');
		const fullSheetRect = await measureRect(page, '.sj-drawer[data-drawer-mode="overlay"]');
		expect(fullSheetRect.width).toBe(390);
		const drawerCloseBox = await versionOverlay.getByRole('button', { name: 'Close' }).boundingBox();
		expect(drawerCloseBox).not.toBeNull();
		expect(Math.round(drawerCloseBox!.height)).toBeGreaterThanOrEqual(44);
		expect(Math.round(drawerCloseBox!.width)).toBeGreaterThanOrEqual(44);

		await page.keyboard.press('Escape');
		await expect(versionOverlay).toBeHidden();
		await expect(fileRow).toBeFocused();
	});

	test('nested Drawer and Dialog share one Escape focus-trap stack and restore focus cleanly', async ({ page, allowExpectedErrors }) => {
		allowExpectedErrors({
			reason: 'Mocked shell returns 503 for background /jmap warm-up',
			http: { status: 503, url: /\/jmap(?:\?|$)/ },
		});
		await page.setViewportSize({ width: 1024, height: 768 });
		await installShellMocks(page, 'comfortable');
		await installDriveDrawerMocks(page);

		await page.goto('/drive');
		const fileRow = page.getByRole('button', { name: /architecture\.pdf/ });
		await expect(fileRow).toBeVisible();

		await fileRow.focus();
		await fileRow.click();
		const versionDrawer = page.getByRole('dialog', { name: 'Version history' });
		await expect(versionDrawer).toBeVisible();

		// Open CompareView Dialog from inside VersionDrawer -> Escape closes only Dialog and restores focus to Compare
		const compareBtn = versionDrawer.getByRole('button', { name: 'Compare' });
		await compareBtn.focus();
		await compareBtn.click();
		const compareDialog = page.getByRole('dialog', { name: 'Compare versions' });
		await expect(compareDialog).toBeVisible();

		await page.keyboard.press('Escape');
		await expect(compareDialog).toBeHidden();
		await expect(versionDrawer).toBeVisible();
		await expect(compareBtn).toBeFocused();

		// Open Branches Drawer, then ResolveDialog -> Escape unwinds Dialog -> Branches -> Version history -> fileRow
		const branchesBtn = versionDrawer.getByRole('button', { name: 'Branches' });
		await branchesBtn.focus();
		await branchesBtn.click();
		const branchesDrawer = page.getByRole('dialog', { name: 'Branches' });
		await expect(branchesDrawer).toBeVisible();

		const resolveBtn = branchesDrawer.getByRole('button', { name: 'Resolve' });
		await expect(resolveBtn).toBeVisible();
		await resolveBtn.focus();
		await resolveBtn.click();
		const resolveDialog = page.getByRole('dialog', { name: 'Resolve "budget-redo"' });
		await expect(resolveDialog).toBeVisible();

		await page.keyboard.press('Escape');
		await expect(resolveDialog).toBeHidden();
		await expect(branchesDrawer).toBeVisible();
		await expect(versionDrawer).toBeVisible();
		await expect(resolveBtn).toBeFocused();

		await page.keyboard.press('Escape');
		await expect(branchesDrawer).toBeHidden();
		await expect(versionDrawer).toBeVisible();
		await expect(branchesBtn).toBeFocused();

		await page.keyboard.press('Escape');
		await expect(versionDrawer).toBeHidden();
		await expect(fileRow).toBeFocused();
	});
});

test.describe('Structured Filter Bar & Filter Drawer (#738) @admin', () => {
	test.use({
		storageState: { cookies: [], origins: [] },
		reducedMotion: 'reduce',
		serviceWorkers: 'block',
	});

	test('supports chip removal focus recovery, Clear all focus recovery, multi-facet FilterDrawer Apply/Reset, active badge, polite live count, table skeleton, and zero axe violations', async ({
		page,
		allowExpectedErrors,
	}) => {
		allowExpectedErrors({
			reason: 'Mocked shell returns 503 for background /jmap warm-up',
			http: { status: 503, url: /\/jmap(?:\?|$)/ },
		});
		await page.setViewportSize({ width: 1280, height: 800 });
		await installShellMocks(page, 'comfortable');

		const threatRequests: string[] = [];
		let mark24hGateReady: (() => void) | null = null;
		const gate24hReady = new Promise<void>((resolve) => {
			mark24hGateReady = resolve;
		});
		let release24hGate: (() => void) | null = null;
		const gate24hRelease = new Promise<void>((resolve) => {
			release24hGate = resolve;
		});
		let gated24hOnce = false;

		await page.route(/\/api\/admin\/threat\/attempts(?:\?|$)/, async (route) => {
			const rawUrl = route.request().url();
			threatRequests.push(rawUrl);
			const parsed = new URL(rawUrl);
			const risk = parsed.searchParams.get('risk');
			const q = parsed.searchParams.get('q');
			const since = parsed.searchParams.get('since');

			if (since === '24h' && !gated24hOnce) {
				gated24hOnce = true;
				mark24hGateReady?.();
				await gate24hRelease;
			}

			if (risk === 'medium' && q === '203.0.113.5') {
				return route.fulfill({
					status: 200,
					contentType: 'application/json',
					body: JSON.stringify({
						rows: [
							{
								sourceIp: '203.0.113.5',
								targetUsername: 'bob@test.local',
								protocol: 'smtp',
								outcome: 'challenged',
								failureReason: 'rate_limit',
								geoCountry: 'DE',
								occurredAt: NOW,
							},
						],
						total: 1,
					}),
				});
			}

			return route.fulfill({
				status: 200,
				contentType: 'application/json',
				body: JSON.stringify({
					rows: [
						{
							sourceIp: '198.51.100.7',
							targetUsername: 'alice@test.local',
							protocol: 'imap',
							outcome: 'blocked',
							failureReason: 'bad_password',
							geoCountry: 'US',
							occurredAt: NOW,
						},
						{
							sourceIp: '198.51.100.8',
							targetUsername: 'carol@test.local',
							protocol: 'https',
							outcome: 'challenged',
							failureReason: 'captcha_failed',
							geoCountry: 'GB',
							occurredAt: NOW,
						},
					],
					total: 2,
				}),
			});
		});

		await page.goto('/admin/threats');
		await expect(page.locator('.sj-table tbody tr')).toHaveCount(2);

		const filterBar = page.locator('[data-filter-bar="true"]');
		const liveStatus = filterBar.locator('[data-filter-status="true"]');
		await expect(liveStatus).toHaveAttribute('role', 'status');
		await expect(liveStatus).toHaveAttribute('aria-live', 'polite');
		await expect(liveStatus).toContainText('2 results · Last 1h');

		const filtersTrigger = filterBar.locator('[data-filter-trigger="true"]');
		await expect(filtersTrigger.locator('.badge--count')).toBeHidden();

		// Open FilterDrawer and verify batch staging + Reset without re-query
		await filtersTrigger.focus();
		await filtersTrigger.click();

		const drawer = page.getByRole('dialog', { name: 'Filter threat flows' });
		await expect(drawer).toBeVisible();

		// Axe scan with drawer open
		const drawerAxe = await new AxeBuilder({ page })
			.include('.sj-drawer')
			.withTags(WCAG_TAGS)
			.analyze();
		expect(
			drawerAxe.violations.filter((v) => FAILING_IMPACTS.has(v.impact ?? '')),
		).toEqual([]);

		const countBeforeStaging = threatRequests.length;
		await drawer.getByLabel('Risk').selectOption('High');
		await drawer.getByLabel('Search').fill('198.51.100.7');
		await drawer.getByLabel('Window').selectOption('6h');
		expect(threatRequests.length).toBe(countBeforeStaging);

		await drawer.locator('[data-filter-reset="true"]').click();
		await expect(drawer.getByLabel('Risk')).toHaveValue('All');
		await expect(drawer.getByLabel('Search')).toHaveValue('');
		await expect(drawer.getByLabel('Window')).toHaveValue('1h');
		await expect(drawer).toBeVisible();
		expect(threatRequests.length).toBe(countBeforeStaging);

		// Stage multi-facet criteria and Apply -> skeleton renders while loading, then 1 result + badge 3
		await drawer.getByLabel('Risk').selectOption('Medium');
		await drawer.getByLabel('Search').fill('203.0.113.5');
		await drawer.getByLabel('Window').selectOption('24h');
		await drawer.locator('[data-filter-apply="true"]').click();

		await expect(page.locator('.sj-skeleton--table')).toBeVisible();
		await gate24hReady;
		release24hGate?.();

		await expect(drawer).toBeHidden();
		await expect(page.locator('.sj-table tbody tr')).toHaveCount(1);
		await expect(filtersTrigger).toBeFocused();
		await expect(filtersTrigger.locator('.badge--count')).toHaveText('3');
		await expect(liveStatus).toContainText('1 results · Last 24h');

		// Axe scan on FilterBar + table surface with active chips
		const pageAxe = await new AxeBuilder({ page })
			.include('[data-filter-bar="true"]')
			.withTags(WCAG_TAGS)
			.analyze();
		expect(
			pageAxe.violations.filter((v) => FAILING_IMPACTS.has(v.impact ?? '')),
		).toEqual([]);

		// Keyboard chip removal focus recovery:
		// 1. Remove first chip (Risk) -> focus moves to next chip (Search)
		const removeRisk = filterBar.getByRole('button', { name: 'Remove tag Risk: Medium' });
		await removeRisk.focus();
		await page.keyboard.press('Enter');
		const removeSearch = filterBar.getByRole('button', { name: 'Remove tag Search: 203.0.113.5' });
		await expect(removeSearch).toBeFocused();
		expect(await page.evaluate(() => document.activeElement?.tagName)).not.toBe('BODY');

		// 2. Remove trailing chip (Window) while chips remain -> focus moves to Clear all (DESIGN_PATTERNS.md §2.3)
		const clearAllBtn = filterBar.locator('[data-filter-clear="true"]');
		const removeWindow = filterBar.getByRole('button', { name: 'Remove tag Window: Last 24h' });
		await removeWindow.focus();
		await page.keyboard.press('Enter');
		await expect(clearAllBtn).toBeFocused();
		expect(await page.evaluate(() => document.activeElement?.tagName)).not.toBe('BODY');

		// 3. Remove final chip (Search) -> focus recovers to search input (never BODY)
		const searchInput = filterBar.getByPlaceholder('Filter by IP, host, rule…');
		await removeSearch.focus();
		await page.keyboard.press('Enter');
		await expect(searchInput).toBeFocused();
		expect(await page.evaluate(() => document.activeElement?.tagName)).not.toBe('BODY');

		// 4. Activate a chip and click Clear all -> focus recovers to search input (never BODY)
		await filterBar.getByRole('radio', { name: 'High' }).click();
		await expect(filterBar.getByText('Risk: High')).toBeVisible();
		await clearAllBtn.focus();
		await page.keyboard.press('Enter');
		await expect(filterBar.getByText('Risk: High')).toBeHidden();
		await expect(searchInput).toBeFocused();
		expect(await page.evaluate(() => document.activeElement?.tagName)).not.toBe('BODY');
	});
});

test.describe('Team actions (#901) @admin', () => {
	test.use({ storageState: { cookies: [], origins: [] }, serviceWorkers: 'block', reducedMotion: 'reduce' });

	test('keyboard task changes, editor recovery, deletion and a single new copy', async ({ page, baseURL }) => {
		await page.setViewportSize({ width: 1440, height: 900 });
		const backend = teamTasks();
		await teamPage(page, baseURL, 'tasks', backend.handle, { contacts: true });
		const ack = () => page.waitForResponse((response) => new URL(response.url()).pathname === '/jmap' &&
			jmapCalls(response.request().postDataJSON()).some(([name]) => name === 'Task/set'));
		const task = (name: string) => page.getByRole('button', { name: name + ' — Plan workshop' });
		const saved = ack();
		await task('Start').press('Space');
		expect((await saved).status()).toBe(200);
		await expect(page.getByRole('list', { name: 'In Progress' }).getByText('Plan workshop')).toBeVisible();
		await expect(page.getByRole('dialog')).toHaveCount(0);
		expect(backend.writes).toEqual([{ accountId: '71', update: { '101': { status: 'in-progress' } } }]);

		await page.getByRole('button', { name: 'List view' }).click();
		await expect(page.getByRole('row', { name: /Plan workshop/ })).toContainText('High');
		await expect(page.getByRole('checkbox', { name: 'Reopen task — Book studio' })).toBeVisible();
		await task('Edit task').press('Enter');
		const edit = page.getByRole('dialog', { name: 'Edit task' });
		await edit.getByLabel('Title', { exact: true }).fill('Work in progress');
		const person = edit.getByRole('combobox', { name: 'Assignee' });
		await person.fill('Alex');
		await expect(person).toHaveAttribute('aria-expanded', 'true');
		await person.press('ArrowDown');
		await expect(person).toHaveAttribute('aria-activedescendant', /.+/);
		await person.press('Escape');
		await expect(person).toHaveAttribute('aria-expanded', 'false');
		await expect(edit).toBeVisible();
		await person.fill('Cole');
		await expect(person).toHaveAttribute('aria-expanded', 'true');
		await person.press('ArrowUp');
		await person.press('Enter');
		await expect(person).toHaveValue('alex@example.test');
		await person.press('Escape');
		const guard = page.getByRole('dialog', { name: 'Unsaved changes' });
		await guard.getByRole('button', { name: 'Keep editing' }).click();
		await expect(edit.getByLabel('Title', { exact: true })).toHaveValue('Work in progress');
		await edit.getByRole('button', { name: 'Cancel' }).click();
		await guard.getByRole('button', { name: 'Discard changes' }).click();
		await expect(edit).toBeHidden();

		await task('View task').press('Enter');
		const comment = page.getByRole('textbox', { name: 'Comment' });
		await comment.fill('@Al');
		await expect(page.getByRole('listbox', { name: 'Mention suggestions' })).toBeVisible();
		await comment.press('ArrowDown');
		await expect(comment).toHaveAttribute('aria-activedescendant', /.+/);
		await comment.press('Enter');
		await expect(comment).toHaveValue('@Alex Cole ');
		await comment.fill('@Co');
		await expect(page.getByRole('listbox', { name: 'Mention suggestions' })).toBeVisible();
		await comment.press('Escape');
		await expect(comment).toBeVisible();
		await comment.fill('');
		await comment.press('Escape');
		await task('Delete task').press('Enter');
		const confirm = page.getByRole('dialog', { name: 'Delete task — Plan workshop' });
		await confirm.getByRole('button', { name: 'Cancel' }).click();
		await expect(task('Delete task')).toBeFocused();
		expect(backend.writes).toHaveLength(1);
		await task('Delete task').press('Space');
		const deleted = ack();
		await confirm.getByRole('button', { name: 'Delete', exact: true }).click();
		expect((await deleted).status()).toBe(200);
		await expect(task('View task')).toBeHidden();
		expect(backend.writes[1]).toEqual({ accountId: '71', destroy: ['101'] });
		const restored = ack();
		await page.getByRole('button', { name: 'Restore copy' }).click();
		expect((await restored).status()).toBe(200);
		await expect(page.getByText('Task copy restored')).toBeVisible();
		await expect(task('View task')).toBeVisible();
		expect(backend.writes).toHaveLength(3);
		expect(backend.writes[2]).toEqual({ accountId: '71', create: { k1: {
			title: 'Plan workshop', status: 'in-progress', priority: 9,
		} } });
	});

	test('a decision and an older poll cannot replace another approval draft', async ({ page, baseURL }) => {
		await page.setViewportSize({ width: 1440, height: 900 });
		await page.clock.install();
		const { initial, after } = teamRequests();
		const command = Promise.withResolvers<void>();
		const poll = Promise.withResolvers<void>();
		const writes: unknown[] = [];
		let holdPoll = false;
		let done = false;
		await teamPage(page, baseURL, 'approvals', async (method, path, body) => {
			if (method === 'GET' && path === '/api/me/approvals') {
				const json = done ? after : initial;
				if (holdPoll) await poll.promise;
				return { json };
			}
			if (method === 'POST' && path === '/api/me/approvals/101/decide') {
				writes.push(body);
				await command.promise;
				done = true;
				return { json: { status: 'applied' } };
			}
			return null;
		});
		const first = page.getByRole('option', { name: /First workshop/ });
		const second = page.getByRole('option', { name: /Second workshop/ });
		await expect(page.getByRole('option')).toHaveCount(2);
		await expect(page.getByText('Self control')).toHaveCount(0);
		const comment = page.getByRole('textbox', { name: 'Comment' });
		await second.click();
		await comment.fill('Keep the second draft');
		await first.click();
		await comment.fill('First decision');
		holdPoll = true;
		const old = page.waitForRequest((request) => new URL(request.url()).pathname === '/api/me/approvals');
		await page.clock.fastForward(60_000);
		await old;
		const ack = page.waitForResponse((response) => response.url().endsWith('/api/me/approvals/101/decide'));
		const approve = page.getByRole('button', { name: 'Approve: First workshop request' });
		await approve.click();
		await expect(approve).toBeDisabled();
		await expect(approve).toContainText('Approving…');
		await second.click();
		await expect(comment).toHaveValue('Keep the second draft');
		await expect(page.getByRole('button', { name: 'Approve: Second workshop request' })).toBeEnabled();
		command.resolve();
		expect((await ack).status()).toBe(200);
		await expect(page.getByRole('status', { name: 'Request approved: First workshop request' })).toBeVisible();
		const late = page.waitForResponse((response) => response.url().endsWith('/api/me/approvals'));
		poll.resolve();
		await late;
		await expect(first).toHaveCount(0);
		await expect(page.getByRole('option')).toHaveCount(1);
		await expect(comment).toHaveValue('Keep the second draft');
		expect(writes).toEqual([{ decision: 'approve', comment: 'First decision' }]);
	});

	test('a guest cannot see member or search controls', async ({ page, baseURL }) => {
		await teamPage(page, baseURL, 'chat', async (method, path) =>
			method === 'GET' && path === '/api/chat/conversations'
				? { json: { conversations: [], attachmentsEnabled: false } } : null,
		{ guest: true });
		await expect(page.getByText('Waiting for access')).toBeVisible();
		await expect(page.getByRole('button', { name: /Create a channel|Start a direct message|Browse channels/ })).toHaveCount(0);
	});

	test('Chat without Contacts does not probe the directory or accept guessed recipients', async ({ page, baseURL }) => {
		await teamPage(page, baseURL, 'chat', async (method, path) =>
			method === 'GET' && path === '/api/chat/conversations'
				? { json: { conversations: [], attachmentsEnabled: false } } : null);
		await page.getByRole('button', { name: 'Start a direct message' }).click();
		const dialog = page.getByRole('dialog');
		await expect(dialog.getByText('No verified local members are available.')).toBeVisible();
		await expect(dialog.getByRole('searchbox')).toHaveCount(0);
		await expect(dialog.getByRole('button', { name: 'Start conversation' })).toBeDisabled();
	});

	const profiles = [
		{ width: 1440, height: 900, locale: 'en', touch: false, contrast: false },
		{ width: 1024, height: 768, locale: 'en', touch: false, contrast: true },
		{ width: 768, height: 1024, locale: 'de', touch: true, contrast: false },
		{ width: 640, height: 360, locale: 'en', touch: true, contrast: false },
		{ width: 390, height: 844, locale: 'zh', touch: true, contrast: false },
		{ width: 320, height: 720, locale: 'en', touch: true, contrast: false },
	] as const;
	const copy = {
		en: { status: 'Filter by status', scope: 'Scope', assigned: 'Assigned to me', back: 'Back to list',
			dm: 'Start a direct message', find: 'Search by name or email', search: 'Search' },
		de: { status: 'Nach Status filtern', scope: 'Bereich', assigned: 'Mir zugewiesen', back: 'Zurück zur Liste',
			dm: 'Direktnachricht starten', find: 'Nach Name oder E-Mail suchen', search: 'Suchen' },
		zh: { status: '按状态筛选', scope: '范围', assigned: '分配给我', back: '返回列表',
			dm: '发起私信', find: '按姓名或电子邮件搜索', search: '搜索' },
	};

	for (const { width, height, locale, touch, contrast } of profiles) {
		const labels = copy[locale];
		test.describe(width + 'x' + height + ' ' + locale, () => {
			test.use({ viewport: { width, height }, hasTouch: touch });

			test.beforeEach(async ({ page }) => {
				await page.emulateMedia({ forcedColors: contrast ? 'active' : 'none' });
			});

			async function audit(page: Page, surface: string, control: Locator, label: string) {
				await expect(control).toBeVisible();
				await control.scrollIntoViewIfNeeded();
				// Use the same keyboard modality as the rest of this project's forced-colors tests.
				if (contrast) await expectVisibleFocusOutline(page, control);
				else await control.focus();
				await expect(control).toBeFocused();
				const geometry = await control.evaluate((node) => {
					const rect = node.getBoundingClientRect();
					const center = document.elementFromPoint(rect.x + rect.width / 2, rect.y + rect.height / 2);
					const style = getComputedStyle(node);
					return {
						width: rect.width, height: rect.height, hit: node === center || node.contains(center),
						overflow: document.documentElement.scrollWidth - innerWidth, focus: style.outlineStyle,
						forcedColors: window.matchMedia('(forced-colors: active)').matches,
					};
				});
				expect(geometry.forcedColors).toBe(contrast);
				expect(geometry.hit).toBe(true);
				expect(geometry.overflow).toBeLessThanOrEqual(1);
				if (touch) {
					expect(geometry.height).toBeGreaterThanOrEqual(44);
					expect(geometry.width).toBeGreaterThanOrEqual(44);
				}
				if (contrast) expect(geometry.focus).not.toBe('none');
				const results = await new AxeBuilder({ page }).include(surface).withTags(WCAG_TAGS).analyze();
				const issues = results.violations.map(({ id, impact, nodes }) => ({
					id, impact, nodes: nodes.map((node) => node.target),
				}));
				await test.info().attach(label + '-measurements', {
					body: JSON.stringify({ width, height, locale, contrast, touch, geometry, issues }),
					contentType: 'application/json',
				});
				await page.screenshot({ path: test.info().outputPath(label + '.png'), animations: 'disabled' });
				expect(issues.filter((issue) => issue.impact && FAILING_IMPACTS.has(issue.impact))).toEqual([]);
			}

			test('scope and status remain accessible across personal, shared and assigned tasks at ' + width + 'x' + height + ' ' + locale, async ({ page, baseURL }) => {
				const backend = teamTasks();
				await teamPage(page, baseURL, 'tasks', backend.handle, { locale });
				const status = page.getByRole('combobox', { name: labels.status });
				await expect(status).toHaveCount(1);
				await expect(page.getByText('Plan workshop')).toBeVisible();
				await audit(page, '[data-pim-shell]', status, 'tasks');
				await status.selectOption('completed');
				await expect(page.getByText('Plan workshop')).toHaveCount(0);
				await expect(page.getByText('Book studio')).toBeVisible();
				const scope = page.getByRole('combobox', { name: labels.scope });
				if (width <= 768) {
					await expect(scope).toHaveCount(1);
					await scope.selectOption({ label: 'Studio' });
				} else {
					await expect(scope).toHaveCount(0);
					await page.getByRole('button', { name: /Studio/ }).click();
				}
				await expect(page.getByText('Project handover')).toBeVisible();
				await expect(status).toHaveValue('');
				await status.selectOption('completed');
				await expect(page.getByText('Project handover')).toHaveCount(0);
				await status.selectOption('');
				await expect(page.getByText('Project handover')).toBeVisible();
				if (width <= 768) await scope.selectOption({ label: labels.assigned });
				else await page.getByRole('button', { name: new RegExp(labels.assigned) }).click();
				const assigned = page.getByRole('combobox', { name: labels.assigned + ': Check layout' });
				await expect(assigned).toBeVisible();
				await expect(page.locator('.view-toggle')).toHaveCount(0);
				await expect(page.locator('.assigned-row button')).toHaveCount(0);
				const ack = page.waitForResponse((response) => response.url().endsWith('/jmap') &&
					jmapCalls(response.request().postDataJSON()).some(([name]) => name === 'TaskAssigned/setStatus'));
				await assigned.selectOption('in-progress');
				expect((await ack).status()).toBe(200);
				await expect(assigned).toHaveValue('in-progress');
				expect(backend.writes).toEqual([{ taskId: '104', status: 'in-progress' }]);
			});

			test('an approval removed by polling returns to a focused surviving row at ' + width + 'x' + height + ' ' + locale, async ({ page, baseURL }) => {
				await page.clock.install();
				const { initial, after } = teamRequests();
				let removed = false;
				await teamPage(page, baseURL, 'approvals', async (method, path) =>
					method === 'GET' && path === '/api/me/approvals' ? { json: removed ? after : initial } : null,
				{ locale });
				const first = page.getByRole('option', { name: /First workshop/ });
				const second = page.getByRole('option', { name: /Second workshop/ });
				const queue = page.getByRole('listbox');
				await expect(page.getByRole('option')).toHaveCount(2);
				await audit(page, '.aa-page', first, 'approvals');
				await first.click();
				if (width < 768) {
					const back = page.getByRole('button', { name: labels.back });
					await expect(queue).toBeHidden();
					await back.tap();
					await expect(first).toBeVisible();
					await first.tap();
					await expect(back).toBeVisible();
				}
				removed = true;
				const poll = page.waitForResponse((response) => response.url().endsWith('/api/me/approvals'));
				await page.clock.fastForward(60_000);
				await poll;
				await expect(page.getByRole('status', { name: /First workshop request/ })).toBeVisible();
				await expect(first).toHaveCount(0);
				await expect(queue).toBeVisible();
				await expect(second).toBeFocused();
			});

			test('choose one of two names, reject partial IDs and isolate external addressing at ' + width + 'x' + height + ' ' + locale, async ({ page, baseURL }) => {
				const posts: unknown[] = [];
				await teamPage(page, baseURL, 'chat', async (method, path, body) => {
					if (path === '/api/chat/conversations' && method === 'GET') return { json: { conversations: [], attachmentsEnabled: false } };
					if (path === '/jmap' && method === 'POST') {
						expect(jmapCalls(body)).toEqual([['ContactCard/directorySearch', { accountId: '71', query: 'Alex', limit: 20 }, 'people']]);
						const list = [
							{ id: '43', displayName: 'Alex', email: 'alex.one@example.test' },
							{ id: '44', displayName: 'Alex', email: 'alex.two@example.test' },
						];
						return { json: { methodResponses: [['ContactCard/directorySearch', { accountId: '71', list }, 'people']] } };
					}
					if (path === '/api/chat/dm' && method === 'POST') {
						posts.push(body);
						return { json: { channelId: 9 } };
					}
					return null;
				}, { contacts: true, locale });
				const start = page.getByRole('button', { name: labels.dm });
				if (touch) await start.tap();
				else await start.press('Enter');
				const dialog = page.getByRole('dialog');
				const search = dialog.getByRole('searchbox', { name: labels.find });
				await search.fill('Alex');
				await dialog.getByRole('button', { name: labels.search, exact: true }).click();
				const one = dialog.getByRole('button', { name: /alex\.one@example\.test/ });
				await expect(dialog.getByRole('button', { name: /alex\.two@example\.test/ })).toBeVisible();
				await audit(page, '[role="dialog"]', one, 'chat');
				await one.click();
				if (locale === 'en') {
					const ids = dialog.getByLabel('User ID(s)');
					const submit = dialog.getByRole('button', { name: 'Start conversation' });
					await ids.fill('44,unknown');
					await expect(dialog.getByRole('alert')).toBeVisible();
					await expect(submit).toBeDisabled();
					await dialog.getByRole('button', { name: 'External address' }).click();
					await expect(dialog.getByLabel('Address')).toHaveValue('');
					await expect(dialog.getByRole('button', { name: /Remove Alex/ })).toHaveCount(0);
					await dialog.getByLabel('Address').fill('outside@example.test');
					await dialog.getByRole('button', { name: 'In this organization' }).click();
					await expect(search).toHaveValue('');
					await expect(submit).toBeDisabled();
					await search.fill('Alex');
					await search.press('Enter');
					await one.click();
					const ack = page.waitForResponse((response) => response.url().endsWith('/api/chat/dm'));
					await submit.click();
					expect((await ack).status()).toBe(200);
					expect(posts).toEqual([{ userIds: [43] }]);
				} else {
					await expect(dialog.getByRole('heading')).toBeVisible();
					expect(posts).toEqual([]);
				}
			});
		});
	}

	for (const width of [320, 1440]) {
		test('browse, retry and independently join two channels at ' + width, async ({ page, baseURL, allowExpectedErrors }) => {
			await page.setViewportSize({ width, height: width === 320 ? 720 : 900 });
			let reads = 0;
			const posts: number[] = [];
			const first = Promise.withResolvers<void>();
			const second = Promise.withResolvers<void>();
			const request = '/api/chat/channels/';
			await teamPage(page, baseURL, 'chat', async (method, path, body) => {
				if (method === 'GET' && path === '/api/chat/conversations') return { json: { conversations: [], attachmentsEnabled: false } };
				if (method === 'GET' && path === request + 'browse') {
					reads++;
					if (reads === 1) return { status: 503, json: {} };
					if (reads === 2) return { json: [] };
					return { json: [
						{ channelId: 5, name: 'Planning', topic: null, memberCount: 3, joined: false },
						{ channelId: 6, name: 'Studio', topic: null, memberCount: 2, joined: false },
					] };
				}
				if (method === 'POST' && (path === request + '5/join' || path === request + '6/join')) {
					expect(body).toBeUndefined();
					const id = path === request + '5/join' ? 5 : 6;
					posts.push(id);
					await (id === 5 ? first : second).promise;
					return { status: 204 };
				}
				return null;
			});
			const open = page.getByRole('button', { name: 'Browse channels' });
			allowExpectedErrors({
				reason: 'The first public channel list is deliberately unavailable to exercise the inline retry.',
				http: { method: 'GET', status: 503, url: /\/api\/chat\/channels\/browse$/ },
			});
			await open.click();
			const dialog = page.getByRole('dialog');
			await expect(dialog.getByRole('alert')).toContainText('Could not load public channels');
			await dialog.getByRole('button', { name: /retry/i }).click();
			await expect(dialog.getByText('No public channels yet')).toBeVisible();
			await page.keyboard.press('Escape');
			await open.click();
			const five = dialog.getByRole('button', { name: 'Join Planning' });
			const six = dialog.getByRole('button', { name: 'Join Studio' });
			const ack5 = page.waitForResponse((response) => response.url().endsWith('/5/join'));
			await five.dblclick();
			await expect(dialog.getByRole('button', { name: 'Joining… Planning' })).toBeDisabled();
			await expect(six).toBeEnabled();
			const ack6 = page.waitForResponse((response) => response.url().endsWith('/6/join'));
			await six.press('Enter');
			await expect(dialog.getByRole('button', { name: 'Joining… Studio' })).toBeDisabled();
			second.resolve();
			expect((await ack6).status()).toBe(204);
			await expect(dialog.getByRole('listitem').filter({ hasText: 'Studio' })).toContainText('Joined');
			await expect(dialog.getByRole('button', { name: 'Joining… Planning' })).toBeDisabled();
			first.resolve();
			expect((await ack5).status()).toBe(204);
			await expect(dialog.getByText('Joined', { exact: true })).toHaveCount(2);
			expect(posts).toEqual([5, 6]);
			expect(reads).toBe(3);
		});
	}
});
