import { expect, test, type Locator, type Page } from './fixtures/test';
import AxeBuilder from '@axe-core/playwright';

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
				capabilities: {
					'urn:setjoin:params:jmap:mail': {
						apps: { mail: true, drive: true },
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
	await page.route(/\/api\/admin\/audit-policy(?:\?|$)/, (route) =>
		route.fulfill({ status: 200, contentType: 'application/json', body: JSON.stringify({ reasonRequiredAreas: [] }) }),
	);
	await page.route(/\/api\/admin\/roles\/permissions\/catalog(?:\?|$)/, (route) =>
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

async function expectVisibleForcedColorsFocus(page: Page, target: Locator) {
	await page.keyboard.press('Shift');
	await target.focus();
	await expect(target).toBeFocused();
	const outline = await target.evaluate((el) => {
		const cs = getComputedStyle(el);
		return {
			outlineStyle: cs.outlineStyle,
			outlineWidth: cs.outlineWidth,
			focusVisible: el.matches(':focus-visible'),
		};
	});
	expect(outline.focusVisible).toBe(true);
	expect(outline.outlineStyle).not.toBe('none');
	expect(outline.outlineWidth).not.toBe('0px');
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

		await expectVisibleForcedColorsFocus(page, page.locator('.sbitem').first());
		await expectVisibleForcedColorsFocus(page, page.locator('.tab').first());
		await expectVisibleForcedColorsFocus(page, page.locator('.sj-input').first());
		await expectVisibleForcedColorsFocus(page, page.locator('.sj-table__sort').first());

		const inputBorder = await page.locator('.sj-input').first().evaluate((el) => {
			const cs = getComputedStyle(el);
			return { style: cs.borderTopStyle, width: cs.borderTopWidth };
		});
		expect(inputBorder.style).not.toBe('none');
		expect(inputBorder.width).not.toBe('0px');

		await page.goto('/admin/user-risk');
		await expect(page.locator('.sj-select').first()).toBeVisible();
		await expectNoForcedColorsAxeViolations(page, '/admin/user-risk (forced-colors)');
		await expectVisibleForcedColorsFocus(page, page.locator('.sj-select').first());

		await page.goto('/admin/roles');
		await expect(page.locator('.sj-btn--md').first()).toBeVisible();
		await expectNoForcedColorsAxeViolations(page, '/admin/roles (forced-colors)');
		await expectVisibleForcedColorsFocus(page, page.locator('.sj-btn--md').first());
	});
});
