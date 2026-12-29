import { expect, test, type Locator, type Page } from './fixtures/test';

const none = { projection: 'latest', status: 'none' } as const;

const completedIcs = {
	projection: 'latest',
	status: 'completed',
	id: '42',
	sources: ['ics'],
	progress: { ics: { imported: 8, skipped: 2 } },
} as const;

const pausedJob = {
	projection: 'latest',
	status: 'paused',
	id: '77',
	sources: ['imap'],
	progress: { connector: { imported: 4, items_done: 4, items_failed: 0 } },
} as const;

type MigrationReply = { body: unknown; status?: number };
type MigrationCall = { method: string; search: string };

async function expectKeyboardFocus(locator: Locator) {
	await expect(locator).toBeFocused();
	expect(await locator.evaluate((element) => element.matches(':focus-visible'))).toBe(true);
}

async function installSyntheticSession(page: Page, latest: () => MigrationReply, locale = 'en', onCancel?: () => void) {
	const baseURL = test.info().project.use.baseURL;
	if (!baseURL) throw new Error('Missing project baseURL');
	const origin = new URL(baseURL).origin;
	await page.addInitScript((language) => {
		localStorage.setItem('locale', language);
		localStorage.setItem('sj-theme', 'system');
		localStorage.setItem('sj-welcome-tour:member@example.test', '1');
	}, locale);
	const external: string[] = [];
	const migration: MigrationCall[] = [];
	const member = {
		user_id: 71, email: 'member@example.test', display_name: 'Member',
		totp_enabled: true, impersonating: false, account_type: 'member', has_mailbox: true, is_admin: false, delegates: [],
	};
	const session = {
		isGuest: false, username: member.email, state: 'stable', apiUrl: '/jmap',
		accounts: { '71': { name: member.email, isPersonal: true, accountCapabilities: {} } },
		primaryAccounts: { 'urn:ietf:params:jmap:mail': '71' },
		capabilities: {}, effectiveCapabilities: { apps: { mail: true, settings: true }, features: {} },
	};
	await page.routeWebSocket(/\/jmap\/ws/, () => {});
	await page.route('**/*', async (route) => {
		const request = route.request();
		const url = new URL(request.url());
		if (url.origin !== origin) {
			external.push(url.origin);
			return route.abort();
		}
		const path = url.pathname;
		if ((path === '/auth/me' || path === '/api/auth/me') && request.method() === 'GET') return route.fulfill({ json: member });
		if ((path === '/.well-known/jmap' || path === '/jmap/session') && request.method() === 'GET') {
			return route.fulfill({ json: session });
		}
		if (path === '/jmap' && request.method() === 'POST') {
			const payload = request.postDataJSON() as { methodCalls?: [string, Record<string, unknown>, string][] };
			const methodResponses = (payload.methodCalls ?? []).map(([method, , call]) => [
				method,
				{ accountId: '71', list: [], ids: [], created: [], updated: [], destroyed: [], newState: '1' },
				call,
			]);
			return route.fulfill({ json: { methodResponses } });
		}
		if (path === '/auth/me/migration') {
			migration.push({ method: request.method(), search: url.search });
			if (request.method() !== 'GET') return route.fulfill({ json: {}, status: 405 });
			const reply = latest();
			return route.fulfill({ json: reply.body, status: reply.status ?? 200 });
		}
		if (path === '/api/user/offline/caps') return route.fulfill({ json: { allowed: false } });
		if (onCancel && path === '/auth/me/migration/cancel' && request.method() === 'POST' && !url.search) {
			onCancel();
			return route.fulfill({ status: 204 });
		}
		if (path.startsWith('/auth/me/migration/') || path.startsWith('/api/admin/migration/')) {
			external.push(path);
			return route.fulfill({ json: {}, status: 405 });
		}
		if (/^\/(auth|api|jmap)\b/.test(path)) return route.fulfill({ json: {} });
		return route.continue();
	});
	return { external, migration };
}

test.describe('Migration latest receipt @user', () => {
	test.use({ viewport: { width: 390, height: 844 }, serviceWorkers: 'block', storageState: { cookies: [], origins: [] } });

	test('renders ICS-only category totals', async ({ page }) => {
		const calls = await installSyntheticSession(page, () => ({ body: completedIcs }));
		await page.goto('/settings/migration');
		await expect(page.getByRole('heading', { name: 'Run ended. Review required.', exact: true })).toBeVisible();
		const heading = page.getByRole('heading', { name: 'Calendar', exact: true });
		await expect(heading).toBeVisible();
		const category = page.getByRole('listitem').filter({ has: heading });
		await expect(category).toContainText(/imported\s+8\b/i);
		await expect(category).toContainText(/skipped\s+2\b/i);
		await expect(page.getByRole('heading', { name: 'Mail', exact: true })).toHaveCount(0);
		await expect(page.getByText(/mail imported/i)).toHaveCount(0);
		await expect(page.getByText(/ics\.imported/i)).toHaveCount(0);
		await expect(page.getByLabel('IMAP server')).toHaveCount(0);
		expect(calls.migration).toEqual([{ method: 'GET', search: '?projection=latest' }]);
		expect(calls.external).toEqual([]);
	});

	test('retries a lost read explicitly without fabricating state', async ({ page, allowExpectedErrors }) => {
		allowExpectedErrors({
			reason: 'The first synthetic migration receipt times out before any state is available',
			http: { method: 'GET', status: 408, url: /\/auth\/me\/migration\?projection=latest$/ }
		});
		let reads = 0;
		const calls = await installSyntheticSession(page, () => {
			reads += 1;
			return reads === 1
				? { status: 408, body: { error: 'raw upstream detail' } }
				: { body: none };
		});
		await page.goto('/settings/migration');
		const alert = page.getByRole('alert');
		await expect(alert).toBeVisible();
		await expect(alert).not.toContainText('raw upstream detail');
		await expect(page.getByLabel('IMAP server')).toHaveCount(0);
		await expect(page.getByRole('button', { name: /retry/i })).toBeVisible();
		expect(calls.migration).toEqual([{ method: 'GET', search: '?projection=latest' }]);
		await page.getByRole('button', { name: /retry/i }).click();
		await expect(page.getByLabel('IMAP server')).toBeVisible();
		expect(calls.migration).toEqual([
			{ method: 'GET', search: '?projection=latest' },
			{ method: 'GET', search: '?projection=latest' },
		]);
		expect(calls.external).toEqual([]);
	});

	test('shows paused controls and dismisses cancellation by keyboard without POST', async ({ page }) => {
		const calls = await installSyntheticSession(page, () => ({ body: pausedJob }));
		await page.goto('/settings/migration');
		await expect(page.getByRole('heading', { name: /paused/i })).toBeVisible();
		await page.reload();
		await expect(page.getByRole('heading', { name: /paused/i })).toBeVisible();
		const resume = page.getByRole('button', { name: /^resume/i });
		const cancel = page.getByRole('button', { name: /^cancel/i });
		await expect(resume).toBeVisible();
		await expect(resume).toBeEnabled();
		await expect(cancel).toBeVisible();
		await expect(cancel).toBeEnabled();
		await expect(page.getByRole('button', { name: /^pause/i })).toHaveCount(0);
		await cancel.focus();
		await page.keyboard.press('Tab');
		await page.keyboard.press('Shift+Tab');
		await expectKeyboardFocus(cancel);
		await page.keyboard.press('Enter');
		const dialog = page.getByRole('dialog');
		await expect(dialog).toBeVisible();
		await expect(dialog).toContainText(pausedJob.id);
		const keep = dialog.locator('[data-keep-job]');
		await expectKeyboardFocus(keep);
		await page.keyboard.press('Escape');
		await expect(dialog).toBeHidden();
		await expectKeyboardFocus(cancel);
		expect(calls.migration.length).toBeGreaterThanOrEqual(2);
		for (const call of calls.migration) {
			expect(call).toEqual({ method: 'GET', search: '?projection=latest' });
		}
		expect(calls.external).toEqual([]);
		expect(await page.evaluate(() => document.documentElement.scrollWidth <= document.documentElement.clientWidth)).toBe(true);
	});

	for (const [language, status, category] of [['zh', '任务已结束，请核查结果。', '日历'], ['de', 'Lauf beendet. Prüfung erforderlich.', 'Kalender']]) {
		test(`shows localized receipt and no actions from the previous run in ${language}`, async ({ page }) => {
			await page.setViewportSize({ width: 320, height: 568 });
			await page.emulateMedia({ forcedColors: 'active', reducedMotion: 'reduce' });
			const calls = await installSyntheticSession(page, () => ({ body: completedIcs }), language);
			await page.goto('/settings/migration');
			await expect(page.getByRole('heading', { name: status, exact: true })).toBeVisible();
			await expect(page.getByRole('heading', { name: category, exact: true })).toBeVisible();
			await expect(page.locator('.migration-receipt button')).toHaveCount(2);
			expect(await page.locator('.migration-receipt').evaluate((node) => node.scrollWidth <= node.clientWidth)).toBe(true);
			expect(calls.migration).toEqual([{ method: 'GET', search: '?projection=latest' }]);
			expect(calls.external).toEqual([]);
		});
	}
});

test.describe('Migration latest receipt at the smallest viewport @user', () => {
	test.use({ viewport: { width: 320, height: 568 }, serviceWorkers: 'block', storageState: { cookies: [], origins: [] } });

	test('shows a full 64-bit job ID and all categories without horizontal overflow', async ({ page }) => {
		const job = {
			...completedIcs,
			id: '9223372036854775807',
			sources: ['imap', 'ics', 'vcf'],
			progress: {
				...completedIcs.progress,
				connector: { imported: 128, items_done: 130, items_failed: 2 },
				vcf: { imported: 9, skipped: 1 },
			},
		};
		const calls = await installSyntheticSession(page, () => ({ body: job }));
		await page.goto('/settings/migration');
		const receipt = page.locator('.migration-receipt');
		await expect(receipt.getByText('Job ID 9223372036854775807', { exact: true })).toBeVisible();
		for (const name of ['Mail', 'Calendar', 'Contacts']) {
			await expect(receipt.getByRole('heading', { name, exact: true })).toBeVisible();
		}
		expect(await receipt.evaluate((node) => node.scrollWidth <= node.clientWidth)).toBe(true);
		expect(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth)).toBe(true);
		expect(calls.migration).toEqual([{ method: 'GET', search: '?projection=latest' }]);
		expect(calls.external).toEqual([]);
	});

	for (const acknowledged of [false, true]) {
		test(acknowledged ? 'focuses the progress heading after cancellation' : 'keeps the last receipt until a deliberate check', async ({ page }) => {
			let cancels = 0;
			const current = {
				...pausedJob,
				status: acknowledged ? 'cancelled' : 'paused',
				progress: { connector: { imported: 5, items_done: 5, items_failed: 0 } },
			};
			const calls = await installSyntheticSession(page, () => ({ body: cancels ? current : pausedJob }), 'en', () => { cancels++; });
			await page.goto('/settings/migration');
			const receipt = page.locator('.migration-receipt');
			await expect(receipt.getByText('Job ID 77', { exact: true })).toBeVisible();
			await receipt.getByRole('button', { name: 'Cancel migration' }).focus();
			await page.keyboard.press('Enter');
			const dialog = page.getByRole('dialog');
			await expectKeyboardFocus(dialog.getByRole('button', { name: 'Keep job' }));
			await page.keyboard.press('Tab');
			await expectKeyboardFocus(dialog.getByRole('button', { name: 'Cancel job' }));
			await page.keyboard.press('Enter');
			await expect(dialog).toBeHidden();
			await expect(page.locator('#migration-progress-heading')).toBeFocused();
			if (acknowledged) {
				await expect(receipt.getByRole('heading', { name: /cancelled/i })).toBeVisible();
				await expect(receipt.getByRole('button', { name: 'Cancel migration' })).toHaveCount(0);
			} else {
				await expect(receipt.getByText(/last known status/i)).toBeVisible();
				await expect(receipt).toContainText(/imported\s+4\b/i);
				await expect(receipt.getByRole('button', { name: 'Cancel migration' })).toBeDisabled();
				await page.getByRole('button', { name: 'Retry' }).click();
				await expect(receipt.getByText(/last known status/i)).toHaveCount(0);
				await expect(receipt.getByRole('button', { name: 'Cancel migration' })).toBeEnabled();
			}
			await expect(receipt).toContainText(/imported\s+5\b/i);
			expect(cancels).toBe(1);
			expect(calls.migration.length).toBeGreaterThanOrEqual(acknowledged ? 3 : 4);
			for (const call of calls.migration) expect(call).toEqual({ method: 'GET', search: '?projection=latest' });
			expect(calls.external).toEqual([]);
		});
	}
});

const sizes = [
	[320, 568, true],
	[390, 844, true],
	[768, 1024, true],
	[1024, 768, false],
	[1440, 900, false],
	[640, 360, true],
] as const;

for (const [width, height, touch] of sizes) {
	test.describe(`Migration latest receipt @user ${width}x${height}`, () => {
		test.use({ viewport: { width, height }, hasTouch: touch, locale: 'en-US', serviceWorkers: 'block', storageState: { cookies: [], origins: [] } });

		test(`migration setup at ${width}x${height} is keyboard-accessible and issues only safe GETs`, async ({ page }) => {
			if (width === 1440) await page.emulateMedia({ colorScheme: 'dark', reducedMotion: 'reduce' });
			const calls = await installSyntheticSession(page, () => ({ body: none }));
			await page.goto('/settings/migration');
			const imap = page.getByRole('button', { name: 'IMAP', exact: true });
			const ews = page.getByRole('button', { name: 'Exchange EWS', exact: true });
			await expect(imap).toBeVisible();
			if (width === 1440) await expect(page.locator('html')).toHaveAttribute('data-theme', 'dark');
			await expect(ews).toBeVisible();

			await imap.focus();
			await page.keyboard.press('Tab');
			await expectKeyboardFocus(ews);
			await page.keyboard.press('Enter');
			await expect(ews).toHaveAttribute('aria-pressed', 'true');
			await expect(imap).toHaveAttribute('aria-pressed', 'false');
			await expect(page.locator('#ews-user')).toHaveValue('');
			await expect(page.locator('#ews-pass')).toHaveValue('');
			await expect(page.getByRole('button', { name: 'Next: Upload data', exact: true })).toBeDisabled();

			await page.keyboard.press('Shift+Tab');
			await expectKeyboardFocus(imap);
			await page.keyboard.press('Space');
			await expect(imap).toHaveAttribute('aria-pressed', 'true');
			await expect(ews).toHaveAttribute('aria-pressed', 'false');

			await page.locator('#imap-port').selectOption('other');
			const customPort = page.locator('#custom-port');
			await page.locator('#imap-port').focus();
			await page.keyboard.press('Tab');
			await expectKeyboardFocus(customPort);
			await page.keyboard.type('70000');
			await expect(customPort).toHaveAttribute('aria-invalid', 'true');
			await expect(customPort).toHaveAttribute('aria-describedby', 'custom-port-error');
			const portError = page.locator('#custom-port-error');
			await expect(portError).toHaveAttribute('role', 'alert');
			await expect(portError).toBeVisible();

			await expect(page.locator('#imap-user')).toHaveValue('');
			await expect(page.locator('#imap-pass')).toHaveValue('');
			await expect(page.getByRole('button', { name: 'Next: Upload data', exact: true })).toBeDisabled();

			const overflow = await page.evaluate(() =>
				document.documentElement.scrollWidth > document.documentElement.clientWidth ||
				document.body.scrollWidth > document.documentElement.clientWidth,
			);
			expect(overflow).toBe(false);

			if (touch) {
				const undersized = await page.evaluate(() =>
					[...document.querySelectorAll<HTMLElement>('.migration-page button, .migration-page input, .migration-page select')]
						.filter((el) => {
							const rect = el.getBoundingClientRect();
							const style = getComputedStyle(el);
							return rect.width > 0 && rect.height > 0 && style.display !== 'none'
								&& style.visibility !== 'hidden' && (rect.width < 44 || rect.height < 44);
						})
						.map((el) => el.id || el.textContent?.trim() || el.tagName),
				);
				expect(undersized).toEqual([]);
			}

			expect(calls.external).toEqual([]);
			expect(calls.migration).toEqual([{ method: 'GET', search: '?projection=latest' }]);
		});
	});
}
