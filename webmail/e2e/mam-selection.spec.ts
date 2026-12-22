import { expect, test, type Page } from './fixtures/test';
const DEVICES = [
	{
		id: 101,
		user_id: 9101,
		platform: 'ios',
		device_name: 'Field Phone One',
		os_version: '18.4',
		app_version: '2.0.0',
		compliance_status: 'compliant',
		last_checkin_at: null,
		wipe_requested: false,
		created_at: '2026-08-02T01:00:00Z',
	},
	{
		id: 102,
		user_id: 9102,
		platform: 'ios',
		device_name: '',
		os_version: '18.4',
		app_version: '2.0.0',
		compliance_status: 'non_compliant',
		last_checkin_at: null,
		wipe_requested: true,
		created_at: '2026-08-02T02:00:00Z',
	},
	{
		id: 201,
		user_id: 9201,
		platform: 'android',
		device_name: 'Warehouse Scanner One',
		os_version: '15',
		app_version: '2.0.0',
		compliance_status: 'non_compliant',
		last_checkin_at: null,
		wipe_requested: false,
		created_at: '2026-08-02T03:00:00Z',
	},
	{
		id: 202,
		user_id: 9202,
		platform: 'android',
		device_name: 'Dispatch Phone One',
		os_version: '15',
		app_version: '2.0.0',
		compliance_status: 'compliant',
		last_checkin_at: null,
		wipe_requested: false,
		created_at: '2026-08-02T04:00:00Z',
	},
];
const AUTH = {
	user_id: 7,
	account_type: 'member',
	email: 'registry-915@example.test',
	display_name: 'Registry 915 Synthetic Admin',
	is_admin: true,
	has_mailbox: true,
	totp_enabled: true,
	delegates: [],
	impersonating: false,
};
const READ_WRITE = ['mam.read', 'mam.write', 'reports.read'];
const READ_ONLY = ['mam.read', 'reports.read'];
function session(permissions: string[]) {
	return {
		apiUrl: '/jmap',
		downloadUrl: '/blobs/{blobId}',
		uploadUrl: '/upload',
		eventSourceUrl: '/events',
		state: 'state-915',
		username: 'registry-915@example.test',
		accounts: {
			'71': { name: AUTH.email, isPersonal: true, accountCapabilities: { 'urn:ietf:params:jmap:mail': {} } },
		},
		primaryAccounts: { 'urn:ietf:params:jmap:mail': '71' },
		effectiveCapabilities: { apps: { mail: true, drive: false }, features: {} },
		capabilities: { 'urn:setjoin:params:jmap:mail': { admin: { consoles: ['mail'], permissions } } },
	};
}

function isStatic(pathname: string): boolean {
	return (
		pathname === '/' ||
		pathname === '/admin/mam/devices' ||
		pathname.startsWith('/_app/') ||
		pathname.startsWith('/assets/') ||
		pathname.startsWith('/static/') ||
		/[.](?:css|js|mjs|svg|png|ico|webmanifest|woff2?|ttf|map)$/.test(pathname)
	);
}

async function mockAdmin(page: Page, permissions: string[]) {
	const configured = test.info().project.use.baseURL;
	if (!configured) throw new Error('baseURL is required');
	const local = new URL(configured);
	if (!['localhost', '127.0.0.1', '[::1]'].includes(local.hostname))
		throw new Error('Local fixture host required');
	const origin = local.origin;
	let registryGets = 0;
	const mutations: string[] = [];
	await page.addInitScript(() => {
		localStorage.setItem('sj-welcome-tour:registry-915@example.test', '1');
		localStorage.setItem('locale', 'en');
	});
	await page.routeWebSocket(/.*/, () => {});
	await page.route('**/*', async (route) => {
		const request = route.request();
		const url = new URL(request.url());
		if (url.origin !== origin) throw new Error('Unexpected external request');
		if (request.method() === 'POST' && url.pathname === '/jmap') {
			const body = request.postDataJSON() as { methodCalls: [string, { accountId?: string }, string][] };
			if (
				!Array.isArray(body.methodCalls) ||
				body.methodCalls.some(
					([name]) => !/\/(?:get|query|changes|queryChanges|list|delegateList|tasks)$/.test(name),
				)
			) {
				throw new Error('Unexpected JMAP call');
			}
			const methodResponses = body.methodCalls.map(([name, args, callId]) => [
				name,
				{
					accountId: args.accountId ?? '71',
					list: [],
					ids: [],
					notFound: [],
					total: 0,
					state: '1',
					queryState: '1',
					hasMoreChanges: false,
					position: 0,
				},
				callId,
			]);
			return route.fulfill({ json: { sessionState: '1', methodResponses } });
		}
		if (request.method() !== 'GET') {
			mutations.push(`${request.method()} ${url.pathname}`);
			return route.abort();
		}
		if (url.pathname === '/auth/me') return route.fulfill({ json: AUTH });
		if (url.pathname === '/jmap/session' || url.pathname === '/.well-known/jmap')
			return route.fulfill({ json: session(permissions) });
		if (url.pathname === '/api/admin/mam/devices') {
			registryGets += 1;
			return route.fulfill({ json: { devices: DEVICES, total: DEVICES.length } });
		}
		if (
			url.pathname === '/api/admin/me/roles' ||
			url.pathname === '/api/terms/pending' ||
			url.pathname === '/api/user/vip-senders'
		)
			return route.fulfill({ json: [] });
		if (url.pathname === '/api/admin/queue/summary')
			return route.fulfill({
				json: { pending: 0, deferred: 0, bouncedToday: 0, stuck: 0, oldestMinutes: '0' },
			});
		if (url.pathname.startsWith('/api/admin/')) throw new Error('Unlisted admin resource');
		if (url.pathname === '/api/user/offline/caps') return route.fulfill({ json: { allowed: false } });
		if (/^\/(?:api|auth|jmap|events|setup)\b/.test(url.pathname)) return route.fulfill({ json: {} });
		if (
			isStatic(url.pathname) ||
			['script', 'image', 'font', 'stylesheet', 'manifest'].includes(request.resourceType())
		)
			return route.continue();
		throw new Error('Unexpected resource in the registry fixture');
	});
	return { registryGets: () => registryGets, mutations };
}

const row = (page: Page, id: number) =>
	page.getByRole('row').filter({ has: page.getByRole('cell', { name: String(id), exact: true }) });

test.describe('@admin MAM device selection', () => {
	test.describe.configure({ retries: 0 });
	test.use({ locale: 'en-US', serviceWorkers: 'block', storageState: { cookies: [], origins: [] } });
	test.describe('390 touch', () => {
		test.use({ viewport: { width: 390, height: 844 }, hasTouch: true });

		test('renders fixture identities and scopes equal-size checkbox membership', async ({ page }) => {
			const guarded = await mockAdmin(page, READ_WRITE);
			await page.goto('/admin/mam/devices');
			await expect(page.locator('tbody tr')).toHaveCount(DEVICES.length);
			expect(guarded.registryGets()).toBe(1);
			for (const device of DEVICES) {
				const link = row(page, device.id).getByRole('link');
				await expect(link).toHaveText(
					device.device_name ? `${device.device_name} (${device.id})` : new RegExp(`\\S.*\\(${device.id}\\)`),
				);
				await expect(link).toHaveAccessibleName(new RegExp(String(device.id)));
				await expect(link).toHaveAccessibleName(/details?|open|view/i);
				await expect(link).toHaveAttribute('href', `/admin/mam/devices/${device.id}`);
			}
			const platform = page.getByRole('combobox', { name: /platform/i });
			await platform.selectOption('ios');
			await expect(page.locator('tbody tr')).toHaveCount(2);
			await row(page, 101).getByRole('checkbox').locator('..').tap();
			await row(page, 102).getByRole('checkbox').locator('..').tap();
			await expect(page.getByText(/2\s+selected/i)).toBeVisible();
			const selectAll = page.getByRole('checkbox', { name: /select all/i });
			await expect(selectAll).toBeChecked();
			await platform.selectOption('android');
			await expect(page.locator('tbody tr')).toHaveCount(2);
			await expect(row(page, 201)).toBeVisible();
			await expect(row(page, 101)).toHaveCount(0);
			await expect(selectAll).not.toBeChecked();
			await expect(page.getByText(/2\s+selected/i)).toHaveCount(0);
			await expect(row(page, 201).getByRole('checkbox')).not.toBeChecked();
			await expect(row(page, 202).getByRole('checkbox')).not.toBeChecked();
			const lock = row(page, 201).getByRole('button', { name: /^lock/i });
			await lock.tap();
			const dialog = page.getByRole('dialog');
			await expect(dialog).toBeVisible();
			await dialog.getByRole('button', { name: /cancel/i }).tap();
			await expect(dialog).toHaveCount(0);
			await expect(lock).toBeFocused();
			expect(guarded.mutations).toEqual([]);
		});
	});

	test.describe('320 keyboard', () => {
		test.use({ viewport: { width: 320, height: 720 } });
		test('selects by keyboard and restores focus after Escape without mutation', async ({ page }) => {
			const guarded = await mockAdmin(page, READ_WRITE);
			await page.goto('/admin/mam/devices');
			await expect(page.locator('tbody tr')).toHaveCount(DEVICES.length);
			const box = row(page, 202).getByRole('checkbox');
			await box.focus();
			await page.keyboard.press('Space');
			await expect(box).toBeChecked();
			await expect(page.getByText(/1\s+selected/i)).toBeVisible();
			const lock = row(page, 202).getByRole('button', { name: /^lock/i });
			await page.keyboard.press('Tab');
			await page.keyboard.press('Tab');
			await expect(lock).toBeFocused();
			await page.keyboard.press('Enter');
			const dialog = page.getByRole('dialog');
			await expect(dialog).toBeVisible();
			await page.keyboard.press('Escape');
			await expect(dialog).toHaveCount(0);
			await expect(lock).toBeFocused();
			expect(guarded.mutations).toEqual([]);
		});

		test('read-only fixture console disables selection and lock actions', async ({ page }) => {
			const guarded = await mockAdmin(page, READ_ONLY);
			await page.goto('/admin/mam/devices');
			await expect(page.locator('tbody tr')).toHaveCount(DEVICES.length);
			expect(guarded.registryGets()).toBe(1);
			await expect(page.getByRole('checkbox', { name: /select all/i })).toBeDisabled();
			for (const device of DEVICES) {
				await expect(row(page, device.id).getByRole('checkbox')).toBeDisabled();
				await expect(row(page, device.id).getByRole('button', { name: /^lock/i })).toBeDisabled();
				await expect(row(page, device.id).getByRole('button', { name: /^unlock/i })).toBeDisabled();
			}
			expect(guarded.mutations).toEqual([]);
		});
	});
});
