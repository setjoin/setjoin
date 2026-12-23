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
const OFFLINE_PERMS = ['mail.offline_policy', 'mam.read', 'mam.write', 'reports.read'];
type OfflinePolicyFixture = {
	id: number;
	name: string;
	scope_type: 'global' | 'group' | 'user';
	scope_id: number | null;
	enabled: boolean;
	max_offline_days: number;
	require_approval: boolean;
	background_sync_allowed: boolean;
	automatic_network_max: 'never' | 'unmetered' | 'any';
	attachment_prefetch_max: 'never' | 'unmetered' | 'always';
	wipe_on_logout: 'always' | 'admin_default' | 'never';
	priority: number;
	updated_at: string;
};
const OFFLINE_POLICIES: OfflinePolicyFixture[] = [
	{
		id: 21, name: 'Field Global Policy', scope_type: 'global', scope_id: null, enabled: true,
		max_offline_days: 14, require_approval: false, background_sync_allowed: true,
		automatic_network_max: 'unmetered', attachment_prefetch_max: 'never',
		wipe_on_logout: 'admin_default', priority: 10, updated_at: '2026-08-02T01:00:00Z',
	},
	{
		id: 22, name: 'Warehouse Global Policy', scope_type: 'global', scope_id: null, enabled: true,
		max_offline_days: 7, require_approval: true, background_sync_allowed: false,
		automatic_network_max: 'never', attachment_prefetch_max: 'never',
		wipe_on_logout: 'always', priority: 5, updated_at: '2026-08-02T02:00:00Z',
	},
	{
		id: 23, name: 'Pilot User Policy', scope_type: 'user', scope_id: 82, enabled: true,
		max_offline_days: 3, require_approval: false, background_sync_allowed: true,
		automatic_network_max: 'unmetered', attachment_prefetch_max: 'always',
		wipe_on_logout: 'never', priority: 1, updated_at: '2026-08-02T03:00:00Z',
	},
];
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

async function mockAdmin(
	page: Page,
	permissions: string[],
	scenario: 'registry' | 'policy' | 'pending' | 'offline' = 'registry',
	locale: 'en' | 'de' | 'zh' = 'en',
) {
	let policyValue = 'true';
	let pending = true;
	let listGets = 0;
	const configured = test.info().project.use.baseURL;
	if (!configured) throw new Error('baseURL is required');
	const local = new URL(configured);
	if (!['localhost', '127.0.0.1', '[::1]'].includes(local.hostname))
		throw new Error('Local fixture host required');
	const origin = local.origin;
	let registryGets = 0;
	const mutations: string[] = [];
	const offline: {
		policies: OfflinePolicyFixture[];
		read: 'ok' | 'error' | 'denied';
		write: 'ok' | 'error' | 'denied';
		reads: number;
		writes: { method: string; id: number; body: Partial<OfflinePolicyFixture> | null }[];
	} = {
		policies: OFFLINE_POLICIES.map((policy) => ({ ...policy })),
		read: 'ok',
		write: 'ok',
		reads: 0,
		writes: [],
	};
	await page.addInitScript((preferredLocale) => {
		localStorage.setItem('sj-welcome-tour:registry-915@example.test', '1');
		localStorage.setItem('locale', preferredLocale);
	}, locale);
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
		if (scenario === 'policy' && url.pathname === '/api/admin/mam/policies') {
			if (request.method() === 'GET') {
				listGets++;
				return route.fulfill({ json: {
					global: [{ id: 21, policy_key: 'require_pin', policy_value: policyValue, updated_at: '2026-03-25T01:00:00Z' }],
					groups: null
				} });
			}
			if (request.method() === 'PUT') {
				const body = request.postDataJSON();
				if (JSON.stringify(body) !== JSON.stringify({ policies: { require_pin: '' } }))
					throw new Error('Invalid synthetic clear');
				policyValue = '';
				mutations.push('clear');
				return route.fulfill({ json: { status: 'ok' } });
			}
		}
		if (scenario === 'offline' && url.pathname === '/api/admin/offline/policies' && request.method() === 'GET') {
			offline.reads += 1;
			if (offline.read === 'denied') return route.fulfill({ status: 403, json: { error: 'denied' } });
			if (offline.read === 'error') return route.fulfill({ status: 500, json: { error: 'read failed' } });
			return route.fulfill({ json: offline.policies });
		}
		const offlineItem = scenario === 'offline' && url.pathname.startsWith('/api/admin/offline/policies/')
			? url.pathname.slice('/api/admin/offline/policies/'.length)
			: '';
		if (
			offlineItem &&
			/^(0|[1-9][0-9]*)$/.test(offlineItem) &&
			(request.method() === 'PUT' || request.method() === 'DELETE')
		) {
			const id = Number(offlineItem);
			const method = request.method();
			const body = method === 'PUT'
				? (request.postDataJSON() as Partial<OfflinePolicyFixture>)
				: null;
			offline.writes.push({ method, id, body });
			if (offline.write === 'denied') return route.fulfill({ status: 403, json: { error: 'denied' } });
			if (offline.write === 'error') return route.fulfill({ status: 500, json: { error: 'write failed' } });
			if (method === 'PUT') {
				offline.policies = offline.policies.map((policy) =>
					policy.id === id ? { ...policy, ...body, id } : policy,
				);
				return route.fulfill({ status: 200, json: { id } });
			}
			offline.policies = offline.policies.filter((policy) => policy.id !== id);
			return route.fulfill({ status: 200, json: { status: 'deleted' } });
		}
		if (scenario === 'pending') {
			if (url.pathname === '/api/admin/offline/devices/pending' && request.method() === 'GET') {
				listGets++;
				return route.fulfill({ json: pending ? [{
					id: 47, user_id: 82, platform: 'desktop', device_name: 'Guest room terminal',
					offline_approval: 'pending', last_seen_at: '2026-01-03T12:44:00Z'
				}] : [] });
			}
			if (url.pathname === '/api/admin/offline/devices/47/approve' && request.method() === 'POST') {
				mutations.push('approve-47');
				pending = false;
				return route.fulfill({ json: { status: 'ok' } });
			}
		}
		if (request.method() !== 'GET') {
			mutations.push(`${request.method()} ${url.pathname}`);
			return route.abort();
		}
		if (url.pathname === '/auth/me') return route.fulfill({ json: AUTH });
		if (url.pathname === '/jmap/session' || url.pathname === '/.well-known/jmap')
			{
				const resolved = session(permissions);
				if (scenario === 'pending' || scenario === 'offline') resolved.capabilities['urn:setjoin:params:jmap:mail'].admin.consoles = ['system'];
				return route.fulfill({ json: resolved });
			}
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
			((scenario === 'pending' || scenario === 'offline') && url.pathname === '/admin/offline') ||
			(scenario === 'policy' && url.pathname === '/admin/mam/policies') ||
			['script', 'image', 'font', 'stylesheet', 'manifest'].includes(request.resourceType())
		)
			return route.continue();
		throw new Error('Unexpected resource in the registry fixture');
	});
	return { registryGets: () => registryGets, listGets: () => listGets, mutations, offline };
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
		test('clears only the reviewed global value and verifies the retained key', async ({ page }) => {
			const fixture = await mockAdmin(page, READ_WRITE, 'policy');
			await page.goto('/admin/mam/policies');
			const form = page.getByRole('form', { name: 'Global policies' });
			await expect(form.getByRole('textbox', { name: 'Policy key' })).toBeVisible();
			await expect(form.getByRole('textbox', { name: 'Policy value' })).toBeVisible();
			const policy = page.getByRole('row', { name: /require_pin/i });
			await expect(policy.getByRole('cell', { name: 'true' })).toBeVisible();
			const clear = policy.getByRole('button', { name: /clear value require_pin/i });
			await clear.focus();
			await clear.press('Enter');
			const dialog = page.getByRole('dialog');
			await expect(dialog).toContainText('require_pin');
			await expect(dialog).toContainText(/key will remain/i);
			expect(fixture.mutations).toEqual([]);
			await dialog.getByRole('button', { name: 'Clear value' }).click();
			await expect(dialog).toHaveCount(0);
			await expect(policy.getByText('Empty value retained')).toBeVisible();
			await expect(clear).toHaveCount(0);
			await expect(page.getByRole('status').filter({ hasText: /key is retained/i })).toBeFocused();
			expect(fixture.listGets()).toBe(2);
			expect(fixture.mutations).toEqual(['clear']);
			expect(await page.evaluate(() => document.documentElement.scrollWidth - innerWidth)).toBeLessThanOrEqual(0);
		});

		test('limits the offline queue to pending approvals and rechecks the selected device', async ({ page }) => {
			const fixture = await mockAdmin(page, READ_WRITE, 'pending');
			await page.goto('/admin/offline');
			await expect(page.getByRole('tab', { name: /policies/i })).toHaveCount(0);
			await expect(page.getByText('Guest room terminal')).toBeVisible();
			await expect(page.getByText('User #82', { exact: true })).toBeVisible();
			await expect(page.getByRole('combobox')).toHaveCount(0);
			const approve = page.getByRole('button', { name: /approve offline mail for user #82/i });
			await approve.focus();
			await approve.press('Enter');
			await expect(page.getByText('No devices awaiting approval')).toBeVisible();
			await expect(approve).toHaveCount(0);
			await expect(page.getByText(/approved offline mail for user #82/i)).toBeVisible();
			await expect(page.getByText(/offline mail is enabled/i)).toHaveCount(0);
			expect(fixture.mutations).toEqual(['approve-47']);
			expect(fixture.listGets()).toBe(2);
			expect(await page.evaluate(() => document.documentElement.scrollWidth - innerWidth)).toBeLessThanOrEqual(0);
		});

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

const overlap = (
	a: { x: number; y: number; width: number; height: number },
	b: { x: number; y: number; width: number; height: number },
) => a.x < b.x + b.width && b.x < a.x + a.width && a.y < b.y + b.height && b.y < a.y + a.height;

test.describe('@admin offline policy synthetic browser', () => {
	test.describe.configure({ retries: 0 });
	test.use({
		locale: 'en-US',
		serviceWorkers: 'block',
		storageState: { cookies: [], origins: [] },
		hasTouch: true,
	});
	const policyRow = (page: Page, name: string) =>
		page.locator('.sj-ope__row').filter({ has: page.getByText(name, { exact: true }) });
	const layouts = [
		{ width: 320, height: 720, locale: 'en' },
		{ width: 390, height: 844, locale: 'de' },
		{ width: 768, height: 1024, locale: 'zh' },
		{ width: 640, height: 360, locale: 'en' },
	] as const;

	for (const layout of layouts) {
		test(`keeps policy targets visible, disjoint and 44px at ${layout.width}x${layout.height} (${layout.locale})`, async ({ page }) => {
			await page.setViewportSize({ width: layout.width, height: layout.height });
			const fixture = await mockAdmin(page, OFFLINE_PERMS, 'offline', layout.locale);
			await page.goto('/admin/offline');
			await expect(page.getByRole('heading', { level: 1 })).toBeVisible();
			const tabs = page.getByRole('tab');
			await expect(tabs).toHaveCount(2);
			const tabBoxes = await tabs.evaluateAll((nodes) => nodes.map((node) => {
				const rect = node.getBoundingClientRect();
				return { x: rect.x, y: rect.y, width: rect.width, height: rect.height };
			}));
			for (const box of tabBoxes) {
				expect(box.height).toBeGreaterThanOrEqual(44);
				expect(box.x).toBeGreaterThanOrEqual(-0.5);
				expect(box.x + box.width).toBeLessThanOrEqual(layout.width + 0.5);
			}
			await expect(page.locator('.sj-ope__row')).toHaveCount(OFFLINE_POLICIES.length);
			expect(fixture.offline.reads).toBe(1);
			for (const policy of OFFLINE_POLICIES) {
				const target = policyRow(page, policy.name);
				await target.scrollIntoViewIfNeeded();
				await expect(target).toBeVisible();
				const actions = target.getByRole('button');
				await expect(actions).toHaveCount(2);
				const nameBox = await target.getByText(policy.name, { exact: true }).boundingBox();
				if (!nameBox) throw new Error(`Missing policy label: ${policy.name}`);
				expect(nameBox.x).toBeGreaterThanOrEqual(-0.5);
				expect(nameBox.x + nameBox.width).toBeLessThanOrEqual(layout.width + 0.5);
				expect(nameBox.y).toBeGreaterThanOrEqual(-0.5);
				expect(nameBox.y + nameBox.height).toBeLessThanOrEqual(layout.height + 0.5);
				const boxes = await actions.evaluateAll((buttons) => buttons.map((button) => {
					const rect = button.getBoundingClientRect();
					return { x: rect.x, y: rect.y, width: rect.width, height: rect.height };
				}));
				const [first, second] = boxes;
				if (!first || !second) throw new Error('Missing policy actions');
				for (const box of [first, second]) {
					expect(box.width).toBeGreaterThanOrEqual(44);
					expect(box.height).toBeGreaterThanOrEqual(44);
					expect(box.x).toBeGreaterThanOrEqual(-0.5);
					expect(box.x + box.width).toBeLessThanOrEqual(layout.width + 0.5);
					expect(box.y).toBeGreaterThanOrEqual(-0.5);
					expect(box.y + box.height).toBeLessThanOrEqual(layout.height + 0.5);
					expect(overlap(nameBox, box)).toBe(false);
				}
				expect(overlap(first, second)).toBe(false);
			}
			expect(await page.evaluate(() => document.documentElement.scrollWidth - innerWidth)).toBeLessThanOrEqual(0);
		});
	}

	test('submits the selected ID by keyboard under forced colors and separates Policy user ID from preview User ID', async ({ page }) => {
		await page.setViewportSize({ width: 390, height: 844 });
		await page.emulateMedia({ forcedColors: 'active' });
		const fixture = await mockAdmin(page, OFFLINE_PERMS, 'offline');
		await page.goto('/admin/offline');
		expect(await page.evaluate(() => matchMedia('(forced-colors: active)').matches)).toBe(true);
		await expect(page.locator('.sj-ope__row')).toHaveCount(OFFLINE_POLICIES.length);
		const deleteTarget = policyRow(page, 'Field Global Policy').getByRole('button').nth(1);
		await deleteTarget.focus();
		await page.keyboard.press('Enter');
		const dialog = page.getByRole('dialog');
		await expect(dialog).toContainText('Field Global Policy');
		await expect(dialog).toContainText('ID 21');
		await page.keyboard.press('Escape');
		await expect(dialog).toHaveCount(0);
		expect(fixture.offline.writes).toEqual([]);
		const userEdit = policyRow(page, 'Pilot User Policy').getByRole('button').first();
		await userEdit.focus();
		await page.keyboard.press('Enter');
		const policyUserId = page.getByLabel('Policy user ID', { exact: true });
		const previewUserId = page.getByLabel('User ID', { exact: true });
		await expect(policyUserId).toBeVisible();
		await expect(policyUserId).toHaveValue('82');
		const policyUserIdBox = await policyUserId.boundingBox();
		if (!policyUserIdBox) throw new Error('Missing Policy user ID');
		expect(policyUserIdBox.height).toBeGreaterThanOrEqual(44);
		await expect(previewUserId).toBeVisible();
		await expect(previewUserId).not.toHaveValue('82');
		await page.getByRole('button', { name: /^cancel$/i }).click();
		await expect(policyUserId).toHaveCount(0);
		await expect(userEdit).toBeFocused();
		const editTarget = policyRow(page, 'Warehouse Global Policy').getByRole('button').first();
		await editTarget.focus();
		await page.keyboard.press('Enter');
		const nameInput = page.locator('form.sj-ope__form input').first();
		await expect(nameInput).toBeFocused();
		await page.keyboard.press('Control+A');
		await page.keyboard.type('Warehouse Global Policy Updated');
		await page.keyboard.press('Enter');
		await expect.poll(() => fixture.offline.writes.length).toBe(1);
		expect(fixture.offline.writes).toEqual([
			{ method: 'PUT', id: 22, body: expect.objectContaining({ name: 'Warehouse Global Policy Updated', scope_type: 'global' }) },
		]);
		await expect(page.getByText('Warehouse Global Policy Updated', { exact: true }).first()).toBeVisible();
		await expect(page.getByRole('status').filter({ hasText: 'Warehouse Global Policy Updated' })).toBeFocused();
		expect(fixture.offline.reads).toBe(2);
		expect(fixture.offline.policies.find((policy) => policy.id === 21)?.name).toBe('Field Global Policy');
	});

	test('recovers after a policy read error and scopes the next save to its row ID', async ({ page, allowExpectedErrors }) => {
		allowExpectedErrors({
			reason: 'The synthetic policy GET fixture returns 500 for /api/admin/offline/policies',
			consoleError: /^Failed to load resource: the server responded with a status of 500 \(Internal Server Error\)$/,
		});
		allowExpectedErrors({
			reason: 'One synthetic policy list failure enables deliberate recovery',
			http: { url: /\/api\/admin\/offline\/policies$/, status: 500, method: 'GET' },
		});
		const errors: string[] = [];
		page.on('console', (message) => {
			if (message.type() === 'error' && /^Failed to load resource: the server responded with a status of 500 \(Internal Server Error\)$/.test(message.text())) {
				errors.push(new URL(message.location().url).pathname);
			}
		});
		await page.setViewportSize({ width: 320, height: 720 });
		const fixture = await mockAdmin(page, OFFLINE_PERMS, 'offline');
		fixture.offline.read = 'error';
		await page.goto('/admin/offline');
		const alert = page.getByRole('alert');
		await expect(alert).toBeVisible();
		const retry = alert.getByRole('button');
		await expect(retry).toBeVisible();
		expect(fixture.offline.reads).toBe(1);
		await expect(page.locator('.sj-ope__row')).toHaveCount(0);
		fixture.offline.read = 'ok';
		await retry.focus();
		await page.keyboard.press('Enter');
		await expect(page.locator('.sj-ope__row')).toHaveCount(OFFLINE_POLICIES.length);
		expect(fixture.offline.reads).toBe(2);
		await policyRow(page, 'Field Global Policy').getByRole('button').first().click();
		const nameInput = page.locator('form.sj-ope__form input').first();
		await expect(nameInput).toBeFocused();
		await page.keyboard.press('Control+A');
		await page.keyboard.type('Field Global Policy Updated');
		await page.keyboard.press('Enter');
		await expect.poll(() => fixture.offline.writes.length).toBe(1);
		expect(fixture.offline.writes).toEqual([
			{ method: 'PUT', id: 21, body: expect.objectContaining({ name: 'Field Global Policy Updated', scope_type: 'global' }) },
		]);
		await expect(page.getByRole('status').filter({ hasText: 'Field Global Policy Updated' })).toBeFocused();
		expect(fixture.offline.reads).toBe(3);
		await expect.poll(() => errors).toEqual(['/api/admin/offline/policies']);
	});

	test('locks the policy console on a denied read without exposing rows or tabs', async ({ page, allowExpectedErrors }) => {
		allowExpectedErrors({
			reason: 'The synthetic policy GET fixture returns 403 for /api/admin/offline/policies',
			consoleError: /^Failed to load resource: the server responded with a status of 403 \(Forbidden\)$/,
		});
		const errors: string[] = [];
		page.on('console', (message) => {
			if (message.type() === 'error' && /^Failed to load resource: the server responded with a status of 403 \(Forbidden\)$/.test(message.text())) {
				errors.push(new URL(message.location().url).pathname);
			}
		});
		const fixture = await mockAdmin(page, OFFLINE_PERMS, 'offline');
		fixture.offline.read = 'denied';
		await page.goto('/admin/offline');
		await expect(page.getByRole('alert')).toBeVisible();
		await expect(page.locator('.sj-ope__row')).toHaveCount(0);
		await expect(page.getByRole('tab')).toHaveCount(0);
		expect(fixture.offline.reads).toBe(1);
		expect(fixture.offline.writes).toEqual([]);
		await expect.poll(() => errors).toEqual(['/api/admin/offline/policies']);
	});

	test('scopes a denied save to the selected row and locks further policy operations', async ({ page, allowExpectedErrors }) => {
		allowExpectedErrors({
			reason: 'The synthetic policy PUT fixture returns 403 for /api/admin/offline/policies/22',
			consoleError: /^Failed to load resource: the server responded with a status of 403 \(Forbidden\)$/,
		});
		const errors: string[] = [];
		page.on('console', (message) => {
			if (message.type() === 'error' && /^Failed to load resource: the server responded with a status of 403 \(Forbidden\)$/.test(message.text())) {
				errors.push(new URL(message.location().url).pathname);
			}
		});
		await page.setViewportSize({ width: 390, height: 844 });
		const fixture = await mockAdmin(page, OFFLINE_PERMS, 'offline');
		await page.goto('/admin/offline');
		await expect(page.locator('.sj-ope__row')).toHaveCount(OFFLINE_POLICIES.length);
		fixture.offline.write = 'denied';
		await policyRow(page, 'Warehouse Global Policy').getByRole('button').first().click();
		const nameInput = page.locator('form.sj-ope__form input').first();
		await expect(nameInput).toBeFocused();
		await page.keyboard.press('Control+A');
		await page.keyboard.type('Warehouse Global Policy Updated');
		await page.keyboard.press('Enter');
		await expect.poll(() => fixture.offline.writes.length).toBe(1);
		await expect(page.getByRole('alert')).toBeVisible();
		await expect(page.locator('.sj-ope__row')).toHaveCount(0);
		await expect(page.getByRole('tab')).toHaveCount(0);
		expect(fixture.offline.writes).toEqual([
			{ method: 'PUT', id: 22, body: expect.objectContaining({ name: 'Warehouse Global Policy Updated', scope_type: 'global' }) },
		]);
		expect(fixture.offline.reads).toBe(1);
		expect(fixture.offline.policies.find((policy) => policy.id === 22)?.name).toBe('Warehouse Global Policy');
		await expect.poll(() => errors).toEqual(['/api/admin/offline/policies/22']);
	});
});
