/**
 * Live CA-2 lifecycle on the disposable browser stack. The dedicated member
 * registers a fresh desktop through the public API. The fixture administrator
 * enrolls and approves only that device and revokes it during teardown.
 * No enrollment material is put in page scripts, Playwright traces or SQL.
 */
import { createHash, createHmac, randomUUID } from 'node:crypto';
import { test, expect, request as apiRequest, type APIRequestContext } from './fixtures/test';
import { apiLogin, apiToken, setFeature } from './helpers';

const LIVE = !!(process.env.E2E_DEVICE_LOCKDOWN || process.env.E2E_CA_LIVE);
const BANNER_LIVE = !!process.env.E2E_CA_LIVE;
const RUN_PROJECT = 'chromium';
const SERVER = process.env.E2E_SERVER ?? 'http://localhost:8080';

type Desktop = { id: number; echo: () => Promise<Response> };

async function registerDesktop(member: string): Promise<Desktop> {
	// Use a short-lived Node request. The one-time bootstrap response stays
	// in this worker and is never attached to the browser's trace.
	const registration = await fetch(`${SERVER}/device/register`, {
		method: 'POST',
		headers: { Authorization: `Bearer ${member}`, 'Content-Type': 'application/json' },
		body: JSON.stringify({
			device_name: 'Browser matrix desktop',
			platform: 'desktop',
			os_version: 'e2e',
			app_version: 'e2e',
			fingerprint: randomUUID(),
		}),
	});
	expect(registration.status).toBe(201);
	const data: { device_id: number; hmac_secret: string } = await registration.json();
	const id = Number(data.device_id);
	expect(Number.isSafeInteger(id) && id > 0).toBe(true);
	expect(typeof data.hmac_secret === 'string' && data.hmac_secret.length > 0).toBe(true);
	const body = JSON.stringify({
		using: ['urn:ietf:params:jmap:core'],
		methodCalls: [['Core/echo', { ping: 'pong' }, 'r1']],
	});
	return {
		id,
		echo() {
			const timestamp = Math.floor(Date.now() / 1000).toString();
			const nonce = randomUUID();
			const digest = createHash('sha256').update(body).digest('hex');
			const proof = createHmac('sha256', data.hmac_secret)
				.update(`${id}:${timestamp}:POST:/jmap:${digest}:${nonce}`).digest('hex');
			return fetch(`${SERVER}/jmap`, {
				method: 'POST', body,
				headers: {
					Authorization: `Bearer ${member}`,
					'Content-Type': 'application/json',
					'X-Device-ID': String(id),
					'X-Device-Timestamp': timestamp,
					'X-Device-Nonce': nonce,
					'X-Device-Body-SHA256': digest,
					'X-Device-HMAC': proof,
				},
			});
		},
	};
}

async function transition(ctx: APIRequestContext, admin: string, id: number, action: 'enroll' | 'approve' | 'revoke') {
	const expected = { enroll: 'enrolled', approve: 'approved', revoke: 'revoked' }[action];
	const response = await ctx.post(`${SERVER}/api/admin/devices/${id}/${action}`, {
		headers: { Authorization: `Bearer ${admin}` },
		data: { reason: 'CA-2 disposable desktop fixture' },
	});
	expect(response.status()).toBe(200);
	expect(await response.json()).toMatchObject({ device_id: id, state: expected });
}

let memberLogin: string;

async function waitForLockdown(enabled: boolean) {
	// Observe the gateway's feature reload through this test member's Core/echo.
	await expect.poll(async () => {
		const res = await fetch(`${SERVER}/jmap`, {
			method: 'POST',
			headers: { Authorization: `Bearer ${memberLogin}`, 'Content-Type': 'application/json' },
			body: JSON.stringify({
				using: ['urn:ietf:params:jmap:core'],
				methodCalls: [['Core/echo', { ping: 'pong' }, 'ready']],
			}),
		});
		await res.body?.cancel();
		return res.status;
	}, { timeout: 10000 }).toBe(enabled ? 403 : 200);
}

async function setLockdown(enabled: boolean) {
	const ctx = await apiRequest.newContext();
	try {
		const admin = await apiToken(ctx, 'admin@test.local', 'AdminPass123!');
		// the live fixture enabled conditional_access; flipping device_lockdown arms/disarms
		// the hard CA-2 gate (it requires BOTH toggles).
		await setFeature(ctx, admin, 'feature.device_lockdown', enabled);
	} finally {
		await ctx.dispose();
	}
}

test.describe('Device lockdown gate (CA-2) @user', () => {
	test.skip(!LIVE, 'E2E_DEVICE_LOCKDOWN / E2E_CA_LIVE not set — skipping device-lockdown e2e (not faked)');
	test.describe.configure({ mode: 'serial' });

	let desktop: Desktop | undefined;
	let enrolled = false;

	test.beforeAll(async ({}, testInfo) => {
		if (testInfo.project.name !== RUN_PROJECT) return;
		const ctx = await apiRequest.newContext();
		try {
			memberLogin = await apiToken(ctx, 'device@test.local', 'TestPass123!');
			desktop = await registerDesktop(memberLogin);
			const admin = await apiToken(ctx, 'admin@test.local', 'AdminPass123!');
			await transition(ctx, admin, desktop.id, 'enroll');
			enrolled = true;
			await transition(ctx, admin, desktop.id, 'approve');
		} finally {
			await ctx.dispose();
		}
		await setLockdown(true);
		await waitForLockdown(true);
	});

	test.afterAll(async ({}, testInfo) => {
		if (testInfo.project.name !== RUN_PROJECT) return;
		await setLockdown(false);
		if (desktop && enrolled) {
			const ctx = await apiRequest.newContext();
			try {
				const admin = await apiToken(ctx, 'admin@test.local', 'AdminPass123!');
				await transition(ctx, admin, desktop.id, 'revoke');
			} finally {
				await ctx.dispose();
			}
		}
		desktop = undefined;
		memberLogin = '';
	});

	test('(a) native-shell proof → /jmap 200', async ({}, testInfo) => {
		test.skip(testInfo.project.name !== RUN_PROJECT, 'single-run spec (mutates global toggle)');
		if (!desktop) throw new Error('Missing enrolled test desktop');
		const response = await desktop.echo();
		expect(response.status).toBe(200);
		expect((await response.json()).methodResponses).toContainEqual(['Core/echo', { ping: 'pong' }, 'r1']);
	});

	test('(b) no proof (plain browser) → /jmap 403', async ({ request }, testInfo) => {
		test.skip(testInfo.project.name !== RUN_PROJECT, 'single-run spec (mutates global toggle)');
		const response = await request.post(`${SERVER}/jmap`, {
			headers: {
				Authorization: `Bearer ${memberLogin}`,
				'Content-Type': 'application/json'
				// Intentionally no X-Device-* headers.
			},
			data: JSON.stringify({
				using: ['urn:ietf:params:jmap:core'],
				methodCalls: [['Core/echo', { ping: 'pong' }, 'r1']]
			})
		});
		expect(response.status()).toBe(403);
		const body = await response.json();
		expect(body.code).toBe('BZ095');
	});

	/**
	 * (c) report-only mode → request allowed (200), no hard block.
	 * Report-only = the master device_lockdown toggle OFF (the hard CA-2 gate needs
	 * BOTH conditional_access AND device_lockdown), so a no-proof request that would
	 * be blocked under enforcement passes through. We flip the toggle off live and
	 * assert the same no-proof request now returns 200.
	 */
	test('(c) report-only (lockdown disarmed) → 200 (no hard block)', async ({ request }, testInfo) => {
		test.skip(testInfo.project.name !== RUN_PROJECT, 'single-run spec (mutates global toggle)');
		await setLockdown(false);
		await waitForLockdown(false);
		// In report-only mode the gate records a would-block but lets the request through.
		const response = await request.post(`${SERVER}/jmap`, {
			headers: {
				Authorization: `Bearer ${memberLogin}`,
				'Content-Type': 'application/json'
				// No device headers → would block, but report-only → 200.
			},
			data: JSON.stringify({
				using: ['urn:ietf:params:jmap:core'],
				methodCalls: [['Core/echo', { ping: 'pong' }, 'r1']]
			})
		});
		// Report-only: the policy engine records a would_block outcome but proceeds.
		expect(response.status()).toBe(200);
	});
});

/**
 * E2E: report-only device-lockdown banner [CA-2 UX].
 *
 * When an admin turns on device lockdown, the SPA layout surfaces a report-only
 * DeviceNotApprovedBanner (driven by /.well-known/jmap → effective_capabilities →
 * features.device_lockdown, which mirrors the feature.device_lockdown toggle).
 *
 * This block flips the real toggle on (admin API → trg_feature_notify hot-reload),
 * views the app as the break-glass admin (so the hard device gate doesn't 403 the
 * session — only the informational banner shows), asserts the banner, then
 * restores the toggle. Lives in this file (not its own spec) because it mutates
 * the same GLOBAL feature.device_lockdown toggle as the gate block above — one
 * file = one worker = the two blocks can't race each other.
 *
 * Gate: E2E_CA_LIVE=1 (self-skips otherwise).
 */
test.describe('Device-not-approved banner (report-only device lockdown) @user', () => {
	test.skip(!BANNER_LIVE, 'E2E_CA_LIVE not set — skipping live device-banner spec');
	test.describe.configure({ mode: 'serial' });

	test.beforeAll(async ({}, testInfo) => {
		if (testInfo.project.name !== RUN_PROJECT) return;
		await setLockdown(true);
	});

	test.afterAll(async ({}, testInfo) => {
		if (testInfo.project.name !== RUN_PROJECT) return;
		await setLockdown(false);
	});

	test('layout shows DeviceNotApprovedBanner while device lockdown is on', async ({ page }, testInfo) => {
		test.skip(testInfo.project.name !== RUN_PROJECT, 'single-run spec (mutates global toggle)');

		// Break-glass admin: exempt from the hard gate, so only the banner surfaces.
		await apiLogin(page, 'admin@test.local', 'AdminPass123!');
		await expect.poll(async () => {
			const session = await page.request.get(SERVER + '/.well-known/jmap');
			expect(session.status()).toBe(200);
			return (await session.json()).effectiveCapabilities?.features?.device_lockdown;
		}).toBe(true);
		await page.goto('/apps');

		await expect(
			page.getByRole('alert').filter({ hasText: /this device isn.t approved yet/i })
		).toBeVisible({ timeout: 15_000 });
	});
});
