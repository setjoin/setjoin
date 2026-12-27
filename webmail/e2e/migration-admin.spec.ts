import { expect, test, type Locator, type Page } from './fixtures/test';

// T54 synthetic browser evidence: only static SPA assets plus mocked admin
// routes. No real migration source, backend or external origin is contacted.

const jobs = [
	{ id: 2, user_id: 6, source_type: 'ews', status: 'failed', conflict_strategy: '', progress: {}, error_log: ['authentication failed'], started_at: null, completed_at: null, created_at: '2026-12-23T00:00:00Z' },
	{ id: 3, user_id: 7, source_type: 'm365', status: 'completed', conflict_strategy: 'skip', progress: { pct: 100, items_done: 10, items_total: 10 }, error_log: [], started_at: '2026-12-23T00:00:00Z', completed_at: '2026-12-23T01:00:00Z', created_at: '2026-12-23T00:00:00Z' },
];
const imapConfig = { host: 'imap.source.test', port: 993, tls_mode: 'tls' };
const ewsConfig = { serverURL: 'https://exchange.test/EWS/Exchange.asmx', username: 'CORP\\svc', password: '', authMode: 'impersonation', insecureSkipVerify: false };
const m365Config = { client_id: 'client-id', client_secret: '', tenant_id: 'tenant-loop', cloud: 'global' };
// T55: pending/fetching/paused are cancellable; failed is excluded from selection.
const cancellableJobs = [
	{ id: 1, user_id: 5, source_type: 'imap', status: 'pending', conflict_strategy: 'merge', progress: {}, error_log: [], started_at: null, completed_at: null, created_at: '2026-12-23T00:00:00Z' },
	{ id: 2, user_id: 6, source_type: 'ews', status: 'fetching', conflict_strategy: 'merge', progress: { pct: 40, items_done: 40, items_total: 100 }, error_log: [], started_at: '2026-12-23T00:00:00Z', completed_at: null, created_at: '2026-12-23T00:00:00Z' },
	{ id: 3, user_id: 7, source_type: 'm365', status: 'paused', conflict_strategy: 'skip', progress: { pct: 10, items_done: 10, items_total: 100 }, error_log: [], started_at: '2026-12-23T00:00:00Z', completed_at: null, created_at: '2026-12-23T00:00:00Z' },
	{ id: 4, user_id: 8, source_type: 'imap', status: 'failed', conflict_strategy: '', progress: {}, error_log: ['authentication failed'], started_at: null, completed_at: null, created_at: '2026-12-23T00:00:00Z' },
];

type Reply = { status: number; body: unknown };

interface MigrationHarness {
	external: string[];
	calls: string[];
	jobsReplies: Reply[];
	jobsGets: number;
	configs: { imap: unknown | null; ews: unknown | null; m365: unknown | null };
	saveReply: { imap: number | 'abort'; ews: number | 'abort'; m365: number | 'abort' };
	deleteReply: number | 'abort';
	startReply: Reply;
	cancelReplies: Record<number, (number | 'abort')[]>;
	cancelAttempts: Record<number, number>;
}

async function installSyntheticMigrationAdmin(
	page: Page,
	options: Partial<Pick<MigrationHarness, 'jobsReplies' | 'configs' | 'saveReply' | 'deleteReply' | 'startReply' | 'cancelReplies'>> = {},
): Promise<MigrationHarness> {
	const baseURL = test.info().project.use.baseURL;
	if (!baseURL) throw new Error('Missing project baseURL');
	const origin = new URL(baseURL).origin;
	await page.addInitScript(() => {
		localStorage.setItem('locale', 'en');
		localStorage.setItem('sj-theme', 'system');
		localStorage.setItem('sj-welcome-tour:sample@example.test', '1');
	});
	const harness: MigrationHarness = {
		external: [],
		calls: [],
		jobsReplies: options.jobsReplies ?? [{ status: 200, body: jobs }],
		jobsGets: 0,
		configs: options.configs ?? { imap: imapConfig, ews: ewsConfig, m365: m365Config },
		saveReply: options.saveReply ?? { imap: 200, ews: 200, m365: 200 },
		deleteReply: options.deleteReply ?? 204,
		startReply: options.startReply ?? { status: 201, body: { ids: ['101'], status: 'pending' } },
		cancelReplies: options.cancelReplies ?? {},
		cancelAttempts: {},
	};
	const member = {
		user_id: 71, email: 'sample@example.test', display_name: 'Synthetic Admin', totp_enabled: true,
		impersonating: false, account_type: 'member', has_mailbox: true, is_admin: true, delegates: [],
		permissions: ['mail.pipeline'],
	};
	const session = {
		isGuest: false, username: 'sample@example.test', state: 'stable', apiUrl: '/jmap',
		accounts: { '71': { name: 'sample@example.test', isPersonal: true, accountCapabilities: {} } },
		primaryAccounts: { 'urn:ietf:params:jmap:mail': '71' },
		capabilities: { 'urn:setjoin:params:jmap:mail': { admin: { consoles: ['mail'], permissions: member.permissions } } },
		effectiveCapabilities: { apps: { mail: true, settings: true }, features: {} },
	};
	await page.routeWebSocket(/\/jmap\/ws/, () => {});
	await page.route('**/*', async (route) => {
		const request = route.request();
		const url = new URL(request.url());
		if (url.origin !== origin) {
			harness.external.push(url.origin);
			return route.abort();
		}
		const path = url.pathname;
		const method = request.method();
		const mutation = `${method} ${path}`;
		if ((path === '/auth/me' || path === '/api/auth/me' || path === '/api/admin/me') && method === 'GET') return route.fulfill({ json: member });
		if ((path === '/.well-known/jmap' || path === '/jmap/session') && method === 'GET') return route.fulfill({ json: session });
		if (path === '/jmap' && method === 'POST') {
			const payload = request.postDataJSON() as { methodCalls?: [string, Record<string, unknown>, string][] };
			const methodResponses = (payload.methodCalls ?? []).map(([name, , callId]) => [name, { accountId: '71', list: [], ids: [], created: [], updated: [], destroyed: [], newState: '1' }, callId]);
			return route.fulfill({ json: { methodResponses } });
		}
		if (path === '/api/user/offline/caps') return route.fulfill({ json: { allowed: false } });
		if (path === '/api/admin/migration/jobs' && method === 'GET') {
			harness.calls.push(mutation);
			const reply = harness.jobsReplies[Math.min(harness.jobsGets, harness.jobsReplies.length - 1)];
			harness.jobsGets += 1;
			return route.fulfill({ status: reply.status, json: reply.body });
		}
		const sourceMatch = /^\/api\/admin\/migration\/source\/(imap|ews|m365)$/.exec(path);
		if (sourceMatch) {
			const source = sourceMatch[1] as 'imap' | 'ews' | 'm365';
			if (method === 'GET') {
				harness.calls.push(mutation);
				const config = harness.configs[source];
				return config === null ? route.fulfill({ status: 404, json: {} }) : route.fulfill({ json: config });
			}
			if (method === 'PUT') {
				harness.calls.push(mutation);
				const reply = harness.saveReply[source];
				if (reply === 'abort') return route.abort('failed');
				return route.fulfill({ status: reply, json: reply >= 400 ? { detail: 'invalid password super-secret-backend-text' } : {} });
			}
			if (source === 'm365' && method === 'DELETE') {
				harness.calls.push(mutation);
				if (harness.deleteReply === 'abort') return route.abort('failed');
				return route.fulfill({ status: harness.deleteReply, json: harness.deleteReply >= 400 ? { detail: 'delete failed super-secret-backend-text' } : {} });
			}
		}
		if (path === '/api/admin/migration/start' && method === 'POST') {
			harness.calls.push(mutation);
			return route.fulfill({ status: harness.startReply.status, json: harness.startReply.body });
		}
		const cancelMatch = /^\/api\/admin\/migration\/jobs\/(\d+)\/(cancel|retry)$/.exec(path);
		if (cancelMatch && method === 'POST') {
			harness.calls.push(mutation);
			if (cancelMatch[2] === 'cancel') {
				const jobId = Number(cancelMatch[1]);
				const replies = harness.cancelReplies[jobId] ?? [204];
				const attempt = harness.cancelAttempts[jobId] ?? 0;
				harness.cancelAttempts[jobId] = attempt + 1;
				const reply = replies[Math.min(attempt, replies.length - 1)];
				if (reply === 'abort') return route.abort('failed');
				return route.fulfill({ status: reply, json: reply >= 400 ? { detail: 'super-secret-backend-text' } : {} });
			}
			return route.fulfill({ json: {} });
		}
		if (path.startsWith('/api/') || path.startsWith('/auth/') || path.startsWith('/jmap') || path.startsWith('/.well-known/')) {
			harness.calls.push(mutation);
			return route.fulfill({ status: 200, json: {} });
		}
		return route.continue();
	});
	return harness;
}

test.describe('T54 migration admin visibility @admin', () => {
	test.use({ storageState: { cookies: [], origins: [] }, serviceWorkers: 'block', hasTouch: true });

	test('R4: at 320px a confirmed empty list reaches source configuration without zero stat cards', async ({ page }) => {
		await page.setViewportSize({ width: 320, height: 568 });
		const harness = await installSyntheticMigrationAdmin(page, { jobsReplies: [{ status: 200, body: [] }] });
		await page.goto('/admin/migration');
		await expect(page.getByRole('heading', { name: 'Migration', exact: true })).toBeVisible();
		await expect(page.getByText('No migration jobs yet', { exact: true })).toBeVisible();
		await expect(page.locator('.stat-grid')).toHaveCount(0);
		await expect(page.getByText('Total Jobs', { exact: true })).toHaveCount(0);
		await expect(page.getByText(/^Last updated:/)).toBeVisible();
		expect(await page.evaluate(() => document.documentElement.scrollWidth <= window.innerWidth + 1)).toBe(true);

		const cta = page.getByRole('button', { name: 'Set up source configuration', exact: true });
		await cta.scrollIntoViewIfNeeded();
		await expect(cta).toBeInViewport();
		const ctaBox = await cta.boundingBox();
		expect(ctaBox?.height ?? 0).toBeGreaterThanOrEqual(44);
		const tab = page.locator('#migration-source-tab-imap');
		await tab.scrollIntoViewIfNeeded();
		const tabBox = await tab.boundingBox();
		expect(tabBox?.height ?? 0).toBeGreaterThanOrEqual(44);

		await cta.tap();
		await expect(tab).toBeFocused();
		await expect(page.locator('#migration-source-config')).toBeInViewport();
		expect(harness.external).toEqual([]);
		expect(harness.calls.filter((call) => call.startsWith('POST ') || call.startsWith('PUT ') || call.startsWith('DELETE '))).toEqual([]);
	});

	for (const viewport of [{ width: 320, height: 568 }, { width: 390, height: 844 }, { width: 768, height: 1024 }]) {
		test(`E1: rejected/network save, failed disconnect and stale jobs stay visible at ${viewport.width}px`, async ({ page, allowExpectedErrors }) => {
			allowExpectedErrors(
				{
					reason: 'synthetic IMAP save rejection (400)',
					http: { status: 400, url: /\/api\/admin\/migration\/source\/imap$/, method: 'PUT' },
				},
				{
					reason: 'synthetic EWS save network failure (aborted request)',
					requestFailed: { url: /\/api\/admin\/migration\/source\/ews$/, method: 'PUT' },
					consoleError: /ERR_FAILED/,
				},
				{
					reason: 'synthetic M365 disconnect failure (500)',
					http: { status: 500, url: /\/api\/admin\/migration\/source\/m365$/, method: 'DELETE' },
				},
				{
					reason: 'synthetic jobs refresh failure (500)',
					http: { status: 500, url: /\/api\/admin\/migration\/jobs$/, method: 'GET' },
				},
			);
			await page.setViewportSize(viewport);
			const harness = await installSyntheticMigrationAdmin(page, {
				jobsReplies: [{ status: 200, body: jobs }, { status: 500, body: {} }, { status: 200, body: jobs }],
				saveReply: { imap: 400, ews: 'abort', m365: 200 },
				deleteReply: 500,
			});
			const compact = viewport.width <= 768;
			const assertTarget = async (locator: Locator) => {
				await locator.scrollIntoViewIfNeeded();
				await expect(locator).toBeInViewport();
				if (compact) expect((await locator.boundingBox())?.height ?? 0).toBeGreaterThanOrEqual(44);
			};
			const assertNoOverflow = async () => {
				expect(await page.evaluate(() => document.documentElement.scrollWidth <= window.innerWidth + 1)).toBe(true);
			};

			await page.goto('/admin/migration');
			await expect(page.getByText('Failed', { exact: true }).first()).toBeVisible();

			// S2: save rejection appears next to the source and keeps the draft.
			const saveImap = page.getByRole('button', { name: 'Save IMAP Config', exact: true });
			await page.getByLabel('IMAP Host', { exact: true }).fill('imap.rejected.test');
			await assertTarget(saveImap);
			await saveImap.tap();
			const imapAlert = page.locator('#source-save-receipt-imap');
			await expect(imapAlert).toContainText('Rejected — settings were not saved');
			await imapAlert.scrollIntoViewIfNeeded();
			await expect(imapAlert).toBeInViewport();
			await expect(page.getByLabel('IMAP Host', { exact: true })).toHaveValue('imap.rejected.test');
			await expect(page.getByText('Saved', { exact: true })).toHaveCount(0);
			await assertNoOverflow();

			// S3: network failure is unconfirmed, keeps the password, never claims Saved.
			await page.getByRole('button', { name: 'Exchange EWS', exact: true }).tap();
			await expect(page.getByLabel('Server URL', { exact: true })).toHaveValue('https://exchange.test/EWS/Exchange.asmx');
			await page.getByLabel('Password', { exact: true }).fill('svc-pass');
			const saveEws = page.getByRole('button', { name: 'Save EWS Config', exact: true });
			await assertTarget(saveEws);
			await saveEws.tap();
			const ewsAlert = page.locator('#source-save-receipt-ews');
			await expect(ewsAlert).toContainText('Unconfirmed — the save result is unknown');
			await ewsAlert.scrollIntoViewIfNeeded();
			await expect(ewsAlert).toBeInViewport();
			await expect(page.getByLabel('Password', { exact: true })).toHaveValue('svc-pass');
			await expect(page.getByText('Saved', { exact: true })).toHaveCount(0);
			await assertNoOverflow();

			// D1: a failed DELETE keeps Connected and tenant and exposes Recheck/Retry.
			await page.getByRole('button', { name: 'Microsoft 365', exact: true }).tap();
			await expect(page.getByText('Connected', { exact: true })).toBeVisible();
			await expect(page.getByText('Tenant: tenant-loop', { exact: true })).toBeVisible();
			const disconnect = page.getByRole('button', { name: 'Disconnect', exact: true });
			await assertTarget(disconnect);
			await disconnect.tap();
			const recheck = page.getByRole('button', { name: 'Recheck', exact: true });
			const retryDisconnect = page.getByRole('button', { name: 'Retry disconnect', exact: true });
			await expect(page.getByText(/Disconnect result unconfirmed/)).toBeVisible();
			await assertTarget(recheck);
			await assertTarget(retryDisconnect);
			await expect(page.getByText('Connected', { exact: true })).toBeVisible();
			await expect(page.getByText('Tenant: tenant-loop', { exact: true })).toBeVisible();
			await assertNoOverflow();

			// R2: a failed job refresh keeps the rows and last-updated stamp as stale.
			const rowRetry = page.getByRole('button', { name: 'Retry', exact: true }).first();
			await assertTarget(rowRetry);
			await rowRetry.tap();
			const staleAlert = page.getByText('Could not refresh the migration jobs', { exact: true }).locator('..');
			await expect(staleAlert).toBeVisible();
			await staleAlert.scrollIntoViewIfNeeded();
			await expect(staleAlert).toBeInViewport();
			await expect(page.getByText('Failed', { exact: true }).first()).toBeVisible();
			await expect(page.getByText('No migration jobs yet', { exact: true })).toHaveCount(0);
			await expect(page.getByText(/^Last updated:/)).toBeVisible();
			await assertNoOverflow();

			// Keyboard retry: focus the stale Retry button and press Enter; the next
			// GET succeeds and replaces the stale notice.
			const staleRetry = staleAlert.getByRole('button', { name: 'Retry', exact: true });
			await assertTarget(staleRetry);
			await staleRetry.focus();
			await expect(staleRetry).toBeFocused();
			await page.keyboard.press('Enter');
			await expect(page.getByText('Could not refresh the migration jobs', { exact: true })).toHaveCount(0);
			await expect(page.getByText('Failed', { exact: true }).first()).toBeVisible();
			await assertNoOverflow();

			const bodyText = await page.locator('body').innerText();
			expect(bodyText).not.toContain('Request failed');
			expect(bodyText).not.toContain('Failed to fetch');
			expect(bodyText).not.toContain('super-secret-backend-text');
			expect(bodyText).not.toContain('invalid password');
			expect(harness.external).toEqual([]);
			expect(harness.calls.filter((call) => call === 'POST /api/admin/migration/start')).toEqual([]);
		});
	}
});

test.describe('T55 migration CSV validation and batch cancellation @admin', () => {
	test.use({ storageState: { cookies: [], origins: [] }, serviceWorkers: 'block', hasTouch: true });

	for (const viewport of [{ width: 320, height: 568 }, { width: 390, height: 844 }, { width: 768, height: 1024 }]) {
		test(`E1: CSV preview/confirm, select-all and cancel confirmation stay usable and overflow-free at ${viewport.width}px`, async ({ page }) => {
			await page.setViewportSize(viewport);
			const harness = await installSyntheticMigrationAdmin(page, { jobsReplies: [{ status: 200, body: cancellableJobs }] });
			const compact = viewport.width <= 768;
			const assertTarget = async (locator: Locator) => {
				await locator.scrollIntoViewIfNeeded();
				await expect(locator).toBeInViewport();
				if (compact) expect((await locator.boundingBox())?.height ?? 0).toBeGreaterThanOrEqual(44);
			};
			const assertNoOverflow = async () => {
				expect(await page.evaluate(() => document.documentElement.scrollWidth <= window.innerWidth + 1)).toBe(true);
			};
			await page.goto('/admin/migration');
			await expect(page.getByText('Fetching', { exact: true }).first()).toBeVisible();

			// CSV: quoted comma parses, the invalid row is listed for correction and only valid rows import.
			const csv = 'source_email,target_email,password\n"a,b@x.test",t1@x.test,"fixture,only"\nc@x.test,d@x.test,pw\nbad-email,e@x.test,pw\n';
			await page.locator('input[type="file"][accept=".csv"]').setInputFiles({
				name: 'targets.csv',
				mimeType: 'text/csv',
				buffer: Buffer.from(csv),
			});
			await expect(page.getByText('CSV Preview: targets.csv', { exact: true })).toBeVisible();
			await expect(page.getByText('Total: 3', { exact: true })).toBeVisible();
			await expect(page.getByText('Valid: 2', { exact: true })).toBeVisible();
			await expect(page.getByText('Needs correction: 1', { exact: true })).toBeVisible();
			await expect(page.getByRole('table', { name: 'CSV rows' })).toBeVisible();
			await expect(page.getByText('a,b@x.test', { exact: true })).toBeVisible();
			await assertNoOverflow();
			const importButton = page.getByRole('button', { name: 'Import valid (2)', exact: true });
			await assertTarget(importButton);
			await importButton.tap();
			await expect(page.getByRole('heading', { name: 'Migration Targets (2)' })).toBeVisible();
			await expect(page.getByText(/^Added 2 target\(s\) from targets\.csv\./)).toBeVisible();
			await assertNoOverflow();

			// Selection: failed row has no checkbox, select-all is a 44px target and selects only the 3 cancellable jobs.
			await expect(page.getByRole('checkbox', { name: /^Select job 4 \(/ })).toHaveCount(0);
			await expect(page.getByRole('button', { name: 'Cancel job 4', exact: true })).toHaveCount(0);
			const selectAll = page.getByRole('checkbox', { name: 'Select all cancellable migration jobs (3); completed, cancelled and failed jobs are excluded' });
			await selectAll.scrollIntoViewIfNeeded();
			await expect(selectAll).not.toBeChecked();
			const selectLabel = selectAll.locator('..');
			expect((await selectLabel.boundingBox())?.height ?? 0).toBeGreaterThanOrEqual(44);
			await selectLabel.tap();
			const bulk = page.getByRole('button', { name: 'Cancel Selected (3)', exact: true });
			await assertTarget(bulk);
			expect(harness.calls.filter((call) => call.includes('/cancel'))).toEqual([]);
			await bulk.tap();

			// Confirmation: no POST before confirm; Escape and Keep jobs leave the selection untouched.
			const dialog = page.getByRole('dialog', { name: 'Cancel 3 migration job(s)?' });
			await expect(dialog).toBeVisible();
			await expect(dialog.getByText('Job #1 · user 5 · imap · Pending')).toBeVisible();
			await expect(dialog.getByText('Job #2 · user 6 · ews · Fetching')).toBeVisible();
			await expect(dialog.getByText('Job #3 · user 7 · m365 · Paused')).toBeVisible();
			await expect(dialog.getByText(/^Batch cancel-/)).toBeVisible();
			await expect(dialog.getByText(/Cancelling stops processing for the selected jobs/)).toBeVisible();
			await assertNoOverflow();
			expect(harness.calls.filter((call) => call.includes('/cancel'))).toEqual([]);
			const keep = dialog.getByRole('button', { name: 'Keep jobs', exact: true });
			const confirm = dialog.getByRole('button', { name: 'Confirm cancel (3)', exact: true });
			await assertTarget(keep);
			await assertTarget(confirm);
			await page.keyboard.press('Escape');
			await expect(dialog).toHaveCount(0);
			expect(harness.calls.filter((call) => call.includes('/cancel'))).toEqual([]);
			await expect(bulk).toBeVisible();

			// Keyboard opens the dialog; touch confirms; each job is POSTed exactly once.
			await bulk.focus();
			await expect(bulk).toBeFocused();
			await page.keyboard.press('Enter');
			const dialog2 = page.getByRole('dialog', { name: 'Cancel 3 migration job(s)?' });
			await expect(dialog2).toBeVisible();
			const confirm2 = dialog2.getByRole('button', { name: 'Confirm cancel (3)', exact: true });
			await assertTarget(confirm2);
			await confirm2.tap();
			await expect(dialog2.getByText('Cancellation finished.')).toBeVisible();
			await expect(dialog2.getByText('Cancelled', { exact: true })).toHaveCount(3);
			await expect(dialog2.getByRole('button', { name: /^Retry remaining/ })).toHaveCount(0);
			expect(harness.calls.filter((call) => call.includes('/cancel'))).toEqual([
				'POST /api/admin/migration/jobs/1/cancel',
				'POST /api/admin/migration/jobs/2/cancel',
				'POST /api/admin/migration/jobs/3/cancel',
			]);
			await page.keyboard.press('Escape');
			await expect(dialog2).toHaveCount(0);
			await expect(page.getByText('Cancellation results', { exact: true })).toBeVisible();
			await expect(page.getByText('Job #1 · imap: Cancelled')).toBeVisible();
			await expect(page.getByRole('button', { name: /^Cancel Selected/ })).toHaveCount(0);
			await assertNoOverflow();
			expect(harness.external).toEqual([]);
		});
	}

	test('E2: mixed 204/409/network results stay in the dialog and Retry remaining re-reads and posts only remaining jobs', async ({ page, allowExpectedErrors }) => {
		allowExpectedErrors(
			{
				reason: 'synthetic cancel rejection (409)',
				http: { status: 409, url: /\/api\/admin\/migration\/jobs\/2\/cancel$/, method: 'POST' },
			},
			{
				reason: 'synthetic cancel network failure (aborted request)',
				requestFailed: { url: /\/api\/admin\/migration\/jobs\/3\/cancel$/, method: 'POST' },
				consoleError: /ERR_FAILED/,
			},
		);
		await page.setViewportSize({ width: 390, height: 844 });
		const afterFirst = [
			{ ...cancellableJobs[0], status: 'cancelled' },
			{ ...cancellableJobs[1], status: 'pending' },
			{ ...cancellableJobs[2], status: 'paused' },
			cancellableJobs[3],
		];
		const afterRetry = [
			{ ...cancellableJobs[0], status: 'cancelled' },
			{ ...cancellableJobs[1], status: 'cancelled' },
			{ ...cancellableJobs[2], status: 'cancelled' },
			cancellableJobs[3],
		];
		const harness = await installSyntheticMigrationAdmin(page, {
			jobsReplies: [{ status: 200, body: cancellableJobs }, { status: 200, body: afterFirst }, { status: 200, body: afterFirst }, { status: 200, body: afterRetry }],
			cancelReplies: { 2: [409, 204], 3: ['abort', 204] },
		});
		await page.goto('/admin/migration');
		await expect(page.getByText('Fetching', { exact: true }).first()).toBeVisible();
		await page.getByRole('checkbox', { name: /^Select all cancellable migration jobs \(3\)/ }).locator('..').tap();
		await page.getByRole('button', { name: 'Cancel Selected (3)', exact: true }).tap();
		const dialog = page.getByRole('dialog', { name: 'Cancel 3 migration job(s)?' });
		await dialog.getByRole('button', { name: 'Confirm cancel (3)', exact: true }).tap();
		await expect(dialog.getByText('Cancellation finished.')).toBeVisible();
		await expect(dialog.getByText('Cancelled', { exact: true })).toHaveCount(1);
		await expect(dialog.getByText('Not cancelled — the server rejected the request')).toBeVisible();
		await expect(dialog.getByText('Unconfirmed — the result is unknown; retry to confirm')).toBeVisible();
		await expect(dialog.getByRole('button', { name: 'Retry remaining (2)', exact: true })).toBeVisible();
		expect(harness.calls.filter((call) => call.includes('/cancel'))).toEqual([
			'POST /api/admin/migration/jobs/1/cancel',
			'POST /api/admin/migration/jobs/2/cancel',
			'POST /api/admin/migration/jobs/3/cancel',
		]);
		expect(await page.locator('body').innerText()).not.toContain('super-secret-backend-text');

		// Close: results persist, confirmed job leaves selection, failed items remain selected.
		await page.keyboard.press('Escape');
		await expect(dialog).toHaveCount(0);
		await expect(page.getByText('Cancellation results', { exact: true })).toBeVisible();
		await expect(page.getByText('Job #1 · imap: Cancelled')).toBeVisible();
		await expect(page.getByText('Job #2 · ews: Not cancelled — the server rejected the request')).toBeVisible();
		await expect(page.getByText('Job #3 · m365: Unconfirmed — the result is unknown; retry to confirm')).toBeVisible();
		await expect(page.getByRole('button', { name: 'Cancel Selected (2)', exact: true })).toBeVisible();
		await expect(page.getByRole('checkbox', { name: /^Select job 1 \(/ })).toHaveCount(0);
		await expect(page.getByRole('checkbox', { name: /^Select job 2 \(/ })).toBeChecked();
		await expect(page.getByRole('checkbox', { name: /^Select job 3 \(/ })).toBeChecked();
		expect(await page.evaluate(() => document.documentElement.scrollWidth <= window.innerWidth + 1)).toBe(true);

		// Retry remaining: first a GET (no POST yet), then a fresh confirmation batch of the 2 remaining jobs.
		await page.getByRole('button', { name: 'Retry remaining (2)', exact: true }).tap();
		const retryDialog = page.getByRole('dialog', { name: 'Cancel 2 migration job(s)?' });
		await expect(retryDialog).toBeVisible();
		await expect(retryDialog.getByText('Job #2 · user 6 · ews · Pending')).toBeVisible();
		await expect(retryDialog.getByText('Job #3 · user 7 · m365 · Paused')).toBeVisible();
		expect(harness.calls.filter((call) => call.includes('/cancel'))).toHaveLength(3);
		expect(harness.calls.filter((call) => call === 'GET /api/admin/migration/jobs').length).toBe(3);
		await retryDialog.getByRole('button', { name: 'Confirm cancel (2)', exact: true }).tap();
		await expect(retryDialog.getByText('Cancellation finished.')).toBeVisible();
		await expect(retryDialog.getByText('Cancelled', { exact: true })).toHaveCount(2);
		expect(harness.calls.filter((call) => call.includes('/cancel'))).toEqual([
			'POST /api/admin/migration/jobs/1/cancel',
			'POST /api/admin/migration/jobs/2/cancel',
			'POST /api/admin/migration/jobs/3/cancel',
			'POST /api/admin/migration/jobs/2/cancel',
			'POST /api/admin/migration/jobs/3/cancel',
		]);
		await page.keyboard.press('Escape');
		await expect(retryDialog).toHaveCount(0);
		await expect(page.getByText('Job #1 · imap: Cancelled')).toBeVisible();
		await expect(page.getByText('Job #2 · ews: Cancelled')).toBeVisible();
		await expect(page.getByText('Job #3 · m365: Cancelled')).toBeVisible();
		await expect(page.getByRole('button', { name: /^Cancel Selected/ })).toHaveCount(0);
		await expect(page.getByRole('button', { name: /^Retry remaining/ })).toHaveCount(0);
		expect(harness.external).toEqual([]);
	});
});
