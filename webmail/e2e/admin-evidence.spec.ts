import { test, expect } from './fixtures/test';
import type { Page, Route } from '@playwright/test';

type Row = { id: number; subject: string; from: string; mailbox: string; receivedAt: string };
type SearchBody = { caseId: number; keywords: string; dateFrom: string; dateTo: string; fromAddr?: string };
type ContentSearchBody = { keywords: string };

const ADMIN = 'evidence.admin@example.test';
const people: Row[] = [
	{
		id: 14,
		subject: 'Archive plan ' + 'Q'.repeat(46),
		from: 'archive.sender@example.test',
		mailbox: 'archive.custodian@example.test',
		receivedAt: '2026-11-01T14:00:00Z',
	},
	{
		id: 17,
		subject: 'Restricted sample',
		from: 'restricted.sender@example.test',
		mailbox: 'restricted.custodian@example.test',
		receivedAt: '2026-11-02T11:23:00Z',
	},
	{
		id: 18,
		subject: 'Second brief',
		from: 'second.sender@example.test',
		mailbox: 'second.custodian@example.test',
		receivedAt: '2026-11-02T11:25:00Z',
	},
];
const exportFile = Buffer.concat([
	Buffer.from(
		[
			'From custody-chain@mailserver Fri Jan 02 00:00:00 2026',
			'X-Custody-Case-ID: 7',
			'X-Custody-Message-Count: 2',
			`X-Custody-Checksum: sha256:${'a'.repeat(64)}`,
			'X-Custody-Requested-At: 2026-01-02T00:00:00Z',
			'X-Custody-Message-IDs: 14,18',
			'',
			'',
		].join('\r\n'),
		'utf8',
	),
	...people
		.filter((row) => row.id !== 17)
		.map((row) =>
			Buffer.from(
				[
					`From ${row.from} Fri Jan 02 00:00:00 2026`,
					`Subject: ${row.subject}`,
					`X-Custody-Message-ID: ${row.id}`,
					`From: ${row.from}`,
					`To: ${row.mailbox}`,
					'Content-Type: text/plain; charset=UTF-8',
					'',
					`Synthetic bytes for ${row.id} · 一二三`,
					'',
				].join('\r\n'),
				'utf8',
			),
		),
]);
const json = (body: unknown, status = 200) => ({
	status,
	contentType: 'application/json',
	body: JSON.stringify(body),
});
const permissions = ['reports.read', 'mail.export', 'compliance.write'];
const data = {
	user_id: 7,
	email: ADMIN,
	account_type: 'member',
	display_name: 'Example',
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
			admin: { consoles: ['mail', 'system', 'auth', 'logs', 'access'], permissions },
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
type AdminHandler = (route: Route, url: URL, method: string) => Promise<boolean>;

async function installMocks(page: Page, baseURL: string | undefined, admin: AdminHandler) {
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
		if (method === 'GET' && path === '/auth/me') return route.fulfill(json(data));
		if (method === 'GET' && path === '/.well-known/jmap') return route.fulfill(json(caps));
		if (method === 'GET' && path === '/api/user/offline/caps') return route.fulfill(json({ allowed: false }));
		if (method === 'GET' && (path === '/api/user/vip-senders' || path === '/api/terms/pending'))
			return route.fulfill(json([]));
		if (method === 'GET' && path === '/api/admin/me/roles') return route.fulfill(json([]));
		if (method === 'GET' && path === '/api/me/approvals')
			return route.fulfill(json({ pendingForMe: [], myRequests: [] }));
		if (method === 'GET' && path === '/api/admin/queue/summary')
			return route.fulfill(json({ pending: 0, deferred: 0, bouncedToday: 0, stuck: 0, oldestMinutes: '0' }));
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

test.describe('Evidence review @admin', () => {
	test.describe.configure({ retries: 0 });
	test.use({ storageState: { cookies: [], origins: [] }, locale: 'en-US', serviceWorkers: 'block' });

	test.describe('ediscovery', () => {
		test.use({ viewport: { width: 390, height: 844 }, hasTouch: true });

		test('exports selected active-case messages', async ({ page, baseURL }) => {
			const counts = { loads: 0, polls: 0, holds: 0, exports: 0 };
			let submitted: SearchBody | undefined;
			await installMocks(page, baseURL, async (route, url, method) => {
				const path = url.pathname;
				if (path === '/api/admin/ediscovery/cases' && method === 'GET') {
					await route.fulfill(
						json([
							{ id: 7, name: 'January evidence', status: 'active' },
							{ id: 8, name: 'Sealed', status: 'closed' },
						]),
					);
					return true;
				}
				if (path === '/api/admin/ediscovery/search' && method === 'POST') {
					counts.loads += 1;
					submitted = route.request().postDataJSON() as SearchBody;
					expect(submitted).toMatchObject({
						caseId: 7,
						keywords: 'sample',
						dateFrom: '2026-11-01',
						dateTo: '2026-11-30',
					});
					await route.fulfill(json({ id: 9, status: 'pending' }, 202));
					return true;
				}
				if (path === '/api/admin/ediscovery/9' && method === 'GET') {
					counts.polls += 1;
					if (!submitted) throw new Error('Missing search payload');
					await route.fulfill(
						json({ search: { ...submitted, id: 9, status: 'complete', resultCount: 3 }, results: people }),
					);
					return true;
				}
				if (path === '/api/admin/ediscovery/hold' && method === 'POST') {
					counts.holds += 1;
					expect(route.request().postDataJSON()).toEqual({ ids: [14, 18] });
					expect(counts.holds).toBe(1);
					await route.fulfill(json({ held: 1, total: 2, legal_hold_objects: 0 }));
					return true;
				}
				if (path === '/api/admin/ediscovery/export' && method === 'GET') {
					counts.exports += 1;
					expect([...url.searchParams]).toEqual([
						['caseId', '7'],
						['ids', '14,18'],
					]);
					expect(counts.exports).toBe(1);
					await route.fulfill({
						status: 200,
						headers: {
							'content-type': 'application/mbox',
							'content-disposition': 'attachment; filename=ediscovery-20260102-000000.mbox',
							'content-length': String(exportFile.length),
						},
						body: exportFile,
					});
					return true;
				}
				return false;
			});
			await page.goto('/admin/ediscovery');
			const section = page.locator('.evidence');
			const caseSelect = section.getByRole('combobox');
			await expect(caseSelect.getByRole('option', { name: /January evidence/ })).toBeAttached();
			await expect(caseSelect.getByRole('option', { name: /Sealed/ })).toHaveCount(0);
			await caseSelect.selectOption('7');
			await expect(caseSelect).toHaveValue('7');
			const form = section.locator('form');
			await form.getByRole('searchbox').fill('sample');
			await form.getByLabel('Start date').fill('2026-11-01');
			await form.getByLabel('End date').fill('2026-11-30');
			await form.getByRole('button', { name: 'Search' }).tap();
			await expect(section.getByText(people[0].subject, { exact: true })).toBeVisible();
			await expect(section.getByRole('checkbox')).toHaveCount(4);
			const archive = section.getByRole('checkbox', { name: /Archive plan/ });
			const restricted = section.getByRole('checkbox', { name: /Restricted sample/ });
			const second = section.getByRole('checkbox', { name: /Second brief/ });
			const all = section.getByRole('checkbox', { name: 'Select all visible messages' });
			await archive.locator('..').tap();
			await expect(archive).toBeChecked();
			await expect(all).toHaveJSProperty('indeterminate', true);
			await second.locator('..').tap();
			await expect(second).toBeChecked();
			await expect(restricted).not.toBeChecked();
			const dialog = page.getByRole('dialog');
			const hold = section.getByRole('button', { name: 'Hold (2)' });
			await hold.tap();
			await expect(dialog).toBeVisible();
			await expect(dialog).toContainText(people[0].mailbox);
			await expect(dialog).toContainText(people[2].mailbox);
			await expect(dialog).not.toContainText(people[1].mailbox);
			await dialog.getByRole('button', { name: 'Cancel' }).tap();
			await expect(dialog).toBeHidden();
			expect(counts.holds).toBe(0);
			await hold.tap();
			await dialog.getByRole('button', { name: 'Place on hold' }).tap();
			await expect(section.getByText(/Held 1 of 2/)).toBeVisible();
			expect(counts.holds).toBe(1);
			await section.getByRole('button', { name: 'Export (2)' }).tap();
			await expect(dialog).toBeVisible();
			await expect(dialog).toContainText(people[0].subject);
			await expect(dialog).toContainText(people[2].mailbox);
			await expect(dialog).not.toContainText(people[1].subject);
			const fileEvent = page.waitForEvent('download');
			await dialog.getByRole('button', { name: 'Export', exact: true }).tap();
			const download = await fileEvent;
			try {
				expect(await download.failure()).toBeNull();
				expect(download.suggestedFilename()).toBe('ediscovery-20260102-000000.mbox');
				const stream = await download.createReadStream();
				if (!stream) throw new Error('Download stream unavailable');
				const chunks: Buffer[] = [];
				for await (const chunk of stream) chunks.push(Buffer.from(chunk));
				const bytes = Buffer.concat(chunks);
				expect(bytes.equals(exportFile)).toBe(true);
				const raw = bytes.toString('utf8');
				expect([...raw.matchAll(/^X-Custody-Message-ID: (\d+)\r?$/gm)].map((match) => match[1])).toEqual([
					'14',
					'18',
				]);
				expect(raw).not.toContain(people[1].subject);
			} finally {
				await download.delete();
			}
			expect(counts).toEqual({ loads: 1, polls: 1, holds: 1, exports: 1 });
		});
	});

	test.describe('content search', () => {
		test.use({ viewport: { width: 320, height: 640 } });

		test('shows receipt and reloads held record', async ({ page, baseURL }) => {
			const counts = { loads: 0, purges: 0 };
			let submitted: ContentSearchBody | undefined;
			await installMocks(page, baseURL, async (route, url, method) => {
				const path = url.pathname;
				if (path === '/api/admin/content-search/search' && method === 'POST') {
					counts.loads += 1;
					const body = route.request().postDataJSON() as ContentSearchBody;
					if (submitted !== undefined) expect(body).toEqual(submitted);
					else submitted = body;
					expect(body.keywords).toBe('sample');
					await route.fulfill(
						json(counts.loads === 1 ? { results: people, total: 3 } : { results: [people[1]], total: 1 }),
					);
					return true;
				}
				if (path === '/api/admin/content-search/delete' && method === 'POST') {
					counts.purges += 1;
					expect(counts.purges).toBe(1);
					expect(route.request().postDataJSON()).toEqual({
						ids: [14, 17, 18],
						reason: 'Synthetic review only',
					});
					await route.fulfill(json({ deleted: 1, held: 1, notFound: 1 }));
					return true;
				}
				return false;
			});
			await page.goto('/admin/content-search');
			const section = page.locator('.sj-content-search');
			await section.getByLabel('Keywords', { exact: true }).fill('sample');
			await section.getByRole('button', { name: 'Search' }).click();
			const table = section.locator('.evidence-rows');
			const text = (row: Row) => table.getByText(row.subject, { exact: true });
			await expect(text(people[0])).toBeVisible();
			await expect(text(people[1])).toBeVisible();
			await expect(text(people[2])).toBeVisible();
			const selectAll = table.getByRole('checkbox', { name: 'Select all visible messages' });
			await selectAll.focus();
			await page.keyboard.press('Space');
			await expect(selectAll).toBeChecked();
			const open = section.getByRole('button', { name: 'Delete selected (3)' });
			const dialog = page.getByRole('dialog');
			await open.click();
			await expect(dialog).toBeVisible();
			await dialog.getByRole('button', { name: 'Cancel' }).click();
			await expect(dialog).toBeHidden();
			expect(counts.purges).toBe(0);
			await open.click();
			await expect(dialog).toBeVisible();
			await dialog.getByLabel(/Reason/).fill('Synthetic review only');
			await dialog.getByRole('button', { name: 'Confirm delete', exact: true }).click();
			const receipt = dialog.locator('.sj-receipt');
			await expect(receipt).toBeVisible();
			await expect(receipt.locator('p')).toHaveText([
				'Deleted 1 message.',
				'1 message skipped (on litigation hold).',
				'1 message not found.',
			]);
			await expect.poll(() => counts.loads).toBe(2);
			await dialog.getByRole('button', { name: 'Done', exact: true }).click();
			await expect(dialog).toBeHidden();
			await expect(text(people[1])).toBeVisible();
			await expect(text(people[0])).toHaveCount(0);
			await expect(text(people[2])).toHaveCount(0);
			await expect(table.getByRole('checkbox')).toHaveCount(2);
			await expect(table.getByRole('checkbox').last()).not.toBeChecked();
			expect(counts.purges).toBe(1);
			expect(counts.loads).toBe(2);
		});
	});
});
