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
						admin: {
							consoles: ['access', 'logs'],
							permissions: ['roles.manage', 'audit.read', 'access.policy_read', 'access.policy_write'],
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
				limit: 25,
				offset: 0,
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

async function installInboxCommandBarMocks(
	page: Page,
	options: {
		extendedInbox?: boolean;
		secondInboxMessage?: boolean;
		tour?: boolean;
		locale?: 'en' | 'zh' | 'de';
		theme?: 'light' | 'dark';
		otherMailbox?: boolean;
		trashFixture?: 'label' | 'missing' | 'message';
		failSaveSearchOnce?: boolean;
		emailSetGate?: Promise<void>;
	} = {},
) {
	await page.addInitScript(({ tour, locale, theme }) => {
		localStorage.setItem('locale', locale);
		if (theme) localStorage.setItem('sj-theme', theme);
		if (tour) localStorage.removeItem('sj-welcome-tour:admin@test.local');
		else localStorage.setItem('sj-welcome-tour:admin@test.local', '1');
		localStorage.removeItem('density');
	}, { tour: options.tour ?? false, locale: options.locale ?? 'en', theme: options.theme });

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
				accounts: {
					// Server account ids are canonical positive int64; All Mail's online
					// primary guard validates this before reading.
					1: { name: 'admin@test.local', isPersonal: true, accountCapabilities: {} },
					...(options.extendedInbox ? {
						shared: {
							name: 'support@example.test', isPersonal: false, isReadOnly: true,
							accountCapabilities: { 'urn:setjoin:params:jmap:mail': { delegateGrants: ['read'] } },
						},
					} : {}),
				},
				primaryAccounts: { 'urn:ietf:params:jmap:mail': '1' },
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

	const writes: string[] = [];
	const updates: Record<string, Record<string, unknown>>[] = [];
	const destroys: string[] = [];
	const queries: Record<string, unknown>[] = [];
	const drafts: Record<string, unknown>[] = [];
	const searches = [{ id: 'ss1', name: 'Inbox reports', query: 'subject:reports', position: 0 }];
	const savedSearchSets: Array<{ name: string; query: string }> = [];
	let failSaveSearchSet = options.failSaveSearchOnce ?? false;
	const mailboxIds: Record<string, boolean> = { mb1: true };
	if (options.trashFixture === 'label') mailboxIds.mb5 = true;
	const mockedEmail = {
		id: 'e-739',
		threadId: 't-739',
		mailboxIds,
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
	const inboxMessages = [mockedEmail];
	if (options.secondInboxMessage) {
		inboxMessages.push({ ...mockedEmail, id: 'e-740', threadId: 't-740', subject: 'Travel receipts', preview: '' });
	}
	const trashedEmail = {
		...mockedEmail,
		id: 'e-trash',
		threadId: 't-trash',
		mailboxIds: { mb2: true },
		subject: 'Trash folder sample',
	};

	await page.route(/\/auth\/me\/dlp-check(?:\?|$)/, (route) => route.fulfill({ json: { violated: false } }));
	await page.route(/\/auth\/me\/mailtips(?:\?|$)/, (route) => route.fulfill({ json: { warnings: [] } }));

	await page.route(/^https?:\/\/[^/]+\/jmap(?:\?|$)/, async (route) => {
		const reqBody = route.request().postDataJSON() as { methodCalls?: Array<[string, Record<string, unknown>, string]> } | null;
		const calls = reqBody?.methodCalls ?? [];
		const methodResponses: Array<[string, Record<string, unknown>, string]> = [];
		for (const [name, _args, callId] of calls) {
			if (name === 'Mailbox/get' || name === 'Mailbox/query') {
				const list = [
					{ id: 'mb1', name: 'Inbox', role: 'inbox', totalEmails: inboxMessages.length, unreadEmails: 0 },
					...(options.trashFixture === 'missing' ? [] : [
						{ id: 'mb2', name: 'Trash', role: 'trash', totalEmails: options.trashFixture === 'message' ? 1 : 0, unreadEmails: 0 },
					]),
					{ id: 'mb3', name: 'Archive', role: 'archive', totalEmails: 0, unreadEmails: 0 },
					...(options.otherMailbox ? [{ id: 'mb6', name: 'Other', role: null, totalEmails: 0, unreadEmails: 0 }] : []),
					...(options.extendedInbox
						? [
								{ id: 'mb4', name: 'Drafts', role: 'drafts', totalEmails: 0, unreadEmails: 0 },
								{ id: 'mb5', name: 'Finance', role: null, totalEmails: 0, unreadEmails: 0 },
							]
						: []),
				];
				const result = name === 'Mailbox/get' ? { list } : {
					ids: list.map(folder => folder.id), position: 0, total: list.length,
				};
				methodResponses.push([name, { accountId: _args.accountId, state: 's1', ...result }, callId]);
			} else if (name === 'SavedSearch/list' && options.extendedInbox) {
				const listArgs = _args as { accountId: string };
				methodResponses.push([
					name,
					{
						accountId: listArgs.accountId,
						state: 's1',
						list: searches,
					},
					callId,
				]);
			} else if (name === 'SavedSearch/set' && options.extendedInbox) {
				const set = _args as { name: string; query: string; accountId: string };
				savedSearchSets.push({ name: set.name, query: set.query });
				if (failSaveSearchSet) {
					failSaveSearchSet = false;
					methodResponses.push(['error', { type: 'serverFail', description: 'Temporary save failure' }, callId]);
				} else {
					const created = { id: 'ss' + (searches.length + 1), name: set.name, query: set.query, position: searches.length };
					searches.push(created);
					methodResponses.push([name, { accountId: set.accountId, created }, callId]);
				}
			} else if (name === 'Email/query' && options.extendedInbox) {
				queries.push(_args);
				const filter = _args.filter as { inMailbox?: string; subject?: string } | undefined;
				const ids = filter?.inMailbox === 'mb4' ? drafts.map((draft) => draft.id)
					: filter?.inMailbox === 'mb2' && options.trashFixture === 'message' ? [trashedEmail.id]
						: filter?.subject || filter?.inMailbox === 'mb5' ? [] : inboxMessages.map((email) => email.id);
				methodResponses.push([name, { accountId: _args.accountId, ids, total: ids.length, position: 0 }, callId]);
			} else if (name === 'Email/get' && options.extendedInbox) {
				const ids = _args.ids as string[];
				const list = [...inboxMessages, ...(options.trashFixture === 'message' ? [trashedEmail] : []), ...drafts].filter((email) => ids.includes(String(email.id)));
				methodResponses.push([name, { accountId: _args.accountId, list, state: 's1' }, callId]);
			} else if (name === 'Email/set' && options.extendedInbox) {
				writes.push(name);
				const destroy = _args.destroy as string[] | undefined;
				if (destroy?.length) destroys.push(...destroy);
				const update = _args.update as Record<string, Record<string, unknown>> | undefined;
				if (options.trashFixture && update && Object.keys(update).length > 0 && _args.accountId === '1') {
					updates.push(update);
					const updated = Object.fromEntries(Object.keys(update).map((id) => [id, null]));
					methodResponses.push([name, { accountId: '1', updated }, callId]);
					continue;
				}
				const create = _args.create as Record<string, { subject: string; bodyValues: { text: { value: string } } }>;
				const draft = create?.['draft-1'];
				if (!draft || _args.accountId !== '1') {
					methodResponses.push(['error', { type: 'forbidden' }, callId]);
					continue;
				}
				const id = 'draft-' + (drafts.length + 1);
				const bodyText = draft.bodyValues.text.value;
				drafts.push({ ...mockedEmail, ...draft, id, threadId: id, bodyText, preview: bodyText, keywords: { $draft: true, $seen: true } });
				await options.emailSetGate;
				methodResponses.push([name, { accountId: '1', created: { 'draft-1': { id } } }, callId]);
			} else if (name === 'EmailSubmission/set' && options.extendedInbox) {
				writes.push(name);
				methodResponses.push(['error', { type: 'forbidden' }, callId]);
			} else if (name === 'MailWork/get' && options.extendedInbox) {
				methodResponses.push([name, { accountId: _args.accountId, list: [] }, callId]);
			} else if (name === 'Email/query') {
				methodResponses.push([name, { accountId: _args.accountId, ids: ['e-739'], total: 1, position: 0 }, callId]);
			} else if (name === 'Email/get') {
				methodResponses.push([name, { accountId: _args.accountId, list: [mockedEmail], state: 's1' }, callId]);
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
	return { writes, updates, destroys, queries, drafts, searches, savedSearchSets };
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
			const q = parsed.searchParams.get('q');
			const since = parsed.searchParams.get('since');

			if (since === '24h' && !gated24hOnce) {
				gated24hOnce = true;
				mark24hGateReady?.();
				await gate24hRelease;
			}

			if (q === '203.0.113.5') {
				return route.fulfill({
					status: 200,
					contentType: 'application/json',
					body: JSON.stringify({
						rows: [
							{
								sourceIp: '203.0.113.5',
								targetUsername: 'bob@test.local',
								protocol: 'smtp',
								outcome: 'captcha_needed',
								failureReason: 'rate_limit',
								geoCountry: 'DE',
								occurredAt: NOW,
							},
						],
						total: 1,
						limit: Number(parsed.searchParams.get('limit')),
						offset: Number(parsed.searchParams.get('offset')),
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
							outcome: 'threat_blocked',
							failureReason: 'bad_password',
							geoCountry: 'US',
							occurredAt: NOW,
						},
						{
							sourceIp: '198.51.100.8',
							targetUsername: 'carol@test.local',
							protocol: 'https',
							outcome: 'captcha_needed',
							failureReason: 'captcha_failed',
							geoCountry: 'GB',
							occurredAt: NOW,
						},
					],
					total: 2,
					limit: Number(parsed.searchParams.get('limit')),
					offset: Number(parsed.searchParams.get('offset')),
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
		await expect(liveStatus).toContainText('This page: 1 shown · 1 loaded · 1 matching · Last 24h');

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

type Box = { x: number; y: number; width: number; height: number };
type Locator = ReturnType<Page['locator']>;
type InboxControlGeometry = {
	compose: Box;
	sortSelect: Box;
	sortWrap: Box;
	sortCaret: Box;
	sortDirection: Box;
	tabs: { flat: Box; threaded: Box };
	quickFilters: Record<string, Box>;
};

const QUICK_FILTER_LABELS = ['Unread', 'Flagged', 'Attachments', 'To me'] as const;

async function requiredBox(locator: Locator, label: string): Promise<Box> {
	const box = await locator.boundingBox();
	if (box === null) throw new Error(`Expected a bounding box for ${label}`);
	return box;
}

function intersects(a: Box, b: Box) {
	return a.x < b.x + b.width && b.x < a.x + a.width && a.y < b.y + b.height && b.y < a.y + a.height;
}

async function measureInboxControls(page: Page, label: string): Promise<InboxControlGeometry> {
	const coarse = await page.evaluate(() => window.matchMedia('(pointer: coarse)').matches);
	expect(coarse, `${label}: coarse pointer media`).toBe(true);

	const compose = page.getByRole('button', { name: 'Compose', exact: true });
	await expect(compose, `${label}: Compose button`).toBeVisible();

	const sort = page.getByRole('combobox', { name: 'Sort by', exact: true });
	await expect(sort, `${label}: sort field`).toBeVisible();
	await expect(sort, `${label}: native sort select`).toHaveClass(/\bsj-inbox__sort\b/);
	const sortWrap = page.locator('.sj-inbox__topbar .sj-select-wrap');
	const sortCaret = sortWrap.locator('.sj-select-caret');
	await expect(sortCaret, `${label}: sort caret`).toBeVisible();

	const direction = page.getByRole('button', { name: /ascending|descending/i });
	await expect(direction, `${label}: sort direction`).toBeVisible();

	const flatTab = page.getByRole('tab', { name: 'Flat', exact: true });
	const threadedTab = page.getByRole('tab', { name: 'Threaded', exact: true });
	await expect(flatTab, `${label}: Flat tab`).toBeVisible();
	await expect(threadedTab, `${label}: Threaded tab`).toBeVisible();

	const quickFilters: Record<string, Box> = {};
	for (const name of QUICK_FILTER_LABELS) {
		const chip = page.getByRole('button', { name, exact: true });
		await chip.scrollIntoViewIfNeeded();
		await expect(chip, `${label}: ${name} quick filter`).toBeVisible();
		const chipBox = await requiredBox(chip, `${label}: ${name} quick filter`);
		expect(chipBox.height, `${label}: ${name} touch target height`).toBeGreaterThanOrEqual(44);
		expect(chipBox.width).toBeGreaterThanOrEqual(44);
		quickFilters[name] = chipBox;
	}

	const sortSelectBox = await requiredBox(sort, `${label}: sort field`);
	const sortWrapBox = await requiredBox(sortWrap, `${label}: sort wrapper`);
	const sortCaretBox = await requiredBox(sortCaret, `${label}: sort caret`);
	expect(sortCaretBox.x).toBeGreaterThanOrEqual(sortSelectBox.x);
	expect(sortCaretBox.y).toBeGreaterThanOrEqual(sortSelectBox.y);
	expect(sortCaretBox.x + sortCaretBox.width).toBeLessThanOrEqual(sortSelectBox.x + sortSelectBox.width);
	expect(sortCaretBox.y + sortCaretBox.height).toBeLessThanOrEqual(sortSelectBox.y + sortSelectBox.height);

	const geometry: InboxControlGeometry = {
		compose: await requiredBox(compose, `${label}: Compose`),
		sortSelect: sortSelectBox,
		sortWrap: sortWrapBox,
		sortCaret: sortCaretBox,
		sortDirection: await requiredBox(direction, `${label}: sort direction`),
		tabs: {
			flat: await requiredBox(flatTab, `${label}: Flat tab`),
			threaded: await requiredBox(threadedTab, `${label}: Threaded tab`),
		},
		quickFilters,
	};

	const controls = [geometry.compose, geometry.sortSelect, geometry.sortDirection, geometry.tabs.flat, geometry.tabs.threaded];
	for (const [i, box] of controls.entries()) {
		expect(box.x).toBeGreaterThanOrEqual(0);
		expect(box.x + box.width).toBeLessThanOrEqual(page.viewportSize()!.width);
		expect(controls.slice(i + 1).some((other) => intersects(box, other))).toBe(false);
	}
	// Compare quick filters in the same scroll position, independently of which were brought into view.
	const chips = await page.locator('.sj-inbox__chip').evaluateAll((nodes) =>
		nodes.map((node) => node.getBoundingClientRect().toJSON() as Box),
	);
	expect(chips).toHaveLength(4);
	for (const [i, chip] of chips.entries()) {
		expect(chips.slice(i + 1).some((other) => intersects(chip, other))).toBe(false);
	}
	await sort.selectOption('subject');
	await expect(sort, `${label}: selected sort field`).toHaveValue('subject');

	const initialDirection = await direction.evaluate(
		(el) => el.getAttribute('aria-label') ?? el.textContent ?? '',
	);
	await direction.click();
	const expectedDirection = initialDirection.toLowerCase().includes('ascending')
		? /descending/i
		: /ascending/i;
	await expect(direction, `${label}: toggled sort direction`).toHaveAccessibleName(
		expectedDirection,
	);

	await flatTab.click();
	await expect(flatTab).toHaveAttribute('aria-selected', 'true');
	await threadedTab.click();
	await expect(threadedTab, `${label}: selected Threaded tab`).toHaveAttribute(
		'aria-selected',
		'true',
	);

	return geometry;
}

test.describe('Inbox navigation and editing (#902) @admin', () => {
	test.use({
		storageState: { cookies: [], origins: [] },
		reducedMotion: 'reduce',
		serviceWorkers: 'block',
		hasTouch: true,
	});

	type InboxCopy = { label: string; hint: string; flat: string; threaded: string; empty: string; focused: string; other: string };
	const copy: Record<'en' | 'zh' | 'de', InboxCopy> = {
		en: { label: 'Search mail', hint: 'Try tag:finance or from:mark', flat: 'Flat', threaded: 'Threaded', empty: 'Select an email to read', focused: 'Focused', other: 'Other' },
		zh: { label: '搜索邮件', hint: '试试 tag:finance 或 from:mark', flat: '单封', threaded: '会话', empty: '选择一封邮件阅读', focused: '重点', other: '其他' },
		de: { label: 'E-Mails durchsuchen', hint: 'Beispiele für die Suche sind tag:finance und from:mark', flat: 'Einzeln', threaded: 'Gruppiert', empty: 'Wählen Sie eine E-Mail zum Lesen', focused: 'Relevant', other: 'Sonstige' },
	};
	const renderedContrast = (locator: Locator, pseudo: string | null = null) => locator.evaluate((el, pseudo) => {
		const rgba = (value: string) => {
			const [r = 0, g = 0, b = 0, a = 1] = (value.match(/[\d.]+/g) ?? []).map(Number);
			return { r, g, b, a };
		};
		const fg = rgba(getComputedStyle(el, pseudo).color);
		let node: Element | null = el;
		let bg: ReturnType<typeof rgba> | undefined;
		while (node) {
			const c = rgba(getComputedStyle(node).backgroundColor);
			if (c.a === 1) { bg = c; break; }
			node = node.parentElement;
		}
		if (!bg) throw new Error('No opaque backing surface');
		const rendered = { r: fg.r * fg.a + bg.r * (1 - fg.a), g: fg.g * fg.a + bg.g * (1 - fg.a), b: fg.b * fg.a + bg.b * (1 - fg.a) };
		const channel = (v: number) => { const s = v / 255; return s <= 0.04045 ? s / 12.92 : ((s + 0.055) / 1.055) ** 2.4; };
		const lum = (c: { r: number; g: number; b: number }) => 0.2126 * channel(c.r) + 0.7152 * channel(c.g) + 0.0722 * channel(c.b);
		const a = lum(rendered), b = lum(bg);
		return (Math.max(a, b) + 0.05) / (Math.min(a, b) + 0.05);
	}, pseudo);

	for (const locale of ['en', 'zh', 'de'] as const) {
		for (const theme of ['light', 'dark'] as const) {
			test('checks the ' + locale + ' search and filters in ' + theme, async ({ page }, info) => {
				await page.setViewportSize({ width: 390, height: 844 });
				await installInboxCommandBarMocks(page, { extendedInbox: true, locale, theme, otherMailbox: true });
				await page.goto('/inbox');
				const labels = copy[locale];
				const input = page.getByRole('textbox', { name: labels.label, exact: true });
				const caption = page.getByText(labels.label, { exact: true });
				const hint = page.getByText(labels.hint, { exact: true });
				await expect(input).toBeVisible();
				await expect(page.getByRole('tab', { name: labels.focused, exact: true })).toBeVisible();
				await expect(page.getByRole('tab', { name: labels.other, exact: true })).toBeVisible();
				await expect(page.getByRole('tab', { name: labels.flat, exact: true })).toBeVisible();
				await expect(page.getByRole('tab', { name: labels.threaded, exact: true })).toBeVisible();
				expect(await page.locator('html').getAttribute('data-theme')).toBe(theme === 'dark' ? 'dark' : null);
				const ratios = [await renderedContrast(input, '::placeholder')];
				await input.fill('from:mark');
				for (const width of [390, 1280]) {
					await page.setViewportSize({ width, height: 844 });
					await expect(caption).toBeVisible();
					await expect(hint).toBeVisible();
					await expect(hint).toHaveCSS('user-select', 'text');
					await expect(input).toHaveAccessibleDescription(labels.hint);
					ratios.push(await renderedContrast(caption), await renderedContrast(hint));
				}
				const empty = page.getByText(labels.empty, { exact: true });
				await expect(empty).toBeVisible();
				ratios.push(await renderedContrast(empty));
				for (const ratio of ratios) expect(ratio).toBeGreaterThanOrEqual(4.5);
				await info.attach('contrast-' + locale + '-' + theme, { body: JSON.stringify(ratios), contentType: 'application/json' });
				const results = await new AxeBuilder({ page })
					.include('.sj-inbox__topbar').include('.sj-inbox__chips')
					.withTags(WCAG_TAGS).analyze();
				expect(results.violations.filter((v) => FAILING_IMPACTS.has(v.impact ?? ''))).toEqual([]);
				await page.emulateMedia({ forcedColors: 'active' });
				await expectVisibleFocusOutline(page, input);
			});
		}
	}

	test('keeps the focused subject visible in a short grid after ArrowDown and repeated End', async ({ page }) => {
		await page.setViewportSize({ width: 1440, height: 900 });
		await installInboxCommandBarMocks(page, { extendedInbox: true, secondInboxMessage: true });
		await page.goto('/inbox');
		await page.getByRole('tab', { name: 'Flat', exact: true }).click();
		const grid = page.getByRole('grid', { name: 'Messages' });
		const subjects = grid.locator('.sj-mailrow__subject');
		await expect(subjects).toHaveText(['Quarterly planning', 'Travel receipts']);
		await subjects.first().focus();

		// Constrain only the list, keeping the wide layout and the real touch targets.
		await grid.evaluate((node) => { node.style.flex = '0 0 40px'; });
		const last = grid.locator('[data-vindex="1"]');
		const sender = last.locator('.sj-person-card__trigger');
		await expect(sender).toHaveAttribute('tabindex', '-1');
		expect((await requiredBox(sender, 'Sender')).height).toBeGreaterThanOrEqual(44);

		const checkSubject = async () => {
			const subject = subjects.last();
			await expect(subject).toBeFocused();
			await expect(subject).toHaveAttribute('tabindex', '0');
			await expect(last).toHaveAttribute('aria-selected', 'true');
			const viewport = await requiredBox(grid, 'Messages');
			const button = await requiredBox(subject, 'Travel receipts');
			expect(viewport.height).toBe(40);
			expect(button.height).toBeGreaterThan(0);
			expect(button.y).toBeGreaterThanOrEqual(viewport.y);
			expect(button.y + button.height).toBeLessThanOrEqual(viewport.y + viewport.height);
			return grid.evaluate((node) => node.scrollTop);
		};

		await page.keyboard.press('ArrowDown');
		const offset = await checkSubject();
		expect(offset).toBeGreaterThan(0);
		await page.keyboard.press('End');
		expect(await checkSubject()).toBe(offset);
		await page.keyboard.press('End');
		expect(await checkSubject()).toBe(offset);
	});

	test.describe('Desktop sidebar rows', () => {
		test.use({ hasTouch: false });

		test('keeps hidden tag and saved-search actions on the folder row height', async ({ page }) => {
			await page.setViewportSize({ width: 1440, height: 900 });
			await installInboxCommandBarMocks(page, { extendedInbox: true });
			await page.goto('/inbox');
			const sidebar = page.getByRole('navigation', { name: 'Mail folders' });
			const folder = sidebar.getByRole('button', { name: 'Drafts', exact: true });
			await expect(folder).toBeVisible();
			const height = (await requiredBox(folder, 'Drafts')).height;
			expect(height).toBe(30);
			for (const [rowClass, action] of [
				['.sj-mail-sidebar__tag-row', 'Edit label'],
				['.sj-mail-sidebar__saved-row', 'Delete saved search'],
			]) {
				const row = sidebar.locator(rowClass);
				const button = row.getByRole('button', { name: action });
				await expect(button).toHaveCSS('opacity', '0');
				expect((await requiredBox(row, action)).height).toBe(height);
				await row.hover();
				await expect(button).toHaveCSS('opacity', '1');
				expect((await requiredBox(row, action)).height).toBe(height);
			}
		});
	});

	for (const width of [320, 360, 390, 768, 1279, 1280]) {
		test('keeps folders, tags, saved searches and authorized shared mail accessible at ' + width, async ({ page }, info) => {
			await page.setViewportSize({ width, height: 860 });
			const { queries, writes } = await installInboxCommandBarMocks(page, { extendedInbox: true });
			await page.goto('/inbox');
			await expect(page.getByText('Quarterly planning').first()).toBeVisible();
			const controls = await measureInboxControls(page, String(width));
			await info.attach('controls-' + width, { body: JSON.stringify(controls), contentType: 'application/json' });
			await info.attach('inbox-' + width, { body: await page.screenshot(), contentType: 'image/png' });
			const compact = width < 1280;
			const opener = page.getByRole('button', { name: /^Mail folders, / });
			const sidebar = page.getByRole('navigation', { name: 'Mail folders' });
			const drawer = page.getByRole('dialog', { name: 'Mail folders' });
			await expect(opener).toHaveCount(compact ? 1 : 0);
			for (const destination of ['Drafts', 'Finance', 'Inbox reports', 'support@example.test']) {
				if (compact) {
					await opener.tap();
					await expect(drawer).toBeVisible();
				}
				const row = sidebar.getByRole('button', { name: destination, exact: true });
				await row.tap();
				await expect(drawer).toHaveCount(0);
				if (destination === 'support@example.test') {
					await expect(page.locator('.sj-inbox__shared-strip')).toContainText('support@example.test');
					await expect.poll(() => queries.at(-1)?.accountId).toBe('shared');
					await expect(page.getByRole('button', { name: 'Compose', exact: true })).toBeDisabled();
				} else {
					if (compact) await expect(opener).toHaveText(destination);
					else await expect(row).toHaveAttribute('aria-current', 'true');
					if (destination === 'Inbox reports') {
						await expect(page.getByRole('textbox', { name: 'Search mail' })).toHaveValue('subject:reports');
						await expect(page.getByText('No matching messages')).toBeVisible();
						await page.getByRole('button', { name: 'Clear search' }).tap();
						await expect(page.getByText('Quarterly planning').first()).toBeVisible();
					} else {
						const id = destination === 'Drafts' ? 'mb4' : 'mb5';
						await expect.poll(() => queries.at(-1)?.filter).toMatchObject({ inMailbox: id });
					}
				}
			}
			const work = page.getByRole('group', { name: 'Filter by work status' });
			await work.getByRole('button', { name: 'Done' }).tap();
			await expect(page.locator('.sj-inbox__work-summary')).toHaveText('Done');
			await expect(page.locator('.sj-inbox__work-summary')).toBeInViewport({ ratio: 1 });
			await page.getByRole('button', { name: 'Clear work filter' }).tap();
			await expect(work.getByRole('button', { name: 'All' })).toHaveAttribute('aria-pressed', 'true');
			expect(writes).toEqual([]);
			expect(await page.evaluate(() => document.documentElement.scrollWidth)).toBeLessThanOrEqual(width);
		});
	}

	test('clears zero-result searches and quick filters on mailbox Back and Forward', async ({ page }) => {
		await page.setViewportSize({ width: 1440, height: 900 });
		const { queries, writes } = await installInboxCommandBarMocks(page, { extendedInbox: true });
		await page.goto('/inbox');
		const result = page.getByText('Quarterly planning', { exact: true });
		const search = page.getByRole('textbox', { name: 'Search mail', exact: true });
		const chips = page.getByRole('group', { name: 'Quick filters' });
		const flagged = chips.getByRole('button', { name: 'Flagged' });
		const empty = page.getByText(/^No matches\./);
		const expectCleanInbox = async (accountId: '1' | 'shared') => {
			await expect.poll(() => queries.at(-1)?.accountId).toBe(accountId);
			await expect(result).toBeVisible();
			await expect(search).toHaveValue('');
			await expect(empty).toHaveCount(0);
			await expect(chips).toHaveCount(accountId === '1' ? 1 : 0);
			expect(queries.at(-1)?.filter).not.toHaveProperty('subject');
			expect(queries.at(-1)?.filter).not.toHaveProperty('hasKeyword');
		};

		await expect(result).toBeVisible();
		await search.fill('subject:absent is:flagged');
		await search.press('Enter');
		await expect(empty).toBeVisible();
		await expect(flagged).toHaveAttribute('aria-pressed', 'true');
		await page.getByRole('navigation', { name: 'Mail folders' })
			.getByRole('button', { name: 'support@example.test', exact: true }).tap();
		await expectCleanInbox('shared');

		await page.goBack();
		await expectCleanInbox('1');
		await expect(flagged).toHaveAttribute('aria-pressed', 'false');
		await search.fill('subject:missing is:unread');
		await search.press('Enter');
		await expect(empty).toBeVisible();
		await page.goForward();
		await expectCleanInbox('shared');
		expect(writes).toEqual([]);
	});

	test('moves an ordinary labeled message to Trash without submission or destroy', async ({ page }) => {
		await page.setViewportSize({ width: 1440, height: 800 });
		const { writes, updates, destroys } = await installInboxCommandBarMocks(page, { extendedInbox: true, trashFixture: 'label' });
		await page.goto('/inbox');
		await page.getByText('Quarterly planning').first().click();
		const toolbar = page.getByRole('toolbar', { name: 'Message actions' });
		await expect(toolbar).toBeVisible();
		await toolbar.getByRole('button', { name: /move to trash/i }).tap();
		await expect(page.getByText('Conversation moved to Trash', { exact: true }).first()).toBeVisible();
		expect(updates).toHaveLength(1);
		expect(updates).toEqual([{ 'e-739': { mailboxIds: { mb2: true, mb5: true } } }]);
		expect(writes).toEqual(['Email/set']);
		expect(destroys).toEqual([]);
	});

	test('omits invalid Trash actions and ignores the trash shortcut in Trash at 390', async ({ page }) => {
		await page.setViewportSize({ width: 390, height: 860 });
		const { writes, updates } = await installInboxCommandBarMocks(page, { extendedInbox: true, trashFixture: 'message' });
		await page.goto('/inbox');
		await page.getByRole('button', { name: /^Mail folders, / }).tap();
		await page.getByRole('navigation', { name: 'Mail folders' }).getByRole('button', { name: 'Trash', exact: true }).tap();
		await page.getByText('Trash folder sample').first().tap();
		const toolbar = page.getByRole('toolbar', { name: 'Message actions' });
		await expect(toolbar).toBeVisible();
		const invalid = /delete permanently|move to trash/i;
		await expect(toolbar.getByRole('button', { name: invalid })).toHaveCount(0);
		const overflow = toolbar.getByRole('button', { name: /more/i }).first();
		if (await overflow.count()) {
			await overflow.tap();
			await expect(toolbar.getByRole('button', { name: invalid })).toHaveCount(0);
			await expect(page.getByRole('menuitem', { name: invalid })).toHaveCount(0);
			await page.keyboard.press('Escape');
		}
		await page.keyboard.press('#');
		const feedback = page.getByText('This message is already in Trash', { exact: true });
		await expect(feedback).toBeVisible();
		await expect(feedback).toBeInViewport({ ratio: 1 });
		await page.locator('.sj-inbox-error').getByRole('button', { name: 'Dismiss' }).tap();
		await expect(feedback).toHaveCount(0);
		expect(writes).toEqual([]);
		expect(updates).toEqual([]);
	});

	test('does not dispatch a move when the Trash destination is missing', async ({ page }) => {
		await page.setViewportSize({ width: 1440, height: 800 });
		const { writes, updates } = await installInboxCommandBarMocks(page, { extendedInbox: true, trashFixture: 'missing' });
		await page.goto('/inbox');
		await page.getByText('Quarterly planning').first().click();
		const toolbar = page.getByRole('toolbar', { name: 'Message actions' });
		await expect(toolbar).toBeVisible();
		const move = toolbar.getByRole('button', { name: /move to trash/i });
		await move.tap();
		await expect(page.getByText('No Trash mailbox is available').first()).toBeVisible();
		await page.keyboard.press('#');
		expect(writes).toEqual([]);
		expect(updates).toEqual([]);
	});


	test('saves a search at a narrow width after Escape, failure and retry', async ({ page }) => {
		await page.setViewportSize({ width: 390, height: 860 });
		const { writes, searches, savedSearchSets } = await installInboxCommandBarMocks(page, { extendedInbox: true, failSaveSearchOnce: true });
		await page.goto('/inbox');
		await expect(page.getByText('Quarterly planning').first()).toBeVisible();
		const query = 'subject:quarterly';
		const name = 'Quarterly saved';
		await page.getByRole('textbox', { name: 'Search mail' }).fill(query);
		await page.getByRole('button', { name: 'Save search', exact: true }).tap();
		const dialog = page.getByRole('dialog', { name: 'Save search' });
		await expect(dialog).toBeVisible();
		const nameInput = dialog.getByRole('textbox', { name: 'Name this saved search' });
		await expect(nameInput).toBeVisible();
		await expect(dialog.getByRole('button', { name: 'Cancel', exact: true })).toBeVisible();
		await nameInput.press('Escape');
		await expect(dialog).toHaveCount(0);
		await page.getByRole('button', { name: 'Save search', exact: true }).tap();
		await expect(dialog).toBeVisible();
		await expect(dialog.getByRole('button', { name: 'Save', exact: true })).toBeDisabled();
		await nameInput.fill(name);
		await expect(dialog.getByRole('button', { name: 'Save', exact: true })).toBeEnabled();
		await nameInput.press('Enter');
		await expect(dialog.getByRole('alert')).toHaveText('Temporary save failure');
		await expect(dialog.getByRole('button', { name: 'Save', exact: true })).toHaveCount(0);
		const retry = dialog.getByRole('button', { name: 'Retry', exact: true });
		await expect(retry).toBeVisible();
		await expect(nameInput).toHaveValue(name);
		await expect(dialog).toContainText(query);
		expect(savedSearchSets).toEqual([{ name, query }]);
		await retry.tap();
		await expect(dialog).toHaveCount(0);
		expect(savedSearchSets).toEqual([{ name, query }, { name, query }]);
		expect(searches.filter((search) => search.name === name)).toHaveLength(1);
		expect(writes).not.toContain('Email/set');
		await page.getByRole('textbox', { name: 'Search mail' }).fill('other');
		const opener = page.getByRole('button', { name: 'Mail folders, Inbox', exact: true });
		await opener.tap();
		const sidebar = page.getByRole('navigation', { name: 'Mail folders' });
		const saved = sidebar.getByRole('button', { name, exact: true });
		await expect(saved).toHaveCount(1);
		await expect(saved).toBeVisible();
		await saved.tap();
		await expect(page.getByRole('textbox', { name: 'Search mail' })).toHaveValue(query);
	});

	test('points to the visible menu and compose controls after resize and keeps Skip separate', async ({ page }, info) => {
		await installInboxCommandBarMocks(page, { extendedInbox: true, tour: true });
		await page.setViewportSize({ width: 320, height: 844 });
		await page.goto('/inbox');
		const tour = page.locator('[data-tour-step]');
		for (const step of ['apps', 'compose', 'search', 'organize']) {
			await expect(tour).toHaveAttribute('data-tour-step', step);
			for (const width of [320, 768, 1280, 390]) {
				await page.setViewportSize({ width, height: 844 });
				const target = page.locator('[aria-describedby~="sj-tour-body"]:not([data-tour-step])');
				await expect.poll(async () => {
					const anchor = await target.boundingBox();
					const ring = await page.locator('.sj-tour-ring').boundingBox();
					return anchor && ring && Math.abs(anchor.x - ring.x - 6) < 1 &&
						Math.abs(anchor.y - ring.y - 6) < 1 && Math.abs(anchor.width - ring.width + 12) < 1 &&
						Math.abs(anchor.height - ring.height + 12) < 1;
				}).toBe(true);
				await expect(tour).toHaveAttribute('data-tour-state', 'settled');
				await expect(tour).toBeInViewport({ ratio: 1 });
				const skip = await requiredBox(tour.getByRole('button', { name: 'Skip' }), 'Skip');
				expect(skip.width).toBeGreaterThanOrEqual(44);
				expect(skip.height).toBeGreaterThanOrEqual(44);
				expect(intersects(skip, await requiredBox(tour.getByRole('heading'), 'Heading'))).toBe(false);
				const card = await requiredBox(tour, step);
				expect(intersects(card, await requiredBox(target, step))).toBe(false);
				if (step === 'organize') {
					const row = await requiredBox(page.locator('[data-tour="organize"]'), 'Message row');
					expect(intersects(card, row)).toBe(false);
				}
				if (width === 390) await info.attach(step, { body: await page.screenshot(), contentType: 'image/png' });
			}
			if (step === 'organize') {
				await expect(tour).toContainText('Open a message');
				await expect(page.locator('.sj-mailrow__subject[aria-describedby~="sj-tour-body"]')).toHaveCount(1);
			}
			await tour.getByRole('button', { name: /^(Next|Next instead|Done)$/ }).tap();
		}
		await expect(page.getByText(/Open the command palette .*Show welcome tour/).first()).toBeVisible();
		await page.keyboard.press('Control+k');
		await page.getByRole('dialog').getByRole('combobox').fill('tour');
		await page.getByRole('option', { name: /Show welcome tour/ }).tap();
		await expect(tour).toHaveAttribute('data-tour-step', 'apps');
	});

	test('keeps a typed horizontal rule open when the subject is the only text', async ({ page }) => {
		await page.setViewportSize({ width: 390, height: 844 });
		const { writes } = await installInboxCommandBarMocks(page, { extendedInbox: true });
		await page.goto('/inbox');
		await page.getByRole('button', { name: 'Compose', exact: true }).tap();
		const compose = page.getByTestId('compose-screen');
		await compose.getByLabel('Subject').fill('Section break');
		const body = compose.locator('.tiptap-editor');
		await body.pressSequentially('---');
		await expect(body.locator('hr')).toHaveCount(1);
		await compose.getByRole('button', { name: 'Close', exact: true }).tap();
		const prompt = page.getByRole('dialog', { name: 'Unsaved draft' });
		await prompt.getByRole('button', { name: 'Save and close' }).tap();
		await expect(prompt.getByRole('alert')).toContainText('could not be saved');
		await prompt.getByRole('button', { name: 'Keep editing' }).tap();
		await expect(body.locator('hr')).toHaveCount(1);
		await expect(compose.getByLabel('Subject')).toHaveValue('Section break');
		expect(writes).toEqual([]);
	});

	test('protects two live drafts, saves the first and reopens the confirmed draft in compose', async ({ page }) => {
		await page.setViewportSize({ width: 1280, height: 844 });
		const { writes, drafts } = await installInboxCommandBarMocks(page, { extendedInbox: true });
		const subject = 'Synthetic draft persistence';
		const body = 'Synthetic body persists after discard and save.';
		const prompt = page.getByRole('dialog', { name: 'Unsaved draft' });
		await page.goto('/inbox');
		await page.getByRole('button', { name: 'Compose', exact: true }).click();
		const firstCompose = page.getByTestId('compose-screen');
		await expect(firstCompose).toBeVisible();
		await firstCompose.getByLabel('Subject').fill(subject);
		await firstCompose.locator('.tiptap-editor').fill(body);
		await page.keyboard.press('Escape');
		await expect(prompt).toBeVisible();
		await prompt.getByRole('button', { name: 'Minimize' }).click();
		await expect(firstCompose).toBeHidden();
		await expect(page.getByTestId('compose-pill')).toBeVisible();

		await page.getByRole('button', { name: 'Compose', exact: true }).click();
		const secondCompose = page.locator('[data-testid="compose-screen"]:visible');
		await expect(secondCompose).toBeVisible();
		await secondCompose.getByLabel('Subject').fill('Synthetic draft to discard');
		await secondCompose.locator('.tiptap-editor').fill('Synthetic body to discard.');
		await secondCompose.getByRole('button', { name: 'Close', exact: true }).click();
		await expect(prompt).toBeVisible();
		await prompt.getByRole('button', { name: 'Discard changes' }).click();
		await expect(page.locator('[data-testid="compose-screen"]:visible')).toHaveCount(0);
		await expect(page.getByTestId('compose-pill')).toBeVisible();

		await page.getByTestId('compose-pill').click();
		const restoredCompose = page.locator('[data-testid="compose-screen"]:visible');
		await expect(restoredCompose).toBeVisible();
		await expect(restoredCompose.getByLabel('Subject')).toHaveValue(subject);
		await expect(restoredCompose.locator('.tiptap-editor')).toHaveText(body);

		expect(writes).toEqual([]);
		const emailSetResponse = page.waitForResponse((response) => {
			if (response.request().method() !== 'POST' || !/\/jmap(?:\?|$)/.test(response.url())) return false;
			const requestBody = response.request().postDataJSON() as {
				methodCalls?: Array<[string, unknown, unknown]>;
			} | null;
			return requestBody?.methodCalls?.some(([name]) => name === 'Email/set') ?? false;
		});
		await page.keyboard.press('Escape');
		await expect(prompt).toBeVisible();
		await prompt.getByRole('button', { name: 'Save and close' }).click();
		const emailSetAck = await emailSetResponse;
		expect(emailSetAck.ok()).toBe(true);
		await expect(page.locator('[data-testid="compose-screen"]:visible')).toHaveCount(0);
		await expect(page.getByTestId('compose-pill')).toHaveCount(0);
		expect(drafts).toEqual([expect.objectContaining({
			subject, bodyText: body, mailboxIds: { mb4: true }, from: [{ email: 'admin@test.local' }],
		})]);
		expect(writes).toEqual(['Email/set']);

		await page.setViewportSize({ width: 390, height: 844 });
		await page.getByRole('button', { name: 'Mail folders, Inbox' }).click();
		const folders = page.getByRole('dialog', { name: 'Mail folders' });
		await expect(folders).toBeVisible();
		await folders.getByText('Drafts').click();
		const savedRow = page.getByText(subject, { exact: true }).first();
		await expect(savedRow).toBeVisible();
		await savedRow.click();
		await expect(restoredCompose.getByLabel('Subject')).toHaveValue(subject);
		await expect(restoredCompose.locator('.tiptap-editor')).toHaveText(body);
		expect(writes).toEqual(['Email/set']);
	});

	test('keeps the draft prompt escapable while save is deferred and leaves the editor usable', async ({ page }) => {
		await page.setViewportSize({ width: 390, height: 844 });
		const subject = 'Synthetic deferred draft', body = 'Synthetic draft stays editable.';
		let releaseEmailSet!: () => void;
		const emailSetGate = new Promise<void>((resolve) => { releaseEmailSet = resolve; });
		const { writes, drafts } = await installInboxCommandBarMocks(page, {
			extendedInbox: true,
			emailSetGate,
		});
		await page.goto('/inbox');
		await page.getByRole('button', { name: 'Compose', exact: true }).tap();
		const compose = page.getByTestId('compose-screen');
		await compose.getByLabel('Subject').fill(subject);
		const editor = compose.locator('.tiptap-editor');
		await editor.fill(body);
		await compose.getByRole('button', { name: 'Close', exact: true }).tap();
		const prompt = page.getByRole('dialog', { name: 'Unsaved draft' });
		await expect(prompt).toBeVisible();
		// Measure the interactive state after the dialog's 0.98 entry transform.
		await expect(prompt).toHaveCSS('transform', 'none');
		const hits: Box[] = [];
		for (const name of ['Save and close', 'Keep editing', 'Minimize', 'Discard changes']) {
			const action = prompt.getByRole('button', { name, exact: true });
			const box = await requiredBox(action, name);
			expect(box.height).toBeGreaterThanOrEqual(44);
			expect(box.width).toBeGreaterThanOrEqual(44);
			expect(hits.some((other) => intersects(box, other))).toBe(false);
			hits.push(box);
		}
		const emailSetResponse = page.waitForResponse((response) => response.request().method() === 'POST' &&
			/\/jmap(?:\?|$)/.test(response.url()) &&
			((response.request().postDataJSON() as { methodCalls?: Array<[string, unknown, unknown]> } | null)?.methodCalls
				?.some(([name]) => name === 'Email/set') ?? false));
		try {
			await prompt.getByRole('button', { name: 'Save and close' }).tap();
			await expect(prompt.getByRole('status')).toHaveText('Saving draft…');
			await expect.poll(() => writes.length).toBe(1);
			await expect(prompt.getByRole('button', { name: 'Keep editing' })).toBeEnabled();
			await prompt.getByRole('button', { name: 'Keep editing' }).tap();
			await expect(prompt).toHaveCount(0);
			await expect(compose).toBeVisible();
			await expect(compose.getByLabel('Subject')).toHaveValue(subject);
			await expect(editor).toHaveText(body);
			await expect(compose.getByRole('button', { name: 'Discard', exact: true })).toBeDisabled();
		} finally {
			releaseEmailSet();
		}
		const emailSetAck = await emailSetResponse;
		expect(emailSetAck.ok()).toBe(true);
		await expect(compose.getByText('Draft saved', { exact: true })).toBeVisible();
		await expect(editor).toHaveText(body);
		await expect(editor).toBeEditable();
		expect(writes).toEqual(['Email/set']);
		expect(drafts).toHaveLength(1);
		expect(drafts[0]).toEqual(expect.objectContaining({ subject, bodyText: body }));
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
		await page.addInitScript(() => {
			const tracker = { started: 0, parsed: 0 };
			(window as typeof window & { __approvalsReads?: typeof tracker }).__approvalsReads = tracker;
			const originalFetch = window.fetch.bind(window);
			window.fetch = async (input: string | URL | Request, init?: RequestInit) => {
				const url = typeof input === 'string' ? input : input instanceof URL ? input.href : input.url;
				const approvals = new URL(url, location.href).pathname === '/api/me/approvals';
				if (approvals) tracker.started += 1;
				const response = await originalFetch(input, init);
				if (approvals) {
					const json = response.json.bind(response);
					response.json = async () => {
						const value = await json();
						tracker.parsed += 1;
						return value;
					};
				}
				return response;
			};
		});
		const reads = () => page.evaluate(() => {
			const state = (window as typeof window & { __approvalsReads?: { started: number; parsed: number } }).__approvalsReads;
			return state ? { started: state.started, parsed: state.parsed } : { started: 0, parsed: 0 };
		});
		const { initial, after } = teamRequests();
		const command = Promise.withResolvers<void>();
		const poll = Promise.withResolvers<void>();
		const writes: unknown[] = [];
		let done = false;
		await teamPage(page, baseURL, 'approvals', async (method, path, body) => {
			if (method === 'GET' && path === '/api/me/approvals') return { json: done ? after : initial };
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
		const pendingTab = page.getByRole('tab', { name: /Pending/ });
		const railApprovals = page.getByRole('button', { name: /^Approvals/ });
		await expect(page.getByRole('option')).toHaveCount(2);
		await expect(pendingTab.locator('.tab__count')).toHaveText('2');
		await expect(railApprovals).toHaveAccessibleName('Approvals, 2 pending');
		await expect(railApprovals.locator('.sj-rail-badge')).toHaveText('2');
		await expect(page.getByText('Self control')).toHaveCount(0);
		const comment = page.getByRole('textbox', { name: 'Comment' });
		await second.click();
		await comment.fill('Keep the second draft');
		await first.click();
		await comment.fill('First decision');
		// Flush the initial lazy rail-badge probes before arming the stale poll gate.
		await page.clock.runFor(2_000);
		await expect.poll(async () => {
			const state = await reads();
			return state.parsed === state.started;
		}).toBe(true);
		const pollHeld = Promise.withResolvers<void>();
		await page.route((url) => url.pathname === '/api/me/approvals', async (route) => {
			if (route.request().method() !== 'GET') return route.fallback();
			if (done) return route.fulfill({ json: after });
			pollHeld.resolve();
			await poll.promise;
			return route.fulfill({ json: initial, headers: { 'x-approvals-stale': '1' } });
		});
		await page.clock.fastForward(60_000);
		await pollHeld.promise;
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
		const staleReads = await reads();
		const staleResponse = page.waitForResponse((response) =>
			response.url().endsWith('/api/me/approvals') &&
			response.headers()['x-approvals-stale'] === '1');
		poll.resolve();
		const response = await staleResponse;
		expect(response.status()).toBe(200);
		await response.finished();
		// Wait for the page-side body parse and its follow-up microtasks/render
		// before asserting the stale read was ignored.
		await expect.poll(async () => {
			const state = await reads();
			return state.parsed >= staleReads.started;
		}).toBe(true);
		await page.evaluate(() => new Promise<void>((resolve) => queueMicrotask(() => queueMicrotask(() => resolve()))));
		await expect(first).toHaveCount(0);
		await expect(page.getByRole('option')).toHaveCount(1);
		await expect(pendingTab.locator('.tab__count')).toHaveText('1');
		await expect(railApprovals).toHaveAccessibleName('Approvals, 1 pending');
		await expect(railApprovals.locator('.sj-rail-badge')).toHaveText('1');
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
