import { test, expect } from './fixtures/test';

test('Offline cache policy resumes a persisted native mailbox cursor on an allowed link @user', async ({ page }) => {
	const syncCalls: Record<string, unknown>[] = [];
	await page.addInitScript(() => {
		sessionStorage.setItem('linkCost', 'metered');
		const db = {
			isOpen: async () => true,
			migrateStore: async (app: string, target: number) => {
				if (app !== 'mail' || target !== 3) throw new Error('unexpected mail migration');
				sessionStorage.setItem('mailSchema', String(target));
				return { version: target };
			},
			query: async (_app: string, sql: string) => {
				if (sql.includes('WHERE job_id = ?')) return [{
					job_id: 'sync-mail:42', account_id: '42', coalescing_key: 'sync-mail:42', trigger_generation: 1,
					state: 'queued', work_class: 'background', checkpoint_version: 1,
					checkpoint_cursor: 'days:30:delta:state:10', step_kind: 'delta', attempts: 0,
				}];
				return [];
			},
			transactionBatch: async (_app: string, statements: { sql: string; params: unknown[] }[]) => {
				for (const statement of statements) {
					if (statement.sql.includes('SET checkpoint_version')) sessionStorage.setItem('cursor', String(statement.params[1]));
				}
				return 1;
			},
		};
		Object.defineProperty(window, 'setjoinNative', { value: {
			version: 2, capabilities: ['mailDb'], db,
			secureStore: { get: async () => null }, deviceProof: async () => null,
			networkCost: async () => {
				sessionStorage.setItem('costObserved', 'true');
				return sessionStorage.getItem('linkCost');
			},
		} });
	});
	await page.routeWebSocket(/\/jmap\/ws/, () => {});
	await page.route(/^https?:\/\/[^/]+\/(auth|api|jmap)\b/, route => route.fulfill({ json: {} }));
	await page.route('**/auth/me', route => route.fulfill({ json: {
		user_id: 7, is_admin: false, email: 'sync@test.local', display_name: 'Sync', has_mailbox: true, delegates: [],
	} }));
	await page.route('**/.well-known/jmap', route => route.fulfill({ json: {
		apiUrl: '/jmap', accounts: { '42': { name: 'Sync', isPersonal: true } },
		primaryAccounts: { 'urn:ietf:params:jmap:mail': '42' }, capabilities: {},
		effectiveCapabilities: {
			apps: { mail: true }, features: {}, offline: {
				allowed: true, approvalState: 'approved', maxOfflineDays: 30,
				syncQoS: { schemaVersion: 1, backgroundAllowed: true,
					requested: { backgroundSyncEnabled: true, automaticNetwork: 'any', attachmentPrefetch: 'never' },
					effective: { automaticNetwork: 'unmetered', attachmentPrefetch: 'never' }, sources: {} },
			},
		},
	} }));
	await page.route(/\/jmap(?:\/api)?$/, async route => {
		if (route.request().method() !== 'POST') return route.fallback();
		const payload = route.request().postDataJSON() as { methodCalls: [string, Record<string, unknown>, string][] };
		const methodResponses = payload.methodCalls.map(([method, args, call]) => {
			if (method === 'Email/changes') {
				syncCalls.push(args);
				return [method, {
					accountId: '42', oldState: '10', newState: '11', hasMoreChanges: false,
					created: [], updated: [], destroyed: [],
				}, call];
			}
			return [method, { accountId: '42', list: [], ids: [] }, call];
		});
		await route.fulfill({ json: { methodResponses } });
	});
	await page.goto('/apps');
	await expect.poll(() => page.evaluate(() => sessionStorage.getItem('costObserved'))).toBe('true');
	expect(await page.evaluate(() => sessionStorage.getItem('cursor'))).toBeNull();
	expect(syncCalls).toEqual([]);
	await page.evaluate(() => {
		sessionStorage.setItem('linkCost', 'unmetered');
		window.dispatchEvent(new Event('focus'));
	});
	await expect.poll(() => page.evaluate(() => sessionStorage.getItem('cursor'))).toBe('days:30:delta:state:11');
	expect(await page.evaluate(() => sessionStorage.getItem('mailSchema'))).toBe('3');
	expect(syncCalls).toContainEqual({ accountId: '42', sinceState: '10', maxChanges: 64 });
});
