import { dirname, join } from 'node:path';
import {
	test as base,
	expect,
	chromium,
	request,
	type APIRequestContext,
	type Browser,
	type BrowserContext,
	type Locator,
	type Page,
	type Request,
	type Response,
	type Route,
	type TestInfo,
} from '@playwright/test';
import {
	createErrorGuard,
	type ErrorGuard,
	type ExpectedErrorRule,
} from './error-guard';
import { AUTH_FILE_ADMIN, WORKER_USERS, workerAuthFile } from './test-data';
import { requireDisposableStack, withLivePolicies } from './live-policies';

// Derive webmail root from Playwright's project testDir (<webmail>/e2e) to stay CJS/ESM neutral.

export interface WorkerUser {
	index: number;
	email: string;
	password: string;
	authFile: string;
}

type FailClosedFixtures = {
	_errorGuard: ErrorGuard;
	allowExpectedErrors: (...rules: ExpectedErrorRule[]) => void;
	workerUser: WorkerUser;
};

function isExplicitEmptyStorageState(state: unknown): boolean {
	if (!state || typeof state !== 'object') return false;
	const candidate = state as { cookies?: unknown[]; origins?: unknown[] };
	return (
		Array.isArray(candidate.cookies) &&
		candidate.cookies.length === 0 &&
		Array.isArray(candidate.origins) &&
		candidate.origins.length === 0
	);
}

const attachedPagesByGuard = new WeakMap<ErrorGuard, WeakSet<Page>>();

export function attachErrorGuardToPage(targetPage: Page, guard: ErrorGuard): void {
	let attached = attachedPagesByGuard.get(guard);
	if (!attached) {
		attached = new WeakSet<Page>();
		attachedPagesByGuard.set(guard, attached);
	}
	if (attached.has(targetPage)) return;
	attached.add(targetPage);

	targetPage.on('pageerror', (error) => {
		guard.onPageError(error);
	});
	targetPage.on('response', (response) => {
		guard.onResponse({
			status: response.status(),
			url: response.url(),
			method: response.request().method(),
		});
	});
	targetPage.on('requestfailed', (failedRequest) => {
		guard.onRequestFailed({
			url: failedRequest.url(),
			method: failedRequest.method(),
			errorText: failedRequest.failure()?.errorText ?? 'unknown',
		});
	});
	targetPage.on('console', (message) => {
		guard.onConsole({
			type: message.type(),
			text: message.text(),
			locationUrl: message.location()?.url,
		});
	});
}

export const test = base.extend<FailClosedFixtures, { _livePolicies: void }>({
	_livePolicies: [
		async ({}, use, workerInfo) => {
			const access = process.env.E2E_CA_LIVE === '1';
			const device = process.env.E2E_DEVICE_LOCKDOWN === '1';
			if ((!access && !device) || workerInfo.project.name !== 'chromium') return use();

			const baseURL = workerInfo.project.use.baseURL;
			if (!baseURL) throw new Error('Missing live policy gateway');
			requireDisposableStack(baseURL, workerInfo.config.workers);
			const api = await request.newContext({
				baseURL,
				storageState: join(dirname(workerInfo.project.testDir), AUTH_FILE_ADMIN),
			});
			try {
				await withLivePolicies(api, access, use);
			} finally {
				await api.dispose();
			}
		},
		{ scope: 'worker', auto: true },
	],
	_errorGuard: [
		async ({}, use, testInfo) => {
			const guard = createErrorGuard();
			await use(guard);
			const testPassed = testInfo.status === 'passed' && testInfo.errors.length === 0;
			guard.assertClean({ testPassed });
		},
		{ auto: true },
	],

	allowExpectedErrors: async ({ _errorGuard }, use) => {
		await use((...rules: ExpectedErrorRule[]) => {
			_errorGuard.allow(...rules);
		});
	},

	workerUser: async ({}, use, testInfo) => {
		const entry = WORKER_USERS[testInfo.parallelIndex % WORKER_USERS.length];
		await use({
			index: entry.index,
			email: entry.email,
			password: entry.password,
			authFile: workerAuthFile(entry.index),
		});
	},

	storageState: async ({ storageState }, use, testInfo) => {
		if (testInfo.project.name === 'user-parallel' && !isExplicitEmptyStorageState(storageState)) {
			const entry = WORKER_USERS[testInfo.parallelIndex % WORKER_USERS.length];
			const webmailRoot = dirname(testInfo.project.testDir);
			await use(join(webmailRoot, workerAuthFile(entry.index)));
			return;
		}
		await use(storageState);
	},

	context: async ({ context, _errorGuard }, use) => {
		for (const existingPage of context.pages()) {
			attachErrorGuardToPage(existingPage, _errorGuard);
		}
		const onPage = (newPage: Page) => {
			attachErrorGuardToPage(newPage, _errorGuard);
		};
		context.on('page', onPage);
		try {
			await use(context);
		} finally {
			context.off('page', onPage);
		}
	},

	page: async ({ page, _errorGuard }, use) => {
		attachErrorGuardToPage(page, _errorGuard);
		await use(page);
	},
});

export {
	expect,
	chromium,
	request,
	type APIRequestContext,
	type Browser,
	type BrowserContext,
	type ExpectedErrorRule,
	type Locator,
	type Page,
	type Request,
	type Response,
	type Route,
	type TestInfo,
};
