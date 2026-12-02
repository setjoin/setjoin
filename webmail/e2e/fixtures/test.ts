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

type FailClosedFixtures = {
	_errorGuard: ErrorGuard;
	allowExpectedErrors: (...rules: ExpectedErrorRule[]) => void;
};

const attachedPagesByGuard = new WeakMap<ErrorGuard, WeakSet<Page>>();

function attachErrorGuardToPage(targetPage: Page, guard: ErrorGuard): void {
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

export const test = base.extend<FailClosedFixtures>({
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
