import { test, expect } from './fixtures/test';
import {
	HANDOFF_URL,
	HANDOFF_POST_URL,
	HANDOFF_HTML,
	HANDOFF_BLANK_HTML,
	CURRENT_RESPONSE_HEADERS,
	HISTORICAL_RESPONSE_HEADERS,
	HISTORICAL_OBSOLETE_CSP,
	EXPECTED_CORRECTED_CSP,
	EXPECTED_REFERRER_POLICY,
	HISTORICAL_REFLECTED_XSS_CONSOLE,
	HISTORICAL_REFERRER_CONSOLE,
} from './fixtures/handoffDocument';
import type { BrowserContext, Page } from './fixtures/test';

// M9 CSP confirmation — live browser proof that the SvelteKit <meta> CSP locks
// script-src to hashes WITHOUT breaking hydration.
//
// What the meta governs: a <meta> CSP only applies to content AFTER it, and
// SvelteKit injects it after app.html's pre-paint theme <script>. So the meta
// hash-locks the inline hydration bootstrap + anything the app injects at runtime
// (the real XSS surface); the pre-paint theme script is governed by the gateway
// response-header CSP. The live gateway run checks that header too; the standalone
// static build deliberately has no response header and checks the meta policy only.
// This test therefore checks the properties that matter:
//   1. The served meta CSP's script-src has NO 'unsafe-inline' (teeth: re-adding it
//      to svelte.config.js makes this fail) and DOES pin a sha256 hash.
//   2. The app boots UNDER that strict meta: the hash-locked inline bootstrap
//      executed ⇔ it imported the entry modules (/_app/immutable/entry/*.js). If the
//      bootstrap hash were wrong/missing the bootstrap would be blocked and nothing
//      would load.
// Assertions use the raw response + network events, not page.evaluate, which is
// unreliable here (the standalone build has no backend → the SPA auth flow spins).
//
// Run standalone (static build, no backend): npm run build && npm run test:e2e:csp
// Also runs in the full e2e harness (playwright.config.ts) against the live gateway.

test.describe('CSP — script-src hash lockdown (M9)', () => {
	test('meta locks script-src to hashes and the app still boots', async ({ page }) => {
		const entryModules: number[] = [];
		page.on('response', (res) => {
			if (/\/_app\/immutable\/entry\/.*\.js(\?|$)/.test(res.url())) entryModules.push(res.status());
		});
		// Keep the no-backend SPA from spinning on session probes.
		await page.route(/\/(\.well-known\/jmap|jmap(\/|$)|auth\/)/, (route) =>
			route.fulfill({ status: 401, contentType: 'application/json', body: '{}' }).catch(() => {}),
		);

		const resp = await page.goto('/', { waitUntil: 'domcontentloaded', timeout: 15_000 });
		expect(resp, 'navigation response').toBeTruthy();

		// 1) The served meta CSP hash-locks script-src — no 'unsafe-inline', has a hash.
		const html = await resp!.text();
		const meta = html.match(/http-equiv="content-security-policy"\s+content="([^"]*)"/i)?.[1] ?? '';
		const scriptSrc = meta.match(/script-src([^;]*)/)?.[1] ?? '';
		expect(scriptSrc, `meta CSP had no script-src directive; meta="${meta}"`).not.toBe('');
		expect(scriptSrc, `meta script-src must not allow unsafe-inline: "${scriptSrc}"`).not.toContain(
			'unsafe-inline',
		);
		expect(scriptSrc, `meta script-src must pin a sha256 hash: "${scriptSrc}"`).toContain('sha256-');

		// A static http.server cannot provide the gateway's defense-in-depth
		// header. The live browser lane sets this switch and must fail if the
		// browser-visible response did not carry the real header.
		const gatewayCsp = resp!.headers()['content-security-policy'] ?? '';
		if (process.env.E2E_CSP_REQUIRE_GATEWAY_HEADER === '1' || gatewayCsp !== '') {
			const gatewayScriptSrc = gatewayCsp.match(/script-src([^;]*)/)?.[1] ?? '';
			expect(gatewayCsp, 'gateway response must carry Content-Security-Policy').not.toBe('');
			expect(gatewayScriptSrc, `gateway CSP had no script-src directive: "${gatewayCsp}"`).not.toBe('');
			expect(gatewayScriptSrc, `gateway CSP must retain same-origin scripts: "${gatewayScriptSrc}"`).toContain(
				"'self'",
			);
			expect(
				gatewayScriptSrc,
				`gateway CSP must retain the Meet WASM allowance: "${gatewayScriptSrc}"`,
			).toContain('wasm-unsafe-eval');
		}

		// 2) The hash-locked inline bootstrap executed under that meta → entry
		//    modules loaded (200). A blocked bootstrap imports nothing.
		await expect
			.poll(() => entryModules.filter((status) => status === 200).length, {
				timeout: 15_000,
				message: 'SvelteKit entry module never loaded — bootstrap may be CSP-blocked',
			})
			.toBeGreaterThan(0);
		const loaded = entryModules.filter((s) => s === 200);
		expect(
			loaded.length,
			`SvelteKit entry module never loaded — bootstrap may be CSP-blocked. statuses: ${entryModules.join(', ') || '(none)'}`,
		).toBeGreaterThan(0);

		// 3) Drive P3 loopback delta (spec §8.2, locked minimal): the served meta
		//    still carries media-src's 127.0.0.1 token, and script-src is unaffected
		//    (still no 'unsafe-inline', still hash-locked) — the delta is media-src
		//    (+ connect-src blob:) only, never a regression to the M9 lockdown.
		const mediaSrc = meta.match(/media-src([^;]*)/)?.[1] ?? '';
		expect(mediaSrc, `meta CSP media-src must carry the Drive loopback: "${mediaSrc}"`).toContain(
			'http://127.0.0.1:*',
		);
		expect(scriptSrc, `meta script-src regressed after the Drive P3 delta: "${scriptSrc}"`).not.toContain(
			'unsafe-inline',
		);
	});
});

const HANDOFF_POST_BODY = 'SAMLRequest=sample-request&RelayState=sample-state';

async function routeHandoffDocument(
	context: BrowserContext,
	headers: Record<string, string>,
	body: string,
	posts?: string[],
): Promise<string[]> {
	const unexpected: string[] = [];
	let gets = 0;
	context.on('page', () => unexpected.push('new page'));
	await context.routeWebSocket('**/*', async (socket) => {
		unexpected.push('socket');
		await socket.close();
	});
	await context.route('**/*', async (route) => {
		const request = route.request();
		if (request.method() === 'GET' && request.url() === HANDOFF_URL && ++gets === 1) {
			await route.fulfill({
				status: 200,
				headers,
				contentType: 'text/html; charset=utf-8',
				body,
			});
			return;
		}
		if (body === HANDOFF_HTML && request.method() === 'POST' && request.url() === HANDOFF_POST_URL) {
			const fields = await request.allHeaders();
			if (fields['content-type'] !== 'application/x-www-form-urlencoded') unexpected.push('media type');
			const expectedReferer = headers === HISTORICAL_RESPONSE_HEADERS ? HANDOFF_URL : undefined;
			if (fields.referer !== expectedReferer) unexpected.push('referrer');
			const submitted = request.postData();
			await route.fulfill({ status: 204 });
			if (posts) posts.push(submitted === HANDOFF_POST_BODY ? HANDOFF_POST_BODY : 'different fields');
			return;
		}
		unexpected.push('unmatched request');
		await route.abort('blockedbyclient');
	});
	return unexpected;
}

function consoleErrorReceipt(page: Page): string[] {
	const errors: string[] = [];
	page.on('download', () => errors.push('download'));
	page.on('worker', () => errors.push('worker'));
	page.on('console', (message) => {
		if (message.type() === 'error') errors.push(message.text());
	});
	return errors;
}

function expectCorrectedHandoffHeaders(headers: Record<string, string>): void {
	expect(headers['content-security-policy']).toBe(EXPECTED_CORRECTED_CSP);
	expect(headers['referrer-policy']).toBe(EXPECTED_REFERRER_POLICY);
}

function expectHistoricalHandoffHeaders(headers: Record<string, string>): void {
	expect(headers['content-security-policy']).toBe(HISTORICAL_OBSOLETE_CSP);
	expect(headers['referrer-policy']).toBeUndefined();
}

function expectHistoricalConsoleReceipt(errors: readonly string[]): void {
	expect(errors).toHaveLength(2);
	expect(errors.filter((text) => HISTORICAL_REFLECTED_XSS_CONSOLE.test(text))).toHaveLength(1);
	expect(errors.filter((text) => HISTORICAL_REFERRER_CONSOLE.test(text))).toHaveLength(1);
}

async function expectHandoffForm(
	page: Page,
	javaScriptEnabled: boolean,
	posts: readonly string[],
): Promise<void> {
	const button = page.locator('#SAMLSubmitButton');
	await expect(button).toHaveCount(1);
	if (javaScriptEnabled) {
		await expect.poll(() => [...posts]).toEqual([HANDOFF_POST_BODY]);
		expect([...posts]).toEqual([HANDOFF_POST_BODY]);
		await expect(button).toHaveCSS('visibility', 'hidden');
	} else {
		expect([...posts]).toEqual([]);
		await expect(button).toBeVisible();
		await page.keyboard.press('Tab');
		await expect(button).toBeFocused();
		await page.keyboard.press('Enter');
		await expect.poll(() => [...posts]).toEqual([HANDOFF_POST_BODY]);
	}
	await expect(page.locator('input[name=SAMLRequest]')).toHaveValue('sample-request');
	await expect(page.locator('input[name=RelayState]')).toHaveValue('sample-state');
	expect(posts).toEqual([HANDOFF_POST_BODY]);
}

function defineUserHandoffTests(javaScriptEnabled: boolean): void {
	const mode = javaScriptEnabled ? 'JS on' : 'JS off';

	test(`candidate handoff page presents corrected policy and form (${mode})`, async ({ context, page }) => {
		const errors = consoleErrorReceipt(page);
		const posts: string[] = [];
		const unexpected = await routeHandoffDocument(context, CURRENT_RESPONSE_HEADERS, HANDOFF_HTML, posts);
		// The page submits while parsing. Wait for the document commit, then the exact form receipt.
		const response = await page.goto(HANDOFF_URL, { waitUntil: 'commit' });
		if (!response) throw new Error('Handoff navigation returned no response');
		expectCorrectedHandoffHeaders(response.headers());
		await expectHandoffForm(page, javaScriptEnabled, posts);
		expect(unexpected).toEqual([]);
		expect(errors).toEqual([]);
	});

	test(`candidate blank control keeps corrected policy and no diagnostics (${mode})`, async ({ context, page }) => {
		const errors = consoleErrorReceipt(page);
		const unexpected = await routeHandoffDocument(context, CURRENT_RESPONSE_HEADERS, HANDOFF_BLANK_HTML);
		const response = await page.goto(HANDOFF_URL, { waitUntil: 'domcontentloaded' });
		if (!response) throw new Error('Blank control navigation returned no response');
		expectCorrectedHandoffHeaders(response.headers());
		await expect(page.locator('body')).toBeEmpty();
		expect(unexpected).toEqual([]);
		expect(errors).toEqual([]);
	});

	test(`historical obsolete header records exact two console errors on handoff page (${mode})`, async ({
		context,
		page,
		allowExpectedErrors,
	}) => {
		allowExpectedErrors(
			{
				reason: 'historical obsolete reflected-xss CSP directive',
				consoleError: HISTORICAL_REFLECTED_XSS_CONSOLE,
			},
			{
				reason: 'historical obsolete referrer CSP directive',
				consoleError: HISTORICAL_REFERRER_CONSOLE,
			},
		);
		const errors = consoleErrorReceipt(page);
		const posts: string[] = [];
		const unexpected = await routeHandoffDocument(context, HISTORICAL_RESPONSE_HEADERS, HANDOFF_HTML, posts);
		// The page submits while parsing. Wait for the document commit, then the exact form receipt.
		const response = await page.goto(HANDOFF_URL, { waitUntil: 'commit' });
		if (!response) throw new Error('Historical handoff navigation returned no response');
		expectHistoricalHandoffHeaders(response.headers());
		await expectHandoffForm(page, javaScriptEnabled, posts);
		await expect.poll(() => errors.length).toBe(2);
		expectHistoricalConsoleReceipt(errors);
		expect(unexpected).toEqual([]);
	});

	test(`historical obsolete header records exact two console errors on blank control (${mode})`, async ({
		context,
		page,
		allowExpectedErrors,
	}) => {
		allowExpectedErrors(
			{
				reason: 'historical obsolete reflected-xss CSP directive',
				consoleError: HISTORICAL_REFLECTED_XSS_CONSOLE,
			},
			{
				reason: 'historical obsolete referrer CSP directive',
				consoleError: HISTORICAL_REFERRER_CONSOLE,
			},
		);
		const errors = consoleErrorReceipt(page);
		const unexpected = await routeHandoffDocument(context, HISTORICAL_RESPONSE_HEADERS, HANDOFF_BLANK_HTML);
		const response = await page.goto(HANDOFF_URL, { waitUntil: 'domcontentloaded' });
		if (!response) throw new Error('Historical blank navigation returned no response');
		expectHistoricalHandoffHeaders(response.headers());
		await expect(page.locator('body')).toBeEmpty();
		await expect.poll(() => errors.length).toBe(2);
		expectHistoricalConsoleReceipt(errors);
		expect(unexpected).toEqual([]);
	});
}

test.describe('@user SAML handoff document response compatibility', () => {
	test.describe('JavaScript enabled', () => {
		test.use({ storageState: { cookies: [], origins: [] }, serviceWorkers: 'block', javaScriptEnabled: true });
		defineUserHandoffTests(true);

		test('candidate policy permits only the registered continuation script', async ({ context, page, allowExpectedErrors }) => {
			const refusal = "Executing inline script violates the following Content Security Policy directive 'script-src 'sha256-AjPdJSbZmeWHnEc5ykvJFay8FTWeTeRbs9dutfZ0HqE=''. Either the 'unsafe-inline' keyword, a hash ('sha256-SFayaTHMzzBlyTKfsyjbb40l4vn60wQM9T3US14aZkA='), or a nonce ('nonce-...') is required to enable inline execution. The action has been blocked.";
			allowExpectedErrors({ consoleError: refusal, reason: 'Inert unregistered script must be refused' });
			const errors = consoleErrorReceipt(page);
			const marker = '<!DOCTYPE html><html><body><script>document.title="unexpected";</script></body></html>';
			const unexpected = await routeHandoffDocument(context, CURRENT_RESPONSE_HEADERS, marker);
			const response = await page.goto(HANDOFF_URL, { waitUntil: 'domcontentloaded' });
			if (!response) throw new Error('No policy control document');
			expectCorrectedHandoffHeaders(response.headers());
			await expect.poll(() => errors.length).toBe(1);
			expect(errors).toEqual([refusal]);
			await expect(page).toHaveTitle('');
			expect(unexpected).toEqual([]);
		});
	});
	test.describe('JavaScript disabled', () => {
		test.use({ storageState: { cookies: [], origins: [] }, serviceWorkers: 'block', javaScriptEnabled: false });
		defineUserHandoffTests(false);
	});
});
