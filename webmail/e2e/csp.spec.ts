import { readFile } from 'node:fs/promises';
import { resolve } from 'node:path';
import { test, expect } from './fixtures/test';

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

// Exercise the shipped standalone reader in the static PR lane. All six responses
// come from this checkout. No gateway, storage state, remote resource or API call.
test.describe('Public API reference', () => {
	test.use({
		viewport: { width: 390, height: 844 },
		storageState: { cookies: [], origins: [] },
		offline: true,
		serviceWorkers: 'block',
	});

	test.beforeEach(async ({ context, page }, testInfo) => {
		const root = resolve(testInfo.project.testDir, '../..');
		const domain = 'server/crates/domains/static';
		const origin = 'https://docs.invalid';
		const assets = new Map<string, [string, string]>([
			['/api/docs', ['text/html; charset=utf-8', domain + '/src/redoc.html']],
			['/api/redoc.standalone.js', ['application/javascript', 'api/redoc.standalone.js']],
			['/api/openapi.yaml', ['application/yaml', domain + '/assets/openapi.public.yaml']],
			['/api/logo.svg', ['image/svg+xml', 'api/logo.svg']],
			['/api/fonts/ibm-plex-sans-400.woff2', ['font/woff2', 'api/ibm-plex-sans-400.woff2']],
			['/api/fonts/ibm-plex-sans-500.woff2', ['font/woff2', 'api/ibm-plex-sans-500.woff2']],
		]);
		// Mirror the gateway HTTPS policy in http-wire/src/response.rs. The real
		// response allows HTTPS images, so intercept and reject any external attempt.
		const policy = "default-src 'self'; script-src 'self' 'unsafe-inline' 'wasm-unsafe-eval'; " +
			"style-src 'self' 'unsafe-inline'; img-src 'self' data: blob: https:; font-src 'self'; " +
			"connect-src 'self' wss: https:; media-src 'self' blob: http://127.0.0.1:*; object-src 'self' blob:; " +
			"base-uri 'self'; form-action 'self'; frame-src 'self'; frame-ancestors 'none';";
		const loaded = new Set<string>();
		const unexpected: string[] = [];
		await context.routeWebSocket('**/*', (socket) => {
			unexpected.push('WebSocket');
			return socket.close();
		});
		await context.route('**/*', async (route) => {
			const request = route.request();
			const url = new URL(request.url());
			const asset = assets.get(url.pathname);
			if (request.method() !== 'GET' || url.origin !== origin || !asset) {
				unexpected.push(request.resourceType());
				return route.abort('blockedbyclient');
			}
			loaded.add(url.pathname);
			await route.fulfill({
				contentType: asset[0],
				headers: { 'content-security-policy': policy },
				body: await readFile(resolve(root, asset[1])),
			});
		});
		await page.goto(origin + '/api/docs');
		await expect(page.getByRole('button', { name: 'Navigation' })).toBeVisible();
		await expect(page.locator('.api-content h1')).toBeVisible();
		await page.evaluate(() => document.fonts.ready.then(() => undefined));
		await expect.poll(() => [...loaded].sort()).toEqual([...assets.keys()].sort());
		await expect(page.locator('redoc img[src^="http"]')).toHaveCount(0);
		expect(unexpected).toEqual([]);
	});

	test('keyboard navigation closes on Escape and moves focus to the chosen operation on Space', async ({ page }) => {
		const toggle = page.getByRole('button', { name: 'Navigation' });
		const menu = page.locator('#docs-menu');
		const article = page.locator('.api-content');
		await toggle.press('Enter');
		await expect(toggle).toHaveAttribute('aria-expanded', 'true');
		await expect(article).toHaveJSProperty('inert', true);
		await expect(menu.getByRole('textbox', { name: 'Search' })).toBeFocused();
		await expect(menu.getByRole('link', { name: 'API docs by Redocly' })).toBeVisible();
		await page.keyboard.press('Escape');
		await expect(menu).toBeHidden();
		await expect(article).toHaveJSProperty('inert', false);
		await expect(toggle).toBeFocused();

		// Space must still perform the native action on the disclosure button.
		await page.keyboard.press('Space');
		const group = menu.getByRole('menuitem', { name: 'auth', exact: true });
		await expect(group).toBeVisible();
		await group.press('Enter');
		const operation = group.locator('li[data-item-id]').first();
		await expect(operation).toBeVisible();
		const id = await operation.getAttribute('data-item-id');
		expect(id).toBeTruthy();
		const heading = article.locator('[id=' + JSON.stringify(id) + '] h2').first();
		await operation.focus();
		await page.evaluate(() => {
			window.addEventListener('keydown', (event) => {
				requestAnimationFrame(() => {
					document.documentElement.dataset.spacePrevented = String(event.key === ' ' && event.defaultPrevented);
				});
			}, { capture: true, once: true });
		});
		await page.keyboard.press('Space');
		await expect(toggle).toHaveAttribute('aria-expanded', 'false');
		await expect(menu).toBeHidden();
		await expect(article).toHaveJSProperty('inert', false);
		await expect(heading).toHaveAttribute('aria-level', '3');
		await expect(heading).toBeFocused();
		await expect(page.locator('html')).toHaveAttribute('data-space-prevented', 'true');
		await expect(heading).toBeInViewport();
	});

	test('format changes keep a visible focus on the new selector without stealing a later move', async ({ page }) => {
		const article = page.locator('.api-content');
		const format = article.getByRole('combobox', { name: 'Content type for Query or export the Drive audit log' });
		await expect(format).toHaveValue('application/json');
		await format.evaluate((field) => field.setAttribute('data-original-control', 'true'));
		await format.focus();
		await page.keyboard.press('End');
		await expect(format).toHaveValue('text/csv');
		await expect(format).not.toHaveAttribute('data-original-control', 'true');
		await expect(format).toBeFocused();
		await expect(format.locator('..')).toHaveCSS('outline-style', 'solid');
		await page.keyboard.press('Home');
		await expect(format).toHaveValue('application/json');
		await expect(format).toBeFocused();
		await expect(format.locator('..')).toHaveCSS('outline-width', '3px');
		await page.keyboard.press('Tab');
		await expect(article.locator('button:focus-visible')).toBeFocused();

		// A separate user action during the change owns focus, even after remount.
		await format.focus();
		const link = article.locator('a[href]').first();
		await link.evaluate((element) => {
			window.addEventListener('change', () => element.focus({ preventScroll: true }), { once: true });
		});
		await page.keyboard.press('End');
		await expect(format).toHaveValue('text/csv');
		await page.evaluate(() => new Promise<void>((done) => requestAnimationFrame(() => requestAnimationFrame(() => done()))));
		await expect(link).toBeFocused();
	});

	test('reference search stays local and opens a matching operation from the keyboard', async ({ page }) => {
		const requests: string[] = [];
		page.on('request', (request) => requests.push(request.resourceType()));
		const toggle = page.getByRole('button', { name: 'Navigation' });
		const menu = page.locator('#docs-menu');
		const search = menu.getByRole('textbox', { name: 'Search', exact: true });
		const results = menu.getByRole('list', { name: 'Search results' });
		const title = 'Read exact effective and configured access for a Drive node';
		const heading = page.locator('.api-content h2').filter({ hasText: title });
		const anchor = await heading.evaluate((element) => {
			const section = element.closest('[data-section-id]');
			if (!section?.id) throw new Error('The Drive operation needs a documentation anchor');
			return decodeURIComponent(section.id);
		});
		const operation = results.getByRole('link', { name: /Read exact effective and configured access/ });

		// Searching, clearing and closing should leave the reader in the same place.
		await page.locator('.api-content h2').filter({ hasText: 'Query or export the Drive audit log' }).scrollIntoViewIfNeeded();
		const position = await page.evaluate(() => window.scrollY);
		expect(position).toBeGreaterThan(0);
		await toggle.press('Enter');
		await expect(search).toBeFocused();
		await search.fill('not-an-operation-in-the-public-spec');
		await expect(menu.getByRole('status')).toHaveText('No results found');
		await expect(results.getByRole('link')).toHaveCount(0);
		await menu.getByRole('button', { name: 'Clear search' }).press('Enter');
		await expect(search).toHaveValue('');
		await expect(search).toBeFocused();
		await expect(results).toBeHidden();
		await page.keyboard.press('Escape');
		await expect(toggle).toBeFocused();
		expect(await page.evaluate(() => window.scrollY)).toBe(position);

		await page.keyboard.press('Enter');
		await search.fill('EXACT EFFECTIVE');
		await expect(operation).toBeVisible();
		await search.clear();
		await expect(results).toBeHidden();
		await search.fill('reducer-computed capabilities');
		await expect(operation).toBeVisible();
		await search.clear();
		await expect(results).toBeHidden();
		await search.fill('/api/drive/nodes/{id}/access');
		await expect(operation).toBeVisible();
		await expect(operation).toHaveAttribute('href', /^#/);
		await search.press('ArrowDown');
		await expect(operation).toBeFocused();
		await expect(operation).toHaveCSS('outline-style', 'solid');
		await page.keyboard.press('Enter');
		await expect(menu).toBeHidden();
		await expect(toggle).toHaveAttribute('aria-expanded', 'false');
		await expect(heading).toBeFocused();
		await expect(heading).toBeInViewport();
		await expect.poll(() => page.evaluate(() => decodeURIComponent(location.hash.slice(1)))).toBe(anchor);

		// The wide sidebar also indexes the existing top-level tag descriptions.
		await page.setViewportSize({ width: 1440, height: 900 });
		await expect(toggle).toBeHidden();
		await search.fill('SCIM 2.0 provisioning');
		await expect(results.getByRole('link', { name: 'scim', exact: true })).toBeVisible();
		await search.press('Escape');
		await expect(search).toHaveValue('');
		await expect(search).toBeFocused();
		expect(requests).toEqual([]);
	});
});
