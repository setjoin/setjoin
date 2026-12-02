import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import http from 'node:http';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const WEBMAIL_DIR = path.resolve(__dirname, '..', '..');
const FIXTURE_TEST_PATH = path.resolve(__dirname, '..', 'fixtures', 'test.ts').replace(/\\/g, '/');

function startTestServer() {
	const server = http.createServer((req, res) => {
		const url = new URL(req.url ?? '/', 'http://127.0.0.1');
		if (url.pathname === '/ok') {
			res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' });
			res.end('<!doctype html><html><body><h1>OK</h1></body></html>');
			return;
		}
		if (url.pathname === '/pageerror') {
			res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' });
			res.end(
				'<!doctype html><html><body><script>setTimeout(() => { throw new Error("Injected runtime boom"); }, 10);</script><h1>PageError</h1></body></html>',
			);
			return;
		}
		if (url.pathname === '/console-error') {
			res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' });
			res.end(
				'<!doctype html><html><body><script>console.error("Injected console boom");</script><h1>ConsoleError</h1></body></html>',
			);
			return;
		}
		if (url.pathname === '/http-500') {
			res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' });
			res.end(
				'<!doctype html><html><body><script>fetch("/api/boom").catch(() => {});</script><h1>HTTP500</h1></body></html>',
			);
			return;
		}
		if (url.pathname === '/api/boom') {
			res.writeHead(500, { 'Content-Type': 'application/json' });
			res.end('{"error":"injected"}');
			return;
		}
		if (url.pathname === '/failed-asset') {
			res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' });
			res.end(
				'<!doctype html><html><head><script src="/_app/immutable/missing-chunk.js"></script></head><body><h1>AssetFail</h1></body></html>',
			);
			return;
		}
		if (url.pathname === '/_app/immutable/missing-chunk.js') {
			res.writeHead(404, { 'Content-Type': 'application/javascript' });
			res.end('not found');
			return;
		}
		if (url.pathname === '/bootstrap-401') {
			res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' });
			res.end(
				'<!doctype html><html><body><script>fetch("/auth/me").catch(() => {});</script><h1>Bootstrap</h1></body></html>',
			);
			return;
		}
		if (url.pathname === '/auth/me') {
			res.writeHead(401, { 'Content-Type': 'application/json' });
			res.end('{}');
			return;
		}
		res.writeHead(404, { 'Content-Type': 'text/plain' });
		res.end('Not found');
	});

	return new Promise((resolve, reject) => {
		server.once('error', reject);
		server.listen(0, '127.0.0.1', () => {
			const addr = server.address();
			if (!addr || typeof addr === 'string') {
				reject(new Error('Expected TCP address'));
				return;
			}
			resolve({ server, baseUrl: `http://127.0.0.1:${addr.port}` });
		});
	});
}

function runPlaywrightSpec(tmpDir, baseUrl, specName, specSource) {
	const specPath = path.join(tmpDir, specName);
	const configPath = path.join(tmpDir, 'playwright.selftest.config.mjs');
	writeFileSync(specPath, specSource, 'utf8');
	writeFileSync(
		configPath,
		`export default {
			testDir: ${JSON.stringify(tmpDir)},
			testMatch: ${JSON.stringify(specName)},
			outputDir: ${JSON.stringify(path.join(tmpDir, 'artifacts'))},
			retries: 0,
			workers: 1,
			reporter: [['line']],
			use: {
				baseURL: ${JSON.stringify(baseUrl)},
				headless: true,
			},
		};\n`,
		'utf8',
	);

	const playwrightBin = path.join(WEBMAIL_DIR, 'node_modules', '@playwright', 'test', 'cli.js');
	return new Promise((resolve, reject) => {
		const child = spawn(
			process.execPath,
			[playwrightBin, 'test', '--config', configPath],
			{
				cwd: WEBMAIL_DIR,
				env: { ...process.env, PLAYWRIGHT_JSON_OUTPUT_FILE: '' },
				stdio: ['ignore', 'pipe', 'pipe'],
			},
		);
		let stdout = '';
		let stderr = '';
		child.stdout.on('data', (chunk) => {
			stdout += chunk;
		});
		child.stderr.on('data', (chunk) => {
			stderr += chunk;
		});
		child.once('error', reject);
		child.once('close', (status) => {
			resolve({ status, output: `${stdout}\n${stderr}` });
		});
	});
}

async function main() {
	const { server, baseUrl } = await startTestServer();
	const tmpDir = mkdtempSync(path.join(os.tmpdir(), 'setjoin-e2e-guard-selftest-'));
	try {
		const cases = [
			{
				name: '(a) injected pageerror turns RED',
				file: 'a-pageerror.spec.ts',
				expectPass: false,
				expectText: /Injected runtime boom/i,
				body: `
					import { test, expect } from ${JSON.stringify(FIXTURE_TEST_PATH)};
					test('pageerror', async ({ page }) => {
						await page.goto('/pageerror');
						await expect(page.getByRole('heading', { name: 'PageError' })).toBeVisible();
						await page.waitForTimeout(50);
					});
				`,
			},
			{
				name: '(b) injected console.error turns RED',
				file: 'b-console-error.spec.ts',
				expectPass: false,
				expectText: /Injected console boom/i,
				body: `
					import { test, expect } from ${JSON.stringify(FIXTURE_TEST_PATH)};
					test('console.error', async ({ page }) => {
						await page.goto('/console-error');
						await expect(page.getByRole('heading', { name: 'ConsoleError' })).toBeVisible();
					});
				`,
			},
			{
				name: '(c) injected HTTP 500 response turns RED',
				file: 'c-http-500.spec.ts',
				expectPass: false,
				expectText: /HTTP 500/i,
				body: `
					import { test, expect } from ${JSON.stringify(FIXTURE_TEST_PATH)};
					test('http 500', async ({ page }) => {
						const resPromise = page.waitForResponse((r) => r.url().includes('/api/boom'));
						await page.goto('/http-500');
						await resPromise;
						await expect(page.getByRole('heading', { name: 'HTTP500' })).toBeVisible();
					});
				`,
			},
			{
				name: '(d1) injected 404 static asset request turns RED',
				file: 'd-failed-asset.spec.ts',
				expectPass: false,
				expectText: /404 \(static asset\)/i,
				body: `
					import { test, expect } from ${JSON.stringify(FIXTURE_TEST_PATH)};
					test('failed asset 404', async ({ page }) => {
						await page.goto('/failed-asset');
						await expect(page.getByRole('heading', { name: 'AssetFail' })).toBeVisible();
					});
				`,
			},
			{
				name: '(d2) injected aborted static asset request turns RED',
				file: 'd2-aborted-asset.spec.ts',
				expectPass: false,
				expectText: /ERR_ABORTED/i,
				body: `
					import { test, expect } from ${JSON.stringify(FIXTURE_TEST_PATH)};
					test('aborted asset requestfailed', async ({ page }) => {
						await page.route('**/_app/immutable/missing-chunk.js', (route) => route.abort('aborted'));
						await page.goto('/failed-asset');
						await expect(page.getByRole('heading', { name: 'AssetFail' })).toBeVisible();
					});
				`,
			},
			{
				name: '(e) unused allowExpectedErrors turns RED',
				file: 'e-unused-rule.spec.ts',
				expectPass: false,
				expectText: /unused expected-error rule/i,
				body: `
					import { test, expect } from ${JSON.stringify(FIXTURE_TEST_PATH)};
					test('unused allowance', async ({ page, allowExpectedErrors }) => {
						allowExpectedErrors({
							reason: 'Deliberately unused rule for selftest',
							http: { status: 500, url: /\\/api\\/boom/ },
						});
						await page.goto('/ok');
						await expect(page.getByRole('heading', { name: 'OK' })).toBeVisible();
					});
				`,
			},
			{
				name: '(f) matched allowExpectedErrors + bootstrap 401 turns GREEN',
				file: 'f-matched-and-bootstrap.spec.ts',
				expectPass: true,
				expectText: /2 passed/,
				body: `
					import { test, expect } from ${JSON.stringify(FIXTURE_TEST_PATH)};
					test('matched http 500 allowance', async ({ page, allowExpectedErrors }) => {
						allowExpectedErrors({
							reason: 'Expected 500 from /api/boom in selftest',
							http: { status: 500, url: /\\/api\\/boom$/ },
						});
						const resPromise = page.waitForResponse((r) => r.url().includes('/api/boom'));
						await page.goto('/http-500');
						await resPromise;
						await expect(page.getByRole('heading', { name: 'HTTP500' })).toBeVisible();
					});
					test('standard bootstrap 401 on /auth/me turns GREEN', async ({ page }) => {
						const resPromise = page.waitForResponse((r) => r.url().includes('/auth/me'));
						await page.goto('/bootstrap-401');
						await resPromise;
						await expect(page.getByRole('heading', { name: 'Bootstrap' })).toBeVisible();
					});
				`,
			},
		];

		for (const testCase of cases) {
			const result = await runPlaywrightSpec(tmpDir, baseUrl, testCase.file, testCase.body);
			if (testCase.expectPass) {
				assert.equal(
					result.status,
					0,
					`${testCase.name} expected exit 0, got ${result.status}:\n${result.output}`,
				);
			} else {
				assert.notEqual(
					result.status,
					0,
					`${testCase.name} expected non-zero exit, got 0:\n${result.output}`,
				);
			}
			assert.match(
				result.output,
				testCase.expectText,
				`${testCase.name} output mismatch:\n${result.output}`,
			);
			console.log(`PASS: ${testCase.name}`);
		}
	} finally {
		server.close();
		rmSync(tmpDir, { recursive: true, force: true });
	}
}

await main();
