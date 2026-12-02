import assert from 'node:assert/strict';
import { mkdtempSync, mkdirSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import test from 'node:test';

import { startStaticSpaServer } from './static-spa-server.mjs';

function makeBuildFixture() {
	const root = mkdtempSync(path.join(tmpdir(), 'setjoin-static-spa-'));
	const buildDir = path.join(root, 'build');
	mkdirSync(path.join(buildDir, '_app', 'immutable'), { recursive: true });
	writeFileSync(joinPath(buildDir, 'index.html'), '<!doctype html><html><body>SPA SHELL</body></html>');
	writeFileSync(joinPath(buildDir, '_app', 'immutable', 'entry.js'), 'export const ok = true;\n');
	writeFileSync(joinPath(buildDir, '_app', 'immutable', 'app.css'), 'body { margin: 0; }\n');
	writeFileSync(joinPath(root, 'secret.txt'), 'OUTSIDE_BUILD_ROOT');
	return { root, buildDir };
}

function joinPath(...parts) {
	return path.join(...parts);
}

test('serves static assets with expected content types and fails closed on missing asset extensions', async () => {
	const { root, buildDir } = makeBuildFixture();
	const handle = await startStaticSpaServer({ buildDir, port: 0 });
	try {
		const jsRes = await fetch(`${handle.baseUrl}/_app/immutable/entry.js`);
		assert.equal(jsRes.status, 200);
		assert.match(jsRes.headers.get('content-type') ?? '', /javascript/);
		assert.equal(await jsRes.text(), 'export const ok = true;\n');

		const cssRes = await fetch(`${handle.baseUrl}/_app/immutable/app.css`);
		assert.equal(cssRes.status, 200);
		assert.match(cssRes.headers.get('content-type') ?? '', /text\/css/);

		const missingAsset = await fetch(`${handle.baseUrl}/_app/immutable/missing.js`);
		assert.equal(missingAsset.status, 404);
	} finally {
		await handle.close();
		rmSync(root, { recursive: true, force: true });
	}
});

test('falls back to build/index.html for extensionless SPA routes', async () => {
	const { root, buildDir } = makeBuildFixture();
	const handle = await startStaticSpaServer({ buildDir, port: 0 });
	try {
		for (const route of ['/', '/guest-invite/accept?token=abc', '/settings/security']) {
			const res = await fetch(`${handle.baseUrl}${route}`);
			assert.equal(res.status, 200, `expected 200 for ${route}`);
			assert.match(res.headers.get('content-type') ?? '', /text\/html/);
			assert.match(await res.text(), /SPA SHELL/);
		}
	} finally {
		await handle.close();
		rmSync(root, { recursive: true, force: true });
	}
});

test('rejects path traversal attempts outside build directory', async () => {
	const { root, buildDir } = makeBuildFixture();
	const handle = await startStaticSpaServer({ buildDir, port: 0 });
	try {
		for (const target of ['/../secret.txt', '/%2e%2e/secret.txt', '/_app/../../secret.txt']) {
			const res = await fetch(`${handle.baseUrl}${target}`);
			assert.ok(res.status === 403 || res.status === 404, `unexpected status ${res.status} for ${target}`);
			const body = await res.text();
			assert.doesNotMatch(body, /OUTSIDE_BUILD_ROOT/);
		}
	} finally {
		await handle.close();
		rmSync(root, { recursive: true, force: true });
	}
});

test('serves lightweight pre-auth JSON stubs', async () => {
	const { root, buildDir } = makeBuildFixture();
	const handle = await startStaticSpaServer({ buildDir, port: 0 });
	try {
		const authMe = await fetch(`${handle.baseUrl}/auth/me`);
		assert.equal(authMe.status, 401);
		assert.match(authMe.headers.get('content-type') ?? '', /application\/json/);
		assert.deepEqual(await authMe.json(), {});

		const discover = await fetch(`${handle.baseUrl}/api/discover?domain=example.com`);
		assert.equal(discover.status, 404);
		assert.match(discover.headers.get('content-type') ?? '', /application\/json/);
		assert.deepEqual(await discover.json(), {});

		const certHint = await fetch(`${handle.baseUrl}/api/cert-hint`);
		assert.equal(certHint.status, 200);
		assert.match(certHint.headers.get('content-type') ?? '', /application\/json/);
		assert.deepEqual(await certHint.json(), {});
	} finally {
		await handle.close();
		rmSync(root, { recursive: true, force: true });
	}
});
