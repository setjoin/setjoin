import { describe, expect, it } from 'vitest';
import { SvelteMap } from 'svelte/reactivity';
import {
	buildLoginHrefWithReturnTo,
	clearPendingLoginReturnTo,
	consumePendingLoginReturnTo,
	consumePendingLoginReturnToResult,
	oidcReturnToParam,
	parseLoginReturnTo,
	rememberPendingLoginReturnTo,
} from './returnTo';

describe('parseLoginReturnTo', () => {
	it('accepts the agent confirmation and OAuth authorization tasks with query and hash', () => {
		expect(parseLoginReturnTo('/agent/confirm/11111111-1111-4111-8111-111111111111')).toBe(
			'/agent/confirm/11111111-1111-4111-8111-111111111111',
		);
		const authorize =
			'/agent/oauth/authorize?client_id=test-mcp-cli&redirect_uri=http%3A%2F%2F127.0.0.1%3A4199%2Fcallback&response_type=code&scope=mail%3Aread&state=st-1#frag';
		expect(parseLoginReturnTo(authorize)).toBe(authorize);
	});

	it('rejects external URLs, protocol-relative URLs, backslashes and control characters', () => {
		for (const rejected of [
			null,
			'',
			'https://evil.example/agent/confirm/1',
			'//evil.example/agent/confirm/1',
			'/\\evil.example/agent/confirm/1',
			'/agent/confirm/1%0d%0aSet-Cookie:x=1',
			'javascript:alert(1)',
			'/agent/confirm/1\u0000',
			'/agent/confirm/1\u00e9',
			'/agent/confirm/1\\evil',
		]) {
			expect(parseLoginReturnTo(rejected), String(rejected)).toBeNull();
		}
	});

	it('rejects same-origin paths outside the agent task allowlist and malformed confirm ids', () => {
		for (const rejected of [
			'/',
			'/inbox',
			'/auth/oidc/login?provider=okta',
			'/agent/confirm/',
			'/agent/confirm/a/b',
			'/agent/confirm/../admin',
			'/agent/confirm/%2e%2e',
			'/agent/confirm/%2E%2E',
			'/agent/confirm/%2e',
			'/agent/confirm/a%2fb',
			'/agent/confirm/a%2Fb',
			'/agent/confirm/a%5cb',
			'/agent/confirm/a%5Cb',
			'/agent/confirm/a%2eb',
			'/agent/confirm/%2e%2e%2fadmin',
			'/agent/confirm/..%2fadmin',
			'/agent/confirm/%2e%2e/%2e%2e/agent/oauth/authorize',
			'/agent/confirm/a.b',
			'/agent/confirm/%41',
			`/agent/confirm/${'a'.repeat(129)}`,
			'/agent/oauth/authorize/extra',
			'/agent/oauth/authorize-evil',
			'/agent/oauth/authorize%2fextra',
		]) {
			expect(parseLoginReturnTo(rejected), rejected).toBeNull();
		}
		expect(parseLoginReturnTo(`/agent/confirm/${'a'.repeat(128)}`)).toBe(
			`/agent/confirm/${'a'.repeat(128)}`,
		);
	});

	it('rejects oversized return targets and credentials', () => {
		expect(parseLoginReturnTo(`/agent/confirm/${'a'.repeat(5000)}`)).toBeNull();
		expect(parseLoginReturnTo('/agent/confirm/1?user=alice@example.test')).not.toBeNull();
		expect(parseLoginReturnTo('/agent/oauth/authorize?x=1')).toBe('/agent/oauth/authorize?x=1');
	});

	it('bounds the serialized return target in UTF-8 bytes after URL percent-encoding', () => {
		const prefix = '/agent/oauth/authorize?x=';
		const exactRaw = `${prefix}${'a'.repeat(4096 - prefix.length)}`;
		expect(exactRaw.length).toBe(4096);
		expect(parseLoginReturnTo(exactRaw)).toBe(exactRaw);

		// Apostrophes in a query expand to %27 during URL serialization.
		const expandingAccepted = `${prefix}${"'".repeat(1357)}`;
		expect(expandingAccepted.length).toBeLessThan(4096);
		const accepted = parseLoginReturnTo(expandingAccepted);
		expect(accepted).toBe(`${prefix}${'%27'.repeat(1357)}`);
		expect(accepted?.length).toBe(4096);

		const expandingRejected = `${prefix}${"'".repeat(1358)}`;
		expect(expandingRejected.length).toBeLessThan(4096);
		expect(parseLoginReturnTo(expandingRejected)).toBeNull();

		expect(parseLoginReturnTo(`${prefix}${'a'.repeat(4097 - prefix.length)}`)).toBeNull();
	});
});

describe('buildLoginHrefWithReturnTo', () => {
	it('encodes a safe agent return target and falls back to the login route', () => {
		expect(buildLoginHrefWithReturnTo('/inbox')).toBe('/');
		expect(buildLoginHrefWithReturnTo('https://evil.example')).toBe('/');
		expect(
			buildLoginHrefWithReturnTo('/agent/oauth/authorize?client_id=c&state=s'),
		).toBe('/?returnTo=' + encodeURIComponent('/agent/oauth/authorize?client_id=c&state=s'));
	});
});

describe('oidcReturnToParam', () => {
	it('only forwards the server-safe same-origin subset (ASCII, <=512 bytes)', () => {
		expect(oidcReturnToParam('/agent/confirm/abc')).toBe('/agent/confirm/abc');
		expect(oidcReturnToParam('https://evil.example')).toBeNull();
	});

	it('isolates the 512-byte OIDC bound from the 128-character confirmation id limit', () => {
		const confirmId = 'a'.repeat(128);
		const prefix = `/agent/confirm/${confirmId}?state=`;
		const exact = `${prefix}${'b'.repeat(512 - prefix.length)}`;
		expect(parseLoginReturnTo(exact)).toBe(exact);
		expect(exact.length).toBe(512);
		expect(oidcReturnToParam(exact)).toBe(exact);

		const oversized = `${prefix}${'b'.repeat(513 - prefix.length)}`;
		expect(parseLoginReturnTo(oversized)).toBe(oversized);
		expect(oversized.length).toBe(513);
		expect(oidcReturnToParam(oversized)).toBeNull();
	});
});

describe('pending SSO returnTo storage', () => {
	function memoryStorage() {
		const values = new SvelteMap<string, string>();
		return {
			getItem: (key: string) => values.get(key) ?? null,
			setItem: (key: string, value: string) => void values.set(key, value),
			removeItem: (key: string) => void values.delete(key),
		};
	}

	it('remembers, consumes once and rejects invalid or stale targets', () => {
		const storage = memoryStorage();
		const now = 1_000_000;
		expect(rememberPendingLoginReturnTo('/agent/confirm/abc', storage, now)).toBe(true);
		expect(consumePendingLoginReturnTo(storage, now + 1000)).toBe('/agent/confirm/abc');
		expect(consumePendingLoginReturnTo(storage, now + 1000)).toBeNull();

		expect(rememberPendingLoginReturnTo('https://evil.example/agent/confirm/x', storage, now)).toBe(false);
		expect(rememberPendingLoginReturnTo('/agent/confirm/abc', storage, now)).toBe(true);
		expect(consumePendingLoginReturnTo(storage, now + 11 * 60 * 1000)).toBeNull();
	});

	it('clears a remembered target explicitly', () => {
		const storage = memoryStorage();
		expect(rememberPendingLoginReturnTo('/agent/confirm/abc', storage, 1000)).toBe(true);
		clearPendingLoginReturnTo(storage);
		expect(consumePendingLoginReturnTo(storage, 2000)).toBeNull();
	});

	it('discards the old task if a replacement is rejected or cannot be stored', () => {
		const storage = memoryStorage();
		expect(rememberPendingLoginReturnTo('/agent/confirm/old', storage, 1000)).toBe(true);
		expect(rememberPendingLoginReturnTo('/inbox', storage, 1001)).toBe(false);
		expect(consumePendingLoginReturnToResult(storage, 1002)).toEqual({ status: 'none' });

		expect(rememberPendingLoginReturnTo('/agent/confirm/old', storage, 1000)).toBe(true);
		const full = {
			...storage,
			setItem: () => {
				throw new Error('quota exceeded');
			},
		};
		expect(rememberPendingLoginReturnTo('/agent/confirm/new', full, 1001)).toBe(false);
		expect(consumePendingLoginReturnToResult(storage, 1002)).toEqual({ status: 'none' });
	});

	it('accepts exactly ten minutes of remaining lifetime and rejects more', () => {
		const storage = memoryStorage();
		const target = '/agent/confirm/abc';
		expect(rememberPendingLoginReturnTo(target, storage, 1000)).toBe(true);
		expect(consumePendingLoginReturnTo(storage, 1000)).toBe(target);
		expect(rememberPendingLoginReturnTo(target, storage, 1000)).toBe(true);
		expect(consumePendingLoginReturnToResult(storage, 999)).toEqual({ status: 'invalid' });
		expect(consumePendingLoginReturnToResult(storage, 1000)).toEqual({ status: 'none' });
	});

	it('reports none when no pending target is stored', () => {
		const storage = memoryStorage();
		expect(consumePendingLoginReturnToResult(storage, 2000)).toEqual({ status: 'none' });
	});

	it('reports and consumes a valid pending target once', () => {
		const storage = memoryStorage();
		expect(rememberPendingLoginReturnTo('/agent/confirm/abc', storage, 1000)).toBe(true);
		expect(consumePendingLoginReturnToResult(storage, 2000)).toEqual({
			status: 'ok',
			returnTo: '/agent/confirm/abc',
		});
		expect(storage.getItem('setjoin.login.returnTo')).toBeNull();
		expect(consumePendingLoginReturnToResult(storage, 2000)).toEqual({ status: 'none' });
	});

	it.each([
		[
			'an expired target',
			JSON.stringify({ returnTo: '/agent/confirm/abc', expiresAt: 1500 }),
			2000,
		],
		['malformed JSON', '{broken', 2000],
		['JSON without returnTo', JSON.stringify({ expiresAt: 9000 }), 2000],
		['a non-string returnTo', JSON.stringify({ returnTo: 42, expiresAt: 9000 }), 2000],
		[
			'an invalid external target',
			JSON.stringify({ returnTo: 'https://evil.example/agent/confirm/x', expiresAt: 9000 }),
			2000,
		],
		[
			'an unrelated same-origin target',
			JSON.stringify({ returnTo: '/inbox', expiresAt: 9000 }),
			2000,
		],
		['an invalid expiresAt', JSON.stringify({ returnTo: '/agent/confirm/abc', expiresAt: 'never' }), 2000],
	])('removes a stored entry with %s and reports invalid', (_label, raw, now) => {
		const storage = memoryStorage();
		storage.setItem('setjoin.login.returnTo', raw);
		expect(consumePendingLoginReturnToResult(storage, now)).toEqual({ status: 'invalid' });
		expect(storage.getItem('setjoin.login.returnTo')).toBeNull();
	});
});
