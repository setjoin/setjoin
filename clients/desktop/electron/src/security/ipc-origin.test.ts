import { describe, it, expect } from 'vitest';
import { isSenderAllowed } from './ipc-origin';

describe('isSenderAllowed', () => {
	const fileOrigin = ['file:///Applications/SetJoin.app/build/index.html'];
	const devOrigin = ['http://localhost:5173'];

	it('accepts the exact bundled file URL and its hash/query variants', () => {
		expect(isSenderAllowed(fileOrigin[0], fileOrigin)).toBe(true);
		expect(isSenderAllowed(`${fileOrigin[0]}#/inbox`, fileOrigin)).toBe(true);
	});

	it('rejects a different file path', () => {
		expect(isSenderAllowed('file:///etc/passwd', fileOrigin)).toBe(false);
		expect(isSenderAllowed('file:///Applications/Evil.app/index.html', fileOrigin)).toBe(false);
	});

	it('accepts the dev-server origin by parsed origin, not prefix', () => {
		expect(isSenderAllowed('http://localhost:5173/app', devOrigin)).toBe(true);
		// prefix look-alike must NOT match
		expect(isSenderAllowed('http://localhost:51735/app', devOrigin)).toBe(false);
	});

	it('rejects off-origin, empty, and unparseable URLs', () => {
		expect(isSenderAllowed('https://evil.example', devOrigin)).toBe(false);
		expect(isSenderAllowed(undefined, devOrigin)).toBe(false);
		expect(isSenderAllowed('', devOrigin)).toBe(false);
		expect(isSenderAllowed('not a url', devOrigin)).toBe(false);
	});
});

describe('isSenderAllowed scheme-specific matrix', () => {
	const fileOrigin = ['file:///Applications/SetJoin.app/build/index.html'];
	const devOrigin = ['http://localhost:5173'];
	const prodHttps = ['https://mail.corp.example'];

	it('http(s): parsed-origin equality is port- and scheme-exact', () => {
		expect(isSenderAllowed('http://localhost:5173/anything?x=1', devOrigin)).toBe(true);
		expect(isSenderAllowed('http://localhost:51735/anything', devOrigin)).toBe(false); // port prefix lookalike
		expect(isSenderAllowed('https://localhost:5173/anything', devOrigin)).toBe(false); // scheme flip
		expect(isSenderAllowed('http://127.0.0.1:5173/anything', devOrigin)).toBe(false); // host is part of the origin
		expect(isSenderAllowed('https://mail.corp.example/', prodHttps)).toBe(true);
		expect(isSenderAllowed('https://mail.corp.example:443/', prodHttps)).toBe(true); // 443 IS the parsed https origin
		expect(isSenderAllowed('https://mail.corp.example.evil/', prodHttps)).toBe(false);
	});

	it('allows only a query or fragment after the entry path', () => {
		expect(isSenderAllowed(`${fileOrigin[0]}?lang=en#/inbox`, fileOrigin)).toBe(true);
		for (const suffix of ['-evil.html', '/../elsewhere.html', '%2fother', '%3Fother', '/']) {
			expect(isSenderAllowed(fileOrigin[0] + suffix, fileOrigin)).toBe(false);
		}
	});

	it('rejects credentials, derived origins, remote plaintext and opaque origins', () => {
		for (const url of ['blob:https://mail.corp.example/id', 'https://u@mail.corp.example',
			'https:mail.corp.example', 'http://mail.corp.example', 'about:blank', 42, null]) {
			expect(isSenderAllowed(url, [...prodHttps, 'http://mail.corp.example', 'null'])).toBe(false);
		}
	});

	it('mixed-list matching stays per-entry scheme-specific', () => {
		const both = [...fileOrigin, ...devOrigin];
		expect(isSenderAllowed(`${fileOrigin[0]}#/inbox`, both)).toBe(true);
		expect(isSenderAllowed('http://localhost:5173/app', both)).toBe(true);
		expect(isSenderAllowed('http://localhost:51735/app', both)).toBe(false);
	});
});
