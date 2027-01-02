import { describe, expect, it } from 'vitest';
import { parseOIDCOPContinuation } from './oidcContinue';

describe('parseOIDCOPContinuation', () => {
	it('accepts and normalizes the exact OIDC OP completion route', () => {
		expect(
			parseOIDCOPContinuation('/auth/oidc/op/complete?id=request%201'),
		).toBe('/auth/oidc/op/complete?id=request%201');
	});

	it.each([
		null,
		'',
		'https://evil.example/auth/oidc/op/complete?id=x',
		'//evil.example/auth/oidc/op/complete?id=x',
		'/apps',
		'/auth/oidc/op/complete',
		'/auth/oidc/op/complete?id=x&id=y',
		'/auth/oidc/op/complete?id=x&next=%2Fapps',
		'/auth/oidc/op/complete?id=x#fragment',
		'/auth/oidc/op/complete?id=x#',
		'/apps/../auth/oidc/op/complete?id=x',
		'/auth/oidc/other/%2e%2e/op/complete?id=x',
	])('rejects an invalid or unrelated continuation: %s', (raw) => {
		expect(parseOIDCOPContinuation(raw)).toBeNull();
	});

	it('rejects an oversized request identifier', () => {
		expect(
			parseOIDCOPContinuation(
				`/auth/oidc/op/complete?id=${'x'.repeat(257)}`,
			),
		).toBeNull();
	});

	it('bounds the decoded request identifier at 256 UTF-8 bytes', () => {
		const prefix = '/auth/oidc/op/complete?id=';
		const exact = 'é'.repeat(128);
		expect(parseOIDCOPContinuation(prefix + exact)).toBe(prefix + encodeURIComponent(exact));
		expect(parseOIDCOPContinuation(prefix + encodeURIComponent(exact + 'x'))).toBeNull();
	});

	it('counts UTF-8 bytes before URL parsing discards empty query fields', () => {
		const raw = '/auth/oidc/op/complete?id=é';
		const exact = raw + '&'.repeat(1024 - new TextEncoder().encode(raw).length);
		expect(parseOIDCOPContinuation(exact)).toBe('/auth/oidc/op/complete?id=%C3%A9');
		expect(parseOIDCOPContinuation(exact + '&')).toBeNull();
	});
});
