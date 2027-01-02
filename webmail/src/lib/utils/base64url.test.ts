import { describe, expect, it } from 'vitest';
import { Base64UrlDecodeError, base64urlToBuffer, bufferToBase64url } from './base64url';

describe('base64urlToBuffer', () => {
	it.each<[string, number[]]>([
		['', []],
		['Zg', [102]],
		['Zg==', [102]],
		['-_8', [251, 255]],
		['-_8=', [251, 255]],
		['Zm9v', [102, 111, 111]]
	])('decodes canonical bytes from "%s"', (input, bytes) => {
		const buffer = base64urlToBuffer(input);
		expect([...new Uint8Array(buffer)]).toEqual(bytes);
		expect(bufferToBase64url(buffer)).toBe(input.replace(/=+$/, ''));
	});

	it.each([
		'A', '=', 'Zg=', 'Zg===', 'Zm9v=', 'Z=g=', '+_8=', '-/8=', 'Z g==', 'Zm9v\n   ',
		'Zh', 'Zh==', '-_9', '-_9='
	])('rejects malformed or noncanonical input "%s" with the typed error', (input) => {
		expect(() => base64urlToBuffer(input)).toThrow(Base64UrlDecodeError);
	});

	it('reports a non-string payload as a typed decode failure', () => {
		expect(() => base64urlToBuffer(null as never)).toThrow(Base64UrlDecodeError);
	});
});
