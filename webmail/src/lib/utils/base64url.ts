// Base64url <-> ArrayBuffer conversion. Single owner so WebAuthn (stores/auth.ts,
// settings passkey enrollment) and DPoP (auth/dpop.ts) share one implementation
// instead of two copies drifting apart.

/** Typed decode failure. Malformed base64url input fails closed on this class
 *  instead of leaking atob's raw InvalidCharacterError (or silently decoding
 *  garbage the authenticator then rejects). */
export class Base64UrlDecodeError extends Error {
	constructor(message: string) {
		super(message);
		this.name = 'Base64UrlDecodeError';
	}
}

export function base64urlToBuffer(b64url: string): ArrayBuffer {
	// atob tolerates whitespace and the standard base64 alphabet. Only
	// supply missing padding for completely unpadded base64url input.
	if (typeof b64url !== 'string' || !/^[A-Za-z0-9_-]*={0,2}$/.test(b64url)) {
		throw new Base64UrlDecodeError('malformed base64url input');
	}
	const base64 = b64url.replace(/-/g, '+').replace(/_/g, '/');
	const padded = base64.endsWith('=') ? base64 : base64 + '='.repeat((4 - (base64.length % 4)) % 4);
	let binary: string;
	try {
		binary = window.atob(padded);
	} catch {
		throw new Base64UrlDecodeError('malformed base64url input');
	}
	// RFC 4648 §3.5 requires zero pad bits for a canonical encoding.
	if (window.btoa(binary) !== padded) throw new Base64UrlDecodeError('malformed base64url input');
	// atob yields one Latin-1 char per byte; charCodeAt preserves that exact
	// byte mapping — no UTF-8 reinterpretation to corrupt the decoded bytes.
	const bytes = Uint8Array.from(binary, (c) => c.charCodeAt(0));
	return bytes.buffer;
}

export function bufferToBase64url(buffer: ArrayBuffer): string {
	const bytes = new Uint8Array(buffer);
	let binary = '';
	for (let i = 0; i < bytes.length; i++) {
		binary += String.fromCharCode(bytes[i]);
	}
	return window.btoa(binary).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}
