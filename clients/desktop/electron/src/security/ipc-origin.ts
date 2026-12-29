//! ADR-013 invariant 2 (pure half): IPC sender-origin validation.
//! Every IPC handler validates `event.senderFrame.url` against an exact
//! allowlist of the bundled app origin before acting. This module holds the pure
//! matching logic so it is unit-testable with no Electron; `ipc.ts` is the thin
//! wrapper that reads the real event and calls in here.

export const APP_ORIGIN_ARGUMENT = '--setjoin-app-origin=';

/** The bundled document may change only its query or fragment. A hosted
 * document must itself use HTTP(S), even when a blob inherits its origin. */
export function isSenderAllowed(url: unknown, origins: readonly string[]): boolean {
	if (typeof url !== 'string' || /[\s\p{Cc}\\]/u.test(url)) return false;
	try {
		const parsed = new URL(url);
		if (parsed.username || parsed.password) return false;
		if (parsed.protocol === 'file:') {
			const entry = url.split(/[?#]/, 1)[0];
			return entry.startsWith('file:///') && origins.includes(entry);
		}
		if (!/^https?:\/\/[^/?#@]+(?:[/?#]|$)/i.test(url)) return false;
		const local = ['localhost', '127.0.0.1', '[::1]'].includes(parsed.hostname);
		return (parsed.protocol === 'https:' || (parsed.protocol === 'http:' && local)) &&
			origins.includes(parsed.origin);
	} catch {
		return false;
	}
}
