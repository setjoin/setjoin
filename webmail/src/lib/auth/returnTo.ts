const RETURN_TO_ORIGIN = 'https://setjoin.invalid';
const MAX_RETURN_TO_LENGTH = 4096;
const utf8Encoder = new TextEncoder();
// The server's OIDC return_to cookie (`setjoin_identity::rp::safe_return_to`)
// accepts at most 512 printable ASCII bytes.
const MAX_OIDC_RETURN_TO_LENGTH = 512;
const PENDING_RETURN_TO_KEY = 'setjoin.login.returnTo';
const PENDING_RETURN_TO_TTL_MS = 10 * 60 * 1000;
const CONFIRM_PREFIX = '/agent/confirm/';
const OAUTH_AUTHORIZE_PATH = '/agent/oauth/authorize';
const ACTION_ID_PATTERN = /^[A-Za-z0-9_-]{1,128}$/;

function isAllowedTaskPath(pathname: string): boolean {
	if (pathname === OAUTH_AUTHORIZE_PATH) return true;
	if (!pathname.startsWith(CONFIRM_PREFIX)) return false;
	const actionId = pathname.slice(CONFIRM_PREFIX.length);
	return ACTION_ID_PATTERN.test(actionId);
}

function containsEncodedControl(value: string): boolean {
	return /%(?:0[0-9a-f]|1[0-9a-f]|7f)/i.test(value);
}

/**
 * Accept only the same-origin agent confirmation and authorization tasks as a
 * post-login return target. External URLs, protocol-relative URLs, credentials,
 * backslashes, control bytes and non-agent routes are rejected so the login
 * page can never be used as an open redirect or to replay an unrelated route.
 */
export function parseLoginReturnTo(raw: string | null | undefined): string | null {
	if (!raw || typeof raw !== 'string') return null;
	// Bound the raw input before parsing so oversized candidates never reach URL.
	if (raw.length > MAX_RETURN_TO_LENGTH) return null;
	if (!raw.startsWith('/') || raw.startsWith('//')) return null;
	if (raw.includes('\\') || containsEncodedControl(raw)) return null;
	if (!/^[\x20-\x7e]+$/.test(raw)) return null;
	const queryOrHashIndex = raw.search(/[?#]/);
	const rawPath = queryOrHashIndex === -1 ? raw : raw.slice(0, queryOrHashIndex);
	// Allowed task paths never contain percent-encoded bytes; rejecting any
	// encoding before URL normalization blocks encoded separators/dot segments
	// (`%2e%2e`, `%2f`, `%5c`) and traversal collapsing into an allowed path.
	if (rawPath.includes('%') || !isAllowedTaskPath(rawPath)) return null;

	let parsed: URL;
	try {
		parsed = new URL(raw, RETURN_TO_ORIGIN);
	} catch {
		return null;
	}
	if (parsed.origin !== RETURN_TO_ORIGIN) return null;
	if (parsed.username || parsed.password) return null;
	if (parsed.pathname !== rawPath) return null;
	if (!isAllowedTaskPath(parsed.pathname)) return null;
	const serialized = `${parsed.pathname}${parsed.search}${parsed.hash}`;
	// URL serialization percent-encodes some printable query characters (for
	// example `'` becomes `%27`), so enforce the byte bound on the serialized
	// target that downstream login and resume steps will actually receive.
	if (utf8Encoder.encode(serialized).length > MAX_RETURN_TO_LENGTH) return null;
	return serialized;
}

/** Build the login URL that preserves a safe agent task for after sign-in. */
export function buildLoginHrefWithReturnTo(candidate: string | null | undefined): string {
	const safe = parseLoginReturnTo(candidate);
	return safe ? `/?returnTo=${encodeURIComponent(safe)}` : '/';
}

/** Return a server-safe `return_to` value for the OIDC login hand-off. */
export function oidcReturnToParam(candidate: string | null | undefined): string | null {
	const safe = parseLoginReturnTo(candidate);
	if (!safe || safe.length > MAX_OIDC_RETURN_TO_LENGTH) return null;
	if (!/^[\x20-\x7e]+$/.test(safe)) return null;
	return safe;
}

type ReturnToStorage = Pick<Storage, 'getItem' | 'setItem' | 'removeItem'>;

function defaultReturnToStorage(): ReturnToStorage | null {
	try {
		return typeof sessionStorage === 'undefined' ? null : sessionStorage;
	} catch {
		return null;
	}
}

/**
 * Keep a safe agent task across an external SSO round-trip (where the server's
 * bounded return_to cookie may be unavailable or too small for a full OAuth
 * query). The value is validated again when consumed and expires quickly.
 */
export function rememberPendingLoginReturnTo(
	candidate: string | null | undefined,
	storage: ReturnToStorage | null = defaultReturnToStorage(),
	now = Date.now(),
): boolean {
	const safe = parseLoginReturnTo(candidate);
	if (!storage) return false;
	if (!safe) {
		clearPendingLoginReturnTo(storage);
		return false;
	}
	try {
		storage.setItem(
			PENDING_RETURN_TO_KEY,
			JSON.stringify({ returnTo: safe, expiresAt: now + PENDING_RETURN_TO_TTL_MS }),
		);
		return true;
	} catch {
		// A failed replacement can leave the previous task in storage.
		clearPendingLoginReturnTo(storage);
		return false;
	}
}

export type PendingLoginReturnToResult =
	| { status: 'none' }
	| { status: 'ok'; returnTo: string }
	| { status: 'invalid' };

export function consumePendingLoginReturnToResult(
	storage: ReturnToStorage | null = defaultReturnToStorage(),
	now = Date.now(),
): PendingLoginReturnToResult {
	if (!storage) return { status: 'none' };
	let raw: string | null;
	try {
		raw = storage.getItem(PENDING_RETURN_TO_KEY);
		storage.removeItem(PENDING_RETURN_TO_KEY);
	} catch {
		return { status: 'none' };
	}
	if (raw === null) return { status: 'none' };
	try {
		const parsed = JSON.parse(raw) as { returnTo?: unknown; expiresAt?: unknown } | null;
		if (!parsed || typeof parsed !== 'object') return { status: 'invalid' };
		if (
			typeof parsed.expiresAt !== 'number' ||
			!Number.isFinite(parsed.expiresAt) ||
			parsed.expiresAt <= now ||
			parsed.expiresAt > now + PENDING_RETURN_TO_TTL_MS
		) {
			return { status: 'invalid' };
		}
		if (typeof parsed.returnTo !== 'string') return { status: 'invalid' };
		const returnTo = parseLoginReturnTo(parsed.returnTo);
		if (!returnTo) return { status: 'invalid' };
		return { status: 'ok', returnTo };
	} catch {
		return { status: 'invalid' };
	}
}

export function consumePendingLoginReturnTo(
	storage: ReturnToStorage | null = defaultReturnToStorage(),
	now = Date.now(),
): string | null {
	const result = consumePendingLoginReturnToResult(storage, now);
	return result.status === 'ok' ? result.returnTo : null;
}

export function clearPendingLoginReturnTo(
	storage: ReturnToStorage | null = defaultReturnToStorage(),
): void {
	if (!storage) return;
	try {
		storage.removeItem(PENDING_RETURN_TO_KEY);
	} catch {
		// Storage may be unavailable; nothing to clear.
	}
}
