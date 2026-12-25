// Structured error parsing for user-facing error messages.
//
// Every catch block should use parseError() instead of exposing raw
// exceptions to the UI — see docs/specs/LOADING_STATES.md for the
// combined loading + error pattern.

import { t } from '$lib/i18n';

export interface ParsedError {
	/** User-facing message safe for display in the UI. */
	message: string;
	/** Original technical detail, suitable for console.error but never shown to users. */
	technical?: string;
}

export interface TransportError extends Error {
	requestId?: string;
	status?: number;
	code?: string;
}

export interface SafeErrorDetails {
	requestId?: string;
	status?: number;
	code?: string;
}

/** Look up a translation key with a safe English fallback before bundles load. */
export function translateWithFallback(
	key: string,
	fallback: string,
	params?: Record<string, string>
): string {
	const translated = t(key, params);
	if (translated !== key) return translated;
	if (!params) return fallback;
	let text = fallback;
	for (const [k, v] of Object.entries(params)) {
		text = text.replaceAll(`{${k}}`, v);
	}
	return text;
}

const BZ_CODE_RE = /^BZ\d+$/i;

function sanitizeRequestId(raw: unknown): string | undefined {
	if (typeof raw !== 'string') return undefined;
	const firstLine = raw.split(/[\r\n]/, 1)[0]?.trim();
	if (!firstLine) return undefined;
	// Keep only safe printable non-whitespace token characters so headers cannot inject extra lines.
	const cleaned = firstLine.replace(/\s+/g, '');
	return cleaned.length > 0 ? cleaned.slice(0, 128) : undefined;
}

/**
 * Extract only allowlisted, non-sensitive support correlation details from an
 * error. Never includes stack traces, SQL fragments, or legal-hold state.
 * `status` and `BZ*` `code` are emitted ONLY when `surface === 'admin'`.
 */
export function extractSafeErrorDetails(
	err: unknown,
	opts: { surface?: 'user' | 'admin'; requestId?: string | null } = {}
): SafeErrorDetails {
	const surface = opts.surface ?? 'user';
	const record = err && typeof err === 'object' ? (err as Record<string, unknown>) : null;
	const requestId = sanitizeRequestId(opts.requestId ?? record?.requestId);
	const details: SafeErrorDetails = {};
	if (requestId) details.requestId = requestId;

	if (surface === 'admin' && record) {
		if (typeof record.status === 'number' && Number.isInteger(record.status) && record.status >= 100 && record.status <= 599) {
			details.status = record.status;
		}
		if (typeof record.code === 'string') {
			const trimmedCode = record.code.trim();
			if (BZ_CODE_RE.test(trimmedCode)) {
				details.code = trimmedCode.toUpperCase();
			}
		}
	}
	return details;
}

/** Format allowlisted {@link SafeErrorDetails} into plain text for clipboard copy. */
export function formatSafeErrorDetails(details: SafeErrorDetails): string {
	const lines: string[] = [];
	if (details.requestId) lines.push(`x-request-id: ${details.requestId}`);
	if (details.status !== undefined) lines.push(`status: ${details.status}`);
	if (details.code) lines.push(`code: ${details.code}`);
	return lines.join('\n');
}

/**
 * Convert any thrown value into a user-safe {@link ParsedError}.
 *
 * - DOMException/AbortError  → localized "Request cancelled" (intentional abort — not an error)
 * - TypeError                → localized network-friendly message (fetch throws TypeError on connection failure)
 * - Error                    → passes our own authored message through
 * - string                   → returned as-is
 * - everything else          → localized generic fallback "Something went wrong"
 */
export function parseError(err: unknown): ParsedError {
	// AbortError — intentional cancellation by AbortController, not a real error
	if (err instanceof DOMException && err.name === 'AbortError') {
		return { message: translateWithFallback('errors.cancelled', 'Request cancelled') };
	}

	// TypeError — fetch() throws TypeError for network failures (e.g. "Failed to fetch")
	if (err instanceof TypeError) {
		return {
			message: translateWithFallback('errors.network', 'Network error — please check your connection'),
			technical: err.message
		};
	}

	// Regular Error — our own errors carry authored messages safe for display
	if (err instanceof Error) {
		return { message: err.message, technical: err.message };
	}

	// Plain string thrown
	if (typeof err === 'string') {
		return { message: err };
	}

	// null, undefined, number, object — nothing meaningful for the user
	return { message: translateWithFallback('errors.generic', 'Something went wrong') };
}

/**
 * Read the RFC 7807 problem+json `detail` from an httpRequest/adminFetch
 * onError callback's Response — the gateway emits problem+json for every
 * app-JSON-API error, so this is the one shape any onError that needs the
 * server's actionable message (not just a generic status string) should read.
 * Only 4xx responses are safe to surface: 5xx bodies can carry internal
 * diagnostics ("database error", "password hashing failed") and are always
 * suppressed in favour of the localized fallback. Blank/whitespace detail or
 * title values are ignored. Falls back to the caller-supplied fallback.
 */
export async function problemDetail(res: Response, fallback?: string): Promise<string> {
	const trimmedFallback = typeof fallback === 'string' ? fallback.trim() : '';
	const safeFallback = trimmedFallback || translateWithFallback('errors.request_failed', 'Request failed');
	// Strictly 4xx-only: never read or echo a server 5xx body.
	if (!(typeof res.status === 'number' && res.status >= 400 && res.status < 500)) {
		return safeFallback;
	}
	const body = (await res.json().catch(() => null)) as { detail?: unknown; title?: unknown } | null;
	for (const candidate of [body?.detail, body?.title]) {
		if (typeof candidate === 'string') {
			const trimmed = candidate.trim();
			if (trimmed.length > 0) return trimmed;
		}
	}
	return safeFallback;
}
