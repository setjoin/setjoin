export const MAX_SEARCH_QUERY_BYTES = 256;
export const MAX_SEARCH_TERMS = 16;
export const MAX_SEARCH_WILDCARDS = 2;
export const MAX_SEARCH_RESULTS = 100;
export const MAX_CACHED_QUERIES = 32;
const MAX_ID_BYTES = 256;
const MAX_IN_FLIGHT = 8;

/** Main must bind accountId, FTS5 MATCH and LIMIT in an owner-scoped index read. */
export type OfflineSearchReader = (
	accountId: string,
	match: string,
	limit: number,
	signal: AbortSignal,
) => Promise<readonly { accountId: string; id: string }[]>;

function failure(message: string): Error {
	const error = new Error(message);
	error.stack = undefined;
	return error;
}

function bounded(value: unknown, bytes: number): value is string {
	return (
		typeof value === "string" &&
		value.length > 0 &&
		value.length <= bytes &&
		Buffer.byteLength(value) <= bytes
	);
}

// Accept words and explicit prefixes only. Quote every word, including FTS operators.
function compileMatch(raw: unknown): string | null {
	if (!bounded(raw, MAX_SEARCH_QUERY_BYTES)) return null;
	const clean = raw
		.replace(/\s+/gu, " ")
		.replace(/[\p{Cc}\p{Cf}]/gu, "")
		.trim()
		.normalize("NFC");
	const terms = clean.split(/ +/);
	if (terms.length > MAX_SEARCH_TERMS) return null;
	const match: string[] = [];
	let wildcards = 0;
	for (const term of terms) {
		const prefix = term.endsWith("*");
		const word = prefix ? term.slice(0, -1) : term;
		if (!/^[\p{L}\p{N}]+$/u.test(word)) return null;
		if (prefix) {
			wildcards++;
			if (wildcards > MAX_SEARCH_WILDCARDS || [...word].length < 3) return null;
		}
		match.push(`"${word}"${prefix ? "*" : ""}`);
	}
	return match.join(" ");
}

function createSession(accountId: string, read: OfflineSearchReader) {
	const lifetime = new AbortController();
	const cache = new Map<string, readonly string[]>();
	let inFlight = 0;

	function revoke() {
		cache.clear();
		lifetime.abort();
	}

	function checkActive() {
		if (lifetime.signal.aborted) throw failure("Offline search revoked");
	}

	async function search(...args: unknown[]) {
		checkActive();
		const limit = args.length === 1 ? MAX_SEARCH_RESULTS : args[1];
		if (
			args.length > 2 ||
			typeof limit !== "number" ||
			!Number.isSafeInteger(limit) ||
			limit < 1 ||
			limit > MAX_SEARCH_RESULTS
		) {
			throw failure("Invalid offline search");
		}
		const match = compileMatch(args[0]);
		if (!match) throw failure("Invalid offline search");
		const key = `${limit}:${match}`;
		const cached = cache.get(key);
		if (cached) return cached;
		if (inFlight >= MAX_IN_FLIGHT) throw failure("Offline search busy");

		const ids: string[] = [];
		inFlight++;
		try {
			const rows = await read(accountId, match, limit, lifetime.signal);
			checkActive();
			const count = Array.isArray(rows) ? rows.length : -1;
			if (!Number.isSafeInteger(count) || count < 0 || count > limit) {
				throw failure("Invalid search results");
			}
			for (let i = 0; i < count; i++) {
				const row = rows[i];
				if (Object.getOwnPropertyDescriptor(row, "accountId")?.value !== accountId) {
					throw failure("Invalid search owner");
				}
				const id: unknown = Object.getOwnPropertyDescriptor(row, "id")?.value;
				if (!bounded(id, MAX_ID_BYTES) || /[\p{Cc}\p{Cf}]/u.test(id)) {
					throw failure("Invalid search result");
				}
				ids.push(id);
			}
		} catch {
			checkActive();
			throw failure("Offline search failed");
		} finally {
			inFlight--;
		}

		// A reader may ignore cancellation or reenter logout while projecting a row.
		checkActive();
		if (!cache.has(key) && cache.size >= MAX_CACHED_QUERIES) {
			const oldest = cache.keys().next();
			if (!oldest.done) cache.delete(oldest.value);
		}
		const result = Object.freeze(ids);
		cache.set(key, result);
		return result;
	}

	return Object.freeze({
		search,
		revoke,
		get cachedQueryCount() {
			return cache.size;
		},
	});
}

/**
 * Only the authenticated main process switches sessions. Capture the session's
 * search function behind ADR-013 sender validation. Never expose lifecycle methods.
 */
export function createOfflineSearchIndexGuard(
	read: OfflineSearchReader,
	options: { enabled?: boolean } = { enabled: false },
) {
	const enabled =
		typeof options === "object" &&
		options !== null &&
		Object.getPrototypeOf(options) === Object.prototype &&
		Reflect.ownKeys(options).length === 1 &&
		Object.getOwnPropertyDescriptor(options, "enabled")?.value === true;
	let session: ReturnType<typeof createSession> | null = null;

	function switchAccount(accountId: string | null) {
		// Same canonical decimal account spelling as offlineIpcFacade.
		const previous = session;
		const next =
			enabled &&
			typeof read === "function" &&
			typeof accountId === "string" &&
			/^[1-9][0-9]{0,15}$/.test(accountId) &&
			Number.isSafeInteger(Number(accountId))
				? createSession(accountId, read)
				: null;
		session = next;
		previous?.revoke();
		return next;
	}

	return { switchAccount, logout: () => switchAccount(null) };
}
