import { isProxy } from "node:util/types";

// The longest canonical link has a 16-digit account and a 256-byte ASCII thread ID.
const ACCOUNT_PREFIX = "setjoin://account/";
export const MAX_DEEP_LINK_BYTES = ACCOUNT_PREFIX.length + 16 + "/inbox?t=".length + 256;
const INBOX_ROUTE = /^\/inbox(?:\?t=[A-Za-z0-9_-]{1,256})?$/;

function createSession(accountId: string) {
	const prefix = ACCOUNT_PREFIX + accountId;
	let active = true;

	function validate(...args: [input: unknown]) {
		const [input] = args;
		if (
			!active ||
			args.length !== 1 ||
			typeof input !== "string" ||
			input.length > MAX_DEEP_LINK_BYTES ||
			!input.startsWith(prefix)
		) {
			return null;
		}

		// Match raw ASCII before a URL parser can strip controls or resolve dot segments.
		// Only ASCII can match, so the length bound also caps accepted UTF-8 bytes.
		const route = input.slice(prefix.length);
		if (!INBOX_ROUTE.test(route)) return null;
		return Object.freeze({ accountId, route });
	}

	function revoke() {
		active = false;
	}

	return Object.freeze({ validate, revoke });
}

/**
 * ADR-013: main alone binds the authenticated account. Validate the original OS
 * link at dispatch time and use only the returned route in that account's window.
 * Never log the input, open it externally or expose the session on the bridge.
 */
export function createOfflineDeepLinkGuard(options: { enabled?: boolean } = { enabled: false }) {
	const enabled =
		typeof options === "object" &&
		options !== null &&
		!isProxy(options) &&
		Object.getPrototypeOf(options) === Object.prototype &&
		Reflect.ownKeys(options).length === 1 &&
		Object.getOwnPropertyDescriptor(options, "enabled")?.value === true;
	let session: ReturnType<typeof createSession> | null = null;

	function switchAccount(...args: [accountId: string | null]) {
		const [accountId] = args;
		session?.revoke();
		session =
			enabled &&
			args.length === 1 &&
			typeof accountId === "string" &&
			/^[1-9][0-9]{0,15}$/.test(accountId) &&
			Number.isSafeInteger(Number(accountId))
				? createSession(accountId)
				: null;
		return session;
	}

	return Object.freeze({ switchAccount, logout: () => switchAccount(null) });
}
