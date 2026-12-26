import { domainToASCII, domainToUnicode } from "node:url";
import { isProxy } from "node:util/types";

export interface OfflineWebviewPolicyOptions {
	readonly enabled?: boolean;
	/** Trusted main-process configuration, never supplied by the requesting page. */
	readonly allowedOrigins: readonly string[];
}

const ALLOW = Object.freeze({ action: "allow" } as const);
const DENY = Object.freeze({ action: "deny" } as const);
export type OfflineWebviewPolicyDecision = typeof ALLOW | typeof DENY;

export const MAX_WEBVIEW_ORIGINS = 32;
const MAX_URL_BYTES = 8192;
const unsafeText = /[\p{Cc}\p{Cf}\p{Cs}\p{Zl}\p{Zp}\p{Default_Ignorable_Code_Point}\\]/u;
const authority = /^https:\/\/([a-z0-9.-]+|\[[a-f0-9:]+\])(?::[1-9][0-9]{0,4})?(?=[/?#]|$)/i;

function plain(value: unknown, fields: number): value is object {
	return (
		typeof value === "object" &&
		value !== null &&
		!isProxy(value) &&
		!Array.isArray(value) &&
		Object.getPrototypeOf(value) === Object.prototype &&
		Reflect.ownKeys(value).length === fields
	);
}

function own(record: object, key: string): unknown {
	const field = Object.getOwnPropertyDescriptor(record, key);
	return field?.enumerable === true && Object.hasOwn(field, "value") ? field.value : undefined;
}

function validHost(host: string): boolean {
	if (host.startsWith("[")) return true; // URL has validated the IPv6 literal.
	if (host.length > 253) return false;
	for (const label of host.split(".")) {
		if (!/^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/.test(label)) return false;
		if (label.startsWith("xn--")) {
			const decoded = domainToUnicode(label);
			if (decoded === label || domainToASCII(decoded) !== label) return false;
		}
	}
	return true;
}

function httpsOrigin(input: unknown, originOnly = false): string | null {
	if (
		typeof input !== "string" ||
		input.length > MAX_URL_BYTES ||
		Buffer.byteLength(input) > MAX_URL_BYTES ||
		/\s/u.test(input)
	) {
		return null;
	}
	// Check before URL can repair slashes, discard empty userinfo or collapse a path.
	const prefix = authority.exec(input);
	if (!prefix || (originOnly && input !== prefix[0] && input !== `${prefix[0]}/`)) return null;
	try {
		if (unsafeText.test(decodeURIComponent(input))) return null;
		const url = new URL(input);
		// Reject rewritten hosts, including shortened, octal and hexadecimal IPv4.
		if (url.hostname !== prefix[1].toLowerCase() || !validHost(url.hostname)) return null;
		return url.origin;
	} catch {
		// Parser exceptions may contain the full input.
		return null;
	}
}

function snapshot(options: unknown): ReadonlySet<string> | null {
	if (!plain(options, 2) || own(options, "enabled") !== true) return null;
	const list = own(options, "allowedOrigins");
	if (
		isProxy(list) ||
		!Array.isArray(list) ||
		Object.getPrototypeOf(list) !== Array.prototype ||
		list.length === 0 ||
		list.length > MAX_WEBVIEW_ORIGINS ||
		Reflect.ownKeys(list).length !== list.length + 1
	) {
		return null;
	}
	const origins = new Set<string>();
	for (let index = 0; index < list.length; index++) {
		const origin = httpsOrigin(own(list, String(index)), true);
		if (origin === null || origins.has(origin)) return null;
		origins.add(origin);
	}
	return origins;
}

// Exact shape excludes preload, nodeIntegrationInWorker, webviewTag,
// enableRemoteModule and future Electron switches, even if set to false.
function safePreferences(value: unknown): boolean {
	return (
		plain(value, 5) &&
		own(value, "contextIsolation") === true &&
		own(value, "sandbox") === true &&
		own(value, "nodeIntegration") === false &&
		own(value, "webSecurity") === true &&
		own(value, "allowRunningInsecureContent") === false
	);
}

/**
 * ADR-013 main only. Check a complete { url, webPreferences } snapshot before
 * use. Never merge overrides after approval. Keep navigation and IPC checks
 * in force for subsequent redirects and renderer requests.
 */
export function createOfflineWebviewPolicyGuard(
	...config: [options?: OfflineWebviewPolicyOptions]
) {
	const origins = config.length === 1 ? snapshot(config[0]) : null;

	function decide(...args: [request: unknown]): OfflineWebviewPolicyDecision {
		const request = args[0];
		if (!origins || args.length !== 1 || !plain(request, 2)) return DENY;
		if (!safePreferences(own(request, "webPreferences"))) return DENY;
		const origin = httpsOrigin(own(request, "url"));
		return origin !== null && origins.has(origin) ? ALLOW : DENY;
	}

	return Object.freeze({ decide });
}
