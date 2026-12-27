import { isIP } from "node:net";
import { domainToASCII, domainToUnicode } from "node:url";
import { isProxy } from "node:util/types";

export const MAX_PROXY_BYPASS_ENTRIES = 32;
const MAX_HOST_LENGTH = 253;
const MAX_PROXY_LENGTH = "socks5h://".length + MAX_HOST_LENGTH + ":65535".length;

export interface OfflineProxyPolicyOptions {
	readonly enabled?: boolean;
}

export interface OfflineProxyPolicy {
	/** Lowercase https or socks5h authority, optionally followed by a port. */
	readonly proxyUrl: string;
	/** Exact DNS names only. Supply an empty array for no bypasses. */
	readonly bypassList: readonly string[];
}

const DENY = Object.freeze({ allowed: false } as const);

function allow(
	scheme: "https" | "socks5h",
	hostname: string,
	port: number,
	bypassList: readonly string[],
) {
	return Object.freeze({ allowed: true, scheme, hostname, port, bypassList } as const);
}

export type OfflineProxyPolicyDecision = typeof DENY | ReturnType<typeof allow>;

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

// Require exact, canonical DNS names on both sides. Never let a URL parser
// repair an authority or interpret a Chromium bypass rule as a pattern.
function validHost(host: unknown): host is string {
	if (typeof host !== "string" || host.length > MAX_HOST_LENGTH || !host.includes(".")) {
		return false;
	}
	if (
		/^(?:localhost|wpad|metadata|instance-data)\./.test(host) ||
		/\.(?:localhost|localdomain|local|internal|home\.arpa|pac)$/.test(host)
	) {
		return false;
	}
	for (const label of host.split(".")) {
		if (!/^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/.test(label)) return false;
		if (label.startsWith("xn--")) {
			const decoded = domainToUnicode(label);
			if (decoded === label || domainToASCII(decoded) !== label) return false;
		}
	}
	// The special-host parser rewrites short, integer, hex and octal IPv4.
	// Apply it even to SOCKS, whose URL host would otherwise be opaque.
	return domainToASCII(host) === host && !isIP(host);
}

function snapshotBypass(value: unknown): readonly string[] | null {
	if (
		isProxy(value) ||
		!Array.isArray(value) ||
		Object.getPrototypeOf(value) !== Array.prototype ||
		value.length > MAX_PROXY_BYPASS_ENTRIES ||
		Reflect.ownKeys(value).length !== value.length + 1
	) {
		return null;
	}
	const hosts: string[] = [];
	for (let index = 0; index < value.length; index++) {
		const host = own(value, String(index));
		if (!validHost(host) || hosts.includes(host)) return null;
		hosts.push(host);
	}
	return Object.freeze(hosts);
}

/**
 * ADR-013 main only. Validate a trusted fixed proxy policy after sender checks.
 * Use only the returned snapshot. Denial must never select DIRECT, PAC or
 * auto-detection. The transport must enforce destination restrictions at
 * resolution/connect time and preserve remote DNS for socks5h.
 */
export function createOfflineProxyPolicyGuard(...config: [options?: OfflineProxyPolicyOptions]) {
	const options = config[0];
	const enabled = config.length === 1 && plain(options, 1) && own(options, "enabled") === true;

	function decide(...args: [policy: unknown]): OfflineProxyPolicyDecision {
		const policy = args[0];
		if (!enabled || args.length !== 1 || !plain(policy, 2)) return DENY;
		const url = own(policy, "proxyUrl");
		if (typeof url !== "string" || url.length > MAX_PROXY_LENGTH) return DENY;

		// Match the entire raw authority before normalization. No userinfo,
		// escapes, PAC paths, query, fragment, or additional proxy rules.
		const match = /^([a-z0-9]+):\/\/([a-z0-9.-]+)(?::([1-9][0-9]{0,4}))?$/.exec(url);
		if (!match) return DENY;
		const [, scheme, host, rawPort] = match;
		if ((scheme !== "https" && scheme !== "socks5h") || !validHost(host)) return DENY;
		const defaultPort = scheme === "https" ? 443 : 1080;
		const port = rawPort === undefined ? defaultPort : Number(rawPort);
		if (port > 65535) return DENY;
		const bypassList = snapshotBypass(own(policy, "bypassList"));
		return bypassList === null ? DENY : allow(scheme, host, port, bypassList);
	}

	return Object.freeze({ decide });
}
