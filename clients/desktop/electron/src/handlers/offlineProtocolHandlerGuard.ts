import { isProxy } from "node:util/types";

export const MAX_PROTOCOL_URL_BYTES = 8192;
const ORIGINS = ["setjoin://app/", "app://setjoin/"] as const;
const ASSET_ROOTS = ["_app/", "brand/", "fonts/", "excalidraw/"] as const;
const SEGMENT = /^[A-Za-z0-9_-]+(?:\.[A-Za-z0-9_-]+)*$/;
const DEVICE_NAME = /^(?:con|prn|aux|nul|com[0-9]|lpt[0-9])(?:\.|$)/i;

const DENY = Object.freeze({ action: "deny" } as const);
export type OfflineProtocolDecision =
	| typeof DENY
	| { readonly action: "allow"; readonly assetKey: string };

function plain(value: unknown, fields: number): value is object {
	return (
		typeof value === "object" &&
		value !== null &&
		!isProxy(value) &&
		Object.getPrototypeOf(value) === Object.prototype &&
		Reflect.ownKeys(value).length === fields
	);
}

function own(record: object, key: string): unknown {
	const descriptor = Object.getOwnPropertyDescriptor(record, key);
	return descriptor && Object.hasOwn(descriptor, "value") ? descriptor.value : undefined;
}

function bundledAsset(input: unknown): string | null {
	if (typeof input !== "string" || input.length > MAX_PROTOCOL_URL_BYTES) return null;

	// Match the raw authority including its closing slash before URL normalization.
	// The bundle uses ASCII names, so no percent escapes or decoding are needed.
	const origin = ORIGINS.find((prefix) => input.startsWith(prefix));
	if (!origin) return null;
	const key = input.slice(origin.length);
	if (key === "index.html" || key === "manifest.webmanifest") return key;
	if (!ASSET_ROOTS.some((root) => key.startsWith(root))) return null;

	// Exclude empty and dot segments, Windows devices, drives, streams and aliases.
	for (const segment of key.split("/")) {
		if (segment.length > 255 || !SEGMENT.test(segment) || DEVICE_NAME.test(segment)) return null;
	}
	return key;
}

/**
 * ADR-013 main only. Pass a plain { method, url } snapshot from the protocol
 * callback. Look up the returned key in the trusted webmail bundle only.
 * Never reopen the input URL, log it or fall back to a filesystem lookup.
 * Account links belong to the separate authenticated deep-link guard.
 */
export function createOfflineProtocolHandlerGuard(
	...config: [options?: { readonly enabled?: boolean }]
) {
	const options = config[0];
	const enabled = config.length === 1 && plain(options, 1) && own(options, "enabled") === true;

	function decide(...args: [request: unknown]): OfflineProtocolDecision {
		const request = args[0];
		if (!enabled || args.length !== 1 || !plain(request, 2) || own(request, "method") !== "GET") {
			return DENY;
		}
		const assetKey = bundledAsset(own(request, "url"));
		if (assetKey === null) return DENY;
		return Object.freeze({ action: "allow", assetKey } as const);
	}

	return Object.freeze({ decide });
}
