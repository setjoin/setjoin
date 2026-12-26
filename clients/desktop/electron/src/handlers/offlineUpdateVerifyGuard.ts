import { createPublicKey, verify as verifySignature } from "node:crypto";
import { isIP } from "node:net";
import { isProxy } from "node:util/types";

export interface OfflineUpdateVerifyOptions {
	readonly enabled?: boolean;
	readonly allowedOrigin: string;
	readonly currentVersion: string;
	readonly channel: "stable" | "beta";
	/** Raw Ed25519 public key pinned by the packaged main process. */
	readonly publicKeyHex: string;
}

/** Ed25519 signs UTF-8 JSON.stringify(["setjoin-update-v1", channel, version, url, sha512]). */
export interface OfflineUpdateManifest {
	readonly version: string;
	readonly channel: OfflineUpdateVerifyOptions["channel"];
	readonly url: string;
	readonly sha512: string;
	readonly signatureHex: string;
}

const ALLOW = Object.freeze({ action: "allow" } as const);
const DENY = Object.freeze({ action: "deny" } as const);
export type OfflineUpdateDecision = typeof ALLOW | typeof DENY;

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

function hex(value: unknown, length: number): value is string {
	return typeof value === "string" && value.length === length && /^[0-9a-f]+$/.test(value);
}

const MAX_URL_BYTES = 8192;
const unsafeText = /[\p{Cc}\p{Cf}\p{Cs}\p{Zl}\p{Zp}\\]/u;

function updateOrigin(input: unknown, originOnly = false): string | null {
	if (
		typeof input !== "string" ||
		input.length > MAX_URL_BYTES ||
		Buffer.byteLength(input) > MAX_URL_BYTES ||
		/[\s#]/u.test(input) ||
		unsafeText.test(input)
	) {
		return null;
	}

	// Inspect the authority before URL can discard empty userinfo or repair slashes.
	const prefix = /^https:\/\/([a-z0-9.-]+)(?::443)?(?=[/?]|$)/i.exec(input);
	if (!prefix || prefix[1].length > 253) return null;
	if (originOnly && input !== prefix[0] && input !== `${prefix[0]}/`) return null;
	try {
		if (unsafeText.test(decodeURIComponent(input))) return null;
		const { hostname, origin } = new URL(input);
		// URL canonicalizes non-decimal and abbreviated IPv4 before isIP.
		if (isIP(hostname) || !hostname.includes(".") || hostname.endsWith(".localhost")) return null;
		for (const label of hostname.split(".")) {
			if (!/^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/.test(label)) return null;
		}
		return origin;
	} catch {
		return null;
	}
}

interface Version {
	core: string[];
	prerelease: string[];
}

function parseVersion(input: unknown): Version | null {
	if (typeof input !== "string" || input.length > 256) return null;
	const match = /^(\d+\.\d+\.\d+)(?:-([0-9A-Za-z.-]+))?(?:\+([0-9A-Za-z.-]+))?$/.exec(input);
	if (!match) return null;
	const core = match[1].split(".");
	const prerelease = match[2]?.split(".") ?? [];
	const build = match[3]?.split(".") ?? [];
	if (build.includes("") || [...core, ...prerelease].some((id) => !id || /^0\d+$/.test(id))) {
		return null;
	}
	return { core, prerelease };
}

// SemVer ignores build metadata. Compare canonical decimal strings without rounding.
function compareIdentifiers(left: string[], right: string[]): number {
	for (let i = 0; i < Math.min(left.length, right.length); i++) {
		const a = left[i];
		const b = right[i];
		if (a === b) continue;
		const numericA = /^\d+$/.test(a);
		const numericB = /^\d+$/.test(b);
		if (numericA !== numericB) return numericA ? -1 : 1;
		if (numericA && a.length !== b.length) return a.length - b.length;
		return a < b ? -1 : 1;
	}
	return left.length - right.length;
}

function newer(candidate: Version, current: Version): boolean {
	const core = compareIdentifiers(candidate.core, current.core);
	if (core !== 0) return core > 0;
	if (!current.prerelease.length) return false;
	return (
		!candidate.prerelease.length ||
		compareIdentifiers(candidate.prerelease, current.prerelease) > 0
	);
}

function snapshot(input: unknown) {
	if (!plain(input, 5) || own(input, "enabled") !== true) return null;
	const origin = updateOrigin(own(input, "allowedOrigin"), true);
	const current = parseVersion(own(input, "currentVersion"));
	const channel = own(input, "channel");
	const key = own(input, "publicKeyHex");
	if (
		!origin ||
		!current ||
		(channel !== "stable" && channel !== "beta") ||
		!hex(key, 64) ||
		/^0+$/.test(key)
	) {
		return null;
	}
	try {
		const x = Buffer.from(key, "hex").toString("base64url");
		const publicKey = createPublicKey({ format: "jwk", key: { kty: "OKP", crv: "Ed25519", x } });
		return { origin, current, channel, publicKey };
	} catch {
		return null;
	}
}

/**
 * ADR-013 main only. Pin policy in the app, never in the feed or renderer.
 * Pass the SHA-512 computed independently over the staged artifact immediately
 * before install. Each acceptance advances this guard's floor. Restore the latest
 * trusted version when constructing a new guard. No download or install here.
 */
export function createOfflineUpdateVerifyGuard(...config: [options?: OfflineUpdateVerifyOptions]) {
	const policy = config.length === 1 ? snapshot(config[0]) : null;

	function verify(
		...args: [manifest: OfflineUpdateManifest, artifactSha512: string]
	): OfflineUpdateDecision {
		const [manifest, artifactSha512] = args;
		if (!policy || args.length !== 2 || !plain(manifest, 5)) return DENY;
		const version = own(manifest, "version");
		const channel = own(manifest, "channel");
		const url = own(manifest, "url");
		const sha512 = own(manifest, "sha512");
		const signature = own(manifest, "signatureHex");
		const candidate = parseVersion(version);
		if (
			channel !== policy.channel ||
			!candidate ||
			(channel === "stable" && candidate.prerelease.length > 0) ||
			!newer(candidate, policy.current) ||
			updateOrigin(url) !== policy.origin ||
			!hex(sha512, 128) ||
			sha512 !== artifactSha512 ||
			!hex(signature, 128)
		) {
			return DENY;
		}

		const payload = JSON.stringify(["setjoin-update-v1", channel, version, url, sha512]);
		try {
			const bytes = Buffer.from(signature, "hex");
			if (!verifySignature(null, Buffer.from(payload), policy.publicKey, bytes)) return DENY;
		} catch {
			return DENY;
		}
		policy.current = candidate;
		return ALLOW;
	}

	return Object.freeze({ verify });
}
