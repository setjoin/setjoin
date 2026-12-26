import { createHash, timingSafeEqual, X509Certificate } from "node:crypto";
import { isIP } from "node:net";
import { domainToASCII, domainToUnicode } from "node:url";
import { isProxy } from "node:util/types";

export interface OfflineCertPinOptions {
	readonly enabled?: boolean;
	readonly hostname: string;
	/** Distinct SHA-256 digests of DER SubjectPublicKeyInfo, in lowercase hex. */
	readonly primarySpkiSha256: string;
	readonly backupSpkiSha256: string;
	readonly expiresAtMs: number;
}

/** Main snapshots these fields from one Electron certificate verification request. */
export interface OfflineCertPinPeer {
	readonly hostname: string;
	readonly errorCode: number;
	readonly certificatePem: string;
}

const ALLOW = Object.freeze({ action: "allow" } as const);
const DENY = Object.freeze({ action: "deny" } as const);
export type OfflineCertPinDecision = typeof ALLOW | typeof DENY;

const MAX_PEM_LENGTH = 64 * 1024;
const ZERO_DIGEST = Buffer.alloc(32);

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
	const field = Object.getOwnPropertyDescriptor(record, key);
	return field?.enumerable && Object.hasOwn(field, "value") ? field.value : undefined;
}

function milliseconds(value: unknown): value is number {
	return (
		typeof value === "number" &&
		Number.isSafeInteger(value) &&
		value >= 0 &&
		!Object.is(value, -0)
	);
}

function canonicalHost(host: unknown): host is string {
	if (typeof host !== "string" || host.length > 253 || !host.includes(".")) return false;
	for (const label of host.split(".")) {
		if (!/^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/.test(label)) return false;
		// Some URL parsers preserve malformed A-labels unchanged.
		if (label.startsWith("xn--")) {
			const decoded = domainToUnicode(label);
			if (decoded === label || domainToASCII(decoded) !== label) return false;
		}
	}
	// The WHATWG parser also rewrites abbreviated, octal and hexadecimal IPv4.
	return domainToASCII(host) === host && !isIP(host);
}

function pin(value: unknown): Buffer | null {
	if (typeof value !== "string" || value.length !== 64 || !/^[0-9a-f]+$/.test(value)) return null;
	const bytes = Buffer.from(value, "hex");
	return timingSafeEqual(bytes, ZERO_DIGEST) ? null : bytes;
}

function snapshot(input: unknown) {
	if (!plain(input, 5) || own(input, "enabled") !== true) return null;
	const hostname = own(input, "hostname");
	const expiresAtMs = own(input, "expiresAtMs");
	if (!canonicalHost(hostname) || !milliseconds(expiresAtMs) || expiresAtMs === 0) return null;
	const primary = pin(own(input, "primarySpkiSha256"));
	const backup = pin(own(input, "backupSpkiSha256"));
	if (!primary || !backup || timingSafeEqual(primary, backup)) return null;
	return { hostname, expiresAtMs, primary, backup };
}

/**
 * ADR-013 main only. Keep one guard for the lifetime of a trusted host policy.
 * Use request.certificate.data and Unix milliseconds from main, never IPC.
 * On allow retain Chromium's default verification. Never override a TLS error.
 */
export function createOfflineCertPinGuard(...config: [options?: OfflineCertPinOptions]) {
	const policy = config.length === 1 ? snapshot(config[0]) : null;
	let lastSeenMs = 0;

	function verify(...args: [peer: OfflineCertPinPeer, nowMs: number]): OfflineCertPinDecision {
		const [peer, nowMs] = args;
		if (
			!policy ||
			args.length !== 2 ||
			!milliseconds(nowMs) ||
			nowMs < lastSeenMs ||
			!plain(peer, 3) ||
			own(peer, "hostname") !== policy.hostname
		) {
			return DENY;
		}
		const errorCode = own(peer, "errorCode");
		const pem = own(peer, "certificatePem");
		if (
			!Number.isSafeInteger(errorCode) ||
			Object.is(errorCode, -0) ||
			typeof pem !== "string" ||
			pem.length === 0 ||
			pem.length > MAX_PEM_LENGTH
		) {
			return DENY;
		}
		// Record trusted time even on TLS failure or expiry. A rollback cannot revive a pin.
		lastSeenMs = nowMs;
		if (nowMs >= policy.expiresAtMs || errorCode !== 0) return DENY;
		try {
			const normalized = pem.replaceAll("\r\n", "\n");
			const leaf = new X509Certificate(normalized);
			// OpenSSL can silently skip surrounding text or additional certificates.
			if (
				leaf.toString() !== (normalized.endsWith("\n") ? normalized : `${normalized}\n`) ||
				leaf.ca ||
				!(leaf.validFromDate.getTime() <= nowMs && nowMs < leaf.validToDate.getTime()) ||
				!leaf.checkHost(policy.hostname, { subject: "never", wildcards: false })
			) {
				return DENY;
			}
			const spki = leaf.publicKey.export({ type: "spki", format: "der" });
			const digest = createHash("sha256").update(spki).digest();
			const primary = timingSafeEqual(digest, policy.primary);
			const backup = timingSafeEqual(digest, policy.backup);
			return primary || backup ? ALLOW : DENY;
		} catch {
			// Parser and crypto errors may include peer data.
			return DENY;
		}
	}

	return Object.freeze({ verify });
}
