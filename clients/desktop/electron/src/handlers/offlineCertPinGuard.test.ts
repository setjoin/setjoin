import { createHash, timingSafeEqual, X509Certificate } from "node:crypto";
import { describe, expect, it, vi } from "vitest";
import {
	createOfflineCertPinGuard,
	type OfflineCertPinOptions,
	type OfflineCertPinPeer,
} from "./offlineCertPinGuard";

vi.mock("node:crypto", async (importOriginal) => {
	const crypto = await importOriginal<typeof import("node:crypto")>();
	return { ...crypto, timingSafeEqual: vi.fn(crypto.timingSafeEqual) };
});

// Synthetic public leaf. The expected pin was computed independently with OpenSSL.
const certificatePem = `-----BEGIN CERTIFICATE-----
MIIBXjCCARCgAwIBAgIUMCaMfI4knT1xo4hGumBBwxabMEcwBQYDK2VwMBcxFTAT
BgNVBAMMDG1haWwuZXhhbXBsZTAeFw0yNjEyMjYyMTMxMjlaFw0yNzEyMjYyMTMx
MjlaMBcxFTATBgNVBAMMDG1haWwuZXhhbXBsZTAqMAUGAytlcAMhAAjrCK3KA5Hz
nZW0NjX/E/GqTdQdmOySPplib2pUWbkNo24wbDAdBgNVHQ4EFgQUWP0OSn+lQCpY
OFZujbeVd8M6fjQwPQYDVR0RBDYwNIIMbWFpbC5leGFtcGxlgg1vdGhlci5leGFt
cGxlghV4bi0tYmNoZXIta3ZhLmV4YW1wbGUwDAYDVR0TAQH/BAIwADAFBgMrZXAD
QQDwNEmMAD/+huAi7eq9V2DocRy7fwfeXwdzvty/AxGXJgA+Y9NGuZm+AaZInrMe
2UXV6Us77YK5FpqzAuckNfAD
-----END CERTIFICATE-----
`;
const leafPin = "2575db95e0c823232b7c5e80dd7d3006549a3edecc5793fc7759c77f8b69d556";
const otherPin = "ab".repeat(32);
const now = Date.UTC(2027, 0, 1);
const policy: OfflineCertPinOptions = {
	enabled: true,
	hostname: "mail.example",
	primarySpkiSha256: leafPin,
	backupSpkiSha256: otherPin,
	expiresAtMs: now + 1000,
};
const peer: OfflineCertPinPeer = { hostname: policy.hostname, errorCode: 0, certificatePem };
const allow = { action: "allow" };
const deny = { action: "deny" };

describe("ADR-013 TLS certificate pins", () => {
	it("compares both digests even on a primary hit and rejects a whole-certificate hash", () => {
		const fingerprint = createHash("sha256").update(new X509Certificate(certificatePem).raw);
		for (const [primarySpkiSha256, backupSpkiSha256, expected] of [
			[leafPin, otherPin, allow],
			[otherPin, leafPin, allow],
			[fingerprint.digest("hex"), otherPin, deny],
		] as const) {
			const guard = createOfflineCertPinGuard({ ...policy, primarySpkiSha256, backupSpkiSha256 });
			vi.mocked(timingSafeEqual).mockClear();
			expect(guard.verify(peer, now)).toStrictEqual(expected);
			expect(timingSafeEqual).toHaveBeenCalledTimes(2);
		}
	});

	it("requires explicit opt-in, two distinct nonzero pins and canonical SHA-256 hex", () => {
		expect(createOfflineCertPinGuard().verify(peer, now)).toStrictEqual(deny);
		for (const options of [
			{},
			{ enabled: true },
			{ ...policy, enabled: false },
			{ ...policy, enabled: undefined },
			{ ...policy, enabled: 1 },
			{ ...policy, enabled: "true" },
			{ ...policy, backupSpkiSha256: leafPin },
		]) {
			const guard = createOfflineCertPinGuard(options as OfflineCertPinOptions);
			expect(guard.verify(peer, now)).toStrictEqual(deny);
		}
		for (const bad of [
			undefined,
			"",
			"0".repeat(64),
			"g".repeat(64),
			otherPin.toUpperCase(),
			otherPin.slice(1),
			otherPin + "0",
			otherPin + "\n",
			Buffer.from(otherPin, "hex"),
		]) {
			for (const options of [
				{ ...policy, backupSpkiSha256: bad },
				{ ...policy, primarySpkiSha256: bad, backupSpkiSha256: leafPin },
			]) {
				const guard = createOfflineCertPinGuard(options as OfflineCertPinOptions);
				expect(guard.verify(peer, now)).toStrictEqual(deny);
			}
		}
	});

	it("requires Chromium success, a matching DNS SAN and a current certificate", () => {
		const guard = createOfflineCertPinGuard({ ...policy, expiresAtMs: Number.MAX_SAFE_INTEGER });
		for (const errorCode of [-202, -1, -0, 1, NaN, false, "0", undefined]) {
			const input = { ...peer, errorCode } as OfflineCertPinPeer;
			expect(guard.verify(input, now)).toStrictEqual(deny);
		}
		const hostname = "wrong.example";
		const wrong = createOfflineCertPinGuard({ ...policy, hostname });
		expect(wrong.verify({ ...peer, hostname }, now)).toStrictEqual(deny);
		const leaf = new X509Certificate(certificatePem);
		const fresh = createOfflineCertPinGuard(policy);
		const start = leaf.validFromDate.getTime();
		expect(fresh.verify(peer, start - 1)).toStrictEqual(deny);
		expect(fresh.verify(peer, start)).toStrictEqual(allow);
		const end = leaf.validToDate.getTime();
		expect(guard.verify(peer, end - 1)).toStrictEqual(allow);
		expect(guard.verify(peer, end)).toStrictEqual(deny);
	});

	it("binds the exact configured host even when both names are on the certificate", () => {
		const guard = createOfflineCertPinGuard(policy);
		const aliases = ["other.example", "sub.mail.example", "mail.example.net", "MAIL.example"];
		for (const hostname of aliases) {
			expect(guard.verify({ ...peer, hostname }, now)).toStrictEqual(deny);
		}
		const hostname = "xn--bcher-kva.example";
		const idn = createOfflineCertPinGuard({ ...policy, hostname });
		expect(idn.verify({ ...peer, hostname }, now)).toStrictEqual(allow);
	});

	it("rejects noncanonical names, numeric aliases, wildcards and invalid labels", () => {
		for (const hostname of [
			"",
			"mail",
			"MAIL.example",
			"mail.example.",
			"mail..example",
			"-mail.example",
			"mail-.example",
			"mail_example.test",
			"*.example",
			"192.0.2.1",
			"192.1",
			"0300.0.2.1",
			"0xc0.0x0.0x02.0x01",
			"[2001:db8::1]",
			"2001:db8::1",
			"mail.example:443",
			"https://mail.example",
			"user@mail.example",
			"%6dail.example",
			"bücher.example",
			"xn--a.example",
			"mail.\u202eexample",
			"mail.example\n",
			`${"a".repeat(64)}.example`,
			Array(4).fill("a".repeat(63)).join("."),
		]) {
			vi.mocked(timingSafeEqual).mockClear();
			const guard = createOfflineCertPinGuard({ ...policy, hostname });
			expect(guard.verify({ ...peer, hostname }, now)).toStrictEqual(deny);
			expect(timingSafeEqual).not.toHaveBeenCalled();
		}
	});

	it("keeps the policy deadline exclusive and the clock floor across denials", () => {
		const guard = createOfflineCertPinGuard(policy);
		expect(guard.verify(peer, now)).toStrictEqual(allow);
		expect(guard.verify(peer, now)).toStrictEqual(allow);
		expect(guard.verify(peer, now - 1)).toStrictEqual(deny);
		expect(guard.verify({ ...peer, errorCode: -1 }, now + 1)).toStrictEqual(deny);
		expect(guard.verify(peer, now)).toStrictEqual(deny);
		expect(guard.verify(peer, policy.expiresAtMs - 1)).toStrictEqual(allow);
		expect(guard.verify(peer, policy.expiresAtMs)).toStrictEqual(deny);
		expect(guard.verify(peer, policy.expiresAtMs - 1)).toStrictEqual(deny);
	});

	it("rejects invalid times without rounding or poisoning the floor", () => {
		const guard = createOfflineCertPinGuard(policy);
		for (const value of [-0, -1, now + 0.5, 2 ** 53, NaN, Infinity, String(now), null, true]) {
			const bad = createOfflineCertPinGuard({ ...policy, expiresAtMs: value as number });
			expect(bad.verify(peer, now)).toStrictEqual(deny);
			expect(guard.verify(peer, value as number)).toStrictEqual(deny);
		}
		expect(guard.verify({ ...peer, hostname: "other.example" }, 2 ** 52)).toStrictEqual(deny);
		expect(guard.verify(peer, now)).toStrictEqual(allow);
	});

	it("snapshots policy and exposes only frozen decisions, including on parser errors", () => {
		const options = { ...policy };
		const guard = createOfflineCertPinGuard(options);
		options.enabled = false;
		options.primarySpkiSha256 = "";
		options.hostname = "other.example";
		options.expiresAtMs = now;
		expect(Object.isFrozen(guard)).toBe(true);
		expect(Reflect.ownKeys(guard)).toEqual(["verify"]);
		for (const pem of [
			"",
			`bad ${policy.hostname} ${leafPin}`,
			certificatePem.slice(0, -40),
			certificatePem + certificatePem,
			"extra\n" + certificatePem,
			certificatePem + "\0",
			"x".repeat(65537),
		]) {
			const result = guard.verify({ ...peer, certificatePem: pem }, now);
			expect(result).toStrictEqual(deny);
			expect(Object.isFrozen(result)).toBe(true);
			expect(Reflect.ownKeys(result)).toEqual(["action"]);
		}
		const result = guard.verify({ ...peer, certificatePem: certificatePem.trimEnd() }, now);
		expect(result).toStrictEqual(allow);
		expect(Object.isFrozen(result)).toBe(true);
		expect(Reflect.ownKeys(result)).toEqual(["action"]);
		const crlf = certificatePem.replaceAll("\n", "\r\n");
		expect(guard.verify({ ...peer, certificatePem: crlf }, now)).toStrictEqual(allow);
	});

	it("rejects proxies, accessors, hidden fields and coercion without invoking code", () => {
		const trap = vi.fn(() => {
			throw new Error("private-marker");
		});
		function malformed(input: object): unknown[] {
			const revoked = Proxy.revocable(input, {});
			revoked.revoke();
			return [
				null,
				[input],
				Object.create(input),
				Object.assign(Object.create(null), input),
				{ ...input, [Symbol()]: true },
				{ ...input, extra: true },
				Object.defineProperty({ ...input }, "hidden", { value: true }),
				revoked.proxy,
				new Proxy(input, {
					get: trap,
					ownKeys: trap,
					getPrototypeOf: trap,
					getOwnPropertyDescriptor: trap,
				}),
				...Object.keys(input).flatMap((key) => [
					Object.defineProperty({ ...input }, key, { get: trap }),
					Object.defineProperty({ ...input }, key, { enumerable: false }),
					{ ...input, [key]: { toString: trap, valueOf: trap } },
				]),
			];
		}
		for (const options of malformed(policy)) {
			const guard = createOfflineCertPinGuard(options as OfflineCertPinOptions);
			expect(guard.verify(peer, now)).toStrictEqual(deny);
		}
		const guard = createOfflineCertPinGuard(policy);
		for (const input of malformed(peer)) {
			expect(guard.verify(input as OfflineCertPinPeer, now + 1)).toStrictEqual(deny);
		}
		const extra = Reflect.apply(createOfflineCertPinGuard, null, [policy, {}]);
		expect(extra.verify(peer, now)).toStrictEqual(deny);
		expect(Reflect.apply(guard.verify, null, [peer])).toStrictEqual(deny);
		expect(Reflect.apply(guard.verify, null, [peer, now, {}])).toStrictEqual(deny);
		expect(trap).not.toHaveBeenCalled();
		expect(guard.verify(peer, now)).toStrictEqual(allow);
	});
});
