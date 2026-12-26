import { createHash, generateKeyPairSync, sign } from "node:crypto";
import { describe, expect, it, vi } from "vitest";
import {
	createOfflineUpdateVerifyGuard,
	type OfflineUpdateManifest,
	type OfflineUpdateVerifyOptions,
} from "./offlineUpdateVerifyGuard";

const { publicKey, privateKey } = generateKeyPairSync("ed25519");
const jwk = publicKey.export({ format: "jwk" });
const publicKeyHex = Buffer.from(jwk.x!, "base64url").toString("hex");
const origin = "https://updates.example";
const digest = createHash("sha512").update("staged artifact").digest("hex");
const otherDigest = createHash("sha512").update("altered artifact").digest("hex");
const policy: OfflineUpdateVerifyOptions = {
	enabled: true,
	allowedOrigin: origin,
	currentVersion: "1.9.0",
	channel: "stable",
	publicKeyHex,
};
const allow = { action: "allow" };
const deny = { action: "deny" };

function signed(
	changes: Partial<Omit<OfflineUpdateManifest, "signatureHex">> = {},
	key = privateKey,
): OfflineUpdateManifest {
	const {
		version = "1.10.0",
		channel = "stable",
		url = `${origin}/app?token=private-marker`,
		sha512 = digest,
	} = changes;
	const message = JSON.stringify(["setjoin-update-v1", channel, version, url, sha512]);
	const signatureHex = sign(null, Buffer.from(message), key).toString("hex");
	return { version, channel, url, sha512, signatureHex };
}

describe("ADR-013 update policy", () => {
	it("requires explicit opt-in, an exact policy and a pinned key", () => {
		const manifest = signed();
		expect(createOfflineUpdateVerifyGuard().verify(manifest, digest)).toStrictEqual(deny);
		for (const options of [
			null,
			{},
			{ enabled: true },
			{ ...policy, enabled: undefined },
			{ ...policy, enabled: false },
			{ ...policy, enabled: 1 },
			{ ...policy, enabled: "true" },
			{ ...policy, channel: "nightly" },
			{ ...policy, currentVersion: "invalid" },
			{ ...policy, [Symbol()]: true },
			{ ...policy, extra: true },
			Object.create(policy),
			...["", "0".repeat(64), "f".repeat(63), "z".repeat(64), publicKeyHex + "\n"].map(
				(publicKeyHex) => ({ ...policy, publicKeyHex }),
			),
		]) {
			const guard = createOfflineUpdateVerifyGuard(options as OfflineUpdateVerifyOptions);
			expect(guard.verify(manifest, digest)).toStrictEqual(deny);
		}
		const extra = Reflect.apply(createOfflineUpdateVerifyGuard, null, [policy, {}]);
		expect(extra.verify(manifest, digest)).toStrictEqual(deny);
	});

	it("snapshots policy and returns only frozen, opaque decisions", () => {
		const options = { ...policy };
		const guard = createOfflineUpdateVerifyGuard(options);
		options.enabled = false;
		options.allowedOrigin = "https://other.example";
		options.currentVersion = "9.0.0";
		options.channel = "beta";
		options.publicKeyHex = "";
		const invalid = guard.verify(signed({ url: "https://[bad/?private-marker" }), digest);
		const valid = guard.verify(signed(), digest);
		expect(invalid).toStrictEqual(deny);
		expect(valid).toStrictEqual(allow);
		expect(Object.isFrozen(guard)).toBe(true);
		for (const result of [invalid, valid]) {
			expect(Reflect.ownKeys(result)).toEqual(["action"]);
			expect(Object.isFrozen(result)).toBe(true);
		}
	});

	it("never invokes getters, proxy traps or coercion on either input", () => {
		const trap = vi.fn(() => {
			throw new Error("private-marker");
		});
		const traps = {
			get: trap,
			getPrototypeOf: trap,
			ownKeys: trap,
			getOwnPropertyDescriptor: trap,
		};
		const manifest = signed();
		for (const options of [
			new Proxy(policy, traps),
			...Object.keys(policy).map((key) => Object.defineProperty({ ...policy }, key, { get: trap })),
		]) {
			expect(createOfflineUpdateVerifyGuard(options).verify(manifest, digest)).toStrictEqual(deny);
		}
		const guard = createOfflineUpdateVerifyGuard(policy);
		const revoked = Proxy.revocable(manifest, {});
		revoked.revoke();
		for (const input of [
			null,
			[manifest],
			Object.create(manifest),
			new Proxy(manifest, traps),
			revoked.proxy,
			{ ...manifest, publicKeyHex },
			{ ...manifest, [Symbol()]: true },
			{ ...manifest, url: { toString: trap } },
			...Object.keys(manifest).map((key) =>
				Object.defineProperty({ ...manifest }, key, { get: trap }),
			),
		]) {
			expect(guard.verify(input, digest)).toStrictEqual(deny);
		}
		expect(Reflect.apply(guard.verify, null, [manifest, digest, {}])).toStrictEqual(deny);
		expect(trap).not.toHaveBeenCalled();
		expect(guard.verify(manifest, digest)).toStrictEqual(allow);
	});
});

describe("signed update integrity", () => {
	it("binds every field to the pinned signer and never advances on failure", () => {
		const guard = createOfflineUpdateVerifyGuard(policy);
		const manifest = signed({ version: "9.0.0" });
		const { version, channel, url, sha512 } = manifest;
		const unsigned = { version, channel, url, sha512 };
		expect(Reflect.apply(guard.verify, null, [unsigned, digest])).toStrictEqual(deny);
		expect(Reflect.apply(guard.verify, null, [manifest])).toStrictEqual(deny);
		for (const input of [
			signed({}, generateKeyPairSync("ed25519").privateKey),
			{ ...manifest, version: "8.0.0" },
			{ ...manifest, url: `${origin}/replacement` },
			{ ...manifest, sha512: otherDigest },
			{ ...signed({ channel: "beta" }), channel: "stable" as const },
			{ ...manifest, signatureHex: "" },
			{ ...manifest, signatureHex: "0".repeat(128) },
			{ ...manifest, signatureHex: manifest.signatureHex + "ff" },
		]) {
			expect(guard.verify(input, input.sha512)).toStrictEqual(deny);
		}
		expect(guard.verify(manifest, otherDigest)).toStrictEqual(deny);
		expect(guard.verify(signed(), digest)).toStrictEqual(allow);
	});

	it("requires exact lowercase SHA-512 hex even when signed and matching", () => {
		const guard = createOfflineUpdateVerifyGuard(policy);
		for (const sha512 of [
			"",
			digest.toUpperCase(),
			digest.slice(1),
			digest + "0",
			digest + "\n",
			"g".repeat(128),
			"0".repeat(64),
		]) {
			expect(guard.verify(signed({ sha512 }), sha512)).toStrictEqual(deny);
		}
		expect(guard.verify(signed(), digest.toUpperCase())).toStrictEqual(deny);
		expect(guard.verify(signed(), digest)).toStrictEqual(allow);
	});
});

describe("update origins", () => {
	it("rejects unsafe origins even when explicitly configured and signed", () => {
		for (const allowedOrigin of [
			"http://updates.example",
			"https://updates.example:8443",
			"https://updates.example:",
			"https://@updates.example",
			"https://user:pass@updates.example",
			"https://127.0.0.1",
			"https://127.1",
			"https://0x7f000001",
			"https://0177.0.0.1",
			"https://2130706433",
			"https://[::1]",
			"https://localhost",
			"https://*.example",
			"https://updates..example",
			"https://xn--.example",
			"https://updates.example.",
			"https://%75pdates.example",
			"https:///updates.example",
		]) {
			const guard = createOfflineUpdateVerifyGuard({ ...policy, allowedOrigin });
			expect(guard.verify(signed({ url: `${allowedOrigin}/app` }), digest)).toStrictEqual(deny);
		}
		for (const suffix of ["/app", "/path/..", "/?", "#", "?token=private-marker"]) {
			const guard = createOfflineUpdateVerifyGuard({ ...policy, allowedOrigin: origin + suffix });
			expect(guard.verify(signed(), digest)).toStrictEqual(deny);
		}
	});

	it("compares exact HTTPS origins and rejects ambiguous or oversized targets", () => {
		const guard = createOfflineUpdateVerifyGuard({ ...policy, allowedOrigin: `${origin}/` });
		for (const url of [
			"//updates.example/app",
			"https://cdn.updates.example/app",
			`${origin}.other.example/app`,
			`${origin}@other.example/app`,
			"https://@updates.example/app",
			"https://user@updates.example/app",
			"https://%75pdates.example/app",
			`${origin}:8443/app`,
			`${origin}\\@other.example/app`,
			`${origin}/app#fragment`,
			`${origin}/%ff`,
			`${origin}/${"é".repeat(4096)}`,
		]) {
			expect(guard.verify(signed({ url }), digest)).toStrictEqual(deny);
		}
		for (const char of ["\0", "\t", "\r", "\n", "\u0085", "\u202e", "\u2066", "\u2028", "\u2029"]) {
			for (const value of [char, encodeURIComponent(char)]) {
				expect(guard.verify(signed({ url: `${origin}/a${value}b` }), digest)).toStrictEqual(deny);
			}
		}
		const valid = signed({ url: "https://UPDATES.example:443/app" });
		expect(guard.verify(valid, digest)).toStrictEqual(allow);
	});
});

describe("strict SemVer rollback protection", () => {
	it("refuses downgrades, replay, metadata-only changes and prereleases on stable", () => {
		const guard = createOfflineUpdateVerifyGuard(policy);
		for (const version of ["0.99.99", "1.8.99", "1.9.0", "1.9.0+new", "2.0.0-rc.1"]) {
			expect(guard.verify(signed({ version }), digest)).toStrictEqual(deny);
		}
		expect(guard.verify(signed({ channel: "beta" }), digest)).toStrictEqual(deny);
		expect(guard.verify(signed({ version: "1.10.0+001" }), digest)).toStrictEqual(allow);
		for (const version of ["1.9.99", "1.10.0", "1.10.0+002"]) {
			expect(guard.verify(signed({ version }), digest)).toStrictEqual(deny);
		}
		expect(guard.verify(signed({ version: "1.10.1" }), digest)).toStrictEqual(allow);
	});

	it("orders beta identifiers numerically and lexically without losing precision", () => {
		const guard = createOfflineUpdateVerifyGuard({ ...policy, channel: "beta" });
		for (const suffix of ["-1", "-alpha", "-alpha.2", "-alpha.10", "-beta", "-rc.1", ""]) {
			const manifest = signed({ version: `2.0.0${suffix}`, channel: "beta" });
			expect(guard.verify(manifest, digest)).toStrictEqual(allow);
			expect(guard.verify(manifest, digest)).toStrictEqual(deny);
		}
		const older = signed({ version: "2.0.0-rc.2", channel: "beta" });
		expect(guard.verify(older, digest)).toStrictEqual(deny);
		for (const version of ["2.0.9007199254740992", "2.0.9007199254740993"]) {
			expect(guard.verify(signed({ version, channel: "beta" }), digest)).toStrictEqual(allow);
		}
	});

	it("rejects malformed or oversized versions on either side of the comparison", () => {
		const options = { ...policy, channel: "beta" } as const;
		const guard = createOfflineUpdateVerifyGuard(options);
		for (const version of [
			"2",
			"2.0",
			"2.0.0.0",
			"v2.0.0",
			" 2.0.0",
			"02.0.0",
			"2.01.0",
			"2.0.00",
			"2.0.0-",
			"2.0.0-alpha.01",
			"2.0.0-alpha..2",
			"2.0.0+",
			"2.0.0+build.",
			"2.0.0\n",
			"2.0.0\u202e",
			`2.0.0+${"x".repeat(251)}`,
		]) {
			expect(guard.verify(signed({ version, channel: "beta" }), digest)).toStrictEqual(deny);
			const invalid = createOfflineUpdateVerifyGuard({ ...options, currentVersion: version });
			const next = signed({ version: "3.0.0", channel: "beta" });
			expect(invalid.verify(next, digest)).toStrictEqual(deny);
		}
	});
});
