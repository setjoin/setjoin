import { describe, expect, it, vi } from "vitest";
import {
	createOfflineProxyPolicyGuard,
	MAX_PROXY_BYPASS_ENTRIES,
	type OfflineProxyPolicy,
	type OfflineProxyPolicyDecision,
} from "./offlineProxyPolicyGuard";

const enabled = { enabled: true } as const;
const policy = {
	proxyUrl: "https://proxy.example:8443",
	bypassList: ["mail.example"],
} satisfies OfflineProxyPolicy;
const { decide } = createOfflineProxyPolicyGuard(enabled);

function denied(decision: OfflineProxyPolicyDecision) {
	expect(decision).toStrictEqual({ allowed: false });
	expect(Reflect.ownKeys(decision)).toEqual(["allowed"]);
	expect(Object.isFrozen(decision)).toBe(true);
}

describe("ADR-013 offline proxy policy", () => {
	it("requires exactly one explicit own opt-in and snapshots it", () => {
		for (const args of [
			[],
			[undefined],
			[null],
			[{}],
			[{ enabled: false }],
			[{ enabled: 1 }],
			[{ enabled: "true" }],
			[Object.create(enabled)],
			[Object.assign(Object.create(null), enabled)],
			[Object.defineProperty({}, "enabled", { value: true })],
			[Object.defineProperty({ ...enabled }, "hidden", { value: true })],
			[{ ...enabled, [Symbol()]: true }],
			[enabled, true],
		]) {
			denied(Reflect.apply(createOfflineProxyPolicyGuard, null, args).decide(policy));
		}
		const options = { enabled: true };
		const guard = createOfflineProxyPolicyGuard(options);
		options.enabled = false;
		expect(Object.isFrozen(guard)).toBe(true);
		expect(guard.decide(policy).allowed).toBe(true);
	});

	it("admits fixed endpoints and returns an independent frozen snapshot", () => {
		for (const [proxyUrl, scheme, port] of [
			["https://proxy.example", "https", 443],
			[policy.proxyUrl, "https", 8443],
			["socks5h://proxy.example", "socks5h", 1080],
			["socks5h://proxy.example:65535", "socks5h", 65535],
		] as const) {
			const bypassList = ["mail.example", "xn--bcher-kva.example"];
			const result = decide({ proxyUrl, bypassList });
			bypassList[0] = "*";
			expect(result).toStrictEqual({
				allowed: true,
				scheme,
				hostname: "proxy.example",
				port,
				bypassList: ["mail.example", "xn--bcher-kva.example"],
			});
			expect(Object.isFrozen(result)).toBe(true);
			expect(result.allowed && Object.isFrozen(result.bypassList)).toBe(true);
		}
		expect(decide(Object.freeze({ ...policy, bypassList: Object.freeze([]) })).allowed).toBe(true);
	});

	it("denies extra arguments, unexpected keys and PAC or discovery configuration", () => {
		denied(Reflect.apply(decide, null, []));
		denied(Reflect.apply(decide, null, [policy, true]));
		for (const input of [
			null,
			undefined,
			policy.proxyUrl,
			[policy],
			Object.create(policy),
			Object.assign(Object.create(null), policy),
			{ proxyUrl: policy.proxyUrl },
			{ ...policy, proxyUrl: [policy.proxyUrl] },
			{ ...policy, mode: "auto_detect" },
			{ ...policy, pacScript: "https://proxy.example/config.pac" },
			{ ...policy, [Symbol()]: true },
			Object.defineProperty({ ...policy }, "hidden", { value: true }),
		]) {
			denied(decide(input));
		}
	});

	it("never executes proxy traps, accessors or coercion hooks", () => {
		const trap = vi.fn((): never => {
			throw new Error("private-marker");
		});
		const traps = {
			get: trap,
			getPrototypeOf: trap,
			getOwnPropertyDescriptor: trap,
			ownKeys: trap,
		};
		const accessor = { enumerable: true, get: trap };
		const revoked = Proxy.revocable(policy, traps);
		revoked.revoke();
		const revokedList = Proxy.revocable(policy.bypassList, traps);
		revokedList.revoke();
		for (const options of [
			new Proxy(enabled, traps),
			Object.defineProperty({}, "enabled", accessor),
		]) {
			denied(createOfflineProxyPolicyGuard(options).decide(policy));
		}
		for (const input of [
			revoked.proxy,
			new Proxy(policy, traps),
			{ ...policy, proxyUrl: { toString: trap } },
			{ ...policy, bypassList: revokedList.proxy },
			{ ...policy, bypassList: new Proxy(policy.bypassList, traps) },
			{ ...policy, bypassList: [new Proxy({}, traps)] },
			{ ...policy, bypassList: Object.defineProperty([], "0", accessor) },
			Object.defineProperty({ ...policy }, "proxyUrl", accessor),
			Object.defineProperty({ ...policy }, "bypassList", accessor),
			Object.defineProperty({ ...policy }, "proxyUrl", { enumerable: false }),
			Object.defineProperty({ ...policy }, "bypassList", { enumerable: false }),
		]) {
			denied(decide(input));
		}
		expect(trap).not.toHaveBeenCalled();
	});

	it("refuses unsafe schemes, userinfo, PAC URLs and parser repairs without echoing input", () => {
		for (const proxyUrl of [
			"",
			"http://proxy.example",
			"socks5://proxy.example",
			"javascript:private-marker",
			"data:application/x-ns-proxy-autoconfig,private-marker",
			"file:///config.pac",
			"pac+https://proxy.example",
			"https://proxy.example/proxy.pac",
			"https://proxy.example/wpad.dat",
			"https://proxy.example/a/..",
			"https://proxy.example?private-marker",
			"https://proxy.example#private-marker",
			"https://@proxy.example",
			"https://private-marker@proxy.example",
			"socks5h://user:private-marker@proxy.example:1080",
			"https://user%40proxy.example",
			"https://proxy.example\\@other.example",
			"https:///proxy.example",
			"https://proxy.example;direct://",
			"https://proxy.example:",
			"https://proxy.example:0",
			"https://proxy.example:0443",
			"https://proxy.example:65536",
			"https://proxy.example:123456",
			" https://proxy.example",
			"https://proxy.example\n",
			"ht\ttps://proxy.example",
			`https://${"a".repeat(8192)}.example`,
		]) {
			denied(decide({ ...policy, proxyUrl }));
		}
	});

	it("rejects local, metadata, numeric and ambiguous hosts in every position", () => {
		for (const host of [
			"localhost",
			"localhost.localdomain",
			"mail.localhost",
			"mail.local",
			"metadata.google.internal",
			"metadata.goog",
			"instance-data.ec2.internal",
			"wpad.dat",
			"proxy.pac",
			"127.0.0.1",
			"127.255.255.254",
			"127.1",
			"2130706433",
			"0177.0.0.1",
			"0x7f000001",
			"0x7f.0.0.1",
			"%31%32%37.0.0.1",
			"169.254.169.254",
			"169.254.1.2",
			"0251.0376.0251.0376",
			"0xa9.0xfe.0xa9.0xfe",
			"::1",
			"[::1]",
			"[::ffff:7f00:1]",
			"[fe80::1]",
			"192.0.2.1",
			"proxy",
			"Proxy.example",
			"proxy.example.",
			"proxy..example",
			"-proxy.example",
			"xn--a.example",
			"proxy\u3002example",
			"proxy\u202e.example",
			"proxy\u034f.example",
			"proxy\u{e0061}.example",
			`${"a".repeat(64)}.example`,
			Array(4).fill("a".repeat(63)).join("."),
		]) {
			for (const scheme of ["https", "socks5h"]) {
				denied(decide({ ...policy, proxyUrl: `${scheme}://${host}:443` }));
			}
			denied(decide({ ...policy, bypassList: ["mail.example", host] }));
		}
	});

	it("accepts a 253-byte host and rejects one extra byte even with valid labels", () => {
		const prefix = "a".repeat(63);
		const host = [prefix, prefix, prefix, "b".repeat(61)].join(".");
		const proxyUrl = `socks5h://${host}:65535`;
		expect(decide({ ...policy, proxyUrl }).allowed).toBe(true);
		expect(decide({ ...policy, bypassList: [host] }).allowed).toBe(true);
		denied(decide({ ...policy, proxyUrl: `https://${host}b` }));
		denied(decide({ ...policy, bypassList: [`${host}b`] }));
	});

	it("limits the entire bypass list and rejects patterns, holes and extra properties", () => {
		const hosts = Array.from({ length: MAX_PROXY_BYPASS_ENTRIES }, (_, i) => `mail${i}.example`);
		expect(decide({ ...policy, bypassList: hosts }).allowed).toBe(true);
		for (const bypassList of [
			[...hosts, "extra.example"],
			null,
			undefined,
			"mail.example",
			{ 0: "mail.example", length: 1 },
			new Array(1),
			new Array(2 ** 32 - 1),
			Object.assign(["mail.example"], { extra: true }),
			Object.assign(["mail.example"], { [Symbol()]: true }),
			Object.defineProperty([], "0", { value: "mail.example" }),
			Object.setPrototypeOf(["mail.example"], null),
			["mail.example", "mail.example"],
			[null],
			[""],
			["*"],
			["*.example"],
			[".example"],
			["<local>"],
			["<-loopback>"],
			["0.0.0.0/0"],
			["https://mail.example"],
			["mail.example:443"],
			["mail.example;*"],
			["mail.example,other.example"],
			["mail.example\r\n"],
		]) {
			denied(decide({ ...policy, bypassList }));
		}
	});
});
