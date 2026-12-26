import { describe, expect, it, vi } from "vitest";
import {
	createOfflineProtocolHandlerGuard,
	MAX_PROTOCOL_URL_BYTES,
	type OfflineProtocolDecision,
} from "./offlineProtocolHandlerGuard";

const request = { method: "GET", url: "setjoin://app/index.html" };
const guard = createOfflineProtocolHandlerGuard({ enabled: true });
const deny = { action: "deny" };
const index = { action: "allow", assetKey: "index.html" };

function get(url: unknown): OfflineProtocolDecision {
	return guard.decide({ method: "GET", url });
}

describe("ADR-013 offline protocol policy", () => {
	it("requires a single explicit opt-in and snapshots it once", () => {
		expect(createOfflineProtocolHandlerGuard().decide(request)).toStrictEqual(deny);
		for (const config of [
			[undefined],
			[null],
			[{}],
			[{ enabled: false }],
			[{ enabled: 1 }],
			[{ enabled: "true" }],
			[{ enabled: true, hosts: ["other"] }],
			[{ enabled: true, [Symbol()]: true }],
			[Object.create({ enabled: true })],
			[Object.assign(Object.create(null), { enabled: true })],
			[{ enabled: true }, {}],
		]) {
			const invalid = Reflect.apply(createOfflineProtocolHandlerGuard, null, config);
			expect(invalid.decide(request)).toStrictEqual(deny);
		}
		const options = { enabled: false };
		const off = createOfflineProtocolHandlerGuard(options);
		options.enabled = true;
		const on = createOfflineProtocolHandlerGuard(options);
		options.enabled = false;
		expect(on.decide(request)).toStrictEqual(index);
		options.enabled = true;
		expect(off.decide(request)).toStrictEqual(deny);
	});

	it("never invokes traps, getters or coercion hooks on either boundary", () => {
		const trap = vi.fn(() => {
			throw new Error("private-marker");
		});
		const traps = {
			get: trap,
			getPrototypeOf: trap,
			ownKeys: trap,
			getOwnPropertyDescriptor: trap,
		};
		const revoked = Proxy.revocable({ enabled: true }, {});
		revoked.revoke();
		for (const options of [
			new Proxy({ enabled: true }, traps),
			revoked.proxy,
			Object.defineProperty({}, "enabled", { get: trap }),
			Object.defineProperty({ enabled: true }, "extra", { get: trap }),
		]) {
			expect(createOfflineProtocolHandlerGuard(options).decide(request)).toStrictEqual(deny);
		}
		for (const input of [
			new Proxy(request, traps),
			revoked.proxy,
			Object.defineProperty({ ...request }, "url", { get: trap }),
			Object.defineProperty({ ...request }, "method", { get: trap }),
			{ ...request, url: { toString: trap } },
			{ ...request, method: { [Symbol.toPrimitive]: trap } },
		]) {
			expect(guard.decide(input)).toStrictEqual(deny);
		}
		expect(trap).not.toHaveBeenCalled();
	});

	it("accepts only an exact GET request snapshot", () => {
		for (const method of ["HEAD", "POST", "PUT", "DELETE", "OPTIONS", "get", "GET ", "GET\n", 1]) {
			expect(guard.decide({ ...request, method })).toStrictEqual(deny);
		}
		for (const input of [
			undefined,
			null,
			request.url,
			[request],
			Object.create(request),
			{ url: request.url },
			{ method: "GET" },
			{ ...request, body: "" },
			{ ...request, [Symbol()]: true },
		]) {
			expect(guard.decide(input)).toStrictEqual(deny);
		}
		for (const url of [null, 1, [request.url], new URL(request.url)]) {
			expect(get(url)).toStrictEqual(deny);
		}
		expect(Reflect.apply(guard.decide, null, [request, {}])).toStrictEqual(deny);
	});
});

describe("offline protocol bundle containment", () => {
	it("projects a frozen relative key for either exact authority", () => {
		for (const origin of ["setjoin://app/", "app://setjoin/"]) {
			for (const assetKey of [
				"index.html",
				"manifest.webmanifest",
				"_app/immutable/entry/start.C2-x_1.js",
				"brand/app-icons/mail.svg",
				"fonts/noto-sans-sc-shards.json",
				"excalidraw/fonts/Assistant/Assistant-Bold.woff2",
			]) {
				const decision = get(origin + assetKey);
				expect(decision).toStrictEqual({ action: "allow", assetKey });
				expect(Object.isFrozen(decision)).toBe(true);
			}
		}
	});

	it("rejects alternate schemes, account links and ambiguous authorities", () => {
		for (const prefix of [
			"",
			"//app/",
			"https://app/",
			"file:///",
			"blob:app://setjoin/",
			"SETJOIN://app/",
			"setjoin://APP/",
			"setjoin:/app/",
			"setjoin:///app/",
			"setjoin://app./",
			"setjoin://app.example/",
			"setjoin://app:443/",
			"setjoin://@app/",
			"setjoin://app@other/",
			"setjoin://%61pp/",
			"setjoin://setjoin/",
			"app://app/",
			"app://setjoin:/",
			"app://other@setjoin/",
			"app://setjoin.example/",
		]) {
			expect(get(`${prefix}index.html`)).toStrictEqual(deny);
		}
		expect(get("setjoin://account/41/inbox")).toStrictEqual(deny);
	});

	it("denies paths outside the bundle and platform-specific aliases before normalization", () => {
		for (const key of [
			"",
			"/index.html",
			"desktop-native/index.js",
			"brand-other/logo.svg",
			"brand/",
			"brand//logo.svg",
			"brand/./logo.svg",
			"brand/../index.html",
			"brand/..\\index.html",
			"brand/.hidden",
			"brand/name.",
			"brand/name /logo.svg",
			"brand/C:/logo.svg",
			"brand/logo.svg:stream",
			"brand/NuL.svg",
			"brand/com1/logo.svg",
			"brand/LPT2.js",
			"brand/LOGO~1.svg",
		]) {
			expect(get(`app://setjoin/${key}`)).toStrictEqual(deny);
		}
	});

	it("rejects escaped traversal, separators, delimiters and malformed encoding", () => {
		for (const part of [
			"%2e",
			".%2E",
			"%2e%2E",
			"%2f",
			"%2F",
			"%5c",
			"%5C",
			"%25",
			"%252e%252e",
			"%252F",
			"%255c",
			"%3f",
			"%23",
			"%41",
			"%c0%af",
			"%",
			"%0",
			"%zz",
		]) {
			expect(get(`setjoin://app/brand/${part}/glyph.svg`)).toStrictEqual(deny);
		}
	});

	it("rejects raw and encoded controls, bidi marks and line separators", () => {
		for (const char of [
			"\0",
			"\r",
			"\n",
			"\t",
			"\u007f",
			"\u0085",
			"\u061c",
			"\u200f",
			"\u2028",
			"\u2029",
			"\u202e",
			"\u2066",
			"\u2069",
			"\ufeff",
		]) {
			expect(get(`app://set${char}join/index.html`)).toStrictEqual(deny);
			for (const value of [char, encodeURIComponent(char)]) {
				expect(get(`app://setjoin/brand/glyph.svg${value}`)).toStrictEqual(deny);
			}
		}
		expect(get("app://setjoin/brand/\ud800.svg")).toStrictEqual(deny);
	});

	it("bounds both the complete ASCII URI and individual segments", () => {
		const prefix = "app://setjoin/_app/";
		const segment = "a".repeat(255);
		const count = Math.floor((MAX_PROTOCOL_URL_BYTES - prefix.length) / 256);
		const base = prefix + `${segment}/`.repeat(count);
		const full = base + "b".repeat(MAX_PROTOCOL_URL_BYTES - base.length);
		expect(get(full).action).toBe("allow");
		expect(get(`${full}x`)).toStrictEqual(deny);
		expect(get(`${prefix}${segment}x`)).toStrictEqual(deny);
	});

	it("returns a fixed denial without reflecting queries, fragments or malformed URLs", () => {
		const asset = "app://setjoin/brand/glyph.svg";
		for (const url of [
			`${asset}?`,
			`${asset}#`,
			`${asset}?access_token=private-marker`,
			`${asset}#token=private-marker`,
			`${asset}%3Ftoken%3Dprivate-marker`,
			`${asset}%23private-marker`,
			"setjoin://user:private-marker@app/index.html",
			"app://[invalid/?token=private-marker",
		]) {
			const decision = get(url);
			expect(decision).toStrictEqual(deny);
			expect(Reflect.ownKeys(decision)).toEqual(["action"]);
			expect(Object.isFrozen(decision)).toBe(true);
		}
	});
});
