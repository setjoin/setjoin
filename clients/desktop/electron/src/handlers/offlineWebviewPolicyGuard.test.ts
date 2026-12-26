import { describe, expect, expectTypeOf, it, vi } from "vitest";
import {
	createOfflineWebviewPolicyGuard,
	MAX_WEBVIEW_ORIGINS,
	type OfflineWebviewPolicyOptions,
} from "./offlineWebviewPolicyGuard";

const app = "https://mail.example";
const options = { enabled: true, allowedOrigins: [app, "https://docs.example:8443"] };
const webPreferences = {
	contextIsolation: true,
	sandbox: true,
	nodeIntegration: false,
	webSecurity: true,
	allowRunningInsecureContent: false,
};
const request = { url: app, webPreferences };
const allow = { action: "allow" } as const;
const deny = { action: "deny" } as const;
const guard = createOfflineWebviewPolicyGuard(options);

describe("ADR-013 offline webview policy", () => {
	it("requires explicit opt-in and one complete request", () => {
		expect(createOfflineWebviewPolicyGuard().decide(request)).toStrictEqual(deny);
		for (const enabled of [false, undefined, null, 1, "true"]) {
			const policy = { ...options, enabled: enabled as boolean };
			expect(createOfflineWebviewPolicyGuard(policy).decide(request)).toStrictEqual(deny);
		}
		const extra = Reflect.apply(createOfflineWebviewPolicyGuard, null, [options, {}]);
		expect(extra.decide(request)).toStrictEqual(deny);
		expect(Reflect.apply(guard.decide, null, [])).toStrictEqual(deny);
		expect(Reflect.apply(guard.decide, null, [request, {}])).toStrictEqual(deny);
		expect(guard.decide({ ...request, allowedOrigins: [app] })).toStrictEqual(deny);
	});

	it("binds exact HTTPS origins, including ports, independently of later option edits", () => {
		const config = { ...options, allowedOrigins: [...options.allowedOrigins] };
		const bound = createOfflineWebviewPolicyGuard(config);
		config.allowedOrigins[0] = "https://other.example";
		config.enabled = false;
		for (const url of [
			app,
			"https://MAIL.example:443/inbox?q=two%20words#message",
			"https://docs.example:8443/read",
		]) {
			expect(bound.decide({ url, webPreferences })).toStrictEqual(allow);
		}
		for (const url of [
			"https://other.example",
			"https://docs.example",
			"https://mail.example:8443",
			"https://sub.mail.example",
			"https://mail.example.other.example",
			"https://other.example/?next=https://mail.example",
			"blob:https://mail.example/id",
			"file:///index.html",
			"data:text/plain,hello",
			"javascript:void(0)",
			"about:blank",
			"//mail.example",
			"https:mail.example",
			"https:///mail.example",
			"https://mail.example\\@other.example",
			"https://@mail.example",
			"https://user@mail.example",
			"https://%6dail.example",
			"https://mail.example:",
			"https://mail.example:0443",
			new URL(app),
		]) {
			expect(bound.decide({ url, webPreferences })).toStrictEqual(deny);
		}
	});

	it("rejects the entire list on an invalid, duplicate or excessive entry", () => {
		const origins = Array.from({ length: MAX_WEBVIEW_ORIGINS }, (_, i) => `https://h${i}.example`);
		const full = createOfflineWebviewPolicyGuard({ ...options, allowedOrigins: origins });
		expect(full.decide({ ...request, url: origins.at(-1) })).toStrictEqual(allow);
		for (const entry of [
			"https://MAIL.example:443/",
			"http://localhost",
			"http://mail.example",
			"https://*.example",
			"https://mail..example",
			"https://xn--a.example",
			"https://0x7f000001",
			"https://127.1",
			"https://mail.example:0",
			"https://mail.example:65536",
			"https://mail.example/path/..",
			"https://mail.example/?",
			"https://mail.example#",
			"https://[invalid",
		]) {
			const invalid = createOfflineWebviewPolicyGuard({
				enabled: true,
				allowedOrigins: [app, entry],
			});
			expect(invalid.decide(request)).toStrictEqual(deny);
		}
		const over = createOfflineWebviewPolicyGuard({ ...options, allowedOrigins: [app, ...origins] });
		expect(over.decide(request)).toStrictEqual(deny);
	});

	it("rejects invisible characters, malformed escapes and oversized UTF-8 URLs", () => {
		const controls = ["\n", "\t", "\u034f", "\u200b", "\u202e", "\u2028", "\ufeff", "\u{e0061}"];
		for (const char of controls) {
			for (const marker of [char, encodeURIComponent(char)]) {
				expect(guard.decide({ ...request, url: `${app}/${marker}` })).toStrictEqual(deny);
			}
		}
		const limit = `${app}/${"a".repeat(8192 - app.length - 3)}é`;
		expect(guard.decide({ ...request, url: limit })).toStrictEqual(allow);
		for (const url of [`${limit}a`, `${app}/%zz`, `${app}/%ff`, `${app}/\ud800`]) {
			expect(guard.decide({ ...request, url })).toStrictEqual(deny);
		}
	});

	it("requires all five exact booleans without relying on Electron defaults", () => {
		const fields = Object.entries(webPreferences);
		for (const [key, expected] of fields) {
			const missing = Object.fromEntries(fields.filter(([name]) => name !== key));
			expect(guard.decide({ url: app, webPreferences: missing })).toStrictEqual(deny);
			for (const value of [!expected, String(expected), Number(expected), null, undefined]) {
				const changed = { ...webPreferences, [key]: value };
				expect(guard.decide({ url: app, webPreferences: changed })).toStrictEqual(deny);
			}
		}
	});

	it("rejects additional switches even when explicitly disabled", () => {
		for (const key of [
			"nodeIntegrationInWorker",
			"nodeIntegrationInSubFrames",
			"webviewTag",
			"enableRemoteModule",
			"preload",
			"experimentalFeatures",
			"additionalArguments",
			"__proto__",
		]) {
			for (const value of [true, false, undefined]) {
				const changed = { ...webPreferences, [key]: value };
				expect(guard.decide({ url: app, webPreferences: changed })).toStrictEqual(deny);
			}
		}
	});

	it("rejects proxies, inherited or hidden fields and accessors without executing them", () => {
		const trap = vi.fn(() => {
			throw new Error("private-marker");
		});
		const traps = {
			get: trap,
			getPrototypeOf: trap,
			ownKeys: trap,
			getOwnPropertyDescriptor: trap,
		};
		function malformed(record: object): unknown[] {
			const revoked = Proxy.revocable(record, {});
			revoked.revoke();
			return [
				null,
				[record],
				Object.create(record),
				Object.assign(Object.create(null), record),
				{ ...record, [Symbol()]: true },
				Object.defineProperty({ ...record }, "extra", { value: true }),
				new Proxy(record, traps),
				revoked.proxy,
				...Object.keys(record).flatMap((key) => [
					Object.defineProperty({ ...record }, key, { get: trap }),
					Object.defineProperty({ ...record }, key, { enumerable: false }),
					{ ...record, [key]: { valueOf: trap, toString: trap } },
				]),
			];
		}
		for (const config of malformed(options)) {
			const invalid = createOfflineWebviewPolicyGuard(config as OfflineWebviewPolicyOptions);
			expect(invalid.decide(request)).toStrictEqual(deny);
		}
		const revoked = Proxy.revocable([app], {});
		revoked.revoke();
		for (const allowedOrigins of [
			[],
			new Proxy([app], traps),
			revoked.proxy,
			Object.defineProperty([app], "0", { get: trap }),
			Object.defineProperty([app], "0", { enumerable: false }),
			Object.assign([app], { [Symbol.iterator]: trap }),
			Array(2).fill(app, 0, 1),
		]) {
			const invalid = createOfflineWebviewPolicyGuard({ enabled: true, allowedOrigins });
			expect(invalid.decide(request)).toStrictEqual(deny);
		}
		for (const input of malformed(request)) expect(guard.decide(input)).toStrictEqual(deny);
		for (const input of malformed(webPreferences)) {
			expect(guard.decide({ url: app, webPreferences: input })).toStrictEqual(deny);
		}
		expect(trap).not.toHaveBeenCalled();
	});

	it("returns only a frozen literal decision, including on URL parser failures", () => {
		expectTypeOf(guard.decide).returns.toEqualTypeOf<typeof allow | typeof deny>();
		expect(Object.isFrozen(guard)).toBe(true);
		expect(Reflect.ownKeys(guard)).toEqual(["decide"]);
		const accepted = guard.decide({ ...request, url: `${app}/?q=private-marker` });
		const invalid = guard.decide({ ...request, url: "https://[:::]/?q=private-marker" });
		const unsafe = guard.decide({
			...request,
			webPreferences: { ...webPreferences, preload: "private-marker" },
		});
		expect(accepted).toStrictEqual(allow);
		expect(invalid).toStrictEqual(deny);
		expect(unsafe).toStrictEqual(deny);
		for (const result of [accepted, invalid, unsafe]) {
			expect(Object.isFrozen(result)).toBe(true);
			expect(Reflect.ownKeys(result)).toEqual(["action"]);
		}
	});
});
