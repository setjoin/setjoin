import { describe, expect, expectTypeOf, it, vi } from "vitest";
import { createOfflineWindowNavGuard, MAX_WINDOW_URL_BYTES } from "./offlineWindowNavGuard";

const app = "https://mail.example";
const external = "https://docs.example";
const guard = createOfflineWindowNavGuard(app);
const allow = { action: "allow", externalHandoff: false } as const;
const deny = { action: "deny", externalHandoff: false } as const;
const handoff = { action: "deny", externalHandoff: true } as const;

function expectBlocked(target: unknown) {
	expect(guard.willNavigate(target)).toStrictEqual(deny);
	expect(guard.windowOpen(target)).toStrictEqual(deny);
}

describe("ADR-013 window navigation", () => {
	it("exposes only the possible literal decisions for each handler", () => {
		expectTypeOf(guard.willNavigate).returns.toEqualTypeOf<typeof allow | typeof deny>();
		expectTypeOf(guard.windowOpen).returns.toEqualTypeOf<typeof deny | typeof handoff>();
	});

	it("compares parsed origins and denies even same-origin popups", () => {
		for (const target of [
			app,
			"https://MAIL.example:443/mail?q=two%20words#inbox",
			"https://mail.example/文档/📄?to=user@example.org",
			"https://mail.example/?next=https://docs.example/",
		]) {
			expect(guard.willNavigate(target)).toStrictEqual(allow);
			expect(guard.windowOpen(target)).toStrictEqual(deny);
		}
	});

	it("keeps different origins and ports out of the app and never opens a popup", () => {
		const alternate = createOfflineWindowNavGuard("https://MAIL.example:8443/");
		expect(alternate.willNavigate("https://mail.example:8443/inbox")).toStrictEqual(allow);
		expect(alternate.willNavigate(app)).toStrictEqual(deny);
		for (const target of [
			external,
			"https://mail.example:8443/",
			"https://mail.example.other.example/",
			"https://sub.mail.example/",
			"https://bücher.example/read",
			"https://[2001:db8::1]/",
		]) {
			expect(guard.willNavigate(target)).toStrictEqual(deny);
			expect(guard.windowOpen(target)).toStrictEqual(handoff);
		}
	});

	it("allows only the configured loopback development origin over HTTP", () => {
		const dev = createOfflineWindowNavGuard("http://localhost:5173");
		expect(dev.willNavigate("http://localhost:5173/mail")).toStrictEqual(allow);
		for (const target of [
			"http://localhost:51735",
			"http://127.0.0.1:5173",
			"http://mail.example",
		]) {
			expect(dev.willNavigate(target)).toStrictEqual(deny);
			expect(dev.windowOpen(target)).toStrictEqual(deny);
		}
		expect(dev.windowOpen("http://localhost:5173/mail")).toStrictEqual(deny);
	});

	it("requires a valid bare origin before admitting navigation or handoff", () => {
		for (const origin of [
			null,
			undefined,
			[app],
			"",
			"null",
			"*",
			"http://mail.example",
			"file:///index.html",
			"blob:https://mail.example/id",
			"https://user@mail.example",
			"https://mail.example/mail/..",
			"https://mail.example/?",
			"https://mail.example#",
			"https://mail.example?token=private-marker",
			"https://mail.example\n",
		]) {
			const invalid = createOfflineWindowNavGuard(origin);
			expect(invalid.willNavigate(app)).toStrictEqual(deny);
			expect(invalid.willNavigate(origin)).toStrictEqual(deny);
			expect(invalid.windowOpen(external)).toStrictEqual(deny);
		}
	});
});

describe("untrusted window targets", () => {
	it("rejects IPv4 aliases in configured origins, navigation and handoff", () => {
		const dev = createOfflineWindowNavGuard("http://127.0.0.1:5173");
		expect(dev.willNavigate("http://127.0.0.1:5173/mail")).toStrictEqual(allow);
		expect(guard.windowOpen("https://192.0.2.1:8443/")).toStrictEqual(handoff);
		for (const host of [
			"127.1",
			"2130706433",
			"0x7f000001",
			"0x7f.0.0.1",
			"0177.0.0.1",
			"127.0.0.01",
			"127.0.0.1.",
			"１２７.０.０.１",
		]) {
			expect(dev.willNavigate(`http://${host}:5173/mail`)).toStrictEqual(deny);
			expectBlocked(`https://${host}:443/`);
			const invalid = createOfflineWindowNavGuard(`https://${host}`);
			expect(invalid.windowOpen(external)).toStrictEqual(deny);
		}
	});

	it("rejects IDNA dot separators only in the authority", () => {
		for (const dot of ["\u3002", "\uff0e", "\uff61"]) {
			const origin = `https://mail${dot}example`;
			expectBlocked(origin);
			expectBlocked(`https://docs${dot}example/`);
			expect(createOfflineWindowNavGuard(origin).willNavigate(app)).toStrictEqual(deny);
			expect(guard.willNavigate(`${app}/a${dot}b`)).toStrictEqual(allow);
		}
	});

	it("rejects opaque or inherited origins, unexpected schemes and ambiguous authorities", () => {
		for (const target of [
			"",
			"/inbox",
			"//mail.example/inbox",
			"javascript:alert(1)",
			"data:text/plain,hello",
			"file:///index.html",
			"VbScript:msgbox(1)",
			"about:blank",
			"mailto:user@example.org",
			"blob:https://mail.example/id",
			"http://mail.example",
			"http://docs.example",
			"https:mail.example",
			"https:///docs.example",
			"https://mail.example\\@docs.example/",
			"https://mail.example@docs.example",
			"https://user:pass@mail.example",
			"https://@mail.example",
			"https://:@docs.example",
			"https://%6dail.example/",
			"https://*.example",
			"https://docs..example",
			"https://docs.example:",
			"https://docs.example:0",
			"https://docs.example:65536",
			" https://mail.example/",
			"https://docs.example/ ",
			"https://mail.example/%zz",
		]) {
			expectBlocked(target);
		}
	});

	it("blocks controls, bidi formatting and line separators before and after URL decoding", () => {
		for (const char of [
			"\0",
			"\t",
			"\r",
			"\n",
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
			for (const value of [char, encodeURIComponent(char)]) {
				expectBlocked(`${app}/a${value}b`);
				expectBlocked(`${external}?q=${value}`);
			}
		}
		expectBlocked("https://ma\nil.example");
		expectBlocked("https://docs.example/#\ud800");
	});

	it("counts UTF-8 bytes and never coerces an object to a URL", () => {
		const full = `${app}/${"a".repeat(MAX_WINDOW_URL_BYTES - app.length - 3)}é`;
		expect(guard.willNavigate(full)).toStrictEqual(allow);
		expectBlocked(`${full}x`);
		expectBlocked(`${external}/${"x".repeat(MAX_WINDOW_URL_BYTES)}`);
		const getter = vi.fn(() => {
			throw new Error("private-marker");
		});
		const proxy = new Proxy({}, { get: getter });
		for (const target of [undefined, null, 1, [app], new URL(app), proxy]) expectBlocked(target);
		expect(createOfflineWindowNavGuard(proxy).windowOpen(external)).toStrictEqual(deny);
		expect(getter).not.toHaveBeenCalled();
	});

	it("returns only immutable decisions and suppresses parser errors containing query tokens", () => {
		const query = "?token=private-marker";
		expectBlocked(`https://[invalid/${query}`);
		expectBlocked(`${external}/%ff${query}`);
		const navigation = guard.willNavigate(app + query);
		const popup = guard.windowOpen(external + query);
		const refusal = guard.windowOpen(app + query);
		expect(navigation).toStrictEqual(allow);
		expect(popup).toStrictEqual(handoff);
		expect(refusal).toStrictEqual(deny);
		for (const decision of [navigation, popup, refusal]) {
			expect(Object.isFrozen(decision)).toBe(true);
			expect(Reflect.ownKeys(decision)).toEqual(["action", "externalHandoff"]);
		}
	});
});
