import { describe, expect, it, vi } from "vitest";
import { createOfflineDeepLinkGuard, MAX_DEEP_LINK_BYTES } from "./offlineDeepLinkGuard";

const inbox = "setjoin://account/41/inbox";
const thread = `${inbox}?t=m_1-2`;

function setup() {
	const guard = createOfflineDeepLinkGuard({ enabled: true });
	const session = guard.switchAccount("41")!;
	return { guard, session };
}

describe("offline deep link account binding", () => {
	it("requires main to opt in with a single own data property", () => {
		const getter = vi.fn(() => true);
		expect(createOfflineDeepLinkGuard().switchAccount("41")).toBeNull();
		for (const options of [
			null,
			{},
			{ enabled: false },
			{ enabled: 1 },
			{ enabled: "true" },
			{ enabled: true, accountId: "41" },
			Object.create({ enabled: true }),
			Object.defineProperty({}, "enabled", { get: getter }),
			new Proxy({ enabled: true }, { get: getter }),
		]) {
			expect(createOfflineDeepLinkGuard(options).switchAccount("41")).toBeNull();
		}
		expect(getter).not.toHaveBeenCalled();
	});

	it("revokes the old login even when the next account is invalid", () => {
		for (const id of [null, "", "0", "041", "-1", "41 ", "41\n", "4.1", "9007199254740992"]) {
			const { guard, session } = setup();
			expect(guard.switchAccount(id)).toBeNull();
			expect(session.validate(inbox)).toBeNull();
		}
		const { guard } = setup();
		expect(Reflect.apply(guard.switchAccount, null, [41])).toBeNull();
		expect(Reflect.apply(guard.switchAccount, null, ["41", "42"])).toBeNull();
	});

	it("never uses a link to switch accounts or reactivate a stale handler", () => {
		const { guard, session } = setup();
		const other = "setjoin://account/410/inbox";
		expect(session.validate(other)).toBeNull();
		const next = guard.switchAccount("410")!;
		expect(session.validate(inbox)).toBeNull();
		expect(next.validate(inbox)).toBeNull();
		expect(next.validate(other)).toEqual({ accountId: "410", route: "/inbox" });
		const replacement = guard.switchAccount("410")!;
		expect(next.validate(other)).toBeNull();
		guard.logout();
		expect(replacement.validate(other)).toBeNull();
		expect(guard.switchAccount("41")!.validate(inbox)).not.toBeNull();
		expect(session.validate(inbox)).toBeNull();
	});
});

describe("offline deep link validation", () => {
	it("projects only the authenticated account and a frozen internal inbox route", () => {
		const { session } = setup();
		expect(session.validate(inbox)).toStrictEqual({ accountId: "41", route: "/inbox" });
		const target = session.validate(thread);
		expect(target).toStrictEqual({ accountId: "41", route: "/inbox?t=m_1-2" });
		expect(Object.isFrozen(target)).toBe(true);
	});

	it("bounds the complete URL and the thread independently", () => {
		const { guard, session } = setup();
		const id = "A".repeat(256);
		expect(session.validate(`${inbox}?t=${id}x`)).toBeNull();
		const accountId = String(Number.MAX_SAFE_INTEGER);
		const longest = guard.switchAccount(accountId)!;
		const route = `/inbox?t=${id}`;
		const link = `setjoin://account/${accountId}${route}`;
		expect(Buffer.byteLength(link)).toBe(MAX_DEEP_LINK_BYTES);
		expect(longest.validate(link)).toEqual({ accountId, route });
		expect(longest.validate(`${link}a`)).toBeNull();
		expect(longest.validate(link + "a".repeat(100_000))).toBeNull();
	});

	it("rejects noncanonical schemes, authorities, accounts and paths before normalization", () => {
		const { session } = setup();
		for (const raw of [
			"",
			"/inbox",
			"//account/41/inbox",
			"https://account/41/inbox",
			"file:///inbox",
			"javascript:alert(1)",
			"SETJOIN://account/41/inbox",
			"setjoin:/account/41/inbox",
			"setjoin:///account/41/inbox",
			"setjoin://account.example/41/inbox",
			"setjoin://user@account/41/inbox",
			"setjoin://account@other.example/41/inbox",
			"setjoin://account:443/41/inbox",
			"setjoin://account/inbox",
			"setjoin://account/041/inbox",
			"setjoin://account/%34%31/inbox",
			"setjoin://account/41/settings",
			"setjoin://account/41//inbox",
			"setjoin://account/41/./inbox",
			"setjoin://account/42/../41/inbox",
			"setjoin://account/41/a/%2e%2E/inbox",
			"setjoin://account/41/%252e%252e/inbox",
			"setjoin://account/41\\inbox",
			`${inbox}/`,
			`${inbox}/../inbox`,
		]) {
			expect(session.validate(raw)).toBeNull();
		}
	});

	it("rejects redirects, extra fields, fragments and encoded delimiters", () => {
		const { session } = setup();
		for (const suffix of [
			"?",
			"#",
			"?t=",
			"?t=a&t=b",
			"?t=a&accountId=42",
			"?next=//other.example",
			"?t=a&redirect=https://other.example",
			"?t=https://other.example",
			"?t=//other.example",
			"?t=..",
			"?t=a\\b",
			"?t=a%2Fb",
			"?t=%252F%252Fother.example",
			"?t=a%26next%3Db",
			"?t=a#b",
			"?t=%",
		]) {
			expect(session.validate(inbox + suffix)).toBeNull();
		}
	});

	it("rejects raw and encoded controls, bidi marks and Unicode separators", () => {
		const { session } = setup();
		for (const char of [
			"\0",
			"\t",
			"\r",
			"\n",
			"\u007f",
			"\u0085",
			"\u00a0",
			"\u200b",
			"\u2028",
			"\u2029",
			"\u202e",
			"\u2066",
			"\ufeff",
			" ",
		]) {
			expect(session.validate(char + inbox)).toBeNull();
			expect(session.validate(inbox.replace("account", `acc${char}ount`))).toBeNull();
			expect(session.validate(thread + char)).toBeNull();
			expect(session.validate(thread + encodeURIComponent(char))).toBeNull();
		}
		expect(session.validate(`${thread}\ud800`)).toBeNull();
	});

	it("returns only null for sensitive input without coercion or parser errors", () => {
		const { session } = setup();
		const coerce = vi.fn(() => {
			throw new Error("private-marker");
		});
		for (const input of [
			null,
			undefined,
			41,
			[thread],
			{ toString: coerce },
			new Proxy({}, { get: coerce }),
			"setjoin://user:private-marker@account/41/inbox",
			`${inbox}?access_token=private-marker`,
			`${thread}#token=private-marker`,
		]) {
			expect(session.validate(input)).toBeNull();
		}
		expect(Reflect.apply(session.validate, null, [thread, "42"])).toBeNull();
		expect(coerce).not.toHaveBeenCalled();
	});
});
