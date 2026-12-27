import { describe, expect, it, vi } from "vitest";
import { createOfflineClipboardGuard, MAX_CLIPBOARD_BYTES } from "./offlineClipboardGuard";

const ordinary = { sensitive: false };
const marker = "private-marker";

function setup() {
	const guard = createOfflineClipboardGuard({ enabled: true });
	const session = guard.switchAccount("41")!;
	session.setLocked(false);
	return { guard, session };
}

function denied(session: ReturnType<typeof setup>["session"]) {
	expect(session.copy(marker, ordinary)).toBeNull();
	expect(session.paste(marker)).toBeNull();
}

describe("offline clipboard admission", () => {
	it("requires an explicit own opt-in and a separate non-sensitive copy decision", () => {
		const trap = vi.fn(() => {
			throw new Error(marker);
		});
		const { session } = setup();
		expect(createOfflineClipboardGuard().switchAccount("41")).toBeNull();
		for (const [key, value] of [
			["enabled", true],
			["sensitive", false],
		] as const) {
			const valid = { [key]: value };
			for (const record of [
				undefined,
				null,
				{},
				{ [key]: !value },
				{ [key]: Number(value) },
				{ [key]: String(value) },
				{ ...valid, locked: false },
				{ ...valid, [Symbol()]: true },
				Object.create(valid) as unknown,
				Object.defineProperty({}, key, { get: trap }),
				new Proxy(valid, { get: trap, getPrototypeOf: trap, ownKeys: trap }),
			]) {
				if (key === "enabled") {
					const guard = Reflect.apply(createOfflineClipboardGuard, null, [record]);
					expect(guard.switchAccount("41")).toBeNull();
				} else {
					expect(Reflect.apply(session.copy, null, [marker, record])).toBeNull();
				}
			}
		}
		expect(trap).not.toHaveBeenCalled();
		expect(session.copy(marker, { sensitive: true })).toBeNull();
		expect(session.copy("public", ordinary)).toBe("public");
	});

	it("starts locked on each login and only accepts a literal unlock", () => {
		const guard = createOfflineClipboardGuard({ enabled: true });
		for (const id of ["41", "42", "42"]) {
			const session = guard.switchAccount(id)!;
			denied(session);
			for (const args of [[true], [], [0], [null], ["false"], [false, true]]) {
				session.setLocked(false);
				expect(session.paste("text")).toBe("text");
				Reflect.apply(session.setLocked, null, args);
				denied(session);
			}
		}
	});

	it("retires both directions even on a failed switch", () => {
		for (const id of [null, "", "0", "041", "-1", "41\n", "9007199254740992", 41]) {
			const { guard, session } = setup();
			expect(Reflect.apply(guard.switchAccount, null, [id])).toBeNull();
			session.setLocked(false);
			denied(session);
		}
	});

	it("never revives old sessions after re-login, account switch, logout or revoke", () => {
		const { guard, session } = setup();
		const renewed = guard.switchAccount("41")!;
		session.setLocked(false);
		denied(session);
		renewed.setLocked(false);
		const next = guard.switchAccount("42")!;
		denied(renewed);
		next.setLocked(false);
		expect(next.copy("ok", ordinary)).toBe("ok");
		guard.logout();
		denied(next);
		const last = guard.switchAccount("42")!;
		last.revoke();
		last.setLocked(false);
		denied(last);
	});

	it("rejects missing or ambiguous arguments", () => {
		const { guard, session } = setup();
		expect(Reflect.apply(session.copy, null, [marker])).toBeNull();
		expect(Reflect.apply(session.copy, null, [marker, ordinary, true])).toBeNull();
		expect(Reflect.apply(session.paste, null, [marker, "html"])).toBeNull();
		expect(Reflect.apply(guard.switchAccount, null, ["41", "42"])).toBeNull();
		denied(session);
	});
});

describe.each(["copy", "paste"] as const)("offline clipboard %s", (direction) => {
	function transfer() {
		const { session } = setup();
		return (value: unknown) =>
			direction === "copy" ? session.copy(value, ordinary) : session.paste(value);
	}

	it("caps original UTF-8 bytes without truncating or charging only visible text", () => {
		const check = transfer();
		for (const char of ["a", "é", "界", "😀"]) {
			const bytes = Buffer.byteLength(char);
			const count = Math.floor(MAX_CLIPBOARD_BYTES / bytes);
			const exact = char.repeat(count) + "a".repeat(MAX_CLIPBOARD_BYTES % bytes);
			expect(Buffer.byteLength(exact)).toBe(MAX_CLIPBOARD_BYTES);
			expect(check(exact)).toBe(exact);
			expect(check(exact + "x")).toBeNull();
		}
		expect(check("\0".repeat(MAX_CLIPBOARD_BYTES) + marker)).toBeNull();
		expect(check("<b>" + "é".repeat(MAX_CLIPBOARD_BYTES / 2) + "</b>")).toBeNull();
	});

	it("preserves international text and comparisons while stripping controls and bidi marks", () => {
		const check = transfer();
		const unsafe =
			"\0\t\r\n\u001f\u007f\u0085\u061c\u200b\u200f\u2028\u2029\u202e\u2066\u2069\ufeff";
		const prefix = "  2 < 3 & 4 > 1 ";
		const suffix = "世界 😀 שלום  ";
		expect(check(prefix + unsafe + suffix)).toBe(prefix + suffix);
		expect(check(unsafe)).toBeNull();
	});

	it("keeps only visible text, even for quoted delimiters and nested active content", () => {
		const check = transfer();
		const html =
			'<p onclick="run()">Hello <a href="javascript:run()" title="a > b">world</a></p>' +
			'<!--hidden--><img src=x onerror="run()"><ScRiPt>run()</sCrIpT>' +
			"<svg><script>run()</script><text>hidden</text></svg>" +
			"<style>hidden</style><iframe>hidden</iframe><object>hidden</object>" +
			"<template><template>hidden</template></template><b>!</b>";
		expect(check(html)).toBe("Hello world!");
		expect(check("a<scr\u202eipt>hidden</scr\0ipt>b")).toBe("ab");
	});

	it("discards code with comparisons and accepts whitespace before attributes", () => {
		const check = transfer();
		expect(check("a<script\nsrc='x'>if(a<b) run()</script>b")).toBe("ab");
		expect(check("a<style\ttype='text/css'>p::after{content:'<'}</style>b")).toBe("ab");
		expect(check("a<scr\nipt>hidden</script>b")).toBeNull();
		expect(check("<script\nasync>" + marker)).toBeNull();
		expect(check("<unknown>" + marker + "</unknown>")).toBeNull();
	});

	it("recognizes only HTML whitespace at tag boundaries", () => {
		const check = transfer();
		expect(check("<script>code</script\u00a0>trailing")).toBeNull();
		expect(check("<style>code</style\u2003>hidden</style>visible")).toBe("visible");
		expect(check("<b\u00a0title='x'>text</b>")).toBeNull();
		for (const space of [" ", "\t", "\n", "\f", "\r"]) {
			expect(check(`a<script${space}async>code</script${space}>b`)).toBe("ab");
		}
	});

	it("returns only null for empty, malformed or entirely suppressed input", () => {
		const check = transfer();
		for (const value of [
			"",
			"   ",
			marker + "\ud800",
			"\udc00" + marker,
			"<script>" + marker + "</script>",
			"<iframe>" + marker,
			"<svg><script>" + marker + "</svg></script>",
			"<!--" + marker,
			'<a title="' + marker + ">",
			"<<" + marker + ">>",
			"<".repeat(MAX_CLIPBOARD_BYTES),
		]) {
			expect(check(value)).toBeNull();
		}
	});

	it("never coerces or returns raw payloads in errors", () => {
		const check = transfer();
		const trap = vi.fn(() => {
			throw new Error(marker);
		});
		for (const input of [
			null,
			undefined,
			42,
			[marker],
			{ text: marker, toString: trap },
			new Proxy({}, { get: trap }),
		]) {
			expect(check(input)).toBeNull();
		}
		expect(trap).not.toHaveBeenCalled();
	});
});
