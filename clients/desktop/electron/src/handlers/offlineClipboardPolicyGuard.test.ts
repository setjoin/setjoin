import { describe, expect, it, vi } from "vitest";
import { MAX_CLIPBOARD_BYTES } from "./offlineClipboardGuard";
import {
	CLIPBOARD_COOLDOWN_MS as cooldown,
	createOfflineClipboardPolicyGuard,
	type OfflineClipboardPolicyDecision,
} from "./offlineClipboardPolicyGuard";

const enabled = { enabled: true } as const;
const copy = { operation: "copy", clipboardAllowed: true, sensitivityLabel: "normal" } as const;
const paste = { operation: "paste", clipboardAllowed: true } as const;
const marker = "private-clipboard-marker";
const payload = { mimeType: "text/plain", text: marker };

function unlocked() {
	const guard = createOfflineClipboardPolicyGuard(enabled);
	guard.unlock();
	return guard;
}

function denied(decision: OfflineClipboardPolicyDecision, reason: string) {
	expect(decision).toStrictEqual({ allowed: false, reason });
	expect(Reflect.ownKeys(decision)).toEqual(["allowed", "reason"]);
	expect(Object.isFrozen(decision)).toBe(true);
}

function allowed(decision: OfflineClipboardPolicyDecision, operation: "copy" | "paste") {
	expect(decision).toStrictEqual({ allowed: true, operation });
	expect(Reflect.ownKeys(decision)).toEqual(["allowed", "operation"]);
	expect(Object.isFrozen(decision)).toBe(true);
}

describe("offline clipboard policy", () => {
	it("requires a single explicit own opt-in and snapshots it", () => {
		for (const args of [
			[],
			[null],
			[undefined],
			[{}],
			[{ enabled: false }],
			[{ enabled: "true" }],
			[{ enabled: 1 }],
			[Object.create(enabled)],
			[Object.assign(Object.create(null), enabled)],
			[Object.defineProperty({}, "enabled", { value: true })],
			[Object.defineProperty({ ...enabled }, "hidden", { value: true })],
			[{ ...enabled, [Symbol()]: true }],
			[enabled, true],
		]) {
			const guard = Reflect.apply(createOfflineClipboardPolicyGuard, null, args);
			guard.unlock();
			denied(guard.decide(payload, copy, 0), "disabled");
		}
		const options = { enabled: true };
		const guard = createOfflineClipboardPolicyGuard(options);
		options.enabled = false;
		expect(Object.isFrozen(guard)).toBe(true);
		guard.unlock();
		allowed(guard.decide(payload, paste, 0), "paste");
	});

	it("locks both directions and permanently revokes captured callbacks", () => {
		const { decide, unlock, lock, suspend, revoke } = createOfflineClipboardPolicyGuard(enabled);
		Reflect.apply(unlock, null, [true]);
		denied(decide(payload, copy, 0), "locked");
		unlock();
		lock();
		denied(decide(payload, paste, 0), "locked");
		suspend();
		denied(decide(payload, copy, 0), "suspended");
		unlock();
		allowed(decide(payload, paste, 0), "paste");
		revoke();
		lock();
		suspend();
		unlock();
		for (const policy of [copy, paste]) denied(decide(payload, policy, cooldown), "revoked");
	});

	it("requires current main permission and only exports an explicit normal label", () => {
		const { decide } = unlocked();
		for (const policy of [copy, paste]) {
			denied(decide(payload, { ...policy, clipboardAllowed: false }, 0), "clipboard-denied");
		}
		for (const sensitivityLabel of [
			"personal",
			"private",
			"confidential",
			"restricted",
			"unknown",
			"Normal",
			"normal\n",
			"nor\u200bmal",
			null,
			undefined,
			false,
			["normal"],
		]) {
			const policy = { ...copy, sensitivityLabel };
			denied(Reflect.apply(decide, null, [payload, policy, 0]), "copy-blocked");
		}
		denied(decide({ ...payload, ...copy }, paste, 0), "invalid-request");
		allowed(decide(payload, copy, 0), "copy");
		denied(decide(payload, { ...copy, sensitivityLabel: "restricted" }, cooldown), "copy-blocked");
		allowed(decide(payload, paste, cooldown), "paste");
	});

	it("rejects ambiguous arguments and noncanonical policy and payload records", () => {
		const { decide } = unlocked();
		for (const args of [[], [payload], [payload, copy], [payload, copy, 0, marker]]) {
			denied(Reflect.apply(decide, null, args), "invalid-request");
		}
		for (const policy of [
			undefined,
			null,
			{ ...paste, operation: "cut" },
			{ ...paste, operation: "copy" },
			{ ...paste, clipboardAllowed: 1 },
			{ ...copy, clipboardAllowed: "true" },
			{ ...copy, [Symbol()]: true },
			{ ...paste, external: false },
			Object.create(copy),
			Object.assign(Object.create(null), copy),
			Object.defineProperty({ ...paste }, "clipboardAllowed", { enumerable: false }),
		]) {
			denied(Reflect.apply(decide, null, [payload, policy, 0]), "clipboard-denied");
		}
		for (const input of [
			undefined,
			null,
			marker,
			{},
			[payload],
			Object.create(payload),
			Object.assign(Object.create(null), payload),
			Object.defineProperty({ ...payload }, "text", { enumerable: false }),
			Object.defineProperty({ ...payload }, "extra", { value: marker }),
			{ ...payload, [Symbol()]: marker },
			{ ...payload, html: marker },
			{ ...payload, text: Buffer.from(marker) },
		]) {
			denied(decide(input, paste, 0), "invalid-request");
		}
	});

	it("never invokes accessors, proxy traps or value coercion at any boundary", () => {
		const trap = vi.fn(() => {
			throw new Error(marker);
		});
		const traps = { get: trap, getPrototypeOf: trap, ownKeys: trap, getOwnPropertyDescriptor: trap };
		const getter = { enumerable: true, get: trap };
		const revoked = Proxy.revocable(payload, {});
		revoked.revoke();
		const { decide } = unlocked();
		for (const options of [
			new Proxy(enabled, traps),
			revoked.proxy,
			Object.defineProperty({}, "enabled", getter),
		]) {
			const guard = Reflect.apply(createOfflineClipboardPolicyGuard, null, [options]);
			guard.unlock();
			denied(guard.decide(payload, paste, 0), "disabled");
		}
		for (const policy of [
			new Proxy(copy, traps),
			revoked.proxy,
			Object.defineProperty({ ...copy }, "operation", getter),
			Object.defineProperty({ ...copy }, "clipboardAllowed", getter),
		]) {
			denied(Reflect.apply(decide, null, [payload, policy, 0]), "clipboard-denied");
		}
		const policy = Object.defineProperty({ ...copy }, "sensitivityLabel", getter);
		denied(decide(payload, policy, 0), "copy-blocked");
		for (const input of [
			new Proxy(payload, traps),
			revoked.proxy,
			Object.defineProperty({ ...payload }, "text", getter),
			{ ...payload, text: { toString: trap, valueOf: trap } },
		]) {
			denied(decide(input, paste, 0), "invalid-request");
		}
		const input = Object.defineProperty({ ...payload }, "mimeType", getter);
		denied(decide(input, copy, 0), "unsupported-mime");
		expect(trap).not.toHaveBeenCalled();
	});
});

describe("offline clipboard content", () => {
	it("allows only the exact plain text MIME type in either direction", () => {
		const { decide } = unlocked();
		for (const mimeType of [
			"text/html",
			"image/svg+xml",
			"text/uri-list",
			"application/octet-stream",
			"text/plain;charset=utf-8",
			"text/plain\n",
			"TEXT/PLAIN",
			["text/plain"],
			null,
			marker,
		]) {
			for (const policy of [copy, paste]) {
				denied(decide({ ...payload, mimeType }, policy, 0), "unsupported-mime");
			}
		}
	});

	it("rejects active content disguised as external plain text without disclosing it", () => {
		const { decide } = unlocked();
		for (const fragment of [
			"<ScRiPt>alert(1)</script>",
			"<img src=x onerror=alert(1)>",
			"<SVG/onload=alert(1)>",
			"<!doctype html>",
			"data:text/html;base64,PHNjcmlwdD4=",
			"DATA:image/svg+xml,%3Csvg%3E",
			"javascript:alert(1)",
			"file:///example.txt",
			"Fi\tLE:\r\n//example.invalid/share",
			"FILE:\\example.txt",
		]) {
			const text = marker + "\n" + fragment;
			denied(decide({ ...payload, text }, paste, 0), "unsafe-paste");
		}
	});

	it("preserves ordinary labels, comparisons and multiline plain text", () => {
		const text = "Profile: Alice\r\n甲\t乙\r\nx < y\n🙂";
		allowed(unlocked().decide({ ...payload, text }, paste, 0), "paste");
	});

	it("checks the original UTF-8 byte count and rejects malformed or hidden text", () => {
		const exact = "🙂".repeat(MAX_CLIPBOARD_BYTES / 4);
		for (const policy of [copy, paste]) {
			const { decide } = unlocked();
			for (const text of ["", " \t\r\n", null, 1, false, ["text"]]) {
				denied(decide({ ...payload, text }, policy, 0), "invalid-request");
			}
			const invalid = "\0\u007f\u0085\u00ad\u034f\u180e\u200b\u2028\u2029\u202e\ufeff\u{e0061}\ud800";
			for (const char of invalid) {
				denied(decide({ ...payload, text: marker + char }, policy, 0), "invalid-request");
			}
			for (const text of [exact + " ", "a".repeat(MAX_CLIPBOARD_BYTES + 1)]) {
				denied(decide({ ...payload, text }, policy, 0), "too-large");
			}
			allowed(decide({ ...payload, text: exact }, policy, 0), policy.operation);
		}
	});
});

describe("offline clipboard monotonic cooldown", () => {
	it("shares successful admissions across directions and survives lock transitions", () => {
		const guard = unlocked();
		allowed(guard.decide(payload, copy, 0), "copy");
		guard.lock();
		denied(guard.decide(payload, copy, 1), "locked");
		guard.unlock();
		denied(guard.decide(payload, paste, 0), "clock-regression");
		denied(guard.decide(payload, paste, cooldown - 1), "rate-limited");
		denied(guard.decide(payload, copy, cooldown - 2), "clock-regression");
		allowed(guard.decide(payload, paste, cooldown), "paste");
		denied(guard.decide(payload, copy, cooldown), "rate-limited");
		allowed(unlocked().decide(payload, paste, 0), "paste");
	});

	it("rejects invalid clocks before payload inspection and preserves the budget", () => {
		const { decide } = unlocked();
		const trap = vi.fn(() => {
			throw new Error(marker);
		});
		allowed(decide(payload, paste, 0), "paste");
		for (const now of [
			-0,
			-1,
			0.5,
			NaN,
			Infinity,
			Number.MAX_SAFE_INTEGER + 1,
			1n,
			"1",
			null,
			undefined,
			{ valueOf: trap },
		]) {
			denied(Reflect.apply(decide, null, [null, copy, now]), "invalid-clock");
		}
		expect(trap).not.toHaveBeenCalled();
		denied(decide(payload, paste, cooldown - 1), "rate-limited");
		allowed(decide(payload, copy, cooldown), "copy");
	});

	it("compares elapsed time exactly at the safe integer ceiling", () => {
		const { decide } = unlocked();
		const end = Number.MAX_SAFE_INTEGER;
		allowed(decide(payload, paste, end - cooldown), "paste");
		denied(decide(payload, copy, end - 1), "rate-limited");
		allowed(decide(payload, copy, end), "copy");
		denied(decide(payload, paste, end), "rate-limited");
	});
});
