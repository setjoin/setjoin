import { describe, expect, it, vi } from "vitest";
import {
	createOfflineContextMenuGuard,
	MAX_CONTEXT_MENU_ITEMS,
	MAX_SELECTION_HINT_BYTES,
	type OfflineContextMenuDecision,
} from "./offlineContextMenuGuard";

const enabled = { enabled: true } as const;
const clipboard = { clipboardAllowed: true } as const;
const basic = { itemIds: ["selectAll"] };
const privateText = "private selection";
const privateUrl = "https://example.invalid/private-link";

function unlocked() {
	const guard = createOfflineContextMenuGuard(enabled);
	guard.unlock();
	return guard;
}

function expectDenied(decision: OfflineContextMenuDecision, reason: string) {
	expect(decision).toStrictEqual({ allowed: false, reason });
	expect(Reflect.ownKeys(decision)).toEqual(["allowed", "reason"]);
	expect(Object.isFrozen(decision)).toBe(true);
}

function expectAllowed(decision: OfflineContextMenuDecision, itemIds: string[]) {
	expect(decision).toStrictEqual({ allowed: true, itemIds });
	expect(Reflect.ownKeys(decision)).toEqual(["allowed", "itemIds"]);
	expect(Object.isFrozen(decision)).toBe(true);
	if (decision.allowed) expect(Object.isFrozen(decision.itemIds)).toBe(true);
}

describe("offline context menu policy", () => {
	it("requires exactly one plain opt-in and snapshots the flag", () => {
		expectDenied(createOfflineContextMenuGuard().decide(basic), "disabled");
		for (const options of [
			null,
			undefined,
			{},
			{ enabled: false },
			{ enabled: 1 },
			{ enabled: "true" },
			{ ...enabled, production: false },
			{ ...enabled, [Symbol()]: true },
			Object.create(enabled),
			Object.assign(Object.create(null), enabled),
			Object.defineProperty({}, "enabled", { value: true }),
			Object.defineProperty({ ...enabled }, "extra", { value: true }),
		]) {
			const guard = Reflect.apply(createOfflineContextMenuGuard, null, [options]);
			guard.unlock();
			expectDenied(guard.decide(basic), "disabled");
		}
		const extra = Reflect.apply(createOfflineContextMenuGuard, null, [enabled, clipboard]);
		extra.unlock();
		expectDenied(extra.decide(basic), "disabled");
		const options = { enabled: true };
		const guard = createOfflineContextMenuGuard(options);
		options.enabled = false;
		guard.unlock();
		expectAllowed(guard.decide(basic), basic.itemIds);
		expect(Object.isFrozen(guard)).toBe(true);
	});

	it("starts locked, blocks suspended sessions and permanently revokes captured callbacks", () => {
		const guard = createOfflineContextMenuGuard(enabled);
		const { decide, unlock } = guard;
		Reflect.apply(unlock, null, [true]);
		expectDenied(decide(basic, clipboard), "locked");
		unlock();
		expectAllowed(decide(basic), basic.itemIds);
		guard.lock();
		expectDenied(decide({ itemIds: ["copy"] }, clipboard), "locked");
		guard.suspend();
		expectDenied(decide(basic), "suspended");
		unlock();
		expectAllowed(decide(basic), basic.itemIds);
		guard.revoke();
		guard.lock();
		guard.suspend();
		unlock();
		expectDenied(decide(basic, clipboard), "revoked");
	});

	it("requires independent, current permission for every clipboard command", () => {
		const { decide } = unlocked();
		const policy = { clipboardAllowed: true };
		for (const id of ["cut", "copy", "paste"]) {
			const request = { itemIds: ["undo", id], selectionHint: privateText };
			expectDenied(decide(request), "clipboard-denied");
			expectDenied(decide({ ...request, ...clipboard }), "invalid-request");
			policy.clipboardAllowed = true;
			expectAllowed(decide(request, policy), request.itemIds);
			policy.clipboardAllowed = false;
			expectDenied(decide(request, policy), "clipboard-denied");
		}
		expectAllowed(decide(basic, policy), basic.itemIds);
		for (const invalid of [
			true,
			undefined,
			null,
			{},
			{ clipboardAllowed: 1 },
			{ clipboardAllowed: "true" },
			{ ...clipboard, locked: false },
			Object.create(clipboard),
			Object.defineProperty({}, "clipboardAllowed", { value: true }),
		]) {
			expectDenied(Reflect.apply(decide, null, [basic, invalid]), "invalid-request");
		}
	});
});

describe("offline context menu admission", () => {
	it("returns a frozen ordered snapshot at both limits without retaining the hint", () => {
		const { decide } = unlocked();
		const itemIds = ["redo", "undo", "selectAll", "copy", "paste", "cut"];
		expect(itemIds).toHaveLength(MAX_CONTEXT_MENU_ITEMS);
		const selectionHint = "🙂".repeat(MAX_SELECTION_HINT_BYTES / 4);
		const decision = decide({ itemIds, selectionHint }, clipboard);
		const original = [...itemIds];
		itemIds[0] = "openExternal";
		expectAllowed(decision, original);
		expectAllowed(decide({ ...basic, selectionHint: privateUrl }), basic.itemIds);
		expectDenied(decide({ ...basic, selectionHint: `${selectionHint}a` }), "invalid-request");
	});

	it("rejects a whole menu on unknown IDs, aliases, commands or URLs without disclosure", () => {
		const guard = createOfflineContextMenuGuard(enabled);
		for (const id of ["inspectElement", "openDevTools", "openExternal"]) {
			const request = { itemIds: ["undo", id], selectionHint: privateText };
			guard.lock();
			expectDenied(guard.decide(request, clipboard), "locked");
			guard.unlock();
			expectDenied(guard.decide(request, clipboard), "invalid-request");
		}
		for (const id of [
			null,
			undefined,
			0,
			false,
			"",
			"Copy",
			"copy ",
			"paste\n",
			"co\u202epy",
			"constructor",
			"__proto__",
			"pasteAndMatchStyle",
			"copyLink",
			privateUrl,
			["copy"],
			{ role: "copy", url: privateUrl },
		]) {
			const request = { itemIds: ["selectAll", id], selectionHint: privateText };
			expectDenied(guard.decide(request, clipboard), "invalid-request");
		}
	});

	it("rejects missing, duplicate, sparse, oversized or decorated lists and extra fields", () => {
		const { decide } = unlocked();
		for (const itemIds of [
			undefined,
			"copy",
			{ 0: "copy", length: 1 },
			[],
			["copy", "copy"],
			new Array(2),
			new Array(0xffffffff),
			Array(MAX_CONTEXT_MENU_ITEMS + 1).fill("selectAll"),
			Object.assign(["undo"], { url: privateUrl }),
			Object.defineProperty(["undo"], "0", { enumerable: false }),
			Object.setPrototypeOf(["undo"], null),
		]) {
			expectDenied(decide({ itemIds }, clipboard), "invalid-request");
		}
		for (const request of [
			null,
			[],
			{},
			Object.create(basic),
			Object.assign(Object.create(null), basic),
			Object.defineProperty({}, "itemIds", { value: ["undo"] }),
			{ ...basic, [Symbol()]: privateText },
			{ ...basic, linkURL: privateUrl },
			Object.defineProperty({ ...basic }, "selectionText", { value: privateText }),
		]) {
			expectDenied(decide(request), "invalid-request");
		}
		expectDenied(Reflect.apply(decide, null, []), "invalid-request");
		expectDenied(Reflect.apply(decide, null, [basic, clipboard, privateUrl]), "invalid-request");
	});

	it("rejects control, bidi, invisible and malformed hints with a constant reason", () => {
		const { decide } = unlocked();
		const invalid =
			"\0\t\r\n\u0085\u00ad\u034f\u180e\u200b\u200f" +
			"\u2028\u2029\u202e\u2066\u2069\ufeff\u{e0061}\ud800";
		for (const char of invalid) {
			const selectionHint = `${privateText}${char}${privateUrl}`;
			expectDenied(decide({ ...basic, selectionHint }), "invalid-request");
		}
		for (const selectionHint of [undefined, null, true, 1, {}, [privateText]]) {
			expectDenied(decide({ ...basic, selectionHint }), "invalid-request");
		}
	});

	it("never invokes getters, coercion, iterators or proxy traps, including revoked proxies", () => {
		const trap = vi.fn(() => {
			throw new Error(privateText + privateUrl);
		});
		const traps = {
			get: trap,
			ownKeys: trap,
			getPrototypeOf: trap,
			getOwnPropertyDescriptor: trap,
		};
		const getter = { enumerable: true, get: trap };
		const revoked = Proxy.revocable(["copy"], {});
		revoked.revoke();
		const { decide } = unlocked();
		for (const options of [
			new Proxy(enabled, traps),
			Object.defineProperty({}, "enabled", getter),
		]) {
			const guard = createOfflineContextMenuGuard(options);
			guard.unlock();
			expectDenied(guard.decide(basic), "disabled");
		}
		for (const policy of [
			new Proxy(clipboard, traps),
			Object.defineProperty({ ...clipboard }, "clipboardAllowed", getter),
		]) {
			expectDenied(decide(basic, policy), "invalid-request");
		}
		for (const request of [
			new Proxy(basic, traps),
			revoked.proxy,
			Object.defineProperty({}, "itemIds", getter),
			Object.defineProperty({ ...basic }, "selectionHint", getter),
			{ ...basic, selectionHint: { toString: trap } },
			{ itemIds: new Proxy(["copy"], traps) },
			{ itemIds: revoked.proxy },
			{ itemIds: Object.defineProperty(["copy"], "0", getter) },
			{ itemIds: Object.defineProperty(["copy"], Symbol.iterator, getter) },
			{ itemIds: [{ toString: trap, valueOf: trap }] },
		]) {
			expectDenied(decide(request, clipboard), "invalid-request");
		}
		expect(trap).not.toHaveBeenCalled();
	});
});
