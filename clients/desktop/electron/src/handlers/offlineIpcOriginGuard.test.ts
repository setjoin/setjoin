import { describe, expect, it, vi } from "vitest";
import { createOfflineIpcOriginGuard } from "./offlineIpcOriginGuard";

const origin = "https://app.example";
const channel = "offline_sync";
type Frame = Parameters<typeof createOfflineIpcOriginGuard>[0]["mainFrame"];

function windowFixture(appOrigin = origin) {
	const frame = {
		parent: null as Frame | null,
		top: null as Frame | null,
		detached: false,
		isDestroyed: () => false,
		processId: 7,
		routingId: 12,
		frameToken: "frame-1",
		origin: appOrigin,
		url: `${appOrigin}/mail?view=new#/inbox`,
	};
	frame.top = frame;
	const contents = {
		mainFrame: frame,
		isDestroyed: () => false,
		isLoadingMainFrame: () => false,
		getURL: () => frame.url,
	};
	const event = {
		type: "frame",
		sender: contents,
		senderFrame: frame,
		processId: frame.processId,
		frameId: frame.routingId,
	};
	return { contents, frame, event };
}

function setup(appOrigin = origin) {
	const win = windowFixture(appOrigin);
	const guard = createOfflineIpcOriginGuard(win.contents, appOrigin, { enabled: true });
	const session = guard.switchAccount("41")!;
	return { ...win, guard, allows: session.allows };
}

describe("offline IPC main-process policy", () => {
	it("requires an explicit opt-in without evaluating policy getters or proxy traps", () => {
		const { contents } = windowFixture();
		const read = vi.fn(() => true);
		expect(createOfflineIpcOriginGuard(contents, origin).switchAccount("41")).toBeNull();
		for (const options of [
			null,
			{ enabled: false },
			{ enabled: 1 },
			{ enabled: true, channels: ["offline_status"] },
			Object.create({ enabled: true }),
			Object.defineProperty({}, "enabled", { get: read }),
			new Proxy({ enabled: true }, { get: read }),
		]) {
			const guard = createOfflineIpcOriginGuard(contents, origin, options);
			expect(guard.switchAccount("41")).toBeNull();
		}
		expect(read).not.toHaveBeenCalled();
	});

	it("refuses opaque, noncanonical and insecure configured origins even with matching frames", () => {
		for (const value of [
			"",
			"null",
			"file:///index.html",
			"data:text/html,hello",
			`blob:${origin}/id`,
			"http://app.example",
			"https://user@app.example",
			`${origin}/mail`,
			`${origin}?debug`,
			`${origin}#fragment`,
			`${origin}\n`,
			`https://${"a".repeat(2048)}.example`,
		]) {
			const { contents } = windowFixture(value);
			const guard = createOfflineIpcOriginGuard(contents, value, { enabled: true });
			expect(guard.switchAccount("41")).toBeNull();
		}
	});

	it("allows only the six registered offline invokes for the active account", () => {
		const { event, allows } = setup();
		for (const name of [
			"offline_mail_enqueue",
			"offline_mail_cancel",
			"offline_mail_peek",
			"offline_note_get",
			"offline_office_open",
			"offline_sync",
		]) {
			expect(allows(event, name, "41")).toBe(true);
		}
		for (const name of [
			"offline_status",
			"offline_unknown",
			"offline_sync\0",
			"offline_sync ",
			"OFFLINE_SYNC",
			"dispose",
			"logout",
			"db_query",
			"constructor",
			"__proto__",
			"toString",
			[channel],
			null,
		]) {
			expect(allows(event, name, "41")).toBe(false);
		}
		expect(Reflect.apply(allows, null, [event, channel, "41", "42"])).toBe(false);
	});

	it("requires a canonical account and fences every switch, failed bind and logout", () => {
		const { guard, event, allows } = setup();
		for (const id of [null, "42", "041", 41, ["41"], undefined]) {
			expect(allows(event, channel, id)).toBe(false);
		}
		for (const id of ["", "0", "-1", "041", "41 ", "41\n", "9007199254740992"]) {
			const old = guard.switchAccount("41")!;
			expect(guard.switchAccount(id)).toBeNull();
			expect(old.allows(event, channel, "41")).toBe(false);
		}
		const next = guard.switchAccount("42")!;
		expect(allows(event, channel, "41")).toBe(false);
		expect(next.allows(event, channel, "42")).toBe(true);
		const renewed = guard.switchAccount("42")!;
		expect(next.allows(event, channel, "42")).toBe(false);
		guard.logout();
		expect(renewed.allows(event, channel, "42")).toBe(false);
	});
});

describe("ADR-013 offline sender validation", () => {
	it("permits same-origin routes and checks the exact configured development port", () => {
		const { frame, event, allows } = setup("http://localhost:5173");
		frame.url = "http://localhost:5173/notes#page";
		expect(allows(event, channel, "41")).toBe(true);
		frame.url = "http://localhost:51730/notes";
		expect(allows(event, channel, "41")).toBe(false);
	});

	it("checks the actual URL even when the frame reports the trusted security origin", () => {
		for (const url of [
			"",
			"about:blank",
			"file:///index.html",
			"data:text/html,hello",
			`blob:${origin}/id`,
			`filesystem:${origin}/temporary/x`,
			"http://app.example/",
			"https://app.example:444/",
			"https://app.example.invalid/",
			"https://app.example@other.example/",
			"https://other.example@app.example/",
			"https://app.exa\nmple/",
			`${origin}/${"x".repeat(8192)}`,
		]) {
			const { frame, event, allows } = setup();
			frame.url = url;
			expect(allows(event, channel, "41")).toBe(false);
		}
	});

	it("rejects stale frame URLs, redirects and opaque security origins", () => {
		const { contents, frame, event, allows, guard } = setup();
		contents.getURL = () => "https://other.example/";
		expect(allows(event, channel, "41")).toBe(false);
		contents.getURL = () => frame.url;
		expect(allows(event, channel, "41")).toBe(false);
		const session = guard.switchAccount("41")!;
		frame.origin = "null";
		expect(session.allows(event, channel, "41")).toBe(false);
		expect(guard.switchAccount("41")).toBeNull();
	});

	it("rejects same-origin subframes, cloned frames and other windows with identical IDs", () => {
		const { event, frame, allows } = setup();
		const other = windowFixture();
		for (const patch of [
			{ sender: other.contents },
			{ senderFrame: other.frame },
			{ senderFrame: { ...frame, parent: frame } },
			{ senderFrame: Object.create(frame) },
			{ sender: Object.create(event.sender) },
			{ senderFrame: null },
			{ frameId: event.frameId + 1 },
			{ processId: event.processId + 1 },
			{ type: "service-worker" },
		]) {
			expect(allows({ ...event, ...patch }, channel, "41")).toBe(false);
		}
		expect(allows(event, channel, "41")).toBe(true);
	});

	it("refuses inherited and accessor-backed events without running caller code", () => {
		const { event, allows } = setup();
		const trap = vi.fn(() => event.senderFrame);
		for (const forged of [
			null,
			{},
			Object.create(event),
			Object.assign(Object.create({}), event),
			Object.defineProperty({ ...event }, "senderFrame", { get: trap }),
			new Proxy(event, { get: trap, getPrototypeOf: trap }),
			{ ...event, senderFrame: new Proxy(event.senderFrame, { get: trap }) },
			{ ...event, accountId: "41" },
			{ ...event, [Symbol()]: true },
		]) {
			expect(allows(forged, channel, "41")).toBe(false);
		}
		expect(trap).not.toHaveBeenCalled();
	});

	it("rejects replacement of the main frame even in the original window", () => {
		const { contents, event, allows } = setup();
		const other = windowFixture();
		contents.mainFrame = other.frame;
		expect(allows({ ...event, senderFrame: other.frame }, channel, "41")).toBe(false);
		expect(allows(event, channel, "41")).toBe(false);
	});

	it("rechecks frame identity, hierarchy and liveness on every call", () => {
		const other = windowFixture();
		for (const patch of [
			{ parent: other.frame },
			{ top: other.frame },
			{ detached: true },
			{ isDestroyed: () => true },
			{ frameToken: "frame-2" },
			{ processId: 9 },
			{ routingId: 13 },
		]) {
			const { frame, event, allows } = setup();
			Object.assign(frame, patch);
			expect(allows(event, channel, "41")).toBe(false);
		}
	});

	it("fails closed on destroyed or navigating windows and native exceptions", () => {
		for (const patch of [
			{ isDestroyed: () => true },
			{ isLoadingMainFrame: () => true },
			{
				getURL() {
					throw new Error("window gone");
				},
			},
		]) {
			const { contents, event, allows, guard } = setup();
			Object.assign(contents, patch);
			expect(allows(event, channel, "41")).toBe(false);
			expect(guard.switchAccount("41")).toBeNull();
		}
	});

	it("honors logout during a native read", () => {
		const { contents, frame, event, guard, allows } = setup();
		contents.getURL = () => {
			guard.logout();
			return frame.url;
		};
		expect(allows(event, channel, "41")).toBe(false);
		expect(guard.switchAccount("41")).toBeNull();
	});
});
