import { beforeEach, describe, expect, it, vi } from "vitest";
import {
	bindIpcSender,
	disposeIpc,
	registerHandlers,
	registeredChannelList,
} from "../ipc";
import { MAX_MAIL_BODY_BYTES } from "./mailOutbox";
import { createOfflineIpcFacade, type OfflineIpcSession } from "./offlineIpcFacade";
import { makeOfflineIpcHandlers } from "./offlineIpcRouter";

type Invoke = (event: unknown, ...args: unknown[]) => Promise<unknown>;
const registered = new Map<string, Invoke>();
vi.mock("electron", () => ({
	ipcMain: {
		removeHandler: (channel: string) => registered.delete(channel),
		handle(channel: string, invoke: Invoke) {
			registered.set(channel, invoke);
		},
	},
}));

const origin = "https://app.example";
const sender = { mainFrame: { url: origin, detached: false }, getURL: () => origin, isDestroyed: () => false };
const trusted = { sender, senderFrame: sender.mainFrame };
const id = "abcdef01-2345-4678-9012-000000000001";
const channels = [
	"offline_mail_cancel",
	"offline_mail_enqueue",
	"offline_mail_peek",
	"offline_note_get",
	"offline_office_open",
	"offline_sync",
];

function fixture() {
	const handlers = {
		offline_mail_enqueue: vi.fn(() => true),
		offline_mail_cancel: vi.fn(() => false),
		offline_mail_peek: vi.fn(() => null),
		offline_note_get: vi.fn(() => null),
		offline_office_open: vi
			.fn<OfflineIpcSession["handlers"]["offline_office_open"]>()
			.mockResolvedValue("Conflict"),
		offline_sync: vi.fn<() => Promise<void>>().mockResolvedValue(undefined),
	};
	const updateNetwork = vi.fn<OfflineIpcSession["updateNetwork"]>().mockResolvedValue(undefined);
	const dispose = vi.fn<() => Promise<void>>().mockResolvedValue(undefined);
	return { handlers, updateNetwork, dispose };
}

beforeEach(() => {
	registered.clear();
	disposeIpc();
	bindIpcSender(sender, origin);
});

describe("offline IPC registration", () => {
	it("registers only the six invokes and checks the actual sender before dispatch", async () => {
		const session = fixture();
		const map = makeOfflineIpcHandlers(session, { enabled: true });
		expect(registered.size).toBe(0);
		registerHandlers(map);
		expect(registeredChannelList().sort()).toEqual(channels);
		expect([...registered.keys()].sort()).toEqual(channels);
		for (const invoke of registered.values()) {
			for (const event of [
				{},
				{ senderFrame: null },
				{ senderFrame: {} },
				{ senderFrame: { url: "https://app.example.invalid" } },
				{ senderFrame: { url: 42 } },
			]) {
				await expect(invoke(event, trusted)).rejects.toThrow(/rejected sender origin/);
			}
		}
		for (const handler of Object.values(session.handlers)) expect(handler).not.toHaveBeenCalled();
		const enqueue = registered.get("offline_mail_enqueue")!;
		await expect(enqueue(trusted, trusted, id, "body")).rejects.toThrow(/invalid arguments for channel offline_mail_enqueue/);
		await expect(enqueue(trusted, id, "body")).resolves.toBe(true);
		expect(session.handlers.offline_mail_enqueue.mock.calls).toEqual([[id, "body"]]);
		expect(() => registerHandlers(map)).toThrow(/duplicate IPC channel/);
	});

	it("checks the sender before reporting that the feature is off", async () => {
		registerHandlers(makeOfflineIpcHandlers(fixture()));
		const sync = registered.get("offline_sync")!;
		await expect(sync({})).rejects.toThrow(/rejected sender origin/);
		await expect(sync(trusted)).rejects.toThrow(/^Offline IPC disabled$/);
	});

	it("defaults off and refuses malformed flags without reading getters", async () => {
		const session = fixture();
		const getter = vi.fn(() => true);
		const invalid: unknown[] = [
			undefined,
			null,
			{},
			{ enabled: false },
			{ enabled: 1 },
			{ enabled: "true" },
			{ enabled: [true] },
			Object.create({ enabled: true }),
			Object.defineProperty({}, "enabled", { get: getter }),
			JSON.parse('{"enabled":true,"__proto__":{}}'),
			{ enabled: true, constructor: true },
			{ enabled: true, prototype: true },
		];
		for (const options of invalid) {
			const map = makeOfflineIpcHandlers(session, options as { enabled?: boolean });
			expect(Object.keys(map).sort()).toEqual(channels);
			for (const channel of channels) {
				await expect(map[channel]()).rejects.toMatchObject({
					message: "Offline IPC disabled",
					stack: undefined,
				});
			}
			await map.dispose();
		}
		expect(getter).not.toHaveBeenCalled();
		expect(session.dispose).not.toHaveBeenCalled();
		expect(session.updateNetwork).not.toHaveBeenCalled();
		for (const handler of Object.values(session.handlers)) expect(handler).not.toHaveBeenCalled();
	});

	it("refuses an absent session even if main enabled the feature", async () => {
		const map = makeOfflineIpcHandlers(null, { enabled: true });
		await expect(map.offline_sync()).rejects.toThrow(/^Offline session unavailable$/);
		await map.dispose();
	});
});

describe("offline argument boundary", () => {
	it("rejects extra arguments, objects, prototype names and invalid identifiers", async () => {
		const session = fixture();
		const map = makeOfflineIpcHandlers(session, { enabled: true });
		const malformed: [string, ...unknown[]][] = [
			["offline_mail_enqueue", id],
			["offline_mail_enqueue", id, ""],
			["offline_mail_enqueue", id, "body", "7"],
			["offline_mail_enqueue", id, JSON.parse('{"__proto__":true}')],
			["offline_mail_enqueue", "x".repeat(36), "body"],
			["offline_mail_cancel", id, undefined],
			["offline_mail_cancel", id + "\n"],
			["offline_mail_cancel", { clientId: id }],
			["offline_mail_peek", undefined],
			["offline_sync", false],
			["offline_sync", { online: true }],
			["offline_note_get"],
			["offline_note_get", "page", true],
			["offline_office_open", 1, 2],
			["offline_office_open", 1, 2, "libreoffice", true],
			["offline_office_open", 1, 2, "editor"],
			["offline_office_open", 1, 2, ["libreoffice"]],
		];
		for (const value of [
			"",
			" page",
			"a\0b",
			"a\nb",
			"a/b",
			"a\\b",
			"__proto__",
			"constructor",
			"prototype",
			{},
			null,
		]) {
			malformed.push(["offline_note_get", value]);
		}
		for (const value of [0, -1, 1.5, Number.NaN, Infinity, 2 ** 53, "1", true]) {
			malformed.push(["offline_office_open", value, 1, "wps-office"]);
			malformed.push(["offline_office_open", 1, value, "wps-office"]);
		}
		for (const [channel, ...args] of malformed) {
			await expect(map[channel](...args)).rejects.toThrow(/^Invalid offline argument$/);
		}
		for (const handler of Object.values(session.handlers)) expect(handler).not.toHaveBeenCalled();
	});

	it("bounds UTF-8 bytes and preserves valid positional arguments and results", async () => {
		const session = fixture();
		const { handlers } = session;
		const map = makeOfflineIpcHandlers(session, { enabled: true });
		const body = "é".repeat(MAX_MAIL_BODY_BYTES / 2);
		const page = "é".repeat(128);
		await expect(map.offline_mail_enqueue(id, body + "x")).rejects.toThrow(/Invalid offline/);
		await expect(map.offline_note_get(page + "x")).rejects.toThrow(/Invalid offline/);
		await expect(map.offline_mail_enqueue(id, body)).resolves.toBe(true);
		await expect(map.offline_note_get(page)).resolves.toBeNull();
		expect(handlers.offline_mail_enqueue.mock.calls).toEqual([[id, body]]);
		expect(handlers.offline_note_get.mock.calls).toEqual([[page]]);
		await expect(map.offline_mail_cancel(id)).resolves.toBe(false);
		expect(handlers.offline_mail_cancel.mock.calls).toEqual([[id]]);
		for (const app of ["microsoft-office", "wps-office", "libreoffice", "collabora-office"]) {
			await expect(map.offline_office_open(1, 2, app)).resolves.toBe("Conflict");
			expect(handlers.offline_office_open).toHaveBeenLastCalledWith(1, 2, app);
		}
		await expect(map.offline_sync()).resolves.toBeUndefined();
		expect(handlers.offline_sync.mock.calls).toEqual([[]]);
	});

	it("sanitizes synchronous exceptions and asynchronous rejections", async () => {
		const session = fixture();
		session.handlers.offline_note_get.mockImplementation(() => {
			throw new Error("private diagnostic");
		});
		session.handlers.offline_sync.mockRejectedValue(new Error("private diagnostic"));
		const map = makeOfflineIpcHandlers(session, { enabled: true });
		const failure = { message: "Offline operation failed", stack: undefined };
		await expect(map.offline_note_get("page")).rejects.toMatchObject(failure);
		await expect(map.offline_sync()).rejects.toMatchObject(failure);
	});
});

describe("offline session lifetime", () => {
	it("keeps the original facade session and stops the link without a logout or wipe", async () => {
		const wipeAccount = vi.fn();
		const purgeAccount = vi.fn(async () => {});
		const facade = createOfflineIpcFacade({
			notes: { openAccount: () => ({ get: () => null, put: () => false }), wipeAccount },
			now: () => 100,
			readMail: async () => "complete",
			flushOutbox: async () => "complete",
			purgeAccount,
		});
		const session = await facade.switchAccount("7");
		if (!session) throw new Error("Expected a session");
		const update = vi.spyOn(session, "updateNetwork");
		const map = makeOfflineIpcHandlers(session, { enabled: true });
		await expect(map.offline_mail_enqueue(id, "body")).resolves.toBe(true);
		const peek = { clientId: id, attempts: 0, dueAt: 100 };
		await expect(map.offline_mail_peek()).resolves.toEqual(peek);
		await map.dispose();
		expect(update.mock.calls).toEqual([[false]]);
		expect(purgeAccount).not.toHaveBeenCalled();
		expect(wipeAccount).not.toHaveBeenCalled();
		expect(session.handlers.offline_mail_peek()).toEqual(peek);
		const old = makeOfflineIpcHandlers(session, { enabled: true });
		await facade.switchAccount("8");
		await expect(old.offline_mail_peek()).rejects.toThrow(/^Offline operation failed$/);
		await facade.switchAccount(null);
	});

	it("bounds concurrent work and releases capacity on settlement", async () => {
		const session = fixture();
		let release!: () => void;
		const pending = new Promise<void>((resolve) => {
			release = resolve;
		});
		session.handlers.offline_sync.mockReturnValue(pending);
		const map = makeOfflineIpcHandlers(session, { enabled: true });
		const calls = Array.from({ length: 16 }, () => map.offline_sync());
		await expect(map.offline_sync()).rejects.toThrow(/^Offline IPC busy$/);
		expect(session.handlers.offline_sync).toHaveBeenCalledTimes(16);
		release();
		await Promise.all(calls);
		await expect(map.offline_sync()).resolves.toBeUndefined();
	});

	it("joins repeated quit requests and fences both new calls and late replies", async () => {
		const session = fixture();
		let release!: () => void;
		const pending = new Promise<void>((resolve) => {
			release = resolve;
		});
		session.handlers.offline_sync.mockReturnValue(pending);
		session.dispose.mockReturnValue(pending);
		const map = makeOfflineIpcHandlers(session, { enabled: true });
		const late = expect(map.offline_sync()).rejects.toThrow(/^Offline session unavailable$/);
		const first = map.dispose();
		expect(map.dispose()).toBe(first);
		const settled = vi.fn();
		const stopped = first.then(settled);
		await expect(map.offline_mail_peek()).rejects.toThrow(/^Offline session unavailable$/);
		expect(session.handlers.offline_mail_peek).not.toHaveBeenCalled();
		expect(session.dispose).toHaveBeenCalledOnce();
		expect(settled).not.toHaveBeenCalled();
		release();
		await Promise.all([stopped, late]);
		await expect(map.offline_sync()).rejects.toThrow(/^Offline session unavailable$/);
		expect(session.updateNetwork).not.toHaveBeenCalled();
	});

	it("stays closed and hides disposal diagnostics even on failure", async () => {
		const session = fixture();
		session.dispose.mockRejectedValue(new Error("private diagnostic"));
		const map = makeOfflineIpcHandlers(session, { enabled: true });
		await expect(map.dispose()).rejects.toMatchObject({
			message: "Offline shutdown failed",
			stack: undefined,
		});
		await expect(map.offline_sync()).rejects.toThrow(/^Offline session unavailable$/);
		expect(session.updateNetwork).not.toHaveBeenCalled();
	});
});
