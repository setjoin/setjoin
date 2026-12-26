import { EventEmitter } from "node:events";
import { describe, expect, it, vi } from "vitest";
import {
	createOfflineNotificationGuard,
	MAX_NOTIFICATION_FIELD_BYTES,
	MAX_NOTIFICATIONS_PER_MINUTE,
	MAX_PENDING_NOTIFICATIONS,
	type OfflineNotificationDeps,
} from "./offlineNotificationGuard";

const mail = {
	accountId: "41",
	sender: "Ada",
	subject: "Private subject",
	preview: "Private preview",
	route: "/inbox?t=m_1-2",
};

class NativeNotification extends EventEmitter {
	show = vi.fn<() => void>();
	close = vi.fn<() => void>();
}

function setup() {
	const create = vi.fn<OfflineNotificationDeps["create"]>(() => new NativeNotification());
	const openInbox = vi.fn<OfflineNotificationDeps["openInbox"]>();
	const now = vi.fn(() => 0);
	const deps = { create, openInbox, now };
	const guard = createOfflineNotificationGuard(deps, { enabled: true });
	const session = guard.switchAccount("41")!;
	function native(index = 0) {
		return create.mock.results[index].value as NativeNotification;
	}
	return { guard, session, deps, native, create, now, openInbox };
}

describe("offline notification admission", () => {
	it("stays off unless main supplies exactly one own enabled flag", () => {
		const { deps } = setup();
		const getter = vi.fn(() => true);
		for (const options of [
			undefined,
			null,
			{},
			{ enabled: false },
			{ enabled: "true" },
			{ enabled: 1 },
			{ enabled: true, locked: false },
			Object.create({ enabled: true }),
			Object.defineProperty({}, "enabled", { get: getter }),
			new Proxy({ enabled: true }, {}),
		]) {
			expect(createOfflineNotificationGuard(deps, options).switchAccount("41")).toBeNull();
		}
		expect(getter).not.toHaveBeenCalled();
		expect(deps.create).not.toHaveBeenCalled();
	});

	it("rejects ambiguous account spellings and retires the session on a failed switch", () => {
		const { guard, session, native } = setup();
		expect(session.notify(mail)).toBe(true);
		for (const account of ["", "0", "041", "-1", "41\n", "41 ", "9007199254740992"]) {
			expect(guard.switchAccount(account)).toBeNull();
		}
		expect(native().close).toHaveBeenCalledOnce();
		expect(session.notify(mail)).toBe(false);
	});

	it("refuses foreign, inherited, accessor and oversized records before charging quota", () => {
		const { session, create, now } = setup();
		const getter = vi.fn(() => "Ada");
		const exact = "é".repeat(MAX_NOTIFICATION_FIELD_BYTES / 2);
		for (const input of [
			null,
			Object.create(mail),
			{ ...mail, accountId: "42" },
			{ ...mail, accountId: 41 },
			{ ...mail, locked: false },
			{ ...mail, sender: null },
			{ ...mail, subject: "\ud800" },
			{ ...mail, preview: `${exact}x` },
			{ ...mail, sender: "\0".repeat(MAX_NOTIFICATION_FIELD_BYTES + 1) },
			Object.defineProperty({ ...mail }, "sender", { get: getter }),
			new Proxy(mail, { get: getter }),
		]) {
			expect(session.notify(input)).toBe(false);
		}
		expect(getter).not.toHaveBeenCalled();
		expect(create).not.toHaveBeenCalled();
		expect(now).not.toHaveBeenCalled();
		expect(session.notify({ ...mail, preview: exact })).toBe(true);
	});

	it("only accepts literal inbox routes with an optional bounded message ID", () => {
		const { session, create } = setup();
		for (const route of [
			"",
			"/admin",
			"//example.invalid",
			"https://example.invalid/inbox",
			"javascript:void(0)",
			"/inbox/../admin",
			"/inbox?t=",
			"/inbox?t=a&next=b",
			"/inbox?t=a#b",
			"/inbox?t=a%2Fb",
			"/inbox?t=a\\b",
			"/inbox?t=a\r\n",
			"/inbox?t=a\u202e",
			`/inbox?t=${"a".repeat(257)}`,
		]) {
			expect(session.notify({ ...mail, route })).toBe(false);
		}
		expect(create).not.toHaveBeenCalled();
		expect(session.notify({ ...mail, route: "/inbox" })).toBe(true);
		expect(session.notify(mail)).toBe(true);
	});
});

describe("native display and click isolation", () => {
	it("starts locked and passes no message, account or route metadata to the OS", () => {
		const { session, create, native, openInbox } = setup();
		expect(session.notify(mail)).toBe(true);
		expect(create).toHaveBeenCalledExactlyOnceWith({ title: "SetJoin", body: "" });
		expect(native().show).toHaveBeenCalledOnce();
		native().emit("click");
		session.setLocked(false);
		native().emit("click");
		expect(openInbox).not.toHaveBeenCalled();
		expect(session.pendingCount).toBe(0);
	});

	it("strips controls, CRLF, bidi marks and line separators and snapshots the click target", () => {
		const { session, create, native, openInbox } = setup();
		session.setLocked(false);
		const input = {
			...mail,
			sender: " A\u202ed\u2069a\0 ",
			subject: "收\r\n件\u0085箱\u2028",
			preview: "\u200fHe\u0007ll\u2029o\t🌎",
		};
		expect(session.notify(input)).toBe(true);
		expect(create).toHaveBeenCalledExactlyOnceWith({ title: "Ada", body: "收件箱 — Hello🌎" });
		expect(Object.isFrozen(create.mock.calls[0][0])).toBe(true);
		input.route = "/admin";
		native().emit("click");
		native().emit("click");
		expect(openInbox).toHaveBeenCalledExactlyOnceWith("41", mail.route);
		expect(session.pendingCount).toBe(0);
	});

	it("rejects clicks interrupted by a lock change or logout during native close", () => {
		const { guard, session, native, openInbox } = setup();
		expect(session.notify(mail)).toBe(true);
		native().close.mockImplementation(() => session.setLocked(false));
		native().emit("click");
		expect(session.notify(mail)).toBe(true);
		native(1).close.mockImplementation(() => {
			session.setLocked(true);
			session.setLocked(false);
		});
		native(1).emit("click");
		expect(session.notify(mail)).toBe(true);
		native(2).close.mockImplementation(guard.logout);
		native(2).emit("click");
		expect(openInbox).not.toHaveBeenCalled();
		expect(session.pendingCount).toBe(0);
	});

	it("withdraws visible details on lock and requires a fresh unlock after switching", () => {
		const { guard, session, native, create, openInbox } = setup();
		session.setLocked(false);
		expect(session.notify(mail)).toBe(true);
		session.setLocked(true);
		expect(session.pendingCount).toBe(0);
		expect(native().close).toHaveBeenCalledOnce();
		expect(session.notify(mail)).toBe(true);
		expect(create.mock.calls[1][0]).toEqual({ title: "SetJoin", body: "" });
		session.setLocked(false);
		native().emit("click");
		expect(openInbox).not.toHaveBeenCalled();
		const next = guard.switchAccount("42")!;
		session.setLocked(false);
		expect(next.notify(mail)).toBe(false);
		expect(next.notify({ ...mail, accountId: "42" })).toBe(true);
		expect(create.mock.calls[2][0]).toEqual({ title: "SetJoin", body: "" });
	});

	it.each(["switch", "logout", "revoke", "relogin"])(
		"fences all handles before close on %s",
		(action) => {
			const { guard, session, native, openInbox } = setup();
			session.setLocked(false);
			expect(session.notify(mail)).toBe(true);
			expect(session.notify(mail)).toBe(true);
			const observed: number[] = [];
			native().close.mockImplementation(() => {
				observed.push(session.pendingCount);
				native(1).emit("click");
				throw new Error("private adapter details");
			});
			if (action === "switch") guard.switchAccount("42");
			else if (action === "logout") guard.logout();
			else if (action === "relogin") guard.switchAccount("41");
			else session.revoke();
			expect(observed).toEqual([0]);
			expect(native(1).close).toHaveBeenCalledOnce();
			expect(session.notify(mail)).toBe(false);
			const fresh = guard.switchAccount("41")!;
			fresh.setLocked(false);
			expect(fresh.notify(mail)).toBe(true);
			session.revoke();
			native().emit("click");
			expect(openInbox).not.toHaveBeenCalled();
			expect(fresh.pendingCount).toBe(1);
		},
	);

	it("cancels construction on lock and closes a synchronous in-show revocation", () => {
		const { session, create } = setup();
		session.setLocked(false);
		const first = new NativeNotification();
		create.mockImplementationOnce(() => {
			session.setLocked(true);
			return first;
		});
		expect(session.notify(mail)).toBe(false);
		expect(first.show).not.toHaveBeenCalled();
		expect(first.close).toHaveBeenCalledOnce();
		const second = new NativeNotification();
		second.show.mockImplementation(session.revoke);
		create.mockReturnValueOnce(second);
		expect(session.notify(mail)).toBe(false);
		expect(second.close).toHaveBeenCalledOnce();
		expect(session.pendingCount).toBe(0);
	});
});

describe("bounded notification state", () => {
	it("charges a rolling minute per account across dismissal, switching and logout", () => {
		const { guard, session, native, now } = setup();
		for (let i = 0; i < MAX_NOTIFICATIONS_PER_MINUTE; i++) {
			now.mockReturnValue(i);
			expect(session.notify(mail)).toBe(true);
			native(i).emit("close");
		}
		expect(session.pendingCount).toBe(0);
		expect(session.notify(mail)).toBe(false);
		const other = guard.switchAccount("42")!;
		expect(other.notify({ ...mail, accountId: "42" })).toBe(true);
		guard.logout();
		const fresh = guard.switchAccount("41")!;
		now.mockReturnValue(59_999);
		expect(fresh.notify(mail)).toBe(false);
		now.mockReturnValue(60_000);
		expect(fresh.notify(mail)).toBe(true);
		expect(fresh.notify(mail)).toBe(false);
	});

	it("bounds undismissed notifications and drops closed and failed click targets", () => {
		const { session, native, now, openInbox } = setup();
		session.setLocked(false);
		for (let i = 0; i < MAX_PENDING_NOTIFICATIONS; i++) {
			now.mockReturnValue(i * 60_000);
			expect(session.notify(mail)).toBe(true);
		}
		expect(session.notify(mail)).toBe(false);
		native().emit("failed");
		native(1).emit("close");
		native().emit("click");
		native(1).emit("click");
		expect(openInbox).not.toHaveBeenCalled();
		expect(session.pendingCount).toBe(MAX_PENDING_NOTIFICATIONS - 2);
		expect(session.notify(mail)).toBe(true);
	});

	it("fails closed on invalid time and native errors without retaining a failed handle", () => {
		const { session, create, now } = setup();
		for (const time of [NaN, Infinity, -1]) {
			now.mockReturnValueOnce(time);
			expect(session.notify(mail)).toBe(false);
		}
		expect(create).not.toHaveBeenCalled();
		const handle = new NativeNotification();
		handle.show.mockImplementation(() => {
			throw new Error("private adapter details");
		});
		create.mockReturnValueOnce(handle);
		expect(session.notify(mail)).toBe(false);
		expect(handle.close).toHaveBeenCalledOnce();
		expect(session.pendingCount).toBe(0);
	});
});
