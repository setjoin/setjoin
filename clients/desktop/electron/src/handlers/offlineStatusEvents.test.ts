import { describe, expect, it, vi } from "vitest";
import {
	createOfflineStatusEvents,
	MAX_OFFLINE_STATUS_LISTENERS,
	type OfflineStatusSender,
	type OfflineTransition,
} from "./offlineStatusEvents";

const queued = { app: "mail", status: "queued" } as const;

describe("offline status IPC", () => {
	it("sends every transition on the fixed channel with a renderer toast variant", () => {
		const events = createOfflineStatusEvents(() => 0);
		const send = vi.fn<OfflineStatusSender>();
		events.subscribe(send);
		for (const app of ["mail", "drive", "notes"] as const) {
			for (const [status, toast] of [
				["offline", "default"],
				["syncing", null],
				["queued", "default"],
				["sent", "success"],
				["retrying", "default"],
				["conflict", "danger"],
				["revoked", "danger"],
			] as const) {
				expect(events.emit({ app, status })).toBe(true);
				expect(send).toHaveBeenLastCalledWith("offline_status", { app, status, toast });
			}
		}
		expect(send).toHaveBeenCalledTimes(21);
	});

	it("bounds a burst per app from the first delivery, including at time zero", () => {
		let time = 0;
		const events = createOfflineStatusEvents(() => time);
		const send = vi.fn<OfflineStatusSender>();
		events.subscribe(send);
		events.emit(queued);
		events.emit({ app: "drive", status: "queued" });
		for (time = 1; time < 1000; time++) {
			expect(events.emit(queued)).toBe(false);
		}
		expect(events.emit(queued)).toBe(true);
		expect(send).toHaveBeenCalledTimes(3);
		expect(send).toHaveBeenLastCalledWith("offline_status", { ...queued, toast: "default" });
	});

	it("reports immediate state reversals without repeating the same toast", () => {
		const events = createOfflineStatusEvents(() => 0);
		const send = vi.fn<OfflineStatusSender>();
		events.subscribe(send);
		events.emit(queued);
		events.emit({ app: "mail", status: "retrying" });
		events.emit(queued);
		expect(send.mock.calls.map(([, event]) => event)).toEqual([
			{ ...queued, toast: "default" },
			{ app: "mail", status: "retrying", toast: "default" },
			{ ...queued, toast: null },
		]);
	});

	it("projects frozen primitives without reading or passing through extra fields", () => {
		const events = createOfflineStatusEvents(() => 0);
		const send = vi.fn<OfflineStatusSender>();
		events.subscribe(send);
		const source = {
			...queued,
			subject: "private",
			body: "private",
			metadata: { token: "private" },
			toast: "private",
			get accessToken(): never {
				throw new Error("unexpected access");
			},
		};
		events.emit(source);
		expect(send.mock.calls).toStrictEqual([["offline_status", { ...queued, toast: "default" }]]);
		expect(Object.isFrozen(send.mock.calls[0][1])).toBe(true);
	});

	it("rejects unknown runtime values including inherited names and coercible objects", () => {
		const events = createOfflineStatusEvents(() => 0);
		const send = vi.fn<OfflineStatusSender>();
		events.subscribe(send);
		for (const invalid of [
			null,
			{},
			{ ...queued, app: "private" },
			{ ...queued, status: "private" },
			{ ...queued, status: "constructor" },
			{ ...queued, status: { toString: () => "sent" } },
		]) {
			expect(events.emit(invalid as OfflineTransition)).toBe(false);
		}
		expect(send).not.toHaveBeenCalled();
	});

	it("rejects non-callable senders without registering a listener", () => {
		const events = createOfflineStatusEvents();
		for (const invalid of [null, undefined, "send", 1, {}]) {
			expect(() => events.subscribe(invalid as OfflineStatusSender)).toThrow(TypeError);
		}
		expect(events.emit(queued)).toBe(false);
	});

	it("caps subscriptions, releases slots independently and clears dedup on teardown", () => {
		const events = createOfflineStatusEvents(() => 0);
		const send = vi.fn<OfflineStatusSender>();
		expect(events.emit(queued)).toBe(false);
		const stops = Array.from({ length: MAX_OFFLINE_STATUS_LISTENERS }, () =>
			events.subscribe(send),
		);
		expect(() => events.subscribe(send)).toThrow(RangeError);
		stops[0]();
		stops[0]();
		const stop = events.subscribe(send);
		events.emit(queued);
		expect(send).toHaveBeenCalledTimes(MAX_OFFLINE_STATUS_LISTENERS);
		for (const unsubscribe of stops) unsubscribe();
		stop();
		events.subscribe(send);
		expect(events.emit(queued)).toBe(true);
		expect(send).toHaveBeenCalledTimes(MAX_OFFLINE_STATUS_LISTENERS + 1);
		expect(send).toHaveBeenLastCalledWith("offline_status", { ...queued, toast: "default" });
	});

	it("honors removal during dispatch and isolates a failing sender", () => {
		const events = createOfflineStatusEvents(() => 0);
		const removed = vi.fn<OfflineStatusSender>();
		const added = vi.fn<OfflineStatusSender>();
		const healthy = vi.fn<OfflineStatusSender>();
		const stopFirst = events.subscribe(() => {
			stopFirst();
			stopRemoved();
			events.subscribe(added);
			throw new Error("window closed");
		});
		const stopRemoved = events.subscribe(removed);
		events.subscribe(healthy);
		events.emit(queued);
		expect(removed).not.toHaveBeenCalled();
		expect(added).not.toHaveBeenCalled();
		expect(healthy).toHaveBeenCalledOnce();
		events.emit({ app: "mail", status: "sent" });
		expect(added).toHaveBeenCalledOnce();
		expect(healthy).toHaveBeenCalledTimes(2);
	});
});
