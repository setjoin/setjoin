import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { OfflineSyncCoordinator, type OfflineSyncDependencies } from "./offlineSyncCoordinator";

function gate() {
	let release!: () => void;
	const promise = new Promise<void>((resolve) => {
		release = resolve;
	});
	return { promise, release };
}

function fixture(allowMeteredOutbox = false) {
	const readMail = vi.fn<OfflineSyncDependencies["readMail"]>().mockResolvedValue("complete");
	const flushOutbox = vi.fn<OfflineSyncDependencies["flushOutbox"]>().mockResolvedValue("complete");
	const purgeAccount = vi
		.fn<OfflineSyncDependencies["purgeAccount"]>()
		.mockResolvedValue(undefined);
	const onPurgeError = vi.fn<NonNullable<OfflineSyncDependencies["onPurgeError"]>>();
	const networkCost = vi
		.fn<NonNullable<OfflineSyncDependencies["networkCost"]>>()
		.mockResolvedValue("unmetered");
	const sync = new OfflineSyncCoordinator({
		readMail,
		flushOutbox,
		purgeAccount,
		onPurgeError,
		networkCost,
		allowMeteredOutbox,
	});
	return { sync, readMail, flushOutbox, purgeAccount, onPurgeError, networkCost };
}

describe("Electron offline sync", () => {
	beforeEach(() => {
		vi.useFakeTimers();
	});
	afterEach(() => {
		vi.useRealTimers();
		vi.restoreAllMocks();
	});

	it("rejects invalid account IDs and reserves null for logout", async () => {
		const { sync, purgeAccount } = fixture();
		await sync.switchAccount("a");
		for (const input of [undefined, 1, { trim: () => "a" }, "", " ", " a", "a\t", "a\0b"]) {
			expect(() => sync.switchAccount(input as string)).toThrow(TypeError);
			expect(() => sync.purgeAccount(input as string)).toThrow(TypeError);
		}
		expect(() => sync.purgeAccount(null as unknown as string)).toThrow(TypeError);
		expect(purgeAccount).not.toHaveBeenCalled();
		await sync.switchAccount(null);
		expect(purgeAccount.mock.calls).toEqual([["a"]]);
	});

	it("aborts immediately and drains the adapter on every dispose without purging", async () => {
		const { sync, flushOutbox, readMail, purgeAccount, networkCost } = fixture();
		const send = gate();
		flushOutbox.mockImplementationOnce(async () => {
			await send.promise;
			return "retry";
		});
		await sync.switchAccount("a");
		await sync.updateNetwork(true);
		await vi.advanceTimersByTimeAsync(0);
		const [, ctx] = flushOutbox.mock.calls[0];
		const stopped = vi.fn();
		const first = sync.dispose().then(stopped);
		const second = sync.dispose().then(stopped);
		expect(ctx.signal.aborted).toBe(true);
		expect(ctx.fence.isCommitAllowed()).toBe(false);
		await vi.advanceTimersByTimeAsync(0);
		expect(stopped).not.toHaveBeenCalled();
		send.release();
		await Promise.all([first, second]);
		await sync.switchAccount("b");
		await sync.updateNetwork(true);
		await sync.sync();
		expect(networkCost).toHaveBeenCalledOnce();
		expect(flushOutbox).toHaveBeenCalledOnce();
		expect(readMail).not.toHaveBeenCalled();
		expect(purgeAccount).not.toHaveBeenCalled();
		expect(vi.getTimerCount()).toBe(0);
	});

	it("drains an existing purge on disposal without starting the incoming account", async () => {
		const { sync, flushOutbox, purgeAccount } = fixture();
		const purge = gate();
		purgeAccount.mockReturnValueOnce(purge.promise);
		await sync.switchAccount("a");
		const switching = sync.switchAccount("b");
		await sync.updateNetwork(true);
		expect(purgeAccount.mock.calls).toEqual([["a"]]);
		const stopped = vi.fn();
		const shutdown = sync.dispose().then(stopped);
		await vi.advanceTimersByTimeAsync(0);
		expect(stopped).not.toHaveBeenCalled();
		purge.release();
		await Promise.all([switching, shutdown]);
		await vi.advanceTimersByTimeAsync(0);
		expect(flushOutbox).not.toHaveBeenCalled();
		expect(purgeAccount).toHaveBeenCalledOnce();
	});

	it("requires positive unmetered evidence by default and ignores duplicate link events", async () => {
		const { sync, readMail, flushOutbox, networkCost } = fixture();
		await sync.switchAccount("a");
		await sync.sync();
		expect(networkCost).not.toHaveBeenCalled();
		networkCost
			.mockResolvedValueOnce("metered")
			.mockResolvedValueOnce("unknown")
			.mockRejectedValueOnce(new Error("provider unavailable"));
		for (let i = 0; i < 3; i++) {
			await sync.updateNetwork(true);
			await sync.sync();
		}
		expect(flushOutbox).not.toHaveBeenCalled();
		expect(readMail).not.toHaveBeenCalled();
		await sync.updateNetwork(true);
		await vi.advanceTimersByTimeAsync(0);
		await sync.updateNetwork(true);
		await sync.switchAccount("a");
		await vi.advanceTimersByTimeAsync(0);
		expect(flushOutbox).toHaveBeenCalledOnce();
		expect(readMail).toHaveBeenCalledOnce();
	});

	it("admits only opted-in outbox work on metered links and resumes reads on reconnect", async () => {
		const { sync, readMail, flushOutbox, networkCost } = fixture(true);
		networkCost.mockResolvedValueOnce("metered");
		await sync.updateNetwork(true);
		await sync.switchAccount("a");
		await vi.advanceTimersByTimeAsync(0);
		expect(flushOutbox).toHaveBeenCalledOnce();
		expect(readMail).not.toHaveBeenCalled();
		await sync.updateNetwork(false);
		await sync.sync();
		expect(flushOutbox).toHaveBeenCalledOnce();
		await sync.updateNetwork(true);
		await vi.advanceTimersByTimeAsync(0);
		expect(readMail).toHaveBeenCalledOnce();
		expect(flushOutbox).toHaveBeenCalledTimes(2);
	});

	it("ignores a late unmetered observation after going offline", async () => {
		const { sync, networkCost, readMail, flushOutbox } = fixture();
		const probe = gate();
		networkCost.mockImplementationOnce(async () => {
			await probe.promise;
			return "unmetered";
		});
		await sync.switchAccount("a");
		const stale = sync.updateNetwork(true);
		await sync.updateNetwork(false);
		probe.release();
		await stale;
		await sync.sync();
		expect(readMail).not.toHaveBeenCalled();
		expect(flushOutbox).not.toHaveBeenCalled();
	});

	it("joins concurrent requests and serializes outbox and mail through the full pass", async () => {
		const { sync, readMail, flushOutbox } = fixture();
		const send = gate();
		const read = gate();
		flushOutbox.mockImplementationOnce(async () => {
			await send.promise;
			return "complete";
		});
		readMail.mockImplementationOnce(async () => {
			await read.promise;
			return "complete";
		});
		await sync.switchAccount("a");
		await sync.updateNetwork(true);
		const first = sync.sync();
		await vi.advanceTimersByTimeAsync(0);
		expect(readMail).not.toHaveBeenCalled();
		send.release();
		await vi.advanceTimersByTimeAsync(0);
		expect(readMail).toHaveBeenCalledOnce();
		const second = sync.sync();
		read.release();
		await Promise.all([first, second]);
		expect(flushOutbox).toHaveBeenCalledOnce();
		expect(readMail).toHaveBeenCalledOnce();
		expect(vi.getTimerCount()).toBe(0);
	});

	it("retries only failed reads after 1, 2 and 4 seconds and resets after recovery", async () => {
		const { sync, readMail, flushOutbox } = fixture();
		readMail.mockRejectedValue(new Error("untrusted response"));
		await sync.switchAccount("a");
		await sync.updateNetwork(true);
		await vi.advanceTimersByTimeAsync(0);
		for (const [index, delay] of [1000, 2000, 4000].entries()) {
			await vi.advanceTimersByTimeAsync(delay - 1);
			expect(readMail).toHaveBeenCalledTimes(index + 1);
			await vi.advanceTimersByTimeAsync(1);
		}
		expect(readMail).toHaveBeenCalledTimes(4);
		expect(flushOutbox).toHaveBeenCalledOnce();
		expect(vi.getTimerCount()).toBe(0);
		readMail.mockResolvedValue("complete").mockResolvedValueOnce("retry");
		await sync.sync();
		await vi.advanceTimersByTimeAsync(1000);
		expect(readMail).toHaveBeenCalledTimes(6);
		expect(vi.getTimerCount()).toBe(0);
	});

	it("retries explicitly safe outbox failures and cancels the timer on disconnect", async () => {
		const { sync, flushOutbox, readMail } = fixture();
		flushOutbox.mockResolvedValue("retry");
		await sync.switchAccount("a");
		await sync.updateNetwork(true);
		await vi.advanceTimersByTimeAsync(1000);
		expect(flushOutbox).toHaveBeenCalledTimes(2);
		expect(readMail).toHaveBeenCalledOnce();
		await sync.updateNetwork(false);
		expect(vi.getTimerCount()).toBe(0);
		await vi.advanceTimersByTimeAsync(10000);
		expect(flushOutbox).toHaveBeenCalledTimes(2);
	});

	it("does not log adapter errors or automatically replay an uncertain send", async () => {
		const warn = vi.spyOn(console, "warn").mockImplementation(() => {});
		const error = vi.spyOn(console, "error").mockImplementation(() => {});
		const { sync, flushOutbox } = fixture();
		flushOutbox
			.mockRejectedValueOnce(new Error("private diagnostic"))
			.mockResolvedValue("unconfirmed");
		await sync.switchAccount("a");
		await sync.updateNetwork(true);
		await vi.advanceTimersByTimeAsync(30000);
		expect(flushOutbox).toHaveBeenCalledOnce();
		await sync.sync();
		await vi.advanceTimersByTimeAsync(30000);
		expect(flushOutbox).toHaveBeenCalledTimes(2);
		expect(warn).not.toHaveBeenCalled();
		expect(error).not.toHaveBeenCalled();
	});

	it("holds the lock past a send deadline without replaying the timed-out send", async () => {
		const { sync, flushOutbox, readMail } = fixture();
		const send = gate();
		flushOutbox.mockImplementationOnce(async () => {
			await send.promise;
			return "unconfirmed";
		});
		await sync.switchAccount("a");
		await sync.updateNetwork(true);
		await vi.advanceTimersByTimeAsync(6000);
		expect(flushOutbox.mock.calls[0][1].signal.aborted).toBe(true);
		expect(readMail).not.toHaveBeenCalled();
		send.release();
		await vi.advanceTimersByTimeAsync(10000);
		expect(readMail).toHaveBeenCalledOnce();
		expect(flushOutbox).toHaveBeenCalledOnce();
		expect(vi.getTimerCount()).toBe(0);
	});

	it("honors a late revocation while metered and discards pending retries", async () => {
		const { sync, flushOutbox, readMail, networkCost, purgeAccount } = fixture();
		const read = gate();
		flushOutbox.mockResolvedValueOnce("retry");
		readMail.mockImplementationOnce(async () => {
			await read.promise;
			return "revoked";
		});
		await sync.switchAccount("a");
		await sync.updateNetwork(true);
		await vi.advanceTimersByTimeAsync(0);
		networkCost.mockResolvedValueOnce("metered");
		await sync.updateNetwork(true);
		expect(readMail.mock.calls[0][1].signal.aborted).toBe(true);
		read.release();
		await vi.advanceTimersByTimeAsync(10000);
		expect(purgeAccount.mock.calls).toEqual([["a"]]);
		await sync.updateNetwork(true);
		await sync.sync();
		expect(flushOutbox).toHaveBeenCalledOnce();
	});

	it("coalesces duplicate revocations and cancels an incoming account during purge", async () => {
		const { sync, purgeAccount, flushOutbox } = fixture();
		const purge = gate();
		purgeAccount.mockReturnValueOnce(purge.promise);
		await sync.switchAccount("a");
		const switched = sync.switchAccount("b");
		const old = sync.purgeAccount("a");
		const incoming = sync.purgeAccount("b");
		await sync.updateNetwork(true);
		purge.release();
		await Promise.all([switched, old, incoming]);
		await sync.sync();
		expect(purgeAccount.mock.calls).toEqual([["a"]]);
		expect(flushOutbox).not.toHaveBeenCalled();
	});

	it("fences immediately, drains even a late read, then purges once before the latest switch", async () => {
		const { sync, readMail, flushOutbox, purgeAccount } = fixture();
		const read = gate();
		const purge = gate();
		readMail.mockImplementationOnce(async () => {
			await read.promise;
			return "retry";
		});
		purgeAccount.mockReturnValueOnce(purge.promise);
		await sync.switchAccount("a");
		await sync.updateNetwork(true);
		await vi.advanceTimersByTimeAsync(0);
		const [, ctx] = readMail.mock.calls[0];
		const first = sync.switchAccount("b");
		expect(ctx.signal.aborted).toBe(true);
		expect(ctx.fence.isCommitAllowed()).toBe(false);
		const last = sync.switchAccount("c");
		await vi.advanceTimersByTimeAsync(0);
		expect(purgeAccount).not.toHaveBeenCalled();
		read.release();
		await vi.advanceTimersByTimeAsync(0);
		expect(purgeAccount.mock.calls).toEqual([["a"]]);
		await sync.sync();
		expect(flushOutbox).toHaveBeenCalledOnce();
		purge.release();
		await Promise.all([first, last]);
		await vi.advanceTimersByTimeAsync(0);
		expect(readMail.mock.calls.map(([id]) => id)).toEqual(["a", "c"]);
		expect(flushOutbox.mock.calls.map(([id]) => id)).toEqual(["a", "c"]);
		expect(vi.getTimerCount()).toBe(0);
	});

	it("keeps admission closed on purge failure and permits a sanitized retry offline", async () => {
		const { sync, purgeAccount, readMail, flushOutbox, onPurgeError } = fixture();
		purgeAccount.mockRejectedValueOnce(new Error("private diagnostic"));
		await sync.switchAccount("a");
		await expect(sync.switchAccount("b")).rejects.toThrow(/^Offline account purge failed$/);
		expect(onPurgeError).not.toHaveBeenCalled();
		await sync.updateNetwork(true);
		await sync.sync();
		expect(flushOutbox).not.toHaveBeenCalled();
		await sync.updateNetwork(false);
		await sync.purgeAccount("a");
		expect(purgeAccount.mock.calls).toEqual([["a"], ["a"]]);
		await sync.switchAccount("b");
		await sync.purgeAccount("a");
		await sync.updateNetwork(true);
		await vi.advanceTimersByTimeAsync(0);
		expect(readMail.mock.calls.map(([id]) => id)).toEqual(["b"]);
	});

	it("reports a failed background purge and blocks sync until a successful retry", async () => {
		const { sync, purgeAccount, readMail, flushOutbox, onPurgeError } = fixture();
		flushOutbox.mockResolvedValueOnce("revoked");
		purgeAccount.mockRejectedValueOnce(new Error("private diagnostic"));
		await sync.switchAccount("a");
		await sync.updateNetwork(true);
		await vi.advanceTimersByTimeAsync(0);
		expect(onPurgeError.mock.calls).toEqual([["a"]]);
		await sync.updateNetwork(false);
		await sync.updateNetwork(true);
		await sync.sync();
		expect(flushOutbox).toHaveBeenCalledOnce();
		expect(readMail).not.toHaveBeenCalled();
		await sync.purgeAccount("a");
		expect(purgeAccount.mock.calls).toEqual([["a"], ["a"]]);
		await sync.switchAccount("b");
		await vi.advanceTimersByTimeAsync(0);
		expect(readMail.mock.calls.map(([id]) => id)).toEqual(["b"]);
	});

	it("revokes before the queued read and never resumes a revoked account on reconnect", async () => {
		const { sync, purgeAccount, readMail, flushOutbox } = fixture();
		flushOutbox.mockResolvedValueOnce("revoked");
		await sync.switchAccount("a");
		await sync.updateNetwork(true);
		await vi.advanceTimersByTimeAsync(0);
		await sync.updateNetwork(false);
		await sync.updateNetwork(true);
		await sync.sync();
		expect(purgeAccount.mock.calls).toEqual([["a"]]);
		expect(readMail).not.toHaveBeenCalled();
		expect(flushOutbox).toHaveBeenCalledOnce();
	});
});
