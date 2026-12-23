import { afterEach, describe, expect, it, vi } from "vitest";
import * as client from "$lib/jmap/client";

const SESSION = {
	accounts: { "acct-discovery-synthetic": {} },
	primaryAccounts: { "urn:ietf:params:jmap:mail": "acct-discovery-synthetic" },
};

function jsonResponse(body: unknown): Response {
	return new Response(JSON.stringify(body), {
		status: 200,
		headers: { "content-type": "application/json" },
	});
}

describe("calendar discovery session abort", () => {
	afterEach(() => {
		vi.unstubAllGlobals();
		client.resetJmapAuthContext();
	});

	it("aborts a pending fresh session load without disturbing the cached session", async () => {
		let callCount = 0;
		let requestSignal: AbortSignal | undefined;
		let markStarted!: () => void;
		const started = new Promise<void>((resolve) => {
			markStarted = resolve;
		});
		let release: ((reason?: unknown) => void) | undefined;
		const fetchMock = vi.fn((_input: RequestInfo | URL, init?: RequestInit): Promise<Response> => {
			callCount += 1;
			if (callCount === 1) return Promise.resolve(jsonResponse(SESSION));
			if (callCount === 2) {
				requestSignal = init?.signal ?? undefined;
				return new Promise<Response>((_resolve, reject) => {
					release = reject;
					const abort = () => reject(new DOMException("Aborted", "AbortError"));
					if (requestSignal?.aborted) abort();
					else requestSignal?.addEventListener("abort", abort, { once: true });
					markStarted();
				});
			}
			return Promise.reject(new TypeError("Network unavailable"));
		});
		vi.stubGlobal("fetch", fetchMock);
		await expect(client.loadSession()).resolves.toEqual(SESSION);
		const controller = new AbortController();
		const options = { fresh: true, signal: controller.signal };
		const freshLoad = client.loadSession(options);
		await started;
		expect(callCount).toBe(2);
		expect(fetchMock.mock.calls[1]?.[0]).toBe("/.well-known/jmap");
		controller.abort();
		const abortedAtFetch = requestSignal?.aborted === true;
		if (!abortedAtFetch) release?.(new DOMException("Aborted", "AbortError"));
		const outcome = await freshLoad.then(
			() => ({ aborted: false }),
			(error: unknown) => error,
		);
		expect(abortedAtFetch).toBe(true);
		expect(outcome).toMatchObject({ name: "AbortError" });
		await expect(client.loadSession()).resolves.toEqual(SESSION);
		expect(callCount).toBe(3);
	});

	it("rejects without an active fresh request for an already-aborted signal", async () => {
		let activeRequests = 0;
		const fetchMock = vi.fn((_input: RequestInfo | URL, init?: RequestInit): Promise<Response> => {
			if (init?.signal?.aborted) {
				return Promise.reject(new DOMException("Aborted", "AbortError"));
			}
			activeRequests += 1;
			return Promise.resolve(jsonResponse(SESSION));
		});
		vi.stubGlobal("fetch", fetchMock);
		const controller = new AbortController();
		controller.abort();
		const options = { fresh: true, signal: controller.signal };
		await expect(client.loadSession(options)).rejects.toMatchObject({ name: "AbortError" });
		expect(activeRequests).toBe(0);
	});
});
