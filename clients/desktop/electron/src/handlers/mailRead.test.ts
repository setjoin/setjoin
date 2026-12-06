import type { Session } from "electron";
import { describe, expect, it, vi } from "vitest";
import { readNativeMail } from "./mailRead";

const origin = "https://enrolled.example";
const raw = "/jmap/recovery-raw/3/47";
const signal = new AbortController().signal;
function wire(response: Response) {
	const fetch = vi.fn().mockResolvedValue(response);
	return { fetch, session: { fetch } as unknown as Session };
}

describe("enrolled mail session requests", () => {
	it("submits a receipt read under the session and preserves its proof", async () => {
		const { session, fetch } = wire(Response.json({ methodResponses: [] }));
		const body = JSON.stringify({
			using: ["urn:ietf:params:jmap:mail"],
			methodCalls: [["Email/recoveryReceipt", { accountId: "3", ids: ["47"] }, "1"]],
		});
		const result = await readNativeMail(
			session,
			origin,
			{ path: "/jmap", method: "POST", body, headers: { DPoP: "signed" } },
			signal,
		);
		expect(fetch).toHaveBeenCalledWith(
			origin + "/jmap",
			expect.objectContaining({
				method: "POST",
				body,
				credentials: "include",
				redirect: "error",
				signal,
			}),
		);
		expect(fetch.mock.calls[0][1].headers.get("DPoP")).toBe("signed");
		expect(JSON.parse(new TextDecoder().decode(result.bytes))).toEqual({ methodResponses: [] });
	});

	it("loads public crypto-profile metadata without credentials", async () => {
		const { session, fetch } = wire(Response.json({ crypto_profile: "standard" }));
		await readNativeMail(
			session,
			origin,
			{ path: "/.well-known/setjoin", method: "GET", headers: { DPoP: "signed" } },
			signal,
		);
		expect(fetch.mock.calls[0][1].credentials).toBe("omit");
		expect(fetch.mock.calls[0][1].headers.has("DPoP")).toBe(false);
	});

	it("returns canonical range headers and the exact continuation bytes", async () => {
		const etag = '"v2"';
		const { session, fetch } = wire(
			new Response(new Uint8Array([2, 3]), {
				status: 206,
				headers: {
					ETag: etag,
					"Content-Range": "bytes 1-2/3",
					"Content-Length": "2",
				},
			}),
		);
		const result = await readNativeMail(
			session,
			origin,
			{ path: raw, method: "GET", headers: { Range: "bytes=1-2", "If-Match": etag } },
			signal,
		);
		const [url, init] = fetch.mock.calls[0];
		expect(url).toBe(origin + raw);
		expect(init.headers.get("if-match")).toBe(etag);
		expect(init.headers.get("range")).toBe("bytes=1-2");
		expect(result).toEqual({
			status: 206,
			headers: { etag, "content-range": "bytes 1-2/3", "content-length": "2" },
			bytes: new Uint8Array([2, 3]),
		});
	});

	it.each([412, 416])(
		"preserves a stale continuation (%i) for the capture state machine",
		async (status) => {
			const { session } = wire(new Response(null, { status }));
			const reply = await readNativeMail(
				session,
				origin,
				{ path: raw, method: "GET", headers: { Range: "bytes=1-2" } },
				signal,
			);
			expect(reply.status).toBe(status);
			expect(reply.bytes.byteLength).toBe(0);
		},
	);

	it("enforces the byte budget on the received stream even without Content-Length", async () => {
		const cancel = vi.fn();
		const oversized = new ReadableStream({
			start(controller) {
				controller.enqueue(new Uint8Array(2 * 1024 * 1024));
				controller.enqueue(new Uint8Array(1));
			},
			cancel,
		});
		const { session } = wire(new Response(oversized, { status: 206 }));
		await expect(
			readNativeMail(
				session,
				origin,
				{ path: raw, method: "GET", headers: { Range: "bytes=0-2097151" } },
				signal,
			),
		).rejects.toThrow(/budget/);
		expect(cancel).toHaveBeenCalledOnce();
	});

	it("discards a complete representation when the server does not serve the requested range", async () => {
		const { session } = wire(new Response("complete"));
		await expect(
			readNativeMail(
				session,
				origin,
				{ path: raw, method: "GET", headers: { Range: "bytes=0-1" } },
				signal,
			),
		).rejects.toThrow(/not honored/);
	});
});
