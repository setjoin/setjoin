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
	it("submits an authorized message read under the session and preserves its proof", async () => {
		const { session, fetch } = wire(Response.json({ methodResponses: [] }));
		const body = JSON.stringify({
			using: ["urn:ietf:params:jmap:mail"],
			methodCalls: [["Email/get", { accountId: "3", ids: ["47"] }, "1"]],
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

    it.each([raw, "/jmap/download/3/" + "a".repeat(64) + "/recovery.bin?type=application/octet-stream"])(
        "refuses retired range source %s before network access", async path => {
            const {session,fetch}=wire(new Response("unexpected"));
            await expect(readNativeMail(session,origin,{path,method:"GET",headers:{Range:"bytes=0-2"}},signal)).rejects.toThrow(/unsupported native mail endpoint/);
            expect(fetch).not.toHaveBeenCalled();
        },
    );

    it.each(["Email/recoveryReceipt","Continuity/get","Continuity/present","Email/set"])(
        "refuses mixed calls containing %s before network access", async name => {
            const {session,fetch}=wire(Response.json({}));
            const body=JSON.stringify({using:[],methodCalls:[["Email/get",{},"a"],[name,{},"b"]]});
            await expect(readNativeMail(session,origin,{path:"/jmap",method:"POST",body,headers:{}},signal)).rejects.toThrow(/unsupported native mail method/);
            expect(fetch).not.toHaveBeenCalled();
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
				{ path: "/auth/me", method: "GET", headers: {} },
				signal,
			),
		).rejects.toThrow(/budget/);
		expect(cancel).toHaveBeenCalledOnce();
	});

});
