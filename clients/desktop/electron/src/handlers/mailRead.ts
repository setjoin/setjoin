import type { Session } from "electron";
import {
	isNativeMailReadPath,
	isRecoverySourcePath,
	type NativeMailRead,
	type NativeMailReply,
} from "../../../../../webmail/src/lib/native/mailRead.js";
import { DEFAULT_SYNC_BUDGET_BYTES } from "../../../../../webmail/src/lib/sync/core/types.js";

const MAIL_METHODS = new Set([
	"Email/query",
	"Email/get",
	"Email/changes",
	"Email/recoveryReceipt",
	"Continuity/get",
	"Continuity/present",
]);
const RESPONSE_HEADERS = [
	"content-type",
	"content-range",
	"content-encoding",
	"content-length",
	"etag",
	"x-request-id",
	"x-ca-correlation-id",
];

function checkedJmapBody(raw: string | undefined): string {
	if (typeof raw !== "string" || Buffer.byteLength(raw) > DEFAULT_SYNC_BUDGET_BYTES)
		throw new Error("invalid mail read request");
	const { using, methodCalls } = JSON.parse(raw);
	if (
		!Array.isArray(using) ||
		!using.every((cap) => typeof cap === "string") ||
		!Array.isArray(methodCalls) ||
		!methodCalls.length ||
		!methodCalls.every(
			(call) => Array.isArray(call) && call.length === 3 && MAIL_METHODS.has(call[0]),
		)
	) {
		throw new Error("unsupported native mail method");
	}
	return JSON.stringify({ using, methodCalls });
}

function rangeLength(range: string | null): number {
	const match = /^bytes=(\d+)-(\d+)$/.exec(range ?? "");
	if (!match) throw new Error("recovery request needs one bounded byte range");
	const start = Number(match[1]),
		end = Number(match[2]);
	const length = end - start + 1;
	if (
		!Number.isSafeInteger(start) ||
		!Number.isSafeInteger(end) ||
		length < 1 ||
		length > DEFAULT_SYNC_BUDGET_BYTES
	) {
		throw new Error("invalid recovery byte range");
	}
	return length;
}

async function readBounded(response: Response, limit: number): Promise<Uint8Array<ArrayBuffer>> {
	const reader = response.body?.getReader();
	if (!reader) return new Uint8Array(0);
	const chunks: Uint8Array[] = [];
	let size = 0;
	try {
		for (;;) {
			const { done, value } = await reader.read();
			if (done) break;
			size += value.byteLength;
			if (size > limit) {
				await reader.cancel();
				throw new Error("native mail response exceeded its byte budget");
			}
			chunks.push(value);
		}
	} finally {
		reader.releaseLock();
	}
	const bytes = new Uint8Array(size);
	let offset = 0;
	for (const chunk of chunks) {
		bytes.set(chunk, offset);
		offset += chunk.byteLength;
	}
	return bytes;
}

export async function readNativeMail(
	session: Session,
	origin: string,
	request: NativeMailRead,
	signal: AbortSignal,
): Promise<NativeMailReply> {
	const { path, method } = request;
	const post = path === "/jmap";
	if (!isNativeMailReadPath(path) || method !== (post ? "POST" : "GET"))
		throw new Error("unsupported native mail endpoint");
	const publicProfile = path === "/.well-known/setjoin";
	const incoming = new Headers(request.headers);
	const headers = new Headers();
	for (const name of ["dpop", "x-device-id", "x-device-timestamp", "x-device-hmac"]) {
		const value = incoming.get(name);
		if (!publicProfile && value) headers.set(name, value);
	}
	if (post) headers.set("Content-Type", "application/json");
	const binary = isRecoverySourcePath(path);
	const range = incoming.get("Range") ?? "";
	const length = binary ? rangeLength(range) : DEFAULT_SYNC_BUDGET_BYTES;
	if (binary) {
		headers.set("Range", range);
		const etag = incoming.get("If-Match");
		if (etag) {
			if (!/^"[!#-~]{1,250}"$/.test(etag)) throw new Error("invalid recovery validator");
			headers.set("If-Match", etag);
		}
	}
	const response = await session.fetch(origin + path, {
		method,
		headers,
		body: post ? checkedJmapBody(request.body) : undefined,
		signal,
		redirect: "error",
		cache: "no-store",
		credentials: publicProfile ? "omit" : "include",
	});
	if (binary && response.ok && response.status !== 206) {
		await response.body?.cancel();
		throw new Error("recovery range not honored");
	}
	const selected: Record<string, string> = {};
	for (const name of RESPONSE_HEADERS) {
		const value = response.headers.get(name);
		if (value !== null) selected[name] = value;
	}
	const bytes = await readBounded(response, response.ok ? length : DEFAULT_SYNC_BUDGET_BYTES);
	return { status: response.status, headers: selected, bytes };
}
