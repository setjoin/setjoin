import type { HandlerMap } from "./db";
import { MAX_MAIL_BODY_BYTES } from "./mailOutbox";
import type { OfflineIpcHandlers, OfflineIpcSession } from "./offlineIpcFacade";

type Session = Pick<OfflineIpcSession, "handlers" | "updateNetwork"> & {
	dispose?(): void | Promise<void>;
};

type Checks<Args extends unknown[]> = { [I in keyof Args]: (value: unknown) => boolean };
type ChannelChecks = { [K in keyof OfflineIpcHandlers]: Checks<Parameters<OfflineIpcHandlers[K]>> };

const MAX_PAGE_ID_BYTES = 256;
const MAX_IN_FLIGHT = 16;
const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i;

function clientId(value: unknown): boolean {
	return typeof value === "string" && value.length === 36 && UUID.test(value);
}

function boundedText(value: unknown, limit: number): value is string {
	return (
		typeof value === "string" &&
		value.length > 0 &&
		value.length <= limit &&
		Buffer.byteLength(value) <= limit
	);
}

function pageId(value: unknown): boolean {
	return (
		boundedText(value, MAX_PAGE_ID_BYTES) &&
		value.trim() === value &&
		!/[\p{Cc}/\\]/u.test(value) &&
		value !== "prototype" &&
		!Object.hasOwn(Object.prototype, value)
	);
}

function positiveId(value: unknown): boolean {
	return typeof value === "number" && Number.isSafeInteger(value) && value > 0;
}

// Positional primitives only. Never accept an event, account, options bag or channel from IPC.
export const offlineIpcChecks: ChannelChecks = {
	offline_mail_enqueue: [clientId, (body) => boundedText(body, MAX_MAIL_BODY_BYTES)],
	offline_mail_cancel: [clientId],
	offline_mail_peek: [],
	offline_note_get: [pageId],
	offline_office_open: [
		positiveId,
		positiveId,
		(app) =>
			app === "microsoft-office" ||
			app === "wps-office" ||
			app === "libreoffice" ||
			app === "collabora-office",
	],
	offline_sync: [],
};

function failure(message: string): Error {
	const error = new Error(message);
	error.stack = undefined;
	return error;
}

/**
 * Bind one main-authorized session. Pass the map directly to registerHandlers,
 * which checks senderFrame.url and consumes the event before dispatch (ADR-013).
 * Keep the map in main and await its non-enumerable dispose() on before-quit.
 */
export function makeOfflineIpcHandlers(
	session: Session | null,
	options: { enabled?: boolean } = {},
): HandlerMap & { dispose(): Promise<void> } {
	const enabled =
		typeof options === "object" &&
		options !== null &&
		Object.getPrototypeOf(options) === Object.prototype &&
		Reflect.ownKeys(options).length === 1 &&
		Object.getOwnPropertyDescriptor(options, "enabled")?.value === true;
	let shutdown: Promise<void> | undefined;
	let inFlight = 0;

	function dispose(): Promise<void> {
		// Publish the fence before calling main, including on reentrant quit.
		shutdown ??= Promise.resolve().then(async () => {
			if (!enabled || !session) return;
			try {
				// The current facade only exposes link shutdown. Logout would wipe the account.
				if (session.dispose) await session.dispose();
				else await session.updateNetwork(false);
			} catch {
				throw failure("Offline shutdown failed");
			}
		});
		return shutdown;
	}

	const map: HandlerMap & { dispose(): Promise<void> } = { dispose };
	Object.defineProperty(map, "dispose", { enumerable: false });
	for (const [channel, checks] of Object.entries(offlineIpcChecks)) {
		map[channel] = async (...args: unknown[]) => {
			if (!enabled) throw failure("Offline IPC disabled");
			if (shutdown || !session) throw failure("Offline session unavailable");
			if (args.length !== checks.length || !checks.every((check, i) => check(args[i]))) {
				throw failure("Invalid offline argument");
			}
			if (inFlight >= MAX_IN_FLIGHT) throw failure("Offline IPC busy");
			let result: unknown;
			inFlight++;
			try {
				const handlers: HandlerMap = session.handlers;
				result = await handlers[channel](...args);
			} catch {
				throw failure("Offline operation failed");
			} finally {
				inFlight--;
			}
			if (shutdown) throw failure("Offline session unavailable");
			return result;
		};
	}
	return Object.freeze(map);
}
