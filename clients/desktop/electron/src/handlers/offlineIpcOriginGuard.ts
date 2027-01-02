import { isProxy } from "node:util/types";
import type { OfflineIpcHandlers } from "./offlineIpcFacade";

// Keep this exhaustive against the router. Status events and lifecycle methods aren't invokes.
const channels = {
	offline_mail_enqueue: true,
	offline_mail_cancel: true,
	offline_mail_peek: true,
	offline_note_get: true,
	offline_office_open: true,
	offline_sync: true,
} satisfies Record<keyof OfflineIpcHandlers, true>;

interface MainFrame {
	readonly parent: MainFrame | null;
	readonly top: MainFrame | null;
	readonly detached: boolean;
	readonly processId: number;
	readonly routingId: number;
	readonly frameToken: string;
	readonly origin: string;
	readonly url: string;
	isDestroyed(): boolean;
}

interface AppContents {
	readonly mainFrame: MainFrame;
	isDestroyed(): boolean;
	isLoadingMainFrame(): boolean;
	getURL(): string;
}

function plain(value: unknown, fields: number): value is object {
	return (
		typeof value === "object" &&
		value !== null &&
		!isProxy(value) &&
		Object.getPrototypeOf(value) === Object.prototype &&
		Reflect.ownKeys(value).length === fields
	);
}

function own(record: object, key: string): unknown {
	const descriptor = Object.getOwnPropertyDescriptor(record, key);
	return descriptor && Object.hasOwn(descriptor, "value") ? descriptor.value : undefined;
}

// Only serialized web origins. The shell's HTTP dev server is loopback-only.
export function validOrigin(value: string): boolean {
	if (typeof value !== "string" || value.length > 2048) return false;
	try {
		const url = new URL(value);
		return (
			url.origin === value &&
			(url.protocol === "https:" ||
				(url.protocol === "http:" && ["localhost", "127.0.0.1", "[::1]"].includes(url.hostname)))
		);
	} catch {
		return false;
	}
}

// Read native properties only on the WebContents supplied independently by main.
function currentFrame(contents: AppContents, origin: string) {
	try {
		if (
			isProxy(contents) ||
			contents.isDestroyed() !== false ||
			contents.isLoadingMainFrame() !== false
		) {
			return null;
		}
		const frame = contents.mainFrame;
		if (
			!frame ||
			isProxy(frame) ||
			frame.isDestroyed() !== false ||
			frame.detached !== false ||
			frame.parent !== null ||
			frame.top !== frame ||
			frame.origin !== origin
		) {
			return null;
		}
		const { processId, routingId, frameToken, url } = frame;
		if (
			!Number.isSafeInteger(processId) ||
			processId < 0 ||
			!Number.isSafeInteger(routingId) ||
			routingId < 0 ||
			typeof frameToken !== "string" ||
			!frameToken.length ||
			frameToken.length > 256
		) {
			return null;
		}
		if (typeof url !== "string" || url.length > 8192 || url !== contents.getURL()) return null;
		// A blob URL can inherit the app origin. Check the outer scheme independently.
		const parsed = new URL(url);
		if (
			(parsed.protocol !== "https:" && parsed.protocol !== "http:") ||
			parsed.origin !== origin ||
			parsed.username ||
			parsed.password ||
			(url !== origin && parsed.href !== url)
		) {
			return null;
		}
		return { frame, processId, routingId, frameToken };
	} catch {
		// A navigation or destruction can invalidate native handles between reads.
		return null;
	}
}

/**
 * ADR-013, one guard per app window. Main binds win.webContents and its configured
 * origin, then captures a session for each authenticated login. In the registration
 * wrapper pass a plain snapshot of { type, sender, senderFrame, processId, frameId }
 * from Electron, the registered channel and main's current account. Never source
 * these from invoke arguments. Retire the session on navigation or logout.
 */
export function createOfflineIpcOriginGuard(
	contents: AppContents,
	appOrigin: string,
	options: { enabled?: boolean } = {},
) {
	const enabled = plain(options, 1) && own(options, "enabled") === true && validOrigin(appOrigin);
	let generation = Symbol();

	function switchAccount(accountId: string | null) {
		const login = Symbol();
		generation = login;
		if (
			!enabled ||
			typeof accountId !== "string" ||
			!/^[1-9][0-9]{0,15}$/.test(accountId) ||
			!Number.isSafeInteger(Number(accountId))
		) {
			return null;
		}
		const bound = currentFrame(contents, appOrigin);
		if (!bound || login !== generation) return null;

		const allows = (...args: [event: unknown, channel: unknown, activeAccountId: unknown]) => {
			const [event, channel, activeAccountId] = args;
			if (
				args.length !== 3 ||
				login !== generation ||
				activeAccountId !== accountId ||
				typeof channel !== "string" ||
				channel.length > 64 ||
				!Object.hasOwn(channels, channel) ||
				!plain(event, 5) ||
				own(event, "type") !== "frame" ||
				own(event, "sender") !== contents ||
				own(event, "senderFrame") !== bound.frame ||
				own(event, "processId") !== bound.processId ||
				own(event, "frameId") !== bound.routingId
			) {
				return false;
			}
			const live = currentFrame(contents, appOrigin);
			if (login !== generation) return false;
			if (
				live?.frame !== bound.frame ||
				live.processId !== bound.processId ||
				live.routingId !== bound.routingId ||
				live.frameToken !== bound.frameToken
			) {
				// Returning to the app after a redirect must not revive the old login.
				generation = Symbol();
				return false;
			}
			return true;
		};

		return Object.freeze({ allows });
	}

	return Object.freeze({ switchAccount, logout: () => switchAccount(null) });
}
