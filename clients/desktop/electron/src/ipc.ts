//! ADR-013 invariant 2 (wiring half): the ONE place `ipcMain.handle` is called.
//!
//! `registerHandler` is the single registration wrapper — it validates the
//! sender origin and tracks the registered channel set, so no handler can bypass
//! the origin check (a new handler physically cannot skip it; there is no other
//! `ipcMain.handle` call in the codebase — grep-enforced). Unknown channels have
//! no handler and Electron rejects the invoke by construction.

import { ipcMain, type IpcMainInvokeEvent } from 'electron';
import { isSenderAllowed } from './security/ipc-origin';
import { checksFor } from './security/ipc-arguments';
import type { HandlerMap } from './handlers/db';

interface AppContents {
	readonly mainFrame: { readonly url: string };
	isDestroyed(): boolean;
	getURL(): string;
}

let active: { contents: AppContents; origin: string; lifetime: AbortController } | undefined;
const registeredChannels = new Set<string>();

/** A delayed close of the old window must never retire its replacement. */
export function bindIpcSender(contents: AppContents, origin: string): () => void {
	active?.lifetime.abort();
	const binding = { contents, origin, lifetime: new AbortController() };
	active = binding;
	return () => {
		if (active === binding) active = undefined;
		binding.lifetime.abort();
	};
}

/** Long-running renderer work must end with its initiating document. */
export function ipcSenderSignal(): AbortSignal {
	if (!active) throw new Error('ipc: sender retired');
	return active.lifetime.signal;
}

function allowed(event: IpcMainInvokeEvent): boolean {
	try {
		if (!active || event.sender !== active.contents || active.contents.isDestroyed() !== false) return false;
		const frame = event.senderFrame;
		return !!frame && frame === active.contents.mainFrame && frame.detached === false &&
			frame.url === active.contents.getURL() && isSenderAllowed(frame.url, [active.origin]);
	} catch {
		// Electron can invalidate native frame handles during navigation.
		return false;
	}
}

/** Channels registered so far (audit/test helper). */
export function registeredChannelList(): string[] {
	return [...registeredChannels];
}

/** Process-wide handlers survive window recreation, but never final shutdown. */
export function disposeIpc(): void {
	active?.lifetime.abort();
	active = undefined;
	for (const channel of registeredChannels) ipcMain.removeHandler(channel);
	registeredChannels.clear();
}

/**
 * Register one IPC handler behind the origin gate. `handler` receives the invoke
 * args only (the event is consumed here for the origin check). Throws on a
 * duplicate channel so a copy-paste collision fails loudly at startup.
 */
export function registerHandler(
	channel: string,
	handler: (...args: unknown[]) => unknown,
): void {
	if (registeredChannels.has(channel)) {
		throw new Error(`duplicate IPC channel registration: ${channel}`);
	}
	const checks = checksFor(channel);
	ipcMain.handle(channel, async (event: IpcMainInvokeEvent, ...args: unknown[]) => {
		if (!allowed(event)) {
			throw new Error(`ipc: rejected sender origin for channel ${channel}`);
		}
		if (args.length !== checks.length || !checks.every((check, i) => check(args[i]))) {
			throw new Error(`ipc: invalid arguments for channel ${channel}`);
		}
		const binding = active;
		const assertCurrent = () => {
			if (binding !== active || !allowed(event)) throw new Error('ipc: sender retired');
		};
		// Electron forwards handler errors as replies too.
		try {
			return await handler(...args);
		} finally {
			assertCurrent();
		}
	});
	registeredChannels.add(channel);
}

/** Register a whole `{channel: fn}` map through the wrapper. */
export function registerHandlers(map: HandlerMap): void {
	for (const [channel, fn] of Object.entries(map)) {
		registerHandler(channel, fn);
	}
}
