// Webmail WakeupTransport binding (Wave 2.8, #555).
//
// Bridges:
// - Members: JMAP WebSocket hub (`$lib/jmap/websocket`) — Wave 2.5
//   `SyncWakeup` / `ScopeRevoked` frames, `scope_revoked` control frames,
//   and dynamic `ScopeAttach`/`ScopeDetach`.
//   Note: `offline.wipe` is owned exclusively by `$lib/offline/wipe.ts`
//   (`installWipeHandler`) which enforces fail-closed `deviceId === ownDeviceId()`
//   targeting BEFORE invoking registered pre-wipe abort hooks (#555 4e), so a
//   sibling-device wipe never aborts this device's in-flight sync.
// - Mailbox-less Guests: single shared ref-counted EventSource
//   (`$lib/chat/guestEventSource`) subscribing to 'sync_wakeup' and 'scope_revoked'.
//
// Uses namespace imports with runtime guards so the 19+ existing Vitest suites
// with partial `vi.mock('$lib/jmap/websocket', ...)` / `guestEventSource` mocks
// remain 100% compatible when live components import the runtime.

import * as wsModule from '$lib/jmap/websocket';
import type { WebSocketHub } from '$lib/jmap/websocket';
import * as guestSseModule from '$lib/chat/guestEventSource';
import type { GuestEventSourceHub } from '$lib/chat/guestEventSource';
import type {
	ScopeKey,
	ScopeRevokedEvent,
	SyncWakeup,
	WakeupTransport,
} from '../core/types.js';
import {
	validateScopeRevoked,
	validateSyncWakeup,
	type ValidationWarnFn,
} from '../core/validate.js';

export type WebmailTransportMode = 'member' | 'guest';

export interface WebmailWakeupTransportOptions {
	mode: WebmailTransportMode;
	/** Optional injected WebSocketHub (tests). Defaults to module singleton. */
	wsHub?: WebSocketHub;
	/** Optional injected GuestEventSourceHub (tests). Defaults to shared singleton. */
	guestHub?: GuestEventSourceHub;
	onWarning?: ValidationWarnFn;
}

/**
 * Safely reads an optional function export from a namespace import.
 * Vitest partial `vi.mock(...)` proxies throw in their `get` trap when an
 * unmocked export name is read; catching here lets live components share
 * `WebmailWakeupTransport` without breaking the 19+ partial-mock test suites.
 */
function readOptionalExport<T>(mod: object, key: string): T | null {
	try {
		const value = (mod as Record<string, unknown>)[key];
		return typeof value === 'function' ? (value as T) : null;
	} catch {
		return null;
	}
}

export class WebmailWakeupTransport implements WakeupTransport {
	readonly #mode: WebmailTransportMode;
	readonly #wsHub?: WebSocketHub;
	readonly #guestHub?: GuestEventSourceHub;
	readonly #onWarning: ValidationWarnFn;

	readonly #wakeupHandlers = new Set<(w: SyncWakeup) => void>();
	readonly #revokeHandlers = new Set<(e: ScopeRevokedEvent) => void>();
	readonly #reconnectHandlers = new Set<() => void>();
	readonly #unsubscribers: Array<() => void> = [];

	#started = false;
	#guestOpenedOnce = false;

	constructor(options: WebmailWakeupTransportOptions) {
		this.#mode = options.mode;
		this.#wsHub = options.wsHub;
		this.#guestHub = options.guestHub;
		this.#onWarning =
			options.onWarning ??
			((reason, detail) => {
				if (detail) console.warn('[WebmailWakeupTransport]', reason, detail);
				else console.warn('[WebmailWakeupTransport]', reason);
			});
	}

	#ensureStarted(): void {
		if (this.#started) return;
		this.#started = true;
		if (this.#mode === 'member') {
			this.#wireMemberTransport();
		} else {
			this.#wireGuestTransport();
		}
	}

	#wireMemberTransport(): void {
		const subType = this.#wsHub
			? this.#wsHub.subscribeType.bind(this.#wsHub)
			: readOptionalExport<typeof wsModule.subscribeType>(wsModule, 'subscribeType');
		const subControl = this.#wsHub
			? this.#wsHub.subscribeControl.bind(this.#wsHub)
			: readOptionalExport<typeof wsModule.subscribeControl>(wsModule, 'subscribeControl');
		const subReconnect = this.#wsHub
			? this.#wsHub.subscribeReconnect.bind(this.#wsHub)
			: readOptionalExport<typeof wsModule.subscribeReconnect>(wsModule, 'subscribeReconnect');

		if (subType) {
			// Wave 2.5 canonical frames: SyncWakeup & ScopeRevoked
			this.#unsubscribers.push(
				subType('SyncWakeup', (payload) => {
					const wakeup = validateSyncWakeup(payload.event ?? payload, this.#onWarning);
					if (wakeup) this.#emitWakeup(wakeup);
				}),
			);
			this.#unsubscribers.push(
				subType('ScopeRevoked', (payload) => {
					const evt = validateScopeRevoked(payload.event ?? payload, this.#onWarning);
					if (evt) this.#emitRevoke(evt);
				}),
			);
		}

		if (subControl) {
			this.#unsubscribers.push(
				subControl('scope_revoked', (payload) => {
					const evt = validateScopeRevoked(payload, this.#onWarning);
					if (evt) this.#emitRevoke(evt);
				}),
			);
		}

		if (subReconnect) {
			// Reconnect catch-up hook (everOpened-guarded inside WebSocketHub)
			this.#unsubscribers.push(subReconnect(() => this.#emitReconnect()));
		}
	}

	#wireGuestTransport(): void {
		const handleOpen = () => {
			if (this.#guestOpenedOnce) {
				this.#emitReconnect();
			}
			this.#guestOpenedOnce = true;
		};

		const handleSyncWakeup = (payload: Record<string, unknown>) => {
			const wakeup = validateSyncWakeup(payload, this.#onWarning);
			if (wakeup) this.#emitWakeup(wakeup);
		};

		const handleScopeRevoked = (payload: Record<string, unknown>) => {
			const evt = validateScopeRevoked(payload, this.#onWarning);
			if (evt && evt.scopeKind !== 'notes') this.#emitRevoke(evt);
		};

		if (this.#guestHub) {
			this.#unsubscribers.push(this.#guestHub.subscribe('sync_wakeup', handleSyncWakeup, handleOpen));
			this.#unsubscribers.push(this.#guestHub.subscribe('scope_revoked', handleScopeRevoked));
		} else {
			const subWakeup = readOptionalExport<typeof guestSseModule.subscribeGuestSyncWakeup>(
				guestSseModule,
				'subscribeGuestSyncWakeup',
			);
			const subRevoked = readOptionalExport<typeof guestSseModule.subscribeGuestScopeRevoked>(
				guestSseModule,
				'subscribeGuestScopeRevoked',
			);
			if (subWakeup) {
				this.#unsubscribers.push(subWakeup(handleSyncWakeup, handleOpen));
			}
			if (subRevoked) {
				this.#unsubscribers.push(subRevoked(handleScopeRevoked));
			}
		}
	}

	onWakeup(handler: (wakeup: SyncWakeup) => void): () => void {
		this.#ensureStarted();
		this.#wakeupHandlers.add(handler);
		return () => this.#wakeupHandlers.delete(handler);
	}

	onScopeRevoked(handler: (event: ScopeRevokedEvent) => void): () => void {
		this.#ensureStarted();
		this.#revokeHandlers.add(handler);
		return () => this.#revokeHandlers.delete(handler);
	}

	onReconnect(handler: () => void): () => void {
		this.#ensureStarted();
		this.#reconnectHandlers.add(handler);
		return () => this.#reconnectHandlers.delete(handler);
	}

	setAttachedScopes(scopes: readonly ScopeKey[]): void {
		if (this.#mode !== 'member') return;
		if (this.#wsHub) {
			this.#wsHub.setAttachedScopes(scopes);
			return;
		}
		const setAttached = readOptionalExport<typeof wsModule.setAttachedScopes>(wsModule, 'setAttachedScopes');
		if (setAttached) {
			setAttached(scopes);
		}
	}

	disconnect(): void {
		for (const unsub of this.#unsubscribers) {
			try {
				unsub();
			} catch {
				// isolate teardown errors
			}
		}
		this.#unsubscribers.length = 0;
		this.#started = false;
		this.#guestOpenedOnce = false;
		this.#wakeupHandlers.clear();
		this.#revokeHandlers.clear();
		this.#reconnectHandlers.clear();
		if (this.#mode === 'member') {
			if (this.#wsHub) {
				this.#wsHub.disconnect();
			} else {
				const disc = readOptionalExport<typeof wsModule.disconnect>(wsModule, 'disconnect');
				if (disc) disc();
			}
		}
	}

	#emitWakeup(w: SyncWakeup): void {
		for (const h of [...this.#wakeupHandlers]) {
			try {
				h(w);
			} catch (e) {
				console.error('[WebmailWakeupTransport] wakeup handler error', e);
			}
		}
	}

	#emitRevoke(e: ScopeRevokedEvent): void {
		for (const h of [...this.#revokeHandlers]) {
			try {
				h(e);
			} catch (err) {
				console.error('[WebmailWakeupTransport] revoke handler error', err);
			}
		}
	}

	#emitReconnect(): void {
		for (const h of [...this.#reconnectHandlers]) {
			try {
				h();
			} catch (err) {
				console.error('[WebmailWakeupTransport] reconnect handler error', err);
			}
		}
	}
}
