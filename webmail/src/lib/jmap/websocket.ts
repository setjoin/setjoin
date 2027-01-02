// JMAP WebSocket push client (RFC 8887) — always-on, self-arming multi-listener hub.
//
// One process-global socket fans each StateChange out to every registered
// listener whose declared dataTypes intersect the changed type-map. The socket
// is ALWAYS-ON: the first `subscribe()` opens it (call-order irrelevant) and it
// stays open for the session. It is NOT ref-counted — the server pushes all
// state by default (the `dataTypes` advert is advisory, a no-op on the gateway),
// so an idle socket is free and ref-counting would only add a "closed while a
// listener still wants it" bug. `disconnect()` is for explicit teardown (logout).
//
// Reconnects (#389) use exponential backoff with full random jitter (~1s base,
// ~60s cap) and only reset the attempt counter after the socket stays up past
// the stability threshold (15s), preventing thundering herds and flapping loops.
import { browser } from '$app/environment';
import { ReconnectBackoff, type ReconnectBackoffOptions } from '$lib/ws/backoff';
import { scopeKeyString, type ScopeKey } from '$lib/sync/core/types.js';
import { validateScopeAttachList } from '$lib/sync/core/validate.js';

type StateChangeHandler = (changes: Record<string, unknown>) => void;
type ControlHandler = (payload: Record<string, unknown>) => void;
type AtTypeHandler = (payload: Record<string, unknown>) => void;

interface Listener {
	types: string[];
	handler: StateChangeHandler;
	onReconnect?: () => void;
}

/** Optional per-listener hooks beyond StateChange delivery. */
export interface SubscribeOptions {
	/**
	 * Fired after the socket re-opens following a drop (never on the first
	 * connect). StateChanges pushed while the socket was down are lost, so a
	 * listener that caches server state resyncs from its last known state here.
	 */
	onReconnect?: () => void;
}

/** Configuration for a WebSocket push hub instance (used by tests to inject RNG/clock). */
export interface WebSocketHubOptions {
	backoff?: ReconnectBackoffOptions;
}

export interface WebSocketHub {
	subscribe(types: string[], handler: StateChangeHandler, options?: SubscribeOptions): () => void;
	subscribeControl(type: string, handler: ControlHandler): () => void;
	subscribeType(atType: string, handler: AtTypeHandler): () => void;
	subscribeEvent<T extends object>(atType: string, handler: (event: T) => void): () => void;
	subscribeReconnect(handler: () => void): () => void;
	subscribeConnectionState(handler: (connected: boolean) => void): () => void;
	isConnected(): boolean;
	setSessionReady(ready: boolean): void;
	setAttachedScopes(scopes: readonly ScopeKey[]): void;
	handleRawMessage(raw: string): void;
	disconnect(): void;
}

/**
 * Creates an isolated JMAP WebSocket push hub instance. Production callers use
 * the module-level singleton exports below; tests can instantiate independent
 * hubs with seeded RNGs (e.g. to simulate mass reconnects).
 */
export function createWebSocketHub(options: WebSocketHubOptions = {}): WebSocketHub {
	let ws: WebSocket | null = null;
	let reconnectTimer: ReturnType<typeof setTimeout> | null = null;
	const backoff = new ReconnectBackoff(options.backoff);
	// True once a socket of this session has opened: the next onopen is a
	// RE-connect, whose missed-StateChange gap listeners must resync (#222). Reset
	// by disconnect() so a fresh login's first open is not mistaken for one.
	let everOpened = false;

	// The listener registry IS the source of truth across reconnects: open() reads
	// the union of declared types to advertise, and onmessage fans out to whoever is
	// currently registered (so a reconnect re-delivers to live listeners).
	const listeners = new Set<Listener>();

	// Control-message registry: verbatim server pushes that are NOT RFC 8887
	// StateChanges. The gateway forwards these with a lowercase "type" field
	// (offline.wipe / capsChanged). Keyed by that type.
	// ponytail: Map<string, Set> is stdlib — no EventEmitter dep needed.
	const controlHandlers = new Map<string, Set<ControlHandler>>();

	// @type-keyed registry: verbatim, non-StateChange server pushes carrying an
	// uppercase "@type" (unlike the lowercase-"type" control messages above).
	// Drive P4's DriveWatch envelope (`{"@type":"DriveWatch","event":{...}}` —
	// internal/ws/handler.go's drive-watch:<uid> forward, plan Task 11/14) is the
	// first consumer; SessionRevoked stays a one-off handled inline elsewhere and
	// isn't rerouted through this to avoid touching working code.
	const atTypeHandlers = new Map<string, Set<AtTypeHandler>>();
	const reconnectListeners = new Set<() => void>();
	const connectionStateListeners = new Set<(connected: boolean) => void>();
	const attachedScopes = new Map<string, ScopeKey>();
	let connected = false;
	let sessionReady = true;

	function ensureOpen(): void {
		if (browser && !ws && reconnectTimer === null) {
			open();
		}
	}

	function notifyConnectionState(next: boolean): void {
		if (connected === next) return;
		connected = next;
		for (const handler of [...connectionStateListeners]) {
			if (connected !== next) break;
			try {
				handler(next);
			} catch (e) {
				console.error('WebSocket connectionState listener error', e);
			}
		}
	}

	function subscribeReconnect(handler: () => void): () => void {
		reconnectListeners.add(handler);
		ensureOpen();
		return () => reconnectListeners.delete(handler);
	}

	function subscribeConnectionState(handler: (isOpen: boolean) => void): () => void {
		connectionStateListeners.add(handler);
		try {
			handler(connected);
		} catch (e) {
			console.error('WebSocket connectionState listener error', e);
		}
		return () => connectionStateListeners.delete(handler);
	}

	function isConnected(): boolean {
		return connected;
	}

	function sendScopeFrame(atType: 'ScopeAttach' | 'ScopeDetach', scopes: readonly ScopeKey[]): void {
		if (scopes.length === 0 || !ws || ws.readyState !== WebSocket.OPEN) return;
		ws.send(
			JSON.stringify({
				'@type': atType,
				scopes: scopes.map((s) => ({ scopeKind: s.kind, scopeId: s.id })),
			}),
		);
	}

	function setAttachedScopes(scopes: readonly ScopeKey[]): void {
		const validated = validateScopeAttachList(scopes);
		if (!validated) return;
		const nextMap = new Map<string, ScopeKey>();
		for (const scope of validated) {
			nextMap.set(scopeKeyString(scope), scope);
		}
		const added: ScopeKey[] = [];
		const removed: ScopeKey[] = [];
		for (const [k, s] of nextMap) {
			if (!attachedScopes.has(k)) added.push(s);
		}
		for (const [k, s] of attachedScopes) {
			if (!nextMap.has(k)) removed.push(s);
		}
		attachedScopes.clear();
		for (const [k, s] of nextMap) attachedScopes.set(k, s);

		if (removed.length > 0) sendScopeFrame('ScopeDetach', removed);
		if (added.length > 0) sendScopeFrame('ScopeAttach', added);
	}

	function subscribeControl(type: string, handler: ControlHandler): () => void {
		let set = controlHandlers.get(type);
		if (!set) {
			set = new Set();
			controlHandlers.set(type, set);
		}
		set.add(handler);
		ensureOpen();
		return () => set!.delete(handler);
	}

	function subscribeType(atType: string, handler: AtTypeHandler): () => void {
		let set = atTypeHandlers.get(atType);
		if (!set) {
			set = new Set();
			atTypeHandlers.set(atType, set);
		}
		set.add(handler);
		ensureOpen();
		return () => set!.delete(handler);
	}

	// subscribeEvent is the typed, unwrapped sibling of subscribeType: every
	// `{"@type":<atType>,"event":{...}}` producer (ChatEvent/MeetEvent/DriveWatch/
	// DriveAlarm) wraps its payload in an `event` field, and every consumer used
	// to redo `payload.event as <cast>` inline (6 call sites, unchecked cast, no
	// malformed-envelope guard). This unwraps ONCE at the hub: a missing or
	// non-object `event` is silently dropped here instead of reaching the
	// handler as `undefined`/garbage — this is the seam the MeetEvent bug (raw
	// envelope cast as the event, `evt.meetingId` always undefined) shipped
	// through. Handlers receive the already-unwrapped, typed event.
	function subscribeEvent<T extends object>(atType: string, handler: (event: T) => void): () => void {
		return subscribeType(atType, (payload) => {
			const event = payload.event;
			if (!event || typeof event !== 'object' || Array.isArray(event)) return;
			handler(event as T);
		});
	}

	// dispatch fans an unwrapped type-map out to every listener whose declared types
	// intersect the changed keys. Per-listener error isolation: a throwing handler
	// is caught and logged so it cannot starve co-registered listeners (steady-state
	// and on the first StateChange after a reconnect, since reconnect re-delivers
	// from the same registry).
	function dispatch(changes: Record<string, string>): void {
		for (const l of listeners) {
			if (!l.types.some((t) => Object.hasOwn(changes, t))) continue;
			try {
				l.handler(changes);
			} catch (e) {
				console.error('WebSocket listener error', e);
			}
		}
	}

	// notifyReconnect fans a reconnect to every listener with an onReconnect hook,
	// with the same per-listener error isolation as dispatch().
	function notifyReconnect(): void {
		for (const l of listeners) {
			if (!l.onReconnect) continue;
			try {
				l.onReconnect();
			} catch (e) {
				console.error('WebSocket reconnect listener error', e);
			}
		}
		for (const handler of reconnectListeners) {
			try {
				handler();
			} catch (e) {
				console.error('WebSocket reconnect listener error', e);
			}
		}
	}

	// handleRawMessage is the single message entry point (exported for tests). A
	// control payload (lowercase "type") is fanned to its control handlers; an
	// @type-keyed payload is fanned to its subscribeType handlers; an RFC 8887
	// StateChange ("@type":"StateChange") is unwrapped + fanned to state listeners.
	function handleRawMessage(raw: string): void {
		let msg: { '@type'?: string; type?: string; changed?: Record<string, Record<string, string>> };
		try {
			msg = JSON.parse(raw);
		} catch (e) {
			console.error('WebSocket parse error', e);
			return;
		}
		if (!msg || typeof msg !== 'object' || Array.isArray(msg)) return;
		if (typeof msg.type === 'string' && controlHandlers.has(msg.type)) {
			const payload = msg as unknown as Record<string, unknown>;
			for (const h of controlHandlers.get(msg.type)!) {
				try {
					h(payload);
				} catch (e) {
					console.error('WebSocket control handler error', e);
				}
			}
			return;
		}
		if (typeof msg['@type'] === 'string' && atTypeHandlers.has(msg['@type'])) {
			const payload = msg as unknown as Record<string, unknown>;
			for (const h of atTypeHandlers.get(msg['@type'])!) {
				try {
					h(payload);
				} catch (e) {
					console.error('WebSocket @type handler error', e);
				}
			}
		}
		if (msg['@type'] === 'StateChange' && msg.changed) {
			dispatch(unwrapTypeMap(msg.changed));
		}
	}

	// unionDataTypes is the deduped union of every registered listener's declared
	// types — advertised in WebSocketPushEnable on open and re-advertised on
	// reconnect. It gates nothing (the gateway pushes all state regardless); kept as
	// documentation / forward-compat for the real push contract.
	function unionDataTypes(): string[] {
		const set = new Set<string>();
		for (const l of listeners) {
			for (const t of l.types) set.add(t);
		}
		return [...set];
	}

	function sendPushEnable(): void {
		ws?.send(
			JSON.stringify({
				'@type': 'WebSocketPushEnable',
				dataTypes: unionDataTypes()
			})
		);
	}

	function open(): void {
		if (!sessionReady || !browser || typeof location === 'undefined' || typeof WebSocket === 'undefined') return;
		if (ws) return;
		if (reconnectTimer !== null) {
			clearTimeout(reconnectTimer);
			reconnectTimer = null;
		}

		// Use relative URL so wss:// is auto-negotiated when page is served over HTTPS.
		const socket = new WebSocket(`ws${location.protocol === 'https:' ? 's' : ''}://${location.host}/jmap/ws`);
		ws = socket;

		socket.onopen = () => {
			if (ws !== socket) return;
			// #389: record open time only; attempt counter resets on a later
			// disconnect solely if the socket stayed up past the stability threshold.
			backoff.markConnected();
			notifyConnectionState(true);
			if (ws !== socket) return;
			// Advertise the union of every registered listener's types (re-advertised
			// here on every (re)connect from the live registry).
			sendPushEnable();
			// Re-attach the live scope union on initial connect and every reconnect (#555).
			if (attachedScopes.size > 0) {
				sendScopeFrame('ScopeAttach', [...attachedScopes.values()]);
			}
			// #222: pushes sent while the socket was down are gone — tell every
			// listener that opted in so it can resync from its last known state.
			if (everOpened) notifyReconnect();
			if (ws !== socket) return;
			everOpened = true;
			// A8: a (re)connect transition is a drain trigger for the offline
			// action-queue (bootstrap + reconnect replay shape) — the JMAP session is
			// reachable again. Dynamic import: a static one would close the
			// auth → websocket → offline-client cycle. Fire-and-forget: the push
			// channel never depends on the drain (overlapping triggers collapse on
			// the drain's in-flight guard).
			import('$lib/jmap/offline-client')
				.then((m) => { if (ws === socket) m.drainPendingActions(); })
				.catch(() => {});
		};

		socket.onmessage = (event) => {
			if (ws !== socket) return;
			handleRawMessage(event.data as string);
		};

		socket.onclose = () => {
			if (ws !== socket) return;
			ws = null;
			const delayMs = backoff.markDisconnected();
			reconnectTimer = setTimeout(() => {
				reconnectTimer = null;
				open();
			}, delayMs);
			// A listener can synchronously log out and must be able to cancel this retry.
			notifyConnectionState(false);
		};

		socket.onerror = () => {
			if (ws !== socket) return;
			// Some network conditions fire onerror without subsequent onclose.
			// Force-close so the onclose handler triggers reconnect.
			socket.close();
		};
	}

	// subscribe registers a listener for the given dataTypes and returns an
	// unsubscribe function. It opens the always-on socket on first use (self-arming;
	// any caller may be first). A StateChange is delivered to this listener only when
	// its changed type-map intersects `types`. Each listener is dispatched inside its
	// own try/catch so one throwing listener never aborts the fan-out (error
	// isolation), in steady state AND on the first StateChange after a reconnect.
	function subscribe(
		types: string[],
		handler: StateChangeHandler,
		subscribeOptions?: SubscribeOptions
	): () => void {
		const listener: Listener = { types, handler, onReconnect: subscribeOptions?.onReconnect };
		listeners.add(listener);

		if (browser && !ws && reconnectTimer === null) {
			open();
		} else if (ws && ws.readyState === WebSocket.OPEN) {
			// Late subscriber against an already-open socket: re-advertise the union
			// so a newly-declared dataType is documented to the server.
			sendPushEnable();
		}

		return () => {
			listeners.delete(listener);
		};
	}

	function stopSocket(): void {
		if (reconnectTimer !== null) {
			clearTimeout(reconnectTimer);
			reconnectTimer = null;
		}
		if (ws) {
			// Clear the reference before a synchronous onclose can schedule a retry.
			const current = ws;
			ws = null;
			current.close();
		}
		notifyConnectionState(false);
	}

	// Subscriptions can mount while JMAP is still loading or requires
	// remediation. Preserve their scopes and resume only live subscriptions.
	function setSessionReady(ready: boolean): void {
		if (sessionReady === ready) return;
		sessionReady = ready;
		if (!ready) {
			stopSocket();
			return;
		}
		if (listeners.size || reconnectListeners.size ||
			[...controlHandlers.values(), ...atTypeHandlers.values()].some(set => set.size)) {
			ensureOpen();
		}
	}

	// Explicit logout also forgets listeners and scopes. Ordinary unsubscribe
	// keeps the session socket alive.
	function disconnect(): void {
		listeners.clear();
		controlHandlers.clear();
		atTypeHandlers.clear();
		reconnectListeners.clear();
		stopSocket();
		connectionStateListeners.clear();
		attachedScopes.clear();
		everOpened = false;
		backoff.reset();
	}

	return {
		subscribe,
		subscribeControl,
		subscribeType,
		subscribeEvent,
		subscribeReconnect,
		subscribeConnectionState,
		isConnected,
		setSessionReady,
		setAttachedScopes,
		handleRawMessage,
		disconnect,
	};
}

const defaultHub = createWebSocketHub();

export function setPushSessionReady(ready: boolean): void {
	defaultHub.setSessionReady(ready);
}

export function subscribeControl(type: string, handler: ControlHandler): () => void {
	return defaultHub.subscribeControl(type, handler);
}

export function subscribeType(atType: string, handler: AtTypeHandler): () => void {
	return defaultHub.subscribeType(atType, handler);
}

export function subscribeEvent<T extends object>(atType: string, handler: (event: T) => void): () => void {
	return defaultHub.subscribeEvent(atType, handler);
}

export function subscribeReconnect(handler: () => void): () => void {
	return defaultHub.subscribeReconnect(handler);
}

export function subscribeConnectionState(handler: (connected: boolean) => void): () => void {
	return defaultHub.subscribeConnectionState(handler);
}

export function isConnected(): boolean {
	return defaultHub.isConnected();
}

export function setAttachedScopes(scopes: readonly ScopeKey[]): void {
	defaultHub.setAttachedScopes(scopes);
}

export function __handleRawMessage(raw: string): void {
	defaultHub.handleRawMessage(raw);
}

export function subscribe(
	types: string[],
	handler: StateChangeHandler,
	options?: SubscribeOptions
): () => void {
	return defaultHub.subscribe(types, handler, options);
}

// unwrapTypeMap resolves the per-account TYPE map from a RFC 8887 StateChange
// `changed` object (`{ <accountId>: { Email, Mailbox, Thread, Calendar, … } }`).
// A WS connection is scoped to a single account. Exported for unit testing.
export function unwrapTypeMap(
	changed: Record<string, Record<string, string>> | null | undefined
): Record<string, string> {
	if (!changed || typeof changed !== 'object' || Array.isArray(changed)) return {};
	// Account attribution: the socket is server-scoped to ONE authenticated
	// account, so a well-formed frame carries exactly one accountId key. A
	// multi-key map is not attributable on this connection — drop it (empty
	// map dispatches to nothing) instead of blindly applying an arbitrary
	// entry's state for an account this connection may not represent.
	const ids = Object.keys(changed);
	if (ids.length !== 1 || !ids[0].trim()) return {};
	const changes = changed[ids[0]];
	if (!changes || typeof changes !== 'object' || Array.isArray(changes) ||
		Object.values(changes).some(state => typeof state !== 'string')) return {};
	return changes;
}

export function disconnect(): void {
	defaultHub.disconnect();
}
