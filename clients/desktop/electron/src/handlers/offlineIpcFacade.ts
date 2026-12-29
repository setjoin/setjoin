import type { LocalOfficeAppId } from "../office/local";
import type { HandlerMap } from "./db";
import { createMailOutbox, type MailOutboxEvent } from "./mailOutbox";
import type { CachedNote, NotesOfflineCache } from "./notesOfflineCache";
import { type OfficeEditor, OfficeHandoff, type OfficeHandoffResult } from "./officeHandoff";
import type { OfficeRecovery } from "./officeRecovery";
import { createOfflineStatusEvents, type OfflineStatusSender } from "./offlineStatusEvents";
import { OfflineSyncCoordinator, type OfflineSyncDependencies } from "./offlineSyncCoordinator";

type Flush = OfflineSyncDependencies["flushOutbox"];
type CloseMode = "purge" | "dispose";
type Outbox = Pick<
	ReturnType<typeof createMailOutbox>,
	"peekDue" | "markSending" | "markSent" | "markRetry"
>;

/** Typed channel contract. The registration map also accepts untrusted IPC arguments. */
export type OfflineIpcHandlers = {
	offline_mail_enqueue(clientId: string, body: string): boolean;
	offline_mail_cancel(clientId: string): boolean;
	offline_mail_peek(): ReturnType<Outbox["peekDue"]>;
	offline_note_get(pageId: string): CachedNote | null;
	offline_office_open(
		spaceId: number,
		nodeId: number,
		appId: LocalOfficeAppId,
	): Promise<OfficeHandoffResult>;
	offline_sync(): Promise<void>;
};

export interface OfflineIpcDependencies extends Omit<OfflineSyncDependencies, "flushOutbox"> {
	notes: Pick<NotesOfflineCache, "openAccount" | "wipeAccount">;
	/** Claims, bodies and settlement stay in the main-process transport. */
	flushOutbox(...args: [...Parameters<Flush>, outbox: Outbox]): ReturnType<Flush>;
	/** Absent until enabled. Main must revalidate access and resolve the allowlisted editor. */
	office?(
		accountId: string,
		spaceId: number,
		nodeId: number,
		appId: LocalOfficeAppId,
	): OfficeEditor & { readonly serverOrigin: string };
	/** Fresh main-only store bound to the enrolled origin and authenticated owner.
	 * Supply this even with editing disabled if a previous rollout left edits to purge. */
	officeRecovery?(accountId: string): OfficeRecovery;
	now?: () => number;
}

// Never stringify, log or attach adapter exceptions (including their stacks).
function failure(message: string): Error {
	const error = new Error(message);
	error.stack = undefined;
	return error;
}

function checkAccount(id: string): void {
	// One canonical decimal spelling for both the mail scope and the numeric Notes key.
	if (
		typeof id !== "string" ||
		!/^[1-9][0-9]{0,15}$/.test(id) ||
		!Number.isSafeInteger(Number(id))
	) {
		throw failure("Invalid offline account");
	}
}

function stringArg(value: unknown): string {
	if (typeof value !== "string") throw failure("Invalid offline argument");
	return value;
}

function positiveId(value: unknown): value is number {
	return typeof value === "number" && Number.isSafeInteger(value) && value > 0;
}

function isEditor(value: unknown): value is LocalOfficeAppId {
	return (
		value === "microsoft-office" ||
		value === "wps-office" ||
		value === "libreoffice" ||
		value === "collabora-office"
	);
}

function openRecovery(id: string, deps: OfflineIpcDependencies) {
	const recovery = deps.officeRecovery?.(id);
	if (deps.officeRecovery && recovery?.owner.accountId !== id) {
		throw failure("Invalid Office owner");
	}
	return recovery;
}

function openEpoch(id: string, deps: OfflineIpcDependencies, revoke: () => void) {
	const recovery = openRecovery(id, deps);
	const notes = deps.notes.openAccount(Number(id));
	const lifetime = new AbortController();
	const events = createOfflineStatusEvents(deps.now);
	const listeners = new Set<() => void>();
	const handoffs = new Set<OfficeHandoff>();

	function checkActive() {
		if (lifetime.signal.aborted) throw failure("Offline session revoked");
	}

	function guarded<T>(call: () => T): T {
		checkActive();
		try {
			return call();
		} catch {
			throw failure("Offline operation failed");
		}
	}

	function onEvent(event: MailOutboxEvent) {
		if (lifetime.signal.aborted || event.type !== "status") return;
		const { state } = event;
		if (state === "cancelled" || state === "purged") return;
		const status = state === "sending" ? "syncing" : state === "retry" ? "retrying" : state;
		events.emit({ app: "mail", status });
	}

	const queue = createMailOutbox({
		accountId: id,
		signal: lifetime.signal,
		now: deps.now,
		onEvent,
	});
	const { peekDue, markSending, markSent, markRetry } = queue;
	const outbox = { peekDue, markSending, markSent, markRetry };

	// Start teardown before returning a confirmed revocation. Awaiting it inside the
	// adapter would deadlock the coordinator, which drains this very call before purge.
	function observe<T extends Awaited<ReturnType<Flush>>>(result: T): T {
		if (result === "revoked") {
			// After abort, upgrade only this epoch's shutdown. Its successor may reuse id.
			if (lifetime.signal.aborted) requirePurge();
			else revoke();
		} else if (result === "retry" && !lifetime.signal.aborted) {
			events.emit({ app: "mail", status: "retrying" });
		}
		return result;
	}

	const sync = new OfflineSyncCoordinator({
		allowMeteredOutbox: deps.allowMeteredOutbox,
		networkCost: deps.networkCost,
		purgeAccount: (account) => deps.purgeAccount(account),
		readMail: async (account, ctx) => observe(await deps.readMail(account, ctx)),
		flushOutbox: async (account, ctx) => observe(await deps.flushOutbox(account, ctx, outbox)),
	});
	// A fresh coordinator starts offline with no previous account to purge.
	void sync.switchAccount(id);

	async function retire(handoff: OfficeHandoff, mode: CloseMode) {
		if (mode === "purge") await handoff.revoke();
		else await handoff.dispose();
		if (!handoff.needsCleanup) handoffs.delete(handoff);
	}

	async function openOffice(
		spaceId: unknown,
		nodeId: unknown,
		appId: unknown,
	): Promise<OfficeHandoffResult> {
		checkActive();
		if (
			!deps.office ||
			!recovery ||
			!positiveId(spaceId) ||
			!positiveId(nodeId) ||
			!isEditor(appId)
		) {
			throw failure("Invalid offline Office request");
		}
		try {
			for (const other of handoffs) {
				if (
					other.state === "Revoked" &&
					other.scope.spaceId === spaceId &&
					other.scope.nodeId === nodeId
				) {
					throw failure("Office cleanup pending");
				}
			}
			const adapter = deps.office(id, spaceId, nodeId, appId);
			checkActive();
			const handoff = new OfficeHandoff({
				scope: { serverOrigin: adapter.serverOrigin, accountId: id, spaceId, nodeId },
				recovery,
				onDenied() {
					for (const other of handoffs) {
						if (
							other !== handoff &&
							other.scope.spaceId === spaceId &&
							other.scope.nodeId === nodeId
						) {
							// Fence siblings now. Failed cleanup stays in handoffs for the next sweep.
							void retire(other, "purge").catch(() => {});
						}
					}
				},
				lock: (signal) => adapter.lock(signal),
				authorized: (signal) => adapter.authorized(signal),
				download: (version, signal) => adapter.download(version, signal),
				writeTemp: (name, bytes, signal) => adapter.writeTemp(name, bytes, signal),
				edit: (signal) => adapter.edit(signal),
				readTemp: (signal) => adapter.readTemp(signal),
				upload: (version, signal) => adapter.upload(version, signal),
				wipeTemp: () => adapter.wipeTemp(),
				unlock: () => adapter.unlock(),
			});
			handoffs.add(handoff);
			try {
				const result = await handoff.run();
				if (lifetime.signal.aborted) return "Revoked";
				if (result !== "Saved") {
					events.emit({ app: "drive", status: result === "Conflict" ? "conflict" : "revoked" });
				}
				return result;
			} catch (error) {
				if (lifetime.signal.aborted && handoff.state === "Cancelled") return "Revoked";
				throw error;
			} finally {
				if (!handoff.needsCleanup) handoffs.delete(handoff);
			}
		} catch {
			throw failure("Offline Office operation failed");
		}
	}

	const session = {
		/** Only these methods belong behind the shell's origin-checked IPC wrapper. */
		handlers: {
			offline_mail_enqueue: (clientId: unknown, body: unknown) =>
				guarded(() => queue.enqueue(stringArg(clientId), stringArg(body))),
			offline_mail_cancel: (clientId: unknown) => guarded(() => queue.cancel(stringArg(clientId))),
			offline_mail_peek: () => guarded(peekDue),
			offline_note_get: (pageId: unknown) => guarded(() => notes.get(stringArg(pageId))),
			offline_office_open: openOffice,
			async offline_sync() {
				checkActive();
				try {
					await sync.sync();
				} catch {
					throw failure("Offline sync failed");
				}
				checkActive();
			},
		} satisfies HandlerMap & OfflineIpcHandlers,
		/** Capture before fetching authorized pages. The renderer cannot seed the cache. */
		putNote: (page: CachedNote) => guarded(() => notes.put(page)),
		async updateNetwork(online: boolean) {
			checkActive();
			try {
				await sync.updateNetwork(online === true);
			} catch {
				throw failure("Offline network update failed");
			}
			checkActive();
			if (online !== true) events.emit({ app: "mail", status: "offline" });
		},
		subscribe(send: OfflineStatusSender) {
			return guarded(() => {
				const unsubscribe = events.subscribe(send);
				listeners.add(unsubscribe);
				return () => {
					if (listeners.delete(unsubscribe)) unsubscribe();
				};
			});
		},
	};

	// A later quit must not turn a failed revocation into a successful cache-preserving close.
	let closeMode: CloseMode | undefined;
	let syncDisposed = false;
	function requirePurge() {
		if (closeMode !== "dispose") return;
		closeMode = "purge";
		for (const handoff of handoffs) void retire(handoff, "purge").catch(() => {});
	}

	async function close(mode: CloseMode) {
		closeMode ??= mode;
		const initial = closeMode;
		if (initial === "dispose") syncDisposed = true;
		for (const unsubscribe of listeners) unsubscribe();
		listeners.clear();
		// Invoke every cancellation synchronously, even when a sibling throws.
		const actions = [
			() => lifetime.abort(),
			...(initial === "dispose"
				? [() => sync.dispose()]
				: [
						() => (syncDisposed ? deps.purgeAccount(id) : sync.purgeAccount(id)),
						() => deps.notes.wipeAccount(Number(id)),
					]),
			...[...handoffs].map((handoff) => () => retire(handoff, initial)),
		];
		const results = await Promise.allSettled(actions.map(async (action) => action()));
		// A positive revoke can arrive while ordinary shutdown drains sync or an editor.
		if (initial === "dispose" && closeMode === "purge") {
			const purge = [
				() => deps.purgeAccount(id),
				() => deps.notes.wipeAccount(Number(id)),
				...[...handoffs].map((handoff) => () => retire(handoff, "purge")),
			];
			results.push(...(await Promise.allSettled(purge.map(async (action) => action()))));
		}
		// Drain writers first. Include completed handoffs and operations from earlier starts.
		if (closeMode === "purge" && recovery) {
			results.push(...(await Promise.allSettled([Promise.resolve().then(() => recovery.purge())])));
		}
		if (results.some((result) => result.status === "rejected")) {
			throw failure("Offline account cleanup failed");
		}
	}

	return { id, session, close, requirePurge };
}

type Epoch = ReturnType<typeof openEpoch>;
export type OfflineIpcSession = Epoch["session"];

/** Main owns identity. Capture the returned session for one authorized renderer lifetime. */
export function createOfflineIpcFacade(deps: OfflineIpcDependencies) {
	let active: Epoch | null = null;
	let retiring: Epoch | null = null;
	let target: { id: string | null; purge?: Promise<boolean> } = { id: null };
	let transition: Promise<Epoch | null> | null = null;
	let disposed = false;

	// A revoked incoming or inactive owner can still have edits from a previous start.
	// Keep its exact store on failure and publish the join handle before opening it.
	type InactivePurge = { store?: OfficeRecovery; running?: Promise<boolean> };
	const inactive = new Map<string, InactivePurge>();
	function purgeInactive(id: string): Promise<boolean> {
		const pending: InactivePurge = inactive.get(id) ?? {};
		inactive.set(id, pending);
		pending.running ??= Promise.resolve().then(async () => {
			try {
				pending.store ??= openRecovery(id, deps);
				if (pending.store?.owner.accountId !== id) throw failure("Invalid Office owner");
				await pending.store.purge();
				inactive.delete(id);
				return true;
			} catch {
				pending.running = undefined;
				return false;
			}
		});
		return pending.running;
	}

	async function drain(closing: Promise<unknown> | undefined, ids: string[]) {
		const results = await Promise.allSettled([closing, ...ids.map(purgeInactive)]);
		if (results.some((r) => r.status === "rejected" || r.value === false)) {
			throw failure("Offline account transition failed");
		}
	}

	/** Only the latest target can be admitted. Superseded requests receive no session. */
	async function switchAccount(next: string | null): Promise<OfflineIpcSession | null> {
		if (next !== null) checkAccount(next);
		if (disposed && next !== null) return null;
		if (active && active.id === next) return active.session;
		if (!transition || target.id !== next) {
			const purge = next !== null && inactive.has(next) ? purgeInactive(next) : undefined;
			target = { id: next, purge };
		}
		const request = target;
		if (!transition) {
			retiring ??= active;
			active = null;
			// Publish the shared transition before synchronous abort callbacks can reenter.
			let sweep: Promise<void> | undefined;
			transition = Promise.resolve().then(async () => {
				try {
					await sweep;
					retiring = null;
					// A switch may be superseded, including by revocation, during either sweep.
					while (target.purge) {
						const incoming = target;
						const cleared = await incoming.purge;
						if (target !== incoming) continue;
						if (!cleared) throw failure("Offline account transition failed");
						break;
					}
					const { id } = target;
					if (id === null) return null;
					const epoch = openEpoch(id, deps, () => {
						// A failed background purge leaves retiring in place for explicit retry.
						if (active !== epoch) return;
						void revokeAccount(id).catch(async () => {
							try {
								await deps.onPurgeError?.(id);
							} catch {
								// A failed observer must not reject the background task.
							}
						});
					});
					active = epoch;
					return epoch;
				} catch {
					throw failure("Offline account transition failed");
				} finally {
					transition = null;
				}
			});
			sweep = retiring?.close(disposed ? "dispose" : "purge");
		}
		const epoch = await transition;
		return target === request && epoch === active ? epoch?.session ?? null : null;
	}

	async function revokeAccount(id: string): Promise<void> {
		checkAccount(id);
		const incoming = transition !== null && target.id === id;
		if (retiring?.id === id) {
			retiring.requirePurge();
			await (transition && !incoming ? transition : switchAccount(null));
		} else if (active?.id === id) {
			await switchAccount(null);
		} else {
			await drain(incoming ? switchAccount(null) : undefined, deps.officeRecovery ? [id] : []);
		}
	}

	/** Before quit, drain work and preserve the active cache. Prior revocations still apply. */
	async function dispose(): Promise<void> {
		disposed = true;
		await drain(switchAccount(null), [...inactive.keys()]);
	}

	return { switchAccount, revokeAccount, dispose };
}
