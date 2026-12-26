import { SyncCoordinator } from "../../../../../webmail/src/lib/sync/core/coordinator.js";
import type { SyncStepContext } from "../../../../../webmail/src/lib/sync/core/types.js";
import { readNetworkCost } from "./networkCost";

type Network = "offline" | Awaited<ReturnType<typeof readNetworkCost>>;
type Work = "flushOutbox" | "readMail";
type Result = "complete" | "retry" | "revoked";
const MAX_RETRIES = 3;

function checkAccountId(accountId: string): void {
	if (
		typeof accountId !== "string" ||
		!accountId ||
		accountId.trim() !== accountId ||
		accountId.includes("\0")
	) {
		throw new TypeError("Invalid account");
	}
}

/** Main-process adapters must check ctx.fence immediately before each durable write. */
export interface OfflineSyncDependencies {
	/** Use the enrolled readNativeMail transport with ctx.signal and ctx.budget. */
	readMail(accountId: string, ctx: SyncStepContext): Promise<Result>;
	/**
	 * Claim only authorized queued items. Persist uncertain submissions as unconfirmed
	 * before settling, and request a retry only when resubmission is known to be safe.
	 */
	flushOutbox(accountId: string, ctx: SyncStepContext): Promise<Result | "unconfirmed">;
	/** One native transaction for this account's cache, checkpoints and outbox. */
	purgeAccount(accountId: string): Promise<void>;
	/** Background revocation failed. Admission stays closed until purge succeeds. */
	onPurgeError?(accountId: string): void;
	networkCost?(): Promise<Exclude<Network, "offline">>;
	allowMeteredOutbox?: boolean;
}

/** One instance per enrolled session. Starts offline with no account admitted. */
export class OfflineSyncCoordinator {
	readonly #deps: OfflineSyncDependencies;
	#network: Network = "offline";
	#observation = 0;
	#account: string | null = null;
	#pendingPurge: string | null = null;
	#purging: Promise<void> | null = null;
	#engine: SyncCoordinator | null = null;
	#drained = Promise.resolve();
	#disposed = false;

	constructor(deps: OfflineSyncDependencies) {
		this.#deps = deps;
	}

	/** Stop this session permanently without initiating a purge. Drain any work already started. */
	async dispose(): Promise<void> {
		this.#disposed = true;
		this.#observation++;
		this.#account = null;
		this.#engine?.dispose();
		this.#engine = null;
		await Promise.allSettled([this.#drained, this.#purging]);
	}

	/** An older OS query must never reopen a link after a newer offline event. */
	async updateNetwork(online: boolean): Promise<void> {
		if (this.#disposed) return;
		const observation = ++this.#observation;
		let network: Network = "offline";
		if (online) {
			try {
				network = await (this.#deps.networkCost?.() ?? readNetworkCost());
			} catch {
				network = "unknown";
			}
		}
		if (observation !== this.#observation || network === this.#network) return;
		this.#network = network;
		this.#restart();
	}

	/** A switch fences the old account synchronously. Only the latest target may start. */
	switchAccount(accountId: string | null): Promise<void> {
		if (accountId !== null) checkAccountId(accountId);
		if (this.#disposed) return Promise.resolve();
		if (accountId === this.#account && !this.#pendingPurge) return Promise.resolve();
		this.#pendingPurge ??= this.#account;
		this.#account = accountId;
		if (!this.#pendingPurge) {
			this.#restart();
			return Promise.resolve();
		}
		if (this.#purging) return this.#purging;

		const previous = this.#pendingPurge;
		this.#purging = this.#drained
			.then(() => this.#deps.purgeAccount(previous))
			.then(
				() => {
					this.#pendingPurge = null;
					this.#purging = null;
					this.#restart();
				},
				() => {
					// Keep admission closed until a subsequent switch successfully retries.
					this.#account = null;
					this.#purging = null;
					throw new Error("Offline account purge failed");
				},
			);
		this.#restart();
		return this.#purging;
	}

	/** Revoke the current or incoming account. A late revoke must not evict its successor. */
	purgeAccount(accountId: string): Promise<void> {
		checkAccountId(accountId);
		if (accountId === this.#account) return this.switchAccount(null);
		if (accountId === this.#pendingPurge) return this.#purging ?? this.switchAccount(null);
		return Promise.resolve();
	}

	/** Join running work without bypassing a scheduled retry. */
	async sync(): Promise<void> {
		const engine = this.#engine;
		if (!engine || !this.#account) return;
		const scope = { kind: "mailbox", id: this.#account } as const;
		if (
			!engine.getState("flushOutbox", scope)?.inFlight &&
			!engine.getState("readMail", scope)?.inFlight
		) {
			engine.trigger(scope);
		}
		await engine.flush();
	}

	#restart(): void {
		this.#engine?.dispose();
		this.#engine = null;
		if (!this.#account || this.#pendingPurge) return;
		const full = this.#network === "unmetered";
		if (!full && !(this.#network === "metered" && this.#deps.allowMeteredOutbox)) return;

		const engine = new SyncCoordinator({
			maxGlobalConcurrency: 1,
			// Use the full ceiling deterministically, with independent retries per consumer.
			backoff: { baseDelayMs: 1000, maxDelayMs: 4000, random: () => 1 },
			onWarning: () => {},
		});
		this.#engine = engine;
		const scope = { kind: "mailbox", id: this.#account } as const;
		const register = (work: Work) => {
			// A core deadline can schedule recovery before an adapter has even settled.
			// Reads are safe to repeat. Outbox work must explicitly authorize each retry.
			let canRetry = false;
			engine.register({
				scope,
				consumerId: work,
				lane: "offline-native",
				runDeltaStep: async (ctx) => {
					const attempt = engine.getState(work, scope)?.backoffAttempt ?? 0;
					if (attempt > MAX_RETRIES || (attempt > 0 && !canRetry)) return { kind: "complete" };
					canRetry = work === "readMail";
					const result = await this.#run(work, ctx);
					// A confirmed revocation still applies if the link changed during the request.
					if (result === "revoked") {
						try {
							await this.purgeAccount(scope.id);
						} catch {
							// Only report the affected account, never private adapter diagnostics.
							await this.#deps.onPurgeError?.(scope.id);
						}
					} else if (result === "retry" && attempt < MAX_RETRIES && ctx.fence.isCommitAllowed()) {
						canRetry = true;
						throw new Error("Offline sync retry");
					}
					return { kind: "complete" };
				},
			});
		};
		register("flushOutbox");
		if (full) register("readMail");
		engine.trigger(scope);
	}

	#run(work: Work, ctx: SyncStepContext): Promise<Result | "unconfirmed"> {
		// Core deadlines race the adapter against abort. Keep the actual work serialized
		// through settlement, even for an adapter still unwinding after cancellation.
		const operation = this.#drained
			.then(() => {
				ctx.fence.assertCommitAllowed();
				return this.#deps[work](ctx.scope.id, ctx);
			})
			.catch(() => (work === "readMail" ? "retry" : "unconfirmed"));
		this.#drained = operation.then(() => {});
		return operation;
	}
}
