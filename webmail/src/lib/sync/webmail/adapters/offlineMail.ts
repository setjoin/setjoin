import { getNative, hasCapability, isNative } from '$lib/native';
import { readOwnDeviceId } from '$lib/native/deviceId';
import type { NativeDbAppKey } from '$lib/native/types';
import type { OfflineStore } from '$lib/offline/store';
import type { SyncCheckpoint } from '$lib/offline/work-contract';
import type { JobPersistence } from '$lib/offline/jobStore';
import { createMailPagePersistence, MailPageCapacityError } from '$lib/offline/mailPagePersistence';
import { createSyncDeltaStep, createSyncWindowStep, isReplayDeltaCursor, UnsettledMailRemoval, type DeltaChangesClient, type WindowQueryClient } from '$lib/offline/steps';
import type { OfflineWipeEvent, StepOutcome, SyncScopeAdapter, SyncStepContext } from '../../core/types.js';

export interface OfflineMailSyncAdapterOptions {
	mailboxScopeId: string;
	store: OfflineStore;
	jobs: JobPersistence;
	client: DeltaChangesClient & WindowQueryClient;
	maxOfflineDays: number;
	/** Already-open metadata stores must never run the ordinary open fallback. */
	initIfOpen?(assertCurrent: () => void): Promise<boolean>;
	/** Device or session authority may expire before the coordinator detaches. */
	canReleaseLease?(): boolean;
	mayMaintain?(): boolean;
	maySync(userInitiated: boolean): boolean | Promise<boolean>;
	onMessagesCommitted?(hasAttachments: boolean): void;
	onSyncing?(): void;
	onCommitted?(done: number, complete: boolean): void;
	onFailure?(error: unknown): void;
}

/** Keep the delta anchor from BEFORE a window scan, including across desktop restarts. */
interface WindowScan {
	anchor: string;
	cutoff: number;
	days: number;
	cursor: string | null;
	/** Bounded Email/changes catch-up required before restarting the window. */
	replay?: string;
}

export function createOfflineMailSyncAdapter(options: OfflineMailSyncAdapterOptions): SyncScopeAdapter {
	const { store, jobs, client, mailboxScopeId, maxOfflineDays } = options;
	const jobId = 'sync-mail:' + mailboxScopeId;
	const cutoff = () => Date.now() - maxOfflineDays * 86_400_000;
	// Only the exact replay rejected by Email/changes may be replaced on
	// full resync. A restart can safely ask for the same delta again.
	let rejectedReplay: string | null = null;
	const windowPrefix = 'days:' + maxOfflineDays + ':';

	async function releaseIfCurrent(ctx: SyncStepContext, owner: string) {
		const current = () => !ctx.signal.aborted && ctx.fence.isCommitAllowed() &&
			(options.canReleaseLease?.() ?? true);
		if (!current()) return;
		try {
			if (await store.isOpen() && current()) await jobs.releaseLease(jobId, owner);
		} catch (error) {
			// A revocation during either await can reject the guarded bridge.
			// Preserve the step outcome and let the expired lease be reclaimed.
			if (current()) throw error;
		}
	}

	async function run(ctx: SyncStepContext, resync = false): Promise<StepOutcome> {
		ctx.fence.assertCommitAllowed();
		const mayRead = await options.maySync(ctx.userInitiated === true);
		ctx.fence.assertCommitAllowed();
		if (!mayRead && !options.mayMaintain?.() && !await store.isOpen()) return { kind: 'deferred' };
		ctx.fence.assertCommitAllowed();
		if (options.initIfOpen) {
			if (!await options.initIfOpen(ctx.fence.assertCommitAllowed)) return { kind: 'deferred' };
		} else {
			await store.init(ctx.fence.assertCommitAllowed);
		}
		ctx.fence.assertCommitAllowed();
		const now = Date.now();
		await jobs.reclaimExpiredLeases(now);
		ctx.fence.assertCommitAllowed();
		if (!(await jobs.readJob(jobId))) {
			ctx.fence.assertCommitAllowed();
			await jobs.enqueueJob({
				jobId, accountId: mailboxScopeId, coalescingKey: jobId, triggerGeneration: 1,
				state: 'queued', workClass: 'background', stepKind: 'delta', checkpoint: null,
				attempts: 0, queuedAtUtcMs: now, retryAtUtcMs: null, leaseOwner: null, leaseExpiresAtMs: null,
				deadlineUtc: new Date(now + 86_400_000).toISOString(),
			});
		}
		ctx.fence.assertCommitAllowed();
		const owner = crypto.randomUUID();
		const lease = await jobs.claimLease(jobId, owner, Date.now());
		ctx.fence.assertCommitAllowed();
		if (!lease) throw new Error('mail page lease held');
		try {
			const job = await jobs.readJob(jobId);
			if (!job) throw new Error('mail page checkpoint unavailable');
			ctx.fence.assertCommitAllowed();
			const page = createMailPagePersistence(store, jobs, job, lease, Date.now);
			const stepOptions = { store: page.store, signal: ctx.signal, budget: ctx.budget, accountId: mailboxScopeId };
			let scan: WindowScan | null = null;
			if (!store.listExpiredMessageIds) throw new Error('mail retention query unavailable');
			const expireBefore = cutoff();
			const expired = await store.listExpiredMessageIds(expireBefore, ctx.budget.maxRecords);
			ctx.fence.assertCommitAllowed();
			if (expired.length) {
				let count = 0;
				let bytes = 0;
				for (const id of expired) {
					const cost = new TextEncoder().encode(id).length;
					if (cost + bytes > ctx.budget.maxBytes) break;
					try { await page.store.deleteMessage(id, expireBefore); } catch (error) {
						if (error instanceof MailPageCapacityError && error.canYield) break;
						throw error;
					}
					ctx.fence.assertCommitAllowed();
					count++;
					bytes += cost;
				}
				ctx.fence.assertCommitAllowed();
				const prior = job.checkpoint ?? { version: 1, cursor: null };
				if ((await page.commit(prior)).kind !== 'committed') throw new Error('retention lease lost');
				return { kind: 'partial', recordsProcessed: count, bytesProcessed: bytes, cursor: prior.cursor };
			}
			if (!mayRead || !await options.maySync(ctx.userInitiated === true)) return { kind: 'deferred' };
			ctx.fence.assertCommitAllowed();
			options.onSyncing?.();
			const persisted = job.checkpoint?.cursor;
			const cursor = persisted?.startsWith(windowPrefix) ? persisted.slice(windowPrefix.length) : null;
			if (cursor?.startsWith('scan:')) scan = JSON.parse(cursor.slice(5)) as WindowScan;
			const replaceReplay = resync && rejectedReplay !== null && rejectedReplay === persisted;
			if (!cursor || (resync && !scan) || replaceReplay || (scan && scan.days !== maxOfflineDays)) {
				const anchor = await client.emailGet({ ids: [], properties: [] }, { signal: ctx.signal });
				ctx.fence.assertCommitAllowed();
				if (!anchor.state) throw new Error('mail page anchor unavailable');
				scan = { anchor: anchor.state, cutoff: replaceReplay && scan ? scan.cutoff : cutoff(), days: maxOfflineDays, cursor: null };
			}
			const replaying = !!scan && Object.hasOwn(scan, 'replay');
			if (replaying && !isReplayDeltaCursor(scan?.replay)) throw new Error('Invalid mail replay cursor');
			let shifted = false;
			// The exact serialized checkpoint is part of each candidate batch.
			// A terminal page stores only the delta state, not a nested scan.
			const durableCheckpoint = (checkpoint: SyncCheckpoint, complete: boolean): SyncCheckpoint => {
				let next = checkpoint.cursor;
				if (scan) {
					if (replaying && complete) {
						if (!next?.startsWith('delta:state:') || !isReplayDeltaCursor(next)) {
							throw new Error('Invalid mail replay state');
						}
						next = 'scan:' + JSON.stringify({
							anchor: next.slice('delta:state:'.length), cutoff: scan.cutoff, days: scan.days, cursor: null,
						});
					} else if (replaying) {
						next = 'scan:' + JSON.stringify({ ...scan, replay: next });
					} else if (complete) {
						next = 'delta:state:' + scan.anchor;
					} else {
						next = 'scan:' + JSON.stringify({
							...scan, cursor: next, ...(shifted && { replay: 'delta:state:' + scan.anchor }),
						});
					}
				}
				return { ...checkpoint, cursor: windowPrefix + next };
			};
			const result = scan && !replaying
				? await createSyncWindowStep(client, {
					windowCutoffMs: scan.cutoff, anchorState: scan.anchor, durableCheckpoint,
					anchorVersion: /^\d+$/.test(scan.anchor) ? Number(scan.anchor) : undefined,
					onWindowChanged: () => { shifted = true; },
				})({ ...stepOptions, checkpoint: { version: 1, cursor: scan.cursor } })
				: await createSyncDeltaStep(client, { retentionCutoff: cutoff, durableCheckpoint })({
					...stepOptions, checkpoint: { version: 1, cursor: scan?.replay ?? cursor },
				});
			ctx.fence.assertCommitAllowed();
			if (!await options.maySync(ctx.userInitiated === true)) return { kind: 'deferred' };
			ctx.fence.assertCommitAllowed();
			if (result.outcome === 'blocked') {
				if (replaying && persisted) rejectedReplay = persisted;
				return { kind: 'cannotCalculateChanges' };
			}
			const checkpoint = durableCheckpoint(result.checkpoint, result.outcome === 'complete');
			if (!page.store.stagedOperations.length) page.store.reservePageCheckpoint?.(checkpoint);
			const hasMessages = page.store.stagedOperations.some(op => op.postImage);
			const hasAttachments = page.store.stagedOperations.some(op => op.postImage?.hasAttachment);
			if ((await page.commit(checkpoint)).kind !== 'committed') throw new Error('mail page lease lost');
			ctx.fence.assertCommitAllowed();
			rejectedReplay = null;
			if (hasMessages) options.onMessagesCommitted?.(hasAttachments);
			options.onCommitted?.(result.progress.done, !scan && result.outcome === 'complete');
			return {
				kind: replaying ? 'partial' : scan && result.outcome === 'complete' ? 'deltaCatchup' : result.outcome,
				recordsProcessed: result.progress.visited ?? result.progress.done, bytesProcessed: result.progress.appliedBytes,
				cursor: checkpoint.cursor,
			};
		} catch (error) {
			if (error instanceof UnsettledMailRemoval) return { kind: 'deferred' };
			if (ctx.fence.isCommitAllowed()) options.onFailure?.(error);
			throw error;
		} finally {
			await releaseIfCurrent(ctx, owner);
		}
	}

	return {
		consumerId: 'offline-mail:' + mailboxScopeId,
		scope: { kind: 'mailbox', id: mailboxScopeId },
		lane: 'offline-native',
		runDeltaStep: (ctx) => run(ctx),
		runFullResyncStep: (ctx) => run(ctx, true),
		purgeScopeCache: () => store.wipe(),
	};
}

export interface ExecuteOfflineWipeOptions {
	event: OfflineWipeEvent;
	abortSyncCoordinator?: () => Promise<void>;
	readDeviceId?: () => Promise<string | null>;
	wipeDb?: (appKey: NativeDbAppKey) => Promise<void>;
	logout?: () => void;
}

/**
 * Security-lane `offline.wipe` execution preserving fail-closed `deviceId`
 * targeting and aborting in-flight sync before calling `db.wipe(appKey)`.
 *
 * Returns `true` if the wipe applied to this device, `false` if no-op'd by
 * fail-closed device targeting.
 */
export async function executeSecurityOfflineWipe(options: ExecuteOfflineWipeOptions): Promise<boolean> {
	const { event } = options;
	if (event.deviceId !== undefined) {
		const raw = await (options.readDeviceId ?? readOwnDeviceId)();
		if (!Number.isSafeInteger(event.deviceId) || event.deviceId <= 0 || raw !== String(event.deviceId)) {
			// Fail closed: sibling device or unreadable own device_id MUST no-op.
			return false;
		}
	}

	await options.abortSyncCoordinator?.();

	const targetAppKey: NativeDbAppKey = event.appKey ?? 'mail';
	if (options.wipeDb) {
		await options.wipeDb(targetAppKey);
	} else if (isNative() && hasCapability('mailDb')) {
		await getNative().db?.wipe(targetAppKey);
	}

	options.logout?.();
	return true;
}
