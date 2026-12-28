// Chat online SyncScopeAdapter (Wave 2.8, #555).
//
// Coordinates per-channel replay (`sinceMessages`), reconnect catch-up,
// Wave 2.6 (#553) `resync` / `tombstoneFloorExceeded` non-additive snapshot
// replacement (server-authoritative ordering, zero TS re-sorting per ARCH-008),
// and `scope_revoked` eviction across all 7 ChatStore slices.

import type { SyncCoordinator } from '../../core/coordinator.js';
import * as chatApi from '$lib/chat/api';
import type { ChatStore } from '$lib/chat/store.svelte';
import type { ScopeRevokedEvent, StepOutcome, SyncScopeAdapter, SyncStepContext } from '../../core/types.js';

export interface ChatChannelSyncAdapterOptions {
	store: ChatStore;
	channelId: number;
	consumerId?: string;
	/** Injectable `sinceMessages` for unit tests. Defaults to `chatApi.sinceMessages`. */
	sinceMessages?: typeof chatApi.sinceMessages;
	readSnapshot?: typeof chatApi.readChatPage;
	/** Refresh conversations after replay/resync (default true). */
	refreshConversations?: boolean;
}

interface ChatChannelAdapter extends SyncScopeAdapter {
	invalidate(seq: number): void;
}

export function createChatChannelSyncAdapter(options: ChatChannelSyncAdapterOptions): ChatChannelAdapter {
	const { store, channelId } = options;
	const sinceFn = options.sinceMessages ?? chatApi.sinceMessages;
	const readSnapshot = options.readSnapshot ?? chatApi.readChatPage;
	const refreshConversations = options.refreshConversations ?? true;

	// A same-seq reaction may invalidate a much older row. Retain the earliest
	// hint across a burst, including hints received while a page is in flight.
	let continuation: number | null = null;
	let pendingFrom = Infinity;
	const cursor = () => Math.min(continuation ?? store.getReplayCursor(channelId), pendingFrom);

	function revoked(status: unknown): StepOutcome | undefined {
		if (status === 403 || status === 404) {
			return { kind: 'scopeRevoked', detail: `chat_http_${String(status)}` };
		}
		return undefined;
	}

	async function runDeltaStep(ctx: SyncStepContext): Promise<StepOutcome> {
		ctx.fence.assertCommitAllowed();
		const since = cursor();
		if (ctx.budget.maxBytes < 3) return { kind: 'partial', cursor: String(since) };
		// Keep this position on failure or deadline. An in-flight invalidation
		// gets a new position of its own and must survive this page's commit.
		continuation = since;
		pendingFrom = Infinity;
		let replay: chatApi.ChatReplay;
		try {
			replay = await sinceFn(channelId, since, ctx.signal, ctx.budget);
		} catch (err) {
			const status = (err as { status?: unknown; code?: unknown } | null)?.status;
			const code = (err as { code?: unknown } | null)?.code;
			const denial = revoked(status);
			if (denial) return denial;
			if (status === 409 && code === 'cannotCalculateChanges') return { kind: 'cannotCalculateChanges' };
			if (status === 410 || code === 'tombstoneFloorExceeded' || code === 'resync') {
				return { kind: 'tombstoneFloorExceeded', detail: String(code ?? status) };
			}
			throw err;
		}
		// Write barrier: if scope_revoked or session reset landed during fetch,
		// abort synchronously before writing any message or advancing cursor.
		ctx.fence.assertCommitAllowed();
		if (replay.resync) {
			return { kind: 'tombstoneFloorExceeded', detail: 'chat_resync_sentinel' };
		}
		if (replay.messages.length > 0 || replay.cursor > since) {
			// Apply incremental messages without touching pending/failed local
			// optimistic rows or letting synthetic MAX_SAFE_INTEGER seqs poison
			// #replayCursorByChannel (#555).
			store.applyIncrementalReplay(channelId, replay);
		}
		continuation = replay.hasMore ? replay.cursor : null;
		if (refreshConversations && !replay.hasMore) {
			await store.loadConversations({ signal: ctx.signal });
			ctx.fence.assertCommitAllowed();
		}
		return {
			kind: replay.hasMore ? 'partial' : 'complete',
			cursor: String(replay.cursor),
			bytesProcessed: replay.hasMore && replay.messages.length === 0 ? 0 : replay.bytes,
			recordsProcessed: replay.messages.length,
			appliedSeq: replay.cursor,
		};
	}

	async function reconcile(ctx: SyncStepContext): Promise<StepOutcome> {
		ctx.fence.assertCommitAllowed();
		if (ctx.budget.maxBytes < 3) return { kind: 'partial' };
		let page: chatApi.ChatReplay;
		try {
			page = await readSnapshot(channelId, null, ctx.budget, ctx.signal);
		} catch (err) {
			const denial = revoked((err as { status?: unknown } | null)?.status);
			if (denial) return denial;
			throw err;
		}
		ctx.fence.assertCommitAllowed();
		// Non-additive replacement preserving server-authoritative ordering
		// (the snapshot is newest-first DESC → reverse once to ASC, zero TS sort).
		if (page.hasMore && page.messages.length === 0) return { kind: 'partial' };
		const asc = page.messages.slice().reverse();
		if (refreshConversations) {
			await store.loadConversations({ signal: ctx.signal });
			ctx.fence.assertCommitAllowed();
		}
		// Commit the replacement and its lower wakeup watermark together.
		// A failed rail refresh must leave the rejected continuation retryable.
		store.replaceChannelSnapshot(channelId, asc, page.cursor);
		continuation = null;
		return {
			kind: 'complete',
			recordsProcessed: asc.length,
			bytesProcessed: page.bytes,
			appliedSeq: page.cursor,
		};
	}

	return {
		invalidate(seq) {
			pendingFrom = Math.min(pendingFrom, Math.max(0, seq - 1));
		},
		getCursor: () => String(cursor()),
		consumerId: options.consumerId ?? `chat:channel:${channelId}`,
		scope: { kind: 'channel', id: String(channelId) },
		lane: 'foreground',
		debounceMs: 0,

		runDeltaStep,
		runFullResyncStep: reconcile,
		reconcileScopeMembership: reconcile,

		purgeScopeCache(event: ScopeRevokedEvent): void {
			if (event.scopeKind !== 'channel' || event.scopeId !== String(channelId)) return;
			continuation = null;
			pendingFrom = Infinity;
			store.revokeChannelScope(channelId);
		},
	};
}

interface ChannelRegistration {
	coordinator: SyncCoordinator;
	adapter: ChatChannelAdapter;
	unregister: () => void;
	views: number;
	drained?: Promise<void>;
}

/** ChatApp and a Meet panel can display the same store/channel. They share
 * one coordinator consumer and release it when the last view closes. */
export class ChatReplayScopes {
	readonly #channels = new Map<number, ChannelRegistration>();

	constructor(private readonly store: ChatStore) {}

	register(
		coordinator: SyncCoordinator,
		id: number,
		options: Omit<ChatChannelSyncAdapterOptions, 'store' | 'channelId'> = {},
	): () => void {
		let entry = this.#channels.get(id);
		if (entry?.coordinator !== coordinator) {
			entry?.unregister();
			const adapter = createChatChannelSyncAdapter({ ...options, store: this.store, channelId: id });
			entry = { coordinator, adapter, unregister: coordinator.register(adapter), views: 0 };
			this.#channels.set(id, entry);
		}
		const registration = entry;
		registration.views++;
		return () => {
			if (--registration.views === 0 && this.#channels.get(id) === registration) this.remove(id);
		};
	}

	request(id: number, eventSeq?: number | null): Promise<void> | undefined {
		const entry = this.#channels.get(id);
		if (!entry) return;
		if (eventSeq != null) entry.adapter.invalidate(eventSeq);
		entry.coordinator.trigger(entry.adapter.scope, { consumerId: entry.adapter.consumerId });
		entry.drained ??= entry.coordinator.flush(entry.adapter.scope).finally(() => { entry.drained = undefined; });
		return entry.drained;
	}

	remove(id: number): void {
		this.#channels.get(id)?.unregister();
		this.#channels.delete(id);
	}

	clear(): void {
		for (const id of this.#channels.keys()) this.remove(id);
	}
}
