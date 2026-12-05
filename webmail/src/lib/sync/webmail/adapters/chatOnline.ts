// Chat online SyncScopeAdapter (Wave 2.8, #555).
//
// Coordinates per-channel replay (`sinceMessages`), reconnect catch-up,
// Wave 2.6 (#553) `resync` / `tombstoneFloorExceeded` non-additive snapshot
// replacement (server-authoritative ordering, zero TS re-sorting per ARCH-008),
// and `scope_revoked` eviction across all 7 ChatStore slices.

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

export function createChatChannelSyncAdapter(options: ChatChannelSyncAdapterOptions): SyncScopeAdapter {
	const { store, channelId } = options;
	const sinceFn = options.sinceMessages ?? chatApi.sinceMessages;
	const readSnapshot = options.readSnapshot ?? chatApi.readChatPage;
	const refreshConversations = options.refreshConversations ?? true;

	// Live ChatEvent handlers may confirm newer rows between pages.
	let continuation: number | null = null;
	const cursor = () => continuation ?? store.getReplayCursor(channelId);

	async function runDeltaStep(ctx: SyncStepContext): Promise<StepOutcome> {
		ctx.fence.assertCommitAllowed();
		const since = cursor();
		if (ctx.budget.maxBytes < 3) return { kind: 'partial', cursor: String(since) };
		let replay: chatApi.ChatReplay;
		try {
			replay = await sinceFn(channelId, since, ctx.signal, ctx.budget);
		} catch (err) {
			const status = (err as { status?: unknown; code?: unknown } | null)?.status;
			const code = (err as { code?: unknown } | null)?.code;
			if (status === 403 || status === 404) {
				return { kind: 'scopeRevoked', detail: `chat_http_${String(status)}` };
			}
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
		const page = await readSnapshot(channelId, null, ctx.budget, ctx.signal);
		ctx.fence.assertCommitAllowed();
		// Non-additive replacement preserving server-authoritative ordering
		// (the snapshot is newest-first DESC → reverse once to ASC, zero TS sort).
		if (page.hasMore && page.messages.length === 0) return { kind: 'partial' };
		const asc = page.messages.slice().reverse();
		store.replaceChannelSnapshot(channelId, asc);
		continuation = null;
		if (refreshConversations) {
			await store.loadConversations({ signal: ctx.signal });
			ctx.fence.assertCommitAllowed();
		}
		return {
			kind: 'complete',
			recordsProcessed: asc.length,
			bytesProcessed: page.bytes,
			appliedSeq: page.cursor,
		};
	}

	const queuedSnapshot = (ctx: SyncStepContext) => store.queueReplay(channelId, () => reconcile(ctx));

	return {
		getCursor: () => String(cursor()),
		consumerId: options.consumerId ?? `chat:channel:${channelId}`,
		scope: { kind: 'channel', id: String(channelId) },
		lane: 'foreground',
		debounceMs: 0,

		runDeltaStep: (ctx) => store.queueReplay(channelId, () => runDeltaStep(ctx)),
		runFullResyncStep: queuedSnapshot,
		reconcileScopeMembership: queuedSnapshot,

		purgeScopeCache(event: ScopeRevokedEvent): void {
			if (event.scopeKind !== 'channel' || event.scopeId !== String(channelId)) return;
			continuation = null;
			store.revokeChannelScope(channelId);
		},
	};
}
