// One encrypted native chunk per coordinator step. The vault owns the durable
// byte offset and verifies the full SHA-256 before publishing the cached blob.
import { cacheAttachmentRange } from '$lib/http';
import type { Attachment } from '$lib/types/jmap';
import type { AttachmentCacheBridge } from '$lib/native/types';
import type { SyncScopeAdapter, SyncStepContext } from '../../core/types.js';

interface PrefetchOptions {
	accountId: string;
	cache: AttachmentCacheBridge;
	mayPrefetch(): Promise<boolean>;
	nextMessage(offset: number, assertActive: () => void): Promise<string | null>;
	attachments(id: string, signal: AbortSignal): Promise<Attachment[]>;
}

export function createAttachmentPrefetchAdapter(options: PrefetchOptions): SyncScopeAdapter {
	let position = 0;
	let pending: Attachment[] = [];

	async function admitted(ctx: SyncStepContext) {
		ctx.fence.assertCommitAllowed();
		const allowed = await options.mayPrefetch();
		ctx.fence.assertCommitAllowed();
		return allowed;
	}

	return {
		scope: { kind: 'mailbox', id: options.accountId }, consumerId: 'attachment-prefetch:' + options.accountId,
		lane: 'offline-native',
		async runDeltaStep(ctx) {
			if (!await admitted(ctx)) return { kind: 'deferred' };
			if (!pending.length) {
				const id = await options.nextMessage(position, ctx.fence.assertCommitAllowed);
				ctx.fence.assertCommitAllowed();
				if (!id) { position = 0; return { kind: 'complete' }; }
				const parts = await options.attachments(id, ctx.signal);
				ctx.fence.assertCommitAllowed();
				pending = parts.filter(part => /^[a-f0-9]{64}$/.test(part.blobId) &&
					Number.isSafeInteger(part.size) && part.size! > 0);
				position++;
				if (!pending.length) return { kind: 'partial', recordsProcessed: 1 };
			}
			const { blobId, size } = pending[0];
			const nextOffset = await options.cache.offset(blobId, size!);
			ctx.fence.assertCommitAllowed();
			if (nextOffset === null) {
				pending.shift();
				return { kind: 'partial', recordsProcessed: 1 };
			}
			if (!Number.isSafeInteger(nextOffset) || nextOffset < 0 || nextOffset >= size!) {
				throw new Error('invalid native attachment offset');
			}
			if (!await admitted(ctx)) return { kind: 'deferred' };
			const length = Math.min(256 * 1024, ctx.budget.maxBytes, size! - nextOffset);
			const next = await cacheAttachmentRange(options.cache, {
				accountId: options.accountId, sha: blobId, size: size!, start: nextOffset, length,
			}, ctx.signal, () => admitted(ctx));
			ctx.fence.assertCommitAllowed();
			if (next === null) return { kind: 'deferred' };
			if (next !== nextOffset + length) throw new Error('native attachment offset mismatch');
			if (next === size) pending.shift();
			return { kind: 'partial', recordsProcessed: 1, bytesProcessed: length };
		},
	};
}
