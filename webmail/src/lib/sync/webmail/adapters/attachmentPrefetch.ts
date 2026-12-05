// One encrypted native chunk per coordinator step. The vault owns the durable
// byte offset and verifies the full SHA-256 before publishing the cached blob.
export { fetchAttachmentRange } from '$lib/http';
import type { Attachment } from '$lib/types/jmap';
import type { RecoveryBlobBridge } from '$lib/native/types';
import type { SyncScopeAdapter, SyncStepContext } from '../../core/types.js';

interface PrefetchOptions {
	accountId: string;
	vault: RecoveryBlobBridge;
	mayPrefetch(): Promise<boolean>;
	nextMessage(offset: number, assertActive: () => void): Promise<string | null>;
	attachments(id: string, signal: AbortSignal): Promise<Attachment[]>;
	fetchRange(sha: string, size: number, start: number, length: number, signal: AbortSignal): Promise<Uint8Array>;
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
			const stored = await options.vault.readOpen(blobId).catch(error => {
				if (error instanceof Error && error.message.includes('blob not found')) return null;
				throw error;
			});
			if (stored) {
				await options.vault.readClose(stored.handle);
				ctx.fence.assertCommitAllowed();
				pending.shift();
				return { kind: 'partial', recordsProcessed: 1 };
			}
			if (!await admitted(ctx)) return { kind: 'deferred' };
			const { handle, nextOffset } = await options.vault.writeBegin(blobId, size!);
			ctx.fence.assertCommitAllowed();
			const length = Math.min(256 * 1024, ctx.budget.maxBytes, size! - nextOffset);
			if (length < 0) throw new Error('invalid native attachment offset');
			if (length > 0) {
				const bytes = await options.fetchRange(blobId, size!, nextOffset, length, ctx.signal);
				if (bytes.byteLength !== length) throw new Error('attachment range length mismatch');
				if (!await admitted(ctx)) return { kind: 'deferred' };
				const next = await options.vault.writeChunk(handle, nextOffset, bytes);
				if (next !== nextOffset + length) throw new Error('native attachment offset mismatch');
			}
			ctx.fence.assertCommitAllowed();
			if (nextOffset + length === size) {
				if (await options.vault.writeCommit(handle) !== blobId) throw new Error('attachment digest mismatch');
				ctx.fence.assertCommitAllowed();
				pending.shift();
			}
			return { kind: 'partial', recordsProcessed: 1, bytesProcessed: length };
		},
	};
}
