// One encrypted native chunk per coordinator step. The vault owns the durable
// byte offset and verifies the full SHA-256 before publishing the cached blob.
import { typedFetch } from '$lib/http';
import type { Attachment } from '$lib/types/jmap';
import type { RecoveryBlobBridge } from '$lib/native/types';
import { buildAttachmentTransferUrl } from '$lib/offline/transferDestination';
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

export async function fetchAttachmentRange(
	accountId: string, sha: string, size: number, start: number, length: number, signal: AbortSignal,
): Promise<Uint8Array> {
	const destination = buildAttachmentTransferUrl({ approvedOrigin: location.origin, blobSha256: sha });
	if (destination.kind !== 'ok') throw new Error('invalid native attachment origin');
	const minted = await typedFetch<{ token: string; sha256: string; path: string; etag: string; size: string }>(
		'/api/mail/attachment-transfer-token', { method: 'POST', signal, loginRedirect: null, redirect: 'error',
			headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ accountId, sha256: sha }) },
	);
	if (!minted.token || minted.sha256 !== sha || Number(minted.size) !== size ||
		minted.etag !== '"' + sha + '"' || minted.path !== destination.pathname) throw new Error('attachment binding mismatch');
	const end = start + length - 1;
	const response = await fetch(destination.url, { signal, redirect: 'error', credentials: 'omit', cache: 'no-store',
		headers: { Authorization: 'Bearer ' + minted.token, Range: 'bytes=' + start + '-' + end, 'If-Match': minted.etag } });
	if (response.status !== 206 || response.headers.get('Content-Range') !== 'bytes ' + start + '-' + end + '/' + size ||
		response.headers.get('ETag') !== minted.etag || ![null, 'identity'].includes(response.headers.get('Content-Encoding'))) {
		await response.body?.cancel();
		throw new Error('invalid attachment range');
	}
	const reader = response.body?.getReader();
	if (!reader) throw new Error('missing attachment range');
	const bytes = new Uint8Array(length);
	let offset = 0;
	try {
		for (;;) {
			const { done, value } = await reader.read();
			if (done) break;
			if (offset + value.byteLength > length) {
				await reader.cancel();
				throw new Error('attachment exceeded its range');
			}
			bytes.set(value, offset);
			offset += value.byteLength;
		}
	} finally { reader.releaseLock(); }
	if (offset !== length) throw new Error('incomplete attachment range');
	return bytes;
}
