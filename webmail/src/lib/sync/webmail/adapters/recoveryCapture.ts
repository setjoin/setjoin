// Recovery receipts cover the whole immutable message. Only encrypted, verified
// blobs count toward coverage. The vault owns the resumable offset of each blob.
import { observeContinuity } from '$lib/offline/continuity';
import type { OfflineDbBridge, RecoveryBlobBridge } from '$lib/native/types';
import { fetchRecoveryBytes, recoveryReceiptGet } from '$lib/jmap/client';
import { publishRecoveryArtifact, recoveryArtifactFromReceipt, recoveryOptedIn, validateRecoveryManifest,
	RECOVERY_CHUNK_BYTES, type RecoveryManifest } from '$lib/offline/recovery';
import type { SyncScopeAdapter, SyncStepContext } from '../../core/types.js';

type CaptureOptions = {
	accountId: string;
	db: OfflineDbBridge;
	vault: RecoveryBlobBridge;
	init(assertActive: () => void): Promise<void>;
	mayRun(hasAttachments: boolean): Promise<boolean>;
	cutoff(): number;
};

async function readRange(response: Response, length: number): Promise<Uint8Array> {
	const reader = response.body?.getReader();
	if (!reader) throw new Error('missing recovery bytes');
	const chunk = new Uint8Array(length);
	let offset = 0;
	try {
		for (;;) {
			const { done, value } = await reader.read();
			if (done) break;
			if (offset + value.length > length) {
				await reader.cancel();
				throw new Error('recovery byte range exceeded');
			}
			chunk.set(value, offset);
			offset += value.length;
		}
	} finally { reader.releaseLock(); }
	if (offset !== length) throw new Error('incomplete recovery byte range');
	return chunk;
}

export function createRecoveryCaptureAdapter(options: CaptureOptions): SyncScopeAdapter {
	const { db, vault, accountId } = options;
	let after = '';
	let continuityObserved = false;
	let artifact: RecoveryManifest | undefined;
	let index = 0;

	async function admitted(ctx: SyncStepContext, attachments: boolean) {
		ctx.fence.assertCommitAllowed();
		const allowed = await options.mayRun(attachments) && await recoveryOptedIn(db);
		ctx.fence.assertCommitAllowed();
		return allowed;
	}

	return {
		consumerId: 'recovery-capture:' + accountId, scope: { kind: 'mailbox', id: accountId }, lane: 'offline-native',
		async runDeltaStep(ctx) {
			const check = ctx.fence.assertCommitAllowed;
			check();
			if (!await options.mayRun(false)) return { kind: 'deferred' };
			check();
			await options.init(check);
			check();
			if (!continuityObserved) {
				try {
					await observeContinuity(accountId, {signal: ctx.signal, assertActive: check});
					continuityObserved = true;
				} catch {
					check();
					// Continuity is independently provisioned. Sync and opted-in capture
					// remain available when the server has no continuity witness.
					continuityObserved = true;
				}
			}
			if (!await admitted(ctx, false)) return { kind: 'deferred' };
			if (!artifact) {
				const rows = await db.query<{ id: string; has_attachment: number }>('mail',
					`SELECT m.id, m.has_attachment FROM messages m WHERE m.id > ? AND m.received_at >= ?
					 AND NOT EXISTS (SELECT 1 FROM recovery_artifacts a WHERE a.message_id=m.id
					 AND a.account_id=? AND a.status='covered') ORDER BY m.id LIMIT 1`, [after, options.cutoff(), accountId]);
				check();
				const row = rows[0];
				if (!row) { after = ''; return { kind: 'complete' }; }
				if (row.has_attachment && !await admitted(ctx, true)) {
					after = row.id;
					return { kind: 'partial', recordsProcessed: 1 };
				}
				const receipt = await recoveryReceiptGet([row.id], accountId, ctx.signal);
				check();
				const item = receipt.list.find(item => item.id === row.id);
				if (!item) { after = row.id; return { kind: 'partial', recordsProcessed: 1 }; }
				if (item.receipt.claims.accountId !== accountId || item.receipt.claims.originalMessageId !== row.id)
					throw new Error('recovery receipt scope mismatch');
				const candidate = recoveryArtifactFromReceipt(item, [
					{ itemId: 'raw', role: 'raw', sha256: item.raw.sha256, size: Number(item.raw.size) },
					...item.blobs.map(blob => ({ itemId: blob.blobId, role: blob.role, sha256: blob.sha256, size: Number(blob.size) })),
				]);
				validateRecoveryManifest(candidate);
				artifact = candidate;
				index = 0;
			}
			const pending = artifact;
			if (!Number.isFinite(pending.receivedAt) || pending.receivedAt < options.cutoff()) {
				after = pending.messageId;
				artifact = undefined;
				return { kind: 'partial', recordsProcessed: 1 };
			}
			const hasAttachments = pending.sources.length > 1;
			if (!await admitted(ctx, hasAttachments)) return { kind: 'deferred' };
			const source = pending.sources[index];
			if (!source) {
				await publishRecoveryArtifact(db, pending, check);
				check();
				after = pending.messageId;
				artifact = undefined;
				return { kind: 'partial', recordsProcessed: 1 };
			}
			const cached = await vault.readOpen(source.sha256).catch(error => {
				if (error instanceof Error && error.message.includes('blob not found')) return null;
				throw error;
			});
			if (cached) {
				await vault.readClose(cached.handle);
				check();
				index++;
				return { kind: 'partial', recordsProcessed: 1 };
			}
			check();
			const { handle, nextOffset } = await vault.writeBegin(source.sha256, source.size);
			check();
			const length = Math.min(source.size - nextOffset, ctx.budget.maxBytes, RECOVERY_CHUNK_BYTES);
			if (!Number.isSafeInteger(nextOffset) || nextOffset < 0 || length < 0) throw new Error('invalid recovery offset');
			if (length > 0) {
				const path = source.role === 'raw' ? '/jmap/recovery-raw/' + encodeURIComponent(accountId) + '/' + encodeURIComponent(pending.messageId)
					: '/jmap/download/' + encodeURIComponent(accountId) + '/' + encodeURIComponent(source.itemId) + '/recovery.bin?type=application/octet-stream';
				const end = nextOffset + length - 1;
				const key = 'recovery.raw.etag:' + pending.receipt.artifactIdentity;
				const prior = source.role === 'raw' ? (await db.query<{value: string}>('mail',
					'SELECT value FROM meta_mail WHERE key=?', [key]))[0]?.value : '"' + source.sha256 + '"';
				check();
				if (nextOffset > 0 && !prior) {
					await vault.writeAbort(handle);
					throw new Error('recovery resume validator unavailable');
				}
				const headers: Record<string, string> = { Range: 'bytes=' + nextOffset + '-' + end };
				if (prior) headers['If-Match'] = prior;
				const response = await fetchRecoveryBytes(path, ctx.signal, headers);
				check();
				if (response.status === 412 || response.status === 416) {
					await response.body?.cancel();
					check();
					await vault.writeAbort(handle);
					check();
					await db.exec('mail', 'DELETE FROM meta_mail WHERE key=?', [key]);
					artifact = undefined;
					throw new Error('recovery range needs a fresh receipt');
				}
				const etag = response.headers.get('ETag');
				if (response.status !== 206 || !etag || !/^"[!#-~]{1,250}"$/.test(etag) || (prior && prior !== etag) ||
					response.headers.get('Content-Range') !== 'bytes ' + nextOffset + '-' + end + '/' + source.size ||
					response.headers.get('Content-Length') !== String(length) ||
					![null, 'identity'].includes(response.headers.get('Content-Encoding'))) {
					await response.body?.cancel();
					throw new Error('invalid recovery byte range');
				}
				const bytes = await readRange(response, length);
				if (!await admitted(ctx, hasAttachments)) return { kind: 'deferred' };
				if (source.role === 'raw' && !prior) {
					await db.exec('mail', 'INSERT INTO meta_mail(key,value) VALUES (?,?) ON CONFLICT(key) DO UPDATE SET value=excluded.value', [key, etag]);
					check();
				}
				if (await vault.writeChunk(handle, nextOffset, bytes) !== nextOffset + length) throw new Error('recovery offset mismatch');
			}
			check();
			if (nextOffset + length === source.size) {
				if (await vault.writeCommit(handle) !== source.sha256) throw new Error('recovery digest mismatch');
				check();
				index++;
			}
			return { kind: 'partial', recordsProcessed: 1, bytesProcessed: length };
		},
	};
}
