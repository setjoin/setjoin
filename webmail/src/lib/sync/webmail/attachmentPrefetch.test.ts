import { expect, it, vi } from 'vitest';
import { createAttachmentPrefetchAdapter } from './adapters/attachmentPrefetch';
import { SyncCoordinator } from '../core/coordinator';
import type { RecoveryBlobBridge } from '$lib/native/types';

it('admits attachment bytes independently and fences an authorization change during download', async () => {
	const hash = 'a'.repeat(64);
	const write = vi.fn(async () => 2);
	const commit = vi.fn(async () => hash);
	const vault = {
		readOpen: async () => { throw new Error('blob not found'); }, writeBegin: async () => ({ handle: 'h', nextOffset: 0 }),
		writeChunk: write, writeCommit: commit,
	} as unknown as RecoveryBlobBridge;
	let allowed = false;
	const fetchRange = vi.fn(async () => { allowed = false; return new Uint8Array([1, 2]); });
	const adapter = createAttachmentPrefetchAdapter({
		accountId: '7', vault, mayPrefetch: async () => allowed,
		nextMessage: async offset => offset ? null : '17', attachments: async () => [{ blobId: hash, size: 2 }],
		fetchRange,
	});
	const coord = new SyncCoordinator();
	coord.register(adapter);
	coord.trigger(adapter.scope);
	await coord.flush();
	expect(fetchRange).not.toHaveBeenCalled();
	allowed = true;
	coord.trigger(adapter.scope);
	await coord.flush();
	expect(fetchRange).toHaveBeenCalledOnce();
	expect(write).not.toHaveBeenCalled();
	allowed = true;
	fetchRange.mockImplementation(async () => new Uint8Array([1,2]));
	coord.handleReconnect();
	await coord.flush();
	expect(write).toHaveBeenCalledWith('h', 0, new Uint8Array([1,2]));
	expect(commit).toHaveBeenCalledWith('h');
	coord.dispose();
});
