import { afterEach, expect, it, vi } from 'vitest';
import { createAttachmentPrefetchAdapter } from './adapters/attachmentPrefetch';
import { SyncCoordinator } from '../core/coordinator';
afterEach(() => vi.unstubAllGlobals());

it('admits attachment bytes independently and fences an authorization change during download', async () => {
	const hash = 'a'.repeat(64);
	let allowed = false;
	const commit = vi.fn(async () => 2);
	const cancel = vi.fn(async () => {});
	const stage = vi.fn(async (_id: string) => { allowed = false; });
	const cache = { offset: async () => 0, stage, commit };
	const context = async () => ({ origin: 'https://enrolled.example', ath: 'fixture' });
	vi.stubGlobal('location', new URL('file:///application/index.html'));
	vi.stubGlobal('setjoinNative', { version: 2, capabilities: ['attachmentCache'], attachmentTransfer: { context, cancel }, attachmentCache: cache });
	const adapter = createAttachmentPrefetchAdapter({
		accountId: '7', cache, mayPrefetch: async () => allowed,
		nextMessage: async offset => offset ? null : '17', attachments: async () => [{ blobId: hash, size: 2 }],
	});
	const coord = new SyncCoordinator();
	coord.register(adapter);
	coord.trigger(adapter.scope);
	await coord.flush();
	expect(stage).not.toHaveBeenCalled();
	allowed = true;
	coord.trigger(adapter.scope);
	await coord.flush();
	expect(stage).toHaveBeenCalledOnce();
	expect(commit).not.toHaveBeenCalled();
	expect(cancel).toHaveBeenCalledWith(stage.mock.calls[0][0]);
	allowed = true;
	stage.mockImplementation(async () => {});
	coord.handleReconnect();
	await coord.flush();
	expect(stage).toHaveBeenCalledTimes(2);
	expect(commit).toHaveBeenCalledExactlyOnceWith(stage.mock.calls[1][0]);
	coord.dispose();
});

function prefetchAt(offset: number | null, origin = 'https://enrolled.example') {
	const hash = 'b'.repeat(64);
	const size = 400_000;
	const stage = vi.fn(async (_id: string, _origin: string, _range: unknown) => {});
	const commit = vi.fn(async () => (offset ?? 0) + 256 * 1024);
	const cancel = vi.fn(async () => {});
	const cache = { offset: async () => offset, stage, commit };
	const context = async () => ({ origin, ath: 'fixture' });
	vi.stubGlobal('location', new URL('https://enrolled.example/inbox'));
	vi.stubGlobal('setjoinNative', {
		version: 2, capabilities: ['attachmentCache'], attachmentTransfer: { context, cancel }, attachmentCache: cache,
	});
	const adapter = createAttachmentPrefetchAdapter({
		accountId: '7', cache, mayPrefetch: async () => true,
		nextMessage: async position => position ? null : '17', attachments: async () => [{ blobId: hash, size }],
	});
	const step = (signal = new AbortController().signal) => adapter.runDeltaStep({
		scope: adapter.scope, signal, trigger: 'manual',
		budget: { maxBytes: size, maxRecords: 1, deadlineMonoMs: 10_000 },
		fence: { revocationEpoch: 0, sessionGeneration: 1, isCommitAllowed: () => true, assertCommitAllowed() {} },
	});
	return { step, stage, commit, cancel, hash, size };
}

it('resumes one bounded range on the enrolled origin and checks the acknowledged offset', async () => {
	const { step, hash, size, stage, commit } = prefetchAt(10);
	await expect(step()).resolves.toEqual({ kind: 'partial', recordsProcessed: 1, bytesProcessed: 262144 });
	expect(stage).toHaveBeenCalledWith(expect.any(String), 'https://enrolled.example', {
		accountId: '7', sha: hash, size, start: 10, length: 262144,
	}, undefined);
	commit.mockResolvedValue(10);
	await expect(step()).rejects.toThrow('offset mismatch');
});

it('does not request a range for an already verified attachment', async () => {
	const { step, stage } = prefetchAt(null);
	await expect(step()).resolves.toEqual({ kind: 'partial', recordsProcessed: 1 });
	await expect(step()).resolves.toEqual({ kind: 'complete' });
	expect(stage).not.toHaveBeenCalled();
});

it.each([-1, 400_000, 0.5])('refuses invalid native offset %s before requesting bytes', async (offset) => {
	const { step, stage } = prefetchAt(offset);
	await expect(step()).rejects.toThrow('invalid native attachment offset');
	expect(stage).not.toHaveBeenCalled();
});

it('does not stage mail from a hosted origin other than the enrolled gateway', async () => {
	const { step, stage } = prefetchAt(0, 'https://different.example');
	await expect(step()).rejects.toThrow('server changed');
	expect(stage).not.toHaveBeenCalled();
});

it('cancels staged bytes when the account closes during download', async () => {
	const { step, stage, commit, cancel } = prefetchAt(0);
	const controller = new AbortController();
	stage.mockImplementationOnce(async () => controller.abort());
	await expect(step(controller.signal)).rejects.toMatchObject({ name: 'AbortError' });
	expect(cancel).toHaveBeenCalledWith(stage.mock.calls[0][0]);
	expect(commit).not.toHaveBeenCalled();
});
