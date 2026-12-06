import { beforeEach, expect, it, vi } from 'vitest';
import { fetchRecoveryBytes, recoveryReceiptGet } from '$lib/jmap/client';
import type { OfflineDbBridge, RecoveryBlobBridge } from '$lib/native/types';
import { SyncCoordinator } from '../core/coordinator';
import { createRecoveryCaptureAdapter } from './adapters/recoveryCapture';

vi.mock('$lib/jmap/client', () => ({ fetchRecoveryBytes: vi.fn(), recoveryReceiptGet: vi.fn() }));

beforeEach(() => vi.resetAllMocks());

const sha = 'a'.repeat(64);
const artifactIdentity = 'b'.repeat(64);
const receipt = { id: '12', eligibility: 'received' as const, receivedAt: new Date().toISOString(), artifactIdentity,
	receipt: { claims: { originalMessageId: '12', installationId: 'install', accountId: '7', rawMimeSha256: sha, rawMimeSize: '4',
		timelineGeneration: '1', stateWatermark: '31', bootEpoch: 'boot', issuedAt: '', keyId: 'key', blobs: [] }, signature: 'signed' },
	raw: { sha256: sha, size: '4', url: '/jmap/recovery-raw/7/12' }, blobs: [],
};

it('resumes opted-in recovery from the native offset and stored raw ETag after interruption', async () => {
	vi.mocked(recoveryReceiptGet).mockResolvedValue({ accountId: '7', list: [receipt], notFound: [] });
	let optedIn = false, covered = false, complete = false;
	let offset = 0, etag: unknown = null;
	const db = {
		open: vi.fn(), isOpen: async () => true, wipe: vi.fn(),
		transactionBatch: vi.fn(async () => { covered = true; return 3; }),
		query: async (_app: string, sql: string, params: unknown[]) => {
			if (sql.includes('meta_mail')) return params[0] === 'recovery.optedIn.v1' ? [{value: String(optedIn)}] : etag ? [{value: etag}] : [];
			return covered || params[0] === '12' ? [] : [{id: '12', has_attachment: 0}];
		},
		exec: async (_app: string, sql: string, params?: unknown[]) => {
			if (sql.includes('INSERT INTO meta_mail')) etag = params?.[1];
			if (sql.includes('INSERT INTO recovery_artifacts')) covered = true;
			return 1;
		},
	} as unknown as OfflineDbBridge;
	const vault = {
		readOpen: async () => { if (!complete) throw new Error('blob not found'); return {handle: 'ready', size: 4}; },
		readClose: async () => {}, readChunk: vi.fn(), unref: vi.fn(), writeAbort: vi.fn(), writeBegin: async () => ({handle: 'h', nextOffset: offset}),
		writeChunk: async (_h: string, at: number, data: Uint8Array) => {
			expect(at).toBe(offset);
			return offset += data.length;
		},
		writeCommit: async () => { complete = true; return sha; }, ref: async () => 1,
	} as RecoveryBlobBridge;
	vi.mocked(fetchRecoveryBytes).mockImplementation(async (_url, _signal, headers) => {
		expect(headers?.Range).toBe('bytes=' + offset + '-' + (offset + 1));
		if (offset) expect(headers?.['If-Match']).toBe('"version-17"');
		else expect(headers?.['If-Match']).toBeUndefined();
		return new Response(new Uint8Array([1, 2]), { status: 206, headers: {
			ETag: '"version-17"', 'Content-Range': 'bytes ' + offset + '-' + (offset + 1) + '/4', 'Content-Length': '2',
		} });
	});
	const run = async (stopAfterFirstChunk: boolean) => {
		const coordinator = new SyncCoordinator({ budget: { maxBytes: 2 } });
		coordinator.register(createRecoveryCaptureAdapter({
			accountId: '7', db, vault, init: async () => {}, cutoff: () => 0,
			mayRun: async () => !(stopAfterFirstChunk && offset === 2),
		}));
		coordinator.handleReconnect();
		await coordinator.flush();
		coordinator.dispose();
	};
	await run(false);
	expect(recoveryReceiptGet).not.toHaveBeenCalled();
	optedIn = true;
	await run(true);
	expect(offset).toBe(2);
	expect(covered).toBe(false);
	await run(false);
	expect(fetchRecoveryBytes).toHaveBeenCalledTimes(2);
	expect(covered).toBe(true);
});

it.each([
	{ status: 412, label: 'changed raw representation', headers: {}, body: [1, 2], abort: true },
	{ status: 416, label: 'stale native range', headers: {}, body: [1, 2], abort: true },
	{ status: 200, label: 'unbounded response', headers: {}, body: [1, 2], abort: false },
	{ status: 206, label: 'oversized body', headers: { ETag: '"prior"', 'Content-Range': 'bytes 2-3/4', 'Content-Length': '2' }, body: [1, 2, 3], abort: false },
])('rejects $label before a recovery cache write', async ({status, headers, body, abort}) => {
	vi.mocked(recoveryReceiptGet).mockResolvedValue({accountId: '7', list: [receipt], notFound: []});
	vi.mocked(fetchRecoveryBytes).mockResolvedValue(new Response(new Uint8Array(body), {status, headers: headers as HeadersInit}));
	const exec = vi.fn();
	const db = {
		query: async (_app: string, sql: string, params: unknown[]) => {
			if (sql.includes('meta_mail')) return [{value: params[0] === 'recovery.optedIn.v1' ? 'true' : '"prior"'}];
			return [{id: '12', has_attachment: 0}];
		}, exec, transactionBatch: vi.fn(),
	} as unknown as OfflineDbBridge;
	const vault = {
		readOpen: async () => { throw new Error('blob not found'); },
		writeBegin: async () => ({handle: 'partial', nextOffset: 2}), writeAbort: vi.fn(),
		writeChunk: vi.fn(), writeCommit: vi.fn(),
	} as unknown as RecoveryBlobBridge;
	const coordinator = new SyncCoordinator();
	const adapter = createRecoveryCaptureAdapter({accountId: '7', db, vault, init: async () => {}, mayRun: async () => true, cutoff: () => 0});
	coordinator.register(adapter);
	try {
		coordinator.handleReconnect();
		await coordinator.flush();
		expect(fetchRecoveryBytes).toHaveBeenCalledWith('/jmap/recovery-raw/7/12', expect.any(AbortSignal),
			{Range: 'bytes=2-3', 'If-Match': '"prior"'});
		expect(vault.writeChunk).not.toHaveBeenCalled();
		expect(vault.writeCommit).not.toHaveBeenCalled();
		expect(db.transactionBatch).not.toHaveBeenCalled();
		expect(vault.writeAbort).toHaveBeenCalledTimes(abort ? 1 : 0);
		expect(exec).toHaveBeenCalledTimes(abort ? 1 : 0);
		expect(coordinator.getState(adapter.consumerId, adapter.scope)?.backoffAttempt).toBe(1);
	} finally { coordinator.dispose(); }
});
