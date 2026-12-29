import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import {
	applyDispatchOutcome,
	applyReceiptVerification,
	createResumeState,
	enqueueResumeOperation,
	getSyncCursor,
	listResumeEntries,
	planNextResumeAction,
	type ResumeOperationInput
} from '../drive/sync/resume.js';
import {
	applyReceipt,
	attachSession,
	beginTransfer,
	createRevocationState,
	enqueueTransfer,
	readCursor,
	readScopedTransfers,
	revokeGrant,
	type AttachSessionInput,
	type RevocationState
} from '../drive/sync/revocation.js';
import { getOfflineWindow, saveOfflineWindow } from './offline';

describe('offline preference writes', () => {
	const request = vi.fn<typeof fetch>();
	const path = '/api/settings/view';

	beforeEach(() => {
		vi.stubGlobal('fetch', request.mockReset());
	});

	afterEach(() => {
		vi.unstubAllGlobals();
	});

	it('surfaces a lost PUT response and lets a fresh read confirm the save without replay', async () => {
		request
			.mockResolvedValueOnce(Response.json({ offlineWindow: '30d' }))
			.mockRejectedValueOnce(new Error('Connection closed after write'));

		await expect(saveOfflineWindow('90d', () => true)).rejects.toThrow('Connection closed after write');
		expect(request).toHaveBeenCalledTimes(2);
		expect(request).toHaveBeenNthCalledWith(2, path, expect.objectContaining({
			method: 'PUT', body: JSON.stringify({ offlineWindow: '90d' })
		}));

		request.mockResolvedValueOnce(Response.json({ offlineWindow: '90d' }));
		await expect(getOfflineWindow()).resolves.toBe('90d');
		expect(request).toHaveBeenCalledTimes(3);
		expect(request).toHaveBeenLastCalledWith(path, expect.objectContaining({ method: 'GET' }));
	});

	it('reports a throttled PUT without immediately repeating the write', async () => {
		request
			.mockResolvedValueOnce(Response.json({ offlineWindow: '30d' }))
			.mockResolvedValueOnce(Response.json({}, {
				status: 429, headers: { 'Retry-After': '5', 'x-request-id': 'window-limit' }
			}));

		await expect(saveOfflineWindow('90d', () => true)).rejects.toMatchObject({
			status: 429, requestId: 'window-limit', message: 'Failed to save offline window'
		});
		expect(request).toHaveBeenCalledTimes(2);
		expect(request).toHaveBeenLastCalledWith(path, expect.objectContaining({ method: 'PUT' }));
	});

	it('does not read preferences for an expired account', async () => {
		await expect(saveOfflineWindow('90d', () => false)).rejects.toMatchObject({ name: 'AbortError' });
		expect(request).not.toHaveBeenCalled();
	});

	it('does not confirm or replay a pending preference write', async () => {
		request.mockResolvedValueOnce(Response.json({ smartMute: true }))
			.mockResolvedValueOnce(Response.json({}, { status: 202 }));
		await expect(saveOfflineWindow('90d', () => true)).rejects.toThrow('Failed to save offline window');
		expect(request).toHaveBeenCalledTimes(2);
		expect(request).toHaveBeenLastCalledWith(path, expect.objectContaining({ method: 'PUT' }));
	});

	it.each([204, 503])('discards a late HTTP %i PUT result after an account switch', async status => {
		let current = true;
		request.mockResolvedValueOnce(Response.json({ smartMute: true }))
			.mockImplementationOnce(async () => {
				current = false;
				return new Response(null, { status });
			});
		await expect(saveOfflineWindow('90d', () => current)).rejects.toMatchObject({
			name: 'AbortError', message: 'Offline preference request expired'
		});
		expect(request).toHaveBeenCalledTimes(2);
	});

	it('rechecks the account after the GET before merging preferences into a PUT', async () => {
		let generation = 1;
		const current = () => generation === 1;
		request.mockImplementationOnce(async () => {
			generation++;
			return Response.json({ offlineWindow: '30d', smartMute: true });
		});

		await expect(saveOfflineWindow('180d', current)).rejects.toMatchObject({
			name: 'AbortError', message: 'Offline preference request expired'
		});
		expect(request).toHaveBeenCalledTimes(1);
		expect(request).toHaveBeenCalledWith(path, expect.objectContaining({ method: 'GET' }));
	});
});

describe('Drive offline resume (#1040)', () => {
	const scope = { source: 'https://drive.example.test', accountId: '41', spaceId: '7', objectId: '9' };
	const operationId = 'update-9';
	const idempotencyKey = 'change-9';
	const lost = { operationId, observation: { dispatched: true, transportError: 'lost_receipt' } };

	function queuedUpdate() {
		const state = createResumeState({
			policy: { baseDelayMs: 1_000, maxDelayMs: 3_000, maxAttempts: 4 },
			cursors: [{ scope, cursor: 'before' }]
		});
		if (!state) throw new Error('Invalid resume fixture');
		const update: ResumeOperationInput = { id: operationId, kind: 'update', scope, idempotencyKey };
		const queued = enqueueResumeOperation(state, update, 0);
		expect(queued.ok).toBe(true);
		return queued.state;
	}

	it('requires verification after receipt loss and rejects a stale answer after a second loss', () => {
		const first = applyDispatchOutcome(queuedUpdate(), lost, 0);
		expect(first).toMatchObject({ ok: true, status: 'pending_verification', cursorAdvanced: false });
		const unknown = applyReceiptVerification(first.state, {
			operationId, attemptSeq: 1, outcome: 'unknown', cursor: 'unverified'
		}, 1);
		expect(unknown).toMatchObject({ ok: true, serverConfirmed: false, cursorAdvanced: false });
		expect(planNextResumeAction(unknown.state, 60_000)).toMatchObject({
			kind: 'verify_receipt', operationId, attemptSeq: 1, idempotencyKey
		});
		expect(applyDispatchOutcome(unknown.state, lost, 60_000)).toMatchObject({
			ok: false, error: 'operation_pending_verification'
		});

		const absent = applyReceiptVerification(unknown.state, {
			operationId, attemptSeq: 1, outcome: 'confirmed_absent'
		}, 60_001);
		expect(planNextResumeAction(absent.state, 60_001)).toMatchObject({
			kind: 'dispatch', operationId, attempt: 2, idempotencyKey
		});
		const second = applyDispatchOutcome(absent.state, lost, 60_001);
		const stale = applyReceiptVerification(second.state, {
			operationId, attemptSeq: 1, outcome: 'confirmed_present', cursor: 'stale'
		}, 60_002);
		expect(stale).toMatchObject({ ok: false, error: 'attempt_binding_mismatch' });
		expect(getSyncCursor(stale.state, scope)?.cursor).toBe('before');
		expect(planNextResumeAction(stale.state, 60_002)).toMatchObject({
			kind: 'verify_receipt', operationId, attemptSeq: 2, idempotencyKey
		});

		const confirmed = applyReceiptVerification(stale.state, {
			operationId, attemptSeq: 2, outcome: 'confirmed_present', cursor: 'after'
		}, 60_003);
		expect(confirmed).toMatchObject({ ok: true, status: 'synced', serverConfirmed: true, cursorAdvanced: true });
		expect(getSyncCursor(confirmed.state, scope)?.cursor).toBe('after');
		expect(planNextResumeAction(confirmed.state, 60_003)).toEqual({ kind: 'none', reason: 'empty' });
	});

	it('honors Retry-After beyond the local cap, then exponential backoff and the retry budget', () => {
		let state = queuedUpdate();
		for (const [now, retryAfter, due, attempt] of [
			[0, '5', 5_000, 2],
			[5_000, '1', 7_000, 3],
			[7_000, 'invalid', 10_000, 4]
		] as const) {
			const limited = applyDispatchOutcome(state, { operationId, observation: { status: 429, retryAfter } }, now);
			expect(limited).toMatchObject({ ok: true, status: 'retryable', cursorAdvanced: false });
			state = limited.state;
			expect(listResumeEntries(state, due - 1)).toMatchObject([
				{ reason: 'throttled', nextAttemptAtMs: due, waitMs: 1, dispatchable: false }
			]);
			expect(planNextResumeAction(state, due - 1)).toEqual({ kind: 'none', reason: 'waiting_for_retry' });
			expect(applyDispatchOutcome(state, lost, due - 1).error).toBe('operation_not_due');
			expect(planNextResumeAction(state, due)).toMatchObject({ kind: 'dispatch', attempt, idempotencyKey });
		}
		const exhausted = applyDispatchOutcome(state, { operationId, observation: { status: 429 } }, 10_000);
		expect(listResumeEntries(exhausted.state, 60_000)).toMatchObject([
			{ status: 'blocked', blockedReason: 'retry_exhausted', attempts: 4, dispatchable: false }
		]);
		expect(getSyncCursor(exhausted.state, scope)?.cursor).toBe('before');
	});
});

describe('Drive offline receipt fences (#1041)', () => {
	const transferId = 'upload-9';

	function startUpload(state: RevocationState, accountId: string, grantEpoch = 1) {
		const identity = {
			sourceOrigin: 'https://drive.example.test',
			accountId,
			spaceId: '7',
			sessionEpoch: state.lastEpoch + 1
		};
		const session: AttachSessionInput = {
			...identity,
			grant: { ...identity, grantEpoch, state: 'active', capabilities: ['read_metadata', 'modify_content'] }
		};
		const attached = attachSession(state, session);
		const fence = attached.decision.fence;
		if (!attached.decision.ok || !fence) throw new Error('Failed to attach upload session');
		const queued = enqueueTransfer(attached.state, { fence, transferId, direction: 'upload', relPath: 'report.txt' });
		expect(queued.decision.ok).toBe(true);
		const started = beginTransfer(queued.state, { fence, transferId });
		expect(started.decision).toMatchObject({ ok: true, status: 'in_flight' });
		return { state: started.state, fence };
	}

	it('isolates a reused transfer ID when the previous account is revoked after a switch', () => {
		const first = startUpload(createRevocationState(), '41');
		const next = startUpload(first.state, '42');
		expect(next.state.transfers).toContainEqual(expect.objectContaining({
			fence: first.fence, transferId, status: 'halted', haltedReason: 'account_switch'
		}));
		const revoked = revokeGrant(next.state, first.fence);
		expect(revoked.decision).toMatchObject({ ok: true, activeSessionEnded: false, haltedTransferIds: [] });
		const late = applyReceipt(revoked.state, { fence: first.fence, transferId, cursor: 'old' });
		expect(late.decision).toMatchObject({
			accepted: false, code: 'cross_identity', completedTransfer: false, appliedCursor: false
		});
		expect(readScopedTransfers(late.state, { fence: next.fence })).toMatchObject({
			allowed: true, transfers: [{ transferId, status: 'in_flight' }]
		});
		expect(readCursor(late.state, { fence: next.fence })).toMatchObject({ allowed: true, cursor: null });

		const current = applyReceipt(late.state, { fence: next.fence, transferId, cursor: 'new' });
		expect(current.decision).toMatchObject({ accepted: true, completedTransfer: true, appliedCursor: true });
		expect(readCursor(current.state, { fence: next.fence }).cursor).toBe('new');
	});

	it('halts a revoked upload and rejects its receipt even after the same account gets a fresh grant', () => {
		const first = startUpload(createRevocationState(), '41');
		const receipt = { fence: first.fence, transferId, cursor: 'late' };
		const revoked = revokeGrant(first.state, first.fence);
		expect(revoked.decision).toMatchObject({ ok: true, activeSessionEnded: true, haltedTransferIds: [transferId] });
		const late = applyReceipt(revoked.state, receipt);
		expect(late.decision).toMatchObject({ accepted: false, code: 'no_active_session', appliedCursor: false });
		expect(late.state).toEqual(revoked.state);

		const fresh = startUpload(late.state, '41', 2);
		const replay = applyReceipt(fresh.state, receipt);
		expect(replay.decision).toMatchObject({
			accepted: false, code: 'stale_session', completedTransfer: false, appliedCursor: false
		});
		expect(replay.state).toEqual(fresh.state);
	});
});
