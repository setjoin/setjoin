import { describe, expect, it, vi } from 'vitest';
import type { JobRow } from './migrationAdmin.svelte';
import { canCancel, createMigrationCancellation } from './migrationCancel.svelte';

function job(id: number, status = 'pending', user_id = 100 + id, source_type = 'imap'): JobRow {
	return {
		id,
		user_id,
		source_type,
		status,
		conflict_strategy: 'merge',
		progress: {},
		error_log: [],
		started_at: null,
		completed_at: null,
		created_at: '2026-07-20T00:00:00Z',
	};
}

function deferred<T>() {
	let resolve!: (value: T | PromiseLike<T>) => void;
	let reject!: (reason?: unknown) => void;
	const promise = new Promise<T>((res, rej) => {
		resolve = res;
		reject = rej;
	});
	return { promise, resolve, reject };
}

function httpError(status: number) {
	return Object.assign(new Error(`Request failed (${status}): raw-backend-secret`), { status });
}

function makeHarness(initialJobs: JobRow[]) {
	let jobs = initialJobs;
	let readSeq = 1;
	let canManage = true;
	let refreshOutcome: 'loaded' | 'failed' | 'ignored' = 'loaded';
	const cancelJob = vi.fn(async (_id: number) => {});
	const refreshJobs = vi.fn(async () => refreshOutcome);
	const confirmed: number[] = [];
	const admin = createMigrationCancellation({
		jobs: () => jobs,
		jobsReadSeq: () => readSeq,
		cancelJob,
		refreshJobs,
		canManage: () => canManage,
		onConfirmed: (id) => confirmed.push(id),
		now: () => 1_700_000_000_000,
	});
	return {
		admin,
		cancelJob,
		refreshJobs,
		confirmed,
		setJobs(next: JobRow[]) {
			jobs = next;
			readSeq += 1;
		},
		setCanManage(value: boolean) {
			canManage = value;
		},
		setRefreshOutcome(value: 'loaded' | 'failed' | 'ignored') {
			refreshOutcome = value;
		},
	};
}

describe('T55 cancellable predicate', () => {
	it('allows only non-terminal running/paused states and excludes failed', () => {
		for (const status of ['pending', 'testing', 'fetching', 'importing', 'paused']) {
			expect(canCancel(status)).toBe(true);
		}
		for (const status of ['completed', 'cancelled', 'failed', '', 'unknown']) {
			expect(canCancel(status)).toBe(false);
		}
	});
});

describe('T55 batch confirmation and execution', () => {
	it('snapshots only cancellable current jobs on open and never POSTs before confirmation', () => {
		const h = makeHarness([job(1, 'pending'), job(2, 'paused'), job(3, 'failed'), job(4, 'completed')]);
		expect(h.admin.open([1, 2, 3, 4, 1, 99])).toBe(true);
		expect(h.admin.phase).toBe('confirming');
		expect(h.admin.batch?.jobs.map((entry) => entry.id)).toEqual([1, 2]);
		expect(h.admin.batch?.jobs.map((entry) => entry.userId)).toEqual([101, 102]);
		expect(h.admin.batch?.jobsReadSeq).toBe(1);
		expect(h.cancelJob).not.toHaveBeenCalled();

		h.admin.close();
		expect(h.admin.phase).toBe('idle');
		expect(h.admin.batch).toBeNull();
		expect(h.cancelJob).not.toHaveBeenCalled();
	});

	it('sends one POST per job, isolates per-item outcomes, refreshes once, and keeps results', async () => {
		const h = makeHarness([job(1), job(2), job(3)]);
		h.cancelJob.mockImplementation(async (id: number) => {
			if (id === 2) throw httpError(409);
			if (id === 3) throw new TypeError('Failed to fetch');
		});
		h.admin.open([1, 2, 3]);
		await h.admin.confirm();
		expect(h.cancelJob.mock.calls.map(([id]) => id)).toEqual([1, 2, 3]);
		expect(h.admin.phase).toBe('complete');
		expect(h.confirmed).toEqual([1]);
		expect(h.refreshJobs).toHaveBeenCalledTimes(1);
		const byId = Object.fromEntries(h.admin.results.map((result) => [result.id, result]));
		expect(byId[1]).toMatchObject({ status: 'confirmed', httpStatus: null, skipReason: null });
		expect(byId[2]).toMatchObject({ status: 'rejected', httpStatus: 409 });
		expect(byId[3]).toMatchObject({ status: 'unconfirmed', httpStatus: null });
		// Raw backend text never becomes part of the result record.
		expect(JSON.stringify(h.admin.results)).not.toContain('raw-backend-secret');
		expect(h.admin.remainingIds).toEqual([2, 3]);
	});

	it('keeps results even when the post-batch refresh fails', async () => {
		const h = makeHarness([job(1), job(2)]);
		h.setRefreshOutcome('failed');
		h.admin.open([1, 2]);
		await h.admin.confirm();
		expect(h.admin.phase).toBe('complete');
		expect(h.admin.results.map((result) => result.status)).toEqual(['confirmed', 'confirmed']);
		expect(h.refreshJobs).toHaveBeenCalledTimes(1);
	});

	it('blocks duplicate confirmation and repeated clicks while running', async () => {
		const gate = deferred<void>();
		const h = makeHarness([job(1), job(2)]);
		h.cancelJob.mockImplementation(async () => {
			await gate.promise;
		});
		h.admin.open([1, 2]);
		const first = h.admin.confirm();
		expect(h.admin.phase).toBe('running');
		const second = h.admin.confirm();
		await Promise.resolve();
		expect(h.admin.phase).toBe('running');
		expect(h.cancelJob).toHaveBeenCalledTimes(1);
		h.admin.close();
		expect(h.admin.phase).toBe('running');
		expect(h.admin.batch?.jobs).toHaveLength(2);
		gate.resolve();
		await first;
		await second;
		expect(h.cancelJob).toHaveBeenCalledTimes(2);
		expect(h.cancelJob.mock.calls.map(([id]) => id)).toEqual([1, 2]);
	});

	it('skips a job whose state changed or which disappeared after the snapshot, without POSTing', async () => {
		const h = makeHarness([job(1), job(2), job(3)]);
		h.admin.open([1, 2, 3]);
		// Refresh lands while the confirmation dialog is open.
		h.setJobs([job(1, 'completed'), job(3, 'pending')]);
		await h.admin.confirm();
		expect(h.cancelJob.mock.calls.map(([id]) => id)).toEqual([3]);
		const byId = Object.fromEntries(h.admin.results.map((result) => [result.id, result]));
		expect(byId[1]).toMatchObject({ status: 'skipped_changed', skipReason: 'changed' });
		expect(byId[2]).toMatchObject({ status: 'skipped_changed', skipReason: 'changed' });
		expect(byId[3].status).toBe('confirmed');
	});

	it('skips changed users or sources even when the job id is still cancellable', async () => {
		const h = makeHarness([job(1), job(2), job(3)]);
		h.admin.open([1, 2, 3]);
		h.setJobs([job(1, 'pending', 201), job(2, 'pending', 102, 'ews'), job(3, 'fetching')]);
		await h.admin.confirm();
		expect(h.cancelJob.mock.calls).toEqual([[3]]);
		expect(h.admin.resultFor(1)).toMatchObject({ status: 'skipped_changed', userId: 101 });
		expect(h.admin.resultFor(2)).toMatchObject({ status: 'skipped_changed', sourceType: 'imap' });
	});

	it('re-checks current jobs before each item, so a terminal transition mid-batch is not POSTed', async () => {
		const h = makeHarness([job(1), job(2)]);
		h.cancelJob.mockImplementation(async (id: number) => {
			if (id === 1) h.setJobs([job(1, 'cancelled'), job(2, 'completed')]);
		});
		h.admin.open([1, 2]);
		await h.admin.confirm();
		expect(h.cancelJob.mock.calls.map(([id]) => id)).toEqual([1]);
		const byId = Object.fromEntries(h.admin.results.map((result) => [result.id, result]));
		expect(byId[1].status).toBe('confirmed');
		expect(byId[2]).toMatchObject({ status: 'skipped_changed', skipReason: 'changed' });
	});

	it('does not send any POST when permission is lost before confirmation', async () => {
		const h = makeHarness([job(1), job(2)]);
		h.admin.open([1, 2]);
		h.setCanManage(false);
		await h.admin.confirm();
		expect(h.cancelJob).not.toHaveBeenCalled();
		expect(h.admin.phase).toBe('complete');
		expect(h.admin.results.map((result) => [result.status, result.skipReason])).toEqual([
			['skipped_changed', 'permission'],
			['skipped_changed', 'permission'],
		]);
		expect(h.refreshJobs).not.toHaveBeenCalled();
	});

	it('stops sending after a 401/403 mid-batch and marks the remaining jobs skipped', async () => {
		const h = makeHarness([job(1), job(2), job(3)]);
		h.cancelJob.mockImplementation(async (id: number) => {
			if (id === 1) throw httpError(403);
		});
		h.admin.open([1, 2, 3]);
		await h.admin.confirm();
		expect(h.cancelJob.mock.calls.map(([id]) => id)).toEqual([1]);
		const byId = Object.fromEntries(h.admin.results.map((result) => [result.id, result]));
		expect(byId[1]).toMatchObject({ status: 'rejected', httpStatus: 403 });
		expect(byId[2]).toMatchObject({ status: 'skipped_changed', skipReason: 'permission' });
		expect(byId[3]).toMatchObject({ status: 'skipped_changed', skipReason: 'permission' });
	});

	it('does not replace an active completed batch dialog with a new batch', async () => {
		const h = makeHarness([job(1), job(2)]);
		h.admin.open([1]);
		await h.admin.confirm();
		expect(h.admin.phase).toBe('complete');
		expect(h.admin.open([2])).toBe(false);
		expect(h.admin.batch?.jobs.map((entry) => entry.id)).toEqual([1]);
	});
});

describe('T55 retry remaining', () => {
	it('does not offer a retry for a replacement job with the same id', async () => {
		const h = makeHarness([job(1)]);
		h.cancelJob.mockRejectedValueOnce(httpError(409));
		h.admin.open([1]);
		await h.admin.confirm();
		h.admin.close();
		h.setJobs([job(1, 'pending', 201)]);
		await h.admin.retryRemaining();
		expect(h.admin.batch).toBeNull();
		expect(h.admin.resultFor(1)).toMatchObject({ status: 'skipped_changed', userId: 101 });
		expect(h.admin.remainingIds).toEqual([]);
		expect(h.cancelJob).toHaveBeenCalledTimes(1);
	});

	it('re-reads jobs before a retry, posts only still-cancellable unconfirmed ids, never re-posts confirmed ones', async () => {
		const h = makeHarness([job(1), job(2)]);
		let failSecond = true;
		h.cancelJob.mockImplementation(async (id: number) => {
			if (id === 2 && failSecond) throw new TypeError('Failed to fetch');
		});
		h.admin.open([1, 2]);
		await h.admin.confirm();
		expect(h.admin.remainingIds).toEqual([2]);
		expect(h.cancelJob).toHaveBeenCalledTimes(2);
		const refreshesBefore = h.refreshJobs.mock.calls.length;

		failSecond = false;
		// The retry must re-read first; this refresh reports job 1 terminal and job 2 still pending.
		h.refreshJobs.mockImplementation(async () => {
			h.setJobs([job(1, 'cancelled'), job(2, 'pending')]);
			return 'loaded';
		});
		await h.admin.retryRemaining();
		expect(h.refreshJobs.mock.calls.length).toBe(refreshesBefore + 1);
		expect(h.admin.phase).toBe('confirming');
		expect(h.admin.batch?.jobs.map((entry) => entry.id)).toEqual([2]);
		expect(h.cancelJob).toHaveBeenCalledTimes(2);

		await h.admin.confirm();
		expect(h.cancelJob.mock.calls.map(([id]) => id)).toEqual([1, 2, 2]);
		expect(h.admin.remainingIds).toEqual([]);
		expect(h.admin.results.find((result) => result.id === 1)?.status).toBe('confirmed');
		expect(h.admin.results.find((result) => result.id === 2)?.status).toBe('confirmed');
	});

	it('fences confirmed ids from new batches and retries when the post-batch refresh failed', async () => {
		const h = makeHarness([job(1), job(2)]);
		h.setRefreshOutcome('failed');
		h.cancelJob.mockImplementation(async (id: number) => {
			if (id === 2) throw new TypeError('Failed to fetch');
		});
		h.admin.open([1, 2]);
		await h.admin.confirm();
		expect(h.admin.results.find((result) => result.id === 1)?.status).toBe('confirmed');
		expect(h.admin.results.find((result) => result.id === 2)?.status).toBe('unconfirmed');
		expect(h.admin.remainingIds).toEqual([2]);
		expect(h.admin.isConfirmed(1)).toBe(true);

		// The stale list still shows both jobs cancellable. A new confirmation
		// must not include the already-confirmed id.
		h.admin.close();
		expect(h.admin.open([1, 2])).toBe(true);
		expect(h.admin.batch?.jobs.map((entry) => entry.id)).toEqual([2]);
		h.admin.close();

		h.setRefreshOutcome('loaded');
		h.cancelJob.mockResolvedValue(undefined);
		await h.admin.retryRemaining();
		expect(h.admin.batch?.jobs.map((entry) => entry.id)).toEqual([2]);
		await h.admin.confirm();
		expect(h.cancelJob.mock.calls.map(([id]) => id)).toEqual([1, 2, 2]);
		expect(h.admin.results.find((result) => result.id === 1)?.status).toBe('confirmed');
		expect(h.admin.results.find((result) => result.id === 2)?.status).toBe('confirmed');
	});

	it('marks remaining jobs that became terminal or vanished as skipped and does not open a batch', async () => {
		const h = makeHarness([job(1), job(2)]);
		h.cancelJob.mockRejectedValue(httpError(409));
		h.admin.open([1, 2]);
		await h.admin.confirm();
		expect(h.admin.remainingIds).toEqual([1, 2]);

		h.refreshJobs.mockImplementation(async () => {
			h.setJobs([job(2, 'completed')]);
			return 'loaded';
		});
		await h.admin.retryRemaining();
		expect(h.cancelJob).toHaveBeenCalledTimes(2);
		expect(h.admin.phase).toBe('complete');
		expect(h.admin.batch?.jobs.map((entry) => entry.id)).toEqual([1, 2]);
		expect(h.admin.remainingIds).toEqual([]);
		const byId = Object.fromEntries(h.admin.results.map((result) => [result.id, result]));
		expect(byId[1]).toMatchObject({ status: 'skipped_changed', skipReason: 'changed' });
		expect(byId[2]).toMatchObject({ status: 'skipped_changed', skipReason: 'changed' });
	});

	it('does not open a batch or POST when the pre-retry refresh fails, and reports it', async () => {
		const h = makeHarness([job(1)]);
		h.cancelJob.mockRejectedValueOnce(httpError(503));
		h.admin.open([1]);
		await h.admin.confirm();
		expect(h.admin.remainingIds).toEqual([1]);
		h.setRefreshOutcome('failed');
		await h.admin.retryRemaining();
		expect(h.admin.phase).toBe('complete');
		expect(h.admin.retryRefreshFailed).toBe(true);
		expect(h.cancelJob).toHaveBeenCalledTimes(1);
		expect(h.admin.remainingIds).toEqual([1]);
	});

	it('does not refresh, open a batch or POST when retrying without permission', async () => {
		const h = makeHarness([job(1)]);
		h.cancelJob.mockRejectedValueOnce(new TypeError('Failed to fetch'));
		h.admin.open([1]);
		await h.admin.confirm();
		expect(h.admin.remainingIds).toEqual([1]);
		expect(h.admin.canRetryRemaining).toBe(true);
		h.setCanManage(false);
		expect(h.admin.canRetryRemaining).toBe(false);
		const refreshes = h.refreshJobs.mock.calls.length;
		await h.admin.retryRemaining();
		expect(h.refreshJobs.mock.calls.length).toBe(refreshes);
		expect(h.cancelJob).toHaveBeenCalledTimes(1);
		expect(h.admin.remainingIds).toEqual([]);
		expect(h.admin.results[0]).toMatchObject({ id: 1, status: 'skipped_changed', skipReason: 'permission' });
	});

	it('re-checks permission after the pre-retry refresh and opens no batch if permission was revoked while waiting', async () => {
		const h = makeHarness([job(1), job(2)]);
		h.cancelJob.mockRejectedValue(new TypeError('Failed to fetch'));
		h.admin.open([1, 2]);
		await h.admin.confirm();
		expect(h.admin.phase).toBe('complete');
		expect(h.admin.remainingIds).toEqual([1, 2]);
		expect(h.cancelJob).toHaveBeenCalledTimes(2);
		const previousBatchId = h.admin.batch?.batchId;

		const started = deferred<void>();
		const gate = deferred<'loaded'>();
		h.refreshJobs.mockImplementationOnce(async () => {
			started.resolve();
			return gate.promise;
		});
		const retry = h.admin.retryRemaining();
		await started.promise;
		expect(h.admin.retrying).toBe(true);

		h.setCanManage(false);
		gate.resolve('loaded');
		await retry;

		expect(h.admin.phase).toBe('complete');
		expect(h.admin.batch?.batchId).toBe(previousBatchId);
		expect(h.admin.retrying).toBe(false);
		expect(h.admin.canRetryRemaining).toBe(false);
		expect(h.cancelJob).toHaveBeenCalledTimes(2);
		expect(h.admin.remainingIds).toEqual([]);
		expect(h.admin.results.map((result) => [result.id, result.status, result.skipReason])).toEqual([
			[1, 'skipped_changed', 'permission'],
			[2, 'skipped_changed', 'permission'],
		]);
	});

	it('does nothing when there is nothing left to retry or while busy', async () => {
		const h = makeHarness([job(1)]);
		expect(h.admin.remainingIds).toEqual([]);
		const refreshes = h.refreshJobs.mock.calls.length;
		await h.admin.retryRemaining();
		expect(h.refreshJobs.mock.calls.length).toBe(refreshes);
		expect(h.admin.phase).toBe('idle');

		const gate = deferred<void>();
		h.cancelJob.mockImplementation(async () => {
			await gate.promise;
		});
		h.admin.open([1]);
		const running = h.admin.confirm();
		await h.admin.retryRemaining();
		expect(h.cancelJob).toHaveBeenCalledTimes(1);
		gate.resolve();
		await running;
	});

	it('dismiss clears only results, not an active batch', async () => {
		const h = makeHarness([job(1)]);
		h.admin.open([1]);
		await h.admin.confirm();
		expect(h.admin.results).toHaveLength(1);
		h.admin.close();
		expect(h.admin.results).toHaveLength(1);
		h.admin.dismiss();
		expect(h.admin.results).toEqual([]);
		expect(h.admin.phase).toBe('idle');
	});
});
