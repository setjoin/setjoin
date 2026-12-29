// T55: route-local batch cancellation state machine for the admin migration
// console.
//
// A cancellation batch is an immutable snapshot of the selected job ids and
// their statuses. Opening the dialog never sends a request; every POST happens
// only after explicit confirmation, one item at a time, and only while the
// job is still in the current list and still cancellable. Per-item results are
// retained across the post-batch refresh and fold into "retry remaining",
// which re-reads the list first and never re-posts a confirmed job.
import type { JobRow } from './migrationAdmin.svelte';

export const CANCELLABLE_STATUSES: readonly string[] = ['pending', 'testing', 'fetching', 'importing', 'paused'];

/** Single predicate shared by row checkboxes, select-all, row actions and retry. */
export function canCancel(status: string): boolean {
	return CANCELLABLE_STATUSES.includes(status);
}

export interface CancelJobSnapshot {
	id: number;
	userId: number;
	sourceType: string;
	status: string;
}

export interface CancelBatch {
	batchId: string;
	createdAt: number;
	jobs: CancelJobSnapshot[];
	jobsReadSeq: number;
}

export type CancelPhase = 'idle' | 'confirming' | 'running' | 'complete';

export type CancelItemStatus = 'confirmed' | 'rejected' | 'unconfirmed' | 'skipped_changed';

export type CancelSkipReason = 'changed' | 'permission';

export interface CancelItemResult {
	id: number;
	userId: number;
	sourceType: string;
	batchId: string;
	status: CancelItemStatus;
	skipReason: CancelSkipReason | null;
	httpStatus: number | null;
}

export interface CancelDeps {
	jobs(): JobRow[];
	jobsReadSeq(): number;
	cancelJob(id: number): Promise<void>;
	refreshJobs(): Promise<'loaded' | 'failed' | 'ignored'>;
	canManage(): boolean;
	onConfirmed?(id: number): void;
	now?: () => number;
}

function statusOf(error: unknown): number | null {
	if (!error || typeof error !== 'object' || !('status' in error)) return null;
	const status = (error as { status?: unknown }).status;
	return typeof status === 'number' && Number.isInteger(status) ? status : null;
}

export function createMigrationCancellation(deps: CancelDeps) {
	const clock = deps.now ?? (() => Date.now());
	let disposed = false;
	let batchSeq = 0;
	let runToken = 0;

	let phase = $state<CancelPhase>('idle');
	let batch = $state<CancelBatch | null>(null);
	let results = $state<CancelItemResult[]>([]);
	// Confirmed cancellations are terminal for this page session even if the
	// post-batch list refresh failed and the stale rows still look cancellable.
	let confirmedIds = $state<number[]>([]);
	let retrying = $state(false);
	let retryRefreshFailed = $state(false);

	function currentJob(id: number): JobRow | null {
		return deps.jobs().find((job) => job.id === id) ?? null;
	}

	function snapshotJob(job: JobRow): CancelJobSnapshot {
		return { id: job.id, userId: job.user_id, sourceType: job.source_type, status: job.status };
	}

	function stillCancellable(current: JobRow | null, reviewed: CancelJobSnapshot | CancelItemResult): boolean {
		return current !== null && current.id === reviewed.id && current.user_id === reviewed.userId
			&& current.source_type === reviewed.sourceType && canCancel(current.status);
	}

	function record(result: CancelItemResult) {
		const existing = results.find((entry) => entry.id === result.id);
		if (existing?.status === 'confirmed' && result.status !== 'confirmed') return;
		let replaced = false;
		const next = results.map((entry) => {
			if (entry.id !== result.id) return entry;
			replaced = true;
			return result;
		});
		results = replaced ? next : [...results, result];
	}

	function resultFor(id: number): CancelItemResult | null {
		for (let i = results.length - 1; i >= 0; i -= 1) {
			if (results[i].id === id) return results[i];
		}
		return null;
	}

	/** Result for an item only when it belongs to the currently open batch. */
	function batchResultFor(id: number): CancelItemResult | null {
		const own = batch;
		if (!own) return null;
		for (let i = results.length - 1; i >= 0; i -= 1) {
			if (results[i].id === id && results[i].batchId === own.batchId) return results[i];
		}
		return null;
	}

	function makeBatch(jobs: CancelJobSnapshot[]): CancelBatch {
		batchSeq += 1;
		const at = clock();
		return {
			batchId: `cancel-${at}-${batchSeq}`,
			createdAt: at,
			jobs,
			jobsReadSeq: deps.jobsReadSeq(),
		};
	}

	/**
	 * Build an immutable confirmation batch from the selected ids. Only jobs
	 * that exist in the current list and are cancellable right now are included;
	 * no request is sent and selection elsewhere is untouched.
	 */
	function open(ids: number[]): boolean {
		if (disposed || retrying || phase !== 'idle' || batch !== null) return false;
		const seen: Record<number, boolean> = {};
		const jobs: CancelJobSnapshot[] = [];
		for (const id of ids) {
			if (seen[id]) continue;
			seen[id] = true;
			if (confirmedIds.includes(id)) continue;
			const job = currentJob(id);
			if (job && canCancel(job.status)) jobs.push(snapshotJob(job));
		}
		if (jobs.length === 0) return false;
		batch = makeBatch(jobs);
		phase = 'confirming';
		retryRefreshFailed = false;
		return true;
	}

	/** Close the dialog without sending anything. Selection is kept. */
	function close() {
		if (disposed || phase === 'running' || retrying) return;
		batch = null;
		phase = 'idle';
		retryRefreshFailed = false;
	}

	async function confirm(): Promise<void> {
		if (disposed || phase !== 'confirming' || batch === null) return;
		const own = batch;
		const token = ++runToken;
		phase = 'running';
		retryRefreshFailed = false;
		if (!deps.canManage()) {
			for (const job of own.jobs) {
				record({
					id: job.id,
					userId: job.userId,
					sourceType: job.sourceType,
					batchId: own.batchId,
					status: 'skipped_changed',
					skipReason: 'permission',
					httpStatus: null,
				});
			}
			phase = 'complete';
			return;
		}
		let permissionLost = false;
		for (const job of own.jobs) {
			if (disposed || token !== runToken) return;
			if (confirmedIds.includes(job.id)) continue;
			if (permissionLost || !deps.canManage()) {
				permissionLost = true;
				record({
					id: job.id,
					userId: job.userId,
					sourceType: job.sourceType,
					batchId: own.batchId,
					status: 'skipped_changed',
					skipReason: 'permission',
					httpStatus: null,
				});
				continue;
			}
			const current = currentJob(job.id);
			if (!stillCancellable(current, job)) {
				record({
					id: job.id,
					userId: job.userId,
					sourceType: job.sourceType,
					batchId: own.batchId,
					status: 'skipped_changed',
					skipReason: 'changed',
					httpStatus: null,
				});
				continue;
			}
			try {
				await deps.cancelJob(job.id);
				if (disposed || token !== runToken) return;
				record({
					id: job.id,
					userId: job.userId,
					sourceType: job.sourceType,
					batchId: own.batchId,
					status: 'confirmed',
					skipReason: null,
					httpStatus: null,
				});
				deps.onConfirmed?.(job.id);
				if (!confirmedIds.includes(job.id)) confirmedIds = [...confirmedIds, job.id];
			} catch (err) {
				if (disposed || token !== runToken) return;
				const httpStatus = statusOf(err);
				if (httpStatus === 401 || httpStatus === 403) {
					record({
						id: job.id,
						userId: job.userId,
						sourceType: job.sourceType,
						batchId: own.batchId,
						status: 'rejected',
						skipReason: null,
						httpStatus,
					});
					permissionLost = true;
				} else {
					const rejected = httpStatus !== null && httpStatus >= 400 && httpStatus < 500;
					record({
						id: job.id,
						userId: job.userId,
						sourceType: job.sourceType,
						batchId: own.batchId,
						status: rejected ? 'rejected' : 'unconfirmed',
						skipReason: null,
						httpStatus,
					});
				}
			}
		}
		if (disposed || token !== runToken) return;
		// Reconcile the list once after the batch. A failed refresh only stales
		// the job list; the per-item results above are never dropped.
		await deps.refreshJobs();
		if (disposed || token !== runToken) return;
		phase = 'complete';
	}

	function remainingIds(): number[] {
		const ids: number[] = [];
		for (const result of results) {
			if (confirmedIds.includes(result.id)) continue;
			if (result.status === 'rejected' || result.status === 'unconfirmed') ids.push(result.id);
		}
		return ids;
	}

	function permissionSkip(id: number, batchId: string) {
		const previous = resultFor(id);
		const job = currentJob(id);
		record({
			id,
			userId: previous?.userId ?? job?.user_id ?? 0,
			sourceType: previous?.sourceType ?? job?.source_type ?? '',
			batchId,
			status: 'skipped_changed',
			skipReason: 'permission',
			httpStatus: null,
		});
	}

	/**
	 * Re-read the current job list, then open a NEW confirmation batch for the
	 * previously rejected/unconfirmed items that are still cancellable. Items
	 * that became terminal or disappeared are recorded as skipped and never
	 * posted. A failed refresh opens nothing and reports the failure.
	 */
	async function retryRemaining(): Promise<void> {
		if (disposed || retrying || phase === 'running' || phase === 'confirming') return;
		const pendingIds = remainingIds();
		if (pendingIds.length === 0) return;
		if (!deps.canManage()) {
			const batchId = batch?.batchId ?? 'permission';
			for (const id of pendingIds) permissionSkip(id, batchId);
			return;
		}
		retrying = true;
		retryRefreshFailed = false;
		try {
			const outcome = await deps.refreshJobs();
			if (disposed || !retrying) return;
			if (!deps.canManage()) {
				const batchId = batch?.batchId ?? 'permission';
				for (const id of pendingIds) permissionSkip(id, batchId);
				return;
			}
			if (outcome !== 'loaded') {
				retryRefreshFailed = true;
				return;
			}
			const snapshots: CancelJobSnapshot[] = [];
			for (const id of pendingIds) {
				const job = currentJob(id);
				const previous = resultFor(id);
				if (job && previous && stillCancellable(job, previous)) {
					snapshots.push(snapshotJob(job));
					continue;
				}
				record({
					id,
					userId: previous?.userId ?? job?.user_id ?? 0,
					sourceType: previous?.sourceType ?? job?.source_type ?? '',
					batchId: batch?.batchId ?? 'retry',
					status: 'skipped_changed',
					skipReason: 'changed',
					httpStatus: null,
				});
			}
			if (snapshots.length === 0) return;
			batch = makeBatch(snapshots);
			phase = 'confirming';
		} finally {
			retrying = false;
		}
	}

	function dismiss() {
		if (disposed || phase === 'running' || retrying || batch !== null) return;
		results = [];
		retryRefreshFailed = false;
	}

	function destroy() {
		disposed = true;
		runToken += 1;
		batch = null;
		phase = 'idle';
	}

	return {
		get phase() {
			return phase;
		},
		get batch() {
			return batch;
		},
		get results() {
			return results;
		},
		get retrying() {
			return retrying;
		},
		get retryRefreshFailed() {
			return retryRefreshFailed;
		},
		get busy() {
			return phase === 'running' || retrying;
		},
		get remainingIds() {
			return remainingIds();
		},
		get canRetryRemaining() {
			return (
				!disposed &&
				!retrying &&
				deps.canManage() &&
				phase !== 'running' &&
				phase !== 'confirming' &&
				remainingIds().length > 0
			);
		},
		resultFor,
		batchResultFor,
		isConfirmed(id: number): boolean {
			return confirmedIds.includes(id);
		},
		open,
		close,
		confirm,
		retryRemaining,
		dismiss,
		destroy,
	};
}

export type MigrationCancellation = ReturnType<typeof createMigrationCancellation>;
