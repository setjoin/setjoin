import { SvelteSet } from 'svelte/reactivity';
import type { Action } from './migrationChoices';
import { filesProblem, isTerminal, legalActions, sourceList } from './migrationChoices';
import type { LatestReceipt } from './latestReceipt';
import { controlReceipt, postNewJob, readReceipt as readLatest, uploadFiles } from './receiptApi';
import { canResume, type ReviewOwner } from './migrationStatus';
export type TrackerStep = 'reading' | 'setup' | 'job' | 'blocked';
export type JobReceipt = Exclude<LatestReceipt, { status: 'none' }>;
export interface ReceiptTrackerCallbacks { onDenied: () => void; onClearInputs: () => void; }
export interface ReceiptTracker {
  readonly step: TrackerStep; readonly job: JobReceipt | null; readonly notice: string;
  readonly uploadIssue: boolean; readonly createdId: string; readonly busy: boolean; readonly stale: boolean;
  attach: (owner?: ReviewOwner) => void; detach: () => void; check: () => Promise<void>;
  start: (body: Record<string, unknown>, ics: File | null, vcf: File | null, valid: () => boolean) => Promise<void>;
  control: (action: Action) => Promise<void>; another: () => Promise<void>;
}
const N = {
	other: 'settings.migration_receipt.track_other',
	previous: 'settings.migration_receipt.track_previous',
	read: 'settings.migration_receipt.track_read_error',
	denied: 'settings.migration_receipt.track_denied',
	review: 'settings.migration_receipt.track_review',
	missing: 'settings.migration_receipt.track_missing',
	unconfirmed: 'settings.migration_receipt.track_unconfirmed',
	rejected: 'settings.migration_receipt.track_rejected',
	unavailable: 'settings.migration_receipt.track_unavailable',
	invalid: 'settings.migration_receipt.track_invalid',
	upload: 'settings.migration_receipt.track_upload_issue',
	unknown: 'settings.migration_receipt.track_create_unknown'
} as const;

function statusOf(error: unknown): number | null {
	if (!error || typeof error !== 'object' || !('status' in error)) return null;
	return typeof error.status === 'number' && Number.isInteger(error.status) ? error.status : null;
}

function sourceConsistent(body: Record<string, unknown>, ics: File | null, vcf: File | null) {
	if (body.source_type === 'ews') return !ics && !vcf;
	return (!ics && !vcf || filesProblem(ics, vcf) === null)
		&& body.source_type === sourceList(ics, vcf);
}

export function createReceiptTracker(callbacks: ReceiptTrackerCallbacks): ReceiptTracker {
	let step = $state<TrackerStep>('reading');
	let job = $state<JobReceipt | null>(null);
	let notice = $state('');
	let uploadIssue = $state(false);
	let createdId = $state('');
	let stale = $state(false);
	let busy = $state(false);
	let priorTerminalId = '';
	const terminalIds = new SvelteSet<string>();
	const reviewedIds = new SvelteSet<string>();
	let attached = false;
	let timer: ReturnType<typeof setTimeout> | undefined;
	let request: AbortController | undefined;
	let reviewOwner: ReviewOwner | undefined;

	async function readReceipt(signal: AbortSignal) {
		const receipt = await readLatest(signal, reviewOwner);
		if (!signal.aborted && receipt.status !== 'none') {
			if (isTerminal(receipt.status)) terminalIds.add(receipt.id);
			if (receipt.progress.review) reviewedIds.add(receipt.id);
		}
		return receipt;
	}

	function detach() {
		const clear = attached;
		attached = false;
		reviewOwner = undefined;
		clearTimeout(timer);
		request?.abort();
		request = undefined;
		busy = false;
		stale = false;
		createdId = '';
		priorTerminalId = '';
		terminalIds.clear();
		reviewedIds.clear();
		uploadIssue = false;
		notice = '';
		job = null;
		step = 'reading';
		if (clear) callbacks.onClearInputs();
	}

	function block(key: string) {
		stale = true;
		step = 'blocked';
		notice = key;
		callbacks.onClearInputs();
	}

	function denied(error: unknown) {
		const status = statusOf(error);
		if (status !== 401 && status !== 403) return false;
		detach();
		step = 'blocked';
		notice = N.denied;
		callbacks.onDenied();
		return true;
	}

	function display(current: JobReceipt) {
		// A missing review must not turn a checkpointed job into a legacy resume.
		if (current.status === 'paused' && !current.progress.review && reviewedIds.has(current.id)) {
			block(N.review);
			return;
		}
		job = current;
		step = 'job';
		stale = false;
		notice = uploadIssue ? N.upload : '';
	}

	function setup(previous = '') {
		priorTerminalId = previous;
		job = null;
		createdId = '';
		uploadIssue = false;
		notice = '';
		stale = false;
		step = 'setup';
	}

	// Drop duplicate gestures. No browser session owns durable command state.
	async function exclusive(action: (signal: AbortSignal) => Promise<void>) {
		if (!attached || request) return;
		clearTimeout(timer);
		const own = new AbortController();
		request = own;
		busy = true;
		try {
			await action(own.signal);
		} catch (error) {
			if (!own.signal.aborted && !denied(error)) block(N.read);
		} finally {
			if (own === request) {
				request = undefined;
				busy = false;
				if (attached && !stale && step === 'job' && job && !isTerminal(job.status)) {
					timer = setTimeout(() => void check(false), 2000);
				}
			}
		}
	}

	async function check(deliberate = true) {
		await exclusive(async (signal) => {
			const fresh = await readReceipt(signal);
			if (signal.aborted) return;
			if (fresh.status === 'none') {
				// A control already reported the first missing read. Keep the
				// last receipt until the operator explicitly confirms absence.
				const confirmedMissing = deliberate && step === 'blocked' && notice === N.missing;
				if (createdId) block(N.missing);
				else if (job && !confirmedMissing) { job = null; block(N.missing); }
				else setup();
				return;
			}
			// A check of the latest job cannot settle the receipt of another job.
			// Keep the acknowledged ID and any failed file step until an exact read.
			if (createdId && createdId !== fresh.id) {
				block(N.other);
				return;
			}
			if (job && job.id !== fresh.id && !deliberate) {
				block(N.review);
				return;
			}
			if (fresh.id === priorTerminalId && !createdId) {
				// Only explicit reconciliation may open the prior result. Starting
				// another job still requires its own fresh terminal check.
				if (deliberate && isTerminal(fresh.status)) {
					display(fresh);
					notice = N.previous;
				} else block(N.previous);
				return;
			}
			if (terminalIds.has(fresh.id) && !isTerminal(fresh.status)) {
				block(N.review);
				return;
			}
			display(fresh);
		});
	}

	function attach(owner?: ReviewOwner) {
		detach();
		reviewOwner = owner;
		attached = true;
		void check();
	}

	async function start(body: Record<string, unknown>, ics: File | null, vcf: File | null, valid: () => boolean) {
		if (step !== 'setup' || stale) return;
		await exclusive(async (signal) => {
			if (!valid() || !sourceConsistent(body, ics, vcf)) { notice = N.invalid; return; }
			const before = await readReceipt(signal);
			if (signal.aborted) return;
			if (before.status !== 'none' && (!isTerminal(before.status) || before.id !== priorTerminalId)) {
				block(N.review);
				return;
			}
			if (!valid()) { notice = N.invalid; return; }
			let id: string;
			try {
				id = await postNewJob(body, signal);
			} catch (error) {
				if (signal.aborted || denied(error)) return;
				const status = statusOf(error);
				if (status === 409) block(N.review);
				else if (status === 400 || status === 422) notice = N.rejected;
				else block(N.unknown);
				return;
			}
			if (signal.aborted) return;
			if (terminalIds.has(id)) {
				priorTerminalId = id;
				block(N.unknown);
				return;
			}
			createdId = id;
			// Only ID and pending were acknowledged by the 201. No counts until the read.
			display({ projection: 'latest', id, status: 'pending', sources: [], progress: {} });
			callbacks.onClearInputs();
			if (signal.aborted) return;
			if (ics || vcf) {
				try {
					await uploadFiles(id, ics, vcf, signal);
				} catch (error) {
					if (signal.aborted || denied(error)) return;
					uploadIssue = true;
					notice = N.upload;
				}
			}
			if (signal.aborted) return;
			const fresh = await readReceipt(signal);
			if (signal.aborted) return;
			if (fresh.status === 'none' || fresh.id !== id) { block(N.review); return; }
			display(fresh);
		});
	}

	async function control(action: Action) {
		const base = job;
		if (step !== 'job' || !base || stale || !legalActions(base.status).includes(action)) return;
		if (action === 'resume' && !canResume(base)) return;
		await exclusive(async (signal) => {
			const before = await readReceipt(signal);
			if (signal.aborted) return;
			if (before.status === 'none') { block(N.missing); return; }
			if (before.id !== base.id || !legalActions(before.status).includes(action)
				|| (action === 'resume' && !canResume(before, base))) {
				block(N.review);
				return;
			}
			try {
				await controlReceipt(action, signal);
			} catch (error) {
				if (signal.aborted || denied(error)) return;
				const status = statusOf(error);
				block(status === 404 ? N.unavailable : status === 400 || status === 409 ? N.rejected : N.unconfirmed);
				return;
			}
			if (signal.aborted) return;
			const after = await readReceipt(signal);
			if (signal.aborted) return;
			if (after.status === 'none') { block(N.missing); return; }
			if (after.id !== base.id) { block(N.review); return; }
			// Moving between active phases is not confirmation of pause or cancel.
			// Terminal outcomes are authoritative even when work won the race.
			const confirmed = isTerminal(after.status)
				|| (action === 'pause' && after.status === 'paused')
				|| (action === 'resume' && after.status !== 'paused');
			if (!confirmed) { block(N.unconfirmed); return; }
			display(after);
		});
	}

	async function another() {
		const base = job;
		if (stale || step !== 'job' || !base || !isTerminal(base.status)) return;
		await exclusive(async (signal) => {
			const next = await readReceipt(signal);
			if (signal.aborted) return;
			if (next.status === 'none') setup();
			else if (next.id === base.id && isTerminal(next.status)) setup(base.id);
			else block(N.review);
		});
	}

  return {
    get step() { return step; }, get job() { return job; }, get notice() { return notice; },
    get uploadIssue() { return uploadIssue; }, get createdId() { return createdId; }, get busy() { return busy; }, get stale() { return stale; },
    attach, detach, check, start, control, another,
  };
}
