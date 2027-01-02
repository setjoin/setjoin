/** #906. Synthetic observations only. No credentials, message bodies or write commands in views. */
import { SvelteSet } from 'svelte/reactivity';
import { parseLatestReceipt, type LatestReceipt } from '../../routes/settings/migration/latestReceipt';
import { isTerminal, legalActions } from '../../routes/settings/migration/migrationChoices';
import {
	validateCsv, type CsvAuthMode, type CsvSourceKey
} from '../../routes/admin/(mail)/migration/migrationCsv';
import { hasMissingEntry } from './evidenceBounds';
import { instant } from './evidenceTime';

export const webmail16MailMigration = Object.freeze({
	stage: 0, enabled: false, liveVerification: 'pending', automaticRetry: false
} as const);

type Job = Exclude<LatestReceipt, { status: 'none' }>;
type Outcome = 'pending' | 'confirmed' | 'rejected' | 'unconfirmed';

function positive(value: number): boolean {
	return Number.isSafeInteger(value) && value > 0;
}

function jobId(value: unknown): string | null {
	const id = typeof value === 'number' && positive(value) ? String(value) : value;
	return typeof id === 'string' && /^[1-9]\d{0,18}$/.test(id)
		&& (id.length < 19 || id <= '9223372036854775807') ? id : null;
}

// T32. A fixture may supply an independently verified connector total for this exact job.
// The latest projection itself supplies no denominator or connector skip count.
type Total = Readonly<{ jobId: string; items: number }>;

function counts(imported?: number, skipped?: number) {
	return Object.freeze({ imported: imported ?? null, skipped: skipped ?? null });
}

function progressOf(job: Job, total?: Total) {
	const { connector, ics, vcf } = job.progress;
	const mailOnlyConnector = job.sources.includes('imap')
		&& !job.sources.includes('ews') && !job.sources.includes('m365');
	const processed = connector?.items_done ?? null;
	const percent = total?.jobId === job.id && positive(total.items)
		&& processed !== null && processed <= total.items ? processed / total.items * 100 : null;
	return Object.freeze({
		processed, percent, failed: connector?.items_failed ?? null,
		connectorImported: connector?.imported ?? null,
		mail: counts(mailOnlyConnector ? connector?.imported : undefined),
		calendar: counts(ics?.imported, ics?.skipped),
		contacts: counts(vcf?.imported, vcf?.skipped)
	});
}

export function personalMigration(input: Readonly<{
	latest: unknown;
	lastVerified?: unknown;
	created?: 'unconfirmed' | Readonly<{ id: string; upload: 'none' | 'received' | 'failed' }>;
	total?: Total;
}>) {
	const latest = parseLatestReceipt(input.latest);
	const previous = parseLatestReceipt(input.lastVerified);
	const created = input.created === 'unconfirmed' ? undefined : input.created;
	const createdId = jobId(created?.id);
	const fallback = previous && previous.status !== 'none' && (!input.created || previous.id === createdId)
		? previous : null;
	const expected = createdId ?? (fallback && !isTerminal(fallback.status) ? fallback.id : null);
	const current = latest && latest.status !== 'none' ? latest : null;
	const priorTerminal = previous && previous.status !== 'none' && isTerminal(previous.status)
		&& previous.id === current?.id ? previous : null;
	const verified = current !== null && (!created || createdId !== null)
		&& (!priorTerminal || current.status === priorTerminal.status)
		&& (expected === null || current.id === expected);
	const job = verified ? current : fallback ?? (input.created === 'unconfirmed' ? priorTerminal : null);
	const empty = latest?.status === 'none' && !input.created && !fallback;
	return Object.freeze({
		jobId: job?.id ?? createdId,
		phase: job?.status ?? (empty ? 'none' : 'unknown'),
		progress: job ? progressOf(job, input.total) : null,
		stale: !verified && job !== null,
		actions: Object.freeze(verified ? legalActions(current.status) : []),
		next: empty ? 'setup' : !verified || (input.created === 'unconfirmed' && priorTerminal) ? 'check-status'
			: isTerminal(current.status) ? 'review-result' : 'track',
		// A failed multipart write can already have stored the ICS file.
		upload: created?.upload === 'failed' ? 'failed-review-files' : created?.upload ?? 'none',
		retryUpload: false, createOnRestore: false
	} as const);
}

// Capture a fresh sequence for each request, edit (even an undo), selection or session change.
type SourceScope = Readonly<{ source: CsvSourceKey; revision: number; request: number }>;

function sameSource(current: SourceScope, captured: SourceScope): boolean {
	return Number.isSafeInteger(current.revision) && current.revision >= 0
		&& current.source === captured.source && current.revision === captured.revision
		&& current.request === captured.request && positive(current.request);
}

// T32/T54. Drafts stay with the caller. A receipt never copies configuration or diagnostics.
export function sourceStatus(current: SourceScope, connected: boolean, reply: SourceScope & Readonly<{
	step: 'test' | 'save' | 'disconnect';
	outcome: Outcome;
}>) {
	const matches = sameSource(current, reply) && (reply.step !== 'disconnect' || current.source === 'm365');
	const outcome = matches ? reply.outcome : 'idle';
	const confirmed = outcome === 'confirmed';
	return Object.freeze({
		source: current.source, outcome, step: matches ? reply.step : null,
		testPassed: confirmed && reply.step === 'test' && current.source === 'imap',
		saved: confirmed && reply.step === 'save',
		connected: confirmed && reply.step === 'disconnect' ? false : connected,
		retry: outcome === 'rejected' || outcome === 'unconfirmed',
		recheck: matches && reply.step === 'disconnect' && !confirmed && outcome !== 'pending'
	});
}

// T52. History is selectable. The sequence also covers edits to the reviewed action.
type Run = Readonly<{ projectId: number; runId: number; generation: number; request: number }>;
type Review = Run & Readonly<{
	impact: 'mapping' | 'waiver' | 'delete-project' | 'delete-run' | 'delete-artifact';
	digest?: Readonly<{ from: 'attested-subject' | 'verified-projection'; value?: string }>;
}>;

function sameRun(a: Run, b: Run): boolean {
	return positive(a.projectId) && positive(a.runId) && positive(a.request)
		&& Number.isSafeInteger(a.generation) && a.generation >= 0
		&& a.projectId === b.projectId && a.runId === b.runId
		&& a.generation === b.generation && a.request === b.request;
}

export function assessmentStatus(input: Readonly<{
	selected: Run | null;
	read: 'loading' | 'failed' | 'empty' | Run;
	locale: 'en' | 'de' | 'zh';
	documentLanguage: 'en' | 'zh';
	allowed: boolean;
	review?: Review;
}>) {
	const { selected, read, review } = input;
	const run = typeof read === 'object' && read !== null ? read : null;
	const ready = selected !== null && run !== null && sameRun(selected, run);
	const bound = ready && review && sameRun(selected, review) && input.allowed === true ? review : null;
	const source = bound?.digest?.from;
	const digestSource = source === 'attested-subject' || source === 'verified-projection' ? source : null;
	const invalidDigest = bound?.digest
		? !digestSource || typeof bound.digest.value !== 'string' || !/^[a-f0-9]{64}$/.test(bound.digest.value)
		: bound?.impact === 'delete-artifact';
	return Object.freeze({
		locale: input.locale, documentLanguage: input.documentLanguage,
		status: ready ? 'ready' : run !== null || read === 'loading' ? 'loading'
			: read === 'empty' ? 'empty' : 'failed',
		evidenceRunId: ready ? selected.runId : null,
		invalidDigest, digestSource,
		confirmation: bound && !invalidDigest ? Object.freeze({
			projectId: bound.projectId, runId: bound.runId, generation: bound.generation,
			impact: bound.impact
		}) : null,
		reason: 'operator-input', owner: 'signed-in-actor', expiry: 'waiver-only-utc',
		publish: false
	} as const);
}

// T53. Names can collide. Capture the full selected identity and the attempt before submitting.
type Mailbox = Readonly<{ id: number; email: string; userId: number | null }>;
type MailScope = Readonly<{ mailboxId: number; request: number }>;
type Transfer = Readonly<{ kind: 'import'; file: string; bytes: number }>
	| Readonly<{ kind: 'export'; format: 'mbox' | 'eml' }>;
type Failure = Readonly<{ index?: number; error: string }>;
type TransferReply = MailScope & (
	Readonly<{ kind: Transfer['kind']; outcome: Exclude<Outcome, 'confirmed'> }>
	| Readonly<{ kind: 'import'; outcome: 'confirmed'; imported: number; failed: readonly Failure[] }>
	| Readonly<{ kind: 'export'; outcome: 'confirmed'; sampleMailboxIds?: readonly number[] }>
);

function sameMailbox(scope: MailScope, reply: MailScope): boolean {
	return positive(scope.mailboxId) && positive(scope.request)
		&& scope.mailboxId === reply.mailboxId && scope.request === reply.request;
}

export function mailboxTransfer(input: Readonly<{
	selected: Mailbox | null;
	rows: readonly Mailbox[];
	choice: Transfer;
	request: number;
	allowed: boolean;
	reply?: TransferReply;
	reviewedAfterLoss?: boolean;
}>) {
	const { selected, choice, reply, request } = input;
	const matches = hasMissingEntry(input.rows) ? [] : input.rows.filter(row => row.id === selected?.id);
	const row = matches.length === 1 ? matches[0] : null;
	const target = row && selected && positive(row.id) && row.email === selected.email
		&& (row.userId === null || positive(row.userId))
		&& row.userId === selected.userId && input.allowed === true
		? Object.freeze({ id: row.id, email: row.email, userId: row.userId }) : null;
	const valid = choice.kind === 'import'
		? /\.(eml|mbox|zip)$/i.test(choice.file) && positive(choice.bytes) && choice.bytes < 50 * 1024 * 1024
		: choice.format === 'mbox' || choice.format === 'eml';
	const current = target && valid && reply && reply.kind === choice.kind
		&& sameMailbox({ mailboxId: target.id, request }, reply) ? reply : null;
	const receipt = current?.outcome === 'confirmed' && current.kind === 'import'
		&& Number.isSafeInteger(current.imported) && current.imported >= 0 && !hasMissingEntry(current.failed)
		&& current.failed.every(({ index, error }) => typeof error === 'string'
			&& (index === undefined || (Number.isSafeInteger(index) && index >= 0))) ? current : null;
	const failures = receipt ? Object.freeze(receipt.failed.map(({ index, error }, ordinal) => Object.freeze({
		ordinal: ordinal + 1, index: index ?? null,
		reason: error === 'Not imported: administrative authority was revoked during the import.'
			? 'revoked' : 'import-failed'
	} as const))) : null;
	const sample = current?.outcome === 'confirmed' && current.kind === 'export'
		? current.sampleMailboxIds : undefined;
	const sampleOwnership = !Array.isArray(sample) || !sample.length ? 'unknown'
		: sample.some(id => id !== target?.id) ? 'mismatch'
		: [...sample].every(positive) ? 'matched' : 'unknown';
	const outcome = !target || !valid || !positive(request) ? 'blocked'
		: !current ? 'ready' : current.outcome !== 'confirmed' ? current.outcome
		: sampleOwnership === 'mismatch' ? 'wrong-mailbox'
		: current.kind === 'export' ? 'downloaded'
		: !receipt ? 'unconfirmed' : !receipt.failed.length ? 'reported'
		: receipt.imported > 0 ? 'partial' : 'failed';
	return Object.freeze({
		target, outcome,
		file: target && choice.kind === 'import' && !receipt ? choice.file : null,
		exportFormat: choice.kind === 'export' ? choice.format : null,
		exportScope: choice.kind === 'export' ? 'whole-mailbox' : null,
		sampleOwnership, completeExportVerified: false,
		imported: receipt?.imported ?? null, failed: failures?.length ?? null, failures,
		canSubmit: outcome === 'ready' || outcome === 'rejected' || (outcome === 'unconfirmed'
			&& (choice.kind === 'export' || input.reviewedAfterLoss === true))
	} as const);
}

type Folder = Readonly<{ id: number; mailboxId: number; path: string }>;

export function folderStatus(
	scope: MailScope,
	reply: MailScope & Readonly<{ folders: readonly Folder[] | null }>,
	review?: MailScope & Readonly<{ folderId: number; path: string }>
) {
	const current = sameMailbox(scope, reply);
	const valid = current && reply.folders
		&& [...reply.folders].every(f => f?.mailboxId === scope.mailboxId && positive(f.id)
			&& typeof f.path === 'string' && f.path.trim() !== '')
		&& new SvelteSet(reply.folders.map(f => f.id)).size === reply.folders.length;
	const folders = Object.freeze(valid && reply.folders
		? reply.folders.map(({ id, path }) => Object.freeze({ id, path })) : []);
	const chosen = review && sameMailbox(scope, review)
		? folders.find(f => f.id === review.folderId && f.path === review.path) : null;
	return Object.freeze({
		mailboxId: scope.mailboxId, status: !current ? 'loading' : valid ? 'ready' : 'failed',
		folders, retryMailboxId: current && !valid ? scope.mailboxId : null,
		deleteReview: chosen ? Object.freeze({
			folder: chosen, descendants: 'removed', messages: 'retained', memberships: 'may-change'
		} as const) : null
	} as const);
}

// T54. Revision includes the target list and auth mode. A partial ID list cannot identify
// which addresses to resubmit, even after a successful jobs read.
export function batchStart(
	current: SourceScope & Readonly<{ expected: number }>,
	reply: SourceScope & Readonly<{ outcome: Outcome; status?: string; ids?: readonly unknown[] }>
) {
	const matches = sameSource(current, reply);
	const ids = matches && reply.outcome === 'confirmed' && reply.status === 'pending' && Array.isArray(reply.ids)
		? Array.from(reply.ids, jobId) : undefined;
	const accepted = ids && positive(current.expected) && ids.length > 0 && ids.length <= current.expected
		&& ids.every((id): id is string => id !== null) && new SvelteSet(ids).size === ids.length
		? Object.freeze(ids) : null;
	const status = !matches ? 'superseded' : reply.outcome !== 'confirmed' ? reply.outcome
		: !accepted ? 'unconfirmed' : accepted.length === current.expected ? 'accepted' : 'partial';
	return Object.freeze({
		status, accepted, count: accepted?.length ?? null, retainTargets: status !== 'accepted',
		checkJobs: status === 'partial' || status === 'unconfirmed',
		canResubmit: status === 'rejected'
	} as const);
}

// Normalized synthetic rows after the route's jobs payload validation. Never retain error_log.
type AdminJob = Readonly<{ id: number; userId: number; source: CsvSourceKey; status: Job['status'] }>;
type JobsRead = Readonly<{ sequence: number; at: string; rows: readonly AdminJob[] }>;

function validJobs(read: JobsRead) {
	return positive(read.sequence) && Number.isFinite(instant(read.at))
		&& !hasMissingEntry(read.rows) && read.rows.every(row => positive(row.id) && positive(row.userId))
		&& new SvelteSet(read.rows.map(row => row.id)).size === read.rows.length;
}

export function jobsStatus(sequence: number, read: JobsRead | null, lastGood?: JobsRead) {
	const fresh = read?.sequence === sequence && validJobs(read);
	const snapshot = fresh ? read : positive(sequence) && lastGood && lastGood.sequence < sequence
		&& validJobs(lastGood) ? lastGood : null;
	const rows = Object.freeze((snapshot?.rows ?? []).map(({ id, userId, source, status }) =>
		Object.freeze({ id, userId, source, status })));
	return Object.freeze({
		sequence, rows, updatedAt: snapshot?.at ?? null,
		status: fresh ? rows.length ? 'ready' : 'empty' : snapshot ? 'stale' : 'unread',
		showSetup: fresh && !rows.length, retry: !fresh
	} as const);
}

// T55. Only validated pairs leave the preview. Never return headers, raw fields or validEntries.
type CsvScope = SourceScope & Readonly<{ authMode: CsvAuthMode }>;
type Pair = Readonly<{ sourceEmail: string; targetEmail: string }>;

export function migrationCsv(
	text: string, scope: CsvScope, existing: readonly Pair[], confirmation?: CsvScope
) {
	if (hasMissingEntry(existing)) return Object.freeze({ ok: false, error: 'incomplete_targets' } as const);
	const parsed = validateCsv(text, {
		sourceType: scope.source, authMode: scope.authMode,
		existingTargets: existing.map(({ sourceEmail, targetEmail }) => ({ sourceEmail, targetEmail }))
	});
	if (!parsed.ok) return Object.freeze({ ok: false, error: parsed.error.code } as const);
	const { rows, counts } = parsed.preview;
	const preview = Object.freeze(rows.map(({ line, status, reason, sourceEmail, targetEmail }) =>
		Object.freeze({
			line, status, reason,
			pair: status === 'valid' ? Object.freeze({ sourceEmail, targetEmail }) : null
		})));
	const confirmed = confirmation && sameSource(scope, confirmation) && scope.authMode === confirmation.authMode;
	return Object.freeze({
		ok: true, counts: Object.freeze({ ...counts }), rows: preview,
		additions: Object.freeze(confirmed ? preview.flatMap(row => row.pair ? [row.pair] : []) : [])
	} as const);
}

type List = ReturnType<typeof jobsStatus>;
type Selection = 'all' | readonly number[];

export function cancelReview(
	list: List, batchId: number, selected: Selection, allowed: boolean,
	alreadyConfirmed: readonly number[] = []
) {
	const complete = !hasMissingEntry(alreadyConfirmed) && alreadyConfirmed.every(positive)
		&& (selected === 'all' || (!hasMissingEntry(selected) && selected.every(positive)));
	const confirmed = new SvelteSet(complete ? alreadyConfirmed : []);
	const selection = !complete || selected === 'all' ? null : new SvelteSet(selected);
	const rows = list.rows.map(({ id, userId, source, status }) => {
		const eligible = complete && allowed === true && list.status === 'ready' && positive(batchId)
			&& legalActions(status).includes('cancel') && !confirmed.has(id);
		return Object.freeze({
			id, userId, source, status, eligible, selected: eligible && (selection === null || selection.has(id))
		});
	});
	const targets = Object.freeze(rows.filter(row => row.selected));
	return Object.freeze({
		batchId, sequence: list.sequence, rows: Object.freeze(rows), targets, count: targets.length,
		scope: 'current-cancellable', consequence: 'stop-remaining-work'
	} as const);
}

type CancelResult = Readonly<{
	batchId: number;
	id: number;
	status: 'confirmed' | 'rejected' | 'unconfirmed' | 'skipped_changed';
}>;

// A retry is a new review after a newer successful read. Missing replies stay uncertain.
export function cancellationStatus(
	review: ReturnType<typeof cancelReview>,
	phase: 'dismissed' | 'confirming' | 'pending' | 'finished',
	list: List, allowed: boolean, results: readonly CancelResult[] = []
) {
	const { batchId, sequence, targets } = review;
	const byId = new Map(list.rows.map(row => [row.id, row] as const));
	const current = (target: AdminJob) => {
		const row = byId.get(target.id);
		return allowed === true && list.status === 'ready' && row?.userId === target.userId
			&& row.source === target.source && legalActions(row.status).includes('cancel');
	};
	const outcomes = new Map<number, CancelResult['status']>();
	for (const result of results) {
		if (!result || result.batchId !== batchId) continue;
		const previous = outcomes.get(result.id);
		const status = result.status === 'confirmed' || result.status === 'rejected' || result.status === 'skipped_changed'
			? result.status : 'unconfirmed';
		outcomes.set(result.id, previous !== undefined && previous !== status ? 'unconfirmed' : status);
	}
	const items = phase !== 'finished' ? [] : targets.map(target => {
		return Object.freeze({ id: target.id, status: outcomes.get(target.id) ?? 'unconfirmed' });
	});
	const confirmed = items.filter(item => item.status === 'confirmed').map(item => item.id);
	const remaining = items.filter(item => item.status === 'rejected' || item.status === 'unconfirmed');
	const pending = new Set(remaining.map(item => item.id));
	const retry = list.sequence > sequence ? targets.filter(target => pending.has(target.id) && current(target))
		.map(target => target.id) : [];
	return Object.freeze({
		phase, items: Object.freeze(items), confirmed: Object.freeze(confirmed),
		remaining: Object.freeze([...pending]), retry: Object.freeze(retry),
		canConfirm: phase === 'confirming' && targets.length > 0 && sequence === list.sequence
			&& targets.every(current)
	});
}
