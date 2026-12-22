// Offline-aware mail writes. A browser-offline sentinel does not queue data.
// New personal commands require a current enrolled identity and one atomic
// transaction. Explicit overrides and unmarked records keep separate routing.
import { get } from 'svelte/store';
import {
	acceptsPersonalDiscovery, beginPersonalOperation, captureMailLogin, isDisplayOnlySession, mailAuthorityRevision,
	mailLoginGeneration, notifyIssueChange, personalLease, verifyPersonalLease,
} from '$lib/offline/personalSession';
import {
	assertQueueInput, type PersonalLease, type PersonalQueue, type PendingMail, type QueuedMail,
} from '$lib/offline/personalQueue';
import { classifyReceipt, rejected } from './offline-receipt';
import { isOnline, onNetworkChange } from '$lib/offline/network';
import { offline } from '$lib/offline/state.svelte';
import {
	emailSet as onlineEmailSet,
	emailSubmissionSet as onlineEmailSubmissionSet,
	loadSession,
	JmapMethodError
} from './client';
import { isTempId, resolveId, recordSyncIssue, newIdempotencyKey } from '$lib/offline/reconcile';
import { getStore, type OfflineStore } from '$lib/offline/store';
import { jmapSession } from '$lib/stores/session';
import { logger } from '$lib/logger';
import type { JmapMethodResponse, Email } from '$lib/types/jmap';

// ── b1r2-011: structured error classification (adjudication A1) ──────────────
// The structured error type lives in the JMAP response. Per-item SetErrors
// (notCreated/notUpdated/notDestroyed) carry `type` directly and are classified
// from that field with zero text matching. Method-level errors reach replay as
// client.ts's JmapMethodError (r3: the thrown Error carries resp.type +
// description STRUCTURALLY instead of flattening them into one prose string),
// so classification reads err.jmapType — the CLOSED JMAP error-type vocabulary
// — with zero description matching (an innocent or hostile description can
// never steer classification; a forbidden whose description omits the token
// still classifies from its type). The normalized token match below survives
// ONLY as the transport-error fallback: errors without a structured type
// (httpRequest's "JMAP error: <status>", network failures) are matched against
// the same closed vocabulary in normalized token shape, never the old open
// prose regex (/state|reject|conflict|exists|notfound/i), which both misread
// arbitrary descriptions and missed spaced tokens. Unknown text classifies to
// null = transient retry.

type IssueKind = 'rejected' | 'stale';

// token → kind. Family members are covered by their base token (*NotFound ⊆
// notFound — including accountNotFound/emailNotFound/mailboxNotFound and the
// wrong-account serverNotFound convention — requestTooLarge ⊆ tooLarge,
// rateLimited ⊆ rateLimit). Extend the table if the gateway adds new types.
const JMAP_ERROR_KINDS: ReadonlyArray<readonly [token: string, kind: IssueKind]> = [
	['notFound', 'rejected'],
	['forbidden', 'rejected'],
	['accountReadOnly', 'rejected'],
	['alreadyExists', 'rejected'],
	['singleton', 'rejected'],
	['willDestroy', 'rejected'],
	['invalidProperties', 'rejected'],
	['invalidPatch', 'rejected'],
	['invalidArguments', 'rejected'],
	['tooLarge', 'rejected'],
	['stateMismatch', 'stale'],
	['cannotCalculateChanges', 'stale'],
	['overQuota', 'stale'],
	['rateLimit', 'stale'],
	['serverFail', 'stale']
];

// One canonical token shape so camelCase types, spaced prose and snake_case all
// compare equal: 'notFound' → 'notfound', 'Email not found' → 'emailnotfound'.
function normalizeErrorToken(s: string): string {
	return s.toLowerCase().replace(/[^a-z0-9]/g, '');
}

function classifyJmapErrorToken(text: string): IssueKind | null {
	const norm = normalizeErrorToken(text);
	for (const [token, kind] of JMAP_ERROR_KINDS) {
		if (norm.includes(normalizeErrorToken(token))) return kind;
	}
	return null;
}

/**
 * b1r2-011 r3: a method-level JMAP error classifies from its STRUCTURED type
 * (JmapMethodError.jmapType) — never from the message prose. Errors without a
 * structured type (transport failures) fall back to the closed-vocabulary
 * token match over the message; unknown text → null = transient retry.
 */
function classifyJmapError(err: unknown): IssueKind | null {
	if (err instanceof JmapMethodError) {
		return classifyJmapErrorToken(err.jmapType);
	}
	return classifyJmapErrorToken((err as Error)?.message ?? '');
}

// ── b1r2-011: per-item setResponse failure buckets ───────────────────────────
// A RESOLVED setResponse can still fail per item: the notCreated/notUpdated/
// notDestroyed maps hold ONLY failures (RFC 8620 §5.3) — e.g. the gateway folds
// destroyed-already-gone ids into notDestroyed as {"type":"notFound"} and
// rejected snooze patches into notUpdated as invalidArguments. Acknowledging
// without inspecting them clears dirty state and deletes the queued op without
// a sync issue — the user's edit is silently dropped.

interface ItemFailure {
	bucket: 'notCreated' | 'notUpdated' | 'notDestroyed';
	id: string;
	type: string;
	description?: string;
}

type SetErrorMap = Record<string, { type: string; description: string }>;

function perItemFailures(resp: JmapMethodResponse | null | undefined): ItemFailure[] {
	if (!resp) return [];
	const failures: ItemFailure[] = [];
	const buckets: Array<readonly [ItemFailure['bucket'], SetErrorMap | undefined]> = [
		['notCreated', resp.notCreated],
		['notUpdated', resp.notUpdated],
		['notDestroyed', resp.notDestroyed]
	];
	for (const [bucket, map] of buckets) {
		if (!map) continue;
		for (const [id, err] of Object.entries(map)) {
			failures.push({ bucket, id, type: err?.type ?? 'unknown', description: err?.description });
		}
	}
	return failures;
}

function issueKindForFailure(f: ItemFailure): IssueKind {
	// Classification reads the STRUCTURED type field (A1) — never the description.
	// (Per-item SetErrors carry the type string directly; the token classifier
	// consumes it with zero text matching. classifyJmapError is for THROWN errors.)
	return classifyJmapErrorToken(f.type) ?? 'stale'; // unknown structured type: surfaced, retryable
}

// Disposition mirrors the method-level rejection path: sync issue + drain from
// the queue; the per-field dirty barrier stays up (clearDirty is skipped) so the
// unsynced edit keeps barrier protection until the user resolves the issue.
async function recordPerItemFailures(
	action: { type: string; payload: Record<string, unknown> },
	failures: ItemFailure[], current: () => boolean,
): Promise<void> {
	for (const f of failures) {
		if (!current()) return;
		await recordSyncIssue({
			kind: issueKindForFailure(f),
			actionType: action.type,
			payload: action.payload,
			error: `${f.bucket}[${f.id}] ${f.type}${f.description ? `: ${f.description}` : ''}`
		});
	}
}

export type MailWriteResult =
	| { kind: 'online'; response: JmapMethodResponse }
	| { kind: 'queued'; offline: true; operation: 'edit' | 'create' | 'submission' }
	| { kind?: undefined; offline: true }
	| { kind: 'unknown' };

interface WriteOptions {
	onlineOnly?: boolean;
	current?: () => boolean;
}

function unavailable(): never {
	throw new Error('Mail operation unavailable for this account');
}

function canSend(): boolean {
	return isOnline() && !offline.workOffline;
}

function loginGuard(options: WriteOptions, online: boolean) {
	const login = captureMailLogin();
	return () => login() && (!online || canSend()) && (options.current?.() ?? true);
}

async function onlineWrite(
	current: () => boolean, send: () => Promise<JmapMethodResponse>,
): Promise<MailWriteResult> {
	if (!current()) unavailable();
	try {
		const response = await send();
		return current() && response ? { kind: 'online', response } : { kind: 'unknown' };
	} catch (error) {
		// Compose may clean up the staged draft after a definitive rejection.
		// Keep ambiguous sends and creates out of that destructive path.
		if (current() && error instanceof JmapMethodError && rejected(error.jmapType) !== null) throw error;
		return { kind: 'unknown' };
	}
}

function active(store: OfflineStore, lease: PersonalLease, current: () => boolean): boolean {
	return current() && get(personalLease) === lease && getStore() === store && lease.isCurrent();
}

// A delayed store-open result must not revive work across a presentation-only
// interval, even when the user pairs again without changing the login.
let displayRevision = 0;

async function queue(
	commands: QueuedMail[], acct: string | null | undefined, current: () => boolean,
	operation: 'edit' | 'create' | 'submission',
): Promise<MailWriteResult> {
	const revision = displayRevision;
	const allowed = () => current() && revision === displayRevision && !isDisplayOnlySession(get(jmapSession));
	if (!allowed()) unavailable();
	const store = getStore();
	if (!store) {
		if (typeof window !== 'undefined' && window.setjoinNative) unavailable();
		return { offline: true };
	}
	if (!commands.length) unavailable();
	if (acct != null) {
		// Explicit overrides stay separate from personal ownership. Never promote
		// them to a verified personal record based on an ID match alone.
		if (!acct || !await store.isOpen()) unavailable();
		for (const action of commands) {
			if (!allowed() || getStore() !== store) unavailable();
			const id = typeof action.payload.id === 'string' ? action.payload.id : '';
			await store.enqueueOptimisticEdit(id, {}, action);
		}
		return allowed() && getStore() === store ? { kind: 'queued', operation, offline: true } : { kind: 'unknown' };
	}

	const lease = get(personalLease);
	if (!lease || !store.personalQueue) unavailable();
	const finish = beginPersonalOperation(lease);
	if (!finish) unavailable();
	try {
		if (!await verifyPersonalLease(lease) || !active(store, lease, allowed)) unavailable();
		const result = await store.personalQueue.enqueue(lease, commands);
		if (result === 'stale') unavailable();
		return result === 'committed' && active(store, lease, allowed)
			? { kind: 'queued', operation, offline: true }
			: { kind: 'unknown' };
	} finally {
		finish();
	}
}

export async function emailSet(
	create: Record<string, unknown> | null,
	update: Record<string, unknown> | null,
	destroy: string[] | null,
	acct?: string | null,
	options: WriteOptions = {},
): Promise<MailWriteResult> {
	const online = canSend();
	const current = loginGuard(options, online);
	if (online) {
		return onlineWrite(current, () => onlineEmailSet(
			create as Record<string, Partial<Email>> | null,
			update as Record<string, Partial<Email>> | null, destroy, acct, current,
		));
	}
	if (options.onlineOnly || !current()) unavailable();
	assertQueueInput({ create, update, destroy });
	if (acct == null && create && destroy?.length) unavailable();
	const actions: QueuedMail[] = [];
	for (const [id, patch] of Object.entries(update ?? {})) {
		actions.push({ type: 'emailSetUpdate', payload: { id, patch, acct: acct ?? null } });
	}
	for (const id of destroy ?? []) {
		actions.push({ type: 'emailSetDestroy', payload: { id, acct: acct ?? null } });
	}
	for (const [key, msg] of Object.entries(create ?? {})) {
		actions.push({ type: 'emailSetCreate', payload: { key, msg, acct: acct ?? null } });
	}
	return queue(actions, acct, current, create ? 'create' : 'edit');
}

export async function emailSubmissionSet(
	create: Record<string, unknown>,
	acct?: string | null,
	options: WriteOptions = {},
): Promise<MailWriteResult> {
	const online = canSend();
	const current = loginGuard(options, online);
	if (online) return onlineWrite(current, () => onlineEmailSubmissionSet(create, acct, current));
	if (options.onlineOnly || !current()) unavailable();
	assertQueueInput(create);
	const commands = Object.entries(create).map(([key, sub]) => ({
		type: 'emailSubmissionSet',
		payload: { key, sub, idempotencyKey: newIdempotencyKey(), acct: acct ?? null }
	}));
	return queue(commands, acct, current, 'submission');
}

// The old dispatcher is only for unmarked work. It has no path from a
// failed personal claim, and an issue never supplies its own authorization.
async function replayLegacy(
	store: OfflineStore, action: PendingMail, current: () => boolean,
): Promise<void> {
	if (!current() || action.personal || Object.hasOwn(action.payload, '_sjOwner')) return;
	if (!Object.hasOwn(action.payload, 'acct')) {
		await quarantineLegacyNoAccount(action);
		if (current()) await store.ackOp(action.id, action);
		return;
	}
	const { payload } = action;
	// A null override would select the current login's primary in the JMAP client.
	const { acct } = payload;
	if (typeof acct !== 'string' || !acct.trim()) return;
	const id = typeof payload.id === 'string' ? await resolveId(payload.id) : '';
	if (!current()) return;
	let response: JmapMethodResponse;
	try {
		switch (action.type) {
			case 'emailSetUpdate':
				response = await onlineEmailSet(null, { [id]: payload.patch as Partial<Email> }, null, acct, current);
				break;
			case 'emailSetDestroy':
				response = await onlineEmailSet(null, null, [id], acct, current);
				break;
			case 'emailSetCreate':
				response = await onlineEmailSet({ [payload.key as string]: payload.msg as Partial<Email> }, null, null, acct, current);
				break;
			case 'emailSubmissionSet':
				response = await onlineEmailSubmissionSet({
					[payload.key as string]: {
						...(payload.sub as Record<string, unknown>),
						idempotencyKey: (payload.idempotencyKey as string) ?? newIdempotencyKey(),
					},
				}, acct, current);
				break;
			default: return;
		}
	} catch (error) {
		if (!current()) return;
		const kind = classifyJmapError(error);
		const message = error instanceof Error ? error.message : 'unavailable';
		if (!kind) {
			await store.failOp(action.id, message, action);
			return;
		}
		await recordSyncIssue({ kind, actionType: action.type, payload, error: message });
		if (current()) await store.ackOp(action.id, action);
		return;
	}
	if (!current()) return;
	const failures = perItemFailures(response);
	if (failures.length) await recordPerItemFailures(action, failures, current);
	else if (id) await store.clearDirty(id);
	if (current()) await store.ackOp(action.id, action);
}

async function sendClaim(
	row: PendingMail, resolved: string, primary: string, current: () => boolean,
): Promise<JmapMethodResponse> {
	const body = row.payload;
	switch (row.type) {
		case 'emailSetUpdate':
			return onlineEmailSet(null, { [resolved]: body.patch as Partial<Email> }, null, primary, current);
		case 'emailSetDestroy':
			return onlineEmailSet(null, null, [resolved], primary, current);
		case 'emailSetCreate':
			return onlineEmailSet({ [resolved]: body.msg as Partial<Email> }, null, null, primary, current);
		case 'emailSubmissionSet':
			return onlineEmailSubmissionSet({
				[resolved]: { ...(body.sub as Record<string, unknown>), idempotencyKey: body.idempotencyKey },
			}, primary, current);
		default: return unavailable();
	}
}

async function dispatchPersonal(
	adapter: PersonalQueue, lease: PersonalLease, row: PendingMail, current: () => boolean,
): Promise<void> {
	const mapped = row.type === 'emailSetUpdate' || row.type === 'emailSetDestroy';
	const resolved = mapped ? await resolveId(row.payload.id as string) : row.payload.key;
	if (typeof resolved !== 'string' || !resolved || (mapped && isTempId(resolved)) || !current()) return;
	if (!await verifyPersonalLease(lease) || !current()) return;
	const claim = await adapter.claim(lease, row);
	if (typeof claim === 'string' || !current()) return;
	if (!await verifyPersonalLease(lease) || !current()) return;
	let outcome: ReturnType<typeof classifyReceipt>;
	try {
		const reply = await sendClaim(claim, resolved, lease.mailboxId, current);
		outcome = classifyReceipt(claim, reply, lease.mailboxId, resolved);
	} catch (error) {
		// An uncorrelated error can follow a real server commit. A claim with
		// no definitive reply stays out of future automatic replays.
		outcome = error instanceof JmapMethodError ? rejected(error.jmapType) : null;
	}
	if (!outcome || !current() || !await verifyPersonalLease(lease) || !current()) return;
	const result = await adapter.settle(lease, claim, outcome);
	if (result === 'committed' && current() && outcome !== 'ack' && outcome !== 'transport') {
		notifyIssueChange();
	}
}

// The protected queue is dispatched only through the hosted HTTPS mail
// transport. A packaged file: shell currently has a read-only mail bridge.
function dispatchable(lease: PersonalLease): boolean {
	return canSend() && typeof location !== 'undefined' && location.protocol === 'https:' &&
		location.origin === lease.origin && lease.isCurrent();
}

async function replayBatch(
	store: OfflineStore, adapter: PersonalQueue, lease: PersonalLease, admitted: () => void,
): Promise<void> {
	const owner = captureMailLogin();
	const current = () => runningLease === lease && !isDisplayOnlySession(get(jmapSession)) &&
		active(store, lease, owner) && dispatchable(lease);
	const end = beginPersonalOperation(lease);
	if (!end) return;
	try {
		if (!current() || !await verifyPersonalLease(lease) || !current()) return;
		const session = await loadSession({ fresh: true, stillCurrent: current });
		if (!current() || !acceptsPersonalDiscovery(lease, session)) return;
		if (!await verifyPersonalLease(lease) || !current()) return;
		const { rows } = await adapter.pending(lease);
		if (!current()) return;
		admitted();
		for (const row of rows) {
			if (!current()) break;
			if (row.personal) await dispatchPersonal(adapter, lease, row, current);
			else await replayLegacy(store, row, current);
		}
	} finally {
		end();
	}
}

async function quarantineLegacyNoAccount(
	action: { type: string; payload: Record<string, unknown> }
): Promise<void> {
	await recordSyncIssue({
		kind: 'rejected',
		actionType: action.type,
		payload: action.payload,
		error: 'legacy offline op without serialized account — not replayed; re-confirm or discard'
	});
}

// Only the first online discovery of a login and real reconnects request a
// drain. Registration can complete a waiting handoff, never create one.
let startup: 'new' | 'waiting' | 'consumed' = 'new';
let requested = false;
let running: Promise<void> | undefined;
let runningLease: PersonalLease | undefined;

// A presentation-only login cannot grant replay. Cancel its outstanding
// handoff and invalidate the old flight even if the same lease reappears
// before its network request settles. Never spend the bootstrap here.
function stopForDisplayOnly(session = get(jmapSession)): boolean {
	if (!isDisplayOnlySession(session)) return false;
	displayRevision++;
	requested = false;
	runningLease = undefined;
	return true;
}

function resumeDrain(): Promise<void> {
	if (stopForDisplayOnly()) return Promise.resolve();
	if (running) return running;
	const lease = get(personalLease);
	if (!requested || !lease || !dispatchable(lease)) return Promise.resolve();
	const store = getStore();
	if (!store?.personalQueue) return Promise.resolve();
	runningLease = lease;
	running = replayBatch(store, store.personalQueue, lease, () => {
		requested = false;
		startup = 'consumed';
	}).finally(() => {
		const retired = runningLease !== lease;
		running = undefined;
		runningLease = undefined;
		if (requested && (retired || get(personalLease) !== lease)) resumeWhenReady();
	});
	return running;
}

export function replayPendingActions(): Promise<void> {
	if (stopForDisplayOnly() || !canSend()) return Promise.resolve();
	if (!running || runningLease !== get(personalLease)) requested = true;
	return resumeDrain();
}

function reportDrainFailure() {
	// The request may have failed after a write. Never log mail or retry here.
	logger.error('Offline mail reconciliation did not finish', 'unavailable');
}

function resumeWhenReady() {
	if (requested) void resumeDrain().catch(reportDrainFailure);
}

export function drainPendingActions(): void {
	void replayPendingActions().catch(reportDrainFailure);
}

if (typeof window !== 'undefined') {
	let observedLogin = false;
	mailLoginGeneration.subscribe(() => {
		if (observedLogin) offline.setWorkOffline(false);
		observedLogin = true;
		requested = false;
		startup = 'new';
	});
	mailAuthorityRevision.subscribe(() => {
		if (stopForDisplayOnly()) return;
		if (startup === 'waiting' && requested) startup = 'consumed';
		requested = false;
	});
	personalLease.subscribe(resumeWhenReady);
	jmapSession.subscribe((session) => {
		if (stopForDisplayOnly(session) || !session || !canSend()) return;
		// A cancelled waiting request can be replaced only by a fresh UI
		// publication. An already consumed bootstrap stays consumed.
		if (startup === 'consumed' || (startup === 'waiting' && requested)) return;
		startup = 'waiting';
		drainPendingActions();
	});
	onNetworkChange((online) => {
		if (online) drainPendingActions();
	});
}
