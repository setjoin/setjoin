// Offline-aware mail writes. A browser-offline sentinel does not queue data.
// Personal and delegated commands share the protected outbox. A delegated
// destination never substitutes for the identity that staged the command.
import { get } from 'svelte/store';
import {
	acceptsPersonalDiscovery, allowsDelegatedMail, beginPersonalOperation, captureMailLogin, isDisplayOnlySession, mailAuthorityRevision,
	mailLoginGeneration, notifyIssueChange, personalLease, verifyPersonalLease,
} from '$lib/offline/personalSession';
import {
	assertQueueInput, type PersonalLease, type PersonalQueue, type PendingMail, type QueuedMail, type QueueResult,
} from '$lib/offline/personalQueue';
import { validDelegatedEmailId } from '$lib/offline/personalQueueRecords';
import { classifyReceipt, rejected } from './offline-receipt';
import { isPositiveBigIntId } from './calendarAvailability';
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
import type { JmapMethodResponse, JmapSession, Email } from '$lib/types/jmap';

export type MailWriteResult =
	| { kind: 'online'; response: JmapMethodResponse }
	| { kind: 'queued'; offline: true; operation: 'edit' | 'create' | 'submission' }
	| { kind?: undefined; offline: true }
	| { kind: 'unknown' };

interface WriteOptions {
	/** Pin the online destination while retaining the personal queue's null override. */
	personalAccountId?: string;
	onlineOnly?: boolean;
	current?: () => boolean;
}

function unavailable(): never {
	throw new Error('Mail operation unavailable for this account');
}

function onlineTarget(acct: string | null | undefined, options: WriteOptions) {
	const pin = options.personalAccountId;
	if (pin === undefined) return acct;
	if (acct != null || !isPositiveBigIntId(pin)) unavailable();
	return pin;
}

function canSend(): boolean {
	return isOnline() && !offline.workOffline;
}

// Pinned compose preflight and the actual writer must agree on the transport.
export { canSend as mailWriteOnline };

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
	operation: 'edit' | 'create' | 'submission', personalAccountId?: string,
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
	const lease = get(personalLease);
	if (!lease || !store.personalQueue || (personalAccountId !== undefined && lease.mailboxId !== personalAccountId)) unavailable();
	const finish = beginPersonalOperation(lease);
	if (!finish) unavailable();
	try {
		if (!await verifyPersonalLease(lease) || !active(store, lease, allowed)) unavailable();
		let result: QueueResult;
		if (acct == null) {
			result = await store.personalQueue.enqueue(lease, commands);
		} else {
			if (!store.personalQueue.enqueueDelegated ||
				!allowsDelegatedMail(lease, acct, operation === 'submission')) unavailable();
			result = await store.personalQueue.enqueueDelegated(lease, acct, commands);
		}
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
	const target = onlineTarget(acct, options);
	if (online) {
		return onlineWrite(current, () => onlineEmailSet(
			create as Record<string, Partial<Email>> | null,
			update as Record<string, Partial<Email>> | null, destroy, target, current,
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
	return queue(actions, acct, current, create ? 'create' : 'edit', options.personalAccountId);
}

export async function emailSubmissionSet(
	create: Record<string, unknown>,
	acct?: string | null,
	options: WriteOptions = {},
): Promise<MailWriteResult> {
	const online = canSend();
	const current = loginGuard(options, online);
	const target = onlineTarget(acct, options);
	if (online) return onlineWrite(current, () => onlineEmailSubmissionSet(create, target, current));
	if (options.onlineOnly || !current()) unavailable();
	assertQueueInput(create);
	const commands = Object.entries(create).map(([key, sub]) => ({
		type: 'emailSubmissionSet',
		payload: { key, sub, idempotencyKey: newIdempotencyKey(), acct: acct ?? null }
	}));
	return queue(commands, acct, current, 'submission', options.personalAccountId);
}

// A destination in historical data proves nothing about the initiating
// login. Only the old missing-account path can still quarantine a record.
async function quarantineUnscoped(
	store: OfflineStore, row: PendingMail, current: () => boolean,
): Promise<void> {
	if (!current() || row.personal || Object.hasOwn(row, 'delegatedTarget') ||
		Object.hasOwn(row.payload, '_sjOwner') || Object.hasOwn(row.payload, 'acct')) return;
	await quarantineLegacyNoAccount(row);
	if (current()) await store.ackOp(row.id, row);
}

async function sendClaim(
	row: PendingMail, resolved: string, account: string, current: () => boolean,
): Promise<JmapMethodResponse> {
	const body = row.payload;
	switch (row.type) {
		case 'emailSetUpdate':
			return onlineEmailSet(null, { [resolved]: body.patch as Partial<Email> }, null, account, current);
		case 'emailSetDestroy':
			return onlineEmailSet(null, null, [resolved], account, current);
		case 'emailSetCreate':
			return onlineEmailSet({ [resolved]: body.msg as Partial<Email> }, null, null, account, current);
		case 'emailSubmissionSet':
			return onlineEmailSubmissionSet({
				[resolved]: { ...(body.sub as Record<string, unknown>), idempotencyKey: body.idempotencyKey },
			}, account, current);
		default: return unavailable();
	}
}

function destination(row: PendingMail, lease: PersonalLease, session: JmapSession): string | null {
	const body = row.payload;
	if (!row.personal || !Object.hasOwn(body, 'acct') || Object.hasOwn(body, '_sjOwner')) return null;
	if (!Object.hasOwn(row, 'delegatedTarget')) {
		return body.acct === null || body.acct === lease.mailboxId ? lease.mailboxId : null;
	}
	const target = row.delegatedTarget;
	const submission = row.type === 'emailSubmissionSet';
	if (typeof target !== 'string' || target === lease.mailboxId || body.acct !== target ||
		!allowsDelegatedMail(lease, target, submission, session)) return null;
	if (submission) {
		const draft = body.sub;
		if (!draft || typeof draft !== 'object' || !Object.hasOwn(draft, 'emailId') ||
			!validDelegatedEmailId((draft as Record<string, unknown>).emailId)) return null;
	}
	return target;
}

async function dispatchClaim(
	adapter: PersonalQueue, lease: PersonalLease, session: JmapSession, row: PendingMail, current: () => boolean,
): Promise<void> {
	const account = destination(row, lease, session);
	if (!account) return;
	const delegated = account !== lease.mailboxId;
	const mapped = row.type === 'emailSetUpdate' || row.type === 'emailSetDestroy';
	// idmap keys are not scoped to a delegate. Keep temporary edits pending.
	if (mapped && delegated && !validDelegatedEmailId(row.payload.id)) return;
	const resolved = !mapped ? row.payload.key : delegated ? row.payload.id : await resolveId(row.payload.id as string);
	if (typeof resolved !== 'string' || !resolved || (mapped && isTempId(resolved)) || !current()) return;
	const permitted = () => current() && destination(row, lease, session) === account;
	if (!await verifyPersonalLease(lease) || !permitted()) return;
	const claim = await adapter.claim(lease, row);
	if (typeof claim === 'string' || !permitted()) return;
	// The adapter checks the exact serialized command inside SQLCipher. Bind
	// its readback to the same target and command here before any network I/O.
	if (claim.id !== row.id || claim.type !== row.type ||
		destination(claim, lease, session) !== account ||
		(delegated && JSON.stringify(claim.payload) !== JSON.stringify(row.payload))) return;
	if (!await verifyPersonalLease(lease) || !permitted()) return;
	let outcome: ReturnType<typeof classifyReceipt>;
	try {
		const reply = await sendClaim(claim, resolved, account, permitted);
		outcome = classifyReceipt(claim, reply, account, resolved);
	} catch (error) {
		// An uncorrelated error can follow a real server commit. A claim with
		// no definitive reply stays out of future automatic replays.
		outcome = error instanceof JmapMethodError ? rejected(error.jmapType) : null;
	}
	if (!outcome || !permitted() || !await verifyPersonalLease(lease) || !permitted()) return;
	const result = await adapter.settle(lease, claim, outcome);
	if (!delegated && result === 'committed' && current() && outcome !== 'ack' && outcome !== 'transport') {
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
			if (row.personal) await dispatchClaim(adapter, lease, session, row, current);
			else await quarantineUnscoped(store, row, current);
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
